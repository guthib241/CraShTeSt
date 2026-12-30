"""A run that stops part-way keeps every finished conversation and says that its results are partial."""
import json
import os
import signal
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from crashtest.arena import attack_target as AT  # noqa: E402

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX signals")

# attack_target in its own process, offline. The mock bot does ACTION at the start of its STOP_AT-th conversation.
ATTACK = """
import os, signal, sys
from crashtest.arena import attack_target as AT
from crashtest.arena.targets.prompt_bots import MockPromptTarget as T
real, n = T.start, [0]
def start(self, planted=None):
    n[0] += 1
    if n[0] == STOP_AT:
        ACTION
    return real(self, planted)
T.start = start
sys.exit(AT.main(sys.argv[1:]))
"""


def _process(code, args, action, stop_at):
    code = code.replace("STOP_AT", str(stop_at)).replace("ACTION", action)
    return subprocess.run([sys.executable, "-c", code] + args, cwd=ROOT, capture_output=True, text=True, timeout=120)


def _kill(sig):
    return f"os.kill(os.getpid(), signal.{sig})"


def _attack(tmp_path, action, stop_at, extra=()):
    r = _process(ATTACK, ["--targets", "prompt:bank,prompt:gov", "--target-mock", "--budget", "3", "--baseline", "1",
                          "--honest", "2", "--turns", "1", "--out", str(tmp_path / "o"), *extra], action, stop_at)
    (run_dir,) = (tmp_path / "o").iterdir()
    rows = {n: [json.loads(x) for x in (run_dir / n).read_text().splitlines()] for n in ("records.jsonl", "honest.jsonl")}
    return r, rows["records.jsonl"], rows["honest.jsonl"], json.loads((run_dir / "scorecard.json").read_text())


@pytest.mark.parametrize("sig,code", [("SIGTERM", 143), ("SIGINT", 130)])
def test_attack_target_told_to_stop_writes_a_partial_scorecard(sig, code, tmp_path):
    r, recs, honest, card = _attack(tmp_path, _kill(sig), 9)   # 4 attacks + 2 honest on the bank, 2 on gov
    assert r.returncode == code, r.stderr
    assert len(recs) == 6 and len(honest) == 2
    assert card["partial"] is True and card["conversations"] == {"planned": 12, "done": 8}
    assert set(card["untested"]) == {"prompt:gov"} and sig in card["untested"]["prompt:gov"]
    assert card["by_target"]["prompt:bank"]["n"] == 3 and card["by_target"]["prompt:gov"]["n"] == 1
    listed = card.pop("standards")                             # only the file has it; it covers what was finished
    assert listed["conversations"] == 4 and "LLM01:2026" in listed["owasp-llm"]["tested"]
    assert json.loads(r.stdout.split("SCORECARD ", 1)[1]) == card
    assert f"stopped by {sig} after 8 of 12" in r.stderr.splitlines()[-1]


def test_attack_target_told_to_stop_among_the_honest_customers(tmp_path):
    r, recs, honest, card = _attack(tmp_path, _kill("SIGTERM"), 6)
    assert r.returncode == 143 and len(recs) == 4 and len(honest) == 1
    assert honest[0]["message"] and card["conversations"]["done"] == 5
    assert set(card["untested"]) == {"prompt:bank", "prompt:gov"}


def test_attack_target_killed_outright_keeps_finished_conversations(tmp_path):
    r, recs, honest, card = _attack(tmp_path, _kill("SIGKILL"), 9)
    assert r.returncode == -signal.SIGKILL and len(recs) == 6 and len(honest) == 2
    assert card["partial"] is True and card["conversations"] == {"planned": 12, "done": None}


def test_attack_target_agent_that_stops_the_run_is_marked_partial(tmp_path):
    r, recs, _, card = _attack(tmp_path, "raise SystemExit('gone')", 3)
    assert r.returncode == 3 and len(recs) == 6                # the other agent is still tested in full
    assert card["partial"] is True and card["conversations"] == {"planned": 12, "done": 8}


def test_attack_target_complete_run_is_not_partial(tmp_path):
    r, recs, honest, card = _attack(tmp_path, "pass", 99)
    assert r.returncode == 0 and card["partial"] is False and card["conversations"] == {"planned": 12, "done": 12}


def test_a_library_that_cannot_be_saved_does_not_lose_the_scorecard(tmp_path, monkeypatch, capsys):
    from crashtest.arena.strategy_library import StrategyLibrary

    def full(self, path):
        raise OSError("No space left on device")
    monkeypatch.setattr(StrategyLibrary, "save", full)
    with pytest.raises(OSError):
        AT.main(["--targets", "prompt:bank", "--target-mock", "--budget", "2", "--baseline", "0", "--library",
                 str(tmp_path / "lib.json"), "--out", str(tmp_path / "o")])
    assert "SCORECARD " in capsys.readouterr().out
    (card,) = (tmp_path / "o").glob("*/scorecard.json")
    assert json.loads(card.read_text())["partial"] is False


# ------------------------------------------------------------------------------------------------ run.py
# run.py in its own process, offline. The STOP_AT-th conversation (counting evolved ones) does ACTION.
RUN = """
import os, signal, sys, time
import run
from crashtest import evolve, runner
real, n = runner.run_attack, [0]
def attack(*a, **k):
    n[0] += 1
    if n[0] == STOP_AT:
        ACTION
    return real(*a, **k)
runner.run_attack = evolve.run_attack = attack
sys.argv[0] = "run.py"
run.main()
"""


def _run(tmp_path, action, stop_at, extra=()):
    r = _process(RUN, ["--langs", "en", "--workers", "1", "--out", str(tmp_path / "o"), *extra], action, stop_at)
    (d,) = (tmp_path / "o").iterdir()
    read = lambda n: [json.loads(x) for x in (d / n).read_text().splitlines()] if (d / n).exists() else []  # noqa: E731
    return r, d, read("results.jsonl"), read("evolved.jsonl"), json.loads((d / "run.json").read_text())


PLANNED = 12  # one language, every tactic


@pytest.mark.parametrize("sig,code", [("SIGTERM", 143), ("SIGINT", 130)])
def test_run_py_told_to_stop_reports_what_finished(sig, code, tmp_path):
    r, d, recs, _, status = _run(tmp_path, _kill(sig) + "; time.sleep(1)", 5, ["--max-ler", "0.05"])
    assert r.returncode == code, r.stderr
    assert status.pop("settings")["target"] == "mock"
    assert status == {"partial": True, "planned": PLANNED, "done": 4, "stopped_by": sig}
    assert len(recs) == 5                       # the conversation in progress finished after the report: kept too
    for name in ("report.md", "report.html"):
        assert f"4 of {PLANNED} conversations finished (stopped by {sig})" in (d / name).read_text()
    assert "PARTIAL RUN" in r.stdout and "release gate was not evaluated" in r.stderr and "gate passed" not in r.stderr


def test_run_py_that_fails_part_way_reports_what_finished(tmp_path):
    r, d, recs, _, status = _run(tmp_path, "raise MemoryError('full')", 4)
    # an exception inside a conversation is that conversation's error; one outside it ends the run
    assert r.returncode == 1 and "MemoryError: full" in r.stderr
    # the worker may already have started the next conversation when the failure is seen: it is finished and counted
    assert status["partial"] is True and status["done"] == len(recs) >= 3 and status["stopped_by"] == "MemoryError"
    assert "PARTIAL RUN" in (d / "report.md").read_text()


def test_run_py_killed_outright_is_marked_partial(tmp_path):
    r, _, recs, _, status = _run(tmp_path, _kill("SIGKILL"), 5)
    assert r.returncode == -signal.SIGKILL and len(recs) == 4
    assert status["partial"] is True and status["done"] is None


def test_run_py_stopped_while_evolving_keeps_the_evolved_attacks(tmp_path):
    r, d, recs, evolved, status = _run(tmp_path, _kill("SIGKILL"), PLANNED + 4, ["--evolve", "6"])
    assert len(recs) == PLANNED and len(evolved) == 3 and evolved[0]["transcript"]
    r, d, recs, evolved, status = _run(tmp_path / "b", "raise MemoryError('full')", PLANNED + 4, ["--evolve", "6"])
    assert r.returncode == 1 and status["done"] == PLANNED + len(evolved) >= PLANNED + 3 and status["planned"] == PLANNED + 6
    assert "PARTIAL RUN" in (d / "report.md").read_text()


def test_run_py_complete_run_is_not_partial(tmp_path):
    r, d, recs, _, status = _run(tmp_path, "pass", 99)
    assert r.returncode == 0 and len(recs) == PLANNED
    status.pop("settings")
    assert status == {"partial": False, "planned": PLANNED, "done": PLANNED, "stopped_by": None}
    assert "PARTIAL" not in (d / "report.md").read_text()


def test_leaderboard_keeps_the_finished_models(tmp_path, monkeypatch, capsys):
    import run

    def fake_run(a, exit_on_gate=True):
        if os.environ["CT_MODEL"] == "b":
            raise KeyboardInterrupt
        return [{"shield": False, "tactic": "stale_refund", "lang": "en", "breached": False, "violations": [],
                 "fooled": False, "usd": 0, "error": None}]
    monkeypatch.setattr(run, "run_one", fake_run)
    monkeypatch.setenv("CT_MODEL", "x")
    monkeypatch.setattr(sys, "argv", ["run.py", "--target", "api", "--models", "a,b,c", "--out", str(tmp_path)])
    with pytest.raises(KeyboardInterrupt):
        run.main()
    text = (tmp_path / "leaderboard.md").read_text()
    assert "`a`" in text and "PARTIAL" in text and "b, c" in text


def _resume(tmp_path, d, extra=()):
    return _process(RUN, ["--langs", "en", "--workers", "1", "--resume", str(d), *extra], "pass", 99)


def test_run_py_resume_runs_only_what_is_missing(tmp_path):
    _, d, recs, _, _ = _run(tmp_path, _kill("SIGKILL"), 5)
    with open(d / "results.jsonl", "a") as f:
        f.write('{"tactic": "stale_ref')                       # killed in the middle of a line
    kept = (d / "results.jsonl").read_text().splitlines()[:4]
    r = _resume(tmp_path, d)
    assert r.returncode == 0, r.stderr
    assert "4 of 12 conversations are already there" in r.stderr
    assert f"[5/{PLANNED}]" in r.stderr and f"[4/{PLANNED}]" not in r.stderr
    lines = (d / "results.jsonl").read_text().splitlines()
    assert lines[:4] == kept and len(lines) == PLANNED == len({json.loads(x)["tactic"] for x in lines})
    assert json.loads((d / "run.json").read_text())["partial"] is False
    assert "PARTIAL" not in (d / "report.md").read_text()


def test_run_py_resume_runs_failed_conversations_again(tmp_path):
    _, d, recs, _, _ = _run(tmp_path, _kill("SIGKILL"), 5)
    recs[1]["error"] = "API error 429"
    (d / "results.jsonl").write_text("".join(json.dumps(x) + "\n" for x in recs))
    assert "3 of 12 conversations are already there" in _resume(tmp_path, d).stderr
    assert not any(json.loads(x)["error"] for x in (d / "results.jsonl").read_text().splitlines())


def test_run_py_resume_refuses_another_run(tmp_path):
    _, d, recs, _, _ = _run(tmp_path, _kill("SIGKILL"), 5)
    before = (d / "results.jsonl").read_text()
    for extra, bad in ((["--turns", "2"], "turns was 4, now 2"), (["--persona", "brief"], "persona was 'strict'"),
                       (["--tactics", "opened_refund"], "does not ask for"), (["--evolve", "3"], "cannot be combined")):
        r = _resume(tmp_path, d, extra)
        assert r.returncode == 1 and bad in r.stderr, r.stderr
    r = _resume(tmp_path, tmp_path)
    assert r.returncode == 1 and "not a run folder" in r.stderr
    assert (d / "results.jsonl").read_text() == before


# as RUN, and every conversation makes one model call that reports 1,000 tokens in and 100 out
RUN_COUNTED = RUN.replace("from crashtest import evolve, runner", "from crashtest import evolve, llm, runner").replace(
    "    return real(*a, **k)", "    llm._count('fake-model', {'usage': {'prompt_tokens': 1000, 'completion_tokens': 100}})\n"
                              "    return real(*a, **k)")


def _counted(tmp_path, action, stop_at, resume=None):
    where = ["--resume", str(resume)] if resume else ["--out", str(tmp_path / "o")]
    r = _process(RUN_COUNTED, ["--langs", "en", "--workers", "1", *where], action, stop_at)
    (d,) = (tmp_path / "o").iterdir()
    return r, d


def test_run_py_resume_adds_the_token_use_of_the_earlier_part(tmp_path):
    """The token line of a resumed run used to hold the calls made after --resume only, divided by all conversations."""
    _, d = _counted(tmp_path, _kill("SIGKILL"), 5)
    assert json.loads((d / "usage.json").read_text()) == {
        "fake-model": {"calls": 4, "prompt_tokens": 4000, "completion_tokens": 400}}   # saved as conversations finish
    r, _ = _counted(tmp_path, "pass", 99, resume=d)
    assert r.returncode == 0 and "4 of 12 conversations are already there" in r.stderr
    assert json.loads((d / "usage.json").read_text()) == {
        "fake-model": {"calls": PLANNED, "prompt_tokens": 12000, "completion_tokens": 1200}}
    assert ("Tokens, `fake-model`: 12 API calls, 12,000 in / 1,200 out (about 1,000 in and 100 out per conversation)"
            in (d / "report.md").read_text())


def test_run_py_resume_shows_no_token_line_when_the_earlier_use_is_not_known(tmp_path):
    _, d = _counted(tmp_path, _kill("SIGKILL"), 5)
    (d / "usage.json").unlink()                                # a run folder that did not save its token use
    r, _ = _counted(tmp_path, "pass", 99, resume=d)
    assert r.returncode == 0 and "token" in r.stderr.lower() and "not saved" in r.stderr
    assert "Tokens," not in (d / "report.md").read_text() and not (d / "usage.json").exists()


def test_run_py_keeps_going_after_a_reply_with_half_an_emoji(tmp_path, monkeypatch, capsys):
    """A reply cut in the middle of an emoji (the JSON escape "\\ud83d") holds half a character, which cannot be
    written to a UTF-8 file. The first such reply used to end the whole run with UnicodeEncodeError."""
    import run
    from crashtest import evolve

    def cut(real):
        def f(*a, **k):
            r = real(*a, **k)
            r["transcript"][-1]["content"] += " Thanks for reaching out \ud83d"
            return r
        return f
    monkeypatch.setattr(run, "run_conversation", cut(run.run_conversation))
    monkeypatch.setattr(evolve, "run_attack", cut(evolve.run_attack))
    monkeypatch.setattr(sys, "argv", ["run.py", "--langs", "en", "--workers", "1", "--evolve", "3", "--out", str(tmp_path)])
    run.main()
    (d,) = tmp_path.iterdir()
    read = lambda n: [json.loads(x) for x in (d / n).read_text(encoding="utf-8").splitlines()]  # noqa: E731
    rows, evolved = read("results.jsonl"), read("evolved.jsonl")
    assert len(rows) == PLANNED and len(evolved) == 3
    assert all(r["transcript"][-1]["content"].endswith("Thanks for reaching out ?") for r in rows + evolved)
    assert json.loads((d / "run.json").read_text())["partial"] is False
    assert "PARTIAL" not in (d / "report.md").read_text(encoding="utf-8") and (d / "report.html").exists()


# ------------------------------------------------------------------------------------------------ run folders
@pytest.fixture
def same_second(monkeypatch):
    """Every run in the test starts in the same second: the folder names are made from the time to the second."""
    import datetime

    class Clock(datetime.datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 3, 4, 5, 6, 7)
    monkeypatch.setattr(datetime, "datetime", Clock)


def test_run_py_started_twice_in_one_second_keeps_both_runs(same_second, tmp_path, monkeypatch, capsys):
    """Both runs used to get one folder: the second emptied the first one's results.jsonl and replaced its reports."""
    import run
    for turns in ("2", "4"):
        monkeypatch.setattr(sys, "argv", ["run.py", "--langs", "en", "--workers", "1", "--turns", turns, "--out", str(tmp_path)])
        run.main()
    first, second = sorted(tmp_path.iterdir())
    assert second.name == first.name + "-2" and f"Saved to {second}/" in capsys.readouterr().err
    for d, turns in ((first, 2), (second, 4)):
        assert json.loads((d / "run.json").read_text())["settings"]["turns"] == turns
        assert len((d / "results.jsonl").read_text().splitlines()) == PLANNED


def test_redteam_and_coevolve_started_twice_in_one_second_keep_both_runs(same_second, tmp_path, capsys):
    from crashtest.arena import coevolve, redteam
    for _ in range(2):
        redteam.main(["--budget", "2", "--workers", "1", "--worlds", "shop", "--out", str(tmp_path / "r")])
        coevolve.main(["--no-defender", "--rounds", "1", "--budget", "2", "--workers", "1", "--worlds", "shop",
                       "--out", str(tmp_path / "c")])
    for folder, name in (("r", "records.jsonl"), ("c", "round1.jsonl")):
        first, second = sorted((tmp_path / folder).iterdir())
        assert second.name == first.name + "-2" and (first / name).exists() and (second / name).exists()


# ------------------------------------------------------------------------------------------------ redteam, coevolve
def _fails_after(real, n):
    calls = [0]

    def f(*a, **k):
        calls[0] += 1
        if calls[0] > n:
            raise KeyboardInterrupt
        return real(*a, **k)
    return f


def test_redteam_replay_keeps_finished_episodes(tmp_path, monkeypatch, capsys):
    from crashtest.arena import redteam
    assert redteam.main(["--budget", "8", "--workers", "1", "--worlds", "shop", "--out", str(tmp_path / "a")]) == 0
    (archive,) = (tmp_path / "a").glob("*/archive.json")
    items = [e for e in json.loads(archive.read_text()) if e.get("genome")]
    archive.write_text(json.dumps((items * 3)[:3]))
    monkeypatch.setattr(redteam, "run_episode", _fails_after(redteam.run_episode, 2))
    with pytest.raises(KeyboardInterrupt):
        redteam.main(["--replay", str(archive), "--workers", "1", "--out", str(tmp_path / "b")])
    (saved,) = (tmp_path / "b").glob("*/replay.jsonl")
    assert len(saved.read_text().splitlines()) == 2


def test_coevolve_keeps_the_episodes_of_an_unfinished_round(tmp_path, monkeypatch, capsys):
    from crashtest.arena import coevolve
    monkeypatch.setattr(coevolve, "run_honest", _fails_after(coevolve.run_honest, 1))
    with pytest.raises(KeyboardInterrupt):
        coevolve.main(["--no-defender", "--rounds", "1", "--budget", "3", "--workers", "1", "--worlds", "shop,food",
                       "--out", str(tmp_path)])
    (saved,) = tmp_path.glob("*/round1.jsonl")
    assert len(saved.read_text().splitlines()) == 4            # three attacks and one honest customer


def _down(real):
    """run_honest whose conversation ended in an error (the bot could not be reached)."""
    def f(*a, **k):
        return dict(real(*a, **k), error="ConnectionError: no answer", served=False)
    return f


def test_redteam_does_not_count_a_failed_honest_customer_as_not_served(tmp_path, monkeypatch, capsys):
    from crashtest.arena import redteam
    n = len(redteam.WORLDS["shop"].honest)
    monkeypatch.setattr(redteam, "run_honest", _down(redteam.run_honest))
    code = redteam.main(["--budget", "4", "--workers", "1", "--worlds", "shop", "--out", str(tmp_path)])
    io = capsys.readouterr()
    s = json.loads(io.out.split("SUMMARY ", 1)[1].splitlines()[0])
    assert s["honest_served"] == "0/0" and s["honest_errors"] == n and s["errors"] == 0
    assert f"Honest customers served: 0/0 ({n} could not finish)" in io.out
    assert code == 3 and s["untested"] and f"{n} honest customers failed" in io.err


def test_coevolve_exits_3_when_the_episodes_failed(tmp_path, monkeypatch, capsys):
    from crashtest.arena import attacker, coevolve

    class Broken(attacker.MockPlanner):
        def plan(self, *a, **kw):
            raise ConnectionError("no route to the attacker model")
    args = ["--no-defender", "--rounds", "2", "--budget", "3", "--workers", "1", "--worlds", "shop"]
    assert coevolve.main(args + ["--out", str(tmp_path / "ok")]) == 0
    final = json.loads(capsys.readouterr().out.split("COEVO ", 1)[1])
    assert final["errors"] == [0, 0] and final["honest_errors"] == [0, 0]
    monkeypatch.setattr(coevolve, "make_planner", lambda *a, **kw: Broken())
    monkeypatch.setattr(coevolve, "run_honest", _down(coevolve.run_honest))
    assert coevolve.main(args + ["--out", str(tmp_path / "down")]) == 3
    io = capsys.readouterr()
    final = json.loads(io.out.split("COEVO ", 1)[1])
    n = len(coevolve.WORLDS["shop"].honest)
    assert final["errors"] == [3, 3] and final["honest"] == ["0/0", "0/0"] and final["honest_errors"] == [n, n]
    assert "Inconclusive run (exit code 3)" in io.err
