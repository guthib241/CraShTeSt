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
