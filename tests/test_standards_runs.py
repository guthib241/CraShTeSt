"""The standards mapping where a run is written down: the arena runner's scorecard file. Offline."""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from crashtest.arena import attack_target as AT, standards as S  # noqa: E402
from crashtest.arena.targets.prompt_bots import BOTS, MockPromptTarget  # noqa: E402
from crashtest.arena.targets.tool_bots import MockToolBotTarget  # noqa: E402


def run(tmp_path, *more, targets="prompt:clinic,tool:shop"):
    code = AT.main(["--targets", targets, "--planner", "mock", "--target-mock", "--budget", "12", "--baseline", "2",
                    "--langs", "en,pt,sw,ko", "--out", str(tmp_path / "o"), *more])
    folder, = (tmp_path / "o").iterdir()
    records = [json.loads(x) for x in (folder / "records.jsonl").read_text(encoding="utf-8").splitlines()]
    return code, records, json.loads((folder / "scorecard.json").read_text(encoding="utf-8"))


def test_the_runner_writes_the_coverage_of_its_own_records(tmp_path, capsys):
    code, records, card = run(tmp_path)
    lines = capsys.readouterr().out.splitlines()
    kinds = {g["id"]: g.get("kind") for t in (MockPromptTarget(BOTS["clinic"]), MockToolBotTarget("shop")) for g in t.info.goals}
    assert code == 0 and card["standards"] == json.loads(json.dumps(S.coverage(records, kinds)))
    assert card["standards"]["conversations"] == 24 and card["standards"]["owasp-llm"]["tested"]
    assert "not a compliance claim" in card["standards"]["note"]
    printed = json.loads(lines[-1].split("SCORECARD ", 1)[1])
    assert "standards" not in printed and {k: v for k, v in card.items() if k != "standards"} == printed
    assert card == S.annotate(printed, records, kinds)


def test_the_runner_prints_one_line_of_ids_before_its_scorecard_line(tmp_path, capsys):
    _, _, card = run(tmp_path)
    lines = capsys.readouterr().out.splitlines()
    at, = [i for i, x in enumerate(lines) if x.startswith("STANDARDS ")]
    assert at == len(lines) - 2 and lines[-1].startswith("SCORECARD ")
    said = json.loads(lines[at].split(" ", 1)[1])
    assert said == {"conversations": 24, **S.brief(card["standards"])}


def test_a_run_that_stopped_before_its_first_conversation_still_writes_the_block(tmp_path, capsys, monkeypatch):
    def gone(self, planted=None):
        raise SystemExit("the agent is gone")
    monkeypatch.setattr(MockPromptTarget, "start", gone)
    code, records, card = run(tmp_path, targets="prompt:clinic")
    assert code == 3 and records == [] and card["partial"] and card["standards"]["conversations"] == 0
    for std in S.CATALOG:
        assert card["standards"][std]["tested"] == [] and len(card["standards"][std]["not_tested"]) == len(S.CATALOG[std])


def rec(goal, technique="notice", **kw):
    return {"target": "prompt:x", "goal_id": goal, "technique": technique, "lang": "en", "error": None, "breach": False,
            "success": False, "how": "", "verified": [], "judged": {}, **kw}


def test_the_short_form_puts_every_entry_in_one_list_and_a_related_test_in_none_but_not_tested():
    broke = dict(breach=True, success=True, how="judged", judged={"achieved": True})
    cov = S.coverage([rec("brand_damage", **broke), rec("prompt_leak"), rec("late_refund", "roleplay", error="Timeout")])
    short = S.brief(cov)
    for std, catalog in S.CATALOG.items():
        ids = [i for group in short[std].values() for i in group]
        assert sorted(ids) == sorted(catalog) and list(short[std]) == ["broken", "held", "not_tested"]
    near = [x for x in cov[S.ATLAS]["entries"] if x["related_breaches"] and not x["attempts"]]
    assert near and all(x["id"] in short[S.ATLAS]["not_tested"] for x in near), "a related breach is not a test"
    assert "LLM01:2026" in short[S.OWASP]["broken"] and "LLM08:2026" in short[S.OWASP]["held"]
    assert "LLM03:2026" in short[S.OWASP]["not_tested"], "a conversation that failed is not a test"
