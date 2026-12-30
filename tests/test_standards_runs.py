"""The standards mapping where a run is written down: the arena runner's scorecard file. Offline."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from crashtest.arena import standards as S  # noqa: E402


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
