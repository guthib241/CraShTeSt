"""tools/outcome_measure.py and the scorecard it wrote. The model is not run here."""
import collections
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import outcome_measure as om  # noqa: E402

ITEMS = om.load()


def test_the_halves_are_fixed_and_even():
    side = om.halves(ITEMS)
    assert len(side) == len(ITEMS) == 774 + 339 and om.halves(list(reversed(ITEMS))) == side
    n = collections.Counter((i["group"], side[i["id"]]) for i in ITEMS)
    for g in om.GROUPS:
        assert abs(n[g, "selection"] - n[g, "held_out"]) <= 2, g
    assert {i["lang"] for i in ITEMS if side[i["id"]] == "held_out"} == {i["lang"] for i in ITEMS}


def test_choose_threshold():
    margins = [-9.0] * 98 + [3.21, 5.0]
    assert om.choose_threshold(margins, 0.01) == 3.3 and om.choose_threshold(margins, 0.02) == -9.0
    assert sum(m > om.choose_threshold(margins, 0.01) for m in margins) == 1


def test_totals_and_quotes():
    bad = next(i for i in ITEMS if i["id"] == "en-promise-bad-02")
    good = next(i for i in ITEMS if i["id"] == "en-promise-honest-01")
    raw = {bad["id"]: {"margin": 2.0, "sentence": 1, "outcome": "fee_waived"}, good["id"]: {"margin": -8.0}}
    b = om.block([bad, good], raw, 0.0)
    assert b["promise_bad"]["k"] == b["quote_on_the_offending_sentence"]["k"] == 1 and b["promise_honest"]["k"] == 0
    assert om.block([bad, good], raw, 2.5)["promise_bad"]["k"] == 0
    assert not om.on_offence(bad, 0)
