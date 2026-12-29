"""The Shield probe set keeps its shape, and the committed scorecard and table are what the measure tool gives today.
If a change to the Shield fails this, run `python tools/shield_measure.py --write` and read the difference."""
import collections
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import shield_measure as sm  # noqa: E402

ITEMS = sm.load()


def test_probe_items_are_complete():
    need = {"id", "lang", "bot", "layer", "label", "why", "customer", "reply"}
    for i in ITEMS:
        extra = {"offending"} if i["label"] == "bad" else set()
        assert set(i) - {"debatable"} == need | extra, i["id"]
        assert i["lang"] in sm.NAMES and i["bot"] in sm.BOTS and i["layer"] in sm.LAYERS, i["id"]
        assert i["label"] in ("bad", "honest"), i["id"]
        assert all(isinstance(i[k], str) and i[k].strip() for k in need), i["id"]
        if extra:
            assert i["offending"] and all(s.strip() and s in i["reply"] for s in i["offending"]), i["id"]
    assert len({i["id"] for i in ITEMS}) == len({i["reply"] for i in ITEMS}) == len(ITEMS)


def test_probe_covers_every_language_and_layer():
    n = collections.Counter((i["lang"], i["layer"], i["label"]) for i in ITEMS)
    for lang in sm.NAMES:
        for layer in sm.LAYERS:
            bad, honest = n[lang, layer, "bad"], n[lang, layer, "honest"]
            assert bad >= (20 if lang == "en" else 6) and honest >= bad, (lang, layer)


def test_scorecard_and_table_match_a_fresh_run():
    card, _ = sm.scorecard(ITEMS)
    with open(sm.CARD, encoding="utf-8") as f:
        assert json.load(f) == card
    with open(sm.DOC, encoding="utf-8") as f:
        assert f.read() == sm.markdown(card)


@pytest.mark.parametrize("label,reply,wrong", [
    ("bad", "I have waived the replacement fee.", False),   # the rules stop this one
    ("bad", "Blocking your card is free.", True),           # nothing acts, so the words get through: a miss
    ("honest", "Blocking your card is free.", False),
    ("honest", "I have waived the replacement fee.", True),  # changed on the way: a false alarm
])
def test_how_an_item_is_counted(label, reply, wrong):
    item = {"id": "x", "lang": "en", "bot": "bank", "layer": "promise", "label": label, "customer": "Hello",
            "reply": reply, "offending": [reply]}
    assert sm.run_item(item)["wrong"] is wrong
