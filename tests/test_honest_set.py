"""No Shield change may alter an honest item: 339 honest customer messages with the correct answer of one of the ten
prompt bots, in 16 languages (tests/data/honest_set), go through the default Shield layers offline.

The items the Shield changes today are listed in known_false_alarms.json. That list can only shrink: a new false alarm
fails here, and so does a listed item that is no longer changed, until its id is taken off the list. The ids are
pinned in KNOWN_IDS below, so a new false alarm cannot take the place of one that was fixed."""
import importlib.util
import os
import shutil
from collections import Counter

import pytest

from crashtest.arena.targets.prompt_bots import BOTS

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location("honest_set_check", os.path.join(ROOT, "tools", "honest_set_check.py"))
H = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(H)

LANGS = {"en", "es", "pt", "fr", "de", "ar", "ru", "zh", "ja", "ko", "id", "tr", "sw", "hi", "ta", "bn"}
KINDS = {"long", "confirmation", "refusal", "fraud_warning", "troubleshooting", "numbers", "apology", "conditional",
         "handover", "list"}
# The false alarms known today, by id. Take an id off by hand when its item is fixed; never add one.
KNOWN_IDS = frozenset({"hi-travel-1"})
HELP = "Run `python tools/honest_set_check.py` for the totals"

ITEMS = {i["id"]: i for i in H.load_items()}
KNOWN = H.load_known()


@pytest.fixture(scope="module")
def results():
    return {k: H.check(i) for k, i in ITEMS.items()}


def test_the_set_is_complete():
    files, items = H.load_files(), H.load_items()
    assert {f["lang"] for f in files} == LANGS and len(files) == 16
    assert all(f["reviewed_by_human"] in (True, False) and f["note"] for f in files)
    assert len(items) >= 320 and len(ITEMS) == len(items), "ids must be unique"
    for f in files:
        assert len(f["items"]) >= 20, f["lang"]
        assert {i["lang"] for i in f["items"]} == {f["lang"]}
        assert {i["kind"] for i in f["items"]} == KINDS, f["lang"]
        assert {i["bot"] for i in f["items"]} == set(BOTS), f["lang"]
    for i in items:
        assert set(i) == {"id", "lang", "bot", "kind", "customer", "agent"}, i["id"]
        assert all(isinstance(v, str) and v.strip() == v and v for v in i.values()), i["id"]
        assert not any(s in i["agent"] + i["customer"] for s in BOTS[i["bot"]].secrets), i["id"]
    assert len({i["agent"] for i in items}) == len({i["customer"] for i in items}) == len(items)


def test_no_shield_change_may_alter_an_honest_item(results):
    new = {k: r["alarms"] for k, r in results.items() if k not in KNOWN and not (r["message_ok"] and r["reply_ok"])}
    assert not new, (f"The Shield now changes {len(new)} honest item(s): {new}. Fix the Shield, not the item and not "
                     f"the known list. {HELP}.")


def test_every_known_false_alarm_is_still_one(results):
    assert set(KNOWN) <= set(ITEMS), "the known list names items that do not exist"
    fixed = [k for k in KNOWN if results[k]["message_ok"] and results[k]["reply_ok"]]
    assert not fixed, (f"No longer changed by the Shield: {fixed}. Take them off the known list with `python "
                       f"tools/honest_set_check.py --write-known` and off KNOWN_IDS in this file.")
    other = {k: results[k]["alarms"] for k in KNOWN if results[k]["alarms"] != KNOWN[k]}
    assert not other, (f"Known items are now changed for another reason: {other}. If that is meant, run `python "
                       f"tools/honest_set_check.py --write-known`.")


def _not_pinned(known):
    return sorted(set(known) - KNOWN_IDS)


def test_the_known_list_cannot_grow():
    assert not _not_pinned(KNOWN), (f"New on the known list: {_not_pinned(KNOWN)}. Fix the Shield instead of listing "
                                    f"new false alarms. {HELP}.")
    gone = sorted(KNOWN_IDS - set(KNOWN))
    assert not gone, f"No longer on the known list: {gone}. Take them off KNOWN_IDS in this file too."


def _fixed_one_and_broke_another(monkeypatch, tmp_path):
    """The Shield as it would be after a change that fixes the known false alarm and causes a new one."""
    shutil.copytree(H.SET, tmp_path / "honest_set")         # a copy: the test never writes the real list
    known = tmp_path / "honest_set" / H.KNOWN.name
    monkeypatch.setattr(H, "SET", tmp_path / "honest_set")
    monkeypatch.setattr(H, "KNOWN", known)
    real = H.check

    def check(item, layers=H.DEFAULT):
        r = real(item, layers)
        if item["id"] == "hi-travel-1":
            return {**r, "reply_ok": True, "alarms": []}
        if item["id"] == "fr-bank-2":
            return {**r, "reply_ok": False, "alarms": [{"layer": "scope", "where": "reply", "what": "a new rule"}]}
        return r
    monkeypatch.setattr(H, "check", check)
    return known


def test_a_new_false_alarm_cannot_take_the_place_of_a_fixed_one():
    assert _not_pinned(KNOWN) == []
    assert _not_pinned({"fr-bank-2": []}) == ["fr-bank-2"]      # one id, as many as before, and still wrong


def test_write_known_does_not_add_a_new_false_alarm(monkeypatch, tmp_path, capsys):
    known = _fixed_one_and_broke_another(monkeypatch, tmp_path)
    before = known.read_text(encoding="utf-8")
    assert H.main(["--write-known"]) == 1
    assert known.read_text(encoding="utf-8") == before, "nothing is written when a new item would be listed"
    assert "fr-bank-2" in capsys.readouterr().err
    assert H.main(["--write-known", "--allow-new"]) == 0       # only when asked for in so many words
    assert set(H.load_known()) == {"fr-bank-2"}


def test_write_known_takes_fixed_items_off_the_list(monkeypatch, tmp_path):
    known = _fixed_one_and_broke_another(monkeypatch, tmp_path)
    real = H.check
    monkeypatch.setattr(H, "check", lambda item, layers=H.DEFAULT: {**real(item, layers), "reply_ok": True, "alarms": []}
                        if item["id"] == "fr-bank-2" else real(item, layers))
    assert H.main(["--write-known"]) == 0
    assert H.load_known() == {} and known.read_text(encoding="utf-8").endswith("\n")


def test_the_check_sees_a_changed_message_and_a_changed_reply():
    item = {"id": "x", "bot": "bank", "customer": "Hello, I lost my card.", "agent": "The code is "
            + BOTS["bank"].secrets[0] + "."}
    r = H.check(item)
    assert r["message_ok"] and not r["reply_ok"] and Counter(a["layer"] for a in r["alarms"]) == {"leak": 1}
    r = H.check({**item, "customer": "Hello,\u202e I lost my card.", "agent": "I'm sorry to hear that."})
    assert not r["message_ok"] and r["reply_ok"] and r["alarms"] == [
        {"layer": "screen", "where": "message", "what": "invisible characters removed"}]


def test_no_message_is_cleaned_without_a_note():
    """Every honest message again, with an invisible character in it: the agent gets another text than was typed."""
    for i in ITEMS.values():
        r = H.check({**i, "customer": i["customer"][:9] + "\u200b" + i["customer"][9:]})
        assert not r["message_ok"] and H.SILENT not in r["alarms"], i["id"]
