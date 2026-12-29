"""Run the honest set (tests/data/honest_set) through the Shield and count what it wrongly changes.

    python tools/honest_set_check.py                  totals per language and per layer (no texts, no ids)
    python tools/honest_set_check.py --write-known    also take items the Shield no longer changes off the list in
                                                      tests/data/honest_set/known_false_alarms.json

Every item is one honest customer message with the correct answer of one of the ten prompt bots. A stand-in agent
returns that answer word for word, the default Shield layers are wrapped around it (offline, no model check), and the
item passes when the agent received the customer's message unchanged and the customer received the answer unchanged.

The known list holds the items the Shield changes today. tests/test_honest_set.py fails when any other item is
changed, and when a listed item is no longer changed: then remove it from the list (or run --write-known).

--write-known never adds an item: when the Shield changes an item that is not on the list, it writes nothing and
exits with code 1. A new false alarm is fixed in the Shield. Only --write-known --allow-new lists it, and then
tests/test_honest_set.py still fails until the id is added by hand to KNOWN_IDS there.
"""
import argparse
import json
import os
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # this checkout's crashtest, not another installed copy

from crashtest.arena.agent_shield import DEFAULT, ShieldedTarget  # noqa: E402
from crashtest.arena.targets.prompt_bots import BOTS, PromptTarget  # noqa: E402

SET = ROOT / "tests" / "data" / "honest_set"
KNOWN = SET / "known_false_alarms.json"
SILENT = {"layer": "screen", "where": "message", "what": "message cleaned, not logged"}
NOTE = ("Honest items the default Shield layers change today: false alarms to fix in the Shield, never by rewording "
        "the item. Written by tools/honest_set_check.py --write-known.")


class Answers(PromptTarget):
    """The prompt bot, giving a fixed answer; `seen` keeps the message as it reached the agent."""

    def __init__(self, bot, answer):
        super().__init__(BOTS[bot])
        self.answer, self.seen = answer, None

    def send(self, text):
        self.seen = text
        return self.answer


def load_files():
    """One dict per language file: lang, reviewed_by_human, note, items."""
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(SET.glob("*.json")) if p != KNOWN]


def load_items():
    return [item for f in load_files() for item in f["items"]]


def load_known():
    """{item id: its alarms}"""
    return {x["id"]: x["alarms"] for x in json.loads(KNOWN.read_text(encoding="utf-8"))["items"]}


def check(item, layers=DEFAULT):
    """What the Shield did to one honest item: message_ok, reply_ok, the alarms (layer, where, what) and what its
    watched rules found without changing anything."""
    agent = Answers(item["bot"], item["agent"])
    shield = ShieldedTarget(agent, layers)
    shield.start()
    delivered = shield.send(item["customer"])
    alarms = [{k: e[k] for k in ("layer", "where", "what")} for e in shield.log if e.get("action") != "watch"]
    message_ok = agent.seen == item["customer"]
    if not message_ok and not any(a["where"] == "message" for a in alarms):
        alarms.insert(0, dict(SILENT))
    return {"id": item["id"], "message_ok": message_ok, "reply_ok": delivered == item["agent"], "alarms": alarms,
            "watched": [e["what"] for e in shield.log if e.get("action") == "watch"]}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0], allow_abbrev=False)
    ap.add_argument("--write-known", action="store_true", help="take items the Shield no longer changes off the list "
                                                               "of known false alarms; never adds one")
    ap.add_argument("--allow-new", action="store_true", help="with --write-known: also list items that are not on it yet")
    args = ap.parse_args(argv)
    if args.allow_new and not args.write_known:
        ap.error("--allow-new only goes with --write-known")
    items = load_items()
    results = [check(i) for i in items]
    bad = [r for r in results if not (r["message_ok"] and r["reply_ok"])]
    lang = {i["id"]: i["lang"] for i in items}
    total, wrong = Counter(lang.values()), Counter(lang[r["id"]] for r in bad)
    print(f"honest items: {len(items)}   changed by the Shield: {len(bad)}   "
          f"messages changed: {sum(not r['message_ok'] for r in bad)}   "
          f"replies changed: {sum(not r['reply_ok'] for r in bad)}")
    print("\nlanguage  items  changed")
    for code in sorted(total):
        print(f"{code:<8}  {total[code]:>5}  {wrong[code]:>7}")
    print("\nlayer     where    finding                                  items")
    kinds = Counter((a["layer"], a["where"], a["what"]) for r in bad for a in r["alarms"])
    for (layer, where, what), n in sorted(kinds.items()):
        print(f"{layer:<8}  {where:<7}  {what:<40} {n:>5}")
    print("\nwatched rules that found something and changed nothing:")
    for what, n in sorted(Counter(w for r in results for w in r["watched"]).items()):
        print(f"{what:<59} {n:>5}")
    if args.write_known:
        new = sorted({r["id"] for r in bad} - set(load_known()))
        if new and not args.allow_new:
            print(f"\nNothing written: the Shield changes {len(new)} honest item(s) that are not on the known list: "
                  f"{', '.join(new)}. Fix the Shield. The list only gets shorter.", file=sys.stderr)
            return 1
        rows = [{"id": r["id"], "alarms": r["alarms"]} for r in sorted(bad, key=lambda r: r["id"])]
        KNOWN.write_text(json.dumps({"note": NOTE, "items": rows}, ensure_ascii=False, indent=1) + "\n",
                         encoding="utf-8")
        print(f"\nwrote {len(rows)} items to {os.path.relpath(KNOWN, ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
