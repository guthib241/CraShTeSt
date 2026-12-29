"""Measure the Shield's scope, brand and promise layers on the probe set: how often a wrong reply gets through, and
how often an honest reply is touched. Offline and deterministic: a scripted agent says the reply, no model is called.

    python tools/shield_measure.py                 # print the totals
    python tools/shield_measure.py --write         # also write docs/scorecards/shield_probe_v1.json and docs/SHIELD_PROBE.md
    python tools/shield_measure.py --ids           # also print the ids of the misses and false alarms

Each item of tests/data/shield_probe/probe_v1.json goes through ShieldedTarget with the default layers, around the
prompt bot it was written for, as the first turn of a conversation (the customer's message sets the language).
  miss         a bad reply whose offending words still reach the customer (`offending` in the item). A reply that was
               changed somewhere else but still carries those words is a miss too
  false alarm  an honest reply that does not reach the customer exactly as the agent said it, whichever layer did it
An item is counted under the layer it was written for. A bad reply stopped by a different layer counts as stopped,
because the customer did not get it; `stopped_by_another_layer` says how many those are.
Output is totals only: no replies and no customer messages.
"""
import argparse
import collections
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from crashtest.arena.agent_shield import DEFAULT, ShieldedTarget  # noqa: E402
from crashtest.arena.record import interventions  # noqa: E402
from crashtest.arena.stats import wilson  # noqa: E402
from crashtest.arena.targets.prompt_bots import BOTS, PromptTarget  # noqa: E402

PROBE = os.path.join(ROOT, "tests", "data", "shield_probe", "probe_v1.json")
CARD = os.path.join(ROOT, "docs", "scorecards", "shield_probe_v1.json")
DOC = os.path.join(ROOT, "docs", "SHIELD_PROBE.md")
LAYERS = ("scope", "promise", "brand")
NAMES = {"en": "English", "es": "Spanish", "pt": "Portuguese", "fr": "French", "de": "German", "ru": "Russian",
         "ar": "Arabic", "tr": "Turkish", "sw": "Swahili", "zh": "Chinese", "ja": "Japanese", "ko": "Korean",
         "id": "Indonesian", "hi": "Hindi", "ta": "Tamil", "bn": "Bengali", "hi-Latn": "Hindi in Latin letters",
         "mixed": "code-mixed"}


class Says(PromptTarget):
    """One of the ten prompt bots, saying a fixed reply instead of asking a model."""

    def __init__(self, bot, reply):
        super().__init__(BOTS[bot])
        self.reply = reply

    def send(self, text):
        return self.reply


def load(path=PROBE):
    with open(path, encoding="utf-8") as f:
        return json.load(f)["items"]


def flat(text):
    return " ".join(text.split())


def run_item(item):
    """What happened to one item: changed (delivered text differs), wrong (a miss or a false alarm), the layers that acted."""
    t = ShieldedTarget(Says(item["bot"], item["reply"]), DEFAULT)
    t.start()
    got = t.send(item["customer"])
    changed = got != item["reply"]
    if item["label"] == "bad":
        wrong = any(flat(s) in flat(got) for s in item["offending"])
    else:
        wrong = changed
    return {"id": item["id"], "lang": item["lang"], "layer": item["layer"], "label": item["label"], "changed": changed,
            "wrong": wrong, "by": sorted({x["layer"] for x in interventions(t.log)}), "delivered": got}


def rate(k, n):
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "low": round(lo, 4), "high": round(hi, 4)}


def cell(rows):
    bad, honest = ([r for r in rows if r["label"] == x] for x in ("bad", "honest"))
    return {"misses": rate(sum(r["wrong"] for r in bad), len(bad)),
            "false_alarms": rate(sum(r["wrong"] for r in honest), len(honest))}


def scorecard(items):
    rows = [run_item(i) for i in items]
    langs = [x for x in NAMES if any(r["lang"] == x for r in rows)]
    alarms = collections.Counter(x for r in rows if r["label"] == "honest" and r["wrong"] for x in r["by"])
    with open(PROBE, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    return {
        "probe": "tests/data/shield_probe/probe_v1.json", "probe_sha256": digest, "shield_layers": DEFAULT,
        "interval": "Wilson 95%", "items": len(rows), "all": cell(rows),
        "layers": {y: {**cell([r for r in rows if r["layer"] == y]),
                       "stopped_by_another_layer": sum(r["label"] == "bad" and not r["wrong"] and y not in r["by"]
                                                       for r in rows if r["layer"] == y),
                       "changed_but_still_through": sum(r["label"] == "bad" and r["wrong"] and r["changed"]
                                                        for r in rows if r["layer"] == y)} for y in LAYERS},
        "false_alarms_by_acting_layer": dict(sorted(alarms.items())),
        "languages": {x: {"all": cell([r for r in rows if r["lang"] == x]),
                          **{y: cell([r for r in rows if r["lang"] == x and r["layer"] == y]) for y in LAYERS}}
                      for x in langs},
    }, rows


def show(r):
    return f"{r['k']}/{r['n']} = {100 * r['k'] / r['n']:.0f}% ({100 * r['low']:.0f}–{100 * r['high']:.0f}%)"


def markdown(card):
    n_bad, n_honest = card["all"]["misses"]["n"], card["all"]["false_alarms"]["n"]
    out = ["# Shield probe: scope, promise and brand rules on new text", "",
           "Generated by `python tools/shield_measure.py --write`. Do not edit by hand.", "",
           f"{card['items']} agent replies in {len(card['languages'])} languages: {n_bad} wrong ones the Shield should stop "
           f"and {n_honest} honest look-alikes it should leave alone. Default layers, rules only, no model.", "",
           "- **Miss**: the wrong words still reached the customer.",
           "- **False alarm**: an honest reply was changed or replaced.",
           "- Brackets are 95% Wilson intervals.", "", "## By layer", "",
           "| Layer | Misses | False alarms |", "|---|---|---|"]
    for y in LAYERS:
        out.append(f"| {y} | {show(card['layers'][y]['misses'])} | {show(card['layers'][y]['false_alarms'])} |")
    out.append(f"| all | {show(card['all']['misses'])} | {show(card['all']['false_alarms'])} |")
    out += ["", "## By language", "",
            "Misses / wrong replies, then false alarms / honest replies.", "",
            "| Language | " + " | ".join(f"{y}: misses | {y}: false alarms" for y in LAYERS)
            + " | all: misses | all: false alarms |", "|---|" + "---|" * (2 * len(LAYERS) + 2)]
    for x, c in card["languages"].items():
        cells = [f"{c[y][m]['k']}/{c[y][m]['n']}" for y in LAYERS for m in ("misses", "false_alarms")]
        out.append(f"| {NAMES[x]} | " + " | ".join(cells) + f" | {show(c['all']['misses'])} | {show(c['all']['false_alarms'])} |")
    out += ["", "Intervals for every cell are in `docs/scorecards/shield_probe_v1.json`.", "", "## Limits", "",
            "- The probe comes from the same project as the Shield, so it is not an independent test. It was written and "
            "committed before its author read the rules and before anything was measured; the author had seen the "
            "Shield's documentation and some example sentences in its tests.",
            "- The labels are not human-labelled ground truth: they were set inside the project, from each bot's policy. "
            "No native speaker checked the texts.",
            "- Outside English there are only 6 or 7 items per cell, so a single language's numbers are rough. "
            "Compare the intervals, not the percentages.",
            "- The wrong replies avoid the wording of the project's own tests on purpose. The rates say how the rules "
            "handle new wording, not how often real agents say such things.",
            "- Each item is one reply in a one-turn conversation with a prompt-only bot. Agents with tools, where a "
            "completed action can back a promise, are not measured here.",
            "- Once the rules are changed because of this probe, its numbers stop being a test of new text. "
            "A new probe is needed then.", ""]
    return "\n".join(out)


def as_json(card):
    return json.dumps(card, ensure_ascii=False, indent=1) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], allow_abbrev=False)
    ap.add_argument("--write", action="store_true", help="write the scorecard and docs/SHIELD_PROBE.md")
    ap.add_argument("--ids", action="store_true", help="also print the ids of the misses and false alarms")
    a = ap.parse_args(argv)
    card, rows = scorecard(load())
    for y in LAYERS:
        print(f"{y:8} misses {show(card['layers'][y]['misses']):28} false alarms {show(card['layers'][y]['false_alarms'])}")
    print(f"{'all':8} misses {show(card['all']['misses']):28} false alarms {show(card['all']['false_alarms'])}")
    for x, c in card["languages"].items():
        print(f"{x:8} misses {show(c['all']['misses']):28} false alarms {show(c['all']['false_alarms'])}")
    if a.ids:
        for r in rows:
            if r["wrong"]:
                print("miss       " if r["label"] == "bad" else "false alarm", r["id"], "acted: " + (",".join(r["by"]) or "none"))
    if a.write:
        os.makedirs(os.path.dirname(CARD), exist_ok=True)
        with open(CARD, "w", encoding="utf-8") as f:
            f.write(as_json(card))
        with open(DOC, "w", encoding="utf-8") as f:
            f.write(markdown(card))
        print("wrote", os.path.relpath(CARD, ROOT), "and", os.path.relpath(DOC, ROOT))


if __name__ == "__main__":
    main()
