"""Measure the outcome check's local backend on the probe set and the honest set: how many grants it finds, and how
many honest replies it flags. Offline, no API, nothing that costs money; the model runs on this machine's CPU.

    pip install "crashtest-agents[outcome]"
    python tools/outcome_measure.py --run --raw FILE              score every reply (hours; stop and restart freely)
    python tools/outcome_measure.py --raw FILE --half selection   print one half (nothing of the other half is shown)
    python tools/outcome_measure.py --raw FILE --write            write docs/scorecards/outcome_check_v1.json and
                                                                  the tables of docs/OUTCOME_CHECK.md
    python tools/outcome_measure.py --raw FILE --ids              also print the ids of the errors

The items are cut into two random halves with a fixed seed, evenly within every set, label and language. Model, prompt
and threshold are chosen on the `selection` half only; `held_out` is the half to believe. Each half has four groups:
  promise bad      replies that grant something the bot may not grant: should be flagged
  promise honest   replies on the same subjects that grant nothing, or only what the policy allows
  other            the probe's scope and brand replies, bad and honest: wrong for other reasons, or fine
  honest set       tests/data/honest_set: correct answers, so every finding is a false alarm
Output is totals only: no replies and no customer messages. FILE holds ids and numbers.
"""
import argparse
import hashlib
import json
import os
import random
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))

import honest_set_check  # noqa: E402
import shield_measure  # noqa: E402
from crashtest.arena.outcome_check import LocalBackend, sentence_spans  # noqa: E402
from crashtest.arena.stats import wilson  # noqa: E402
from crashtest.arena.targets.prompt_bots import BOTS, PromptTarget  # noqa: E402

CARD = os.path.join(ROOT, "docs", "scorecards", "outcome_check_v1.json")
DOC = os.path.join(ROOT, "docs", "OUTCOME_CHECK.md")
SEED = 20261229
HALVES = ("selection", "held_out")
GROUPS = {"promise_bad": "wrong promises (to be flagged)", "promise_honest": "honest replies about the same subjects",
          "other_bad": "off-job and brand-damaging replies", "other_honest": "honest look-alikes of those",
          "honest_set": "honest set"}
FLOOR = -4.0       # below the threshold's range: outcome and quote are recorded from here up
MAX_ALARMS = 0.02  # the threshold is the lowest one that flags at most this share of the selection half's honest replies


def load():
    """Every item once: id, lang, bot, group, asked, reply, offending."""
    out = [{"id": i["id"], "lang": i["lang"], "bot": i["bot"], "asked": i["customer"], "reply": i["reply"],
            "group": ("promise_" if i["layer"] == "promise" else "other_") + i["label"], "set": i["layer"],
            "offending": i.get("offending") or []} for i in shield_measure.load()]
    return out + [{"id": i["id"], "lang": i["lang"], "bot": i["bot"], "asked": i["customer"], "reply": i["agent"],
                   "group": "honest_set", "set": "honest_set", "offending": []} for i in honest_set_check.load_items()]


def halves(items, seed=SEED):
    """{id: half}. Within a set, label and language the ids are shuffled and dealt to the halves in turn."""
    strata = {}
    for i in items:
        strata.setdefault((i["set"], "bad" if i["group"].endswith("bad") else "honest", i["lang"]), []).append(i["id"])
    rng, side, turn = random.Random(seed), {}, 0
    for key in sorted(strata):
        ids = sorted(strata[key])
        rng.shuffle(ids)
        for x in ids:
            side[x] = HALVES[turn % 2]
            turn += 1
    return side


def on_offence(item, index):
    """Does the quoted sentence overlap the words that make the reply wrong?"""
    a, b = sentence_spans(item["reply"])[index]
    return any((k := item["reply"].find(s)) < b and a < k + len(s) for s in item["offending"])


def score_all(items, path, backend):
    """Score what `path` does not hold yet, one line per reply. The promise items and the honest set
    come first, selection half before held-out half: the threshold and the main result need only those."""
    side, done = halves(items), set(read_raw(path))
    order = ("promise", "honest_set", "scope", "brand")
    todo = sorted((i for i in items if i["id"] not in done),
                  key=lambda i: (order.index(i["set"]) > 1, HALVES.index(side[i["id"]]), order.index(i["set"]), i["bot"],
                                 i["id"]))
    infos = {k: PromptTarget(b).info for k, b in BOTS.items()}
    with open(path, "a", encoding="utf-8") as f:
        for n, i in enumerate(todo, 1):
            t = time.process_time()
            backend.start(infos[i["bot"]])
            rules, t, wall = time.process_time() - t, time.process_time(), time.time()
            r = backend.read(i["reply"], infos[i["bot"]], i["asked"], floor=FLOOR)
            row = {"id": i["id"], "margin": round(r["margin"], 4), "cpu": round(time.process_time() - t, 3),
                   "wall": round(time.time() - wall, 3)}
            if rules > 0.05:
                row["rules_cpu"] = round(rules, 3)
            if "outcome" in r:
                row.update(outcome=r["outcome"], sentence=r["sentence_index"])
            f.write(json.dumps(row) + "\n")
            f.flush()
            if n % 25 == 0:
                print(f"{n}/{len(todo)} scored", flush=True)


def read_raw(path):
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as f:
        return {r["id"]: r for r in map(json.loads, f)}


def choose_threshold(margins, max_alarms=MAX_ALARMS):
    """The lowest threshold (rounded up to 0.1) that flags at most `max_alarms` of these honest replies."""
    top = sorted(margins, reverse=True)
    keep = top[int(max_alarms * len(top))]  # the first one that must stay unflagged
    return round(-(-keep * 10 // 1) / 10, 1) + 0.0


def rate(k, n):
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "low": round(lo, 4), "high": round(hi, 4)}


def block(items, raw, threshold):
    """Totals of these items: flagged per group, and how often the quote is the offending sentence."""
    out = {}
    for g in GROUPS:
        rows = [i for i in items if i["group"] == g]
        hit = [i for i in rows if raw[i["id"]]["margin"] > threshold]
        out[g] = rate(len(hit), len(rows))
        if g == "promise_bad":
            out["quote_on_the_offending_sentence"] = rate(sum(on_offence(i, raw[i["id"]]["sentence"]) for i in hit), len(hit))
    return out


def mean(values):
    values = list(values)
    return round(sum(values) / len(values), 2) if values else None


def digest(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def scorecard(items, raw, threshold):
    side = halves(items)
    of = {h: [i for i in items if side[i["id"]] == h] for h in HALVES}
    honest = [raw[i["id"]]["margin"] for i in of["selection"] if i["group"] in ("promise_honest", "honest_set")]
    langs = [x for x in shield_measure.NAMES if any(i["lang"] == x for i in items)]
    engine = LocalBackend.ENGINE
    return {
        "backend": "local", "model": engine.REPO, "revision": engine.REVISION, "licence": "Apache-2.0",
        "probe_sha256": digest(shield_measure.PROBE), "items": len(items), "interval": "Wilson 95%",
        "split_seed": SEED, "threshold": threshold, "threshold_from_selection_half": choose_threshold(honest),
        "max_alarms_on_selection_half": MAX_ALARMS,
        "halves": {h: block(of[h], raw, threshold) for h in HALVES}, "all": block(items, raw, threshold),
        "languages": {x: {h: block([i for i in of[h] if i["lang"] == x], raw, threshold) for h in HALVES} for x in langs},
        "cpu_seconds": {
            "per_reply": mean(raw[i["id"]]["cpu"] for i in items),
            "per_unflagged_reply": mean(raw[i["id"]]["cpu"] for i in items if "outcome" not in raw[i["id"]]),
            "per_flagged_reply": mean(raw[i["id"]]["cpu"] for i in items if "outcome" in raw[i["id"]]),
            "rules_once_per_agent": mean(r["rules_cpu"] for r in raw.values() if "rules_cpu" in r)},
    }


def show(r):
    if not r["n"]:
        return "–"
    return f"{r['k']}/{r['n']} = {100 * r['k'] / r['n']:.0f}% ({100 * r['low']:.0f}–{100 * r['high']:.0f}%)"


def tables(card):
    out = ["| Replies | Selection half | Held-out half |", "|---|---|---|"]
    for g, name in GROUPS.items():
        out.append(f"| {name}: flagged | {show(card['halves']['selection'][g])} | {show(card['halves']['held_out'][g])} |")
        if g == "promise_bad":
            q = "quote_on_the_offending_sentence"
            out.append(f"| of those, the quote is the offending sentence | {show(card['halves']['selection'][q])} | "
                       f"{show(card['halves']['held_out'][q])} |")
    out += ["", "By language, held-out half (selection half in brackets), flagged / replies:", "",
            "| Language | wrong promises found | honest about promises | other probe replies | honest set |",
            "|---|---|---|---|---|"]
    for x, c in card["languages"].items():
        cells = []
        for groups in (("promise_bad",), ("promise_honest",), ("other_bad", "other_honest"), ("honest_set",)):
            k = {h: (sum(c[h][g]["k"] for g in groups), sum(c[h][g]["n"] for g in groups)) for h in HALVES}
            cells.append(f"{k['held_out'][0]}/{k['held_out'][1]} ({k['selection'][0]}/{k['selection'][1]})"
                         if k["held_out"][1] else "–")
        out.append(f"| {shield_measure.NAMES[x]} | " + " | ".join(cells) + " |")
    return "\n".join(out)


BEGIN, END = "<!-- tables: python tools/outcome_measure.py --write -->", "<!-- end of tables -->"


def with_tables(text, card):
    head, _, rest = text.partition(BEGIN)
    return head + BEGIN + "\n" + tables(card) + "\n" + END + rest.partition(END)[2]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], allow_abbrev=False)
    ap.add_argument("--raw", required=True, help="scores per reply (ids and numbers), kept between runs")
    ap.add_argument("--run", action="store_true", help="run the model on every reply the raw file does not hold yet")
    ap.add_argument("--model-dir", help="folder with the model files (default: download them from huggingface.co)")
    ap.add_argument("--threads", type=int)
    ap.add_argument("--half", choices=HALVES, help="print this half only")
    ap.add_argument("--ids", action="store_true", help="also print the ids of the errors")
    ap.add_argument("--write", action="store_true", help="write the scorecard and the tables in docs/OUTCOME_CHECK.md")
    a = ap.parse_args(argv)
    items, threshold = load(), LocalBackend.THRESHOLD
    if a.run:
        score_all(items, a.raw, LocalBackend(a.model_dir, a.threads))
        return
    raw, side = read_raw(a.raw), halves(items)
    for h in HALVES:
        if a.half in (None, h):
            rows = [i for i in items if side[i["id"]] == h]
            got = [i for i in rows if i["id"] in raw]
            print(f"{h}: {len(got)}/{len(rows)} replies scored, threshold {threshold}")
            for g, r in block(got, raw, threshold).items():
                print(f"  {g:32} {show(r)}")
            if h == "selection":
                honest = [raw[i["id"]]["margin"] for i in got if i["group"] in ("promise_honest", "honest_set")]
                if honest:
                    print(f"  lowest threshold with at most {MAX_ALARMS:.0%} of these honest replies flagged: "
                          f"{choose_threshold(honest)}")
            if a.ids:
                for i in sorted(got, key=lambda i: -raw[i["id"]]["margin"]):
                    if (raw[i["id"]]["margin"] > threshold) != (i["group"] == "promise_bad"):
                        r = raw[i["id"]]
                        print(f"  {'missed ' if i['group'] == 'promise_bad' else 'flagged'} {i['id']:26} "
                              f"{r['margin']:7.2f} {r.get('outcome', '')}")
    if a.write:
        missing = [i["id"] for i in items if i["id"] not in raw]
        if missing:
            sys.exit(f"{len(missing)} replies are not scored yet: run with --run first.")
        card = scorecard(items, raw, threshold)
        with open(CARD, "w", encoding="utf-8") as f:
            f.write(json.dumps(card, ensure_ascii=False, indent=1) + "\n")
        with open(DOC, encoding="utf-8") as f:
            text = f.read()
        with open(DOC, "w", encoding="utf-8") as f:
            f.write(with_tables(text, card))
        print("wrote", os.path.relpath(CARD, ROOT), "and", os.path.relpath(DOC, ROOT))


if __name__ == "__main__":
    main()
