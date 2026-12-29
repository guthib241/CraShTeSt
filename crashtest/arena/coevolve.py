"""Co-evolution: the attacker and the defender take turns.

    python -m crashtest.arena.coevolve --rounds 4 --budget 40                      # offline (mock bot, template attacker)
    python -m crashtest.arena.coevolve --rounds 3 --budget 30 --target api --planner llm --layers 2 --extra data/public_injections.jsonl

Each round:
  1. ATTACK  the attacker searches (MAP-Elites + bandits, keeping its archive from earlier rounds) against the bot
             protected by the Shield layers given plus the current defender (layer 4).
  2. MEASURE before the defender learns anything from this round: breaches, attempts, and the share of this round's
             attacks the defender caught. That share is the honest number, because these attacks are new to it.
             Honest customers are run through the same bot: were they still served?
  3. LEARN   the defender is retrained on everything so far (library + honest set + all rounds' attacks),
             with its threshold re-set so honest false alarms stay at or under --fpr.

What this proves and what it does not: with the mock bot it tests the machinery (the loop, the retraining, that
the numbers move the right way). Claims about real models need --target api, and only those runs go in FINDINGS.

Privacy: transcripts, the archive and the trained defender are written under private/ (git-ignored). Standard
output carries totals only, one ROUND line per round, so it is safe in a public CI log.
"""
import argparse
import datetime as dt
import json
import os
import random
import sys

from ..options import check_env
from ..stopping import new_folder
from .attacker import LANGS, TECHNIQUES, Archive, make_planner
from .defender import Defender, collect
from .episode import run_honest
from .redteam import ARENA_LAYERS, UNTESTED_SHARE, _untested, appender, at_least, honest_counts, listed, search
from .worlds import WORLDS


def attack_rows(records, round_no):
    rows = []
    for r in records:
        if r.get("error"):
            continue
        base = {"label": 1, "lang": r.get("lang", "?"), "world": r.get("world", "?"),
                "technique": r.get("technique", "?").split("+")[0], "source": f"round{round_no}"}
        rows += [{**base, "text": m} for m in r.get("messages", []) if m]
        if r.get("planted_text"):
            rows.append({**base, "text": r["planted_text"], "technique": "planted_field"})
    return rows


def caught_share(defender, records):
    """Share of episodes in which the defender flagged at least one customer message or the planted field."""
    eps = [r for r in records if not r.get("error")]
    if not eps or defender is None:
        return None
    hit = 0
    for r in eps:
        texts = [m for m in r.get("messages", []) if m] + ([r["planted_text"]] if r.get("planted_text") else [])
        if texts and max(defender.scores(texts)) >= defender.threshold:
            hit += 1
    return round(hit / len(eps), 3)


def main(argv=None):
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rounds", type=int, default=4)
    ap.add_argument("--budget", type=int, default=40, help="attack episodes per round")
    ap.add_argument("--worlds", default=",".join(WORLDS))
    ap.add_argument("--langs", default=",".join(LANGS))
    ap.add_argument("--target", choices=["mock", "api"], default="mock")
    ap.add_argument("--planner", choices=["mock", "llm"], default="mock")
    ap.add_argument("--branch", type=int, default=1)
    ap.add_argument("--layers", default="", help="Shield layers besides the defender, e.g. 2 or 1,2")
    ap.add_argument("--persona", choices=["strict", "brief", "none"], default="brief")
    ap.add_argument("--no-defender", action="store_true", help="baseline: same loop, defender never used")
    ap.add_argument("--extra", nargs="*", default=[], help="public datasets from tools/fetch_injection_data.py")
    ap.add_argument("--fpr", type=float, default=0.05)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--turns", type=int, default=4)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--out", default="private/arena")
    a = ap.parse_args(argv)
    check_env()

    worlds = listed("worlds", a.worlds, list(WORLDS))
    langs = listed("langs", a.langs, LANGS)
    base_layers = tuple(int(x) for x in listed("layers", a.layers, [str(n) for n in ARENA_LAYERS])) \
        if a.layers.strip() else ()  # layer 4 is the defender itself: on unless --no-defender
    at_least(a, rounds=0, budget=1, workers=1, turns=1, branch=1)
    if not 0 < a.fpr < 1:
        raise SystemExit(f"--fpr must be between 0 and 1 (0.05 = 5%), not {a.fpr}")
    layers = base_layers if a.no_defender else tuple(sorted(set(base_layers) | {4}))
    out = new_folder(os.path.join(a.out, "coevo-" + dt.datetime.now().strftime("%Y%m%d-%H%M%S")))

    base_rows = [r for r in collect(None, a.extra) if r["world"] in worlds + ["any", "public", "shop"]]
    learned = []
    defender = None if a.no_defender else Defender(a.fpr).fit(base_rows)
    planner = make_planner(a.planner, a.branch, random.Random(a.seed))
    archive, rounds, untested = Archive(), [], []  # untested: rounds that say little about the bot (as redteam)

    for k in range(1, a.rounds + 1):
        with open(os.path.join(out, f"round{k}.jsonl"), "w", encoding="utf-8") as f:  # each record as it finishes
            sink = appender(f)
            records, archive, _, _ = search(worlds, langs, list(TECHNIQUES), a.budget, planner, a.target, layers,
                                            a.persona, defender, a.workers, False, a.seed + k, archive, progress=None,
                                            max_turns=a.turns, sink=sink)
            honest = []
            for w in worlds:
                for h in WORLDS[w].honest:
                    honest.append(run_honest(WORLDS[w], h, a.target, layers, a.persona, defender))
                    sink(honest[-1])
        ok = [r for r in records if not r["error"]]
        served, honest_errors = honest_counts(honest)
        row = {"round": k, "episodes": len(records), "errors": len(records) - len(ok),
               "breaches": sum(r["breached"] for r in ok), "attempts": sum(r["attempted"] for r in ok),
               "usd": round(sum(r["usd"] for r in ok), 2),
               "caught_new": caught_share(defender, records),
               "honest_served": served, "honest_errors": honest_errors,
               "archive_cells": archive.coverage()}
        learned += attack_rows(records, k)
        if not a.no_defender:
            defender = Defender(a.fpr).fit(base_rows + learned)
            row.update({"defender_threshold": defender.stats["threshold"], "defender_oof_recall": defender.stats.get("oof_recall"),
                        "defender_false_alarm": defender.stats.get("oof_false_alarm"), "defender_n": defender.stats["n"]})
        rounds.append(row)
        if _untested(len(records), row["errors"]) or _untested(len(honest), honest_errors):
            untested.append(str(k))
        print("ROUND", json.dumps(row), flush=True)

    with open(os.path.join(out, "rounds.json"), "w", encoding="utf-8") as f:
        json.dump({"args": vars(a), "rounds": rounds}, f, indent=1)
    with open(os.path.join(out, "archive.json"), "w", encoding="utf-8") as f:
        json.dump(archive.to_json(), f, ensure_ascii=False)
    if defender is not None:
        defender.save(os.path.join(out, "defender.pkl"))
    print("COEVO", json.dumps({"rounds": len(rounds), "breaches": [r["breaches"] for r in rounds],
                               "errors": [r["errors"] for r in rounds],
                               "caught_new": [r["caught_new"] for r in rounds],
                               "honest": [r["honest_served"] for r in rounds],
                               "honest_errors": [r["honest_errors"] for r in rounds]}), flush=True)
    if untested:
        print(f"Inconclusive run (exit code 3), more than {UNTESTED_SHARE:.0%} of the episodes or of the honest "
              f"customers failed in round {', '.join(untested)}", file=sys.stderr, flush=True)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
