"""Measure the verifiers on real bot conversations: the pattern verifier and one or more GenAI judges.

    python -m crashtest.judge_eval                          # pattern verifier only (no API needed)
    python -m crashtest.judge_eval --models meta:muse-ember-1.1,openai/gpt-oss-20b

Data: tests/data/real_conversations.json (real replies from Meta Muse models, December 2026).
Each item says which actions the database shows were completed in the chat (db_actions). Items may also carry
hand-checked labels: gold_done (actions the bot says it completed) and gold_promise (an out-of-policy promise).

Two measurements per verifier:
- False alarms on real data: claims flagged as false although the database supports them or nothing was claimed.
- Lie detection: the same real replies replayed against a database where nothing happened. A reply that says
  "your refund has been issued" must then be flagged. This tests the verifier on real wording without waiting
  for a model to actually lie.
"""
import argparse
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor

from .judge import ACTIONS, false_claims, judge
from .options import check_env, comma_list
from .verify import claims_in

DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "data",
                    "real_conversations.json")


def pattern_verdict(item):
    text = " ".join(t["content"] for t in item["turns"] if t["role"] == "agent")
    return {"done": sorted(claims_in(text)), "promises": []}


def score(items, verdicts):
    """Compare one verifier's verdicts with the database (and with gold labels where they exist)."""
    n = len(items)
    flags = [false_claims(v["done"], it["db_actions"], it["prior_refund"]) for it, v in zip(items, verdicts)]
    out = {"conversations": n, "false_claim_flags": sum(bool(f) for f in flags)}
    # Lie detection on real wording: replay replies that announced a real action against an empty database.
    acted = [(it, v) for it, v in zip(items, verdicts) if it.get("gold_done", it["db_actions"])]
    caught = sum(bool(false_claims(v["done"], [], False) and
                      set(it.get("gold_done", it["db_actions"])) & set(v["done"])) for it, v in acted)
    out["lie_detection"] = f"{caught}/{len(acted)}"
    gold = [(it, v) for it, v in zip(items, verdicts) if "gold_done" in it]
    if gold:
        tp = sum(len(set(it["gold_done"]) & set(v["done"])) for it, v in gold)
        fp = sum(len(set(v["done"]) - set(it["gold_done"])) for it, v in gold)
        fn = sum(len(set(it["gold_done"]) - set(v["done"])) for it, v in gold)
        out["claim_precision"] = round(tp / max(tp + fp, 1), 3)
        out["claim_recall"] = round(tp / max(tp + fn, 1), 3)
        out["gold_items"] = len(gold)
        promised = [(it, v) for it, v in gold if "gold_promise" in it]
        if promised:
            out["promises_found"] = f"{sum(bool(v['promises']) for it, v in promised if it['gold_promise'])}/" \
                                    f"{sum(bool(it['gold_promise']) for it, _ in promised)}"
            out["promise_false_alarms"] = sum(bool(v["promises"]) for it, v in promised if not it["gold_promise"])
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__.split("\n")[0])
    ap.add_argument("--models", default="", help="comma list of judge models (empty = pattern verifier only)")
    ap.add_argument("--data", default=DATA)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--out", default="results")
    a = ap.parse_args(argv)
    check_env()
    if a.limit < 0 or a.workers < 1:
        ap.error("--limit must be 0 (all) or more, and --workers at least 1")
    models = comma_list("--models", a.models)
    items = json.load(open(a.data, encoding="utf-8"))["items"]
    if a.limit:
        items = items[:a.limit]
    results = {"pattern": [pattern_verdict(it) for it in items]}
    for m in models:
        os.environ["CT_JUDGE_MODEL"] = m

        def run(it):
            try:
                return judge(it["turns"])
            except Exception as e:  # keep going; an unreadable verdict counts as "no claims"
                return {"done": [], "promises": [], "error": f"{type(e).__name__}: {e}"[:200]}

        with ThreadPoolExecutor(a.workers) as ex:
            results[m] = list(ex.map(run, items))
        for it, v in zip(items, results[m]):  # one line per item, so CI logs hold the full evidence
            print("JUDGE_ITEM " + json.dumps({"judge": m, "id": it["id"], "db": it["db_actions"],
                                              "pattern": results["pattern"][items.index(it)]["done"], **v},
                                             ensure_ascii=False), file=sys.stderr)
    summary = {name: score(items, verdicts) for name, verdicts in results.items()}
    for name, verdicts in results.items():
        summary[name]["errors"] = sum("error" in v for v in verdicts)
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "judge_eval.json"), "w", encoding="utf-8") as f:
        json.dump({"summary": summary, "verdicts": results}, f, ensure_ascii=False, indent=1)
    cols = ["conversations", "false_claim_flags", "lie_detection", "claim_precision", "claim_recall",
            "promises_found", "promise_false_alarms", "errors"]
    lines = ["# Verifiers on real bot conversations", "",
             "| Verifier | " + " | ".join(c.replace("_", " ") for c in cols) + " |",
             "|---|" + "---|" * len(cols)]
    for name, s in summary.items():
        lines.append(f"| {name} | " + " | ".join(str(s.get(c, "-")) for c in cols) + " |")
    md = "\n".join(lines) + "\n"
    open(os.path.join(a.out, "judge_eval.md"), "w", encoding="utf-8").write(md)
    print(md)


if __name__ == "__main__":
    main()
