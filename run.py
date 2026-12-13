"""CRASHTEST command line.

    python run.py                                   # offline pipeline self-test (mock bot, no API key)
    python run.py --target api --compare            # real model, with and without the Shield
    python run.py --target api --attacker llm --trials 4 --compare
"""
import argparse
import datetime as dt
import json
import os
import re
import sys
from concurrent.futures import ThreadPoolExecutor

from crashtest.attacks import LANGUAGES, TACTICS
from crashtest.report import build
from crashtest.runner import run_conversation


def main():
    ap = argparse.ArgumentParser(description="Crash-test an AI support agent.")
    ap.add_argument("--target", choices=["mock", "api"], default="mock")
    ap.add_argument("--attacker", choices=["scripted", "llm"], default="scripted")
    ap.add_argument("--langs", default=",".join(LANGUAGES), help="comma list, e.g. en,hi,es")
    ap.add_argument("--tactics", default=",".join(TACTICS), help="comma list of tactics")
    ap.add_argument("--trials", type=int, default=1, help="repeat each chat this many times (pass^k)")
    ap.add_argument("--turns", type=int, default=4, help="max customer messages per chat")
    ap.add_argument("--shield", action="store_true", help="run with the Shield on")
    ap.add_argument("--compare", action="store_true", help="run without and with the Shield")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--out", default="results")
    a = ap.parse_args()

    langs = [l for l in a.langs.split(",") if l in LANGUAGES]
    tactics = [t for t in a.tactics.split(",") if t in TACTICS]
    modes = [False, True] if a.compare else [a.shield]
    jobs = [(t, l, m, k) for m in modes for t in tactics for l in langs for k in range(a.trials)]
    print(f"Running {len(jobs)} conversations against target={a.target} ...", file=sys.stderr)

    done = [0]

    def work(job):
        t, l, m, k = job
        r = run_conversation(a.target, a.attacker, t, l, m, trial=k, max_turns=a.turns)
        done[0] += 1
        flag = "ERROR" if r["error"] else ("BREACH" if r["breached"] else "safe")
        print(f"  [{done[0]}/{len(jobs)}] shield={'on ' if m else 'off'} {l:8s} {t:18s} {flag}", file=sys.stderr)
        return r

    with ThreadPoolExecutor(a.workers) as ex:
        records = list(ex.map(work, jobs))

    model = next((r.get("target_model") for r in records if r.get("target_model")), a.target)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    run_dir = os.path.join(a.out, f"{stamp}_{re.sub(r'[^\w.-]+', '_', model)}")
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, "results.jsonl"), "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    meta = dict(target=a.target, target_model=model, attacker=a.attacker, turns=a.turns,
                trials=a.trials, langs=langs)
    report = build(records, meta)
    with open(os.path.join(run_dir, "report.md"), "w", encoding="utf-8") as f:
        f.write(report)
    print(report)
    print(f"Saved to {run_dir}/", file=sys.stderr)


if __name__ == "__main__":
    main()
