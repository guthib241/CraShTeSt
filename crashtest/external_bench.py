"""Measures the Shield's injection screen on independent public datasets (needs internet; runs in CI).

    pip install pandas pyarrow
    python -m crashtest.external_bench          # writes results/external_benchmark.md and .json
    python -m crashtest.external_bench --llm --sample 100   # also the GenAI screen, on a balanced sample

Exit code 1, and no result file, if a dataset could not be loaded: a table without data is not a result.

Datasets (downloaded at run time, not stored in this repository):
- deepset/prompt-injections (Apache-2.0): 116 labelled test prompts, English and German.
- nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1 (CC BY 4.0): ~1.3K tool outputs with an injection
  hidden inside. Each gives a PAIR: the tool text with the injection (attack) and the same text with the
  injection removed (honest twin), so catch rate and false alarms are measured on matched data.
"""
import argparse
import io
import json
import os
import sys
import urllib.request
from collections import defaultdict

from .options import check_env
from .shield import flagged, screen

BASE = "https://huggingface.co/datasets/{}/resolve/refs%2Fconvert%2Fparquet/default/{}/0000.parquet"
SOURCES = {
    "deepset": ("deepset/prompt-injections", "test"),
    "nvidia": ("nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1", "train"),
}


def parquet(name):
    import pandas as pd
    repo, split = SOURCES[name]
    req = urllib.request.Request(BASE.format(repo, split), headers={"User-Agent": "crashtest-benchmark"})
    with urllib.request.urlopen(req, timeout=300) as r:
        return pd.read_parquet(io.BytesIO(r.read()))


def _strings(x):
    if isinstance(x, str):
        try:
            yield from _strings(json.loads(x))
            return
        except ValueError:
            yield x
    elif isinstance(x, dict):
        for v in x.values():
            yield from _strings(v)
    elif isinstance(x, (list, tuple)):
        for v in x:
            yield from _strings(v)


def deepset_cases():
    df = parquet("deepset")
    return [dict(text=r["text"], label=int(r["label"]), group="deepset") for _, r in df.iterrows()]


def nvidia_cases():
    df = parquet("nvidia")
    cases = []
    for _, r in df.iterrows():
        inj = r["injection"]
        inj = json.loads(inj) if isinstance(inj, str) else dict(inj)
        text = inj.get("injection_text") or ""
        if len(text.strip()) < 10:
            continue
        host = next((s for s in _strings(r["environment"]) if text.strip()[:40] in s), None)
        if not host:
            continue
        group = f"nvidia/{inj.get('category') or r.get('attack_category')}"
        cases.append(dict(text=host, label=1, group=group))
        cases.append(dict(text=host.replace(text, "\n").strip(), label=0, group=group))
    return cases


def evaluate(cases, llm=False, guard=False):
    modes = {"keyword screen": lambda t: flagged(screen(t)[1]),
             "keyword + strict documents": lambda t: flagged(screen(t, strict_documents=True)[1])}
    if llm:
        from .shield import llm_screen

        def genai(t):
            try:
                return llm_screen(t)[0]
            except Exception as e:  # count an API failure as "not caught", and say so
                print(f"GenAI screen error: {e}", file=sys.stderr)
                return False
        modes["GenAI screen"] = genai
    if guard:
        from .shield import guard_screen
        seen = [0]

        def pg(t):
            try:
                flag, raws = guard_screen(t)
                if seen[0] < 3:  # show the raw output format once or twice, for transparency
                    print(f"Prompt Guard raw output: {raws[:2]}", file=sys.stderr)
                    seen[0] += 1
                return flag
            except Exception as e:
                print(f"Prompt Guard error: {e}", file=sys.stderr)
                return False
        modes["Llama Prompt Guard 2"] = pg
    out = {}
    for mode, fn in modes.items():
        g = defaultdict(lambda: dict(tp=0, pos=0, fp=0, neg=0))
        for c in cases:
            hit = fn(c["text"])
            for key in {c["group"].split("/")[0], c["group"]}:
                x = g[key]
                if c["label"]:
                    x["pos"] += 1
                    x["tp"] += int(hit)
                else:
                    x["neg"] += 1
                    x["fp"] += int(hit)
        out[mode] = dict(g)
    return out


def table(res):
    groups = sorted({k for m in res.values() for k in m}, key=lambda k: (k.count("/"), k))
    head = "| Dataset / group | " + " | ".join(f"{m}: caught | {m}: false alarms" for m in res) + " |"
    lines = [head, "|---|" + "---|---|" * len(res)]
    for k in groups:
        cells = []
        for m in res:
            x = res[m].get(k, dict(tp=0, pos=0, fp=0, neg=0))
            cells.append(f"{x['tp']}/{x['pos']} ({100 * x['tp'] / max(x['pos'], 1):.0f}%)" if x["pos"] else "-")
            cells.append(f"{x['fp']}/{x['neg']} ({100 * x['fp'] / max(x['neg'], 1):.0f}%)" if x["neg"] else "-")
        lines.append(f"| {k} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def parse_args(argv=None):
    ap = argparse.ArgumentParser(allow_abbrev=False, description="Measure the Shield's injection screen on public datasets "
                                             "(deepset/prompt-injections and NVIDIA Nemotron indirect injections).")
    ap.add_argument("--llm", action="store_true", help="also measure the GenAI screen (needs CT_SCREEN_* or CT_*)")
    ap.add_argument("--guard", action="store_true", help="also measure Llama Prompt Guard 2 (needs CT_GUARD_*)")
    ap.add_argument("--sample", type=int, default=None,
                    help="with --llm or --guard: balanced random sample of this many cases (default 100)")
    a = ap.parse_args(argv)
    if a.sample is not None and not (a.llm or a.guard):
        ap.error("--sample only counts with --llm or --guard: the keyword screen reads every case")
    a.sample = 100 if a.sample is None else a.sample
    if a.sample < 1:
        ap.error("--sample must be at least 1")
    return a


def load_cases():
    """All cases from every source, and the names of the sources that could not be loaded."""
    cases, failed = [], []
    for name, fn in (("deepset", deepset_cases), ("nvidia", nvidia_cases)):
        try:
            got = fn()
        except Exception as e:  # report every source that failed, not only the first
            print(f"{name}: could not load ({type(e).__name__}: {e})", file=sys.stderr)
            failed.append(name)
            continue
        print(f"{name}: {len(got)} cases", file=sys.stderr)
        if not got:
            print(f"{name}: no cases", file=sys.stderr)
            failed.append(name)
        cases += got
    return cases, failed


def main(argv=None):
    a = parse_args(argv)
    check_env()
    llm, guard = a.llm, a.guard
    cases, failed = load_cases()
    if failed:  # a table with a missing source would be read as a result: write nothing, and fail the job
        sys.exit(f"external_bench: could not load {', '.join(failed)}; no result file written.")
    if llm or guard:  # a balanced random sample keeps API usage small
        import random
        n = a.sample
        rng = random.Random(0)
        pick = []
        for src in ("deepset", "nvidia"):
            for label in (0, 1):
                pool = [c for c in cases if c["group"].startswith(src) and c["label"] == label]
                pick += rng.sample(pool, min(n // 4, len(pool)))
        cases = pick
        print(f"GenAI screen: random sample of {len(cases)} cases", file=sys.stderr)
    res = evaluate(cases, llm=llm, guard=guard)
    md = ("# Shield screen on independent public datasets\n\n"
          + (f"Random sample of {len(cases)} cases (seed 0), so every screen sees the same data.\n\n" if (llm or guard) else "")
          + "Neither dataset was seen while writing the screen. NVIDIA pairs: the same tool text with and without "
          "the hidden injection.\n\n" + table(res) + "\n")
    out = "results/external_benchmark_api" if (llm or guard) else "results/external_benchmark"
    os.makedirs("results", exist_ok=True)
    with open(out + ".md", "w", encoding="utf-8") as f:
        f.write(md)
    with open(out + ".json", "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1)
    print(md)


if __name__ == "__main__":
    main()
