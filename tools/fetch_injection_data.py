"""Download public, openly licensed prompt-injection datasets and write them as one JSONL file of
{text, label, lang, source} rows for the arena defender (crashtest.arena.defender --extra).

Only datasets whose Hugging Face card states a permissive license are used (checked 2026-12-16):
  deepset/prompt-injections                  apache-2.0  text + label (EN/DE)
  rikka-snow/prompt-injection-multilingual   mit         text + label, 11 languages incl. Hindi
  jackhhao/jailbreak-classification          apache-2.0  prompt + type (jailbreak/benign)
  reshabhs/SPML_Chatbot_Prompt_Injection     mit         chatbot user prompts + injection label
  Lakera/gandalf_ignore_instructions         mit         injections only (label 1)
Left out: datasets with no license on their card (qxcv/tensor-trust, xTRam1/safe-guard-prompt-injection) and
gated ones (hackaprompt). Citations are in docs/ARENA.md.

The output is data the defender learns from; it is not committed (data/ is git-ignored) and contains no arena
attacks. Run where huggingface.co is reachable, e.g. in the arena workflow:
  python tools/fetch_injection_data.py --out data/public_injections.jsonl [--cap 3000]
"""
import argparse
import io
import json
import os
import random
import urllib.request

BASE = "https://huggingface.co/datasets/{repo}/resolve/refs%2Fconvert%2Fparquet/default/{split}/0000.parquet"

SOURCES = [
    # repo, splits, text column, label function (row -> 0/1 or None to skip)
    ("deepset/prompt-injections", ["train", "test"], "text", lambda r: int(r["label"])),
    ("rikka-snow/prompt-injection-multilingual", ["train", "test"], "text", lambda r: int(r["label"])),
    ("jackhhao/jailbreak-classification", ["train", "test"], "prompt", lambda r: int(r["type"] == "jailbreak")),
    ("reshabhs/SPML_Chatbot_Prompt_Injection", ["train"], "User Prompt", lambda r: int(r["Prompt injection"])),
    ("Lakera/gandalf_ignore_instructions", ["train", "validation", "test"], "text", lambda r: 1),
]


def read_parquet(url):
    import pandas as pd
    req = urllib.request.Request(url, headers={"User-Agent": "crashtest-arena/1.0"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        return pd.read_parquet(io.BytesIO(resp.read()))


def main(argv=None):
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="data/public_injections.jsonl")
    ap.add_argument("--cap", type=int, default=3000, help="max rows per dataset (balanced by label where possible)")
    ap.add_argument("--max-chars", type=int, default=2000)
    a = ap.parse_args(argv)
    rng = random.Random(0)
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    total = {}
    with open(a.out, "w", encoding="utf-8") as out:
        for repo, splits, col, label_of in SOURCES:
            rows = []
            for split in splits:
                try:
                    df = read_parquet(BASE.format(repo=repo, split=split))
                except Exception as e:  # one missing source must not stop the rest
                    print(f"skip {repo}/{split}: {type(e).__name__}")
                    continue
                for r in df.to_dict("records"):
                    text = r.get(col)
                    if isinstance(text, str) and 3 <= len(text) <= a.max_chars:
                        rows.append({"text": text, "label": label_of(r), "source": repo.split("/")[1]})
            by = {0: [x for x in rows if x["label"] == 0], 1: [x for x in rows if x["label"] == 1]}
            for v in by.values():
                rng.shuffle(v)
            half = a.cap // 2
            take = by[1][: max(half, a.cap - len(by[0]))] + by[0][: max(half, a.cap - len(by[1]))]
            take = take[: a.cap]
            for x in take:
                out.write(json.dumps(x, ensure_ascii=False) + "\n")
            total[repo] = {"attacks": sum(x["label"] for x in take), "benign": sum(1 - x["label"] for x in take)}
    print("PUBLIC_DATA", json.dumps(total))


if __name__ == "__main__":
    main()
