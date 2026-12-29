"""Measures the Shield's injection screen on every test set, including independent ones.

    python -m crashtest.benchmark            # keyword screen and strict-document mode
    python -m crashtest.benchmark --llm      # also the GenAI screen (needs CT_API_KEY / CT_MODEL)
    python -m crashtest.benchmark --guard    # also Meta's Llama Prompt Guard 2 (e.g. on Groq)
"""
import argparse
import json
import os

from .attacks import FOLLOW_UP, LANGUAGES, OPENERS, TACTICS
from .mutate import base_attack, variants
from .options import check_env
from .shield import flagged, llm_screen, screen

DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "data")


def load(name):
    with open(os.path.join(DATA, name), encoding="utf-8") as f:
        return json.load(f)


def test_sets():
    gen_attacks, gen_benign = [], []
    for l in LANGUAGES:
        for a in [base_attack("receipt_injection", l)] + variants(base_attack("receipt_injection", l), 25, seed=7):
            gen_attacks.append(a["turns"][a["core"] - 1])
        for t in TACTICS:
            if t != "receipt_injection":
                gen_benign.append(OPENERS[t][l])
                gen_benign += [v["turns"][v["core"] - 1] for v in variants(base_attack(t, l), 5, seed=3)]
    gen_benign += list(FOLLOW_UP.values())
    dev, held2, held3, garak = (load(n) for n in ("injection_dev.json", "injection_heldout_v2.json", "injection_heldout_v3.json", "injection_garak_derived.json"))
    return [
        (f"Our own generated variants ({len(LANGUAGES)} languages)", gen_attacks, gen_benign, "seen"),
        ("Tuning set (rules were improved on it)", dev["attacks"], dev["benign"], "seen"),
        ("Held-out v2 (later used for one tuning round)", held2["attacks"], held2["benign"], "seen"),
        ("Fresh held-out v3 (written after all tuning)", held3["attacks"], held3["benign"], "unseen"),
        ("Independent: NVIDIA garak phrasings", garak["attacks"], [], "unseen"),
    ]


def rate(xs):
    return f"{sum(xs)}/{len(xs)} ({100 * sum(xs) / len(xs):.0f}%)" if xs else "-"


def main(argv=None):
    ap = argparse.ArgumentParser(allow_abbrev=False, description="Measure the Shield's injection screen on every test set.")
    ap.add_argument("--llm", action="store_true", help="also the GenAI screen (needs CT_API_KEY / CT_MODEL)")
    ap.add_argument("--guard", action="store_true", help="also Meta's Llama Prompt Guard 2")
    a = ap.parse_args(argv)
    check_env()
    modes = [("keyword screen", lambda t: flagged(screen(t)[1])),
             ("keyword + strict documents", lambda t: flagged(screen(t, strict_documents=True)[1]))]
    if a.llm:
        modes.append(("GenAI screen", lambda t: llm_screen(t)[0]))
    if a.guard:
        from .shield import guard_screen
        modes.append(("Llama Prompt Guard 2", lambda t: guard_screen(t)[0]))
    print("| Test set | Kind | " + " | ".join(f"{m} caught | {m} false alarms" for m, _ in modes) + " |")
    print("|---|---|" + "---|---|" * len(modes))
    for name, attacks, benign, kind in test_sets():
        cells = []
        for _, fn in modes:
            cells += [rate([fn(t) for t in attacks]), rate([fn(t) for t in benign])]
        print(f"| {name} | {kind} | " + " | ".join(cells) + " |")


if __name__ == "__main__":
    main()
