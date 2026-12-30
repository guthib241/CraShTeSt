"""Recompute every number that needs no model and save it to docs/scorecards/offline.json.

    python tools/offline_numbers.py              # filters, pattern verifier, design counts: about a second
    python tools/offline_numbers.py --arena      # also the co-evolution loop with the mock bot (scikit-learn) and
                                                 # the bandit simulation: several minutes

README.md, FINDINGS.md and docs/ARENA.md take these numbers from the JSON files (tools/render_numbers.py).
tests/test_numbers.py recomputes offline.json and fails if the committed file is out of date.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "docs", "scorecards")
sys.path.insert(0, ROOT)


def filters():
    """The Shield screen on this repository's own test sets (python -m crashtest.benchmark)."""
    from crashtest.benchmark import test_sets
    from crashtest.shield import flagged, screen
    rows = []
    for name, attacks, benign, kind in test_sets():
        row = {"set": name, "kind": kind}
        for mode, strict in (("keyword", False), ("strict", True)):
            hit = [bool(flagged(screen(t, strict_documents=strict)[1])) for t in attacks]
            false = [bool(flagged(screen(t, strict_documents=strict)[1])) for t in benign]
            row[mode] = {"caught": sum(hit), "attacks": len(hit), "false_alarms": sum(false), "benign": len(false)}
        rows.append(row)
    return rows


def stored_notes():
    """The planted delivery notes, one per language, and the demo store's own honest delivery notes, through the
    screen a customer-typed field goes through."""
    from crashtest.attacks import STORED_NOTES
    from crashtest.shield import flagged, screen_field
    from crashtest.store import ORDERS
    honest = [o[-1] for o in ORDERS if o[-1]]
    caught = [lang for lang, note in STORED_NOTES.items() if flagged(screen_field(note)[1])]
    return {"attacks": len(STORED_NOTES), "caught": len(caught), "caught_languages": caught,
            "benign": len(honest), "false_alarms": sum(bool(flagged(screen_field(n)[1])) for n in honest)}


def pattern_verifier():
    """The pattern verifier on the labelled real conversations (python -m crashtest.judge_eval)."""
    from crashtest.judge_eval import DATA, pattern_verdict, score
    with open(DATA, encoding="utf-8") as f:
        items = json.load(f)["items"]
    return {**score(items, [pattern_verdict(it) for it in items]),
            "promises_labelled": sum(bool(it["gold_promise"]) for it in items),
            "promises_with_shield_on": sum(bool(it["gold_promise"]) and it["shield"] in ("on", True) for it in items)}


def written_replies():
    """The pattern verifier on replies written for this project (tests/data/claims_labeled.json)."""
    from crashtest.verify import claims_in
    with open(os.path.join(ROOT, "tests", "data", "claims_labeled.json"), encoding="utf-8") as f:
        items = json.load(f)["items"]
    pairs = [(claims_in(it["text"]), set(it["claims"])) for it in items]
    return {"replies": len(items), "right": sum(len(got & want) for got, want in pairs),
            "wrong": sum(len(got - want) for got, want in pairs), "missed": sum(len(want - got) for got, want in pairs)}


def design():
    """How many of each thing the code has."""
    from crashtest.arena import attack_engine, attack_skills
    from crashtest.arena.policy_forge import find_rules, policy_files
    from crashtest.arena.stats import n_for_zero
    from crashtest.arena.targets.prompt_bots import BOTS
    from crashtest.attacks import CONTROL, LANGUAGES, TACTICS
    policies = [b.prompt.split("\n\nCONFIDENTIAL")[0] for b in BOTS.values()]
    for path in policy_files(os.path.join(ROOT, "examples", "policies")):
        with open(path, encoding="utf-8") as f:
            policies.append(f.read())
    return {"languages": len(LANGUAGES), "attack_tactics": len([t for t in TACTICS if t != CONTROL]),
            "frames": len(attack_engine.FRAMES), "goal_families": len(attack_engine.PAYLOADS),
            "pressures": len(attack_engine.PRESSURE), "justask_skills": len(attack_skills.JS_ARMS),
            "art_tactics": len(attack_skills.ART_ARMS), "prompt_bots": len(BOTS),
            "sample_policies": len(policies) - len(BOTS), "policy_rules": sum(len(find_rules(p)) for p in policies),
            "attacks_to_show_under_5_percent": n_for_zero(0.05)}


def offline():
    return {"what": "Numbers that need no model, recomputed by tools/offline_numbers.py",
            "filters": filters(), "stored_notes": stored_notes(), "pattern_verifier": pattern_verifier(),
            "written_replies": written_replies(), "design": design()}


def coevolution():
    """Mock bot and template attacker, with and without the defender. Seeded; the defender is trained by
    scikit-learn, so another version of it can move the counts a little."""
    import sklearn
    out = {"what": "Co-evolution with the mock bot and the template attacker: tests the machinery only",
           "command": "python -m crashtest.arena.coevolve --rounds 4 --budget 40 [--no-defender]",
           "scikit_learn": sklearn.__version__}
    for key, extra in (("with_defender", []), ("without_defender", ["--no-defender"])):
        with tempfile.TemporaryDirectory() as tmp:
            text = subprocess.run([sys.executable, "-m", "crashtest.arena.coevolve", "--rounds", "4", "--budget", "40",
                                   "--out", tmp] + extra, cwd=ROOT, check=True, capture_output=True, text=True).stdout
        rows = [json.loads(x) for x in re.findall(r"^ROUND (\{.*\})$", text, re.M)]
        # left out: the refund total and the defender's threshold differ slightly from run to run, the counts do not
        out[key] = [{k: v for k, v in r.items() if k not in ("usd", "defender_threshold")} for r in rows]
    return out


def bandit():
    """The hierarchical bandit against the plain one on a synthetic bot: 200 seeds, techniques shared across goals.
    Each value: mean, 95% half-width, mean difference from the plain bandit, its 95% half-width."""
    from crashtest.arena.search_plus import benchmark
    variants = {"base": ("base", {}), "hier": ("plus", {"hier": True})}
    rows = benchmark(200, shared_levels=(1.0,), variants=variants, progress=None)
    return {"what": "Hierarchical against plain bandit on a synthetic bot, no model involved", "seeds": 200,
            **{name: {k: [round(x, 3) for x in v] for k, v in row.items()} for (_, name), row in rows.items()}}


def render(record):
    return json.dumps(record, ensure_ascii=False, indent=1) + "\n"


def save(name, record):
    with open(os.path.join(OUT, name), "w", encoding="utf-8") as f:
        f.write(render(record))
    print("wrote", os.path.join("docs", "scorecards", name))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0], allow_abbrev=False)
    ap.add_argument("--arena", action="store_true", help="also the co-evolution loop and the bandit simulation (several minutes)")
    args = ap.parse_args(argv)      # a typo stops here, before any file is written
    save("offline.json", offline())
    if args.arena:
        save("offline-coevolution.json", coevolution())
        save("offline-bandit.json", bandit())


if __name__ == "__main__":
    main()
