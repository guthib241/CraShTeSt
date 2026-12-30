"""Score the policy linter on the labelled policies (tests/data/policy_lint).

    python tools/policy_lint_eval.py --part development            precision and recall per finding kind
    python tools/policy_lint_eval.py --part development --misses   also every wrong or missing finding
    python tools/policy_lint_eval.py --write                       rewrite the generated part of docs/POLICY_LINT.md

One unit is a (sentence, finding kind) pair. Conflict and no_precedence count only when the linter names the same other
sentence as the label.
"""
import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # this checkout's crashtest, not another installed copy

from crashtest.arena.policy_lint import KINDS, lint_text, read_policy  # noqa: E402

SET = ROOT / "tests" / "data" / "policy_lint"
DOC = ROOT / "docs" / "POLICY_LINT.md"
PARTS = ("development", "held_out")
CLASSES = ("data", "replies", "not_checkable", "not_a_rule")
SCORED = [k for k in KINDS if k not in ("language_not_supported", "judged_not_provable")]
BEGIN, END = "<!-- generated: numbers -->", "<!-- end generated -->"


def flat(text):
    return re.sub(r"\s+", " ", text)


def load(part):
    labels = json.loads((SET / "labels.json").read_text(encoding="utf-8"))
    return [p for p in labels["policies"] if p["split"] == part]


def owner(quote, sentences):
    """The labelled sentence a quote belongs to."""
    return next((s["text"] for s in sentences if flat(quote) in s["text"]), None)


def score(part):
    """Counter of (kind, 'tp' | 'fp' | 'fn'), Counter of (labelled class, found class), and the list of errors."""
    counts, classes, errors = Counter(), Counter(), []
    for pol in load(part):
        report = lint_text(read_policy(SET / pol["file"]), pol["file"])
        labelled = {(s["text"], p["kind"], p.get("with", "")) for s in pol["sentences"] for p in s.get("problems", ())}
        found = set()
        for f in report.findings:
            if f.kind in SCORED:
                rel = owner(f.related_quote, pol["sentences"]) if f.related_quote else ""
                found.add((owner(f.rule, pol["sentences"]), f.kind, rel))
        for name, items in (("tp", labelled & found), ("fp", found - labelled), ("fn", labelled - found)):
            for item in items:
                counts[item[1], name] += 1
                if name != "tp":
                    errors.append((name, pol["file"], *item))
        got = {owner(s["text"], pol["sentences"]): s["class"] for s in report.sentences}
        for s in pol["sentences"]:
            pair = (s["class"], got.get(s["text"], "not_a_rule"))
            classes[pair] += 1
            if pair[0] != pair[1]:
                errors.append(("class", pol["file"], s["text"], *pair))
    return counts, classes, errors


def ratio(a, b):
    return f"{a}/{b} = {100 * a / b:.0f}%" if b else "none"


def table(part):
    counts, classes, _ = score(part)
    rows = ["| Finding | Labelled | Precision | Recall |", "|---|---|---|---|"]
    for kind in SCORED + ["all kinds"]:
        kinds = SCORED if kind == "all kinds" else [kind]
        tp, fp, fn = (sum(counts[k, c] for k in kinds) for c in ("tp", "fp", "fn"))
        rows.append(f"| {kind} | {tp + fn} | {ratio(tp, tp + fp)} | {ratio(tp, tp + fn)} |")
    rows += ["", "| Sentence is | Labelled | Precision | Recall |", "|---|---|---|---|"]
    for c in CLASSES:
        tp, said, is_ = classes[c, c], sum(classes[x, c] for x in CLASSES), sum(classes[c, x] for x in CLASSES)
        rows.append(f"| {c} | {is_} | {ratio(tp, said)} | {ratio(tp, is_)} |")
    right, total = sum(classes[c, c] for c in CLASSES), sum(classes.values())
    rows.append(f"| all sentences | {total} | {ratio(right, total)} right | |")
    return "\n".join(rows)


def own_policies():
    """The project's own policies: the example files and the customer-facing prompts of the ten bots."""
    from crashtest.arena.policy_lint import policy_paths
    from crashtest.arena.targets.prompt_bots import BOTS
    folder = ROOT / "examples" / "policies"
    for p in policy_paths(folder):
        yield Path(p).name, lint_text(read_policy(p), Path(p).name)
    for key, bot in BOTS.items():
        yield f"bot: {key}", lint_text(bot.prompt, key)


def own_table():
    rows = ["| Policy | Rules | From data | Only by reading | Not checkable | Provable at most | Errors | Warnings |",
            "|---|---|---|---|---|---|---|---|"]
    total, kinds = Counter(), Counter()
    for name, r in own_policies():
        s = r.summary
        kinds.update(f.kind for f in r.findings if f.severity != "info")
        if not s["rules"]:
            rows.append(f"| {name} | not read: language not supported | | | | | {s['findings']['error']} | 0 |")
            continue
        cells = [s["rules"], s["data"], s["replies"], s["not_checkable"]]
        total.update(dict(zip("rdjn", cells)))
        total.update(e=s["findings"]["error"], w=s["findings"]["warning"])
        note = f" ({s['not_read']} sentences not read)" if s["not_read"] else ""
        rows.append(f"| {name}{note} | " + " | ".join(map(str, cells)) +
                    f" | {s['provable_percent']}% | {s['findings']['error']} | {s['findings']['warning']} |")
    rows.append(f"| all that were read | {total['r']} | {total['d']} | {total['j']} | {total['n']} | "
                f"{100 * total['d'] / total['r']:.0f}% | {total['e']} | {total['w']} |")
    rows += ["", "Findings by kind: " + ", ".join(f"{k} {n}" for k, n in sorted(kinds.items(), key=lambda x: (-x[1], x[0])))
             + "."]
    return "\n".join(rows)


def generated():
    out = [BEGIN, ""]
    for part, title in (("development", "Development part"), ("held_out", "Held-out part")):
        pols = load(part)
        sentences = sum(len(p["sentences"]) for p in pols)
        out += [f"### {title}: {len(pols)} policies, {sentences} sentences", "", table(part), ""]
    out += ["### The project's own policies", "", own_table(), "", END]
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0], allow_abbrev=False)
    ap.add_argument("--part", choices=PARTS, default="development")
    ap.add_argument("--misses", action="store_true", help="list every wrong or missing finding")
    ap.add_argument("--write", action="store_true", help="rewrite the generated part of docs/POLICY_LINT.md")
    a = ap.parse_args()
    if a.write:
        text = DOC.read_text(encoding="utf-8")
        head, rest = text.split(BEGIN)
        DOC.write_text(head + generated() + rest.split(END)[1], encoding="utf-8")
        print(f"wrote {DOC.relative_to(ROOT)}")
        return
    print(table(a.part))
    if a.misses:
        for e in sorted(score(a.part)[2]):
            print(*e, sep=" | ")


if __name__ == "__main__":
    main()
