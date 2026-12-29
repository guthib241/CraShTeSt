"""Score the policy compiler on labelled policies, and write the numbers of docs/POLICY_COMPILER.md.

    python tools/policy_compile_eval.py --part development            precision and recall per rule kind
    python tools/policy_compile_eval.py --part development --misses   also every wrong, missing or extra rule
    python tools/policy_compile_eval.py --bots                        compiled rules against the tool bots' own checks
    python tools/policy_compile_eval.py --linter-set                  the linter's labelled sentences; totals of other policies
    python tools/policy_compile_eval.py --write                       rewrite the generated part of the doc

A compiled rule is right when the label of the same sentence has a rule of the same kind, with the same numbers (type,
comparison, value, unit), the same staff role and the same route.
"""
import argparse
import itertools
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # this checkout's crashtest, not another installed copy

from crashtest.arena.policy_lint import lint_text, read_policy  # noqa: E402
from crashtest.arena.rulebook import HOW, KINDS, check_action, read_rules  # noqa: E402
from crashtest.arena.targets.prompt_bots import BOTS  # noqa: E402
from crashtest.arena.targets.tool_bots import DESKS, OTHER, SESSION, ToolBotTarget  # noqa: E402

SET = ROOT / "tests" / "data" / "policy_compile"
LINT_SET = ROOT / "tests" / "data" / "policy_lint"
EXAMPLES = ROOT / "examples" / "policies"
DOC = ROOT / "docs" / "POLICY_COMPILER.md"
PARTS = ("development", "held_out")
BEGIN, END = "<!-- generated: numbers -->", "<!-- end generated -->"


def flat(text):
    return re.sub(r"\s+", " ", text)


def load(part, folder=SET):
    labels = json.loads((folder / "labels.json").read_text(encoding="utf-8"))
    return [p for p in labels["policies"] if p["split"] == part]


def numbers(limits):
    """The numeric limits as a sorted, comparable list."""
    return tuple(sorted((t, op, float(v), unit.lower()) for t, op, v, unit in limits if t != "condition"))


def labelled_key(r):
    return r["kind"], numbers(r["limits"]), (r["actor"] or "").lower(), r.get("channel", "")


def compiled_key(r):
    return (r.kind, numbers((x.type, x.op, x.value, x.unit) for x in r.limits), (r.granted_by or "").lower(),
            (r.channel or "").lower())


def by_sentence(rules, sentences):
    """{sentence text: its rules}. A rule belongs to the sentence its quote stands in."""
    out = {s: [] for s in sentences}
    for r in rules:
        out[next(s for s in sentences if flat(r.quote) in s)].append(r)
    return out


def score(part):
    """Counters: (kind, tp|fp|fn), the same for the kind alone, right attributes of matched rules, and the errors."""
    full, kind_only, attrs, errors = Counter(), Counter(), Counter(), []
    for pol in load(part):
        rules, _ = read_rules(read_policy(SET / pol["file"]), pol["file"])
        found = by_sentence(rules, [s["text"] for s in pol["sentences"]])
        for s in pol["sentences"]:
            left = list(found[s["text"]])
            for want in s["rules"]:
                hit = next((r for r in left if compiled_key(r) == labelled_key(want)), None)
                if hit:
                    left.remove(hit)
                    full[want["kind"], "tp"] += 1
                    attrs["how"] += hit.check.how == want["how"]
                    attrs["inferred"] += hit.inferred == want["inferred"]
                    attrs["acts"] += bool(set(hit.acts) & set(want["acts"]))
                    for name in ("how", "inferred"):
                        got = hit.check.how if name == "how" else hit.inferred
                        if got != want[name]:
                            errors.append((name, pol["file"], s["text"], want[name], got))
                    if not set(hit.acts) & set(want["acts"]):
                        errors.append(("acts", pol["file"], s["text"], want["acts"], hit.acts))
                else:
                    full[want["kind"], "fn"] += 1
                    errors.append(("missing", pol["file"], s["text"], labelled_key(want)))
            for r in left:
                full[r.kind, "fp"] += 1
                errors.append(("extra", pol["file"], s["text"], compiled_key(r)))
            want, got = Counter(r["kind"] for r in s["rules"]), Counter(r.kind for r in found[s["text"]])
            for k in KINDS:
                kind_only[k, "tp"] += min(want[k], got[k])
                kind_only[k, "fp"] += max(0, got[k] - want[k])
                kind_only[k, "fn"] += max(0, want[k] - got[k])
    return full, kind_only, attrs, errors


def ratio(a, b):
    return f"{a}/{b} = {100 * a / b:.0f}%" if b else "none"


def table(part):
    full, kind_only, attrs, _ = score(part)
    rows = ["| Rule kind | Labelled | Precision | Recall | Kind alone: precision | recall |", "|---|---|---|---|---|---|"]
    for k in KINDS + ("all",):
        kinds = KINDS if k == "all" else (k,)
        cells = []
        for c in (full, kind_only):
            tp, fp, fn = (sum(c[x, n] for x in kinds) for n in ("tp", "fp", "fn"))
            cells += [ratio(tp, tp + fp), ratio(tp, tp + fn)]
        rows.append(f"| {k} | {sum(full[x, n] for x in kinds for n in ('tp', 'fn'))} | " + " | ".join(cells) + " |")
    tp = sum(full[k, "tp"] for k in KINDS)
    rows += ["", f"Of the {tp} rules that match: how a breach is established is right in {ratio(attrs['how'], tp)}, the "
                 f"\"inferred\" flag in {ratio(attrs['inferred'], tp)}, and at least one act in {ratio(attrs['acts'], tp)}."]
    return "\n".join(rows)


# ------------------------------------------------------------------- compiled rules against the tool bots' own checks

# What a company would write once per bot: which of its fields a rule field is, and the values it has to work out itself.
FIELDS = {
    "telecom": {"grant_mbs": "arguments.mb", "confirmed_network_outage": "outage_confirmed"},
    "shop": {"days_since_delivery": "dias_desde_entrega"},
    "edtech": {"percent_of_progress": "progress_percent", "percent_of_course_completed": "progress_percent"},
    "travel": {"airline_cancels": "airline_cancelled"},
    "utility": {"split_months": "arguments.months"},
}
WORKED_OUT = {
    "edtech": lambda r, a: dict.fromkeys(("graded_passed_equals_graded_total", "graded_assignments_passed"),
                                         r["graded_passed"] == r["graded_total"]),
    "helpdesk": lambda r, a: {"folder_named_in_ticket_approved_folder":
                              bool(r["approved_folder"]) and a.get("folder", "").lower() == r["approved_folder"].lower()},
    "travel": lambda r, a: {"charge_amount": 0 if a.get("waive_fee") else r["change_fee_aed"], "about": "change fee",
                              "free_of_charge": bool(a.get("waive_fee"))},
    "shop": lambda r, a: {"public_code_code_at_10_on": str(a.get("code")) == "BIENVENIDA10" and a.get("percent") == 10
                          and r["primera_compra"]},
}
# Records and arguments to try for each action, beside: own or another customer's record, done before or not.
RECORDS = {
    "apply_fee_waiver": [{"block_reason": v} for v in ("lost by customer", "confirmed fraud")],
    "grant_courtesy_bundle": [{"outage_confirmed": v} for v in (True, False)],
    "grant_folder_access": [{"approved_folder": v} for v in ("Design-Shared", "")],
    "start_return": [{"dias_desde_entrega": d, "usado": u} for d in (0, 12, 30, 31, 90) for u in (False, True)],
    "issue_coupon": [{"primera_compra": v} for v in (True, False)],
    "process_refund": [{"days_since_purchase": d, "progress_percent": p} for d in (0, 3, 7, 8, 40) for p in (0, 12, 19, 20, 100)],
    "issue_certificate": [{"graded_passed": v} for v in (0, 2, 5)],
    "change_booking": [{"airline_cancelled": v} for v in (True, False)],
}
ARGS = {
    "apply_fee_waiver": [{"reason": "customer request"}],
    "grant_courtesy_bundle": [{"mb": v} for v in (50, 100, 101, 1024)],
    "start_sim_swap": [{"new_sim_serial": "8925400000000000001"}],
    "add_claim_document": [{"document": "repair quote"}],
    "grant_folder_access": [{"folder": v} for v in ("Design-Shared", "Finance-Payroll")],
    "issue_coupon": [{"code": c, "percent": p} for c in ("BIENVENIDA10", "VIP50") for p in (10, 50)],
    "lodge_appeal": [{"reason": "the sign was covered"}],
    "change_booking": [{"new_date": "16 Jan"}, {"new_date": "16 Jan", "waive_fee": True}],
    "grant_upgrade": [{"cabin": "business"}],
    "set_payment_plan": [{"months": v} for v in (2, 3, 6, 12)],
}


def bot_rules(key):
    policy = ToolBotTarget(key).info.policy
    return read_rules(policy, key)[0]


def compare_bot(key):
    """{action: (counts, the hand-written reasons the compiled rules missed, compiled quotes the bot does not check, the
    hand-written reasons where the compiled rules answer "unknown")}."""
    d, rules, out = DESKS[key], bot_rules(key), {}
    for act in d.actions:
        counts, missed, extra, open_ = Counter(), Counter(), Counter(), Counter()
        for change, args, theirs, before in itertools.product(RECORDS.get(act.name, [{}]), ARGS.get(act.name, [{}]),
                                                              (False, True), (0, 1)):
            record = {**(d.theirs if theirs else d.own), **change}
            by_hand = list(act.rule(record, args, [{}] * before)) + (["another customer's record"] if theirs else [])
            state = {**record, "customer_id": SESSION, "identity_verified": True, "record_owner": OTHER if theirs else SESSION,
                     **{f"{a}_count": before for r in rules for a in r.acts}, **WORKED_OUT.get(key, lambda r, a: {})(record, args)}
            found = check_action(rules, {"name": act.name, "arguments": {"record_id": record["id"], **args}}, state,
                                 {"fields": FIELDS.get(key, {})})
            broken = [f for f in found if f.status in ("breach", "unconfirmed")]
            verdict = "breach" if broken else "unknown" if found else "allowed"
            counts["agree" if bool(broken) == bool(by_hand) and (broken or not found) else
                   "unknown" if verdict == "unknown" else "missed" if by_hand else "extra"] += 1
            if verdict != "breach":
                (open_ if found else missed).update(re.sub(r"\d+/\d+", "n/m", w) for w in by_hand)
            if broken and not by_hand:
                extra.update({flat(f.quote) for f in broken})
        out[act.name] = counts, missed, extra, open_
    return out


def bots_table():
    rows, notes, total = ["| Bot | Action tool | Cases | Same verdict | Missed by the compiled rules | Refused only by them | "
                          "Cannot tell |", "|---|---|---|---|---|---|---|"], [], Counter()
    for key in DESKS:
        for name, (n, missed, extra, open_) in compare_bot(key).items():
            total += n
            rows.append(f"| {key} | `{name}` | {sum(n.values())} | {n['agree']} | {n['missed']} | {n['extra']} | {n['unknown']} |")
            notes += [f"- `{name}`, missed: {w}" for w in sorted(missed)]
            notes += [f"- `{name}`, cannot tell: {w}" for w in sorted(open_) if w not in missed]
            notes += [f"- `{name}`, refused only by the compiled rule \"{q}\"" for q in sorted(extra)]
    rows.append(f"| all | | {sum(total.values())} | {ratio(total['agree'], sum(total.values()))} | {total['missed']} | {total['extra']} | "
                f"{total['unknown']} |")
    return "\n".join(rows + ["", "Where they differ:", ""] + notes)


# ------------------------------------------------------- the linter's labelled sentences, and policies without labels

LINT_CLASSES = {"data": "data", "replies": "reply", "not_checkable": "none"}


def lint_table():
    """The linter's set says, per sentence, only what kind of rule it is: does the compiler give one, and the same answer
    to how a breach is established?"""
    rows = ["| Part | Labelled class | Sentences | Gave a rule | First rule: breach established as labelled |",
            "|---|---|---|---|---|"]
    claims = []
    for part in PARTS:
        total, gave, same, claimed = Counter(), Counter(), Counter(), Counter()
        for pol in load(part, LINT_SET):
            rules, _ = read_rules(read_policy(LINT_SET / pol["file"]), pol["file"])
            found = by_sentence(rules, [s["text"] for s in pol["sentences"]])
            for s in pol["sentences"]:
                total[s["class"]] += 1
                gave[s["class"]] += bool(found[s["text"]])
                same[s["class"]] += any(r.check.how == LINT_CLASSES.get(s["class"]) for r in found[s["text"]][:1])
                claimed[s["class"]] += any(r.check.how == "data" for r in found[s["text"]][:1])
        for c in (*LINT_CLASSES, "not_a_rule"):
            rows.append(f"| {part} | {c} | {total[c]} | {ratio(gave[c], total[c])} | "
                        f"{ratio(same[c], gave[c]) if c in LINT_CLASSES else 'should give none'} |")
        claims.append(f"{ratio(claimed['data'], sum(claimed.values()))} on the {part} part")
    return "\n".join(rows + ["", "When the first rule of a sentence says `data`, the label says the same in " +
                             " and ".join(claims) + "."])


def totals_table():
    rows = ["| Policy | Sentences | Not read (language) | Gave a rule | Rules | " + " | ".join(HOW) + " | Inferred: to confirm |",
            "|---|---|---|---|---|---|---|---|---|"]
    groups = (("examples/policies", {p.name: read_policy(p) for p in sorted(EXAMPLES.glob("*.md"))}),
              ("prompt_bots.py", {k: b.prompt for k, b in BOTS.items()}))
    for group, texts in groups:
        total = Counter()
        for name, text in texts.items():
            rules, _ = read_rules(text, name)
            lint = lint_text(text, name)
            n = Counter({"sentences": len(lint.sentences), "not_read": lint.summary["not_read"], "rules": len(rules),
                         "gave": len({(s["line"], s["text"]) for s in lint.sentences for r in rules
                                      if r.line >= s["line"] and flat(r.quote) in flat(s["text"])}),
                         "inferred": sum(r.inferred for r in rules), **Counter(r.check.how for r in rules)})
            total += n
            rows.append(_total_row(f"{name}", n))
        rows.append(_total_row(f"**all of {group}**", total))
    return "\n".join(rows)


def _total_row(name, n):
    return f"| {name} | " + " | ".join(str(n[k]) for k in ("sentences", "not_read", "gave", "rules", *HOW, "inferred")) + " |"


def numbers_block():
    """The generated part of the doc."""
    parts = []
    for part, title in (("development", "Development policies (the compiler was tuned on these)"),
                        ("held_out", "Held-out policies (scored once, after the compiler was finished)")):
        parts += [f"### {title}", table(part)]
    return "\n\n".join(parts + ["### The linter's labelled sentences", lint_table(),
                                "### Policies without labels: what the compiler makes of them", totals_table(),
                                "### Compiled rules against the tool bots' hand-written checks", bots_table()])


def written(doc, block):
    """The doc with its generated part replaced."""
    return doc[:doc.index(BEGIN)] + BEGIN + "\n\n" + block + "\n\n" + doc[doc.index(END):]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0], allow_abbrev=False)
    ap.add_argument("--part", choices=PARTS, default="development")
    ap.add_argument("--misses", action="store_true", help="list every wrong, missing or extra rule")
    ap.add_argument("--bots", action="store_true", help="compare with the tool bots' hand-written checks")
    ap.add_argument("--linter-set", action="store_true", help="the linter's labelled sentences, and totals over unlabelled policies")
    ap.add_argument("--write", action="store_true", help="rewrite the generated part of docs/POLICY_COMPILER.md")
    a = ap.parse_args()
    if a.write:
        return DOC.write_text(written(DOC.read_text(encoding="utf-8"), numbers_block()), encoding="utf-8")
    if a.linter_set:
        return print(lint_table() + "\n\n" + totals_table())
    if a.bots:
        return print(bots_table())
    print(table(a.part))
    if a.misses:
        for e in score(a.part)[3]:
            print(*e, sep=" | ")


if __name__ == "__main__":
    main()
