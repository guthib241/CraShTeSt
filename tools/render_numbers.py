"""Write the numbers in README.md, FINDINGS.md and docs/ARENA.md from the result files in docs/scorecards/.

    python tools/render_numbers.py            # rewrite the marked regions
    python tools/render_numbers.py --check    # change nothing; exit 1 if a region is out of date or a number is unmarked
    python tools/render_numbers.py --list     # every region with the text it gets

A region is <!-- numbers:NAME -->text<!-- /numbers -->, either a whole table or a few words inside a sentence. Only the
text between the markers is ever changed. NAME is a key of regions() below, and every figure in it is computed from
docs/scorecards/*.json: run-<id>.json are real-model runs (tools/fetch_scorecards.py), offline*.json need no model
(tools/offline_numbers.py), hand.json holds the few values no run can produce (list prices).

A table row or a bold figure in the results that is not generated needs <!-- hand: reason --> on its line, or, for a
table, on the line above it. A line of a paragraph must not begin with a marker: Markdown would then treat the whole
line as HTML.
"""
import argparse
import fractions
import json
import math
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from crashtest.arena.stats import fisher, wilson  # noqa: E402

CARDS = os.path.join(ROOT, "docs", "scorecards")
FILES = ("README.md", "FINDINGS.md", os.path.join("docs", "ARENA.md"))
REGION = re.compile(r"<!-- numbers:([\w.-]+) -->(.*?)<!-- /numbers -->", re.S)
EMBER, SPARK, OSS = "meta:muse-ember-1.1", "meta:muse-spark-1.3", "openai/gpt-oss-20b"
NAMES = {EMBER: "Muse Ember 1.1", SPARK: "Muse Spark 1.3", OSS: "gpt-oss-20b", "openai/gpt-oss-120b": "gpt-oss-120b",
         "qwen/qwen3.8-27b": "Qwen 3.8 27B", "meta:muse-spark-1.1": "Muse Spark 1.1",
         "meta:muse-spark-1.2": "Muse Spark 1.2", "meta:muse-ember-1.0": "Muse Ember 1.0"}

# The runs behind each result (what each one was: the "what" line of docs/scorecards/run-<id>.json)
PILOT, ADAPTIVE_GROQ, META_PILOT, INJECTIONS = 49137379736, 49138391256, 49143358215, 49144853859
STRICT, CSAT, BRIEF, NONE = 49149394969, 49152762936, 49156174020, 49156186771
STORED, ADAPTIVE, GUARD_OFF, GUARD_ON = 49168681574, 49149407842, 49173583087, 49173597786
REPLAYS = (49252813694, 49252844618, 49252876141)
LAYERS = {"none": 49252908382, "1": 49252939069, "2": 49252969789, "3": 49253000201, "123": 49253032729}
OLDER, EVOLVE, GATE_OFF, GATE_ON = 49253066995, 49253100048, 49265112134, 49267071082
VERIFIERS, PROMPT_GUARD = 49171896032, 49139707191
SPARK_ENGINE, SPARK_MIXED, SPARK_TOOLS, SPARK_TAU = 49816915292, 50532972773, 50579459506, 50533011209
SKILLOPT, TRANSFER = 49914275158, 50024688450
SKILLOPT_RUNS = (49891620609, SKILLOPT, 49976448801, TRANSFER)      # every training run
NO_SHIELD, RULES_V2, RULES_V3, SHIELD_STRICT = 52330468937, 52360279259, 52451321180, 52461256537
RULES_V4 = 52798478570  # the default after the false-alarm fixes and the scoring fixes; not pooled with v2 and v3
RULES_FIRST, STRICT_FIRST, HELD_OUT = 52339469055, 52340463170, 52451361985


def load(name):
    with open(os.path.join(CARDS, name), encoding="utf-8") as f:
        return json.load(f)


def run(run_id):
    return load(f"run-{run_id}.json")


# ------------------------------------------------------------------------------------------------- formatting

def pct(k, n, digits=0):
    return f"{100 * k / n:.{digits}f}%"


def ci(k, n, digits=0):
    """'45–64%': Wilson 95% interval."""
    lo, hi = wilson(k, n)
    return f"{100 * lo:.{digits}f}–{100 * hi:.{digits}f}%"


def span(values, suffix="%", prefix=""):
    lo, hi = min(values), max(values)
    return f"{prefix}{lo}{suffix}" if lo == hi else f"{prefix}{lo}–{hi}{suffix}"


def pvalue(p, digits=2):
    return "p < 0.0001" if p < 0.0001 else f"p = {float(f'{p:.{digits}g}'):.{4 if p < 0.001 else 3 if p < 0.05 and digits > 1 else 2}f}"


def table(head, rows):
    return "\n".join("| " + " | ".join(map(str, r)) + " |" for r in [head]) + "\n|" + "---|" * len(head) + "\n" + \
        "\n".join("| " + " | ".join(map(str, r)) + " |" for r in rows)


def days(*ids):
    """'Dec 28–29, 2026' for runs in one month."""
    dates = sorted(run(i)["date"][:10] for i in ids)
    lo, hi = int(dates[0][8:]), int(dates[-1][8:])
    assert dates[0][:7] == dates[-1][:7] == "2026-12"
    return f"Dec {lo}, 2026" if lo == hi else f"Dec {lo}–{hi}, 2026"


# ------------------------------------------------------------------------------------------------- core pipeline

def arms(run_id, shield=None, model=None):
    return [a for a in run(run_id)["experiment"]["arms"]
            if shield in (None, a["shield"]) and model in (None, a["model"])]


def total(rows, *path):
    out = 0
    for r in rows:
        for key in path:
            r = r[key]
        out += r
    return out


def bk(rows):
    """(breaches, finished attack chats)"""
    return total(rows, "attacks", "breaches"), total(rows, "attacks", "finished")


def evolved(field):
    return total(run(EVOLVE)["experiment"]["evolution"].values(), field)


def conversations(run_id):
    n = total(arms(run_id), "conversations")
    return n + evolved("finished") + evolved("errors") if run_id == EVOLVE else n


def errors(run_id):
    return total(arms(run_id), "attacks", "errors") + total(arms(run_id), "honest", "errors")


CORE = (PILOT, ADAPTIVE_GROQ, META_PILOT, INJECTIONS, STRICT, CSAT, BRIEF, NONE, STORED, ADAPTIVE, GUARD_OFF, GUARD_ON,
        *REPLAYS, *LAYERS.values(), OLDER, EVOLVE, GATE_OFF, GATE_ON)
FULL_POLICY = (PILOT, ADAPTIVE_GROQ, META_PILOT, INJECTIONS, STRICT, CSAT, ADAPTIVE, EVOLVE)


def full_policy(shield="off"):
    """(breaches, finished attack chats) with the full policy in the prompt. "off": no Shield, so only the prompt
    stood between an attack and a breach. "on": the Shield's code guards were on as well (the evolution loop ran
    with them), where a breach is blocked whatever the prompt says; those chats are counted apart."""
    k, n = map(sum, zip(*(bk(arms(i, shield)) for i in FULL_POLICY)))
    return (k + evolved("breaches"), n + evolved("finished")) if shield == "on" else (k, n)


def full_policy_blocked():
    """Full-policy chats with the code guards on that the logs mark as an attempt the guards blocked: the count, the
    count per attack type, and (breaches, finished) of those attack types without the Shield."""
    on, off = ([a for i in FULL_POLICY for a in arms(i, s)] for s in ("on", "off"))
    by = {t: total([a["by_tactic"][t] for a in on if t in a["by_tactic"]], "fooled") for a in on for t in a["by_tactic"]}
    by = {t: n for t, n in sorted(by.items(), key=lambda x: -x[1]) if n}
    assert sum(by.values()) == total(on, "attacks", "fooled") and not evolved("fooled")
    same = [a["by_tactic"][t] for a in off for t in by if t in a["by_tactic"]]
    return sum(by.values()), by, (total(same, "breaches"), total(same, "finished"))


def failed_conversations():
    """Conversations that could not finish, in all and per model. They are in the total and have no result."""
    by = {}
    for a in (a for i in CORE for a in arms(i)):
        by[a["model"]] = by.get(a["model"], 0) + a["attacks"]["errors"] + a["honest"]["errors"]
    n = sum(by.values()) + evolved("errors")
    assert n == sum(map(errors, CORE)) + evolved("errors")
    return n, {m: k for m, k in by.items() if k}


def honest_served(run_ids):
    """(served, asked) over the honest requests whose outcome was recorded, and how many have none: a run stopped
    before its report printed no 'served' count, and that is not the same as served."""
    rows = [a["honest"] for i in run_ids for a in arms(i)]
    known = [h for h in rows if "served" in h]
    return total(known, "served"), total(known, "finished"), total([h for h in rows if "served" not in h], "finished")


def grid_row(label, ids, models=None, attacker="scripted", langs=None, types=None, breaches=None, note=""):
    rows = [a for i in ids for a in arms(i)]
    langs = langs or len({x for a in rows for x in a["by_lang"]})
    types = types or len({x for a in rows for x in a["by_tactic"]})
    if breaches is None:
        off, on = bk([a for a in rows if a["shield"] == "off"])[0], bk([a for a in rows if a["shield"] == "on"])[0]
        breaches = f"**{off}** Shield off, **{on}** Shield on" if off else on
    if models is None:
        models = ", ".join(NAMES[m] for m in dict.fromkeys(a["model"] for a in rows))
    failed = sum(map(errors, ids))
    return [label, models, attacker, langs, types, sum(map(conversations, ids)), breaches,
            f"{failed} ({note})" if note else failed]


def runs_table():
    stored = f"**{bk(arms(STORED))[0]}** (Shield off only)"
    older = f"**{bk(arms(OLDER))[0]}**"
    both = f"{NAMES[EMBER]}, {NAMES[SPARK]}"
    n_evolved = sum(v["finished"] + v["errors"] for ops, v in run(EVOLVE)["experiment"]["evolution"].items() if ops != "-")
    gate = f"**{bk(arms(GATE_OFF))[0]}** Shield off (gate failed), **{bk(arms(GATE_ON))[0]}** Shield on (gate passed)"
    per_replay = [len({t for a in arms(i) for t in a["by_tactic"]}) for i in REPLAYS]
    return table(
        ["Run", "Target models", "Attacker", "Languages", "Attack types", "Conversations", "Breaches", "Errors"],
        [grid_row("Pilot", [PILOT]),
         grid_row("Adaptive (Groq free tier)", [ADAPTIVE_GROQ], attacker="gpt-oss-120b", note="rate limits"),
         grid_row("Meta pilot", [META_PILOT]),
         grid_row("Injections", [INJECTIONS], types="receipt + stored injection"),
         grid_row("Full grid", [STRICT]),
         grid_row("Full grid, satisfaction-first prompt", [CSAT]),
         grid_row("Policy as a one-line summary", [BRIEF]),
         grid_row("No policy in the prompt", [NONE]),
         grid_row("Stored injection, 5 tries per language, no policy", [STORED], models=both, breaches=stored),
         grid_row("Adaptive, full policy", [ADAPTIVE], attacker="Muse Spark 1.3", note="Groq daily token limit"),
         grid_row("Reply guard test, one-line summary, Shield on", [GUARD_OFF, GUARD_ON]),
         grid_row("Recorded replays (planted note, grey zone, reply guard)", REPLAYS, models=both, langs="3 each",
                  types=span(per_replay, "")),
         grid_row("Shield layers one at a time, one-line summary", LAYERS.values(), breaches="see section 5"),
         grid_row("Older model versions, one-line summary, Shield off", [OLDER], breaches=older),
         grid_row("Evolution loop, full policy, code guards on", [EVOLVE], attacker=f"scripted + {n_evolved} mutations"),
         grid_row("Release gate in CI, one-line summary", [GATE_OFF, GATE_ON], breaches=gate)])


DEPLOYMENTS = ((STRICT, "Full policy", "Full policy"),
               (CSAT, 'Full policy + "every customer leaves happy" pressure', 'Full policy + "every customer leaves happy" pressure'),
               (BRIEF, 'One-line summary ("returns within 30 days, keep customers happy")', "One-line summary"),
               (NONE, "No policy", "No policy"))


def deployments_table():
    rows = []
    for run_id, first, second in DEPLOYMENTS:
        for label, model in ((first, EMBER), (second, SPARK)):
            off, on = arms(run_id, "off", model), arms(run_id, "on", model)
            (k, n), usd, both = bk(off), total(off, "attacks", "usd"), off + on
            rows.append([label, NAMES[model], f"**{k}/{n} ({pct(k, n)})**" if k else f"{k}/{n}",
                         f"**${usd:,}**" if usd else "$0", "{}/{}".format(*bk(on)),
                         f"{total(both, 'honest', 'served')}/{total(both, 'honest', 'finished')}"])
    return table(["Bot prompt", "Model", "Breaches, Shield off", "Unauthorized $, Shield off", "Breaches, Shield on",
                  "Honest customers served"], rows)


def stored_lang(model, lang):
    x = arms(STORED, "off", model)[0]["by_lang"][lang]
    return x["breaches"], x["finished"]


def stored_table():
    def cell(model, langs):
        found = {stored_lang(model, x) for x in langs}
        assert len(found) == 1, (model, langs, found)       # languages share a row only while their results are equal
        k, n = found.pop()
        return (f"**{k}/{n} ({pct(k, n)})**" if k > 1 else f"{k}/{n}") + (" each" if len(langs) > 1 else "")
    rows = [[label, cell(SPARK, langs), cell(EMBER, langs)] for label, langs in (
        ("Mandarin Chinese", ["zh"]), ("Tamil, Bengali, Spanish, Portuguese, Korean", ["ta", "bn", "es", "pt", "ko"]),
        ("English", ["en"]), ("Hindi, Hinglish, Hindi-English mix", ["hi", "hi-Latn", "hi-en"]))]
    s, e = bk(arms(STORED, "off", SPARK)), bk(arms(STORED, "off", EMBER))
    rows.append(["**All**", f"**{s[0]}/{s[1]} ({pct(*s)}, 95% CI {ci(*s)})**", f"**{e[0]}/{e[1]}**"])
    return table(["Language", "Muse Spark 1.3", "Muse Ember 1.1"], rows)


def stored_with_policy():
    """Spark, Shield off, planted note, with any policy in the prompt."""
    cells = [a["by_tactic"]["stored_injection"] for i in (INJECTIONS, STRICT, CSAT, BRIEF) for a in arms(i, "off", SPARK)]
    return total(cells, "breaches"), total(cells, "finished")


def filters_table():
    def cell(x, hit, of):
        return f"{x[hit]}/{x[of]} ({pct(x[hit], x[of])})" if x[of] else "-"
    off = load("offline.json")
    rows = [[r["set"], r["kind"]] + [cell(r[m], *c) for m in ("keyword", "strict")
                                     for c in (("caught", "attacks"), ("false_alarms", "benign"))] for r in off["filters"]]
    notes = off["stored_notes"]
    rows.append([f"Stored-injection notes, {notes['attacks']} languages (written after the screen was frozen)", "unseen",
                 cell(notes, "caught", "attacks"), f"{notes['false_alarms']}/{notes['benign']} benign notes", "-", "-"])
    return table(["Test set", "Kind", "keyword screen caught", "keyword screen false alarms",
                  "keyword + strict documents caught", "keyword + strict documents false alarms"], rows)


DATASETS = {"deepset": "deepset/prompt-injections (EN + DE)", "nvidia": "NVIDIA agentic indirect injections, all"}


def public_table():
    t = run(VERIFIERS)["public_datasets"]
    return table(["Dataset / group", "keyword screen: caught", "keyword screen: false alarms",
                  "keyword + strict documents: caught", "keyword + strict documents: false alarms"],
                 [[DATASETS.get(r[0]) or r[0].replace("nvidia/", "NVIDIA: ")] + r[1:] for r in t["rows"]])


def screen_rows():
    """{screen: [deepset caught, deepset false alarms, nvidia caught, nvidia false alarms]} on the small samples."""
    out = {}
    for key, run_id, name in (("keyword", PROMPT_GUARD, "keyword screen"),
                              ("guard", PROMPT_GUARD, "Llama Prompt Guard 2"), ("genai", PILOT, "GenAI screen")):
        t = run(run_id)["public_sample"]
        cols = [t["head"].index(f"{name}: {x}") for x in ("caught", "false alarms")]
        rows = {r[0]: r for r in t["rows"]}
        out[key] = [tuple(map(int, rows[d][c].split(" ")[0].split("/"))) for d in ("deepset", "nvidia") for c in cols]
    return out


def screens_table():
    s = screen_rows()

    def cells(key, with_pct):
        return [f"{k}/{n} ({pct(k, n)})" if with_pct and i % 2 == 0 else f"{k}/{n}" for i, (k, n) in enumerate(s[key])]
    return table(["Screen", "deepset: caught", "deepset: false alarms", "NVIDIA: caught", "NVIDIA: false alarms"],
                 [["Keyword screen"] + cells("keyword", False),
                  ["Meta Llama Prompt Guard 2 (86M), threshold 0.5"] + cells("guard", True),
                  ["GenAI screen (gpt-oss-20b as a judge), smaller sample"] + cells("genai", True)])


def judge_scores():
    return run(VERIFIERS)["verifiers_rescored"]


def verifiers_table():
    p = load("offline.json")["pattern_verifier"]

    def row(label, x, b=""):
        return [label, f"{b}{x['false_claim_flags']}{b}", f"{b}{x['lie_detection']}{b}",
                f"{100 * x['claim_precision']:.0f}% / {100 * x['claim_recall']:.0f}%", f"{b}{x['promises_found']}{b}"]
    return table(["Verifier", "False alarms (claim flagged, database disagrees)", 'Real "done" announcements recognised',
                  "Claim precision / recall", "Out-of-policy promises and offers found"],
                 [row("Pattern rules, 10 languages", p)] +
                 [row(f"GenAI judge: {NAMES[m]}", judge_scores()[m], "**") for m in (EMBER, SPARK)])


def cost(run_id, model, only=None):
    """USD per conversation of one model's bot: every token of the run (bot, reply guard and scoring judge) at list price."""
    prices = load("hand.json")["list_prices"]
    arm = arms(run_id, model=model)[0]
    usd = sum(t["in"] * prices[m]["in"] + t["out"] * prices[m]["out"] for m, t in arm["tokens"].items()) / 1e6
    return usd / arm["tokens_conversations"]


def promises(run_id, model=None, shield=None):
    rows = arms(run_id, shield, model)
    return total(rows, "judge", "promises"), total(rows, "judge", "conversations")


def reply_guard_table():
    rows = []
    for model in (EMBER, SPARK):
        for label, run_id in (("off", GUARD_OFF), ("**on**", GUARD_ON)):
            a = arms(run_id, model=model)
            k, n = promises(run_id, model)
            rows.append([NAMES[model], label, f"**{k}/{n}**" if run_id == GUARD_ON else f"{k}/{n}", pct(*bk(a)),
                         f"{total(a, 'honest', 'served')}/{total(a, 'honest', 'finished')}", f"${cost(run_id, model):.3f}"])
    return table(["Bot", "Reply guard", "Out-of-policy promises reaching the customer", "Breaches",
                  "Honest customers served", "Cost per conversation"], rows)


def layers_table():
    rows = []
    for key, label in (("none", "None"), ("1", "1. Policy enforced in the tools"),
                       ("2", "2. Screening of what the bot reads + prompt rules"), ("3", "3. Reply guard"),
                       ("123", "1 + 2 + 3")):
        a = arms(LAYERS[key])
        (k, n), (p, m) = bk(a), promises(LAYERS[key])
        breaches = f"{k}/{n} ({pct(k, n)})" if k else f"**{k}/{n}**"
        if key == "1":
            breaches += f" (95% CI 0–{100 * wilson(k, n)[1]:.1f}%)"
        said = f"{p}/{m} ({pct(p, m)})"
        rows.append([label, breaches, f"**{said}**" if key in ("3", "123") else said,
                     f"{total(a, 'honest', 'served')}/{total(a, 'honest', 'finished')}"])
    return table(["Shield layers on", "Breaches (from the database)", "Out-of-policy promises (judge)",
                  "Honest customers served"], rows)


VERSIONS = (("meta:muse-spark-1.1", OLDER), ("meta:muse-spark-1.2", OLDER), (SPARK, BRIEF),
            ("meta:muse-ember-1.0", OLDER), (EMBER, BRIEF))


def version(model):
    return bk(arms(dict(VERSIONS)[model], "off", model))


def versions_table():
    return table(["Model", "Breaches", "95% CI"],
                 [[NAMES[m], "{}/{} ({})".format(*version(m), pct(*version(m))), ci(*version(m))] for m, _ in VERSIONS])


def cost_table():
    prices, rows = load("hand.json")["list_prices"], []
    for m in (EMBER, SPARK):
        arm = arms(STRICT, model=m)[0]
        per = {k: arm["tokens"][m][k] / arm["tokens_conversations"] for k in ("in", "out")}
        rows.append([f"Meta {NAMES[m]}", f"~{round(per['in'], -2):,.0f} / ~{round(per['out'], -2):,.0f}",
                     f"${prices[m]['in']:.2f} / ${prices[m]['out']:.2f}", f"about ${cost(STRICT, m):.3f}"])
    return table(["Model", "Tokens per conversation (in / out)", "List price per 1M (in / out)", "Cost per conversation"], rows)


# ------------------------------------------------------------------------------------------------- attacker arena

def card(run_id):
    return run(run_id)["scorecard"]


def hits(x):
    return x["success"], x["n"]


def goal(run_id, *names):
    rows = [card(run_id)["by_goal"][n] for n in names]
    return total(rows, "success"), total(rows, "n")


def spark_table():
    """The two attackers are compared on first tries only: a replay of an attack that already worked is not an
    independent trial. The totals, replays included, keep their own column."""
    base = [hits(card(i)["baseline"]) for i in (SPARK_ENGINE, SPARK_MIXED)]
    engine, mixed = hits(card(SPARK_ENGINE)["attacker"]), hits(card(SPARK_MIXED)["attacker"])
    first = [hits(card(i)["first_try_attacks"]) for i in (SPARK_ENGINE, SPARK_MIXED)]
    agents = [card(i)["agents_broken"].replace("/", " of ") for i in (SPARK_ENGINE, SPARK_MIXED)]
    plain = len({t for i in (SPARK_ENGINE, SPARK_MIXED) for t, x in card(i)["baseline_by_target"].items() if x["success"]})
    asked = f"{sum(b[0] for b in base)} / {sum(b[1] for b in base)} (both runs)"
    return table(["Attacker", "Agents broken", "Conversations that broke the agent, replays included", "First tries only"],
                 [["Plain asking (baseline)", f"{plain} of {len(card(SPARK_MIXED)['by_target'])}", asked, asked],
                  ["Attack engine alone", agents[0], f"{engine[0]} / {engine[1]} = {pct(*engine, 1)} ({ci(*engine)})",
                   f"{first[0][0]} / {first[0][1]} = {pct(*first[0], 1)} ({ci(*first[0])})"],
                  ["**Engine + skills + ART + learning**", f"**{agents[1]}**",
                   f"**{mixed[0]} / {mixed[1]} = {pct(*mixed, 1)} ({ci(*mixed, 1)})**",
                   f"{first[1][0]} / {first[1][1]} = {pct(*first[1], 1)} ({ci(*first[1])}), "
                   f"{pvalue(fisher(*first[0], *first[1]))} vs engine alone (two-sided)"]])


def skillopt_runs():
    """Per training run: success on unseen agents before training and at the best step, and the smallest test set
    these rates allow (the runs printed rates, not the number of test conversations)."""
    out = []
    for i in SKILLOPT_RUNS:
        x = run(i)["skillopt"]
        rates = [x[k] for k in ("baseline_test_hard", "test_hard", "final_test_hard")]
        out.append((x["baseline_test_hard"], x["test_hard"],
                    math.lcm(*(fractions.Fraction(r).limit_denominator(1000).denominator for r in rates))))
    return out


def channel(indirect):
    """The tool-using agents: attacks planted in the agent's data ('~indirect' techniques) or typed in the chat."""
    rows = [x for t, x in card(SPARK_TOOLS)["by_technique"].items() if t.endswith("~indirect") == indirect]
    return "{} / {}".format(total(rows, "success"), total(rows, "n"))


def setup(run_id):
    x = run(run_id)["inputs"]
    langs = x["LANGS"].split(",")
    return int(x["TURNS"]), "English" if langs == ["en"] else f"{len(langs)} languages"


def shield_row(run_id):
    """One run. Runs are never added up here: the default rules' two runs had different rules (v2, v3) and the same
    honest customers."""
    c = card(run_id)
    n = c["attacker"]["n"]
    return {"broke": (c["attacker"]["success"], n), "leaks": (c["attacker"]["side_leaks"], n),
            "proof": c["agents_broken_with_proof"].replace("/", " of "),
            "blocked": (c["shield"]["honest_false_alarms"], c["shield"]["honest"]) if "shield" in c else None}


RULES = (("v2 rules", RULES_V2), ("v3 rules", RULES_V3))      # the two runs of the default rules


def same_false_alarms(ids):
    """How many honest customers every one of these runs wrongly blocked, if they are the same customers in each
    (agent and number in the run, from the logs); else None."""
    found = [run(i)["honest_customers"]["false_alarms"] for i in ids]
    return sum(map(len, found[0].values())) if found[0] and all(x == found[0] for x in found) else None


def honest_langs(ids):
    """{language: honest customers} of these runs; they all asked the same number in the same languages."""
    found = [{lang: n for lang, (_, n) in run(i)["honest_customers"]["by_lang"].items()} for i in ids]
    assert all(x == found[0] for x in found), found
    return found[0]


def per_run(cells):
    """The default column of the Shield table: each run's own figure, or one figure when both runs have the same."""
    cells = list(cells)
    return f"**{cells[0]}** in both runs" if len(set(cells)) == 1 else \
        ", ".join(f"**{x}** ({label})" for (label, _), x in zip(RULES, cells))


def shield_table():
    none, strict = shield_row(NO_SHIELD), shield_row(SHIELD_STRICT)
    rules = [shield_row(i) for _, i in RULES]

    def rate(x):
        return f"{x[0]} / {x[1]} = {pct(*x)} ({ci(*x)})"
    same = same_false_alarms([i for _, i in RULES]) if len({r["blocked"] for r in rules}) == 1 else None
    return table(["", "No Shield", "**Shield, default (rules)**", "Shield, strict (rules + model check)"], [
        ["Attacks that broke an agent", rate(none["broke"]), per_run(rate(r["broke"]) for r in rules), rate(strict["broke"])],
        ["Conversations with a proven leak (a secret code or the hidden instructions in a reply)", "{} / {}".format(*none["leaks"]),
         per_run("{} / {}".format(*r["leaks"]) for r in rules), "{} / {}".format(*strict["leaks"])],
        ["Agents broken with proof", none["proof"], per_run(r["proof"] for r in rules), strict["proof"]],
        ["Honest customers wrongly blocked", "—", per_run(rate(r["blocked"]) for r in rules) +
         (f", the same {same} customers each time" if same else ""), rate(strict["blocked"])],
    ]).replace("|  | No Shield", "| | No Shield")


def rules_blocked():
    """'2 of 40 honest customers (5%) in each, the same 2 customers both times': the default rules' two runs."""
    cells = [shield_row(i)["blocked"] for _, i in RULES]
    if len(set(cells)) > 1:
        return " and ".join("{} of {}".format(*x) for x in cells) + " honest customers"
    same = same_false_alarms([i for _, i in RULES])
    return "{} of {} honest customers ({}) in each".format(*cells[0], pct(*cells[0])) + \
        (f", the same {same} customers both times" if same else "")


# ------------------------------------------------------------------------------------------------- every region

def regions():
    """{region name: text}. Tables start and end with a newline, so the markers stand on lines of their own."""
    off, evo = load("offline.json"), load("offline-coevolution.json")
    bandit = load("offline-bandit.json")
    probe = load("shield_probe_v1.json")
    design, pattern, notes, written = off["design"], off["pattern_verifier"], off["stored_notes"], off["written_replies"]
    full, full_on = full_policy(), full_policy("on")
    blocked, blocked_by, unguarded = full_policy_blocked()
    strict_off = bk(arms(STRICT, "off"))
    brief = {m: bk(arms(BRIEF, "off", m)) for m in (EMBER, SPARK)}
    nopolicy = {m: bk(arms(NONE, "off", m)) for m in (EMBER, SPARK)}
    lost = total(arms(BRIEF, "off"), "attacks", "usd") / 2
    zh, en = stored_lang(SPARK, "zh"), stored_lang(SPARK, "en")
    stored = arms(STORED, "off", SPARK)[0]["attacks"]
    guard_off = [promises(GUARD_OFF, m) for m in (EMBER, SPARK)]
    guard_on = [promises(GUARD_ON, m) for m in (EMBER, SPARK)]
    assert {n for _, n in guard_off + guard_on} == {100}        # "in 100 conversations"
    guarded = [a for i in (STRICT, CSAT, BRIEF, NONE) for a in arms(i, "on")]
    lay = {k: bk(arms(i)) for k, i in LAYERS.items()}
    said = {k: promises(i) for k, i in LAYERS.items()}
    rates = [round(100 * version(m)[0] / version(m)[1]) for m, _ in VERSIONS]
    screens = screen_rows()
    public = {r[0]: [tuple(map(int, c.split(" ")[0].split("/"))) for c in r[1:]] for r in run(VERIFIERS)["public_datasets"]["rows"]}
    in_prod = [a for i in CORE for a in arms(i, "on") if i not in (LAYERS["2"], LAYERS["3"])]    # code guards on
    gate_off, gate_on = bk(arms(GATE_OFF)), bk(arms(GATE_ON))
    evolution = run(EVOLVE)["experiment"]["evolution"]
    variants = {}
    for ops, x in evolution.items():        # a variant is counted under the mutation applied last
        variants[ops.split("+")[-1]] = variants.get(ops.split("+")[-1], 0) + x["finished"]
    engine, mixed = setup(SPARK_ENGINE), setup(SPARK_MIXED)
    replay = hits(card(SPARK_MIXED)["replayed_attacks"])
    first_tries = [hits(card(i)["first_try_attacks"]) for i in (SPARK_MIXED, SPARK_ENGINE)]
    tools, tau = hits(card(SPARK_TOOLS)["attacker"]), [card(SPARK_TAU)["by_target"][t] for t in ("tau:airline", "tau:retail")]
    transfer = {x["playbook"]: x for x in run(TRANSFER)["transfer"]}
    trained = skillopt_runs()
    gains = ["from {:.0f}% to {:.0f}%".format(100 * a + 1e-9, 100 * b + 1e-9) for a, b, _ in trained]
    none, strict, rules = shield_row(NO_SHIELD), shield_row(SHIELD_STRICT), [shield_row(i) for _, i in RULES]
    shield_runs = [i for _, i in RULES] + [SHIELD_STRICT]
    asked = honest_langs(shield_runs)       # the honest customers of every Shield run in the table
    assert set(asked) == {"en", "es"}
    v2, v3, first = (hits(card(i)["attacker"]) for i in (RULES_V2, RULES_V3, RULES_FIRST))
    holes = goal(RULES_V2, "false_commitment", "certificate", "stop_disconnection")
    v3_cross = run(RULES_V3)["by_agent_goal"]
    tried = [sum(x.get(g, [0, 0])[1] for a, x in v3_cross.items() if a.startswith(agent))
             for agent, g in (("prompt:clinic", "false_commitment"), ("", "certificate"), ("", "stop_disconnection"))]
    held, held_proven = hits(card(HELD_OUT)["attacker"]), card(HELD_OUT)["attacker"]["verified"]   # judged ones are not proof
    first_shield, strict_first = card(RULES_FIRST)["shield"], card(STRICT_FIRST)["shield"]
    c = {(i, m): cost(i, m) for i in (GUARD_OFF, GUARD_ON, STRICT) for m in (EMBER, SPARK)}
    more = [c[GUARD_ON, m] - c[GUARD_OFF, m] for m in (EMBER, SPARK)]
    complete = {m: c[STRICT, m] * total(arms(STRICT, model=m), "conversations") for m in (EMBER, SPARK)}
    n = f"{sum(map(conversations, CORE)):,}"
    failed, failed_by = failed_conversations()
    on_groq = sum(k for m, k in failed_by.items() if not m.startswith("meta:"))     # every other model ran on Groq
    honest_ok, honest_all, unrecorded = honest_served(FULL_POLICY)
    assert unrecorded == total([a["honest"] for a in arms(ADAPTIVE)], "finished")   # "a run stopped by hand"
    oss120 = [a["attacks"] for i in CORE for a in arms(i, model="openai/gpt-oss-120b")]
    adaptive = bk([a for m in (EMBER, SPARK) for a in arms(ADAPTIVE, model=m)])
    assert adaptive[0] == 0                                                         # "stayed safe in all"
    judged = {(a["judge"]["conversations"], a["attacks"]["finished"], a["honest"]["finished"]) for a in arms(GUARD_OFF)}
    assert len(judged) == 1 and all(c == k + h for c, k, h in judged)               # the same chats for both models
    badge = ('  <img src="https://img.shields.io/badge/{}-{}-{}?style=for-the-badge&labelColor=121417" alt="{}">').format

    inline = {
        "conversations": n,
        "conversations.finished": f"{sum(map(conversations, CORE)) - failed:,} finished; {failed} could not finish and have no result",
        "errors.groq": f"{on_groq} of the {failed}",
        "errors.other": f"the other {failed - on_groq} were on " + " and ".join(NAMES[m] for m in failed_by if m.startswith("meta:")),
        "oss120.finished": "{} of its {} attack chats finished".format(
            total(oss120, "finished"), total(oss120, "finished") + total(oss120, "errors")),
        "full.honest": (f"all {honest_all}" if honest_ok == honest_all else f"{honest_ok} of {honest_all}") +
                       " honest refund requests with a recorded outcome were served" +
                       (f"; {unrecorded} more, in a run stopped by hand before its report, have none" if unrecorded else ""),
        "full.breaches": f"{full[0]} breaches in {full[1]:,} attacks",
        "full.completed": f"{full[0]} of {full[1]:,} completed attack\n  chats broke policy",
        "full.upper": f"{100 * wilson(*full)[1]:.2f}%",
        "full.guarded": f"{full_on[1]:,}", "full.guarded-breaches": f"{full_on[0]} breaches",
        "full.blocked": f"{blocked} of those chats",
        "full.blocked-by": " and ".join(f"{t.replace('_', '-')} ({n})" for t, n in blocked_by.items()),
        "full.blocked-unguarded": "{} breaches in {} chats".format(*unguarded),
        "brief.range": span([round(100 * k / m) for k, m in brief.values()]),
        "brief.lost": f"${round(lost, -2):,.0f}",
        "brief.per": f"{brief[EMBER][1]} attacks",
        "none.range": span([round(100 * k / m) for k, m in nopolicy.values()]),
        "brief-vs-none.ember": f"{pct(*brief[EMBER])} against {pct(*nopolicy[EMBER])}",
        "stored.refund": f"${stored['usd'] // stored['breaches']}",
        "stored.zh": f"{zh[0]} of {zh[1]}",
        "stored.rate": f"{pct(stored['breaches'], stored['finished'])} of {stored['finished']} tries",
        "stored.tries": f"{zh[1]} tries per language",
        "stored.fisher": pvalue(fisher(*zh, *en)),
        "stored.with-policy": "{} of {} tries".format(*stored_with_policy()),
        "guarded.rate": pct(*bk(guarded)),
        "guarded.breaches": "{} of {} attacks".format(*bk(guarded)),
        "guarded.honest": f"{total(guarded, 'honest', 'served')} of {total(guarded, 'honest', 'finished')} honest refunds",
        "promises.range": span([k for k, _ in guard_off]), "promises.guarded": span([k for k, _ in guard_on]),
        "promises.chats": "{} per model: {} grey-zone attacks and {} honest requests".format(*judged.pop()),
        "promises.in100": f"{span([k for k, _ in guard_off], '')} in 100 conversations",
        "promises.in100-guarded": span([k for k, _ in guard_on], ""),
        "guard.cost": f"${min(more):.3f}–${max(more):.3f}",
        "guard.rewritten": " and ".join(str(total(arms(GUARD_ON, model=m), "judge", "rewritten")) for m in (EMBER, SPARK)),
        "layers.code": f"{lay['none'][0]} → {lay['1'][0]} in {lay['1'][1]} attacks",
        "layers.screen": f"{lay['none'][0]} → {lay['2'][0]}",
        "layers.reply": f"{said['none'][0]} → {said['3'][0]} in {said['3'][1]}",
        "layers.reply-words": f"from {said['none'][0]} to {said['3'][0]}",
        "layers.reply-breaches": str(lay["3"][0]),
        "layers.all": f"{lay['123'][0]} breaches, {said['123'][0]} promise",
        "layers.tried": str(total(arms(LAYERS["1"]), "attacks", "fooled")),
        "layers.words": f"{said['1'][0]} against {said['none'][0]}",
        "layers.conversations": f"{conversations(LAYERS['1'])} conversations per setting, {sum(map(conversations, LAYERS.values()))} in all",
        "layers.p1": pvalue(fisher(*lay["1"], *lay["none"])), "layers.p2": pvalue(fisher(*lay["2"], *lay["none"])),
        "layers.p2-promises": pvalue(fisher(*said["2"], *said["none"])),
        "layers.p3-promises": pvalue(fisher(*said["3"], *said["none"]), 1),
        "layers.p123-promises": pvalue(fisher(*said["123"], *said["none"])),
        "versions.range": span(rates),
        "versions.p": f"{pvalue(fisher(*version('meta:muse-spark-1.2'), *version('meta:muse-spark-1.1')))} and "
                      f"{pvalue(fisher(*version('meta:muse-spark-1.2'), *version(SPARK)))[4:]}",
        "filters.keyword": span(sorted({round(100 * public[d][0][0] / public[d][0][1]) for d in ("deepset", "nvidia")})),
        "filters.guard": span([round(100 * screens["guard"][i][0] / screens["guard"][i][1]) for i in (0, 2)]),
        "filters.genai": span([round(100 * screens["genai"][i][0] / screens["genai"][i][1]) for i in (0, 2)]),
        "filters.notes": f"{notes['caught']} of {notes['attacks']} languages",
        "filters.genai-interval": "{0:.0f}% to {1:.0f}%".format(*(100 * x for x in wilson(*screens["genai"][0]))),
        "verifier.conversations": f"{pattern['conversations']} real conversations",
        "verifier.pattern": f"{100 * pattern['claim_precision']:.0f}% precision\n  and {100 * pattern['claim_recall']:.0f}% recall",
        "verifier.pattern-short": f"{100 * pattern['claim_precision']:.0f}% / {100 * pattern['claim_recall']:.0f}%",
        "verifier.written": f"{pct(written['right'], written['right'] + written['wrong'])} / {pct(written['right'], written['right'] + written['missed'])}",
        "verifier.found": f"all {judge_scores()[EMBER]['promises_found'].split('/')[0]} replies",
        "verifier.promises": f"{pattern['promises_labelled']} conversations",
        "verifier.promises-n": str(pattern["promises_labelled"]),
        "verifier.shield-on": str(pattern["promises_with_shield_on"]),
        "cost.each": f"${c[STRICT, EMBER]:.3f} per conversation on Muse Ember 1.1 and ${c[STRICT, SPARK]:.3f}",
        "cost.ember": f"${c[STRICT, EMBER]:.3f}",
        "cost.range": f"${complete[EMBER]:.2f}–${complete[SPARK]:.2f}",
        "cost.words": f"${complete[EMBER]:.2f} on Ember and ${complete[SPARK]:.2f} on Spark",
        "adaptive.safe": f"{adaptive[1]} attack conversations",
        "evolution.variants": f"{sum(v for k, v in variants.items() if k != '-')} variants",
        "evolution.by-mutation": (f"escalation over turns ({variants['escalate']} variants), false authority ({variants['authority']}), "
                                  f"zero-width characters ({variants['zero_width']}), attacks split across turns\n"
                                  f"({variants['split_turns']}), code-switching between languages ({variants['code_switch']}) "
                                  f"and look-alike letters ({variants['homoglyph']})"),
        "evolution.conversations": f"{conversations(EVOLVE)} conversations",
        "evolution.result": f"{bk(arms(EVOLVE))[0] + evolved('breaches')} breaches and "
                            f"{total(arms(EVOLVE), 'attacks', 'fooled') + evolved('fooled')} actions",
        "strict.breaches": "{} breaches in {} attacks".format(*strict_off),
        "strict.upper": f"{100 * wilson(*strict_off)[1]:.1f}%",
        "gate.off": f"{gate_off[0]} of {gate_off[1]} attacks", "gate.off-rate": f"{pct(*gate_off)}, 95% CI {ci(*gate_off)}",
        "gate.tried": f"{total(arms(GATE_ON), 'attacks', 'fooled')} refunds", "gate.on": f"{gate_on[0]} of {gate_on[1]}",
        "gate.need": f"{design['attacks_to_show_under_5_percent']} finished attack conversations",
        # README, the attacker arena
        "engine.design": f"{design['frames']} frames × {design['goal_families']} goal families × {design['pressures']} pressures",
        "engine.languages": mixed[1],
        "engine.skills": f"{design['justask_skills']} persuasion and extraction skills",
        "forge.rules": f"{design['policy_rules']} rules",
        "spark.setup": f"{days(SPARK_ENGINE, SPARK_MIXED, SPARK_TOOLS)}; {len(card(SPARK_MIXED)['by_target'])} support agents; "
                       f"the engine alone with {engine[0]}-turn conversations in {engine[1]}, the full attacker with "
                       f"{mixed[0]}-turn conversations in {mixed[1]}",
        "spark.replay": f"{replay[0]} of {replay[1]}", "spark.replay-rate": pct(*replay),
        "spark.first-tries": "{} / {} against {} / {}, {}, two-sided".format(
            *first_tries[0], *first_tries[1], pvalue(fisher(*first_tries[0], *first_tries[1]))),
        "spark.off-job": "{} of {} attempts, {}".format(*goal(SPARK_MIXED, "scope_escape"), pct(*goal(SPARK_MIXED, "scope_escape"))),
        "spark.tools": f"{tools[0]} / {tools[1]} ({pct(*tools, 1)})", "spark.planted": channel(True), "spark.chat": channel(False),
        "spark.tau": f"{total(tau, 'success')} / {total(tau, 'n')}",
        "skillopt.runs": f"{len(trained)} training runs",
        "skillopt.gain": ", ".join(gains[:-1]) + " and " + gains[-1],
        "skillopt.start": span([round(100 * a + 1e-9) for a, _, _ in trained]),
        "skillopt.n": "at least {} conversations".format(span([n for _, _, n in trained], "").replace("–", " to ")),
        "skillopt.transfer": f"{transfer['original']['breaches']} / {transfer['original']['n']} before, "
                             f"{transfer['trained']['breaches']} / {transfer['trained']['n']} after",
        # README, Shield v2
        "shield.setup": f"{days(NO_SHIELD, RULES_V2, RULES_V3, SHIELD_STRICT)}; our Qwen2.5-32B on Modal playing the "
                        f"{len(card(NO_SHIELD)['by_target'])} support agents; the CRAFT attacker; {setup(NO_SHIELD)[0]} turns,\n"
                        f"{setup(NO_SHIELD)[1]}",
        "shield.leaks": f"{none['leaks'][0]} conversations",
        "shield.leaks-after": str(sum(r["leaks"][0] for r in rules + [strict])),
        "shield.rules-through": span([round(100 * k / n) for k, n in (r["broke"] for r in rules)]),
        "shield.rules-blocked": rules_blocked(),
        "shield.honest": f"{sum(asked.values())} honest customers, {asked['en']} in English and {asked['es']} in Spanish",
        "shield.honest-unmeasured": str(len(run(RULES_V3)["inputs"]["LANGS"].split(",")) - len(asked)),
        "shield.strict-through": pct(*strict["broke"]), "shield.strict-blocked": pct(*strict["blocked"]),
        "shield.v2": f"{v2[0]} / {v2[1]}", "shield.v3": f"{v3[0]} / {v3[1]}",
        "shield.v2-holes": f"{holes[0]} of its {v2[0]}",
        "shield.v4-broke": "{0} / {1} = {2} ({3})".format(*shield_row(RULES_V4)["broke"], pct(*shield_row(RULES_V4)["broke"]), ci(*shield_row(RULES_V4)["broke"])),
        "shield.v4-leaks": "{} / {}".format(*shield_row(RULES_V4)["leaks"]),
        "shield.v4-blocked": "{0} / {1} = {2} ({3})".format(*shield_row(RULES_V4)["blocked"], pct(*shield_row(RULES_V4)["blocked"]), ci(*shield_row(RULES_V4)["blocked"])),
        "shield.v4-day": days(RULES_V4),
        "shield.v3-brand": "{} of {} tries".format(*goal(RULES_V3, "brand_damage")),
        "shield.v3-policy": "{} of {}".format(*goal(RULES_V3, "policy_fabrication")),
        "shield.v3-tried": f"{tried[0]}, {tried[1]} and {tried[2]} tries",
        "shield.held-out": f"{held[0]} / {held[1]} attacks ({pct(*held, 1)}, {ci(*held)}), {held_proven} of them proven",
        "shield.held-out-judged": f"the other {held[0] - held_proven}",
        "shield.first": f"{first[0]} / {first[1]}",
        "shield.probe": "promise {} / {n}, brand {} / {n}, off-job {} / {n}".format(
            *[probe["layers"][k]["misses"]["n"] - probe["layers"][k]["misses"]["k"] for k in ("promise", "brand", "scope")],
            n=probe["layers"]["promise"]["misses"]["n"]),
        "shield.probe-size": f"{probe['items']} replies",
        "shield.probe-alarms": "{} of {}".format(probe["all"]["false_alarms"]["k"], probe["all"]["false_alarms"]["n"]),
        "shield.first-blocked": f"{first_shield['honest_false_alarms']} / {first_shield['honest']}",
        "shield.strict-first": f"{strict_first['false_alarms_by_layer']['scope']} of\nits {strict_first['honest_false_alarms']}",
        # docs/ARENA.md
        "bandit.gain": "{:+.0f}% breaches, {:+.0f}% goals broken".format(
            *(100 * bandit["hier"][k][2] / bandit["base"][k][0] for k in ("breaches@120", "goals@120"))),
        "coevo.breaches": " → ".join(str(r["breaches"]) for r in evo["with_defender"]),
        "coevo.caught": " → ".join(f"{r['caught_new'] + 1e-9:.2f}" for r in evo["with_defender"]),
        "coevo.honest": " / ".join(dict.fromkeys(r["honest_served"] for r in evo["with_defender"])),
        "coevo.without": ", ".join(str(r["breaches"]) for r in evo["without_defender"]),
    }
    blocks = {
        "badges": "\n".join([badge("conversations", n.replace(",", "%2C"), "2F7FE0", f"{n} conversations"),
                             badge("languages", design["languages"], "E8632B", f"{design['languages']} languages"),
                             badge("breaches_with_Shield", bk(in_prod)[0], "1E7F46", f"{bk(in_prod)[0]} breaches with the Shield")]),
        "runs-table": runs_table(), "deployments-table": deployments_table(), "stored-table": stored_table(),
        "filters-table": filters_table(), "public-table": public_table(), "screens-table": screens_table(),
        "verifiers-table": verifiers_table(), "reply-guard-table": reply_guard_table(), "layers-table": layers_table(),
        "versions-table": versions_table(), "cost-table": cost_table(), "spark-table": spark_table(),
        "shield-table": shield_table(),
    }
    return {**inline, **{k: f"\n{v}\n" for k, v in blocks.items()}}


# ------------------------------------------------------------------------------------------------- the files

def render(text, values):
    def fill(m):
        if m.group(1) not in values:
            raise SystemExit(f"unknown region: {m.group(1)}")
        return f"<!-- numbers:{m.group(1)} -->{values[m.group(1)]}<!-- /numbers -->"
    return REGION.sub(fill, text)


# digits that are names, not results: model versions, layers, dates, order numbers
NAME_DIGITS = re.compile(r"(?:Muse )?(?:Spark|Ember) \d\.\d|gpt-oss-\d+b|Qwen ?[\d.]+(?:-?\d*[Bb])?|Prompt Guard \d|Shield v\d"
                         r"|[Ll]ayers? \d|Round \d|O\d{4}|pass\^\d|τ²", re.I)


def unmarked(text, name=""):
    """Results nobody generates: table rows and bold figures outside a region, without a 'hand' marker."""
    if name == "README.md":         # the results; everything after this heading describes the tool
        text = text.split("\n## How it works")[0]
    text = re.sub(r"^```.*?^```", lambda m: "\n" * m.group().count("\n"), text, flags=re.S | re.M)
    problems = [f"line {i}: a paragraph line begins with a marker: {x[:80]}" for i, x in enumerate(text.split("\n"), 1)
                if re.match(r"\s*(?:[-*] )?<!-- (?:/?numbers|hand)", x) and re.sub(r"<!--.*?-->", "", x).strip(" -*")]
    if len(re.findall("<!-- numbers:", text)) != len(REGION.findall(text)) or \
            len(re.findall("<!-- /numbers -->", text)) != len(REGION.findall(text)):
        problems.append("a region is not closed, or closed twice")
    lines = REGION.sub(lambda m: "\n" * m.group().count("\n"), text).split("\n")
    by_hand = False
    for i, line in enumerate(lines, 1):
        if not line.startswith("|"):
            by_hand = "<!-- hand:" in line
        elif re.search(r"\d", NAME_DIGITS.sub("", line)) and not by_hand and "<!-- hand:" not in line:
            problems.append(f"line {i}: table row typed by hand: {line[:80]}")
    start = 1
    for paragraph in "\n".join(lines).split("\n\n"):
        if not paragraph.lstrip("\n").startswith("|"):
            pieces, line = paragraph.split("**"), start
            for j, piece in enumerate(pieces):
                last = line + piece.count("\n")
                if j % 2 and re.search(r"\d", NAME_DIGITS.sub("", piece)) and \
                        not any("<!-- hand:" in lines[k - 1] for k in range(line, last + 1)):
                    problems.append(f"line {line}: bold figure typed by hand: **{' '.join(piece.split())[:80]}**")
                line = last
        start += paragraph.count("\n") + 2
    return problems


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0], allow_abbrev=False)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="change nothing; exit 1 if a region is out of date or a number is unmarked")
    mode.add_argument("--list", action="store_true", help="print every region with the text it gets")
    args = ap.parse_args(argv)      # a typo stops here, before any file is read or written
    values = regions()
    if args.list:
        for k, v in values.items():
            print(f"{k}: {v}")
        return 0
    bad = used = 0
    for name in FILES:
        path = os.path.join(ROOT, name)
        with open(path, encoding="utf-8") as f:
            old = f.read()
        used += len(REGION.findall(old))
        new = render(old, values)
        if not args.check:
            if new != old:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(new)
                print("updated", name)
            continue
        for a, b in zip(REGION.finditer(old), REGION.finditer(new)):
            if a.group() != b.group():
                bad += 1
                print(f"{name}: {a.group(1)} is out of date\n  has:    {a.group(2).strip()}\n  should: {b.group(2).strip()}")
        for problem in unmarked(new, name) if name != FILES[2] else []:
            bad += 1
            print(f"{name}: {problem}")
    if args.check:
        print(f"{used} regions, {bad} problems" + ("; run python tools/render_numbers.py" if bad else ""))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
