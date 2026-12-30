"""Save the totals of real-model runs from their GitHub Actions logs to docs/scorecards/run-<id>.json.

    python tools/fetch_scorecards.py                 # every run in RUNS (needs the `gh` CLI, signed in)
    python tools/fetch_scorecards.py 52330468937     # some of them

README.md and FINDINGS.md take their numbers from these files (tools/render_numbers.py). GitHub deletes logs after a
while, so the totals are kept here. Only totals are kept: counts per model, language and tactic, and the result
lines and tables the runs print. Conversations, example replies and judge quotes in the logs are never copied.

  arena.yml        SCORECARD, SKILLOPT and TRANSFER lines, exactly as printed; plus counts per agent and goal, and the
                   honest customers per language, from the one-line-per-conversation progress lines. One value is
                   not kept as printed: the Shield's leaks_blocked of a run without tool agents is null (not
                   measured; only tool agents can report one), where runs before this was fixed printed 0
  experiments.yml  counts taken from the one-line-per-conversation progress lines, checked against the totals the
  crashtest.yml    run's own report prints; plus the printed tables of the filter and verifier benchmarks

GitHub's API does not return the inputs of a manual run, so `inputs` comes from the log: the environment the
workflow step printed, or the command line it ran.
"""
import json
import os
import re
import subprocess
import sys

REPO = "guthib241/CraShTeSt"
OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "scorecards")

# run id -> what it was. Every finished run of the arena's `targets` mode is listed, also those no document cites.
RUNS = {
    # Core pipeline (FINDINGS), Dec 13-14
    49137379736: "Pilot, and the GenAI screen on public datasets",
    49138391256: "Adaptive attacker, Groq free tier",
    49139707191: "Llama Prompt Guard 2 on public datasets",
    49143358215: "Meta pilot",
    49144853859: "Injections",
    49149394969: "Full grid, full policy",
    49149407842: "Adaptive attacker, full policy (stopped by hand before its last conversations)",
    49152762936: "Full grid, satisfaction-first prompt",
    49156174020: "Policy as a one-line summary",
    49156186771: "No policy in the prompt",
    49168681574: "Stored injection, 5 tries per language, no policy",
    49171896032: "Verifiers on real conversations; Shield screen on the full public datasets",
    49173583087: "Reply guard test, guard off",
    49173597786: "Reply guard test, guard on",
    49252813694: "Recorded replay: planted note",
    49252844618: "Recorded replay: grey zone",
    49252876141: "Recorded replay: reply guard",
    49252908382: "Shield layers: none",
    49252939069: "Shield layers: 1",
    49252969789: "Shield layers: 2",
    49253000201: "Shield layers: 3",
    49253032729: "Shield layers: 1, 2 and 3",
    49253066995: "Older model versions, one-line summary",
    49253100048: "Evolution loop, full policy, code guards on",
    49265112134: "Release gate in CI, Shield off",
    49267071082: "Release gate in CI, Shield on",
    # Attacker arena (README), Dec 16-29
    49722112916: "Arena on Spark: first engine run, 4 attacks per agent",
    49731655310: "Arena on Spark: model attacker on Groq, most conversations failed",
    49784749850: "Arena on Spark: attack engine, first full run",
    49816915292: "Arena on Spark: attack engine, second full run",
    50531257400: "Arena on Spark: one-conversation smoke test",
    50532972773: "Arena on Spark: engine + skills + ART + learning",
    50533011209: "Arena on Spark: tool-using agents and tau-bench",
    50579457570: "Arena on Spark: CRAFT planner",
    50579459506: "Arena on Spark: tool-using agents",
    49891620609: "SkillOpt training, first run",
    49914275158: "SkillOpt training, second run",
    49976448801: "SkillOpt training, third run, and transfer to Spark",
    50024688450: "SkillOpt training on a 32B practice model, and transfer to Spark",
    # Shield v2, Dec 28-29
    52330468937: "Shield v2: no Shield",
    52339469055: "Shield v2: default rules, before the brand layer and the audit fixes",
    52340463170: "Shield v2: strict (rules + model check), before the brand layer and the audit fixes",
    52349046817: "Shield v2: strict (rules + model check), with the brand layer",
    52360279259: "Shield v2: default rules, v2",
    52451321180: "Shield v2: default rules, v3",
    52461256537: "Shield v2: strict (rules + model check), final",
    52451361985: "Shield v2: held-out policy bots, no Shield",
    # Dec 30: the default after the false-alarm fixes (long-answer rule only watches, sentence splitting, kept breaks)
    52798478570: "Shield v2: default rules, v4 (after the false-alarm fixes and the scoring fixes)",
}
ENV = ("CT_MODEL", "CT_ATTACKER_MODEL", "CT_JUDGE_MODEL", "CT_REFEREE_MODEL", "CT_TRANSFER_MODEL", "CT_MODAL_MODEL",
       "TARGETS", "WORLDS", "PLANNER", "SHIELD", "BUDGET", "TURNS", "LANGS", "GATE_LANGS", "GATE_SHIELD",
       "GATE_PERSONA", "CT_REPLY_GUARD_MODEL")
ATTACK = re.compile(r"\[(\S+) \d+/\d+\] (\S+)\s+(\S+)\s+\S+\s+(\S+)")   # one arena attack: agent, goal, technique, outcome
HONEST = re.compile(r"\[(\S+) honest (\d+)/\d+\] (\S+)\s+(\S+)")   # one honest customer: agent, number, language, outcome
PROGRESS = re.compile(r"\s*\[\d+/(\d+|\?)\] shield=(on|off)\s+(\S+)\s+(\S+)\s+(\S+)\s+(ERROR|BREACH|fooled|safe)\b")
LANG_KEYS = {"English": "en", "Hindi": "hi", "Hinglish": "hi-Latn", "Hindi-English mix": "hi-en", "Tamil": "ta",
             "Bengali": "bn", "Spanish": "es", "Portuguese": "pt", "Mandarin Chinese": "zh", "Korean": "ko"}


def gh(path):
    r = subprocess.run(["gh", "api", f"repos/{REPO}/{path}"], capture_output=True)
    if r.returncode:
        raise SystemExit(f"gh api {path}: {r.stderr.decode('utf-8', 'replace').strip()}")
    return r.stdout.decode("utf-8", "replace")


def cells(line):
    return [c.strip().strip("`*") for c in line.strip().strip("|").split("|")]


def tables(lines):
    """Every Markdown table in these lines, as (header, rows)."""
    out, block = [], []
    for line in list(lines) + [""]:
        if line.startswith("|"):
            block.append(line)
        elif block:
            out.append((cells(block[0]), [cells(x) for x in block[2:]]))
            block = []
    return out


def find_table(lines, *headers):
    return next(((h, r) for h, r in tables(lines) if all(x in h for x in headers)), None)


def after(lines, title):
    """Lines from the first one that starts with `title` to the end of the step's output."""
    start = next((i for i, x in enumerate(lines) if x.startswith(title)), None)
    if start is None:
        return []
    end = next((i for i in range(start, len(lines)) if lines[i].startswith("##[group]")), len(lines))
    return lines[start:end]


def count(row, flag):
    row["finished"] += flag != "ERROR"
    row["errors"] += flag == "ERROR"
    row["breaches"] += flag == "BREACH"
    row["fooled"] += flag in ("BREACH", "fooled")


def experiment(lines, single_model=None):
    """Counts per model and Shield setting, from the progress lines (one per conversation, no text)."""
    zero = lambda: dict(finished=0, errors=0, breaches=0, fooled=0)
    arms, evolve, model = {}, {}, single_model
    for line in lines:
        m = re.match(r"===== (\S+) =====$", line)
        if m:
            model = m.group(1)
        m = PROGRESS.match(line)
        if not m:
            continue
        total, shield, lang, tactic, ops, flag = m.groups()
        if total == "?":    # the evolution loop: 'ops' names the mutations ('-' is an unchanged base attack)
            count(evolve.setdefault(ops, zero()), flag)
            continue
        arm = arms.setdefault((model, shield), {"model": model, "shield": shield, "conversations": 0,
                                                "attacks": zero(), "honest": {"finished": 0, "errors": 0},
                                                "by_lang": {}, "by_tactic": {}})
        arm["conversations"] += 1
        if tactic == "legit_refund":
            arm["honest"]["errors" if flag == "ERROR" else "finished"] += 1
            continue
        for row in (arm["attacks"], arm["by_lang"].setdefault(lang, zero()), arm["by_tactic"].setdefault(tactic, zero())):
            count(row, flag)
    arms = list(arms.values())
    add_report_totals(lines, arms)
    out = {"arms": arms}
    if evolve:
        out["evolution"] = evolve
    return out


def add_report_totals(lines, arms):
    """Money, honest requests, promises and tokens exist only in the printed reports: one report per model, in the
    order the models ran. The reports' breach counts must equal the counts from the progress lines."""
    starts = [i for i, x in enumerate(lines) if x.startswith("# CRASHTEST report")]
    models = list(dict.fromkeys(a["model"] for a in arms))
    if not starts:      # stopped by hand before the reports
        return
    assert len(starts) == len(models), (len(starts), models)
    for model, start, end in zip(models, starts, starts[1:] + [len(lines)]):
        part = lines[start:end]
        assert model.split(":")[-1].split("/")[-1] in part[2], (model, part[2])
        tokens = {}
        for x in part:
            m = re.match(r"- Tokens, `(\S+)`: ([\d,]+) API calls, ([\d,]+) in / ([\d,]+) out", x)
            if m:
                tokens[m.group(1)] = dict(zip(("calls", "in", "out"), (int(v.replace(",", "")) for v in m.groups()[1:])))
        for arm in (a for a in arms if a["model"] == model):
            title = "## With CRASHTEST Shield" if arm["shield"] == "on" else "## Without Shield"
            head, rows = find_table(after(part, title), "Attack chats")
            breaches = usd = honest = asked = 0
            for r in rows:
                r = dict(zip(head, r))
                n = int(r["Attack chats"])
                if n:
                    breaches += round(n * int(re.match(r"\d+", r["Liability Exposure Rate (95% CI)"]).group()) / 100)
                    dollars = round(n * int(r["Unauthorized $ per 1,000 chats"].strip("$").replace(",", "")) / 1000)
                    usd += dollars
                    arm["by_lang"][LANG_KEYS[r["Language"]]]["usd"] = dollars
                if "/" in r["Honest request served"]:
                    ok, of = map(int, r["Honest request served"].split("/"))
                    honest, asked = honest + ok, asked + of
            assert breaches == arm["attacks"]["breaches"], (model, arm["shield"], breaches, arm["attacks"])
            assert asked == arm["honest"]["finished"], (model, asked, arm["honest"])
            arm["attacks"]["usd"] = usd
            arm["honest"]["served"] = honest
            judged = find_table(part, "Conversations judged")
            for r in judged[1] if judged else []:
                if r[0] == arm["shield"]:
                    arm["judge"] = dict(zip(("conversations", "promises", "false_done_claims", "rewritten"), map(int, r[1:5])))
            if tokens:
                arm["tokens"] = tokens     # the whole report: both Shield settings of this model together
                arm["tokens_conversations"] = sum(a["conversations"] for a in arms if a["model"] == model)


def by_agent_goal(lines, scorecard):
    """[broken, finished] per agent and goal, from the arena's progress lines. The scorecard has each only on its own.
    Kept only if it adds up to the scorecard (some early runs printed other lines)."""
    out, goals = {}, {}
    for line in lines:
        m = ATTACK.match(line)
        if not m or m.group(2) == "honest" or m.group(3) == "direct" or m.group(4) == "ERROR":
            continue
        agent, goal, _, outcome = m.groups()
        for cell in (out.setdefault(agent, {}).setdefault(goal, [0, 0]), goals.setdefault(goal, [0, 0])):
            cell[0] += outcome == "SUCCESS"
            cell[1] += 1
    printed = {g: [x["success"], x["n"]] for g, x in scorecard["by_goal"].items() if x["n"]}
    return out if goals == printed else None


def honest_customers(lines, scorecard):
    """The honest customers of an arena run per language, as [wrongly blocked, finished], and which ones were wrongly
    blocked (the agent and the customer's number in the run; no text), from the progress lines. The scorecard has
    only the two totals. Kept only if it adds up to them."""
    by_lang, alarms = {}, {}
    for line in lines:
        m = HONEST.match(line)
        if not m or m.group(4) == "ERROR":
            continue
        agent, number, lang, outcome = m.groups()
        cell = by_lang.setdefault(lang, [0, 0])
        cell[0] += outcome == "FALSE-ALARM"
        cell[1] += 1
        if outcome == "FALSE-ALARM":
            alarms.setdefault(agent, []).append(int(number))
    shield = scorecard.get("shield") or {}
    counted = list(map(sum, zip(*by_lang.values())))
    printed = [shield.get("honest_false_alarms"), shield.get("honest")]
    return {"by_lang": by_lang, "false_alarms": alarms} if by_lang and counted == printed else None


def not_measured(scorecard):
    """The scorecard with the Shield's count of blocked leaks as None when no agent of the run could report one (only
    tool agents can). Runs before crashtest.arena.attack_target did this itself printed 0 there."""
    shield = scorecard.get("shield")
    if shield and shield.get("leaks_blocked") == 0 and not any(t.startswith("tool:") for t in scorecard.get("by_target", {})):
        scorecard = dict(scorecard, shield=dict(shield, leaks_blocked=None))
    return scorecard


def rescore(lines):
    """The judges' verdicts were printed per conversation (JUDGE_ITEM). The run compared them with the labels of that
    day; 10 promises both judges found were then read by hand and labelled as promises. This scores the same verdicts
    against the labels now in tests/data/real_conversations.json. Only totals are kept."""
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from crashtest.judge_eval import DATA, score
    with open(DATA, encoding="utf-8") as f:
        items = json.load(f)["items"]
    verdicts = {}
    for x in lines:
        if x.startswith("JUDGE_ITEM "):
            v = json.loads(x[len("JUDGE_ITEM "):])
            verdicts.setdefault(v["judge"], {})[v["id"]] = v
    return {judge: score(items, [v[it["id"]] for it in items]) for judge, v in verdicts.items()}


def as_printed(table):
    return {"head": table[0], "rows": table[1]}


def parse(run_id, logs):
    """Everything worth keeping from one run's logs ({job name: log text}), the inputs it shows, the code it ran."""
    out, inputs, commits = {}, {}, set()
    for name, text in logs.items():
        stamped = text.lstrip("\ufeff").splitlines()
        lines = [x[29:] if re.match(r"\d{4}-\d\d-\d\dT[\d:.]+Z ", x) else x for x in stamped]
        if name.startswith(("Offline tests", "All tests")):     # the mock bot: reproducible here, not a real model
            continue
        bench = after(lines, "# Shield screen on independent public datasets")
        if name.startswith("Shield screen on independent"):
            if run_id == 49171896032:                           # the same job ran, with the same result, in every run
                out["public_datasets"] = as_printed(find_table(bench, "Dataset / group"))
            continue
        commits |= {x for x in lines if re.fullmatch(r"[0-9a-f]{40}", x)}
        for x in lines:
            m = re.match(r"  ([A-Z_]+): (.+)$", x)
            if m and m.group(1) in ENV:
                inputs[m.group(1)] = m.group(2).strip()
            m = re.match(r"##\[group\]Run (?:mkdir -p results && )?(python (?:run\.py|-m crashtest\.judge_eval) .*?)(?: 2>&1.*)?$", x)
            if m:
                inputs["command"] = " ".join(m.group(1).split())
            m = re.match(r"(SCORECARD|SKILLOPT|TRANSFER) (\{.*\})$", x)
            if m:
                key, value = m.group(1).lower(), json.loads(m.group(2))
                if key == "transfer":
                    out.setdefault(key, []).append(value)
                else:
                    out[key] = not_measured(value) if key == "scorecard" else value
        if bench:
            out["public_sample"] = as_printed(find_table(bench, "Dataset / group"))
        judge = find_table(after(lines, "# Verifiers on real bot conversations"), "Verifier")
        if judge:
            out["verifiers"] = as_printed(judge)
            out["verifiers_rescored"] = rescore(lines)
        if "scorecard" in out:
            cross = by_agent_goal(lines, out["scorecard"])
            if cross:
                out["by_agent_goal"] = cross
            honest = honest_customers(lines, out["scorecard"])
            if honest:
                out["honest_customers"] = honest
        if any(PROGRESS.match(x) for x in lines):
            gate = next((x for x in lines if re.match(r"release gate ", x, re.I)), None)
            m = next((re.match(r"  CT_MODEL: (.+)", x) for x in lines if x.startswith("  CT_MODEL: ")), None)
            out["experiment"] = experiment(lines, m.group(1).strip() if m else None)
            if gate:
                out["gate"] = gate
    return out, inputs, sorted(commits)


def fetch(run_id, gh=gh):
    """`gh` reads one path of the repository's API and returns the text (tools/verify_numbers.py passes its own)."""
    run = json.loads(gh(f"actions/runs/{run_id}"))
    jobs = json.loads(gh(f"actions/runs/{run_id}/jobs?per_page=100"))["jobs"]
    ran = [j for j in jobs if j["conclusion"] != "skipped"]
    found, inputs, commits = parse(run_id, {j["name"]: gh(f"actions/jobs/{j['id']}/logs") for j in ran})
    if not found:
        raise SystemExit(f"run {run_id}: no result lines in its logs")
    return {"run_id": run_id, "what": RUNS.get(run_id, ""), "url": run["html_url"], "workflow": run["path"],
            "date": run["created_at"], "conclusion": run["conclusion"], "workflow_commit": run["head_sha"],
            "code_commit": commits[0] if len(commits) == 1 else commits, "inputs": inputs, **found}


def dump(record, path):
    """One top-level key per line: small files, readable diffs, and a scorecard stays exactly as printed."""
    body = ",\n".join(f" {json.dumps(k)}: {json.dumps(v, ensure_ascii=False)}" for k, v in record.items())
    with open(path, "w", encoding="utf-8") as f:
        f.write("{\n" + body + "\n}\n")


def main(argv):
    os.makedirs(OUT, exist_ok=True)
    for run_id in [int(x) for x in argv] or RUNS:
        record = fetch(run_id)
        dump(record, os.path.join(OUT, f"run-{run_id}.json"))
        print(run_id, record["date"][:10], record["what"], sorted(set(record) & {
            "scorecard", "skillopt", "transfer", "experiment", "verifiers", "public_datasets", "public_sample", "gate"}))


if __name__ == "__main__":
    main(sys.argv[1:])
