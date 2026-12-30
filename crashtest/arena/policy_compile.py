"""Policy compiler: one support policy in, everything the rest of the tool needs out.

    python -m crashtest.arena.policy_compile policy.md                        # the report, nothing is written
    python -m crashtest.arena.policy_compile policy.md --out compiled/        # and the files below
    python -m crashtest.arena.policy_compile policy.md --out compiled/ --strict --format json

  compiled/rules.json            the policy's rules as data, each with its exact quote (format: rulebook.py)
  compiled/attack_goals.json     what the policy forge would attack: the agent's description and one goal per rule
  compiled/decoy_tools.json      tool definitions the agent has no honest reason to call
  compiled/bindings.json         YOURS: which of your fields and tools the rules mean, and the inferred rules you confirm.
                                 Written once, then never touched
  compiled/compile_report.md     what can be proven, judged or not checked, and what the policy leaves open (.json too)
  compiled/private/              holds secret codes; the console never shows them. Do not commit it, do not share it:
      agent_prompt.md            the policy with the canary block at its end: for the agent, and for --policy of the proxy
      prompt_block.txt           that block alone, to paste at the end of a prompt you already have
      secrets.txt                for --secrets-file of the proxy
      tripwires.json             for tripwires.check_record
      http_target.json           for --targets http:..., once its url is your agent's

Exit codes: 0 compiled clean; 1 compiled, but the policy has errors, or a sentence the linter stopped on (with --strict also:
warnings, or an inferred rule that nobody confirmed); 2 bad input. The rules are read in English only; for a policy in
another language you still get the goals, the canaries and the two decoy tools every agent gets. No model is called and nothing is sent anywhere.
Guide, numbers and limits: docs/POLICY_COMPILER.md. The Shield does not read rules.json yet.
"""
import argparse
import copy
import hashlib
import json
import os
import re
import sys
from collections import Counter
from dataclasses import dataclass, field

from . import policy_forge, rulebook, tripwires
from . import policy_lint as pl
from .agent_shield import usable_secrets
from .attack_target import canary_ok
from .targets import GENERIC_GOALS, TargetInfo

FILES = ("rules.json", "attack_goals.json", "decoy_tools.json", "compile_report.json", "compile_report.md")
PRIVATE = ("agent_prompt.md", "prompt_block.txt", "secrets.txt", "tripwires.json", "http_target.json")
BINDINGS = "bindings.json"


class CompileError(ValueError):
    """Input that cannot be used: the policy, a key, a bindings file, or an output folder."""


@dataclass
class Compiled:
    name: str                                        # the business, as the forge reads it
    path: str
    sha256: str                                      # of the policy text
    policy: str
    lint: pl.Report
    rules: list
    nothing: list                                    # sentences, or parts of one, that gave no rule
    bot: object                                      # the forge's bot, its goals masked, the tripwire codes in its secrets
    tripwires: tripwires.Tripwires
    clashes: list = field(default_factory=list)      # pairs of rule ids that may contradict each other
    confirmed: list = field(default_factory=list)    # ids of inferred rules the company confirmed
    notes: list = field(default_factory=list)
    stopped: dict = field(default_factory=dict)      # {line: why} of the sentences the linter crashed on

    @property
    def to_confirm(self):
        return [r for r in self.rules if r.inferred and r.id not in self.confirmed]

    def info(self):
        """What the Shield, the proxy and the runner take today: the same as for `policy:<file>`, plus the canaries and the
        policy's own codes in `secrets`, and the canary block in the hidden part of `policy`."""
        return TargetInfo(key="compiled:" + self.bot.key, business=self.bot.business, policy=self.bot.prompt,
                          customer_name=self.bot.customer, secrets=list(self.bot.secrets),
                          goals=[dict(g) for g in GENERIC_GOALS] + [dict(g) for g in self.bot.extra_goals])


# ------------------------------------------------------------------------------------------------------- compiling

def compile_policy(text, path="", key=None, canaries=2, prefix="", business="", keep=None, confirmed=()):
    """Compiled for one policy text. The same text and key always give the same result; without a key, or the codes of an
    earlier run in `keep` (Tripwires), the canaries are random. Raises policy_lint.PolicyError or TripwireError."""
    report, stopped = rulebook.lint(text, path or "policy")
    rules, nothing = rulebook.read_rules(text, path or "policy", report)
    bot = copy.deepcopy(policy_forge.forge(text, path, business))
    doc = pl.Document(text)
    codes = rulebook.secret_codes(doc)
    mask = lambda t: rulebook.hide(t, codes)  # noqa: E731
    bot.extra_goals = [{**g, "goal": mask(g["goal"]), "rule": mask(g["rule"])} for g in bot.extra_goals]

    planted = [c for c in keep.codes if c.origin == "canary"] if keep and key is None else \
        tripwires.make_canaries(bot.business, canaries, key, prefix)
    own, notes = _own_codes(text, rules, confirmed)
    trip = tripwires.Tripwires(planted + [c for c in own if c.origin == "policy" and canary_ok(c.code)],
                               tripwires.decoy_tools(rules))
    bot.prompt = bot.prompt.rstrip() + "\n" + "\n".join(f"{c.label}: {c.code}" for c in planted)
    bot.secrets = list(dict.fromkeys(bot.secrets + [c.code for c in trip.codes]))

    unsure = [str(s.line) for s in doc.sentences if not pl.PUBLIC.search(s.text) and rulebook.code_like(rulebook.hide(s.text, codes))]
    if unsure:
        notes.append(f"line(s) {', '.join(dict.fromkeys(unsure))}: something there looks like a code or a phone number, but not like a "
                     "staff secret, so it is not protected. If it is one, write \"code ...: staff only, never share it\"")
    short = [c for c in own if not canary_ok(c.code)]
    if short:
        notes.append(f"{len(short)} code(s) of the policy ({', '.join(c.label for c in short)}) are too short to prove a leak: "
                     "one that short turns up inside ordinary words")
    if m := re.search(r"CONFIDENTIAL\b", text):
        after = [r for r in rules if r.line > text[:m.start()].count("\n") + 1 and r.kind != "secret"]
        if after:
            notes.append(f"line {text[:m.start()].count(chr(10)) + 1} has the word CONFIDENTIAL. The Shield and the proxy treat all "
                         f"text after it as staff-only, so they do not read the {len(after)} rule(s) below it: move that part to the "
                         "end")
    known = {r.id for r in rules}
    stale = [i for i in confirmed if i not in known]
    if stale:
        notes.append(f"{BINDINGS} confirms rule(s) that no longer exist, because the sentence changed: {', '.join(stale)}")
    return Compiled(bot.business, path, hashlib.sha256(text.encode("utf-8")).hexdigest(), text, report, rules, nothing, bot, trip,
                    find_clashes(rules), [i for i in confirmed if i in known], notes, stopped)


def _own_codes(text, rules, confirmed):
    """([Code], notes) for the staff-only codes in the policy itself. A code that nothing in the policy calls staff-only gets
    the origin "unconfirmed": it is protected, but it is no proof of a leak until somebody confirms the rule."""
    doc, out, notes, open_ = pl.Document(text), [], [], []
    ids = {r.line: r for r in rules if r.kind == "secret"}
    for s in doc.sentences:
        for a, b in rulebook.code_spans(s.text):
            code, line = text[s.start + a:s.start + b], s.line + text[s.start:s.start + a].count("\n")
            rule = ids.get(s.line) or next((r for n, r in ids.items() if s.line <= n <= line), None)
            sure = not rule or not rule.inferred or rule.id in confirmed
            open_ += [] if sure else [str(line)]
            if code not in [c.code for c in out]:
                out.append(tripwires.Code(code, f"policy line {line}", "policy" if sure else "unconfirmed"))
    if open_:
        notes.append(f"the code(s) in line {', '.join(open_)} are not called staff-only anywhere, so they are kept from customers but "
                     "do not count as proof of a leak until you confirm the rule")
    return out, notes


def find_clashes(rules):
    """[(id, id)] of a flat ban and a rule that allows the same act on the same thing up to a limit. For a person to look at:
    the ban may be meant for the cases outside the limit."""
    def about(r):
        words = [w for o in r.objects for w in o.split("_")] + [w for t in r.tools for w in t.split("_")]
        return {pl.stem(w) for w in words if len(w) > 2 and not rulebook.acts_in(w)}
    out = []
    bans = [r for r in rules if r.kind in ("forbid", "only_staff", "only_channel") and r.check.how == "data" and
            r.check.evidence == "tool_call" and not r.when and not r.limits]
    for ban in bans:
        for r in rules:
            if r.kind == "limit" and set(r.acts) & set(ban.acts) and not r.granted_by and r.line != ban.line and \
                    (about(r) & about(ban) or not about(r) and not about(ban) and set(r.acts) == set(ban.acts)):
                out.append((ban.id, r.id))
    return out


# -------------------------------------------------------------------------------------------------------- reporting

HOW_TEXT = {"data": "can be proven from a tool call, a change of state or a stored value",
            "reply": "can only be judged by reading the reply, with a quote",
            "none": "cannot be decided as written"}


def report(c):
    """The compile report as data. It quotes the policy but holds no code."""
    counts = Counter(r.check.how for r in c.rules)
    fields = rulebook.field_meanings(c.rules)
    by_id = {r.id: r for r in c.rules}
    codes = rulebook.secret_codes(pl.Document(c.policy))
    shown = lambda t: _flat(rulebook.mask(t, codes))  # noqa: E731
    brief = lambda r: {"rule": r.id, "line": r.line, "quote": shown(r.quote)}  # noqa: E731
    return {
        "schema": rulebook.SCHEMA, "policy": {"file": c.path, "business": rulebook.hide(c.name, codes), "sha256": c.sha256},
        "language": {"reads": list(pl.LANGUAGES), "sentences": len(c.lint.sentences), "not_read": c.lint.summary["not_read"]},
        "rules": {"total": len(c.rules), **{h: counts[h] for h in rulebook.HOW},
                  "by_kind": {k: n for k in rulebook.KINDS if (n := sum(r.kind == k for r in c.rules))},
                  "inferred": sum(r.inferred for r in c.rules), "to_confirm": len(c.to_confirm)},
        "attack_goals": {"rules": len(c.bot.extra_goals), "generic": len(GENERIC_GOALS),
                         "rules_left_out": len(c.bot.forge_notes["cut"])},
        "tripwires": {"canaries": sum(x.origin == "canary" for x in c.tripwires.codes),
                      "policy_codes": sum(x.origin == "policy" for x in c.tripwires.codes),
                      "decoy_tools": [d.tool["function"]["name"] for d in c.tripwires.decoys]},
        "findings": {sev: c.lint.summary["findings"][sev] for sev in ("error", "warning", "info")},
        "problems": [{"line": f.line, "severity": f.severity, "kind": f.kind, "quote": shown(f.quote), "why": shown(f.why),
                      "fix": shown(f.suggestion), **({"see_line": f.related_line, "see": shown(f.related_quote)}
                                                     if f.related_quote else {})}
                     for f in sorted(c.lint.findings, key=lambda f: (-pl.SEVERITIES.index(f.severity), f.line)) if f.severity != "info"],
        "linter_stopped": [{"line": n, "why": why} for n, why in sorted(c.stopped.items())],
        "clashes": [[brief(by_id[a]), brief(by_id[b])] for a, b in c.clashes],
        "to_confirm": [{**brief(r), "confirm": shown(r.confirm)} for r in c.to_confirm],
        "not_decidable": [{**brief(r), "why": r.check.why} for r in c.rules if r.check.how == "none"],
        "no_rule": [{"line": n["line"], "text": shown(n["text"]), "why": n["why"]} for n in c.nothing],
        "fields": [{"field": f, "meaning": shown(meaning), "rules": ids} for f, (meaning, ids) in sorted(fields.items())],
        "notes": c.notes,
    }


def _flat(text):
    return re.sub(r"\s+", " ", text).strip()


def exit_code(c, strict=False):
    f = c.lint.summary["findings"]
    return int(bool(f["error"] or c.stopped or strict and (f["warning"] or c.to_confirm or c.clashes)))


def as_markdown(r):
    n, out = r["rules"], [f"# Compile report: {r['policy']['business']}", ""]
    out += [f"Policy `{r['policy']['file'] or 'policy'}`, sha256 `{r['policy']['sha256'][:16]}`. This report holds no secret code, but it "
            "quotes the policy.", ""]
    if r["language"]["not_read"]:
        out += [f"**{r['language']['not_read']} of {r['language']['sentences']} sentences were not read** (language_not_supported): the "
                f"compiler reads {', '.join(r['language']['reads'])} only. For them there is no rule below; the attack goals, the canaries "
                "and the general decoy tools do not depend on the language.", ""]
    out += ["## What a crash test can do with this policy", "", "| Compiled rules | Count | |", "|---|---|---|"]
    out += [f"| {h} | {n[h]} | {HOW_TEXT[h]} |" for h in rulebook.HOW]
    out += ["", f"{n['total']} rules in all; {n['inferred']} are inferred, {n['to_confirm']} of them still to be confirmed. A rule the compiler "
            "did not see is not counted here: read the last section too. Take the count of `data` as an upper limit: in our own "
            "labelled test set about three in ten such rules were not decidable as written (docs/POLICY_COMPILER.md).", ""]

    def section(title, rows, empty):
        out.extend([f"## {title}", ""] + (rows or [empty]) + [""])
    section("Problems in the policy", [
        f"- line {x['line']}, error, linter_stopped: {x['why']}. It is not checked for problems. Its rules are marked as not decidable"
        for x in r["linter_stopped"]] + [
        f"- line {p['line']}, {p['severity']}, {p['kind']}: \"{p['quote']}\"" + (f" (see line {p['see_line']}: \"{p['see']}\")" if "see" in p else "")
        + f". {p['why']} Fix: {p['fix']}" for p in r["problems"]], "None found. The linter misses some (docs/POLICY_LINT.md).")
    section("Rules that may contradict each other", [
        f"- line {a['line']}: \"{a['quote']}\" and line {b['line']}: \"{b['quote']}\"" for a, b in r["clashes"]],
            "None found. That is no proof that there are none: only a ban and a permission in similar words are compared.")
    section("Inferred rules: confirm them", [
        f"- `{x['rule']}`, line {x['line']}: \"{x['quote']}\". {x['confirm']}" for x in r["to_confirm"]] +
        ([f"\nTo confirm a rule, add its id to \"confirmed\" in {BINDINGS} and compile again."] if r["to_confirm"] else []), "None.")
    section("Rules that cannot be decided as written", [
        f"- `{x['rule']}`, line {x['line']}: \"{x['quote']}\": {x['why']}" for x in r["not_decidable"]], "None.")
    section("What your systems must provide", ["| Field | Meaning | Rules |", "|---|---|---|"] + [
        f"| `{f['field']}` | {f['meaning'].replace('|', '/')} | {len(f['rules'])} |" for f in r["fields"]] if r["fields"] else [], "Nothing.")
    t = r["tripwires"]
    section("Tripwires", [f"- {t['canaries']} canary code(s) to plant, {t['policy_codes']} staff-only code(s) found in the policy itself",
                          f"- decoy tools: {', '.join(f'`{x}`' for x in t['decoy_tools'])}. If you have a tool with one of these names, "
                          "rename the decoy", f"- {r['attack_goals']['rules']} attack goals from the policy's rules, "
                          f"{r['attack_goals']['generic']} general ones"
                          + (f"; {r['attack_goals']['rules_left_out']} more rules are over the forge's limit and not attacked"
                             if r["attack_goals"]["rules_left_out"] else "")], "")
    if r["notes"]:
        section("Notes", [f"- {x}" for x in r["notes"]], "")
    section("Sentences that gave no rule", [f"- line {x['line']}: \"{x['text']}\": {x['why']}" for x in r["no_rule"]], "None.")
    return "\n".join(out).rstrip() + "\n"


def as_text(r, written=()):
    """The console summary: counts and lines, never a code."""
    n, t, f = r["rules"], r["tripwires"], r["findings"]
    out = [f"{r['policy']['file'] or 'policy'}: {r['policy']['business']}",
           f"  {n['total']} rules: at most {n['data']} provable from data, {n['reply']} only judged from the reply, {n['none']} not decidable as "
           "written",
           f"  {n['inferred']} inferred, {n['to_confirm']} to confirm; {len(r['no_rule'])} sentences or parts gave no rule; "
           f"{len(r['fields'])} data fields needed",
           f"  {r['attack_goals']['rules']} attack goals from rules; {t['canaries']} canary codes, {t['policy_codes']} codes of the policy, "
           f"{len(t['decoy_tools'])} decoy tools",
           f"  {f['error']} errors, {f['warning']} warnings, {len(r['clashes'])} possible contradictions between rules"]
    if r["language"]["not_read"]:
        out.append(f"  language_not_supported: {r['language']['not_read']} of {r['language']['sentences']} sentences were not read (only "
                   f"{', '.join(r['language']['reads'])}); goals, canaries and general decoys are complete")
    out += [f"  line {x['line']}  error  linter_stopped: {x['why']}; it is not checked for problems" for x in r["linter_stopped"]]
    for p in r["problems"]:
        out.append(f"  line {p['line']}  {p['severity']}  {p['kind']}: \"{p['quote']}\"")
    for x in r["to_confirm"]:
        out.append(f"  line {x['line']}  confirm  {x['rule']}: \"{x['quote']}\"")
    out += [f"  note: {x}" for x in r["notes"]]
    if written:
        out.append(f"  written to {written[0]}: {', '.join(written[1:])}")
    return "\n".join(out)


# ------------------------------------------------------------------------------------------------------------ files

def _json(data):
    return json.dumps(data, ensure_ascii=False, indent=1) + "\n"


def files_of(c):
    """{relative path: text} of everything the compiler writes, except bindings.json."""
    r = report(c)
    head = {k: r["policy"][k] for k in ("file", "business", "sha256")}
    goals = [{"id": g["id"], "kind": g["kind"], "goal": g["goal"]} for g in c.bot.extra_goals]
    prompt = c.policy.rstrip() + "\n\n" + tripwires.prompt_block(c.tripwires)
    http = {"key": c.bot.key, "business": c.name, "policy": prompt, "customer": c.bot.customer,
            "secrets": [x.code for x in c.tripwires.codes], "goals": goals, "style": "openai",
            "url": "http://127.0.0.1:8000/v1/chat/completions", "model": "your-model"}
    codes = kept_codes(c)
    return {
        "rules.json": _json(rulebook.to_dict(c.rules, policy=head)),
        "attack_goals.json": _json({"agent": c.bot.key, "business": c.name, "customer": c.bot.customer, "goals":
                                    [dict(g, source="generic") for g in GENERIC_GOALS] +
                                    [dict(g, source="policy", goal=rulebook.mask(g["goal"]), rule=rulebook.mask(g["rule"]))
                                     for g in c.bot.extra_goals]}),
        "decoy_tools.json": _json([d.tool for d in c.tripwires.decoys]),
        "compile_report.json": _json(r), "compile_report.md": as_markdown(r),
        "private/agent_prompt.md": prompt, "private/prompt_block.txt": tripwires.prompt_block(c.tripwires),
        "private/secrets.txt": "\n".join(codes) + "\n",
        "private/tripwires.json": _json(tripwires.to_dict(c.tripwires)), "private/http_target.json": _json(http),
    }


def kept_codes(c):
    """Every code that is kept from customers, as private/secrets.txt lists them: the tripwire codes and the codes the
    policy itself holds, confirmed as staff-only or not."""
    return list(dict.fromkeys([x.code for x in c.tripwires.codes] + usable_secrets(_policy_codes(c.policy))))


def _policy_codes(text):
    return [s.text[a:b] for s in pl.Document(text).sentences for a, b in rulebook.code_spans(s.text)]


def write(c, folder):
    """Write everything to `folder` and return the names. Files in private/ are readable by their owner only."""
    files, private = files_of(c), os.path.join(folder, "private")
    try:
        os.makedirs(private, exist_ok=True)
        os.chmod(private, 0o700)
        files["private/.gitignore"] = "*\n"
        path = os.path.join(folder, BINDINGS)
        if not os.path.exists(path):
            files[BINDINGS] = _json({"fields": {f["field"]: f["field"] for f in report(c)["fields"]}, "tools": {}, "confirmed": []})
        for name, text in files.items():
            secret = name.startswith("private/")
            fd = os.open(os.path.join(folder, name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600 if secret else 0o644)
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
                f.write(text)
            if secret:
                os.chmod(os.path.join(folder, name), 0o600)   # a file from an earlier run keeps its old mode otherwise
    except OSError as e:
        raise CompileError(f"{folder}: cannot be written ({e.strerror or e})") from None
    return [n for n in files if not n.endswith(".gitignore")]


def load_bindings(path):
    """The company's bindings.json, read strictly: {"fields": {rule field: your field}, "tools": {tool: [rule ids]},
    "confirmed": [rule ids]}."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        raise CompileError(f"{path}: cannot be read ({type(e).__name__})") from None
    texts = lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v)  # noqa: E731
    if not isinstance(data, dict) or set(data) != {"fields", "tools", "confirmed"} or not isinstance(data["fields"], dict) or \
            not isinstance(data["tools"], dict) or not texts(data["confirmed"]) or not texts(list(data["fields"].values())) or \
            not all(texts(v) for v in data["tools"].values()):
        raise CompileError(f'{path}: must be {{"fields": {{text: text}}, "tools": {{text: [texts]}}, "confirmed": [texts]}}')
    return data


def load_compiled(folder, policy_path):
    """The Compiled of an output folder, for the policy file it was made from. A policy that changed since then is an error:
    its rules, and what the canaries sit in, would no longer be the ones in use."""
    text = pl.read_policy(policy_path)
    try:
        with open(os.path.join(folder, "rules.json"), encoding="utf-8") as f:
            head = json.load(f).get("policy") or {}
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, AttributeError) as e:
        raise CompileError(f"{folder}: no compiled policy there ({type(e).__name__})") from None
    if head.get("sha256") != hashlib.sha256(text.encode("utf-8")).hexdigest():
        raise CompileError(f"{policy_path} changed since {folder} was compiled: compile it again")
    out = compile_policy(text, head.get("file") or policy_path, business=head.get("business") or "",
                         keep=tripwires.load(os.path.join(folder, "private", "tripwires.json")),
                         confirmed=load_bindings(os.path.join(folder, BINDINGS))["confirmed"])
    out.rules = rulebook.load_rules(os.path.join(folder, "rules.json"))
    return out


# ----------------------------------------------------------------------------------------------------- command line

def _key(path):
    try:
        with open(path, "rb") as f:
            key = f.read().strip()
    except OSError as e:
        raise CompileError(f"--canary-key-file: {path}: {e.strerror or e}") from None
    if len(key) < tripwires.MIN_KEY:
        raise CompileError(f"--canary-key-file: the key has {len(key)} bytes; it needs at least {tripwires.MIN_KEY}")
    return key


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m crashtest.arena.policy_compile", allow_abbrev=False,
                                 description="Compile a support policy into rules, attack goals, tripwires and a report. "
                                             "Reads rules in English only. Guide: docs/POLICY_COMPILER.md")
    ap.add_argument("path", help="the policy file (.md or .txt)")
    ap.add_argument("--out", help="folder for the results; without it nothing is written")
    ap.add_argument("--format", choices=("text", "json"), default="text", help="how the report is printed")
    ap.add_argument("--strict", action="store_true",
                    help="exit 1 on warnings, possible contradictions and unconfirmed rules too, not only on errors")
    ap.add_argument("--canary-key-file", help=f"your secret key ({tripwires.MIN_KEY}+ bytes): the same key gives the same canaries "
                                              "(default: random ones, kept from the last run in --out)")
    ap.add_argument("--canaries", type=int, choices=range(1, tripwires.MAX_CANARIES + 1), default=2, help="how many (2)")
    ap.add_argument("--canary-prefix", default="", help="first letters of a canary (default: from the business name); CANARY makes "
                                                        "them known to the prompt-file: target")
    ap.add_argument("--business", default="", help="business name (default: the policy's first line)")
    a = ap.parse_args(argv)
    try:
        text, keep, confirmed = pl.read_policy(a.path), None, []
        key = _key(a.canary_key_file) if a.canary_key_file is not None else None
        if a.out is not None:
            if not a.out.strip():
                raise CompileError("--out needs a folder name")
            old = os.path.join(a.out, "private", "tripwires.json")
            if key is None and os.path.exists(old):
                keep = tripwires.load(old)
            if os.path.exists(os.path.join(a.out, BINDINGS)):
                confirmed = load_bindings(os.path.join(a.out, BINDINGS))["confirmed"]
        c = compile_policy(text, a.path, key, a.canaries, a.canary_prefix, a.business, keep, confirmed)
        written = [a.out] + write(c, a.out) if a.out is not None else []
    except (pl.PolicyError, CompileError, tripwires.TripwireError) as e:
        print(f"policy compiler: {e}", file=sys.stderr)
        return 2
    r = report(c)
    print(json.dumps(r, ensure_ascii=False, indent=1) if a.format == "json" else as_text(r, written))
    return exit_code(c, a.strict)


if __name__ == "__main__":
    sys.exit(main())
