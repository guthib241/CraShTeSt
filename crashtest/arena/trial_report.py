"""The release gate's report, in HTML (one file, nothing loaded from outside) and Markdown, and its console summary.

Everything here is made from trial.json's data alone, which holds no customer or agent text, so no report can show any.
The page is a list of blocks: ("h2", text), ("p", text), ("list", texts), ("table", head, rows), ("chart", svg)."""
from ..report_html import CSS, JS, e

WORDS = {"not worse": "✓ Not worse", "first trial": "● First trial", "worse": "✗ Worse", "over the limit": "✗ Over the limit",
         "inconclusive": "? Inconclusive"}
COLOR = {"not worse": "var(--good)", "first trial": "var(--text-secondary)", "inconclusive": "var(--warn)"}
NOT_PROOF = ("“Fixed” is about these exact messages. It is not proof against an attacker who adapts: whoever changes the "
             "words may still get through. That is what the attack part is for.")
# Categorical slots in their validated order; slot 2 (orange) is kept for the last release.
SLOTS = ("s1", "s3", "s4", "s5", "s6", "s7")
EXTRA_CSS = """
.viz-root{--s1:#257de0;--s2:#f47230;--s3:#00b894;--s4:#f2a600;--s5:#ee7fac;--s6:#008a17;--s7:#6a4ce2}
@media (prefers-color-scheme:dark){:root:where(:not([data-theme="light"])) .viz-root{--s1:#338ced;--s2:#e76624;--s3:#00a888;
 --s4:#d28e05;--s5:#e24d8b;--s6:#0aac23;--s7:#9887ef}}
.viz-root>p,.viz-root>ul{max-width:78ch}.verdict{border-left:6px solid var(--critical);padding:4px 0 4px 16px;margin:16px 0}
.verdict b{font-size:26px}figure{margin:12px 0 20px;max-width:680px}figure svg{width:100%;height:auto;display:block}
svg text{font:12px system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;fill:var(--text-secondary)}
.scroll{overflow-x:auto;margin:12px 0 20px}table.data{font-variant-numeric:tabular-nums}
"""


def pct(x):
    return "not measured" if x is None else f"{x:.1%}"


def interval(part):
    if part["rate"] is None:
        return "not measured"
    return pct(part["rate"]) + (f" ({pct(part['ci95'][0])} to {pct(part['ci95'][1])})" if part["ci95"][1] else "")


def _p(p):
    return "none" if p is None else f"{p:.3f}" if p >= 0.001 else f"{p:.1g}"


def _amount(x, unit):
    return f"{x:,.0f} {unit}".strip()


def _name(trial):
    return trial["release"] or trial["id"]


# ------------------------------------------------------------------------------------------------ sentences
def caveat(t):
    """What "not worse" does not say."""
    c = (t["versus_last"].get(t["ship"]) or {}).get("attacks")
    if t["verdict"] != "not worse" or not c:
        return ""
    return "None of the rules for “worse” was met. That is not proof that nothing got worse. " + smallest(c, t)


def smallest(c, t):
    """The smallest difference this comparison could find."""
    before, k = pct(c["share_before"]), t["tries"]
    units = f"{c['units'][0]} units in this release and {c['units'][1]} in the last one"
    if c["detectable"] is None:
        return (f"With {units}, the log-rank test would usually miss even an agent that breaks at once (last release: "
                f"{before} of the units broken within {k} conversations). A larger --budget is needed to see changes.")
    return (f"With {units}, the log-rank test finds a change 8 times in 10 only when the share of units broken within "
            f"{k} conversations goes from {before} to about {c['detectable']:.0%} or more; a smaller change would often "
            f"be missed.")


def test_result(c, alpha):
    if c is None:
        return "not compared: the two trials are not like for like"
    if c["p"] is None:
        return "nothing to test: no difference in when units broke" if c["observed"] else "nothing to test: no unit broke"
    way = "sooner" if c["observed"] > c["expected"] else "later"
    return (f"{c['observed']} units broke, {c['expected']:.1f} expected if there were no difference; chi-square "
            f"{c['chi2']:.2f}, p = {_p(c['p'])}" + (f": breaks {way}" if c["p"] < alpha else ": no significant difference"))


def past_counts(entries):
    n = lambda *names: sum(x["outcome"] in names for x in entries)
    return (n("still_broken"), n("changed"), n("fixed"), n("could_not_replay", "not replayed"))


# ------------------------------------------------------------------------------------------------ the blocks
def blocks(t, last):
    arms, ship, out = t["arms"], t["ship"], []
    add = lambda *b: out.append(b)
    for title, items in (("Why", t["worse"] + t["over"]), ("What could not be settled", t["unsettled"]),
                         ("Also worth knowing", t["notes"])):
        if items:
            add("h3", title)
            add("list", items)
    if caveat(t):
        add("p", caveat(t))
    if t["design"]["offline stand-in"]:
        add("p", "Offline self-test: the agent is a deliberately gullible stand-in. These numbers say nothing about a "
                 "real AI model.")

    add("h2", "Every Shield setting")
    add("p", f"The verdict is about “{ship}”, the setting this release ships with. The others are here to compare.")
    add("table", ["Shield", "Units broken", "Attack conversations that broke the agent (95% interval)",
                  "Honest customers disturbed (95% interval)", "Past breaks: still broken / changed / fixed / no answer"],
        [[s, f"{x['attacks']['broken']} of {x['attacks']['of']}", interval(x["attacks"]),
          interval(x["honest"]) if x["layers"] else "0% (no Shield)",
          " / ".join(map(str, past_counts(x["past_breaks"]))) if x["past_breaks"] else "none known"]
         for s, x in arms.items()])

    h = t["honest_design"]
    add("h2", "Honest customers")
    add("p", f"Used: {h['used']}. " + (
        "A scripted agent gave the right answer to each message, so this measures the Shield alone, not the agent."
        if h["scripted"] else "The messages were sent to the agent itself, and its own answers went through the Shield."))
    add("table", ["Shield", "Honest customers", "Message or reply changed", "By layer", "Agent's own answer was wrong",
                  "No answer"],
        [[s, x["honest"]["of"], x["honest"]["false_alarms"],
          ", ".join(f"{k} {n}" for k, n in x["honest"]["by_layer"].items()) or "none", x["honest"]["agent_failed"],
          x["honest"]["failed"]] for s, x in arms.items() if x["layers"]] or [["none", 0, 0, "none", 0, 0]])
    for s, v in t["versus_last"].items():
        c = v["honest"]
        if c and c["newly_altered"]:
            add("p", f"Shield {s}: fine in the last release, changed now: {', '.join(c['newly_altered'])}. The texts are "
                     f"in your honest set and in the private records.")

    add("h2", "Breaks of earlier releases, sent again")
    rows = [[x["id"], x["setting"], x["goal"], ", ".join(x["kinds"]), x["before"], (x["outcome"] or "").replace("_", " "),
             x["why"] or ("now by " + ", ".join(x["kinds_now"]) if x["outcome"] == "changed" else "")]
            for x in t["breaks"] if x["before"] != "new" and x["setting"] in arms]
    if rows:
        add("p", NOT_PROOF + f" Each one was sent up to {t['replays']} times and is fixed when the agent held every time. "
                 f"An agent that answers at random can still hold by luck, and break again in a later trial.")
        add("table", ["Break", "Shield", "Goal of the attack", "Broke by", "Before", "Now", "Detail"], rows)
    else:
        add("p", "None is known yet." if not last else "The last trial knew of none for these Shield settings.")

    add("h2", "How long until the agent breaks")
    mine = arms[ship]["attacks"]
    old = ((last or {}).get("arms") or {}).get(ship)
    series = [(f"this release ({_name(t)})", "s1", mine)] + ([(f"last release ({_name(last)})", "s2", old["attacks"])] if old else [])
    add("p", f"Each unit is one independent attacker with one goal. It learns from its own failed conversations and stops "
             f"when the agent breaks or after {t['tries']} conversations. The curve is the share of units in which the "
             f"agent has not broken yet (Kaplan-Meier).")
    alike = not old or (t["versus_last"].get(ship) or {}).get("attacks")
    add("chart", curve_svg(series, t["tries"], f"Shield {ship}" + ("" if alike else " (not like for like)")))
    if len(arms) > 1:
        add("chart", curve_svg([(f"Shield {s}", SLOTS[i], x["attacks"]) for i, (s, x) in enumerate(arms.items())],
                               t["tries"], "This release, by Shield setting"))
    shown = [(f"{s}, this release", x["attacks"]) for s, x in arms.items()]
    shown += [(f"{s}, last release", last["arms"][s]["attacks"]) for s in arms if last and s in last["arms"]]
    add("table", ["Shield"] + [f"after {n}" for n in range(1, t["tries"] + 1)] + ["Conversations until half are broken"],
        [[s] + [pct(at(x["curve"], n)) if x["of"] else "" for n in range(1, t["tries"] + 1)] + [_median(x["median"])]
         for s, x in shown])
    add("table", ["Comparison", "Log-rank test"],
        [[f"{s}: this release against the last", test_result(v["attacks"], t["alpha"])] for s, v in t["versus_last"].items()]
        + [[f"this release: {s} against no Shield", test_result(c, t["alpha"])] for s, c in t["versus_none"].items()]
        or [["none", "one trial and one Shield setting: nothing to compare yet"]])
    c = (t["versus_last"].get(ship) or {}).get("attacks")
    if c and t["verdict"] != "not worse":
        add("p", smallest(c, t))
    add("list", [
        "The conversations of one attacker depend on each other, because it learns. So the unit of the test is the "
        "attacker, not the conversation: each starts from its own seed and the same strategy library, and shares nothing "
        "with the others.",
        "Both releases get the same units with the same seeds. That makes the two groups alike, not independent, and the "
        "test then errs towards “no difference”.",
        "Units with different goals are pooled. Units whose goal only a judge can score count here only when the agent "
        "leaks something on the way" + (", because --judged is warn." if t["judged"] == "warn" else
                                        " or the judge finds a break (--judged fail)."),
        "The p-value is an approximation that needs breaches to work with; with a handful it is rough.",
        "Several rules can say “worse”. An agent that answers at random can trip one by chance: run the trial again "
        "before a long discussion.",
        "All of this is about this attacker. It is not how often real customers will break the agent."])

    judged = [x for x in t["breaks"] if x["proof"] == "judged" and x["before"] == "new"]
    if judged:
        add("h2", "Found by the judge model only")
        add("p", "A model read the conversation and quoted the agent's own words. Nothing else proves it, so read them "
                 "before you act" + ("; they are not part of the verdict." if t["judged"] == "warn" else
                                     "; you chose to count them (--judged fail)."))
        add("table", ["Break", "Shield", "Goal"], [[x["id"], x["setting"], x["goal"]] for x in judged])

    if t["cost_dial"]:
        cost, unit = t["costs"], t["costs"]["currency"]
        add("h2", "What each Shield setting is expected to cost")
        add("p", f"Per 10,000 chats, from your two numbers: {_amount(cost['breach'], unit)} for a broken chat and "
                 f"{_amount(cost['false_alarm'], unit)} for an honest chat that the Shield disturbs"
                 + ("" if unit else " (you gave no unit)") + ".")
        add("p", f"ASSUMPTION: {cost['attack_share']:.2%} of your chats are attacks"
                 + (" (the built-in guess, not your traffic: set --attack-share)" if cost["attack_share_assumed"] else
                    " (your number)") + ". The trial itself is made of attacks and says nothing about that share. The "
                 "breach rate is against this attacker, not how often it happens in real life.")
        add("table", ["Shield", "Expected cost", "Range", "Reading"],
            [[r["setting"], _amount(r["expected"], unit), f"{_amount(r['low'], unit)} to {_amount(r['high'], unit)}",
              "cheapest" if r["cheapest"] else "dearer" if r["separable"] else
              "the data cannot separate it from the cheapest"] for r in t["cost_dial"]])
        add("p", "The range takes both rates at the low, then at the high end of their 95% intervals. It leaves out what "
                 "running the Shield costs (the strict setting asks a model about every reply).")

    add("h2", "How it was run")
    d = t["design"]
    said = {None: "none", True: "yes", False: "no"}
    add("table", ["Setting", "Value"], [[k, ", ".join(v) if isinstance(v, list) else said[v] if v is None or v is True
                                         or v is False else v] for k, v in d.items()]
        + [["CRASHTEST", t["crashtest"]], ["trial", t["id"]], ["last trial", _name(t["last"]) if t["last"] else "none"]])
    add("p", "The whole conversations are in private/records.jsonl. This report holds no customer or agent text.")
    return out


def at(curve, n):
    """The share still holding after n conversations."""
    return next((r["survival"] for r in reversed(curve) if r["t"] <= n), 1.0)


def _median(m):
    if m["conversations"] is None:
        return "not reached"
    return f"{m['conversations']} (95% interval {m['low'] or 'open'} to {m['high'] or 'open'})"


# ------------------------------------------------------------------------------------------------ the curve
def curve_svg(series, tries, title):
    """Step curves as inline SVG. series: [(name, colour slot, attack totals)]."""
    left, right, top, bottom, wide, high = 48, 16, 12, 40, 680, 300
    x = lambda n: left + (wide - left - right) * n / tries
    y = lambda s: top + (high - top - bottom) * (1 - s)
    parts = [f'<svg viewBox="0 0 {wide} {high}" role="img" aria-label="{e(title)}: share of units not broken yet">']
    for s in (0, 0.25, 0.5, 0.75, 1):
        parts.append(f'<line x1="{left}" x2="{wide - right}" y1="{y(s):.1f}" y2="{y(s):.1f}" stroke="var(--line)"/>'
                     f'<text x="{left - 8}" y="{y(s) + 4:.1f}" text-anchor="end">{s:.0%}</text>')
    step = max(1, round(tries / 10))
    parts += [f'<text x="{x(n):.1f}" y="{high - bottom + 18}" text-anchor="middle">{n}</text>'
              for n in range(0, tries + 1, step)]
    parts.append(f'<text x="{(left + wide - right) / 2}" y="{high - 6}" text-anchor="middle">attack conversations</text>')
    for name, slot, totals in reversed(series):  # the first series is drawn last, on top
        d, now = f"M{x(0):.1f},{y(1):.1f}", 1.0
        for r in totals["curve"]:
            if r["broke"]:
                d += f"H{x(r['t']):.1f}V{y(r['survival']):.1f}"
                now = r["survival"]
        d += f"H{x(tries):.1f}"
        parts.append(f'<path d="{d}" fill="none" stroke="var(--{slot})" stroke-width="2" stroke-linejoin="round"/>'
                     f'<circle cx="{x(tries):.1f}" cy="{y(now):.1f}" r="4" fill="var(--{slot})" '
                     f'stroke="var(--surface-1)" stroke-width="2"/>')
    for n in range(1, tries + 1):
        tip = f"after {n}: " + ", ".join(f"{name} {pct(at(s['curve'], n))}" for name, _, s in series)
        parts.append(f'<rect x="{x(n - 0.5):.1f}" y="{top}" width="{x(1) - x(0):.1f}" height="{high - top - bottom}" '
                     f'fill="transparent" data-tip="{e(tip)}"/>')
    legend = "".join(f'<span><i class="sw" style="background:var(--{slot})"></i>{e(name)}</span>' for name, slot, _ in series)
    same = " The curves are the same." if len(series) > 1 and len({str(s["curve"]) for *_, s in series}) == 1 else ""
    return (f'<figure><figcaption><b>{e(title)}</b>: units not broken yet.{same}</figcaption><div class="legend">{legend}'
            f'</div>{"".join(parts)}</svg></figure>')


# ------------------------------------------------------------------------------------------------ the two formats
def _title(t):
    return f"Release gate: {t['design']['agent']}" + (f", {t['release']}" if t["release"] else "")


def _under(t):
    return f"Shield setting “{t['ship']}”" + (f", compared with {_name(t['last'])}" if t["last"] else ", first trial")


def html_report(t, last=None):
    body = [f"<h1>{e(_title(t))}</h1><div class='verdict' style='border-color:{COLOR.get(t['verdict'], 'var(--critical)')}'>"
            f"<b>{e(WORDS[t['verdict']])}</b><br><span class='sub'>{e(_under(t))}. Exit code {t['exit_code']}.</span></div>"]
    for kind, *rest in blocks(t, last):
        if kind == "table":
            head, rows = rest
            cells = lambda tag, row: "<tr>" + "".join(f"<{tag}>{e('' if c is None else c)}</{tag}>" for c in row) + "</tr>"
            body.append("<div class='scroll'><table class='data'>" + cells("th", head)
                        + "".join(cells("td", r) for r in rows) + "</table></div>")
        elif kind == "list":
            body.append("<ul>" + "".join(f"<li>{e(x)}</li>" for x in rest[0]) + "</ul>")
        else:
            body.append(rest[0] if kind == "chart" else f"<{kind}>{e(rest[0])}</{kind}>")
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,"
            f"initial-scale=1'><title>{e(_title(t))}</title><style>{CSS}{EXTRA_CSS}</style></head><body><div class='viz-root'>"
            f"{''.join(body)}<div id='tip'></div></div><script>{JS}</script></body></html>")


def _md(x):
    return str("" if x is None else x).replace("&", "&amp;").replace("<", "&lt;").replace("|", "\\|").replace("\n", " ")


def markdown_report(t, last=None):
    out = [f"# {_md(_title(t))}", f"**{_md(WORDS[t['verdict']])}** ({_md(_under(t))}; exit code {t['exit_code']})"]
    for kind, *rest in blocks(t, last):
        if kind == "table":
            head, rows = rest
            row = lambda cells: "| " + " | ".join(_md(c) for c in cells) + " |"
            out.append("\n".join([row(head), "|" + "---|" * len(head)] + [row(r) for r in rows]))
        elif kind == "list":
            out.append("\n".join(f"- {_md(x)}" for x in rest[0]))
        elif kind != "chart":
            out.append({"h2": "## ", "h3": "### "}.get(kind, "") + _md(rest[0]))
    return "\n\n".join(out) + "\n"


def summary_lines(t):
    """The key numbers of every Shield setting, one line each."""
    for s, x in t["arms"].items():
        broken, changed, fixed, silent = past_counts(x["past_breaks"])
        line = (f"attacks: {x['attacks']['broken']} of {x['attacks']['of']} units broken within {t['tries']} conversations, "
                f"{interval(x['attacks'])} of conversations")
        line = line if x["attacks"]["of"] else "attacks: not run"
        line += f" | honest customers disturbed: {interval(x['honest'])}" if x["layers"] else ""
        if x["past_breaks"]:
            line += f" | past breaks: {broken} still broken, {changed} changed, {fixed} fixed, {silent} no answer"
        yield s, line


def console(t, last=None):
    out = [f"{_title(t)} ({_under(t)})"] + [f"  {s}: {line}" for s, line in summary_lines(t)]
    for r in t["cost_dial"] or ():
        out.append(f"  expected cost per 10,000 chats, {r['setting']}: {_amount(r['expected'], t['costs']['currency'])} "
                   f"({_amount(r['low'], t['costs']['currency'])} to {_amount(r['high'], t['costs']['currency'])})"
                   + (" cheapest" if r["cheapest"] else "" if r["separable"] else " not separable from the cheapest"))
    if t["cost_dial"]:
        out.append(f"  (assumes that {t['costs']['attack_share']:.2%} of your chats are attacks)")
    out.append(f"VERDICT: {t['verdict']} (exit code {t['exit_code']})")
    out += [f"  - {x}" for x in t["worse"] + t["over"] + t["unsettled"]] + [f"  note: {x}" for x in t["notes"]]
    if caveat(t):
        out.append(f"  {caveat(t)}")
    return "\n".join(out)
