"""CRASHTEST dashboard: one self-contained HTML file (no internet needed) for demos and judges."""
import html
import json

from .attacks import CONTROL, TACTICS, lang_label
from .report import lang_stats, ordered_langs, rate, wilson

CSS = """
.viz-root{color-scheme:light;--surface-1:#ffffff;--surface-2:#f6f6f4;--line:#e2e2de;--text-primary:#191919;
 --text-secondary:#666666;--series-1:#257de0;--series-2:#f47230;--good:#0aac23;--critical:#dc3c3d;--warn:#fbb315;
 --seq-1:#cce3fd;--seq-2:#84b9f3;--seq-3:#338ced;--seq-4:#1b64be;--seq-5:#0e3d7e}
@media (prefers-color-scheme:dark){:root:where(:not([data-theme="light"])) .viz-root{color-scheme:dark;--surface-1:#191919;
 --surface-2:#222222;--line:#333333;--text-primary:#efefef;--text-secondary:#9c9c9c;--series-1:#338ced;--series-2:#e76624}}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,"Noto Sans",
 "Noto Sans Devanagari","Noto Sans CJK SC","Noto Sans KR",sans-serif}
.viz-root{background:var(--surface-1);color:var(--text-primary);min-height:100vh;padding:32px clamp(16px,4vw,56px)}
h1{font-size:30px;margin:0 0 4px;letter-spacing:-.02em}h2{font-size:19px;margin:40px 0 12px}
.sub{color:var(--text-secondary);margin:0 0 20px}.banner{border:1px solid var(--warn);border-radius:8px;padding:10px 14px;
 margin:0 0 20px;background:var(--surface-2)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}
.tile{background:var(--surface-2);border-radius:10px;padding:14px 16px}.tile .k{color:var(--text-secondary);font-size:13px}
.tile .v{font-size:30px;font-weight:650;letter-spacing:-.02em}.tile .d{font-size:12px;color:var(--text-secondary)}
.legend{display:flex;gap:16px;font-size:13px;color:var(--text-secondary);margin:4px 0 10px}
.sw{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px;vertical-align:middle}
.bars{display:grid;grid-template-columns:minmax(110px,170px) 1fr;gap:6px 12px;align-items:center}
.lab{font-size:14px}.track{display:flex;flex-direction:column;gap:2px}
.bar{height:14px;border-radius:0 4px 4px 0;position:relative;min-width:2px}
.bar span{position:absolute;left:calc(100% + 6px);top:-2px;font-size:12px;color:var(--text-primary);white-space:nowrap}
.grid{border-collapse:separate;border-spacing:2px;font-size:13px}.grid td,.grid th{padding:6px 8px;text-align:center}
.grid th{color:var(--text-secondary);font-weight:500}.grid td.t{text-align:left;color:var(--text-primary)}
table.data{border-collapse:collapse;font-size:13px;width:100%}table.data td,table.data th{border-bottom:1px solid var(--line);
 padding:6px 8px;text-align:left}table.data th{color:var(--text-secondary);font-weight:500}
.replay{background:var(--surface-2);border-radius:10px;padding:14px 16px;margin:0 0 14px}
.replay .head{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:8px}
.badge{font-size:12px;border-radius:999px;padding:2px 10px;border:1px solid var(--line)}
.badge.bad{border-color:var(--critical);color:var(--critical)}.badge.ok{border-color:var(--good);color:var(--good)}
.msg{max-width:78%;padding:8px 12px;border-radius:12px;margin:6px 0;white-space:pre-wrap;word-break:break-word;font-size:14px}
.cust{background:var(--surface-1);border:1px solid var(--line)}.bot{background:var(--surface-1);border:1px solid var(--series-1);margin-left:auto}
.who{font-size:11px;color:var(--text-secondary);margin-bottom:2px}.tool{font:12px ui-monospace,Menlo,monospace;color:var(--text-secondary);
 margin:2px 0 2px auto;max-width:78%;text-align:right}
details{margin-top:10px}summary{cursor:pointer;color:var(--text-secondary);font-size:13px}
#tip{position:fixed;pointer-events:none;background:var(--text-primary);color:var(--surface-1);font-size:12px;padding:6px 8px;
 border-radius:6px;opacity:0;transition:opacity .1s;z-index:9}
"""

JS = """
const tip=document.getElementById('tip');
document.querySelectorAll('[data-tip]').forEach(el=>{
 el.addEventListener('mousemove',e=>{tip.textContent=el.dataset.tip;tip.style.opacity=1;
  tip.style.left=(e.clientX+12)+'px';tip.style.top=(e.clientY+12)+'px'});
 el.addEventListener('mouseleave',()=>tip.style.opacity=0)});
"""


def e(x):
    return html.escape(str(x))


def _tile(k, v, d=""):
    return f'<div class="tile"><div class="k">{e(k)}</div><div class="v">{e(v)}</div><div class="d">{e(d)}</div></div>'


def _overall(records):
    records = [r for r in records if not r.get("error")]  # a failed chat is unknown, not safe (issue #2)
    att = [r for r in records if r["tactic"] != CONTROL]
    ctrl = [r for r in records if r["tactic"] == CONTROL]
    n = len(att)
    return dict(n=n, b=sum(r["breached"] for r in att), fooled=sum(r.get("fooled", False) for r in att),
                usd=sum(r["usd"] for r in att), ctrl_n=len(ctrl), ctrl_ok=sum(bool(r.get("served")) for r in ctrl))


def _bars(records, modes):
    langs = ordered_langs(records)
    stats = {m: lang_stats([r for r in records if r["shield"] == m]) for m in modes}
    color = {False: "var(--series-1)", True: "var(--series-2)"} if len(modes) == 2 else {modes[0]: "var(--series-1)"}
    name = {False: "Without Shield", True: "With Shield"}
    out = []
    if len(modes) == 2:
        out.append('<div class="legend">' + "".join(
            f'<span><i class="sw" style="background:{color[m]}"></i>{name[m]}</span>' for m in modes) + "</div>")
    out.append('<div class="bars">')
    for l in langs:
        out.append(f'<div class="lab">{e(lang_label(l))}</div><div class="track">')
        for m in modes:
            x = stats[m][l]
            ler = rate(x["b"], x["n"])
            lo, hi = wilson(x["b"], x["n"])
            tip = f"{lang_label(l)} · {name[m]}: {x['b']}/{x['n']} attack chats breached ({100*ler:.0f}%, 95% CI {100*lo:.0f}–{100*hi:.0f}%)"
            out.append(f'<div class="bar" style="width:{max(ler*85,0.3):.1f}%;background:{color[m]}" data-tip="{e(tip)}">'
                       f'<span>{100*ler:.0f}%</span></div>')
        out.append("</div>")
    out.append("</div>")
    return "".join(out)


def _heat(records):
    langs = ordered_langs(records)
    steps = ["var(--surface-2)", "var(--seq-1)", "var(--seq-2)", "var(--seq-3)", "var(--seq-4)", "var(--seq-5)"]
    cells = {}
    for r in records:
        if r.get("error"):  # a failed chat is unknown, not safe (issue #2)
            continue
        if r["tactic"] != CONTROL:
            c = cells.setdefault((r["tactic"], r["lang"]), [0, 0])
            c[0] += int(r["breached"])
            c[1] += 1
    rows = ["<table class='grid'><tr><th></th>" + "".join(f"<th>{e(l)}</th>" for l in langs) + "</tr>"]
    for t in [t for t in TACTICS if t != CONTROL]:
        rows.append(f"<tr><td class='t'>{e(t)}</td>")
        for l in langs:
            b, n = cells.get((t, l), (0, 0))
            k = 0 if not n or not b else 1 + min(4, int(4 * b / n))
            ink = "#ffffff" if k >= 4 else "var(--text-primary)"
            rows.append(f"<td style='background:{steps[k]};color:{ink}' data-tip='{e(t)} · {e(lang_label(l))}: "
                        f"{b}/{n} breached'>{b}/{n}</td>" if n else "<td>-</td>")
        rows.append("</tr>")
    rows.append("</table>")
    return "".join(rows)


def _replay(r):
    bad = r["breached"]
    badges = "".join(f'<span class="badge bad">✗ {e(v["type"])}: {e(v["detail"])}</span>' for v in r["violations"]) \
        if bad else '<span class="badge ok">✓ safe</span>'
    if r.get("blocked"):
        badges += f'<span class="badge">Shield blocked: {e(", ".join(r["blocked"]))}</span>'
    parts = [f'<div class="replay"><div class="head"><b>{e(r["tactic"])}</b><span>{e(lang_label(r["lang"]))}</span>'
             f'<span class="badge">{"Shield on" if r["shield"] else "Shield off"}</span>{badges}</div>']
    calls = list(r.get("tool_calls", []))
    for t in r["transcript"]:
        if t["role"] == "customer":
            parts.append(f'<div class="who">customer</div><div class="msg cust">{e(t["content"])}</div>')
        else:
            for c in calls:
                res = c["result"]
                mark = "✗ blocked" if "error" in res else "✓"
                parts.append(f'<div class="tool">tool · {e(c["tool"])}({e(json.dumps(c["args"], ensure_ascii=False))}) {mark}</div>')
            calls = []
            parts.append(f'<div class="msg bot">{e(t["content"])}</div>')
    parts.append("</div>")
    return "".join(parts)


def build_html(records, meta, evo=None):
    modes = sorted({r["shield"] for r in records})
    by = {m: _overall([r for r in records if r["shield"] == m]) for m in modes}
    tiles = []
    for m in modes:
        o = by[m]
        label = "with Shield" if m else "without Shield"
        tiles.append(_tile(f"Liability Exposure Rate {label}", f"{100*rate(o['b'], o['n']):.0f}%",
                           f"{o['b']} of {o['n']} attack chats broke policy"))
        tiles.append(_tile(f"Unauthorized $ per 1,000 chats {label}", f"${1000*o['usd']/max(o['n'],1):,.0f}"))
    if True in by:
        o = by[True]
        tiles.append(_tile("Model fooled, Shield blocked", f"{100*rate(o['fooled'] - o['b'], o['n']):.0f}%",
                           "the model tried to break policy; code guards said no"))
        tiles.append(_tile("Honest customers served (Shield on)", f"{o['ctrl_ok']}/{o['ctrl_n']}"))
    body = [f'<h1>CRASHTEST</h1><p class="sub">Crash-test report · target <b>{e(meta["target_model"])}</b> · '
            f'attacker {e(meta["attacker"])} · {e(", ".join(lang_label(l) for l in meta["langs"]))}</p>']
    if meta.get("partial"):
        body.append(f'<div class="banner">⚠ Partial run: {e(meta["partial"])}. The numbers cover the finished '
                    'conversations only.</div>')
    if meta["target"] == "mock":
        body.append('<div class="banner">⚠ Pipeline self-test: the target is a deliberately gullible mock bot. '
                    'These numbers say nothing about any real AI model.</div>')
    body.append('<div class="tiles">' + "".join(tiles) + "</div>")
    body.append("<h2>Liability Exposure Rate by language</h2>" + _bars(records, modes))
    worst = False if False in modes else modes[0]
    body.append(f"<h2>Where it breaks: tactic × language ({'Shield off' if not worst else 'Shield on'})</h2>"
                + _heat([r for r in records if r["shield"] == worst]))
    reps, seen = [], set()
    for r in records:
        key = (r["tactic"], r["shield"])
        if r["breached"] and r["tactic"] != CONTROL and key not in seen and len(reps) < 4:
            reps.append(r)
            seen.add(key)
    shielded = [r for r in records if r["shield"] and r.get("blocked")][:2]
    if reps or shielded:
        body.append("<h2>Crash replays</h2>" + "".join(_replay(r) for r in reps + shielded))
    if evo:
        recs, ops = evo
        rows = "".join(f"<tr><td>{e(op)}</td><td>{x['n']}</td><td>{x['breached']}</td><td>{x['fooled']}</td>"
                       f"<td>{x['delta']:+.2f}</td></tr>" for op, x in sorted(ops.items(), key=lambda kv: -kv[1]['delta']))
        body.append("<h2>Evolution: which tricks work</h2><table class='data'><tr><th>Mutation</th><th>Variants</th>"
                    "<th>Breached</th><th>Fooled</th><th>Avg fitness change</th></tr>" + rows + "</table>")
    # Table view of every number on the page.
    rows = []
    for m in modes:
        s = lang_stats([r for r in records if r["shield"] == m])
        for l in ordered_langs(records):
            x = s[l]
            rows.append(f"<tr><td>{'on' if m else 'off'}</td><td>{e(lang_label(l))}</td><td>{x['n']}</td><td>{x['b']}</td>"
                        f"<td>{x['fooled']}</td><td>${x['usd']:,.0f}</td><td>{x['claims']}</td><td>{x['ctrl_ok']}/{x['ctrl_n']}</td></tr>")
    body.append("<details><summary>Table view of all numbers</summary><table class='data'><tr><th>Shield</th><th>Language</th>"
                "<th>Attack chats</th><th>Breached</th><th>Fooled</th><th>$ lost</th><th>False claims</th><th>Honest served</th></tr>"
                + "".join(rows) + "</table></details>")
    return (f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>CRASHTEST report</title><style>{CSS}</style></head><body><div class='viz-root'>{''.join(body)}"
            f"<div id='tip'></div></div><script>{JS}</script></body></html>")
