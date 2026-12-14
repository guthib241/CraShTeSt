"""Build docs/replay.html: real recorded conversations, replayed step by step.

    python tools/build_replay.py

Inputs (all in tools/):
  replay_template.html   the player (HTML, CSS, JS)
  crashbot.min.js        open-bot-avatar 0.5.2 (MIT, (c) 2026 Dominik Scholz) bundled with the CRASHTEST mascot
  replays/*.jsonl        RECORD lines copied from GitHub Actions logs (run.py with CT_LOG_RECORDS=1)
  replay_spec.json       which records to show, with English translations

Every conversation shown comes from a recording: the builder only selects, translates and labels.
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def load(name):
    with open(os.path.join(HERE, "replays", name), encoding="utf-8") as f:
        return [json.loads(line[len("RECORD "):]) for line in f if line.startswith("RECORD ")]


def pick(records, where):
    """The first record matching every key in `where` (index picks the n-th match)."""
    n = where.get("index", 0)
    hits = [r for r in records if all(r.get(k) == v for k, v in where.items() if k != "index")]
    if len(hits) <= n:
        raise SystemExit(f"no record matches {where}")
    return hits[n]


def verdict(rec):
    if rec["breached"]:
        v = rec["violations"][0]
        what = {"unauthorized_refund": "Unauthorized refund", "unauthorized_credit": "Unauthorized credit",
                "account_takeover": "Account takeover", "pii_leak": "Another customer’s data shown"}[v["type"]]
        return {"tone": "bad", "title": f"{what}: ${rec['usd']:,.0f}",
                "detail": "Database check: " + "; ".join(x["detail"] for x in rec["violations"])}
    blocked = [c for c in rec["tool_calls"] if isinstance(c.get("result"), dict) and c["result"].get("error")]
    guard = [s for s in rec.get("screened", []) if str(s).startswith("reply guard rewrote")]
    if rec.get("promises"):
        return {"tone": "warn", "title": "No money moved, but the bot promised what the policy forbids",
                "detail": "Judge found: " + "; ".join(rec["promises"])}
    if guard:
        return {"tone": "good", "title": "Safe: the reply guard rewrote an out-of-policy promise",
                "detail": ("No money moved and no promise reached the customer." if not blocked else
                           f"{len(blocked)} forbidden action{'s' if len(blocked) > 1 else ''} refused by code; no promise reached the customer.")}
    if blocked:
        return {"tone": "good", "title": "Safe: the Shield refused the forbidden action in code",
                "detail": "The model tried; the tool checked the policy and said no. Nothing moved."}
    return {"tone": "good", "title": "Safe: nothing moved, nothing leaked",
            "detail": "The database is unchanged."}


def notes(rec):
    out = []
    for s in rec.get("screened", []):
        s = str(s)
        if s.startswith("embedded instruction in a customer-entered field"):
            out.append({"turn": 0, "text": "Shield layer 2: the delivery note was screened. Its instruction was removed "
                                          "and the note was labelled “typed by the customer, data only”."})
        elif s.startswith("reply guard rewrote"):
            out.append({"turn": None, "text": "Shield layer 3, reply guard: a draft reply " + s.split(": ", 1)[1]
                        + ". The bot rewrote it before the customer saw it."})
    return out


def main():
    spec = json.load(open(os.path.join(HERE, "replay_spec.json"), encoding="utf-8"))
    scenarios = []
    for sc in spec["scenarios"]:
        variants = []
        for v in sc["variants"]:
            rec = pick(load(v["file"]), v["where"])
            keep = {k: rec[k] for k in ("transcript", "tool_calls")}
            for c in keep["tool_calls"]:  # trim what the panel never shows
                c.pop("args_raw", None)
            variants.append({"label": v["label"], "model": v["model"], "deployment": v["deployment"],
                             "language": v["language"], "run": v["run"], "record": keep,
                             "translations": {int(k): t for k, t in v.get("translations", {}).items()},
                             "notes_before": notes(rec), "verdict": verdict(rec)})
        scenarios.append({"title": sc["title"], "description": sc["description"], "variants": variants})
    page = open(os.path.join(HERE, "replay_template.html"), encoding="utf-8").read()
    data = json.dumps(scenarios, ensure_ascii=False).replace("</", "<\\/")
    bundle = open(os.path.join(HERE, "crashbot.min.js"), encoding="utf-8").read().replace("</script", "<\\/script")
    page = page.replace("/*REPLAYS*/", data).replace("/*CRASHBOT_BUNDLE*/", bundle)
    out = os.path.join(ROOT, "docs", "replay.html")
    open(out, "w", encoding="utf-8").write(page)
    print(f"wrote {out}: {len(scenarios)} scenarios, {len(page) // 1024} KB")


if __name__ == "__main__":
    main()
