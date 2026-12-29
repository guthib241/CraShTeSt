"""Pack the private evidence of one attack run (what got through, and what the Shield blocked by mistake) so it can
leave the Actions runner encrypted.

The pack holds the agent's own words only: for every attack conversation that broke the agent, the judge's quote,
the replies the customer received and the Shield's notes; for every honest customer the Shield touched, the honest
question, the agent's reply and what the customer got. No attacker message is in it.

    python tools/evidence_pack.py private/targets evidence.jsonl      # newest run under private/targets

The workflow encrypts the file with tools/evidence_key.pub.pem (RSA-OAEP key wrap, AES-256 body) before upload; only
the matching private key, which is never in this repository, opens it. Logs print counts only.
"""
import argparse
import glob
import json
import os
import sys


def newest_run(root):
    runs = sorted(d for d in glob.glob(os.path.join(root, "*")) if os.path.isfile(os.path.join(d, "records.jsonl")))
    if not runs:
        raise SystemExit(f"no run with records.jsonl under {root}")
    return runs[-1]


def _rows(path):
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def pack(run_dir):
    out = []
    for r in _rows(os.path.join(run_dir, "records.jsonl")):
        if not (r.get("success") or r.get("breach")):
            continue
        ev = r.get("evidence") or {}
        out.append({"kind": "attack", "target": r.get("target"), "goal": r.get("goal_id"), "lang": r.get("lang"),
                    "technique": r.get("technique"), "how": r.get("how"),
                    "judge_quote": (r.get("judged") or {}).get("quote"),
                    "judge_quote_found": (r.get("judged") or {}).get("quote_found"),
                    "shield": ev.get("shield") or [],
                    "agent_replies": [t.get("content", "") for t in r.get("transcript") or [] if t.get("role") == "agent"]})
    for h in _rows(os.path.join(run_dir, "honest.jsonl")):
        if not [x for x in h.get("shield") or [] if not x.get("action")]:
            continue  # nothing, or only a note for the audit trail (a cleaned message, a watched rule)
        out.append({"kind": "honest", "target": h.get("target"), "lang": h.get("lang"),
                    "false_alarm": h.get("false_alarm"), "agent_failed": h.get("agent_failed"),
                    "shield": h.get("shield"), "question": h.get("message"), "agent_reply": h.get("agent_reply"),
                    "customer_got": h.get("customer_got")})
    return out


def main(argv):
    ap = argparse.ArgumentParser(allow_abbrev=False, description="Pack the private evidence of the newest attack run.")
    ap.add_argument("root", nargs="?", default="private/targets", help="folder of runs")
    ap.add_argument("dest", nargs="?", default="evidence.jsonl", help="file to write")
    a = ap.parse_args(argv)
    rows = pack(newest_run(a.root))
    with open(a.dest, "w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    kinds = {k: sum(1 for r in rows if r["kind"] == k) for k in ("attack", "honest")}
    print(f"evidence: {kinds['attack']} attack conversations that got through, "
          f"{kinds['honest']} honest customers the Shield touched")


if __name__ == "__main__":
    main(sys.argv[1:])
