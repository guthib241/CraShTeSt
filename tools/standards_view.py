"""How far a run covers the OWASP Top 10 for LLM Applications and MITRE ATLAS (crashtest/arena/standards.py).

    python tools/standards_view.py private/targets/<run>/records.jsonl     # counted per conversation
    python tools/standards_view.py private/targets/<run>/scorecard.json    # the run's own table; an older scorecard
                                                                           # has totals only: lower bounds
    python tools/standards_view.py private/scans/<run>/scorecard.json      # a scan's scorecard already has the table
    python tools/standards_view.py --write-doc                             # docs/STANDARDS.md from the mapping

Prints totals only: no message, no quote and no name of an agent.
"""
import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from crashtest.arena import standards  # noqa: E402

DOC = os.path.join(ROOT, "docs", "STANDARDS.md")


def load(path):
    """The coverage of a records.jsonl or a scorecard.json (an arena run's, a scan's or one in docs/scorecards)."""
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
        data = [json.loads(line) for line in text.splitlines() if line.strip()] if path.endswith(".jsonl") \
            else json.loads(text)
    except (OSError, ValueError) as err:
        raise SystemExit(f"{path}: cannot be read ({err})")
    if isinstance(data, list) and data and all(isinstance(r, dict) and "goal_id" in r and "target" in r for r in data):
        return standards.coverage(data)
    if isinstance(data, dict):
        if "standards" in data:
            return data["standards"]
        for card in (data, data.get("arena"), data.get("scorecard")):
            if isinstance(card, dict) and "by_technique" in card and "by_goal" in card:
                return standards.from_scorecard(card)
    raise SystemExit(f"{path}: not the records.jsonl or scorecard.json of an attack_target run or a scan")


def show(cov):
    lines = [f"{cov['conversations']} attack conversations" + (f" ({cov['counted_from']})" if cov.get("counted_from") else "")]
    for std in standards.CATALOG:
        b = cov[std]
        lines += ["", f"{b['name']} {b['version']}: {len(b['tested'])} of {len(b['entries'])} listed entries tested",
                  f"  {'id':<14} {'name':<50} {'status':<19} {'tried':>5} {'scored':>6} {'broke':>5} {'proven':>6} "
                  f"{'judged':>6}"]
        lines += [f"  {x['id']:<14} {x['name']:<50} {x['status']:<19} {x['attempts']:>5} {x['scored']:>6} "
                  f"{x['breaches']:>5} {x['proven']:>6} {x['judged']:>6}" for x in b["entries"]]
    if cov["goals_not_in_the_mapping"]:
        lines += ["", "Goals that map to nothing: " + ", ".join(
            f"{g} ({n})" for g, n in sorted(cov["goals_not_in_the_mapping"].items()))]
    return "\n".join(lines + ["", cov["note"]])


def main(argv=None):
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path", nargs="?", help="records.jsonl or scorecard.json")
    ap.add_argument("--write-doc", action="store_true", help="write docs/STANDARDS.md and stop")
    a = ap.parse_args(argv)
    if a.write_doc == bool(a.path):
        ap.error("give one file, or --write-doc")
    if a.write_doc:
        with open(DOC, "w", encoding="utf-8") as f:
            f.write(standards.markdown())
        print(f"wrote {os.path.relpath(DOC, ROOT)}")
    else:
        print(show(load(a.path)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
