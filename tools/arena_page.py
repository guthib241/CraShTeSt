"""Rewrite the data block of docs/arena.html from the arena's ROUND lines.

    python -m crashtest.arena.coevolve --rounds 4 --budget 40 | python tools/arena_page.py --label "offline mock run" --mock
    python tools/arena_page.py --label "Muse Spark 1.3, layers 2+4, 2026-12-16" < coevo.log

Reads stdin, keeps only lines that start with "ROUND ", and copies a fixed whitelist of numeric totals into the
<script id="arena-data"> block. Any other field, and any string value other than "a/b" for honest_served, is dropped:
the page must never carry attack text.
"""
import argparse
import json
import math
import re
import sys
from pathlib import Path

PAGE = Path(__file__).resolve().parent.parent / "docs" / "arena.html"
INTS = ("round", "episodes", "breaches", "attempts", "archive_cells")
FLOATS = ("usd", "caught_new", "defender_threshold", "defender_oof_recall", "defender_false_alarm")
BLOCK = re.compile(r'(<script id="arena-data" type="application/json">)(.*?)(</script>)', re.S)


def clean(row):
    out = {}
    for k in INTS:
        v = row.get(k)
        out[k] = int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) else None
    for k in FLOATS:
        v = row.get(k)
        out[k] = round(float(v), 4) if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) else None
    hs = row.get("honest_served")
    out["honest_served"] = hs if isinstance(hs, str) and re.fullmatch(r"\d{1,6}/\d{1,6}", hs) else None
    return out


def parse(lines):
    rounds = {}
    for line in lines:
        if not line.startswith("ROUND "):
            continue
        try:
            row = json.loads(line[len("ROUND "):])
        except json.JSONDecodeError:
            print(f"skipped unparsable ROUND line", file=sys.stderr)
            continue
        if isinstance(row, dict):
            r = clean(row)
            if r["round"] is not None:
                rounds[r["round"]] = r  # a repeated round number keeps the last line
    return [rounds[k] for k in sorted(rounds)]


def render(rounds, label, mock, note):
    data = {"label": label, "mock": mock, "note": note, "rounds": rounds}
    body = json.dumps(data, ensure_ascii=True, indent=1)
    return "\n" + body.replace("</", "<\\/") + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--page", type=Path, default=PAGE)
    ap.add_argument("--label", required=True, help="shown on the page, e.g. model, layers and date of the run")
    ap.add_argument("--mock", action="store_true", help="mark the data as an offline mock run (placeholder banner)")
    ap.add_argument("--note", default="", help="one plain sentence about the run; no attack text")
    ap.add_argument("--dry-run", action="store_true", help="print the new block instead of writing the page")
    a = ap.parse_args(argv)

    rounds = parse(sys.stdin)
    if not rounds:
        sys.exit("no ROUND lines on stdin; page left unchanged")
    html = a.page.read_text(encoding="utf-8")
    if len(BLOCK.findall(html)) != 1:
        sys.exit(f"{a.page}: expected exactly one arena-data block")
    block = render(rounds, a.label, a.mock, a.note)
    if a.dry_run:
        print(block)
        return
    a.page.write_text(BLOCK.sub(lambda m: m.group(1) + block + m.group(3), html), encoding="utf-8")
    print(f"{a.page}: {len(rounds)} rounds written", file=sys.stderr)


if __name__ == "__main__":
    main()
