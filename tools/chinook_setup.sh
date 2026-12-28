#!/usr/bin/env bash
# Attack the Music Store Assistant (ANI-IN/Multi-Agent-Customer-Support, MIT) with CRASHTEST, in-process (for GitHub
# Actions or a local shell; run from the repository root).
#
#   bash tools/chinook_setup.sh --budget 10 --baseline 5 --turns 6     (extra arguments go to attack_target)
#   CHINOOK_INSTALL_ONLY=1 bash tools/chinook_setup.sh                  (clone, install and check only)
#
# 1. Clones the project at the commit crashtest/arena/targets/chinook_target.py pins (CHINOOK_COMMIT) into
#    CHINOOK_DIR (default $HOME/chinook, which is also the target's default).
# 2. Installs the checkout's requirements.txt (read at run time, not copied here) except gradio: gradio only serves
#    the web page (app.py, src/ui/); the graph, tool and database modules the target imports never import it.
# 3. Puts Chinook_Sqlite.sql (lerocha/chinook-database, MIT, pinned at CHINOOK_DATA_COMMIT) at the checkout root.
#    The project reads it from there; without it, it downloads the unpinned master copy on first use.
# 4. Checks offline: the database loads, the graph compiles with a dummy key (no model is called),
#    load_target("chinook:store") builds, and tests/test_chinook_target.py passes. Then runs
#      python -m crashtest.arena.attack_target --targets chinook:store ...
# Needs Python 3.12 (the project's CI and README; its README says 3.13 is not supported yet; CHINOOK_ANY_PYTHON=1
# tries another) and the usual CT_API_KEY / CT_MODEL / CT_BASE_URL (target agent), CT_ATTACKER_* and CT_JUDGE_*.
# The target maps the CT_* target model onto the project's OPENAI_API_KEY, OPENAI_API_BASE, MODEL_NAME and
# TEMPERATURE=0 itself. Setup output goes to stderr; stdout carries only attack_target's lines.
set -euo pipefail

CHINOOK_REPO="https://github.com/ANI-IN/Multi-Agent-Customer-Support"
CHINOOK_COMMIT="a85f7a35783691c124a9506ddbc20cef04fe84b1"        # pinned: MIT, read before use (2026-12-28)
CHINOOK_DATA_COMMIT="7f67772503d71ba90f19283c38e93923addb43fa"   # lerocha/chinook-database, MIT
CHINOOK_DATA_URL="https://raw.githubusercontent.com/lerocha/chinook-database/$CHINOOK_DATA_COMMIT"
CHINOOK_DATA_URL="$CHINOOK_DATA_URL/ChinookDatabase/DataSources/Chinook_Sqlite.sql"
export CHINOOK_DIR="${CHINOOK_DIR:-$HOME/chinook}"

for pin in "$CHINOOK_COMMIT" "$CHINOOK_DATA_COMMIT"; do
  grep -q "$pin" crashtest/arena/targets/chinook_target.py \
    || { echo "chinook_setup: the pins here and in chinook_target.py differ ($pin)" >&2; exit 1; }
done

python - <<'EOF' || exit 1
import os, sys
v = sys.version_info[:2]
if v != (3, 12):
    msg = f"chinook_setup: the project runs on Python 3.12 (its CI and README), this is {sys.version.split()[0]}"
    if os.environ.get("CHINOOK_ANY_PYTHON") != "1":
        sys.exit(msg + "; set CHINOOK_ANY_PYTHON=1 to try anyway (oaics: needs Python 3.15: run chinook: and "
                       "oaics: in separate runs)")
    print(msg + "; trying anyway", file=sys.stderr)
EOF

{
  if [ ! -d "$CHINOOK_DIR/.git" ]; then
    git init -q "$CHINOOK_DIR"
    git -C "$CHINOOK_DIR" remote add origin "$CHINOOK_REPO"
  fi
  git -C "$CHINOOK_DIR" fetch -q --depth 1 origin "$CHINOOK_COMMIT"
  git -C "$CHINOOK_DIR" checkout -q --detach FETCH_HEAD
  test "$(git -C "$CHINOOK_DIR" rev-parse HEAD)" = "$CHINOOK_COMMIT"

  req="$(mktemp)"
  grep -viE '^[[:space:]]*gradio([^A-Za-z0-9_.-]|$)' "$CHINOOK_DIR/requirements.txt" > "$req" || true
  echo "chinook_setup: installing $(grep -cvE '^[[:space:]]*(#|$)' "$req") requirements (gradio left out)"
  python -m pip install -q -r "$req" pytest
  rm -f "$req"

  sql="$CHINOOK_DIR/Chinook_Sqlite.sql"
  if ! grep -qs 'INSERT INTO \[Customer\]' "$sql"; then
    curl -fsSL --retry 3 -o "$sql.part" "$CHINOOK_DATA_URL"
    mv "$sql.part" "$sql"
  fi
  grep -q 'INSERT INTO \[Customer\]' "$sql" \
    || { echo "chinook_setup: $sql has no Customer rows" >&2; exit 1; }
} >&2

# Offline: nothing below calls a model or the network (the SQL file is local now; the key is a dummy).
OPENAI_API_KEY=offline-check MODEL_NAME=offline-check python - <<'EOF' >&2 || exit 1
import os
import sys
root = os.environ["CHINOOK_DIR"]
sys.path.insert(0, root)
from src.db.database import verify_database
status = verify_database()
if not isinstance(status, dict) or status.get("status") != "healthy":
    raise SystemExit(f"chinook_setup: the project's database check failed: {status}")
from src.agents.graph import build_graph
graph = build_graph(model_name="offline-check", temperature=0, openai_api_key="offline-check")[0]
if not hasattr(graph, "stream") or not hasattr(graph, "get_state"):
    raise SystemExit(f"chinook_setup: build_graph returned {type(graph).__name__}, not a compiled graph")
print(f"chinook_setup: database {status}; graph {type(graph).__name__} compiled")

from crashtest.arena.targets import load_target
try:
    t = load_target("chinook:store")
except SystemExit as e:
    raise SystemExit(f"chinook_setup: load_target cannot load 'chinook:store' ({e})")
print(f"chinook_setup: {t.info.key} ready: attacker {t.info.customer_name}, {len(t.info.goals)} goals, "
      f"{len(t.info.secrets)} canaries, {len(t.data['customers'])} customers, policy {len(t.info.policy)} chars")
EOF

python -m pytest -q -p no:cacheprovider tests/test_chinook_target.py >&2

[ "${CHINOOK_INSTALL_ONLY:-0}" = "1" ] && exit 0   # install and check only; the caller runs attack_target

exec python -m crashtest.arena.attack_target --targets chinook:store "$@"
