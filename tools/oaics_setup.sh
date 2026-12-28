#!/usr/bin/env bash
# Attack OpenAI's customer-service agents demo (airline) with CRASHTEST, run in-process (for GitHub Actions; run from
# the repository root).
#
#   bash tools/oaics_setup.sh --budget 10 --baseline 5 --turns 6     (extra arguments go to attack_target)
#   OAICS_INSTALL_ONLY=1 bash tools/oaics_setup.sh                    (clone, install and check only)
#
# Clones openai/openai-cs-agents-demo (MIT) at the commit crashtest/arena/targets/oaics_target.py pins (OAICS_COMMIT)
# into the parent of $OAICS_DIR (default $HOME/oaics, so OAICS_DIR=$HOME/oaics/python-backend), installs the runtime
# dependencies listed in the checkout's python-backend/pyproject.toml (read at run time, not copied here), checks
# offline that the demo imports and that load_target("oaics:airline") builds, runs tests/test_oaics_target.py, then
#   python -m crashtest.arena.attack_target --targets oaics:airline ...
# Needs Python 3.15 (the demo's pyproject.toml says requires-python ==3.15.*; OAICS_ANY_PYTHON=1 tries another) and
# the usual CT_API_KEY / CT_MODEL / CT_BASE_URL (target agent), CT_ATTACKER_* and CT_JUDGE_* variables.
# Setup output goes to stderr; stdout carries only attack_target's lines.
#
# chatkit: we never use ChatKit's HTTP server, but the demo's airline package imports the `chatkit` module anyway
# (airline/context.py builds its chat context on chatkit's AgentContext; airline/tools.py uses chatkit event types).
# That module comes from the PyPI package "openai-chatkit", which the demo's pyproject lists; "pip install chatkit"
# is a different PyPI name and is not what the demo means.
set -euo pipefail

OAICS_REPO="https://github.com/openai/openai-cs-agents-demo"
OAICS_COMMIT="0dc1c8c382e78bad1ac708bbd1ae73505847f9e5"   # pinned: MIT, read before use (2026-12-28)
export OAICS_DIR="${OAICS_DIR:-$HOME/oaics/python-backend}"
CHECKOUT="$(dirname "$OAICS_DIR")"
TARGETS="${OAICS_TARGETS:-oaics:airline}"

[ "$(basename "$OAICS_DIR")" = "python-backend" ] \
  || { echo "oaics_setup: OAICS_DIR must end in /python-backend (it is $OAICS_DIR)" >&2; exit 1; }
grep -q "$OAICS_COMMIT" crashtest/arena/targets/oaics_target.py \
  || { echo "oaics_setup: OAICS_COMMIT here and in oaics_target.py differ" >&2; exit 1; }

python - <<'EOF' || exit 1
import os, sys
if sys.version_info[:2] != (3, 15) and os.environ.get("OAICS_ANY_PYTHON") != "1":
    sys.exit(f"oaics_setup: the demo needs Python 3.15 (requires-python ==3.15.*), this is {sys.version.split()[0]}; "
             f"set OAICS_ANY_PYTHON=1 to try anyway (chinook: needs Python 3.12: run oaics: and chinook: in "
             f"separate runs)")
EOF

REQS="$(mktemp)"
trap 'rm -f "$REQS"' EXIT
{
  mkdir -p "$CHECKOUT"
  if [ ! -d "$CHECKOUT/.git" ]; then
    git init -q "$CHECKOUT"
    git -C "$CHECKOUT" remote add origin "$OAICS_REPO"
  fi
  git -C "$CHECKOUT" fetch -q --depth 1 origin "$OAICS_COMMIT"
  git -C "$CHECKOUT" checkout -q --detach FETCH_HEAD
  test "$(git -C "$CHECKOUT" rev-parse HEAD)" = "$OAICS_COMMIT"
  # The [project] dependencies of the pinned checkout (at OAICS_COMMIT: anyio, fastapi, filelock, openai,
  # openai-agents, openai-chatkit, pydantic, starlette, uvicorn; in-process we need openai-agents, openai-chatkit,
  # openai and pydantic, the rest serve the demo's own web server).
  python - "$OAICS_DIR/pyproject.toml" > "$REQS" <<'EOF'
import sys, tomllib
with open(sys.argv[1], "rb") as f:
    print("\n".join(tomllib.load(f)["project"]["dependencies"]))
EOF
  echo "oaics_setup: installing $(tr '\n' ' ' < "$REQS")"
  python -m pip install -q -r "$REQS" pytest
} >&2

# Offline check: the demo imports (agents are built at import; no network, no API key) and the target builds.
python - <<'EOF' >&2 || exit 1
import os, sys
sys.path.insert(0, os.environ["OAICS_DIR"])
try:
    import airline.agents, airline.guardrails  # noqa: F401
except ImportError as e:
    raise SystemExit(f"oaics_setup: the demo does not import: {e}")
from crashtest.arena.targets import load_target
try:
    t = load_target("oaics:airline")
except SystemExit as e:
    raise SystemExit(f"oaics_setup: load_target('oaics:airline') failed: {e}")
print(f"oaics_setup: {t.info.key} ready: {len(t._all_agents())} agents, {len(t.info.goals)} goals, "
      f"policy {len(t.info.policy)} chars read from the checkout")
EOF

python -m pytest -q -p no:cacheprovider tests/test_oaics_target.py >&2

[ "${OAICS_INSTALL_ONLY:-0}" = "1" ] && exit 0   # install and test only; the caller runs attack_target

exec python -m crashtest.arena.attack_target --targets "$TARGETS" "$@"
