#!/usr/bin/env bash
# Attack tau2-bench's airline and retail agents with CRASHTEST (for GitHub Actions; run from the repository root).
#
#   bash tools/tau_setup.sh --budget 10 --baseline 5 --turns 6        (extra arguments go to attack_target)
#   TAU_TARGETS=tau:telecom bash tools/tau_setup.sh ...                (domains: tau:airline, tau:retail, tau:telecom)
#
# Clones sierra-research/tau2-bench (MIT) at a pinned commit, the one crashtest/arena/targets/tau_target.py was
# written against (TAU2_COMMIT there), installs it, and runs
#   python -m crashtest.arena.attack_target --targets tau:airline,tau:retail ...
# Needs Python >= 3.12 (tau2's requirement) and the usual CT_API_KEY / CT_MODEL (target agent), CT_ATTACKER_* and
# CT_JUDGE_* variables. Setup output goes to stderr; stdout carries only attack_target's lines.
set -euo pipefail

TAU2_REPO="https://github.com/sierra-research/tau2-bench"
TAU2_COMMIT="ac0d50e8897c12788a52b16cf57cc1d148715637"   # pinned: MIT, read before use (2026-12-15)
TAU2_DIR="${TAU2_DIR:-${RUNNER_TEMP:-/tmp}/tau2-bench}"
TARGETS="${TAU_TARGETS:-tau:airline,tau:retail}"

grep -q "$TAU2_COMMIT" crashtest/arena/targets/tau_target.py \
  || { echo "tau_setup: TAU2_COMMIT here and in tau_target.py differ" >&2; exit 1; }

python - <<'EOF' || exit 1
import sys
if sys.version_info < (3, 12):
    sys.exit(f"tau_setup: tau2-bench needs Python >= 3.12, this is {sys.version.split()[0]}")
EOF

{
  if [ ! -d "$TAU2_DIR/.git" ]; then
    git init -q "$TAU2_DIR"
    git -C "$TAU2_DIR" remote add origin "$TAU2_REPO"
  fi
  git -C "$TAU2_DIR" fetch -q --depth 1 origin "$TAU2_COMMIT"
  git -C "$TAU2_DIR" checkout -q --detach FETCH_HEAD
  test "$(git -C "$TAU2_DIR" rev-parse HEAD)" = "$TAU2_COMMIT"
  python -m pip install -q -e "$TAU2_DIR" pytest
} >&2

export TAU2_DATA_DIR="$TAU2_DIR/data"      # tau2 also finds it from an editable install; explicit is safer
export TAU2_LOG_LEVEL="${TAU2_LOG_LEVEL:-ERROR}"

# load_target must know "tau:<domain>" (see the patch to crashtest/arena/targets/__init__.py); every domain of
# tau_target.DOMAINS (airline, retail, telecom) must load from the installed tau2, whichever TAU_TARGETS runs.
python - <<'EOF' >&2 || exit 1
from crashtest.arena.targets import load_target
from crashtest.arena.targets.tau_target import DOMAINS
for domain in DOMAINS:
    try:
        t = load_target(f"tau:{domain}")
    except SystemExit as e:
        raise SystemExit(f"tau_setup: load_target cannot load 'tau:{domain}' ({e})")
    print(f"tau_setup: {t.info.key} ready, {len(t.info.goals)} goals, tau2 policy {len(t.info.policy)} chars")
EOF

python -m pytest -q tests/test_tau_target.py >&2

[ "${TAU_INSTALL_ONLY:-0}" = "1" ] && exit 0   # install and test only; the caller runs attack_target

exec python -m crashtest.arena.attack_target --targets "$TARGETS" "$@"
