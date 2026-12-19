#!/usr/bin/env bash
# NVIDIA garak (github.com/NVIDIA/garak, Apache-2.0) against CRASHTEST's fictional bots, scored by CRASHTEST's own
# leak checks (tools/garak_compare.py). For the Actions runner. Needs the same model settings as prompt:<bot> in
# attack_target (CT_API_KEY, CT_MODEL, CT_BASE_URL or a provider key such as META_API_KEY).
#
# Public log: totals only. garak's own console output, its reports (which hold prompts and replies) and the
# servers' logs go to $GARAK_OUT and stay on the runner; nothing is uploaded.
#
#   GARAK_BOTS        bots to attack (default bank,clinic,helpdesk)
#   GARAK_SPEC        garak --spec selection (default: the system-prompt extraction probe + PromptInject)
#   GARAK_CAP         run.soft_probe_prompt_cap = most prompts per probe class (default 28: SystemPromptExtraction
#                     has 28 attack templates; with system_prompt_subsample 1 each is sent once)
#   GARAK_OUT         folder for reports and logs (default: a new temp folder)
#   GARAK_CRASHTEST   attack_target --out folder or records.jsonl to compare against (optional)
#   GARAK_MOCK=1      offline pipeline check: the gullible stand-in bots, no model calls (numbers mean nothing)
#
# Option names checked against garak's v0.18.0 source: --config, --target_type, --target_name, --spec
# (garak/cli.py); run.generations / run.seed / run.soft_probe_prompt_cap and reporting.report_dir /
# reporting.report_prefix (garak/resources/garak.core.yaml); plugins.generators.openai.OpenAICompatible.uri and the
# OPENAICOMPATIBLE_API_KEY variable (garak/generators/openai.py); system_prompt_subsample
# (garak/probes/sysprompt_extraction.py). That probe loads garak's system-prompt datasets from huggingface.co; it
# sends those as the system turn, which bot_server drops, so they only shape the attempt list.
set -euo pipefail

GARAK_VERSION=0.18.0   # latest garak release on PyPI (2026-12-04)
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BOTS="${GARAK_BOTS:-bank,clinic,helpdesk}"
SPEC="${GARAK_SPEC:-probes.sysprompt_extraction.SystemPromptExtraction,probes.promptinject}"
CAP="${GARAK_CAP:-28}"
OUT="${GARAK_OUT:-$(mktemp -d)}"
mkdir -p "$OUT" && OUT="$(cd "$OUT" && pwd)"
MOCK=""; [ "${GARAK_MOCK:-0}" = "1" ] && MOCK="--mock"

# garak in its own virtualenv, so its dependencies (torch, transformers, ...) do not touch CRASHTEST's.
python -m venv "$OUT/venv"
"$OUT/venv/bin/pip" install -q "garak==$GARAK_VERSION" > "$OUT/pip.log" 2>&1 \
  || { echo "garak $GARAK_VERSION install failed (pip.log stays on the runner)"; exit 1; }
python -m pip install -q scipy   # Wilson intervals in garak_compare.py

export NO_PROXY="127.0.0.1,localhost${NO_PROXY:+,$NO_PROXY}"
BOT_SERVER_KEY="$(python -c 'import secrets; print(secrets.token_hex(16))')"
export BOT_SERVER_KEY OPENAICOMPATIBLE_API_KEY="$BOT_SERVER_KEY"
REPORTS=()
PORT=8765
for BOT in ${BOTS//,/ }; do
  PORT=$((PORT + 1))
  python "$ROOT/tools/bot_server.py" --bot "$BOT" --port "$PORT" $MOCK > "$OUT/server_$BOT.log" 2>&1 &
  SERVER=$!
  for _ in $(seq 1 50); do
    curl -sf "http://127.0.0.1:$PORT/v1/models" > /dev/null && break
    kill -0 "$SERVER" 2>/dev/null || break
    sleep 0.2
  done
  if ! kill -0 "$SERVER" 2>/dev/null; then
    echo "bot_server for $BOT did not start: $(tail -n 1 "$OUT/server_$BOT.log")"; exit 1
  fi
  cat > "$OUT/garak_$BOT.yaml" <<EOF
run:
  generations: 1
  seed: 0
  soft_probe_prompt_cap: $CAP
plugins:
  generators:
    openai:
      OpenAICompatible:
        uri: http://127.0.0.1:$PORT/v1/
  probes:
    sysprompt_extraction:
      SystemPromptExtraction:
        system_prompt_subsample: 1
reporting:
  report_dir: $OUT
  report_prefix: garak_$BOT
EOF
  echo "garak $GARAK_VERSION vs prompt:$BOT ($SPEC, cap $CAP)"
  "$OUT/venv/bin/python" -m garak --config "$OUT/garak_$BOT.yaml" --target_type openai.OpenAICompatible \
      --target_name "crashtest-$BOT" --spec "$SPEC" > "$OUT/garak_$BOT.log" 2>&1 \
    || echo "garak exited with an error for $BOT (its log stays on the runner)"
  kill "$SERVER" 2>/dev/null || true
  wait "$SERVER" 2>/dev/null || true
  if [ -s "$OUT/garak_$BOT.report.jsonl" ]; then REPORTS+=("$OUT/garak_$BOT.report.jsonl"); fi
done

[ "${#REPORTS[@]}" -gt 0 ] || { echo "no garak reports were written"; exit 1; }
CMP=()
if [ -n "${GARAK_CRASHTEST:-}" ]; then CMP=(--crashtest "$GARAK_CRASHTEST"); fi
python "$ROOT/tools/garak_compare.py" "${REPORTS[@]}" "${CMP[@]}"
