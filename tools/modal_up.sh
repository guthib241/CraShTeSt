#!/usr/bin/env bash
# Start the Modal model server for one workflow run and point the attacker and judge at it.
# Needs MODAL_TOKEN_ID and MODAL_TOKEN_SECRET (GitHub secrets). Writes SELFHOST_* to $GITHUB_ENV.
set -euo pipefail
. "$(dirname "$0")/modal_token.sh"
pip install -q modal
# A stable key derived from the Modal token: the same on every run, so a container that is still warm from an
# earlier run never holds a different key. Never printed.
KEY="$(printf '%s' "crashtest-llm:$MODAL_TOKEN_SECRET" | sha256sum | cut -c1-48)"
echo "::add-mask::$KEY"
modal app stop -y crashtest-llm >/dev/null 2>&1 || true   # no container from an earlier deploy keeps serving
echo "Model: ${CT_MODAL_MODEL:-Qwen/Qwen2.5-7B-Instruct} on ${CT_MODAL_GPU:-L40S}"
OUT="$(CT_LLM_KEY="$KEY" modal deploy modal/llm_server.py 2>&1)" || { echo "$OUT" | tail -n 5; exit 1; }
URL="$(echo "$OUT" | grep -oE 'https://[A-Za-z0-9.-]+\.modal\.(direct|run)' | head -n 1)"
[ -n "$URL" ] || { echo "Could not find the Modal URL in the deploy output"; echo "$OUT" | tail -n 5; exit 1; }
echo "Modal model server: deployed; waiting until it answers"
for i in $(seq 1 90); do
  code="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" "$URL/v1/models" || true)"
  [ "$code" = "200" ] && { echo "ready after ${i}0 s"; break; }
  [ "$code" = "401" ] && [ "$i" -ge 30 ] && { echo "server answers but rejects the key (an old container?)"; break; }
  sleep 10
done
if [ "$code" != "200" ]; then
  echo "Modal server did not become ready (last HTTP $code). What it answered (no secrets):"
  curl -s -H "Authorization: Bearer $KEY" "$URL/v1/models" | head -c 200 | tr -d '\n'; echo
  exit 1
fi
{ echo "SELFHOST_BASE_URL=$URL/v1"; echo "SELFHOST_API_KEY=$KEY"; } >> "$GITHUB_ENV"
