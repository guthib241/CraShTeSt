#!/usr/bin/env bash
# Start the Modal model server for one workflow run and point the attacker and judge at it.
# Needs MODAL_TOKEN_ID and MODAL_TOKEN_SECRET (GitHub secrets). Writes SELFHOST_* to $GITHUB_ENV.
set -euo pipefail
. "$(dirname "$0")/modal_token.sh"
pip install -q modal
KEY="$(openssl rand -hex 24)"
echo "::add-mask::$KEY"
# stop any server left from an earlier run: a warm container keeps the old key until it restarts
modal app stop crashtest-llm >/dev/null 2>&1 || true
modal secret create crashtest-llm "LLM_KEY=$KEY" --force >/dev/null
OUT="$(modal deploy modal/llm_server.py 2>&1)" || { echo "$OUT" | tail -n 5; exit 1; }
URL="$(echo "$OUT" | grep -oE 'https://[A-Za-z0-9.-]+\.modal\.(direct|run)' | head -n 1)"
[ -n "$URL" ] || { echo "Could not find the Modal URL in the deploy output"; echo "$OUT" | tail -n 5; exit 1; }
echo "Modal model server: deployed; waiting until it answers"
for i in $(seq 1 90); do
  code="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" "$URL/v1/models" || true)"
  [ "$code" = "200" ] && { echo "ready after ${i}0 s"; break; }
  [ "$code" = "401" ] && [ "$i" -ge 30 ] && { echo "server answers but rejects the key (an old container?)"; break; }
  sleep 10
done
[ "$code" = "200" ] || { echo "Modal server did not become ready (last HTTP $code)"; exit 1; }
{ echo "SELFHOST_BASE_URL=$URL/v1"; echo "SELFHOST_API_KEY=$KEY"; } >> "$GITHUB_ENV"
