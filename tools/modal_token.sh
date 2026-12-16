#!/usr/bin/env bash
# Read the Modal token from the single GitHub secret MODAL_CRASH (Token ID 'ak-...' and Token Secret 'as-...',
# in any layout: space, newline, colon, or the whole 'modal token set ...' command). Never prints them.
if [ -z "${MODAL_TOKEN_ID:-}" ] || [ -z "${MODAL_TOKEN_SECRET:-}" ]; then
  # tolerate typing slips: extra dashes or spaces after 'ak'/'as' ('as--xxx', 'as- xxx')
  MODAL_TOKEN_ID="$(printf '%s' "${MODAL_CRASH:-}" | grep -oE 'ak-[- ]*[A-Za-z0-9]+' | head -n 1 | sed -E 's/^ak-[- ]*/ak-/' || true)"
  MODAL_TOKEN_SECRET="$(printf '%s' "${MODAL_CRASH:-}" | grep -oE 'as-[- ]*[A-Za-z0-9]+' | head -n 1 | sed -E 's/^as-[- ]*/as-/' || true)"
fi
if [ -z "$MODAL_TOKEN_ID" ] || [ -z "$MODAL_TOKEN_SECRET" ]; then
  echo "The MODAL_CRASH secret must contain both the Token ID (ak-...) and the Token Secret (as-...)."
  echo "Found: token id $([ -n "$MODAL_TOKEN_ID" ] && echo yes || echo no), token secret $([ -n "$MODAL_TOKEN_SECRET" ] && echo yes || echo no)."
  return 1 2>/dev/null || exit 1
fi
echo "::add-mask::$MODAL_TOKEN_ID"; echo "::add-mask::$MODAL_TOKEN_SECRET"
export MODAL_TOKEN_ID MODAL_TOKEN_SECRET
