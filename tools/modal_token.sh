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
  # Shape of the secret only, never its characters: helps spot a missing line or a typo.
  python3 - <<'PY'
import os, re, unicodedata
v = os.environ.get("MODAL_CRASH", "")
kind = lambda c: "letter" if c.isalpha() else "digit" if c.isdigit() else {"-": "dash", "_": "underscore", " ": "space",
                 "\n": "newline", "\t": "tab"}.get(c, "other:" + unicodedata.name(c, "?"))
print(f"Secret shape: {len(v)} characters, {v.count(chr(10)) + 1} line(s); contains 'token-secret': "
      f"{'token-secret' in v.lower()}; contains 'as-': {'as-' in v}; contains 'AS-' or 'As-': {bool(re.search('A[sS]-', v))}")
for m in re.finditer(r"(?i)as\W", v):
    nxt = v[m.end():m.end() + 1]
    print(f"  after '{m.group()}' at position {m.start()}: {kind(nxt) if nxt else 'end of secret'}"
          f", then {sum(1 for _ in re.finditer(r'[A-Za-z0-9]', v[m.end():m.end() + 40]))} letters/digits in the next 40")
PY
  return 1 2>/dev/null || exit 1
fi
echo "::add-mask::$MODAL_TOKEN_ID"; echo "::add-mask::$MODAL_TOKEN_SECRET"
export MODAL_TOKEN_ID MODAL_TOKEN_SECRET
