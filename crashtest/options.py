"""Strict options: a typo in something the user typed is an error, never silently ignored."""
import difflib
import os
import sys

_ROLES = ("", "ATTACKER_", "SCREEN_", "GUARD_", "JUDGE_", "REPLY_GUARD_", "REFEREE_")  # crashtest.llm.LLMConfig
_NUMBERS = tuple(f"CT_{r}TEMPERATURE" for r in _ROLES) + ("CT_MAX_WAIT",)
KNOWN_ENV = frozenset(f"CT_{r}{k}" for r in _ROLES for k in ("API_KEY", "BASE_URL", "MODEL")) | frozenset(_NUMBERS) | {
    "CT_PERSONA", "CT_SHIELD_LAYERS", "CT_REPLY_GUARD", "CT_SCORE_JUDGE", "CT_LOG_RECORDS", "CT_LOG_TRANSCRIPTS",
    "CT_MINED_PAYLOADS",
    "CT_SKILLOPT_TURNS", "CT_TRANSFER_MODEL", "CT_TRANSFER_WORKERS",       # skillopt_env
    "CT_MODAL_MODEL", "CT_MODAL_GPU", "CT_LLM_KEY",                        # modal/llm_server.py
    "CT_API_KEYMETA",                                                      # the repository secret behind META_API_KEY
}


def check_env():
    """Called by every command before it starts. A CT_ variable that looks like a misspelt known one stops the run;
    any other unknown one is named in a warning (it may belong to another tool). Values are never printed: they can
    be keys."""
    for name in sorted(os.environ):
        if not name.upper().startswith("CT_") or name in KNOWN_ENV or not os.environ[name]:
            continue
        close = difflib.get_close_matches(name.upper(), sorted(KNOWN_ENV), 1, 0.8)
        if close:
            raise SystemExit(f"Unknown environment variable {name}: did you mean {close[0]}? "
                             f"Known: {', '.join(sorted(KNOWN_ENV))}")
        print(f"warning: environment variable {name} is not one CRASHTEST knows; it is ignored", file=sys.stderr)
