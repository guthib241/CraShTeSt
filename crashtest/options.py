"""Strict options: a typo in something the user typed is an error, never silently ignored."""
import difflib
import math
import os
import sys

_ROLES = ("", "ATTACKER_", "SCREEN_", "GUARD_", "JUDGE_", "REPLY_GUARD_", "REFEREE_")  # crashtest.llm.LLMConfig
_NUMBERS = tuple(f"CT_{r}TEMPERATURE" for r in _ROLES) + ("CT_MAX_WAIT",)
_FLAGS = ("CT_REPLY_GUARD", "CT_SCORE_JUDGE", "CT_LOG_RECORDS", "CT_LOG_TRANSCRIPTS")
KNOWN_ENV = frozenset(f"CT_{r}{k}" for r in _ROLES for k in ("API_KEY", "BASE_URL", "MODEL")) | frozenset(_NUMBERS + _FLAGS) | {
    "CT_PERSONA", "CT_SHIELD_LAYERS", "CT_MINED_PAYLOADS",
    "CT_REPLAY", "CT_CASSETTE",                                            # crashtest.replay
    "CT_SKILLOPT_TURNS", "CT_TRANSFER_MODEL", "CT_TRANSFER_WORKERS",       # skillopt_env
    "CT_MODAL_MODEL", "CT_MODAL_GPU", "CT_LLM_KEY",                        # modal/llm_server.py
    "CT_API_KEYMETA",                                                      # the repository secret behind META_API_KEY
}


def comma_list(option, raw):
    """The items of a comma list, without the spaces around them ("" gives none). An empty item ("a,,b", "a,") is an
    error: it is usually a name that got lost."""
    if not raw.strip():
        return []
    items = [x.strip() for x in raw.split(",")]
    if "" in items:
        raise SystemExit(f"{option}: empty item in {raw!r} (a missing name, or a comma too many)")
    return items


_YES, _NO = ("1", "true", "yes", "on"), ("", "0", "false", "no", "off")


def _shown(raw):
    """A bad value as an error names it: a short one in full (a typo such as 'flase' or '2min'), a longer one by its
    length only, since it can be a key that was put in the wrong variable."""
    return repr(raw) if len(raw) <= 12 else f"a value of {len(raw)} characters"


def env_flag(name):
    """An on/off variable: 1/true/yes/on or 0/false/no/off (any case). Empty or unset is off, anything else stops."""
    v = os.environ.get(name, "").strip().lower()
    if v not in _YES + _NO:
        raise SystemExit(f"{name} must be 1 or 0 (true/false, yes/no, on/off), not {_shown(os.environ[name])}")
    return v in _YES


def env_number(name, default):
    """A variable holding a number of 0 or more. Empty or unset gives `default`, anything else stops."""
    raw = os.environ.get(name, "").strip() or default
    try:
        v = float(raw)
    except ValueError:
        v = -1.0
    if not 0 <= v < math.inf:
        raise SystemExit(f"{name} must be a number, 0 or more, not {_shown(raw)}")
    return v


def check_env():
    """Called by every command before it starts. A CT_ variable that looks like a misspelt known one stops the run;
    any other unknown one is named in a warning (it may belong to another tool). The value of an unknown variable is
    never printed, and a bad value of a flag or number only when it is short: they can be keys."""
    for name in sorted(os.environ):
        if not name.upper().startswith("CT_") or name in KNOWN_ENV or not os.environ[name]:
            continue
        close = difflib.get_close_matches(name.upper(), sorted(KNOWN_ENV), 1, 0.8)
        if close:
            raise SystemExit(f"Unknown environment variable {name}: did you mean {close[0]}? "
                             f"Known: {', '.join(sorted(KNOWN_ENV))}")
        print(f"warning: environment variable {name} is not one CRASHTEST knows; it is ignored", file=sys.stderr)
    for name in _FLAGS:
        env_flag(name)
    for name in _NUMBERS:
        if name.endswith("TEMPERATURE") and os.environ.get(name, "").strip().lower() == "none":
            continue  # do not send a temperature
        env_number(name, "0")
    from . import replay  # CT_REPLAY / CT_CASSETTE: a wrong mode or a missing or damaged cassette stops now
    replay.check_env()
