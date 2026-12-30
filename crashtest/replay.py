"""Record model answers once, replay them later without a model (docs/REPLAY.md).

Every model call of the project goes through crashtest.llm.chat. This module puts a cassette around it:

    off      (default) the call goes to the model as always; nothing is read or written
    record   the call goes to the model, and its answer is added to the cassette file
    replay   the answer comes from the cassette file ONLY; a call that is not in it stops the run (ReplayMiss),
             it never goes to the network

Choose the mode with the environment (CT_REPLAY=record|replay and CT_CASSETTE=<file>), or in code:

    with replay.use("replay", "tests/data/replay/some.jsonl"):
        ...

A cassette is a JSON-lines file, one model call per line: {"v", "key", "request", "response" or "error"}.
`key` is a hash of the role, the model name, the messages, the tools and the temperature; `request` is a summary
without any text (role, model, temperature, counts). The address of the model server, the API key and every request
header are never written. A recorded cassette holds model replies, and with an attacker model these are attack texts:
keep it under private/ (git-ignored). Standard library only.
"""
import atexit
import contextlib
import copy
import functools
import hashlib
import json
import os
import re
import sys
import threading
import urllib.parse

VERSION = 1
MODES = ("off", "record", "replay")
ENV_MODE, ENV_PATH = "CT_REPLAY", "CT_CASSETTE"
DEFAULT_FOLDER = "private/cassettes"  # private/ is git-ignored: recorded replies never reach a commit by accident
REDACTED = "[redacted]"


class ReplayError(BaseException):
    """A cassette problem. Not an Exception on purpose: the project catches Exception around model calls in many
    places (a judge that fails is skipped, an agent that fails is reported as untested), and a replay that cannot
    answer must stop the run instead of becoming one more quietly handled model failure."""


class ReplayMiss(ReplayError):
    """Replay mode was asked for a model call the cassette does not hold."""


class CassetteError(ReplayError):
    """The cassette file is missing, unreadable, or has a line that is not a full entry."""


# ---------------------------------------------------------------------------------------------- key and summary
def _model(cfg):
    provider, model = getattr(cfg, "provider", None), getattr(cfg, "model", None) or ""
    return f"{provider}:{model}" if provider else str(model)


def _temperature(cfg):
    t = getattr(cfg, "temperature", None)
    return None if t is None else float(t)


def request_key(cfg, messages, tools=None):
    """A stable name for one model call: sha256 over the role, the model name, the messages, the tools and the
    temperature. The server address and the key are not part of it, so a cassette recorded against one address
    replays against any."""
    what = {"role": getattr(cfg, "role", "") or "", "model": _model(cfg), "messages": messages,
            "tools": tools or None, "temperature": _temperature(cfg)}
    raw = json.dumps(what, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8", "surrogatepass")).hexdigest()


def request_summary(cfg, messages, tools=None):
    """What a cassette line says about its request: who asked which model, and sizes. No text of any message."""
    texts = [m.get("content") for m in messages if isinstance(m, dict)]
    return {"role": getattr(cfg, "role", "") or "", "model": _model(cfg), "temperature": _temperature(cfg),
            "messages": len(messages), "chars": sum(len(t) for t in texts if isinstance(t, str)),
            "tools": len(tools or [])}


# ---------------------------------------------------------------------------------------------------- secrets
# "Bearer <token>" as a credential, not as English ("our basic account", "a bearer instrument"): either it follows
# the header's name, or the token is long and has a digit in it.
_TOKEN = r"[A-Za-z0-9._~+/=-]"
_BEARER = re.compile(rf"(?i)(\bauthorization\b[\"']?\s*[:=]\s*[\"']?(?:bearer|basic))\s+{_TOKEN}{{6,}}"
                     rf"|\b(bearer|basic)\s+(?={_TOKEN}*\d){_TOKEN}{{20,}}")
_URL_LOGIN = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@")
_KEY_NAMES = re.compile(r"(?i)(_API_KEY\w*|_LLM_KEY|_TOKEN|_SECRET|_PASSWORD)$")


def _secrets(cfg=None):
    """Every secret value this process can know of: the call's own key, and each environment variable named like a
    key or token. Short values are left out (they would blank ordinary words)."""
    found = {str(getattr(cfg, "api_key", "") or "")}
    found |= {v for k, v in os.environ.items() if _KEY_NAMES.search(k)}
    for url in [getattr(cfg, "base_url", "")] + [v for k, v in os.environ.items() if k.endswith("_BASE_URL")]:
        try:  # a password inside the server address (https://name:password@host)
            found.add(urllib.parse.urlsplit(str(url or "")).password or "")
        except ValueError:
            pass
    return sorted((s for s in found if len(s) >= 6), key=len, reverse=True)


def scrub(value, cfg=None, _known=None):
    """`value` (text, list or dict from a model answer or an error) without secrets: known key values, 'Bearer ...'
    credentials and logins inside URLs become [redacted]. A model never sees the key, so an honest answer is
    unchanged; this is for servers and error pages that echo a request header back. A key that is an ordinary word
    of six letters or more is taken out wherever that word stands."""
    known = _secrets(cfg) if _known is None else _known
    if isinstance(value, str):
        for s in known:
            value = value.replace(s, REDACTED)
        value = _BEARER.sub(lambda m: (m.group(1) or m.group(2)) + " " + REDACTED, value)
        return _URL_LOGIN.sub(r"\1" + REDACTED + "@", value)
    if isinstance(value, list):
        return [scrub(v, cfg, known) for v in value]
    if isinstance(value, dict):
        return {k: scrub(v, cfg, known) for k, v in value.items()}
    return value


# --------------------------------------------------------------------------------------------------- cassette
class Cassette:
    """One cassette file. Safe to use from several threads: lines are appended whole under a lock, and each replayed
    answer is handed out once."""

    def __init__(self, path, mode):
        if mode not in ("record", "replay"):
            raise ValueError(f"cassette mode must be record or replay, not {mode!r}")
        self.path, self.mode = str(path), mode
        self._lock = threading.Lock()
        self._answers = {}   # key -> the entries recorded for it, in order
        self._next = {}      # key -> how many of them this replay has handed out
        self._dropped = set()  # (role, model) whose temperature the provider refused while recording
        self.calls = {"recorded": 0, "replayed": 0}
        self.missed = 0      # replay calls the cassette could not answer
        if mode == "replay" and not os.path.isfile(self.path):
            raise CassetteError(f"replay: cassette {self.path!r} does not exist (record it first: docs/REPLAY.md)")
        if os.path.isfile(self.path):
            self._load()
        elif os.path.dirname(self.path):
            os.makedirs(os.path.dirname(self.path), exist_ok=True)

    def _load(self):
        with open(self.path, "rb") as f:
            raw = f.read()
        for n, line in enumerate(raw.split(b"\n"), 1):
            if not line.strip():
                continue
            try:
                e = json.loads(line.decode("utf-8"))
                note = isinstance(e, dict) and e.get("note") == "temperature_dropped"
                ok = isinstance(e, dict) and e.get("v") == VERSION and (note or (
                    isinstance(e.get("key"), str) and (isinstance(e.get("response"), dict) or isinstance(e.get("error"), str))
                    and ("request" not in e or isinstance(e["request"], dict))))  # _miss reads the summary
            except ValueError:
                ok = False
            if not ok:
                raise CassetteError(f"cassette {self.path!r}, line {n}: not a full entry (a cut-off or damaged line, "
                                    f"{len(line)} bytes). Nothing is skipped silently: remove the line or record again.")
            if note:
                self._dropped.add((e.get("role") or "", e.get("model") or ""))
            else:
                self._answers.setdefault(e["key"], []).append(e)

    def __len__(self):
        return sum(len(v) for v in self._answers.values())

    def unused(self):
        """How many recorded answers this replay has not asked for."""
        with self._lock:
            return sum(len(v) - self._next.get(k, 0) for k, v in self._answers.items())

    def _append(self, entry):
        line = (json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8", "replace")
        with self._lock:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, line)  # one write per line: lines of concurrent calls never mix
            finally:
                os.close(fd)

    # ------------------------------------------------------------------------------------------------ record
    def record(self, real, cfg, messages, tools, retries):
        """Call the model and keep its answer. The caller gets the answer as the cassette holds it (cleaned of
        secrets, and a copy), so the recording run goes on from the very text a replay will go on from."""
        before = _temperature(cfg)
        entry = {"v": VERSION}
        try:
            msg = real(cfg, messages, tools=tools, retries=retries)
            entry["response"] = scrub(msg, cfg)
        except RuntimeError as e:  # what llm.chat raises when a call fails for good: replayed as the same failure
            entry["error"] = scrub(str(e), cfg)
            if entry["error"] != str(e):
                raise RuntimeError(entry["error"]) from None
            raise
        finally:
            if "response" in entry or "error" in entry:
                # The key is made after the call: llm.chat drops the temperature for a model that refuses it, and
                # the answer belongs to the settings that produced it.
                if before is not None and _temperature(cfg) is None:
                    note = (getattr(cfg, "role", "") or "", _model(cfg))
                    with self._lock:
                        new = note not in self._dropped
                        self._dropped.add(note)
                    if new:
                        self._append({"v": VERSION, "note": "temperature_dropped", "role": note[0], "model": note[1]})
                entry["key"] = request_key(cfg, messages, tools)
                entry["request"] = request_summary(cfg, messages, tools)
                self._append(entry)
                with self._lock:
                    self.calls["recorded"] += 1
        return copy.deepcopy(entry["response"])

    # ------------------------------------------------------------------------------------------------ replay
    def replay(self, cfg, messages, tools):
        if (getattr(cfg, "role", "") or "", _model(cfg)) in self._dropped and _temperature(cfg) is not None:
            cfg.temperature = None  # as the recording run did after the provider refused it
        key = request_key(cfg, messages, tools)
        with self._lock:
            have, n = self._answers.get(key) or [], self._next.get(key, 0)
            if n < len(have):
                self._next[key] = n + 1
                self.calls["replayed"] += 1
                entry = have[n]
            else:
                entry = None
        if entry is None:
            with self._lock:
                self.missed += 1
            raise ReplayMiss(self._miss(cfg, messages, tools, key, len(have)))
        if "error" in entry:
            raise RuntimeError(entry["error"])
        return copy.deepcopy(entry["response"])

    def _miss(self, cfg, messages, tools, key, had):
        s = request_summary(cfg, messages, tools)
        same = sum(len(v) for v in self._answers.values()
                   if v[0].get("request", {}).get("role") == s["role"] and v[0].get("request", {}).get("model") == s["model"])
        why = (f"the cassette holds {had} answer(s) for this exact request and the run asked for one more" if had else
               f"the cassette holds {same} answer(s) for role {s['role']!r} and model {s['model']!r}, none for this "
               f"request" if same else f"the cassette holds no answer for role {s['role']!r} and model {s['model']!r}")
        return (f"replay miss: no recorded answer for this model call in {self.path!r} (role {s['role']!r}, model "
                f"{s['model']!r}, temperature {s['temperature']}, {s['messages']} message(s), {s['chars']} characters, "
                f"key {key[:12]}): {why}. A prompt, a model name, a setting or the order of the run changed since the "
                f"recording. Replay never calls a model: record again (docs/REPLAY.md) or undo the change.")


# ------------------------------------------------------------------------------------------------- which mode
_explicit = []                # stack of [cassette] (or [None] for "off") set by use(); the innermost wins
_explicit_lock = threading.Lock()
_env_cassette = {}            # (mode, path) -> Cassette, for the environment-chosen mode of this process
_exit_hook = []               # [True] once at_exit is registered for this process


def env_settings():
    """(mode, path) from CT_REPLAY and CT_CASSETTE. A wrong mode, or a mode without a cassette, stops with one
    line."""
    mode = os.environ.get(ENV_MODE, "").strip().lower() or "off"
    if mode not in MODES:
        shown = repr(mode) if len(mode) <= 12 else f"a value of {len(mode)} characters"
        raise SystemExit(f"{ENV_MODE} must be one of {', '.join(MODES)}, not {shown}")
    path = os.environ.get(ENV_PATH, "").strip()
    if mode != "off" and not path:
        raise SystemExit(f"{ENV_MODE}={mode} needs {ENV_PATH}=<cassette file> (recordings belong under "
                         f"{DEFAULT_FOLDER}/)")
    return mode, path


def check_env():
    """Called with the other environment checks before a command starts: a bad CT_REPLAY, a missing cassette or a
    damaged one stops the run now, with one line, not in the middle of the first conversation."""
    try:
        active()
    except ReplayError as e:
        raise SystemExit(str(e)) from None


def active():
    """The cassette in force for a model call made now, or None when the mode is off."""
    with _explicit_lock:
        if _explicit:
            return _explicit[-1][0]
    mode, path = env_settings()
    if mode == "off":
        return None
    with _explicit_lock:
        c = _env_cassette.get((mode, path))
        if c is None:
            c = _env_cassette[(mode, path)] = Cassette(path, mode)
        if mode == "replay" and not _exit_hook:
            _exit_hook.append(True)
            atexit.register(at_exit)
        return c


def _leave(code):
    """End the process with `code` from inside an exit hook (sys.exit has no effect there)."""
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(code)


def at_exit():
    """The end-of-run check of a replay chosen with CT_REPLAY=replay: recorded answers nobody asked for mean the run
    made fewer model calls than the recording (a judge switched off, a check removed, an earlier stop), so it is not
    the recorded run. One line on stderr, and the command fails. Nothing is said after a miss (the run already
    stopped with its own line) or after a crash. A replay chosen in code with use() checks cassette.unused()
    itself."""
    try:
        mode, path = env_settings()
    except SystemExit:
        return
    c = _env_cassette.get((mode, path))
    if mode != "replay" or c is None or c.missed or getattr(sys, "last_value", None) is not None:
        return
    left = c.unused()
    if left:
        print(f"replay: {left} recorded answer(s) were never asked for in {c.path!r} ({c.calls['replayed']} of "
              f"{len(c)} were): this is not the run that was recorded. Its numbers are not the recording's: undo the "
              f"change or record again (docs/REPLAY.md).", file=sys.stderr)
        _leave(1)


@contextlib.contextmanager
def use(mode, path=None):
    """Record to or replay from `path` inside the block, whatever the environment says; use("off") switches both
    off. Yields the Cassette (None for off). Applies to every thread of the process while the block is open."""
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}, not {mode!r}")
    if mode != "off" and not path:
        raise ValueError(f"mode {mode!r} needs a cassette path")
    cassette = None if mode == "off" else Cassette(path, mode)
    slot = [cassette]
    with _explicit_lock:
        _explicit.append(slot)
    try:
        yield cassette
    finally:
        with _explicit_lock:
            _explicit[:] = [s for s in _explicit if s is not slot]


def wrap(real):
    """`real` (crashtest.llm.chat) behind the cassette. With the mode off this is a plain call of `real`."""
    @functools.wraps(real)
    def chat(cfg, messages, tools=None, retries=8):
        cassette = active()
        if cassette is None:
            return real(cfg, messages, tools=tools, retries=retries)
        if cassette.mode == "replay":
            return cassette.replay(cfg, messages, tools)
        return cassette.record(real, cfg, messages, tools, retries)
    chat.real = real
    return chat
