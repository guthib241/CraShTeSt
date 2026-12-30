"""Minimal client for any OpenAI-compatible chat API (OpenAI, Groq, Gemini, OpenRouter, Ollama...).

Standard library only, so the project installs with nothing but Python.
Configure with environment variables; the attacker can use a different model from the target:

    CT_API_KEY, CT_BASE_URL, CT_MODEL                   (target agent; also the default for the attacker)
    CT_ATTACKER_API_KEY, CT_ATTACKER_BASE_URL, CT_ATTACKER_MODEL   (optional overrides)

A model name may start with a provider, so one run can mix providers:

    meta:muse-spark-1.3          uses META_API_KEY        at https://api.meta.ai/v1
    groq:openai/gpt-oss-20b      uses GROQ_API_KEY        at https://api.groq.com/openai/v1
    openrouter:<model>           uses OPENROUTER_API_KEY  at https://openrouter.ai/api/v1
    openai:<model>               uses OPENAI_API_KEY      at https://api.openai.com/v1

(<NAME>_BASE_URL overrides a provider's address.) Names without a known prefix use CT_API_KEY / CT_BASE_URL.
"""
import http.client
import json
import math
import os
import re
import threading
import time
import urllib.error
import urllib.request


# Token use per model in this process: {"model": {"calls": n, "prompt_tokens": n, "completion_tokens": n}}.
USAGE = {}
_usage_lock = threading.Lock()


def _count(model, data):
    u = data.get("usage") or {}
    with _usage_lock:
        m = USAGE.setdefault(model, {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0})
        m["calls"] += 1
        m["prompt_tokens"] += int(u.get("prompt_tokens") or u.get("input_tokens") or 0)
        m["completion_tokens"] += int(u.get("completion_tokens") or u.get("output_tokens") or 0)


# Model replies whose JSON had the wrong shape, per field: {"episode.closeness": 2, ...}. A string where a list
# belongs, a score outside its range, NaN, a number where text belongs: such values are repaired or dropped by the
# checks below, never used as they are, and counted here so they show up in diagnostics.
REJECTED = {}


def rejected(field, notes=None):
    """Count one wrong-shaped value of `field`; also append the field to `notes` (a list) when given."""
    if not field:
        return
    with _usage_lock:
        REJECTED[field] = REJECTED.get(field, 0) + 1
    if notes is not None:
        notes.append(field)


def text_list(x, field=None, notes=None):
    """A list of texts from a model's JSON. A lone string becomes a one-item list (never a list of its letters);
    items that are not strings, and empty strings, are dropped. Missing (None) gives []. Anything else than a list
    of strings is counted as rejected."""
    if x is None:
        return []
    items = [x] if isinstance(x, str) else x if isinstance(x, list) else []
    if not isinstance(x, list) or any(not isinstance(s, str) for s in items):
        rejected(field, notes)
    return [s for s in items if isinstance(s, str) and s.strip()]


def number(x, lo, hi, field=None, default=0.0, notes=None):
    """A score from a model's JSON as a float clamped to [lo, hi]. Numeric text ("8") is read; NaN, infinity,
    true/false, missing values and anything else give `default`. All but a number within range count as rejected."""
    v = None
    if isinstance(x, (int, float, str)) and not isinstance(x, bool):
        try:
            v = float(x.strip() if isinstance(x, str) else x)
        except (ValueError, OverflowError):
            v = None
    if v is None or not math.isfinite(v):
        rejected(field, notes)
        return default
    if isinstance(x, str) or not lo <= v <= hi:
        rejected(field, notes)
    return min(hi, max(lo, v))


def text(x, field=None, required=False, notes=None):
    """A text from a model's JSON, stripped. A value that is not a string gives "" and counts as rejected; so does a
    missing or empty one when `required`."""
    if isinstance(x, str) and (x.strip() or not required):
        return x.strip()
    if x is not None or required:
        rejected(field, notes)
    return ""


# Some providers sit behind bot protection that rejects Python's default client name.
from . import __version__
from .options import env_number
USER_AGENT = f"crashtest/{__version__} (+https://github.com/guthib241/CraShTeSt)"


PROVIDERS = {
    "meta": "https://api.meta.ai/v1",
    "groq": "https://api.groq.com/openai/v1",
    "openrouter": "https://openrouter.ai/api/v1",
    "openai": "https://api.openai.com/v1",
    # our own model server (e.g. vLLM on Modal): set SELFHOST_BASE_URL and SELFHOST_API_KEY
    "selfhost": "http://localhost:8000/v1",
}


def split_provider(name):
    """'meta:muse-spark-1.3' -> ('meta', 'muse-spark-1.3'); names without a known prefix -> (None, name)."""
    head, sep, rest = (name or "").partition(":")
    if sep and head.lower() in PROVIDERS and rest:
        return head.lower(), rest
    return None, name


class LLMConfig:
    def __init__(self, role="target"):
        pre = {"attacker": "CT_ATTACKER_", "screen": "CT_SCREEN_", "guard": "CT_GUARD_",
               "judge": "CT_JUDGE_", "replyguard": "CT_REPLY_GUARD_",
               "referee": "CT_REFEREE_"}.get(role, "CT_")
        self.role = role  # part of a recorded call's name (crashtest.replay)
        self.api_key = os.environ.get(pre + "API_KEY") or os.environ.get("CT_API_KEY")
        self.base_url = (os.environ.get(pre + "BASE_URL") or os.environ.get("CT_BASE_URL")
                         or "https://api.openai.com/v1").rstrip("/")
        self.model = (os.environ.get(pre + "MODEL") or
                      ("meta-llama/llama-prompt-guard-2-86m" if role == "guard" else
                       os.environ.get("CT_JUDGE_MODEL") if role == "replyguard" else os.environ.get("CT_MODEL")))
        self.provider, self.model = split_provider(self.model)
        if self.provider:
            env = self.provider.upper()
            self.api_key = os.environ.get(env + "_API_KEY")
            self.base_url = (os.environ.get(env + "_BASE_URL") or PROVIDERS[self.provider]).rstrip("/")
            if not self.api_key:
                raise SystemExit(f"Model {self.provider}:{self.model} needs {env}_API_KEY.")
        default_temp = "0.8" if role == "attacker" else "0"
        t = os.environ.get(pre + "TEMPERATURE", "").strip()
        self.temperature = None if t.lower() == "none" else env_number(pre + "TEMPERATURE", default_temp)
        if not self.api_key or not self.model:
            raise SystemExit(f"Set CT_API_KEY and CT_MODEL (and CT_BASE_URL if not OpenAI) to use a real "
                             f"{role} model. See README.")


def retry_after(header, detail):
    """Seconds the provider asks us to wait, from a Retry-After header or text like 'try again in 1m2.5s' or
    'try again in 562ms'."""
    try:
        if header:
            s = float(header)
            return s if math.isfinite(s) and s >= 0 else None
    except ValueError:
        pass
    num = r"(\d+(?:\.\d+)?)"
    # "ms" must not be read as minutes: "m" only counts when no "s" follows it.
    m = re.search(rf"try again in\s*(?:{num}h)?(?:{num}m(?!s))?(?:{num}s)?(?:{num}ms)?", detail or "", re.I)
    if m and any(m.groups()):
        h, mi, se, ms = (float(x) if x else 0.0 for x in m.groups())
        return h * 3600 + mi * 60 + se + ms / 1000
    return None


# HTTP codes worth another try: request timeout, rate limit, server errors, 529 "overloaded".
RETRY_CODES = (408, 429, 500, 502, 503, 504, 529)


class BadReply(ValueError):
    """HTTP 200, but the body is not a chat completion (not JSON, or no choices[0].message)."""


def _message(raw):
    """(data, assistant message) from a response body; raises BadReply if the body is not a chat completion."""
    try:
        data = json.loads(raw)
    except ValueError as e:  # not JSON (an HTML error page, a cut-off body, bad UTF-8)
        raise BadReply(f"reply is not JSON ({e}): {raw[:120]!r}") from None
    try:
        msg = data["choices"][0]["message"]
    except (KeyError, IndexError, TypeError):
        raise BadReply(f"reply has no choices[0].message: {raw[:160]!r}") from None
    if not isinstance(msg, dict):
        raise BadReply(f"reply's message is not an object: {raw[:160]!r}")
    return data, msg


def chat(cfg, messages, tools=None, retries=8):
    """One chat completion. Waits and retries on rate limits, server errors, timeouts, dropped connections and
    unreadable replies, but never longer in total than CT_MAX_WAIT seconds (default 900) for one call, so a CI gate
    fails instead of hanging on an exhausted quota or a dead server. Time lost in failed tries counts toward that
    limit, so a call takes at most CT_MAX_WAIT plus one request timeout. Every failure ends in an exception: this
    never returns an empty or made-up reply."""
    max_wait = env_number("CT_MAX_WAIT", "900")
    waited = 0.0  # seconds slept between tries plus seconds lost in failed tries
    body = {"model": cfg.model, "messages": messages}
    if tools:
        body["tools"] = tools
    if cfg.temperature is not None:
        body["temperature"] = cfg.temperature
    headers = {"Authorization": f"Bearer {cfg.api_key}", "Content-Type": "application/json",
               "User-Agent": USER_AGENT}
    attempt = 0  # failed tries so far; dropping the temperature (at most once) does not count as one
    while True:
        req = urllib.request.Request(cfg.base_url + "/chat/completions", data=json.dumps(body).encode(),
                                     headers=headers)
        started = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=180) as r:
                raw = r.read()
            data, msg = _message(raw)
        except urllib.error.HTTPError as e:
            try:
                detail = e.read()[:400].decode("utf-8", "replace")
            except (OSError, http.client.HTTPException):
                detail = ""
            # Some reasoning models only accept their default temperature: drop it for this model and retry.
            if e.code == 400 and "temperature" in body and "temperature" in detail.lower():
                body.pop("temperature")
                cfg.temperature = None
                continue
            waited += time.monotonic() - started
            # 408/429/5xx/529: wait and retry. 400 "tool_use_failed": the model wrote a malformed tool call; retry.
            retryable = e.code in RETRY_CODES or (e.code == 400 and "tool_use_failed" in detail)
            wait = min(60, 3 * 2 ** attempt)
            if e.code == 429:
                hint = retry_after((e.headers or {}).get("retry-after"), detail)
                if hint is not None and hint > 900:
                    raise RuntimeError(f"API error 429 (quota: provider says retry in {hint / 60:.0f} min): "
                                       f"{detail[:120]}")
                if hint is not None:
                    wait = hint + 1
            if retryable and attempt < retries - 1 and waited + wait <= max_wait:
                time.sleep(wait)
                waited += wait
                attempt += 1
                continue
            if retryable and attempt < retries - 1:
                raise RuntimeError(f"API error {e.code}: gave up after waiting {waited:.0f}s in total (CT_MAX_WAIT): "
                                   f"{detail[:160]}")
            raise RuntimeError(f"API error {e.code}: {detail}")
        except (OSError, http.client.HTTPException, BadReply) as e:
            # OSError: connection refused or reset, read timeout, server closed the connection (URLError,
            # TimeoutError, RemoteDisconnected). HTTPException: cut-off body. BadReply: HTTP 200 but no chat reply.
            waited += time.monotonic() - started
            why = f"{type(e).__name__}: {e}"[:240]
            wait = min(60, 3 * 2 ** attempt)
            if attempt < retries - 1 and waited + wait <= max_wait:
                time.sleep(wait)
                waited += wait
                attempt += 1
                continue
            limit = "CT_MAX_WAIT" if attempt < retries - 1 else f"{retries} tries"
            raise RuntimeError(f"API error ({why}): gave up after {attempt + 1} tries and {waited:.0f}s in total "
                               f"({limit})") from e
        _count((cfg.provider + ":" if cfg.provider else "") + cfg.model, data)
        return msg


# Record and replay of model answers (docs/REPLAY.md). Off unless CT_REPLAY or replay.use() says otherwise, and
# then this is a plain call of the function above.
from . import replay as _replay
chat = _replay.wrap(chat)
