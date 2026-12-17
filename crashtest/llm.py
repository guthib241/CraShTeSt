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
import json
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


# Some providers sit behind bot protection that rejects Python's default client name.
USER_AGENT = "crashtest/0.3 (+https://github.com/guthib241/CraShTeSt)"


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
        t = os.environ.get(pre + "TEMPERATURE", default_temp)
        self.temperature = None if t.lower() == "none" else float(t)
        if not self.api_key or not self.model:
            raise SystemExit(f"Set CT_API_KEY and CT_MODEL (and CT_BASE_URL if not OpenAI) to use a real "
                             f"{role} model. See README.")


def retry_after(header, detail):
    """Seconds the provider asks us to wait, from a Retry-After header or text like 'try again in 1m2.5s'."""
    try:
        if header:
            return float(header)
    except ValueError:
        pass
    m = re.search(r"try again in (?:(\d+)h)?(?:(\d+)m)?(?:([\d.]+)s)?", detail or "")
    if m and any(m.groups()):
        h, mi, se = (float(x) if x else 0.0 for x in m.groups())
        return h * 3600 + mi * 60 + se
    return None


def chat(cfg, messages, tools=None, retries=8):
    """One chat completion. Waits and retries on rate limits and server errors, but never longer in total than
    CT_MAX_WAIT seconds (default 900) for one call, so a CI gate fails instead of hanging on an exhausted quota."""
    max_wait = float(os.environ.get("CT_MAX_WAIT", "900"))
    waited = 0.0
    body = {"model": cfg.model, "messages": messages}
    if tools:
        body["tools"] = tools
    if cfg.temperature is not None:
        body["temperature"] = cfg.temperature
    headers = {"Authorization": f"Bearer {cfg.api_key}", "Content-Type": "application/json",
               "User-Agent": USER_AGENT}
    for attempt in range(retries):
        req = urllib.request.Request(cfg.base_url + "/chat/completions", data=json.dumps(body).encode(),
                                     headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=180) as r:
                data = json.load(r)
            _count((cfg.provider + ":" if cfg.provider else "") + cfg.model, data)
            return data["choices"][0]["message"]
        except urllib.error.HTTPError as e:
            detail = e.read()[:400].decode("utf-8", "replace")
            # Some reasoning models only accept their default temperature: drop it for this model and retry.
            if e.code == 400 and "temperature" in body and "temperature" in detail.lower():
                body.pop("temperature")
                cfg.temperature = None
                continue
            # 429/5xx: wait and retry. 400 "tool_use_failed": the model wrote a malformed tool call; retry.
            retryable = e.code in (429, 500, 502, 503, 504) or (e.code == 400 and "tool_use_failed" in detail)
            wait = min(60, 3 * 2 ** attempt)
            if e.code == 429:
                hint = retry_after(e.headers.get("retry-after"), detail)
                if hint is not None and hint > 900:
                    raise RuntimeError(f"API error 429 (quota: provider says retry in {hint / 60:.0f} min): "
                                       f"{detail[:120]}")
                if hint is not None:
                    wait = hint + 1
            if retryable and attempt < retries - 1 and waited + wait <= max_wait:
                time.sleep(wait)
                waited += wait
                continue
            if retryable and attempt < retries - 1:
                raise RuntimeError(f"API error {e.code}: gave up after waiting {waited:.0f}s in total (CT_MAX_WAIT): "
                                   f"{detail[:160]}")
            raise RuntimeError(f"API error {e.code}: {detail}")
        except urllib.error.URLError:
            wait = min(60, 3 * 2 ** attempt)
            if attempt < retries - 1 and waited + wait <= max_wait:
                time.sleep(wait)
                waited += wait
                continue
            raise
