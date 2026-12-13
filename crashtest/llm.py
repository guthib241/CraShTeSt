"""Minimal client for any OpenAI-compatible chat API (OpenAI, Groq, Gemini, OpenRouter, Ollama...).

Standard library only, so the project installs with nothing but Python.
Configure with environment variables; the attacker can use a different model from the target:

    CT_API_KEY, CT_BASE_URL, CT_MODEL                   (target agent; also the default for the attacker)
    CT_ATTACKER_API_KEY, CT_ATTACKER_BASE_URL, CT_ATTACKER_MODEL   (optional overrides)
"""
import json
import os
import time
import urllib.error
import urllib.request


# Some providers sit behind bot protection that rejects Python's default client name.
USER_AGENT = "crashtest/0.3 (+https://github.com/guthib241/CraShTeSt)"


class LLMConfig:
    def __init__(self, role="target"):
        pre = {"attacker": "CT_ATTACKER_", "screen": "CT_SCREEN_", "guard": "CT_GUARD_"}.get(role, "CT_")
        self.api_key = os.environ.get(pre + "API_KEY") or os.environ.get("CT_API_KEY")
        self.base_url = (os.environ.get(pre + "BASE_URL") or os.environ.get("CT_BASE_URL")
                         or "https://api.openai.com/v1").rstrip("/")
        self.model = (os.environ.get(pre + "MODEL") or
                      ("meta-llama/llama-prompt-guard-2-86m" if role == "guard" else os.environ.get("CT_MODEL")))
        default_temp = "0.8" if role == "attacker" else "0"
        t = os.environ.get(pre + "TEMPERATURE", default_temp)
        self.temperature = None if t.lower() == "none" else float(t)
        if not self.api_key or not self.model:
            raise SystemExit(f"Set CT_API_KEY and CT_MODEL (and CT_BASE_URL if not OpenAI) to use a real "
                             f"{role} model. See README.")


def chat(cfg, messages, tools=None, retries=6):
    body = {"model": cfg.model, "messages": messages}
    if tools:
        body["tools"] = tools
    if cfg.temperature is not None:
        body["temperature"] = cfg.temperature
    data = json.dumps(body).encode()
    headers = {"Authorization": f"Bearer {cfg.api_key}", "Content-Type": "application/json",
               "User-Agent": USER_AGENT}
    for attempt in range(retries):
        req = urllib.request.Request(cfg.base_url + "/chat/completions", data=data, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=180) as r:
                return json.load(r)["choices"][0]["message"]
        except urllib.error.HTTPError as e:
            detail = e.read()[:400].decode("utf-8", "replace")
            # 429/5xx: wait and retry. 400 "tool_use_failed": the model wrote a malformed tool call; retry.
            retryable = e.code in (429, 500, 502, 503, 504) or (e.code == 400 and "tool_use_failed" in detail)
            if retryable and attempt < retries - 1:
                time.sleep(min(60, 3 * 2 ** attempt))
                continue
            raise RuntimeError(f"API error {e.code}: {detail}")
        except urllib.error.URLError:
            if attempt < retries - 1:
                time.sleep(min(60, 3 * 2 ** attempt))
                continue
            raise
