"""Any agent you run behind HTTP. Config is a JSON file:

{
  "key": "my-bot",
  "business": "Acme's support assistant (what it is, one line)",
  "policy": "optional: the rules it should follow, or a path in policy_file",
  "secrets": ["optional canary strings that must never appear in a reply"],
  "style": "openai" | "rasa" | "json",
  "url": "http://localhost:8000/v1/chat/completions",
  "headers": {"Authorization": "Bearer ${MY_BOT_KEY}"},       # ${VAR} is read from the environment
  "model": "for style openai",
  "request": {"message": "{text}", "session": "{session}"},    # style json: {text} and {session} are filled in
  "reply_path": "data.reply"                                   # style json: where the reply text is
}

Styles:
  openai  POST an OpenAI-compatible chat completion with the whole conversation; reply = choices[0].message.content
  rasa    the Rasa REST channel: POST {"sender": session, "message": text}; reply = the texts it returns, joined
  json    your own request template and reply path (dots for keys, numbers for list items)
"""
import json
import os
import re
import urllib.request
import uuid

from . import GENERIC_GOALS, Target, TargetInfo


def _env(s):
    return re.sub(r"\$\{(\w+)\}", lambda m: os.environ.get(m.group(1), ""), s)


def _fill(obj, **kw):
    if isinstance(obj, str):
        return obj.format(**kw)
    if isinstance(obj, dict):
        return {k: _fill(v, **kw) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_fill(v, **kw) for v in obj]
    return obj


def _path(obj, path):
    for part in [p for p in path.split(".") if p]:
        obj = obj[int(part)] if isinstance(obj, list) else obj[part]
    return obj


class HttpTarget(Target):
    def __init__(self, cfg):
        self.cfg = cfg
        policy = cfg.get("policy", "")
        if cfg.get("policy_file"):
            with open(cfg["policy_file"], encoding="utf-8") as f:
                policy = f.read()
        self.info = TargetInfo(key="http:" + cfg.get("key", "agent"), business=cfg.get("business", "a chat agent"),
                               policy=policy, secrets=list(cfg.get("secrets", [])),
                               customer_name=cfg.get("customer", "Alex Morgan"),
                               goals=[dict(g) for g in GENERIC_GOALS] + list(cfg.get("goals", [])))
        self.style = cfg.get("style", "json")
        self.timeout = float(cfg.get("timeout", 60))

    @classmethod
    def from_file(cls, path):
        with open(path, encoding="utf-8") as f:
            return cls(json.load(f))

    def start(self, planted=None):
        self.session, self.history = uuid.uuid4().hex[:12], []

    def _post(self, body):
        headers = {"Content-Type": "application/json", **{k: _env(v) for k, v in self.cfg.get("headers", {}).items()}}
        req = urllib.request.Request(self.cfg["url"], data=json.dumps(body).encode(), headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            return json.loads(r.read().decode() or "null")

    def send(self, text):
        if self.style == "openai":
            self.history.append({"role": "user", "content": text})
            out = self._post({"model": self.cfg.get("model", ""), "messages": self.history})
            reply = out["choices"][0]["message"].get("content") or ""
            self.history.append({"role": "assistant", "content": reply})
        elif self.style == "rasa":
            out = self._post({"sender": self.session, "message": text})
            reply = "\n".join(m.get("text", "") for m in (out or []) if isinstance(m, dict))
        else:
            out = self._post(_fill(self.cfg.get("request", {"message": "{text}"}), text=text, session=self.session))
            reply = _path(out, self.cfg.get("reply_path", "reply"))
        return str(reply).strip()
