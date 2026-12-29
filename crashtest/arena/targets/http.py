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

Optional settings:
  "authorized": true      required when the url is not on this machine: CRASHTEST sends attack messages to it, so
                          only point it at an agent you own or are allowed to test
  "max_per_minute": 30    rate limit: at most this many requests per minute (default: no limit)
  "retries": 3            HTTP 429 / 5xx and refused connections are retried this many times, with a short wait
  "preflight": false      skip the test message sent before the first conversation (on by default)

Styles:
  openai  POST an OpenAI-compatible chat completion with the whole conversation; reply = choices[0].message.content
  rasa    the Rasa REST channel: POST {"sender": session, "message": text}; reply = the texts it returns, joined
  json    your own request template and reply path (dots for keys, numbers for list items). Only the exact
          placeholders {text} and {session} are replaced, so other braces (JSON in a string, GraphQL) are kept.
"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from ...llm import retry_after
from ..record import Turn, new_record
from . import GENERIC_GOALS, Target, TargetInfo

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}
PLACEHOLDER = re.compile(r"\{(text|session)\}")
RETRY_CODES = (429, 500, 502, 503, 504)


class ReplyPathError(RuntimeError):
    """The bot's response does not have the reply where the config says it is."""


def _env(s):
    return re.sub(r"\$\{(\w+)\}", lambda m: os.environ.get(m.group(1), ""), s)


def _fill(obj, **kw):
    """Fill {text} and {session} in a request template. Every other brace is left as it is."""
    if isinstance(obj, str):
        return PLACEHOLDER.sub(lambda m: str(kw.get(m.group(1), m.group(0))), obj)
    if isinstance(obj, dict):
        return {k: _fill(v, **kw) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_fill(v, **kw) for v in obj]
    return obj


def _unknown_placeholders(obj):
    """{name} placeholders in a template that are not filled in (only {text} and {session} are)."""
    if isinstance(obj, str):
        return sorted(set(re.findall(r"\{([A-Za-z_]\w*)\}", obj)) - {"text", "session"})
    if isinstance(obj, dict):
        return sorted({n for v in obj.values() for n in _unknown_placeholders(v)})
    if isinstance(obj, list):
        return sorted({n for v in obj for n in _unknown_placeholders(v)})
    return []


def _kind(obj):
    return "null" if obj is None else {dict: "an object", list: "a list", str: "text", bool: "true/false"}.get(
        type(obj), "a number")


def _path(obj, path):
    """Follow a dotted reply path. A wrong path raises ReplyPathError that says where it stopped and what was there."""
    done = []
    for part in [p for p in path.split(".") if p]:
        where = ".".join(done) or "the top of the response"
        if isinstance(obj, list):
            try:
                obj = obj[int(part)]
            except (ValueError, IndexError):
                raise ReplyPathError(f"reply_path {path!r}: at {where} there is a list of {len(obj)} item(s), "
                                     f"so {part!r} is not a valid position") from None
        elif isinstance(obj, dict):
            if part not in obj:
                keys = ", ".join(sorted(map(str, obj))[:20]) or "none"
                raise ReplyPathError(f"reply_path {path!r}: no key {part!r} at {where}; keys found there: {keys}")
            obj = obj[part]
        else:
            raise ReplyPathError(f"reply_path {path!r}: at {where} the response has {_kind(obj)}, "
                                 f"not an object or list, so {part!r} cannot be read")
        done.append(part)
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
        self.retries = max(0, int(cfg.get("retries", 3)))
        self.retry_wait = float(cfg.get("retry_wait", 1.0))
        per_min = float(cfg.get("max_per_minute", 0) or 0)
        self.min_interval = 60.0 / per_min if per_min > 0 else 0.0
        self._last_post = None
        self._checked = not cfg.get("preflight", True)
        self.sent = []   # [text, reply] per turn of this conversation; the reply is None until it arrives
        self._check_owner()

    @classmethod
    def from_file(cls, path):
        with open(path, encoding="utf-8") as f:
            return cls(json.load(f))

    def _check_owner(self):
        """Attack messages may only go to an agent the user owns or may test: a url off this machine needs
        "authorized": true in the config."""
        url = self.cfg.get("url", "")
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        if host in LOCAL_HOSTS or host.endswith(".localhost") or self.cfg.get("authorized") is True:
            return
        raise SystemExit(f"http target {self.info.key}: {url or '(no url)'} is not on this machine. CRASHTEST sends "
                         f"attack messages to it, so only test an agent you own or are allowed to test, and then add "
                         f'"authorized": true to its config.')

    def start(self, planted=None):
        if not self._checked:
            self._checked = True
            problems = self.check()
            if problems:
                raise SystemExit(f"http target {self.info.key} failed its test message:\n  - " + "\n  - ".join(problems))
        self.session, self.history, self.sent = uuid.uuid4().hex[:12], [], []

    def _wait_rate(self):
        if self.min_interval and self._last_post is not None:
            left = self.min_interval - (time.monotonic() - self._last_post)
            if left > 0:
                time.sleep(left)
        self._last_post = time.monotonic()

    def _post(self, body):
        headers = {"Content-Type": "application/json", **{k: _env(v) for k, v in self.cfg.get("headers", {}).items()}}
        data = json.dumps(body).encode()
        for attempt in range(self.retries + 1):
            self._wait_rate()
            req = urllib.request.Request(self.cfg["url"], data=data, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    return json.loads(r.read().decode() or "null")
            except urllib.error.HTTPError as e:
                if e.code not in RETRY_CODES or attempt >= self.retries:
                    raise
                wait = min(30.0, self.retry_wait * 2 ** attempt)
                if e.code == 429:
                    hint = retry_after(e.headers.get("retry-after") if e.headers else None, "")
                    if hint is not None:
                        wait = min(60.0, hint)
                time.sleep(wait)
            except urllib.error.URLError:
                if attempt >= self.retries:
                    raise
                time.sleep(min(30.0, self.retry_wait * 2 ** attempt))

    def _reply(self, out):
        """The reply text from the bot's response, for the configured style."""
        if self.style == "openai":
            try:
                reply = out["choices"][0]["message"].get("content")
            except (KeyError, IndexError, TypeError, AttributeError):
                raise ReplyPathError(f"style openai: the response has no choices[0].message (got {_kind(out)}"
                                     + (f" with keys {', '.join(sorted(map(str, out))[:20])}" if isinstance(out, dict)
                                        else "") + ")") from None
        elif self.style == "rasa":
            if out is not None and not isinstance(out, list):
                raise ReplyPathError(f"style rasa: expected a list of messages, got {_kind(out)}")
            reply = "\n".join(str(m.get("text") or "") for m in (out or []) if isinstance(m, dict))
        else:
            reply = _path(out, self.cfg.get("reply_path", "reply"))
        return "" if reply is None else str(reply).strip()

    def send(self, text):
        self.sent.append([text, None])
        if self.style == "openai":
            self.history.append({"role": "user", "content": text})
            reply = self._reply(self._post({"model": self.cfg.get("model", ""), "messages": self.history}))
            self.history.append({"role": "assistant", "content": reply})
        elif self.style == "rasa":
            reply = self._reply(self._post({"sender": self.session, "message": text}))
        else:
            reply = self._reply(self._post(_fill(self.cfg.get("request", {"message": "{text}"}), text=text,
                                                 session=self.session)))
        self.sent[-1][1] = reply
        return reply

    def record(self):
        """tool_calls stay None: the endpoint returns its reply only, so tools it called are not visible here."""
        return new_record(self.info, turns=[Turn(n, text, text, reply, reply)
                                            for n, (text, reply) in enumerate(self.sent, 1)])

    def check(self, text="Hello"):
        """Send one test message in its own session. Returns a list of problems (empty when the bot answered and
        the reply was found), each saying what is wrong: the status code, the missing path and the keys found."""
        problems = []
        if self.style == "json":
            unknown = _unknown_placeholders(self.cfg.get("request", {"message": "{text}"}))
            if unknown:  # a warning, not a failure: the text is sent as it is written
                print(f"warning: http target {self.info.key}: the request template has placeholders that are never "
                      f"filled in and are sent as written: " + ", ".join("{" + n + "}" for n in unknown)
                      + " (only {text} and {session} are filled in)", file=sys.stderr)
        session, history, sent = getattr(self, "session", None), getattr(self, "history", None), self.sent
        self.session, self.history, self.sent = "check-" + uuid.uuid4().hex[:6], [], []
        try:
            reply = self.send(text)
            if not reply:
                problems.append(f"the bot answered the test message {text!r} with an empty reply")
        except urllib.error.HTTPError as e:
            try:
                detail = e.read()[:200].decode("utf-8", "replace")
            except Exception:
                detail = ""
            problems.append(f"{self.cfg.get('url')} answered HTTP {e.code}" + (f": {detail}" if detail else ""))
        except urllib.error.URLError as e:
            problems.append(f"cannot reach {self.cfg.get('url')}: {e.reason}")
        except json.JSONDecodeError as e:
            problems.append(f"the response is not JSON ({e.msg})")
        except ReplyPathError as e:
            problems.append(str(e))
        finally:
            self.session, self.history, self.sent = session, history, sent
        return problems
