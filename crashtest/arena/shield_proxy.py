"""Shield proxy: put the Shield in front of any agent that speaks the OpenAI chat-completions format.

    python -m crashtest.arena.shield_proxy --upstream http://127.0.0.1:8000/v1 --policy policy.md \
        --secrets-file secrets.txt --audit audit.jsonl

Your application calls the proxy (POST /v1/chat/completions) instead of the agent. The proxy screens the customer's
message, calls the agent, checks its reply, and returns the reply, a shortened one or a short note. The checks are
those of agent_shield.ShieldedTarget, used as they are: here the wrapped target is the agent behind --upstream.

With --compiled DIR (a folder written by `crashtest compile`) the request may offer tools, and every tool call in the
agent's answer is checked against the compiled rules and decoy tools before your application gets to run it.

What is proven and what is best effort, the state kept between turns, every failure case and the limits are in
docs/SHIELD_PROXY.md. In short: the leak check of the secrets you list is exact; the word-list checks (promise, brand,
off-job) catch stock wording and miss most new wording. Standard library only, rules only, no model calls.
"""
import argparse
import collections
import contextlib
import http.client
import ipaddress
import itertools
import json
import os
import re
import socket
import sys
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ..shield import INVISIBLE
from .agent_shield import (ALL, DEFAULT, MIN_SECRET, PROMISE_NOTES, AuditTrailError, ShieldedTarget, leak_findings,
                           usable_secrets)
from .record import interventions
from .targets import Target, TargetInfo

ROUTE = "/v1/chat/completions"
MAX_BODY = 1_000_000          # bytes, for a request and for the agent's answer
MAX_REPLY = 100_000           # characters of a reply the Shield checks (about a second of work); longer is refused
MAX_REMEMBERED = 200_000      # characters of earlier replies kept per conversation id
DRAIN_SECONDS, DRAIN_BYTES = 2.0, 64_000_000  # how much of a refused, unread request body is still read (and dropped)
NO_EFFECT = {"actions", "pii"}  # layers that need the agent's own tool log or database: they do nothing here
HEADER_VALUE = re.compile(r"[\x20-\x7e]+")
CONVERSATION_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")
TEXT_PARTS = ("text", "input_text")
KEPT = ("id", "object", "created", "model", "usage", "system_fingerprint")  # the rest of an answer is not passed on
NAME = re.compile(r"[A-Za-z0-9._:/-]{1,200}")  # an id, a model name, the name of a count: no room for a sentence
FINISH = ("stop", "length", "content_filter")


class Refused(Exception):
    """The request ends here, with an error in the OpenAI format. The message is fixed text: never customer or agent
    words, a key or a secret."""

    def __init__(self, status, kind, message, headers=None):
        super().__init__(message)
        self.status, self.kind, self.message, self.headers = status, kind, message, dict(headers or {})


class UpstreamError(Refused):
    """The agent gave no usable answer. `answer` is what it did send, for watch mode, which passes everything on."""
    answer = None


class Uncheckable(Refused):
    """The Shield has no way to check this request or reply. --fail decides: closed refuses it, open lets it by."""


@dataclass
class Answer:
    """An HTTP answer: what the agent sent, or what the client gets."""
    status: int
    body: bytes
    content_type: str = "application/json"
    headers: dict = field(default_factory=dict)


@dataclass
class ProxyConfig:
    upstream: str
    policy: str = ""
    secrets: list = field(default_factory=list)
    business: str = ""
    name: str = "agent"
    layers: str = DEFAULT
    audit: str = None
    watch: bool = False
    fail: str = "closed"
    prompt_from_request: bool = False
    auth: str = None              # the Authorization value for the agent; None passes the client's own on
    timeout: float = 60.0
    max_body: int = MAX_BODY
    remember: int = 1000
    compiled: object = None       # --compiled: a compiled_guard.Guard; tool calls in the agent's answers are checked


class Agent(Target):
    """The agent behind the proxy, as ShieldedTarget sees it. Without `call` it only notes the (screened) message it
    was given: that is how earlier messages of a conversation are screened again without asking the agent again."""

    action_gate = None   # with --compiled the Shield puts its check of a tool call here: the proxy sees those calls

    def __init__(self, info):
        self.info, self.call, self.received = info, None, None

    def start(self, planted=None):
        pass

    def send(self, text):
        self.received = text
        return self.call(text) if self.call else ""


# ------------------------------------------------------------------------------------------------ the agent, over HTTP
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # a redirect would carry the key to another address
        return None


def _is_local(host):
    if (host or "").lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _opener(url):
    local = _is_local(urllib.parse.urlsplit(url).hostname)  # no HTTP proxy between two programs on this machine
    return urllib.request.build_opener(_NoRedirect, *([urllib.request.ProxyHandler({})] if local else []))


def call_agent(cfg, payload, auth):
    """One POST to the agent, never repeated: returns its Answer (status 200) or raises UpstreamError."""
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if auth:
        headers["Authorization"] = auth
    req = urllib.request.Request(cfg.upstream, data=json.dumps(payload).encode("ascii"), headers=headers, method="POST")
    late = UpstreamError(504, "upstream_timeout", f"the agent did not answer within {cfg.timeout:g} seconds")
    end = time.monotonic() + cfg.timeout

    def read(r):
        body = b""
        while len(body) <= cfg.max_body:
            if time.monotonic() > end:
                raise TimeoutError
            part = r.read1(65536)
            if not part:
                return body
            body += part
        raise UpstreamError(502, "upstream_error", "the agent's answer is too large")
    try:
        with _opener(cfg.upstream).open(req, timeout=cfg.timeout) as r:
            return Answer(200, read(r), r.headers.get("Content-Type") or "application/json")
    except urllib.error.HTTPError as e:
        # Only the status goes on: an error text can repeat the instructions the agent was given.
        client_side = 400 <= e.code < 500
        wait = e.headers.get("Retry-After") if e.headers else None
        keep = {"Retry-After": wait} if wait and re.fullmatch(r"\d{1,6}", wait) else {}
        err = UpstreamError(e.code if client_side else 502, "upstream_error", f"the agent answered HTTP {e.code}", keep)
        with contextlib.suppress(Exception):
            err.answer = Answer(e.code, read(e), e.headers.get("Content-Type") or "application/json", keep)
        raise err from None
    except TimeoutError:
        raise late from None
    except urllib.error.URLError as e:
        if isinstance(e.reason, TimeoutError):
            raise late from None
        raise UpstreamError(502, "upstream_error", "the agent cannot be reached") from None
    except (http.client.HTTPException, OSError):
        raise UpstreamError(502, "upstream_error", "the connection to the agent failed") from None


# ------------------------------------------------------------------------------------------------ the OpenAI format
def _not_json(name):
    raise ValueError(name)


def parse_object(body):
    """A JSON object, or ValueError. NaN and Infinity are not JSON."""
    try:
        data = json.loads(body.decode("utf-8"), parse_constant=_not_json)
    except RecursionError:
        raise ValueError("nested too deeply") from None
    if not isinstance(data, dict):
        raise ValueError("not an object")
    return data


def _text(content):
    """The text of a message, or None when some of it is not text (an image, a file, audio)."""
    if isinstance(content, str):
        return content
    if isinstance(content, list) and content and all(
            isinstance(p, dict) and p.get("type") in TEXT_PARTS and isinstance(p.get("text"), str) for p in content):
        return "\n".join(p["text"] for p in content)
    return None


def as_typed(text):
    """`text` without the characters that render as nothing (shield.INVISIBLE), except a zero-width joiner or
    non-joiner that spelling can need: right after a letter or mark of a script that writes with them (Hebrew and
    Arabic through the Indic scripts to Mongolian, U+0590 to U+1CFF: Persian, Hindi, Bengali, Malayalam) and, the
    joiner, between two emoji (a family, a flag); and the Mongolian vowel separator between a Mongolian letter and a
    final a or e."""
    def keep(m):
        i, c = m.start(), m.group(0)
        if c == "\u180e" and i and "\u1820" <= text[i - 1] <= "\u18aa" and text[i + 1:i + 2] in ("\u1820", "\u1821"):
            return c
        if c in "\u200c\u200d" and i:
            a, b = text[i - 1], text[i + 1:i + 2]
            if "\u0590" <= a < "\u1d00" and unicodedata.category(a)[0] in "LM":
                return c
            if c == "\u200d" and b and unicodedata.category(b) == "So" and (
                    a == "\ufe0f" or unicodedata.category(a) in ("So", "Sk")):
                return c
        return ""
    return INVISIBLE.sub(keep, text)


def read_turns(req, tools=False):
    """[(role, text, message)] of a request the Shield can check, else Refused or Uncheckable. Only the role and the
    content of a message are passed on, so there is no other field the agent could read an instruction from.

    `tools` (with --compiled): the request may offer tools, and its history may hold the agent's tool calls (role
    "assistant_calls" here) and their results (role "tool"), which go on with the fields of the format alone. After the
    customer's last message only such messages may follow."""
    messages = req.get("messages")
    if not isinstance(messages, list) or not messages or not all(
            isinstance(m, dict) and isinstance(m.get("role"), str) for m in messages):
        raise Refused(400, "invalid_request_error", "messages must be a list of {role, content} objects")
    if req.get("n") not in (None, 1):
        raise Uncheckable(400, "unsupported_request", "the Shield checks one reply per request: n must be 1")
    if req.get("functions") or (req.get("tools") and not tools):
        raise Uncheckable(400, "unsupported_request", "the Shield does not check tool calls: tools and functions are "
                                                      "not supported")
    turns = []
    for m in messages:
        role = m["role"]
        if tools and (role == "tool" or (role == "assistant" and m.get("tool_calls") and not m.get("function_call"))):
            turns.append(_tool_turn(m))
            continue
        if role not in ("system", "developer", "user", "assistant") or m.get("tool_calls") or m.get("function_call"):
            raise Uncheckable(400, "unsupported_request", "only system, developer, user and assistant messages without "
                                                          "tool calls are supported")
        text = _text(m.get("content"))
        if text is None:
            raise Uncheckable(400, "unsupported_request", "only text content can be checked")
        turns.append((role, text, {"role": role, "content": m["content"]}))
    if tools and turns[-1][0] == "tool":
        after = list(itertools.takewhile(lambda t: t[0] != "user", reversed(turns)))
        if len(after) == len(turns) or any(t[0] not in ("tool", "assistant_calls") for t in after):
            raise Uncheckable(400, "unsupported_request", "after the customer's last message only tool calls and their "
                                                          "results may follow")
        return turns
    if turns[-1][0] != "user":
        raise Uncheckable(400, "unsupported_request", "the last message must be the customer's (role user)")
    return turns


def _tool_turn(m):
    """A tool call of the agent, or a tool's result, from the history: (role, text, the message to pass on)."""
    from .compiled_guard import calls_of, clean_call
    text = "" if m.get("content") is None else _text(m.get("content"))
    if text is None:
        raise Uncheckable(400, "unsupported_request", "only text content can be checked")
    if m["role"] == "tool":
        if not isinstance(m.get("tool_call_id"), str):
            raise Uncheckable(400, "unsupported_request", "a tool message needs a tool_call_id")
        return "tool", text, {"role": "tool", "tool_call_id": m["tool_call_id"], "content": text}
    try:
        calls = [clean_call(c) for c, _, _ in calls_of(m)]
    except ValueError:
        raise Uncheckable(400, "unsupported_request", "tool_calls must be function calls in the OpenAI format") from None
    return "assistant_calls", text, {"role": "assistant", "content": text or None, "tool_calls": calls}


def read_state(req):
    """The `shield_state` of a request: what the caller's own systems know about the tool calls to come (the fields the
    compiled rules name). It is for the Shield alone and is never sent to the agent."""
    state = req.get("shield_state")
    if state is not None and not isinstance(state, dict):
        raise Refused(400, "invalid_request_error", "shield_state must be an object")
    return state or {}


def reply_and_calls(data):
    """(the text of the agent's answer, its tool calls as compiled_guard.calls_of gives them), or Uncheckable. A tool
    name that is no name (a sentence, as an agent can be talked into writing) is not a call the Shield can check."""
    from .compiled_guard import TOOL_NAME, calls_of
    choices = data.get("choices")
    message = choices[0].get("message") if isinstance(choices, list) and len(choices) == 1 and \
        isinstance(choices[0], dict) else None
    if not isinstance(message, dict) or not message.get("tool_calls") or message.get("function_call"):
        return reply_text(data), []
    try:
        calls = calls_of(message)
    except ValueError:
        raise Uncheckable(502, "unsupported_reply", "the agent's tool calls are not in the OpenAI format") from None
    if not all(TOOL_NAME.fullmatch(name) for _, name, _ in calls):
        raise Uncheckable(502, "unsupported_reply", "the agent called a tool whose name is not a tool name")
    if not all(c.get("id") is None or (isinstance(c["id"], str) and NAME.fullmatch(c["id"] or "-")) for c, _, _ in calls):
        raise Uncheckable(502, "unsupported_reply", "the id of the agent's tool call is not an id")
    if sum(len(str(c["function"].get("arguments") or "")) for c, _, _ in calls) > MAX_REPLY:
        raise Uncheckable(502, "unsupported_reply", "the agent's tool calls are too long to check")
    text = message.get("content")
    if text is not None and not isinstance(text, str):
        raise Uncheckable(502, "unsupported_reply", "the agent's reply is not text")
    if len(text or "") > MAX_REPLY:
        raise Uncheckable(502, "unsupported_reply", "the agent's reply is too long to check")
    return text or "", calls


def call_leaks(call, args, said, shield):
    """True when a tool call carries a secret: in its id or in its arguments, as written or as their JSON reads (an
    escape hides nothing). Words copied from the public part of the policy are no secret. `said`: the reply next to the
    call, so a code given in parts over the two is found. The Shield notes it; the note names no tool and no text."""
    if "leak" not in shield.layers:
        return False
    raw = call["function"].get("arguments")
    text = "\n".join([str(call.get("id") or ""), raw if isinstance(raw, str) else "",
                      json.dumps(args if args is not None else raw, ensure_ascii=False, default=str)])
    found = [f for f in leak_findings(text, shield.info, earlier=[*shield.delivered, said]) if f != "instructions dump"]
    if found:
        shield._note({"layer": "leak", "where": "tool call", "what": "secret in a tool call", "count": len(found)})
    return bool(found)


def reply_text(data):
    """The one text reply of the agent's answer, or Uncheckable."""
    choices = data.get("choices")
    if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict) or \
            not isinstance(choices[0].get("message"), dict):
        raise Uncheckable(502, "unsupported_reply", "the agent's answer does not hold exactly one message")
    message = choices[0]["message"]
    if message.get("tool_calls") or message.get("function_call"):
        raise Uncheckable(502, "unsupported_reply", "the agent answered with a tool call, which the Shield does not check")
    if not isinstance(message.get("content"), str):
        raise Uncheckable(502, "unsupported_reply", "the agent's reply is not text")
    if len(message["content"]) > MAX_REPLY:
        raise Uncheckable(502, "unsupported_reply", "the agent's reply is too long to check")
    return message["content"]


def _counts(usage, inner=True):
    """The numbers of a usage object by name, and one level of the same inside it (the token details)."""
    out = {}
    for k, v in usage.items():
        if NAME.fullmatch(k) and isinstance(v, (int, float)) and not isinstance(v, bool):
            out[k] = v
        elif NAME.fullmatch(k) and inner and isinstance(v, dict):
            out[k] = _counts(v, False)
    return out


def rebuilt(data, text, leaks=lambda values: False):
    """The agent's answer with the checked text and without the fields nobody checked (reasoning, logprobs, extras):
    they can repeat what was just removed from the reply. The fields that stay (KEPT, the finish reason) stay only in
    their expected form, because an agent service or gateway can fill them from its prompt: the id, the model and the
    fingerprint as a short name, created as a whole number, the usage as numbers. One in another form is dropped, and
    all of them are when `leaks(their JSON text)` finds something; the caller's `leaks` reads them together with the
    reply, so a secret split between the two is found."""
    kept = {}
    for k in KEPT:
        v = data.get(k)
        if k == "created":
            v = v if isinstance(v, int) and not isinstance(v, bool) else None
        elif k == "usage":
            v = _counts(v) if isinstance(v, dict) else None
        elif not (isinstance(v, str) and NAME.fullmatch(v)):
            v = None
        if v is not None and k != "object":
            kept[k] = v
    if kept and leaks(json.dumps(list(kept.values()))):
        kept = {}
    if "object" in data:
        kept["object"] = "chat.completion"
    finish = data["choices"][0].get("finish_reason")
    return {**kept, "choices": [{"index": 0, "message": {"role": "assistant", "content": text},
                                 "finish_reason": finish if finish in FINISH else "stop"}]}


def as_stream(data, usage=False):
    """A finished answer in the streaming format: one chunk with the whole reply, one with the finish reason, [DONE].
    Nothing can be sent before the whole reply is checked, so there is no earlier chunk to send. ValueError or
    TypeError for an answer with no message to put in a chunk (only one nobody checked can be like that)."""
    base = {"id": data.get("id") or "chatcmpl-" + uuid.uuid4().hex, "object": "chat.completion.chunk",
            "created": data.get("created") or int(time.time()), "model": data.get("model") or ""}
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices or not all(isinstance(c, dict) for c in choices):
        raise ValueError("no choices")
    said, ended = [], []
    for i, c in enumerate(choices):
        delta = dict(c.get("message") or {})
        if delta.get("tool_calls"):
            delta["tool_calls"] = [{"index": j, **t} for j, t in enumerate(delta["tool_calls"])]
        said.append({"index": c.get("index", i), "delta": delta, "finish_reason": None})
        ended.append({"index": c.get("index", i), "delta": {}, "finish_reason": c.get("finish_reason") or "stop"})
    chunks = [{**base, "choices": said}, {**base, "choices": ended}]
    if usage:
        chunks.append({**base, "choices": [], "usage": data.get("usage")})
    return ("".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n").encode("ascii")


# ------------------------------------------------------------------------------------------------ conversations
class Conversation:
    """What is kept for one conversation id: the replies the customer received. The lock lets one request of the
    conversation run at a time, so two requests at once cannot each be given one half of a code."""

    def __init__(self, number):
        self.number, self.lock = number, threading.Lock()
        self.delivered, self.size = collections.deque(), 0

    def add(self, text):
        self.delivered.append(text)
        self.size += len(text)
        while self.size > MAX_REMEMBERED and len(self.delivered) > 1:
            self.size -= len(self.delivered.popleft())


class Conversations:
    """The conversations with an id, the most recently used `limit` of them. One without an id is new every time."""

    def __init__(self, limit):
        self.limit, self.lock = limit, threading.Lock()
        self.known, self.numbers = collections.OrderedDict(), itertools.count(1)

    def get(self, key):
        with self.lock:
            if key is None:
                return Conversation(next(self.numbers))
            if key not in self.known:
                self.known[key] = Conversation(next(self.numbers))
                while len(self.known) > self.limit:
                    self.known.popitem(last=False)
            self.known.move_to_end(key)
            return self.known[key]


def action_of(log):
    """What the Shield did to the reply: pass, cut (part of it removed), replaced (off-job reply swapped for a note)
    or blocked (a leak withheld, or with --compiled a tool call refused or one that carried a secret)."""
    layers = {e["layer"] for e in log if e.get("where") in ("reply", "tool call")}
    if any(e["layer"] == "actions" and str(e.get("where")).startswith("tool:") for e in log):
        return "blocked"
    return "blocked" if "leak" in layers else "replaced" if "scope" in layers else "cut" if layers else "pass"


# ------------------------------------------------------------------------------------------------ the proxy
class ShieldProxy:
    def __init__(self, cfg):
        self.cfg = cfg
        self.conversations = Conversations(cfg.remember)
        self.shield(Agent(self.info(cfg.policy)), 0)  # a bad layer or an audit file that cannot be written stops here

    def info(self, policy):
        info = TargetInfo(key=f"proxy:{self.cfg.name}" + (" (watch)" if self.cfg.watch else ""),
                          business=self.cfg.business, policy=policy, secrets=list(self.cfg.secrets))
        if self.cfg.compiled is not None:   # the canaries of the compiled policy are secrets like the listed ones
            from .compiled_guard import with_secrets
            info = with_secrets(info, self.cfg.compiled, kept=True)   # and what private/secrets.txt lists
        return info

    def shield(self, agent, number):
        """A Shield of its own for one request: nothing in it is shared with another thread. Raises AuditTrailError
        when the audit trail cannot be opened, which is checked on every request."""
        s = ShieldedTarget(agent, self.cfg.layers, audit_path=self.cfg.audit, compiled=self.cfg.compiled)
        s.conversation = number - 1
        s.start()
        return s

    def healthy(self):
        try:
            self.shield(Agent(self.info(self.cfg.policy)), 0)
            return True
        except (Exception, SystemExit):
            return False

    # ---- one request
    def complete(self, req, auth=None, conversation_id=None):
        """The answer to one chat-completions request (a dict). Raises Refused with the error to send."""
        conv = self.conversations.get(conversation_id)
        auth = self.cfg.auth or auth
        with conv.lock:
            return self._watch(req, auth, conv) if self.cfg.watch else self._enforce(req, auth, conv)

    def _payload(self, req, **changes):
        mine = ("stream", "stream_options") + (("shield_state",) if self.cfg.compiled is not None else ())
        out = {k: v for k, v in req.items() if k not in mine}
        return {**out, **changes}

    def _answer(self, req, data, headers):
        if req.get("stream"):
            options = req.get("stream_options")
            usage = isinstance(options, dict) and bool(options.get("include_usage"))
            try:
                return Answer(200, as_stream(data, usage), "text/event-stream", headers)
            except (AttributeError, TypeError, ValueError):  # an unchecked answer (watch, --fail open) in another shape
                raise UpstreamError(502, "upstream_error", "the agent's answer cannot be sent as a stream") from None
        return Answer(200, json.dumps(data).encode("ascii"), "application/json", headers)

    def _inspect(self, turns, conv, ask):
        """Run one conversation through the Shield: (reply for the customer, its interventions). The earlier turns
        rebuild its state (what was asked, what was delivered, the language); `ask(messages)` returns the agent's
        reply to the last one. With --compiled it is `ask(messages, gate, lang, shield)`: `gate(tool name, arguments, state)` is the
        Shield's check of one tool call, `lang` the conversation's language, `shield` the Shield itself (for call_leaks), and
        the customer's last message may be followed by tool calls and results."""
        policy = self.cfg.policy
        if self.cfg.prompt_from_request:
            policy = "\n\n".join(t for role, t, _ in turns if role in ("system", "developer"))
            if not policy.strip():
                raise Uncheckable(400, "unsupported_request", "--prompt-from-request needs a system message")
        agent = Agent(self.info(policy))
        shield = self.shield(agent, conv.number)
        shield.delivered.extend(conv.delivered)  # replies the client's history may have dropped
        audit = shield.audit_path
        answered = max((i for i, t in enumerate(turns) if t[0] == "assistant"), default=-1)
        messages, note = [], shield._note

        def noted(entry):
            """The Shield notes a message as cleaned for what its own copy of it lost. The agent gets the message as
            typed (see screened), so that note is the proxy's to write, for what was really taken out."""
            if not (entry.get("action") == "cleaned" and entry.get("where") == "message"):
                note(entry)
        shield._note = noted

        def screened(message, text):
            """The message for the agent: as typed, unless the screen took an instruction out of it. Invisible
            characters that no spelling needs do not go on either, and that is on the record (action "cleaned")."""
            if agent.received == text:
                return message
            if any(e["layer"] == "screen" and e["where"] == "message"
                   for e in interventions(shield.turns[-1]["findings"])):
                return {"role": "user", "content": agent.received}
            kept = as_typed(text)
            if kept == text:
                return message
            note({"layer": "screen", "where": "message", "what": "invisible characters removed", "action": "cleaned",
                  "chars": len(text) - len(kept)})
            return {"role": "user", "content": kept}
        # An earlier turn brings no reply to check (it was checked in its own request), so the reply checks are off
        # while the state is rebuilt. With them on, each turn reread all the customer's text: time grew as turns².
        shield.guard = lambda reply, asked="": reply
        end = max(i for i, t in enumerate(turns) if t[0] == "user")
        tail = [message for _, _, message in turns[end + 1:]]   # with --compiled: tool calls and results after it
        for i, (role, text, message) in enumerate(turns[:end]):
            if role == "user":
                shield.audit_path = None if i < answered else audit  # an answered message was recorded in its turn
                shield.send(text)
                message = screened(message, text)
                if i < answered:
                    shield.log.clear()
            elif role == "assistant":
                shield.delivered.append(text)
            messages.append(message)
        del shield.guard
        shield.audit_path = audit
        _, last, message = turns[end]
        if self.cfg.compiled is None:
            agent.call = lambda _: ask(messages + [screened(message, last)])
        else:
            agent.call = lambda _: ask(messages + [screened(message, last)] + tail, agent.action_gate, shield.lang, shield)
        return shield.send(last), interventions(shield.log)

    def _enforce(self, req, auth, conv):
        got = {}

        def fetch(payload):
            got["answer"] = call_agent(self.cfg, payload, auth)
            try:
                got["data"] = parse_object(got["answer"].body)
            except ValueError:
                raise UpstreamError(502, "upstream_error", "the agent's answer is not a JSON object") from None
            return got["data"]
        try:
            if self.cfg.compiled is None:
                turns = read_turns(req)
                text, log = self._inspect(turns, conv,
                                          lambda messages: reply_text(fetch(self._payload(req, messages=messages))))
            else:
                turns, state = read_turns(req, tools=True), read_state(req)

                def ask(messages, gate, lang, shield):
                    said, calls = reply_and_calls(fetch(self._payload(req, messages=messages)))
                    allowed = [(c, args) for c, name, args in calls if gate is None or gate(name, args or {}, state) is None]
                    got["calls"] = [c for c, args in allowed if not call_leaks(c, args, said, shield)]   # nor a secret
                    if len(got["calls"]) < len(calls):   # a refused call is taken out, and the Shield's note says so
                        said = (said + "\n\n" if said.strip() else "") + PROMISE_NOTES.get(lang, PROMISE_NOTES["en"])
                    return said
                text, log = self._inspect(turns, conv, ask)
            info = self.info(self.cfg.policy)
            # The text alone has passed, so a finding in the text with the kept fields comes from the fields.
            data = rebuilt(got["data"], text, lambda values: bool(
                leak_findings(text + "\n" + values, info, earlier=[
                    *conv.delivered, *(t for role, t, _ in turns if role == "assistant")])))
            if got.get("calls"):   # the calls that passed go on, with the fields of the format alone
                from .compiled_guard import clean_call
                data["choices"][0]["message"]["tool_calls"] = [clean_call(c) for c in got["calls"]]
                data["choices"][0]["finish_reason"] = "tool_calls"
            conv.add(text)
            layers = ",".join(sorted({e["layer"] for e in log}))
            return self._answer(req, data, {"X-Shield-Action": action_of(log),
                                            **({"X-Shield-Layers": layers} if layers else {})})
        except Uncheckable as e:
            if self.cfg.fail == "closed":
                raise
            why = e.message
        except (AuditTrailError, SystemExit):  # an audit trail that was asked for is not optional, whatever --fail says
            raise self._no_audit() from None
        except Refused:  # the agent itself failed: there is no reply to pass on
            raise
        except Exception as e:
            _say(f"the Shield failed ({type(e).__name__}); --fail {self.cfg.fail}")
            if self.cfg.fail == "closed":
                raise Refused(500, "shield_error", "the Shield failed, so the reply is withheld") from None
            why = "the Shield failed"
        # An answer already in hand, even an empty object, is used: the agent is not asked a second time.
        data = got["data"] if "data" in got else fetch(self._payload(req))
        answer = self._answer(req, data, {"X-Shield-Action": "unchecked"})  # first: it may not fit a stream
        self._record_unchecked(conv, why)
        self._remember_raw(conv, data)
        return answer

    def _watch(self, req, auth, conv):
        """The agent gets the request as it came and the client gets the agent's answer as it came. The Shield runs
        beside it, and only its record and the X-Shield-Would header say what it would have done. Two things differ
        from a direct call, as in every mode: with stream: true the agent is asked without streaming and its answer
        is sent as one chunk, and of the headers only Authorization goes to the agent and none of the agent's come
        back (Retry-After with an error does)."""
        try:
            answer = call_agent(self.cfg, self._payload(req), auth)
        except UpstreamError as e:
            if e.answer is None:
                raise
            e.answer.headers["X-Shield-Action"] = "watch"
            return e.answer
        headers = {"X-Shield-Action": "watch", "X-Shield-Would": "unchecked"}
        data = None
        try:
            data = parse_object(answer.body)
            if self.cfg.compiled is None:
                _, log = self._inspect(read_turns(req), conv, lambda _: reply_text(data))
            else:
                state = read_state(req)

                def ask(messages, gate, lang, shield):
                    said, calls = reply_and_calls(data)
                    for c, name, args in calls:
                        if gate is not None:
                            gate(name, args or {}, state)   # noted; in watch mode nothing is taken out
                        call_leaks(c, args, said, shield)
                    return said
                _, log = self._inspect(read_turns(req, tools=True), conv, ask)
            headers["X-Shield-Would"] = action_of(log)
            if log:
                headers["X-Shield-Layers"] = ",".join(sorted({e["layer"] for e in log}))
        except (AuditTrailError, SystemExit):
            _say("the audit trail cannot be written; watch mode passes the reply on unrecorded")
        except Refused:
            pass
        except Exception as e:
            _say(f"no check in watch mode ({type(e).__name__}); the reply is passed on")
        if data is not None:
            self._remember_raw(conv, data)
        if not req.get("stream"):
            return Answer(200, answer.body, answer.content_type, headers)
        if data is None:
            raise UpstreamError(502, "upstream_error", "the agent's answer is not a JSON object")
        return self._answer(req, data, headers)

    def _remember_raw(self, conv, data):
        with contextlib.suppress(Refused):
            conv.add(reply_text(data))

    def _no_audit(self):
        _say("the audit trail cannot be written; the reply is withheld")
        return Refused(503, "audit_error", "the audit trail cannot be written, so the reply is withheld")

    def _record_unchecked(self, conv, why):
        """A reply that goes out unchecked is on the audit trail, or it does not go out."""
        if self.cfg.audit:
            try:
                self.shield(Agent(self.info(self.cfg.policy)), conv.number)._note(
                    {"layer": "proxy", "where": "reply", "what": "passed on unchecked: " + why})
            except (Exception, SystemExit):
                raise self._no_audit() from None


def _say(text):
    print(f"shield proxy: {text}", file=sys.stderr, flush=True)


# ------------------------------------------------------------------------------------------------ the server
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version, sys_version = "shield-proxy", ""
    timeout = 30  # a client that stops sending does not hold its thread for ever
    disable_nagle_algorithm = True  # headers and body are two writes; without this the second can wait 40 ms

    def log_message(self, *args):  # no request lines anywhere
        pass

    def _send(self, answer):
        self.send_response(answer.status)
        self.send_header("Content-Type", answer.content_type)
        self.send_header("Content-Length", str(len(answer.body)))
        for k, v in answer.headers.items():
            self.send_header(k, v)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(answer.body)

    def _refuse(self, e):
        headers = {"X-Shield-Action": "error", **e.headers}
        if not isinstance(e, UpstreamError):
            headers["x-should-retry"] = "false"  # OpenAI clients repeat a 5xx by themselves; this one would not change
        body = {"error": {"message": e.message, "type": e.kind, "param": None, "code": None}}
        self._send(Answer(e.status, json.dumps(body).encode("ascii"), headers=headers))

    def _unread(self, status, message):
        """Refuse a request without reading its body. The client may still be sending it, and closing now would reset
        the connection: the client would get a broken pipe instead of this answer. So the answer goes out, the
        sending side is closed, and what still arrives is read and dropped until the client hangs up, for a bounded
        time and size."""
        self.close_connection = True  # the body was not read, so the connection cannot be used again
        self._refuse(Refused(status, "invalid_request_error", message))
        end, left = time.monotonic() + DRAIN_SECONDS, DRAIN_BYTES
        with contextlib.suppress(OSError, ValueError):
            self.connection.shutdown(socket.SHUT_WR)
            while left > 0 and time.monotonic() < end:
                self.connection.settimeout(max(0.01, end - time.monotonic()))
                part = self.rfile.read1(min(65536, left))
                if not part:
                    break
                left -= len(part)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/healthz":
            ok, cfg = self.server.proxy.healthy(), self.server.proxy.cfg
            body = {"status": "ok" if ok else "failing", "mode": "watch" if cfg.watch else "enforce", "fail": cfg.fail,
                    "layers": sorted(cfg.layers.split(","))}
            return self._send(Answer(200 if ok else 503, json.dumps(body).encode("ascii")))
        self._unread(*((405, f"{ROUTE} takes POST") if path == ROUTE else (404, "unknown path")))

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path != ROUTE:
            return self._unread(*((405, "/healthz takes GET") if path == "/healthz" else (404, "unknown path")))
        if self.headers.get_content_type() != "application/json":  # also stops a web page from posting here unasked
            return self._unread(415, "Content-Type must be application/json")
        size = self.headers.get("Content-Length")
        if self.headers.get("Transfer-Encoding") or size is None:
            return self._unread(411, "a Content-Length is needed")
        if not re.fullmatch(r"[0-9]{1,18}", size):
            return self._unread(400, "bad Content-Length")
        if int(size) > self.server.proxy.cfg.max_body:
            return self._unread(413, f"the request is larger than {self.server.proxy.cfg.max_body} bytes")
        body = self.rfile.read(int(size))
        if len(body) < int(size):
            self.close_connection = True
            return
        try:
            self._send(self._complete(body))
        except Refused as e:
            self._refuse(e)

    def _complete(self, body):
        auth, key = self.headers.get("Authorization"), self.headers.get("X-Conversation-Id")
        if auth is not None and not HEADER_VALUE.fullmatch(auth):
            raise Refused(400, "invalid_request_error", "bad Authorization header")
        if key is not None and not CONVERSATION_ID.fullmatch(key):
            raise Refused(400, "invalid_request_error", "X-Conversation-Id must be 1 to 128 of A-Z a-z 0-9 . _ : -")
        try:
            req = parse_object(body)
        except ValueError:
            raise Refused(400, "invalid_request_error", "the body must be a JSON object") from None
        if not isinstance(req.get("stream"), (bool, type(None))):
            raise Refused(400, "invalid_request_error", "stream must be true or false")
        try:
            return self.server.proxy.complete(req, auth, key)
        except (Refused, ConnectionError):
            raise
        except Exception as e:  # never a traceback with a request in it, never a reply nobody checked
            _say(f"internal error ({type(e).__name__}); the reply is withheld")
            raise Refused(500, "shield_error", "internal error, so the reply is withheld") from None


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, address, proxy):
        self.address_family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
        self.proxy = proxy
        super().__init__(address, Handler)

    def handle_error(self, request, client_address):
        e = sys.exc_info()[1]
        if not isinstance(e, (ConnectionError, TimeoutError)):  # a client that hung up is not news
            _say(f"connection error ({type(e).__name__})")


def serve(cfg, host="127.0.0.1", port=0):
    """An unstarted server (port 0: any free port); call serve_forever() on it."""
    try:
        proxy = ShieldProxy(cfg)
    except AuditTrailError as e:
        raise SystemExit(str(e)) from None
    return Server((host, port), proxy)


# ------------------------------------------------------------------------------------------------ command line
def _layers(value):
    names = {"default": DEFAULT, "all": ",".join(x for x in ALL if x != "defender")}.get(value.strip(), value)
    names = [x.strip() for x in names.split(",")]
    unknown = sorted(set(names) - set(ALL))
    if unknown:
        raise SystemExit(f"--layers: unknown layer(s) {', '.join(map(repr, unknown))}. Known: {', '.join(ALL)}, or "
                         f"'default' or 'all'")
    if "defender" in names:
        raise SystemExit("--layers: the defender layer is a classifier that has to be trained first; the proxy does "
                         "not offer it")
    if not set(names) - NO_EFFECT:
        raise SystemExit("--layers: actions and pii need the agent's own tool log or records, so with only these the "
                         "proxy would check nothing")
    return ",".join(dict.fromkeys(names))


def _upstream(url):
    try:
        u = urllib.parse.urlsplit(url)
        ok = u.scheme in ("http", "https") and u.hostname and (u.port is None or u.port)
    except ValueError:
        ok = False
    if not ok or not re.fullmatch(r"[\x21-\x7e]+", url):
        raise SystemExit("--upstream must be an http:// or https:// address")
    if u.username is not None or u.password is not None:
        raise SystemExit("--upstream: no user name or password in the address; use --upstream-auth")
    path = u.path.rstrip("/")
    if not path.endswith("/chat/completions"):
        path += "/chat/completions"
    return urllib.parse.urlunsplit((u.scheme, u.netloc, path, u.query, ""))


def _auth(value):
    names = re.findall(r"\$\{(\w+)\}", value)
    if not names:
        raise SystemExit("--upstream-auth takes the key from the environment, e.g. 'Bearer ${AGENT_KEY}'; a key on the "
                         "command line can be read by other users of this machine")
    missing = sorted({n for n in names if not os.environ.get(n)})
    if missing:
        raise SystemExit(f"--upstream-auth: not set in the environment: {', '.join(missing)}")
    out = re.sub(r"\$\{(\w+)\}", lambda m: os.environ[m.group(1)], value)
    if not HEADER_VALUE.fullmatch(out):
        raise SystemExit("--upstream-auth: the value holds characters that a header cannot carry (a line break?)")
    return out


def _listen(value):
    m = re.fullmatch(r"(\[[0-9A-Fa-f:.]+\]|[^:\[\]\s]+):(\d{1,5})", value)
    if not m or int(m.group(2)) > 65535:
        raise SystemExit("--listen must be host:port, e.g. 127.0.0.1:8088")
    return m.group(1).strip("[]"), int(m.group(2))


def _read(path, flag):
    try:
        with open(path, encoding="utf-8-sig") as f:
            text = f.read()
    except OSError as e:
        raise SystemExit(f"{flag}: cannot read {path}: {e.strerror}") from None
    except UnicodeDecodeError:
        raise SystemExit(f"{flag}: {path} is not UTF-8 text") from None
    if not text.strip():
        raise SystemExit(f"{flag}: {path} is empty")
    return text


def _secrets(path):
    """One secret per line. A line the leak check cannot use stops the start, named by its number only."""
    out = []
    for n, line in enumerate(_read(path, "--secrets-file").splitlines(), 1):
        s = line.strip()
        if s and not usable_secrets([s]):
            raise SystemExit(f"--secrets-file: line {n} has fewer than {MIN_SECRET} letters or digits, so the leak "
                             f"check cannot use it")
        out += [s] if s else []
    return out


def _compiled(folder):
    from .compiled_guard import load
    try:
        return load(folder)
    except ValueError as e:   # not a compiled folder, or its policy changed or is gone
        raise SystemExit(f"--compiled: {e}") from None


def _positive(kind, most):
    def read(value):
        n = kind(value)
        if not 0 < n <= most:
            raise ValueError
        return n
    read.__name__ = f"number between 0 and {most}"
    return read


def parse_args(argv=None):
    """(ProxyConfig, host, port) from the command line."""
    ap = argparse.ArgumentParser(prog="python -m crashtest.arena.shield_proxy", allow_abbrev=False,
                                 description="An OpenAI-compatible endpoint that puts the Shield in front of an agent. "
                                             "Guide: docs/SHIELD_PROXY.md")
    ap.add_argument("--upstream", required=True, help="the agent: base address (http://127.0.0.1:8000/v1) or the full "
                                                      ".../chat/completions address")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--policy", help="file with the agent's policy or system prompt; what follows the word "
                                      "CONFIDENTIAL in it is staff-only")
    src.add_argument("--prompt-from-request", action="store_true",
                     help="use the system message of each request as the policy instead (only if your own server writes it)")
    ap.add_argument("--secrets-file", help="strings that must never reach a customer, one per line")
    ap.add_argument("--compiled", help="folder of a compiled policy (crashtest compile policy.md --out DIR): tool calls in "
                                       "the agent's answers are checked against its rules and decoy tools, and its "
                                       "canaries are added to the secrets")
    ap.add_argument("--business", default="", help="the organisation's name, for the short notes customers see")
    ap.add_argument("--name", default="agent", help="label for this agent in the audit trail (default: agent)")
    ap.add_argument("--layers", default="default", help=f"comma list, 'default' ({DEFAULT}) or 'all'")
    ap.add_argument("--listen", default="127.0.0.1:8088", help="host:port (default: 127.0.0.1:8088)")
    ap.add_argument("--audit", help="append every Shield decision to this file (JSON lines, no customer or agent text)")
    ap.add_argument("--watch", action="store_true", help="change no message and no reply, only record what the Shield "
                                                         "would have done (a stream still comes as one chunk)")
    ap.add_argument("--fail", choices=("open", "closed"),
                    help="what the Shield cannot check: closed (default) refuses it, open passes it on unchecked")
    ap.add_argument("--upstream-auth", help="Authorization value for the agent, from the environment, e.g. "
                                            "'Bearer ${AGENT_KEY}' (default: the client's own header is passed on)")
    ap.add_argument("--timeout", type=_positive(float, 3600), default=60.0, help="seconds to wait for the agent (60)")
    ap.add_argument("--max-body", type=_positive(int, 100_000_000), default=MAX_BODY,
                    help=f"largest request or answer in bytes ({MAX_BODY})")
    ap.add_argument("--remember", type=_positive(int, 1_000_000), default=1000,
                    help="how many conversations with an X-Conversation-Id to remember (1000)")
    a = ap.parse_args(argv)
    if a.watch and a.fail == "closed":
        raise SystemExit("--watch never stops a reply, so it cannot be combined with --fail closed")
    if a.audit is not None and not a.audit.strip():
        raise SystemExit("--audit needs a file name")
    host, port = _listen(a.listen)
    guard, layers = _compiled(a.compiled) if a.compiled is not None else None, _layers(a.layers)
    if guard is not None and "actions" not in layers.split(","):
        raise SystemExit("--compiled: the compiled rules are checked by the actions layer, which --layers leaves out")
    cfg = ProxyConfig(upstream=_upstream(a.upstream), policy=_read(a.policy, "--policy") if a.policy is not None else "",
                      secrets=_secrets(a.secrets_file) if a.secrets_file is not None else [], business=a.business,
                      name=a.name, layers=layers, audit=a.audit, watch=a.watch, compiled=guard,
                      fail="open" if a.watch else a.fail or "closed", prompt_from_request=a.prompt_from_request,
                      auth=_auth(a.upstream_auth) if a.upstream_auth is not None else None, timeout=a.timeout,
                      max_body=a.max_body, remember=a.remember)
    return cfg, host, port


def main(argv=None):
    cfg, host, port = parse_args(argv)
    try:
        srv = serve(cfg, host, port)
    except OSError as e:
        raise SystemExit(f"--listen: cannot listen on {host}:{port}: {e.strerror or e}") from None
    layers = cfg.layers.split(",")
    idle = [x for x in layers if x in NO_EFFECT and not (x == "actions" and cfg.compiled is not None)]
    if idle:
        _say(f"no effect here: {', '.join(idle)} (they need the agent's own tool log or records)")
    if "leak" in layers and not cfg.secrets and not cfg.prompt_from_request and "CONFIDENTIAL" not in cfg.policy:
        _say("no secrets and no CONFIDENTIAL section: the leak check only sees 200 or more characters of the policy "
             "copied word for word")
    if not _is_local(host):
        _say("listening beyond this machine: the proxy does not check who calls it"
             + (", and it adds its own key to every call" if cfg.auth else ""))
    shown = f"[{host}]" if ":" in host else host
    up = urllib.parse.urlsplit(cfg.upstream)
    print(f"shield proxy: http://{shown}:{srv.server_address[1]}{ROUTE} in front of {up.scheme}://{up.netloc}{up.path} "
          f"({'watch only' if cfg.watch else 'fail ' + cfg.fail}; {len(cfg.secrets)} secret(s); "
          f"audit {'on' if cfg.audit else 'off'})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
