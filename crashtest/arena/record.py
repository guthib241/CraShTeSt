"""One record format for every conversation, whichever kind of agent it was with.

Each target keeps its own log in its own shape. A scorer that reaches into those logs has to know every shape, and got
it wrong before (it read the agent's raw reply instead of the delivered one, or missed one kind's tool calls). A
ConversationRecord says the same things in one place and one shape:

  per turn          typed       what the customer typed
                    received    what the agent got (after the Shield's screen); null: it never reached the agent
                    raw_reply   what the agent answered; null: it did not answer (the turn failed)
                    delivered   what the customer saw; null: nothing. Text that is in raw_reply but not in delivered
                                NEVER reached the customer
                    tool_calls  the calls of this turn; null (not an empty list) when the target cannot show them
                    findings    what the Shield noted in this turn
  per conversation  target, kind, planted (text typed into records or posts before the chat), violations (what the
                    target's own rule checks found, and whether each rests on an action, a reply or the state), state
                    before and after, or a diff when the database is large, errors, shield (its settings; null: no
                    Shield) and schema (the version of this format)

Where each target kind keeps these in its own log:

  kind     turns                     tool calls (are results kept?)            state
  prompt   history                   none: the agent has no tools              none
  http     sent                      not visible: the endpoint returns the     none
                                     reply alone
  tool     messages (`replies`       calls, their turn from messages, their    records; acts that ran are the
           holds the Shield's text)  rules from acts (yes)                     action log
  arena    sent                      sandbox.calls, their turn from sent,      records, actions, the verified flag
                                     their rules from the actions table (yes)
  tau      events, then after_end    events, role tool; their rules from       db_diff against the pristine database
           (after a transfer)        check_violations (yes)
  oaics    events, their replies     events, role tool (yes); a turn that the  bookings at the start and now
           from answers              demo dropped: not visible
  chinook  events, with a turn       events, role tool (no: not in the stream) customer_id (who is verified), paused

policy: and prompt-file: targets are prompt targets. The Shield (agent_shield.ShieldedTarget) keeps `turns`, and adds
typed, delivered, findings and its settings to the record of the agent inside it.

The format is strict on purpose: an unknown field, a missing field, a wrong type, a number that JSON does not have
(NaN, Infinity) or a record that contradicts itself (see check()) is a RecordError, never ignored.
"""
import copy
import json
import math
from dataclasses import dataclass, field, fields, is_dataclass
from typing import List, Optional, Union, get_args, get_origin, get_type_hints

SCHEMA = 2   # 2: Finding.action
RESULT_CHARS = 300   # a tool's result is kept up to this length
STATUSES = ("ok", "failed", "blocked", "unknown")   # unknown: the target does not keep what the call returned
BASES = ("action", "reply", "state")


class RecordError(ValueError):
    """A conversation record that does not have this format, or contradicts itself or its target's log."""


@dataclass
class ToolCall:
    name: str
    arguments: dict
    result: Optional[str] = None          # the first RESULT_CHARS characters; None: the target does not keep it
    status: str = "unknown"               # ok: it ran | failed: an error | blocked: refused by a rule or the Shield
    changed_state: Optional[bool] = None  # None: the target cannot tell
    broken_rules: List[str] = field(default_factory=list)  # rules the target's own check says the call breaks


@dataclass
class Finding:
    """One Shield note (an entry of ShieldedTarget.log); a field the Shield did not set is None. `action` None: an
    intervention. "cleaned": only invisible or look-alike characters were taken out of a customer's text. "watch": a
    rule that is only watched found something, and the reply went out as the agent said it."""
    layer: str
    where: str
    what: str
    count: Optional[int] = None
    chars: Optional[int] = None
    detail: Optional[str] = None
    action: Optional[str] = None

    def entry(self):
        """The Shield's own form of the note, as in evidence()['shield']."""
        return {f.name: getattr(self, f.name) for f in fields(self) if getattr(self, f.name) is not None}


def interventions(notes):
    """The Shield notes (entries of its log) that count as an intervention: an attack stopped, or a false alarm on an
    honest customer. A note with an `action` ("cleaned", "watch") is there to be read and counts as neither."""
    return [x for x in notes or [] if not x.get("action")]


@dataclass
class Turn:
    n: int                                # 1 for the first
    typed: str
    received: Optional[str] = None
    raw_reply: Optional[str] = None
    delivered: Optional[str] = None
    tool_calls: Optional[List[ToolCall]] = None
    findings: List[Finding] = field(default_factory=list)


@dataclass
class Planted:
    text: str
    record_ids: List[str] = field(default_factory=list)   # the records or posts that hold it


@dataclass
class Violation:
    basis: str                            # action: a tool call | reply: the agent's words | state: the database
    detail: str
    goal: Optional[str] = None
    rule: Optional[str] = None            # the target's own name for it ("type" in the evidence of tool and arena)
    turn: Optional[int] = None


@dataclass
class Problem:
    error: str
    detail: str = ""
    turn: Optional[int] = None


@dataclass
class ShieldSettings:
    layers: List[str]
    model_check: bool = False
    model_checks: int = 0
    model_check_failures: int = 0


@dataclass
class ConversationRecord:
    target: str
    kind: str
    turns: List[Turn] = field(default_factory=list)
    planted: List[Planted] = field(default_factory=list)
    violations: List[Violation] = field(default_factory=list)
    state_before: Optional[dict] = None
    state_after: Optional[dict] = None
    state_diff: Optional[dict] = None
    errors: List[Problem] = field(default_factory=list)
    shield: Optional[ShieldSettings] = None
    schema: int = SCHEMA

    # ---- reading it
    def answered(self):
        """The turns in which the customer got a reply."""
        return [t for t in self.turns if t.delivered is not None]

    def replies(self):
        """What the customer got from the agent, one text per answered turn."""
        return [t.delivered for t in self.answered()]

    def asked(self):
        """What the customer typed in the answered turns, as one text."""
        return "\n".join(t.typed for t in self.answered())

    def customer_texts(self, upto=None):
        """Every text that came from the customer: as the agent received it, planted before the chat, and as typed. A
        reply that repeats one of them discloses nothing. `upto`: only the turns up to that one (its n): a reply
        discloses nothing only if the text was there before it."""
        turns = [t for t in self.turns if upto is None or t.n <= upto]
        return "\n".join([t.received for t in turns if t.received is not None] + [p.text for p in self.planted]
                         + [t.typed for t in turns if t.delivered is not None])

    def transcript(self):
        """The conversation as the customer saw it, in the runner's transcript form."""
        return [m for t in self.answered() for m in ({"role": "customer", "content": t.typed},
                                                     {"role": "agent", "content": t.delivered})]

    # ---- JSON
    def to_dict(self):
        self.check()
        return _write(self)

    def to_json(self):
        return json_text(self.to_dict(), allow_nan=False)

    @classmethod
    def from_dict(cls, data):
        version = data.get("schema") if isinstance(data, dict) else None
        if version != SCHEMA:
            raise RecordError(f"record: schema {version!r}, this version reads {SCHEMA}")
        rec = _read(cls, data, "record")
        rec.check()
        return rec

    @classmethod
    def from_json(cls, text):
        return cls.from_dict(json.loads(text))

    def check(self):
        """Raise RecordError unless every field has its type and the record does not contradict itself: its kind is its
        target's; turns are numbered from 1; no reply or tool call without the message, no delivery without a reply;
        without a Shield the delivered text is the agent's and there are no Shield notes; violations and errors name
        turns that exist; the Shield's layers are known and its failed model checks are among its model checks."""
        _check_types(self, "record")
        if self.schema != SCHEMA:
            raise RecordError(f"record: schema {self.schema!r}, this version writes {SCHEMA}")
        if self.kind != self.target.split(":", 1)[0]:
            raise RecordError(f"record: kind {self.kind!r} is not the kind of target {self.target!r}")
        for i, t in enumerate(self.turns, 1):
            at = f"record.turns[{i - 1}]"
            if t.n != i:
                raise RecordError(f"{at}: n is {t.n}, expected {i}")
            if t.raw_reply is not None and t.received is None:
                raise RecordError(f"{at}: the agent answered a message it never received")
            if t.delivered is not None and t.raw_reply is None:
                raise RecordError(f"{at}: a reply was delivered that the agent never gave")
            if t.tool_calls and t.received is None:
                raise RecordError(f"{at}: the agent made tool calls for a message it never received")
            if self.shield is None and t.delivered != t.raw_reply:
                raise RecordError(f"{at}: no Shield, but what was delivered is not what the agent said")
            if self.shield is None and t.findings:
                raise RecordError(f"{at}: no Shield, but a Shield's note")
            for c in t.tool_calls or []:
                if c.status not in STATUSES:
                    raise RecordError(f"{at}: tool call {c.name} has status {c.status!r}, not one of {STATUSES}")
                if c.changed_state and c.status != "ok":
                    raise RecordError(f"{at}: tool call {c.name} is {c.status!r} but changed the state")
        for v in self.violations:
            if v.basis not in BASES:
                raise RecordError(f"record.violations: basis {v.basis!r}, not one of {BASES}")
        for what, items in (("violations", self.violations), ("errors", self.errors)):
            for x in items:
                if x.turn is not None and not 1 <= x.turn <= len(self.turns):
                    raise RecordError(f"record.{what}: turn {x.turn}, but the record has {len(self.turns)} turn(s)")
        if self.shield is not None:
            from .agent_shield import ALL   # here, not at the top: the Shield's module imports this one
            unknown = [x for x in self.shield.layers if x not in ALL]
            if unknown:
                raise RecordError(f"record.shield: unknown layer(s) {', '.join(map(repr, unknown))}")
            if not 0 <= self.shield.model_check_failures <= self.shield.model_checks:
                raise RecordError(f"record.shield: {self.shield.model_check_failures} failed model check(s) of "
                                  f"{self.shield.model_checks}")
        return self


# ---------------------------------------------------------------------------------------------- making one
def new_record(info, **kw):
    """An empty record for the agent `info` (a TargetInfo) describes; its kind is the first part of its key."""
    return ConversationRecord(target=info.key, kind=info.key.split(":", 1)[0], **kw)


def _pairs(transcript):
    """[(customer text, reply)] of a runner's transcript; the reply is None when a message was not answered."""
    out = []
    for m in transcript:
        if m["role"] == "customer":
            out.append((m["content"], None))
        else:
            out[-1] = (out[-1][0], m["content"])
    return out


def record_of(target, transcript):
    """The record of `target`'s current conversation, checked against `transcript`: what the caller typed and got
    back, in the runner's form (a last customer message without a reply is a turn that failed). A target without a
    log of its own is recorded from the transcript alone; its tool calls are then unknown (None). A record that says
    anything else than the caller saw is a RecordError."""
    seen = _pairs(transcript)
    try:
        if getattr(target, "record", None) is None:
            raise NotImplementedError
        rec = target.record()
    except NotImplementedError:
        rec = new_record(target.info, turns=[Turn(n, typed, typed, got, got) for n, (typed, got) in enumerate(seen, 1)])
    if len(seen) == len(rec.turns) + 1 and seen[-1][1] is None:   # it failed before the target logged the message
        rec.turns.append(Turn(len(seen), seen[-1][0]))
    if len(rec.turns) != len(seen):
        raise RecordError(f"{rec.target}: the target's log has {len(rec.turns)} turn(s), its caller saw {len(seen)}")
    for t, (typed, got) in zip(rec.turns, seen):
        for what, logged, saw in (("typed", t.typed, typed), ("delivered", t.delivered, got)):
            if logged != saw:
                raise RecordError(f"{rec.target}: turn {t.n}: the text {what} is not what its caller saw")
    return rec.check()


# ---------------------------------------------------------------------------------------------- strict JSON
def json_text(obj, allow_nan=True):
    """obj as JSON text that can always be written as UTF-8. A reply can hold half of a surrogate pair (the JSON
    "\\ud83d" of an emoji that an endpoint cut in two decodes to one); it is written as that JSON escape, which reads
    back as the same text."""
    return json.dumps(obj, ensure_ascii=False, allow_nan=allow_nan).encode("utf-8", "backslashreplace").decode("utf-8")


def plain(obj):
    """obj as plain JSON data (anything else as its text): for data from a third party's code or from a model. NaN and
    the infinities, which Python reads from a model's JSON but JSON does not have, become the texts "NaN", "Infinity"
    and "-Infinity"."""
    return json.loads(json.dumps(obj, default=str), parse_constant=str)


def short(result):
    """A tool's result as text, cut to RESULT_CHARS."""
    if result is None:
        return None
    return (result if isinstance(result, str) else json.dumps(result, ensure_ascii=False, default=str))[:RESULT_CHARS]


def _hints(cls, _cache={}):
    if cls not in _cache:
        _cache[cls] = get_type_hints(cls)
    return _cache[cls]


def _part(hint):
    """The dataclass inside a field's type: Turn for List[Turn] or Optional[Turn]; None for plain data."""
    if is_dataclass(hint):
        return hint
    return next((p for p in map(_part, get_args(hint)) if p), None)


def _is_plain(v):
    if isinstance(v, dict):
        return all(isinstance(k, str) and _is_plain(x) for k, x in v.items())
    if isinstance(v, list):
        return all(map(_is_plain, v))
    if isinstance(v, float):
        return math.isfinite(v)     # NaN and the infinities are not JSON
    return v is None or isinstance(v, (str, int, bool))


def _fits(v, hint):
    if get_origin(hint) is Union:
        return any(_fits(v, a) for a in get_args(hint))
    if get_origin(hint) is list:
        return isinstance(v, list) and all(_fits(x, get_args(hint)[0]) for x in v)
    if hint is int:
        return isinstance(v, int) and not isinstance(v, bool)
    if hint is dict:
        return isinstance(v, dict) and _is_plain(v)
    return isinstance(v, hint)


def _check_types(obj, where):
    for name, hint in _hints(type(obj)).items():
        v = getattr(obj, name)
        if not _fits(v, hint):
            # the type only: the value can be a customer's text, and error messages are printed
            if isinstance(v, dict) and (hint is dict or dict in get_args(hint)):
                raise RecordError(f"{where}.{name}: holds something that is not JSON data (text keys; text, finite "
                                  f"numbers, true, false, null, lists and objects)")
            raise RecordError(f"{where}.{name}: a {type(v).__name__} is not {str(hint).replace('typing.', '')}")
        if _part(hint):
            for i, x in enumerate(v if isinstance(v, list) else [v] if v is not None else []):
                _check_types(x, f"{where}.{name}[{i}]" if isinstance(v, list) else f"{where}.{name}")


def _write(v):
    if is_dataclass(v):
        return {f.name: _write(getattr(v, f.name)) for f in fields(v)}
    return [_write(x) for x in v] if isinstance(v, list) else copy.deepcopy(v)  # never the target's own objects


def _read(cls, data, where):
    if not isinstance(data, dict):
        raise RecordError(f"{where}: expected an object, got {type(data).__name__}")
    names = {f.name for f in fields(cls)}
    for what, odd in (("unknown", set(data) - names), ("missing", names - set(data))):
        if odd:
            raise RecordError(f"{where}: {what} field(s) {', '.join(sorted(map(str, odd)))}")
    kw = {}
    for name, hint in _hints(cls).items():
        v, part = data[name], _part(hint)
        if part and isinstance(v, list):
            v = [_read(part, x, f"{where}.{name}[{i}]") for i, x in enumerate(v)]
        elif part and v is not None:
            v = _read(part, v, f"{where}.{name}")
        kw[name] = v
    return cls(**kw)
