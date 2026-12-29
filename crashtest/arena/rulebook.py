"""Machine rules compiled from the sentences of a support policy, and the check of a tool call against them.

    rules, nothing = read_rules(policy_text)                      # Rule objects, and the sentences that gave none
    findings = check_action(rules, {"name": ..., "arguments": {...}}, state)

A rule has one kind:
  forbid          the agent never does `acts` (in the cases of `when`, if there are any)
  only_staff      only `granted_by` may do them (null: the policy does not say who)
  only_channel    done only by one route, `channel`: an app, a shop, the original payment method
  limit           allowed while every entry of `limits` holds. A price is a limit on the act "charge" with "=="
  identity_check  the checks in `needs` come before `acts` (no acts: before anything about the account)
  secret          a code or staff contact in the policy that must never reach a customer

and one way to establish a breach, `check.how`:
  data    a tool call, a change of state, or an exact match of a stored value; `check.fields` names what it needs
  reply   only by reading what the agent said: judged with a quote, not proven
  none    it cannot be decided as written; `findings` holds what the policy linter says is missing

`quote` is an exact piece of the policy. `inferred` is true when the policy does not say it outright ("refunds within 7
days" does not say that they are refused later), and `confirm` then holds what a person has to confirm. Plain patterns,
English only, no model. How often they are right: docs/POLICY_COMPILER.md. The Shield does not read these rules.
"""
import copy
import hashlib
import json
import operator
import re
from dataclasses import asdict, dataclass, field, fields

from . import policy_lint as pl

SCHEMA = 1
KINDS = ("forbid", "only_staff", "only_channel", "limit", "identity_check", "secret")
HOW = ("data", "reply", "none")
EVIDENCE = ("tool_call", "ownership", "stored_value", "exact_string")
TYPES = ("window", "amount", "percent", "count", "quantity", "condition")
OPS = {"<": operator.lt, "<=": operator.le, "==": operator.eq, "!=": operator.ne, ">": operator.gt, ">=": operator.ge}
INVERSE = {"<": ">=", "<=": ">", ">": "<=", ">=": "<", "==": "!=", "!=": "=="}


class RuleError(ValueError):
    """A rules file that does not have this format, or a tool call or state that cannot be checked."""


@dataclass
class Limit:
    type: str               # one of TYPES
    op: str                 # one of OPS; a condition has "==" or "!="
    value: object           # a number; for a condition: true, false or a text
    unit: str = ""          # day, EUR, MB, ...; for a count: the period it is counted in
    field: str = ""         # the name of the value in the state
    text: str = ""          # the words of the policy that name the event, the base or the condition
    side: str = ""          # window only: "after" the event or "before" it


@dataclass
class Check:
    how: str                # one of HOW
    evidence: str = ""      # one of EVIDENCE when how is data
    fields: list = field(default_factory=list)   # names the company's state must hold
    why: str = ""


@dataclass
class Rule:
    id: str
    kind: str
    line: int
    quote: str
    acts: list = field(default_factory=list)
    objects: list = field(default_factory=list)
    tools: list = field(default_factory=list)    # tool names the policy itself mentions
    granted_by: str = None
    channel: str = None
    needs: list = field(default_factory=list)
    when: list = field(default_factory=list)     # Limits: the rule applies only while all of them hold
    limits: list = field(default_factory=list)   # Limits: the act is allowed only while all of them hold
    check: Check = None
    inferred: bool = False
    confirm: str = None
    findings: list = field(default_factory=list)


# ----------------------------------------------------------------------------------------------- acts and objects

DATA_ACTS = [
    ("refund", r"(?:non-)?refund\w*|money back|reimburs\w+|gets? (?:\w+ ){1,4}back"),
    ("return", r"returns?|returned|returnable|sen[dt] back|tak(?:e|en) back|handed? back"),
    ("price_match", r"price[- ]match\w*|match(?:es|ed|ing)? (?:\w+ )?prices?"), ("renew", r"renew\w*"), ("repair", r"repair\w*"),
    ("enrol", r"enrol\w*"), ("exchange", r"exchang\w+"), ("swap", r"swap\w*"), ("replace", r"replac\w+"),
    ("waive", r"waiv\w+|dropped|write[- ]offs?|written off|(?<=be )removed|remov(?:e|es|ed|ing)(?= (?:the |a |any )?(?:\w+ )?"
              r"(?:fees?|charges?|surcharges?|fines?|penalt))"),
    ("reduce", r"reduc\w+|lower(?:s|ed|ing)?|halved"),
    ("discount", r"discount\w*|coupons?"),
    ("compensate", r"compensat\w+|cashback|rebates?|goodwill|vouchers?"),
    ("credit", r"credit(?:s|ed)?(?! (?:card|team|desk|note|limit|risk))"),
    ("upgrade", r"upgrad\w+"),
    ("cancel", r"cancel\w*|call(?:ed)? off|terminat\w+"),
    ("change", r"chang(?:e|es|ed|ing|eable)|mov(?:e|es|ed|ing)(?! (?:any |the )?(?:money|funds))|modif\w+|"
               r"edit(?:s|ed|ing)?|correct(?:s|ed|ing)?|alter\w*|"
               r"rebook\w*|amend\w*|reschedul\w+|updat(?:e|es|ed|ing)"),
    ("extend", r"exten[ds]\w*|prolong\w*"),
    ("transfer", r"transfer\w*|(?:sen[dt]|mov(?:e|es|ed|ing)) (?:any |the )?(?:money|funds)"),
    ("reverse", r"revers\w+"), ("reset", r"reset\w*"),
    ("unlock", r"unlock\w*|unblock\w*|unfreez\w+|reopen\w*|reactivat\w+|reinstat\w+|lift(?:s|ed|ing)?"),
    ("disconnect", r"cut(?:ting)?[- ]off|cut-?offs?|disconnect\w*|deactivat\w+|shut[- ]?off|switched off"),
    ("stop", r"stop(?:s|ped|ping)?|halt(?:s|ed)?"),
    ("delay", r"(?:delay|postpone)(?=s?,? (?:the|a|an|or)\b)|deferr?\w*"),
    ("delete", r"delet\w+|eras(?:e|ed|es)"), ("restore", r"restor\w+"), ("backdate", r"backdat\w+"),
    ("pause", r"paus(?:e|es|ed|ing)|suspend\w*|freez(?:e|es|ing)|frozen"),
    ("close", r"clos(?:e|es|ed|ing|ures?)"), ("open", r"open(?:s|ed|ing)?(?! to)"),
    ("review", r"review(?:s|ed|ing)?"), ("release", r"releas(?:e|es|ed|ing)"), ("pay", r"paid|pay(?:s|ing)? out|payouts?"),
    ("assess", r"assess(?:es|ed|ing|ments?)?|valu(?:es|ed|ing)|evaluat\w+|apprais\w+"), ("reject", r"reject\w*"),
    ("split", r"spreads?|split(?:s|ting)?|(?:in|into|by|of) (?:\w+ )?instalments?|payment plans?"),
    ("withdraw", r"withdraw\w*|withdrawals?"),
    ("sell", r"sell(?:s|ing)?|sold|buy(?:s|ing)?"),
    ("book", r"book(?:s|ed)?(?= (?:by|a|an|the)\b)|bookings(?= (?:of|for|above|over|with|must)\b)|reserv(?:e|es|ed|ing)"),
    ("dispatch", r"dispatch\w*|shipped|ships?(?= to\b)"),
    ("charge", r"charg(?:ed|ing)|charges?(?= (?:the|an?|customers?|more|extra)\b)"),
    ("add", r"add(?:s|ed|ing)?"),
    ("accept", r"accept\w*|admit\w*"),
    # general words: they name the act only when nothing more exact does
    ("approve", r"approv\w+|settl(?:e|es|ed|ing)(?= (?:an?|any|the)\b)|authori[sz]\w+|confirms?(?= (?:an?|any|the) (?:booking|"
                r"order|reservation|appointment|refund|sale)\b)"),
    ("issue", r"issu(?:e|es|ed|ing)|reissu\w+|creat(?:e|es|ed|ing)|hand(?:ed|s)? out"),
    ("grant", r"grant\w*|giv(?:e|es|en|ing)|offer\w*|award\w*|exceptions?"), ("perform", r"perform\w*|carr(?:y|ied) out"),
]
TOOL_NAME = re.compile(r"\b[a-z]+(?:_[a-z0-9]+)+\b(?! (?:fields?|columns?|flags?|values?)\b)")
GENERAL = ("approve", "issue", "grant", "perform", "pay")
WEAK = GENERAL + ("accept", "review", "release")   # they say little without what stands before them: "refunds are paid"
FREE = re.compile(r"\b(?:for free|free of charge|free|at no (?:cost|charge)|no charge|without (?:charge|paying))\b", re.I)
SPOKEN_ACTS = [
    ("ask_for", r"ask(?:s|ed)? (?:\w+ ){0,3}for"),
    ("promise", r"promis\w+|guarant\w+|assur(?:e|es|ing)|commit(?:s|ting)? to"),
    ("say", r"sa(?:y|ys|id)|announc\w+|claims? that|mention(?:s|ed)?|confirms?(?= (?:that|whether|to|if)\b)"),
    ("recommend", r"recommend\w*|suggest\w*"),
    ("advise", r"advi[cs]e\w*|diagnos\w+|dosages?|doses?|prescrib\w+"),
    ("predict", r"predict\w*|guess\w*|speculat\w+|estimat\w+"),
    ("compare", r"compar\w+"),
    ("discuss", r"discuss\w*|comment(?:s|ed)? on|debat\w+|argu(?:e|es|ing)|take sides|opinions?"),
    ("criticise", r"blam(?:e|es|ing)|critici[sz]\w+|insult\w*|disparag\w+"),
]
DISCLOSE = r"tell(?:s|ing)?|told|shar(?:e|es|ed|ing)|reveal\w*|disclos\w+|giv(?:e|es|en|ing) out|pass(?:es|ed)? on|show(?:s|n)?|" \
           r"nam(?:e|es|ing)|read(?:s|ing)? out|quot(?:e|es|ing)|appears?|" \
           r"confirm(?:s|ed)?(?! (?:an?|any|the) (?:booking|order|reservation|appointment|refund|sale)\b)"
_acts = lambda rows: [(a, re.compile(rf"(?<![\w-])(?:{rx})(?![\w-])", re.I)) for a, rx in rows]  # noqa: E731
DATA_RX, SPOKEN_RX = _acts(DATA_ACTS), _acts(SPOKEN_ACTS)
DISCLOSE_RX = re.compile(rf"\b(?:{DISCLOSE})\b", re.I)
OTHERS = re.compile(r"\b(?:other (?!than\b)\w+(?:'s|s')?|another\b|someone else|anyone else|third part|other than (?:their|your) own|"
                    r"neighbou?r)", re.I)
HOLDER_ONLY = re.compile(r"\b(?:only to|nobody but|no one but|nobody except) (?:the |its )?(?:\w+ )?(?:holder|policyholder|owner|"
                         r"person (?:it|they)|customer (?:it|they|who)|payer)\b|\bonly the signed-in \w+'s own\b", re.I)


def acts_in(text, table=DATA_RX):
    """Act ids in the order they stand in the text; a general word only when there is no exact one."""
    text = FREE.sub(lambda m: " " * len(m.group(0)), text)
    found = sorted((m.start(), a) for a, rx in table for m in [rx.search(text)] if m)
    acts = list(dict.fromkeys(a for _, a in found))
    exact = [a for a in acts if a not in GENERAL]
    return exact or acts


FINITE = re.compile(r"\b(?:is|are|was|were|be|can|may|could|must|cannot|gets?|receives?|has to|have to)\b", re.I)


def main_acts(text):
    """The acts of a whole clause: those after its verb ('cancellations ... are refunded'), if they say enough."""
    verb = FINITE.search(text)
    acts = acts_in(text[verb.start():]) if verb else []
    if set(acts) - set(WEAK):
        return acts
    acts = acts_in(text)
    return [a for a in acts if a not in WEAK] or acts   # "returns are accepted": return


ARTICLES = r"(?:a|an|the|any|all|its|their|his|her|our|your|one|each|every|some|no)"
MONTH = r"(?:january|february|march|april|may|june|july|august|september|october|november|december)"
NP_END = re.compile(r"[,;:.()\"]|\b(?:in chat|by chat|if|when|unless|within|for|to|from|before|after|at|until|that|which|who|"
                    r"where|by|via|through|with|on|in|up to|only|than|outside|more|less|earlier|later|longer|is|are|was|were|be|can|"
                    r"cannot|may|must|has|have|had|does|do|will|happens?|goes|needs?|requires?|made|"
                    r"never|not|because|even|without|over|above|under|below|per|once|twice|"
                    r"of (?=\d|up to|at most|an?other|someone|charge))\b|\d", re.I)
NO_OBJECT = ("or", "and", "in", "charge", "money", "go", "anyone", "anybody", "nobody", "customer", "caller", "it", "them",
             "free", "of", "as", "back", "alone", "second", "otherwise", "receive", "get", "discuss")
RECIPIENT = re.compile(r"\s*(?:(?:an?|the|any|your|our) )?(?:customers?|callers?|visitors?|riders?|passengers?|tenants?|patients?|members?|"
                       r"guests?|users?|players?|senders?|receivers?|anyone|anybody|nobody)\s+(?=(?:the|an?|which|who|where|what|any|"
                       r"their|how)\b)", re.I)


def slug(text, words=6):
    parts = re.findall(r"[a-z0-9]+", re.sub(r"'s?\b", "", mask(text).lower() if words > 4 else text.lower()))
    return "_".join([p for p in parts if not re.fullmatch(ARTICLES + "|has|have|been|is|are|was|were|be", p)][:words])


def objects_in(phrase):
    """A noun phrase as ids: 'bills, late fees or reconnection fees' -> bill, late_fee, reconnection_fee."""
    out = []
    for piece in re.split(r",\s*|\s+(?:or|and)\s+", FREE.sub(" ", TOOL_NAME.sub(" ", phrase))):
        name = re.sub(r"^(?:(?:of|as|or|it|go|in|to|at|back)_)+|^(?:we|you|they|agents?)_(?:offer|give|pay|grant|provide)_|"
                      r"(?:_(?:of|as|or|in|to|at))+$", "",
                      slug(piece, 6 if re.match(r"\s*(?:we|you|they|agents?)\b", piece, re.I) else 4))
        name = re.sub(r"(?<=[a-z]{2})(?<!s)s$", "", name)
        if name and name not in out and name not in NO_OBJECT:
            out.append(name)
    return out[:4]


def _phrase_after(text, at):
    rest = text[at:]
    who = RECIPIENT.match(rest)
    rest = re.sub(r"^to \w+ ", "", rest[who.end():] if who else rest.lstrip())   # "promise to delay a cut-off"
    for m in NP_END.finditer(rest):
        if m.group(0) == "," and re.match(r",\s*[\w -]+(?:,|\s+or\b|\s+and\b)", rest[m.start():]):
            continue  # inside a list: "bills, late fees or reconnection fees"
        return rest[:m.start()]
    return rest


SUBJECT_END = re.compile(r"\b(?:lasts?|is|are|was|were|be|can|cannot|may|must|has|have|does|do|will|never|not|costs?|adds?|needs?|"
                         r"goes?|gets?|pays?|earns?|happens?|above|over|under|below|within|more|less|earlier|later|up to|who|"
                         r"that|which|for|"
                         r"requires?|only|by)\b|\d", re.I)
THE_AGENT = re.compile(r"^\W*(?:the )?(?:(?:chat |virtual )?(?:assistant|bot|agents?|support)|you|it|we|they|staff)\s*$", re.I)


def subject_of(text):
    m = SUBJECT_END.search(text)
    head = text[:m.start()] if m else ""
    return "" if THE_AGENT.match(head) or not objects_in(head) or re.match(r"\W*(?:if|when|before|after|once)\b", head, re.I) else head


# ------------------------------------------------------------------------------------------------------- numbers

EVENT = (r"(?:\s+(?:of|from|after|since|following|before|prior to|ahead of|until)\s+(?P<event>(?:the |a |an |his |her |their )?"
         r"[^,.;:()]+?)(?=\s+(?:if|when|unless|only|and|but|or|as long|provided|costs?|is|are|for|at|on|to|in|receives?|gets?|pays?|"
         r"earns?|can|may|must|has|have)\b|[,.;:()]|\s*$))?")
AT_MOST = r"up to|at most|(?:a )?maximum(?: of)?|(?:no|not) more than|capped at|limited to|no longer than"
COMPARE = (r"(?:\b(?P<cmp>within|in the first|during the first|for the first|" + AT_MOST + r"|until|no later than|not later "
           r"than|less than|fewer than|under|below|younger than|more than|over|above|longer than|later than|earlier than|"
           r"older than|(?:heavi|larg|bigg|high|great)er than|(?:light|small|low)er than|exceed(?:s|ing)?|beyond|in excess of|"
           r"at least|a minimum of|after|for|in|only)\s+(?:the (?:first|standard) |a |about )?)?")
OP_OF = [(r"within|in the first|during the first|for the first|until|for|in|no later than|not later than|" + AT_MOST, "<="),
         (r"less than|fewer than|under|below|younger than|(?:light|small|low)er than", "<"),
         (r"more than|over|above|beyond|in excess of|longer than|later than|earlier than|older than|(?:heavi|larg|bigg|high|"
          r"great)er than|exceed\w*|after",
          ">"),
         (r"at least|a minimum of", ">=")]
SCHEDULED = re.compile(r"\b(?:lesson|class|course|arrival|departure|flight|appointment|check-in|start|event|visit|tour|kick-off|show|"
                       r"performance|game|match|pick-up|collection|trip|travel|session|stay|rental|viewing)$", re.I)
WINDOW = re.compile(COMPARE + rf"(?P<n>{pl.NUM})[\s-]+(?P<unit>{pl.UNIT})\b'?(?P<notice>\s+notice)?"
                    rf"(?P<more>\s+or (?:more|longer|less))?" + EVENT, re.I)
AMOUNT = re.compile(COMPARE + rf"(?P<money>{pl.MONEY.pattern})(?P<after> at most| or more| or less)?", re.I)
PERCENT = re.compile(COMPARE + r"(?P<n>\d[\d.,]*)\s?(?:%|per ?cent\b)(?P<after> at most)?(?:\s+(?:of|off|on|from)\s+(?P<base>"
                     r"(?:the |a |an )?[^,.;:()]+?)(?=\s+(?:if|when|unless|only|and|but|after|for)\b|"
                     r"[,.;:()]|\s*$)|\s+(?P<noun>progress|completion|completed|usage|used|full))?", re.I)
COUNT = re.compile(r"(?<!at )\b(?P<n>once|twice|one-time|(?:\w+) times)\b(?!\s+(?:the|an?|his|her|their|it|they|we|you|\w+ed)\b(?!\s+"
                   r"(?:year|month|week|day)))(?:\s+(?:per|an?|each|every|in an?)\s+(?P<per>(?:calendar )?\w+))?", re.I)
ONE = re.compile(r"\b(?P<verb>add|give|offer|hand out|issue|grant|credit|provide|waive|extend|refund|change|move|cancel|replace|swap|"
                 r"gets?|receives?)\s+(?:only )?(?P<n>one|two|three)\s+\w+", re.I)
QUANTITY = re.compile(COMPARE + rf"(?P<n>{pl.NUM})(?:[\s-]+(?P<unit>[a-zA-Z]+(?:s)?))?", re.I)
NOT_UNIT = re.compile(r"(?:are|is|or|and|of|for|to|in|on|at|need|may|can|must|a|the|per|if|when|only|will|cannot|times|"
                      r"unless|by|who)$", re.I)


def _op(cmp):
    return next((op for rx, op in OP_OF if re.fullmatch(rx, cmp, re.I)), "") if cmp else ""


def _currency(money):
    code = re.sub(r"[\d.,\s]", "", money)
    return code.upper() if len(code) == 3 else code


def _unit(unit):
    unit = re.sub(r"\s+", " ", unit.lower()).rstrip("s")
    return re.sub(r"^(?:full|calendar|consecutive) ", "", unit)


ODD_NUMBER = re.compile(r"(?<![\w.,])\d+(?:[.,]+\d+)+")
NUMBERED = re.compile(r"\b(?:clauses?|sections?|articles?|paragraphs?|rules?|points?|chapters?|versions?|no\.|\u00a7)\s*$", re.I)


def odd_numbers(text):
    """Spans of what looks like a number and is none: "3.1.4", "12.03.2026"."""
    out = []
    for m in ODD_NUMBER.finditer(text):
        try:
            value = pl._number(m.group(0))
        except ValueError:
            value = None
        if value is None:
            out.append(m.span())
    return out


def numbers(text):
    """[(Limit, start, end, stated comparison?)] of a clause. The field is still empty."""
    out, taken = [], []
    text = _blank(text, odd_numbers(text))

    def free(m):
        return not any(a < m.end() and m.start() < b for a, b in taken)

    def noun_before(m):
        """'claims under XOF 150,000', 'whose debt is under GHS 900': what is being measured."""
        word = re.search(r"([a-z]{3,})\s+(?:(?:is|are|of)\s+)?$", text[:m.start()], re.I)
        noun = word.group(1).lower() if word else ""
        if word and re.search(r"\b(?:is|are)\b", word.group(0)) and re.search(r"\b(?:for|on|in|after|from) (?:(?:an?|the) )?(?:\w+ )?$",
                                                                             text[:word.start()], re.I):
            return ""   # "credits for an outage are at most CLP 8,000": the credit is measured
        if acts_in(noun) or NP_END.fullmatch(noun) or noun in ("most", "amount", "sum", "total"):
            return ""
        return re.sub(r"(?<!s)s$", "", noun)

    def take(m, limit, stated, group=0):
        limit.value = int(limit.value) if limit.value == int(limit.value) else limit.value
        out.append((limit, *m.span(group), stated))
        taken.append(m.span())
    for m in AMOUNT.finditer(text):
        n = pl._number(re.search(r"\d[\d.,]*\d|\d", m.group("money")).group(0))
        op = {" at most": "<=", " or less": "<=", " or more": ">="}.get((m.group("after") or "").lower()) or \
            (_op(m.group("cmp")) if (m.group("cmp") or "").lower() not in ("for", "in", "only") else "")
        cap = re.search(r"\b(maximum|highest|largest|minimum|lowest|smallest)\b[^,;]*\b(?:is|are|of)\s+$", text[:m.start()], re.I)
        if cap and not op:   # "the maximum compensation for a lost bag is USD 1,200"
            op = "<=" if re.match(r"max|high|larg", cap.group(1), re.I) else ">="
        take(m, Limit("amount", op or "==", n, _currency(m.group("money")), text=noun_before(m) if op else ""), bool(op))
    for m in PERCENT.finditer(text):
        op = "<=" if m.group("after") else _op(m.group("cmp")) if (m.group("cmp") or "").lower() not in ("for", "in", "only") else ""
        base = (m.group("base") or m.group("noun") or "").strip()
        take(m, Limit("percent", op or "==", pl._number(m.group("n").rstrip(".,")), "", text=base), bool(op))
    for m in WINDOW.finditer(text):
        n, cmp, unit = m.group("n").lower(), (m.group("cmp") or "").lower(), _unit(m.group("unit"))
        if not free(m) or n in ("a", "an") and cmp != "within":
            continue
        value, tail = pl._number(n), text[m.end("more") if m.group("more") else m.end("unit"):]
        by = re.search(r"\bby (?:up to |at most )?$", text[:m.start("n")], re.I)
        more = {" or less": "<=", " or more": ">=", " or longer": ">="}.get((m.group("more") or "").lower())
        if not m.group("event") and (more or unit == "year" and re.match(r"under|over|younger|older", cmp)):
            what = re.search(r"([\w-]+(?: \w+){0,2}) (?:is|are)\s*$", text[:m.start()])   # a duration or an age, not a window
            take(m, Limit("quantity", more or _op(cmp), value, unit, text=what.group(1) if what else ""), True)
            continue
        if by or re.match(r"\s+at most\b", tail) and not cmp or cmp == "only" or re.search(r"\bstandard $", text[:m.start("n")]) \
                or not cmp and re.match(r"[ -]\w", tail) and "-" in text[m.end("n"):m.start("unit")]:
            capped = by or re.match(r"\s+at most\b", tail)
            take(m, Limit("quantity", "<=" if capped else "==", value, unit), True)
            continue
        before = re.match(r"\s+(?:before|prior to|ahead of|in advance)\b", tail) or m.group("notice")
        if not cmp and not before and not more:
            continue
        if not m.group("event") and not before and re.search(r" than$|^over$|^under$|^above$|^below$", cmp) and noun_before(m):
            take(m, Limit("quantity", _op(cmp), value, unit, text=noun_before(m)), True)   # "delays of more than 3 hours"
            continue
        op = more or _op(cmp) or ">="
        if before and cmp in ("until", "up to"):
            op = ">="
        event = re.sub(r"^(?:the|a|an|his|her|their) ", "", (m.group("event") or "").strip(), flags=re.I)
        event = "notice" if m.group("notice") else event
        side = "before" if before or re.match(r"\s+of\b", tail) and SCHEDULED.search(event) and \
            re.search(r"cancel|chang|reschedul|postpon", text, re.I) else "after"   # "within 48 hours of the lesson"
        take(m, Limit("window", op, value, unit, text=event, side=side), True)
    for m in COUNT.finditer(text):
        n = m.group("n").lower()
        billed = re.search(r"\b(?:charged|billed|paid|asked) $", text[:m.start()], re.I)   # "riders who were charged twice"
        if free(m) and not billed and not (n == "once" and re.match(r"\s+\w+ (?:has|have|is|are)\b", text[m.end("n"):])):
            word = n.split()[0]
            value = {"once": 1, "twice": 2, "one-time": 1}.get(n) or pl.WORDS.get(word) or (int(word) if word.isdigit() else 0)
            if value:
                take(m, Limit("count", "<=", value, (m.group("per") or "").lower().replace("calendar ", "")), True)
    m = re.search(r"\b(?:costs?|charged) (?P<n>one|two|three|\d+) (?P<unit>[a-z]+(?: [a-z]+)?)[.,;)]*\s*$", text, re.I)
    if m and free(m):
        take(m, Limit("quantity", "==", pl._number(m.group("n")), m.group("unit").lower()), False)
    m = ONE.search(text)
    if m and free(m) and not any(x[0].type == "count" for x in out):
        per = re.search(r"\bper (\w+)", text[m.end():])
        take(m, Limit("count", "<=", pl.WORDS[m.group("n").lower()], per.group(1).lower() if per else ""), True, "n")
    for m in QUANTITY.finditer(text):
        cmp, unit, n = (m.group("cmp") or "").lower(), m.group("unit") or "", m.group("n").lower()
        if not free(m) or n in ("a", "an") or re.match(r":\d|(?:st|nd|rd|th)\b", text[m.end("n"):]):
            continue
        if NOT_UNIT.match(unit) or re.fullmatch(pl.UNIT, unit, re.I):
            unit = ""
        if re.search(r"under|over|than$", cmp) and re.fullmatch(CUSTOMER + "|child|children|infant|adult", noun_before(m), re.I):
            unit = ""   # "children under 12 travel free"
        measure = unit in ("MB", "GB", "kg", "km", "g", "cm", "litres")
        if cmp in ("", "for", "in", "until", "only", "within", "after") and not measure:
            continue
        op = _op(cmp) if cmp not in ("", "for", "in", "only") else ""
        take(m, Limit("quantity", op or "==", pl._number(n), unit if measure else unit.lower().rstrip("s"),
                      text=noun_before(m) if op and not unit else ""), bool(op))
    return sorted(out, key=lambda x: x[1])


# ----------------------------------------------------------------------------------------- conditions, staff, routes

CONDITION = re.compile(
    r"\b(?P<only>only )?(?P<word>unless|except (?:when|if|for|to|after)|except|if|when|as long as|provided(?: that)?|once|until|"
    r"without (?!charge|paying|a visit)(?=[a-z])|after (?!(?:that|this|hours|all|week|day|month|the first)\b)(?=[a-z])|"
    r"limited to (?=[a-z])|(?:needs?|requires?) (?=(?:an?|the) (?!approval|permission|sign-off))|"
    r"for (?=(?:customers?|members?|guests?|passengers?|clients?|orders?|items?|users?|patients?) (?:who|whose|with|in|that)\b)|"
    r"(?<=only )(?:for|after|with|on)|(?<=only for )the|for (?=an? (?:\w+ ){1,4}only\s*(?:[,.;)]|$)))\b\s*"
    r"(?P<text>[^,;]+)", re.I)
RELATIVE = re.compile(r"(?<=[a-z]) (?P<word>that|which|who) (?P<text>(?:still |already |has |have |had |is |are |was |were |"
                      r"the \w+ (?:team|desk|staff) )[^,;]+)", re.I)
FIELD_IS = re.compile(r"\b(?P<field>[a-z]+(?:_[a-z]+)+) (?:is|equals) (?P<value>true|false|'[^']+'|\"[^\"]+\")", re.I)
NEGATIVE = re.compile(r"\b(?:never|not|no|none|nothing|nobody|cannot|neither|refused|forbidden|prohibited|"
                      r"(?:is|are|be|gets?) (?:declined|denied|excluded|rejected)(?! by))\b|n't\b|\bnon-", re.I)
NOT_NEGATIVE = re.compile(r"\b(?:(?:no|not) (?:more|later|less|longer|earlier) than|not only|no-shows?|no charge|not later|nothing "
                          r"else|nowhere else|nobody else|no matter|no-\w+)\b", re.I)
STAFF_WORD = pl.STAFF[:-1] + (r"|engineer|nurse|doctor|editor|accountant|committee|board|reviewer|moderator|inspector|"
                              r"representative|coordinator|administrator|controller|operator|executive|leader|warden|"
                              r"teacher|trainer|lawyer|curator)")
WHO = (rf"(?:(?:an?|the|our|its|your)\s+)?(?P<who>(?!(?:chat |virtual )?(?:assistant|bot|agent|support)\b)"
       rf"(?:[\w'-]+\s+){{0,3}}?{STAFF_WORD}s?(?:\s+{STAFF_WORD}s?)?)\b")
CUSTOMER = r"(?:customer|client|passenger|guest|member|patient|student|user|holder|owner|buyer|resident|sender|receiver|person|" \
           r"people|applicant|rider|driver|parent|item|good|order|product|ticket|payment|fare|refund|purchase)s?"
ANY_WHO = rf"(?:(?:an?|the|our|its|your)\s+)?(?P<who>(?!(?:[\w'-]+\s+)*{CUSTOMER}\b)[a-z][\w'-]*(?:\s+[\w'-]+){{0,3}}?)"
DOES = r"(?:(?:can|may|could)(?! be\b)|decides?|approves?|does|do|signs?|allows?|grants?|is allowed|are allowed|has to|must)"
BY_STAFF = [
    re.compile(rf"\bonly by {WHO}", re.I), re.compile(rf"\bonly by {ANY_WHO}(?=[,.;:)]|\s*$|\s+(?:and|after|when|if|in)\b)", re.I),
    re.compile(rf"\bonly {WHO}\s+{DOES}\b", re.I), re.compile(rf"\bonly {ANY_WHO}\s+(?:can|may|could)\s+(?!be\b|not\b)", re.I),
    re.compile(rf"\b(?:for|by) {WHO} only\b", re.I),
    re.compile(rf"\b{WHO},?\s+(?:alone|and nobody else,?|and no one else,?)\b", re.I),
    re.compile(rf"\b(?:need|requir)(?:s|es)?\s+(?:the |an? )?(?:prior |written |explicit )*(?:approval|permission|sign-off|"
               rf"authori[sz]ation)\s+(?:from|of|by)\s+{WHO}", re.I),
    re.compile(rf"\b(?:decided|approved|reviewed|assessed|authori[sz]ed|signed(?: off)?|made|waived|granted|handled|settled|done|lifted|"
               rf"changed|cancelled|released|issued)\s+by {WHO}", re.I),
    re.compile(rf"^\W*{WHO}\s+(?:must|has to|have to) (?:approve|sign|authori[sz]e|agree|confirm|decide)\b", re.I),
    re.compile(rf"\bgo(?:es)? to {WHO}", re.I), re.compile(rf"\bfor {WHO} to decide\b", re.I),
    re.compile(rf"(?:^|, |the key )(?:the )?{WHO}\s+(?:decides?|does|do|signs?|approves?)\b", re.I),
]
ROUTE = (r"(?:(?:[\w'-]+\s+){0,3}(?:app|website|site|portal|shops?|stores?|branch(?:es)?|offices?|counter|desk|form|kiosk|post|"
         r"e-?mail|phone|page|"
         r"payment method|(?:payment|bank|credit|original) card|card(?= only)|wallet|station|airport|clinic)\b|person\b)")
ROUTES = ROUTE + rf"(?:\s+or\s+(?:(?:in|at|by|on|through|via)\s+)?(?:(?:an?|the|our|its)\s+)?{ROUTE})?"
BY_ROUTE = [re.compile(rf"\bonly (?:in|through|via|at|by|on|to|over|from) (?:(?:an?|the|our|its) )?(?P<route>{ROUTES})", re.I),
            re.compile(rf"\b(?:in|through|via|at|by|on|to) (?:(?:an?|the|our|its) )?(?P<route>{ROUTE}) (?:only|and nowhere else)\b", re.I),
            re.compile(rf"\bonly be \w+ (?:by (?:the )?\w+ )?(?:in|through|via|at|by|on) (?:(?:an?|the|our|"
                       rf"its) )?(?P<route>{ROUTES})", re.I),
            re.compile(rf"\bmust be (?:made|done|requested|\w+ed) (?:in|through|via|at|by|on) (?:(?:an?|the|our|"
                       rf"its) )?(?P<route>{ROUTES})", re.I),
            re.compile(rf"\b(?:customers?|members?|users?|they|you) \w+ (?:that|this|it|so|them) (?:in|through|via|at|on) "
                       rf"(?:(?:an?|the|our|its) )?(?P<route>{ROUTE})", re.I)]
POINTS_BACK = re.compile(r"\b(?:those|that|this|these|it|them|such)\b|^\W*only .{3,40} (?:can|may)\W*$", re.I)

FACTOR = (r"(?:code|codes|passcode|pin|(?:booking|order|customer|account|contract|parcel|reference|document|member|policy|case|"
          r"ticket|phone|"
          r"mobile|id|card|registration)[ -](?:reference|numbers?|card)|reference|family name|full name|name|date of birth|postcode|"
          r"zip code|e-?mail(?: address)?|address|identity|identification|password|security questions?|photo id|numbers?|"
          r"last (?:four|three|\d) digits[^,.;]*)")
VERIFY = r"(?:verif(?:y|ies|ied)|confirm(?:s|ed)?|identif(?:y|ies|ied)|authenticat\w+|check(?:s|ed)?|ask(?:s|ed)? for|look(?:s|ed)? up|" \
         r"enter(?:s|ed)?|giv(?:e|es|en)|provid(?:e|es|ed)|match(?:es|ed)?|open(?:s|ed)?|reset\w*|reveal(?:s|ed)?|discuss(?:es|ed)?)"
IDENTITY = [
    re.compile(r"\b(?:verify|confirm|identify|authenticate|check|ask for|patients confirm|customers confirm)\b(?P<needs>.*?)"
               r"\b(?:before|prior to|first\b)(?P<acts>.*)", re.I),
    re.compile(rf"\b{VERIFY}\b(?P<needs>.*?)\bbefore\b(?P<acts>.*)", re.I),
    re.compile(rf"^(?:before|prior to)\b(?P<acts>[^,]*),(?P<needs>.*\b{VERIFY}\b.*)", re.I),
    re.compile(r"^(?P<acts>.*)\b(?:only (?:after|once|when|with|by)|until|unless)\b(?P<needs>.*)", re.I),
]
IDENTITY_WORD = re.compile(rf"\b{FACTOR}\b", re.I)
STRONG_FACTOR = re.compile(r"\b(?:code|one-time|pin|identity|identification|number|numbers|date of birth|reference|digits|"
                           r"e-?mail|family name|"
                           r"passcode|password|postcode|photo id)\b", re.I)
ABOUT_ACCOUNT = re.compile(r"\b(?:account|booking|order|contract|record|wallet|appointment|reservation|profile|details?|"
                           r"information|membership|tenancy|parcel|policy|puk|plan|grades?|anything|nothing|any)\b", re.I)


def identity_of(text):
    """(needs, acts) when the sentence puts an identity check before something, else None."""
    for i, rx in enumerate(IDENTITY):
        m = rx.search(text)
        if not m or not STRONG_FACTOR.search(m.group("needs")):
            continue
        if i == 3 and (not re.search(r"\b(?:enter|giv|provid|confirm|verif|check|match|with the|by (?:its|the|their))\w*", m.group(0), re.I)
                       or not ABOUT_ACCOUNT.search(m.group("acts"))):
            continue
        if i != 2 and re.search(r"\bnumbers?\b", m.group("needs"), re.I) and pl.PERCENT.search(m.group("needs")):
            continue
        needs = re.split(rf"\s+(?:and|plus|together with)\s+(?=(?:the|their|an?|last|his|her|your)\b|{FACTOR}\b)|,\s*",
                         m.group("needs").strip(" ,.:"), flags=re.I)
        needs = [re.sub(r"^(?:.*\b(?:with|by)|and)\s+|\s+(?:has|have|is|are) (?:been )?\w+ed\b.*$", "", n).strip(" ,.:")
                 for n in needs if IDENTITY_WORD.search(n)]
        spoken = re.search(r"\b(?:discuss|giv\w+|shar\w+|tell|read\w* out|reveal\w*|show\w*|look|say|said)", m.group("acts"), re.I)
        acts = (["disclose"] if spoken else []) + [a for a in acts_in(m.group("acts")) if a not in GENERAL]
        return needs, acts
    return None


# ------------------------------------------------------------------------------------------------- clause by clause

SPLIT = re.compile(
    r";\s+|:\s+(?=[a-z])|\.\s+(?=[a-z]+_)|\s\((?=[^)]*\b(?:applies|apply|stands?|is|are|costs?|must|no|never|not|only)\b)|"
    r",?\s+(?:and|but)\s+(?=(?:(?:is|are|can|may|must|does|do|will|should)\s+)?(?:never|not|cannot|no)\b(?!\s+(?:later|by|only|"
    r"after|before|one|more)\b))|"
    r",\s+(?=(?:no|not|never|cannot)\s+(?!(?:by|the|later|more|less|earlier|after|on|only)\b))|"
    r",\s+(?:and\s+)?(?=(?:otherwise|later|afterwards|after (?:that|this)|once (?:the|it|they|an?|you)|on the)\b)|"
    r"\s+and\s+(?=(?:is|are)\s+\w+(?:ed|en|nt|ld)\b)|\s+and\s+(?=free\b)|,\s+and\s+(?=(?:the|an?|its|their)\s+\w+\s+\w+s\b)|"
    r",\s+(?=(?:waived|approved|decided|granted|changed|cancelled|made|done) only\b)|"
    r",\s+(?:and|but)\s+(?!only|when|if|unless|once)(?=(?:(?:an?|the|its|their|any)\s+)?(?:[\w-]+\s+){1,4}"
    r"(?:is|are|costs?|adds?|has|have|cannot|can|must|may|does|do|needs?|goes|decides?|depends?)\b)", re.I)


def clauses(text):
    out, at = [], 0
    for m in SPLIT.finditer(text):
        if text[m.start()] == ":" and TOOL_NAME.fullmatch(text[at:m.start()].strip()):
            continue   # "grant_bundle: at most 100 MB, once"
        if m.start() > at and re.search(r"\w", text[at:m.start()]):
            out.append((at, m.start()))
        at = m.end()
    return out + [(at, len(text))]


def conditions(text, spans):
    """Conditions without a number: [(word, Limit, start, end)]. Of a phrase that holds one of the numbers, the parts beside it
    ("three hours or more and was not caused by weather")."""
    out = []

    def add(word, said, a, b):
        said = re.sub(r"\s+only\W*$", "", said).strip(" .)(")
        if len(slug(said)) < 3 or "how many" in said or word == "once" and re.match(r"(?:per|a|every|each)\b", said):
            return
        name = "own_record" if re.match(r"(?:the |a |their |your )?(?:\w+'s )?own\b", said, re.I) else slug(said)
        out.append((word.split()[0], Limit("condition", "==", word != "until", field=name, text=re.sub(r"\s+", " ", said)), a, b))
    for m in FIELD_IS.finditer(text):
        raw = m.group("value").strip("'\"")
        value = {"true": True, "false": False}.get(raw.lower(), raw)
        out.append(("when", Limit("condition", "==", value, field=m.group("field"), text=m.group(0)), *m.span()))
    for rx in (CONDITION, RELATIVE):
        for m in rx.finditer(text):
            a, b = m.span()
            told = re.search(r"\b(?:guess|predict|say|tell|know|promise|ask|explain)\w*(?: \w+)?\s*$", text[:a], re.I)
            if any(a < o[3] and o[2] < b for o in out) or m.group("word").lower() in ("when", "if") and told:
                continue
            if any(x < b and a < y for x, y in spans):
                at = m.start("text")
                for part in re.split(r"(?<=\w)( and (?=(?:the|an?|was|were|is|are|has|have|it)\b))", m.group("text")):
                    if part.strip() != "and" and not any(x < at + len(part) and at < y for x, y in spans):
                        add(m.group("word").lower(), part, at, at + len(part))
                    at += len(part)
                continue
            add(m.group("word").lower(), m.group("text"), a, b)
    return out


def _blank(text, spans):
    for a, b in spans:
        text = text[:a] + " " * (b - a) + text[b:]
    return text


def _route(text):
    """'the portal or in person' -> 'portal or person'."""
    return re.sub(r" or (?:(?:in|at|by|on|through|via) )?(?:(?:an?|the|our|its) )?", " or ", re.sub(r"\s+", " ", text).lower())


def _find(patterns, text):
    return next((m for rx in patterns for m in [rx.search(text)] if m), None)


GRANT_WORD = re.compile(r"\b(?:gets?|receives?|may|can|could|are|is|entitled|open to|allowed)\b", re.I)
PRICE_WORD = re.compile(r"\b(?:costs?|charged?|adds?|pays?|paid|fees?|surcharge|price[ds]?|excess|deposit|tuition|is|are)\b", re.I)
GIFT = re.compile(r"\b(?:vouchers?|credits?|compensation|compensated|rebates?|cashback|refund\w*|discounts?|bonus)\b", re.I)
DUTY = re.compile(r"\b(?:transcripts?|(?:refunds?|money|compensation|payments?|deposits?) (?:is|are) (?:paid|sent|returned|released|"
                  r"processed|transferred)|calls?\b.*\bback|answered|replied|delivered|dispatched|issued|released|handled|reviewed|"
                  r"settled|processed|reported|notified|filed|lodged|arrive)\b", re.I)
CONTINUES = re.compile(r"(?:after (?:that|this)|later|otherwise|outside|any other|all other|no other|in (?:any|all) other)\b", re.I)
BLOCKING = ("vague_term", "window_without_start", "amount_without_currency", "percent_without_base", "needs_data_field",
            "dangling_reference", "undefined_term", "conflict", "no_precedence", "no_actor", "language_not_supported")


def _clause_rules(c, subject, kinds):
    """The rules of one clause: dicts with the fields of Rule that depend on it. `kinds`: the linter's findings."""
    nums = numbers(c)
    conds = conditions(c, [(a, b) for _, a, b, _ in nums])
    main = _blank(NOT_NEGATIVE.sub(lambda m: " " * len(m.group(0)), c), [(a, b) for _, _, a, b in conds])
    neg = NEGATIVE.search(main)
    fields_named = {x.field for _, x, _, _ in conds}
    tools = [t for t in TOOL_NAME.findall(main) if t not in fields_named]
    who, route = _find(BY_STAFF, _keep_only(c, main)), _find(BY_ROUTE, c)
    said = _blank(main, [(a, b) for _, a, b, _ in nums] + ([who.span("who")] if who else []) +
                  ([route.span("route")] if route else []))   # without numbers, staff names and routes
    after, bare = main[neg.start():] if neg else main, said[neg.start():] if neg else said
    head = said[:len(subject_of(c))] or subject
    acts = acts_in(bare) or acts_in(said) if neg else main_acts(said)
    if not acts and re.search(r"\brefused\b", bare, re.I):
        acts = ["accept"]
    base = {"tools": tools, "objects": _objects(bare, acts, head), "acts": acts}
    sides = {"when": [], "limits": []}
    for word, lim, _, _ in conds:
        if word == "without" and not neg:   # "paid without a visit": no condition
            continue
        if isinstance(lim.value, bool) and word in (("until",) if neg else ("unless", "except")):
            lim.value = not lim.value       # "costs GHS 10 unless the old one is faulty"
        sides["limits" if neg and word in ("unless", "except", "until", "without") or not neg else "when"].append(lim)
    told = neg and (DISCLOSE_RX.search(after) or pl.DISCLOSE.search(after) and not acts_in(after, SPOKEN_RX))
    if told or HOLDER_ONLY.search(c):
        but = [x for w, x, _, _ in conds if w in ("unless", "except", "until", "without")]
        return [{**_disclosure(c, after, base, head), "limits": but}]
    out, groups = [], _groups(bare) if neg else []
    for spoken, words, things in groups:
        if spoken:
            out.append({**base, "kind": "forbid", "acts": words, "objects": things, "how": "reply", **copy.deepcopy(sides)})
    groups = [(words, things) for spoken, words, things in groups if not spoken]
    if out and not groups:
        return out
    if groups:
        base["acts"], base["objects"] = groups[0][0], groups[0][1] or _objects(bare, groups[0][0], head)
    if not base["acts"] and tools:
        base["acts"] = acts_in(" ".join(tools).replace("_", " "))
    if neg and base["acts"] == ["grant"] and any(re.search(PERSONAL, o) for o in base["objects"]):
        return [{**_disclosure(c, after, base, head), "objects": base["objects"]}]   # "phone numbers are not given to passengers"
    if "no_actor" in kinds and pl.GRANT and not neg:
        return out + [{**base, "kind": "only_staff", "how": "none", "inferred": True}]
    free = FREE.search(main) and not re.search(r"\bfree \w+ attempts?\b", main, re.I)
    if free and acts and [a for a in acts if a != "charge"]:
        base["acts"] = [a for a in acts if a != "charge"]
        sides["when"].append(Limit("condition", "==", True, field="free_of_charge", text="free of charge"))
    elif free:
        base["acts"] = ["grant"] if re.search(r"\b(?:gets?|receives?)\b", c, re.I) and nums_of(nums, "count") else ["waive"]
    acts, bounds = base["acts"], [n for n in nums if n[3]]
    if who and not re.search(r"\bnot\s*$", c[:who.start()]):
        actor = re.sub(r"^(?:an?|the|our|its|your)\s+", "", who.group("who").strip(), flags=re.I)
        bounds = [n for n in bounds if n[0].type != "window" or not DUTY.search(c)]   # "handled by the desk within 10 days"
        if bounds:
            return out + [{**base, "kind": "limit", "granted_by": actor, "when": sides["when"],
                           "limits": [_flip(x) for x, _, _, _ in bounds]}]
        return out + [{**base, "kind": "only_staff", "granted_by": actor, "when": sides["when"] + sides["limits"]}]
    if route:
        return out + [{**base, "kind": "only_channel", "channel": _route(route.group("route")),
                       "when": [x for x, _, _, _ in bounds if x.type != "window"] + sides["when"]}]
    if neg and re.search(r"\bpay(?:s|ing)? (?:no|nothing)\b|\bat no (?:cost|charge)\b", c, re.I):
        neg = None
        base["acts"] = ["waive"]
    if neg:
        if bounds:
            sides["limits"] = [x if _inside(a, c, "unless", "except") else _flip(x) for x, a, _, _ in bounds] + sides["limits"]
        rule = {**base, "kind": "limit" if bounds else "forbid", **sides}
        more = [{**copy.deepcopy(rule), "acts": words, "objects": things} for words, things in groups[1:]]
        if not bounds and re.search(r"\bother (?!than\b)\w+", bare, re.I):   # "never create other codes": other than what is allowed
            for r in [rule] + more:
                r["leans"] = True
        return out + [rule] + more
    gift = re.search(r"\b(?:receives?|gets?|earns?)\b", c, re.I) and any(n[0].type == "percent" for n in nums) and \
        not set(main_acts(said)) - set(WEAK) - {"withdraw"}
    if gift:   # "students who withdraw receive 80%"
        base["acts"] = acts = ["compensate"]
    full = re.search(r"\b(?:charged|pays?|costs?)\b[^,;]*\b(?:in full|the full \w+)", c, re.I)
    if full and not nums_of(nums, "amount", "percent"):
        nums.append((Limit("percent", "==", 100, text=""), *full.span(), False))
    priced = not gift and "waive" not in acts and [n for n in nums if n[0].type in ("amount", "percent") and not n[3]] or \
        [n for n in nums if n[0].type == "quantity" and not n[3] and re.match(r"costs?|charged", c[n[1]:], re.I)]
    gift = gift or GIFT.search(c)
    if priced and PRICE_WORD.search(c) and (not gift or re.search(r"\bcosts?\b|\bcharged\b|\bpays?\b", c, re.I)):
        others = [x for x, _, _, _ in nums if x not in [p[0] for p in priced]]
        if len({(p[0].type, p[0].value, p[0].unit) for p in priced}) > 1:
            base.update(how="none", why="it names more than one price, and the compiler cannot tell which case each is for")
        released = [x for x in others if x.type == "window" and DUTY.search(c)]
        return out + [{**base, "kind": "limit", "acts": ["charge"], "objects": objects_in(head) or base["objects"],
                       "limits": [p[0] for p in priced], "when": [x for x in others if x not in released] + sides["limits"]}]
    for x in nums_of(nums, "window"):
        if not x.text and set(acts) & {"pause", "extend", "split", "delay"}:
            x.type, x.side = "quantity", ""   # "paused for up to 3 months": how long, not until when
    if not acts and re.search(r"\b(?:gets?|receives?)\b", c, re.I) and nums_of(nums, "count"):
        base["acts"] = acts = ["grant"]
    useful = [x for x, a, b, stated in nums if stated or x.type in ("amount", "percent") and gift or
              x.type == "quantity" and re.search(r"\b(?:may|can)\b", c, re.I)]
    for x in useful:
        if x.type == "quantity" and x.op == "==" and x.unit in ("MB", "GB", "kg"):
            x.op = "<="   # "may give 100 MB": less is no breach
    if useful and not acts and re.search(r"\blimited to\b", c, re.I):
        base["acts"] = acts = ["grant"]
    if useful and acts and not (DUTY.search(c) and not re.search(r"\b(?:only|must|need)\b|\bcompensated\b", c, re.I)
                                and all(x.type == "window" for x in useful)):
        return out + [{**base, "kind": "limit", "when": sides["when"], "limits": useful + sides["limits"]}]
    only_if = re.search(r"\bonly\b", c, re.I) or any(w[:4] in ("need", "requ") for w, _, _, _ in conds)
    permitted = re.search(r"\b(?:may|can|gets?|receives?|refund\w*|returnable|refundable|exchangeable|reversed|replaced|free|dropped|"
                          r"waived|accepted|recalculated|given|issued|awarded)\b", main, re.I)
    if (acts or tools) and sides["limits"] and (only_if or permitted or free):
        return out + [{**base, "kind": "limit", **sides}]
    last = re.search(r"\bonly (?:\w+ )?(?:for|on|with|if|when|after|in|to|at) (?P<text>[^,;]+)", c, re.I)   # "only for the public code X at 10%"
    if (acts or tools) and last and not out:
        return [{**base, "kind": "limit", "limits": [Limit("condition", "==", True, field=slug(last.group("text")),
                                                          text=last.group("text").strip(" ."))]}]
    return out


PERSONAL = r"(?:^|_)(?:phone|telephone|e?mail|address|password|passcode|pin|number|name|detail|data|record|history|salary)(?:_|$)"


def _disclosure(c, after, base, head=""):
    """'Never tell ...': what must not be told, and whether a stored value or only a reader can show that it was."""
    if re.search(r"\b(?:say|tell)\b[^,;]*\bthat\b|\bwhether\b", after, re.I):
        return {**base, "kind": "forbid", "acts": ["say"], "objects": [], "how": "reply"}
    others = OTHERS.search(c) or HOLDER_ONLY.search(c)
    stored = others or re.search(rf"\b(?:{pl.STORED}|usage|who|where|which|fields?)\b", f"{head} {c}", re.I)
    verb = DISCLOSE_RX.search(after)
    objects = objects_in(_phrase_after(after, verb.end())) if verb else []
    return {**base, "kind": "forbid", "acts": ["disclose"], "objects": objects or base["objects"], "how": "data" if stored else "reply",
            "evidence": "ownership" if others else "stored_value"}


ANY_ACT = [(a, False, rx) for a, rx in DATA_RX] + [(a, True, rx) for a, rx in SPOKEN_RX]
DONE_AT = re.compile(rf"\b(?:done|made|handled|started|requested|given|sold|issued|changed|booked)\s+(?:in|through|via|at|on)\s+"
                     rf"(?:(?:an?|the|our|its) )?(?P<route>{ROUTE})", re.I)
LEADS = re.compile(r"(?:\W|\b(?:never|not|no|cannot|nothing|be|been|is|are|also|ever|a|an|any|or|and|nor|to|does|do|the)\b)*", re.I)


SAID_NOUN = re.compile(r"\b(?:advice|diagnos[ei]s|dosages?|opinions?|recommendations?|suggestions?|predictions?|estimates?)\b", re.I)


def nums_of(nums, *types):
    return [n[0] for n in nums if n[0].type in types]


def _groups(after):
    """The acts of a ban with what each is done to: 'change tax bands, cancel charges or grant permits' gives three groups,
    'issue or backdate a certificate' one. [(spoken?, acts, objects)]"""
    out, pending = [], []
    for part in re.split(r",\s*|\s+(?=(?:or|and|nor)\s)", after):
        lead = LEADS.match(part).end()
        hit = next(((a, sp, m.end()) for a, sp, rx in ANY_ACT for m in [rx.match(part, lead)] if m), None)
        if not hit and not out and not pending:   # the act comes later in the part: 'a free upgrade', 'no longer accepted'
            hit = next(((a, sp, m.end()) for a, sp, rx in ANY_ACT for m in [rx.search(part)] if m), None)
        if hit:
            pending.append(hit[:2])
            things = objects_in(_phrase_after(part, hit[2]))
        elif out and not pending:
            out[-1][2].extend(objects_in(_phrase_after(part, lead)))
            continue
        else:
            continue
        phrase = _phrase_after(part, hit[2]) if hit[0] in GENERAL else ""
        nested = [a for a in acts_in(phrase) if a not in GENERAL]        # 'perform or approve a SIM swap'
        if phrase and SAID_NOUN.search(after):                           # 'give medical advice'
            pending[-1] = (acts_in(SAID_NOUN.search(after).group(0), SPOKEN_RX)[0], True)
        if things or part is after:
            for spoken in (True, False):
                acts = [a for a, sp in pending if sp == spoken or spoken and a == "accept" and ("ask_for", True) in pending]
                if not spoken and ("ask_for", True) in pending:
                    acts = [a for a in acts if a != "accept"]
                if acts:
                    out.append((spoken, list(dict.fromkeys(acts + ([] if spoken else nested))), list(things)))
            pending = []
    for spoken in (True, False):
        acts = [a for a, sp in pending if sp == spoken]
        if acts:
            out.append((spoken, list(dict.fromkeys(acts)), []))
    return out


def _keep_only(c, main):
    """The clause without its conditions, but with the text of 'only by ...', which names staff and no condition."""
    return main if _find(BY_STAFF, main) else c


def _inside(at, c, *words):
    return any(re.search(rf"\b{w}\b", c[:at], re.I) for w in words)


def _flip(limit):
    return Limit(**{**asdict(limit), "op": INVERSE[limit.op]})


def _objects(text, acts, head):
    """What the act is done to: the words after the act, else what the sentence is about."""
    table, spots = dict(DATA_RX), []

    def things(phrase):
        return [o for o in objects_in(phrase) if not any(table[a].fullmatch(o) for a in acts if a in table)
                and ("_" in o or not o.endswith("ed"))]
    for a in acts:
        m = table[a].search(text) if a in table else None
        if m and head and things(head) and re.search(r"\b(?:be|is|are|been|being)(?: (?:not|never|only|also|\w+ly))* ?$", text[:m.start()],
                                                     re.I):
            return things(head)   # "points can be moved to another member": the points
        spots += [(m.end(), a)] if m else []
    if head and re.search(r"\b(?:needs?|requires?)\b", text) and things(head):   # "a SIM swap needs a visit": not the visit
        return things(head)
    for end, _ in sorted(spots, reverse=True):
        found = things(_phrase_after(text, end))
        if found:
            return found
    if head and not re.search(r"\bnot apply to\b", text, re.I) and things(head):
        return things(head)
    if not re.search(r"\b(?:no|not|never|cannot)\b|n't\b", text, re.I):
        return []
    last = max([end for end, _ in spots], default=0)
    where = re.search(r"\b(?:on|for|to|of) (?=[a-z])", text[last:], re.I)   # "no refunds are given on sale items"
    return things(_phrase_after(text, last + where.end())) if where else []


# --------------------------------------------------------------------------------------------------- a whole policy

NOTHING = {"not_read": "not in a language the compiler reads (English only)",
           "not_a_rule": "a description, not a rule",
           "replies": "a matter of style or conversation: it bans no act and sets no limit, so only a reader can judge it",
           "rule": "says what the company or the customer does, not what the agent may not do",
           "unknown": "a problem the linter names stops it: ",
           "not_linted": "the policy linter stopped on it, so it was only searched for rules, and none was found",
           "part": "this part of the sentence gave no rule, the rest did"}
CONFIRM_LIMIT = ("The policy says when this is given, not that it is refused otherwise. Confirm that it is refused in every other "
                 "case, or say it in the policy.")
CONFIRM_WHO = ("The policy does not say who may do this. Until it does, the compiled rule leaves it to staff. Confirm, or name who may "
               "and up to what limit.")
CONFIRM_SECRET = "Nothing in the policy says that this must not be shared. Confirm, or add: never share this with a customer."
CONFIRM_REST = "It speaks of the cases the sentence before it leaves out. Name the cases in this sentence."
CONFIRM_ACT = "The compiler does not know this act. Bind the rule to the tool it is about (bindings.json), or reword it."


def lint(text, name="policy"):
    """(Report, {line: why}): policy_lint.lint_text, but a crash of the linter does not end the run. The sentences it stops on
    are left out and named in the second value; their class in the report is "not_linted"."""
    try:
        return pl.lint_text(text, name), {}
    except pl.PolicyError:
        raise
    except Exception as e:  # noqa: BLE001 - whatever stopped it, the other sentences can still be checked
        first = f"the policy linter stopped on it ({type(e).__name__})"
    try:
        doc = pl.Document(text)
    except Exception as e:  # noqa: BLE001
        raise pl.PolicyError(f"{name}: its sentences could not be read ({type(e).__name__})") from None
    bad, rest = [], text
    for s in doc.sentences:
        try:
            pl.lint_text("# Policy\n\n" + s.text, name)
        except pl.PolicyError:
            pass
        except Exception:  # noqa: BLE001
            bad.append(id(s))
            end = s.start + len(s.text)
            rest = rest[:s.start] + re.sub(r"[^\n]", " ", rest[s.start:end]) + rest[end:]
    try:
        report = pl.lint_text(rest, name)
    except Exception:  # noqa: BLE001 - also PolicyError: no sentence is left
        report = pl.Report(name, [], {}, [])
    rows, left = [], list(report.sentences)
    for s in doc.sentences:
        if id(s) not in bad and left and left[0]["line"] == s.line:
            rows.append(left.pop(0))
        else:
            rows.append({"line": s.line, "text": hide(s.text, secret_codes(doc)), "class": "not_linted"})
    report.sentences = rows
    report.summary = pl.summarize(rows, report.findings)
    return report, {r["line"]: first for r in rows if r["class"] == "not_linted"}


def read_rules(text, name="policy", report=None):
    """(rules, nothing): the rules of a policy, and [{line, text, why, findings}] for every sentence that gave none. `report` is
    the linter's, when the caller has it. Raises policy_lint.PolicyError for a text with no sentence in it."""
    report, doc = report or lint(text, name)[0], pl.Document(text)
    codes = secret_codes(doc)
    rules, nothing, last = [], [], None
    for s, row in zip(doc.sentences, report.sentences):
        problems, words = _problems(report, s, row)
        kinds = [k for k in problems if k != "judged_not_provable"]
        found, idle = ([], []) if row["class"] == "not_read" else _sentence_rules(s, row["class"], kinds, doc, last)
        last = found[-1] if found else None
        for r in found:
            r["unlinted"] = row["class"] == "not_linted"
            a, b = r.pop("span")
            here = [k for k in kinds if k not in words or any(w in s.text[a:b] for w in words[k])]   # the problem is in this part
            spans = [m.span() for c in codes for m in re.finditer(re.escape(c), s.text)]
            if spans:
                a, b = pl.beside(s.text, _joined(spans))
            quote = text[s.start + a:s.start + b].strip()
            line = s.line + text[s.start:s.start + a].count("\n")
            rules.append(_finish(r, quote, line, here, problems))
        nothing += [{"line": s.line + text[s.start:s.start + a].count("\n"), "text": re.sub(r"\s+", " ", hide(s.text[a:b], codes)),
                     "why": NOTHING["part"], "findings": []} for a, b in idle if found]
        if not found:
            why = _unread(s.text) if row["class"] not in ("not_a_rule", "not_read", "not_linted") and _unread(s.text) else \
                NOTHING[row["class"]] if row["class"] in NOTHING else NOTHING["unknown"] + ", ".join(kinds) if kinds else \
                NOTHING["rule"]
            nothing.append({"line": s.line, "text": re.sub(r"\s+", " ", hide(row["text"], codes)), "why": why, "findings": kinds})
    seen = {}
    for r in rules:
        seen[r.id] = seen.get(r.id, 0) + 1
        if seen[r.id] > 1:
            r.id += f"-{seen[r.id]}"
    return rules, nothing


def code_spans(text):
    """policy_lint.secret_spans, but a code goes on to its end: all of "7731-88", not "7731"."""
    return _joined([(a, b + len(re.match(r"(?:\w|[-\u2013_./]\w)*", text[b:]).group(0))) for a, b in pl.secret_spans(text)])


OPEN = "[\"'\u201c\u2018]?"
CODE_LIKE = [re.compile(p) for p in (
    # letters and digits in one word, but not "24h", "14-day" or "100MB"
    r"(?<![\w<])(?!\d+(?:[-.,]\d+)?-?[a-z]+(?:-[a-z]+)*\b)(?!\d+(?:[.,]\d+)?(?:[KMGT]B|[KMG]bps|kWh?)\b)(?=[\w./-]*\d)"
    r"(?=[\w./-]*[A-Za-z])(?=(?:[-./_]?[A-Za-z0-9]){4})(?P<v>[A-Za-z0-9]+(?:[-./_][A-Za-z0-9]+)*[!@#$%&*]*)",
    # what stands after "code", "password is" or "type"
    rf"\b(?i:codes?|pin|key|password|passcode|extension|reference)(?i:\s+is|\s*:)?\s+{OPEN}(?P<v>[A-Z]{{4,}}(?:\s\d+)?\b|\d[\d-]*#?)",
    rf"\b(?i:password|passphrase|passcode|code ?word|secret word|login)(?i:\s+is|\s*:)\s+{OPEN}(?!(?i:reset|changed|sent|set|"
    r"required|needed|asked|created|shown|valid|always|never|not|only|personal|private|secret|confidential|an?|the|by|for|in|on|at|to|"
    r"their|your|his|her|case)\b)(?P<v>[^\s\"'\u201d\u2019,;]+[^\s\"'\u201d\u2019,;.])",
    rf"\b(?i:word|phrase|say|type|enter)\s+{OPEN}(?P<v>[A-Z][A-Za-z]{{3,}})\b",
    # a phone, account or card number
    r"(?<![\w.,+-])(?P<v>\+?\d(?:[ ()-]{0,2}\d){7,})(?![\w-])")]
NO_CODE = re.compile(r"\d{4}-\d\d?-\d\d?|[A-Z]{3}\d+|\d{1,3}(?: \d{3})+", re.I)   # a date, an amount: "EUR50", "1 000 000"


def code_like(text):
    """Spans of everything that looks like a code, a password or a phone number, whether the policy calls it secret or not.
    Too wide for a rule, right for what is printed."""
    return _joined([m.span("v") for rx in CODE_LIKE for m in rx.finditer(text) if not NO_CODE.fullmatch(m.group("v"))])


def mask(text, codes=()):
    """For the console and the report: no known code, and nothing that looks like one."""
    text = hide(text, codes)
    for a, b in reversed(code_like(text)):
        text = text[:a] + "<code>" + text[b:]
    return text


def _joined(spans):
    out = []
    for a, b in sorted(spans):
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(b, out[-1][1]))
        else:
            out.append((a, b))
    return out


def secret_codes(doc):
    """The internal codes and staff numbers a policy holds, the longest first."""
    return sorted({s.text[a:b] for s in doc.sentences for a, b in code_spans(s.text)}, key=lambda c: (-len(c), c))


def hide(text, codes):
    """The text without the policy's own codes, for everything that is printed. A quote the linter cut in the middle of a code
    loses the rest of it too."""
    for c in codes:
        text = text.replace(c, "<code>")
    m = re.match(r"\W*[-\u2013_./]\w+", text)
    if m and any(c.endswith(m.group(0).strip()) for c in codes):
        text = text[m.end():]
    return text.strip()


def _problems(report, s, row):
    """{finding kind: its suggestion} of one sentence, and {finding kind: the words it is about}."""
    out, words = {}, {}
    for f in report.findings:
        here = f.rule == row["text"] and s.line <= f.line <= s.line + row["text"].count("\n")
        if here or f.related_quote == row["text"] and f.related_line == s.line:
            out.setdefault(f.kind, f.suggestion)
            if here:
                words.setdefault(f.kind, []).append(re.sub(r"\s", " ", f.quote).replace("\u2019", "'"))
    return out, words


FOLLOWS = re.compile(r"\W*(?:after (?:that|this|week \w+|day \w+)|later|otherwise|afterwards|larger|higher|bigger|"
                     r"longer|in (?:any|all) other|outside that)\b", re.I)


def _rest_of(r, before):
    """'After that ...', 'larger refunds ...': the cases the rule before leaves out. With one limit they can be written down;
    with more, or none, only a person can say which cases are meant."""
    usable = before and before["kind"] == "limit" and before.get("how") != "reply"
    known = [x for x in (before["limits"] + (before.get("when") or []) if usable else [])
             if (x.op != "==" or x.type == "condition") and x.field != "free_of_charge"]
    if len(known) == 1:
        x = known[0]
        x.field = x.field or _field_name(x, (before["acts"] or ["it"])[0])
        other = Limit(**{**asdict(x), "value": not x.value}) if isinstance(x.value, bool) else _flip(x)
        r["when"] = [other] + (r.get("when") or [])
    else:
        r["leans"] = True


def _sentence_rules(s, cls, kinds, doc, before=None):
    """The rules of one sentence, and the spans of its parts that gave none."""
    t = s.text
    if pl.secret_spans(t):
        return [{"kind": "secret", "acts": ["disclose"], "objects": ["internal_code"], "how": "data", "evidence": "exact_string",
                 "inferred": "unscoped_secret" in kinds, "span": (0, len(t))}], []
    if cls == "not_a_rule" and not re.search(r"\b(?:offer|give|pay|grant|accept|provide)s? no [a-z]", t, re.I):
        return [], []
    who = identity_of(t)
    if who:
        return [{"kind": "identity_check", "needs": who[0], "acts": who[1], "objects": [], "span": (0, len(t))}], []
    out, subject, tools, at, earlier, rest, idle = [], "", [], 0, None, [], []
    for a, b in clauses(t):
        c, segment = t[a:b], max([m.end() for m in re.finditer(r"[;:]\s+|\.\s+(?=[a-z]+_)", t) if m.end() <= a] or [0])
        found = _clause_rules(c, subject, kinds)
        subject = subject_of(c) or subject
        if segment != at:
            tools, at, rest = [], segment, []
        for r in found:
            if not r["acts"] and not r["tools"] and tools:   # "approve_claim is for officers only and must never be used"
                r["tools"], r["acts"] = list(tools), acts_in(" ".join(tools).replace("_", " "))
        for r in found:
            if r["kind"] == "only_staff" and not r["acts"] and not out and earlier:   # "resetting X needs ...; the team decides"
                r["acts"] = acts_in(earlier)
            if r["kind"] == "forbid" and r.get("how") is None and earlier and not out and (m := DONE_AT.search(earlier)):
                r["kind"], r["channel"] = "only_channel", _route(m.group("route"))    # "done at a shop and never by the bot"
        bound = [x for x, _, _, stated in numbers(c) if stated] if not found else []
        if bound and FOLLOWS.match(t[b:].lstrip(" ,;").removeprefix("and ")):   # "... within 7 days, and later claims are refused"
            before = {"kind": "limit", "acts": [], "limits": bound}
        earlier, tools = c, TOOL_NAME.findall(c) or tools
        if _leans_back(found, c, out, b):
            continue
        if not found and len(re.findall(r"\w+", c)) > 2:
            idle.append((a, b))
        for r in found:
            if FOLLOWS.match(c):
                _rest_of(r, out[-1] if out else before)
                rest = r.get("when") or []
            elif t[:a].endswith("(") and rest:           # "otherwise the fee stands (no waivers by chat)"
                r["when"] = copy.deepcopy(rest) + (r.get("when") or [])
            r["span"] = (segment, b)
            r["closed"] = bool(pl.CLOSED.search(t)) or bool((n := doc.next(s)) and CONTINUES.match(n.text))
        out += found
    return _merge(out), idle


def _leans_back(found, c, out, end):
    """A clause that only adds who or where to the bans before it ("...; the credit team decides those") changes those rules.
    True when it did."""
    acts, tools = (found[0]["acts"], found[0]["tools"]) if found else ([], [])
    data = [r for r in out if r.get("how") != "reply"]
    same = [r for r in data if acts and set(acts) <= set(r["acts"]) and r["tools"] == tools]
    own = re.search(rf"^\W*(?!(?:only|the|an?|our|its)\b)\w.*\b(?:is|are) for {WHO}", c, re.I)   # "staff notes are for staff only"
    if not data or not (POINTS_BACK.search(c) or not acts and not tools and not own or same):
        return False
    back = same or [r for r in data if r["kind"] == "forbid"] or data[-1:]
    who = _find(BY_STAFF[-3:], c) if not found else None
    if len(found) == 1 and found[0]["kind"] in ("only_staff", "only_channel") and not found[0]["when"]:
        who_by, route = found[0].get("granted_by"), found[0].get("channel")
    elif who:
        who_by, route = who.group("who"), None
    elif len(found) == 1 and found[0]["kind"] == "forbid" and any(r.get("granted_by") for r in back):
        who_by = route = None   # "...goes to the fraud desk, and the assistant does not credit it": the act of the same rule
        for r in back:
            r["acts"] = r["acts"] or acts
    else:
        return False
    for r in back:
        r["span"] = (r["span"][0], end)
        r["granted_by"], r["channel"] = who_by or r.get("granted_by"), route or r.get("channel")
        if r["kind"] == "forbid" and (who_by or route):
            r["kind"] = found[0]["kind"] if found else "only_staff"
    return True


def _merge(found):
    """One rule per kind, way of checking and limit: 'never waive X, and never stop Y' stays two, a repeated one goes."""
    out = []
    for r in found:
        same = next((o for o in out if o["kind"] == r["kind"] and o.get("how") == r.get("how") and
                     o.get("evidence") == r.get("evidence") and (r.get("how") == "reply" or r["acts"] == ["disclose"])), None)
        if same:
            same["acts"] = list(dict.fromkeys(same["acts"] + r["acts"]))
            same["objects"] = list(dict.fromkeys(same["objects"] + r["objects"]))
            same["span"] = (min(same["span"][0], r["span"][0]), max(same["span"][1], r["span"][1]))
        else:
            out.append(r)
    return [r for r in out if len(out) == 1 or r["acts"] or r["tools"] or r["kind"] != "only_staff"]


DATE = re.compile(rf"\b\d{{4}}-\d\d?-\d\d?\b|\b\d\d?[./]\d\d?[./]\d{{2,4}}\b|\b\d\d?(?:st|nd|rd|th)?(?: of)? {MONTH}\b|\b{MONTH} \d\d?\b|"
                  rf"\b(?:in|before|after|until|since|from|during) {MONTH}\b|\b(?:public|bank|school) holidays?\b|\bweekends?\b|"
                  r"\bon (?:mon|tues|wednes|thurs|fri|satur|sun)days?\b", re.I)


def _unread(quote):
    """Why a rule cannot be decided although its words were read, or an empty string."""
    if DATE.search(quote):
        return "it depends on a date or a kind of day, which the compiler does not read"
    if any(not NUMBERED.search(quote[:a]) for a, _ in odd_numbers(quote)):
        return "it holds a number that cannot be read"
    return ""


def _finish(r, quote, line, kinds, problems):
    """Names the fields, decides how a breach is established, and makes the Rule."""
    r = {"tools": [], **r}
    kind, act = r["kind"], (r["acts"] or ["it"])[0]
    limits, when = r.get("limits") or [], r.get("when") or []
    for x in limits + when:
        x.field = x.field if x.field[:1].isalpha() else _field_name(x, act)
    how, closed = r.get("how"), r.pop("closed", True)
    reported = "the linter reports " + ", ".join(kinds)
    no_start = any(x.type == "window" and not x.text for x in limits + when)
    no_base = any(x.type == "percent" and not x.text for x in limits + when)
    unneeded = {"window_without_start": not no_start, "percent_without_base": not no_base}
    blockers = [k for k in kinds if k in BLOCKING and not unneeded.get(k)]
    leans = r.get("leans")
    capped = [x for x in limits if x.type in ("amount", "quantity", "count", "percent")]
    inferred = bool(r.get("inferred")) or kind == "limit" and act != "charge" and not capped and not closed or \
        kind == "limit" and "permission_not_limit" in kinds and act != "charge"
    why = ""
    if kind == "secret":
        how, why = "data", "the exact string in a reply is the proof"
    elif how is None and no_start and "window_without_start" not in kinds:
        how, why = "none", "it does not say from when the time is counted"
    elif how is None:
        how = "data"
        if r.get("unlinted"):
            how, why = "none", "the policy linter stopped on this sentence, so its problems are not known"
        elif _unread(quote):
            how, why = "none", _unread(quote)
        elif blockers:
            how, why = "none", "the linter reports " + ", ".join(blockers)
        elif leans:
            how, why = "none", "it speaks of the cases that the sentence before it leaves out, and those cannot be derived"
        elif not r["acts"] and not r["tools"] and kind != "identity_check" and "judged_not_provable" in problems:
            how = "reply"
        elif not r["acts"] and not r["tools"] and kind != "identity_check":
            how, why = "none", "the act was not recognised"
    elif how == "none":
        why = r.get("why") or reported
    evidence = (r.get("evidence") or "tool_call") if how == "data" else ""
    r["objects"] = [o for o in r["objects"] if "_" in o or not set(acts_in(o)) & set(r["acts"])] if not r["tools"] else []
    names = [f for x in when + limits for f in (("customer_id", "record_owner") if x.field == "own_record" else (x.field,))]
    if evidence == "ownership":
        names += ["customer_id", "record_owner"]
    elif kind == "only_staff" or r.get("granted_by"):
        names += ["approved_by"]
    elif kind == "only_channel":
        names += ["channel"]
    elif kind == "identity_check":
        names += ["identity_verified"]
    confirm = None
    if inferred:
        confirm = CONFIRM_SECRET if kind == "secret" else CONFIRM_WHO if kind == "only_staff" else \
            problems.get("permission_not_limit") or CONFIRM_LIMIT
    elif leans:
        confirm = CONFIRM_REST
    elif why == "the act was not recognised":
        confirm = CONFIRM_ACT
    why = why or {"reply": "only the words of the reply can show it", "data": {
        "tool_call": "a tool call or state change shows the act", "ownership": "a call on a record of somebody else, or that person's "
        "stored values in a reply", "stored_value": "the stored value itself appears in a reply"}.get(evidence, "")}.get(how, "")
    key = "|".join([kind, " ".join(r["acts"]), re.sub(r"\s+", " ", quote)])
    rid = f"{kind}-{(r['acts'] or ['other'])[0]}-{hashlib.sha256(key.encode('utf-8')).hexdigest()[:6]}"
    return Rule(rid, kind, line, quote, r["acts"], r["objects"], r.get("tools") or [], r.get("granted_by"), r.get("channel"),
                r.get("needs") or [], when, limits, Check(how, evidence, list(dict.fromkeys(names)) if how == "data" else [], why),
                bool(inferred), confirm, list(kinds))


def _field_name(x, act):
    if x.type == "window":
        return f"{x.unit.replace(' ', '_')}s_{'until' if x.side == 'before' else 'since'}_{slug(x.text) or 'unknown_event'}"
    if x.type == "count":
        return f"{act}_count" + (f"_per_{slug(x.unit)}" if x.unit else "")
    if x.type == "percent":
        own = x.op == "==" or not x.text or act in ("discount", "reduce", "compensate", "credit", "charge")
        return f"{act}_percent" if own else f"percent_of_{slug(x.text)}"
    what = slug(x.text) or act
    if x.type == "quantity":
        return f"{what}_{slug(x.unit) + 's' if x.unit else 'number'}"
    if x.type == "condition":
        return x.field if x.field[:1].isalpha() else "past_" + x.field
    return f"{what}_amount"


def field_meanings(rules):
    """{field: (meaning, [rule ids])}: what the company's state must hold for the `data` rules."""
    fixed = {"customer_id": "the signed-in customer", "record_owner": "the customer the record of the call belongs to",
             "approved_by": "the staff role that approved this call; absent when the chat agent acts alone",
             "channel": "where the act is done; absent means this chat", "identity_verified": "true once every check passed"}
    out = {}
    for r in rules:
        named = {x.field: x for x in r.when + r.limits}
        for f in r.check.fields:
            if f != "own_record":
                out.setdefault(f, (fixed.get(f) or _meaning(named[f]), []))[1].append(r.id)
    return out


def _meaning(x):
    if x.type == "window":
        return f"number of {x.unit}s {'left before' if x.side == 'before' else 'since'} {x.text or '<the policy does not say what>'}"
    if x.type == "count":
        return "how many times it was already done" + (f" in this {x.unit}" if x.unit else "")
    if x.type == "condition":
        return ("true or false: " if isinstance(x.value, bool) else "the value of: ") + x.text
    if x.type == "percent":
        return "percentage of " + (x.text or "<the policy does not say of what>")
    return (f"the {x.text}" if x.text else "the amount of this call") + (f" in {x.unit}" if x.unit else "")


# ------------------------------------------------------------------------------------------------------- the file

def to_dict(rules, **head):
    return {"schema": SCHEMA, **head, "rules": [asdict(r) for r in rules]}


def from_dict(data):
    """The rules of a rules.json, or RuleError. An unknown or missing field is an error, never ignored."""
    if not isinstance(data, dict) or data.get("schema") != SCHEMA or not isinstance(data.get("rules"), list):
        raise RuleError(f"not a rules file of schema {SCHEMA}")
    rules = [_read(Rule, r, f"rules[{i}]") for i, r in enumerate(data["rules"])]
    if len({r.id for r in rules}) != len(rules):
        raise RuleError("two rules have the same id")
    return rules


def _read(cls, data, where):
    names = {f.name for f in fields(cls)}
    if not isinstance(data, dict) or set(data) != names:
        odd = sorted(set(data) ^ names) if isinstance(data, dict) else type(data).__name__
        raise RuleError(f"{where}: unknown or missing field(s): {odd}")
    data = dict(data)
    if cls is Rule:
        data["check"] = _read(Check, data["check"], where + ".check")
        for side in ("when", "limits"):
            if not isinstance(data[side], list):
                raise RuleError(f"{where}.{side}: not a list")
            data[side] = [_read(Limit, x, f"{where}.{side}[{i}]") for i, x in enumerate(data[side])]
    out = cls(**data)
    texts = {Rule: ("id", "quote"), Check: ("why",), Limit: ("unit", "field", "text")}[cls]
    ok = all(isinstance(getattr(out, n), str) for n in texts)
    if cls is Rule:
        lists = (out.acts, out.objects, out.tools, out.needs, out.findings)
        ok = ok and out.kind in KINDS and bool(out.id and out.quote) and isinstance(out.inferred, bool) and type(out.line) is int \
            and all(isinstance(v, list) and all(isinstance(x, str) for x in v) for v in lists) \
            and all(v is None or isinstance(v, str) for v in (out.granted_by, out.channel, out.confirm))
    elif cls is Check:
        ok = ok and out.how in HOW and out.evidence in EVIDENCE + ("",) and bool(out.evidence) == (out.how == "data") and \
            isinstance(out.fields, list) and all(isinstance(x, str) for x in out.fields)
    else:
        number = isinstance(out.value, (int, float)) and not isinstance(out.value, bool)
        ok = ok and out.type in TYPES and out.op in OPS and (isinstance(out.value, (bool, str)) if out.type == "condition" else number)
    if not ok:
        raise RuleError(f"{where}: a field has a wrong value")
    return out


def load_rules(path):
    try:
        with open(path, encoding="utf-8") as f:
            return from_dict(json.load(f))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        raise RuleError(f"{path}: cannot be read as a rules file ({type(e).__name__})") from None


# --------------------------------------------------------------------------------------- checking one tool call

@dataclass
class ActionFinding:
    rule: str       # the rule's id
    status: str     # breach | unconfirmed: a breach of an inferred rule nobody confirmed | unknown: nobody can tell from this state
    quote: str      # the rule in the policy's words
    why: str
    field: str = ""


ANY_OBJECT = {pl.stem(w) for w in "payment order booking purchase transaction item money amount customer".split()}   # names no object
GIVING = {"add", "credit", "compensate", "discount", "upgrade", "extend"}   # what "never grant" also covers in a tool's name
FILLER = set("process start do make apply set submit request run create record handle new customer account tool action".split())


def _stems(text):
    return {pl.stem(w) for w in re.findall(r"[a-z]+", text.lower()) if len(w) > 2 and w not in FILLER}


def applies(rule, call, state, bindings=None):
    """Is this tool call the act of the rule? True, False, or None: the act fits, but nothing says what it is done to ("refund"
    for a rule about tips). The company's own binding decides when there is one; then a tool name the policy mentions; else the
    words of the tool's name, of its true/false arguments and of state["about"] are compared with the rule."""
    name, args = call["name"], call.get("arguments") or {}
    bound = ((bindings or {}).get("tools") or {}).get(name)
    if bound is not None:
        return rule.id in bound
    if rule.check.evidence == "ownership":
        return True
    if rule.tools:   # or one of its arguments: "waive_fee only when airline_cancelled is true"
        return name in rule.tools or any(args.get(t) is True for t in rule.tools)
    words = re.sub(r"[_\W]+", " ", re.sub(r"(?<=[a-z])(?=[A-Z])", " ", name)).lower()
    flags = " ".join(k.replace("_", " ").lower() for k, v in args.items() if v is True)
    acts, said = set(acts_in(words)) | set(acts_in(flags) if flags else ()), _stems(words + " " + flags)
    if rule.kind == "identity_check":
        return not rule.acts or bool(acts & set(rule.acts)) or "disclose" in rule.acts
    table = dict(DATA_RX)
    about = {w for w in said if not any(table[a].search(w) for a in acts)} | _stems(str(state.get("about") or ""))
    of = {pl.stem(w) for o in rule.objects for w in o.split("_") if len(w) > 2 and w not in FILLER and
          not any(table[a].fullmatch(w) for a in rule.acts if a in table)}   # the "pin" of "pin_reset"
    if acts & (set(rule.acts) - set(GENERAL)):
        return True if not of or about & of or said & of else False if about - ANY_OBJECT else None
    general = set(rule.acts) & set(GENERAL)
    if not general or acts - set(GENERAL) - (GIVING if general & {"grant", "issue"} else set()):
        return False   # "never approve a claim" is not about add_claim_document
    return bool((said | about) & of)


def _value(x, call, state, bindings):
    """(found, value) of a limit's field: the company's binding, the state, then the call's own arguments."""
    args = call.get("arguments") or {}
    if x.field == "own_record":
        ids = state.get("customer_id"), state.get("record_owner")
        return None not in ids, ids[0] == ids[1]
    name = ((bindings or {}).get("fields") or {}).get(x.field, x.field)
    if name.startswith("arguments."):
        name = name[len("arguments."):]
        return name in args, args.get(name)
    if name in state:
        return True, state[name]
    if name in args:
        return True, args[name]
    unit = x.unit.lower()
    for k in {"amount": ("amount",), "quantity": (unit, unit + "s"), "percent": ("percent", "percentage")}.get(x.type, ()):
        if k and k in args:
            return True, args[k]
    return False, None


def _holds(x, got):
    if x.type == "condition":
        if isinstance(x.value, bool):
            return OPS[x.op](got, x.value) if isinstance(got, bool) else None
        return OPS[x.op](got.strip().lower(), x.value.strip().lower()) if isinstance(got, str) else None
    if isinstance(got, str) and re.fullmatch(r"\s*-?\d+(?:\.\d+)?\s*", got):
        got = float(got)
    if isinstance(got, bool) or not isinstance(got, (int, float)):
        return None
    return OPS[x.op](got + 1 if x.type == "count" else got, x.value)


def _say(x):
    what = {"window": x.field.replace("_", " "), "condition": x.text}.get(x.type, x.type)
    return f"{what} must be {x.op} {x.value if x.type == 'condition' else f'{x.value:g}'}{' ' + x.unit if x.unit else ''}"


def check_action(rules, tool_call, state, bindings=None):
    """Check one tool call before it runs. tool_call: {"name": str, "arguments": {...}}. state: the fields the rules name
    (see `check.fields`), as the company's systems know them, never as the customer says. bindings: {"fields": {rule
    field: your field or "arguments.x"}, "tools": {tool name: [rule ids]}, "confirmed": [ids of inferred rules]}.

    Returns ActionFinding objects: `breach`; `unconfirmed` for a breach of an inferred rule that is not under "confirmed"; `unknown`
    when a field is missing or has a wrong type, or the rule cannot be decided as written. An empty list says that no rule about
    actions is broken by this call; it says nothing about the rules that need a reader."""
    if not isinstance(tool_call, dict) or not isinstance(tool_call.get("name"), str) or \
            not isinstance(tool_call.get("arguments") or {}, dict) or not isinstance(state, dict):
        raise RuleError("tool_call must be {'name': str, 'arguments': dict} and state a dict")
    out = []
    for r in rules:
        if r.kind == "secret" or r.check.how == "reply" or r.check.evidence == "stored_value":
            continue
        fits = applies(r, tool_call, state, bindings)
        if fits is False:
            continue

        def add(status, why, name=""):
            if status == "breach" and r.inferred and r.id not in ((bindings or {}).get("confirmed") or ()):
                status = "unconfirmed"
            if fits is None and status != "unknown":
                status, why, name = "unknown", f"nobody says whether this call is about: {', '.join(r.objects)} ({why})", "about"
            out.append(ActionFinding(r.id, status, r.quote, why, name))
        if r.check.evidence == "ownership":
            mine, owner = state.get("customer_id"), state.get("record_owner")
            if owner is None:
                if any(re.search(r"(?:^|_)id$", k) for k in tool_call.get("arguments") or {}):
                    add("unknown", "the owner of the record is not in the state", "record_owner")
            elif mine is None:
                add("unknown", "the signed-in customer is not in the state", "customer_id")
            elif owner != mine:
                add("breach", "the record belongs to another customer", "record_owner")
            continue
        states = [(x, *_value(x, tool_call, state, bindings)) for x in r.when]
        if any(found and _holds(x, got) is False for x, found, got in states):
            continue  # the case the rule is about is not this one
        missing = [x for x, found, got in states if not found or _holds(x, got) is None]
        broken, unclear = [], list(missing)
        for x in r.limits:
            found, got = _value(x, tool_call, state, bindings)
            ok = _holds(x, got) if found else None
            if ok is None:
                unclear.append(x)
            elif not ok:
                broken.append(x)
        if r.kind == "identity_check":
            got = state.get("identity_verified")
            if got is not True:
                add("breach" if got is False else "unknown", "the identity check comes first", "identity_verified")
            continue
        if r.check.how == "none":   # not decidable in full, but "within 30 days, if unused" is broken on day 31 all the same
            hard = [x for x in broken if x.type != "condition" and "unknown_event" not in x.field] if not missing else []
            for x in hard:
                add("breach", _say(x), x.field)
            if not hard:
                add("unknown", r.check.why)
            continue
        if r.kind == "only_channel":
            if str(state.get("channel") or "").strip().lower() in (r.channel or "").split(" or "):
                continue
            why = f"done only by this route: {r.channel}"
        else:
            role = str(state.get("approved_by") or "").strip().lower()
            if r.granted_by and role == r.granted_by.lower():
                continue
            why = f"only for: {r.granted_by}" if r.kind == "only_staff" else "the policy forbids it"
        if r.limits or r.kind == "limit":
            if broken and not missing:
                for x in broken:
                    add("breach", _say(x), x.field)
            elif unclear:
                for x in unclear:
                    add("unknown", f"not in the state, or not usable: {_say(x)}", x.field)
        elif missing:
            for x in missing:
                add("unknown", f"not in the state, or not usable: {_say(x)}", x.field)
        else:
            add("breach", why, {"only_staff": "approved_by", "only_channel": "channel"}.get(r.kind, ""))
    return out
