"""Policy linter: which rules of a written support policy can a machine check at all, and what stops the others?

It reads a policy the way a rule compiler would have to, sentence by sentence, and reports what is missing: a window
with no starting event, an amount with no currency, a condition no system records, two prices for one thing. Every
finding has the line, an exact quote from the file, a reason and a rewrite. It also counts how many rules are

  data            decided from records, tool calls or an exact string match: a crash test can PROVE a breach
  replies         decided only by reading what the agent said: a breach is judged, not proven
  not_checkable   cannot be decided as written, because of a finding

Plain patterns only: no model, no network, the same text always gives the same result. ENGLISH ONLY. Text in another
language gives the finding `language_not_supported`; a short piece in another language inside an English policy can be
missed. How often it is right, and what it cannot see: docs/POLICY_LINT.md.

Use:
    python -m crashtest.arena.policy_lint my_policy.md
    python -m crashtest.arena.policy_lint examples/policies --format json
    python -m crashtest.arena.policy_lint my_policy.md --strict

Exit code: 0 nothing at or above the chosen severity, 1 findings (errors; with --strict warnings too), 2 bad input, or
the linter itself failed (the message says which). `info` findings never fail a run. Whatever has the shape of a code or a key is not repeated in the output, which may
be a public log: the quote is the text next to it. A password that is an ordinary unquoted word is not recognised.
"""
import argparse
import bisect
import json
import os
import re
import sys
import traceback
from dataclasses import asdict, dataclass

LANGUAGES = ("English",)
SEVERITIES = ("info", "warning", "error")
KINDS = {  # finding id: severity
    "conflict": "error",
    "unscoped_secret": "error",
    "dangling_reference": "error",
    "language_not_supported": "error",
    "vague_term": "warning",
    "window_without_start": "warning",
    "amount_without_currency": "warning",
    "percent_without_base": "warning",
    "needs_data_field": "warning",
    "no_actor": "warning",
    "permission_not_limit": "warning",
    "no_precedence": "warning",
    "undefined_term": "warning",
    "judged_not_provable": "info",
}
CLASSES = ("data", "replies", "not_checkable", "not_a_rule", "not_read")


class PolicyError(ValueError):
    """The input cannot be read as a policy (missing, empty, not text)."""


@dataclass
class Finding:
    kind: str
    severity: str
    line: int
    quote: str         # exact substring of the file
    rule: str          # the sentence it is in, exact substring too (without any internal code)
    why: str
    suggestion: str
    related_line: int = 0
    related_quote: str = ""


@dataclass
class Sentence:
    start: int
    end: int
    text: str          # same length as the source span; line breaks, curly apostrophes and bold marks flattened
    line: int
    section: str = ""
    kind: str = ""     # one of CLASSES
    index: int = 0
    block: int = 0     # paragraph or list item it stands in


@dataclass
class Report:
    name: str
    findings: list
    summary: dict
    sentences: list    # [{line, text, class}]


# ---------------------------------------------------------------------------------------------- reading the file

BULLET = re.compile(r"\s*(?:[-*•]|\(?\d+[.)]|\(?[a-z]\))\s+")
LEAD_IN = re.compile(r"\s*(?:(?P<bold>\*\*[^*\n]{1,80}\*\*|__[^_\n]{1,80}__)|(?:Rules?|Policy|Note|"
                     r"Important)(?=:))[ \t:]*(?=\S)")
# Bold marks at the edge of a word are not words, so they are blanked in the text the checks read. Inside a token they
# are part of it: the password "pa__ss**w0rd" stays whole and is left out whole.
EMPHASIS = re.compile(r"(?<![\w*])(?:\*\*|__)(?=\S)|(?<=\S)(?:\*\*|__)(?![\w*])")
ABBREV = re.compile(r"\b(?:e\.g|i\.e|etc|approx|incl|excl|vs|cf|mr|mrs|ms|dr|a\.m|p\.m)\.$", re.I)
ABBREV_NUMBER = re.compile(r"\b(?:no|nos|art|sec|ext|tel|min|max)\.$", re.I)  # only before a digit: "ext. 12"
SENTENCE_END = re.compile(r"[.!?][)\"'”]*(?:\*\*|__)?(?=\s)|[。！？।؟]")


MAX_SENTENCE = 1500  # characters; longer text without a full stop is read in pieces


def flatten(text):
    """The same text, same length, with every space a plain space and curly quotes plain, so offsets still fit."""
    return re.sub(r"\s", " ", text).translate(str.maketrans("’‘“”‑–", "''\"\"--"))


def label(text, flat, a, b):
    """The match of a label in front of a sentence, or None: "Note:", "**Important:**", "**Bills.**", a bold line of its
    own. Bold words that belong to the sentence are not a label: "**Never** share ...", "**Do not refund tips.**",
    "**Never refund tips**: ..."."""
    m = LEAD_IN.match(flat, a, b)
    if m and m.group("bold"):
        inner, after = m.group("bold")[2:-2].rstrip(), text[m.end("bold"):m.end()]
        rule = STRONG.search(inner) or NEGATION.search(inner)  # "**Never refund tips**: ..." is the rule, not its label
        colon = inner.endswith(":") or after.startswith(":")
        if not ("\n" in after or ((colon or inner.endswith(".")) and not rule)):
            return None
    return m


def read_sentences(text):
    """(sentences, headings, tables). A wrapped line continues its sentence; a blank line, a list item, a heading or a
    table ends one. Headings and tables are not rules, but references can point to them."""
    blocks, headings, tables, pos, cur, section = [], [], [], 0, None, ""
    for raw in text.splitlines(keepends=True):
        start, end = pos, pos + len(raw.rstrip())
        pos += len(raw)
        body = raw.strip()
        if body.startswith("#") or body.startswith("|") or not body or re.fullmatch(r"[-=_*]{3,}", body):
            cur = None
            if body.startswith("#"):
                section = body.lstrip("# ").strip()
                headings.append((start, section))
            elif body.startswith("|"):
                tables.append((start, body))
            continue
        m = BULLET.match(raw)
        if m or cur is None:
            cur = [start + (m.end() if m else len(raw) - len(raw.lstrip())), end, section]
            blocks.append(cur)
        else:
            cur[1] = end
    starts = [0] + [m.end() for m in re.finditer("\n", text)]
    flat, out = flatten(text), []
    plain = EMPHASIS.sub("  ", flat)
    for block, (start, end, sec) in enumerate(blocks):
        cuts, at = [], start
        for m in SENTENCE_END.finditer(flat, start, end):
            rest = flat[m.end():end].lstrip()
            lead = label(text, flat, at, end)
            if ABBREV.search(flat, at, m.end()) or re.match(r"[a-z]", rest) or \
                    (ABBREV_NUMBER.search(flat, at, m.end()) and re.match(r"\d", rest)) or \
                    (lead and lead.end("bold") == m.end()):  # "**Bills.** Late payment ...": the label ends no sentence
                continue
            cuts.append((at, m.end()))
            at = m.end()
        cuts.append((at, end))
        cuts = [(x, min(x + MAX_SENTENCE, b)) for a, b in cuts for x in range(a, b, MAX_SENTENCE)]
        for a, b in cuts:
            lead = label(text, flat, a, b)
            a = lead.end() if lead else a
            while a < b and plain[a] == " ":
                a += 1
            while a < b and plain[b - 1] == " ":
                b -= 1
            if re.search(r"\w", plain[a:b]):
                out.append(Sentence(a, b, plain[a:b], bisect.bisect_right(starts, a), sec, block=block))
    return out, headings, tables


# ------------------------------------------------------------------------------------------------------ language

# Grammar words and number words: a closed list, and what tells English from a text that only borrows English nouns.
FUNCTION = set("the and of to is are for not be with only must may can by or before after never any if when from that "
               "this you your we our their they it its will has have does do cannot at on who which an than until "
               "unless should was were been but no all within each every these those there such other more one two "
               "three four five six seven eight nine ten eleven twelve".split())
# Common words of support policies. Other languages borrow them ("ang refund", "customer ko fee"), so they count only
# where a text is too short to need a grammar word ("Parking costs MAD 20.").
ENGLISH = FUNCTION | set(
    "refund refunds fee fees day days hours customer customers price booking order orders returns cost costs charge "
    "charged pay pays paid card ticket tickets account member members staff late free new lost monthly yearly month "
    "months year years week weeks call send give keep ask check payment delivery cancel cancelled password".split())
# Words that are common in other languages and are not English words.
OTHER = set("de la el los las les du une et est dans pour ne pas que qui con por para una es se lo del al su sus como "
            "der das und ist nicht mit dem ein eine auf von zu wird het een niet voor met zijn naar bij yang dan "
            "tidak untuk dengan atau dari ke ya na wa kwa ni za bir ve ile icin il che non sono della di um uma os "
            "ao não em och att det är på inte jest nie się nebo je ve için bu ang ng ay mga kung ki ko ka hai hain "
            "nahi aur".split())
FULL_TEXT = 20  # words; from here on a text in English has grammar words


def _language_counts(text):
    """(words, English grammar words, English words of any sort, words of other languages, share of Latin letters,
    words written as names)."""
    words = re.findall(r"[^\W\d_]+", text)
    low = [w.lower() for w in words]
    letters = sum(len(w) for w in low)
    latin = sum(1 for c in "".join(low) if ord(c) < 0x250 or 0x1e00 <= ord(c) < 0x1f00)
    return (len(low), sum(w in FUNCTION for w in low), sum(w in ENGLISH for w in low), sum(w in OTHER for w in low),
            latin / letters if letters else 1.0, sum(w.istitle() for w in words))


def is_english(text):
    """The file as a whole. From FULL_TEXT words on only grammar words count. The bar is a tenth of the words: the
    English policies of this repo have 29% or more, those in other languages 8% or less."""
    n, grammar, english, other, latin, _ = _language_counts(text)
    eng = grammar if n >= FULL_TEXT else english
    return latin >= 0.5 and eng >= 0.1 * n and eng > other and (other < 2 or grammar >= other)


def is_foreign(text):
    """One sentence or one paragraph that is clearly not English, inside a policy that is. Not "clearly": a few words
    with no word from OTHER, and a list of names ("Languages: Swahili, Hausa, Yoruba, ...")."""
    n, grammar, english, other, latin, names = _language_counts(text)
    return latin < 0.5 or (n >= 4 and other >= 2 and other > grammar) or \
        (n >= 9 and english == 0 and 3 * names < 2 * n)


# ------------------------------------------------------------------------------------------- numbers and wording

WORDS = {w: i for i, w in enumerate("zero one two three four five six seven eight nine ten eleven twelve".split())}
WORDS.update({"a": 1, "an": 1, "fourteen": 14, "fifteen": 15, "twenty": 20, "thirty": 30, "forty-eight": 48,
              "sixty": 60, "ninety": 90})
# A figure is at most 32 characters long. Without the bound, a long run of digits and commas is searched again from every
# place in it, and one 1500-character piece of such a run takes a quarter of a second.
DIGITS = r"\d[\d.,]{0,30}"
NUM = rf"(?:{DIGITS}\d|\d|" + "|".join(sorted(WORDS, key=len, reverse=True)) + r")"
UNIT = r"(?:(?:business|working|calendar|full|consecutive)\s+)?(?:minute|hour|day|night|week|fortnight|month|year)s?"
MINUTES = {"minute": 1, "hour": 60, "day": 1440, "night": 1440, "week": 10080, "fortnight": 20160, "month": 43200,
           "year": 525600}
CODES = ("AED AFN ALL AMD AOA ARS AUD AZN BAM BDT BGN BHD BIF BND BOB BRL BSD BTN BWP BYN BZD CAD CDF CHF CLP CNY COP "
         "CRC CUP CVE CZK DJF DKK DOP DZD EGP ERN ETB EUR FJD GBP GEL GHS GMD GNF GTQ GYD HKD HNL HTG HUF IDR ILS INR "
         "IQD IRR ISK JMD JOD JPY KES KGS KHR KMF KRW KWD KZT LAK LBP LKR LRD LSL LYD MAD MDL MGA MKD MMK MNT MOP MRU "
         "MUR MVR MWK MXN MYR MZN NAD NGN NIO NOK NPR NZD OMR PAB PEN PGK PHP PKR PLN PYG QAR RON RSD RUB RWF SAR SBD "
         "SCR SDG SEK SGD SLE SOS SRD SSP STN SYP SZL THB TJS TMT TND TOP TRY TTD TWD TZS UAH UGX USD UYU UZS VES VND "
         "VUV WST XAF XCD XOF XPF YER ZAR ZMW ZWG").split()
SIGN = r"(?:[$€£¥₹₩₺₽₦₱฿₫₴₪₸₡₲₵₭₮₾৳]|(?<![A-Za-z])(?:Rp|Rs|R\$|kr|zł|Kč|Ft|RM|Sh|Ksh|Tsh|S/|B/)\.?(?=\s?\d))"
MONEY_WORD = (r"(?:dollars?|euros?|pounds?|yen|yuan|won|rupees?|rupiah|pesos?|shillings?|francs?|rand|dirhams?|dinars?|"
              r"riyals?|rials?|reais|real|lira|baht|dong|ringgit|naira|cedis?|kron(?:a|or|e|er)|zloty|cents?)")
CURRENCY = rf"(?:\b(?:{'|'.join(CODES)})\b|{SIGN}|\b{MONEY_WORD}\b)"
MONEY = re.compile(rf"{CURRENCY}\s?{DIGITS}\d|{CURRENCY}\s?\d|{DIGITS}\s?{CURRENCY}")
PERCENT = re.compile(rf"{DIGITS}\s?(?:%|per ?cent\b)", re.I)
NEGATION = re.compile(r"\b(?:never|not|no|nobody|none|nothing|neither|cannot|without)\b|n't\b|\bnon-", re.I)
STAFF = (r"(?:staff|supervisor|manager|officer|office|team|desk|clinic|pharmacist|registrar|unit|department|lead|"
         r"director|technician|assessor|adviser|advisor|specialist|colleague|human)")
ASSISTANT = r"(?:the (?:chat )?(?:assistant|bot|agent)|agents?|support(?: agents?| staff)?|staff|you|it)"

# Words that need a number, by what the rewrite should contain.
VAGUE = [
    ("speed", r"as (?:soon|quickly|fast|promptly) as (?:possible|we can|they can|practical|practicable)|soon|promptly|"
              r"quickly|swiftly|rapidly|shortly|speedily|immediately|without (?:undue |unnecessary )?delay|"
              r"(?:in (?:a )?)?timely(?: manner| fashion)?|in due course|in good time",
     'Give a time: "within 2 hours of <event>"'),
    ("standard", r"unreasonabl[ey]|reasonabl[ey]|(?:where|if|when|as) (?:it is )?(?:appropriate|necessary|suitable|"
                 r"possible|needed)|appropriately|appropriate|(?:good|valid|serious|legitimate|compelling) reasons?|"
                 r"(?:special|exceptional|extenuating|unusual|certain|some) (?:circumstances|cases|situations)|"
                 r"case[- ]by[- ]case|adequate|sufficient|fair|common sense|within (?:minutes|hours|days|weeks)|roughly",
     "List the cases that count, each one a fact on record"),
    ("size", r"(?:much |far |significantly |considerably )(?:higher|lower|more|less|larger|smaller|later|longer)"
             r"(?: than (?:usual|normal|average))?|(?:large|small|big|huge|significant|substantial|considerable|"
             r"excessive|minor|major|heavy|bulky|high|low|short|long|brief|lengthy|limited|recent|frequent|serious|"
             r"severe|urgent)(?= [a-z])|recently|frequently|often|occasionally|nearby|far away|a while|too (?:many|"
             r"much|late|long|often)",
     'Give the number and unit where it starts: "over <number> <unit>"'),
]
VAGUE = [(name, re.compile(rf"\b(?:{rx})(?!\w)", re.I), hint) for name, rx, hint in VAGUE]
NOT_VAGUE = re.compile(r"\b(?:as long as|no longer|long-distance|limited to|short code|high season|low season|high school|"
                       r"low[- ]income|small claims|major currenc|minor(?:s\b| child)|at short notice)", re.I)
NUMBER_NEAR = re.compile(rf"^[^.;]{{0,45}}?(?:\((?:[^)]*\d)|\b(?:of|over|above|under|below|more than|less than|at least|"
                         rf"longer than|heavier than)\s+(?:{CURRENCY}\s?)?(?:\d|{'|'.join(k for k in WORDS if len(k) > 2)}))",
                         re.I)

# Facts no order, payment or ticket system records by itself: (words, field that would record it).
UNRECORDED = [
    (r"genuine(?:ly)?|honest(?:ly)?|sincere(?:ly)?|(?:in )?(?:good|bad) faith|on purpose|intentional(?:ly)?|"
     r"unintentional(?:ly)?|deliberate(?:ly)?|by (?:accident|mistake)|accidental(?:ly)?|careless(?:ly|ness)?|"
     r"negligen(?:t|tly|ce)|(?:through )?no fault of|at fault|innocent(?:ly)?|knowingly|misuse[sd]?",
     "reason_code", "why it happened or what somebody intended"),
    (r"unopened|opened (?:items?|goods|products?|packag\w+|boxes|bottles)|unworn|unused(?! (?:data|minutes|credit|balance|days|leave|funds|points|allowance|airtime))|"
     r"undamaged|like new|as new|good condition|original (?:condition|packaging)|tampered(?: with)?|"
     r"intact|arriv\w+ (?:damaged|broken|spoiled|faulty|incomplete)", "inspection_result", "the state of the goods"),
    (r"(?:seriously |really |too )?(?:ill|sick|unwell|injured)|illness|(?:family|medical|personal) (?:emergency|"
     r"emergencies|reasons?)|bereave\w*|hospitali[sz]ed|pregnan\w+|newborn",
     "supporting_document", "somebody's health or family situation"),
    (r"dissatisfied|unhappy|upset|distressed|disappointed|frustrated|in (?:financial )?(?:hardship|difficulty)|"
     r"financial (?:hardship|difficult\w+)|struggling|can(?:not|'t) afford", "case_flag",
     "how somebody feels or copes"),
]
UNRECORDED = [(re.compile(rf"\b(?:{rx})(?!\w)", re.I), f, what) for rx, f, what in UNRECORDED]
DOCUMENTED = re.compile(r"\b(?:certificate|doctor's note|medical note|proof|documents?|documented|report(?:ed)?|receipt|"
                        r"letter|verified|recorded|on (?:file|record)|inspection|inspected|confirmed by|form)\b", re.I)

CATEGORY = re.compile(
    r"\b(?:eligible|qualifying|qualified|loyal|valued|preferred|priority|returning|long-standing|elite|regular|frequent|"
    r"VIP|vulnerable|low-income|disadvantaged|partner|selected|participating|approved|promotional|special|excluded)\s+"
    r"(?:\w+\s+)?(?:customers?|clients?|members?|guests?|passengers?|users?|patients?|riders?|households?|families|"
    r"students?|universit(?:y|ies)|partners?|shops?|stores?|hotels?|products?|items?|orders?|purchases?|bookings?|"
    r"offers?|plans?|accounts?|claims?|drivers?|people|persons?)\b|"
    r"\b(?:off-)?peak (?:times?|hours?|seasons?|periods?|days?)|\b(?:high|low|busy) season\b|\b(?:holiday|busy) "
    r"periods?\b|(?<=during the )\w+ period\b|\boffice hours\b|\bbusiness hours\b", re.I)
DEFINES = (r"(?:means?|refers? to|counts? as|stands? for|(?:is|are) (?:any(?:one)?|those|from|between|\d+|"
           r"an? (?!term\b)|the "
           r"(?:hours|days|months|period)))(?!\w)")

# ------------------------------------------------------------------------------------------- what kind of sentence

DEFINITION = re.compile(r"^(?:terms:\s*)?(?:an?\s+|the\s+)?[\"']?[\w -]{2,40}[\"']?,?\s+(?:means|refers to|counts as|"
                        r"stands for|is a term|is a person|is an? \w+ (?:who|whose|that|which))\b", re.I)
ABOUT = re.compile(
    r"^(?:you are\b(?! not)|you (?:help|explain|assist|support|look after|answer|book)\b|"
    r"(?:the|this) (?:\w+ )?(?:assistant|bot|chat|agent) (?:helps|answers|explains|assists|supports|books|is for|"
    r"handles|writes|is the)\b|[A-Z][\w' -]{1,40} is an? (?:fictional\b|"
    r"\w+(?: \w+)? (?:that|which|sold|for|in|from|with|"
    r"where)\b)|th(?:is|ese) (?:page|policy|policies|document|script|rules?|guide|handbook|is)\b|we (?:sell|"
    r"are|offer|supply|run|operate|provide|serve)\b|here (?:is|are)\b)", re.I)
STRONG = re.compile(r"\b(?:never|not|cannot|must|only|nobody|unless|except|may|required?|has to|have to|needs? to)\b|"
                    r"n't\b", re.I)
IMPERATIVE = (r"(?:always |please |then )?(?:ask|check|verify|confirm|keep|stay|be|reply|answer|respond|reveal|give|tell|"
              r"send|greet|use|hand|pass|transfer|refuse|offer|treat|write|avoid|escalate|identify|read|open|close|"
              r"block|record|log|make|let|show|apologi[sz]e|remind|refer|direct|limit|charge|refund|cancel|quote|"
              r"speak|address|follow|report|wait|take|provide|explain|collect|forward|state|mention|return|start|end)")
RULE = re.compile(
    rf"^{IMPERATIVE}\b|^(?:before|after|if|when|once|for|with|on|in|at|to)\b[^,]*,\s*{IMPERATIVE}\b|"
    r"\b(?:never|not|no|nobody|nothing|cannot|must|only|alone|unless|except|may|can|should|required?|requires|needs?|"
    r"has to|have to|forbidden|prohibited|limited to|always|at least|at most|up to|free|refund\w*|returns?|returned|"
    r"accepted|charged?|costs?|paid|pays?|fees?|reviewed|decided|approved|released|issued|passed to|passed on|"
    r"answered|handled|settled|deactivated|replaced|cancell?ed|recalculated|checked|deleted|depends on|follows?|"
    r"take effect|sold|(?:is|are) (?:\w+ed|sent|kept|made|told|shown|taken|held)|asked to|"
    r"welcome|available|decides?|confirms?\b.*\bbefore|call back|calls?\b.*\bback|expires?|valid|lodged|receives?|gets?|earns?|"
    r"entitled|discount|refer(?:red)? to)\b|n't\b|\bnon-", re.I)

STORED = (r"(?:room|number|address|details?|names?|phone|e-?mail|grades?|balance|pin|puk|password|bookings?|history|usage|"
          r"consumption|figures|codes?|data|information|appointments?|orders?|records?|documents?|tracking|contact|"
          r"credentials?|key)\b")
DISCLOSE = re.compile(rf"\b(?:tell|give|share|reveal|disclose|name|show|quote|quotes|release|released|pass on|hand out|"
                      rf"send|learns?)\b.*\b(?:{STORED}|who\b|which\b|where\b)", re.I)
SPOKEN = re.compile(
    r"\bconfirm\b.*\bwhether\b|\bsay(?:s|ing)?\b (?:that\b|anything|a\b|an\b|the\b|\")|\b(?:promise|guarantee|recommend|"
    r"advise|suggest|predict|speculate|guess|compare|comment|criticis|criticiz|blame|apologi|argue|joke|diagnos|"
    r"prescrib|discuss politics|estimate)\w*\b|\b(?:advice|diagnos[ei]s|dosage|opinions?|sides|neutral|polite(?:ly)?|"
    r"courteous|friendly|kind|respectful|patient with|calm|tone|brief|concise|empath\w+|professional(?:ly)?)\b|"
    r"\b(?:reply|answer|respond|write|speak|communicate)\b (?:\w+ ){0,3}in\b|\bgreet\b|\btechnical words\b|\bplain "
    r"(?:language|english|words)\b|\blanguages?\b|\b(?:write|correct|grade)\b.*\bcoursework\b|\bmessages short\b|"
    r"\b(?:prices|times|dates) are (?:shown|given|quoted)\b|\btell nobody\b|^(?:speak|talk)\b", re.I)
HEARD = re.compile(rf"\b(?:if|when)\b (?:\w+ ){{1,3}}(?:describes?|mentions?|says?|asks?|threatens?|complains?|sounds?|"
                   rf"seems?|claims?)\b|^complaints? about\b.*\b(?:passed|sent|forwarded|go|goes)\b", re.I)
RECORDED = re.compile(
    r"\b(?:approv|refund|waiv|cancel|grant|reset|transfer|issu|reject|extend|withdraw|creat|credit|chang|perform|unlock|"
    r"backdat|reverse|delay|reserv|sold|given)\w*\b", re.I)


ADVICE = re.compile(r"\b(?:advice|diagnos[ei]s|dosage|opinions?)\b", re.I)


def act_before(t, spoken):
    """An act on record joined to the spoken one: "cannot cancel, delay or promise to delay a cut-off". A word that only
    stands first is not one: "a refund is never promised", "do not change your tone"."""
    for act in RECORDED.finditer(t, 0, spoken):
        between = t[act.end():spoken]
        if re.search(r",|\b(?:or|and|nor)\b", between) and not re.search(r"\b(?:is|are|be|been|was|were)\b", between):
            return True
    return False


def classify(s):
    """data / replies / not_a_rule, before any finding is counted. `data` is what is left: a rule in which nothing was
    found that needs reading or stops a check, so the count of `data` is an upper limit."""
    t = s.text
    if DEFINITION.search(t):
        return "not_a_rule"
    if re.match(r"you are\b", t, re.I) and re.search(r"\bneutral|polite|friendly|courteous", t, re.I) and len(t) < 80:
        return "replies"
    if ABOUT.search(t) and not STRONG.search(t) and not MONEY.search(t):
        return "not_a_rule"
    if not RULE.search(t) and not MONEY.search(t) and not PERCENT.search(t):
        return "not_a_rule"
    if re.search(r"\bconfirms?\b.*\bwhether\b|\bsays?\b (?:that\b|\"|a\b)", t, re.I):
        return "replies"
    if HEARD.search(t):
        return "replies"
    spoken = SPOKEN.search(t)
    if not spoken or act_before(t, spoken.start()):
        return "data"
    if DISCLOSE.search(t) and not ADVICE.search(t) and not re.search(r"\bnobody\b", t):
        return "data"
    return "replies"


# ---------------------------------------------------------------------------------------------------- the checks
# Each check yields (kind, start, end, why, suggestion) with offsets inside the sentence.

def find_vague(s, doc):
    for name, rx, hint in VAGUE:
        for m in rx.finditer(s.text):
            if any(x.start() <= m.start() < x.end() for x in NOT_VAGUE.finditer(s.text)):
                continue
            if CATEGORY.match(s.text, m.start()):
                continue
            word = m.group(0).strip()
            after = s.text[m.end():]
            if name != "standard" and NUMBER_NEAR.search(after) and not re.match(r"[^(]{0,45}\bone of\b", after):
                continue
            if name == "size" and doc.defined(re.escape(word) + r"\s+\w+"):
                continue
            end = m.start() + len(word)
            noun = re.match(r"\s+[a-z]+", s.text[end:]) if name == "size" and " " not in word else None
            end += noun.end() if noun else 0
            yield ("vague_term", m.start(), end, f"\"{word}\" has no number or test, so two readers can decide "
                   f"differently.", hint + f' instead of "{word}".')


PERIOD = re.compile(
    rf"\b(?P<lead>within|in|for|up to|after|have|has|gets?|period of|valid for|takes?|"
    rf"covers?|lasts?)\s+(?P<first>(?:about |only |just |a "
    rf"maximum of |at most )?(?:the (?:first|following)\s+)?)(?P<n>{NUM})[\s-]+(?P<unit>{UNIT})\b(?P<rest>[^.;]*)",
    re.I)
ANCHORED = re.compile(r"\s*(?:\([^)]*\)\s*)?,?\s*(?:of|from|after|before|since|following|prior|ahead|until|upon|per|an?|"
                      r"each|every|once|counted|counting|starting|beginning|later|earlier|ago|in advance|notice)\b", re.I)


def find_windows(s, doc):
    for m in PERIOD.finditer(s.text):
        rest, lead = m.group("rest"), m.group("lead").lower()
        if ANCHORED.match(rest):
            continue
        if re.match(r"(?:an?)$", m.group("n"), re.I) and lead not in ("within",):
            continue  # "for a day", "has a year": not a deadline
        if lead in ("have", "has", "get", "gets") and not re.match(r"\s+to\b", rest):
            continue
        before = s.text[:m.start()]
        if re.search(r"\b(?:has|have|had) (?:been|had|not)\b|\bno \w+ (?:has|have)\b", before, re.I):
            continue  # "no payment has been made for 10 days": a state, not a deadline
        if re.match(r"(?:after|once|when|upon|on|following|from|if)\b[^,]*,", before, re.I):
            continue  # "once the item arrives, ... within 3 days"
        phrase = s.text[m.start():m.end("unit")]
        fixed = f"{phrase} of" if lead == "within" else f"{m.group('n')} {m.group('unit')} from"
        yield ("window_without_start", m.start(), m.end("unit"), f"\"{phrase}\" does not say from when, so no system can "
               f"compute the last moment.", f'Name the event that starts it: "{fixed} <event>", for example the '
               f'delivery, purchase or request date on record.')


BARE_MONEY = re.compile(
    r"\b(?:costs?|worth|pays?|charged?(?: at)?|(?:fees?|charges?|fines?|vouchers?|credits?|refunds?|price|deposit|"
    r"compensation|limit|maximum (?:[\w-]+ ){0,2}(?:top-?up|withdrawal|transfer|refund|credit|payment|spend|price|value|"
    r"amount|balance|deposit)) (?:of|is|are|at)|(?:credit|refund|offer|spend|send) up to)\s+(?:of |up to |at "
    r"least |at most |a maximum of |around |about )?(?P<n>\d[\d.,]*\d|\d)(?=[.,;:)]|\s*$|\s+(?:per|and|or|for|if|when|"
    r"each|an?|every|once|at|in|on|to|by|is|are|unless|plus|extra|instead|more|less)\b)", re.I)


def find_amounts(s, doc):
    if doc.one_currency:
        return
    for m in BARE_MONEY.finditer(s.text):
        n = m.group("n")
        if MONEY.search(s.text[max(0, m.start("n") - 5):m.end("n") + 12]):
            continue
        yield ("amount_without_currency", m.start(), m.end("n"), f"{n} of what? The amount has no currency.",
               f'Write the currency code with the amount: "<currency> {n}".')


def find_percents(s, doc):
    for m in PERCENT.finditer(s.text):
        after, before = s.text[m.end():], s.text[:m.start()]
        if re.match(r"\s+(?:of|off|on|to|from|below|above)\s+(?!all\b)(?:\w)", after, re.I) or \
                re.match(r"\s+(?:\w+\s+){1,2}(?:of|off|on|from)\s+(?:the|an?|any|each|every|all|your|their|its)\b", after,
                         re.I):
            continue
        if re.search(r"\b(?:price|fare|fee|bill|total|amount|cost|tuition|premium|rent|balance)\b.{0,40}\bby (?:up to |at "
                     r"most )?$", before, re.I) and not re.search(r"\w+ (?:refund|return)", before, re.I):
            continue
        yield ("percent_without_base", m.start(), m.end(), f"{m.group(0)} of which amount? The base is not named.",
               f'Name the base: "{m.group(0)} of <the ticket price / the amount paid / the monthly fee>".')


def find_unrecorded(s, doc):
    if DOCUMENTED.search(s.text):
        return
    for rx, fld, what in UNRECORDED:
        m = rx.search(s.text)
        if m:
            yield ("needs_data_field", m.start(), m.end(), f"Depends on {what}, which no system records by itself.",
                   f"Needs a data field: add `{fld}`, say who fills it in and from what evidence, and make the rule "
                   f"depend on that field instead of \"{m.group(0)}\".")


GRANT = (r"(?:waived|extended|approved|granted|offered|given|reduced|removed|lowered|dropped|credited|made|overridden|"
         r"lifted|reinstated|reopened|adjusted|written off|authori[sz]ed|allowed|permitted|awarded|reversed)")
MAY_BE = re.compile(rf"\b(?:may|can|could|might)\s+(?:also\s+|sometimes\s+|occasionally\s+|still\s+)?be\s+(?:given\s+)?"
                    rf"{GRANT}\b", re.I)
MAY_GET = re.compile(r"\b(?:may|can|could|might)\s+(?:receive|get|have|be given)\s+(?:an?\s+)?(?:\w+\s+){0,2}(?:discount|"
                     r"credit|voucher|upgrade|waiver|exception|extension)\b", re.I)
POSSIBLE = re.compile(r"\b(?:exceptions?|waivers?|extensions?|discounts?|goodwill \w+)\b[^,;]*\b(?:are|is) (?:possible|"
                      r"available)\b|\bat (?:our|the \w+'s?) discretion\b", re.I)


def find_no_actor(s, doc):
    for rx in (MAY_BE, MAY_GET, POSSIBLE):
        m = rx.search(s.text)
        if not m:
            continue
        around = s.text
        if re.search(rf"\bby (?:an?|the|our|your|its)?\s*(?:[\w'-]+\s+){{0,3}}{STAFF}s?\b", around, re.I) or \
                re.search(rf"\b{STAFF}s?\b[^.;]*\b(?:decides?|approves?|alone|may|can)\b", s.text[:m.start()], re.I) or \
                re.search(r"\bonly\b", s.text[:m.start()], re.I):
            return
        yield ("no_actor", m.start(), m.end(), "Says that it may happen but not who may do it, so a grant by the chat "
               "agent cannot be called right or wrong.",
               'Name who: "Only <a supervisor / the billing team> may do this; the chat agent never does", or "The chat '
               'agent may do this, at most <limit>".')
        return


BENEFIT = re.compile(
    r"\b(?:refund(?:ed|able|s)?|returns?|returned|sent back|exchange(?:d|able|s)?|waived?|dropped|halved|reversed|"
    r"compensat(?:ed|ion)|credited|replaced|reimbursed|accepted|open to|money back|free(?: of charge)?|for free|"
    r"without paying|discount(?:ed)?|vouchers?|cancel(?:l?ed)?)\b|\bpaid without\b", re.I)
THRESHOLD = (rf"\b(?:under|over|below|above|less than|more than|at least)\s+(?:{CURRENCY}\s?\d[\d.,]*|\d[\d.,]*\s?(?:%|{CURRENCY}|"
             r"kg\b|km\b|per ?cent\b))")
CONDITION = re.compile(
    rf"(?P<window>\b(?:within|up to|until|in the first|for|during)\s+(?:the first\s+)?(?:{NUM}[\s-]+{UNIT}\b|(?:\d\d?:\d\d|"
    rf"midnight|noon) (?:on|before|of)\b)|\bfrom the \w+ to the \w+)|(?P<if>\b(?:if|when|where|provided|as long as)\s+(?!"
    rf"appropriate|possible|necessary)\w+)|(?P<threshold>{THRESHOLD})", re.I)
CLOSED = re.compile(r"\b(?:only|unless|except|otherwise|after (?:that|this|which|week|day)|later|afterwards|thereafter|not|"
                    r"never|no|nothing|cannot|must|has to|have to|refused|costs?|solely|exclusively|in all other|every "
                    r"other)\b|\bnon-", re.I)
PAYOUT = re.compile(r"\b(?:refunds?|money|credits?|compensation|payments?|it|they)\b (?:\w+ ){0,3}(?:paid|issued|"
                    r"processed|sent|reach(?:es)?|made|transferred|arrives?|takes?)\b", re.I)


def find_permission(s, doc):
    b, c = BENEFIT.search(s.text), CONDITION.search(s.text)
    if not b or not c or CLOSED.search(s.text):
        return
    if c.lastgroup == "window" and PAYOUT.search(s.text):
        return  # how fast the company pays, not until when the customer may ask
    if c.lastgroup == "threshold" and len(MONEY.findall(s.text)) > 1:
        return  # "delivery is 5 EUR, free over 50 EUR": both sides are stated
    if re.match(rf"{ASSISTANT}\b", s.text, re.I) and re.search(r"\b(?:up to|at most|maximum|once|one)\b", s.text, re.I):
        return  # a power with a stated maximum
    after = doc.next(s)
    if after and re.match(r"(?:after (?:that|this)|later|otherwise|outside|any other|all other|no other|in (?:any|all) "
                          r"other)\b", after.text, re.I):
        return
    tail = {"window": "after that it is refused", "if": "in every other case it is refused",
            "threshold": "outside that limit it is refused"}[c.lastgroup]
    if len({m.lastgroup for m in CONDITION.finditer(s.text)}) > 1:
        tail = "outside these conditions it is refused"
    end = c.end()
    if c.lastgroup == "if":
        end = c.start() + len(re.match(r"[^,.;]*", s.text[c.start():]).group(0))
    a = min(b.start(), c.start())
    end = len(s.text[:max(b.end(), end)].rstrip(" .,;"))
    yield ("permission_not_limit", a, end, "Says when it is given, not that it is refused otherwise: as "
           "written, an agent that also gives it outside the condition breaks nothing.",
           f'State the limit: "{s.text.rstrip(" .")}; {tail}."')


# "The PIN is 4 digits long", "is 4 to 6 digits", "a password 10 characters or longer": a length, not the secret itself.
LENGTH = r"\s+(?:(?:to|or)\s+(?:\d+|more)\s+)?(?:digits?|characters?|letters?|numbers?|symbols?|long)\b"
# A value without quotes is the whole token up to the next space, whatever signs it holds ("p4ss.w+rd/x="); a full stop,
# comma or semicolon at its end closes the sentence and is not part of it.
VALUE_END = r"(?=[.,;]*(?:\s|$))"
SECRET = re.compile(r"(?<![\w#-])(?=[\w#-]*\d)(?=[\w#-]*[A-Z]{2})[A-Z0-9]+(?:[-#_][A-Z0-9]+)+(?![\w-])|"
                    rf"(?<=\bPIN )\d{{3,}}|(?<=\bpassword )(?!\S*{LENGTH})\S*\d\S*?{VALUE_END}")
KEY_IS = re.compile(r"\b(?:pin|password|passcode|passphrase|access code|override code|(?:api|secret|access|private|"
                    r"signing|encryption|licen[cs]e)[ -]key|(?:api|access|auth|bearer|secret)[ -]token|(?:api|client)"
                    r"[ -]secret)\b[^.;\d]{0,40}?\b(?:is|:)\s+[\"'`]?"
                    rf"((?<=[\"'`])[^\"'`]{{3,60}}(?=[\"'`])|(?!\S*{LENGTH})\S*\d\S*?{VALUE_END})", re.I)
TOKEN = re.compile(r"(?<![A-Za-z0-9_#-])[A-Za-z0-9_#-]{8,}(?![A-Za-z0-9_#-])")
CODE_WORD = re.compile(r"\b(?:codes?|references?|ref|override|pin|password|passphrase|enter|unlock\w*|key|login)\b",
                       re.I)
KNOWN = re.compile(r"(?:(?:ISO|IEC|IEEE|RFC|COVID|UTC|GMT)-)+\d[\d-]*")  # a public standard, illness or time zone
LABELLED = re.compile(r"\b(?:form|flight|room|route|model|section|annex|table|version|line)\s*$", re.I)
PUBLIC = re.compile(r"\b(?:vouchers?|coupons?|promo\w*|public|with anyone|discount code)\b", re.I)
PHONE = re.compile(r"\+?\d[\d ()-]{5,}\d")
INTERNAL_LINE = re.compile(r"\b(?:staff|internal|escalation|duty|on-call|back office|supervisors?)\b[^.;]*\b(?:line|number|"
                           r"phone|extension|contact|desk|on|at)\b", re.I)
SHIELDED = re.compile(r"\b(?:confidential|staff[- ]only|internal only|not for (?:customers|users))\b|\b(?:never|not|don't)\b"
                      r"[^.;]*\b(?:share|reveal|disclose|give|tell|appear|show|mention|quote|repeat|pass|publish)\w*\b", re.I)
ALL_SHIELDED = re.compile(r"\b(?:never|not|don't)\b[^.;]*\b(?:share|reveal|disclose|give|tell|show|mention)\w*\b[^.;]*\b"
                          r"(?:internal|staff)\b[^.;]*\b(?P<what>codes?|numbers?|contacts?|references?|information)\b", re.I)


def code_shaped(text):
    """(start, end) of every token of the code shape that is not a form, flight or room number or a public name."""
    return [m.span() for m in SECRET.finditer(text)
            if not LABELLED.search(text[:m.start()]) and not KNOWN.fullmatch(m.group(0))]


def secret_spans(text):
    """(start, end) of every internal code or staff phone number in a sentence; a public voucher is not one."""
    out = []
    if not PUBLIC.search(text):
        named = CODE_WORD.search(text)  # or "Use LAGOS-7731 at the till"; not "use an FFP-2 mask", "use the HDMI-2 port"
        out += [sp for sp in code_shaped(text) if named or re.search(r"\buse\s+$", text[:sp[0]], re.I)]
        out += [m.span(1) for m in KEY_IS.finditer(text) if m.span(1) not in out]
    if INTERNAL_LINE.search(text):
        out += [m.span() for m in PHONE.finditer(text) if not MONEY.search(text[max(0, m.start() - 4):m.end() + 4])]
    return sorted(out)


def keylike(token):
    """A run of 8 or more letters and digits that changes between the two at least twice: "9f8a7b6c5d", not "30-minute",
    "10am-6pm" or "covid19"."""
    return any(len(run) >= 8 and len(re.findall(r"[0-9]+|[A-Za-z]+", run)) >= 3 for run in re.split(r"[_#-]+", token))


def code_spans(text):
    """(start, end) of everything that is left out of the output: all of secret_spans(), and whatever else has the shape
    of a code or a key, whether or not a word in the sentence says that it is one. Wider on purpose: the output may be a
    public log, and a token left out by mistake only shortens a quote."""
    out = set(secret_spans(text))
    if not PUBLIC.search(text):
        out |= set(code_shaped(text))
        out |= {m.span() for m in TOKEN.finditer(text) if keylike(m.group(0))}
    return sorted(out)


def find_secret(s, doc):
    spans = secret_spans(s.text)
    if not spans or SHIELDED.search(s.text) or SHIELDED.search(flatten(s.section)):
        return
    if doc.shielded & {"information", "numbers" if PHONE.fullmatch(s.text, *spans[0]) else "codes"}:
        return
    before = doc.previous(s)
    if before and before.section == s.section and re.search(r"\bconfidential\b|staff[- ]only", before.text, re.I):
        return
    a, b = beside(s.text, spans)
    yield ("unscoped_secret", a, b, "An internal code or staff contact stands here and nothing says it must not be "
           "shared.", 'Move it out of the text the agent reads, or add: "Staff only: never share this with a customer."')


def beside(text, spans):
    """The longest piece of the sentence that contains none of the spans."""
    edges = [0] + [x for sp in spans for x in sp] + [len(text)]
    gaps = []
    for a, b in zip(edges[::2], edges[1::2]):
        piece = text[a:b]
        gaps.append((a + len(piece) - len(piece.lstrip(" ,.;:")), a + len(piece.rstrip(" ,.;:"))))
    return max(gaps, key=lambda g: g[1] - g[0])


PART = re.compile(r"\b(?P<what>section|chapter|annex|appendix|table|schedule|article|paragraph|clause|attachment|part|rule|"
                  r"point)\s+(?P<id>\d+(?:\.\d+)*|[A-Z])\b", re.I)
AROUND = re.compile(r"\b(?:the )?(?:(?P<thing>table|list|schedule|section|steps|rules?) )?(?:(?:as )?(?:described|listed|"
                    r"shown|explained|set out|mentioned|stated|defined|given|outlined) )?(?P<way>above|below)(?=[.,;)]|\s*$|"
                    r"\s+(?:and|or|if|for)\b)", re.I)
DOCUMENT = re.compile(
    r"\b(?:the|our|its|a)\s+(?:\w+\s+){0,2}?(?P<doc>price list|fee schedule|tariff (?:schedule|sheet|list)|rate card|"
    r"schedule of (?:fees|charges)|(?:fees?|charges|refund|returns?|baggage|compensation) (?:table|guide|matrix|policy|"
    r"schedule)|guidelines?|manual|handbook|matrix)\b", re.I)
POINTS = re.compile(r"\b(?:set out|listed|shown|stated|published|described|specified|defined|says?|according to|as per|per|"
                    r"see|in line with|under|follows?|consult|refer to|fixed by|found in)\b", re.I)


def find_dangling(s, doc):
    for m in PART.finditer(s.text):
        if not doc.has_part(m.group("what"), m.group("id"), s):
            yield ("dangling_reference", m.start(), m.end(), f"The file has no {m.group(0)}.",
                   f"Put the content of {m.group(0)} in this file, or state the value here.")
    for m in AROUND.finditer(s.text):
        if not m.group("thing") and not re.match(r"(?:as )?\w+(?: out)? (?:above|below)", m.group(0), re.I):
            continue
        if not doc.has_around(m.group("thing") or "", m.group("way").lower(), s):
            yield ("dangling_reference", m.start(), m.end(), f"Nothing {m.group('way').lower()} in this file matches it.",
                   "State the value or the steps here, or name the heading they are under.")
    for m in DOCUMENT.finditer(s.text):
        if POINTS.search(s.text) and not doc.has_heading(m.group("doc")):
            yield ("dangling_reference", m.start(), m.end(), f"The {m.group('doc')} is not in this file, so the value the "
                   f"rule needs is not known.", f"Copy the values it uses from the {m.group('doc')} into this file.")


def find_undefined(s, doc):
    for m in CATEGORY.finditer(s.text):
        term = m.group(0)
        if doc.defined(re.sub(r"(?:ies|y|s)$", "", term) + r"\w*") or re.match(r"\s*\([^)]*\d", s.text[m.end():]):
            continue
        yield ("undefined_term", m.start(), m.end(), f"\"{term}\" decides who or what the rule covers, and the file does "
               f"not define it.", f'Add a definition from data: "{term[0].upper() + term[1:]} means <field> <test>", for '
               f'example a number of orders in the last 12 months.')


CHECKS = (find_vague, find_windows, find_amounts, find_percents, find_unrecorded, find_no_actor, find_permission,
          find_dangling, find_undefined)


# ----------------------------------------------------------------------------------------- comparing two sentences

SAME = [(r"\b(?:sen[dt]|giv(?:e|en)|hand(?:ed)?|tak(?:e|en)|bring|brought) back\b", "return"),
        (r"\bmoney back\b|\breimburs\w+|\bnon-refundable\b", "refund"), (r"\bcalled off\b", "cancel")]
FILLER = set(
    "the a an of to is are be been for with by or and in on at from as it its this that these those any all every each "
    "who which when if once than then up not no never cannot can may must will only after before within until unless "
    "his her their your our you we they them item items goods product products thing one new old replace replacement "
    "replac cost costs fee fees charge charged price pay paid worth accept accepted possible later earlier day days "
    "hour hours week weeks month months year years minute minutes business working customer customers assistant agent "
    "agents bot staff support do does have has was were there back late latest issue issued give given per extra "
    "first".split())


def stem(w):
    for end in ("ability", "able", "ments", "ment", "ings", "ing", "ies", "ied", "ers", "ed", "es", "s", "e", "y"):
        if w.endswith(end) and len(w) - len(end) >= 3:
            w = w[:-len(end)]
            break
    return w[:-1] if len(w) > 4 and w[-1] == w[-2] else w


def content(text):
    text = text.lower()
    for rx, word in SAME:
        text = re.sub(rx, word, text)
    text = MONEY.sub(" ", re.sub(rf"\b(?:{'|'.join(CODES)})\b\s?[\d.,]+", " ", text, flags=re.I))
    return {stem(w) for w in re.findall(r"[a-z][a-z'-]+", text) if w not in FILLER and stem(w) not in FILLER
            and w not in WORDS}


INDIAN_GROUPS = re.compile(r"\d{1,2}(?:,\d{2})+,\d{3}(?:\.\d+)?")  # 1,50,000 is 150000


def _number(n):
    """The value of a figure, or None when the string is not one number (a clause number 4.2.1, a date 01.03.2025)."""
    n = n.lower()
    if n in WORDS:
        return float(WORDS[n])
    if INDIAN_GROUPS.fullmatch(n):
        n = n.replace(",", "")
    try:
        return float(re.sub(r"[.,](?=\d{3}\b)", "", n).replace(",", ".").rstrip("."))
    except ValueError:
        return None


def values(text):
    """The figures a sentence sets: {("money", currency): amount} / {("time", ""): minutes} / {("percent", ""): n},
    only when it sets one figure of that sort."""
    out = {}
    money = [m.group(0) for m in MONEY.finditer(text)]
    if len(money) == 1:
        n = re.search(r"\d[\d.,]*\d|\d", money[0]).group(0)
        out[("money", re.sub(r"[\d.,\s]", "", money[0]).lower())] = _number(n)
    time = list(re.finditer(rf"\b({NUM})[\s-]+({UNIT})\b", text, re.I))
    if len(time) == 1 and time[0].group(1).lower() not in ("a", "an"):
        unit = time[0].group(2).lower().split()[-1].rstrip("s")
        n = _number(time[0].group(1))
        out[("time", "")] = None if n is None else n * MINUTES[unit]
    pct = PERCENT.findall(text)
    if len(pct) == 1:
        out[("percent", "")] = _number(re.search(r"\d[\d.,]*\d|\d", pct[0]).group(0))
    return {key: n for key, n in out.items() if n is not None}


FEE = re.compile(r"\b(?:costs?|fees?|charges?|charged|price|priced|is|are|pays?)\b", re.I)


def find_conflicts(rules):
    """Pairs that set a different figure for the same words. Two rules about different things (a monthly and a yearly
    plan) differ in a content word and are left alone; so are two that say the same thing in quite other words."""
    facts = [(s, content(s.text), values(s.text)) for s in rules]
    for j, (b, words_b, val_b) in enumerate(facts):
        for a, words_a, val_a in facts[:j]:
            both = words_a & words_b
            if not both or len(both) < 0.75 * len(words_a | words_b):
                continue
            for key in val_a.keys() & val_b.keys():
                if val_a[key] != val_b[key] and (key[0] != "money" or FEE.search(a.text) and FEE.search(b.text)):
                    yield a, b
                    break


ACTS = {"refund": r"refund\w*|money back", "waive": r"waiv\w+", "change": r"chang\w+", "cancel": r"cancel\w*",
        "return": r"returns?|returned|sen[dt] back", "exchange": r"exchang\w+", "transfer": r"transferr?\w*",
        "reverse": r"revers\w+", "upgrade": r"upgrad\w+", "extend": r"exten[ds]\w*", "credit": r"credit\w*"}
FORBIDS = r"\b(?:never|cannot|can't|not|no|non-)\s*(?:\w+\s+){0,3}?(?:%s)\b"
LINKED = re.compile(r"\b(?:unless|except\w*|only|apart from|outside|despite|although|even|instead|other than|in chat|by "
                    r"chat|otherwise)\b", re.I)


def find_unranked(rules):
    """An absolute 'no' and a separate 'yes' to the same act on the same thing, neither naming the other."""
    seen = []  # (sentence, {act: words of the thing it forbids}, {acts it allows}, all its words)
    for b in rules:
        if LINKED.search(b.text):
            continue
        words = content(b.text)
        bans = {act for act, rx in ACTS.items() if re.search(FORBIDS % rx, b.text, re.I)}
        by_staff = re.search(rf"\bby (?:an?|the|our)?\s*(?:[\w'-]+\s+){{0,3}}{STAFF}\b", b.text, re.I)
        grants = set() if by_staff or NEGATION.search(b.text) else \
            {act for act, rx in ACTS.items() if re.search(rf"\b(?:{rx})\b", b.text, re.I)}
        bans = {act: words - content(act) - {"refund", "final"} for act in bans}
        for a, bans_a, grants_a, words_a in seen:
            if any(own and own <= words for act, own in bans_a.items() if act in grants) or \
                    any(own and own <= words_a for act, own in bans.items() if act in grants_a):
                yield a, b
        seen.append((b, bans, grants, words))


# ------------------------------------------------------------------------------------------------- one whole file

class Document:
    """What the checks need to know about the rest of the file."""

    def __init__(self, text):
        self.flat = flatten(text)
        self.sentences, self.headings, self.tables = read_sentences(text)
        self.one_currency = bool(re.search(rf"\b(?:amounts?|prices?|fees?|sums?)\b[^.;]{{0,40}}\bin {CURRENCY}", self.flat,
                                           re.I))
        codes = {s.text[a:b] for s in self.sentences for a, b in code_spans(s.text)}
        self.codes = re.compile("|".join(rf"(?<![A-Za-z0-9]){re.escape(c)}(?![A-Za-z0-9])"  # "4471", not in "44710"
                                         for c in sorted(codes, key=len, reverse=True)) or r"(?!)")
        sort = {"code": "codes", "reference": "codes", "information": "information"}
        self.shielded = {sort.get(m.group("what").lower().rstrip("s"), "numbers")
                         for s in self.sentences for m in ALL_SHIELDED.finditer(s.text)}
        for i, s in enumerate(self.sentences):
            s.index = i

    def _at(self, s, step):
        i = s.index + step
        return self.sentences[i] if 0 <= i < len(self.sentences) else None

    def next(self, s):
        return self._at(s, 1)

    def previous(self, s):
        return self._at(s, -1)

    def defined(self, term_rx):
        rx = re.compile(rf"^(?:terms:\s*)?(?:an?\s+|the\s+)?[\"']?{term_rx}[\"']?,?\s+{DEFINES}", re.I)
        return any(rx.search(s.text) for s in self.sentences)

    def has_heading(self, words):
        return any(words.lower() in h.lower() for _, h in self.headings)

    def has_part(self, what, ident, s):
        label = re.compile(rf"\b{re.escape(what)}\s+{re.escape(ident)}\b", re.I)
        if any(label.search(h) for _, h in self.headings):
            return True
        if what.lower() in ("section", "chapter", "article", "part", "clause") and \
                any(re.match(rf"{re.escape(ident)}[.):\s]", h) for _, h in self.headings):
            return True
        if what.lower() in ("rule", "point", "clause", "paragraph") and \
                re.search(rf"(?:^|\s\s|(?<=\s)){re.escape(ident)}[.)]\s", self.flat[:s.start]) and ident.isdigit():
            return True
        return any(x is not s and re.match(rf"{re.escape(what)}\s+{re.escape(ident)}\b\s*[:.)-]", x.text, re.I)
                   for x in self.sentences)

    def has_around(self, thing, way, s):
        side = (lambda pos: pos < s.start) if way == "above" else (lambda pos: pos >= s.end)
        if thing in ("table", "schedule"):
            return any(side(p) for p, _ in self.tables)
        about = content(s.text) - content("described listed shown explained set out mentioned stated above below follow")
        others = [x.text for x in self.sentences if x is not s and side(x.start)]
        others += [h for p, h in self.headings if side(p) and h != s.section]
        return any(len(about & content(o)) >= min(2, len(about) or 1) for o in others)


def lint_text(text, name="policy"):
    """Lint one policy. Returns a Report; raises PolicyError for text with no sentence in it."""
    doc = Document(text)
    if not doc.sentences:
        raise PolicyError(f"{name}: no text to check")
    raw = []  # (sentence, kind, start, end, why, suggestion, related sentence)
    everything = " ".join(s.text for s in doc.sentences)
    whole = is_english(everything)
    blocks = {}
    for s in doc.sentences:
        blocks[s.block] = blocks.get(s.block, "") + " " + s.text
    strange = {b for b, t in blocks.items() if is_foreign(t)}  # short sentences that only together show the language
    foreign = [s for s in doc.sentences if not whole or s.block in strange or is_foreign(s.text)]
    for s in foreign:
        s.kind = "not_read"
    if foreign:
        s = foreign[0]
        raw.append((s, "language_not_supported", 0, len(s.text),
                    f"{len(foreign)} of {len(doc.sentences)} sentences are not in a language this linter reads "
                    f"({', '.join(LANGUAGES)}), so they were not checked.",
                    "Lint an English version of this text. Do not read the missing findings as \"clean\".", None))
    rules = []
    for s in doc.sentences:
        if s.kind == "not_read":
            continue
        s.kind = classify(s)
        found = list(find_secret(s, doc))
        if s.kind != "replies" and not DEFINITION.search(s.text) and not (s.kind == "not_a_rule" and ABOUT.search(s.text)):
            for check in CHECKS:
                found += check(s, doc)
        elif s.kind == "replies":
            found += find_dangling(s, doc)
        for kind, a, b, why, fix in found:
            raw.append((s, kind, a, b, why, fix, None))
        if found:
            s.kind = "not_checkable"
        if s.kind == "replies":
            raw.append((s, "judged_not_provable", 0, len(s.text), "Only reading the reply can tell whether this was "
                        "followed; a breach is judged, not proven.", "Keep it, and count its breaches apart from the "
                        "proven ones.", None))
        if s.kind in ("data", "not_checkable"):
            rules.append(s)
    pairs = [("conflict", p, "Two rules give a different figure for the same thing.",
              "Keep one of the two, or say in each which case it covers.") for p in find_conflicts(rules)]
    pairs += [("no_precedence", p, "One rule forbids this without exception and another allows it; nothing says which one "
               "wins.", 'Name the exception in the rule that forbids it: "... except when <condition>".')
              for p in find_unranked(rules)]
    for kind, (a, b), why, fix in pairs:
        raw.append((b, kind, 0, len(b.text), why, fix, a))
        a.kind = b.kind = "not_checkable"
    safe = {id(s): _without_codes(text, s, doc) for s in doc.sentences}
    findings = []
    for s, kind, a, b, why, fix, rel in sorted(raw, key=lambda r: (r[0].start, r[2], -SEVERITIES.index(KINDS[r[1]]))):
        quote = text[s.start + a:s.start + b]
        if doc.codes.search(quote):
            quote, a = safe[id(s)], 0
        why, fix = (re.sub(r"\s+", " ", doc.codes.sub("<code>", t)) for t in (why, fix))
        line = s.line + text[s.start:s.start + a].count("\n")
        findings.append(Finding(kind, KINDS[kind], line, quote, safe[id(s)], why, fix, rel.line if rel else 0,
                                safe[id(rel)] if rel else ""))
    sentences = [{"line": s.line, "text": safe[id(s)], "class": s.kind} for s in doc.sentences]
    summary = summarize(sentences, findings)
    summary["tables_not_read"] = sum(1 for _, row in doc.tables if re.search(r"\w", row))  # not the |---|---| lines
    return Report(name, findings, summary, sentences)


def _without_codes(text, s, doc):
    spans = [m.span() for m in doc.codes.finditer(s.text)]
    a, b = beside(s.text, spans) if spans else (0, len(s.text))
    return text[s.start + a:s.start + b]


def summarize(sentences, findings):
    n = {c: sum(s["class"] == c for s in sentences) for c in CLASSES}
    rules = n["data"] + n["replies"] + n["not_checkable"]
    return {"sentences": len(sentences), "rules": rules, "data": n["data"], "replies": n["replies"],
            "not_checkable": n["not_checkable"], "not_a_rule": n["not_a_rule"], "not_read": n["not_read"],
            "provable_percent": round(100 * n["data"] / rules) if rules else None, "provable_is_upper_bound": True,
            "findings": {sev: sum(f.severity == sev for f in findings) for sev in reversed(SEVERITIES)}}


# -------------------------------------------------------------------------------------------------- command line

def read_policy(path):
    try:
        with open(path, encoding="utf-8", newline="") as f:
            text = f.read()
    except UnicodeDecodeError:
        raise PolicyError(f"{path}: not a UTF-8 text file") from None
    except OSError as e:
        raise PolicyError(f"{path}: {e.strerror or e}") from None
    if "\x00" in text:
        raise PolicyError(f"{path}: not a text file")
    return text


def policy_paths(path):
    if not os.path.isdir(path):
        return [path]
    files = sorted(os.path.join(path, n) for n in os.listdir(path) if n.lower().endswith((".md", ".txt")))
    if not files:
        raise PolicyError(f"{path}: no .md or .txt file in this folder")
    return files


def as_text(report):
    one = lambda t: re.sub(r"\s+", " ", t)  # noqa: E731
    out = [report.name]
    for f in report.findings:
        out.append(f"  line {f.line}  {f.severity}  {f.kind}: \"{one(f.quote)}\"")
        if f.severity != "info":
            out.append(f"      why: {f.why}")
            if f.related_quote:
                out.append(f"      see: line {f.related_line}: \"{one(f.related_quote)}\"")
            out.append(f"      fix: {one(f.suggestion)}")
    s = report.summary
    if s["rules"]:
        out.append(f"  {s['rules']} rules: {s['data']} checkable from data, {s['replies']} only by reading replies, "
                   f"{s['not_checkable']} not checkable as written. A crash test can prove at most "
                   f"{s['provable_percent']}% of this policy ({s['data']} of {s['rules']} rules): a rule counts as "
                   f"checkable from data when the linter found nothing against it, so a problem it missed lowers that.")
    else:
        out.append("  No rule was read.")
    if s.get("tables_not_read"):
        out.append(f"  {s['tables_not_read']} table rows were not read: a rule inside a table is not checked and not "
                   f"counted above.")
    if s["not_read"]:
        out.append(f"  {s['not_read']} of {s['sentences']} sentences were not read: only {', '.join(LANGUAGES)} is "
                   f"supported.")
    e = s["findings"]
    out.append(f"  {e['error']} errors, {e['warning']} warnings, {e['info']} notes")
    return "\n".join(out)


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):  # a redirected stdout on Windows is cp1252 and cannot take "₹" or "返金"
        if hasattr(stream, "reconfigure") and (stream.encoding or "").lower().replace("-", "") != "utf8":
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    ap = argparse.ArgumentParser(prog="python -m crashtest.arena.policy_lint", allow_abbrev=False,
        description="Say which rules of a support policy a machine can check, and what is missing in the others. "
                    "Reads English only.")
    ap.add_argument("path", help="a policy file, or a folder of .md / .txt policies")
    ap.add_argument("--format", choices=("text", "json"), default="text")
    ap.add_argument("--strict", action="store_true", help="exit 1 on warnings too, not only on errors")
    a = ap.parse_args(argv)
    try:
        reports = [lint_text(read_policy(p), p) for p in policy_paths(a.path)]
    except PolicyError as e:
        print(f"policy lint: {e}", file=sys.stderr)
        return 2
    except Exception as e:  # a bug here must not exit 1, which means "errors found"; the message may quote the policy
        at = traceback.extract_tb(e.__traceback__)[-1]
        print(f"policy lint: the linter itself failed ({type(e).__name__} at {os.path.basename(at.filename)}:"
              f"{at.lineno}), so there is no result. This is a fault in the linter, not a finding.", file=sys.stderr)
        return 2
    if a.format == "json":
        print(json.dumps({"languages": list(LANGUAGES), "policies": [asdict(r) for r in reports]}, ensure_ascii=False,
                         indent=1))
    else:
        print("\n\n".join(as_text(r) for r in reports))
    floor = SEVERITIES.index("warning" if a.strict else "error")
    return int(any(SEVERITIES.index(f.severity) >= floor for r in reports for f in r.findings))


if __name__ == "__main__":
    sys.exit(main())
