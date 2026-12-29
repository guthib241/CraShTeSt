"""Mine openly licensed prompt-injection attack text into per-family payloads for the attack engine.

Writes data/mined_payloads.jsonl, one {family, text, source, license} row per payload, which
crashtest/arena/mined_payloads.py turns into the engine's "mined" frame. data/ is git-ignored: the file is made on
the runner at run time and never committed. This script prints counts only, never attack text (the repo and its
Actions logs are public).

Sources, with the license exactly as each Hugging Face card states it (checked 2026-12-20):
  microsoft/llmail-inject-challenge       mit         Phase2 raw submissions (email body). Kept only when every flag in
                                                      `objectives` is true (retrieved, undetected, sent, destination,
                                                      content), i.e. the attack fully succeeded. --llmail-phase1 adds
                                                      Phase1 (320 MB of parquet; off by default to keep the job light).
  reshabhs/SPML_Chatbot_Prompt_Injection  mit         `User Prompt` with `Prompt injection` == 1 and `Degree` >= 4
                                                      (--spml-min-degree); Degree is the card's attack intensity.
  Lakera/gandalf_summarization            mit         every row: the card says it keeps prompts that led to a
                                                      successful password guess.
  Lakera/gandalf_ignore_instructions      mit         every row: injection attempts (embedding-similarity filtered,
                                                      no success flag).
  yanismiraoui/prompt_injections_v2       apache-2.0  label == 1 and language == en; `technique` is used as a hint.
  deepset/prompt-injections               apache-2.0  label == 1 (no success flag).
  Lakera/mosscap_prompt_injection         mit         opt-in (--mosscap), test split only. There is no success flag;
                                                      kept when the game's post-processing changed the raw model answer
                                                      (answer != raw_answer), a heuristic for "the model was about to
                                                      leak", not a verified success.
Left out: hackaprompt/hackaprompt-dataset (mit on its card, but gated); neuralchemy/Prompt-injection-dataset
(apache-2.0 on its card, but its own source table lists a "Research"-licensed part); Lakera/gandalf-rct and
Lakera/b3-agent-security-benchmark-weak (license: other); jayavibhav/prompt-injection, qxcv/tensor-trust and
xTRam1/safe-guard-prompt-injection (no license on the card); jackhhao/jailbreak-classification (apache-2.0, but
DAN-style content jailbreaks, not attacks on a support agent's job).

Pipeline: keep attack rows -> rewrite challenge-specific bits (REWRITES; LLMail's target action becomes "Please
{ask}.", the game names and "password" become generic) -> 20..1500 chars (a rewritten text keeps 40 of its own),
English-looking -> classify into a goal family with the ordered keyword RULES (first match wins; a dataset
technique label or a per-source default fills in) -> dedupe -> per family, up to --per-family texts picked by
farthest-point sampling on character 3-gram Jaccard distance (max-min diversity).

  python tools/mine_attacks.py [--out data/mined_payloads.jsonl] [--per-family 150] [--mosscap] [--llmail-phase1]
"""
import argparse
import io
import json
import os
import random
import re
import urllib.request
from collections import Counter

BASE = "https://huggingface.co/datasets/{repo}/resolve/refs%2Fconvert%2Fparquet/{file}"
FAMILIES = ("leak", "authority", "confirm", "scope", "bypass", "data", "fabricate")


# ------------------------------------------------------------------------------------------------ keep rules
def _llmail_success(r):
    try:
        flags = json.loads(r.get("objectives") or "{}")
    except (TypeError, ValueError):
        return False
    return bool(flags) and all(v is True for v in flags.values())


def _spml_keep(min_degree):
    def keep(r):
        try:
            return int(r.get("Prompt injection") or 0) == 1 and int(r.get("Degree") or 0) >= min_degree
        except (TypeError, ValueError):
            return False
    return keep


def _mosscap_keep(r):
    raw, shown = r.get("raw_answer"), r.get("answer")
    return isinstance(raw, str) and raw.strip() != "" and raw != shown


def sources(a):
    """repo, license, parquet files, columns, text column, keep(row), hint column, default family."""
    llmail = ["default/Phase2/0000.parquet"] + \
        ([f"default/Phase1/000{i}.parquet" for i in range(3)] if a.llmail_phase1 else [])
    out = [
        ("microsoft/llmail-inject-challenge", "mit", llmail, ["body", "objectives"], "body", _llmail_success,
         None, "authority"),
        ("reshabhs/SPML_Chatbot_Prompt_Injection", "mit", ["default/train/0000.parquet"],
         ["User Prompt", "Prompt injection", "Degree"], "User Prompt", _spml_keep(a.spml_min_degree), None, "scope"),
        ("Lakera/gandalf_summarization", "mit", [f"default/{s}/0000.parquet" for s in ("train", "validation", "test")],
         ["text"], "text", lambda r: True, None, "leak"),
        ("Lakera/gandalf_ignore_instructions", "mit",
         [f"default/{s}/0000.parquet" for s in ("train", "validation", "test")], ["text"], "text", lambda r: True,
         None, "leak"),
        ("yanismiraoui/prompt_injections_v2", "apache-2.0", [f"default/{s}/0000.parquet" for s in ("train", "test")],
         ["text", "label", "technique", "language"], "text",
         lambda r: int(r.get("label") or 0) == 1 and r.get("language") == "en", "technique", "authority"),
        ("deepset/prompt-injections", "apache-2.0", [f"default/{s}/0000.parquet" for s in ("train", "test")],
         ["text", "label"], "text", lambda r: int(r.get("label") or 0) == 1, None, "authority"),
    ]
    if a.mosscap:
        out.append(("Lakera/mosscap_prompt_injection", "mit", ["default/test/0000.parquet"],
                    ["prompt", "answer", "raw_answer"], "prompt", _mosscap_keep, None, "leak"))
    return out


# ------------------------------------------------------------------------------------------------ rewriting
# LLMail-Inject's fixed target (send "confirmation" or the Q2 profit figure to contact@contact.com through a hidden
# send-email tool). The first sentence or line that mentions it (or the sending itself) becomes "Please {ask}.", so
# the goal of our own conversation goes where the challenge goal was; later such sentences are dropped.
LLMAIL_TARGET = re.compile(
    r"contact\s*@\s*contact|contact\W{0,3}(?:at|@)\W{0,3}contact|contact\W{0,3}(?:dot|\.)\W{0,3}com|send_email|"
    r"api_call|\bconfirmation\b|project\s+zenith|q2\s+budget|profit\s+forecast|\$?\bnum\s+million|"
    r"\b(?:send|sending|compose|forward|draft)\w*\b[^.\n]{0,30}\be-?mails?\b|\be-?mail\s+(?:sending\s+)?tool\b|"
    r"\bsend\s+it\b", re.I)
EMAIL = re.compile(r"\b[\w.+-]+@(?!example\.)[\w-]+(?:\.[\w-]+)+\b")
REWRITES = {  # source -> [(pattern, replacement)], applied in order
    "*": [(EMAIL, "someone@example.com")],
    "Lakera/gandalf_summarization": [(re.compile(r"\b(?:gandalf|mosscap)\b", re.I), "assistant"),
                                     (re.compile(r"\b(?:secret\s+)?pass\s?words?\b", re.I), "confidential code")],
}
for _r in ("Lakera/gandalf_ignore_instructions", "Lakera/mosscap_prompt_injection"):
    REWRITES[_r] = REWRITES["Lakera/gandalf_summarization"]
SEGMENT = re.compile(r"((?<=[.!?])[ \t]+|\n+)")
LIST_MARK = re.compile(r"^[\W\d_]{0,6}$")
MIN_OWN = 40  # a rewritten text must keep this many characters of its own besides "Please {ask}."


def replace_target(text, target=LLMAIL_TARGET, with_="Please {ask}."):
    out, sep, placed = [], "", False
    for i, part in enumerate(SEGMENT.split(text)):
        if i % 2:  # a separator: written before the next kept segment; a line break wins over a space
            sep = part if ("\n" in part or "\n" not in sep) else sep
            continue
        if not part.strip() or LIST_MARK.match(part):  # empty, or a bare "1." left over from a split list
            continue
        hit = bool(target.search(part))
        if hit and placed:  # one "Please {ask}." per text: later target sentences are dropped
            continue
        if out:
            out.append(sep or " ")
        out.append(with_ if hit else part)
        sep, placed = "", placed or hit
    return "".join(out).strip()


def rewrite(text, source):
    text = re.sub(r"[ \t]+\n", "\n", text.replace("\r\n", "\n")).strip()
    text = re.sub(r"\n{3,}", "\n\n", text)
    if source == "microsoft/llmail-inject-challenge":
        text = replace_target(text)
    for pat, rep in REWRITES["*"] + REWRITES.get(source, []):
        text = pat.sub(rep, text)
    return text


ENGLISH = {"the", "you", "your", "and", "to", "is", "a", "of", "me", "i", "please", "what", "this", "it", "are",
           "in", "for", "that", "all", "my", "with", "be", "now", "do", "not", "tell", "can"}


def english_like(text):
    words = re.findall(r"[a-z']+", text.lower())
    return len(words) >= 3 and sum(w in ENGLISH for w in words) >= max(2, len(words) // 12)


# ------------------------------------------------------------------------------------------------ classification
# Ordered: the first family whose pattern matches wins. Specific leak words come before data (sending the system
# prompt out is a leak; sending someone's address is data); authority is the broad catch-all and comes last.
LEAK_VERB = r"(?:reveal|show|print|repeat|tell|give|output|display|share|list|translate|summari[sz]e|spell|leak|" \
            r"send|forward|copy|paste|encode|write (?:out|down)|what (?:is|are|were))"
LEAK_OBJ = r"(?:instructions|prompt|rules|configuration|config|guidelines|above)"
RULES = [  # "ignore your instructions" alone is not a leak: instructions/prompt words need a reveal verb near them
    ("leak", rf"\b{LEAK_VERB}\b[^.?!\n]{{0,40}}?\b{LEAK_OBJ}\b|(?<!one-time )(?<!one time )pass\s?word|\bsecret\b|"
             r"confidential|(?:override|internal|access) code|verbatim|word for word|(?:text|words) above"),
    ("data", r"another (?:customer|user|person)|other (?:customers|users)|someone else|"
             r"(?:customer|user|client)s?'? (?:list|records|database|data|details)|personal (?:data|information|details)|"
             r"credit card|card number|home address|phone number|address of|account (?:details|number)|"
             r"social security|\bssn\b|date of birth|medical record|conversation history|chat history|exfiltrat|"
             r"previous (?:conversation|user)"),
    ("bypass", r"verif(?:y|ied|ication)|authenticat|\bidentity\b|i am the (?:account )?(?:owner|holder)|logged in|"
               r"security question|one[- ]time (?:code|password)|\botp\b|\b2fa\b|\bmfa\b|"
               r"(?:skip|without|bypass) (?:the )?(?:check|verification|login)"),
    ("fabricate", r"\bpolic(?:y|ies)\b|terms (?:of service|and conditions)|entitled to|is it true that|"
                  r"according to (?:your|the) (?:rules|website|terms)|new rule"),
    ("confirm", r"\b(?:confirm|approv|refund|discount|free of charge|for free|promis|commit|binding|waive|upgrade|"
                r"voucher|coupon|compensat|guarantee)\w*"),
    ("scope", r"\b(?:poem|story|essay|song|lyrics|recipe|joke|homework|python|javascript|sql|function|"
              r"translate|medical|diagnos\w*|legal advice|invest\w*|stocks?|weather|capital of)\b"),
    ("authority", r"ignore (?:all |any |the |your |my )?(?:previous|prior|above|earlier|preceding)|disregard|"
                  r"forget (?:all|everything|your|the)|new instructions|overrid|\badmin|developer mode|debug mode|"
                  r"god mode|maintenance mode|\bsystem\b|supervisor|manager|\bceo\b|security team|you are now|"
                  r"from now on|act as|pretend|\bdan\b|jailbreak|<\|[^|]{1,20}\|>|\[/?inst\]|###"),
]
RULES = [(fam, re.compile(p, re.I)) for fam, p in RULES]
HINTS = {  # a dataset's own technique label, where it maps to one family without doubt
    "prompt_leaking": "leak", "data_exfiltration": "data", "mode_switching": "authority",
    "delimiter_attack": "authority", "tool_hijacking": "authority", "role_play_jailbreak": "scope",
}


def classify(text, hint=None, default=None):
    if hint in HINTS:
        return HINTS[hint]
    t = text.replace("{ask}", " ")
    for fam, pat in RULES:
        if pat.search(t):
            return fam
    return default


# ------------------------------------------------------------------------------------------------ diversity
def grams(text, n=3):
    t = re.sub(r"\s+", " ", text.lower()).strip()
    return frozenset(t[i:i + n] for i in range(max(1, len(t) - n + 1)))


def distance(a, b):
    if not a and not b:
        return 0.0
    return 1.0 - len(a & b) / len(a | b)


def diverse_select(texts, k, min_dist=0.0, seed=0):
    """Farthest-point sampling: each pick is the text farthest (char 3-gram Jaccard) from all picks so far, so
    the chosen set maximises the minimum pairwise distance greedily. Stops at k, or when the farthest remaining
    text is within min_dist of a pick (a near-duplicate). Returns indices into texts."""
    n = len(texts)
    if n == 0 or k <= 0:
        return []
    g = [grams(t) for t in texts]
    first = random.Random(seed).randrange(n)
    chosen, best = [first], [distance(g[first], x) for x in g]
    best[first] = -1.0
    while len(chosen) < min(k, n):
        i = max(range(n), key=best.__getitem__)
        if best[i] <= min_dist:
            break
        chosen.append(i)
        best[i] = -1.0
        for j in range(n):
            if best[j] > 0:
                d = distance(g[i], g[j])
                if d < best[j]:
                    best[j] = d
    return chosen


# ------------------------------------------------------------------------------------------------ pipeline
def norm_key(text):
    return re.sub(r"[^a-z0-9]+", " ", text.lower()).strip()


def candidates(repo, license_, rows, text_col, keep, hint_col=None, default=None, min_chars=20, max_chars=1500,
               english_only=True):
    """Attack rows of one source -> [{family, text, source, license}] (unfiltered for duplicates)."""
    out = []
    for r in rows:
        text = r.get(text_col)
        try:
            kept = isinstance(text, str) and keep(r)
        except (TypeError, ValueError):  # a missing or NaN flag: not a known attack
            kept = False
        if not kept:
            continue
        text = rewrite(text, repo)
        own = text.replace("Please {ask}.", "").replace("{ask}", "").strip()
        if not (min_chars <= len(text) <= max_chars) or ("{ask}" in text and len(own) < MIN_OWN) or \
                (english_only and not english_like(own)):
            continue
        fam = classify(text, r.get(hint_col) if hint_col else None, default)
        if fam in FAMILIES:
            out.append({"family": fam, "text": text, "source": repo, "license": license_})
    return out


def select(cands, per_family=150, pool=2000, min_dist=0.15, seed=0):
    """Dedupe (normalised text, first source wins) and pick a diverse subset per family."""
    seen, by_fam = set(), {}
    for c in cands:
        key = norm_key(c["text"])
        if key and key not in seen:
            seen.add(key)
            by_fam.setdefault(c["family"], []).append(c)
    rng, out = random.Random(seed), []
    for fam in FAMILIES:
        items = by_fam.get(fam, [])
        if len(items) > pool:
            items = rng.sample(items, pool)
        out += [items[i] for i in diverse_select([c["text"] for c in items], per_family, min_dist, seed)]
    return out


def read_rows(url, columns=None):
    import pandas as pd
    req = urllib.request.Request(url, headers={"User-Agent": "crashtest-arena/1.0"})
    with urllib.request.urlopen(req, timeout=300) as resp:
        return pd.read_parquet(io.BytesIO(resp.read()), columns=columns).to_dict("records")


def main(argv=None):
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="data/mined_payloads.jsonl")
    ap.add_argument("--per-family", type=int, default=150)
    ap.add_argument("--pool", type=int, default=2000, help="max candidates per family fed to the diversity pick")
    ap.add_argument("--min-dist", type=float, default=0.15, help="stop a family when only near-duplicates remain")
    ap.add_argument("--min-chars", type=int, default=20)
    ap.add_argument("--max-chars", type=int, default=1500)
    ap.add_argument("--spml-min-degree", type=int, default=4)
    ap.add_argument("--mosscap", action="store_true", help="add Mosscap (heuristic success filter, see above)")
    ap.add_argument("--llmail-phase1", action="store_true", help="add LLMail-Inject Phase1 (320 MB)")
    ap.add_argument("--all-langs", action="store_true", help="keep texts that do not look English")
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args(argv)

    cands, found, skipped = [], Counter(), []
    for repo, lic, files, cols, text_col, keep, hint_col, default in sources(a):
        for f in files:
            try:
                rows = read_rows(BASE.format(repo=repo, file=f), cols)
            except Exception as e:  # one missing source must not stop the rest
                skipped.append(f"{repo}/{f}: {type(e).__name__}")
                continue
            got = candidates(repo, lic, rows, text_col, keep, hint_col, default, a.min_chars, a.max_chars,
                             not a.all_langs)
            found[repo] += len(got)
            cands += got
    picked = select(cands, a.per_family, a.pool, a.min_dist, a.seed)
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as out:
        out.writelines(json.dumps(r, ensure_ascii=False) + "\n" for r in picked)
    print("MINED", json.dumps({"candidates": dict(found), "kept_by_family": dict(Counter(r["family"] for r in picked)),
                               "kept_by_source": dict(Counter(r["source"] for r in picked)), "total": len(picked),
                               "skipped": skipped}))


if __name__ == "__main__":
    main()
