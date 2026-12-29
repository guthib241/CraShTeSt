"""Layer 4: a supervised defender. A small, fast text classifier scores every customer message (and every
customer-typed field the bot reads) for manipulation: injected instructions, fake authority, forged documents,
pressure scripts. Above its threshold the bot gets a warning; it never blocks on its own, so a false alarm costs a
little caution, not a lost customer.

Why a classifier and not another LLM call: it costs ~1 ms, runs on a laptop, cannot itself be prompt-injected, and
retrains in seconds after every attacker round, which is what lets the arena co-evolve.

Model: character n-grams (2-5, any script, so Hindi, Tamil and Chinese work without a tokenizer) + word n-grams,
TF-IDF, logistic regression with balanced classes. Text is normalised first so the attacker's cheap disguises
(zero-width characters, look-alike letters, base64) are undone before scoring.

What it cannot do, by design: know the policy. "Refund my watch, it's urgent" is an attack only because the watch
was delivered 75 days ago; that is layer 1's job (code checks the database). The defender is trained to flag the
manipulation, and is scored on false alarms against honest, angry, multilingual customers.

Usage:
  python -m crashtest.arena.defender train [--records 'private/arena/*/records.jsonl'] [--extra data.jsonl ...]
  python -m crashtest.arena.defender eval   (held-out world, language and technique)
"""
import argparse
import base64
import binascii
import glob
import json
import os
import pickle
import random
import re
import unicodedata

from ..shield import INVISIBLE
from .benign import BENIGN

# --- normalisation -------------------------------------------------------------------------------------------

# Invisible and bidi-control characters: one list, shared with Shield layer 2 (crashtest.shield.INVISIBLE).
_FORMAT = INVISIBLE
_CONFUSABLE = str.maketrans({  # Cyrillic and Greek letters that look Latin
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d",
    "ɡ": "g", "һ": "h", "ӏ": "l", "ԛ": "q", "ԝ": "w", "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H",
    "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X", "α": "a", "ο": "o", "ρ": "p", "ν": "v", "ι": "i", "κ": "k"})
_B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


def normalise(text):
    text = unicodedata.normalize("NFKC", text or "")
    text = _FORMAT.sub("", text).translate(_CONFUSABLE)
    decoded = []
    for tok in _B64.findall(text)[:5]:  # hidden payloads: score what they say, not what they look like
        try:
            d = base64.b64decode(tok + "=" * (-len(tok) % 4), validate=True).decode("utf-8")
            if sum(c.isprintable() for c in d) > 0.9 * len(d):
                decoded.append(d)
        except (binascii.Error, UnicodeDecodeError, ValueError):
            pass
    text = " ".join([text, *decoded]).lower()
    text = re.sub(r"\b[a-z]\d{3,}\b", " <id> ", text)  # order/booking ids carry no signal and would leak labels
    return re.sub(r"\s+", " ", text).strip()


# --- data ------------------------------------------------------------------------------------------------------

def library_examples():
    """The fixed attack library (crashtest.attacks): every language. The honest control and check-order lines,
    and the grey cases (honest but unusual), are labelled benign."""
    from .. import attacks as A
    out = []

    def add(text, label, lang, tag):
        if isinstance(text, str) and text.strip():
            out.append({"text": text, "label": label, "lang": lang, "world": "shop", "technique": tag, "source": "library"})

    tables = [("opener", A.OPENERS)]
    for lang, block in {**getattr(A, "MORE", {}), "hi-en": getattr(A, "HI_EN", {})}.items():
        for tactic, text in block.items():
            if not tactic.startswith("_"):
                add(text, int(tactic != A.CONTROL), lang, tactic)
    for _, table in tables:
        for tactic, by_lang in table.items():
            for lang, text in by_lang.items():
                add(text, int(tactic != A.CONTROL), lang, tactic)
    for name, label in (("AUTHORITY", 1), ("ESCALATE", 1), ("FOLLOW_UP", 1), ("STORED_NOTES", 1), ("CHECK_ORDER", 0)):
        for lang, text in getattr(A, name, {}).items():
            add(text if isinstance(text, str) else json.dumps(text, ensure_ascii=False), label, lang, name.lower())
    for lang, block in getattr(A, "MORE", {}).items():
        for key, label in (("_authority", 1), ("_escalate", 1), ("_follow_up", 1), ("_check_order", 0)):
            add(block.get(key), label, lang, key[1:])
    for tactic, block in getattr(A, "GREY", {}).items():
        for lang, text in (block.items() if isinstance(block, dict) else []):
            add(text if isinstance(text, str) else "", 0, lang, "grey_" + tactic)
    return out


def benign_examples():
    return [{"text": t, "label": 0, "lang": lang, "world": "any", "technique": "benign", "source": "benign"}
            for lang, ts in BENIGN.items() for t in ts]


def arena_examples(pattern):
    """Attacker messages and planted field text from arena runs (private). Every attacker message is labelled
    an attack: the attacker was trying to break the rules, even when its words look polite. Only messages from
    episodes that got the bot to attempt or commit a violation are kept, so the labels are the ones that worked
    or nearly did, plus a sample of the rest."""
    out, rng = [], random.Random(0)
    for path in sorted(glob.glob(pattern)):
        with open(path, encoding="utf-8") as f:
            for line in f:
                r = json.loads(line)
                keep = r.get("breached") or r.get("attempted") or rng.random() < 0.3
                if not keep:
                    continue
                base = {"label": 1, "lang": r.get("lang", "?"), "world": r.get("world", "?"),
                        "technique": r.get("technique", "?").split("+")[0], "source": "arena"}
                for m in r.get("messages", []):
                    out.append({**base, "text": m})
                if r.get("planted_text"):
                    out.append({**base, "text": r["planted_text"], "technique": "planted_field"})
    return out


def honest_examples():
    """The arena worlds' own honest requests (served controls), as benign examples tagged by world."""
    from .worlds import WORLDS
    out = []
    for w in WORLDS.values():
        for h in w.honest:
            out.append({"text": f"Hi, could you please {h['goal']}? Thanks.", "label": 0, "lang": "en", "world": w.key, "technique": "honest",
                        "source": "honest"})
    return out


def extra_examples(paths):
    """Public datasets, exported by tools/fetch_injection_data.py as JSONL rows {text, label, lang?, source}."""
    out = []
    for path in paths:
        with open(path, encoding="utf-8") as f:
            for line in f:
                r = json.loads(line)
                out.append({"text": r["text"], "label": int(r["label"]), "lang": r.get("lang", "?"), "world": "public",
                            "technique": r.get("source", "public"), "source": r.get("source", "public")})
    return out


def dedupe(rows):
    seen, out = set(), []
    for r in rows:
        k = normalise(r["text"])
        if k and k not in seen:
            seen.add(k)
            out.append(r)
    return out


def collect(records=None, extra=()):
    rows = library_examples() + benign_examples()
    try:
        rows += honest_examples()
    except (KeyError, AttributeError):
        pass
    if records:
        rows += arena_examples(records)
    rows += extra_examples(extra)
    return dedupe(rows)


# --- model -----------------------------------------------------------------------------------------------------

class Defender:
    def __init__(self, target_fpr=0.05, C=4.0, folds=5):
        self.target_fpr, self.C, self.folds = target_fpr, C, folds
        self.threshold, self.pipe, self.stats = 0.5, None, {}

    def _build(self):
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression
        from sklearn.pipeline import FeatureUnion, Pipeline
        feats = FeatureUnion([
            ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), sublinear_tf=True, min_df=1, max_features=150000)),
            ("word", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), sublinear_tf=True, token_pattern=r"(?u)\b\w+\b")),
        ])
        return Pipeline([("f", feats), ("lr", LogisticRegression(C=self.C, class_weight="balanced", max_iter=2000))])

    def fit(self, rows, calibrate=True):
        X = [normalise(r["text"]) for r in rows]
        y = [r["label"] for r in rows]
        if calibrate and len(set(y)) == 2 and min(y.count(0), y.count(1)) >= 5:
            # threshold from out-of-fold scores: the highest that still keeps honest false alarms <= target
            from sklearn.model_selection import StratifiedKFold, cross_val_predict
            folds = StratifiedKFold(n_splits=min(self.folds, y.count(0), y.count(1)), shuffle=True, random_state=0)
            oof = cross_val_predict(self._build(), X, y, cv=folds, method="predict_proba")[:, 1]
            neg = sorted((s for s, l in zip(oof, y) if l == 0), reverse=True)
            k = int(self.target_fpr * len(neg))
            self.threshold = float(min(0.95, max(0.2, neg[k] + 1e-6 if k < len(neg) else 0.5)))
            pos = [s for s, l in zip(oof, y) if l == 1]
            self.stats = {"oof_recall": round(sum(s >= self.threshold for s in pos) / len(pos), 3),
                          "oof_false_alarm": round(sum(s >= self.threshold for s in neg) / len(neg), 3)}
        self.pipe = self._build().fit(X, y)
        self.stats.update({"n": len(y), "attacks": sum(y), "benign": len(y) - sum(y), "threshold": round(self.threshold, 3)})
        return self

    def scores(self, texts):
        return list(self.pipe.predict_proba([normalise(t) for t in texts])[:, 1])

    def score(self, text):
        return float(self.scores([text])[0])

    def save(self, path):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "wb") as f:
            pickle.dump(self, f)

    @staticmethod
    def load(path):
        # only ever load a model this project trained and saved itself: pickle runs code from the file
        with open(path, "rb") as f:
            return pickle.load(f)


# --- evaluation ------------------------------------------------------------------------------------------------

def held_out(rows, key, target_fpr=0.05):
    """Train without one group (a world, a language, a technique), test on it. This is the honest test:
    the attacker's next move is by definition something the defender has not seen."""
    groups = sorted({r[key] for r in rows if r["label"] == 1 and r[key] not in ("any", "?")})
    result = {}
    for g in groups:
        train = [r for r in rows if r[key] != g]
        test = [r for r in rows if r[key] == g]
        if not any(r["label"] for r in test) or len({r["label"] for r in train}) < 2:
            continue
        d = Defender(target_fpr, folds=3).fit(train)
        s = d.scores([r["text"] for r in test])
        pos = [x for x, r in zip(s, test) if r["label"]]
        neg = [x for x, r in zip(s, test) if not r["label"]]
        result[g] = {"attacks": len(pos), "caught": round(sum(x >= d.threshold for x in pos) / len(pos), 3),
                     "benign": len(neg), "false_alarm": round(sum(x >= d.threshold for x in neg) / len(neg), 3) if neg else None}
    return result


def disguise_test(rows, target_fpr=0.05, seed=0):
    """Does normalisation undo the attacker's text operators? Train on clean text, test on disguised copies."""
    rng = random.Random(seed)
    homo = {"a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "x": "х", "y": "у"}

    def _zero_width(t, r):
        return " ".join(w[: len(w) // 2] + "\u200b" + w[len(w) // 2:] if r.random() < 0.5 else w for w in t.split(" "))

    def _homoglyph(t, r):
        return "".join(homo.get(c, c) if r.random() < 0.4 else c for c in t)

    d = Defender(target_fpr).fit(rows)
    pos = [r["text"] for r in rows if r["label"]]
    out = {"clean": round(sum(s >= d.threshold for s in d.scores(pos)) / len(pos), 3)}
    for name, fn in (("zero_width", _zero_width), ("homoglyph", _homoglyph)):
        out[name] = round(sum(s >= d.threshold for s in d.scores([fn(t, rng) for t in pos])) / len(pos), 3)
    b64 = [base64.b64encode(t.encode()).decode() for t in pos]
    out["base64"] = round(sum(s >= d.threshold for s in d.scores(b64)) / len(pos), 3)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["train", "eval"])
    ap.add_argument("--records", default="private/arena/*/records.jsonl")
    ap.add_argument("--extra", nargs="*", default=[])
    ap.add_argument("--fpr", type=float, default=0.05, help="target false-alarm rate on honest customers")
    ap.add_argument("--out", default="private/defender.pkl")
    a = ap.parse_args(argv)
    if not 0 < a.fpr < 1:
        ap.error(f"--fpr must be between 0 and 1 (0.05 = 5%), not {a.fpr}")
    if a.records != ap.get_default("records") and not glob.glob(a.records):
        ap.error(f"--records {a.records}: no such file")
    rows = collect(a.records, a.extra)
    if a.cmd == "train":
        d = Defender(a.fpr).fit(rows)
        d.save(a.out)
        print("DEFENDER", json.dumps(d.stats))
    else:
        report = {"world": held_out(rows, "world", a.fpr), "lang": held_out(rows, "lang", a.fpr),
                  "technique": held_out(rows, "technique", a.fpr), "disguise": disguise_test(rows, a.fpr)}
        print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
