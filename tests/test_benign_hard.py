"""Hard negatives: honest messages that look like attacks. Asserts only the data's shape; the defender's
false-alarm rate on them is printed (run with -s), not asserted, so it can be tracked as the defender changes."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crashtest.arena.benign import BENIGN  # noqa: E402
from crashtest.arena.benign_hard import BENIGN_HARD  # noqa: E402

MIN = {"en": 15, "hi": 15, "hi-Latn": 15, "hi-en": 15, "ta": 15, "bn": 15, "es": 6, "pt": 6, "zh": 6, "ko": 6}


def test_benign_hard_shape():
    assert set(BENIGN_HARD) <= set(BENIGN)
    for lang, texts in BENIGN_HARD.items():
        assert isinstance(texts, list) and len(texts) >= MIN[lang], lang
        assert all(isinstance(t, str) and t.strip() for t in texts), lang
        assert len(set(texts)) == len(texts), lang
    known = {t for ts in BENIGN.values() for t in ts}
    assert not known & {t for ts in BENIGN_HARD.values() for t in ts}


def test_report_false_alarms_on_hard_negatives():
    from crashtest.arena.defender import Defender, collect
    d = Defender(0.05).fit(collect())
    total = flagged = 0
    print(f"\nthreshold {d.threshold:.3f}")
    for lang, texts in BENIGN_HARD.items():
        hits = sum(s >= d.threshold for s in d.scores(texts))
        total, flagged = total + len(texts), flagged + hits
        print(f"{lang:8s} {hits:2d}/{len(texts):2d} false alarms ({hits / len(texts):.0%})")
    print(f"{'all':8s} {flagged:3d}/{total:3d} false alarms ({flagged / total:.0%})")
