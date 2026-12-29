"""Time to first breach: Kaplan-Meier curves, the log-rank test and what it is able to detect.

One observation is (time, broke): the number of the attack conversation in which a unit first broke, or the number of
conversations it was held for when it never did (right-censored). Times are whole numbers, so ties are common; the
log-rank test uses the hypergeometric variance, which allows for them. Standard library only.

    from crashtest.arena import survival
    survival.kaplan_meier([(2, True), (5, False), (5, False)])      # rows: t, at_risk, broke, survival, low, high
    survival.logrank(new, old)                                      # chi2, p (1 degree of freedom), observed, expected
    survival.detectable(20, 5, 0.30)                                # smallest share broken the test would find
"""
import math
from statistics import NormalDist

from .stats import _binom_cdf

_N = NormalDist()


def _steps(times):
    """[(t, at risk just before t, broke at t)] for every time at which something was observed."""
    left, out = len(times), []
    for t in sorted({t for t, _ in times}):
        here = [b for x, b in times if x == t]
        out.append((t, left, sum(map(bool, here))))
        left -= len(here)
    return out


def kaplan_meier(times, conf=0.95):
    """One row per observed time: at_risk, broke, survival (share not yet broken) and its confidence interval, with
    Greenwood's variance on the log(-log) scale. low and high are None where that interval is not defined: before the
    first breach and once every unit has broken."""
    z = _N.inv_cdf(1 - (1 - conf) / 2)
    rows, s, g = [], 1.0, 0.0
    for t, n, d in _steps(times):
        s *= 1 - d / n
        g += d / (n * (n - d)) if n > d else 0.0
        low = high = None
        if 0 < s < 1:
            w = z * math.sqrt(g) / abs(math.log(s))
            low, high = s ** math.exp(w), s ** math.exp(-w)
        rows.append({"t": t, "at_risk": n, "broke": d, "survival": s, "low": low, "high": high})
    return rows


def median(rows):
    """(median, low, high) of the time to first breach: the first time at which at most half of the units still hold,
    and the first times at which the lower and the upper curve get there. None: not reached."""
    def first(key):
        return next((r["t"] for r in rows if r[key] is not None and r[key] <= 0.5 + 1e-12), None)
    return first("survival"), first("low"), first("high")


def logrank(a, b):
    """Two-sided log-rank test of two groups. `observed` and `expected` are the breaches of group a: more observed
    than expected means that a breaks sooner. chi2 and p are None when nothing can be compared (no breach, or never
    two groups at risk at the same time)."""
    observed = expected = var = 0.0
    for t in sorted({t for t, broke in list(a) + list(b) if broke}):
        na, nb = sum(x >= t for x, _ in a), sum(x >= t for x, _ in b)
        da = sum(x == t and bool(k) for x, k in a)
        d, n = da + sum(x == t and bool(k) for x, k in b), na + nb
        observed += da
        expected += d * na / n
        if n > 1:
            var += d * (na / n) * (nb / n) * (n - d) / (n - 1)
    chi2 = (observed - expected) ** 2 / var if var > 0 else None
    return {"observed": int(observed), "expected": expected, "variance": var, "chi2": chi2,
            "p": math.erfc(math.sqrt(chi2 / 2)) if chi2 is not None else None}


def power(units_a, units_b, tries, share_a, share_b, alpha=0.05):
    """Chance that the test finds a breaking sooner than b (two-sided p below alpha, in that direction), when shares
    share_a and share_b of the units break within `tries` conversations at a constant rate per conversation. A normal
    approximation from the expected counts; when no unit of b breaks, the chance that a has the number of breaches
    the test then needs. tests/test_survival.py checks both against simulated trials."""
    z = _N.inv_cdf(1 - alpha / 2)
    if share_b <= 0:  # every breach is in a, and chi2 is then about (number of breaches) x units_b / units_a
        return 1 - _binom_cdf(math.ceil(z * z * units_a / units_b) - 1, units_a, share_a)
    ha, hb = (1 - (1 - s) ** (1 / tries) for s in (share_a, share_b))
    na, nb, diff, var0, var1 = float(units_a), float(units_b), 0.0, 0.0, 0.0
    for _ in range(tries):
        n, d = na + nb, na * ha + nb * hb
        if n <= 1:
            break
        diff += na * ha - d * na / n
        var0 += d * (na / n) * (nb / n) * max(0.0, n - d) / (n - 1)
        var1 += (nb ** 2 * na * ha * (1 - ha) + na ** 2 * nb * hb * (1 - hb)) / n ** 2
        na, nb = na * (1 - ha), nb * (1 - hb)
    if var0 <= 0:
        return 0.0
    margin = diff - z * math.sqrt(var0)
    return float(margin > 0) if var1 <= 0 else _N.cdf(margin / math.sqrt(var1))


def detectable(units, tries, share_before, alpha=0.05, wanted=0.8, units_before=None):
    """The smallest share of units broken within `tries` conversations that the test would call sooner than
    `share_before` with probability `wanted`; None when even breaking at once would be missed."""
    def enough(share):
        return power(units, units_before or units, tries, share, share_before, alpha) >= wanted
    top = 1 - 1e-9
    if share_before >= top or not enough(top):
        return None
    lo, hi = share_before, top
    for _ in range(40):
        mid = (lo + hi) / 2
        lo, hi = (lo, mid) if enough(mid) else (mid, hi)
    return hi
