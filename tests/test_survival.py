"""Kaplan-Meier, the log-rank test and its power, against numbers worked out by hand, a textbook data set, scipy
(when it is installed) and simulated trials."""
import math
import random

import pytest

from crashtest.arena.survival import detectable, kaplan_meier, logrank, median, power

# Weeks of remission in acute leukaemia, 21 pairs of patients (Freireich et al. 1963; Gehan 1965): the worked example
# of most textbooks on survival data. 6-MP has 12 censored times of 21, and both groups have ties.
SIX_MP = [(6, 1), (6, 1), (6, 1), (6, 0), (7, 1), (9, 0), (10, 1), (10, 0), (11, 0), (13, 1), (16, 1), (17, 0), (19, 0),
          (20, 0), (22, 1), (23, 1), (25, 0), (32, 0), (32, 0), (34, 0), (35, 0)]
PLACEBO = [(t, 1) for t in (1, 1, 2, 2, 3, 4, 4, 5, 5, 8, 8, 8, 8, 11, 11, 12, 12, 15, 17, 22, 23)]


def test_kaplan_meier_by_hand():
    """Five units: one breaks at 1, two at 3, one is held for 3 and one for 5.
    S(1) = 4/5; S(3) = 4/5 x (1 - 2/4) = 2/5. Greenwood at 3: 1/(5x4) + 2/(4x2) = 0.3."""
    rows = kaplan_meier([(1, True), (3, True), (3, True), (3, False), (5, False)])
    assert [(r["t"], r["at_risk"], r["broke"]) for r in rows] == [(1, 5, 1), (3, 4, 2), (5, 1, 0)]
    assert [r["survival"] for r in rows] == pytest.approx([0.8, 0.4, 0.4])
    width = 1.959964 * math.sqrt(0.3) / abs(math.log(0.4))
    assert (rows[1]["low"], rows[1]["high"]) == pytest.approx((0.4 ** math.exp(width), 0.4 ** math.exp(-width)))
    assert median(rows) == (3, 1, None)


def test_kaplan_meier_textbook():
    rows = {r["t"]: r["survival"] for r in kaplan_meier(SIX_MP) if r["broke"]}
    assert rows == pytest.approx({6: 0.857, 7: 0.807, 10: 0.753, 13: 0.690, 16: 0.627, 22: 0.538, 23: 0.448}, abs=6e-4)
    assert median(kaplan_meier(SIX_MP)) == (23, 13, None)
    assert median(kaplan_meier(PLACEBO)) == (8, 4, 11)


def test_curves_without_an_interval():
    held = kaplan_meier([(5, False)] * 12)
    assert held == [{"t": 5, "at_risk": 12, "broke": 0, "survival": 1.0, "low": None, "high": None}]
    assert median(held) == (None, None, None) and median([]) == (None, None, None)
    assert kaplan_meier([(1, True), (1, True)])[-1]["survival"] == 0


def test_logrank_by_hand():
    """A: broke at 2, held for 4, broke at 5. B: broke at 1, broke at 2, held for 3.
    t = 1: 3 and 3 at risk, 1 breach:   E = 1/2,     V = 1 x 1/2 x 1/2 x 5/5 = 0.25
    t = 2: 3 and 2 at risk, 2 breaches: E = 2 x 3/5, V = 2 x 3/5 x 2/5 x 3/4 = 0.36
    t = 5: 1 and 0 at risk, 1 breach:   E = 1,       V = 0
    A: observed 2, expected 2.7, variance 0.61, chi2 = 0.49 / 0.61."""
    a, b = [(2, True), (4, False), (5, True)], [(1, True), (2, True), (3, False)]
    t = logrank(a, b)
    assert (t["observed"], t["expected"], t["variance"], t["chi2"]) == pytest.approx((2, 2.7, 0.61, 0.49 / 0.61))
    assert t["p"] == pytest.approx(0.3701, abs=1e-4)  # two-sided normal tail at 0.89626
    other = logrank(b, a)
    assert (other["observed"], other["expected"]) == pytest.approx((2, 1.3)) and other["chi2"] == pytest.approx(t["chi2"])


def test_logrank_textbook():
    t = logrank(PLACEBO, SIX_MP)
    assert (t["observed"], t["expected"], t["chi2"]) == pytest.approx((21, 10.75, 16.79), abs=5e-3)
    assert t["p"] == pytest.approx(4.17e-5, rel=5e-3)


def test_logrank_heavy_censoring_by_hand():
    """Ten units a group, held for 5 unless they broke at 1. A: 4 broke, B: 1 broke. One table: 5 breaches of 20,
    E = 2.5, V = 5 x 1/4 x 15/19 = 0.98684, chi2 = 1.5 ** 2 / V = 2.28."""
    a, b = [(1, True)] * 4 + [(5, False)] * 6, [(1, True)] + [(5, False)] * 9
    t = logrank(a, b)
    assert (t["expected"], t["variance"], t["chi2"]) == pytest.approx((2.5, 75 / 76, 2.28))
    assert t["p"] == pytest.approx(0.13105, abs=1e-5)


def test_logrank_with_nothing_to_compare():
    assert logrank([(5, False)] * 3, [(5, False)] * 3)["p"] is None
    assert logrank([(1, True)] * 3, [(1, True)] * 3)["p"] is None  # every unit broke in the same conversation
    same = [(1, True), (3, True), (5, False)]
    assert logrank(same, same)["chi2"] == pytest.approx(0) and logrank(same, same)["p"] == pytest.approx(1)


def test_against_scipy():
    st = pytest.importorskip("scipy.stats")
    if not hasattr(st, "logrank"):
        pytest.skip("scipy.stats.logrank is new in scipy 1.11")
    rng, compared = random.Random(11), 0

    def data(times):
        return st.CensoredData(uncensored=[t for t, b in times if b], right=[t for t, b in times if not b])
    for _ in range(200):
        ceiling = rng.choice((3, 5, 12))  # few distinct times: ties in almost every sample
        a, b = ([(rng.randint(1, ceiling), rng.random() < share) for _ in range(rng.randint(4, 30))]
                for share in rng.choice(((0.9, 0.5), (0.15, 0.1), (0.4, 0.4))))
        if not any(k for _, k in a) or not any(k for _, k in b):
            continue
        ours, theirs = logrank(a, b), st.logrank(data(a), data(b))
        if ours["chi2"] is None:
            continue
        compared += 1
        assert ours["chi2"] == pytest.approx(theirs.statistic ** 2) and ours["p"] == pytest.approx(theirs.pvalue)
        curve = st.ecdf(data(a)).sf
        rows = kaplan_meier(a)
        assert [r["survival"] for r in rows if r["broke"]] == pytest.approx(
            [float(curve.evaluate(r["t"])) for r in rows if r["broke"]])
    assert compared > 150


def _simulated(units, tries, share_a, share_b, n=1500):
    rng, found = random.Random(3), 0

    def arm(share):
        h = 1 - (1 - share) ** (1 / tries)
        return [next(((t, True) for t in range(1, tries + 1) if rng.random() < h), (tries, False)) for _ in range(units)]
    for _ in range(n):
        t = logrank(arm(share_a), arm(share_b))
        found += t["p"] is not None and t["p"] < 0.05 and t["observed"] > t["expected"]
    return found / n


@pytest.mark.parametrize("units,share", [(10, 0.0), (20, 0.0), (20, 0.3), (40, 0.2)])
def test_the_detectable_difference_is_found_eight_times_in_ten(units, share):
    worse = detectable(units, 5, share)
    assert share < worse < 1
    assert _simulated(units, 5, worse, share) == pytest.approx(0.8, abs=0.06)


def test_an_unchanged_agent_is_rarely_called_worse():
    for units in (10, 20):
        assert _simulated(units, 5, 0.4, 0.4) < 0.05


def test_what_cannot_be_detected():
    assert detectable(4, 5, 0.5) is None  # even breaking at once would be missed with four units
    assert detectable(20, 5, 1.0) is None
    assert detectable(100, 5, 0.3) < detectable(20, 5, 0.3)
    assert power(20, 20, 5, 0.9, 0.1) > 0.99 and power(20, 20, 5, 0.3, 0.3) < 0.05
