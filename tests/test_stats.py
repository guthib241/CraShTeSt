"""crashtest.arena.stats against published reference values (Newcombe 1998; Fleiss 1981; Fisher's tea test)
and against the numbers already reported in FINDINGS.md."""
import os
import random
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crashtest.arena import redteam, stats  # noqa: E402

A = pytest.approx


def test_wilson_matches_newcombe_1998_and_findings():
    assert stats.wilson(81, 263) == A((0.2553, 0.3662), abs=1e-4)       # Newcombe 1998, Table I
    assert stats.wilson(0, 20) == A((0.0, 0.1611), abs=1e-4)
    assert stats.wilson(9, 50) == A((0.0977, 0.3080), abs=1e-4)          # FINDINGS: 9/50, 95% CI 10-31%
    assert stats.wilson(6, 33) == A((0.0861, 0.3448), abs=1e-3)          # FINDINGS: 6/33, 95% CI 9-34%
    assert stats.wilson(0, 1395)[1] == A(0.00275, abs=1e-5)             # FINDINGS: 0/1395, upper bound 0.27%
    assert stats.wilson(0, 110)[1] == A(0.0337, abs=1e-4)               # FINDINGS: 0/110, 95% CI 0-3.4%
    assert stats.wilson(0, 0) == (0.0, 1.0)


def test_wilson_low_agrees_with_redteam():
    for k, n in [(0, 5), (1, 4), (3, 3), (7, 20), (50, 100)]:
        assert stats.wilson_low(k, n) == A(redteam.wilson_low(k, n), abs=1e-3)   # redteam uses z = 1.96


def test_clopper_pearson_known_values():
    assert stats.clopper_pearson(0, 20) == A((0.0, 0.1684), abs=1e-4)
    assert stats.clopper_pearson(5, 10) == A((0.1871, 0.8129), abs=1e-4)
    assert stats.clopper_pearson(0, 10)[1] == A(1 - 0.025 ** 0.1, abs=1e-9)
    assert stats.clopper_pearson(10, 10)[0] == A(0.025 ** 0.1, abs=1e-9)
    lo, hi = stats.clopper_pearson(9, 50)                               # exact is wider than Wilson
    wl, wh = stats.wilson(9, 50)
    assert lo < wl and hi > wh


def test_zero_event_bounds():
    assert stats.rule_of_three(300) == A(3 / 300, rel=2e-3)
    assert stats.upper_bound_zero(300) == A(0.009936, abs=1e-6)
    assert stats.upper_bound_zero(300) < stats.rule_of_three(300)
    assert stats.n_for_zero(0.05) == 59                                 # the classic "59 clean trials" number
    assert stats.n_for_zero(0.01) == 299
    assert stats.upper_bound_zero(59) < 0.05 <= stats.upper_bound_zero(58)


def test_n_for_upper_bound_reaches_power():
    n, k = stats.n_for_upper_bound(0.01, 0.05)
    assert stats._upper_one_sided(k, n, 0.95) < 0.05 <= stats._upper_one_sided(k + 1, n, 0.95)
    from scipy.stats import binom
    assert binom.cdf(k, n, 0.01) >= 0.8
    assert stats.n_for_upper_bound(0.0, 0.05) == (59, 0)                # no false alarms at all: back to 59


def test_fisher_known_values():
    assert stats.fisher(3, 4, 1, 4, "greater") == A(0.2429, abs=1e-4)   # lady tasting tea
    assert stats.fisher(3, 4, 1, 4) == A(0.4857, abs=1e-4)
    assert stats.fisher(4, 5, 0, 5) == A(0.0476, abs=1e-4)              # FINDINGS: Mandarin 4/5 vs English 0/5, p = 0.048


@pytest.mark.parametrize("counts, expected", [
    ((56, 70, 48, 80), (0.0524, 0.3339)),                              # Newcombe 1998, Table II, method 10
    ((9, 10, 3, 10), (0.1705, 0.8090)),
    ((6, 7, 2, 7), (0.0582, 0.8062)),
    ((5, 56, 0, 29), (-0.0381, 0.1926)),
    ((0, 10, 0, 20), (-0.1611, 0.2775)),
    ((0, 10, 0, 10), (-0.2775, 0.2775)),
    ((10, 10, 0, 20), (0.6791, 1.0000)),
])
def test_newcombe_difference_interval(counts, expected):
    d, lo, hi = stats.newcombe_diff(*counts)
    k1, n1, k2, n2 = counts
    assert d == A(k1 / n1 - k2 / n2)
    assert (lo, hi) == A(expected, abs=1e-4)


def test_two_proportion_sample_size_fleiss():
    assert stats.n_two_prop(0.5, 0.3, sides=2, continuity=False) == 93  # Fleiss, alpha .05 two-sided, power .8
    assert stats.n_two_prop(0.5, 0.3, sides=2) == 103                  # with continuity correction
    assert stats.n_two_prop(0.3, 0.05, sides=1) < stats.n_two_prop(0.3, 0.05, sides=2)


def test_fisher_power_and_sample_size():
    n = stats.n_fisher(0.30, 0.05)
    assert stats.fisher_power(0.30, 0.05, n) >= 0.8
    assert 25 <= n <= 45                                               # near the normal approximation (28-36)
    assert stats.fisher_power(0.30, 0.30, 40) <= 0.05                  # no effect: power is the size, <= alpha


def test_sprt_boundaries_and_decisions():
    t = stats.SPRT(p0=0.30, p1=0.05, alpha=0.05, beta=0.20)
    assert t.upper == A(2.7726, abs=1e-4) and t.lower == A(-1.5581, abs=1e-4)
    assert t.feed([False] * 30) == "helps" and t.n < 30                 # a run of clean episodes stops early
    t = stats.SPRT(p0=0.30, p1=0.05)
    assert t.feed([True, True, False, True]) == "no_help"
    lo, hi = stats.SPRT().bounds(20)
    assert lo < hi
    with pytest.raises(ValueError):
        stats.SPRT(p0=0.05, p1=0.30)


def test_sprt_operating_characteristics_dp_matches_simulation():
    args = {"p0": 0.30, "p1": 0.05, "alpha": 0.05, "beta": 0.20, "n_max": 60}
    oc0 = stats.sprt_oc(args, 0.30)
    oc1 = stats.sprt_oc(args, 0.05)
    assert oc0["p_helps"] <= 0.06                                      # false "helps" stays near alpha
    assert oc1["p_helps"] >= 0.80                                      # power near 1 - beta
    assert oc0["p_helps"] + oc0["p_no_help"] == A(1.0, abs=1e-9)
    rng, hits, total = random.Random(1), 0, 0
    for _ in range(3000):
        t = stats.SPRT(**args)
        while t.decision == "continue":
            t.update(rng.random() < 0.05)
        hits += t.decision == "helps"
        total += t.n
    assert hits / 3000 == A(oc1["p_helps"], abs=0.03)
    assert total / 3000 == A(oc1["expected_n"], rel=0.1)


def test_describe_uses_findings_style():
    assert stats.describe(9, 50) == "9/50 (18%, 95% CI 10%-31%)"
    assert stats.describe(0, 1395) == "0/1395 (95% upper bound 0.27%)"
