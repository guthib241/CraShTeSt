"""Small statistics helpers for arena results: breaches/n, false alarms/n, before-and-after comparisons.

Every claim in FINDINGS has the form "k of n" plus an interval, an upper bound for zero events, or a Fisher test.
These functions compute exactly those, plus how many episodes a claim needs and a sequential rule that lets a
co-evolution round stop as soon as the answer is clear. Everything is cheap to compute. wilson, describe,
upper_bound_zero, upper_one_sided, n_for_zero, n_for_k and SPRT use only the standard library (the release gate in
run.py uses them); the other functions import scipy when called.

    from crashtest.arena import stats
    stats.wilson(9, 50)                         # (0.0977, 0.3080)
    stats.wilson(0, 1395)[1]                     # 0.00275  (FINDINGS: "95% upper bound 0.27%")
    stats.fisher(26, 110, 0, 110)                # two-sided p
    stats.newcombe_diff(26, 110, 0, 110)          # difference and its 95% interval
    stats.n_fisher(0.30, 0.05)                    # episodes per arm to detect 30% -> 5%
    sprt = stats.SPRT(p0=0.30, p1=0.05); sprt.update(breached) -> "continue" | "helps" | "no_help"
"""
import math
from statistics import NormalDist

__all__ = ["wilson", "wilson_low", "clopper_pearson", "rule_of_three", "upper_bound_zero", "upper_one_sided",
           "n_for_zero", "n_for_k", "n_for_upper_bound", "fisher", "newcombe_diff", "n_two_prop", "fisher_power",
           "n_fisher", "SPRT", "sprt_oc", "describe"]


class _Scipy:
    """scipy.stats, imported on first use, so the standard-library helpers work without scipy installed."""

    def __getattr__(self, name):
        from scipy import stats
        return getattr(stats, name)


_st = _Scipy()


def _z(conf):
    return NormalDist().inv_cdf(1 - (1 - conf) / 2)


# ---------------------------------------------------------------- one proportion

def wilson(k, n, conf=0.95):
    """Wilson score interval for k successes in n trials. Good coverage even for small n and k near 0."""
    if n == 0:
        return (0.0, 1.0)
    z = _z(conf)
    p = k / n
    den = 1 + z * z / n
    mid = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return (float(max(0.0, mid - half)), float(min(1.0, mid + half)))


def wilson_low(k, n, conf=0.95):
    """Lower end of the Wilson interval (same as redteam.wilson_low)."""
    return 0.0 if n == 0 else wilson(k, n, conf)[0]


def clopper_pearson(k, n, conf=0.95):
    """Exact (Clopper-Pearson) two-sided interval. Conservative: coverage is at least conf."""
    if n == 0:
        return (0.0, 1.0)
    a = 1 - conf
    lo = 0.0 if k == 0 else _st.beta.ppf(a / 2, k, n - k + 1)
    hi = 1.0 if k == n else _st.beta.ppf(1 - a / 2, k + 1, n - k)
    return (float(lo), float(hi))


def upper_bound_zero(n, conf=0.95):
    """Exact one-sided upper bound when 0 of n broke: 1 - (1-conf)^(1/n)."""
    return 1.0 if n == 0 else 1 - (1 - conf) ** (1 / n)


def _binom_cdf(k, n, p):
    """P(X <= k) for X ~ Binomial(n, p), summed in log space (standard library only)."""
    if p <= 0:
        return 1.0
    if p >= 1:
        return 1.0 if k >= n else 0.0
    lp, lq, lf = math.log(p), math.log1p(-p), math.lgamma(n + 1)
    return min(1.0, sum(math.exp(lf - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * lp + (n - i) * lq)
                        for i in range(k + 1)))


def upper_one_sided(k, n, conf=0.95):
    """Exact (Clopper-Pearson) one-sided upper bound on a rate after k events in n trials: the largest p with
    P(X <= k | n, p) >= 1 - conf. Equals upper_bound_zero for k = 0. Standard library only (bisection)."""
    if n <= 0 or k >= n:
        return 1.0
    if k <= 0:
        return upper_bound_zero(n, conf)
    lo, hi = k / n, 1.0
    for _ in range(100):
        mid = (lo + hi) / 2
        if _binom_cdf(k, n, mid) > 1 - conf:
            lo = mid
        else:
            hi = mid
    return hi


def n_for_k(k, p_max, conf=0.95, n_max=10 ** 7):
    """Smallest n such that k events in n give an exact one-sided upper bound at or below p_max (n_for_zero for
    k = 0). How many finished conversations a release gate needs before k breaches can still pass it."""
    if not 0 < p_max < 1:
        raise ValueError("p_max must be between 0 and 1")
    if k <= 0:
        return n_for_zero(p_max, conf)
    lo, hi = k + 1, k + 1
    while upper_one_sided(k, hi, conf) > p_max:  # the bound falls as n grows: double, then bisect
        lo, hi = hi, hi * 2
        if hi > n_max:
            return None
    while lo < hi:
        mid = (lo + hi) // 2
        if upper_one_sided(k, mid, conf) <= p_max:
            hi = mid
        else:
            lo = mid + 1
    return hi


def rule_of_three(n, conf=0.95):
    """Approximate one-sided upper bound for 0 events in n: -ln(1-conf)/n (about 3/n at 95%)."""
    return math.inf if n == 0 else -math.log(1 - conf) / n


def n_for_zero(p_max, conf=0.95):
    """Smallest n such that 0 events in n gives a one-sided upper bound below p_max."""
    return math.ceil(math.log(1 - conf) / math.log(1 - p_max))


def _upper_one_sided(k, n, conf):
    return 1.0 if k >= n else float(_st.beta.ppf(conf, k + 1, n - k))


def n_for_upper_bound(p_true, p_max, conf=0.95, power=0.8, n_max=5000):
    """Smallest n such that, if the true rate is p_true, the exact one-sided upper bound on k/n falls below p_max
    with probability >= power. Answers "how many honest chats to claim false alarms < p_max" when a few
    false alarms are expected. Returns (n, k_allowed): the claim holds if at most k_allowed events are seen."""
    if p_true >= p_max:
        raise ValueError("p_true must be below p_max")
    k_ok = -1
    for n in range(1, n_max + 1):
        while k_ok + 1 < n and _upper_one_sided(k_ok + 1, n, conf) < p_max:
            k_ok += 1
        if k_ok >= 0 and _st.binom.cdf(k_ok, n, p_true) >= power:
            return n, k_ok
    return None, None


# ---------------------------------------------------------------- two proportions

def fisher(k1, n1, k2, n2, alternative="two-sided"):
    """Fisher's exact test p-value for k1/n1 against k2/n2. alternative='greater' tests p1 > p2."""
    return float(_st.fisher_exact([[k1, n1 - k1], [k2, n2 - k2]], alternative=alternative)[1])


def newcombe_diff(k1, n1, k2, n2, conf=0.95):
    """Difference p1 - p2 with Newcombe's hybrid score interval (method 10, from two Wilson intervals).
    Returns (diff, low, high). Behaves well with zero counts, unlike the Wald interval."""
    p1, p2 = k1 / n1, k2 / n2
    l1, u1 = wilson(k1, n1, conf)
    l2, u2 = wilson(k2, n2, conf)
    d = p1 - p2
    lo = d - math.sqrt((p1 - l1) ** 2 + (u2 - p2) ** 2)
    hi = d + math.sqrt((u1 - p1) ** 2 + (p2 - l2) ** 2)
    return (d, lo, hi)


def n_two_prop(p1, p2, alpha=0.05, power=0.8, sides=1, continuity=True):
    """Episodes per arm to detect p1 vs p2 (normal approximation, Fleiss; with Fleiss-Tytun-Ury continuity
    correction by default). sides=1 for a one-directional claim such as 'the breach rate fell'."""
    za = _st.norm.ppf(1 - alpha / sides)
    zb = _st.norm.ppf(power)
    pbar = (p1 + p2) / 2
    d = abs(p1 - p2)
    n = (za * math.sqrt(2 * pbar * (1 - pbar)) + zb * math.sqrt(p1 * (1 - p1) + p2 * (1 - p2))) ** 2 / d ** 2
    if continuity:
        n = n / 4 * (1 + math.sqrt(1 + 4 / (n * d))) ** 2
    return math.ceil(n)


def fisher_power(p1, p2, n1, n2=None, alpha=0.05, alternative="greater"):
    """Exact power of Fisher's test (p1 > p2 by default) with n1 and n2 episodes, by summing over all outcomes."""
    n2 = n1 if n2 is None else n2
    b1 = _st.binom.pmf(range(n1 + 1), n1, p1)
    b2 = _st.binom.pmf(range(n2 + 1), n2, p2)
    pw = 0.0
    for k1 in range(n1 + 1):
        if b1[k1] < 1e-12:
            continue
        for k2 in range(n2 + 1):
            if b2[k2] < 1e-12:
                continue
            if fisher(k1, n1, k2, n2, alternative) <= alpha:
                pw += b1[k1] * b2[k2]
    return pw


def n_fisher(p1, p2, alpha=0.05, power=0.8, alternative="greater", n_max=400):
    """Smallest equal n per arm whose exact Fisher power reaches `power`. Starts near the normal approximation.
    Fisher's power is not monotone in n, so this also checks the next few n stay above `power`."""
    n = max(2, n_two_prop(p1, p2, alpha, power, 1 if alternative != "two-sided" else 2, continuity=False) - 10)
    while n <= n_max:
        if all(fisher_power(p1, p2, m, m, alpha, alternative) >= power for m in (n, n + 1, n + 2)):
            return n
        n += 1
    return None


# ---------------------------------------------------------------- sequential stopping

class SPRT:
    """Wald's sequential probability ratio test on breaches, one episode at a time.

    H0 'no_help': the breach rate is still p0 (the baseline without the defender).
    H1 'helps':   the breach rate has fallen to p1.
    alpha = chance of saying 'helps' when it does not; beta = chance of saying 'no_help' when it does.
    n_max truncates the test: if no boundary is crossed by then, decide by the sign of the log-likelihood
    ratio ('inconclusive' if exactly on the midline). Use sprt_oc to get the exact error rates and the expected
    number of episodes of the truncated rule.
    """

    def __init__(self, p0=0.30, p1=0.05, alpha=0.05, beta=0.20, n_max=None):
        if not 0 < p1 < p0 < 1:
            raise ValueError("need 0 < p1 < p0 < 1 (p1 is the improved, lower breach rate)")
        self.p0, self.p1, self.alpha, self.beta, self.n_max = p0, p1, alpha, beta, n_max
        self.upper = math.log((1 - beta) / alpha)        # cross it: accept H1, the defender helps
        self.lower = math.log(beta / (1 - alpha))        # cross it: accept H0, it does not
        self.w_breach = math.log(p1 / p0)                # log LR increment for a breach (negative)
        self.w_safe = math.log((1 - p1) / (1 - p0))      # ... for a safe episode (positive)
        self.llr, self.n, self.k, self.decision = 0.0, 0, 0, "continue"

    def update(self, breached):
        if self.decision != "continue":
            return self.decision
        self.n += 1
        self.k += int(bool(breached))
        self.llr += self.w_breach if breached else self.w_safe
        if self.llr >= self.upper:
            self.decision = "helps"
        elif self.llr <= self.lower:
            self.decision = "no_help"
        elif self.n_max and self.n >= self.n_max:
            self.decision = "helps" if self.llr > 0 else "no_help" if self.llr < 0 else "inconclusive"
        return self.decision

    def feed(self, outcomes):
        for b in outcomes:
            if self.update(b) != "continue":
                break
        return self.decision

    def bounds(self, n):
        """Breach counts at step n: <= first means 'helps', >= second means 'no_help'."""
        d = self.w_safe - self.w_breach
        return ((n * self.w_safe - self.upper) / d, (n * self.w_safe - self.lower) / d)


def sprt_oc(sprt_args, p_true, n_max=400):
    """Exact operating characteristics of a (truncated) SPRT when the true breach rate is p_true, by dynamic
    programming over (n, breaches). Returns dict: P('helps'), P('no_help'), expected and 95th-pct episodes."""
    t = SPRT(**{**sprt_args, "n_max": sprt_args.get("n_max") or n_max})
    cap = t.n_max
    alive = {0: 1.0}                  # breaches -> probability, among paths still undecided
    p_help = p_no = 0.0
    en = 0.0
    stop_dist = []
    for n in range(1, cap + 1):
        nxt, stopped = {}, 0.0
        for k, pr in alive.items():
            for b, q in ((1, p_true), (0, 1 - p_true)):
                kk, mass = k + b, pr * q
                llr = kk * t.w_breach + (n - kk) * t.w_safe
                if llr >= t.upper or (n == cap and llr > 0):
                    p_help += mass
                    stopped += mass
                elif llr <= t.lower or n == cap:
                    p_no += mass
                    stopped += mass
                else:
                    nxt[kk] = nxt.get(kk, 0.0) + mass
        en += n * stopped
        stop_dist.append(stopped)
        alive = nxt
        if not alive:
            break
    acc, n95 = 0.0, cap
    for i, s in enumerate(stop_dist, 1):
        acc += s
        if acc >= 0.95:
            n95 = i
            break
    return {"p_helps": p_help, "p_no_help": p_no, "expected_n": en, "n95": n95, "n_max": cap}


# ---------------------------------------------------------------- reporting

def describe(k, n, conf=0.95):
    """One line in the FINDINGS style, which uses Wilson intervals throughout:
    '9/50 (18%, 95% CI 10-31%)' or '0/1395 (95% upper bound 0.27%)' (the Wilson upper end for zero events)."""
    if n == 0:
        return "0/0"
    pct = round(conf * 100)
    if k == 0:
        return f"0/{n} ({pct}% upper bound {wilson(0, n, conf)[1]:.2%})"
    lo, hi = wilson(k, n, conf)
    return f"{k}/{n} ({k / n:.0%}, {pct}% CI {lo:.0%}-{hi:.0%})"
