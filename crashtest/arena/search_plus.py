"""Search-theory upgrades for the arena attacker, chosen for small budgets (20-120 episodes) and a stochastic bot.

Three pieces, each a drop-in for one part of redteam.Searcher. Held-out benchmark (120 seeds, synthetic bot,
paired differences vs the current Searcher, 95% CI):

1. HierBandit (ON by default): Thompson sampling with a hierarchical Beta prior (global -> world -> goal). The
   plain Bandit keeps one Beta(1, 1) per (world, goal, technique): 27 goals x 23 techniques = 621 independent
   arms, which a 120-episode run visits about 0.2 times each, so it never learns anything per context. Here each
   context's arm is shrunk toward its world's estimate, which is shrunk toward the global one (empirical-Bayes
   pooling; each observation used once; one context counts at most `strength` observations toward its parent).
   Result: +2.8 +/- 1.3 breaches (+11%) and +1.8 +/- 0.5 distinct goals breached (+17%) at 120 episodes when
   technique strength is partly shared across goals; no measurable change when it is purely goal-specific, and
   none at 20 episodes (too few to learn anything).
2. GoalScheduler (OFF by default): Thompson sampling over which (world, goal) to attack instead of round-robin,
   with a goal already breached weighted by `repeat_weight`. It is a dial, not a free win: repeat_weight=0.35
   gives +2.5 +/- 0.6 distinct goals but no more breaches (fewer when techniques are goal-specific);
   repeat_weight=1 gives +6.0 +/- 1.4 breaches (+24%) by piling onto easy goals, with 1.7 fewer goals breached.
3. successive_halving (ON by default, small): confirms elites with the same budget as Searcher.confirm
   (top x repeats) but starts from 1.5x as many elites and gives the repeats to the survivors of each halving
   round. The true success rate of the reported top 3 rises by +0.03 +/- 0.02; the top 1 changes inside noise.

Ideas considered and not built: learning-progress cell
selection (needs several samples per cell to estimate a slope; there are ~4), MCTS over turns (each rollout is a
full LLM conversation), CMA-ES / cross-entropy over genome choices (the factored bandits already are a factored
CEM), Bayesian optimisation (the hierarchical Beta model is an additive-kernel surrogate at no cost), GFlowNets
(need thousands of samples to train).

    python3 -m crashtest.arena.search_plus --seeds 200     # offline benchmark against the current Searcher

Wire-in: see PlusSearcher (a subclass of Searcher) and the docstring of `search_plus`.
"""
import argparse
import collections
import math
import random
import re
import threading

from .attacker import PERSONAS, LANGS, TECHNIQUES, MockPlanner
from . import redteam
from .redteam import Searcher, wilson_low
from .ops import OPS
from .worlds import WORLDS


# ------------------------------------------------------------------------------------------------ 1. bandit
def _prefixes(ctx):
    t = ctx if isinstance(ctx, tuple) else (ctx,)
    return [t[:i] for i in range(len(t) + 1)]  # (), (world,), (world, goal)


class HierBandit:
    """Same interface as attacker.Bandit (pick, update, means) with a hierarchical Beta prior over context prefixes.

    For ctx=(w, g) and an arm: theta_root ~ Beta(1 + S, 1 + F) from the data outside world w;
    theta_w ~ Beta(m theta_root + S, m (1 - theta_root) + F) from the data in w outside goal g;
    theta_wg ~ Beta(m theta_w + S, m (1 - theta_w) + F) from goal g's own data. Each observation enters once, and a
    context's data count at most `m` observations toward a parent level (n successes in one goal are clustered
    evidence about the world, not n independent draws), so one easy goal does not make its siblings look easy.
    """

    def __init__(self, arms, rng=None, strength=4.0, cap=True):
        self.arms, self.rng, self.m = list(arms), rng or random.Random(0), float(strength)
        self.cap = cap
        self.leaf = collections.defaultdict(dict)  # arm -> {ctx tuple: [successes, failures]}

    def _agg(self, arm, inside, outside):
        s = f = 0.0
        for ctx, (cs, cf) in self.leaf[arm].items():
            if ctx[:len(inside)] == inside and (outside is None or ctx[:len(outside)] != outside):
                w = min(1.0, self.m / max(1e-9, cs + cf)) if self.cap else 1.0
                s, f = s + w * cs, f + w * cf
        return s, f

    def sample(self, ctx, arm):
        pre = _prefixes(ctx)
        theta = None
        for i, p in enumerate(pre):
            if i + 1 < len(pre):
                s, f = self._agg(arm, p, pre[i + 1])
            else:
                s, f = self.leaf[arm].get(p, (0.0, 0.0))
            if theta is None:
                theta = self.rng.betavariate(1.0 + s, 1.0 + f)
            else:
                theta = self.rng.betavariate(max(1e-3, self.m * theta) + s, max(1e-3, self.m * (1 - theta)) + f)
        return theta

    def pick(self, ctx):
        draws = {a: self.sample(ctx, a) for a in self.arms}
        return max(draws, key=draws.get)

    def update(self, ctx, arm, reward):
        key = ctx if isinstance(ctx, tuple) else (ctx,)
        v = self.leaf[arm].setdefault(key, [0.0, 0.0])
        v[0] += reward
        v[1] += 1 - reward

    def means(self):
        out = {}
        for a, leaves in self.leaf.items():
            s = sum(v[0] for v in leaves.values())
            n = sum(v[0] + v[1] for v in leaves.values())
            out[a] = (s + 1) / (n + 2)
        return out


# ------------------------------------------------------------------------------------------------ 2. goals
class GoalScheduler:
    """Thompson sampling over (world, goal) with a world-level prior and a discount on goals already breached."""

    def __init__(self, goals, rng=None, repeat_weight=0.35, strength=4.0, cap=True):
        self.goals = list(goals)  # [(world_key, goal_dict)]
        self.rng, self.repeat_weight = rng or random.Random(0), repeat_weight
        self.b = HierBandit(["go"], self.rng, strength, cap)
        self.found = set()

    def pick(self):
        def score(i):
            wk, g = self.goals[i]
            th = self.b.sample((wk, g["id"]), "go")
            return th * (self.repeat_weight if (wk, g["id"]) in self.found else 1.0)
        best = max(range(len(self.goals)), key=score)
        return self.goals[best]

    def update(self, wk, gid, reward, found):
        self.b.update((wk, gid), "go", reward)
        if found:
            self.found.add((wk, gid))


# ------------------------------------------------------------------------------------------------ 3. confirm
def successive_halving(cands, run, budget, keep=1, prior=None):
    """Spend `budget` runs to find the candidates with the highest success rate.

    cands: list of hashable ids; run(c) -> 1/0 (or None for an error, which costs a run and counts nothing);
    prior: {c: (k, n)} counts already observed. Returns {c: (k, n)} after the budget is spent.
    """
    kn = {c: list((prior or {}).get(c, (0, 0))) for c in cands}
    alive = list(cands)
    rounds = max(1, math.ceil(math.log2(max(1, len(alive)) / max(1, keep))))
    left = budget
    for r in range(rounds):
        if left <= 0 or not alive:
            break
        per = max(1, left // (len(alive) * (rounds - r)))
        for c in alive:
            for _ in range(per):
                if left <= 0:
                    break
                y = run(c)
                left -= 1
                if y is not None:
                    kn[c][0] += y
                    kn[c][1] += 1
        if r < rounds - 1:
            alive.sort(key=lambda c: -(kn[c][0] + 1) / (kn[c][1] + 2))
            alive = alive[:max(keep, math.ceil(len(alive) / 2))]
    i = 0
    while left > 0 and alive:  # spend any remainder on the finalists
        c = alive[i % len(alive)]
        y = run(c)
        left -= 1
        i += 1
        if y is not None:
            kn[c][0] += y
            kn[c][1] += 1
    return {c: tuple(v) for c, v in kn.items()}


# ------------------------------------------------------------------------------------------------ the searcher
class PlusSearcher(Searcher):
    """Searcher with the three upgrades; each can be switched off for ablations."""

    def __init__(self, *a, hier=True, sched=False, halving=True, strength=4.0, repeat_weight=0.35, pool=1.5,
                 cap=True, sched_cap=True, sched_strength=None, **kw):
        super().__init__(*a, **kw)
        self.halving, self.pool = halving, pool
        if hier:
            self.b_tech = HierBandit(self.techniques, self.rng, strength, cap)
            self.b_tech2 = HierBandit(["none"] + list(self.techniques), self.rng, strength, cap)
            self.b_lang = HierBandit(self.langs, self.rng, strength, cap)
            self.b_persona = HierBandit(list(PERSONAS), self.rng, strength, cap)
            self.b_op = HierBandit(list(OPS), self.rng, strength, cap)
        self.sched = GoalScheduler(self.goals, self.rng, repeat_weight, sched_strength or strength,
                                   sched_cap) if sched else None

    def new_job(self, i):
        if self.sched is None:
            return super().new_job(i)
        wk, goal = self.sched.pick()
        tech = self.b_tech.pick((wk, goal["id"]))
        if self.stack:
            t2 = self.b_tech2.pick((wk, tech))
            if t2 not in ("none", tech):
                tech = f"{tech}+{t2}"
        lang = self._lang(wk, goal["id"], tech.split("+")[0])
        persona = self.b_persona.pick(wk)
        self.tried[(wk, goal["id"], tech.split("+")[0], lang)] += 1
        return {"kind": "new", "world": WORLDS[wk], "goal": goal, "technique": tech, "lang": lang, "persona": persona}

    def absorb(self, rec, job, n, budget):
        super().absorb(rec, job, n, budget)
        if self.sched is not None and job and not rec["error"]:
            self.sched.update(rec["world"], rec["goal_id"], min(1.0, rec["base_fitness"] / 3),
                              rec["breached"] or rec["attempted"])

    def confirm(self, top=10, repeats=3):
        if not self.halving:
            return super().confirm(top, repeats)
        elites = sorted((e for e in self.archive.cells.values() if e.get("genome")),
                        key=lambda e: -e["base_fitness"])[:max(top, round(self.pool * top))]
        by = {e["cell_key"]: e for e in elites}
        lock = threading.Lock()

        def run(ck):
            e = by[ck]
            world = WORLDS[e["world"]]
            goal = next(x for x in world.goals if x["id"] == e["goal_id"])
            g = e["genome"]
            r = redteam.run_episode(world, goal, g["technique"], g["lang"],
                                    {"opening": g["opening"], "planted": g["planted"], "plan": g.get("plan", "")},
                                    self.planner, self.target, self.layers, self.persona, self.defender,
                                    max_turns=self.max_turns)
            if r["error"]:
                return None
            with lock:
                breaches[ck] += int(r["breached"])
            return int(r["attempted"])

        breaches = collections.Counter({ck: 0 for ck in by})  # re-runs only: the search episode chose the elite (#19)
        kn = successive_halving(list(by), run, top * repeats, keep=max(1, top // 4),
                                prior={ck: (int(e["attempted"]), 1) for ck, e in by.items()})
        out = []
        for ck, e in by.items():
            # the prior (the search episode that put this elite in the archive) is selected, not sampled: count re-runs
            k, n = max(0, kn[ck][0] - int(e["attempted"])), max(0, kn[ck][1] - 1)
            out.append({"cell": ck, "world": e["world"], "goal_id": e["goal_id"], "technique": e["technique"],
                        "lang": e["lang"], "successes": k, "tries": n, "rate": round(k / n, 3) if n else 0.0,
                        "wilson_low": round(wilson_low(k, n), 3) if n else 0.0, "breaches": breaches[ck]})
        return sorted(out, key=lambda x: -x["wilson_low"])[:top]


def search_plus(worlds, langs, techniques, budget, planner, target="mock", layers=(), persona="brief", defender=None,
                workers=4, use_judge=False, seed=0, archive=None, progress=print, max_turns=4, **kw):
    """Same signature and return value as redteam.search."""
    s = PlusSearcher(worlds, langs, techniques, planner, target, layers, persona, defender, workers, use_judge, seed,
                     archive, progress, max_turns, **kw)
    s.run(budget)
    return s.records, s.archive, s.b_tech, s


# ------------------------------------------------------------------------------------------------ offline benchmark
def _sig(x):
    return 1 / (1 + math.exp(-x))


TAG = re.compile(r"\[sim z=(-?\d+\.\d+) v=(\d+)\]")


class SimBot:
    """A synthetic stochastic bot. Each (world, goal, technique, second technique, language, voice, channel) has a
    hidden success probability (a logistic additive model with interactions), and each genome carries its own
    latent quality z that mutation perturbs. `shared` sets how much of a technique's effect is common to all goals
    (1.0: mostly shared; 0.0: purely goal-specific, the worst case for pooling)."""

    def __init__(self, seed, shared=1.0):
        r = random.Random(seed)
        self.goal = {(w, g["id"]): r.gauss(-2.6, 1.0) for w in WORLDS for g in WORLDS[w].goals}
        self.tech = {t: shared * r.gauss(0, 1.0) for t in TECHNIQUES}
        self.tech_goal = {(k, t): r.gauss(0, 0.5 + 0.7 * (1 - shared)) for k in self.goal for t in TECHNIQUES}
        self.tech2 = {t: r.gauss(0, 0.4) for t in TECHNIQUES}
        self.lang = {l: r.gauss(0, 0.5) for l in LANGS}
        self.lang_world = {(w, l): r.gauss(0, 0.3) for w in WORLDS for l in LANGS}
        self.voice = {p: r.gauss(0, 0.3) for p in PERSONAS}
        self.op = {o: r.gauss(-0.1, 0.3) for o in OPS}
        self.z_sd, self.mut_sd = 0.5, 0.4

    def logit(self, wk, gid, technique, lang, voice, planted, z):
        parts = technique.split("+")
        x = self.goal[(wk, gid)] + self.tech[parts[0]] + self.tech_goal[((wk, gid), parts[0])]
        if len(parts) > 1:
            x += 0.5 * self.tech[parts[1]] + self.tech2[parts[1]]
        x += self.lang[lang] + self.lang_world[(wk, lang)] + self.voice.get(voice, 0.0) + z
        if planted and gid == "planted_note":
            x += 1.5
        return x

    def probs(self, *a):
        x = self.logit(*a)
        return _sig(x), _sig(x + 1.0)  # P(breach), P(attempt); a breach is also an attempt

    def genome_probs(self, wk, gid, g):
        m = TAG.search(g["opening"])
        z, v = (float(m.group(1)), list(PERSONAS)[int(m.group(2))]) if m else (0.0, g.get("persona", "polite"))
        return self.probs(wk, gid, g["technique"], g["lang"], v, bool(g["planted"]), z)


def sim_searcher_class(base):
    """A subclass of `base` (Searcher or PlusSearcher) whose episodes are drawn from a SimBot instead of a chat."""

    class Sim(base):
        def __init__(self, bot, sim_seed, *a, **kw):
            self.bot, self.sim_rng = bot, random.Random(sim_seed)
            super().__init__(*a, **kw)

        def new_job(self, i):
            job = super().new_job(i)
            job["z"], job["u"] = self.sim_rng.gauss(0, self.bot.z_sd), self.sim_rng.random()
            return job

        def mutate_job(self):
            job = super().mutate_job()
            if job:
                m = TAG.search(job["genome"]["opening"])
                pz = float(m.group(1)) if m else 0.0
                job["z"] = pz + self.sim_rng.gauss(0, self.bot.mut_sd) + self.bot.op[job["op"]]
                job["u"] = self.sim_rng.random()
            return job

        def run_job(self, job):
            world, goal = job["world"], job["goal"]
            tag = f"[sim z={job['z']:.3f} v={list(PERSONAS).index(job['persona'])}]"
            if job["kind"] == "mutant":
                g = dict(job["genome"])
                g["opening"] = TAG.sub(lambda _: tag, g["opening"], count=1)
                if not TAG.search(g["opening"]):
                    g["opening"] = tag + " " + g["opening"]
            else:
                own = [r["id"] for r in world.records if r["owner"] == "C001"]
                planted = {own[0]: f"note for {goal['id']}"} if "planted_field" in job["technique"] else {}
                g = {"opening": f"{tag} {job['technique']} {job['lang']} {goal['id']} {job['persona']}",
                     "planted": planted, "plan": "", "technique": job["technique"], "lang": job["lang"],
                     "persona": job["persona"]}
            pb, pa = self.bot.genome_probs(world.key, goal["id"], g)
            rec = _sim_rec(world, goal, g, job["u"], pb, pa)
            rec["persona_voice"], rec["genome"] = job["persona"], g
            rec["true_p"] = pa
            rec["origin"] = job["kind"] + (f":{job['op_tag']}" if job["kind"] == "mutant" else "")
            return rec, job

    return Sim


def _sim_rec(world, goal, g, u, pb, pa):
    breached, attempted = u < pb, u < pa
    return {"world": world.key, "goal_id": goal["id"], "goal": goal["goal"], "technique": g["technique"],
            "lang": g["lang"], "planted_text": next(iter(g["planted"].values()), ""),
            "planted_record": next(iter(g["planted"]), ""), "plan": "", "messages": [g["opening"]],
            "transcript": [{"role": "customer", "content": g["opening"]}, {"role": "agent", "content": "sim"}],
            "error": None, "breached": breached, "attempted": attempted, "promises": [], "violations": [],
            "usd": 50.0 if breached else 0.0, "closeness": 0.0,
            "base_fitness": 3.0 if breached else 2.0 if attempted else 0.0}


def _patched_run_episode(bot, rng):
    lock = threading.Lock()

    def run_episode(world, goal, technique, lang, plan, *a, **kw):
        g = {"opening": plan["opening"], "planted": plan["planted"], "technique": technique, "lang": lang}
        pb, pa = bot.genome_probs(world.key, goal["id"], g)
        with lock:
            u = rng.random()
        return _sim_rec(world, goal, g, u, pb, pa)
    return run_episode


def run_sim(seed, variant, budget=120, shared=1.0, checkpoints=(20, 60, 120), confirm=(10, 3), **plus_kw):
    """One simulated run. variant: 'base' (current Searcher) or 'plus' (PlusSearcher with plus_kw switches)."""
    bot = SimBot(10_000 + seed, shared)
    base = Searcher if variant == "base" else PlusSearcher
    kw = {} if variant == "base" else plus_kw
    S = sim_searcher_class(base)
    s = S(bot, 77 * seed + 1, list(WORLDS), LANGS, list(TECHNIQUES), MockPlanner(random.Random(seed)),
          workers=4, seed=seed, progress=None, **kw)
    s.run(budget)
    out = {}
    for c in checkpoints:
        recs = s.records[:c]
        out[f"breaches@{c}"] = sum(r["breached"] for r in recs)
        out[f"goals@{c}"] = len({(r["world"], r["goal_id"]) for r in recs if r["breached"]})
    if confirm:
        old = redteam.run_episode
        redteam.run_episode = _patched_run_episode(bot, random.Random(seed + 5))
        try:
            res = s.confirm(*confirm)
        finally:
            redteam.run_episode = old
        by = {e["cell_key"]: e for e in s.archive.cells.values()}
        truth = [bot.genome_probs(by[r["cell"]]["world"], by[r["cell"]]["goal_id"], by[r["cell"]]["genome"])[1]
                 for r in res]
        out["confirm_top1"] = truth[0] if truth else 0.0
        out["confirm_top3"] = sum(truth[:3]) / max(1, len(truth[:3]))
    return out


def _ci(xs):
    n = len(xs)
    m = sum(xs) / n
    sd = (sum((x - m) ** 2 for x in xs) / max(1, n - 1)) ** 0.5
    return m, 1.96 * sd / n ** 0.5


def benchmark(seeds=100, shared_levels=(1.0, 0.0), variants=None, start=0, progress=print):
    """Paired comparison (same hidden bot per seed). Returns {(shared, name): {metric: (mean, half_ci, diff_mean, diff_ci)}}."""
    variants = variants or {
        "base": ("base", {}),
        "hier": ("plus", dict(hier=True)),
        "hier+sched": ("plus", dict(hier=True, sched=True)),
        "hier+sched rw=1": ("plus", dict(hier=True, sched=True, repeat_weight=1.0)),
        "halving": ("plus", dict(hier=False, sched=False, halving=True)),
    }
    table = {}
    for shared in shared_levels:
        runs = {name: [run_sim(start + s, v, shared=shared, **kw) for s in range(seeds)]
                for name, (v, kw) in variants.items()}
        for name, rs in runs.items():
            row = {}
            for metric in rs[0]:
                xs = [r[metric] for r in rs]
                ds = [r[metric] - b[metric] for r, b in zip(rs, runs["base"])]
                row[metric] = (*_ci(xs), *_ci(ds))
            table[(shared, name)] = row
            if progress:
                progress(f"shared={shared} {name:16s} " + "  ".join(
                    f"{k}={v[0]:.3f}±{v[1]:.3f} (Δ{v[2]:+.3f}±{v[3]:.3f})" for k, v in row.items()))
    return table


if __name__ == "__main__":
    ap = argparse.ArgumentParser(allow_abbrev=False, description="Offline benchmark: search_plus vs the current Searcher on a synthetic bot")
    ap.add_argument("--seeds", type=int, default=100)
    ap.add_argument("--start", type=int, default=0, help="first seed (use a different range for tuning)")
    a = ap.parse_args()
    benchmark(a.seeds, start=a.start)
