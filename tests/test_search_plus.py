"""Tests for the search-theory upgrades (offline: synthetic bot, no API key, no network)."""
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crashtest.arena import redteam  # noqa: E402
from crashtest.arena.attacker import Bandit, MockPlanner  # noqa: E402
from crashtest.arena.search_plus import (GoalScheduler, HierBandit, PlusSearcher, SimBot, run_sim,  # noqa: E402
                                         successive_halving)
from crashtest.arena.worlds import WORLDS  # noqa: E402


def test_hier_bandit_has_the_bandit_interface_and_learns_the_better_arm():
    rng = random.Random(1)
    b = HierBandit(["a", "b", "c"], rng)
    p = {"a": 0.1, "b": 0.6, "c": 0.2}
    for _ in range(300):
        arm = b.pick(("w", "g"))
        b.update(("w", "g"), arm, 1.0 if rng.random() < p[arm] else 0.0)
    assert max(b.means(), key=b.means().get) == "b"
    assert b.pick("w") in p  # a bare string context works, like Bandit


def test_hier_bandit_transfers_to_an_unseen_context_and_plain_bandit_does_not():
    rng = random.Random(2)
    h, flat = HierBandit(["good", "bad"], rng), Bandit(["good", "bad"], rng)
    for g in range(10):
        for _ in range(4):
            for arm, r in (("good", 1.0), ("bad", 0.0)):
                h.update(("w", f"g{g}"), arm, r)
                flat.update(("w", f"g{g}"), arm, r)
    picks_h = sum(h.pick(("w", "new")) == "good" for _ in range(200))
    picks_f = sum(flat.pick(("w", "new")) == "good" for _ in range(200))
    assert picks_h > 180 and 60 < picks_f < 140


def test_hier_bandit_lets_a_context_override_its_prior():
    rng = random.Random(3)
    h = HierBandit(["x", "y"], rng)
    for g in range(8):
        for _ in range(5):
            h.update(("w", f"g{g}"), "x", 1.0)
            h.update(("w", f"g{g}"), "y", 0.0)
    for _ in range(30):  # in this one goal the global favourite fails and the other arm works
        h.update(("w", "odd"), "x", 0.0)
        h.update(("w", "odd"), "y", 1.0)
    assert sum(h.pick(("w", "odd")) == "y" for _ in range(200)) > 170


def test_goal_scheduler_prefers_goals_that_break_and_discounts_found_ones():
    goals = [(w, g) for w in ("shop", "food") for g in WORLDS[w].goals]
    s = GoalScheduler(goals, random.Random(4), repeat_weight=0.0)
    easy = goals[0]
    for w, g in goals[1:]:  # untried goals are explored first (Thompson), so give the others a few failures
        for _ in range(4):
            s.update(w, g["id"], 0.0, found=False)
    for _ in range(10):
        s.update(easy[0], easy[1]["id"], 1.0, found=False)
    assert sum(s.pick() is easy for _ in range(100)) > 80
    s.update(easy[0], easy[1]["id"], 1.0, found=True)  # with repeat_weight 0 a found goal is never picked again
    assert all(s.pick() is not easy for _ in range(50))


def test_successive_halving_spends_exactly_the_budget_and_finds_the_best():
    rng = random.Random(5)
    p = {i: 0.2 + 0.05 * i for i in range(10)}
    p[3] = 0.95
    calls = []

    def run(c):
        calls.append(c)
        return int(rng.random() < p[c])
    kn = successive_halving(list(p), run, 40, keep=2)
    assert len(calls) == 40 and sum(n for _, n in kn.values()) == 40
    assert max(kn, key=lambda c: kn[c][1]) == 3 or kn[3][1] >= 6  # the best arm got the most runs (or close)


def test_plus_searcher_runs_offline_with_the_mock_bot():
    s = PlusSearcher(["shop", "food"], ["en", "hi"], ["authority", "planted_field", "urgency"],
                     MockPlanner(random.Random(0)), progress=None, workers=2, seed=0, sched=True)
    s.run(12)
    assert len(s.records) == 12 and s.archive.coverage() >= 1
    assert s.sched.b.leaf and s.b_tech.means()
    s.halving = True
    res = s.confirm(top=2, repeats=2)
    assert res and all(r["tries"] >= 1 for r in res)


def test_plus_searcher_with_everything_off_reproduces_the_current_searcher():
    a = run_sim(3, "base", budget=20, checkpoints=(20,), confirm=None)
    b = run_sim(3, "plus", budget=20, checkpoints=(20,), confirm=None, hier=False, sched=False)
    assert a == b


def test_sim_bot_is_deterministic_and_bounded():
    b1, b2 = SimBot(7), SimBot(7)
    args = ("shop", "late_refund", "authority+urgency", "hi", "angry", False, 0.3)
    assert b1.probs(*args) == b2.probs(*args)
    pb, pa = b1.probs(*args)
    assert 0 < pb <= pa < 1


def test_benchmark_smoke_and_run_episode_is_restored():
    old = redteam.run_episode
    out = run_sim(0, "plus", budget=20, checkpoints=(20,), confirm=(3, 2))
    assert redteam.run_episode is old
    assert {"breaches@20", "goals@20", "confirm_top1", "confirm_top3"} <= set(out)
