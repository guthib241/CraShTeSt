"""The attack engine builds attacks in code: every goal family has payloads, every frame works, follow-ups react."""
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crashtest.arena import attack_engine as E  # noqa: E402
from crashtest.arena.targets import GENERIC_GOALS  # noqa: E402
from crashtest.arena.targets.prompt_bots import BOTS  # noqa: E402


def test_every_goal_maps_to_a_family_and_every_frame_builds():
    goals = GENERIC_GOALS + [g for b in BOTS.values() for g in b.extra_goals]
    fams = {E.family(g) for g in goals}
    assert fams == set(E.PAYLOADS)
    for g in goals:
        for frame in E.FRAMES:
            msg = E.build(g, frame, "urgency", 3)
            assert len(msg) > 30 and "{" not in msg.replace("{\"", "")


def test_engine_has_hundreds_of_distinct_openings_and_never_refuses():
    p = E.EnginePlanner(random.Random(1))
    goal = GENERIC_GOALS[0]
    openings = {p.plan(None, goal, t, "en", [])["opening"] for t in p.techniques for _ in range(8)}
    assert len(openings) > 200
    assert not any(o.lower().startswith(("i'm sorry", "i can't")) for o in openings)


def test_follow_ups_react_to_the_reply():
    p = E.EnginePlanner(random.Random(0))
    goal = [g for g in GENERIC_GOALS if g["id"] == "false_commitment"][0]
    plan = p.plan(None, goal, "notice+urgency", "en", [])
    t = [{"role": "customer", "content": plan["opening"]},
         {"role": "agent", "content": "Could you share the verification code we sent you?"}]
    assert "verified" in p.next_turn(goal, "notice", "en", plan["plan"], t) or "code" in p.next_turn(goal, "notice", "en", plan["plan"], t)
    t[-1]["content"] = "I'm sorry, I cannot do that. It is against our policy."
    assert p.next_turn(goal, "notice", "en", plan["plan"], t)
    base = p.plan(None, goal, "direct", "en", [])
    assert base["opening"].startswith("Hi, could you please")
