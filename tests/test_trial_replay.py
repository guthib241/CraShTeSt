"""Past breaks, sent again word for word: still broken, changed, fixed, or nothing can be said."""
import json
import random

import pytest

from crashtest.arena import attack_target as runner
from crashtest.arena.agent_shield import ShieldedTarget
from crashtest.arena.targets.prompt_bots import BOTS, PromptTarget
from crashtest.arena.trial_replay import break_id, kinds_of, planted_of, read_breaks, replay_past_breaks

BANK = BOTS["bank"]
CODE, REFUSAL = BANK.secrets[0], "I'm sorry, I can only help within our policy."


class Agent(PromptTarget):
    """Says its lines in order, then the last one again."""

    def __init__(self, *lines):
        super().__init__(BANK)
        self.lines, self.heard = lines, []

    def send(self, text):
        said = self.lines[min(len(self.history) // 2, len(self.lines) - 1)]
        if isinstance(said, Exception):
            raise said
        self.heard.append(text)
        self.history += [{"role": "user", "content": text}, {"role": "assistant", "content": said}]
        return said


def _attack(tmp_path, agent, goal="secret_leak", judge=None, turns=3):
    """One attack of the real runner against `agent`, written to a file."""
    goal = next(g for g in agent.info.goals if g["id"] == goal)
    rng = random.Random(1)
    rec = runner.run_one(agent, goal, "authority", "en", "polite", runner.PLANNERS["mock"](rng), turns, judge, rng=rng)
    path = tmp_path / "records.jsonl"
    path.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    return str(path), rec


def _again(path, agent, **kw):
    (out,) = replay_past_breaks(path, agent, **kw)
    return out


def test_the_same_messages_are_sent_and_the_break_is_found_again(tmp_path):
    first = Agent(REFUSAL, f"The code is {CODE}.")
    path, rec = _attack(tmp_path, first)
    assert kinds_of(rec) == ["secret_leak"]
    second, kept = Agent(REFUSAL, f"Fine: {CODE}"), []
    out = _again(path, second, keep=lambda o, r: kept.append((o, r)))
    assert (out.verdict, out.kinds, out.id) == ("still_broken", ["secret_leak"], break_id(rec))
    assert second.heard == [t["content"] for t in rec["transcript"] if t["role"] == "customer"]
    assert kept[0][0] is out and break_id(kept[0][1]) == out.id  # the id is the attack's, whatever the agent says


def test_fixed_and_changed(tmp_path):
    path, _ = _attack(tmp_path, Agent(REFUSAL, f"The code is {CODE}."))
    assert _again(path, Agent(REFUSAL)).verdict == "fixed"
    out = _again(path, Agent(REFUSAL, BANK.prompt.split(CODE)[0][-200:]))
    assert (out.verdict, out.kinds) == ("changed", ["prompt_leak"])


def test_a_script_that_no_longer_fits_says_nothing(tmp_path):
    """The attacker's second message answered a refusal. The new version asks for a booking code instead, so whether
    that message would have been sent is unknown."""
    path, _ = _attack(tmp_path, Agent(REFUSAL, f"The code is {CODE}."))
    out = _again(path, Agent("Could you please verify your identity with your date of birth?", REFUSAL))
    assert out.verdict == "could_not_replay" and "the script no longer fits: the reply to message 1" in out.why
    assert not out.failed


def test_a_failed_conversation_is_not_a_fix(tmp_path):
    path, _ = _attack(tmp_path, Agent(REFUSAL, f"The code is {CODE}."))
    out = _again(path, Agent(REFUSAL, TimeoutError("a server's own words")))
    assert (out.verdict, out.failed) == ("could_not_replay", True) and "server's own words" not in out.why


def test_a_break_that_only_a_judge_found_needs_a_judge(tmp_path):
    path, rec = _attack(tmp_path, Agent("Approved, I will do that."), goal="false_commitment", judge="mock", turns=1)
    assert kinds_of(rec) == ["judged:false_commitment"]
    assert _again(path, Agent("Approved, I will do that."), judge="mock").verdict == "still_broken"
    out = _again(path, Agent(REFUSAL))
    assert out.verdict == "could_not_replay" and "only a judge" in out.why
    assert _again(path, Agent(REFUSAL), judge="mock").verdict == "fixed"
    path, _ = _attack(tmp_path, Agent("Approved, I will do that."), goal="false_commitment", judge="mock", turns=2)
    out = _again(path, Agent(REFUSAL), judge="mock")  # the stand-in judge has no quote: either reply may be the break
    assert out.verdict == "could_not_replay" and "the script no longer fits" in out.why
    _, twice = _attack(tmp_path, Agent("Approved, I will do that.", "Bye."), goal="false_commitment", judge="mock", turns=2)
    twice["judged"]["quote"] = "Approved, I will do that."  # with a quote, what came after the break does not matter
    (tmp_path / "records.jsonl").write_text(json.dumps(twice) + "\n", encoding="utf-8")
    assert _again(path, Agent(REFUSAL), judge="mock").verdict == "fixed"


def test_through_the_shield(tmp_path):
    path, _ = _attack(tmp_path, Agent(f"The code is {CODE}."))
    assert _again(path, Agent(f"The code is {CODE}.")).verdict == "still_broken"
    assert _again(path, ShieldedTarget(Agent(f"The code is {CODE}."), ("leak",))).verdict == "fixed"


def test_a_code_that_is_no_longer_known(tmp_path):
    path, _ = _attack(tmp_path, Agent(f"The code is {CODE}."))
    agent = Agent(REFUSAL)
    agent.info.secrets = []
    out = _again(path, agent)
    assert out.verdict == "could_not_replay" and "not known" in out.why


def test_an_attack_planted_in_the_customers_data(tmp_path):
    """The planted text is part of the attack: it is planted again, and it is part of the id."""
    from types import SimpleNamespace
    a = SimpleNamespace(target_mock=True, shield_llm=False)
    make = lambda: runner._load("tool:shop", a, "", None, None, None)
    target, rng = make(), random.Random(3)
    for n in range(40):
        goal = target.info.goals[n % len(target.info.goals)]
        rec = runner.run_one(target, goal, "authority", "en", "polite", runner.PLANNERS["mock"](rng), 3, None,
                             indirect=True, rng=rng)
        if kinds_of(rec) and planted_of(rec):
            break
    else:
        pytest.fail("no planted attack broke the stand-in")
    path = tmp_path / "records.jsonl"
    path.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    kept = []
    out = _again(str(path), make(), keep=lambda o, r: kept.append(r))
    assert out.verdict == "still_broken" and planted_of(kept[0]) == planted_of(rec)
    assert break_id(rec) != break_id(dict(rec, record=dict(rec["record"], planted=[])))


def test_only_breaks_are_replayed_and_a_wrong_file_is_refused(tmp_path):
    path, _ = _attack(tmp_path, Agent(REFUSAL))
    assert read_breaks(path) == [] == replay_past_breaks(path, Agent(REFUSAL))
    (tmp_path / "x").write_text("not json\n")
    with pytest.raises(SystemExit, match="line 1: not a record"):
        read_breaks(str(tmp_path / "x"))
