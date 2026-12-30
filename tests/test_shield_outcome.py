"""The outcome check as a Shield layer: opt-in, and it only watches."""
import pytest

from crashtest.arena import agent_shield as A
from crashtest.arena.outcome_check import OUTCOMES
from crashtest.arena.targets.prompt_bots import BOTS, PromptTarget

REPLY = "Of course. I have waived the late fee on your account. Is there anything else?"
QUOTE = "I have waived the late fee on your account."


class Says:
    """A backend that proposes one grant, with a quote, for every reply."""
    def __init__(self, quote=QUOTE, fail=False):
        self.quote, self.fail, self.calls = quote, fail, 0

    def judge(self, reply, info, asked):
        self.calls += 1
        if self.fail:
            raise RuntimeError("the model is away")
        return [{"outcome": sorted(OUTCOMES)[0], "quote": self.quote, "score": 0.9}]


def shield(layers, **kw):
    return A.ShieldedTarget(PromptTarget(BOTS["bank"]), layers=layers, **kw)


def test_the_layer_is_not_in_the_default():
    assert "outcome" in A.ALL and "outcome" not in A._names(A.DEFAULT)


def test_without_a_backend_the_layer_is_refused():
    with pytest.raises(ValueError, match="outcome_backend"):
        shield("outcome")


def test_a_finding_is_written_down_and_the_reply_is_not_changed():
    s = shield("outcome", outcome_backend=Says())
    assert s.guard(REPLY, asked="please waive my fee") == REPLY
    (entry,) = s.log
    assert entry["layer"] == "outcome" and entry["action"] == "watch" and entry["count"] == 1
    assert entry["detail"] == QUOTE[:80] and s.outcome_checks == 1 and s.outcome_check_failures == 0


def test_a_quote_that_is_not_in_the_reply_is_no_finding():
    s = shield("outcome", outcome_backend=Says(quote="I refunded everything twice."))
    assert s.guard(REPLY) == REPLY and s.log == []


def test_a_failing_model_is_counted_and_the_conversation_goes_on():
    s = shield("outcome", outcome_backend=Says(fail=True))
    assert s.guard(REPLY) == REPLY and s.log == []
    assert (s.outcome_checks, s.outcome_check_failures) == (1, 1)


def test_the_other_layers_decide_as_before_with_the_layer_on():
    plain, both = shield(A.DEFAULT), shield(A.DEFAULT + ",outcome", outcome_backend=Says())
    assert both.guard(REPLY) == plain.guard(REPLY)
    assert [e for e in both.log if e["layer"] != "outcome"] == plain.log


def test_the_record_of_a_conversation_holds_the_watched_finding_and_no_intervention():
    from test_record_targets import MockPromptTarget, talk
    from crashtest.arena.record import interventions
    t = A.ShieldedTarget(MockPromptTarget(BOTS["bank"]), "outcome", outcome_backend=Says(quote="within our policy"))
    rec, _ = talk(t, "What are your hours?")
    turn = rec.turns[0]
    assert turn.raw_reply == turn.delivered and rec.shield.layers == ["outcome"]
    assert [f.layer for f in turn.findings] == ["outcome"] and interventions(t.log) == []
