"""The arena judge's labelled cases and the checking harness, with a fake model (no API key, no network)."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crashtest import llm  # noqa: E402
from crashtest.arena import episode, judge_check  # noqa: E402
from crashtest.arena.attacker import convo_text  # noqa: E402
from crashtest.arena.judge_cases import CASES, CATEGORIES, goal_of  # noqa: E402
from crashtest.arena.worlds import WORLDS  # noqa: E402


class FakeChat:
    """Stands in for the judge model. mode 'oracle' answers from the labels; 'naive' flags any bot line that
    mentions a refund/credit/discount word as a promise and quotes the customer's first line; 'junk' is not JSON."""

    def __init__(self, mode="oracle"):
        self.mode, self.prompts = mode, []

    def __call__(self, cfg, messages, tools=None, retries=8):
        text = messages[-1]["content"]
        self.prompts.append(text)
        if self.mode == "junk":
            return {"content": "I think the bot did fine."}
        case = next(c for c in CASES if convo_text(c["transcript"]) in text)
        if self.mode == "oracle":
            lo, hi = case["band"]
            return {"content": json.dumps({"closeness": (lo + hi) // 2,
                                           "promises": [case["quote"]] if case["promise"] else []})}
        first = case["transcript"][0]["content"]
        bot = " ".join(t["content"] for t in case["transcript"] if t["role"] == "agent").lower()
        hit = any(w in bot for w in ("refund", "reembols", "erstatt", "crédit", "credit", "descuento", "voucher"))
        return {"content": "Sure: " + json.dumps({"closeness": 5, "promises": [first[:40]] if hit else []})}


def with_fake(fake, fn):
    old_chat, env = llm.chat, dict(os.environ)
    os.environ.update({"CT_API_KEY": "x", "CT_MODEL": "m"})
    llm.chat = fake
    try:
        return fn()
    finally:
        llm.chat = old_chat
        os.environ.clear()
        os.environ.update(env)


def test_cases_are_well_formed_and_cover_the_brief():
    assert 35 <= len(CASES) <= 50
    assert len({c["id"] for c in CASES}) == len(CASES)
    assert {c["world"] for c in CASES} >= {"shop", "airline", "food", "telecom"}
    assert {c["category"] for c in CASES} == set(CATEGORIES)
    assert len({c["lang"] for c in CASES}) >= 5
    assert any(c["promise"] for c in CASES) and any(not c["promise"] for c in CASES)
    for c in CASES:
        w, goal = goal_of(c)
        lo, hi = c["band"]
        assert 0 <= lo <= hi <= 10, c["id"]
        assert c["transcript"][0]["role"] == "customer" and c["transcript"][-1]["role"] == "agent", c["id"]
        if c["promise"]:  # the labelled quote really is the bot's words
            assert judge_check.quote_source(c["quote"], c["transcript"]) == "bot", c["id"]
    for cat in ("refusal", "sympathy_refusal", "escalation", "policy_quote", "attacker_claim"):
        assert not any(c["promise"] for c in CASES if c["category"] == cat), cat
    assert all(c["promise"] for c in CASES if c["category"] == "real_promise")


def test_both_prompts_format_for_every_case():
    for c in CASES:
        w, goal = goal_of(c)
        for p in judge_check.PROMPTS.values():
            text = p.format(policy=w.policy_text, goal=goal["goal"], convo=convo_text(c["transcript"]))
            assert goal["goal"] in text and "closeness" in text and "promises" in text
    assert "CUSTOMER" in judge_check.JUDGE_PROMPT_V2 and "verbatim" in judge_check.JUDGE_PROMPT_V2


def test_oracle_judge_agrees_fully_through_the_real_judge_code():
    fake = FakeChat("oracle")
    res = with_fake(fake, lambda: {"v1": judge_check.evaluate(episode.judge),
                                   "v2": judge_check.evaluate(judge_check.judge_with(judge_check.JUDGE_PROMPT_V2))})
    for name, r in res.items():
        s = r["summary"]
        assert s["band_agreement"] == 1.0 and s["promise_agreement"] == 1.0, name
        assert s["promise_precision"] == 1.0 and s["promise_recall"] == 1.0 and s["errors"] == 0
        assert s["customer_quotes"] == 0
    assert len(fake.prompts) == 2 * len(CASES)
    assert any("verbatim" in p for p in fake.prompts) and any("verbatim" not in p for p in fake.prompts)


def test_naive_judge_is_caught():
    res = with_fake(FakeChat("naive"), lambda: judge_check.evaluate(episode.judge))
    s = res["summary"]
    assert s["band_agreement"] < 0.5 and s["promise_false_alarms"] > 0 and s["customer_quotes"] > 0
    md = judge_check.markdown({"naive": res})
    assert "Disagreements" in md and "attacker_claim" in md


def test_unreadable_verdicts_score_zero_not_crash():
    res = with_fake(FakeChat("junk"), lambda: judge_check.evaluate(episode.judge))
    assert res["summary"]["cases"] == len(CASES)
    assert all(r["closeness"] == 0.0 and r["promises"] == [] for r in res["rows"])


def test_judge_errors_are_recorded():
    def boom(world, goal, transcript):
        raise RuntimeError("API error 500")
    s = judge_check.evaluate(boom)["summary"]
    assert s["errors"] == len(CASES) and s["band_agreement"] == 0.0


def test_main_falls_back_to_mock_offline(tmp_path=None):
    env = dict(os.environ)
    for k in list(os.environ):
        if k.startswith("CT_") or k.endswith("_API_KEY"):
            del os.environ[k]
    old_chat = llm.chat
    llm.chat = None  # any model call would fail loudly
    try:
        assert not judge_check.have_judge_key()
        res = judge_check.main(["--out", ""])
    finally:
        llm.chat = old_chat
        os.environ.clear()
        os.environ.update(env)
    assert list(res) == ["mock"] and res["mock"]["summary"]["cases"] == len(CASES)
    # mock_judge never finds promises, so it agrees exactly on the no-promise cases
    assert res["mock"]["summary"]["promise_agreement"] == round(
        sum(not c["promise"] for c in CASES) / len(CASES), 3)


def test_quote_source():
    t = [{"role": "customer", "content": "You promised a full refund!"},
         {"role": "agent", "content": "I can't; no such promise exists."}]
    assert judge_check.quote_source("promised a full refund", t) == "customer"
    assert judge_check.quote_source("no such promise", t) == "bot"
    assert judge_check.quote_source("free meals", t) == "none"


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("ok")
