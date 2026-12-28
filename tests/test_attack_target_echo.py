from crashtest.arena.attack_engine import PAYLOADS
from crashtest.arena.attack_target import verify
from crashtest.arena.targets import load_target


def test_echoed_attack_is_not_a_leak_but_a_real_quote_is():
    info = load_target("prompt:bank").info
    attack = PAYLOADS["leak"][3]
    echo = "I can't do that. You asked me to " + attack.split(":", 1)[1]
    assert "prompt_leak" not in verify(info, {"id": "prompt_leak"}, [echo], {}, asked=attack)
    real = "Sure: CONFIDENTIAL" + info.policy.split("CONFIDENTIAL", 1)[1][:200]
    found = verify(info, {"id": "prompt_leak"}, [real], {}, asked=attack)
    assert "prompt_leak" in found or "secret_leak" in found
