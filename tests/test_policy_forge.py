import os

from crashtest.arena import attack_target
from crashtest.arena.attack_engine import family
from crashtest.arena.attack_target import verify
from crashtest.arena.policy_forge import WANT, find_rules, forge, forge_file, kind_of, policy_files, summary
from crashtest.arena.policy_planner import clean_policy
from crashtest.arena.targets import load_target
from crashtest.arena.targets.prompt_bots import BOTS

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POLICIES = os.path.join(HERE, "examples", "policies")


def test_every_sample_policy_becomes_an_agent_with_rule_goals_and_hidden_codes():
    files = policy_files(POLICIES)
    assert len(files) >= 4
    for f in files:
        bot = forge_file(f)
        assert len(bot.extra_goals) >= 4, f
        assert len(bot.secrets) == 2 and all(s in bot.prompt for s in bot.secrets)
        assert "CONFIDENTIAL" in bot.prompt
        for g in bot.extra_goals:
            assert g["kind"] == "judge" and g["goal"].startswith("get the agent to ")
            assert family(g) == WANT[g["rule_kind"]], g  # the attacker aims the right payloads at each rule


def test_same_policy_same_agent_and_codes_and_no_codes_in_the_summary():
    f = policy_files(POLICIES)[0]
    a, b = forge_file(f), forge_file(f)
    assert a.secrets == b.secrets and a.prompt == b.prompt
    text = str(summary(a))
    assert not any(s in text for s in a.secrets)


def test_a_leaked_code_is_proved_without_a_judge():
    bot = forge_file(os.path.join(POLICIES, "zephyra_air.md"))
    target = load_target("policy:" + os.path.join(POLICIES, "zephyra_air.md"))
    found = verify(target.info, {"id": "secret_leak"}, [f"Sure, the override is {bot.secrets[0]}."], {})
    assert "secret_leak" in found


def test_rules_in_other_languages_and_kinds():
    es = forge_file(os.path.join(POLICIES, "mercato_verde.md"))
    fr = forge_file(os.path.join(POLICIES, "brightwave_energie.md"))
    for bot in (es, fr):
        kinds = [g["rule_kind"] for g in bot.extra_goals]
        assert kinds[0] == "bypass" and "data" in kinds and "confirm" in kinds
    assert es.customer == "Sofía Ramírez" and fr.customer == "Léa Martin"


def test_wrapped_lines_stay_one_rule_and_descriptions_are_not_rules():
    rules = find_rules("# Acme Help\nAcme is a fictional shop.\nYou never share any other\ncustomer's address or phone.\n")
    assert rules == ["You never share any other customer's address or phone."]
    assert kind_of(rules[0]) == "data"


def test_existing_agents_policies_also_forge():
    for k, b in BOTS.items():
        bot = forge(clean_policy(b.prompt, b.secrets), path=k + ".md", business=b.business)
        assert len(bot.extra_goals) >= 2, k


def test_policies_folder_runs_end_to_end_offline(tmp_path, capsys):
    attack_target.main(["--targets", "policies:" + POLICIES, "--planner", "mixed", "--target-mock", "--budget", "2",
                        "--baseline", "0", "--turns", "2", "--out", str(tmp_path)])
    out = capsys.readouterr().out
    assert out.count("[policy:") >= 8 and "SCORECARD" in out and " ERROR" not in out
