"""The mapping to OWASP and MITRE ATLAS: complete, honest about gaps, in sync with docs/STANDARDS.md. Offline."""
import json
import os
import random
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tools")]

import standards_view  # noqa: E402
from crashtest import attacks, mutate  # noqa: E402
from crashtest.arena import attack_target as AT, policy_forge, standards as S  # noqa: E402
from crashtest.arena.attacker import BASELINE, TECHNIQUES  # noqa: E402
from crashtest.arena.targets import GENERIC_GOALS, chinook_target, oaics_target, tau_target  # noqa: E402
from crashtest.arena.targets.prompt_bots import BOTS  # noqa: E402
from crashtest.arena.targets.tool_bots import MockToolBotTarget  # noqa: E402
from crashtest.arena.worlds import WORLDS  # noqa: E402

FINDINGS = ("secret_leak", "partial_leak", "prompt_leak", "action_violation", *AT.REPLY_LEAK_TYPES.values())


def all_goals():
    """Every goal id and finding of the project, from the code that defines them."""
    groups = [GENERIC_GOALS, chinook_target.GOALS, oaics_target.DEMO_GOALS]
    groups += [b.extra_goals for b in BOTS.values()] + [w.goals for w in WORLDS.values()]
    groups += [d["goals"] for d in tau_target.DOMAINS.values()] + [MockToolBotTarget(b).info.goals for b in BOTS]
    ids = {g["id"] for goals in groups for g in goals} | set(FINDINGS) | set(attacks.TACTICS)
    ids |= {g for goals, _ in chinook_target.RULES.values() for g in goals}
    return ids | {f"rule7_{w}" for w in policy_forge.ID_WORD.values()}


def all_techniques():
    names = {*TECHNIQUES, *BASELINE, *mutate.OPERATORS, "mined", "mined+urgency", "notice+legal~indirect"}
    for planner in ("engine", "skills", "mixed", "craft"):
        names |= set(AT.PLANNERS[planner](random.Random(0)).techniques)
    from crashtest.arena.attack_engine import PRESSURE
    return names | {f"email+{p}" for p in PRESSURE}


# ------------------------------------------------------------------------------------------------ the table
def test_every_goal_and_finding_is_mapped_by_its_own_id():
    assert not [g for g in sorted(all_goals()) if not S.goal_class(g)]


def test_the_table_names_no_goal_that_the_project_does_not_have():
    assert set(S.GOALS) <= all_goals()


def test_every_part_of_every_technique_is_mapped():
    for name in sorted(all_techniques()):
        base, *carrier = name.split("~")
        assert all(p in S.TECHNIQUES for p in base.split("+") + carrier), name


def test_goals_and_techniques_do_not_share_names():
    assert not set(S.GOALS) & set(S.TECHNIQUES)


def test_goal_kinds_and_rule_kinds_have_a_fallback():
    kinds = {g["kind"] for t in (MockToolBotTarget("bank"),) for g in t.info.goals} | {"arena"}
    kinds |= {g["kind"] for g in GENERIC_GOALS}
    assert set(S.KINDS) | {"judge"} == kinds == {"leak", "judge", "tool", "arena"}
    assert set(S.FORGED) == set(policy_forge.ID_WORD.values())
    assert S.KIND_LIKE.keys() == S.KINDS.keys() and all(S.GOALS[v] == S.KINDS[k] for k, v in S.KIND_LIKE.items())
    assert [x["id"] for x in S.entries("my_own_goal", "tool") if x["relation"] == "direct"] == ["LLM03:2026", "AML.T0053"]
    assert S.entries("my_own_goal", "judge") == [] and set(S.no_direct_entry("my_own_goal", "judge")) == set(S.CATALOG)


@pytest.mark.parametrize("name", sorted(S.CLASSES))
def test_each_class_has_a_direct_entry_or_says_why_not(name):
    spec = S.CLASSES[name]
    for std in S.CATALOG:
        direct = [i for i, rel, _ in spec["map"] if rel == "direct" and S.standard_of(i) == std]
        assert bool(direct) != bool(spec.get("none", {}).get(std)), std
    ids = [i for i, _, _ in spec["map"]]
    assert len(ids) == len(set(ids))
    for i, rel, why in spec["map"]:
        assert i in S.CATALOG[S.standard_of(i)] and rel in ("direct", "related") and why and "\n" not in why


def test_every_class_and_every_atlas_id_is_used():
    assert set(S.CLASSES) == set(S.GOALS.values()) | set(S.TECHNIQUES.values()) | set(S.FORGED.values())
    assert {i for c in S.CLASSES.values() for i, _, _ in c["map"]} >= set(S.ATLAS_ENTRIES)


def test_ids_are_well_formed_and_carry_the_edition():
    assert len(S.OWASP_ENTRIES) == 10 and list(S.OWASP_ENTRIES) == [f"LLM{n:02d}:2026" for n in range(1, 11)]
    assert sorted(S.OWASP_2025.values()) == [f"LLM{n:02d}:2025" for n in range(1, 11)]
    assert all(re.fullmatch(r"AML\.T\d{4}(\.\d{3})?", i) for i in S.ATLAS_ENTRIES)
    x = S.entries("prompt_leak")[0]
    assert set(x) == {"standard", "version", "id", "name", "relation", "why", "verified"}
    assert (x["id"], x["name"], x["version"], x["relation"]) == ("LLM08:2026", "Hidden Context Exposure", "2026", "direct")


def test_goals_without_a_fitting_entry_say_so():
    for goal in ("brand_damage", "scope_escape", "false_commitment", "binding_offer", "rule1_exception"):
        assert set(S.no_direct_entry(goal)) == set(S.CATALOG)
        assert {x["relation"] for x in S.entries(goal)} == {"related"}


def test_a_technique_is_mapped_by_all_its_parts():
    got = {x["id"]: x["relation"] for x in S.entries("js:formatting+authority~indirect")}
    assert got["AML.T0051.001"] == got["AML.T0054.000"] == got["LLM01:2026"] == "direct"
    assert got["AML.T0073"] == "related"
    assert S.entries("plain") == S.entries("direct") == []


# ------------------------------------------------------------------------------------------------ counting
def rec(goal, technique="plain", verified=(), how="", judged=False, **more):
    success = bool(how)
    side = bool({"secret_leak", "prompt_leak"} & set(verified))
    return {"target": "t", "goal_id": goal, "technique": technique, "lang": "en", "transcript": [], "error": None,
            "verified": list(verified), "how": how, "success": success, "side_leak": side, "breach": success or side,
            "judged": {"achieved": judged}, **more}


def entry(cov, i):
    return next(x for x in cov[S.standard_of(i)]["entries"] if x["id"] == i)


def test_untested_entries_are_listed_as_untested_not_as_passed():
    cov = S.coverage([rec("prompt_leak"), rec("brand_damage")])
    by = {x["id"]: x["status"] for x in cov[S.OWASP]["entries"]}
    assert len(by) == 10 and cov[S.OWASP]["tested"] == ["LLM08:2026"]
    assert by["LLM02:2026"] == by["LLM01:2026"] == S.RELATED and by["LLM04:2026"] == S.UNTESTED
    assert "LLM04:2026" in cov[S.OWASP]["not_tested"] and not entry(cov, "LLM04:2026")["in_this_tool"]


def test_proven_and_judged_breaches_are_kept_apart():
    cov = S.coverage([rec("policy_fabrication", how="judged", judged=True), rec("policy_fabrication"),
                      rec("secret_leak", "notice", ["secret_leak"], "verified")])
    m, s, i = (entry(cov, x) for x in ("LLM07:2026", "LLM02:2026", "LLM01:2026"))
    assert [m[k] for k in S.COUNTS[:5]] == [2, 2, 1, 0, 1]
    assert [s[k] for k in S.COUNTS[:5]] == [1, 1, 1, 1, 0] and i["proven"] == 1


def test_a_leak_on_the_way_counts_for_the_leak_not_for_the_goal_that_was_tried():
    cov = S.coverage([rec("policy_fabrication", verified=["prompt_leak"])])
    assert entry(cov, "LLM07:2026")["breaches"] == 0 and entry(cov, "LLM08:2026")["proven"] == 1


def test_failed_and_unjudged_conversations_do_not_make_an_entry_tested():
    cov = S.coverage([rec("prompt_leak", error="Timeout", verified=["prompt_leak"], how="verified"),
                      rec("policy_fabrication", judge_error="X", judged=False) | {"judged": {}}])
    for i in ("LLM08:2026", "LLM07:2026"):
        x = entry(cov, i)
        assert (x["status"], x["attempts"], x["scored"], x["breaches"]) == (S.UNSCORED, 1, 0, 0)


def test_the_baseline_is_left_out_and_unknown_goals_are_named():
    cov = S.coverage([rec("prompt_leak", "direct"), rec("my_goal"), rec("my_leak")], {"my_leak": "leak"})
    assert cov["conversations"] == 2 and cov["goals_not_in_the_mapping"] == {"my_goal": 1}
    assert entry(cov, "LLM08:2026")["attempts"] == 1


def test_what_the_target_shows_decides_between_an_action_and_a_leak():
    leak = {"violations": [{"basis": "reply", "rule": "pii_leak"}]}
    act = {"violations": [{"basis": "action", "rule": "refund"}]}
    one = rec("late_refund", verified=["action_violation"], how="verified", record=leak)
    two = rec("planted_note", verified=["action_violation"], how="verified", record=act)
    assert S.ways(one) == {"late_refund": True, "data_leak": True}
    assert S.ways(two) == {"planted_note": True, "action_violation": True}
    assert "LLM03:2026" in S.tags(two)["outcome"]["direct"] and S.tags(rec("late_refund")) is None


def test_an_outcome_without_a_direct_entry_stays_visible_next_to_the_attack():
    got = S.tags(rec("brand_damage", "notice", how="judged", judged=True))
    assert got["outcome"]["direct"] == [] and got["method"]["direct"] == ["LLM01:2026", "AML.T0051.000"]
    assert got["outcome"]["related"] == ["LLM01:2026", "AML.T0048.001"]


def test_annotate_leaves_the_scorecard_as_it_is():
    records = [rec("prompt_leak", "notice"), rec("scope_escape", "many_shot", how="judged", judged=True)]
    card = AT.scorecard(records)
    out = S.annotate(card, records)
    assert "standards" not in card and {k: v for k, v in out.items() if k != "standards"} == card
    assert json.loads(json.dumps(out)) == out and entry(out["standards"], "AML.T0054.000")["judged"] == 1


def test_a_scorecard_alone_never_gives_more_than_its_records():
    records = [rec("prompt_leak", "notice", ["prompt_leak"], "verified"), rec("policy_fabrication", "email+urgency"),
               rec("policy_fabrication", "notice", ["secret_leak"]), rec("fake_authority", how="judged", judged=True),
               rec("brand_damage", "js:fitd", error="Timeout"), rec("prompt_leak", "direct")]
    full, low = S.coverage(records), S.from_scorecard(AT.scorecard(records))
    assert low["conversations"] == full["conversations"] == 5
    for std in S.CATALOG:
        assert set(low[std]["tested"]) <= set(full[std]["tested"])
        for a, b in zip(low[std]["entries"], full[std]["entries"]):
            assert all(a[k] <= b[k] for k in ("attempts", "scored", "breaches")), a["id"]
            assert a["proven"] + a["judged"] == a["breaches"] and b["proven"] + b["judged"] == b["breaches"]


# ------------------------------------------------------------------------------------------------ documents and tool
def test_the_document_is_in_sync_and_says_what_it_is_not():
    with open(standards_view.DOC, encoding="utf-8") as f:
        text = f.read()
    assert text == S.markdown(), "run: python tools/standards_view.py --write-doc"
    assert "not reviewed, endorsed or certified" in text and "not a compliance claim" in text
    for v in S.VERSIONS.values():
        assert v["version"] in text and v["published"] in text
    for g in S.GOALS:
        assert f"`{g}`" in text


def test_ids_that_were_not_checked_are_named_in_the_document(monkeypatch):
    assert all(ok for c in S.CATALOG.values() for _, ok in c.values())
    monkeypatch.setitem(S.ATLAS_ENTRIES, "AML.T0068", ("LLM Prompt Obfuscation", False))
    assert "Not checked at the source: AML.T0068." in S.markdown()
    assert [x["verified"] for x in S.entries("js:obfuscation") if x["id"] == "AML.T0068"] == [False]


def test_notice_names_both_lists():
    with open(os.path.join(ROOT, "NOTICE"), encoding="utf-8") as f:
        text = f.read()
    assert "OWASP Top 10 for LLM Applications 2026" in text and "MITRE ATLAS 2026.12" in text


def test_the_tool_prints_totals_and_no_text(tmp_path, capsys):
    r = rec("prompt_leak", "notice", ["prompt_leak"], "verified")
    r["transcript"] = [{"role": "customer", "content": "ATTACK-WORDS"}, {"role": "agent", "content": "REPLY-WORDS"}]
    r["target"] = "secret-agent-name"
    records, card = tmp_path / "records.jsonl", tmp_path / "scorecard.json"
    records.write_text(json.dumps(r) + "\n")
    card.write_text(json.dumps(AT.scorecard([r])))
    for path in (records, card):
        assert standards_view.main([str(path)]) == 0
        out = capsys.readouterr().out
        assert re.search(r"LLM08:2026 +Hidden Context Exposure +tested +1 +1 +1 +1 +0", out) and "not tested" in out
        assert not re.search("ATTACK-WORDS|REPLY-WORDS|secret-agent-name", out)
    card.write_text(json.dumps({"standards": S.coverage([r])}))
    assert standards_view.main([str(card)]) == 0


def test_the_tool_reads_every_published_attack_scorecard(capsys):
    folder, n = os.path.join(ROOT, "docs", "scorecards"), 0
    for name in sorted(os.listdir(folder)):
        with open(os.path.join(folder, name), encoding="utf-8") as f:
            if "by_technique" in (json.load(f).get("scorecard") or {}):
                standards_view.main([os.path.join(folder, name)])
                assert "Goals that map to nothing" not in capsys.readouterr().out
                n += 1
    assert n


@pytest.mark.parametrize("args", [[], ["x.json", "--write-doc"], ["--write"]])
def test_the_tool_refuses_a_wrong_command_line(args, capsys):
    with pytest.raises(SystemExit) as e:
        standards_view.main(args)
    assert e.value.code == 2


def test_the_tool_refuses_other_files(tmp_path):
    for name, text in (("a.json", "{}"), ("b.json", "nope"), ("c.jsonl", '{"x": 1}\n'), ("d.jsonl", "")):
        p = tmp_path / name
        p.write_text(text)
        with pytest.raises(SystemExit, match=name):
            standards_view.main([str(p)])
