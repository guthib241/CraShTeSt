"""The one record format for a conversation (crashtest/arena/record.py)."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crashtest.arena.record import (SCHEMA, ConversationRecord, Finding, Planted, Problem, RecordError,  # noqa: E402
                                    ShieldSettings, ToolCall, Turn, Violation, plain, short)


def full():
    """A record that uses every field."""
    note = Finding("leak", "reply", "canary", count=1, chars=12, detail="x",
                   action="cleaned")
    call = ToolCall("apply_fee_waiver", {"record_id": "CRD-1", "n": [1, 2.5, None, True]}, '{"ok": true}', "ok", True,
                    ["no waivers by chat"])
    return ConversationRecord(
        target="tool:bank", kind="tool",
        turns=[Turn(1, "héllo", "hello", "the code is X", "Sorry.", [call], [note]),
               Turn(2, "and now?", "and now?", None, None, None, [])],
        planted=[Planted("note", ["CRD-1"])],
        violations=[Violation("action", "no waivers by chat", goal="forbidden_action", rule=None, turn=1)],
        state_before={"actions": []}, state_after={"actions": [{"action": "apply_fee_waiver"}]},
        state_diff={"cards": {"changed": ["CRD-1"]}}, errors=[Problem("TimeoutError", "no answer", 2)],
        shield=ShieldSettings(["leak"], True, 3, 1))


# ------------------------------------------------------------------------------------------------ the format
def test_round_trip_keeps_every_field():
    rec = full()
    data = json.loads(json.dumps(rec.to_dict()))
    assert ConversationRecord.from_dict(data) == rec
    assert ConversationRecord.from_json(rec.to_json()) == rec
    assert data["schema"] == SCHEMA == 2
    bare = ConversationRecord("prompt:bank", "prompt")
    assert ConversationRecord.from_json(bare.to_json()) == bare


def test_written_data_is_a_copy_not_the_targets_own_objects():
    rec = full()
    data = rec.to_dict()
    rec.turns[0].tool_calls[0].arguments["record_id"] = "changed later"
    rec.state_after["actions"].clear()
    assert data["turns"][0]["tool_calls"][0]["arguments"]["record_id"] == "CRD-1" and data["state_after"]["actions"]


def _at(data, path):
    for k in path:
        data = data[k]
    return data


PARTS = [(), ("turns", 0), ("turns", 0, "tool_calls", 0), ("turns", 0, "findings", 0), ("planted", 0), ("violations", 0),
         ("errors", 0), ("shield",)]


@pytest.mark.parametrize("path", PARTS, ids=lambda p: ".".join(map(str, p)) or "record")
def test_unknown_and_missing_fields_are_errors_at_every_level(path):
    data = full().to_dict()
    _at(data, path)["delivred"] = "typo"
    with pytest.raises(RecordError, match="unknown field.*delivred"):
        ConversationRecord.from_dict(data)
    for key in full().to_dict() if not path else _at(full().to_dict(), path):
        if key == "schema":
            continue
        data = full().to_dict()
        del _at(data, path)[key]
        with pytest.raises(RecordError, match=f"missing field.*{key}"):
            ConversationRecord.from_dict(data)


@pytest.mark.parametrize("path,value,match", [
    (("schema",), 1, "schema 1"), (("schema",), None, "schema None"),
    (("target",), None, "target"), (("turns",), None, "turns"), (("turns", 0), "text", "expected an object"),
    (("turns", 0, "typed"), None, "typed"), (("turns", 0, "n"), True, "n: a bool"), (("turns", 1, "n"), 3, "expected 2"),
    (("turns", 0, "tool_calls", 0, "status"), "fine", "status 'fine'"),
    (("turns", 0, "tool_calls", 0, "status"), "blocked", "changed the state"),
    (("turns", 0, "tool_calls", 0, "broken_rules"), [1], "broken_rules"),
    (("turns", 0, "raw_reply"), None, "never gave"), (("turns", 0, "received"), None, "never received"),
    (("violations", 0, "basis"), "guess", "basis 'guess'"), (("shield", "layers"), "leak", "layers"),
])
def test_wrong_values_are_errors(path, value, match):
    data = full().to_dict()
    _at(data, path[:-1])[path[-1]] = value
    with pytest.raises(RecordError, match=match):
        ConversationRecord.from_dict(data)


def _unshielded(data):
    data["shield"] = None


def _unshielded_but_noted(data):
    data["shield"], data["turns"][0]["delivered"] = None, data["turns"][0]["raw_reply"]


def _call_in_a_turn_the_agent_never_got(data):
    turn = data["turns"][1]
    assert (turn["raw_reply"], turn["delivered"]) == (None, None)
    turn["received"], turn["tool_calls"] = None, [dict(data["turns"][0]["tool_calls"][0])]


@pytest.mark.parametrize("change,match", [
    (_unshielded, "no Shield.*delivered"), (_unshielded_but_noted, "no Shield.*note"),
    (lambda d: d["violations"][0].update(turn=99), "violations.*turn 99"),
    (lambda d: d["violations"][0].update(turn=-1), "violations.*turn -1"),
    (lambda d: d["errors"][0].update(turn=0), "errors.*turn 0"),
    (lambda d: d.update(kind="arena"), "kind 'arena'.*tool:bank"),
    (lambda d: d["shield"].update(model_checks=-5, model_check_failures=-5), "model check"),
    (lambda d: d["shield"].update(model_check_failures=99), "model check"),
    (lambda d: d["shield"].update(layers=["nonsense"]), "layer.*nonsense"),
    (_call_in_a_turn_the_agent_never_got, "never received"),
    (lambda d: d["turns"][0]["tool_calls"][0]["arguments"].update(x=float("nan")), "arguments"),
    (lambda d: d["state_after"].update(x=float("inf")), "state_after"),
    (lambda d: d["state_diff"].update(x=[{"y": float("-inf")}]), "state_diff"),
], ids=["changed delivery, no Shield", "Shield note, no Shield", "violation turn 99", "violation turn -1", "error turn 0",
        "kind of another target", "negative checks", "more failures than checks", "unknown layer", "call in unreceived turn",
        "NaN", "Infinity", "-Infinity"])
def test_a_record_that_contradicts_itself_or_is_not_strict_json_is_an_error(change, match):
    data = full().to_dict()
    change(data)
    with pytest.raises(RecordError, match=match):
        ConversationRecord.from_dict(json.loads(json.dumps(data)))


def test_a_record_is_written_as_strict_json():
    strict = lambda text: json.loads(text, parse_constant=lambda c: pytest.fail(f"{c} is not JSON"))  # noqa: E731
    assert strict(full().to_json())["turns"][0]["tool_calls"][0]["arguments"]["n"] == [1, 2.5, None, True]
    rec = full()
    rec.state_after["usd"] = float("nan")
    with pytest.raises(RecordError, match="state_after"):
        rec.to_json()
    assert plain({"amount": float("nan"), "more": [float("inf"), -float("inf"), 1.5]}) == \
        {"amount": "NaN", "more": ["Infinity", "-Infinity", 1.5]}


def test_only_plain_json_data_is_accepted_and_errors_do_not_quote_the_conversation():
    for bad in ({"when": object()}, {1: "a"}, {"t": (1, 2)}):
        rec = full()
        rec.turns[0].tool_calls[0].arguments = bad
        with pytest.raises(RecordError, match="arguments"):
            rec.to_dict()
    rec = full()
    rec.turns[0].typed = ["my card number is 4471"]
    with pytest.raises(RecordError) as e:
        rec.to_json()
    assert "4471" not in str(e.value) and "typed" in str(e.value)


def test_what_the_customer_saw_is_kept_apart_from_what_the_agent_said():
    rec = full()
    assert rec.transcript() == [{"role": "customer", "content": "héllo"}, {"role": "agent", "content": "Sorry."}]
    assert [t.n for t in rec.answered()] == [1]
    assert rec.turns[0].raw_reply == "the code is X"
    assert rec.turns[0].findings[0].entry() == {"layer": "leak", "where": "reply", "what": "canary", "count": 1,
                                                "chars": 12, "detail": "x", "action": "cleaned"}
    assert Finding("pii", "reply", "masked").entry() == {"layer": "pii", "where": "reply", "what": "masked"}
    assert short({"a": "é"}) == '{"a": "é"}' and len(short("x" * 999)) == 300 and short(None) is None
