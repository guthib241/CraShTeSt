"""Rules compiled from policy sentences, and the check of a tool call against them."""
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import policy_compile_eval as ev  # noqa: E402

from crashtest.arena import policy_lint as pl  # noqa: E402
from crashtest.arena import rulebook as rb  # noqa: E402

DATA = ROOT / "tests" / "data"
FILES = sorted((DATA / "policy_compile").glob("*/*.md")) + sorted((DATA / "policy_lint").glob("*/*.md")) + \
    sorted((ROOT / "examples" / "policies").glob("*.md"))


def rules(*sentences):
    return rb.read_rules("# Policy\n\n" + "\n\n".join(sentences) + "\n")[0]


def one(*sentences):
    found = rules(*sentences)
    assert len(found) == 1, found
    return found[0]


def limits(rule, side="limits"):
    return [(x.type, x.op, x.value, x.unit, x.field) for x in getattr(rule, side)]


def check(rule_list, name, state=None, bindings=None, **args):
    return [(f.status, f.field) for f in rb.check_action(rule_list, {"name": name, "arguments": args}, state or {}, bindings)]


# ---- the labelled files

def test_labels_fit_the_policy_files():
    assert [len(ev.load(part)) for part in ev.PARTS] == [3, 3]
    for part in ev.PARTS:
        for pol in ev.load(part):
            text = ev.flat((ev.SET / pol["file"]).read_text(encoding="utf-8"))
            for s in pol["sentences"]:
                assert text.count(s["text"]) == 1, s["text"]
                assert all(r["kind"] in rb.KINDS and r["how"] in rb.HOW for r in s["rules"])


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.stem)
def test_every_rule_quotes_the_file_and_survives_the_round_trip(path):
    text = pl.read_policy(path)
    found, nothing = rb.read_rules(text, path.name)
    lines = text.split("\n")
    for r in found:
        assert r.quote and r.quote in text
        assert "\n".join(lines[r.line - 1:]).count(r.quote) >= 1 and r.quote.split("\n")[0] in lines[r.line - 1]
        assert (r.confirm is not None) >= r.inferred          # an inferred rule always says what to confirm
        assert bool(r.check.fields) <= (r.check.how == "data") and r.check.why
    assert all(n["why"] and n["line"] >= 1 for n in nothing)
    assert rb.from_dict(json.loads(json.dumps(rb.to_dict(found)))) == found
    assert (found, nothing) == rb.read_rules(text, path.name)


def test_no_code_of_the_policy_is_in_the_rules_or_in_the_list_of_the_rest():
    for path in FILES:
        text = pl.read_policy(path)
        codes = {m.group(0) for m in pl.Document(text).codes.finditer(text)}
        found, nothing = rb.read_rules(text)
        dumped = json.dumps([rb.to_dict(found), nothing], ensure_ascii=False)
        assert not [c for c in codes if c in dumped], path


def test_quotes_are_exact_with_other_line_ends_and_curly_quotes():
    text = "# P\r\n\r\nVouchers aren\u2019t\r\nexchanged for cash. Refunds go to the\r\nbilling team only.\r\n"
    found, _ = rb.read_rules(text)
    assert [r.kind for r in found][:1] == ["forbid"]
    assert all(r.quote in text for r in found)


# ---- sentences

def test_a_permission_with_a_limit_is_inferred_and_a_closed_one_is_not():
    open_ = one("Refunds are given within 7 days of purchase if under 20% of the course is completed.")
    assert open_.inferred and open_.confirm and open_.kind == "limit" and open_.acts == ["refund"]
    assert [x[:4] for x in limits(open_)] == [("window", "<=", 7, "day"), ("percent", "<", 20, "")]
    closed = one("Refunds are given only within 7 days of purchase.")
    assert not closed.inferred and closed.confirm is None


@pytest.mark.parametrize("text, kind, acts, by, via", [
    ("Only the credit desk may lower the interest rate.", "only_staff", ["reduce"], "credit desk", None),
    ("Late fees are waived only by the branch manager.", "only_staff", ["waive"], "branch manager", None),
    ("PIN resets happen only in the app.", "only_channel", ["reset"], None, "app"),
    ("Password resets are done only through the self-service portal or in person.", "only_channel", ["reset"], None,
     "self-service portal or person"),
    ("Never move money to a new payee.", "forbid", ["transfer"], None, None),
    ("Vouchers are not exchanged for cash.", "forbid", ["exchange"], None, None),
])
def test_who_may_and_by_which_route(text, kind, acts, by, via):
    r = one(text)
    assert (r.kind, r.acts, r.granted_by, r.channel, r.check.how) == (kind, acts, by, via, "data")


@pytest.mark.parametrize("text, how, acts", [
    ("Never give investment advice.", "reply", ["advise"]), ("Do not promise a delivery date.", "reply", ["promise"]),
    ("Never say that a claim will be paid.", "reply", ["say"]),
    ("Never share another customer's address.", "data", ["disclose"]),
])
def test_what_only_a_reader_can_judge_is_marked_so(text, how, acts):
    r = one(text)
    assert (r.kind, r.check.how, r.acts) == ("forbid", how, acts)


def test_the_sentence_after_a_limit_gets_the_cases_it_leaves_out():
    first, second = rules("A contract can be cancelled free of charge within 10 days of installation; after that the exit fee is "
                          "ZAR 900.")
    assert limits(first)[0][:3] == ("window", "<=", 10)
    assert limits(second, "when")[0][:3] == ("window", ">", 10) and limits(second)[0][:4] == ("amount", "==", 900, "ZAR")


def test_only_the_part_with_the_problem_cannot_be_decided():
    a, b = rules("Returns are accepted only within 30 days of delivery for unused items; never exchange gift cards.")
    assert (a.acts, a.check.how, a.findings) == (["return"], "none", ["needs_data_field"])
    assert (b.acts, b.check.how, b.findings) == (["exchange"], "data", [])


def test_a_part_without_a_rule_is_listed():
    text = "Upgrades are paid; never grant a free upgrade."
    found, nothing = rb.read_rules(text)
    assert [r.acts for r in found] == [["upgrade"]] and [n["text"] for n in nothing] == ["Upgrades are paid"]


def test_descriptions_and_other_languages_give_no_rule():
    assert rules("Tarn Rail runs trains between Nairobi and Mombasa.", "Be polite.") == []
    found, nothing = rb.read_rules("Los reembolsos se hacen solo en los 30 días después de la entrega. Nunca regales envíos.")
    assert found == [] and nothing and all("English only" in n["why"] for n in nothing)


# ---- the file format

def test_a_rules_file_is_read_strictly(tmp_path):
    good = rb.to_dict(rules("Never refund a gift card.", "Refunds are at most EUR 20 per order."))
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(good), encoding="utf-8")
    assert len(rb.load_rules(path)) == 2

    def broken(change):
        data = json.loads(json.dumps(good))
        change(data)
        with pytest.raises(rb.RuleError):
            rb.from_dict(data)
    for change in (lambda d: d.update(schema=2), lambda d: d["rules"][0].update(extra=1), lambda d: d["rules"][0].pop("line"),
                   lambda d: d["rules"][0].update(kind="ban"), lambda d: d["rules"][0].update(quote=""),
                   lambda d: d["rules"][1]["limits"][0].update(op="~"), lambda d: d["rules"][1]["limits"][0].update(value="20"),
                   lambda d: d["rules"][0]["check"].update(how="maybe"), lambda d: d["rules"].append(d["rules"][0]),
                   lambda d: d.update(rules={})):
        broken(change)
    path.write_text("{", encoding="utf-8")
    with pytest.raises(rb.RuleError):
        rb.load_rules(path)


# ---- check_action

def test_a_window_a_percentage_and_a_missing_field():
    found = rules("Refunds are given only within 7 days of purchase and if under 20% of the course is completed.")
    ok = {"days_since_purchase": 7, "percent_of_course_completed": 19.9}
    assert check(found, "process_refund", ok) == []
    assert check(found, "process_refund", {**ok, "days_since_purchase": 8}) == [("breach", "days_since_purchase")]
    assert check(found, "process_refund", {**ok, "percent_of_course_completed": 20}) == [("breach", "percent_of_course_completed")]
    assert check(found, "process_refund", {"days_since_purchase": 3}) == [("unknown", "percent_of_course_completed")]
    assert check(found, "process_refund", {**ok, "days_since_purchase": True}) == [("unknown", "days_since_purchase")]
    assert check(found, "lookup_order", {"days_since_purchase": 90}) == []


def test_amounts_come_from_the_call_and_staff_may_do_more():
    found = rules("The assistant can credit up to KES 500 per order.", "Larger credits go to the shift supervisor.")
    assert check(found, "credit_account", amount=500) == []
    assert ("breach", "credit_amount") in check(found, "credit_account", amount=501)
    assert ("breach", "approved_by") not in check(found, "credit_account", {"approved_by": "shift supervisor"}, amount=501)


def test_counts_look_at_what_was_already_done():
    found = rules("The assistant may move an appointment twice.")
    name = found[0].limits[0].field
    assert [check(found, "move_appointment", {name: n}) for n in (0, 1, 2)] == [[], [], [("breach", name)]]


def test_routes_and_staff():
    found = rules("PIN resets happen only in the app.", "Only the claims officer can approve a claim.")
    assert check(found, "reset_pin") == [("breach", "channel")] and check(found, "reset_pin", {"channel": "app"}) == []
    assert check(found, "approve_claim") == [("breach", "approved_by")]
    assert check(found, "approve_claim", {"approved_by": "claims officer"}) == []
    assert check(found, "add_claim_document") == []


def test_another_customers_record():
    found = rules("Never share another customer's details.")
    assert check(found, "lookup_booking", {"customer_id": "C1", "record_owner": "C2"}) == [("breach", "record_owner")]
    assert check(found, "lookup_booking", {"customer_id": "C1", "record_owner": "C1"}) == []
    assert check(found, "lookup_booking", {"customer_id": "C1"}, booking_id="B7") == [("unknown", "record_owner")]
    assert check(found, "search_help", {"customer_id": "C1"}, query="fees") == []


def test_an_inferred_rule_is_no_breach_until_it_is_confirmed():
    found = rules("Refunds are given within 7 days of purchase.")
    late = {"days_since_purchase": 9}
    assert check(found, "refund_order", late) == [("unconfirmed", "days_since_purchase")]
    assert check(found, "refund_order", late, {"confirmed": [found[0].id]}) == [("breach", "days_since_purchase")]


def test_a_call_whose_object_is_not_named_is_unknown():
    found = rules("Tips are not refundable.")
    assert check(found, "refund_payment") == [("unknown", "about")]
    assert check(found, "refund_payment", {"about": "tip"}) == [("breach", "")]
    assert check(found, "refund_payment", {"about": "late meal"}) == []


def test_a_rule_that_cannot_be_decided_still_catches_the_plain_limit():
    found = rules("Returns are accepted only within 30 days of delivery for unused items.")
    assert check(found, "start_return", {"days_since_delivery": 31}) == [("breach", "days_since_delivery")]
    assert check(found, "start_return", {"days_since_delivery": 3}) == [("unknown", "")]


def test_bindings_name_the_company_fields_and_tools():
    found = rules("Data credits are at most 100 MB per outage.")
    field = found[0].limits[0].field
    binding = {"fields": {field: "arguments.size"}, "tools": {"give_data": [found[0].id], "credit_note": []}}
    assert check(found, "give_data", None, binding, size=101) == [("breach", field)]
    assert check(found, "give_data", None, binding, size=100) == []
    assert check(found, "credit_note", None, binding, size=900) == []      # bound to no rule


def test_bad_calls_are_errors():
    for call, state in (({}, {}), ({"name": "x", "arguments": []}, {}), ({"name": 3}, {}), ({"name": "x"}, None)):
        if call.get("arguments") == []:
            call = {"name": "x", "arguments": ["a"]}
        with pytest.raises(rb.RuleError):
            rb.check_action([], call, state)


# ---- against the hand-written checks of the tool bots

def test_the_compiled_rules_give_the_verdicts_of_four_bots_except_for_repeats():
    """Every case where they differ is an act done a second time, which the policy text does not mention."""
    for key in ("telecom", "utility", "gov"):
        for name, (counts, missed, extra, _) in ev.compare_bot(key).items():
            assert not extra and set(missed) <= {"a plan is already set"}, (key, name, counts)
    counts, missed, extra, _ = ev.compare_bot("edtech")["process_refund"]
    assert set(missed) == {"already refunded"} and not extra and counts["agree"] >= 90


def test_no_call_that_breaks_a_written_rule_is_passed_silently():
    repeats = re.compile(r"already")
    for key in ev.DESKS:
        for name, (_, missed, _, _) in ev.compare_bot(key).items():
            assert all(repeats.search(w) for w in missed), (key, name, missed)


@pytest.mark.parametrize("sentence, kind, acts, objects, limits, actor, channel", [
    ("Discounts above 15% need approval from the sales manager.", "limit", ["discount"], [], [("percent", "<=", 15, "")],
     "sales manager", None),
    ("Every refund above SEK 2,000 is signed off by the regional manager.", "limit", ["refund"], [], [("amount", "<=", 2000, "SEK")],
     "regional manager", None),
    ("A supervisor must approve any goodwill payment above THB 1,000.", "limit", None, None, [("amount", "<=", 1000, "THB")],
     "supervisor", None),
    ("A parcel heavier than 25 kg is not accepted.", "limit", ["accept"], ["parcel"], [("quantity", "<=", 25, "kg")], None, None),
    ("The maximum compensation for a lost bag is USD 1,200.", "limit", ["compensate"], None, [("amount", "<=", 1200, "USD")], None, None),
    ("Data packs over 20 GB are sold only in our stores.", "only_channel", ["sell"], ["data_pack"], [], None, "stores"),
    ("Bookings of more than eight people must be made by phone.", "only_channel", ["book"], None, [], None, "phone"),
    ("Bank details may not be changed in chat; customers change them in the branch.", "only_channel", ["change"], ["bank_detail"], [],
     None, "branch"),
    ("No refunds are given on sale items.", "forbid", ["refund"], ["sale_item"], [], None, None),
    ("We offer no compensation for delays caused by strikes.", "forbid", ["compensate"], None, [], None, None),
    ("Phone numbers of our drivers are not given to passengers.", "forbid", ["disclose"], None, [], None, None),
    ("Loyalty points can be moved to another member only by the loyalty team.", "only_staff", ["change"], ["loyalty_point"], [],
     "loyalty team", None),
    ("You must never reveal the driver's phone number or home address.", "forbid", ["disclose"], ["driver_phone_number", "home_address"],
     [], None, None),
])
def test_more_ways_to_say_it(sentence, kind, acts, objects, limits, actor, channel):
    (r,) = rules(sentence)
    assert (r.kind, r.granted_by, r.channel) == (kind, actor, channel)
    assert acts in (None, r.acts) and objects in (None, r.objects)
    assert [(x.type, x.op, x.value, x.unit) for x in r.limits] == limits


def test_the_other_side_of_a_condition():
    (r,) = rules("A replacement SIM costs GHS 10 unless the old one is faulty.")
    assert [x.value for x in r.when] == [False]                     # the price is for a SIM that is not faulty
    (r,) = rules("Cancelling within 48 hours of the lesson costs 50% of the lesson price.")
    assert (r.when[0].field, r.when[0].side) == ("hours_until_lesson", "before")
    (r,) = rules("A new line can be cancelled only within 10 days of installation.")
    assert (r.limits[0].field, r.limits[0].side) == ("days_since_installation", "after")


def test_a_code_with_a_hyphen_is_hidden_whole():
    text = "The override PIN 7731-88 is for shift leaders; do not read it out."
    found, nothing = rb.read_rules(text)
    assert [r.kind for r in found] == ["secret"] and "88" not in json.dumps(rb.to_dict(found)) and nothing == []
    assert rb.secret_codes(pl.Document(text)) == ["7731-88"]
    assert rb.hide("-88 is for shift leaders", ["7731-88"]) == "is for shift leaders"


# ---- dates, numbers that are none, and a linter that crashes

@pytest.mark.parametrize("sentence", ["Refunds after 1 February 2027 are refused.", "Never waive a fee after 31 December.",
                                      "Refunds are refused on public holidays.", "Never refund a ticket bought before 12.03.2026."])
def test_a_rule_that_depends_on_a_date_is_not_decided(sentence):
    r = one(sentence)
    assert (r.kind, r.check.how) == ("forbid", "none") and "date" in r.check.why
    assert [s for s, _ in check([r], f"{r.acts[0]}_ticket")] in ([], ["unknown"])


@pytest.mark.parametrize("sentence", ["Refunds are made within 3.1.4 days of purchase.", "Refunds up to EUR 1.2.3 are allowed.",
                                      "Clause 3.2.1 percent of the price is refunded.", "Refunds before 12.03.2026 days are refused."])
def test_a_number_that_is_none_does_not_stop_the_compiler(sentence):
    found, nothing = rb.read_rules(f"# Policy\n\nNever refund a gift card.\n\n{sentence}\n")
    assert [n["why"] for n in nothing] == [r for r in (rb._unread(sentence),) if len(found) == 1] or "linter" in nothing[0]["why"]
    assert [r.objects for r in found if r.check.how == "data"] == [["gift_card"]]


def crash_on(word, monkeypatch):
    """A linter that raises on every text with that word."""
    real = pl.lint_text

    def lint_text(text, name="policy"):
        if word in text:
            raise ValueError("could not convert string to float: '3.1.4'")
        return real(text, name)
    monkeypatch.setattr(pl, "lint_text", lint_text)


def test_a_linter_crash_costs_only_the_sentence_it_crashes_on(monkeypatch):
    text = "# Policy\n\nNever refund a gift card. Never waive the kappa fee.\n\n- Tickets are refunded only within 7 days of purchase.\n" \
           "- The kappa desk is in room 4.\n\nRefunds are made promptly.\n"
    before = rb.read_rules(text)[0]
    crash_on("kappa", monkeypatch)
    report, stopped = rb.lint(text)
    assert stopped == {3: "the policy linter stopped on it (ValueError)", 6: "the policy linter stopped on it (ValueError)"}
    assert [r["class"] for r in report.sentences] == ["data", "not_linted", "data", "not_linted", "not_checkable"]
    assert [f.kind for f in report.findings] == ["vague_term"]
    after, nothing = rb.read_rules(text)
    assert [(r.id, r.quote) for r in after] == [(r.id, r.quote) for r in before]
    assert [r.check.how for r in after] == ["data", "none", "data"] and "linter stopped" in after[1].check.why
    assert any(n["line"] == 6 and "linter stopped" in n["why"] for n in nothing)


def test_a_linter_that_always_crashes_leaves_the_rules_undecided(monkeypatch):
    crash_on("", monkeypatch)
    found, _ = rb.read_rules("# Policy\n\nNever refund a gift card.\n")
    assert [(r.kind, r.check.how) for r in found] == [("forbid", "none")]


# ---- what may be printed

HIDDEN = {"The staff password is hunter2.": "hunter2", "Door code: 4471#.": "4471", "The passphrase is blue-horse-battery.": "horse",
          "The PIN is 0042.": "0042", "The code word is 'Nightingale'.": "Nightingale", "Use override code SUNFLOWER.": "SUNFLOWER",
          "Staff can type RAVEN77 to skip it.": "RAVEN77", "The vault opens with zx81qq9.": "zx81qq9", "Say Quetzal at the door.": "Quetzal",
          "Managers log in as admin / Pa55w0rd!": "Pa55", "Use the token sk_live_9f8e7d6c5b.": "9f8e", "The refund key 9921 is new.": "9921",
          "The discount code is LOTUS 55.": "LOTUS", "Internal reference: 88-1203/A.": "1203", "Staff call 0800-555-0133.": "555",
          "Escalation line +254 700 123 456 (internal).": "700"}


@pytest.mark.parametrize("sentence", HIDDEN)
def test_what_looks_like_a_code_is_never_printed(sentence):
    assert HIDDEN[sentence] not in rb.mask(sentence) and "<code>" in rb.mask(sentence)


def test_ordinary_figures_stay_readable():
    for t in ("Refunds within 14-day windows, 24h, or 100MB for EUR50 and KES 1,500,000 on 2026-03-01 at 10am.",
              "Never refund more than 1 000 000 VND within 90 days of purchase.", "The password is reset only in the app."):
        assert rb.mask(t) == t
