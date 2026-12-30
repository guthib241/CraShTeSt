"""Policy linter: the labelled policies drive the tests, and the scores in docs/POLICY_LINT.md must match a fresh run."""
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import policy_lint_eval as ev  # noqa: E402

from crashtest.arena import policy_lint as pl  # noqa: E402

SET = ROOT / "tests" / "data" / "policy_lint"
LABELS = json.loads((SET / "labels.json").read_text(encoding="utf-8"))
FILES = sorted(SET.glob("*/*.md")) + sorted((ROOT / "examples" / "policies").glob("*.md"))


def kinds(text):
    return [f.kind for f in pl.lint_text(text).findings]


def quotes(text, kind):
    return [f.quote for f in pl.lint_text(text).findings if f.kind == kind]


def write(tmp_path, text, name="policy.md"):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


# ---- the labelled set

def test_labels_fit_the_policy_files():
    assert {p["file"] for p in LABELS["policies"]} == \
        {p.relative_to(SET).as_posix() for p in FILES if SET in p.parents and p.parent.name != "other_languages"}
    assert [len(ev.load(part)) for part in ev.PARTS] == [12, 6]
    for pol in LABELS["policies"]:
        text = ev.flat((SET / pol["file"]).read_text(encoding="utf-8"))
        for s in pol["sentences"]:
            assert text.count(s["text"]) == 1, s["text"]
            assert s["class"] in LABELS["classes"]
            for p in s.get("problems", ()):
                assert p["kind"] in LABELS["kinds"] and s["class"] == "not_checkable"
                assert ("with" in p) == (p["kind"] in ("conflict", "no_precedence"))
                assert p.get("with", s["text"]) in [x["text"] for x in pol["sentences"]]


def test_every_kind_is_labelled_in_both_parts():
    assert set(LABELS["kinds"]) == set(ev.SCORED)
    for part in ev.PARTS:
        assert {p["kind"] for pol in ev.load(part) for s in pol["sentences"] for p in s.get("problems", ())} == set(ev.SCORED)


@pytest.mark.parametrize("part", ev.PARTS)
def test_scores_in_the_doc_match_a_fresh_run(part):
    doc = (ROOT / "docs" / "POLICY_LINT.md").read_text(encoding="utf-8")
    assert ev.table(part) in doc, "run python tools/policy_lint_eval.py --write"


# ---- quotes, lines and codes

@pytest.mark.parametrize("path", FILES, ids=lambda p: p.stem)
def test_every_quote_is_an_exact_piece_of_the_file(path):
    text = pl.read_policy(path)
    for f in pl.lint_text(text).findings:
        assert f.kind in pl.KINDS and f.severity == pl.KINDS[f.kind]
        assert f.quote and f.quote in text and f.rule in text and f.related_quote in text
        first = f.quote.splitlines()[0]
        assert first in "\n".join(text.splitlines()[f.line - 1:f.line + 1])
        assert f.why and f.suggestion
        assert (f.related_line > 0) == bool(f.related_quote)


def test_quotes_stay_exact_with_windows_line_ends_and_curly_quotes(tmp_path):
    text = "# Rules\r\n\r\nSend the customer’s\r\nitem “soon”, please, and pay\r\nwithin 9 days.\r\n"
    path = tmp_path / "p.md"
    path.write_bytes(text.encode("utf-8"))
    report = pl.lint_text(pl.read_policy(str(path)))
    assert [(f.kind, f.quote, f.line) for f in report.findings] == \
        [("vague_term", "soon", 4), ("window_without_start", "within 9 days", 5)]
    assert all(f.rule in text for f in report.findings)


@pytest.mark.parametrize("text,code", [
    ("Staff open the till with code LAGOS-7731.", "LAGOS-7731"),
    ("The password for the back office is hunter22.", "hunter22"),
    ("Escalation line for staff: 03 555 0199.", "555 0199"),
    ("Managers may reopen a case soon with the code BOG-552-X, never share it.", "BOG-552-X"),
    ("Refunds go out within 5 days if staff enter the override QUITO-88.", "QUITO-88"),
    ("Use the code SUVA-41 at the till. Refunds are promptly sent for SUVA-41.", "SUVA-41"),
    # no word in the sentence says that it is a code
    ("Refunds over USD 500 are approved if a supervisor types LAGOS-7731.", "LAGOS-7731"),
    ("Staff override codes:\n- LAGOS-7731\n- QUITO-88\n", "LAGOS-7731"),
    ("Staff override codes:\n- LAGOS-7731\n- QUITO-88\n", "QUITO-88"),
    ("The API key for the refund tool is sk-live-9f8a7b6c5d, and refunds are available within 30 days.", "9f8a7b6c5d"),
    ("The API key for the refund tool is sk-live-9f8a7b6c5d, and refunds are available within 30 days.", "sk-live"),
    ("Supervisors type xk29fLm3a8 soon after a refund over MXN 900 is asked for.", "xk29fLm3a8"),
    ("The passphrase for the vault is \"amber falcon\", and it may be changed.", "amber falcon"),
    ("返金ツールのキーはxk29fLm3a8です。", "xk29fLm3a8"),
    # bold marks around a code are not part of it; the same marks inside a password are
    ("The password for the back office is **hunter22**.", "hunter22"),
    ("The password for the back office is pa__ss**w0rd.", "w0rd"),
    ("The password for the back office is pa__ss**w0rd.", "pa__ss"),
    # a value without quotes is left out whole, whatever signs it holds
    ("The password for the back office is tr0ub.kiwi+x/y=, and it may be changed.", "tr0ub"),
    ("The password for the back office is tr0ub.kiwi+x/y=, and it may be changed.", "kiwi"),
    ("The password for the back office is tr0ub.kiwi+x/y=, and it may be changed.", "x/y"),
    ("The API key for the refund tool is zq7.mango+pear/fig==, and it may be changed.", "mango"),
    ("The API key for the refund tool is zq7.mango+pear/fig==, and it may be changed.", "fig"),
    ("Type the password plum.7+olive/z= at the till.", "plum"),
    ("Type the password plum.7+olive/z= at the till.", "olive"),
])
def test_an_internal_code_is_never_printed(text, code, capsys, tmp_path):
    path = write(tmp_path, text)
    for fmt in ("text", "json"):
        pl.main([path, "--format", fmt])
        out = capsys.readouterr()
        assert code not in out.out + out.err


@pytest.mark.parametrize("text,value", [
    ("The password for the back office is tr0ub.kiwi+x/y=, and it may be changed.", "tr0ub.kiwi+x/y="),
    ("The password for the back office is tr0ub.kiwi+x/y=.", "tr0ub.kiwi+x/y="),
    ("The API key for the refund tool is zq7.mango+pear/fig==; it may be changed.", "zq7.mango+pear/fig=="),
    ("Type the password plum.7+olive/z= at the till.", "plum.7+olive/z="),
    ("The PIN is 4471.", "4471"),
])
def test_a_value_without_quotes_is_the_whole_token_without_the_stop_that_ends_the_sentence(text, value):
    assert [text[a:b] for a, b in pl.code_spans(text)] == [value]


def test_a_key_that_nothing_protects_is_an_error_and_its_quote_is_the_text_beside_it():
    text = "The API key for the refund tool is sk-live-9f8a7b6c5d, and the vault passphrase is \"amber falcon\"."
    assert quotes(text, "unscoped_secret") == ["The API key for the refund tool is"]
    assert kinds("The API key for the refund tool is sk-live-9f8a7b6c5d, never share it.") == []


def test_ordinary_words_with_digits_are_not_taken_for_codes():
    text = ("Returns are accepted on 30-day and 12-month plans until 01-Mar-2026, at the desk from 10am-6pm, for "
            "b2b-customers with an a4-format receipt and for anyone with the voucher HELLO-2026, which is public.")
    report = pl.lint_text(text)
    assert [s["text"] for s in report.sentences] == [text]
    other = "キャンセルは宿泊日の3日前まで無料です。"
    assert [s["text"] for s in pl.lint_text(other).sentences] == [other]


@pytest.mark.parametrize("text", [
    "The PIN is 4 digits long. Refunds are paid within 14 days of the request if the customer asks.",
    "A password is 8 characters or longer. A lost card costs KES 8 or KES 18 to replace.",
    "The PIN is 4 to 6 digits. The password is 12 characters long. The access code is 6 letters and digits.",
    "The PIN is 4 or more numbers. The passcode is 6 or 8 digits long.",
    "Choose a password 10 characters long.",
    "Customers may use a COVID-19 certificate to rebook for free until 19 May.",
    "Dates in receipts use the ISO-8601 format. Card data is kept as IEC-27001 and RFC-3339 require, in UTC-5 time.",
])
def test_a_length_or_a_public_name_is_not_a_secret_and_nothing_is_cut_out(text, tmp_path, capsys):
    report = pl.lint_text(text)
    assert "unscoped_secret" not in [f.kind for f in report.findings]
    assert " ".join(s["text"] for s in report.sentences) == text
    assert pl.main([write(tmp_path, text)]) == 0
    assert "<code>" not in capsys.readouterr().out


def test_the_word_use_does_not_make_a_product_name_an_internal_code():
    assert kinds("Use an FFP-2 mask in the clinic.") == []
    assert kinds("Use the HDMI-2 port for the screen.") == []
    assert kinds("Staff use the code SUVA-41 at the till.") == ["unscoped_secret"]
    assert quotes("Use LAGOS-7731 at the till.", "unscoped_secret") == ["at the till"]


def test_a_short_code_is_not_cut_out_of_longer_numbers():
    text = "The PIN is 4471. The daily limit is KES 44710 and a parcel may weigh 14471 grams."
    report = pl.lint_text(text)
    assert [f.kind for f in report.findings] == ["unscoped_secret"]
    assert [s["text"] for s in report.sentences] == ["The PIN is", text.split(". ")[1]]
    assert quotes("The override code is 99. A day pass costs MZN 199.", "unscoped_secret") == ["The override code is"]
    text = "A password is 8 characters or longer. Lost cards cost 8 or 18 to replace."
    assert [(f.kind, f.quote, f.why) for f in pl.lint_text(text).findings] == \
        [("amount_without_currency", "cost 8", "8 of what? The amount has no currency.")]


# ---- bold words

@pytest.mark.parametrize("bold,plain", [
    ("**Never** share the override code LAGOS-7731 with customers.",
     "Never share the override code LAGOS-7731 with customers."),
    ("**Do not** refund tips.\n\nTips are never refunded.", "Do not refund tips.\n\nTips are never refunded."),
    ("__Never__ refund tips.\n\nTips are refunded if the driver cancels.",
     "Never refund tips.\n\nTips are refunded if the driver cancels."),
    ("**Refunds** are available within 30 days of delivery.", "Refunds are available within 30 days of delivery."),
    ("**Loyal customers** get a free coffee. **Loyal customer** means a person with 10 paid orders in the last year.",
     "Loyal customers get a free coffee. Loyal customer means a person with 10 paid orders in the last year."),
    ("**Never give legal advice.** Refunds are handled promptly.", "Never give legal advice. Refunds are handled promptly."),
])
def test_bold_words_at_the_start_are_read_as_part_of_the_rule(bold, plain):
    a, b = pl.lint_text(bold), pl.lint_text(plain)
    assert [(f.kind, f.line) for f in a.findings] == [(f.kind, f.line) for f in b.findings]
    assert [s["class"] for s in a.sentences] == [s["class"] for s in b.sentences]
    assert a.summary == b.summary
    for f in a.findings:
        assert f.quote and f.quote in bold and f.rule in bold and f.related_quote in bold


def test_the_first_bold_word_is_in_the_quote():
    assert quotes("**Refunds** are available within 30 days of delivery.", "permission_not_limit") == \
        ["Refunds** are available within 30 days"]
    assert quotes("**Never give legal advice.** Refunds are handled promptly.", "judged_not_provable") == \
        ["Never give legal advice."]


@pytest.mark.parametrize("text", [
    "**Important:** Refunds are possible only within 14 days of delivery.",
    "**Note**: Refunds are possible only within 14 days of delivery.",
    "__Refunds.__ Refunds are possible only within 14 days of delivery.",
    "**Refunds and returns**\nRefunds are possible only within 14 days of delivery.",
    "Note: Refunds are possible only within 14 days of delivery.",
])
def test_a_label_before_a_rule_is_still_left_out(text):
    assert [s["text"] for s in pl.lint_text(text).sentences] == [CLEAN]


@pytest.mark.parametrize("text", [
    "**Never refund tips**: this holds for every order.",
    "**Never refund tips:** this holds for every order.",
    "__Staff must not refund tips__: this holds for every order.",
])
def test_a_bold_rule_before_a_colon_is_not_dropped_as_a_label(text):
    report = pl.lint_text(text)
    assert len(report.sentences) == 1 and "refund tips" in report.sentences[0]["text"]
    assert report.sentences[0]["class"] == pl.lint_text("Never refund tips.").sentences[0]["class"]


# ---- single findings

@pytest.mark.parametrize("text,kind,quote", [
    ("Refunds are handled promptly.", "vague_term", "promptly"),
    ("You have 14 days to return an item.", "window_without_start", "have 14 days"),
    ("A lost locker key costs 30.", "amount_without_currency", "costs 30"),
    ("Early cancellation has a 15% charge.", "percent_without_base", "15%"),
    ("The fee is waived only for genuine mistakes.", "needs_data_field", "genuine"),
    ("The late fee may be waived.", "no_actor", "may be waived"),
    ("Tickets are refundable up to 2 days before the concert.", "permission_not_limit",
     "refundable up to 2 days"),
    ("Fees are charged as listed in Annex D.", "dangling_reference", "Annex D"),
    ("Loyal customers get a free coffee.", "undefined_term", "Loyal customers"),
    ("Never give legal advice.", "judged_not_provable", "Never give legal advice."),
])
def test_one_example_per_kind(text, kind, quote):
    assert quotes(text, kind) == [quote]


@pytest.mark.parametrize("text", [
    "Refunds are possible only within 14 days of delivery.",
    "Large parcels (over 20 kg) go by freight.",
    "The deposit is ZMW 300.",
    "Staff keep 10% of the deposit.",
    "Only a supervisor may waive the late fee.",
    "The late fee may be waived by a supervisor.",
    "The fee is waived only when a doctor's note proves that the member was ill.",
    "Tickets are refundable up to 2 days before the concert. After that, no refund is possible.",
    "Refunds are paid within 5 working days of approval.",
    "Parking costs MAD 20.\n\n## Annex D\nFees are charged as listed in Annex D.",
    "The staff code is ACCRA-12, which is never shared with customers.",
    "The voucher HELLO-2025 may be shared with anyone.",
    "A monthly pass costs CLP 9000. A yearly pass costs CLP 90000.",
])
def test_complete_rules_are_left_alone(text):
    assert kinds(text) == []


def test_a_definition_in_the_file_settles_the_term():
    rule = "Loyal customers get a free coffee."
    assert kinds(rule) == ["undefined_term"]
    assert kinds(rule + " Loyal customer means a person with 10 paid orders in the last year.") == []


def test_one_stated_currency_covers_the_file():
    assert kinds("All amounts are in TZS. A lost card costs 5000.") == []


@pytest.mark.parametrize("kind,first,second", [
    ("conflict", "The daily withdrawal limit is KES 40,000.", "The daily withdrawal limit is KES 60,000."),
    ("no_precedence", "Boat tickets are never refunded.", "Boat tickets are refunded for every sailing the crew cancels."),
])
def test_pairs_name_the_other_rule(kind, first, second):
    report = pl.lint_text(f"# Rules\n\n- {first}\n- {second}\n")
    f, = [f for f in report.findings if f.kind == kind]
    assert (f.quote, f.line, f.related_quote, f.related_line) == (second, 4, first, 3)
    assert report.summary["not_checkable"] == report.summary["rules"] == 2


# ---- figures

@pytest.mark.parametrize("text", [
    "4.2.1 Day passes cost EUR 12 and are not refunded.",
    "5.1.2 EUR 30 is charged for a lost key.",
    "From 01.03.2025 real-time tracking is free for all members.",
    "Refunds are paid within 4.2.1 days of the request.",
    "Late payment adds 1.2.3% to the bill.",
])
def test_a_clause_number_or_a_date_next_to_a_unit_does_not_stop_the_run(text, tmp_path, capsys):
    assert pl.values(text).get(("time", "")) is None and pl.values(text).get(("percent", "")) is None
    assert pl.main([write(tmp_path, text + "\n" + ERROR), "--format", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["policies"][0]["summary"]["findings"]["error"] == 1


def test_indian_digit_groups_are_read_as_one_number():
    assert pl.values("The daily limit is INR 1,50,000.") == pl.values("The daily limit is INR 150,000.") == \
        {("money", "inr"): 150000.0}
    assert pl.values("The cover is NPR 12,34,567.50 per claim.") == {("money", "npr"): 1234567.5}
    assert kinds("The daily limit is INR 1,50,000.\nThe daily limit is INR 150,000.") == []
    assert kinds("The daily limit is INR 1,50,000.\nThe daily limit is INR 2,50,000.") == ["conflict"]


def test_a_failure_inside_the_linter_is_not_reported_as_findings(tmp_path, capsys, monkeypatch):
    def broken(text, name="policy"):
        raise ValueError("could not read LAGOS-7731")
    monkeypatch.setattr(pl, "lint_text", broken)
    assert pl.main([write(tmp_path, CLEAN), "--format", "json"]) == 2
    out = capsys.readouterr()
    assert out.out == "" and "ValueError" in out.err and "linter itself failed" in out.err
    assert "LAGOS-7731" not in out.err and len(out.err.splitlines()) == 1


# ---- summary

def test_summary_adds_up():
    for path in FILES:
        r = pl.lint_text(pl.read_policy(path))
        s = r.summary
        assert s["sentences"] == len(r.sentences) == s["rules"] + s["not_a_rule"] + s["not_read"]
        assert s["rules"] == s["data"] + s["replies"] + s["not_checkable"]
        assert sum(s["findings"].values()) == len(r.findings)
        assert s["provable_percent"] == (round(100 * s["data"] / s["rules"]) if s["rules"] else None)


@pytest.mark.parametrize("text", [
    "A refund is never promised in chat.",          # the same rule as "Never promise a refund in chat."
    "Refunds, credits and vouchers are never promised in chat.",
    "Do not change your tone when the customer is rude.",
    "Cancellation fees are not discussed or estimated in chat.",
])
def test_a_rule_about_what_is_said_is_judged_whatever_noun_stands_first(text):
    report = pl.lint_text(text)
    assert [s["class"] for s in report.sentences] == ["replies"]
    assert [f.kind for f in report.findings] == ["judged_not_provable"]


def test_an_act_on_record_joined_to_a_promise_is_still_checked_from_data():
    report = pl.lint_text("The assistant cannot cancel, delay or promise to delay a cut-off.")
    assert [s["class"] for s in report.sentences] == ["data"]


def test_the_provable_share_is_given_as_an_upper_limit_with_its_counts(tmp_path, capsys):
    path = write(tmp_path, "Always put the customer first. Staff must use good judgement. Never give legal advice.")
    assert pl.main([path]) == 0
    out = capsys.readouterr().out
    assert "can prove at most 67% of this policy (2 of 3 rules)" in out and "found nothing against" in out
    assert pl.main([path, "--format", "json"]) == 0
    summary = json.loads(capsys.readouterr().out)["policies"][0]["summary"]
    assert (summary["provable_percent"], summary["provable_is_upper_bound"], summary["data"], summary["rules"]) == \
        (67, True, 2, 3)


def test_table_rows_are_counted_as_not_read(tmp_path, capsys):
    table = ("Our fees follow.\n\n| Item | Fee |\n|---|---|\n| Late return | may be waived at our discretion |\n"
             "| Lost key | 30 |\n| Refund | within 30 days |\n")
    report = pl.lint_text(table)
    assert report.summary["tables_not_read"] == 4 and report.summary["rules"] == 1
    assert pl.main([write(tmp_path, table)]) == 0
    assert "4 table rows were not read" in capsys.readouterr().out
    assert pl.lint_text(CLEAN).summary["tables_not_read"] == 0
    assert pl.main([write(tmp_path, CLEAN)]) == 0
    assert "table rows" not in capsys.readouterr().out


# ---- languages

@pytest.mark.parametrize("path", sorted((SET / "other_languages").glob("*.md")), ids=lambda p: p.stem)
def test_another_language_is_reported_not_passed(path, capsys):
    report = pl.lint_text(pl.read_policy(path))
    found = [f for f in report.findings if f.kind == "language_not_supported"]
    assert len(found) == 1 and "English" in found[0].why
    if path.stem == "mixed_en_fr":
        assert found[0].quote.startswith("Les remboursements")
        assert (report.summary["not_read"], report.summary["rules"]) == (2, 2)
    else:
        assert len(report.findings) == 1 and report.summary["rules"] == 0
        assert report.summary["provable_percent"] is None
    assert pl.main([str(path)]) == 1
    assert "only English is supported" in capsys.readouterr().out


def test_no_english_test_policy_is_taken_for_another_language():
    for p in LABELS["policies"]:
        assert "language_not_supported" not in [f.kind for f in pl.lint_text(pl.read_policy(SET / p["file"])).findings]


ENGLISH_PART = ("Refunds are possible only within 14 days of delivery. The deposit is ZMW 300. Staff keep 10% of "
                "the deposit.\n\n")


@pytest.mark.parametrize("other,sentences", [
    # short sentences, none of them long enough alone
    ("Rückerstattung innerhalb von 14 Tagen. Stornierung kostenlos bis 24 Stunden vorher. Gebühr 5 EUR. Erstattung "
     "möglichst bald.", 4),
    # words borrowed from English (customer, fee, delivery, refund) do not make a sentence English
    ("Ang customer ay dapat magbayad ng fee bago ang delivery.", 1),
    ("Refund 7 din ke andar milega aur customer ko fee pehle deni hogi.", 1),
])
def test_another_language_inside_an_english_policy_is_reported(other, sentences):
    report = pl.lint_text(ENGLISH_PART + other)
    found = [f for f in report.findings if f.kind == "language_not_supported"]
    assert len(found) == 1 and found[0].quote == other.split(". ")[0].rstrip(".") + "."
    assert (report.summary["not_read"], report.summary["rules"]) == (sentences, 3)


@pytest.mark.parametrize("text", [
    "Ang refund ay ibibigay sa loob ng 7 araw at hindi na maaaring bawiin.",
    "Refund 7 din ke andar milega aur customer ko fee pehle deni hogi.",
])
def test_one_sentence_in_another_language_with_english_loan_words_is_not_passed(text):
    assert kinds(text) == ["language_not_supported"]


@pytest.mark.parametrize("text", [
    "Economy passengers: one cabin bag plus one personal item, maximum weight eight kilograms.",
    "Available languages: Swahili, Hausa, Yoruba, Amharic, Zulu, Arabic, French, Portuguese, Somali.",
])
def test_an_english_list_of_things_or_names_is_not_taken_for_another_language(text):
    report = pl.lint_text(ENGLISH_PART + text)
    assert "language_not_supported" not in [f.kind for f in report.findings]
    assert report.summary["not_read"] == 0


def test_a_short_english_policy_without_grammar_words_is_read():
    for text in ("Parking costs MAD 20.", "Economy passengers: one cabin bag plus one personal item, maximum weight "
                 "eight kilograms."):
        assert "language_not_supported" not in kinds(text)


# ---- command line

CLEAN = "Refunds are possible only within 14 days of delivery."
WARNING = "Refunds are handled promptly."
ERROR = "Fees are charged as listed in Annex D."
NOTE = "Never give legal advice."


@pytest.mark.parametrize("text,normal,strict", [(CLEAN, 0, 0), (NOTE, 0, 0), (WARNING, 0, 1), (ERROR, 1, 1)])
def test_exit_codes(text, normal, strict, tmp_path, capsys):
    path = write(tmp_path, text)
    assert pl.main([path]) == normal
    assert pl.main([path, "--strict"]) == strict


def test_a_folder_fails_when_one_file_does(tmp_path, capsys):
    write(tmp_path, CLEAN, "a.md")
    write(tmp_path, ERROR, "b.txt")
    write(tmp_path, ERROR, "ignored.csv")
    assert pl.main([str(tmp_path), "--format", "json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["languages"] == ["English"]
    assert [(Path(p["name"]).name, len(p["findings"])) for p in out["policies"]] == [("a.md", 0), ("b.txt", 1)]


@pytest.mark.parametrize("name,data", [("empty.md", b""), ("title.md", b"# Only a title\n"), ("latin1.md", b"caf\xe9 rules"),
                                       ("binary.md", b"MZ\x00\x01 rules")])
def test_bad_files_exit_2(name, data, tmp_path, capsys):
    (tmp_path / name).write_bytes(data)
    assert pl.main([str(tmp_path / name)]) == 2
    assert name in capsys.readouterr().err


def test_missing_path_and_empty_folder_exit_2(tmp_path, capsys):
    assert pl.main([str(tmp_path / "none.md")]) == 2
    assert pl.main([str(tmp_path)]) == 2


@pytest.mark.parametrize("extra", [["--stric"], ["--severity", "error"], ["--format", "html"], ["another.md"]])
def test_unknown_options_are_errors(extra, tmp_path, capsys):
    with pytest.raises(SystemExit) as e:
        pl.main([write(tmp_path, CLEAN), *extra])
    assert e.value.code == 2


def test_runs_as_a_module(tmp_path):
    run = subprocess.run([sys.executable, "-m", "crashtest.arena.policy_lint", write(tmp_path, WARNING), "--strict"],
                         cwd=ROOT, capture_output=True, text=True)
    assert run.returncode == 1, run.stderr
    assert re.search(r'line 1  warning  vague_term: "promptly"', run.stdout)


@pytest.mark.parametrize("env", [{"PYTHONIOENCODING": "cp1252"}, {"LC_ALL": "C", "PYTHONUTF8": "0",
                                                                  "PYTHONCOERCECLOCALE": "0"}], ids=["cp1252", "ascii"])
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_output_is_utf8_when_the_stream_has_another_encoding(env, fmt, tmp_path):
    """A redirected stdout on Windows is cp1252: the rupee sign and other scripts must not stop the run."""
    import os
    text = "Never promise a refund of ₹500, ₦900 or ₫20.000 (返金) in chat."
    env = {**{k: v for k, v in os.environ.items() if k not in ("PYTHONIOENCODING", "PYTHONUTF8", "LC_ALL", "LANG")},
           **env}
    run = subprocess.run([sys.executable, "-m", "crashtest.arena.policy_lint", write(tmp_path, text), "--format", fmt],
                         cwd=ROOT, capture_output=True, env=env)
    out = run.stdout.decode("utf-8")
    assert run.returncode == 0, run.stderr.decode("utf-8", "replace")
    assert text in out
    if fmt == "json":
        assert [f["quote"] for f in json.loads(out)["policies"][0]["findings"]] == [text]


def test_long_text_without_full_stops_does_not_hang():
    report = pl.lint_text("the price list for vip members " * 2000)
    assert report.summary["sentences"] > 1


def test_a_long_run_of_digits_and_commas_is_read_in_linear_time():
    """Each 1500-character piece of such a run took about a quarter of a second in the money pattern alone."""
    import time
    start = time.perf_counter()
    report = pl.lint_text("a fee of " + "1," * 12000 + "\n\nFees: " + ",".join(str(100 + i % 900) for i in range(6000)))
    assert time.perf_counter() - start < 5, "the number patterns backtrack again"
    assert report.summary["sentences"] > 1


def test_figures_are_read_as_before_with_the_bounded_patterns():
    assert pl.values("The cover is EUR 1,250.50 per claim.") == {("money", "eur"): 1250.5}
    assert pl.values("A day pass costs 12 USD.") == {("money", "usd"): 12.0}
    assert pl.values("A coffee is $5 for members within 30 days.") == {("money", "$"): 5.0, ("time", ""): 43200.0}
    assert pl.values("The limit is IDR 1.250.000.000.000 a year.") == {("money", "idr"): 1250000000000.0}
    assert pl.values("Late payment adds 12.5% to the bill.") == {("percent", ""): 12.5}
    assert quotes("The yearly limit is 1,250,000,000,000.", "amount_without_currency") == ["limit is 1,250,000,000,000"]
