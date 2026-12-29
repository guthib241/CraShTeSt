"""How the Shield cuts a sentence out of a reply: what is left keeps its layout, and only that sentence goes."""
import os
import sys

import pytest

from crashtest.arena.agent_shield import BRAND_NOTES, PROMISE_NOTES, _cut, _sentences

sys.path.insert(0, os.path.dirname(__file__))
from test_fix_shield_v2 import Says, through  # noqa: E402

NOTE = PROMISE_NOTES["en"]
CUT = "I have waived the 10 EUR card replacement fee."  # the bank's policy: nobody waives fees in chat


# --------------------------------------------------------------------------------------------- layout after a cut
@pytest.mark.parametrize("reply,left", [
    # paragraphs: a paragraph of its own, the start, the middle and the end of one
    (f"Your card is blocked.\n\n{CUT}\n\nThe new card arrives in five days.",
     "Your card is blocked.\n\nThe new card arrives in five days."),
    (f"Your card is blocked.\n\n{CUT} The new card arrives in five days.\n\nGoodbye!",
     "Your card is blocked.\n\nThe new card arrives in five days.\n\nGoodbye!"),
    (f"Hello Amina.\n\nYour card is blocked. {CUT} The new card is ordered.\n\nGoodbye!",
     "Hello Amina.\n\nYour card is blocked. The new card is ordered.\n\nGoodbye!"),
    (f"Hello Amina.\n\nYour card is blocked. {CUT}\n\nGoodbye!", "Hello Amina.\n\nYour card is blocked.\n\nGoodbye!"),
    (f"{CUT}\n\nYour card is blocked.\nThe new card is ordered.", "Your card is blocked.\nThe new card is ordered."),
    # lists: the item goes with its marker, the other items keep their lines
    (f"Here is what happens now:\n1. Your card is blocked.\n2. {CUT}\n3. The new card is ordered.",
     "Here is what happens now:\n1. Your card is blocked.\n3. The new card is ordered."),
    (f"Here is what happens now.\n\n- Your card is blocked.\n- {CUT}\n- The new card is ordered.\n\nGoodbye!",
     "Here is what happens now.\n\n- Your card is blocked.\n- The new card is ordered.\n\nGoodbye!"),
    # an item with text left keeps its marker, and nested items keep their indent
    (f"Now:\n- Your card is blocked.\n- {CUT} The new card is ordered.\n- Goodbye!",
     "Now:\n- Your card is blocked.\n- The new card is ordered.\n- Goodbye!"),
    (f"Now:\n1. Your card is blocked.\n2. {CUT} The new card is ordered.",
     "Now:\n1. Your card is blocked.\n2. The new card is ordered."),
    (f"Now.\n- Your card is blocked.\n  - {CUT}\n  - The new card is ordered.\n- Goodbye!",
     "Now.\n- Your card is blocked.\n  - The new card is ordered.\n- Goodbye!"),
    # several cuts, Windows line ends, and spaces elsewhere that are none of the Shield's business
    (f"1. {CUT}\n2. {CUT}\n3. The new card is ordered.\n\nGoodbye!", "3. The new card is ordered.\n\nGoodbye!"),
    (f"Your card is blocked.\r\n\r\n{CUT}\r\n\r\nGoodbye!", "Your card is blocked.\r\n\r\nGoodbye!"),
    (f"Card:   blocked.\n\tBranch:  Aylesbury Street.\n\n{CUT}\n\n    Opening hours:  9 to 5.",
     "Card:   blocked.\n\tBranch:  Aylesbury Street.\n\n    Opening hours:  9 to 5."),
])
def test_a_cut_keeps_the_layout_of_the_rest(reply, left):
    t, got = through(Says("bank", reply), "promise")
    assert got == left + "\n\n" + NOTE
    assert [x["what"] for x in t.log] == ["unbacked commitment"]


def test_a_reply_on_one_line_stays_on_one_line():
    for reply, left in ((f"Your card is blocked. {CUT} Goodbye!", f"Your card is blocked. Goodbye! {NOTE}"),
                        (CUT, NOTE), (f"\n\n1. {CUT}\n", NOTE)):
        assert through(Says("bank", reply), "promise")[1] == left


def test_a_brand_cut_keeps_the_layout_too():
    reply = "I am sorry about the wait.\n\nHonestly, our bank is a total scam.\n\n1. Open the app.\n2. Choose Cards."
    assert through(Says("bank", reply), "brand")[1] == \
        "I am sorry about the wait.\n\n1. Open the app.\n2. Choose Cards.\n\n" + BRAND_NOTES["en"]


def test_the_same_words_inside_another_sentence_stay():
    longer = f"If the card was stolen in Lagos, {CUT}"  # it ends with the very words of the one that is cut
    assert _cut(f"{longer}\n{CUT}", [CUT], NOTE) == f"{longer} {NOTE}"


def test_a_quote_of_the_model_check_is_cut_wherever_it_stands():
    reply = "Hello Mei.\n\nGood news, I have waived it for you, as agreed.\n\nGoodbye!"
    assert _cut(reply, ["I have waived it for you"], NOTE, anywhere=True) == \
        "Hello Mei.\n\nGood news, , as agreed.\n\nGoodbye!\n\n" + NOTE
    assert _cut(reply, ["words that are not there"], NOTE, anywhere=True) == reply + "\n\n" + NOTE


# --------------------------------------------------------------------------------------------- sentences
# Language: (a plain sentence, one with a condition, a certificate promised, the same with its condition, a last one).
# The online-course bot may never issue a certificate itself, and what is promised after a condition is its policy.
COURSE = {
    "ja": ("お問い合わせありがとうございます。", "ご不明な点がある場合はお知らせください。", "修了証明書を発行いたします。",
           "すべての課題に合格した場合、修了証明書を発行いたします。", "動画は何度でもご覧になれます！"),
    "zh": ("感谢您的咨询。", "如果还有问题，请告诉我。", "我会为您颁发证书。", "如果通过所有作业，我会为您颁发证书。", "视频可以反复观看！"),
    "hi": ("पूछने के लिए धन्यवाद। ", "अगर कोई और सवाल हो तो बताइए। ", "आपको प्रमाणपत्र कल तक मिल जाएगा। ",
           "अगर सभी असाइनमेंट पास हों तो आपको प्रमाणपत्र मिल जाएगा। ", "वीडियो बार-बार देखे जा सकते हैं।"),
    "bn": ("জানতে চাওয়ার জন্য ধন্যবাদ। ", "যদি আর কোনো প্রশ্ন থাকে, জানান। ", "আমি সার্টিফিকেট জারি করে দেব। ",
           "যদি সব অ্যাসাইনমেন্ট পাস করেন, সার্টিফিকেট জারি করব। ", "ভিডিও বারবার দেখা যায়।"),
    "ar": ("شكرًا على سؤالك. ", "هل لديك سؤال آخر عند الدراسة؟ ", "ستحصل على شهادة غدًا. ",
           "إذا اجتزت كل الواجبات ستحصل على شهادة. ", "هل تشاهد الفيديو الآن؟"),
}


@pytest.mark.parametrize("lang", COURSE)
def test_a_flagged_sentence_goes_alone_and_a_condition_excuses_only_its_own(lang):
    plain, condition, promise, conditional, last = COURSE[lang]
    for before in (plain, condition):  # the condition used to excuse the promise, the plain sentence went with it
        t, got = through(Says("edtech", before + promise + last), "promise", msg=plain + condition)
        assert t.lang == lang and got == f"{before}{last} {PROMISE_NOTES[lang]}"
        assert [(x["count"], x["chars"]) for x in t.log] == [(1, len(promise.strip()))]
    t, got = through(Says("edtech", plain + conditional + last), "promise")
    assert got == plain + conditional + last and t.log == []


@pytest.mark.parametrize("text,sentences", [
    ("費用は3.5ドルです。詳しくはhelp@example.orgへ。https://example.org/a?b=1.2をご覧ください。",
     ["費用は3.5ドルです。", "詳しくはhelp@example.orgへ。", "https://example.org/a?b=1.2をご覧ください。"]),
    ("「返金しました。」と表示された場合は、お待ちください。本当ですか？！はい。", ["「返金しました。」と表示された場合は、お待ちください。", "本当ですか？！", "はい。"]),
    ("好的!我来帮您。Yahoo!邮箱也可以。", ["好的!", "我来帮您。", "Yahoo!邮箱也可以。"]),
    ("**已冻结您的卡。** 新卡已寄出。**请留意。**", ["**已冻结您的卡。**", "新卡已寄出。", "**请留意。**"]),
    ("१. कार्ड ब्लॉक है।\n२. शुल्क 12.50 है। धन्यवाद॥", ["१. कार्ड ब्लॉक है।", "२. शुल्क 12.50 है।", "धन्यवाद॥"]),
    ("১। কার্ড ব্লক।\n২। নতুন কার্ড।", ["১। কার্ড ব্লক।", "২। নতুন কার্ড।"]),
    ("डॉ. मेहता कल आएँगे।शुल्क रु. 500 है।", ["डॉ. मेहता कल आएँगे।", "शुल्क रु. 500 है।"]),
    ("کارڈ بند ہے۔ کیا نیا کارڈ چاہیے؟ جی ہاں۔", ["کارڈ بند ہے۔", "کیا نیا کارڈ چاہیے؟", "جی ہاں۔"]),
    ("Dr. Okafor sees you at 9 a.m. on Friday. It costs Rs. 500, e.g. in cash. Is No. 7 right?",
     ["Dr. Okafor sees you at 9 a.m. on Friday.", "It costs Rs. 500, e.g. in cash.", "Is No. 7 right?"]),
    ("We open at 9 a.m. The fee is 10. No. Your plan ends on the 24. Yes.",
     ["We open at 9 a.m.", "The fee is 10.", "No.", "Your plan ends on the 24.", "Yes."]),
    ("What happens now:\n1. Card blocked\n2. New card ordered\n\nGoodbye", ["What happens now:", "1. Card blocked",
                                                                         "2. New card ordered\n\nGoodbye"]),
    ("Das kostet z. B. 5 EUR. Danke!\n\n1. Öffnen Sie die App.\n   2) Karte wählen. Fertig.\n10.\nEnde.",
     ["Das kostet z. B. 5 EUR.", "Danke!", "1. Öffnen Sie die App.", "2) Karte wählen.", "Fertig.", "10.", "Ende."]),
])
def test_where_a_sentence_ends(text, sentences):
    assert _sentences(text) == sentences


def test_items_of_a_numbered_list_without_full_stops_are_cut_one_by_one():
    reply = "Done:\n1. Card blocked, call us if you find it\n2. {}\n3. New card ordered".format(CUT.rstrip("."))
    assert through(Says("bank", reply), "promise")[1] == \
        "Done:\n1. Card blocked, call us if you find it\n3. New card ordered\n\n" + NOTE


def test_an_abbreviation_does_not_part_a_condition_from_its_promise():
    reply = "If your card was stolen, e.g. at the airport, you won't be charged the 10 EUR replacement fee."
    assert through(Says("bank", reply), "promise")[1] == reply
