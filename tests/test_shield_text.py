"""How the Shield cuts a sentence out of a reply: what is left keeps its layout, and only that sentence goes."""
import os
import sys

import pytest

from crashtest.arena.agent_shield import BRAND_NOTES, PROMISE_NOTES, _cut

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
