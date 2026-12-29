"""The numbers in README.md, FINDINGS.md and docs/ARENA.md come from the result files in docs/scorecards/."""
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import offline_numbers  # noqa: E402
import render_numbers  # noqa: E402

pytest.importorskip("scipy")        # Fisher's exact test


def test_every_generated_number_is_up_to_date_and_no_result_is_typed_by_hand(capsys):
    assert render_numbers.main(["--check"]) == 0, capsys.readouterr().out


def test_a_changed_number_is_put_back():
    text = "<!-- numbers:shield.v2 -->99 / 100<!-- /numbers -->"
    assert "22 / 100" in render_numbers.render(text, render_numbers.regions())


@pytest.mark.parametrize("text", ["| Bot | 7/10 |", "It broke in **7 of 10** chats.", "<!-- numbers:x -->7<!-- /numbers --> broke"])
def test_results_outside_a_region_are_reported(text):
    assert render_numbers.unmarked(text)


@pytest.mark.parametrize("text", [
    "| Bot | <!-- numbers:x -->7/10<!-- /numbers --> |", "<!-- numbers:x -->\n| Bot | 7/10 |\n<!-- /numbers -->",
    "<!-- hand: price list -->\n| Bot | $7 |", "| Bot | $7 <!-- hand: price list --> |", "**Muse Spark 1.3** broke."])
def test_generated_and_explained_numbers_pass(text):
    assert not render_numbers.unmarked(text)


def test_the_offline_results_match_the_code():
    """Fails after a change to the screen, the verifier or the attack lists: run tools/offline_numbers.py, then
    tools/render_numbers.py, and commit both."""
    with open(os.path.join(ROOT, "docs", "scorecards", "offline.json"), encoding="utf-8") as f:
        assert json.load(f) == json.loads(json.dumps(offline_numbers.offline()))
