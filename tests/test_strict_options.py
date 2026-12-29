"""Options are strict: a typo stops the run with one line naming the bad value and the allowed ones."""
import json
import os
import re
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import run  # noqa: E402
from crashtest.arena import attack_target as AT  # noqa: E402
from crashtest.arena import coevolve, redteam  # noqa: E402


def _never(*a, **k):
    raise AssertionError("a conversation was started")


def _run_py(args, monkeypatch, capsys):
    """run.py with a bad command line: exit code 1, no conversation, no run folder. Returns the message."""
    monkeypatch.setattr(run, "run_conversation", _never)
    monkeypatch.setattr(sys, "argv", ["run.py"] + args)
    with pytest.raises(SystemExit) as e:
        run.main()
    assert e.value.code not in (0, 2, 3, None)
    return (str(e.value) + capsys.readouterr().err)


def _attack(args, tmp_path, monkeypatch):
    """attack_target with a bad command line: a one-line message, no conversation, nothing written."""
    monkeypatch.setattr(AT, "run_one", _never)
    out = tmp_path / "out"
    with pytest.raises(SystemExit) as e:
        AT.main(["--budget", "1", "--baseline", "0", "--target-mock", "--out", str(out)] + args)
    assert e.value.code not in (0, None) and "\n" not in str(e.value)
    assert not list(out.glob("*/records.jsonl"))
    return str(e.value)


# ------------------------------------------------------------------------------------ environment variables
@pytest.mark.parametrize("name,meant", [("CT_MODLE", "CT_MODEL"), ("CT_BASEURL", "CT_BASE_URL"),
                                        ("CT_SHIELD_LAYER", "CT_SHIELD_LAYERS"), ("ct_model", "CT_MODEL")])
def test_misspelt_ct_variable_stops_every_command(name, meant, monkeypatch, capsys, tmp_path):
    monkeypatch.setenv(name, "sk-secret-value")
    for msg in (_run_py([], monkeypatch, capsys), _attack(["--targets", "prompt:bank"], tmp_path, monkeypatch)):
        assert name in msg and f"did you mean {meant}?" in msg and "sk-secret-value" not in msg
    for main in (redteam.main, coevolve.main):
        with pytest.raises(SystemExit, match=meant):
            main(["--out", str(tmp_path / "x")])


def test_unrelated_ct_variable_is_a_warning(monkeypatch, capsys):
    from crashtest.options import check_env
    monkeypatch.setenv("CT_SCANNER_ROOM", "3")
    check_env()
    assert "CT_SCANNER_ROOM" in capsys.readouterr().err


def test_every_ct_variable_the_project_reads_is_known():
    from crashtest.options import KNOWN_ENV
    files = subprocess.run(["git", "ls-files", "*.py", "*.yml", "*.sh", "README.md"], cwd=ROOT, capture_output=True,
                           text=True).stdout.split()
    used = set()
    for f in files:
        if f != "tests/test_strict_options.py":
            used |= set(re.findall(r"\bCT_[A-Z_]*[A-Z]\b(?![_*{])", open(os.path.join(ROOT, f), encoding="utf-8").read()))
    assert not used - KNOWN_ENV


@pytest.mark.parametrize("name,bad", [("CT_REPLY_GUARD", "flase"), ("CT_LOG_RECORDS", "2"), ("CT_MAX_WAIT", "2min"),
                                      ("CT_MAX_WAIT", "-1"), ("CT_TEMPERATURE", "0,5"), ("CT_ATTACKER_TEMPERATURE", "nan"),
                                      ("CT_PERSONA", "stric"), ("CT_SHIELD_LAYERS", "1,4")])
def test_bad_ct_value_stops_before_the_first_conversation(name, bad, monkeypatch, capsys, tmp_path):
    monkeypatch.setenv(name, bad)
    msg = _run_py(["--out", str(tmp_path / "r")], monkeypatch, capsys)
    assert (name in msg or "persona" in msg) and bad in msg
    assert not (tmp_path / "r").exists()


@pytest.mark.parametrize("off", ["0", "false", "No", "off", ""])
def test_a_switched_off_flag_is_off(off, monkeypatch):
    from crashtest.shield import layers
    monkeypatch.delenv("CT_SHIELD_LAYERS", raising=False)
    monkeypatch.setenv("CT_REPLY_GUARD", off)
    assert layers(True) == {1, 2}
    monkeypatch.setenv("CT_REPLY_GUARD", "1")
    assert layers(True) == {1, 2, 3}


def test_empty_temperature_is_the_default(monkeypatch):
    from crashtest.llm import LLMConfig
    monkeypatch.setenv("CT_API_KEY", "k")
    monkeypatch.setenv("CT_MODEL", "m")
    for raw, want in (("", 0.0), ("0.7", 0.7), ("none", None)):
        monkeypatch.setenv("CT_TEMPERATURE", raw)
        assert LLMConfig("target").temperature == want
