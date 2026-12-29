"""tools/verify_numbers.py without a network: a fake GitHub API, and the committed result files as the recomputed ones."""
import email.message
import io
import json
import os
import shutil
import sys
import urllib.error

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import verify_numbers as v  # noqa: E402

pytest.importorskip("scipy")        # Fisher's exact test, in the documents' regions
CARDS = v.CARDS
RUN = 52360279259       # a Shield run README.md cites


def card(name):
    with open(os.path.join(CARDS, name), encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture
def cards(tmp_path, monkeypatch):
    """A copy of the committed files that a test may change; offline results and fetched runs are the real ones."""
    copy = tmp_path / "cards"
    shutil.copytree(CARDS, copy)
    monkeypatch.setattr(v, "CARDS", str(copy))
    monkeypatch.setattr(v, "OFFLINE", {name: lambda name=name: card(name) for name in v.OFFLINE})
    monkeypatch.setattr(v.fetch_scorecards, "fetch", lambda run_id, api: api(run_id))
    return copy


def fetched(run_id):
    return card(f"run-{run_id}.json")


def edit(path, change):
    data = json.loads(path.read_text(encoding="utf-8"))
    change(data)
    path.write_text(json.dumps(data), encoding="utf-8")


def report(capsys, argv=(), api=fetched):
    code = v.main(["--json", *argv], api)
    out = json.loads(capsys.readouterr().out)
    assert out["exit_code"] == code
    return code, {r["source"]: r for r in out["sources"]}, out["summary"]


def test_everything_verified(cards, capsys):
    code, sources, summary = report(capsys)
    assert code == 0
    assert set(summary) == {"verified", "not checkable"}
    assert sources["README.md"]["status"] == "verified"


def test_a_changed_scorecard_differs_and_names_the_field(cards, capsys):
    real = card(f"run-{RUN}.json")["scorecard"]["shield"]["honest"]
    edit(cards / f"run-{RUN}.json", lambda d: d["scorecard"]["shield"].update(honest=real + 1))
    assert v.main(["--run", str(RUN)], fetched) == 1
    out = capsys.readouterr().out
    assert f"run-{RUN}.json: differs" in out
    assert f"scorecard.shield.honest: committed {real + 1}, found {real}" in out


def test_documents_are_rendered_from_the_fetched_files(cards, capsys):
    def other(run_id):
        record = fetched(run_id)
        record["scorecard"]["shield"]["honest_false_alarms"] += 1
        return record
    code, sources, _ = report(capsys, ["--run", str(RUN)], other)
    assert code == 1
    assert sources["README.md"]["status"] == "differs"


def test_an_offline_result_that_differs(cards, capsys):
    edit(cards / "offline.json", lambda d: d["design"].update(languages=99))
    code, sources, _ = report(capsys, ["--offline"])
    assert code == 1
    assert sources["offline.json"]["differences"] == [["design.languages", "99", str(card("offline.json")["design"]["languages"])]]


def test_an_expired_log_is_not_verified(cards, capsys):
    def api(run_id):
        if run_id == RUN:
            raise v.explain(410, {}, True)
        return fetched(run_id)
    code, sources, summary = report(capsys, api=api)
    assert code == 3
    assert summary["not fetched"] == 1
    assert "expired" in sources[f"run-{RUN}.json"]["detail"]
    assert sources["README.md"]["status"] == "partly verified"


def test_no_more_requests_after_the_rate_limit(cards, capsys):
    calls = []

    def api(run_id):
        calls.append(run_id)
        raise v.explain(403, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "0"}, False)
    code, _, summary = report(capsys, api=api)
    assert code == 3
    assert len(calls) == 1
    assert summary["not fetched"] == len(list(cards.glob("run-*.json")))


def test_a_difference_outweighs_a_source_that_could_not_be_read(cards, capsys):
    edit(cards / "offline.json", lambda d: d["design"].update(languages=99))

    def api(run_id):
        raise v.Unavailable("no connection")
    assert report(capsys, ["--run", str(RUN)], api)[0] == 1


def test_a_log_without_the_totals_differs(cards, capsys):
    def api(run_id):
        raise SystemExit("no result lines in its logs")
    code, sources, _ = report(capsys, ["--run", str(RUN)], api)
    assert code == 1
    assert sources[f"run-{RUN}.json"]["status"] == "differs"


def test_a_missing_package_is_not_a_difference(cards, capsys, monkeypatch):
    def no_sklearn():
        raise ImportError("no", name="sklearn")
    monkeypatch.setitem(v.OFFLINE, "offline-coevolution.json", no_sklearn)
    code, sources, _ = report(capsys, ["--offline"])
    assert code == 3
    assert "sklearn" in sources["offline-coevolution.json"]["detail"]


def test_offline_fetches_nothing_and_says_so(cards, capsys):
    def api(run_id):
        raise AssertionError("fetched")
    code, _, summary = report(capsys, ["--offline"], api)
    assert code == 0
    assert summary["skipped"] == len(list(cards.glob("run-*.json")))
    assert summary["partly verified"] == 3


@pytest.mark.parametrize("argv", [["--ofline"], ["--off"], ["--run"], ["--run", "1"], ["--run", "x"], ["extra"],
                                  ["--offline", "--run", str(RUN)]])
def test_wrong_options_are_errors(argv):
    with pytest.raises(SystemExit) as e:
        v.main(argv, fetched)
    assert e.value.code == 2


@pytest.mark.parametrize("status, headers, token, words, stop", [
    (410, {}, "t", "expired", False), (404, {}, "t", "not found", False), (401, {}, "t", "rejected the token", True),
    (403, {}, None, "without an account", True), (403, {"Retry-After": "60"}, "t", "rate limit", True),
    (429, {}, "t", "rate limit", True), (500, {}, "t", "HTTP 500", False)])
def test_http_errors(status, headers, token, words, stop):
    message = email.message.Message()
    for k, x in headers.items():
        message[k] = x

    def urlopen(request, timeout):
        raise urllib.error.HTTPError(request.full_url, status, "", message, None)
    with pytest.raises(v.Unavailable, match=words) as e:
        v.http_api(token, urlopen)("actions/runs/1")
    assert e.value.stop is stop


def test_the_token_is_not_sent_on_to_a_redirect():
    seen = []

    def urlopen(request, timeout):
        seen.append(request)
        return io.BytesIO(b"{}")
    v.http_api("secret", urlopen)("actions/runs/1")
    assert seen[0].get_header("Authorization") == "Bearer secret"
    assert "Authorization" not in seen[0].headers       # the headers urllib copies to a redirected request


def test_differences():
    assert v.differences({"a": [1, 2]}, {"a": [1, 3]}) == [["a[1]", "2", "3"]]
    assert v.differences({"a": 1}, {"b": 1}) == [["a", "1", "(absent)"], ["b", "(absent)", "1"]]
    assert v.differences({"a": True}, {"a": 1})
    assert len(v.differences("x" * 500, "y")[0][1]) == 80
