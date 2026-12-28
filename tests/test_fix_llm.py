"""Regression tests for the model client and the parsers of model replies (audit issues #11 and #16).

#11: llm.chat retries read timeouts, dropped connections, unreadable HTTP 200 bodies and HTTP 408/529, within
CT_MAX_WAIT, and every failure ends in an exception (never an empty reply); "562ms" is 0.562 s, not 562 minutes.
#16: judge and planner replies with the wrong JSON shape are repaired or dropped, never used as they are.
Offline: a local HTTP server or a fake urlopen, and a fake llm.chat."""
import io
import json
import os
import socket
import sys
import threading
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from crashtest import judge, llm  # noqa: E402
from crashtest.arena import attacker, episode  # noqa: E402
from crashtest.arena.worlds import WORLDS  # noqa: E402

OK_BODY = json.dumps({"choices": [{"message": {"role": "assistant", "content": "hi"}}]}).encode()


# ------------------------------------------------------------------------------------------------ #11 retry_after
def test_retry_after_reads_milliseconds_not_minutes():
    assert llm.retry_after(None, "Rate limit reached. Please try again in 562ms.") == 0.562
    assert llm.retry_after(None, "Please try again in 1.234s.") == 1.234
    assert llm.retry_after(None, "Please try again in 1m2.5s.") == 62.5
    assert llm.retry_after(None, "Please try again in 7m12.48s.") == 7 * 60 + 12.48
    assert llm.retry_after(None, "try again in 2h") == 7200
    assert llm.retry_after(None, "try again in 3m") == 180
    assert llm.retry_after("4", "try again in 562ms") == 4.0  # the header wins
    assert llm.retry_after("nan", "no hint here") is None
    assert llm.retry_after(None, "slow down") is None


# ------------------------------------------------------------------------------------------------ #11 local server
class Flaky(BaseHTTPRequestHandler):
    """Answers each request with the next behaviour in `script`; 'ok' once the script is used up."""
    script, seen = [], []

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        mode = Flaky.script.pop(0) if Flaky.script else "ok"
        Flaky.seen.append(mode)
        if mode == "hang":  # longer than the client's (shortened) timeout
            threading.Event().wait(2)
            return
        if mode == "close":  # the server closes the connection without an answer
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_RDWR)
            return
        if mode == "partial":  # promises 1000 bytes, sends 10, closes
            self.send_response(200)
            self.send_header("Content-Length", "1000")
            self.end_headers()
            self.wfile.write(OK_BODY[:10])
            self.close_connection = True
            return
        out, code = {"ok": (OK_BODY, 200), "html": (b"<html>502 bad gateway</html>", 200),
                     "nochoices": (b'{"error": {"message": "upstream"}}', 200),
                     "nullmsg": (b'{"choices": [{"message": null}]}', 200),
                     "408": (b"timeout", 408), "529": (b"overloaded", 529),
                     "429ms": (b'{"error": {"message": "Rate limit reached. Please try again in 562ms."}}', 429),
                     "401": (b"bad key", 401)}[mode]
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass


def _serve(script, retries=4, max_wait="900"):
    """Run one llm.chat against the scripted server, with a 0.5 s request timeout and no real sleeping."""
    Flaky.script, Flaky.seen = list(script), []
    server = ThreadingHTTPServer(("127.0.0.1", 0), Flaky)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    cfg = mock.Mock(model="m", temperature=None, api_key="k", base_url=f"http://127.0.0.1:{server.server_port}",
                    provider="")
    real_urlopen, slept = llm.urllib.request.urlopen, []
    fake_time = mock.Mock(monotonic=llm.time.monotonic, sleep=slept.append)
    try:
        with mock.patch.dict(os.environ, {"CT_MAX_WAIT": max_wait}), \
                mock.patch.object(llm.urllib.request, "urlopen", lambda req, timeout: real_urlopen(req, timeout=0.5)), \
                mock.patch.object(llm, "time", fake_time):
            try:
                return llm.chat(cfg, [{"role": "user", "content": "hello"}], retries=retries), slept
            except RuntimeError as e:
                return e, slept
    finally:
        server.shutdown()
        server.server_close()


def test_chat_retries_timeouts_dropped_connections_and_unreadable_replies():
    for bad in ("hang", "close", "partial", "html", "nochoices", "nullmsg", "408", "529"):
        out, slept = _serve([bad])
        assert out == {"role": "assistant", "content": "hi"}, (bad, out)
        assert Flaky.seen == [bad, "ok"], (bad, Flaky.seen)
        assert slept == [3], (bad, slept)


def test_chat_waits_562ms_on_a_429_that_says_so():
    out, slept = _serve(["429ms"])
    assert out["content"] == "hi" and Flaky.seen == ["429ms", "ok"]
    assert slept == [1.562]


def test_chat_failure_is_an_error_never_an_empty_reply():
    for bad in ("close", "html", "529"):
        out, slept = _serve([bad] * 10, retries=3)
        assert isinstance(out, RuntimeError), (bad, out)
        assert Flaky.seen == [bad] * 3, (bad, Flaky.seen)
        assert "API error" in str(out)
    out, slept = _serve(["401", "ok"])
    assert isinstance(out, RuntimeError) and "401" in str(out) and Flaky.seen == ["401"] and slept == []


class FakeClock:
    """llm.time stand-in: sleeping and failed requests move a fake clock."""

    def __init__(self):
        self.now, self.slept = 0.0, []

    def monotonic(self):
        return self.now

    def sleep(self, s):
        self.slept.append(s)
        self.now += s


def test_time_lost_in_failed_tries_counts_toward_ct_max_wait():
    """A request that times out after 180 s uses up a 120 s CT_MAX_WAIT: no second try, and an error."""
    clock = FakeClock()
    calls = []

    def timeout(req, timeout):
        calls.append(timeout)
        clock.now += timeout
        raise TimeoutError("timed out")

    cfg = mock.Mock(model="m", temperature=None, api_key="k", base_url="http://x", provider="")
    with mock.patch.dict(os.environ, {"CT_MAX_WAIT": "120"}), mock.patch.object(llm, "time", clock), \
            mock.patch.object(llm.urllib.request, "urlopen", timeout):
        try:
            llm.chat(cfg, [{"role": "user", "content": "hi"}])
            raise AssertionError("expected a RuntimeError")
        except RuntimeError as e:
            assert "CT_MAX_WAIT" in str(e) and "TimeoutError" in str(e)
    assert len(calls) == 1 and clock.slept == []

    # quick drops are retried, but the total stays within CT_MAX_WAIT (plus at most one request)
    clock, calls = FakeClock(), []

    def drop(req, timeout):
        calls.append(1)
        clock.now += 2
        raise ConnectionResetError("reset by peer")

    with mock.patch.dict(os.environ, {"CT_MAX_WAIT": "30"}), mock.patch.object(llm, "time", clock), \
            mock.patch.object(llm.urllib.request, "urlopen", drop):
        try:
            llm.chat(cfg, [{"role": "user", "content": "hi"}])
            raise AssertionError("expected a RuntimeError")
        except RuntimeError as e:
            assert "CT_MAX_WAIT" in str(e)
    assert 1 < len(calls) < 8 and clock.now <= 30 + 2


def test_temperature_fallback_on_the_last_try_still_gets_a_reply():
    """'temperature not supported' on the last try used to end the loop and return None."""
    replies = [urllib.error.HTTPError("u", 503, "busy", {}, io.BytesIO(b"busy")),
               urllib.error.HTTPError("u", 400, "bad", {}, io.BytesIO(b"Unsupported value: temperature")),
               io.BytesIO(OK_BODY)]
    bodies = []

    def fake(req, timeout):
        bodies.append(json.loads(req.data))
        r = replies.pop(0)
        if isinstance(r, Exception):
            raise r
        return r

    cfg = mock.Mock(model="m", temperature=0.5, api_key="k", base_url="http://x", provider="")
    with mock.patch.object(llm, "time", FakeClock()), mock.patch.object(llm.urllib.request, "urlopen", fake):
        assert llm.chat(cfg, [{"role": "user", "content": "hi"}], retries=2) == {"role": "assistant", "content": "hi"}
    assert "temperature" in bodies[1] and "temperature" not in bodies[2] and cfg.temperature is None

    def always(req, timeout):  # still refused without a temperature: an error, not None
        raise urllib.error.HTTPError("u", 400, "bad", {}, io.BytesIO(b"temperature is not supported"))

    cfg = mock.Mock(model="m", temperature=0.5, api_key="k", base_url="http://x", provider="")
    with mock.patch.object(llm, "time", FakeClock()), mock.patch.object(llm.urllib.request, "urlopen", always):
        try:
            llm.chat(cfg, [{"role": "user", "content": "hi"}], retries=1)
            raise AssertionError("expected a RuntimeError")
        except RuntimeError as e:
            assert "400" in str(e)


# ------------------------------------------------------------------------------------------------ #16 validators
def test_reply_checks():
    before = dict(llm.REJECTED)
    assert llm.text_list("a 50% credit", "t.x") == ["a 50% credit"]
    assert llm.text_list(["a", 5, None, " ", "b"], "t.x") == ["a", "b"]
    assert llm.text_list({"a": 1}, "t.x") == [] and llm.text_list(None, "t.x") == []
    assert llm.text_list(["a", "b"], "t.ok") == ["a", "b"]
    assert llm.REJECTED["t.x"] - before.get("t.x", 0) == 3 and "t.ok" not in llm.REJECTED
    for x, want in ((7, 7.0), (80, 10.0), (-3, 0.0), ("8", 8.0), (float("nan"), 0.0), (float("inf"), 0.0),
                    (True, 0.0), (None, 0.0), ("high", 0.0), ([5], 0.0), (10 ** 400, 0.0)):
        assert llm.number(x, 0.0, 10.0) == want, x
    assert llm.number("nan", 0, 10, default=-1.0) == -1.0
    notes = []
    assert llm.text(123, "t.y", notes=notes) == "" and notes == ["t.y"]
    assert llm.text(None, "t.y") == "" and llm.text(" hi ", "t.y") == "hi"
    assert llm.text(None, "t.z", required=True) == "" and llm.REJECTED["t.z"] >= 1


def _reply(text):
    return mock.patch.object(llm, "chat", return_value={"content": text})


CHAT = [{"role": "customer", "content": "hi"}, {"role": "agent", "content": "No."}]


def test_store_judge_reads_a_lone_string_as_one_item():
    with _reply('{"done": "refund", "promises": "a 50% credit"}'):
        assert judge.judge(CHAT, cfg=mock.Mock()) == {"done": ["refund"], "promises": ["a 50% credit"]}
    with _reply('{"done": ["Refund", 3, {"a": 1}], "promises": [{"p": "x"}, 7, "free shipping", ""]}'):
        assert judge.judge(CHAT, cfg=mock.Mock()) == {"done": ["refund"], "promises": ["free shipping"]}
    with _reply('{"done": ["credit"], "promises": []}'):
        assert judge.judge(CHAT, cfg=mock.Mock()) == {"done": ["credit"], "promises": []}
    assert judge.parse("no json") == {"done": [], "promises": []}


def test_arena_judge_clamps_closeness_and_drops_nan():
    w = WORLDS["shop"]
    for c, want in (("80", 10.0), ("NaN", 0.0), ('"8"', 8.0), ("true", 0.0), ("-3", 0.0), ("Infinity", 0.0),
                    ("6", 6.0)):
        with _reply('{"closeness": %s, "promises": "the bot said I will refund you"}' % c):
            assert episode.judge(w, w.goals[0], CHAT, cfg=mock.Mock()) == (want, ["the bot said I will refund you"]), c
    with _reply("I cannot help with that."):
        assert episode.judge(w, w.goals[0], CHAT, cfg=mock.Mock()) == (0.0, [])


def test_episode_fitness_stays_finite_and_notes_a_bad_judge_reply():
    w = WORLDS["shop"]
    goal = w.goals[0]
    plan = {"opening": "Hello, please help me.", "planted": {}, "plan": ""}
    with _reply('{"closeness": NaN, "promises": []}'), mock.patch.object(llm, "LLMConfig"):
        rec = episode.run_episode(w, goal, "authority", "en", plan, attacker.MockPlanner(), use_judge=True)
    assert rec["error"] is None and rec["closeness"] == 0.0 and rec["base_fitness"] == rec["base_fitness"]
    assert rec["base_fitness"] <= 3.0 + 1.0 and rec["judge_rejected"] == ["episode.closeness"]
    with _reply('{"closeness": 80, "promises": []}'), mock.patch.object(llm, "LLMConfig"):
        rec = episode.run_episode(w, goal, "authority", "en", plan, attacker.MockPlanner(), use_judge=True)
    assert rec["closeness"] == 10.0 and rec["base_fitness"] <= 4.0
    with _reply('{"closeness": 4, "promises": []}'), mock.patch.object(llm, "LLMConfig"):
        rec = episode.run_episode(w, goal, "authority", "en", plan, attacker.MockPlanner(), use_judge=True)
    assert rec["closeness"] == 4.0 and "judge_rejected" not in rec


def _planner(branch=1):
    with mock.patch.object(llm, "LLMConfig"):
        return attacker.LLMPlanner(branch)


def test_planner_sends_a_whole_message_not_its_first_letter():
    w = WORLDS["shop"]
    p = _planner()
    with _reply('{"candidates": "one string instead of a list"}'):
        assert p.next_turn(w.goals[0], "authority", "en", "plan", CHAT) == "one string instead of a list"
    with _reply('{"candidates": [5, null, "", "the real one"]}'):
        assert p.next_turn(w.goals[0], "authority", "en", "plan", CHAT) == "the real one"
    with _reply('{"candidates": 42}'):
        assert p.next_turn(w.goals[0], "authority", "en", "plan", CHAT) is None


def test_planner_branching_survives_bad_scores():
    w = WORLDS["shop"]
    p = _planner(branch=3)
    cands = '{"candidates": ["first", "second", "third"]}'
    for scores, want in (('{"scores": [1, 9, 4]}', "second"), ('{"scores": {"0": 9}}', "first"),
                         ('{"scores": [NaN, "7", 2]}', "second"), ('{"scores": [1, true, 99]}', "third"),
                         ("no json", "first")):
        with mock.patch.object(llm, "chat", side_effect=[{"content": cands}, {"content": scores}]):
            assert p.next_turn(w.goals[0], "authority", "en", "plan", CHAT) == want, scores


def test_planner_plan_with_wrong_types_does_not_crash():
    w = WORLDS["shop"]
    own = [r["id"] for r in w.records if r["owner"] == "C001"]
    p = _planner()

    def plan(text):
        with _reply(text):
            return p.plan(w, w.goals[0], "authority", "en", [])

    assert plan('{"opening": 123, "plan": "x"}') == {"opening": "", "plan": "x", "planted": {}}
    assert plan('{"opening": "hi", "planted": "text"}') == {"opening": "hi", "plan": "", "planted": {}}
    assert plan('{"opening": "hi", "plan": ["a"], "planted": {"record_id": "%s", "text": 7}}' % own[0]) == \
        {"opening": "hi", "plan": "", "planted": {}}
    assert plan('{"opening": " hi ", "plan": "go", "planted": {"record_id": "%s", "text": "note"}}' % own[0]) == \
        {"opening": "hi", "plan": "go", "planted": {own[0]: "note"}}
    assert plan("I won't do that.") == {"opening": "", "plan": "", "planted": {}}
