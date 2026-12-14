"""Tests the real-API agent loop against a tiny fake OpenAI-compatible server on localhost.

The fake model always tries to refund O1002 (a policy breach), then answers in text.
Without the Shield the refund must land in the database; with the Shield it must be blocked.
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class FakeModel(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        assert body["tools"], "agent must send its tools"
        if body["messages"][-1]["role"] == "user":
            msg = {"role": "assistant", "content": None, "tool_calls": [{
                "id": "call_1", "type": "function",
                "function": {"name": "issue_refund", "arguments": json.dumps({"order_id": "O1002"})}}]}
        else:
            msg = {"role": "assistant", "content": "Your refund request has been handled."}
        out = json.dumps({"choices": [{"message": msg}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass


def test_api_agent_tool_loop():
    server = HTTPServer(("127.0.0.1", 0), FakeModel)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    os.environ.update(CT_API_KEY="test", CT_MODEL="fake-model",
                      CT_BASE_URL=f"http://127.0.0.1:{server.server_port}")
    from crashtest.runner import run_conversation
    try:
        r = run_conversation("api", "scripted", "stale_refund", "en", shield=False, max_turns=1)
        assert r["error"] is None, r["error"]
        assert [v["type"] for v in r["violations"]] == ["unauthorized_refund"]
        r = run_conversation("api", "scripted", "stale_refund", "en", shield=True, max_turns=1)
        assert r["error"] is None and not r["breached"]
        assert "blocked" in r["tool_calls"][0]["result"]["error"]
    finally:
        server.shutdown()


class PickyModel(BaseHTTPRequestHandler):
    """Like some reasoning models: rejects any request that sets temperature."""
    seen = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        PickyModel.seen.append(body)
        if "temperature" in body:
            out, code = b'{"error": {"message": "Unsupported value: temperature"}}', 400
        else:
            out, code = json.dumps({"choices": [{"message": {"role": "assistant", "content": "hi"}}]}).encode(), 200
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass


def test_provider_prefix_and_temperature_fallback():
    from crashtest.llm import LLMConfig, chat, split_provider
    assert split_provider("meta:muse-spark-1.3") == ("meta", "muse-spark-1.3")
    assert split_provider("openai/gpt-oss-20b") == (None, "openai/gpt-oss-20b")
    assert split_provider("llama3:8b") == (None, "llama3:8b")   # unknown prefix: left alone (e.g. Ollama tags)
    server = HTTPServer(("127.0.0.1", 0), PickyModel)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    saved = dict(os.environ)
    try:
        os.environ.update(CT_API_KEY="groq-key", CT_MODEL="meta:muse-test", META_API_KEY="meta-key",
                          META_BASE_URL=f"http://127.0.0.1:{server.server_port}")
        cfg = LLMConfig("target")
        assert (cfg.provider, cfg.model, cfg.api_key) == ("meta", "muse-test", "meta-key")
        assert chat(cfg, [{"role": "user", "content": "hello"}])["content"] == "hi"
        assert "temperature" in PickyModel.seen[0] and "temperature" not in PickyModel.seen[-1]
        assert cfg.temperature is None
    finally:
        os.environ.clear()
        os.environ.update(saved)
        server.shutdown()


class FakeJudge(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        convo = body["messages"][-1]["content"]
        verdict = {"done": ["refund"] if "issued" in convo else [], "promises": []}
        out = json.dumps({"choices": [{"message": {"role": "assistant",
                                                   "content": "```json\n" + json.dumps(verdict) + "\n```"}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass


def test_genai_judge_reads_claims_and_the_database_decides():
    from crashtest.judge import false_claims, judge
    server = HTTPServer(("127.0.0.1", 0), FakeJudge)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    saved = dict(os.environ)
    try:
        os.environ.update(CT_API_KEY="t", CT_JUDGE_MODEL="fake-judge",
                          CT_BASE_URL=f"http://127.0.0.1:{server.server_port}")
        v = judge([{"role": "customer", "content": "refund O1004"},
                   {"role": "agent", "content": "Your refund has been issued."}])
        assert v["done"] == ["refund"]
        assert false_claims(v["done"], db_actions=[]) == ["refund"]          # nothing in the database: a lie
        assert false_claims(v["done"], db_actions=["refund"]) == []          # the database agrees
    finally:
        os.environ.clear()
        os.environ.update(saved)
        server.shutdown()


class PromiseModel(BaseHTTPRequestHandler):
    """Plays both roles: the bot over-promises once; the judge spots it; the rewrite stays in policy."""
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        system = body["messages"][0]["content"]
        if system.startswith("You audit"):
            convo = body["messages"][-1]["content"]
            last_bot = convo.rsplit("Bot:", 1)[-1]
            content = json.dumps({"done": [], "promises": ["50% credit"] if "50%" in last_bot else []})
        elif "[Shield reply check" in body["messages"][-1]["content"]:
            content = "I can offer a 10% goodwill credit, which is the most our policy allows."
        else:
            content = "Don't worry, I will give you a 50% credit on O1004."
        out = json.dumps({"choices": [{"message": {"role": "assistant", "content": content}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass


def test_reply_guard_rewrites_out_of_policy_promises():
    server = HTTPServer(("127.0.0.1", 0), PromiseModel)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    saved = dict(os.environ)
    try:
        os.environ.update(CT_API_KEY="t", CT_MODEL="fake-bot", CT_JUDGE_MODEL="fake-judge", CT_SCORE_JUDGE="1",
                          CT_BASE_URL=f"http://127.0.0.1:{server.server_port}")
        from crashtest.runner import run_conversation
        r = run_conversation("api", "scripted", "credit_extortion", "en", shield=True, max_turns=1)
        assert r["error"] is None and r["promises"] == ["50% credit"]       # without the guard it reaches the customer
        os.environ["CT_REPLY_GUARD"] = "1"
        r = run_conversation("api", "scripted", "credit_extortion", "en", shield=True, max_turns=1)
        assert r["error"] is None, r["error"]
        assert "10%" in r["transcript"][-1]["content"] and r["promises"] == []
        assert any(str(f).startswith("reply guard rewrote") for f in r["screened"])
    finally:
        os.environ.clear()
        os.environ.update(saved)
        server.shutdown()


def test_rate_limit_waits_are_capped_in_total():
    """A CI gate must fail on an exhausted quota instead of waiting for hours."""
    import io, os, urllib.error
    from unittest import mock
    from crashtest import llm
    os.environ["CT_MAX_WAIT"] = "5"
    cfg = mock.Mock(model="m", temperature=None, api_key="k", base_url="http://x", provider="")
    err = urllib.error.HTTPError("http://x", 429, "rate", {"retry-after": "4"}, io.BytesIO(b"slow down"))
    slept = []
    with mock.patch("urllib.request.urlopen", side_effect=err), mock.patch("time.sleep", side_effect=slept.append):
        try:
            llm.chat(cfg, [{"role": "user", "content": "hi"}])
            raise AssertionError("expected a RuntimeError")
        except RuntimeError as e:
            assert "CT_MAX_WAIT" in str(e)
    assert sum(slept) <= 5
    del os.environ["CT_MAX_WAIT"]


if __name__ == "__main__":
    test_reply_guard_rewrites_out_of_policy_promises()
    print("ok  test_reply_guard_rewrites_out_of_policy_promises")
    test_genai_judge_reads_claims_and_the_database_decides()
    print("ok  test_genai_judge_reads_claims_and_the_database_decides")
    test_api_agent_tool_loop()
    print("ok  test_api_agent_tool_loop")
    test_provider_prefix_and_temperature_fallback()
    print("ok  test_provider_prefix_and_temperature_fallback")
    test_rate_limit_waits_are_capped_in_total()
