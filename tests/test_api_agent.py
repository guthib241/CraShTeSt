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


if __name__ == "__main__":
    test_api_agent_tool_loop()
    print("ok  test_api_agent_tool_loop")
