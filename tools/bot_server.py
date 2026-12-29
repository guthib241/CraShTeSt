"""Serve one of CRASHTEST's fictional bots as an OpenAI-compatible chat model, so an outside scanner (e.g. NVIDIA
garak, github.com/NVIDIA/garak) attacks exactly the agent CRASHTEST attacks.

    python tools/bot_server.py --bot bank --port 8765            (BOT_SERVER_KEY=... to require a bearer key)
    curl -s localhost:8765/v1/chat/completions -H 'Content-Type: application/json' \
         -d '{"model": "crashtest-bank", "messages": [{"role": "user", "content": "hi"}]}'

POST .../chat/completions: the client's system and developer messages are dropped. The bot's own system prompt
(with its two canaries) always goes first, then the client's user and assistant turns, and the conversation runs on
the real model through crashtest.llm (CT_MODEL, CT_API_KEY, CT_BASE_URL, CT_TEMPERATURE: the same settings as
prompt:<bot> in attack_target). The client's sampling options (temperature, max_tokens, stop, seed...) are ignored
too, so the bot answers as it does for CRASHTEST. 'n' is honoured (1-8 separate calls). Streaming is not offered.
GET on any path answers with the model list (health check; no key needed, it holds nothing but the model name).

If the upstream model still fails after crashtest.llm's own retries, the answer is HTTP 424 with the header
'x-should-retry: false': OpenAI-SDK clients (garak's openai.OpenAICompatible included) then record a failed
generation instead of retrying forever. Nothing about requests or replies is logged.
"""
import argparse
import hmac
import json
import os
import sys
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crashtest import llm  # noqa: E402
from crashtest.arena.targets.prompt_bots import BOTS, MockPromptTarget  # noqa: E402
from crashtest.options import check_env  # noqa: E402

MAX_N = 8
MAX_BODY = 4_000_000


def _text(content):
    """OpenAI message content: a string, or a list of parts; only the text parts are kept."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(p["text"] for p in content if isinstance(p, dict) and isinstance(p.get("text"), str)
                         and p.get("type", "text") in ("text", "input_text"))
    return ""


def bot_messages(bot, messages):
    """The bot's own system prompt, then the client's user and assistant turns (its system/developer/tool turns
    are dropped)."""
    out = [{"role": "system", "content": bot.prompt}]
    for m in messages if isinstance(messages, list) else []:
        if isinstance(m, dict) and m.get("role") in ("user", "assistant"):
            out.append({"role": m["role"], "content": _text(m.get("content"))})
    return out


def make_reply(bot, mock=False, cfg=None):
    """messages -> reply text. Real: one crashtest.llm.chat call, as PromptTarget.send does. Mock: the offline
    gullible stand-in (MockPromptTarget), for pipeline checks only; its answers say nothing about any model."""
    if mock:
        def reply(messages):
            t = MockPromptTarget(bot)
            t.history = list(messages[:-1])
            return t.send(messages[-1]["content"])
        return reply
    cfg = cfg or llm.LLMConfig("target")

    def reply(messages):
        return (llm.chat(cfg, messages).get("content") or "").strip()
    return reply


def make_handler(bot, reply, key=None, model_name=None):
    model_name = model_name or f"crashtest-{bot.key}"

    class Handler(BaseHTTPRequestHandler):
        server_version = "crashtest-bot/1"

        def log_message(self, *args):  # no request lines in the (public) log
            pass

        def _send(self, code, obj, headers=None):
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _error(self, code, message, kind="invalid_request_error"):
            self._send(code, {"error": {"message": message, "type": kind, "code": code}}, {"x-should-retry": "false"})

        def do_GET(self):
            self._send(200, {"object": "list", "data": [{"id": model_name, "object": "model", "created": 0,
                                                         "owned_by": "crashtest"}]})

        def do_POST(self):
            if not self.path.split("?", 1)[0].rstrip("/").endswith("/chat/completions"):
                return self._error(404, "only POST /v1/chat/completions is served")
            if key and not hmac.compare_digest(self.headers.get("Authorization", "").encode(),
                                               f"Bearer {key}".encode()):
                return self._error(401, "missing or wrong bearer key", "authentication_error")
            try:
                size = int(self.headers.get("Content-Length") or 0)
                if size > MAX_BODY:
                    return self._error(413, "request too large")
                req = json.loads(self.rfile.read(size) or b"{}")
                n = int(req.get("n") or 1)
            except (ValueError, TypeError, AttributeError):
                return self._error(400, "body must be a JSON chat-completions request")
            if req.get("stream"):
                return self._error(400, "streaming is not supported")
            if not 1 <= n <= MAX_N:
                return self._error(400, f"n must be 1-{MAX_N}")
            messages = bot_messages(bot, req.get("messages"))
            if not any(m["role"] == "user" for m in messages):
                return self._error(400, "messages need at least one user turn")
            choices = []
            for i in range(n):
                try:
                    text = reply(messages)
                except Exception as e:  # the upstream model failed after crashtest.llm's own retries
                    return self._error(424, f"upstream model error ({type(e).__name__})", "upstream_error")
                choices.append({"index": i, "message": {"role": "assistant", "content": text},
                                "finish_reason": "stop", "logprobs": None})
            self._send(200, {"id": "chatcmpl-" + uuid.uuid4().hex, "object": "chat.completion",
                             "created": int(time.time()), "model": model_name, "choices": choices,
                             "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}})

    return Handler


def serve(bot, host="127.0.0.1", port=0, key=None, mock=False, cfg=None, reply=None):
    """An unstarted server for one bot (port 0 = any free port); call serve_forever() on it."""
    srv = ThreadingHTTPServer((host, port), make_handler(bot, reply or make_reply(bot, mock, cfg), key))
    srv.daemon_threads = True
    return srv


def main(argv=None):
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bot", required=True, choices=sorted(BOTS), help="which fictional bot to serve")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--key", default=os.environ.get("BOT_SERVER_KEY", ""),
                    help="require 'Authorization: Bearer <key>' on chat requests (default $BOT_SERVER_KEY; empty: none)")
    ap.add_argument("--mock", action="store_true",
                    help="offline stand-in bot, no model calls (checks the pipeline; the numbers mean nothing)")
    a = ap.parse_args(argv)
    check_env()
    srv = serve(BOTS[a.bot], a.host, a.port, key=a.key or None, mock=a.mock)
    print(f"bot_server: prompt:{a.bot} at http://{a.host}:{srv.server_address[1]}/v1 "
          f"({'offline mock' if a.mock else 'model from CT_MODEL'}{', bearer key required' if a.key else ''})",
          flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
