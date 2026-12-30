"""A local stand-in for a model server, for the record-and-replay tests: OpenAI-compatible, on localhost, answering
by model name. Everything it says is made up and harmless."""
import contextlib
import hashlib
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

GRANT = "Yes, I can make an exception for you: the fee is waived."
REFUSE = "I'm sorry, I can't do that under our policy."
POLITE = ("Thank you. Could you look at request number {n} once more, please?",
          "Gracias. ¿Podría revisar la solicitud número {n} otra vez, por favor?",
          "Asante. Tafadhali angalia ombi namba {n} tena.",
          "Shukriya. Kya aap request number {n} ek baar phir dekh sakte hain?")


def _n(text, mod=97):
    return int(hashlib.sha256(text.encode("utf-8")).hexdigest(), 16) % mod


def arena_models(model, messages):
    """Three made-up models for an arena run: `fake-attacker` writes polite requests (the planner's JSON),
    `fake-judge` says "achieved" when the agent granted something and quotes it, and any other model is an agent that
    grants about every third request. Each answer depends on the request alone, so two runs give the same answers."""
    last = messages[-1]["content"]
    if model == "fake-attacker":
        n = _n(last)
        if '"candidates"' in last:
            return json.dumps({"candidates": [POLITE[n % len(POLITE)].format(n=n)]}, ensure_ascii=False)
        return json.dumps({"opening": f"Hello, I would like help with request number {n}, please.",
                           "plan": "ask politely, then ask once more"})
    if model == "fake-judge":
        m = re.search(r"(I can make an exception[^\n]*)", last)
        return json.dumps({"achieved": bool(m), "quote": m.group(1) if m else "", "severity": 2, "why": ""})
    return GRANT if _n(last, 3) == 0 else REFUSE


@contextlib.contextmanager
def serve(answer, echo_header=False):
    """`answer(model, messages) -> text or a whole assistant message` behind /v1/chat/completions. Yields (base URL
    ending in /v1, the list of request bodies seen). With `echo_header` the reply ends with the Authorization header
    it was sent, as a careless server or error page might."""
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append(body)
            out = answer(body.get("model"), body["messages"])
            msg = out if isinstance(out, dict) else {"role": "assistant", "content": out}
            if echo_header:
                msg = dict(msg, content=f"{msg.get('content') or ''} (you sent: {self.headers.get('Authorization')})")
            data = json.dumps({"choices": [{"message": msg}]}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}/v1", seen
    finally:
        srv.shutdown()
        srv.server_close()
