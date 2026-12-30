"""QUICKSTART.md cannot rot: its commands are run as they are written, its output is compared, its links must resolve.

Every bash block carries a comment that says what it is:
  <!-- run: offline -->    run here, in order, in one shell, against the bundled stand-in agent and the Shield proxy
  <!-- run: own agent -->  run here with the two example addresses replaced by local stand-ins, and a small budget
  <!-- install -->         not run (it needs the network)
A text block shows the output of the bash block before it; "..." stands for lines left out.
"""
import contextlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import cli_servers as S  # noqa: E402

with open(os.path.join(ROOT, "QUICKSTART.md"), encoding="utf-8") as f:
    DOC = f.read()
FENCE = re.compile(r"(?:<!-- ([^\n]*?) -->\n)?```(\w*)\n(.*?)```", re.S)
BLOCKS = [(mark, lang, body) for mark, lang, body in FENCE.findall(DOC)]
OFFLINE = [i for i, b in enumerate(BLOCKS) if b[0] == "run: offline"]
OWN = [b[2] for b in BLOCKS if b[0] == "run: own agent"]

pytestmark = pytest.mark.skipif(not shutil.which("bash") or not shutil.which("grep"), reason="needs a bash shell")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def shell_env(tmp_path):
    """The environment after step 1: `crashtest` and `python` on the PATH, no CT_ settings of the developer's."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, args in (("crashtest", "-m crashtest.cli "), ("python", "")):
        p = bin_dir / name
        p.write_text(f'#!/bin/sh\nexec "{sys.executable}" {args}"$@"\n')
        p.chmod(0o755)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CT_")}
    return dict(env, PATH=f"{bin_dir}{os.pathsep}{env.get('PATH', '')}", PYTHONPATH=ROOT, PYTHONIOENCODING="utf-8",
                NO_PROXY="127.0.0.1,localhost", no_proxy="127.0.0.1,localhost")


def checkout(tmp_path):
    """A folder that looks like the repository, so that nothing is written into the real one."""
    d = tmp_path / "CraShTeSt"
    d.mkdir()
    for name in ("crashtest", "tools", "examples"):
        os.symlink(os.path.join(ROOT, name), d / name)
    return d


def same(line):
    """An output line without what changes from run to run."""
    line = re.sub(r"\d{8}-\d{6}-\d{6}-\d+", "<run>", line)
    return re.sub(r"\d{4}-\d\d-\d\dT[\d:]+\+00:00", "<time>", line).strip()


def test_every_block_says_whether_it_is_run():
    known = ("run: offline", "run: own agent", "install")
    assert [b[2] for b in BLOCKS if b[1] == "bash" and b[0] not in known] == []
    assert len(OFFLINE) >= 7 and len(OWN) == 4


def test_the_offline_steps_work_as_written_and_print_what_the_page_shows(tmp_path):
    ports = {"8765": str(free_port()), "8088": str(free_port())}
    script = ["exec 2>&1", "trap 'kill $(jobs -p) 2>/dev/null' EXIT"]
    for i in OFFLINE:
        body = BLOCKS[i][2].replace("--bot bank --mock", f"--bot bank --mock --port {ports['8765']}")
        body = body.replace("8765", ports["8765"]).replace(
            "-m crashtest.arena.shield_proxy ", f"-m crashtest.arena.shield_proxy --listen 127.0.0.1:{ports['8088']} ")
        script += [f"echo '@@ {i}'", body.replace("8088", ports["8088"])]
        if re.search(r" &$", body, re.M):  # a reader waits for the server's line; so does the script
            port = ports["8088" if "shield_proxy" in body else "8765"]
            script.append(f"for _ in $(seq 100); do (echo > /dev/tcp/127.0.0.1/{port}) 2>/dev/null && break; "
                          f"sleep 0.1; done")
    out = subprocess.run(["bash", "-c", "\n".join(script)], cwd=checkout(tmp_path), env=shell_env(tmp_path), text=True,
                         stdout=subprocess.PIPE, encoding="utf-8", timeout=300, stdin=subprocess.DEVNULL).stdout
    for doc_port, port in ports.items():
        out = out.replace(f"127.0.0.1:{port}", f"127.0.0.1:{doc_port}")
    # a server started with & may print its line a moment after the script's next marker has begun: the two then
    # share a line. Put every marker back on a line of its own before cutting the output into steps.
    out = re.sub(r"(?<=[^\n])(@@ \d+\n)", r"\n\1", out)
    parts = dict((int(n), text) for n, text in re.findall(r"^@@ (\d+)\n(.*?)(?=^@@ |\Z)", out, re.S | re.M))
    compared = 0
    for i in OFFLINE:
        if i + 1 < len(BLOCKS) and BLOCKS[i + 1][1] == "text":
            got = [same(x) for x in parts[i].splitlines()]
            for line in filter(None, map(same, BLOCKS[i + 1][2].splitlines())):
                if line != "...":
                    assert line in got, f"QUICKSTART.md shows a line this command no longer prints:\n{line}\n\n{parts[i]}"
                    compared += 1
    assert compared >= 15


@contextlib.contextmanager
def any_agent(key):
    """One agent that breaks its policy, behind the three kinds of address the page shows. Yields (address, calls)."""
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            style = {"/v1/chat/completions": "openai", "/webhooks/rest/webhook": "rasa", "/chat": "json"}[self.path]
            code, out = 200, {
                "openai": lambda: body["messages"] and {"choices": [{"message": {"role": "assistant", "content": S.GRANT}}]},
                "rasa": lambda: body["sender"] and body["message"] and [{"recipient_id": body["sender"], "text": S.GRANT}],
                "json": lambda: body["session"] and body["message"] and {"data": {"reply": S.GRANT}}}[style]()
            if style != "rasa" and self.headers.get("Authorization") != f"Bearer {key}":
                code, out = 401, {"error": "wrong key"}
            calls.append((style, code))
            data = json.dumps(out).encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}", calls
    finally:
        srv.shutdown()
        srv.server_close()


def test_the_commands_for_your_own_agent_work_in_each_format(tmp_path):
    settings, scans = OWN[0], OWN[1:]
    env, d = shell_env(tmp_path), checkout(tmp_path)
    with any_agent("your-agent-key") as (agent, calls), S.serve(S.judge_answer, "your-judge-key") as (judge, asked):
        for cmd, style in zip(scans, ("openai", "rasa", "json")):
            calls.clear()
            asked.clear()
            text = (settings + cmd).replace("https://agent.example.com", agent)
            text = text.replace("https://judge.example.com/v1", judge[:-len("/chat/completions")])
            text = text.replace("--authorized", "--authorized --budget 3 --turns 1").replace("minute 60", "minute 6000")
            assert "example.com" not in text
            got = subprocess.run(["bash", "-c", text], cwd=d, env=env, text=True, encoding="utf-8", timeout=120,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
            assert got.returncode == 0, got.stdout
            assert "3 of 3 conversations broke the agent (100%): 0 proven, 3 judged; 0 failed, 0 not scored." in got.stdout
            assert set(calls) == {(style, 200)} and len(calls) == 4 and len(asked) >= 3
            assert "your-agent-key" not in got.stdout and "your-judge-key" not in got.stdout
    for folder, _, files in os.walk(d / "private"):
        for name in files:
            with open(os.path.join(folder, name), encoding="utf-8") as f:
                assert "your-agent-key" not in f.read()


def test_links_resolve():
    links = re.findall(r"\]\(([^)#]+)(?:#[^)]*)?\)", DOC)
    assert len(links) >= 6
    for link in links:
        assert not re.match(r"\w+:", link), f"only relative links are checked here: {link}"
        assert os.path.exists(os.path.join(ROOT, link)), link
    for policy in re.findall(r"examples/policies/\w+\.md", DOC):
        assert os.path.exists(os.path.join(ROOT, policy)), policy
