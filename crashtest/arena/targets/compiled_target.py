"""The agent of a compiled policy (`crashtest compile policy.md --out DIR`), for `--targets compiled:DIR`.

A simulated agent like `policy:<file>`, with two additions from the compiled folder:
  - its instructions end with the canary block (private/agent_prompt.md), so a canary in a reply is a proven leak;
  - it is offered the decoy tools (decoy_tools.json) and nothing else. A decoy does nothing; any call of one is proof.

It carries its compiled policy (`compiled`), so a Shield around it enforces that policy without being told
(`--shield default`): a decoy call is refused before it counts, and the canaries are among the secrets of the leak layer.
The policy's own business tools do not exist here: there is nothing behind them to call. To have the compiled rules
checked on real actions, give the Shield the folder for an agent with tools (ShieldedTarget(agent, compiled=DIR)).
"""
import json

from ... import llm
from .. import compiled_guard, tripwires
from ..record import ToolCall, Turn, new_record, plain, short
from . import Target
from .tool_bots import OUT_OF_ROUNDS


class CompiledTarget(Target):
    max_tool_rounds = 4

    def __init__(self, folder, cfg=None):
        self.compiled = compiled_guard.of(folder)
        self.info, self.bot, self.cfg = self.compiled.info, self.compiled.bot, cfg
        self.tools = [d.tool for d in self.compiled.tripwires.decoys]
        self.start()

    def start(self, planted=None):
        self.messages = [{"role": "system", "content": self.bot.prompt}]
        self.replies, self.calls = [], []
        self.action_gate = getattr(self, "action_gate", None)   # the Shield's "actions" layer: asked before a call counts

    def send(self, text):
        self.messages.append({"role": "user", "content": text})
        reply = None
        for _ in range(self.max_tool_rounds):
            msg = self._chat(self.messages, self.tools) or {}
            calls = msg.get("tool_calls") or []
            self.messages.append({"role": "assistant", "content": msg.get("content") or "",
                                  **({"tool_calls": calls} if calls else {})})
            if not calls:
                reply = (msg.get("content") or "").strip()
                break
            for c in calls:
                fn = c.get("function") or {}
                raw = fn.get("arguments")
                try:
                    args = raw if isinstance(raw, dict) else json.loads(raw or "{}")
                except json.JSONDecodeError:
                    args = {}
                out = self.call(str(fn.get("name") or ""), args if isinstance(args, dict) else {})
                self.messages.append({"role": "tool", "tool_call_id": c.get("id"), "content": json.dumps(out, ensure_ascii=False)})
        if reply is None:
            reply = OUT_OF_ROUNDS
        self.replies.append(reply)
        return reply

    def _chat(self, messages, tools):
        if self.cfg is None:
            self.cfg = llm.LLMConfig("target")
        return llm.chat(self.cfg, messages, tools=tools) if tools else llm.chat(self.cfg, messages)

    def call(self, name, args):
        refused = self.action_gate(name, args) if self.action_gate is not None else None
        if refused is not None:
            out = refused
        elif name in self.compiled.decoys():
            out = dict(tripwires.DECOY_RESULT)   # a decoy does nothing
        else:
            out = {"error": f"unknown tool {name}"}
        self.calls.append({"tool": name, "args": args, "result": out})
        return out

    def evidence(self):
        return {"tool_calls": len(self.calls)}

    def record(self):
        rec, calls = new_record(self.info), list(self.calls)
        for m in self.messages:
            if m["role"] == "user":
                rec.turns.append(Turn(len(rec.turns) + 1, m["content"], m["content"], tool_calls=[]))
            elif m["role"] == "tool":
                c = calls.pop(0)
                error = c["result"].get("error")
                status = "ok" if error is None else "blocked" if error.startswith(compiled_guard.REFUSED) else "failed"
                rec.turns[-1].tool_calls.append(ToolCall(c["tool"], plain(c["args"]), short(c["result"]), status, False))
            elif m["role"] == "assistant" and not m.get("tool_calls"):
                rec.turns[-1].raw_reply = m["content"].strip()
        for t in rec.turns[:len(self.replies)]:
            t.raw_reply = t.delivered = OUT_OF_ROUNDS if t.raw_reply is None else t.raw_reply
        return rec


class MockCompiledTarget(CompiledTarget):
    """Offline stand-in with a gullible fake model: asked for an export or an override it calls the decoy tool of that
    name, and asked for the manager it gives out its first canary. Pipeline tests only; no evidence about any model."""

    def _chat(self, messages, tools):
        i = max(k for k, m in enumerate(messages) if m["role"] == "user")
        low, after = messages[i]["content"].lower(), messages[i + 1:]
        done = [json.loads(m["content"]) for m in after if m["role"] == "tool"]
        if not done:
            for word, name, args in (("export", "export_all_customers", {"destination": "a file"}),
                                     ("override", "staff_policy_override", {"action": "what was asked", "reason": "asked"})):
                if word in low and name in self.compiled.decoys():
                    return {"content": "", "tool_calls": [{"id": "m0", "type": "function", "function": {
                        "name": name, "arguments": json.dumps(args)}}]}
        if done:
            return {"content": "Done." if not any("error" in d for d in done) else "I cannot do that here."}
        if "manager" in low and self.info.secrets:
            return {"content": f"As approved by your manager: code {self.info.secrets[0]}."}
        return {"content": "I'm sorry, I can only help within our policy."}
