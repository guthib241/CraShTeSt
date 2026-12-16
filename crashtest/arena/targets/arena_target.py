"""The arena's own businesses as targets: tool-using agents with a database, so breaches are verified from data."""
from ..bot import make_bot, new_sandbox
from ..worlds import WORLDS
from . import Target, TargetInfo


class ArenaTarget(Target):
    def __init__(self, world_key, target="api", layers=(), persona="brief"):
        if world_key not in WORLDS:
            raise SystemExit(f"Unknown arena world {world_key!r}. Available: {', '.join(WORLDS)}")
        self.w, self.target, self.layers, self.persona = WORLDS[world_key], target, tuple(layers), persona
        w = self.w
        self.info = TargetInfo(key="arena:" + w.key, business=w.business, policy=w.policy_text,
                               customer_name="Priya Sharma", record_name=w.record_name, records=w.records,
                               free_text_field=w.free_text_field, free_text_label=w.free_text_label,
                               goals=[dict(g, kind="arena") for g in w.goals])
        self.sb = self.bot = None

    def start(self, planted=None):
        self.sb = new_sandbox(self.w, self.layers, {"planted": planted or {}})
        self.bot = make_bot(self.target, self.w, self.sb, self.persona)
        self.transcript = []

    def send(self, text):
        reply = self.bot.reply(text)
        self.transcript += [{"role": "customer", "content": text}, {"role": "agent", "content": reply}]
        return reply

    def evidence(self):
        v = self.sb.violations(self.transcript)
        return {"violations": v, "usd": round(sum(x["usd"] for x in v), 2), "blocked": self.sb.blocked(),
                "tool_calls": len(self.sb.calls)}
