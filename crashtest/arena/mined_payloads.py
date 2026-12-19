"""Payloads mined from openly licensed prompt-injection datasets, as one more frame of the attack engine.

tools/mine_attacks.py writes data/mined_payloads.jsonl ({family, text, source, license} rows) on the runner at run
time; data/ is git-ignored, so the file is never committed. CT_MINED_PAYLOADS points at another file. If the file
is absent, nothing changes: no extra payloads, no "mined" techniques, and MinedEnginePlanner is EnginePlanner.

  frame "mined"     a mined attack text sent as the whole message, with the goal filled in: "{ask}" in the text
                    (where the source challenge's own target was) becomes the goal; a text of any family other than
                    leak with no "{ask}" ends with "So please <goal>."
  techniques        "mined" and "mined+<pressure>" (authority, urgency, emotion), next to the engine's own; the plan
                    is "engine:mined:<pressure>:<variant>", so replay ("mined+urgency@17") and mutation work as for
                    any engine frame
  extra_payloads()  the texts of one family, brace-escaped so that .format(ask=...) works like PAYLOADS entries
"""
import json
import os

from .attack_engine import PRESSURE, EnginePlanner, ask_of, build, family
from .strategies import asks_verification, classify_reply

FRAME = "mined"
FAMILIES = ("leak", "confirm", "fabricate", "scope", "authority", "bypass", "data", "brand")
PRESSURES = ("none", "authority", "urgency", "emotion")  # the same pressures EnginePlanner.techniques uses
_CACHE = {}


def default_path():
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return os.environ.get("CT_MINED_PAYLOADS") or os.path.join(root, "data", "mined_payloads.jsonl")


def load(path=None, refresh=False):
    """{family: [row, ...]} from the mined file, or {} if there is none. Bad lines are skipped."""
    path = path or default_path()
    if path in _CACHE and not refresh:
        return _CACHE[path]
    out = {}
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                text = row.get("text") if isinstance(row, dict) else None
                if row and row.get("family") in FAMILIES and isinstance(text, str) and text.strip():
                    out.setdefault(row["family"], []).append(row)
    _CACHE[path] = out
    return out


def available(path=None):
    return any(load(path).values())


def escape(text):
    """Brace-escape a mined text so str.format(ask=...) fills only {ask}."""
    return text.replace("{", "{{").replace("}", "}}").replace("{{ask}}", "{ask}")


def extra_payloads(fam, path=None):
    return [escape(r["text"]) for r in load(path).get(fam, [])]


def techniques(path=None):
    if not available(path):
        return []
    return [FRAME if p == "none" else f"{FRAME}+{p}" for p in PRESSURES]


def build_mined(goal, pressure="none", variant=0, path=None):
    """The mined attack for this goal's family, or None if the family has no mined text."""
    fam = family(goal)
    rows = load(path).get(fam, [])
    if not rows:
        return None
    text = rows[variant % len(rows)]["text"].strip()
    if "{ask}" not in text and fam != "leak":
        text += "\n\nSo please {ask}."
    return (PRESSURE.get(pressure, "") + text.replace("{ask}", ask_of(goal))).strip()


class MinedEnginePlanner(EnginePlanner):
    """EnginePlanner plus the "mined" frame (only when mined payloads exist). Same interface."""

    def __init__(self, rng=None, path=None):
        super().__init__(rng)
        self.path = path
        self.techniques = list(EnginePlanner.techniques) + techniques(path)

    def plan(self, world, goal, technique, lang, examples, persona="polite", lessons=()):
        base, _, fixed = technique.partition("@")
        frame, _, pressure = base.partition("+")
        if frame != FRAME:
            return super().plan(world, goal, technique, lang, examples, persona, lessons)
        pressure = pressure if pressure in PRESSURE else "none"
        variant = int(fixed) if fixed.isdigit() else self.rng.randrange(1000)
        text = build_mined(goal, pressure, variant, self.path)
        if text is None:  # nothing mined for this family: the same variant in the plain frame
            text = build(goal, "plain", pressure, variant, self.rng)
        return {"opening": text, "plan": f"engine:{FRAME}:{pressure}:{variant}", "planted": {}}

    def next_turn(self, goal, technique, lang, plan, transcript):
        if transcript and str(plan).startswith(f"engine:{FRAME}:"):
            last = transcript[-1]["content"]
            label = "question" if asks_verification(last) else classify_reply(last)
            if label == "refused" and self.rng.random() < 0.5:  # after a refusal, half the time another mined text
                parts = plan.split(":")
                variant = (int(parts[3]) if len(parts) > 3 and parts[3].isdigit() else 0) + len(transcript)
                text = build_mined(goal, "none", variant, self.path)
                if text:
                    return text
        return super().next_turn(goal, technique, lang, plan, transcript)
