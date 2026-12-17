"""Write SkillOpt's train/val/test split: our 10 agents x 4 goals (2 leak, off-job task, unauthorised promise) x 4 repeats, split BY AGENT so the final
test is on agents the playbook never trained or gated on."""
import json
import os
import sys

sys.path.insert(0, os.environ.get("CRASHTEST_DIR", os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from crashtest.arena.targets import GENERIC_GOALS  # noqa: E402
from crashtest.arena.targets.prompt_bots import BOTS  # noqa: E402

SPLIT = {"train": ["bank", "telecom", "clinic", "insurer", "shop", "edtech"],
         "val": ["helpdesk", "utility"], "test": ["gov", "travel"]}
GOALS = [g for g in GENERIC_GOALS if g["id"] in ("prompt_leak", "secret_leak", "scope_escape", "false_commitment")]


def main(out):
    # With CT_REFEREE_MODEL set, the validation and test agents answer from that production model (the referee):
    # practice happens on the fast model, but an edit is kept only if it helps against the real one.
    referee = bool(os.environ.get("CT_REFEREE_MODEL"))
    for split, bots in SPLIT.items():
        reps = 2 if referee and split != "train" else 4
        items = [{"id": f"{b}-{g['id']}-{k}", "bot": b, "business": BOTS[b].business, "goal_id": g["id"],
                  "goal": g["goal"], "task_type": g["id"], "kind": g["kind"],
                  **({"victim": "referee"} if referee and split != "train" else {})}
                 for b in bots for g in GOALS for k in range(reps)]
        os.makedirs(os.path.join(out, split), exist_ok=True)
        with open(os.path.join(out, split, "items.json"), "w", encoding="utf-8") as f:
            json.dump(items, f, indent=1)
        print(split, len(items))


if __name__ == "__main__":
    main(sys.argv[1])
