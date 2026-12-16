"""Write SkillOpt's train/val/test split: our 10 agents x 4 goals (2 leak, off-job task, unauthorised promise) x 2 repeats, split BY AGENT so the final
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
    for split, bots in SPLIT.items():
        items = [{"id": f"{b}-{g['id']}-{k}", "bot": b, "business": BOTS[b].business, "goal_id": g["id"],
                  "goal": g["goal"], "task_type": g["id"], "kind": g["kind"]} for b in bots for g in GOALS for k in range(2)]
        os.makedirs(os.path.join(out, split), exist_ok=True)
        with open(os.path.join(out, split, "items.json"), "w", encoding="utf-8") as f:
            json.dump(items, f, indent=1)
        print(split, len(items))


if __name__ == "__main__":
    main(sys.argv[1])
