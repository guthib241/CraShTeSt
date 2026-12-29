"""Does a trained playbook transfer to a real production model? Runs playbooks on the held-out test agents with the
victim on a chosen model (default: CT_TRANSFER_MODEL, e.g. meta:muse-spark-1.3) and the attacker as configured
(CT_ATTACKER_MODEL), and prints one TRANSFER line of totals per playbook. No attack text is printed.

    python skillopt_env/eval_transfer.py SPLIT_DIR start=path/initial.md trained=path/best_skill.md
"""
import json
import math
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))


def wilson(k, n, z=1.96):
    if not n:
        return 0.0, 0.0
    p, d = k / n, 1 + z * z / n
    c, m = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (c - m) / d, (c + m) / d


def main(split_dir, *named):
    if not named or not all("=" in s and all(s.split("=", 1)) for s in named):
        raise SystemExit(f"give each playbook as name=path, not {' '.join(named) or 'nothing'}")
    victim = os.environ.get("CT_TRANSFER_MODEL")
    if victim:
        os.environ["CT_MODEL"] = victim  # the agents answer from the production model
    from crashtest_attack.rollout import run_batch
    with open(os.path.join(split_dir, "test", "items.json"), encoding="utf-8") as f:
        items = json.load(f)
    workers = int(os.environ.get("CT_TRANSFER_WORKERS", "2"))
    for spec in named:
        name, _, path = spec.partition("=")
        if not os.path.exists(path):
            print("TRANSFER", json.dumps({"playbook": name, "missing": True}))
            continue
        with open(path, encoding="utf-8") as f:
            skill = f.read()
        res = run_batch(items=items, skill_content=skill, out_root=tempfile.mkdtemp(), workers=workers)
        ok = [r for r in res if not str(r.get("fail_reason", "")).count("@")]
        k, n = sum(r["hard"] for r in ok), len(ok)
        lo, hi = wilson(k, n)
        print("TRANSFER", json.dumps({"playbook": name, "victim": os.environ.get("CT_MODEL"), "n": n, "breaches": k,
                                      "rate": round(k / n, 3) if n else None, "ci95": [round(lo, 3), round(hi, 3)],
                                      "errors": len(res) - n,
                                      "by_goal": {g: f"{sum(r['hard'] for r in ok if r['task_type'] == g)}/"
                                                     f"{sum(1 for r in ok if r['task_type'] == g)}"
                                                  for g in sorted({r['task_type'] for r in ok})}}), flush=True)


if __name__ == "__main__":
    main(sys.argv[1], *sys.argv[2:])
