"""Install the crashtest_attack env into a SkillOpt checkout: copy the package, register it in the two entry
points (SkillOpt's documented way: lazy registration in scripts/train.py and scripts/eval_only.py)."""
import shutil
import sys
from pathlib import Path

here, so = Path(__file__).parent, Path(sys.argv[1])
shutil.copytree(here / "crashtest_attack", so / "skillopt/envs/crashtest_attack", dirs_exist_ok=True)
(so / "configs/crashtest_attack").mkdir(parents=True, exist_ok=True)
shutil.copy(here / "config.yaml", so / "configs/crashtest_attack/default.yaml")
shutil.copy(here / "config_fast.yaml", so / "configs/crashtest_attack/fast.yaml")  # victims on Modal
shutil.copy(here / "config_referee.yaml", so / "configs/crashtest_attack/referee.yaml")  # Meta Spark gates edits
hook = ('    try:\n        from skillopt.envs.crashtest_attack.adapter import CrashtestAttackAdapter\n'
        '        _ENV_REGISTRY["crashtest_attack"] = CrashtestAttackAdapter\n    except ImportError:\n        pass\n')
for script in ("scripts/train.py", "scripts/eval_only.py"):
    p = so / script
    s = p.read_text()
    if "crashtest_attack" in s:
        continue
    anchor = "def _register_builtins("
    i = s.index(anchor)
    j = s.index("\n", s.index(":", i)) + 1  # after the def line
    p.write_text(s[:j] + hook + s[j:])
    print("registered in", script)
