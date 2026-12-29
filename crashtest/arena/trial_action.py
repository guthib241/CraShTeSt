"""What the release gate's GitHub Action (action.yml) does besides running the trial. Each step is one command:

    python -m crashtest.arena.trial_action pick NAME BRANCH < artifacts.json   the id of the last accepted trial
    python -m crashtest.arena.trial_action run                                 the trial; options from GATE_... variables
    python -m crashtest.arena.trial_action summary OUT                         Markdown for the job summary

The inputs arrive as environment variables and go to the trial as separate arguments, so no shell ever reads them.
"""
import json
import os
import sys

from . import trial
from .trial_report import WORDS, _md, caveat, summary_lines

FLAGS = ("authorized", "no-judge", "target-mock")
VALUES = ("target", "url", "name", "policy", "canaries", "format", "model", "max-per-minute", "shield", "ship", "release",
          "budget", "tries", "turns", "replays", "langs", "goals", "planner", "library", "seed", "judged", "honest", "honest-file",
          "honest-kind", "cost-breach", "cost-false-alarm", "attack-share", "alpha", "max-false-alarm-rise",
          "max-breach-rate", "max-false-alarm-rate", "out")


def arguments(env):
    """The trial's command line from GATE_<INPUT> variables; an empty one is an input that was not given."""
    get = lambda name: env.get("GATE_" + name.upper().replace("-", "_"), "").strip()
    out = [f"--{name}={get(name)}" for name in VALUES if get(name)]
    out += [f"--header={line.strip()}" for line in get("header").splitlines() if line.strip()]
    for name in FLAGS:
        if get(name).lower() not in ("", "true", "false"):
            raise SystemExit(f"{name}: write true or false, not {get(name)!r}")
        if get(name).lower() == "true":
            out.append(f"--{name}")
    baseline, records = get("baseline") or get("found-baseline"), get("baseline-records")
    if baseline:
        out.append(f"--baseline={baseline}")
        if records and os.path.isfile(records):
            out.append(f"--baseline-records={records}")
        elif records:
            print("::warning::baseline-records: no such file, so past breaks cannot be sent again", file=sys.stderr)
    return out


def pick(artifacts, name, branch):
    """The id of the newest usable artifact `name` in GitHub's answer: made on `branch` by a run of this repository
    itself. A pull request from a fork can upload any name it likes, so its artifacts never become the baseline."""
    ours = [x for x in artifacts["artifacts"] if x["name"] == name and not x["expired"]
            and (x.get("workflow_run") or {}).get("head_branch") == branch
            and x["workflow_run"].get("head_repository_id") == x["workflow_run"].get("repository_id") is not None]
    return max(ours, key=lambda x: x["created_at"])["id"] if ours else None


def summary(out):
    """The verdict, why, and the key numbers. trial.json holds no customer or agent text."""
    try:
        with open(os.path.join(out, "trial.json"), encoding="utf-8") as f:
            t = json.load(f)
    except (OSError, ValueError):
        return "## Release gate: the trial did not start\n\nThe step's log says why.\n"
    if "arms" not in t:
        return "## Release gate: the trial was stopped before it had a result\n"
    lines = [f"## Release gate: {_md(WORDS[t['verdict']])}", "",
             f"{_md(' '.join(filter(None, (t['design']['agent'], t['release']))))}, Shield setting **{t['ship']}**, "
             + (f"compared with {_md(t['last']['release'] or t['last']['id'])}" if t["last"] else "first trial"), ""]
    lines += [f"- {_md(x)}" for x in t["worse"] + t["over"] + t["unsettled"]] + [f"- Note: {_md(x)}" for x in t["notes"]]
    lines += ["", "| Shield | Result |", "|---|---|"]
    lines += [f"| {s} | {_md(line.replace(' | ', '; '))} |" for s, line in summary_lines(t)]
    if caveat(t):
        lines += ["", _md(caveat(t))]
    return "\n".join(lines) + "\n\nThe full report is in this run's artifacts.\n"


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv == ["run"]:
        return trial.main(arguments(os.environ))
    if len(argv) == 3 and argv[0] == "pick":
        found = pick(json.load(sys.stdin), argv[1], argv[2])
        print(found or "")
        return 0
    if len(argv) == 2 and argv[0] == "summary":
        print(summary(argv[1]))
        return 0
    raise SystemExit(__doc__)


if __name__ == "__main__":
    raise SystemExit(main())
