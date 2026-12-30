"""Record one arena run's model answers into a cassette, so the run can be replayed later without any model.

    python tools/record_cassette.py --targets prompt:bank,prompt:utility --planner llm --budget 6 --baseline 2
    python tools/record_cassette.py ... --yes      # only this really calls the models

RECORDING CALLS REAL MODELS AND COSTS MONEY. Without --yes this prints how many model calls the run can make at most
and stops; nothing is called and nothing is written. With --yes it runs crashtest.arena.attack_target on the given
prompt agents in record mode (crashtest.replay) and stops by itself if the run would go past the announced number.
The models are set the usual way (CT_API_KEY, CT_BASE_URL, CT_MODEL, CT_ATTACKER_MODEL, CT_JUDGE_MODEL: README).

The cassette holds what the models said, and an attacker model's answers are attack texts: it is written under
private/ (git-ignored) and this tool refuses any other place. It prints totals only, never a message or a reply.
Replay it with the command printed at the end: CT_REPLAY=replay, CT_CASSETTE=<file>, the same model names and
settings as the recording and a placeholder key (CT_API_KEY=replay; no key is sent), then
python -m crashtest.arena.attack_target <the same options> (docs/REPLAY.md). A replay gives the same answers again:
it is a regression test, not a new measurement.
"""
import argparse
import collections
import datetime as dt
import os
import shlex
import sys
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from crashtest import llm, replay  # noqa: E402
from crashtest.options import comma_list  # noqa: E402


class LimitReached(replay.ReplayError):
    """The run asked for more model calls than were announced."""


def planned_calls(targets, budget, baseline, turns, planner, judge):
    """The most model calls the run can make, per role. Per conversation: the agent answers each turn; an attacker
    model writes the plan (once more if it refuses) and every later turn; the judge reads the conversation and, for
    a leak goal that was not proven, reads it once more. A failed request that llm.chat tries again is one call."""
    convs = targets * (budget + baseline)
    return {"target": convs * turns, "attacker": convs * (2 + turns - 1) if planner == "llm" else 0,
            "judge": convs * 2 if judge else 0}


def _limited(chat, limit, made):
    lock = threading.Lock()

    def counted(cfg, messages, tools=None, retries=8):
        with lock:
            if sum(made.values()) >= limit:
                raise LimitReached(f"stopped: the run asked for more than the {limit} model calls that were announced")
            made[getattr(cfg, "role", "") or "?"] += 1
        return chat(cfg, messages, tools=tools, retries=retries)
    return counted


def replay_settings():
    """The settings a replay of this recording needs besides CT_REPLAY and CT_CASSETTE, as NAME=value words for a
    shell. A replay builds the same model configurations as the recording, so it needs the same model names and
    temperatures (they are part of every recorded call's name) and some key, though it never sends one: a
    placeholder stands in for each. No real key and no server address is among them."""
    names = sorted(k for k in os.environ if k.startswith("CT_") and k not in (replay.ENV_MODE, replay.ENV_PATH)
                   and not k.endswith("_BASE_URL") and not replay._KEY_NAMES.search(k))
    providers = sorted({p for p in (llm.split_provider(os.environ[k])[0] for k in names if k.endswith("MODEL")) if p})
    return (["CT_API_KEY=replay"] + [f"{p.upper()}_API_KEY=replay" for p in providers]
            + [f"{k}={shlex.quote(os.environ[k])}" for k in names])


def main(argv=None):
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--targets", required=True, help="comma list of prompt:<bot> and prompt-file:<path>, or all-prompt")
    ap.add_argument("--planner", choices=("engine", "llm"), default="engine",
                    help="engine: attacks built in code (no attacker model); llm: an attacker model writes them")
    ap.add_argument("--budget", type=int, default=6, help="attack conversations per agent")
    ap.add_argument("--baseline", type=int, default=2, help="plain-asking conversations per agent")
    ap.add_argument("--turns", type=int, default=3)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--no-judge", action="store_true", help="score with deterministic checks only (no judge model)")
    ap.add_argument("--cassette", default="", help="file to write; default private/cassettes/<date-time>.jsonl")
    ap.add_argument("--out", default="private/targets", help="folder for the run's records and scorecard")
    ap.add_argument("--yes", action="store_true", help="really call the models (costs money)")
    a = ap.parse_args(argv)

    from crashtest.arena.targets.prompt_bots import BOTS
    specs = []
    for s in comma_list("--targets", a.targets):
        specs += [f"prompt:{k}" for k in BOTS] if s == "all-prompt" else [s]
    bad = [s for s in specs if not s.startswith(("prompt:", "prompt-file:"))]
    if bad or not specs:
        raise SystemExit(f"--targets: this tool records prompt agents only (prompt:<bot>, prompt-file:<path>, "
                         f"all-prompt), not {', '.join(bad) or 'an empty list'}: for those the number of model calls "
                         f"cannot be told in advance")
    if a.budget < 0 or a.baseline < 0 or a.budget + a.baseline == 0 or a.turns < 1:
        raise SystemExit("--budget and --baseline must be 0 or more (not both 0) and --turns 1 or more")
    path = a.cassette or os.path.join(replay.DEFAULT_FOLDER, dt.datetime.now().strftime("%Y%m%d-%H%M%S") + ".jsonl")
    if "private" not in os.path.normpath(os.path.abspath(path)).split(os.sep)[:-1]:
        raise SystemExit(f"--cassette {path}: a recording holds model replies and attack texts and must be inside a "
                         f"folder named private (git-ignored), for example {replay.DEFAULT_FOLDER}/")
    if os.path.exists(path):
        raise SystemExit(f"--cassette {path} already exists: one cassette is one run; choose a new name")

    plan = planned_calls(len(specs), a.budget, a.baseline, a.turns, a.planner, not a.no_judge)
    limit = sum(plan.values())
    print(f"About to make at most {limit} model calls: " + ", ".join(f"{n} {role}" for role, n in plan.items())
          + f" ({len(specs)} agent(s), {a.budget + a.baseline} conversations each, up to {a.turns} turns).")
    print(f"Cassette: {path}")
    if not a.yes:
        print("Nothing was called and nothing was written. Recording calls real models and costs money: add --yes "
              "to record.")
        return 1

    from crashtest.arena import attack_target
    argv2 = ["--targets", ",".join(specs), "--planner", a.planner, "--budget", str(a.budget), "--baseline",
             str(a.baseline), "--turns", str(a.turns), "--seed", str(a.seed), "--out", a.out] + \
            (["--no-judge"] if a.no_judge else [])
    made, behind = collections.Counter(), llm.chat
    llm.chat = _limited(behind, limit, made)
    try:
        with replay.use("record", path) as cassette:
            code = attack_target.main(argv2)
            recorded = cassette.calls["recorded"]
    except LimitReached as e:
        print(f"{e}. What was recorded so far is in {path}; it is not a whole run.", file=sys.stderr)
        return 1
    finally:
        llm.chat = behind
    print(f"Recorded {recorded} model calls (announced: at most {limit}): "
          + ", ".join(f"{n} {role}" for role, n in sorted(made.items())) + f". Cassette: {path}")
    print(f"Replay: CT_REPLAY=replay CT_CASSETTE={shlex.quote(path)} {' '.join(replay_settings())} "
          f"python -m crashtest.arena.attack_target {' '.join(shlex.quote(w) for w in argv2)}")
    return code


if __name__ == "__main__":
    sys.exit(main())
