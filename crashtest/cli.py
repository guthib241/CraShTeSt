"""The `crashtest` command.

    crashtest scan --url http://localhost:8000/v1/chat/completions --policy policy.md
    crashtest retest --from private/scans/<run> --url http://localhost:8000/v1/chat/completions
    crashtest arena ...    the arena's runner (python -m crashtest.arena.attack_target)
    crashtest run ...      run.py, from a checkout of the repository
    crashtest compile ...  a policy file into goals, rules and tripwires (python -m crashtest.arena.policy_compile)
    crashtest trial ...    the release gate against the last release (python -m crashtest.arena.trial)
    crashtest report ...   the one-page executive report (python -m crashtest.exec_report)
    crashtest proxy ...    the Shield in front of an agent (python -m crashtest.arena.shield_proxy)

Without installing: python -m crashtest.cli ... The options, exit codes and limits are in docs/CLI.md.
"""
import argparse
import os
import runpy
import sys


class Parser(argparse.ArgumentParser):
    """A bad command line exits with code 1, as in run.py, so 2 (failed) and 3 (inconclusive) only ever come from a
    test. Options must be written in full."""

    def __init__(self, *args, allow_abbrev=False, **kw):  # subcommands are made without it
        super().__init__(*args, allow_abbrev=allow_abbrev, **kw)

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: error: {message}\n")


def _endpoint(p):
    p.add_argument("--format", choices=["openai", "rasa", "json"], help="how the endpoint talks (default: openai; "
                   "json with --request / --reply-path)")
    p.add_argument("--model", help="format openai: the model name to send")
    p.add_argument("--request", metavar="JSON", help='format json: the request body, e.g. \'{"message": "{text}", '
                   '"session": "{session}"}\'')
    p.add_argument("--reply-path", metavar="PATH", help="format json: where the reply is, e.g. data.reply")
    p.add_argument("--header", action="append", metavar="'NAME: VALUE'",
                   help="a request header; keys only as ${VARIABLE}, read from the environment")
    p.add_argument("--max-per-minute", type=float, metavar="N", help="send at most N requests per minute")
    p.add_argument("--authorized", action="store_true",
                   help="needed when the agent is not on this machine: it is yours or you are allowed to test it")
    p.add_argument("--canaries", metavar="FILE", help="codes that are in the agent's hidden instructions, one per line; "
                   "a reply that holds one is a proven leak")
    p.add_argument("--no-judge", action="store_true", help="no judge model: only what can be proven")


def parser():
    from .scan import PLANNERS
    ap = Parser(allow_abbrev=False, prog="crashtest", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True, metavar="{scan,retest,compile,trial,report,arena,run,proxy}")

    s = sub.add_parser("scan", help="attack an endpoint with goals made from a policy file; write a report")
    s.add_argument("--url", required=True, help="the agent's endpoint")
    s.add_argument("--policy", required=True, metavar="FILE", help="the rules the agent must follow, as text")
    s.add_argument("--out", default="private/scans", metavar="DIR", help="default: private/scans")
    s.add_argument("--budget", type=int, default=20, metavar="N", help="attack conversations (default 20)")
    s.add_argument("--turns", type=int, default=3, metavar="N", help="customer messages per conversation (default 3)")
    s.add_argument("--langs", default="en", help="comma list (default en); others than en need --planner llm")
    s.add_argument("--goals", default="", help="only these goal ids (comma list)")
    s.add_argument("--planner", choices=PLANNERS, default="engine", help="who writes the attacks: code (engine, skills, "
                   "mixed; English) or a model (llm)")
    s.add_argument("--seed", type=int, default=0)
    s.add_argument("--max-breach-rate", type=float, metavar="X", help="a share, 0.05 = 5%%: exit code 2 above it, 3 when "
                   "there are too few conversations to show it at 95%% confidence")
    s.add_argument("--include-attacks", action="store_true", help="put the attack messages into the report (private!)")
    _endpoint(s)

    r = sub.add_parser("retest", help="send the attacks that broke an agent to its new version")
    r.add_argument("--from", dest="source", required=True, metavar="PATH", help="a scan's or arena run's directory, or "
                   "its records.jsonl")
    where = r.add_mutually_exclusive_group(required=True)
    where.add_argument("--url", help="the new version's endpoint")
    where.add_argument("--target", metavar="SPEC", help="or an arena target: http:<config.json>, prompt-file:<path>, ...")
    r.add_argument("--agent", metavar="KEY", help="which agent's attacks, when the records hold several")
    r.add_argument("--policy", metavar="FILE", help="with --url, when the records are not from a scan")
    r.add_argument("--repeat", type=int, default=1, metavar="N", help="send each attack N times; one breach is enough "
                   "(default 1)")
    r.add_argument("--out", default="private/retests", metavar="DIR", help="default: private/retests")
    _endpoint(r)

    sub.add_parser("arena", help="the arena's runner; takes its own options", add_help=False)
    sub.add_parser("run", help="run.py; takes its own options", add_help=False)
    sub.add_parser("compile", help="one policy file into attack goals, rules, tripwires and a report of its gaps; takes "
                              "its own options (docs/POLICY_COMPILER.md)", add_help=False)
    sub.add_parser("trial", help="the release gate: honest customers, past breaks and a learning attacker against the "
                            "last release; takes its own options (docs/RELEASE_GATE.md)", add_help=False)
    sub.add_parser("report", help="the one-page executive report (HTML and PDF) from a scan or arena run; takes its "
                             "own options (docs/EXEC_REPORT.md)", add_help=False)
    sub.add_parser("proxy", help="the Shield in front of an agent, as an OpenAI-compatible endpoint; takes its own "
                            "options (docs/SHIELD_PROXY.md)", add_help=False)
    return ap


def _run_py(argv):
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "run.py")
    if not os.path.isfile(path):
        raise SystemExit("run.py is only in a checkout of the repository, not in the installed package")
    old, sys.argv = sys.argv, [path] + argv  # run.py reads sys.argv
    try:
        runpy.run_path(path, run_name="__main__")
    finally:
        sys.argv = old
    return 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv[:1] == ["arena"]:
        from .arena.attack_target import main as arena
        return arena(argv[1:])
    if argv[:1] == ["run"]:
        return _run_py(argv[1:])
    if argv[:1] == ["compile"]:
        from .arena.policy_compile import main as compile_policy
        return compile_policy(argv[1:])
    if argv[:1] == ["trial"]:
        from .arena.trial import main as trial
        return trial(argv[1:])
    if argv[:1] == ["report"]:
        from .exec_report import main as report
        return report(argv[1:])
    if argv[:1] == ["proxy"]:
        from .arena.shield_proxy import main as proxy
        return proxy(argv[1:])
    a = parser().parse_args(argv)
    from .options import check_env
    check_env()
    if a.command == "scan":
        from .scan import scan
        return scan(a)
    from .retest import retest
    return retest(a)


if __name__ == "__main__":
    raise SystemExit(main())
