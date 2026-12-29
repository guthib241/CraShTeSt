"""The `crashtest` command.

    crashtest scan --url http://localhost:8000/v1/chat/completions --policy policy.md
    crashtest arena ...    the arena's runner (python -m crashtest.arena.attack_target)
    crashtest run ...      run.py, from a checkout of the repository

Without installing: python -m crashtest.cli ... crashtest scan --help lists the options.
"""
import argparse
import os
import runpy
import sys


class Parser(argparse.ArgumentParser):
    """A bad command line exits with code 1, as in run.py, so 2 (failed) and 3 (inconclusive) only ever come from a
    test. Options must be written in full."""

    def __init__(self, *args, **kw):
        super().__init__(*args, allow_abbrev=False, **kw)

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
    ap = Parser(prog="crashtest", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True, metavar="{scan,arena,run}")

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

    sub.add_parser("arena", help="the arena's runner; takes its own options", add_help=False)
    sub.add_parser("run", help="run.py; takes its own options", add_help=False)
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
    a = parser().parse_args(argv)
    from .scan import scan
    return scan(a)


if __name__ == "__main__":
    raise SystemExit(main())
