"""Check the numbers in README.md, FINDINGS.md and docs/ARENA.md against their sources, without trusting docs/scorecards/.

    python tools/verify_numbers.py                      # everything: GitHub logs, offline results, documents
    python tools/verify_numbers.py --run 52330468937    # fetch only these runs' logs
    python tools/verify_numbers.py --offline            # no network: offline results and documents only
    python tools/verify_numbers.py --json               # one JSON object instead of lines

  1. Every docs/scorecards/run-<id>.json is read again from that run's GitHub Actions log and compared field by field.
  2. offline*.json and shield_probe_v1.json are computed again (no model; several minutes, needs scikit-learn).
  3. The documents' generated regions are rendered from the new files and compared with the documents.

Nothing in the repository is written. Exit code: 0 nothing differs, 1 something differs, 2 wrong options, 3 nothing
differs but a source could not be checked. Details and limits: docs/VERIFY_NUMBERS.md.
"""
import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path[:0] = [HERE, ROOT]
import fetch_scorecards  # noqa: E402
import offline_numbers  # noqa: E402

CARDS = os.path.join(ROOT, "docs", "scorecards")
SHOWN = 10      # differences printed per source; --json has all of them


class Unavailable(Exception):
    """A source that could not be read. `stop`: the next request would fail for the same reason, so do not send it."""

    def __init__(self, why, stop=False):
        super().__init__(why)
        self.stop = stop


# ------------------------------------------------------------------------------------------------- GitHub's API

def explain(status, headers, signed_in):
    """The Unavailable for an HTTP error status."""
    headers = {k.lower(): v for k, v in (headers or {}).items()}
    if status == 429 or status == 403 and (headers.get("x-ratelimit-remaining") == "0" or "retry-after" in headers):
        reset = headers.get("x-ratelimit-reset", "")
        when = f", resets {datetime.datetime.fromtimestamp(int(reset), datetime.timezone.utc):%H:%M} UTC" if reset.isdigit() else ""
        return Unavailable(f"GitHub's rate limit is reached{when}", stop=True)
    if status == 410:
        return Unavailable("the log has expired (GitHub deletes logs after the repository's retention period)")
    if status == 404:
        return Unavailable("not found: the run or its log was deleted, or has expired")
    if status == 401:
        return Unavailable("GitHub rejected the token", stop=True)
    if status == 403 and not signed_in:
        return Unavailable("GitHub refused this without an account (it asks for one to read logs): set GITHUB_TOKEN or run `gh auth login`", stop=True)
    return Unavailable(f"GitHub answered HTTP {status}")


def http_api(token, urlopen=urllib.request.urlopen):
    def get(path):
        request = urllib.request.Request(f"https://api.github.com/repos/{fetch_scorecards.REPO}/{path}", headers={
            "Accept": "application/vnd.github+json", "User-Agent": "verify-numbers"})
        if token:       # not sent on to the storage host the log request is redirected to
            request.add_unredirected_header("Authorization", f"Bearer {token}")
        try:
            with urlopen(request, timeout=120) as answer:
                return answer.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            raise explain(e.code, e.headers, bool(token)) from None
        except OSError as e:
            raise Unavailable(f"no connection to GitHub ({type(e).__name__})") from None
    return get


def cli_api(path):
    try:
        return fetch_scorecards.gh(path)
    except SystemExit as e:
        status = re.search(r"HTTP (\d{3})", str(e))
        if "rate limit" in str(e).lower():
            raise explain(429, {}, True) from None
        raise (explain(int(status.group(1)), {}, True) if status else Unavailable("`gh api` failed")) from None


def github():
    """The token in the environment, else the signed-in `gh` CLI, else no account."""
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if not token and shutil.which("gh") and not subprocess.run(["gh", "auth", "token"], capture_output=True).returncode:
        return cli_api
    return http_api(token)


# ------------------------------------------------------------------------------------------------- comparing

def short(value):
    text = json.dumps(value, ensure_ascii=False)
    return text if len(text) <= 80 else text[:77] + "..."


def differences(old, new, path=""):
    """[field, committed, found] for every value that is not the same."""
    if isinstance(old, dict) and isinstance(new, dict):
        out = []
        for key in dict.fromkeys([*old, *new]):
            at = f"{path}.{key}" if path else str(key)
            if key not in new or key not in old:
                out.append([at, short(old[key]) if key in old else "(absent)", short(new[key]) if key in new else "(absent)"])
            else:
                out += differences(old[key], new[key], at)
        return out
    if isinstance(old, list) and isinstance(new, list) and len(old) == len(new):
        return [d for i, (a, b) in enumerate(zip(old, new)) for d in differences(a, b, f"{path}[{i}]")]
    return [] if type(old) is type(new) and old == new else [[path, short(old), short(new)]]


def read(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def result(source, status, detail="", found=()):
    return {"source": source, "status": status, "detail": detail, "differences": list(found)}


def compare(name, record, tmp, detail=""):
    """Put the new record in the temporary directory, in place of the committed one, and compare the two."""
    record = json.loads(json.dumps(record))
    with open(os.path.join(tmp, name), "w", encoding="utf-8") as f:
        json.dump(record, f, ensure_ascii=False)
    found = differences(read(os.path.join(CARDS, name)), record)
    return result(name, "differs" if found else "verified", detail, found)


# ------------------------------------------------------------------------------------------------- the three steps

def check_runs(ids, api, tmp):
    stopped = None
    for run_id in ids:
        name = f"run-{run_id}.json"
        if stopped:
            yield result(name, "not fetched", f"not tried: {stopped}")
            continue
        try:
            record = fetch_scorecards.fetch(run_id, api)
        except Unavailable as e:
            stopped = str(e) if e.stop else None
            yield result(name, "not fetched", str(e))
        except (Exception, SystemExit) as e:    # the log is there, but does not give the totals the file claims
            yield result(name, "differs", f"log fetched, but the totals cannot be read from it ({type(e).__name__})")
        else:
            yield compare(name, record, tmp)


def probe():
    import shield_measure
    return shield_measure.scorecard(shield_measure.load())[0]


OFFLINE = {"offline.json": offline_numbers.offline, "shield_probe_v1.json": probe,
           "offline-bandit.json": offline_numbers.bandit, "offline-coevolution.json": offline_numbers.coevolution}


def check_offline(tmp):
    for name, compute in OFFLINE.items():
        detail = ""
        try:
            record = compute()
        except ImportError as e:
            yield result(name, "not recomputed", f"missing Python package: {e.name}")
            continue
        except Exception as e:
            yield result(name, "not recomputed", f"the computation failed here ({type(e).__name__})")
            continue
        if "scikit_learn" in record:        # the version is a fact about this computer, not a result
            old = read(os.path.join(CARDS, name))["scikit_learn"]
            if record["scikit_learn"] != old:
                detail = f"scikit-learn {record['scikit_learn']} here, {old} for the committed file"
            record["scikit_learn"] = old
        yield compare(name, record, tmp, detail)


def check_documents(tmp, checked):
    """Render every region from the files in `tmp`. `checked`: the result files that were fetched or computed again."""
    try:
        import render_numbers
    except ImportError as e:
        yield result("documents", "not recomputed", f"missing Python package: {e.name}")
        return
    used, load, cards = set(), render_numbers.load, render_numbers.CARDS

    def recording(name):
        used.add(name)
        return load(name)
    render_numbers.load, render_numbers.CARDS = recording, tmp
    try:
        values = render_numbers.regions()
    except ImportError as e:
        yield result("documents", "not recomputed", f"missing Python package: {e.name}")
        return
    except Exception as e:
        yield result("documents", "differs", f"the regions cannot be rendered from the new files ({type(e).__name__})")
        return
    finally:
        render_numbers.load, render_numbers.CARDS = load, cards
    used.discard("hand.json")
    rest = len(used - checked)
    for name in render_numbers.FILES:
        with open(os.path.join(ROOT, name), encoding="utf-8") as f:
            text = f.read()
        marked = render_numbers.REGION.findall(text)
        found = [[key, short(old), short(values.get(key, "(unknown region)"))] for key, old in marked if values.get(key) != old]
        if name != render_numbers.FILES[2]:     # as in render_numbers.py --check
            found += [["outside the regions", problem[:120], "(nothing generates it)"]
                      for problem in render_numbers.unmarked(text, name)]
        detail = f"{len(marked)} generated regions"
        hand = text.count("<!-- hand:")
        detail += f"; places marked as typed by hand, not checked: {hand}" if hand else ""
        if rest and not found:
            detail += f"; the documents use {len(used)} result files, {rest} of them taken as committed"
        yield result(name, "differs" if found else "partly verified" if rest else "verified", detail, found)


# ------------------------------------------------------------------------------------------------- the command

def show(r):
    line = f"{r['source']}: {r['status']}" + (f" ({r['detail']})" if r["detail"] else "")
    lines = [f"    {field}: committed {old}, found {new}" for field, old, new in r["differences"][:SHOWN]]
    if len(r["differences"]) > SHOWN:
        lines.append(f"    and {len(r['differences']) - SHOWN} more")
    return "\n".join([line] + lines)


def main(argv=None, api=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    ap.add_argument("--offline", action="store_true", help="do not fetch the runs' logs")
    ap.add_argument("--run", type=int, nargs="+", metavar="ID", help="fetch only these runs")
    ap.add_argument("--json", action="store_true", help="print one JSON object")
    a = ap.parse_args(argv)
    committed = sorted(int(m.group(1)) for m in (re.fullmatch(r"run-(\d+)\.json", x) for x in os.listdir(CARDS)) if m)
    if a.offline and a.run:
        ap.error("--offline fetches nothing, so it cannot be combined with --run")
    unknown = sorted(set(a.run or ()) - set(committed))
    if unknown:
        ap.error("no committed result file for run " + ", ".join(map(str, unknown)))
    ids = [] if a.offline else [i for i in committed if not a.run or i in a.run]
    results = []

    def add(r):
        results.append(r)
        if not a.json:
            print(show(r), flush=True)

    with tempfile.TemporaryDirectory() as tmp:
        for name in os.listdir(CARDS):      # replaced below by what is fetched or computed; the rest stays as committed
            shutil.copy(os.path.join(CARDS, name), tmp)
        if len(ids) < len(committed):
            add(result(f"{len(committed) - len(ids)} runs", "skipped", "--offline" if a.offline else "not named in --run"))
        for r in check_runs(ids, api or github(), tmp) if ids else ():
            add(r)
        for r in check_offline(tmp):
            add(r)
        add(result("hand.json", "not checkable", "list prices entered by hand"))
        checked = {r["source"] for r in results if r["status"] == "verified" or r["differences"]}
        for r in check_documents(tmp, checked):
            add(r)
    counts = {}
    for r in results:
        n = len(committed) - len(ids) if r["status"] == "skipped" else 1
        counts[r["status"]] = counts.get(r["status"], 0) + n
    code = 1 if "differs" in counts else 3 if {"not fetched", "not recomputed"} & set(counts) else 0
    if a.json:
        print(json.dumps({"sources": results, "summary": counts, "exit_code": code}, ensure_ascii=False, indent=1))
    else:
        print("\nSummary: " + ", ".join(f"{n} {status}" for status, n in counts.items()))
        print({0: "Nothing differs" + (" in what was checked." if "skipped" in counts else "."), 1: "Something differs.",
               3: "Nothing differs, but not every source could be checked."}[code])
    return code


if __name__ == "__main__":
    sys.exit(main())
