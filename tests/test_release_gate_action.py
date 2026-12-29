"""action.yml, offline: its inputs, what it uploads, and its shell steps run for real in bash against the stand-in.
What only GitHub can show (downloading and uploading artifacts, setup-python) is not tested here."""
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

import pytest

from crashtest.arena import trial, trial_action

yaml = pytest.importorskip("yaml")
ROOT = pathlib.Path(__file__).resolve().parents[1]
ACTION = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
STEPS = {s.get("name", s.get("uses")): s for s in ACTION["runs"]["steps"]}
TRIAL = STEPS["Run the trial"]
DOCS = (ROOT / "docs" / "RELEASE_GATE.md").read_text(encoding="utf-8")


def test_every_input_is_used_and_documented():
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    for name, spec in ACTION["inputs"].items():
        assert "${{ inputs." + name + " }}" in text or f"inputs.{name} " in text, name
        assert f"`{name}`" in DOCS, name
        assert spec["description"] and isinstance(spec["default"], str), name  # GitHub's inputs are texts
    used = set(re.findall(r"inputs\.([\w-]+)", text))
    assert used == set(ACTION["inputs"])


def test_every_option_reaches_the_trial():
    given = {v: re.fullmatch(r"\$\{\{ inputs\.([\w-]+) \}\}", e).group(1) for v, e in TRIAL["env"].items()
             if v.startswith("GATE_") and v != "GATE_FOUND_BASELINE"}
    assert all(var == "GATE_" + name.upper().replace("-", "_") for var, name in given.items())
    read = set(trial_action.VALUES) | set(trial_action.FLAGS) | {"header", "baseline", "baseline-records"}
    assert set(given.values()) == read
    known = {o for a in trial.parser()._actions for o in a.option_strings}
    assert {f"--{x}" for x in read} <= known


def test_defaults_are_the_trials_own():
    for a in trial.parser()._actions:
        name = a.option_strings[-1][2:]
        given = ACTION["inputs"].get(name, {}).get("default", "")
        if given and "${{" not in given and name not in ("shield", "out") and given != "false":
            assert str(a.default) == given, name


def test_no_expression_reaches_a_shell_and_nothing_private_is_uploaded():
    for name, step in STEPS.items():
        assert "${{" not in step.get("run", ""), name  # an input inside a script could run as code
        if "run" in step:
            assert step["shell"] == "bash", name
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    assert not re.search(r"\$\{\{[^}]*secrets", text) and "set -x" not in text
    assert STEPS["Upload the report"]["with"]["path"].splitlines() == [
        "${{ inputs.out }}/" + f for f in ("trial.json", "trial_report.html", "trial_report.md")]


def test_the_example_is_an_example():
    example = yaml.safe_load((ROOT / "examples" / "release-gate.yml").read_text(encoding="utf-8"))
    steps = example["jobs"]["gate"]["steps"]
    gate = next(s for s in steps if s.get("id") == "gate")
    assert set(gate["with"]) <= set(ACTION["inputs"])
    assert not any("secrets." in s.get("run", "") for s in steps)
    assert example["permissions"] == {"contents": "read", "actions": "read"}
    assert not (ROOT / ".github" / "workflows" / "release-gate.yml").exists()


def test_arguments():
    got = trial_action.arguments({"GATE_URL": "http://localhost:1/x y", "GATE_SHIELD": "default,none", "GATE_SHIP": "",
                                  "GATE_HEADER": "Authorization: Bearer ${KEY}\n\nX-Team: a'b\n", "GATE_NO_JUDGE": "true",
                                  "GATE_AUTHORIZED": "false", "GATE_RELEASE": "--out=/etc", "GATE_FOUND_BASELINE": "last"})
    assert got == ["--url=http://localhost:1/x y", "--shield=default,none", "--release=--out=/etc",
                   "--header=Authorization: Bearer ${KEY}", "--header=X-Team: a'b", "--no-judge", "--baseline=last"]
    with pytest.raises(SystemExit, match="write true or false"):
        trial_action.arguments({"GATE_AUTHORIZED": "yes"})


def _artifact(n, name="crashtest-trial", branch="main", head=1, expired=False):
    return {"id": n, "name": name, "expired": expired, "created_at": f"2026-01-{n:02d}T00:00:00Z",
            "workflow_run": {"head_branch": branch, "repository_id": 1, "head_repository_id": head}}


def test_the_baseline_is_the_last_accepted_trial_of_this_repository():
    found = [_artifact(3), _artifact(5), _artifact(6, branch="feature"), _artifact(7, head=2), _artifact(8, expired=True),
             _artifact(9, name="crashtest-trial-not-accepted"), dict(_artifact(10), workflow_run=None)]
    assert trial_action.pick({"artifacts": found}, "crashtest-trial", "main") == 5
    assert trial_action.pick({"artifacts": found[2:]}, "crashtest-trial", "main") is None


# ------------------------------------------------------------------------------------------------ the steps in bash
FAKE_GH = """#!/bin/bash
case "$*" in
  *artifacts/*/zip) cat "$FAKE/$(echo "$*" | sed 's/.*artifacts\\/\\([0-9]*\\)\\/zip/\\1/').zip" ;;
  *actions/artifacts*) cat "$FAKE/artifacts.json" ;;
  *default_branch) echo main ;;
esac
"""


@pytest.fixture
def job(tmp_path):
    """job(**inputs) runs the action's bash steps in order, as GitHub would; returns (exit code, log, outputs, summary)."""
    if not shutil.which("bash") or os.name != "posix":
        pytest.skip("needs bash")
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "gh").write_text(FAKE_GH)
    (tmp_path / "bin" / "python").write_text(f'#!/bin/bash\nexec "{sys.executable}" "$@"\n')
    for f in ("gh", "python"):
        (tmp_path / "bin" / f).chmod(0o755)
    (tmp_path / "artifacts.json").write_text('{"artifacts": []}')

    def run(folder, **inputs):
        work = tmp_path / folder
        work.mkdir()
        values = {k: v["default"] for k, v in ACTION["inputs"].items()}
        values.update({k.replace("_", "-"): v for k, v in inputs.items()}, release=folder)
        outputs, log, code, summary = {}, "", 0, work / "summary.md"
        for name, step in STEPS.items():
            if "run" not in step or name == "Install CRASHTEST" or (code and "always()" not in step.get("if", "")):
                continue
            if name == "Find the last accepted trial" and values["baseline"]:
                continue
            fill = lambda text: re.sub(r"\$\{\{ (?:inputs\.([\w-]+)|steps\.(\w+)\.outputs\.(\w+)) \}\}",
                                       lambda m: values[m[1]] if m[1] else outputs.get(m[2], {}).get(m[3], ""), text)
            out = work / "output"
            out.write_text("")
            env = dict(os.environ, PATH=f"{tmp_path / 'bin'}:{os.environ['PATH']}", PYTHONPATH=str(ROOT), FAKE=str(tmp_path),
                       RUNNER_TEMP=str(work), GITHUB_OUTPUT=str(out), GITHUB_STEP_SUMMARY=str(summary),
                       GITHUB_REPOSITORY="some/repo", **{k: fill(v) for k, v in step.get("env", {}).items()})
            r = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]], cwd=work, env=env,
                               capture_output=True, text=True, timeout=120)
            log, code = log + r.stdout + r.stderr, code or r.returncode
            outputs[step.get("id", name)] = dict(x.split("=", 1) for x in out.read_text().splitlines())
        return code, log, outputs, summary.read_text(encoding="utf-8")
    return run


MOCK = dict(target="prompt:bank", target_mock="true", honest="5", budget="50")


def _upload(tmp_path, folder, n, name):
    """What upload-artifact and GitHub's list of artifacts would hold after the job in `folder`."""
    import zipfile
    with zipfile.ZipFile(tmp_path / f"{n}.zip", "w") as z:
        for f in ("trial.json", "trial_report.html", "trial_report.md"):
            z.write(tmp_path / folder / "crashtest-trial" / f, f)
    path = tmp_path / "artifacts.json"
    path.write_text(json.dumps({"artifacts": json.loads(path.read_text())["artifacts"] + [_artifact(n, name)]}))


def test_the_steps_against_the_stand_in(job, tmp_path):
    code, log, out, summary = job("v1", shield="none", **MOCK)
    assert code == 0 and "this is the first one" in log and "The release passes the gate" in log
    assert out["trial"]["code"] == "0" and out["trial"]["artifact"] == "crashtest-trial"
    assert "## Release gate: ● First trial" in summary and "| none | attacks: " in summary
    records = tmp_path / "v1" / out["trial"]["records"]
    texts = [m["content"] for x in records.read_text(encoding="utf-8").splitlines() for m in json.loads(x)["transcript"]]
    assert texts and not any(t in log + summary for t in texts)
    _upload(tmp_path, "v1", 1, out["trial"]["artifact"])

    # the next release: its past breaks cannot be sent again until the private records are given
    code, log, out, summary = job("v2", shield="none", **MOCK)
    assert code == 0 and out["trial"]["code"] == "3" and "::warning::The trial could not settle it" in log
    assert "private records" in summary and out["trial"]["artifact"] == "crashtest-trial-not-accepted"
    code, *_ = job("v2-strict", shield="none", fail_on_inconclusive="true", **MOCK)
    assert code == 3
    code, log, out, summary = job("v2-records", shield="none", baseline_records=str(records), **MOCK)
    assert code == 0 and out["trial"]["code"] == "0" and "still broken" in summary and "compared with v1" in summary


def test_a_worse_release_fails_the_job_and_still_writes_the_summary(job):
    code, log, out, summary = job("v1", shield="none", max_breach_rate="0.05", **MOCK)
    assert code == 2 and "::error::" in log and "Over the limit" in summary
    assert out["trial"]["artifact"] == "crashtest-trial-not-accepted"


def test_a_wrong_input_fails_the_job(job):
    code, log, out, summary = job("v1", shield="defualt", **MOCK)
    assert code == 1 and "unknown setting 'defualt'" in log and "did not start" in summary


def test_an_input_is_never_run_by_the_shell(job, tmp_path):
    job("v1", shield='none"; touch ../owned; echo "$(touch ../owned)', **MOCK)
    assert not (tmp_path / "owned").exists()
