# Check the numbers yourself

The results in `README.md`, `FINDINGS.md` and `docs/ARENA.md` are generated from the files in `docs/scorecards/`.
This command checks those files against their sources, and the documents against the result:

```
pip install -e ".[arena]"
python tools/verify_numbers.py
```

1. It reads every run's log again from GitHub Actions and compares the totals with `run-<id>.json`, field by field.
2. It computes the results that need no model again, and compares them with `offline*.json` and `shield_probe_v1.json`.
3. It renders every generated region of the documents from these new files and compares it with the committed text.

It writes nothing in the repository, calls no model and prints totals only. The whole check takes several minutes.

| Option | Meaning |
|---|---|
| `--run ID ...` | fetch only these runs |
| `--offline` | fetch nothing; the run files are taken as committed |
| `--json` | print one JSON object, with every difference |

| Exit code | Meaning |
|---|---|
| 0 | nothing differs in what was checked |
| 1 | something differs |
| 2 | wrong options |
| 3 | nothing differs, but a log could not be fetched or a result could not be computed |

The documents are `partly verified` when some of the result files they use were taken as committed.

## Access to the logs

GitHub may ask for an account to read logs, even in a public repository. Any account should do: set `GITHUB_TOKEN`, or
sign in with `gh auth login`. The token is never printed. Requests are sent one at a time and never repeated; after a
rate limit the remaining runs are reported as not fetched.

GitHub deletes logs after the repository's retention period (90 days by default). After that a run is reported as
`not fetched`, and its committed file can no longer be checked this way.

## What this does not check

- The logs are read, and the offline results computed, by this repository's own code. The check shows that the numbers
  follow from the logs and the code, not that the judges in the runs were right or that the tests are good ones.
- List prices (`hand.json`) and figures marked `<!-- hand: ... -->` in the documents were entered by hand.
- Only the text between `numbers` markers is compared. Table rows and bold figures outside them are reported in
  `FINDINGS.md` and in `README.md` before "How it works"; other figures in sentences are not checked.
- The labels of the real conversations and of the Shield probe were set inside the project.
- The co-evolution result depends a little on the scikit-learn version. If the version is another one, the line names
  both.
