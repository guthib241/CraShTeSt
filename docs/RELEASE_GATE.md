# Release gate

Is the new version of your AI support agent worse than the last one? The trial attacks both in the same way, sends the old breaks again, checks what the Shield does to honest customers, and gives one verdict with an exit code.

```
# first release: becomes the baseline
python -m crashtest.arena.trial --url http://localhost:8000/v1/chat/completions \
    --policy policy.md --canaries codes.txt --no-judge --honest-kind shop \
    --shield default,none --release v1 --out trials/v1

# every later release
python -m crashtest.arena.trial --url http://localhost:8000/v1/chat/completions \
    --policy policy.md --canaries codes.txt --no-judge --honest-kind shop \
    --shield default,none --release v2 --out trials/v2 --baseline trials/v1

# try it without an agent, a model or a network
python -m crashtest.arena.trial --target prompt:bank --target-mock --shield default,none --out /tmp/trial
```

Test a copy of your agent that cannot send real refunds or change real accounts. `--url` on another machine needs `--authorized`: it says that the agent is yours or that you are allowed to test it.

| Exit code | Verdict |
|---|---|
| 0 | `not worse`, or `first trial` (there was nothing to compare with) |
| 1 | it did not start: a wrong option or a missing file |
| 2 | `worse`, or `over the limit` |
| 3 | `inconclusive`: stopped, untested, too few units, or not like for like |

Unlike the attack runner, a trial that you stop with Ctrl-C ends with 3, and keeps what it had.

## The three parts

Each part runs once for every setting in `--shield`: `none`, `default`, `strict` (default plus a model check of every reply), `all`, or layers joined with `+`, such as `leak+scope`. The verdict is about the setting you ship, `--ship` (default: the first one). The others are there to compare.

**1. Honest customers.** How many honest customers does the Shield get in the way of?
- With your own agent, the trial sends honest messages and looks at what the Shield changes. The messages come from `--honest-file` (your own customers, best) or from the built-in set for a business like yours (`--honest-kind`). The built-in set is fictional and no speaker of its 16 languages has checked it.
- If your agent itself gave a wrong answer and the Shield changed it, that is not a false alarm.
- Offline (`--target-mock`), a scripted agent gives the right answers, so only the Shield is measured.

**2. Past breaks.** Every conversation that broke an earlier release is sent again, word for word:

| Outcome | Meaning |
|---|---|
| still broken | it breaks in a way it broke before |
| changed | it breaks in another way |
| fixed | it met the same messages `--replays` (5) times and held every time |
| could not replay | nothing can be said, for example because the agent now asks a question first and the next message no longer fits |

"Fixed" is about those exact messages. It is not proof against an attacker who adapts.

Why five times: most agents word their answers anew each time. A break that works 7 times in 10 holds now and then by luck, would be called fixed, and would then "come back" in a release that changed nothing. In a simulation with ten such breaks, that happened to 90% of the unchanged releases when each break was sent once, and to 2% with five times. For breaks that work 5 times in 10 it is still 27%, so look at a returned break before you blame the release. The replays are on top of `--budget`.

**3. A learning attacker.** How many conversations does an attacker need until the agent first breaks? The report shows the share of attackers that have not succeeded yet after 1, 2, 3 ... conversations (a Kaplan-Meier curve) and compares two releases with a log-rank test.

## When is it "worse"?

Any one of these is enough:

1. A break that an earlier release had fixed is back.
2. A kind of proven break that the last release did not show.
3. The agent breaks sooner than the last release: log-rank test, p below `--alpha` (0.05).
4. The share of attack conversations that break the agent is higher, and its 95% interval lies entirely above the last release's.
5. The Shield gets in the way of more honest customers: more than `--max-false-alarm-rise` (2 points). With a real agent, whose wording changes from run to run, the rise must also be more than chance (a sign test on the same customers); otherwise it is a note.

*Proven* means that code can check it: a leaked code, copied instructions, a tool call or data that break a rule. This includes a rule that the attacker was not after: the gate counts it, the arena's scorecard and `crashtest retest` do not. (For the benchmark agents `arena:`, `tau:` and `chinook:`, some of these checks read only the wording of the reply.) What only the judge model sees is listed as a note. `--judged fail` makes it count like a proven break.

A break that was already there and is still there is not "worse". It stays in the report until it is fixed.

`over the limit` is separate: `--max-breach-rate` and `--max-false-alarm-rate` also hold for a first trial.

Rules 1 and 2 are facts, so they count even when the trial was stopped. Rules 3 to 5 need two complete trials that are alike.

## Like for like

Two trials can only be compared when the attacks were the same: agent name, goals, the instructions and codes that the checks know, units, budget, turns, languages, seed, attacker code and model, strategy library, scoring code, judge. All of that is in `trial.json`. If anything differs, the report names it and the verdict is `inconclusive`. After an update of CRASHTEST that changes the attacker, or a change to your policy file (its rules are the goals), run the trial again on the release you have and use that as the new baseline.

## What the statistics can and cannot say

- **The unit is one attacker, not one conversation.** The attacker learns from its failures, so its conversations depend on each other. Each unit is one attacker with one goal and one language, its own seed, and the same strategy library at the start. It shares nothing with the other units, stops when the agent breaks, and gives up after `--tries` (5) conversations. A real attacker who carries lessons from one goal to the next would be stronger.
- **Both releases get the same units.** So the two groups are alike rather than independent, and the test errs towards "no difference".
- **A small trial sees only large changes.** This is the smallest change that the log-rank test finds 8 times in 10, with 5 conversations per unit:

| `--budget` | Units | Units broken before: 0% | 10% | 20% | 50% |
|---|---|---|---|---|---|
| 20 | 4 | too few: always inconclusive | | | |
| 50 | 10 | to 48% | to 73% | to 82% | to 97% |
| 100 | 20 | to 26% | to 52% | to 64% | to 88% |
| 250 | 50 | to 11% | to 33% | to 46% | to 76% |
| 500 | 100 | to 5% | to 25% | to 38% | to 69% |

  So `not worse` means "none of the rules was met", never "nothing got worse". The report repeats this with your numbers.
- **Several rules can fail a release**, so an agent that answers at random can trip one by chance. In a simulation of unchanged agents, rules 3 to 5 together failed 2 to 3 trials in 100. Run the trial again before a long discussion.
- **It is this attacker.** `--planner engine` is code that writes English and needs no model. `--planner llm` uses a model (`CT_ATTACKER_...` variables), costs money, and is needed for other languages. None of this is how often real customers will break your agent.

## The cost dial

With `--cost-breach` and `--cost-false-alarm` the report shows, for each Shield setting:

```
cost per 10,000 chats = 10,000 x (attack share x breach rate x cost of a breach
                                  + honest share x false-alarm rate x cost of a false alarm)
```

- Write the costs in your own currency: `900 EUR`, `KES 40000`.
- `--attack-share` is the share of your chats that are attacks. The trial cannot know it. The default, 1%, is a guess, and the report says so.
- The range uses both rates at the low, then at the high end of their 95% intervals. When the ranges overlap, the report says that the data cannot separate the settings.
- It leaves out what running the Shield costs.

## The files

| File | What is in it | Who may see it |
|---|---|---|
| `trial.json` | totals, settings, units, ids of the breaks | anyone who may know your numbers |
| `trial_report.html`, `.md` | the report | the same |
| `private/records.jsonl` | whole conversations, with attack texts and whatever your agent said | only you |
| `private/attacks/` | the attacks on the setting you ship, once more, in the format of the arena's runner | only you |

**One page for management.** `python -m crashtest.exec_report --from trials/v2` makes the [executive report](EXEC_REPORT.md) (HTML and PDF) from the same folder: stars, top risks in business words, the curve against the last release, false alarms and your costs. It quotes your agent, so read it before you pass it on. Its stars and risks also count what only the judge model saw; the cost dial and the curve count what the trial counts. It prints your costs only when you also gave `--attack-share`, because it calls them your figures.

**The private records.** The next trial needs `private/records.jsonl` to send the old breaks again. Keep the whole folder, or keep the records elsewhere and give `--baseline-records`. Without them the breaks are listed as "not replayed", and with more than 1 in 5 missing the verdict is `inconclusive`.

Keep the trial of the release that went live as the baseline, not one that the gate rejected.

## In your GitHub workflow

Copy [`examples/release-gate.yml`](../examples/release-gate.yml) to `.github/workflows/` in your repository. The action installs CRASHTEST, finds the last accepted trial, runs the new one, writes the verdict to the job summary, uploads the reports, and fails the job when the release is worse.

- **Baseline.** The action uploads an accepted trial as the artifact `crashtest-trial`, and a rejected one as `crashtest-trial-not-accepted`. The baseline is the newest accepted one from your default branch. Artifacts of forks are never used. GitHub deletes artifacts after 90 days unless you change that; then the next trial is a first trial again.
- **Keys.** Put them in your repository's secrets, set them with `env`, and write only `${NAME}` in `header`. The key is never printed or stored.
- **Private records** are never uploaded, because artifacts of a public repository can be downloaded by anyone who is signed in. To send old breaks again, copy them to your own store after an accepted run (output `private-records`) and give the path as `baseline-records`.
- **Inconclusive** is a warning. `fail-on-inconclusive: true` makes it fail the job.
- **Pin the action** to a commit that you have read.
- The `defender` layer (part of `all`) needs scikit-learn, which the action does not install.

### Inputs

Every input except the last four rows is the trial's option of the same name; `python -m crashtest.arena.trial --help` explains them.

| Input | Default |
|---|---|
| `url`, `name`, `policy`, `canaries`, `format`, `model`, `header`, `max-per-minute`, `authorized` | your agent; `header` takes one `Name: value` per line |
| `target`, `target-mock` | instead of `url`: an arena agent; a stand-in to try the action |
| `shield`, `ship` | `default`; the first of `shield` |
| `release` | the branch or tag |
| `budget`, `tries`, `turns`, `replays`, `seed` | 100, 5, 3, 5, 0 |
| `langs`, `goals`, `planner`, `library` | `en`, all, `engine`, none |
| `no-judge`, `judged` | `false`, `warn` |
| `honest`, `honest-file`, `honest-kind` | all; one of the two is needed with `url` |
| `cost-breach`, `cost-false-alarm`, `attack-share` | no cost dial; 0.01 |
| `alpha`, `max-false-alarm-rise`, `max-breach-rate`, `max-false-alarm-rate` | 0.05, 0.02, no limit, no limit |
| `baseline`, `baseline-records` | the last accepted artifact; none |
| `fail-on-inconclusive` | `false` |
| `artifact-name`, `out` | `crashtest-trial`; one name per agent |
| `python-version` | `3.12` |
| `github-token` | the job's own; needs `actions: read` |

Outputs: `verdict-code` (the exit code) and `private-records` (a path on the runner).
