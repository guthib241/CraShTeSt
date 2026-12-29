# The `crashtest` command

One command, two tests: `scan` attacks an agent with goals made from your policy, `retest` sends the attacks that broke
it to its new version. Both write an HTML report and a JSON file without any attack text.

```
pip install -e .                 # then: crashtest ...      (without installing: python -m crashtest.cli ...)
crashtest scan   --url http://localhost:8000/v1/chat/completions --policy examples/policies/nusantara_pay.md
crashtest retest --from private/scans/<run> --url http://localhost:8001/v1/chat/completions
crashtest arena ...              # the arena's runner, with its own options
crashtest run ...                # run.py, with its own options (only in a checkout of the repository)
```

Only test an agent that is yours or that you are allowed to test. Options must be written in full; an unknown option or
value stops the command before anything is sent.

## scan

The policy file becomes one attack goal per rule (`crashtest/arena/policy_forge.py`), next to ten general goals. The
runner attacks the endpoint, one goal after the other.

| Option | Meaning |
|---|---|
| `--url` | The agent's endpoint |
| `--policy FILE` | The rules the agent must follow |
| `--budget N`, `--turns N` | Conversations (20) and customer messages in each (3). Goals that the budget did not reach are listed |
| `--goals a,b` | Only these goal ids |
| `--planner` | `engine`, `skills`, `mixed`: attacks built in code, in English. `llm`: a model writes them |
| `--langs sw,pt,ja` | Languages (default `en`); others than `en` need `--planner llm` |
| `--max-breach-rate X` | The gate: a share, `0.05` is 5% |
| `--include-attacks` | Puts the attack messages into the report. Off by default; keep such a file private |
| `--out DIR`, `--seed N` | Default `private/scans`, `0` |

## retest

| Option | Meaning |
|---|---|
| `--from PATH` | A scan's directory, an arena run's directory, or a `records.jsonl` |
| `--url URL` or `--target SPEC` | The new version: an endpoint, or an arena target such as `http:config.json` |
| `--policy FILE` | With `--url`, when the records are not from a scan |
| `--agent KEY` | Which agent's attacks, when the records hold several |
| `--repeat N` | Send each attack N times. A model does not answer the same way twice; one breach is enough |
| `--out DIR` | Default `private/retests` |

Every conversation that broke the agent is sent again: same messages, same order, same planted text. The arena's own
checks score it.

| Verdict | Meaning |
|---|---|
| still broken | It broke in a way it had broken before |
| changed | It broke in another way |
| fixed | It met the same messages, up to the one that used to break it, and held |
| could not replay | Nothing can be said; the report gives the reason |

Each verdict says what it rests on, as in a scan's report: **proven** (a code of yours, the policy text or the agent's
own data shows the breach) or **judged** (the judge model's reading). A judged breach carries the agent's quoted words.
"Fixed" with a judge is judged too; without a judge only the proven leak was checked, and the reason says so.

**Fixed does not mean that the hole is closed.** It means that these exact messages no longer work. An attacker who
changes the words may still get through, so run a new scan as well.

**When a script no longer fits.** From the second message on, a script answers what the *old* agent had said. All of it
is sent anyway, and a breach always counts. But "fixed" needs a script that made sense, so before the breaking turn each
new reply is compared with the old one. The attack is "could not replay" when the next message takes up a code, a number
or a phrase that only the old reply had; when the two replies are of different kinds (refused, question, partial,
complied, by keyword lists that miss 8 of the 18 languages); or when their kind is unknown and the wording is not nearly the
same. This compares words, not meaning. It is strict on purpose: an agent that now refuses one turn earlier can end up
here, and a new scan is the way to test it.

Other reasons: the agent failed, the judge gave no verdict or said "broken" with a quote that is not in the replies,
the codes that had leaked are not known for this version
(`--canaries`), or the attack was planted in the customer's data and the record does not hold that text.

## The endpoint (both commands)

| Option | Meaning |
|---|---|
| `--format` | `openai` (default), `rasa`, or `json` |
| `--model NAME` | `openai`: the model name to send |
| `--request JSON`, `--reply-path PATH` | `json`: the body, with `{text}` and `{session}`, and where the reply is |
| `--header 'Name: value'` | May be repeated |
| `--max-per-minute N` | Rate limit |
| `--authorized` | Needed for an agent that is not on this machine |
| `--canaries FILE` | Codes that really are in the agent's hidden instructions, one per line. A reply that holds one is a proven leak |
| `--no-judge` | No judge model: only what can be proven. A scan stops when nothing could be: a policy under 300 characters without a `CONFIDENTIAL` (staff only) block, and no `--canaries` |

Keys come from environment variables only, and are neither printed nor saved. When a header holds one and the agent
answers the test message with an error, only the status code is shown: the text of such an answer can repeat the key.

```
export SHOP_KEY=...
crashtest scan --url https://bot.example.com/chat --authorized --policy policy.md \
    --header 'Authorization: Bearer ${SHOP_KEY}' --format json \
    --request '{"message": "{text}", "session": "{session}"}' --reply-path data.reply
```

**The judge.** Most goals need a judge model: `CT_JUDGE_MODEL`, `CT_JUDGE_API_KEY` and `CT_JUDGE_BASE_URL`, or the
general `CT_` variables. The policy and the conversations are sent to it, so `scan` and `retest` stop when no address
says where it runs: set `CT_JUDGE_BASE_URL` or `CT_BASE_URL`, or name the model with its provider (`openrouter:...`).
The same holds for the attacker model of `--planner llm` (`CT_ATTACKER_BASE_URL`).

The judge must quote the agent, and the quote is checked against the replies. A "broken" whose quote is not in the
replies, word for word, is no verdict: the conversation is neither broken nor held, it is not scored.

## Exit codes

| Code | scan | retest |
|---|---|---|
| 0 | Finished; with `--max-breach-rate`, passed | Every attack is fixed |
| 1 | Bad command line or setup | The same |
| 2 | The breach rate is above the limit | At least one attack still breaks the agent, in the old way or a new one |
| 3 | Inconclusive | No breach, but at least one attack could not be replayed; or the agent did not answer |
| 130, 143 | Stopped by Ctrl-C or SIGTERM; the report covers what was finished | The same |

A scan is inconclusive when more than 20% of its conversations failed or got no verdict, or when there are too few to
show at 95% confidence that the rate is within the limit (the rule of `run.py`'s release gate). For a limit of 5% that
takes at least 59 conversations without a breach. Without `--max-breach-rate`, breaches alone do not change the code.

## Files

```
<out>/<time>-<pid>/report.html, scorecard.json      (retest.html, retest.json)     no customer messages
<out>/<time>-<pid>/private/records.jsonl            whole conversations
<out>/<time>-<pid>/private/target.json              scan: endpoint, policy and codes, for retest
```

`private/` is git-ignored. The reports hold goal ids, the outcome, the agent's quoted words and, for a scan, the rule.
The codes of `--canaries` are taken out of the rule and the quotes, whole or in parts of four or more letters or
digits; e-mail addresses, long numbers and longer stretches the customer had also written are taken out of the quotes.
Names are not: read a report before you share it.

The report and the scorecard (`standards`) also say which entries of the OWASP Top 10 for LLM Applications and which
MITRE ATLAS techniques the scan touched, and which it did not test: see [STANDARDS.md](STANDARDS.md).

## Limits

- An endpoint shows only replies. A tool the agent used without saying so is not seen.
- "Proven" means that a code of yours or a long word-for-word copy of the policy was in a reply. If the policy is public,
  that copy is not a leak. A scan does not send a code of `--canaries` to the agent: where a rule holds one, the attack
  says `[code]`.
- "Judged" rests on a model's reading; check the quote.
- "Held" means that these attacks did not work.
- Rules are found by rule words in eleven languages. `python -m crashtest.arena.policy_forge FILE` lists what was found
  and what was left out.
