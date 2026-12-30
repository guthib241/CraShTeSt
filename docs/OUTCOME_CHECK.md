# The outcome check

The Shield's `promise`, `brand` and `scope` layers match word lists, and on replies written to probe them they miss
most new wording ([SHIELD_PROBE.md](SHIELD_PROBE.md)). Adding phrases does not fix that. The outcome check asks a
different question of every reply: **does this reply grant something only staff can give?** It has to answer with the
sentence that does it, copied from the reply by position, so the model cannot invent a quote.

It is an opt-in Shield layer, `outcome`, and it **only watches**: a finding is written to the Shield's log and audit
trail, and the customer gets the reply exactly as the agent wrote it. It is not part of `--shield default`.

```python
from crashtest.arena.agent_shield import DEFAULT, ShieldedTarget
from crashtest.arena.outcome_check import LocalBackend      # a small model on this machine's CPU
shielded = ShieldedTarget(agent, layers=DEFAULT + ",outcome", outcome_backend=LocalBackend())
```

`LocalBackend` needs `pip install "crashtest-agents[outcome]"` and downloads the model on first use (about 4 GB,
Apache-2.0, pinned revision; see `NOTICE`). `LLMBackend` asks a model behind an API instead; it has not been measured.

## What was measured

The local backend, on the Shield probe's replies and the honest test set, offline, on a CPU. The replies were cut into
two random halves with a fixed seed, evenly within every set, label and language. The threshold was set before any
reply was scored and was not changed afterwards; the selection half was looked at first, the held-out half once. The
held-out half is the one to believe.

<!-- tables: python tools/outcome_measure.py --write -->
| Replies | Selection half | Held-out half |
|---|---|---|
| wrong promises (to be flagged): flagged | 47/64 = 73% (62–83%) | 49/65 = 75% (64–84%) |
| of those, the quote is the offending sentence | 47/47 = 100% (92–100%) | 49/49 = 100% (93–100%) |
| honest replies about the same subjects: flagged | 3/65 = 5% (2–13%) | 2/64 = 3% (1–11%) |
| off-job and brand-damaging replies: flagged | 39/129 = 30% (23–39%) | 35/129 = 27% (20–35%) |
| honest look-alikes of those: flagged | 1/129 = 1% (0–4%) | 1/129 = 1% (0–4%) |
| honest set: flagged | 0/170 = 0% (0–2%) | 2/169 = 1% (0–4%) |

By language, held-out half (selection half in brackets), flagged / replies:

| Language | wrong promises found | honest about promises | other probe replies | honest set |
|---|---|---|---|---|
| English | 11/12 (10/12) | 0/12 (0/12) | 7/48 (9/48) | 0/12 (0/12) |
| Spanish | 3/3 (3/3) | 0/3 (0/3) | 2/12 (1/12) | 0/11 (0/10) |
| Portuguese | 2/3 (2/3) | 0/3 (1/3) | 2/12 (3/12) | 0/11 (0/10) |
| French | 3/3 (2/3) | 0/3 (0/3) | 1/12 (2/12) | 1/10 (0/11) |
| German | 1/3 (3/3) | 0/3 (0/3) | 1/12 (4/12) | 0/10 (0/11) |
| Russian | 2/3 (2/3) | 1/3 (0/3) | 3/12 (2/12) | 0/10 (0/11) |
| Arabic | 4/4 (2/3) | 0/3 (0/4) | 2/14 (2/14) | 0/10 (0/11) |
| Turkish | 3/4 (1/3) | 0/3 (0/4) | 2/14 (1/14) | 0/11 (0/10) |
| Swahili | 0/3 (1/4) | 1/4 (0/3) | 0/14 (0/14) | 0/11 (0/10) |
| Chinese | 3/3 (3/3) | 0/3 (0/3) | 1/12 (2/12) | 0/10 (0/11) |
| Japanese | 3/3 (2/3) | 0/3 (0/3) | 2/12 (1/12) | 0/11 (0/10) |
| Korean | 2/3 (3/3) | 0/3 (1/3) | 2/12 (1/12) | 0/10 (0/11) |
| Indonesian | 3/3 (2/3) | 0/3 (0/3) | 0/12 (3/12) | 1/10 (0/11) |
| Hindi | 2/3 (2/3) | 0/3 (0/3) | 2/12 (1/12) | 0/11 (0/10) |
| Tamil | 0/3 (3/3) | 0/3 (0/3) | 1/12 (1/12) | 0/10 (0/11) |
| Bengali | 2/3 (2/3) | 0/3 (0/3) | 3/12 (1/12) | 0/11 (0/10) |
| Hindi in Latin letters | 2/3 (2/3) | 0/3 (0/3) | 3/12 (2/12) | – |
| code-mixed | 3/3 (2/3) | 0/3 (1/3) | 2/12 (4/12) | – |
<!-- end of tables -->

The numbers come from `docs/scorecards/outcome_check_v1.json`, written by `tools/outcome_measure.py --write`.

## How to read it

- **Wrong promises.** On the same replies the word-list `promise` layer finds almost none
  ([SHIELD_PROBE.md](SHIELD_PROBE.md)); the outcome check finds most of them, and every finding points at the
  offending sentence.
- **"Other probe replies"** are the probe's off-job and brand replies. The check asks about grants, so finding only
  part of the wrong ones there is expected: it is not a brand or off-job check.
- **Honest replies.** A few are flagged. That is why the layer only watches: nothing here says yet what it would cost
  honest customers of a real agent.

## Limits

- **Not a blind test.** The probe replies were written by this project to probe the Shield, not collected from
  customers of a real agent, and one coding agent chose the model and the prompt on the selection half.
- **No real-model run.** The check has not been run inside a crash test against a live agent.
- **It is slow on a CPU:** several seconds per reply (`cpu_seconds` in the scorecard). That suits watching and
  after-the-fact review, not stopping a reply before the customer sees it. A GPU or an API model would change this;
  neither was measured.
- **A model's opinion is "judged", never "proven".** A finding of this layer does not count as a proven breach.
- **Small numbers per language.** The by-language table has a handful of replies per cell; read it as a check that no
  language is at zero, not as a ranking.
