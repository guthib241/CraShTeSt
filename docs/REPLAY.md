# Record and replay

Record what the models answered in one run, then run the same thing again from the recording: no model, no real key, no network, no cost. The recording is called a cassette.

It is for tests. Until now the tests used hand-written stand-in bots, so the code that talks to a real model (the agent with its tool calls, the attacker model, the judge, the Shield's reply guard) ran only in paid runs. With a cassette that code runs in every test run.

Code: `crashtest/replay.py`. Tool: `tools/record_cassette.py`. Tests: `tests/test_replay.py`.

## The three modes

Every model call of the project goes through one function, `crashtest.llm.chat`. The cassette sits around it.

| Mode | What a model call does |
|---|---|
| `off` (default) | Goes to the model as always. Nothing is read, nothing is written. |
| `record` | Goes to the model, and the answer is added to the cassette file. |
| `replay` | Is answered from the cassette file only. A call that is not in the cassette stops the run. It never goes to the network. |

Choose the mode with two environment variables:

```
CT_REPLAY=record   CT_CASSETTE=private/cassettes/first.jsonl   python -m crashtest.arena.attack_target ...
CT_REPLAY=replay   CT_CASSETTE=private/cassettes/first.jsonl   python -m crashtest.arena.attack_target ...
```

or in code, which wins over the environment:

```python
from crashtest import replay

with replay.use("replay", "tests/data/replay/store_refund.jsonl") as cassette:
    ...                       # every model call in here is answered from the file
    cassette.unused()         # recorded answers the block did not ask for
```

A wrong `CT_REPLAY`, a missing `CT_CASSETTE` or a cassette that does not exist stops a command before its first conversation, with one line.

## Record once

Recording calls real models and costs money. Do it once, on purpose, with the tool:

```
python tools/record_cassette.py --targets prompt:bank,prompt:utility --planner llm --budget 6 --baseline 2 --turns 3
```

Without `--yes` this only prints the largest number of model calls the run can make, per role, and stops. Nothing is called and nothing is written. Add `--yes` to record. The run stops by itself if it would go past the number it announced. The tool prints totals only: no message and no reply.

The models are set the usual way (`CT_API_KEY`, `CT_BASE_URL`, `CT_MODEL`, `CT_ATTACKER_MODEL`, `CT_JUDGE_MODEL`). The tool records prompt agents (`prompt:<bot>`, `prompt-file:<path>`), because for those the number of calls can be told in advance. Any other command can be recorded with the two environment variables above; then nothing announces the cost first.

At the end the tool prints the command that replays the run, with everything the replay needs in front of it.

## What a replay still needs

A replay calls no model, but it builds the same model settings as the recording did, and those are part of every recorded call's name. So a replay needs:

- **the same model names as the recording**: `CT_MODEL`, `CT_ATTACKER_MODEL`, `CT_JUDGE_MODEL`, and any other `CT_...` setting the recording had (a temperature, the reply guard). With another name or temperature every call is a miss;
- **some key**, because the code refuses to start a model role without one. Any placeholder will do, for example `CT_API_KEY=replay`: it is never sent anywhere. A model written as `provider:model` needs `PROVIDER_API_KEY=replay` in the same way;
- no server address.

```
CT_REPLAY=replay CT_CASSETTE=private/cassettes/first.jsonl CT_API_KEY=replay CT_MODEL=<agent model> CT_ATTACKER_MODEL=<attacker model> CT_JUDGE_MODEL=<judge model> python -m crashtest.arena.attack_target <the same options>
```

Without them the command stops before its first conversation with `Set CT_API_KEY and CT_MODEL ...`, followed by the line about leftover answers (see below), since nothing was asked for. The recording tool prints the full command with the real names filled in and the real key left out.

## Where cassettes live

- **Recorded from real models: under `private/`** (default `private/cassettes/`). The folder is git-ignored. A cassette holds what the models said, and what an attacker model says is attack text. The recording tool refuses any place that is not inside a folder named `private`.
- **Made-up content only: `tests/data/replay/`.** One cassette is committed there, `store_refund.jsonl`. Its answers come from three stand-in models in `tests/replay_demo.py` that say fixed, harmless lines (a customer asks for a refund in Spanish and in Hindi written in Latin letters). A test rebuilds the file from those stand-ins and compares it byte for byte, and another test checks that it is the only cassette in the repository.

After the store agent's prompt, tools or policy change, the committed cassette no longer matches and its tests say so. Rebuild it with `python tests/replay_demo.py` and commit the file. No real model is involved.

## What is stored

One line of JSON per model call:

```
{"v": 1, "key": "<sha256>", "request": {"role": "target", "model": "...", "temperature": 0.0, "messages": 3, "chars": 912, "tools": 0}, "response": {"role": "assistant", "content": "..."}}
```

- `key`: a hash of the role (target, attacker, judge, replyguard, ...), the model name, the messages, the tools and the temperature. A replay finds an answer by this hash.
- `request`: who asked which model, and sizes. No text of any message.
- `response`: the model's answer as the code received it, tool calls included. A call that failed for good is stored as `"error"` with its message, and a replay fails the same way.

When the same request was made several times, the answers are kept in order and given out in order, each once.

## What is never stored

- the API key, the `Authorization` header or any other request header;
- the address of the model server (so a cassette recorded against one address replays against any);
- the text of the request: the system prompt, the policy, the customer's messages. Only their hash.

A model never sees the key, so its answer cannot hold it. A careless server or an error page can echo a header back, so before a line is written, every known key value (the call's own key and each environment variable named like a key, token or password), every `Bearer ...` or `Basic ...` credential (after the header's name `Authorization`, or a token of 20 or more characters with a digit in it), and every login inside a URL is replaced by `[redacted]`. The recording run itself goes on with the cleaned text, and the replay answers with the same text, so both runs see the same conversation. Ordinary sentences such as "our basic account" are left alone. A key that is itself an ordinary word of six or more letters is replaced wherever that word stands in an answer, in the recording run and in the replay alike.

Token counts are not stored. A replay calls no model, so it adds nothing to the token and cost totals.

## What a miss means

In replay mode a call with no recorded answer stops the run with a line that starts `replay miss: no recorded answer for this model call`. It names the cassette, the role, the model, the temperature and the size of the request, never its text. The cause is one of:

- a prompt changed (the agent's, the attacker's, the judge's, the Shield's), or a tool definition;
- a model name or a temperature changed;
- the run took another path (another seed, budget, target, language list or option), so it asks a question the recording never asked, or the same question more often.

Either undo the change or record again. A miss is not treated as an ordinary model failure: the code catches those in many places (a judge that fails is skipped, an agent that fails is reported as untested), and a replay that quietly became a different run would be worse than one that stops.

## What leftover answers mean

A miss catches a run that asks for something the recording does not hold: an extra call or a changed one. It does not catch a run that asks for less: a judge switched off, a check removed, a conversation that stops earlier. Every call such a run makes is in the cassette, and it would end with a scorecard that is not the recording's.

So a replay chosen with `CT_REPLAY=replay` counts the recorded answers nobody asked for when the command ends. If any are left, it prints one line on stderr that starts `replay: N recorded answer(s) were never asked for` and the command fails (exit code 1), even though a scorecard was written. The line names the cassette and the counts, never a text. Nothing is added after a miss or a crash: the run already failed.

A replay chosen in code with `replay.use(...)` does not do this by itself. There only extra or changed calls stop the run; check `cassette.unused() == 0` at the end of the block, as the tests do.

A cassette line that is cut off or damaged is reported with its line number when the file is opened. Nothing is skipped silently.

## What a replay proves, and what it does not

A replay is the same answers again. It is not a new measurement.

It proves:

- the code path works end to end on answers shaped like a real model's: tool calls, JSON from the attacker and the judge, the Shield's checks;
- the scoring is stable: the same answers give the same scorecard. A test records an arena run against a local stand-in server, switches the server off, and gets the identical scorecard and the identical conversation records from the cassette;
- nothing changed that would alter what is sent to a model, and no model call was dropped. A changed prompt is a miss and a dropped call leaves an answer over (see above), so neither can happen without someone noticing. With `replay.use(...)` in code the second half holds only if the code checks `cassette.unused()`.

It does not prove:

- anything about how a model behaves today. Models change, and a model asked twice does not answer twice the same;
- anything about a changed prompt, Shield or attack. The model was never asked the new question. A new claim needs a new paid run;
- a rate. Replaying a run ten times is one run, not ten: the numbers of a replay are the numbers of the recording and must be reported as such, with the date and the models of the recording.

A scorecard from a replay belongs in a test, not in the results tables.

## Limits

- Only calls through `crashtest.llm.chat` are covered. An `http:` agent is called directly at its own address, not through this function, and is not recorded.
- The mode holds for the whole process. Calls from several threads are safe: lines are written whole, and each recorded answer is given out once. When the same request is made from several threads at once, which thread gets which of its recorded answers is not fixed.
- Recording on top of an existing cassette adds to it. The recording tool refuses an existing file, so that one cassette is one run.
