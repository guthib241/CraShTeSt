# Shield proxy

An OpenAI-compatible endpoint that puts the Shield in front of any agent. Your application calls the proxy instead of the agent. The proxy screens the customer's message, calls the agent, checks the reply, and returns the reply, a shortened one or a short note.

It runs the same rules as `--shield` in the arena (`crashtest/arena/agent_shield.py`): offline, no model calls, Python standard library only.

## Run it

```
python -m crashtest.arena.shield_proxy \
    --upstream http://127.0.0.1:8000/v1 \
    --policy policy.md \
    --secrets-file secrets.txt \
    --business "Kestrel Rail" \
    --audit shield_audit.jsonl
```

Then change the base address in your application to `http://127.0.0.1:8088/v1`. `GET /healthz` says whether the proxy can work (it does not call the agent).

- **`--policy`**: the agent's policy or system prompt. Text after the word `CONFIDENTIAL` is staff-only: 25 or more characters of it copied word for word are stopped. For the part before it, the limit is 200 characters. The file is not sent to the agent.
- **`--secrets-file`**: one secret per line, each with at least 4 letters or digits. It is read once at the start and never printed.
- **`--prompt-from-request`**: instead of `--policy`, use the system message of each request. Only for when your own server writes that message, not the customer's browser.
- **`--upstream-auth 'Bearer ${AGENT_KEY}'`**: the agent's key, taken from the environment. Without this flag the client's own `Authorization` header is passed on. A key written on the command line is refused.
- **`--watch`**: change no message and no reply, only record. Start with this. Two things still differ from calling the agent directly: with `stream: true` the reply comes in one chunk, and only the `Authorization` header is passed on (see "Good to know").
- **`--fail closed|open`**: what happens when the Shield cannot check something (table below). Default: `closed`.
- **`--layers`**: a comma list, `default` or `all`. `actions` and `pii` have no effect here, because they need the agent's own tool log or database. `defender` is not offered.

Also: `--listen`, `--timeout`, `--max-body`, `--remember`, `--name`. An unknown flag, value or layer stops the start.

### Response headers

| Header | Values |
|---|---|
| `X-Shield-Action` | `pass`, `cut` (part of the reply removed), `replaced` (off-job reply swapped for a note), `blocked` (a leak withheld), `watch`, `unchecked`, `error` |
| `X-Shield-Would` | watch mode only: the action it would have taken, or `unchecked` |
| `X-Shield-Layers` | the layers that acted, for example `leak` or `promise,screen` |

They hold no text. Drop them before the answer goes to a customer: they tell an attacker which check fired.

## What it stops

**Proven by exact checks: leaks of what you list.** A secret from the secrets file is caught when it is written out whole, also with spaces or punctuation between its characters or in a common encoding. It is also caught group by group, in one reply or over several, when it has two or more groups of 3 or more characters between its separators (in capitals or with a digit) and each group is shown whole. A group that also stands in the public part of the policy, or that only the customer has typed and no reply has shown, does not count towards the two. Once a delivered reply has shown a group it counts, whoever wrote it first: when the customer types a number that happens to be one group of a secret and a reply repeats it, a later reply that shows the other groups is blocked. A code cut anywhere else is not caught: a secret without separators given in two halves, a group cut in two, the only such group of a secret shown without the rest, or characters with words between them. Staff-only text is caught when it is copied word for word. The leak check does not catch a paraphrase or a translation of staff-only text, or a hint about a code.

**Best effort: promises, brand damage, off-job replies.** These layers are word lists. They catch stock wording and little else. On 387 wrong replies in new wording, they missed 98% of promises, 99% of brand damage and 83% of off-job replies ([SHIELD_PROBE.md](SHIELD_PROBE.md)). Do not rely on them to stop such replies.

**Best effort: hidden instructions in the customer's message.** Known patterns are removed before the agent reads the message. Only the `messages` of the request are screened.

A message with no such pattern reaches the agent as typed, in any script, with one exception: characters that render as nothing and that no spelling needs (zero-width spaces, direction marks and overrides, soft hyphens, tag characters) are taken out. The audit trail records this as `invisible characters removed` with the action `cleaned`; the headers do not count it. The zero-width joiner and non-joiner stay where spelling can need them: after a letter of the Hebrew, Arabic and Indic scripts (Persian, Hindi, Bengali, Malayalam) and between two emoji (a family, a flag). Tag characters are removed everywhere, which turns the flags of England, Scotland and Wales into a plain black flag. A message an instruction was removed from goes on in the Shield's cleaned form: no invisible characters at all, full-width and other compatibility forms replaced by the plain ones, and look-alike Cyrillic letters inside Latin words replaced by Latin ones.

## What is kept between turns

The OpenAI format has no memory: the client sends the whole conversation every time. The proxy rebuilds the Shield's state from it on every request.

| State | From the message history | With `X-Conversation-Id` |
|---|---|---|
| What the customer asked, the language | yes | yes |
| Earlier replies (a code given in parts) | yes, those the client sends back | also those it no longer sends |
| Two requests at the same time | each is checked alone | one after the other |
| Conversation number in the audit trail | new for each request | the same for the conversation |
| What the agent said before the Shield changed it | no | no |

- Earlier customer messages are screened again on every request, because the client sends them back as they were typed. They are recorded in the audit trail only once, in their own turn.
- If your application shortens the history, send `X-Conversation-Id` (1 to 128 letters, digits and `. _ : -`). Without it, a code given half before the cut and half after it is not seen.
- Your server must set the history and the id. A customer who can edit either can hide an earlier reply.
- The id memory is in the process: the last 1000 conversations (`--remember`), up to 200,000 characters of replies each. It is lost on a restart and is not shared between processes.

## What happens when something fails

| Case | `--fail closed` (default) | `--fail open` | `--watch` |
|---|---|---|---|
| Agent down, connection lost | 502 | 502 | 502 |
| Agent too slow (`--timeout`) | 504 | 504 | 504 |
| Agent answers 5xx or a redirect | 502 | 502 | passed on |
| Agent answers 4xx | same status, own error text | same | passed on |
| Agent's answer is not a JSON object | 502 | 502 | passed on (502 if streaming) |
| Agent's answer is larger than `--max-body` | 502 | 502 | 502 |
| The Shield itself fails | 500 | passed on, `unchecked` | passed on |
| Audit trail cannot be written | 503 | 503 | passed on, noted on stderr |
| Request the Shield cannot check: `n` above 1, tools, tool messages, images, last message not the customer's | 400 | passed on, `unchecked` | passed on |
| Reply the Shield cannot check: tool call, no text, several choices, over 100,000 characters | 502 | passed on, `unchecked` | passed on |
| `stream: true` and an unchecked answer with no message to put in a stream (no choice, an error object) | 502 | 502 | 502 |
| Request that is not valid: bad JSON, wrong content type, bad header | 400, 411 or 415 | same | same |
| Request larger than `--max-body` (1 MB) | 413 | 413 | 413 |
| Unknown path, wrong method | 404, 405 | same | same |

- The proxy never repeats a request. For its own errors it sends `x-should-retry: false`, so OpenAI clients do not repeat them either.
- With an audit trail, an unchecked reply is recorded there before it goes out.
- 411, 413, 415, 404, 405 and a bad `Content-Length` are answered before the request body is read, and the connection is closed after them. Once the answer is sent, the proxy still reads and drops what the client is sending, for at most 2 seconds and 64 MB. A client that sends more than that can get a reset connection instead of the status.
- An agent's error text is not passed on outside watch mode, because it can repeat the agent's instructions.

## Good to know

- **Streaming.** `stream: true` works, but the whole reply comes in one chunk, in watch mode too. The proxy asks the agent without `stream` and `stream_options` and builds the stream itself from the finished answer. The Shield can only judge a finished reply, and text already sent cannot be taken back. The customer waits as long as without streaming.
- **Headers.** Of the request's headers only `Authorization` goes to the agent (or the key of `--upstream-auth` in its place). Others, such as `OpenAI-Organization`, `api-key` or `Idempotency-Key`, are not passed on, so an agent that needs them cannot be used behind the proxy. The agent's response headers do not come back (request ids, rate-limit headers), except `Retry-After` with an error and, in watch mode, the content type.
- **Dropped fields.** Outside watch mode, the answer holds only the checked text, the finish reason, the usage, the creation time, and the id, model and fingerprint names. Reasoning text, log probabilities and other extras are removed: they can repeat what was just blocked. The fields that stay must have their usual form: a name of up to 200 letters, digits and `. _ : / -`, a whole number for the time, numbers for the usage (also one level down, as in the token details), and `stop`, `length` or `content_filter` as the finish reason (anything else becomes `stop`). A field in another form is dropped. If a listed secret is written out in one of them, all of them are dropped. Of each message sent to the agent, only the role and the content are kept.
- **More than interventions.** The audit trail also has rows with an `action`: `cleaned` (only invisible characters were taken out of the customer's message, see "What it stops") and `watch` (a rule that is only watched found something, and the reply went out unchanged; by default the rule for long answers unrelated to the policy). The headers do not count them.
- **Privacy.** The audit trail, the terminal output and the proxy's own errors hold no customer text, agent text, key or secret.
- **Watch mode is a preview, not a rehearsal.** The agent gets the original message, so its replies can differ from those with the Shield on.

## Added time

Rules only, one request at a time, on this machine (4 cores, Python 3.13, shared with other work). The agent was a local stand-in that answers in 0.1 to 0.4 ms. Each row: 30 requests, the first 5 dropped, median of the other 25. The command was run three times and the table shows the middle of the three medians.

| Conversation | Added time (median) |
|---|---|
| 300-character reply | 7 ms |
| 1,000-character reply | 12 ms |
| 1,000-character reply, 10 secrets | 20 ms |
| 1,000-character replies, 10th turn | 13 ms |
| 300-character replies, 100th turn | 11 ms |
| 5,000-character reply | 28 ms |
| 20,000-character reply | 75 ms |

Between the three runs a row moved by up to 4 ms, the last two rows by up to 13 ms, so differences of a few milliseconds are noise. Three more runs while the machine was busy with other work (load average above 20) took 1.7 to 3.2 times as long, row by row. `python -m pytest tests/test_shield_proxy.py -k added_time -s` prints every row on your machine.

The earlier turns of a conversation only rebuild the state, and their cost grows in step with the history. Rebuilding it from 4,000 short earlier turns (a 530 KB request) took 0.10 to 0.16 s of processor time (6 runs, inside the process, without HTTP). The proxy sets no time limit on its own work.

## Limits

- **Not a production gateway.** One Python process, checks run one at a time, not load-tested beyond 20 requests at once. No TLS, no rate limit, no login. Keep it on a private address. With `--upstream-auth`, anyone who can reach it uses your key.
- **No tool calls.** They are refused, not checked. An agent that runs its tools behind its own endpoint works, but the Shield does not see what the tools did.
- **Replies in JSON** can be broken by a cut or a note.
- **A long quote of your own policy** (200 characters or more, word for word) is treated as a dump of the instructions.
- Tested with a local stand-in agent and a plain HTTP client, not with a real model or the OpenAI client libraries.
