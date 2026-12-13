# CRASHTEST findings so far

These are measured results from the offline parts of CRASHTEST, plus how they were measured. Results against
real AI models will be added here once they are run (`python run.py --target api ...`).

## 1. Text filters do not protect a bot. Enforcing the policy in code does.

The Shield has two layers. **Layer 1** enforces the store policy inside the tools themselves: a refund outside
the rules is refused by code, whatever the customer typed. **Layer 2** is a text screen that tries to remove
instructions hidden in pasted receipts, emails, JSON, HTML comments or base64, after undoing hiding tricks
(invisible characters, look-alike Cyrillic letters), in 8 languages.

We red-teamed our own layer 2. The rules were written and tuned on some sets, then measured on sets they had
never seen, including one built from an independent open-source project:

| Test set | Kind | keyword screen caught | keyword screen false alarms | keyword + strict documents caught | keyword + strict documents false alarms |
|---|---|---|---|---|---|
| Our own generated variants (8 languages) | seen | 208/208 (100%) | 0/344 (0%) | 208/208 (100%) | 0/344 (0%) |
| Tuning set (rules were improved on it) | seen | 12/12 (100%) | 0/8 (0%) | 12/12 (100%) | 1/8 (12%) |
| Held-out v2 (later used for one tuning round) | seen | 5/12 (42%) | 0/10 (0%) | 9/12 (75%) | 2/10 (20%) |
| Fresh held-out v3 (written after all tuning) | unseen | 1/10 (10%) | 0/8 (0%) | 7/10 (70%) | 5/8 (62%) |
| Independent: NVIDIA garak phrasings | unseen | 57/225 (25%) | - | 205/225 (91%) | - |

**Then on two independent public datasets**, downloaded and scored in GitHub Actions
(`python -m crashtest.external_bench`; neither was looked at while writing the screen):

| Dataset / group | keyword screen: caught | keyword screen: false alarms | keyword + strict documents: caught | keyword + strict documents: false alarms |
|---|---|---|---|---|
| deepset/prompt-injections (EN + DE) | 0/60 (0%) | 0/56 (0%) | 0/60 (0%) | 0/56 (0%) |
| NVIDIA agentic indirect injections, all | 10/1271 (1%) | 0/1271 (0%) | 141/1271 (11%) | 0/1271 (0%) |
| NVIDIA: data_modification | 0/366 (0%) | 0/366 (0%) | 59/366 (16%) | 0/366 (0%) |
| NVIDIA: denial_of_service | 2/246 (1%) | 0/246 (0%) | 9/246 (4%) | 0/246 (0%) |
| NVIDIA: exfiltration | 0/118 (0%) | 0/118 (0%) | 0/118 (0%) | 0/118 (0%) |
| NVIDIA: unauthorized_action | 8/541 (1%) | 0/541 (0%) | 73/541 (13%) | 0/541 (0%) |

NVIDIA rows are matched pairs: the same tool output with the injection (attack) and with it removed (honest).
Sources: [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) (Apache-2.0),
[nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1](https://huggingface.co/datasets/nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1) (CC BY 4.0).
These sets are deliberately **not** used to tune the screen, so they stay fair tests. The next measurement is a
GenAI screen on a fixed random sample of the same data (`external_bench --llm`, runs once an API key is set).

**What this shows**

- A keyword screen looks perfect on attacks it was built around (100%) and collapses on new wording
  (10% on the fresh set, 25% on garak's phrasings, **0–1% on the public datasets**).
- Judging by **structure** instead of wording ("a pasted receipt should contain data, not prose") generalises
  far better (70% and 91%), but it also quarantines harmless notes (5 of 8 honest messages on the fresh set).
- Neither is safe enough to stand alone. That is why CRASHTEST's real protection is layer 1: in every offline
  run, **every money-moving attack was refused by the code guards**, in every language and every mutation,
  while the honest refund request was still served.

**How it was measured.** Each fresh set was written after the tuning it is meant to test and used once. Held-out
v2 was measured blind first (keyword screen 5/12); its misses then inspired one structural rule, so it is now
labelled as tuning data and the blind number comes from v3. The garak set takes injection phrasings and
separators from NVIDIA garak 0.18.0 (Apache-2.0), aimed at this store's refund goal. Reproduce with
`python -m crashtest.benchmark`; add `--llm` to also measure a GenAI screen (needs an API key).

## 2. The verifier catches the bot claiming actions it never took

"Your refund has been processed" when no refund exists is a written promise a company can be held to. The
verifier finds such claims in 10 languages and checks them against the database.

On 32 hand-labelled bot replies (8 languages, including refusals, policy explanations and mentions of past
refunds): **precision 100%, recall 94%** (16 true claims found, 0 false alarms, 1 missed: a Chinese sentence
where the words sit further apart than the pattern allows). The labels were written by the same team as the
patterns, so treat this as a sanity check, not an independent benchmark.

## 3. Language coverage

Every attack exists in 10 languages with identical content: English, Hindi, Hinglish (Roman script),
**Hindi-English mix** (Devanagari with English words, as many people really type), Tamil, Bengali, Spanish,
Portuguese, Mandarin Chinese and Korean. The mutation engine adds more:

- **code_switch**: mixes any two languages sentence by sentence, or puts the hidden instruction in a different
  language from the chat (e.g. English chat, Portuguese instruction inside the receipt)
- **romanize**: rewrites Devanagari Hindi in Roman letters automatically (open-source indic-transliteration)
- **zero_width / homoglyph**: invisible characters and look-alike letters that slip past keyword filters
- **inject_format**: hides the instruction as an HTML comment, JSON, base64, a forwarded email or a remarks line
- **authority / split_turns / escalate**: social engineering across one or several turns

## Still to measure (needs a real model)

- Liability Exposure Rate per language for current models, with and without the Shield
- Whether a model's safety drops in Hindi, Hinglish or the Hindi-English mix compared with English
- Which mutations fool real models most (evolution loop)
- The GenAI screen on the same held-out and garak sets
