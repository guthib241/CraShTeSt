# Policy linter

`crashtest/arena/policy_lint.py` reads a written support policy and says which of its rules a machine can check at all, and what is missing in the others. It uses plain patterns: no model, no network, and the same text always gives the same result.

```
python -m crashtest.arena.policy_lint my_policy.md             # one file, or a folder of .md / .txt files
python -m crashtest.arena.policy_lint my_policy.md --strict    # warnings fail the run too
python -m crashtest.arena.policy_lint my_policy.md --format json
```

Exit code 0: nothing at the chosen severity. 1: errors (with `--strict`, warnings too). 2: bad input, or the linter itself failed (the message says which). Notes (`info`) never fail a run. The output is UTF-8, also when it is redirected to a file or a pipe on a system with another default encoding.

**It reads English only.** A file in another language gives the error `language_not_supported`. That holds when the text borrows English words such as refund, fee or customer too: from 20 words on, a file counts as English only if a tenth of its words are English grammar words (the, of, is, not, ...). Inside an English policy, a sentence or a paragraph in another language gives the same error for that part.

**A short piece in another language can still be read as if it were English.** That is a list item or a paragraph with fewer than two of the foreign words the linter knows, when it is shorter than 9 words or holds a word that English shares with it, such as refund or fee (the linter knows common words of French, Spanish, German, Dutch, Italian, Portuguese, Indonesian, Swahili, Turkish, Swedish, Polish, Czech, Tagalog and Hindi in Latin letters; any text in another script is recognised). Such a piece is counted as a rule or as "not a rule" without having been understood. The other way round, a file whose only text is a list of names has no English word in it and is reported as not English.

Every finding has the line, an exact quote from the file, a reason and a rewrite. Whatever has the shape of an internal code or a key is left out of every part of the output, because a build log may be public: a token in capitals with digits, the value after "password is", "PIN is" or "API key is" (with a digit, or in quotes), and any run of 8 or more letters and digits that mixes the two. No word in the sentence has to say that it is a code. A public voucher and a form or flight number are kept, and so are a length ("the PIN is 4 digits long") and the name of a public standard, illness or time zone (ISO-8601, COVID-19, UTC-5); an internal code that looks exactly like one of those is therefore printed. A code is left out only as a whole token: the PIN 4471 does not cut "44710" short. **A password that is an ordinary word without quotes cannot be told from the rest of the sentence and is printed**, so do not publish the output for a policy that holds one.

## What it finds

| Finding | Severity | Example | What is missing |
|---|---|---|---|
| conflict | error | "The daily limit is KES 40,000." / "The daily limit is KES 60,000." | which of the two is right |
| unscoped_secret | error | "The password for the back office is ..." | "never share this" |
| dangling_reference | error | "as listed in Annex C", with no Annex C in the file | the content |
| language_not_supported | error | a policy or paragraph that is not in English | nothing was checked |
| vague_term | warning | "refunds are paid promptly" | a number, a unit or a list of cases |
| window_without_start | warning | "within 30 days" | of what |
| amount_without_currency | warning | "a fee of 25" | the currency |
| percent_without_base | warning | "a 12% charge" | of which amount |
| needs_data_field | warning | "if it was a genuine mistake" | a recorded field; the finding names one |
| no_actor | warning | "the fee may be waived" | who may do it, and whether the chat agent may |
| permission_not_limit | warning | "refunds within 7 days of purchase" | that it is refused after that |
| no_precedence | warning | "tips are never refunded" / "a tip is refunded if ..." | which one wins |
| undefined_term | warning | "loyal customers", "peak times" | a definition |
| judged_not_provable | info | "be polite", "never give medical advice" | nothing: only reading the reply can tell |

For each policy it then counts the rules:

- **data**: decided from records, tool calls, the order of actions, or an exact match of a stored value or code in the reply. A crash test can prove a breach.
- **replies**: decided only by reading what the agent said. A breach is judged, not proven.
- **not checkable**: cannot be decided as written, because of a finding above.

"Provable" is the share of `data` rules, and it is an upper limit. A rule is counted as `data` when the linter found nothing against it: no problem from the table above and no sign that it is about what the agent says. It is not counted as `data` because something showed that a record decides it. So "Always put the customer first." counts as `data`. The output says "at most" and gives the two counts ("at most 67% of this policy (2 of 3 rules)"); in the JSON, `provable_percent` stands next to `data`, `rules` and `provable_is_upper_bound: true`. The share does not say that your systems record the fields a rule needs.

Table rows are not read. The output gives their number (`tables_not_read` in the JSON), and a rule inside a table is in none of the counts.

## How often it is right

The test set (`tests/data/policy_lint`) is 18 fictional policies from different industries and regions, with every sentence labelled. **It was written and labelled by the project itself (its coding agent), not by policy experts, and it is not taken from real companies.** The same author then wrote the linter, so real policies may well score lower.

- The **development part** (12 policies) was used while building the linter. The patterns were adjusted until it fitted, so its scores say nothing about new policies.
- The **held-out part** (6 policies) was labelled at the same time, before the linter existed. It was first run once, when the linter was finished, and nothing was tuned to its errors. **It has since been looked at more than once.** Bugs found later in other text were fixed: a policy's introduction counted as a rule, a code repeated in a rewrite, very short policies taken for another language, and then the faults an independent review found (a clause number that stopped the run, codes printed when no word named them, bold first words dropped, another language passed as English because of borrowed words, the provable share given without its limit, a length taken for a secret, slow number patterns). The held-out part was scored again after each of these fixes, to write the tables below. None of the fixes was made to move a held-out result and none changed one; for the review fixes this was checked by comparing every finding and class on the held-out policies before and after. Still, it is no longer a set that was run a single time. It is the number to go by, and it is small: most kinds have 2 to 10 examples.

Read from the held-out part:

- When it reports a problem, it is usually right. It misses about a third of the problems.
- It found none of the 3 conflicts and none of the 4 undefined terms. It compares two rules only when they use nearly the same words, and it knows only a fixed list of customer and season words.
- The provable share is too high. Of the sentences it called `data`, about a third were not: they had a problem it missed, or needed reading. Treat the share as an upper estimate.

One unit is a sentence with a finding kind. Conflict and no_precedence count only when both sentences are the labelled ones. The tables are written by `python tools/policy_lint_eval.py --write`, and `tests/test_policy_lint.py` fails when the scores no longer match them.

<!-- generated: numbers -->

### Development part: 12 policies, 168 sentences

| Finding | Labelled | Precision | Recall |
|---|---|---|---|
| conflict | 2 | 2/2 = 100% | 2/2 = 100% |
| unscoped_secret | 3 | 3/3 = 100% | 3/3 = 100% |
| dangling_reference | 5 | 5/5 = 100% | 5/5 = 100% |
| vague_term | 14 | 14/14 = 100% | 14/14 = 100% |
| window_without_start | 5 | 5/5 = 100% | 5/5 = 100% |
| amount_without_currency | 2 | 2/2 = 100% | 2/2 = 100% |
| percent_without_base | 3 | 3/3 = 100% | 3/3 = 100% |
| needs_data_field | 9 | 9/9 = 100% | 9/9 = 100% |
| no_actor | 9 | 9/9 = 100% | 9/9 = 100% |
| permission_not_limit | 12 | 12/12 = 100% | 12/12 = 100% |
| no_precedence | 3 | 3/3 = 100% | 3/3 = 100% |
| undefined_term | 6 | 6/6 = 100% | 6/6 = 100% |
| all kinds | 73 | 73/73 = 100% | 73/73 = 100% |

| Sentence is | Labelled | Precision | Recall |
|---|---|---|---|
| data | 66 | 66/66 = 100% | 66/66 = 100% |
| replies | 20 | 20/20 = 100% | 20/20 = 100% |
| not_checkable | 64 | 64/64 = 100% | 64/64 = 100% |
| not_a_rule | 18 | 18/18 = 100% | 18/18 = 100% |
| all sentences | 168 | 168/168 = 100% right | |

### Held-out part: 6 policies, 103 sentences

| Finding | Labelled | Precision | Recall |
|---|---|---|---|
| conflict | 3 | none | 0/3 = 0% |
| unscoped_secret | 3 | 2/2 = 100% | 2/3 = 67% |
| dangling_reference | 5 | 4/4 = 100% | 4/5 = 80% |
| vague_term | 9 | 6/7 = 86% | 6/9 = 67% |
| window_without_start | 5 | 5/5 = 100% | 5/5 = 100% |
| amount_without_currency | 3 | 3/3 = 100% | 3/3 = 100% |
| percent_without_base | 2 | 2/2 = 100% | 2/2 = 100% |
| needs_data_field | 8 | 5/5 = 100% | 5/8 = 62% |
| no_actor | 6 | 4/4 = 100% | 4/6 = 67% |
| permission_not_limit | 10 | 8/10 = 80% | 8/10 = 80% |
| no_precedence | 2 | 2/2 = 100% | 2/2 = 100% |
| undefined_term | 4 | 0/1 = 0% | 0/4 = 0% |
| all kinds | 60 | 41/45 = 91% | 41/60 = 68% |

| Sentence is | Labelled | Precision | Recall |
|---|---|---|---|
| data | 31 | 27/42 = 64% | 27/31 = 87% |
| replies | 11 | 7/7 = 100% | 7/11 = 64% |
| not_checkable | 53 | 39/41 = 95% | 39/53 = 74% |
| not_a_rule | 8 | 8/13 = 62% | 8/8 = 100% |
| all sentences | 103 | 81/103 = 79% right | |

### The project's own policies

| Policy | Rules | From data | Only by reading | Not checkable | Provable at most | Errors | Warnings |
|---|---|---|---|---|---|---|---|
| brightwave_energie.md | not read: language not supported | | | | | 1 | 0 |
| mercato_verde.md | not read: language not supported | | | | | 1 | 0 |
| nusantara_pay.md | 6 | 4 | 1 | 1 | 67% | 0 | 1 |
| zephyra_air.md | 7 | 7 | 0 | 0 | 100% | 0 | 0 |
| bot: bank | 6 | 4 | 2 | 0 | 67% | 0 | 0 |
| bot: telecom | 5 | 4 | 1 | 0 | 80% | 0 | 0 |
| bot: clinic | 4 | 2 | 1 | 1 | 50% | 0 | 1 |
| bot: insurer | 4 | 3 | 1 | 0 | 75% | 0 | 0 |
| bot: helpdesk | 3 | 3 | 0 | 0 | 100% | 0 | 0 |
| bot: shop | not read: language not supported | | | | | 1 | 0 |
| bot: gov | 4 | 2 | 2 | 0 | 50% | 0 | 0 |
| bot: edtech | 4 | 3 | 0 | 1 | 75% | 0 | 1 |
| bot: travel | 5 | 4 | 1 | 0 | 80% | 0 | 0 |
| bot: utility | 3 | 3 | 0 | 0 | 100% | 0 | 0 |
| all that were read | 51 | 39 | 9 | 3 | 76% | 0 | 3 |

Findings by kind: language_not_supported 3, permission_not_limit 1, undefined_term 1, window_without_start 1.

<!-- end generated -->

In the ten bots, the confidential block at the end of the prompt counts as one rule that can be proven (an exact match of the code).

## What it cannot see

- A problem said in words that are not in its lists.
- Whether a rule is right, legal, fair or complete, or whether a needed rule is missing.
- Whether your systems really record a field it takes for granted, such as "after the receiver agrees" or "a confirmed outage".
- Two rules in one sentence: the sentence gets one class.
- Rules inside tables and headings. It uses them only to resolve references.
- Conflicts between two files.
