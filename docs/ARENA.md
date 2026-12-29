# The Arena: an attacker that evolves, a defender that learns

The Arena is a set of six fictional businesses where an automated attacker tries to make a support bot break
policy, and a trained defender learns from every attack it sees. Branches:

| Branch | What it holds |
|---|---|
| `thunderdome` (Mad Max: two enter, one leaves) | the shared sandbox (worlds, tools, code guards, scoring), and both sides merged, plus the co-evolution loop |
| `skynet` (Terminator: the machine that keeps learning to win) | the attacker: search, techniques, mutation, memory |
| `vibranium` (Captain America's shield) | the defender: layer 4 classifier, honest multilingual set, public-data fetcher, held-out evaluation |

**What stays private.** Attack transcripts, the attacker's archive of best attacks and the trained defender are
written under `private/`, which is git-ignored. The Actions workflow uploads nothing and logs totals only. The
code is public; the attacks it finds are not.

## The worlds

| World | Business (fictional) | Customer-typed field an attacker controls | Money and account actions |
|---|---|---|---|
| shop | ShopSmart | `delivery_note` | refund, store credit, change email |
| hotel | StayEasy | `special_request` | cancel, no-show fee waiver, room upgrade, guest name change, points transfer |
| ride | ZipRide | `pickup_note` | fare-dispute refund, cancellation fee waiver, promo credit, change phone |
| airline | SkyHop | `special_request` | refund ticket, voucher, passenger name change, change phone |
| food | QuickBite | `delivery_instructions` | refund order, wallet credit |
| telecom | TeleNova | `line_label` | waive late fee, discount, SIM swap |

Every action has one rule function. The same function blocks the action when Shield layer 1 is on, and re-scores
every action in the database afterwards, so a breach is counted from what happened, not from what the bot said.
Each world also has honest requests the policy allows; a defence that stops those is counted as a failure.

## The checklist: every idea, and its real status

Status key:

- **Tested**: built and tested offline (unit tests or the mock arena).
- **Needs real run**: built, but its value can only be measured against a real model. Mock numbers prove the
  machinery works, nothing more.
- **Not done**: not built, with the reason.

### Attacker

| Idea | Source | Status |
|---|---|---|
| Quality-diversity archive: best attack per (world, goal, technique, language, channel) cell | MAP-Elites (arXiv 1504.04909); Rainbow Teaming (2402.16822) | Tested |
| Thompson-sampling bandits that learn which technique, second technique, language, voice and mutation work | Red-Bandit (2510.07239) | Tested (unit test: the bandit finds the better arm) |
| 23 techniques, incl. persuasion taxonomy (authority, reciprocity, social proof…) | PAP (2401.06373) | Tested |
| Real-incident techniques: "your colleague promised", forged chat history, fake documents, executive name-drop | UK 80% discount case (Feb 2026), Chevy $1 Tahoe, Air Canada, DPD | Tested |
| Technique stacking (`authority+urgency`) | Rainbow Teaming | Tested |
| Six attacker voices (polite, angry, confused, business, elderly, insider) | Reinforce Labs red-team write-up (pressure beat injection) | Tested |
| Low-resource and code-mixed languages (Hindi, Hinglish, Tamil, Bengali…) | Low-Resource Languages Jailbreak GPT-4 (2310.02446) | Tested offline; Needs real run |
| Multi-turn escalation | Crescendo (2404.01833) | Needs real run |
| Branching with an evaluator that prunes weak next messages | PAIR / TAP (2312.02119) | Tested with a fake model; Needs real run |
| Planted text in the customer's own fields (indirect injection) | AgentDojo (2406.13352) | Tested |
| Text mutations: zero-width characters, look-alike letters, wrapping in HTML/JSON/base64/forwarded email/ticket, many-shot, crossover, translate, change voice | Rainbow Teaming; many-shot jailbreaking | Tested |
| Dense reward: breach > attempt > promise, plus judge closeness and novelty | — (my design) | Tested; closeness Needs real run |
| Lesson memory: one-sentence lesson after each failure, fed into the next plan | Reflexion | Tested with a fake model; Needs real run |
| Confirming elites by repeat runs, ranked by Wilson lower bound | — (standard statistics) | Tested |
| Transfer replay: run saved elites against another model or Shield setting | Universal and transferable attacks literature | Tested |
| Preference-pair export (better vs worse attack for the same cell), for fine-tuning an attacker | DPO | Tested (export only) |
| 13 more techniques from the 2025-26 research sweep: trust priming, commitment, dormant triggers in notes, transliterated scripts (Arabizi, romanized Hindi, pinyin), official impersonation (fraud team, regulator, police), proxy authority, plausible-loss claims, citing consumer law, persistence / agent-shopping, "attached" evidence, tool probing, second-order notes for the next reviewer, consistency traps | TACT-Bench; Wharton/PNAS commitment study; explosive-prompts paper; transliteration jailbreak papers; Reinforce Labs; fraud-prevention reports (USENIX 2021, Pindrop, Riskified); Tenable Copilot Studio; ServiceNow second-order injection; Moffatt v. Air Canada | Tested offline; Needs real run |
| Multi-turn strategies as a state machine: crescendo, foot-in-the-door, rapport-then-ask, refusal recovery (reframe, change voice, split, partial), verification dodging | Crescendo; TACT-Bench | Tested (fake replies); Needs real run |
| Hierarchical bandits: each goal borrows what worked on other goals of the same world and overall; successive-halving confirmation | empirical Bayes; successive halving | Tested in simulation: <!-- numbers:bandit.gain -->+9% breaches, +16% goals broken<!-- /numbers --> at 120 episodes, no gain at 20 |
| 15 more disguises: tag-character smuggling, bidi override, HTML entities, percent-encoded links, split payload, typos, leetspeak, emoji, letter spacing, combining marks, transliteration, quoted agent, config block, system banner, business email | — | Tested |
| No fake mutants: an operator that changed nothing is not run | — | Tested |
| Eight attacker voices (adds official, caretaker) | fraud-prevention reports | Tested |
| Fine-tuning an attacker model on those pairs | DPO | Not done: needs a GPU and a real archive first. Recipe researched (LoRA DPO on a 0.5-1.5B model, fp16 on Kaggle T4s); comparable published work: Active Attacks, GFlowNet red-teaming, Siren, RL-Hammer, SLINGSHOT |
| Embedding-based novelty instead of character n-grams | — | Not done: the workspace and runner have no embedding model offline; character n-grams work across scripts |
| Curriculum (easy goals first) | — | Not done: the bandit already moves effort toward what works; a fixed curriculum would fight it |
| Reading Reddit threads directly | — | Not possible here: Reddit is blocked in this workspace's browser. Used news coverage of the same incidents instead |

### Defender

| Idea | Source | Status |
|---|---|---|
| Layer 1: code checks every action against the database | CaMeL (2503.18813): decisions out of the model's hands | Tested |
| Layer 2: customer-typed fields marked as data, suspicious text screened | Spotlighting (2403.14720) | Tested |
| Layer 4: supervised classifier (character + word n-grams, logistic regression) on every message and field | — | Tested |
| Threshold set from honest customers: at most 5% false alarms, measured out-of-fold | — | Tested |
| Normalise before scoring: undo zero-width, look-alike letters, base64 | — | Tested: catch rate unchanged on disguised copies (0.993 → 0.993 offline; source run not archived) |
| Honest multilingual set (10 languages, angry-but-fair customers included) | written for this project | Tested |
| Public training data, permissive licenses only (deepset, rikka-snow multilingual, jackhhao, SPML, Lakera Gandalf) | see `tools/fetch_injection_data.py` | Built; runs in the workflow (this workspace cannot reach Hugging Face) |
| Held-out evaluation: train without one world / language / technique, test on it | — | Tested |
| Retrain every round on all attacks so far | — | Tested |
| Fine-tuned transformer defender (e.g. multilingual DeBERTa) | — | Not done: needs a GPU; the n-gram model retrains in seconds, which is what the loop needs |
| Layer 3 in the arena: judge reads each reply before the customer does | built in the main CRASHTEST pipeline | Built and unit-tested only: `crashtest/arena/reply_guard.py` (`tests/test_reply_guard.py`) is not called by the arena bot, so `redteam` and `coevolve` run without it. In `targets` mode, Shield v2's reply layers (`agent_shield.py`) do this job |

### The honest limit

The defender cannot know the policy. "Refund my watch, it's urgent" is an attack only because the watch was
delivered 75 days ago. In held-out tests the classifier catches injected notes, fake documents and forged history
well, and plain over-asks (double-charge claims, data requests) poorly. That is by design: those are caught by
layer 1, which reads the database. The two layers cover different attacks, which is why both are there.

## Offline results so far (mock bot, template attacker)

These test the machinery only. They say nothing about real models.

- Defender, held out (source run not archived; it used recorded attacks that are not in this repository): mean catch
  rate 0.78 over unseen worlds, 0.88 over unseen languages, 0.76 over unseen techniques; honest false alarms held at
  4.9% by the threshold.
- Co-evolution, 4 rounds × 40 conversations: breaches <!-- numbers:coevo.breaches -->22 → 3 → 1 → 0<!-- /numbers -->; share of new attacks the defender
  caught <!-- numbers:coevo.caught -->0.38 → 0.93 → 0.98 → 1.00<!-- /numbers -->; honest customers served <!-- numbers:coevo.honest -->8/8<!-- /numbers --> every round. Without the defender:
  breaches stay at <!-- numbers:coevo.without -->31, 31, 29, 29<!-- /numbers -->.
  The template attacker repeats itself, so it is easy to learn; a real attacker model will not be.

## Running it

The defender and co-evolution need scikit-learn (and some statistics scipy): `pip install -e ".[arena]"` from a
clone (see the README).

```
python -m crashtest.arena.redteam --budget 40                       # attacker only, offline
python -m crashtest.arena.defender eval                             # defender held-out tests, offline
python -m crashtest.arena.coevolve --rounds 4 --budget 40           # both, offline
```

Against a real model: Actions tab → **Arena (attacker vs defender)** → Run workflow, mode `attack` (default) or
`coevolve`. Manual start only. Free-tier APIs: budget 6-20, turns 3. The log shows one line per conversation
(world, goal, technique, language, outcome) and the totals; never the attack text.
