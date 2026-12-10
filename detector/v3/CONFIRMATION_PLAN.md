# v3.1 confirmation run: plan fixed before the run

Written on 2026-12-10, before any model call of this run. This file is hashed in `FREEZE_V31.json`. The run refuses to start if this file, the code in `detector/v3/`, the bar or the list of messages has changed since the freeze.

## What is being tested

**v3.1.** The model's judgement decides the outcome. A contradiction rule can raise it to smishing. A message the model read as legitimate is cleared only when the share the model left for "not legitimate" (its doubt, in whole percent) is under a bar. At or over the bar the message goes to *second look*. No text classifier is consulted, so no trained component takes part in the decision.

**The bar is 6%.** It was not tuned by hand. It follows the convention the v2 analysis plan fixed for thresholds (aim for 95% of legitimate training messages cleared): the lowest whole percentage at which at least 95% of the training subset's legitimate messages are cleared, weighted to the pool. At 5% the share is 94.97%, at 6% it is 95.57%. Only the training subset was read to set it (`py -m detector.v3.bar`).

## Why a new run is needed

v3.1 was designed after both held-out sets had been looked at, so neither can confirm it. This run uses messages the language model has never been asked about.

## The messages

1,595 fresh messages from the training pool (`py -m detector.v3.fresh`, seed 20261210): rows that were not among the 2,648 sent to the model during training, and only from template families with no member among those 2,648. One message per family.

| Group | Eligible rows | Drawn | What it is |
| --- | --- | --- | --- |
| `ham/link` | 41 | 41 | Legitimate, shows a readable link (Mendeley 25, SmishX 16) |
| `ham/smishx` | 440 | 200 | Legitimate, from the SmishX file, no link |
| `ham/other` | 3,270 | 400 | Legitimate, the rest (Mendeley), no link |
| `smishing/core` | 366 | 354 | Smishing from sources with intact text (SmishTank 279, Mendeley 54, SmishX 12, Munoz-Islam 9) |
| `smishing/imc25` | 6,691 | 400 | IMC25 smishing; links replaced by a tag |
| `spam/imc25` | 441 | 200 | IMC25 spam |

A second group holds 72 candidates that the earlier project's reviewer dropped from the transfer set before any prediction, because the source's label did not fit the visible message (27 labelled smishing, 45 labelled spam). The other 19 dropped candidates already had a cached answer and are reported by the investigation, not here.

**What these messages cannot show.** The pool has no unused spam outside IMC25, no unused hand-written legitimate message, and no legitimate notice from an organisation with link evidence of the kind found in the 283. On the 283, replayed from the cache, v3.1 clears 18 of the 34 legitimate messages where v3 clears 8, with no malicious message cleared by either. That is a development figure and this run cannot confirm it. Confirming it needs new legitimate notices that nobody here has seen.

## The systems scored

All three score the same messages from the same model answers.

- **v3.1**, as above.
- **v3**, with the text classifier as second opinion. For pool rows the classifier's TF-IDF input is the out-of-fold score, so it has not seen the row it scores.
- **Judgement decides outright**, with no second opinion.

## Pass marks

Fixed now. "Subset" is the training subset, from cached answers.

| | Claim | Pass mark | Based on |
| --- | --- | --- | --- |
| C1 | Safe where the text is intact | v3.1 clears at most 3% of `smishing/core` | Subset: 0.6% (3 of 500) |
| C2 | Legitimate messages are cleared | v3.1 clears at least 90% of fresh legitimate messages (weighted) | Subset: 95.6%, which the bar was set to reach; margin for new messages |
| C3 | Legitimate messages are not labelled malicious | at most 2% of fresh legitimate messages get a spam or smishing outcome (weighted) | Subset: 0.4% |
| C4 | The queue stays short outside IMC25 | at most 10% of fresh messages outside IMC25 go to second look (weighted) | Subset: about 5% |
| C5 | The misreading of IMC25 repeats | the model reads between 35% and 51% of fresh IMC25 smishing as legitimate | Subset: 43% |
| C6 | Those messages show nothing in their text | at least 65% of the IMC25 smishing read as legitimate has no pressure, prize or risky ask | Subset: 74% (160 of 215) |
| C7 | The model doubts the labels a reviewer doubted | the model agrees with the source label on at most half of the 72 dropped candidates, and less often than on the 109 kept ones (106 of 109; Fisher's exact test, p < 0.01) | Cached: 1 of 19 |
| C8 | The outcome is stable | asked twice, v3.1 gives the same outcome for at least 90% of 400 repeated messages | No earlier figure; first measurement |

## Reported without a pass mark

- **The cost on IMC25.** v3.1 is expected to clear more IMC25 malicious messages than v3 (subset: about 10% against 2%). The run reports how many, and how many of them show nothing in their text.
- **Legitimate messages with a link.** v3.1 against v3 on the 41 `ham/link` messages, exact McNemar. No direction is promised: these come from the same sources as the classifier's training data, unlike the 283's legitimate notices.
- Outcomes by group for all three systems with Wilson 95% intervals; weighted shares with a bootstrap interval (2,000 draws inside each group, seed 20261210); v3.1 against v3 by exact McNemar in every group.
- How much the doubt moves between two identical requests.
- How many statements in v3.1's explanations can be re-checked.

## How each failure would be read

- C1 fails: the doubt rule is not safe enough where the text carries the evidence. v3.1 is not adopted as it stands.
- C2 or C4 fails: the bar is too strict for new messages; the rule costs more work than the training subset suggested.
- C3 fails: the judgement puts malicious labels on legitimate messages more often than thought.
- C5, C6 or C7 fails: the explanation of the IMC25 misreading does not hold on new messages.
- C8 fails: a rule on the model's stated percentages is too unstable to use without asking more than once.

## Rules of the run

- One paid pass: `py -m detector.v3.confirm --run`. It refuses to start without an intact freeze and refuses to run a second time.
- If more than 1% of messages come back without a usable answer, the result is marked incomplete and the same command retries only the failed calls (failed calls are never cached).
- Nothing is changed after the freeze: not the code, the bar, the messages or the pass marks. Anything noticed afterwards is reported as post hoc.
- 3,734 calls (1,667 facts, 1,667 judgements, 400 repeated judgements). Estimated cost $10.78 from the recorded cost per call. Spend so far is $19.40 of the $55 cap, which the spend meter enforces before every call.
- No held-out label is read. No link in any message is fetched.
- The user approved this run in advance ("proceed until you finish another paid run. Everything is approved.").
