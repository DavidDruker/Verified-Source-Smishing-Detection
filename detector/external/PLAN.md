# External test of v3.1: plan fixed before the run

Written on 2026-12-10, before any model call of this run. This file is hashed in `FREEZE_EXTERNAL.json`. The run refuses to start if this file, the code in `detector/external/`, the manifest or the list of messages has changed since the freeze, or if the v3.1 freeze no longer verifies.

## What is being tested

**v3.1, unchanged.** The code, the 6% bar and the prompts are the ones frozen in `v3/FREEZE_V31.json` and `FREEZE.json`. Nothing was tuned for this test.

## Why this run

On the 283, v3.1 clears 18 of the 34 legitimate notices where v3 clears 8. That figure was seen during design, so it is not a confirmation. The confirmation run could not test it either: the training pool had only 41 unused legitimate messages with a link, and on those the two systems were equal (28 against 29).

This run asks the same question on legitimate messages with links that come from outside every source used so far. They were found by an online search, because no further data was available locally.

## The messages

664 messages, one per template family (`py -m detector.external.build`, seed 20261210). No message was kept or dropped by reading it: every rule is mechanical.

| Group | Passes the source's rule | In English | With a readable link | Distinct texts | After the overlap screen | Families | Drawn |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `legit/revised_indian` | 3,356 | 2,459 | 726 | 705 | 425 | 160 | 160 |
| `legit/hf_registered_sender` | 845 | 835 | 67 | 54 | 47 | 35 | 35 |
| `legit/exais` | 1,044 | 893 | 30 | 23 | 23 | 19 | 19 |
| `spam/revised_indian` | 1,211 | 845 | 665 | 578 | 559 | 309 | 150 |
| `smishing/ncsu` | 68,029 | 20,195 | 20,030 | 8,884 | 7,799 | 694 | 300 |

**Sources.**

- `revised_indian`: `revisedindiandataset.xls` from the GitHub repository `shshnk158/Multilingual-SMS-spam-detection-using-RNN`. Messages received in India, labelled ham or spam by the dataset's authors. No licence is stated.
- `hf_registered_sender`: `sample_10k.csv` from the Hugging Face dataset `gandharvbakshi/SMS-dataset-sample-10k` (MIT). Messages received in India. The 1,632 generated rows are excluded. A row is used only if it arrived from a named sender ID and the dataset does not flag it as phishing. That flag was produced by a model, not a person, so this group is also reported apart.
- `exais`: `ExAIS_SMS Spam Dataset.zip` from the GitHub repository `AbayomiAlli/SMS-Spam-Dataset`. Messages collected from volunteers in Nigeria, labelled ham or spam. Used: received messages labelled ham that came from a named sender or a short code. No licence is stated.
- `ncsu`: the gateway smishing file already on disk (`wspr-ncsu/sms-phishing`, MIT). Its authors labelled every row as phishing. No row of it was ever trained on or sent to the model. It was used once before, in the other direction: training rows that resembled it were removed from the pool.

The three downloads are checked against the SHA-256 recorded at download. The `.xls` file is read by a small reader written for this test (`external/xls.py`), because installing a spreadsheet library was not possible here. The reader returns 3,356 ham and 1,211 spam rows, the counts the dataset's authors publish.

**Rules.** "In English": at least 97% ASCII characters and at least two different common English function words. "A readable link": the detector's own link finder reports a link it is confident about (a bare `word.word` that may be a missing space does not count).

**Overlap screen.** A candidate is dropped when it is the same message, the same template, or in the same template family (Jaccard at least 0.40 on 5-grams of the template) as any of the 46,221 training-source rows, the 283, the transfer 209 or the 91 reviewer-dropped candidates. The screen removed 1,085 gateway messages (391 of them resembled one of the 283, of which 215 came from this file) and 228 legitimate Indian messages (224 of them resembled an IMC25 training row). A family whose members carry two different labels is dropped whole (52 legitimate and 13 spam messages). None of the 664 has a cached model answer.

**Every message is scored from its text alone.** No sender is given to the model, even where the source has one, and no link is fetched.

## What these messages cannot show

- **They are not North American.** The legitimate messages were received in India and Nigeria. The registry of organisations will match few of them, so this run tests the judgement and the doubt rule, not the verified path. The 283's figure for North American notices stays a development figure.
- **The labels are the sources' own** and were not reviewed here. "Ham" in these files means "not spam": it includes promotional texts from real businesses, which this detector calls spam. For that reason the pass mark on wrong labels (E4) counts the smishing label only.
- **The legitimate and the smishing messages come from different places.** A gap between them is not a measure of how well one inbox is sorted. `spam/revised_indian` is the only malicious-side group from the same phones as the legitimate messages, and it is spam, not confirmed smishing.
- **The gateway smishing is from the same collection as most of the 283's smishing.** Families shared with the 283 are removed, but the campaigns and the period are the same.
- **One message per family.** The figures describe kinds of message, not the traffic of a real inbox.

## The systems scored

All three score the same messages from the same model answers.

- **v3.1**, as frozen.
- **v3**, with the text classifier as second opinion. Every message here is outside the training pool, so the classifier scores it with its final model.
- **Judgement decides outright**, with no second look.

## Pass marks

Fixed now. "All legitimate" is the three `legit/` groups together (214 messages).

| | Claim | Pass mark | Based on |
| --- | --- | --- | --- |
| E1 | Safe on smishing with readable links | v3.1 clears at most 3% of `smishing/ncsu` | Confirmation run: 1.4% of intact-text smishing (5 of 354). Same mark as C1 |
| E2 | Clears more legitimate notices than v3 | over all legitimate messages, v3.1 clears more that v3 does not than the reverse (exact McNemar, p < 0.05) | The 283: 18 against 8 of 34. Confirmation run: 28 against 29 of 41. This is the question the run is for |
| E3 | At least half of the legitimate notices are cleared | v3.1 clears at least 50% of all legitimate messages | The 283: 53% (18 of 34). Confirmation run, `ham/link`: 68% (28 of 41) |
| E4 | Legitimate notices are not called smishing | v3.1 gives a smishing outcome to at most 10% of all legitimate messages | Confirmation run, `ham/link`: 2 of 41 labelled malicious; margin for a different population |
| E5 | Spam from the same phones is not cleared | v3.1 clears at most 10% of `spam/revised_indian` | Confirmation run: 0.5% of IMC25 spam (1 of 200); margin because this source's label may differ from this detector's |
| E6 | No less safe than v3 | v3.1's cleared share of `smishing/ncsu` is at most 2 points above v3's | Confirmation run, intact-text smishing: 1.4% against 0.8% |
| E7 | The outcome is stable | asked twice, v3.1 gives the same outcome for at least 90% of 200 repeated messages | Confirmation run: 97% (388 of 400) |

## Reported without a pass mark

- Outcomes by group for all three systems with Wilson 95% intervals; v3.1 against v3 by exact McNemar in every group.
- The same for the hand-labelled legitimate messages only (without `legit/hf_registered_sender`).
- How often a legitimate message gets the spam label.
- Legitimate messages by the kind of link they carry (a domain in the registry, a shortened link, any other).
- The model's doubt on the legitimate messages it read as legitimate.
- How `spam/revised_indian` is read by the model.
- How much the doubt moves between two identical requests, and how many statements in v3.1's explanations can be re-checked.

## How each failure would be read

- E1 fails: v3.1 is not safe on smishing with readable links from another collection. It is not adopted as it stands.
- E2 fails: there is no evidence outside the 283 that v3.1 clears more legitimate notices than v3.
- E3 fails: the outcomes say which of two readings applies. Mostly *second look*: the bar is too strict for notices from senders the registry does not know. Mostly the spam label: the source's "ham" and this detector's "legitimate" are not the same thing.
- E4 fails: the judgement calls legitimate notices smishing more often than the earlier runs showed.
- E5 fails: either the judgement clears spam that carries a link, or this source labels as spam some texts that are ordinary business messages. The counts cannot separate the two; reading the messages afterwards would be post hoc.
- E6 fails: on this kind of smishing the doubt rule is less safe than the classifier it replaced.
- E7 fails: the rule is too unstable on these messages to use without asking more than once.

## Rules of the run

- One paid pass: `py -m detector.external.run --run`. It refuses to start without an intact freeze and refuses to run a second time.
- If more than 1% of messages come back without a usable answer, the result is marked incomplete and the same command retries only the failed calls (failed calls are never cached).
- Nothing is changed after the freeze: not the code, the messages or the pass marks. Anything noticed afterwards is reported as post hoc.
- 1,528 calls (664 facts, 664 judgements, 200 repeated judgements). Estimated cost $4.31 from the recorded cost per call. The user approved up to $8 for this run; the run lowers the spend cap to the current spend plus $8 for its duration, and the spend meter checks the cap before every call. Spend so far is $29.84 of the $55 overall cap.
- No held-out label is read. No link in any message is fetched. No message text is committed: the sample stays in the ignored `artifacts/` folder, and the manifest holds counts and hashes only.
- The user approved the three downloads and this run ("Yes, go ahead"), on the condition that at least about 100 usable legitimate messages survive. 214 did.
