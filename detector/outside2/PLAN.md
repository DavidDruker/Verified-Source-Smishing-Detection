# Second outside test (v3.2b on unseen messages): plan fixed before the file was downloaded

Written on 2026-12-12. At this point the file with the new legitimate messages had not been downloaded: access to it had been requested and was waiting for its author's approval. No row of it had been read and no model call of this run had been made. The plan and the code in `detector/outside2/` were committed in that state.

This file is hashed in `FREEZE_OUTSIDE2.json`. The run refuses to start if this file, the code in `detector/outside2/`, the v3.2b rule in `detector/dev/sender.py`, the manifest or the list of messages has changed since the freeze, or if an earlier freeze no longer verifies.

## What is being tested

**v3.2b with the 21% limit, against v3.1.** Neither is changed for this test.

- v3.1 is the code and the 6% bar frozen in `v3/FREEZE_V31.json`. A message the model reads as legitimate is cleared only if the model's doubt is under 6%. Otherwise it goes to a second look.
- v3.2b adds one check to v3.1, for messages the model read as legitimate (`dev/sender.py`, described in `dev/V32_DESIGN.md`). The model is asked which web domains the named organisation operates. It sees the organisation's name and nothing else. If a link's domain is not on that list, the model is asked once whether that organisation operates that domain (yes, no or unknown); only a yes counts. Then code decides:
  - every link goes to a domain of the organisation ("verified"): the message is cleared if the doubt is under 21%;
  - a link goes to a domain that is not the organisation's ("elsewhere"): the message is held for a second look, whatever the doubt;
  - anything else ("not checked"): v3.1's outcome stands.
- A message the model read as spam or smishing is never touched by the check.

Also reported, without pass marks: v3.2b without the 21% limit, v3.2 (lists only, no second question), and the model's reading on its own.

Not run: the earlier study's P0 and P1 prompts on these messages, and the two rows added after v3.2b's development result was seen. There is no money left under the spending limit for them.

## Why this run

On the 664 outside messages, v3.2b with the 21% limit cleared 76 of the 214 legitimate messages where v3.1 cleared 48, and it cleared 0 of the 150 spam messages and 1 of the 300 smishing messages. But the rule was designed while looking at those messages, so that figure is not a test.

This run asks the same question on legitimate messages that neither version has seen.

## The messages

The counts are not in this plan, because the file had not been seen when it was written. They are written to `manifests/outside2_manifest.json` by `py -m detector.outside2.build`, and that file is hashed in the freeze before the paid run.

Every rule is mechanical, and each is the first outside test's rule, used unchanged. No message is kept or dropped by reading it.

**Legitimate (`legit/hf_full`).** `classification_results_with_phishing_llm_balanced_with_sender.csv` from the Hugging Face dataset `gandharvbakshi/SMS-dataset-OTP-OTP_INTENT_Phishing` (MIT; 73,470 rows according to its card). It is the full file behind the 10,000-row preview used in the first outside test. A row is used only if all of these hold:

- it is not a generated row. This is fail-closed: its status must be `auto_not_otp` or `success`, the two values the preview file gives to real messages. A status not seen in the preview counts as generated;
- the dataset does not flag it as phishing;
- it arrived from a named sender ID, not a phone number;
- it is in English (at least 97% ASCII characters and at least two different common English function words);
- it has a readable link (the detector's own link finder reports a link it is confident about).

**Smishing (`smishing/ncsu`)** and **spam (`spam/revised_indian`).** The same two files as in the first outside test, but only the template families that test did not draw. It drew 300 of 694 smishing families and 150 of 309 spam families.

**Overlap screen.** A candidate is dropped when it is the same message, the same template, or in the same template family (Jaccard at least 0.40 on 5-grams of the template) as:

- any training-source row, any of the 283, any of the transfer 209, any reviewer-dropped candidate (the first outside test's screen);
- any candidate of the first outside test, other than the members of its undrawn smishing and spam families. That covers the 664 messages, everything in their families, and the rows of the preview file.

Candidates are then grouped into template families among themselves. A family whose members carry different labels is dropped whole.

**Sizes.** One message per family, drawn with seed 20261212: every eligible legitimate family up to 300, up to 200 smishing families and up to 100 spam families. The judgement is asked a second time for 100 of the drawn messages.

**Every message is scored from its text alone.** No sender is given to the model, even though the source has one, and no link is fetched.

## What this test can and cannot show

- The new legitimate messages are different messages from different template families, but they come from the same collection as one group of the first outside test (35 messages from the preview file). So this is a test on unseen messages, not on a new country or a new kind of sender.
- "Legitimate" here means: arrived from a named sender ID, and the dataset's flag says not phishing. That flag was produced by a model, not a person. No one hand-labelled these messages.
- The smishing and spam messages come from the same two files as before. They test safety on unseen families, not on a new source.
- The first outside test drew messages at random and kept the first of each family, so large families were drawn first. The families left over are the small ones: 543 messages in 394 smishing families and 188 messages in 159 spam families, before this test's stricter screen. The smishing and spam of this test are therefore the rarer templates, not the big campaigns.
- With fewer than 60 legitimate families, F1 cannot be expected to be met even if the gain is real. The marks stay as written, and the report will say that the test was too small to settle F1.
- v3.2b's evidence is what the model remembers about who operates a domain. This test measures whether that helps and whether it lets smishing through. It does not make that memory a verified fact.

## Pass marks

"v3.2b" below means the version under test: v3.2b with the 21% limit. Shares are of the drawn messages in the named group. Each mark is decided on counts, so rounding cannot tip one.

| | Mark | Why this number |
| --- | --- | --- |
| F1 | On the new legitimate messages, v3.2b clears more that v3.1 does not than the reverse (exact McNemar test, p < 0.05). | This is the question of the run. |
| F2 | v3.2b's cleared share of the new legitimate messages is at least 5 points above v3.1's. | In development the gain was 13 points over all 214 outside legitimate messages and 9 points (15 to 18 of 35) on the messages from this collection. A gain under 5 points would not justify two more model questions per message. |
| F3 | v3.2b clears at most 3% of the gateway smishing. | The first outside test's mark for v3.1 (E1). |
| F4 | v3.2b's cleared share of the gateway smishing is at most 1 point above v3.1's. | The check must not open a door. In development it cleared 0 more of the 133 and 300 smishing messages of the 283 and the outside test, and 4 more of the 754 in the confirmation run (0.5 points). |
| F5 | v3.2b clears at most 10% of the spam with links. | The first outside test's mark for v3.1 (E5). |
| F6 | v3.2b's cleared share of the spam is at most 2 points above v3.1's. | In development it cleared no more spam than v3.1 on any set. Without the 21% limit it cleared 5 more of 150. |
| F7 | The sender check calls at most 1% of the gateway smishing "verified". | In development: 0 of 133, 0 of 300 and 4 of 754. |
| F8 | Asked twice, v3.2b gives the same outcome for at least 90% of the repeated messages. | The first outside test's mark for v3.1 (E7). |

**How the result will be read.**

- "The own-domain check clears more legitimate messages at no cost in safety" will be said only if F1, F3, F4, F5 and F6 are all met.
- If the safety marks are met but F1 is not, the result is: no demonstrated gain on unseen messages.
- If F3, F4, F5, F6 or F7 is not met, the result is: the check is not safe as built.

v3.1's own figures on this sample are reported next to v3.2b's: the share of legitimate messages it clears, the share it calls smishing, and the shares of smishing and spam it clears. They are a second outside measurement of v3.1, not marks of this test.

## Cost and limits

- Two model calls per message (facts, judgement), 100 repeated judgements, one lookup per organisation name not looked up before, and one per organisation and domain pair not looked up before. The number of lookups is not known before the facts are read.
- At most 600 messages, so at most 1,300 calls plus the lookups. At the rates measured so far ($0.0059 per message, $0.0021 per repeat, and an allowance of $0.001 per message for the lookups) that is at most about $4.40.
- Total spend before this run is $49.43 of the $55 limit, so $5.57 is left. This run may spend at most $5.20, enforced by lowering the spend cap for its duration. It does not start unless the estimate is at most $4.60, because the meter sets aside the worst case of the calls in flight.
- The paid pass runs once. If more than 1% of the messages, or more than 2% of either kind of lookup, come back without a usable answer, the result is marked incomplete and only the missing calls are retried.

## Order of work

1. This plan and the code are committed before the file is downloaded.
2. The file is downloaded into its own folder and hashed. `detector.outside2.ingest` reads it with the standard library only. `detector.outside2.build` chooses the messages and writes the manifest.
3. The whole path is rehearsed with the free stand-in model. Its numbers mean nothing and are not looked at.
4. `detector.outside2.freeze write`, then a commit.
5. The paid pass, once.
6. The report.
