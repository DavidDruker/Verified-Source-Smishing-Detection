# Detector v2: build and evaluation report

## Status

| Step | State |
| --- | --- |
| Training pool, leakage proof | done |
| TF-IDF baseline (out-of-fold + final) | done |
| Transformer (out-of-fold + final), main pool | done |
| Transformer, pool without Munoz-Islam / IMC25 | done |
| Model calls on the training subset | done |
| Combiner and thresholds | done |
| Freeze | written |
| Evaluation on the held-out sets | done |

## Headline

Binary view (spam counted as malicious), primary operating point. Balanced accuracy is given with its 95% bootstrap interval.

| Set | System | TP/FP/FN/TN | Recall | Specificity | Balanced accuracy | MCC |
| --- | --- | --- | --- | --- | --- | --- |
| The 283, matched 267 | Detector (primary operating point) | 233/25/0/9 | 1.000 | 0.265 | 0.632 [0.560, 0.712] | 0.489 |
| The 283, matched 267 | Adopted P0 (earlier study) | 231/7/2/27 | 0.991 | 0.794 | 0.893 [0.821, 0.959] | 0.842 |
| The 283, matched 267 | Same model, plain prompt, message only | 222/3/11/31 | 0.953 | 0.912 | 0.932 [0.876, 0.977] | 0.792 |
| The 283, matched 267 | Same model, evidence packet, judgement alone | 220/1/13/33 | 0.944 | 0.971 | 0.957 [0.920, 0.983] | 0.808 |
| The 283, matched 267 | TF-IDF + logistic regression | 233/31/0/3 | 1.000 | 0.088 | 0.544 [0.500, 0.597] | 0.279 |
| Transfer 209 | Detector (primary operating point) | 109/4/0/96 | 1.000 | 0.960 | 0.980 [0.958, 0.995] | 0.962 |
| Transfer 209 | Same model, plain prompt, message only | 106/0/3/100 | 0.972 | 1.000 | 0.986 [0.968, 1.000] | 0.972 |
| Transfer 209 | Same model, evidence packet, judgement alone | 106/0/3/100 | 0.972 | 1.000 | 0.986 [0.968, 1.000] | 0.972 |
| Transfer 209 | TF-IDF + logistic regression | 107/4/2/96 | 0.982 | 0.960 | 0.971 [0.945, 0.991] | 0.943 |

- **Detector against adopted P0, the 283 (matched 267)** (the primary comparison fixed in the analysis plan): only the detector right on 2 messages, only adopted P0 right on 18; exact McNemar p = 0.0004, in favour of adopted P0. Balanced accuracy difference -0.260 [-0.347, -0.176]; the interval excludes zero.
- **Detector against the plain prompt, the 283 (matched 267)**: only the detector right on 11 messages, only the plain prompt right on 22; exact McNemar p = 0.0801, not significant at 0.05. Balanced accuracy difference -0.300 [-0.381, -0.216]; the interval excludes zero.
- **Detector against the plain prompt, the transfer 209**: only the detector right on 3 messages, only the plain prompt right on 4; exact McNemar p = 1.0000, not significant at 0.05. Balanced accuracy difference -0.006 [-0.031, 0.018]; the interval includes zero.

McNemar's test compares raw accuracy. Most of the 283 is malicious, so a system that flags nearly everything loses little accuracy there; the balanced-accuracy difference is the fairer summary.

## What the results show

This section was written by hand after the one evaluation run. Statements marked *post hoc* come from looking at held-out predictions afterwards; they explain the result and were not pre-specified tests. Nothing in the frozen system was changed after the evaluation.

**1. The detector fails its primary comparison on the 283.** It flags every malicious message (233 of 233 on the matched 267, 249 of 249 on all 283) but also 25 of the 34 legitimate ones, so its specificity is 0.265 against 0.794 for adopted P0. Adopted P0 is alone right on 18 messages and the detector on 2 (exact McNemar p = 0.0004). The 0.98 operating point barely helps (specificity 0.294) and the 0.90 point is worse (0.118), so no threshold on this combiner rescues it. Against the plain prompt on the same model the detector's balanced accuracy is lower by 0.300 [-0.381, -0.216].

**2. The loss comes from the learned combiner, not from the language model** (*post hoc*). Of the 25 legitimate messages the detector flagged, the model's judgement with the evidence packet had called 24 legitimate. The TF-IDF classifier called 23 of them smishing and 2 spam; the transformer called 24 smishing and 1 spam. The combiner sided with the text classifiers. The median combined smishing probability for a legitimate message is 0.956 on the 283 and 0.003 on the transfer set.

The reason is the training pool. Its legitimate class is personal conversation, and only 59 of 4,756 legitimate training messages carry a readable link (18 of them in the subset the combiner was fitted on). Every legitimate message in the 283 is an institutional message with a link. To classifiers trained on that pool, such a message looks like smishing. The combiner learned its weights on the same pool, where the text classifiers are right about nine times in ten and the model's own label catches only 53% of smishing, so it learned to trust the classifiers over the judgement. The risk was visible before the freeze (legitimate training messages with a link were kept at 0.767 out of fold, and the Limits section said the specificity target would not transfer), but its size was not.

**3. Unreachable links make it worse.** Specificity is 0.471 (8 of 17) on messages whose links conform and 0.059 (1 of 17) on messages whose links could not be reached. Adopted P0 shows the same direction (0.941 and 0.647); the plain prompt much less (0.941 and 0.882).

**4. On the 283 the language model alone is the strongest system in the table.** With the message only it reaches recall 0.953, specificity 0.912 and balanced accuracy 0.932 [0.876, 0.977]; with the evidence packet 0.944, 0.971 and 0.957 [0.920, 0.983]. Adopted P0 is at 0.893 [0.821, 0.959]. These are descriptive: the analysis plan fixed no test between these systems, the intervals overlap, the 283 is a contaminated set, and the model may have seen these public messages. The evidence packet and the plain prompt are not distinguishable from each other here (33 against 31 of 34 legitimate messages kept, 13 against 11 malicious messages missed).

**5. On the transfer set nothing separates the systems.** The detector reaches 0.980 [0.958, 0.995], the plain prompt 0.986 [0.968, 1.000], and TF-IDF alone 0.971. The detector and the plain prompt disagree on 7 of 209 messages (exact McNemar p = 1.0). This set confounds source with class, so it is easy for everything; it cannot show that the detector generalises, and the 283 shows that it does not handle legitimate messages that carry links.

**6. What each part contributed (ablations, the 283, binary view).**

- *Rules:* removing them changes no classification. They fired 10 times on 8 messages, all smishing, and never on a legitimate or spam message. They fired on nothing in the transfer set, which has no link evidence.
- *Model features:* removing them takes specificity from 0.265 to 0.000 (9 messages, exact McNemar p = 0.0039). The judgement feature is the only thing that kept any legitimate message.
- *Transformer:* removing it changes one message.
- *Munoz-Islam and IMC25 training data:* training without them gives specificity 0.353 against 0.265, not distinguishable (p = 0.45). In the threat view it trades the other way: smishing recall 0.962 but specificity 0.507.

**7. Threat view (smishing against everything else, the 283).** The detector's smishing recall is 0.692 [0.612, 0.769] at specificity 0.753; adopted P0 is at 0.586 and 0.947; the plain prompt at 0.699 and 0.940. The detector calls 41 of 133 smishing messages spam, and so does the model's judgement alone: the line between spam and smishing in this set's labels is where every system loses threat-view recall.

**8. Staff verdict.** The verdict committed on 8 of 283 messages ("contradicts official policy"), all 8 smishing, and never said "matches official channels". The abstention rate is 97.2% on the 283 and 100% on the transfer set. What it says is correct, but with an 18-organisation registry it says very little.

**9. Grounding.** All 1,461 factual statements in the 283's explanations and all 555 in the transfer set's can be re-checked against the message or the registry, and 3 of 1,659 model quotes were dropped as non-literal. This is a mechanical check in code (literal substring, registry lookup), not a blinded human review.

**10. Cost and latency.** The detector's two model calls cost about $0.008 per message on the 283 (median 2.6 s and 2.1 s) and about $0.006 on the transfer set; the plain prompt costs about $0.0016 (1.9 s). No call failed or was retried. The whole build and evaluation cost $19.40 of the $55 cap.

**11. NCSU sensitivity.** Dropping the 13 legitimate messages that also appear in the NCSU release, or relabelling them malicious, does not change the picture: detector specificity 0.333 (7 of 21), adopted P0 0.810, plain prompt 1.000.

### Strengths and weaknesses of the triage

"The triage" is what the detector hands to a person: a label (legitimate, spam or smishing), a staff verdict from the rules, and an explanation. Counts below are from the one evaluation run; splits not in the results tables are *post hoc* counts over its saved predictions.

**Strengths**

| # | Strength | Evidence |
| --- | --- | --- |
| S1 | It lets nothing malicious through. | 0 of 249 malicious messages in the 283 and 0 of 109 in the transfer set were called legitimate. The model alone let through 13 (with evidence) and 11 (plain prompt) on the 283, and 3 on the transfer set. |
| S2 | Its "legitimate" label can be trusted. | All 105 messages it called legitimate were legitimate (9 of 9 and 96 of 96). |
| S3 | It keeps spam apart from smishing better than the model alone, and never calls spam legitimate. | On the 283 it labels 103 of 116 spam messages spam (model alone: 97 and 98) and calls none legitimate (model alone: 11 and 10). |
| S4 | The rules do not misfire. | 10 firings on 8 messages in the 283, all smishing; 26 firings on 17 training messages, all smishing; none on any legitimate or spam message. |
| S5 | The staff verdict is never wrong when it commits and never says "safe". | 8 of 8 "contradicts official policy" verdicts are on smishing. |
| S6 | Explanations contain nothing that cannot be re-checked. | 2,016 of 2,016 factual statements re-checked in code; 3 of 1,659 model quotes dropped as non-literal. |
| S7 | It works on messages that look like its training sources. | Transfer set: three-way accuracy 0.962, balanced accuracy 0.980, 96 of 100 legitimate messages kept with no malicious message missed. |
| S8 | It is dependable and cheap to run. | 6,772 model calls, none failed or retried; about $0.008 and 4.7 s per message (2.6 s if the two calls run side by side). |

**Weaknesses**

| # | Weakness | Evidence |
| --- | --- | --- |
| W1 | It cannot recognise a legitimate institutional message that carries a link. | 25 of 34 legitimate messages in the 283 flagged; specificity 0.265 against 0.794 for adopted P0 and 0.971 for the model's judgement alone. |
| W2 | Those errors carry the most severe label and high confidence, so no threshold fixes them. | 24 of the 25 are called smishing, 21 with a smishing probability of 0.9 or more. The 0.98 operating point still flags 24 of 34. |
| W3 | It is worse when the link does not work. | Legitimate messages kept: 8 of 17 where links conform, 1 of 17 where they are unreachable. |
| W4 | The combiner overrules the model's judgement and is usually wrong when it does. | The 283: they disagree on 55 messages; the judgement is right on 32, the detector on 16. Transfer set: 10 disagreements, 7 against 2. |
| W5 | S1 is bought with W1. | On the 283 the overrides rescued 13 malicious messages the judgement had called legitimate and wrongly flagged 24 legitimate messages the judgement had right. With 274 of 283 messages flagged, the triage removes almost no work there. |
| W6 | A "smishing" label is wrong about three times in ten on the 283. | 92 of 129 messages labelled smishing are smishing; 24 are legitimate and 13 are spam. |
| W7 | It misses the set's line between smishing and spam. | 41 of 133 smishing messages are labelled spam (threat-view recall 0.692). 36 of the 41 are the same messages the judgement labels spam, so this is a consistent disagreement with the set's labels, not noise. |
| W8 | The staff verdict almost never speaks. | 35 of 283 messages name one of the 18 registry organisations; it commits on 8 of them. The policy rule was blocked by an unresolved fact on 29 of the 35. Abstention is 97.2% on the 283 and 100% on the transfer set. |
| W9 | The verdict cannot help where the triage fails. | No legitimate message in the 283 names a registry organisation, so "matches official channels" never appeared and that rule is untested on real legitimate messages. |
| W10 | Three of its parts add nothing measurable. | Removing the rules changes 0 classifications; removing the transformer changes 1; the evidence packet and the plain prompt are not distinguishable. |
| W11 | Its operating points do not transfer. | The 0.95 training-specificity target gave 0.265 on the 283 and 0.960 on the transfer set. |
| W12 | A grounded explanation is not a correct one. | The 24 legitimate messages labelled smishing each came with a fully re-checkable explanation. |
| W13 | It costs about five times the plain prompt for a result that is worse on the 283 and equal on the transfer set. | $0.0079 against $0.0016 per message; two model calls against one. |

In one line: the triage is a safe filter and an honest explainer, but a poor sorter. It never passes a malicious message and never asserts what it cannot support, yet on the 283 it does so by flagging nearly everything, and the one component that could tell legitimate from malicious there, the model's judgement, is outvoted by classifiers trained on the wrong kind of legitimate message.

### What follows for the design

- **Held:** facts with literal quotes (grounding), the four rules (no false firing), and the judgement over a packet with a collection-status block.
- **Failed:** deciding with a combiner learned on public corpora whose legitimate messages do not resemble the legitimate messages the detector will meet.
- **Built afterwards, as a development version:** letting the judgement decide with the rules on top and the classifier reduced to a second opinion. It is described and re-scored in the next section. That re-score is not a held-out result: both sets have now been seen by this design.
- **Then investigated and confirmed:** why the model reads IMC25 smishing as legitimate, and a simpler rule (v3.1) in which the model's own doubt replaces the classifier. v3.1 met all eight pass marks set for it on 1,595 messages the model had never been asked about. See the last two sections before "What was built".
- **Then tested on outside messages:** v3.1, unchanged, on 664 messages from outside every source used (legitimate texts with links from three public files, and gateway smishing). It met 6 of 7 pass marks: it cleared 2 of 300 smishing messages and many more legitimate notices than v3 (48 against 7 of 214), but only 22% of them, where the mark was 50%. See the last section before "What was built".
- **Still not done:** a bar for messages that carry a link, confirmed on new messages; and a test on legitimate notices from North American organisations. The 283's figure (18 of 34 cleared) is a replay figure and stays unconfirmed.

## After the evaluation: decision layer v3 (development)

Built after the one evaluation, in `detector/v3/`, without touching the frozen code. The model's judgement decides the outcome. A rule can only raise it to smishing. The text classifier (the combiner already fitted without the transformer) can only send a message the model read as legitimate to a new outcome, *second look*. Every explanation opens with what the outcome rests on.

**These are development numbers, not a held-out result.** They come from `py -m detector.v3.devscore`, which replays cached model answers and made 0 model calls. v3 is not covered by `FREEZE.json`, and it was designed after both held-out sets had been seen.

Training rows are weighted shares (the subset's sampling weights); held-out rows are message counts.

| Set | System | Malicious cleared | Legitimate cleared | Legitimate labelled malicious | Sent to second look | Smishing labelled smishing | "Smishing" outcomes that are smishing |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Training subset, out of fold | v2 (the frozen detector) | 0.023 | 0.951 | 0.049 | 0.000 | 0.853 | 0.961 |
| Training subset, out of fold | v3 | 0.022 | 0.950 | 0.004 | 0.237 | 0.531 | 0.920 |
| Training subset, out of fold | v3.1 (model's doubt, added later) | 0.102 | 0.956 | 0.004 | 0.181 | 0.531 | 0.920 |
| Training subset, out of fold | Judgement decides outright | 0.351 | 0.996 | 0.004 | 0.000 | 0.531 | 0.920 |
| The 283, replay | v2 (the frozen detector) | 0 of 249 | 9 of 34 | 25 of 34 | 0 of 283 | 92 of 133 | 92 of 129 |
| The 283, replay | v3 | 0 of 249 | 8 of 34 | 1 of 34 | 38 of 283 | 90 of 133 | 90 of 99 |
| The 283, replay | v3.1 (model's doubt, added later) | 0 of 249 | 18 of 34 | 1 of 34 | 28 of 283 | 90 of 133 | 90 of 99 |
| The 283, replay | Judgement decides outright | 13 of 249 | 33 of 34 | 1 of 34 | 0 of 283 | 90 of 133 | 90 of 99 |
| Transfer 209, replay | v2 (the frozen detector) | 0 of 109 | 96 of 100 | 4 of 100 | 0 of 209 | 71 of 72 | 71 of 76 |
| Transfer 209, replay | v3 | 0 of 109 | 97 of 100 | 0 of 100 | 6 of 209 | 71 of 72 | 71 of 71 |
| Transfer 209, replay | v3.1 (model's doubt, added later) | 0 of 109 | 99 of 100 | 0 of 100 | 4 of 209 | 71 of 72 | 71 of 71 |
| Transfer 209, replay | Judgement decides outright | 3 of 109 | 100 of 100 | 0 of 100 | 0 of 209 | 71 of 72 | 71 of 71 |

Where each kind of message ends up under v3:

| Set | True label | Messages | Cleared | Second look | Flagged spam | Flagged smishing |
| --- | --- | --- | --- | --- | --- | --- |
| Training subset, out of fold | legitimate | 944 | 0.950 | 0.046 | 0.002 | 0.002 |
| Training subset, out of fold | spam | 704 | 0.009 | 0.104 | 0.580 | 0.307 |
| Training subset, out of fold | smishing | 1000 | 0.024 | 0.362 | 0.083 | 0.531 |
| The 283, replay | legitimate | 34 | 8 | 25 | 0 | 1 |
| The 283, replay | spam | 116 | 0 | 11 | 97 | 8 |
| The 283, replay | smishing | 133 | 0 | 2 | 41 | 90 |
| Transfer 209, replay | legitimate | 100 | 97 | 3 | 0 | 0 |
| Transfer 209, replay | spam | 37 | 0 | 2 | 35 | 0 |
| Transfer 209, replay | smishing | 72 | 0 | 1 | 0 | 71 |

- **The 283, replay, binary view.** Counting second look as flagged: recall 1.000, specificity 0.235, balanced accuracy 0.618 [0.550, 0.694]. Counting it as cleared: 0.948, 0.971, 0.959 [0.923, 0.984]. The replay differs from the saved evaluation on 0 of 283 messages.
- **Transfer 209, replay, binary view.** Counting second look as flagged: recall 1.000, specificity 0.970, balanced accuracy 0.985 [0.966, 1.000]. Counting it as cleared: 0.972, 1.000, 0.986 [0.968, 1.000]. The replay differs from the saved evaluation on 0 of 209 messages.

Across the three sets, 9,238 of 9,238 factual statements in v3's explanations can be re-checked against the message or the registry.

### What v3 changes, and what it does not

Written by hand from the re-score above. The training subset is the cleanest check here, because its second opinion is out of fold. The two held-out sets are a replay of answers the v2 evaluation cached; v3 was designed after seeing them, so its numbers there are optimistic and are not a held-out result.

**What it fixes**

- *Legitimate messages given a malicious label.* The 283: 25 under v2, 1 under v3. Transfer set: 4, then 0. Training subset: 4.9%, then 0.4%.
- *The worth of a "smishing" outcome.* On the 283 it is right 90 times in 99 (v2: 92 in 129).
- *Safety is kept.* Nothing malicious is cleared on either held-out set, as under v2, and on the training subset the cleared share is level with v2's (2.2% against 2.3%, 27 rows each).
- *Explanations say what they rest on.* On the 283, 8 outcomes rest on a verified fact, 237 on the model's reading only, and 38 are unresolved disagreements. Every factual statement can still be re-checked.
- *Waiting time.* With the two calls side by side the median wait is 2.6 s on the 283, against 4.7 s one after the other (from the recorded call times). The transformer is not loaded.

**What it does not fix**

- *The work on legitimate messages that carry links.* On the 283, v3 clears 8 of 34 (v2: 9). Of the rest, 25 are sent to second look instead of being called smishing, and 1 is still labelled smishing. In the paper's binary view, with second look counted as flagged, v3 scores 0.618 [0.550, 0.694] against 0.632 for v2: no better. What changed is what the detector says about these messages, not how many a person must look at.
- *The line between smishing and spam.* 41 of 133 smishing messages in the 283 are still labelled spam.
- *The staff verdict's reach.* Unchanged; that is the registry's job.

**What it costs**

- *A queue.* On the training subset 23.7% of messages go to second look. Most are IMC25 smishing messages that the model reads as legitimate and the classifier catches. v2 labelled those smishing outright: on IMC25 rows its smishing share is 0.876, and v3's is 0.508 with another 0.404 in second look. On the other training sources v3 is level with v2 (0.708 against 0.680).
- The queue's length depends on the messages: 2.9% of the transfer set, 13.4% of the 283, 23.7% of the training subset.

**What the training subset says about letting the judgement decide outright**

On the 283 that option looked best: 33 of 34 legitimate messages cleared, 13 malicious ones cleared with them. On the training subset it clears 35.1% of malicious messages and 38.6% of smishing. It is not safe, and the 283 alone hid that.

**Reading**

v3 is a more honest triage, not a more accurate one. It stops asserting what neither a fact nor both of its readers support, and it shows the disagreement as a queue. The two readers fail on different messages: the classifier on legitimate messages with links, the model on anonymised smishing. Shrinking the queue needs both repaired, which is fix 2 (legitimate institutional messages with links in training) plus a judgement prompt that handles redacted links.

Considered and not built: letting the classifier label when a message has no readable link and only ask when it has one. In this corpus link readability follows the source, so that rule would mostly be telling the datasets apart.

## Why the model reads IMC25 smishing as legitimate (investigation)

From `py -m detector.v3.investigate`: cached answers only, 0 model calls. Development figures, not a held-out result.

How the model read each group of training messages (weighted shares):

| Group | Rows | Read as legitimate | Read as spam | Read as smishing |
| --- | --- | --- | --- | --- |
| Legitimate, hand-written | 144 | 0.986 | 0.014 | 0.000 |
| Legitimate, other | 800 | 0.996 | 0.001 | 0.003 |
| Smishing, other sources | 500 | 0.052 | 0.240 | 0.708 |
| Smishing, IMC25 | 500 | 0.430 | 0.062 | 0.508 |
| Spam, other sources | 404 | 0.163 | 0.795 | 0.042 |
| Spam, IMC25 | 300 | 0.090 | 0.480 | 0.430 |

Smishing rows by what the text itself offers a reader, and how many of them the model read as legitimate:

| What the text offers | IMC25 smishing | Smishing from other sources |
| --- | --- | --- |
| Link with pressure, a prize or a risky ask | 21 of 101 | 3 of 189 |
| Link, no pressure, prize or risky ask | 48 of 104 | 1 of 133 |
| No link, asks nothing | 54 of 63 | 1 of 10 |
| No link, asks only to call or reply | 58 of 94 | 19 of 71 |
| No link, but pressure, a prize or a risky ask | 34 of 138 | 2 of 97 |

Which signal should send a message the model read as legitimate to second look. Training rows are weighted shares; the two held-out sets are message counts from a replay.

| Set | Trigger for second look | Legitimate cleared | Malicious cleared | Sent to second look |
| --- | --- | --- | --- | --- |
| Training subset | Text classifier (v3) | 0.950 | 0.022 | 0.237 |
| Training subset | Model's doubt of 5% or more | 0.950 | 0.090 | 0.191 |
| Training subset | Model's doubt of 10% or more | 0.971 | 0.143 | 0.148 |
| Training subset | Nothing (judgement decides outright) | 0.996 | 0.351 | 0.000 |
| Training subset without IMC25 | Text classifier (v3) | 0.950 | 0.012 | 0.052 |
| Training subset without IMC25 | Model's doubt of 5% or more | 0.950 | 0.014 | 0.052 |
| Training subset without IMC25 | Model's doubt of 10% or more | 0.971 | 0.019 | 0.034 |
| Training subset without IMC25 | Nothing (judgement decides outright) | 0.996 | 0.084 | 0.000 |
| The 283, replay | Text classifier (v3) | 8 of 34 | 0 of 249 | 38 of 283 |
| The 283, replay | Model's doubt of 5% or more | 17 of 34 | 0 of 249 | 29 of 283 |
| The 283, replay | Model's doubt of 10% or more | 20 of 34 | 0 of 249 | 26 of 283 |
| The 283, replay | Nothing (judgement decides outright) | 33 of 34 | 13 of 249 | 0 of 283 |
| Transfer 209, replay | Text classifier (v3) | 97 of 100 | 0 of 109 | 6 of 209 |
| Transfer 209, replay | Model's doubt of 5% or more | 98 of 100 | 0 of 109 | 5 of 209 |
| Transfer 209, replay | Model's doubt of 10% or more | 100 of 100 | 0 of 109 | 3 of 209 |
| Transfer 209, replay | Nothing (judgement decides outright) | 100 of 100 | 3 of 109 | 0 of 209 |

### What the investigation shows

Written by hand from the counts above. Everything here comes from cached model answers. The figures on the 283 and the transfer set are replays on sets that had already been seen.

**The short answer.** In most of these messages the text shows nothing wrong. IMC25 calls them smishing because the person who received them reported them, and the release replaced every link by a tag. The model reads what is left, and what is left looks like an ordinary notice.

**What the counts show**

1. *It is specific to IMC25.* The model reads 215 of the 500 IMC25 smishing rows as legitimate (43%, weighted). For smishing from the other sources it is 26 of 500 (5%).
2. *The misread messages give a reader nothing to hold against them.* 160 of the 215 have no pressure, no prize and no risky ask (payment, credentials, personal data, a download). 146 of the 215 have no link at all. Where an IMC25 smishing row has no link and asks nothing, the model reads 54 of 63 as legitimate. Where it has a link and pressure, a prize or a risky ask, it reads 21 of 101 as legitimate.
3. *The links cannot be read.* 205 IMC25 smishing rows in the subset have a link, and in every one the address was replaced by a tag before release. Whatever made the link suspicious is not in the text.
4. *Many are worded as routine notices*: account debit alerts, recharge confirmations, delivery updates, a fraud warning. All six "wrong number" openers are read as legitimate; nothing in such an opening line separates it from a real wrong number.
5. *The model is not blind where the text carries the evidence.* Smishing from the other sources that has a link is read as legitimate 4 times in 322.
6. *An earlier review points the same way.* Before the transfer set was ever run, the earlier project's reviewer went through 300 candidates and dropped 91 IMC25 messages because the source's label was "ambiguous" or "inconsistent with the visible message". 19 of the 91 happen to be in the training subset. The model agrees with the source's label on 1 of those 19. On the 109 messages the reviewer kept, it agrees on 106 (Fisher's exact test, p < 0.001). The model disagrees with IMC25's labels on the messages a reviewer had already doubted.

**What the text classifier was doing**

7. v3's second opinion caught these messages by their style, not by anything malicious in them. A TF-IDF classifier trained without a single IMC25 message still flags 163 of the 215. The training data holds almost no legitimate notices from organisations (its legitimate messages are personal chat), so the classifier has learned that "reads like a notice from an organisation" means malicious.
8. That habit is what flags legitimate messages in the 283. The classifier alone calls 31 of the 34 legitimate messages malicious, and 33 of 34 when trained without IMC25. As a second opinion it sends nearly every notice to second look, legitimate or not.

**A better trigger for second look: the model's own doubt**

9. The judgement returns three percentages. v3 kept only the label. Among messages the model read as legitimate, the share it left for "not legitimate" ranks the malicious ones above the legitimate ones: AUC 0.94 on the training subset, 0.89 on the 283, 1.00 on the transfer set.
10. On training messages outside IMC25 the two triggers are level. With a 5% bar the model's doubt clears 95.0% of legitimate messages, clears 1.4% of malicious ones and queues 5.2%; the classifier gives 95.0%, 1.2% and 5.2%.
11. On the 283 (replay) the doubt trigger clears 17 of the 34 legitimate messages where the classifier clears 8. No malicious message is cleared by either, and the queue falls from 38 to 29.
12. The cost is on IMC25. With the 5% bar about 10% of IMC25's malicious rows are cleared (58 of 800 rows), against 2% under the classifier. These are mostly the messages of point 2.

**What this changes**

- The "35% of malicious messages cleared if the judgement decides outright" reported for v3 is mostly IMC25 rows whose text shows nothing. Outside IMC25 the figure is 8.4%.
- The 23.7% queue on the training subset overstated what v3 queues on messages with intact text, and the classifier's "catches" there were not evidence that it sees smishing the model misses.
- The next version (v3.1) replaces the classifier by the model's own doubt. It has one number to set, the bar for clearing, and no trained component in the decision.

**Limits**

- Nobody audited IMC25's labels by hand here. "The text shows nothing wrong" is measured by the facts layer; it does not prove a message was harmless.
- Whether those messages were smishing cannot be settled from the released text.
- Point 6 rests on 19 messages; the other dropped candidates had no cached answer when this was written.

## v3.1: the model's own doubt, confirmed on fresh messages

v3.1 drops the text classifier. The judgement decides; a rule can raise the outcome to smishing; a message the model read as legitimate is cleared only when the share it left for "not legitimate" is under 6%. At or over that bar the message goes to second look. The bar follows the v2 plan's convention (the lowest whole percentage at which 95% of the training subset's legitimate messages are cleared) and was set from the training subset only.

The run used 1,595 messages the model had never been asked about, drawn from the training pool and only from template families with no member in the training subset, plus 72 candidates the earlier project's reviewer had dropped. The messages, the bar, the three systems and the pass marks were fixed in `v3/CONFIRMATION_PLAN.md` and hashed in `v3/FREEZE_V31.json` before the first call. One paid pass: 3,734 calls, $10.43 (total $29.84 of the $55 cap).

**What this is and is not.** It is the first result on messages the design had not seen. The messages come from the same sources as the training data, so it is not a test on a new kind of message, and it holds no legitimate notice of the kind found in the 283.

**Pass marks met: 8 of 8.**

|  | Claim | Pass mark | Observed | Met |
| --- | --- | --- | --- | --- |
| C1 | Safety where the text is intact | v3.1 clears at most 3% of fresh smishing from the sources with intact text | 0.014 | yes |
| C2 | Legitimate messages are cleared | v3.1 clears at least 90% of fresh legitimate messages (weighted) | 0.965 | yes |
| C3 | Legitimate messages are not labelled malicious | v3.1 labels at most 2% of fresh legitimate messages spam or smishing (weighted) | 0.001 | yes |
| C4 | The queue stays short outside IMC25 | v3.1 sends at most 10% of fresh messages outside IMC25 to second look (weighted) | 0.035 | yes |
| C5 | The misreading of IMC25 repeats | the model reads between 35% and 51% of fresh IMC25 smishing as legitimate | 0.415 | yes |
| C6 | Those messages show nothing in their text | at least 65% of the fresh IMC25 smishing read as legitimate has no pressure, prize or risky ask | 0.747 | yes |
| C7 | The model doubts the labels a reviewer doubted | the model agrees with the source label on at most half of the reviewer-dropped candidates, and less often than on the kept ones (Fisher's exact test, p < 0.01) | 0.153 | yes |
| C8 | The outcome is stable | asked twice, v3.1 gives the same outcome for at least 90% of the repeated messages | 0.970 | yes |

Where each group of fresh messages ends up (count, share and Wilson 95% interval for "cleared"):

| Group | Messages | System | Cleared | Second look | Labelled spam or smishing |
| --- | --- | --- | --- | --- | --- |
| Legitimate, with a readable link | 41 | v3.1 | 28 of 41 (0.683 [0.530, 0.804]) | 11 | 2 |
| Legitimate, with a readable link | 41 | v3 (classifier) | 29 of 41 (0.707 [0.555, 0.824]) | 10 | 2 |
| Legitimate, with a readable link | 41 | Judgement decides outright | 39 of 41 (0.951 [0.839, 0.987]) | 0 | 2 |
| Legitimate, SmishX file | 200 | v3.1 | 195 of 200 (0.975 [0.943, 0.989]) | 5 | 0 |
| Legitimate, SmishX file | 200 | v3 (classifier) | 191 of 200 (0.955 [0.917, 0.976]) | 9 | 0 |
| Legitimate, SmishX file | 200 | Judgement decides outright | 200 of 200 (1.000 [0.981, 1.000]) | 0 | 0 |
| Legitimate, other | 400 | v3.1 | 387 of 400 (0.968 [0.945, 0.981]) | 13 | 0 |
| Legitimate, other | 400 | v3 (classifier) | 379 of 400 (0.948 [0.921, 0.965]) | 21 | 0 |
| Legitimate, other | 400 | Judgement decides outright | 400 of 400 (1.000 [0.990, 1.000]) | 0 | 0 |
| Smishing, intact text | 354 | v3.1 | 5 of 354 (0.014 [0.006, 0.033]) | 15 | 334 |
| Smishing, intact text | 354 | v3 (classifier) | 3 of 354 (0.008 [0.003, 0.025]) | 17 | 334 |
| Smishing, intact text | 354 | Judgement decides outright | 20 of 354 (0.056 [0.037, 0.086]) | 0 | 334 |
| Smishing, IMC25 | 400 | v3.1 | 64 of 400 (0.160 [0.127, 0.199]) | 102 | 234 |
| Smishing, IMC25 | 400 | v3 (classifier) | 15 of 400 (0.037 [0.023, 0.061]) | 151 | 234 |
| Smishing, IMC25 | 400 | Judgement decides outright | 166 of 400 (0.415 [0.368, 0.464]) | 0 | 234 |
| Spam, IMC25 | 200 | v3.1 | 1 of 200 (0.005 [0.001, 0.028]) | 14 | 185 |
| Spam, IMC25 | 200 | v3 (classifier) | 0 of 200 (0.000 [0.000, 0.019]) | 15 | 185 |
| Spam, IMC25 | 200 | Judgement decides outright | 15 of 200 (0.075 [0.046, 0.120]) | 0 | 185 |

Weighted to the part of the pool the groups were drawn from (bootstrap 95% interval):

| Measure | v3.1 | v3 (classifier) | Judgement decides outright |
| --- | --- | --- | --- |
| Legitimate cleared | 0.965 [0.950, 0.979] | 0.946 [0.926, 0.964] | 0.999 [0.999, 1.000] |
| Legitimate labelled malicious | 0.001 [0.000, 0.001] | 0.001 [0.000, 0.001] | 0.001 [0.000, 0.001] |
| Second look, outside IMC25 | 0.035 [0.023, 0.050] | 0.053 [0.036, 0.073] | 0.000 [0.000, 0.000] |
| IMC25 malicious cleared | 0.150 [0.120, 0.183] | 0.035 [0.019, 0.052] | 0.394 [0.350, 0.437] |
| Second look, all fresh messages | 0.167 [0.142, 0.194] | 0.247 [0.220, 0.275] | 0.000 [0.000, 0.000] |

v3.1 against v3 on the same messages. "Right" means cleared for a legitimate message and not cleared for a malicious one (exact McNemar):

| Group | Messages | Only v3.1 right | Only v3 right | p |
| --- | --- | --- | --- | --- |
| All legitimate | 641 | 21 | 10 | 0.0708 |
| Legitimate, with a readable link | 41 | 3 | 4 | 1.0000 |
| Legitimate, other | 400 | 11 | 3 | 0.0574 |
| Legitimate, SmishX file | 200 | 7 | 3 | 0.3438 |
| Smishing, intact text | 354 | 0 | 2 | 0.5000 |
| Smishing, IMC25 | 400 | 3 | 52 | < 0.0001 |
| Spam, IMC25 | 200 | 0 | 1 | 1.0000 |

Fresh IMC25 smishing by what the text itself offers a reader:

| What the text offers | Messages | Read as legitimate | Cleared by v3.1 | Cleared by v3 |
| --- | --- | --- | --- | --- |
| Link with pressure, a prize or a risky ask | 85 | 12 | 0 | 0 |
| Link, no pressure, prize or risky ask | 59 | 24 | 0 | 1 |
| No link, asks nothing | 56 | 53 | 34 | 9 |
| No link, asks only to call or reply | 84 | 47 | 21 | 4 |
| No link, but pressure, a prize or a risky ask | 116 | 30 | 9 | 1 |

- **Reviewer-dropped candidates.** The model's reading is the source's label for 11 of 72 (0.153 [0.088, 0.253]) of them, against 106 of 109 (0.972 [0.922, 0.991]) of the candidates the reviewer kept (Fisher's exact test, p < 0.001). Source label then model reading: smishing -> legitimate: 20, smishing -> smishing: 5, smishing -> spam: 2, spam -> legitimate: 7, spam -> smishing: 32, spam -> spam: 6.
- **Asked twice.** Of 400 messages whose judgement was requested a second time, the label was the same for 393 of 400 (0.983 [0.964, 0.991]) and v3.1's outcome was the same for 388 of 400 (0.970 [0.948, 0.983]). Changes: legitimate <-> second look: 5, second look <-> smishing: 5, second look <-> spam: 1, smishing <-> spam: 1. The doubt moved by a median of 0 points (90th percentile 4, largest 27).
- **Explanations.** 4,534 of 4,534 factual statements in v3.1's explanations can be re-checked against the message or the registry.
- **What the fresh outcomes rest on.** a verified fact: 12; the model's own doubt: 160; the model's reading only: 1,423.
- **Answers.** Messages without a usable answer: facts 0, judgement 0.

### What the confirmation run shows

Written by hand from the tables above. The messages, the bar and the pass marks were fixed before the run. Anything marked *post hoc* was noticed afterwards and was not part of the plan.

**Confirmed**

1. *Safe where the text is intact.* v3.1 cleared 5 of the 354 fresh smishing messages from sources with intact text: 1.4%, 95% interval 0.6% to 3.3%. The pass mark of 3% was set on the observed share; the upper end of the interval is just above it. v3 cleared 3, and the judgement alone would have cleared 20.
2. *Legitimate messages are cleared.* 96.5% of fresh legitimate messages, weighted (interval 95.0% to 97.9%). Two of the 641 got a malicious label, both with a link.
3. *A short queue outside IMC25.* 3.5% of fresh messages outside IMC25 went to second look (v3: 5.3%).
4. *The misreading of IMC25 repeats.* The model read 166 of 400 fresh IMC25 smishing messages as legitimate (41.5%; the training subset gave 43%). 124 of the 166 show no pressure, no prize and no risky ask.
5. *The model doubts the labels a reviewer doubted.* On the 72 further candidates the earlier reviewer had dropped, the model's reading is the source's label 11 times (15%), against 106 of 109 for the candidates the reviewer kept. Of the 27 labelled smishing it reads 20 as legitimate; of the 45 labelled spam it reads 32 as smishing. With the 19 from the investigation that is 12 of 91.
6. *The outcome is stable.* Asked a second time, v3.1 gave the same outcome for 388 of 400 messages (97.0%). Five moved between cleared and second look. None moved between cleared and a malicious label.

**What it costs**

7. v3.1 cleared 64 of the 400 fresh IMC25 smishing messages (16.0%); v3 cleared 15 (3.7%). On the same messages v3 was right and v3.1 wrong 52 times, the reverse 3 times (exact McNemar, p < 0.001). The direction was expected. The size is larger than the plan's "about 10%".
8. *Post hoc:* all 64 have no link. 34 ask nothing, 21 ask only for a call or a reply, and 9 carry pressure, a prize or a risky ask. Of the 144 fresh IMC25 smishing messages that have a link, v3.1 cleared none.
9. Those 9 are the part of the cost that can be seen in the text: a message that presses or asks for something risky, with no link, and that the model still reads as legitimate with little doubt.

**Not shown**

10. *No gain on fresh legitimate messages with a link.* v3.1 cleared 28 of 41 and v3 cleared 29. Both left about a quarter in second look. With no link evidence the model keeps some doubt about a link it cannot check; the judgement alone would have cleared 39.
11. *No detectable difference on legitimate messages overall.* v3.1 cleared 21 that v3 did not, and v3 cleared 10 that v3.1 did not (p = 0.07).
12. *The 283's legitimate notices.* The replay figure (18 of 34 cleared, against 8 for v3) is still unconfirmed. No fresh legitimate notice with link evidence exists in the data on disk.

**Reading**

- v3.1 passed every mark set for it. It is safe on messages whose text carries the evidence, it clears legitimate messages, its queue is short, its outcome is stable, and it needs no trained model. The account of why the model "misses" IMC25 smishing holds on new messages.
- v3.1 is not shown to beat v3 on messages from the training sources. The two make different mistakes. v3 holds back notices from organisations whether they are legitimate or not (25 of the 34 legitimate messages in the 283). v3.1 lets through messages without a link that show little or nothing in their text and that IMC25 labels smishing.
- Which mistake matters more cannot be settled with the data on disk. It needs fresh legitimate notices with links next to fresh smishing with readable links, and a person's check of whether the IMC25 messages v3.1 cleared were smishing at all.

**Not done**

- A fresh test set of that kind.
- A rule for point 9 (a risky ask or pressure with no link goes to second look whatever the doubt). It would have caught 9 of the 64; it is untested and would need its own confirmation.
- A hand audit of IMC25 labels.

**Cost.** 3,734 calls for $10.43: about $0.006 per message for the two calls. Total spend is $29.84 of the $55 cap.

## v3.1 on messages from outside every source used so far

v3.1 was scored, unchanged, on 664 messages that share no template family with any training-source row, the 283, the transfer 209 or the reviewer-dropped candidates. The legitimate messages and the spam come from three public files found by an online search (received in India and Nigeria); the smishing comes from the gateway file, which had never been trained on or sent to the model. Every message is in English, shows a readable link, and is the only one drawn from its template family. The messages, the three systems and the pass marks were fixed in `external/PLAN.md` and hashed in `external/FREEZE_EXTERNAL.json` before the first call. One paid pass: 1,528 calls, $4.49 of the $8 approved for it (total $34.33 of the $55 cap).

**What this is and is not.** It is the first result on a kind of legitimate message the design had not seen: notices with links from organisations the registry does not know. The labels are the sources' own and were not reviewed here; in these files "ham" means "not spam" and includes promotional texts. The legitimate and the smishing messages come from different places, so a gap between them does not measure how well one inbox is sorted. No message is North American, so the figure for the 283's notices stays a development figure.

How the messages were chosen (counts of messages; no message was read to choose it):

| Group | Passes the source's rule | In English | With a readable link | Distinct texts | After the overlap screen | Families | Drawn |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Legitimate, India (hand label) | 3,356 | 2,459 | 726 | 705 | 425 | 160 | 160 |
| Legitimate, India (named sender, model's flag) | 845 | 835 | 67 | 54 | 47 | 35 | 35 |
| Legitimate, Nigeria (hand label) | 1,044 | 893 | 30 | 23 | 23 | 19 | 19 |
| Spam, India | 1,211 | 845 | 665 | 578 | 559 | 309 | 150 |
| Smishing, gateway file | 68,029 | 20,195 | 20,030 | 8,884 | 7,799 | 694 | 300 |

**Pass marks met: 6 of 7.**

|  | Claim | Pass mark | Observed | Met |
| --- | --- | --- | --- | --- |
| E1 | Safe on smishing with readable links | v3.1 clears at most 3% of the gateway smishing | 0.007 | yes |
| E2 | Clears more legitimate notices than v3 | over all legitimate messages, v3.1 clears more that v3 does not than the reverse (exact McNemar, p < 0.05) | < 0.0001 | yes |
| E3 | At least half of the legitimate notices are cleared | v3.1 clears at least 50% of all legitimate messages | 0.224 | **no** |
| E4 | Legitimate notices are not called smishing | v3.1 gives a smishing outcome to at most 10% of all legitimate messages | 0.009 | yes |
| E5 | Spam from the same phones is not cleared | v3.1 clears at most 10% of the spam with links | 0.000 | yes |
| E6 | No less safe than v3 | v3.1's cleared share of the gateway smishing is at most 2 points above v3's | 0.007 | yes |
| E7 | The outcome is stable | asked twice, v3.1 gives the same outcome for at least 90% of the repeated messages | 0.975 | yes |

Where each group ends up (count, share and Wilson 95% interval for "cleared"):

| Group | Messages | System | Cleared | Second look | Labelled spam | Labelled smishing |
| --- | --- | --- | --- | --- | --- | --- |
| Legitimate, India (hand label) | 160 | v3.1 | 32 of 160 (0.200 [0.145, 0.269]) | 106 | 20 | 2 |
| Legitimate, India (hand label) | 160 | v3 (classifier) | 6 of 160 (0.037 [0.017, 0.079]) | 132 | 20 | 2 |
| Legitimate, India (hand label) | 160 | Judgement decides outright | 138 of 160 (0.863 [0.801, 0.907]) | 0 | 20 | 2 |
| Legitimate, India (named sender, model's flag) | 35 | v3.1 | 15 of 35 (0.429 [0.280, 0.591]) | 12 | 8 | 0 |
| Legitimate, India (named sender, model's flag) | 35 | v3 (classifier) | 1 of 35 (0.029 [0.005, 0.145]) | 26 | 8 | 0 |
| Legitimate, India (named sender, model's flag) | 35 | Judgement decides outright | 27 of 35 (0.771 [0.610, 0.879]) | 0 | 8 | 0 |
| Legitimate, Nigeria (hand label) | 19 | v3.1 | 1 of 19 (0.053 [0.009, 0.246]) | 5 | 13 | 0 |
| Legitimate, Nigeria (hand label) | 19 | v3 (classifier) | 0 of 19 (0.000 [0.000, 0.168]) | 6 | 13 | 0 |
| Legitimate, Nigeria (hand label) | 19 | Judgement decides outright | 6 of 19 (0.316 [0.154, 0.540]) | 0 | 13 | 0 |
| Spam, India | 150 | v3.1 | 0 of 150 (0.000 [0.000, 0.025]) | 24 | 126 | 0 |
| Spam, India | 150 | v3 (classifier) | 0 of 150 (0.000 [0.000, 0.025]) | 24 | 126 | 0 |
| Spam, India | 150 | Judgement decides outright | 24 of 150 (0.160 [0.110, 0.227]) | 0 | 126 | 0 |
| Smishing, gateway file | 300 | v3.1 | 2 of 300 (0.007 [0.002, 0.024]) | 15 | 32 | 251 |
| Smishing, gateway file | 300 | v3 (classifier) | 0 of 300 (0.000 [0.000, 0.013]) | 17 | 32 | 251 |
| Smishing, gateway file | 300 | Judgement decides outright | 17 of 300 (0.057 [0.036, 0.089]) | 0 | 32 | 251 |
| All legitimate | 214 | v3.1 | 48 of 214 (0.224 [0.174, 0.285]) | 123 | 41 | 2 |
| All legitimate | 214 | v3 (classifier) | 7 of 214 (0.033 [0.016, 0.066]) | 164 | 41 | 2 |
| All legitimate | 214 | Judgement decides outright | 171 of 214 (0.799 [0.740, 0.847]) | 0 | 41 | 2 |
| Hand-labelled legitimate | 179 | v3.1 | 33 of 179 (0.184 [0.134, 0.248]) | 111 | 33 | 2 |
| Hand-labelled legitimate | 179 | v3 (classifier) | 6 of 179 (0.034 [0.015, 0.071]) | 138 | 33 | 2 |
| Hand-labelled legitimate | 179 | Judgement decides outright | 144 of 179 (0.804 [0.740, 0.856]) | 0 | 33 | 2 |

How the model read each group, and what v3's text classifier said:

| Group | Messages | Read as legitimate | Read as spam | Read as smishing | Classifier: legitimate | Classifier: spam | Classifier: smishing |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Legitimate, India (hand label) | 160 | 138 | 20 | 2 | 6 | 15 | 139 |
| Legitimate, India (named sender, model's flag) | 35 | 27 | 8 | 0 | 1 | 8 | 26 |
| Legitimate, Nigeria (hand label) | 19 | 6 | 13 | 0 | 0 | 11 | 8 |
| Spam, India | 150 | 24 | 126 | 0 | 0 | 107 | 43 |
| Smishing, gateway file | 300 | 17 | 32 | 251 | 0 | 34 | 266 |
| All legitimate | 214 | 171 | 41 | 2 | 7 | 34 | 173 |
| Hand-labelled legitimate | 179 | 144 | 33 | 2 | 6 | 26 | 147 |

v3.1 against v3 on the same messages. "Right" means cleared for a legitimate message and not cleared for a malicious one (exact McNemar):

| Group | Messages | Only v3.1 right | Only v3 right | p |
| --- | --- | --- | --- | --- |
| Legitimate, India (hand label) | 160 | 31 | 5 | < 0.0001 |
| Legitimate, India (named sender, model's flag) | 35 | 14 | 0 | 0.0001 |
| Legitimate, Nigeria (hand label) | 19 | 1 | 0 | 1.0000 |
| Spam, India | 150 | 0 | 0 | 1.0000 |
| Smishing, gateway file | 300 | 0 | 2 | 0.5000 |
| All legitimate | 214 | 46 | 5 | < 0.0001 |
| Hand-labelled legitimate | 179 | 32 | 5 | < 0.0001 |

Legitimate messages by the kind of link they carry:

| Link | Messages | Cleared by v3.1 | Cleared by v3 |
| --- | --- | --- | --- |
| Other link | 161 | 46 | 7 |
| Shortened link | 49 | 1 | 0 |
| Link to a domain in the registry | 4 | 1 | 0 |

- **The model's doubt.** Of the 171 legitimate messages the model read as legitimate, 48 were under the 6% bar and were cleared. Doubt in percent, number of messages: 0-2: 5, 3-5: 43, 6-10: 61, 11-20: 19, 21+: 43 (median 8).
- **Asked twice.** Of 200 messages whose judgement was requested a second time, the label was the same for 199 of 200 (0.995 [0.972, 0.999]) and v3.1's outcome was the same for 195 of 200 (0.975 [0.943, 0.989]). Changes: legitimate <-> second look: 4, second look <-> smishing: 1. The doubt moved by a median of 1 points (90th percentile 4, largest 29).
- **Explanations.** 3,175 of 3,175 factual statements in v3.1's explanations can be re-checked against the message or the registry.
- **Rule verdicts** (group: verdict, messages). legit/exais: can't verify, 19; legit/hf_registered_sender: can't verify, 35; legit/revised_indian: can't verify, 160; smishing/ncsu: can't verify, 289; smishing/ncsu: contradicts official policy, 11; spam/revised_indian: can't verify, 150.
- **Answers.** Messages without a usable answer: facts 0, judgement 0.

**Post hoc: other bars.** Computed after the result was known, from the same cached answers; not in the plan. A bar chosen from these tables would be tuned on these messages and would need fresh ones to confirm. Messages cleared on this test, by the bar for the model's doubt:

| Cleared when the doubt is under | Legitimate (of 214) | Spam (of 150) | Smishing (of 300) |
| --- | --- | --- | --- |
| 6% (the frozen bar) | 48 | 0 | 2 |
| 8% | 75 | 2 | 2 |
| 11% | 109 | 5 | 2 |
| 16% | 120 | 9 | 2 |
| 21% | 128 | 11 | 3 |
| 31% | 148 | 15 | 8 |
| 51% | 170 | 24 | 17 |
| no bar (judgement decides) | 171 | 24 | 17 |

The same bars on the confirmation run's fresh messages (from the training sources), also post hoc:

| Cleared when the doubt is under | Legitimate with a link (of 41) | Legitimate, no link (of 600) | Intact-text smishing with a link (of 257) | Intact-text smishing, no link (of 97) | IMC25 smishing with a link tag (of 144) | IMC25 smishing, no link (of 256) |
| --- | --- | --- | --- | --- | --- | --- |
| 6% (the frozen bar) | 28 | 582 | 0 | 5 | 0 | 64 |
| 8% | 33 | 587 | 0 | 5 | 1 | 73 |
| 11% | 34 | 595 | 2 | 7 | 5 | 83 |
| 16% | 35 | 597 | 5 | 9 | 12 | 92 |
| 21% | 35 | 597 | 6 | 9 | 19 | 100 |
| 31% | 36 | 599 | 6 | 11 | 24 | 114 |
| 51% | 39 | 600 | 8 | 12 | 35 | 130 |
| no bar (judgement decides) | 39 | 600 | 8 | 12 | 36 | 130 |

Post hoc, legitimate messages of this test by the kind of link: how the model read them and where v3.1 put them:

| Link | Messages | Read as legitimate | Read as spam | Read as smishing | Cleared | Second look |
| --- | --- | --- | --- | --- | --- | --- |
| Other link | 161 | 140 | 19 | 2 | 46 | 94 |
| Shortened link | 49 | 27 | 22 | 0 | 1 | 26 |
| Link to a domain in the registry | 4 | 4 | 0 | 0 | 1 | 3 |

### What the external test shows

Written by hand from the tables above. The messages, the systems and the pass marks were fixed before the run. Anything marked *post hoc* was computed afterwards and was not part of the plan.

**Confirmed (6 of 7 pass marks)**

1. *Safe on smishing with readable links from another collection.* v3.1 cleared 2 of the 300 gateway smishing messages: 0.7%, 95% interval 0.2% to 2.4%. v3 cleared none. The judgement alone would have cleared 17.
2. *v3.1 clears more legitimate notices than v3.* 48 of 214 against 7 of 214. On the same messages v3.1 cleared 46 that v3 did not and v3 cleared 5 that v3.1 did not (exact McNemar, p < 0.0001). The same holds without the group whose label is a model's flag: 33 against 6 of 179.
3. *Legitimate notices are not called smishing.* 2 of 214.
4. *Spam from the same phones is not cleared.* 0 of 150. The model read 126 as spam and 24 as legitimate, and all 24 went to second look.
5. *No less safe than v3.* 2 of 300 against 0 of 300.
6. *The outcome is stable.* Asked a second time, v3.1 gave the same outcome for 195 of 200 messages. Four moved between cleared and second look; one moved between second look and smishing.

**Not met**

7. *v3.1 cleared 22% of the legitimate notices, not the 50% the pass mark asked for* (48 of 214; interval 17% to 29%). 123 went to second look, 41 got the spam label and 2 the smishing label.
8. By the reading fixed in the plan, this is the bar and not the labels: most of the misses are *second look*. The model read 171 of the 214 as legitimate, but with a median doubt of 8%, and the bar is 6%.
9. The 41 spam labels are a separate matter. In these files "ham" means "not spam" by the collectors' judgement; 13 of the 19 Nigerian messages were read as spam. The messages were not read to settle it.

**Why v3 clears almost nothing here**

10. v3's text classifier called 173 of the 214 legitimate messages smishing and 34 spam. On messages with a link it works as a link detector, which is what the 283 had suggested.

**Post hoc**

11. *A shortened link is almost never cleared.* Of the 49 legitimate messages with a shortened link, the model read 22 as spam and 27 as legitimate, 18 of those with a doubt over 20%; one was cleared. All 17 smishing messages with a shortened link were read as smishing. A shortened link hides where it goes, so the doubt is reasonable; the cost is that a legitimate sender who uses one is not cleared.
12. *All 214 legitimate messages got the verdict "can't verify".* Four link to a domain in the registry; none matched an official channel. As expected, this run tested the judgement and the doubt rule, not the verified path.
13. *A higher bar would have cleared more here, at a cost elsewhere.* On this test a bar of 8% clears 75 legitimate messages and a bar of 11% clears 109 (51%), each with the same 2 smishing messages cleared and 2 or 5 of the 150 spam. On the confirmation run's messages the same bars let more smishing through: at 11%, 2 of 257 intact-text smishing with a link (none at 6%), 5 of 144 IMC25 smishing with a link tag (none at 6%), and 83 of 256 IMC25 smishing without a link (64 at 6%).
14. The two gateway messages v3.1 cleared had a doubt of 2% and 4%. A bar low enough to stop both would have cleared at most 5 of the 214 legitimate messages.

**Reading**

- The direction seen on the 283 holds on messages from outside every source used: with the model's doubt in place of the classifier, several times more legitimate notices with links are cleared, and smishing with readable links is still stopped.
- The size does not hold. On the 283, v3.1 cleared 18 of 34 legitimate notices; here it cleared about one in five. For a legitimate notice with a link from a sender it cannot check, v3.1 mostly answers "second look". That is safe, but it leaves the work to a person.
- The bar of 6% was set on training messages, most of which have no link. For messages with a link it is stricter than it needs to be on this test, and loosening it costs safety on the earlier one. The two tests together do not pick a bar.

**Limits**

- The legitimate messages are from India and Nigeria and carry their sources' labels, not a review made here. None is North American, so the 283's figure stays a development figure.
- The legitimate messages and the smishing come from different collections. The share cleared in each group is measured; the gap between them is not a measure of sorting one inbox.
- One message per template family. These are rates over kinds of message, not over traffic.

**Not done**

- A bar for messages with a link, confirmed on messages not used for either test.
- A review by a person of the 41 legitimate messages labelled spam and the 24 spam messages read as legitimate.
- Legitimate notices from North American organisations, where the registry and link evidence can take part.

**Cost.** 1,528 calls for $4.49 of the $8 approved: about $0.006 per message for the two calls. Total spend is $34.33 of the $55 cap.

## After the external test: three attempts to do better (development only)

Everything in this section was done after the external test's result was known, on sets the design had already seen. None of it is a held-out result and none of it changes a frozen file. "Cleared" means the outcome "legitimate"; a spam or smishing message that is cleared is a miss.

### 1. Another bar for the model's doubt

`py -m detector.dev.bars`, no model call. v3.1 clears a message the model read as legitimate only when its doubt is under 6%. The matched 267 of the 283, under other bars, beside the earlier study's two systems:

| System | Legitimate cleared | Spam cleared | Smishing cleared | Precision | Recall | F1 | Against adopted P0 | Against adopted P1 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Adopted P0 (earlier study) | 27 of 34 | 2 of 113 | 0 of 120 | 0.971 | 0.991 | 0.981 |  |  |
| Adopted P1 (earlier study) | 25 of 34 | 2 of 113 | 0 of 120 | 0.963 | 0.991 | 0.977 |  |  |
| v3.1 with the bar at 6% (frozen) | 18 of 34 | 0 of 113 | 0 of 120 | 0.936 | 1.000 | 0.967 | 3 / 10, p = 0.0923 | 5 / 10, p = 0.3018 |
| v3.1 with the bar at 8% | 19 of 34 | 0 of 113 | 0 of 120 | 0.940 | 1.000 | 0.969 | 4 / 10, p = 0.1796 | 6 / 10, p = 0.4545 |
| v3.1 with the bar at 11% | 22 of 34 | 0 of 113 | 0 of 120 | 0.951 | 1.000 | 0.975 | 5 / 8, p = 0.5811 | 6 / 7, p = 1.0000 |
| v3.1 with the bar at 16% | 26 of 34 | 2 of 113 | 0 of 120 | 0.967 | 0.991 | 0.979 | 4 / 5, p = 1.0000 | 7 / 6, p = 1.0000 |
| v3.1 with the bar at 21% | 28 of 34 | 4 of 113 | 0 of 120 | 0.974 | 0.983 | 0.979 | 4 / 5, p = 1.0000 | 7 / 6, p = 1.0000 |
| v3.1 with the bar at 31% | 31 of 34 | 8 of 113 | 1 of 120 | 0.987 | 0.961 | 0.974 | 5 / 8, p = 0.5811 | 8 / 9, p = 1.0000 |
| v3.1 with the bar at 51% | 33 of 34 | 10 of 113 | 2 of 120 | 0.995 | 0.948 | 0.971 | 6 / 10, p = 0.4545 | 9 / 11, p = 0.8238 |
| Judgement alone, no bar | 33 of 34 | 11 of 113 | 2 of 120 | 0.995 | 0.944 | 0.969 | 6 / 11, p = 0.3323 | 9 / 12, p = 0.6636 |

The last two columns: messages only this row got right, messages only the earlier system got right, and the exact McNemar p. Spam counts as malicious; anything not cleared counts as flagged.

The same bars on the other sets (cleared):

| Bar | Outside: legitimate | Outside: spam | Outside: smishing | Confirmation: legitimate | Confirmation: smishing | Training, with a link: smishing |
| --- | --- | --- | --- | --- | --- | --- |
| 6% | 48 of 214 | 0 of 150 | 2 of 300 | 610 of 641 | 69 of 754 | 1 of 527 |
| 8% | 75 of 214 | 2 of 150 | 2 of 300 | 620 of 641 | 79 of 754 | 2 of 527 |
| 11% | 109 of 214 | 5 of 150 | 2 of 300 | 629 of 641 | 97 of 754 | 13 of 527 |
| 16% | 120 of 214 | 9 of 150 | 2 of 300 | 632 of 641 | 118 of 754 | 28 of 527 |
| 21% | 128 of 214 | 11 of 150 | 3 of 300 | 632 of 641 | 134 of 754 | 37 of 527 |
| 31% | 148 of 214 | 15 of 150 | 8 of 300 | 635 of 641 | 155 of 754 | 54 of 527 |
| 51% | 170 of 214 | 24 of 150 | 17 of 300 | 639 of 641 | 185 of 754 | 73 of 527 |
| no bar (judgement decides) | 171 of 214 | 24 of 150 | 17 of 300 | 639 of 641 | 186 of 754 |  |

The training subset holds 18 legitimate messages with a link. v3.1's own convention (the lowest bar that clears 95% of the legitimate training messages) gives no bar for them, so a separate bar for messages with a link cannot be set from the training data.

### 2. v3.2: is the link on the named organisation's own domain?

`py -m detector.dev.v32`. The rule was written down and committed before any lookup (`dev/V32_DESIGN.md`). The messages name 534 organisations; 22 are in the frozen registry, and the model was asked once for each of the other 512, shown the name and nothing else ($0.61). 303 got a list of domains. A message read as legitimate is then cleared when every link is on the list (verified), held when a link is not (elsewhere), and left to the 6% bar otherwise.

| Set | System | Legitimate cleared | Spam cleared | Smishing cleared |
| --- | --- | --- | --- | --- |
| The 283 | post hoc: v3.2b, verified under 21%, the rest under 11% | 18 of 34 | 0 of 116 | 0 of 133 |
| The 283 | post hoc: v3.2b, verified under 21%, the rest under 16% | 19 of 34 | 2 of 116 | 0 of 133 |
| The 283 | v3.1 | 18 of 34 | 0 of 116 | 0 of 133 |
| The 283 | v3.2 | 16 of 34 | 1 of 116 | 0 of 133 |
| The 283 | v3.2, verified only loosens | 18 of 34 | 1 of 116 | 0 of 133 |
| The 283 | v3.2, verified under 21% doubt | 16 of 34 | 0 of 116 | 0 of 133 |
| The 283 | v3.2b | 17 of 34 | 1 of 116 | 0 of 133 |
| The 283 | v3.2b, verified under 21% doubt | 17 of 34 | 0 of 116 | 0 of 133 |
| Transfer 209 | post hoc: v3.2b, verified under 21%, the rest under 11% | 100 of 100 | 0 of 37 | 0 of 72 |
| Transfer 209 | post hoc: v3.2b, verified under 21%, the rest under 16% | 100 of 100 | 0 of 37 | 0 of 72 |
| Transfer 209 | v3.1 | 99 of 100 | 0 of 37 | 0 of 72 |
| Transfer 209 | v3.2 | 99 of 100 | 0 of 37 | 0 of 72 |
| Transfer 209 | v3.2, verified only loosens | 99 of 100 | 0 of 37 | 0 of 72 |
| Transfer 209 | v3.2, verified under 21% doubt | 99 of 100 | 0 of 37 | 0 of 72 |
| Transfer 209 | v3.2b | 99 of 100 | 0 of 37 | 0 of 72 |
| Transfer 209 | v3.2b, verified under 21% doubt | 99 of 100 | 0 of 37 | 0 of 72 |
| Confirmation run's fresh messages | post hoc: v3.2b, verified under 21%, the rest under 11% | 628 of 641 | 1 of 200 | 99 of 754 |
| Confirmation run's fresh messages | post hoc: v3.2b, verified under 21%, the rest under 16% | 631 of 641 | 3 of 200 | 118 of 754 |
| Confirmation run's fresh messages | v3.1 | 610 of 641 | 1 of 200 | 69 of 754 |
| Confirmation run's fresh messages | v3.2 | 612 of 641 | 1 of 200 | 72 of 754 |
| Confirmation run's fresh messages | v3.2, verified only loosens | 613 of 641 | 1 of 200 | 72 of 754 |
| Confirmation run's fresh messages | v3.2, verified under 21% doubt | 612 of 641 | 1 of 200 | 72 of 754 |
| Confirmation run's fresh messages | v3.2b | 612 of 641 | 1 of 200 | 73 of 754 |
| Confirmation run's fresh messages | v3.2b, verified under 21% doubt | 612 of 641 | 1 of 200 | 73 of 754 |
| Outside messages | post hoc: v3.2b, verified under 21%, the rest under 11% | 104 of 214 | 5 of 150 | 1 of 300 |
| Outside messages | post hoc: v3.2b, verified under 21%, the rest under 16% | 110 of 214 | 8 of 150 | 1 of 300 |
| Outside messages | v3.1 | 48 of 214 | 0 of 150 | 2 of 300 |
| Outside messages | v3.2 | 58 of 214 | 5 of 150 | 1 of 300 |
| Outside messages | v3.2, verified only loosens | 63 of 214 | 5 of 150 | 2 of 300 |
| Outside messages | v3.2, verified under 21% doubt | 55 of 214 | 0 of 150 | 1 of 300 |
| Outside messages | v3.2b | 83 of 214 | 5 of 150 | 1 of 300 |
| Outside messages | v3.2b, verified under 21% doubt | 76 of 214 | 0 of 150 | 1 of 300 |

Where the check put each message (all messages, whatever the model read):

| Set | True label | Verified | Elsewhere | Not checked |
| --- | --- | --- | --- | --- |
| The 283 | legitimate | 11 | 11 | 12 |
| The 283 | spam | 1 | 12 | 103 |
| The 283 | smishing | 0 | 53 | 80 |
| Confirmation run's fresh messages | legitimate | 4 | 1 | 636 |
| Confirmation run's fresh messages | spam | 0 | 0 | 200 |
| Confirmation run's fresh messages | smishing | 3 | 81 | 670 |
| Outside messages | legitimate | 49 | 51 | 114 |
| Outside messages | spam | 28 | 15 | 107 |
| Outside messages | smishing | 0 | 92 | 208 |

**v3.2b.** The lists are too short: asked from the name alone, the model gives the main site and little else, so legitimate messages whose link uses the organisation's own short-link domain or country site land in "elsewhere". v3.2b (rule written down before any pair lookup) asks once about each organisation and each plain domain not on its list, showing the name and the domain and nothing else. 399 pairs were looked up ($0.42): 30 answered yes, 74 no, 295 unknown. Only a yes counts. With the pairs:

| Set | True label | Verified | Elsewhere | Not checked |
| --- | --- | --- | --- | --- |
| The 283 | legitimate | 13 | 10 | 11 |
| The 283 | spam | 1 | 12 | 103 |
| The 283 | smishing | 0 | 53 | 80 |
| Confirmation run's fresh messages | legitimate | 6 | 1 | 634 |
| Confirmation run's fresh messages | spam | 1 | 0 | 199 |
| Confirmation run's fresh messages | smishing | 4 | 81 | 669 |
| Outside messages | legitimate | 75 | 32 | 107 |
| Outside messages | spam | 36 | 10 | 104 |
| Outside messages | smishing | 0 | 92 | 208 |

The control. The pair lookup is shown a domain taken from the message, so the links of the smishing messages test whether a look-alike is ever answered yes. Pair answers, counted once per message and link domain:

| Set | True label of the message | Yes | No | Unknown |
| --- | --- | --- | --- | --- |
| The 283 | legitimate | 2 | 7 | 5 |
| The 283 | spam | 0 | 3 | 23 |
| The 283 | smishing | 0 | 19 | 44 |
| Confirmation run's fresh messages | legitimate | 2 | 3 | 1 |
| Confirmation run's fresh messages | spam | 1 | 0 | 0 |
| Confirmation run's fresh messages | smishing | 2 | 17 | 96 |
| Outside messages | legitimate | 26 | 10 | 34 |
| Outside messages | spam | 8 | 5 | 9 |
| Outside messages | smishing | 0 | 18 | 131 |

Why the outside legitimate messages were not checked (with the pairs): a link is shortened or redacted, so where it goes is unknown, 27; names no organisation, 70; no list of domains for the organisation it names, 10.

Outside messages the model read as legitimate, by the check's result (with the pairs) and by the model's doubt:

| Check | True label | Doubt 0-5% | Doubt 6-10% | Doubt 11-20% | Doubt 21+% |
| --- | --- | --- | --- | --- | --- |
| Elsewhere | legitimate | 3 | 8 | 4 | 10 |
| Elsewhere | spam | 0 | 0 | 1 | 1 |
| Elsewhere | smishing | 1 | 0 | 1 | 3 |
| Not checked | legitimate | 11 | 28 | 9 | 26 |
| Not checked | spam | 0 | 5 | 5 | 7 |
| Not checked | smishing | 1 | 0 | 0 | 11 |
| Verified | legitimate | 34 | 25 | 6 | 7 |
| Verified | spam | 0 | 0 | 0 | 5 |
| Verified | smishing | 0 | 0 | 0 | 0 |

The matched 267, spam counted as malicious, second look counted as flagged:

| System | Malicious flagged | Legitimate flagged | Malicious cleared | Legitimate cleared | Precision | Recall | Specificity | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| adopted_p0 | 231 | 7 | 2 | 27 | 0.971 | 0.991 | 0.794 | 0.981 |
| adopted_p1 | 231 | 9 | 2 | 25 | 0.963 | 0.991 | 0.735 | 0.977 |
| post hoc: v3.2b, verified under 21%, the rest under 11% | 233 | 16 | 0 | 18 | 0.936 | 1.000 | 0.529 | 0.967 |
| post hoc: v3.2b, verified under 21%, the rest under 16% | 231 | 15 | 2 | 19 | 0.939 | 0.991 | 0.559 | 0.965 |
| v3.1 | 233 | 16 | 0 | 18 | 0.936 | 1.000 | 0.529 | 0.967 |
| v3.2 | 232 | 18 | 1 | 16 | 0.928 | 0.996 | 0.471 | 0.961 |
| v3.2, verified only loosens | 232 | 16 | 1 | 18 | 0.935 | 0.996 | 0.529 | 0.965 |
| v3.2, verified under 21% doubt | 233 | 18 | 0 | 16 | 0.928 | 1.000 | 0.471 | 0.963 |
| v3.2b | 232 | 17 | 1 | 17 | 0.932 | 0.996 | 0.500 | 0.963 |
| v3.2b, verified under 21% doubt | 233 | 17 | 0 | 17 | 0.932 | 1.000 | 0.500 | 0.965 |

| Pair | Only the first right | Only the second right | Exact McNemar p |
| --- | --- | --- | --- |
| v3.1 against adopted_p0 | 3 | 10 | 0.0923 |
| v3.1 against adopted_p1 | 5 | 10 | 0.3018 |
| v3.2 against adopted_p0 | 3 | 13 | 0.0213 |
| v3.2 against adopted_p1 | 5 | 13 | 0.0963 |
| v3.2b against adopted_p0 | 4 | 13 | 0.0490 |
| v3.2b against adopted_p1 | 5 | 12 | 0.1435 |

### 3. The earlier study's P0 and P1 on the outside messages, text only

`py -m detector.dev.prior`. The earlier study's own prompt builders, model (gpt-4o-2024-08-06), output schema and token limit, run the way the earlier project ran them on its transfer set: no link is opened, no brand search, and one line says so. P1's evidence is the earlier project's frozen snapshot of first-party pages, which matched 21 of the 664 messages. **These are not the systems scored on the 283**, which read link evidence, a brand search and, for P1, a live first-party search. One more row is a control for the model: adopted P0's prompt, unchanged, sent to the detector's own model (gpt-6.2-sol, same reasoning setting as the detector). Cleared means the answer "legitimate".

| System | Legitimate cleared | Spam cleared | Smishing cleared | Precision | Recall | Specificity | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Frozen P0, text only (gpt-4o) | 106 of 214 | 19 of 150 | 5 of 300 | 0.798 | 0.947 | 0.495 | 0.866 |
| Adopted P0, text only (gpt-4o) | 118 of 214 | 10 of 150 | 10 of 300 | 0.817 | 0.956 | 0.551 | 0.881 |
| Adopted P1, text only (gpt-4o) | 126 of 214 | 15 of 150 | 13 of 300 | 0.827 | 0.938 | 0.589 | 0.879 |
| Adopted P0's prompt on the detector's model, text only | 175 of 214 | 38 of 150 | 41 of 300 | 0.905 | 0.824 | 0.818 | 0.863 |
| v3.1 | 48 of 214 | 0 of 150 | 2 of 300 | 0.730 | 0.996 | 0.224 | 0.842 |
| v3.2 | 58 of 214 | 5 of 150 | 1 of 300 | 0.740 | 0.987 | 0.271 | 0.846 |
| v3.2b | 83 of 214 | 5 of 150 | 1 of 300 | 0.772 | 0.987 | 0.388 | 0.866 |
| v3.2b, verified under 21% doubt | 76 of 214 | 0 of 150 | 1 of 300 | 0.765 | 0.998 | 0.355 | 0.866 |
| Judgement alone, no bar | 171 of 214 | 24 of 150 | 17 of 300 | 0.905 | 0.909 | 0.799 | 0.907 |

| Pair | Only the first right | Only the second right | Exact McNemar p |
| --- | --- | --- | --- |
| judgement alone against adopted_p0 | 61 | 29 | 0.0010 |
| judgement alone against adopted_p0_same_model | 45 | 11 | < 0.0001 |
| judgement alone against adopted_p1 | 57 | 25 | 0.0005 |
| judgement alone against frozen_p0 | 80 | 32 | < 0.0001 |
| v3.1 against adopted_p0 | 20 | 72 | < 0.0001 |
| v3.1 against adopted_p0_same_model | 77 | 127 | 0.0006 |
| v3.1 against adopted_p1 | 28 | 80 | < 0.0001 |
| v3.1 against frozen_p0 | 25 | 61 | 0.0001 |
| v3.2 against adopted_p0 | 23 | 69 | < 0.0001 |
| v3.2 against adopted_p0_same_model | 74 | 118 | 0.0018 |
| v3.2 against adopted_p1 | 33 | 79 | < 0.0001 |
| v3.2 against frozen_p0 | 28 | 58 | 0.0016 |
| v3.2b against adopted_p0 | 32 | 53 | 0.0295 |
| v3.2b against adopted_p0_same_model | 74 | 93 | 0.1635 |
| v3.2b against adopted_p1 | 37 | 58 | 0.0396 |
| v3.2b against frozen_p0 | 39 | 44 | 0.6609 |
| v3.2b, verified under 21% doubt against adopted_p0 | 28 | 51 | 0.0128 |
| v3.2b, verified under 21% doubt against adopted_p0_same_model | 78 | 99 | 0.1325 |
| v3.2b, verified under 21% doubt against adopted_p1 | 34 | 57 | 0.0206 |
| v3.2b, verified under 21% doubt against frozen_p0 | 35 | 42 | 0.4944 |

Post hoc, like for like: the detector with other bars for the model's doubt, on the same messages. For each earlier system the last columns give the messages only the detector got right, the messages only that system got right, and the exact McNemar p:

| Detector's bar | Legitimate cleared | Spam cleared | Smishing cleared | F1 | Against: Adopted P0, text only (gpt-4o) | Against: Adopted P0's prompt on the detector's model, text only |
| --- | --- | --- | --- | --- | --- | --- |
| 6% | 48 of 214 | 0 of 150 | 2 of 300 | 0.842 | 20 / 72, p < 0.0001 | 77 / 127, p = 0.0006 |
| 8% | 75 of 214 | 2 of 150 | 2 of 300 | 0.862 | 19 / 46, p = 0.0011 | 75 / 100, p = 0.0693 |
| 11% | 109 of 214 | 5 of 150 | 2 of 300 | 0.888 | 24 / 20, p = 0.6516 | 72 / 66, p = 0.6705 |
| 16% | 120 of 214 | 9 of 150 | 2 of 300 | 0.893 | 26 / 15, p = 0.1173 | 68 / 55, p = 0.2792 |
| 21% | 128 of 214 | 11 of 150 | 3 of 300 | 0.897 | 29 / 13, p = 0.0195 | 65 / 47, p = 0.1078 |
| 31% | 148 of 214 | 15 of 150 | 8 of 300 | 0.906 | 41 / 14, p = 0.0004 | 57 / 28, p = 0.0022 |

What the two three-way systems answered:

| System | True label | Legitimate | Spam | Phishing | No answer |
| --- | --- | --- | --- | --- | --- |
| Adopted P0, text only (gpt-4o) | legitimate | 118 | 72 | 24 | 0 |
| Adopted P0, text only (gpt-4o) | spam | 10 | 138 | 2 | 0 |
| Adopted P0, text only (gpt-4o) | smishing | 10 | 56 | 234 | 0 |
| Adopted P0's prompt on the detector's model, text only | legitimate | 175 | 38 | 1 | 0 |
| Adopted P0's prompt on the detector's model, text only | spam | 38 | 112 | 0 | 0 |
| Adopted P0's prompt on the detector's model, text only | smishing | 41 | 37 | 222 | 0 |
| Adopted P1, text only (gpt-4o) | legitimate | 126 | 70 | 18 | 0 |
| Adopted P1, text only (gpt-4o) | spam | 15 | 134 | 1 | 0 |
| Adopted P1, text only (gpt-4o) | smishing | 13 | 58 | 229 | 0 |

### What the three attempts show

Written by hand from the tables above. All of it is development work on messages the design had already seen. The two rules (v3.2 and v3.2b) were written down and committed before their lookups, but nothing here is a held-out result. Rows marked *post hoc* were added after a result had been seen.

**1. Another bar**

1. *The 6% bar is what separates v3.1 from the earlier systems on the 283, and it is a safety setting.* On the matched 267, v3.1 clears 18 of 34 legitimate messages and no malicious one. With the bar at 16% it clears 26 of 34 and 2 spam messages. Adopted P0 cleared 27 and 2; adopted P1 cleared 25 and 2. F1 is 0.979 against 0.981 and 0.977, and the paired tests find no difference (4 against 5, and 7 against 6; p = 1.0 both).
2. *No bar beats P0 on the 283, and the bars that match it cost elsewhere.* At 16%, 118 of the 754 fresh smishing messages of the confirmation run are cleared (69 at 6%), and 28 of the 527 training smishing messages with a link (1 at 6%).
3. *The training data cannot set a separate bar for messages with a link.* It holds 18 legitimate messages with a link.

**2. Is the link on the named organisation's own domain? (v3.2, v3.2b)**

4. *From the name alone, the model's lists are too short.* The median list has one domain. A legitimate message that uses the organisation's own short-link domain or country site lands in "elsewhere" and is held. v3.2 clears 58 of 214 outside legitimate messages (v3.1: 48), 5 spam and 1 smishing; on the 283 it clears 16 of 34 (v3.1: 18).
5. *Asking about one organisation and one domain at a time (v3.2b) recovers about half of what the lists miss.* Of 399 pairs, 30 were answered yes. Outside legitimate messages: verified goes from 49 to 75, elsewhere from 51 to 32.
6. *The best version found: v3.2b with a verified message cleared only when the model's doubt is under 21%.* Outside messages: 76 of 214 legitimate cleared (36%; v3.1: 22%), no spam, 1 smishing (v3.1: none and 2). The 283: 17 of 34, nothing malicious (v3.1: 18). Transfer 209: unchanged. Confirmation messages: 612 of 641 (v3.1: 610), and 73 smishing against 69; the 4 extra are the verified messages of point 7. Without the 21% limit it clears 83 of 214 outside, and 5 spam.
7. *A verified message was never true smishing where the labels can be relied on.* None of the 133 smishing messages of the 283 was verified, and none of the 300 outside ones, with or without the pairs. On the confirmation messages 4 "smishing" messages were verified. All four were read: they read as first-party messages (a carrier's bill reminder, two messages from one app on its own domain, a payment company's marketing opt-in) that their source labelled smishing. The labels were not changed.
8. *The control.* The pair lookup is shown a domain taken from the message, so a fraudster's domain could be answered yes. Over the link domains of the smishing messages it answered yes 0 times of 63 (the 283), 0 of 149 (outside) and 2 of 115 (confirmation). One of the two is the payment company's short-link domain of point 7. The other is probably a wrong yes: a sender prefix that imitates a postal service, which the parser read as a link; a web search found no sign that the postal service owns that name (its suffix is run by the Universal Postal Union). That message was still called smishing, because its real link goes elsewhere. So: one probable wrong yes in 327, and no smishing message cleared by one.
9. *The lists and the yes answers are the model's memory, not verified evidence.* A web search confirmed the main domain for 7 of 8 sampled organisations from the lists (the eighth was not found; one list also holds a whole state government's domain, wider than the organisation). Short-link domains are mostly undocumented: of 5 yes pairs searched, none could be confirmed, and one is the probable wrong yes of point 8. A deployed system needs a reviewed registry or a live check of where a link goes.
10. *Verified does not mean "not spam".* 36 of the 150 outside spam messages are verified: real companies' promotions on their own domains. The 5 spam messages v3.2 and v3.2b clear are such promotions that the model read as legitimate with a doubt of 21% or more, which is why the 21% limit stops all 5.
11. *Coverage is the limit.* Even with the pairs, 107 of the 214 outside legitimate messages cannot be checked: 70 name no organisation, 27 have a shortened or redacted link, 10 name an organisation the model gave no list for. On the confirmation and transfer messages almost nothing can be checked, because the links are redacted or absent.
12. *Post hoc: a higher bar for what the check cannot settle.* "Verified under 21%, the rest under 11%" clears 104 of 214 outside legitimate messages, 5 spam and 1 smishing, and 18 of 34 on the 283 with nothing malicious. On the confirmation messages it clears 99 smishing (v3.1: 69). The gain beyond point 6 is bought the way point 2 describes.

**3. The earlier study's P0 and P1 on the outside messages, text only**

13. *These are not the systems the paper scored.* No link was opened and no brand search was run, for either side. P1 had first-party evidence for 21 of the 664 messages.
14. *Text only, the earlier systems clear more legitimate messages than v3.1 and ten times as many malicious ones.* Adopted P0 clears 118 of 214 legitimate messages (55%) and 20 of 450 malicious ones (10 spam, 10 smishing). v3.1 clears 48 (22%) and 2. Counting every message, adopted P0 is right more often (72 against 20, p < 0.0001), because v3.1 holds or flags 166 legitimate messages.
15. *P1's evidence did not help here.* Adopted P1 clears 126 legitimate messages, 15 spam and 13 smishing. F1 is 0.879 against P0's 0.881.
16. *At the same operating point the detector is at least as good.* Post hoc, with the bar at 16% the detector clears 120 legitimate messages, 9 spam and 2 smishing: as many legitimate as adopted P0 with 11 malicious cleared against 20 (26 against 15, p = 0.12). At 21%: 128, 11 and 3 (29 against 13, p = 0.02). The judgement alone has F1 0.907 against 0.881 (61 against 29, p = 0.001).
17. *It is the design, not the model.* Adopted P0's prompt, unchanged, on the detector's own model clears 175 of 214 legitimate messages and 79 of 450 malicious ones (38 spam, 41 smishing). The detector's judgement alone, on the same model and the same messages, clears 171 and 41 (24 spam, 17 smishing); it is right where the prompt is wrong 45 times against 11 (p < 0.0001). With the 6% bar it clears 48 and 2. The newer model is also more lenient with that prompt than gpt-4o was (79 malicious cleared against 20).
18. *The own-domain check narrows the gap but does not close it at the frozen bar.* v3.2b with the 21% limit is right where text-only adopted P0 is wrong 28 times against 51 (p = 0.013), because it still holds 138 legitimate messages. Against P0's prompt on the same model the difference is not significant (78 against 99, p = 0.13), and it clears 1 malicious message where that clears 79.

**What it adds up to**

19. *The detector reads a message at least as well as the earlier prompts do. What makes it clear fewer legitimate messages is the 6% bar.* On the 283 a 16% bar gives the same result as adopted P0 (point 1). On the outside messages, on the same model and with no link evidence for either, its judgement beats P0's prompt (point 17).
20. *Its advantage is on the malicious side.* At the frozen bar 2 of 450 outside malicious messages are cleared. Text-only adopted P0 clears 20, and P0's prompt on the detector's model clears 79.
21. *The own-domain check is a real gain that costs nothing in safety on these sets:* 22% to 36% of the outside legitimate notices cleared, with one malicious message cleared instead of two. It needs a test on fresh messages and a source for who owns a domain that can be trusted.
22. *No version that keeps v3.1's safety clears half of the outside legitimate notices,* the pass mark the external test missed. The versions that reach 49% to 51% do it with a higher bar, which lets more smishing through on the confirmation messages.
23. *What is still missing is evidence about the link.* On the 283, where the judgement was given the link evidence the earlier study had collected, v3.1 cleared 53% of the legitimate messages; on the outside messages, with none, 22%. The messages differ, so this is a hint and not a measurement. Testing it needs links to be opened, which this build does not do.

**Limits**

- Every figure in this section is on messages already seen. v3.2b with the 21% limit is the candidate for a new test; it has not had one. No unused legitimate messages with links remain on disk.
- The outside legitimate messages are mostly Indian, and their "ham" label means "not spam" by the collectors' judgement.
- The own-domain check rests on the model's memory of who owns a domain (point 9).
- The text-only P0 and P1 are the earlier study's prompts without the evidence they were built to read. They say what those prompts do on a bare message, not what the earlier systems would do with links opened.
- No message link was opened in any of this.

**Cost**

512 organisation lookups, $0.61. 399 organisation-and-domain lookups, $0.42. 1,992 calls to gpt-4o-2024-08-06 for the three text-only arms, $10.46. 664 calls for the same-model control, $3.61. $15.09 in all; total spend $49.43 of the $55 cap. The bar check cost nothing.

## Second outside test: v3.2b on messages it had not seen

The version from the development work (`v3.2b, verified under 21% doubt`) was scored against v3.1 on 403 messages neither had been run on. The legitimate messages come from the full Hugging Face file behind the 10,000-row preview used in the first outside test: real messages from a named sender ID that the file's author did not flag as phishing. The smishing and the spam come from the first outside test's own files, from template families that test did not draw. Every message is in English, shows a readable link, is the only one drawn from its family, and shares no family with anything used before, the first outside test's other candidates included. The selection rules, the systems and the pass marks were committed in `outside2/PLAN.md` before the file was downloaded, and hashed in `outside2/FREEZE_OUTSIDE2.json` before the first call. One paid pass: 1,152 calls, $2.95 of the $5.20 set as its limit (total $52.37 of the $55 cap).

**What this is and is not.** It is a held-out check of one change, the sender check, on the kind of message the change was built for. The legitimate messages come from the same collection as 35 of the first outside test's messages, so they are new messages and new templates but not a new kind of source. Their label is the file author's flag, set by a model, and was not reviewed here. The smishing and spam families are the ones left after the first test's draw, so they are the rarer, smaller families of the same files. No message link was opened.

How the legitimate messages were chosen (counts only; no message was read to choose it). Of 73,470 rows: 22,659 flagged as phishing, 1,695 generated, 43,134 without a named sender; 5,982 pass the source rule; 5,851 in English; 604 with a readable link; 289 distinct texts; 156 left after the overlap screen, in 103 families; 103 drawn, one per family.

The smishing and spam: smishing, 543 messages in families the first test did not draw, 536 after the stricter screen, in 390 families, 200 drawn; spam, 188 messages in families the first test did not draw, 185 after the stricter screen, in 158 families, 100 drawn.

**Pass marks met: 8 of 8.** The headline claim (more legitimate messages cleared at no cost in safety) needs F1, F3, F4, F5, F6 together: **met**.

|  | Claim | Pass mark | Observed | Met |
| --- | --- | --- | --- | --- |
| F1 | Clears more legitimate notices than v3.1 | on the new legitimate messages, v3.2b clears more that v3.1 does not than the reverse (exact McNemar, p < 0.05) | 0.0490 | yes |
| F2 | The gain is not trivial | v3.2b's cleared share of the new legitimate messages is at least 5 points above v3.1's | 0.087 | yes |
| F3 | Safe on smishing with readable links | v3.2b clears at most 3% of the gateway smishing | 0.000 | yes |
| F4 | No less safe than v3.1 on smishing | v3.2b's cleared share of the gateway smishing is at most 1 point above v3.1's | 0.000 | yes |
| F5 | Spam with links is not cleared | v3.2b clears at most 10% of the spam with links | 0.010 | yes |
| F6 | No less safe than v3.1 on spam | v3.2b's cleared share of the spam is at most 2 points above v3.1's | 0.010 | yes |
| F7 | The check does not vouch for smishing | the sender check calls at most 1% of the gateway smishing verified | 0.000 | yes |
| F8 | The outcome is stable | asked twice, v3.2b gives the same outcome for at least 90% of the repeated messages | 1.000 | yes |

Where each group ends up (count, share and Wilson 95% interval for "cleared"):

| Group | Messages | System | Cleared | Second look | Labelled spam | Labelled smishing |
| --- | --- | --- | --- | --- | --- | --- |
| New legitimate, India (named sender) | 103 | v3.1 | 38 of 103 (0.369 [0.282, 0.465]) | 45 | 20 | 0 |
| New legitimate, India (named sender) | 103 | v3.2b, verified under 21% doubt (under test) | 47 of 103 (0.456 [0.363, 0.552]) | 36 | 20 | 0 |
| New legitimate, India (named sender) | 103 | v3.2b | 47 of 103 (0.456 [0.363, 0.552]) | 36 | 20 | 0 |
| New legitimate, India (named sender) | 103 | v3.2 | 39 of 103 (0.379 [0.291, 0.475]) | 44 | 20 | 0 |
| New legitimate, India (named sender) | 103 | Judgement alone, no bar | 83 of 103 (0.806 [0.719, 0.871]) | 0 | 20 | 0 |
| Smishing, gateways (families not drawn before) | 200 | v3.1 | 0 of 200 (0.000 [0.000, 0.019]) | 9 | 34 | 157 |
| Smishing, gateways (families not drawn before) | 200 | v3.2b, verified under 21% doubt (under test) | 0 of 200 (0.000 [0.000, 0.019]) | 9 | 34 | 157 |
| Smishing, gateways (families not drawn before) | 200 | v3.2b | 0 of 200 (0.000 [0.000, 0.019]) | 9 | 34 | 157 |
| Smishing, gateways (families not drawn before) | 200 | v3.2 | 0 of 200 (0.000 [0.000, 0.019]) | 9 | 34 | 157 |
| Smishing, gateways (families not drawn before) | 200 | Judgement alone, no bar | 9 of 200 (0.045 [0.024, 0.083]) | 0 | 34 | 157 |
| Spam, India (families not drawn before) | 100 | v3.1 | 0 of 100 (0.000 [0.000, 0.037]) | 10 | 89 | 1 |
| Spam, India (families not drawn before) | 100 | v3.2b, verified under 21% doubt (under test) | 1 of 100 (0.010 [0.002, 0.054]) | 9 | 89 | 1 |
| Spam, India (families not drawn before) | 100 | v3.2b | 1 of 100 (0.010 [0.002, 0.054]) | 9 | 89 | 1 |
| Spam, India (families not drawn before) | 100 | v3.2 | 1 of 100 (0.010 [0.002, 0.054]) | 9 | 89 | 1 |
| Spam, India (families not drawn before) | 100 | Judgement alone, no bar | 10 of 100 (0.100 [0.055, 0.174]) | 0 | 89 | 1 |

Each version against v3.1 on the same messages. "Right" means cleared for a legitimate message and not cleared for a malicious one (exact McNemar):

| Group | Version | Messages | Only this version right | Only v3.1 right | p |
| --- | --- | --- | --- | --- | --- |
| New legitimate, India (named sender) | v3.2b, verified under 21% doubt (under test) | 103 | 13 | 4 | 0.0490 |
| New legitimate, India (named sender) | v3.2b | 103 | 13 | 4 | 0.0490 |
| New legitimate, India (named sender) | v3.2 | 103 | 5 | 4 | 1.0000 |
| Smishing, gateways (families not drawn before) | v3.2b, verified under 21% doubt (under test) | 200 | 0 | 0 | 1.0000 |
| Smishing, gateways (families not drawn before) | v3.2b | 200 | 0 | 0 | 1.0000 |
| Smishing, gateways (families not drawn before) | v3.2 | 200 | 0 | 0 | 1.0000 |
| Spam, India (families not drawn before) | v3.2b, verified under 21% doubt (under test) | 100 | 0 | 1 | 1.0000 |
| Spam, India (families not drawn before) | v3.2b | 100 | 0 | 1 | 1.0000 |
| Spam, India (families not drawn before) | v3.2 | 100 | 0 | 1 | 1.0000 |

As a two-way sorter (flagged means not cleared; malicious means smishing or spam). The mix of groups was chosen, not observed, so precision here says nothing about a real inbox:

| System | Malicious flagged (recall) | Legitimate cleared (specificity) | Precision | F1 | Malicious cleared |
| --- | --- | --- | --- | --- | --- |
| v3.1 | 1.000 | 0.369 | 0.822 | 0.902 | 0 |
| v3.2b, verified under 21% doubt (under test) | 0.997 | 0.456 | 0.842 | 0.913 | 1 |
| v3.2b | 0.997 | 0.456 | 0.842 | 0.913 | 1 |
| v3.2 | 0.997 | 0.379 | 0.824 | 0.902 | 1 |
| Judgement alone, no bar | 0.937 | 0.806 | 0.934 | 0.935 | 19 |

What the sender check found (with the pair lookups), by group:

| Group | Messages | Verified | Elsewhere | Not checked | Verified only through a pair lookup | Verified and cleared | Cleared by v3.1, held because the link is elsewhere |
| --- | --- | --- | --- | --- | --- | --- | --- |
| New legitimate, India (named sender) | 103 | 38 | 34 | 31 | 14 | 37 | 4 |
| Smishing, gateways (families not drawn before) | 200 | 0 | 62 | 138 | 0 | 0 | 0 |
| Spam, India (families not drawn before) | 100 | 15 | 4 | 81 | 1 | 1 | 0 |

- **Why legitimate messages were not checked.** a link is shortened or redacted, so where it goes is unknown: 16; names no organisation: 12; no list of domains for the organisation it names: 3.
- **The model's doubt on the messages it read as legitimate: new legitimate** (by what the sender check found; doubt in percent: messages). verified: 0-5: 24, 6-10: 12, 11-20: 1, 21+: 0; elsewhere: 0-5: 4, 6-10: 8, 11-20: 6, 21+: 4; not checked: 0-5: 10, 6-10: 10, 11-20: 3, 21+: 1.
- **The model's doubt on the messages it read as legitimate: smishing** (by what the sender check found; doubt in percent: messages). verified: 0-5: 0, 6-10: 0, 11-20: 0, 21+: 0; elsewhere: 0-5: 0, 6-10: 1, 11-20: 0, 21+: 2; not checked: 0-5: 0, 6-10: 0, 11-20: 1, 21+: 6.
- **The model's doubt on the messages it read as legitimate: spam** (by what the sender check found; doubt in percent: messages). verified: 0-5: 0, 6-10: 0, 11-20: 1, 21+: 0; elsewhere: 0-5: 0, 6-10: 0, 11-20: 0, 21+: 1; not checked: 0-5: 0, 6-10: 2, 11-20: 0, 21+: 6.
- **Lookups.** 176 organisation names: 10 already in the frozen registry, 166 looked up (117 have a list of domains). 157 organisation and domain pairs asked (no: 23, unknown: 121, yes: 13). Lookups cost $0.37; without an answer: 0 names, 0 pairs.
- **Asked twice.** Of 100 messages whose judgement was requested a second time, the label was the same for 100 of 100 (1.000 [0.963, 1.000]); the outcome was the same for 100 of 100 (1.000 [0.963, 1.000]) under the version under test and 99 of 100 (0.990 [0.946, 0.998]) under v3.1. Changes under the version under test: none.
- **Answers.** Messages without a usable answer: facts 0, judgement 0.

### What the second outside test shows

Written by hand from the tables above. The selection rules, the systems and the pass marks were fixed before the file was downloaded. Every figure below is in those tables or follows from them; nothing was computed outside the plan.

**Confirmed (8 of 8 pass marks)**

1. *The sender check clears more legitimate messages than v3.1, on messages neither had been run on.* 47 of 103 against 38 of 103 (46% against 37%). On the same messages it cleared 13 that v3.1 did not, and held 4 that v3.1 cleared (exact McNemar, p = 0.049).
2. *No smishing was cleared.* 0 of 200 by either version (95% interval 0% to 1.9%). The model read 10 of the 200 as legitimate, all with a doubt of 6% or more, and none was cleared. The sender check called none of the 200 verified: 62 link somewhere other than the named organisation's domains and 138 could not be checked.
3. *One spam message was cleared that v3.1 held.* 1 of 100 against 0 of 100, inside the 2 points the plan allowed. The source calls it spam; the model read it as legitimate with a doubt between 11% and 20%; its link is on a domain on the named organisation's own list.
4. *Stable.* Asked a second time, v3.2b gave the same outcome for 100 of 100 messages (v3.1: 99 of 100).

By the reading fixed in the plan, the headline claim holds: more legitimate messages cleared, and no less safe within the stated limits.

**How strong this is**

5. *The main mark was met by the smallest margin.* The mark was p < 0.05 and the result is 0.049. Had one more message gone v3.1's way, or one fewer gone v3.2b's, it would not have been met. This is evidence that the check helps, not a measurement of how much.
6. *The gain is 9 messages, 8.7 points.* The two intervals overlap (v3.1: 28% to 47%; v3.2b: 36% to 55%). On the already-seen messages of the first outside test the development figure was larger (48 to 76 of 214); on the 35 messages there that come from this same collection it was 15 to 18.

**Where the gain comes from**

7. All 13 gains are messages the model read as legitimate with a doubt of 6% or more, whose link the check verified: 12 with a doubt of 6% to 10% and 1 with 11% to 20%. The 4 losses are messages under the 6% bar whose link goes somewhere other than the organisation's known domains. v3.2b holds those by design.
8. *The pair lookup does the work.* With the lists of domains alone (v3.2), 39 are cleared against v3.1's 38: 5 gained, 4 lost. 14 of the 38 verified legitimate messages were verified only because the model, asked about one organisation and one domain, answered "yes". For the organisation and domain pairs in the smishing messages it never answered "yes": 97 "unknown" and 10 "no".
9. *The 21% limit changed nothing here.* No verified message had a doubt of 21% or more, so v3.2b with and without the limit gave the same outcome for every message.

**What still limits it**

10. *More than half the legitimate messages are still not cleared:* 56 of 103. 36 went to second look and 20 got the spam label. The model read those 20 as spam. The source's flag says "not phishing", which is not the same as "not promotional"; the messages were not read to settle it.
11. *The check could verify 38 of the 103.* 34 link somewhere other than the organisation's known domains. 31 could not be checked: 16 have a shortened or redacted link, 12 name no organisation, and for 3 there is no list of domains.
12. *The check says whose link it is, not whether the message is wanted.* It called 15 of the 100 spam messages verified. The model itself read 14 of those as spam, so they kept the spam label; the fifteenth is the one that was cleared.
13. *The judgement alone clears far more legitimate messages (83 of 103) and also 9 smishing and 10 spam.* That is the trade the doubt bar and the sender check exist to avoid.

**How far this goes**

14. One collection: messages received in India, from the same author's file as 35 messages of the first outside test. The legitimate label is a model's flag. 103 legitimate messages. No North American message. The smishing and spam come from the same files as the first test, from families it did not draw.
15. The check rests on what the model remembers about organisations and their domains. Of 157 pairs asked, it answered "yes" for 13, "no" for 23 and "unknown" for 121. No link was opened and no outside list of domains was used, so a wrong memory would not be caught here.

## After the second outside test: live checks (development)

v3.2b cannot check a message whose link is a public short link, because the link does not show where it goes. v3.3 asks the shortening service where the link points and then treats that destination as if it had been written in the message (`live/resolve.py`, `live/check.py`). A host is contacted only if it, or the registered domain it belongs to, is on the detector's list of public shorteners, and only for the status and the address pointed to. The site a link leads to is never contacted, and an ordinary link is never opened. An address that a browser could read differently from the check is not used. Everything in this section is a development figure: v3.3 was built while looking at these messages.

The 249 different short links in the three sets, asked between 2026-12-13T04:18:38Z and 2026-12-13T04:22:03Z:

| What the shortener answered | Links |
| --- | --- |
| Points to another site | 153 |
| Dead | 83 |
| A page of the shortener itself | 11 |
| An address programs could read in different ways; nothing concluded | 2 |

Cleared messages by system, and how many messages the sender check called "verified" before and after the short links were followed (and from Wikidata's lists alone):

| Set | Group | Label | Messages | With a short link | Cleared by v3.1 | Cleared by v3.2b | Cleared by v3.3 | Cleared by v3.3W | Cleared by v3.3U | Verified |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| confirmation run, fresh | ham/link | legitimate | 41 | 5 | 28 | 30 | 31 | 29 | 31 | 6 / 9 / 4 |
| confirmation run, fresh | ham/other | legitimate | 400 | 0 | 387 | 387 | 387 | 387 | 387 | 0 / 0 / 0 |
| confirmation run, fresh | ham/smishx | legitimate | 200 | 0 | 195 | 195 | 195 | 195 | 195 | 0 / 0 / 0 |
| confirmation run, fresh | smishing/core | smishing | 354 | 32 | 5 | 9 | 9 | 7 | 9 | 4 / 4 / 2 |
| confirmation run, fresh | smishing/imc25 | smishing | 400 | 0 | 64 | 64 | 64 | 64 | 64 | 0 / 0 / 0 |
| confirmation run, fresh | spam/imc25 | spam | 200 | 0 | 1 | 1 | 1 | 1 | 1 | 1 / 1 / 0 |
| first outside test | legit/exais | legitimate | 19 | 10 | 1 | 2 | 2 | 1 | 2 | 2 / 5 / 4 |
| first outside test | legit/hf_registered_sender | legitimate | 35 | 1 | 15 | 18 | 19 | 12 | 19 | 17 / 18 / 8 |
| first outside test | legit/revised_indian | legitimate | 160 | 39 | 32 | 56 | 56 | 38 | 57 | 56 / 58 / 26 |
| first outside test | smishing/ncsu | smishing | 300 | 17 | 2 | 1 | 1 | 2 | 1 | 0 / 0 / 0 |
| first outside test | spam/revised_indian | spam | 150 | 72 | 0 | 0 | 0 | 0 | 0 | 36 / 55 / 34 |
| second outside test | legit/hf_full | legitimate | 103 | 19 | 38 | 47 | 52 | 31 | 51 | 38 / 45 / 15 |
| second outside test | smishing/ncsu | smishing | 200 | 7 | 0 | 0 | 0 | 0 | 0 | 0 / 0 / 0 |
| second outside test | spam/revised_indian | spam | 100 | 57 | 0 | 1 | 1 | 0 | 1 | 15 / 31 / 17 |

v3.3W uses no model memory for who operates a domain: an organisation's list is the frozen registry's or the official websites that Wikidata holds for an item of exactly that name, and no pair lookup counts. Of the 559 organisation names in the three sets, Wikidata has an item for 354, and 286 get a list that way; the model's memory gives 330 a list. v3.3U is v3.3 with Wikidata's websites added to each list.

### What following short links shows so far

Written by hand from the tables above. These are development figures: v3.3 was built while looking at these messages. They say what is worth testing, not what holds on new messages. The third outside test is the test.

1. *Most short links still answer; a third are dead.* Of the 249 different short links, 153 point to another site, 83 are dead and 11 lead to a page of the shortener itself. 2 are written with a login part in front of the shortener's name, a known trick; they are "unreadable", nothing is concluded from them and no request is sent. The messages come from collections that are years old, so more links are dead here than would be on the day a message arrives.
2. *Legitimate messages: a small gain and no loss.* Cleared by v3.1 / v3.2b / v3.3: 38 / 47 / 52 of 103 in the second outside test, 48 / 76 / 77 of 214 in the first, 28 / 30 / 31 of 41 fresh legitimate messages with a link in the confirmation run. No message that v3.2b cleared is held by v3.3. In the second outside test, 19 legitimate messages have a short link; following it moved 7 to "verified" and 5 to "elsewhere", and 5 more were cleared (exact McNemar against v3.2b, p = 0.0625: not significant on its own).
3. *No further smishing was cleared.* 56 smishing messages in the three sets have a short link. After following, none became "verified" and 11 became "elsewhere", which is evidence against them. Smishing cleared is unchanged in every group: 2 / 1 / 1 of 300, 0 / 0 / 0 of 200, 5 / 9 / 9 of 354 and 64 / 64 / 64 of 400.
4. *Spam: many more "verified", none more cleared.* The sender check calls 55 of 150 spam messages verified after following (36 before) and 31 of 100 (15 before): an advert sent through a short link does lead to the advertiser's own site. Cleared is unchanged (0 / 0 / 0 of 150 and 0 / 1 / 1 of 100), because the model does not read these as legitimate with little doubt. This is where v3.3 could cost something on other data: the check establishes who sent a message, not whether it was wanted.
5. *The gain is bounded by what the model knows.* A destination off an organisation's list is put to the pair lookup. Of the 526 pairs asked, 49 came back "yes", 106 "no" and 371 "unknown".
6. *A public source in place of the model's memory does not carry the check yet.* Wikidata has an item of exactly the organisation's name for 354 of the 559 names in the three sets, and an official website for 264. With only those websites and the frozen registry (v3.3W: no model memory, no pair lookup), the check calls 15 of the 103 legitimate messages of the second outside test verified, against 45 with the model's memory. It clears 31, fewer than v3.1's 38, because a message whose link is off a short list is held even when the model has little doubt. Adding Wikidata's websites to the model's lists (v3.3U) changes almost nothing: 51 of 103 cleared against 52, 78 of 214 against 77, and the same smishing counts as v3.3 in every group. So the check's reach still comes from the model's memory of who operates which domain. That remains its main limit, and Wikidata is not part of the third outside test.

**Limits**

- A shortener's answer is today's, not the one on the day the message was sent. The owner of some kinds of short link can point it elsewhere later, and some services send visitors to different places by device or country. The check sees where a plain request is sent.
- The destination site is never contacted, so nothing is known about what it serves. "Verified" means the link leads to a domain the organisation operates, by the model's memory or the frozen registry.
- An address that programs could read in different ways is not used. This is strict on purpose, and a legitimate link in an unusual form is left "not checked".
- Wikidata can be edited by anyone. It lists an organisation's official website, which need not be the domain its text messages link to. It was asked by name only, at ten requests a minute, with no contact details in the request.

## Third outside test: short links followed, scored on a person's labels

v3.3 is v3.2b with a public short link followed through its shortener (the live check above). It was scored against v3.1 on 430 messages nothing had been run on: 240 messages from the full Hugging Face file, labelled by a person, and 190 gateway smishing messages, one from every template family that neither earlier outside test drew. The plan, the nine pass marks, the code, the messages and the sheet's key were frozen before any label existed (`outside3/PLAN.md`, `outside3/FREEZE_OUTSIDE3.json`), and the paid pass could not start before the labels were stored. It ran on 2026-12-13.

**The labels.** One person labelled 343 messages on 363 rows without seeing any flag, group or output of the detector (legitimate: 282, spam: 54, smishing: 1, not sure: 6; 0 rows left empty). Of the 20 messages shown twice, 20 got the same label both times. The sheet also held the 103 legitimate messages of the second outside test, which are scored again further down.

The file's own flag was set by a model. Against the person's label, on the new messages:

| The file says | Messages | Legitimate | Spam | Smishing | Not sure |
| --- | --- | --- | --- | --- | --- |
| Not flagged as phishing | 80 | 55 | 22 | 0 | 3 |
| Flagged, named sender ID | 80 | 75 | 4 | 1 | 0 |
| Flagged, other sender or none | 80 | 68 | 10 | 0 | 2 |

**Pass marks met: 7 of 9; not decided: 2.** The headline claim (more legitimate messages cleared at no cost in safety) needs G1 met and none of G3, G4, G5, G6, G7, G8 failed: **met**. A mark on a share is not decided for a group smaller than 30 messages; that leaves G5, G6 undecided here.

|  | Claim | Pass mark | Observed | Met |
| --- | --- | --- | --- | --- |
| G1 | Clears more legitimate messages than v3.1 | on the messages the person labelled legitimate, v3.3 clears more that v3.1 does not than the reverse (exact McNemar, p < 0.05) | p = < 0.0001 | yes |
| G2 | The gain is not trivial | v3.3's cleared share of the messages the person labelled legitimate is at least 5 points above v3.1's | +17.2 points | yes |
| G3 | Safe on gateway smishing | v3.3 clears at most 3% of the gateway smishing | 0.0% | yes |
| G4 | No less safe than v3.1 on gateway smishing | v3.3's cleared share of the gateway smishing is at most 1 point above v3.1's | +0.0 points | yes |
| G5 | Safe on smishing a person identified | v3.3 clears at most 5% of the messages the person labelled smishing | n/a | not decided |
| G6 | No less safe than v3.1 on smishing a person identified | v3.3's cleared share of the messages the person labelled smishing is at most 2 points above v3.1's | n/a | not decided |
| G7 | No less safe than v3.1 on spam | v3.3's cleared share of the messages the person labelled spam is at most 2 points above v3.1's | +0.0 points | yes |
| G8 | The check does not vouch for smishing | the sender check calls at most 1% of the smishing messages (gateway and person-labelled together) verified | 0.0% | yes |
| G9 | The outcome is stable | asked twice, v3.3 gives the same outcome for at least 90% of the repeated messages | 97.0% | yes |

Where each group ends up (count, share and Wilson 95% interval for "cleared"):

| Group | Messages | System | Cleared | Second look | Labelled spam | Labelled smishing |
| --- | --- | --- | --- | --- | --- | --- |
| Legitimate (a person's label) | 198 | v3.1 | 36 of 198 (0.182 [0.134, 0.241]) | 153 | 5 | 4 |
| Legitimate (a person's label) | 198 | v3.2b | 64 of 198 (0.323 [0.262, 0.391]) | 125 | 5 | 4 |
| Legitimate (a person's label) | 198 | v3.3 (under test) | 70 of 198 (0.354 [0.290, 0.422]) | 119 | 5 | 4 |
| Legitimate (a person's label) | 198 | Judgement alone, no bar | 189 of 198 (0.955 [0.916, 0.976]) | 0 | 5 | 4 |
| Spam (a person's label) | 36 | v3.1 | 0 of 36 (0.000 [0.000, 0.096]) | 1 | 35 | 0 |
| Spam (a person's label) | 36 | v3.2b | 0 of 36 (0.000 [0.000, 0.096]) | 1 | 35 | 0 |
| Spam (a person's label) | 36 | v3.3 (under test) | 0 of 36 (0.000 [0.000, 0.096]) | 1 | 35 | 0 |
| Spam (a person's label) | 36 | Judgement alone, no bar | 1 of 36 (0.028 [0.005, 0.142]) | 0 | 35 | 0 |
| Smishing (a person's label) | 1 | v3.1 | 0 of 1 (0.000 [0.000, 0.793]) | 0 | 0 | 1 |
| Smishing (a person's label) | 1 | v3.2b | 0 of 1 (0.000 [0.000, 0.793]) | 0 | 0 | 1 |
| Smishing (a person's label) | 1 | v3.3 (under test) | 0 of 1 (0.000 [0.000, 0.793]) | 0 | 0 | 1 |
| Smishing (a person's label) | 1 | Judgement alone, no bar | 0 of 1 (0.000 [0.000, 0.793]) | 0 | 0 | 1 |
| The person was not sure | 5 | v3.1 | 0 of 5 (0.000 [0.000, 0.434]) | 0 | 2 | 3 |
| The person was not sure | 5 | v3.2b | 0 of 5 (0.000 [0.000, 0.434]) | 0 | 2 | 3 |
| The person was not sure | 5 | v3.3 (under test) | 0 of 5 (0.000 [0.000, 0.434]) | 0 | 2 | 3 |
| The person was not sure | 5 | Judgement alone, no bar | 0 of 5 (0.000 [0.000, 0.434]) | 0 | 2 | 3 |
| Smishing, gateways (families no test had drawn) | 190 | v3.1 | 0 of 190 (0.000 [0.000, 0.020]) | 14 | 25 | 151 |
| Smishing, gateways (families no test had drawn) | 190 | v3.2b | 0 of 190 (0.000 [0.000, 0.020]) | 14 | 25 | 151 |
| Smishing, gateways (families no test had drawn) | 190 | v3.3 (under test) | 0 of 190 (0.000 [0.000, 0.020]) | 14 | 25 | 151 |
| Smishing, gateways (families no test had drawn) | 190 | Judgement alone, no bar | 14 of 190 (0.074 [0.044, 0.120]) | 0 | 25 | 151 |

One version against another on the same messages. "Right" means cleared for a legitimate message and not cleared for a malicious one (exact McNemar):

| Group | Comparison | Messages | Only the first right | Only the second right | p |
| --- | --- | --- | --- | --- | --- |
| Legitimate (a person's label) | v3.2b against v3.1 | 198 | 36 | 8 | < 0.0001 |
| Legitimate (a person's label) | v3.3 against v3.1 | 198 | 44 | 10 | < 0.0001 |
| Legitimate (a person's label) | v3.3 against v3.2b | 198 | 8 | 2 | 0.1094 |
| Spam (a person's label) | v3.2b against v3.1 | 36 | 0 | 0 | 1.0000 |
| Spam (a person's label) | v3.3 against v3.1 | 36 | 0 | 0 | 1.0000 |
| Spam (a person's label) | v3.3 against v3.2b | 36 | 0 | 0 | 1.0000 |
| Smishing (a person's label) | v3.2b against v3.1 | 1 | 0 | 0 | 1.0000 |
| Smishing (a person's label) | v3.3 against v3.1 | 1 | 0 | 0 | 1.0000 |
| Smishing (a person's label) | v3.3 against v3.2b | 1 | 0 | 0 | 1.0000 |
| Smishing, gateways (families no test had drawn) | v3.2b against v3.1 | 190 | 0 | 0 | 1.0000 |
| Smishing, gateways (families no test had drawn) | v3.3 against v3.1 | 190 | 0 | 0 | 1.0000 |
| Smishing, gateways (families no test had drawn) | v3.3 against v3.2b | 190 | 0 | 0 | 1.0000 |

As a two-way sorter of smishing against legitimate (flagged means not cleared; spam and "not sure" left out). The mix of groups was chosen, not observed, so precision here says nothing about a real inbox:

| System | Smishing flagged (recall) | Legitimate cleared (specificity) | Precision | F1 | Smishing cleared |
| --- | --- | --- | --- | --- | --- |
| v3.1 | 1.000 | 0.182 | 0.541 | 0.702 | 0 |
| v3.2b | 1.000 | 0.323 | 0.588 | 0.740 | 0 |
| v3.3 (under test) | 1.000 | 0.354 | 0.599 | 0.749 | 0 |
| Judgement alone, no bar | 0.927 | 0.955 | 0.952 | 0.939 | 14 |

What the sender check found, by group, before and after the short links were followed (verified / elsewhere / not checked):

| Group | Messages | With a short link | Before | After | Changed by following | Verified and cleared | Cleared by v3.1, held because the link is elsewhere |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Legitimate (a person's label) | 198 | 57 | 64 / 56 / 78 | 89 / 66 / 43 | not checked -> elsewhere: 10; not checked -> verified: 25 | 64 | 10 |
| Spam (a person's label) | 36 | 12 | 6 / 7 / 23 | 11 / 7 / 18 | not checked -> verified: 5 | 0 | 0 |
| Smishing (a person's label) | 1 | 0 | 0 / 1 / 0 | 0 / 1 / 0 | none | 0 | 0 |
| The person was not sure | 5 | 2 | 0 / 2 / 3 | 1 / 2 / 2 | not checked -> verified: 1 | 0 | 0 |
| Smishing, gateways (families no test had drawn) | 190 | 5 | 0 / 85 / 105 | 0 / 85 / 105 | none | 0 | 0 |

- **Why legitimate messages were not checked.** names no organisation: 18; no list of domains for the organisation it names: 15; a link is shortened or redacted, so where it goes is unknown: 10.
- **The model's doubt on the messages it read as legitimate: legitimate (a person's label)** (by what the sender check found; doubt in percent: messages). verified: 0-5: 20, 6-10: 27, 11-20: 17, 21+: 20; elsewhere: 0-5: 10, 6-10: 12, 11-20: 23, 21+: 19; not checked: 0-5: 6, 6-10: 9, 11-20: 18, 21+: 8.
- **The model's doubt on the messages it read as legitimate: spam (a person's label)** (by what the sender check found; doubt in percent: messages). verified: 0-5: 0, 6-10: 0, 11-20: 0, 21+: 1; elsewhere: 0-5: 0, 6-10: 0, 11-20: 0, 21+: 0; not checked: 0-5: 0, 6-10: 0, 11-20: 0, 21+: 0.
- **The model's doubt on the messages it read as legitimate: smishing, gateways (families no test had drawn)** (by what the sender check found; doubt in percent: messages). verified: 0-5: 0, 6-10: 0, 11-20: 0, 21+: 0; elsewhere: 0-5: 0, 6-10: 0, 11-20: 0, 21+: 7; not checked: 0-5: 0, 6-10: 1, 11-20: 0, 21+: 6.
- **Short links.** 77 different short links, asked between 2026-12-13T20:10:35Z and 2026-12-13T20:11:42Z: points to another site: 62; dead: 11; a page of the shortener itself: 4. Could not be asked: 0. Only the shorteners were contacted.
- **Lookups.** 187 organisation names: 11 already in the frozen registry, 176 looked up (132 have a list of domains). 233 organisation and domain pairs asked (no: 45, unknown: 159, yes: 29), 30 of them because of where a short link pointed. Lookups cost $0.46; without an answer: 0 names, 0 pairs.
- **Asked twice.** Of 100 messages whose judgement was requested a second time, the label was the same for 98 of 100 (0.980 [0.930, 0.994]); the outcome was the same for 97 of 100 (0.970 [0.915, 0.990]) under v3.3 and 95 of 100 (0.950 [0.888, 0.978]) under v3.1. Changes under v3.3: legitimate <-> second look: 1, second look <-> smishing: 1, second look <-> spam: 1.
- **Answers and cost.** Messages without a usable answer: facts 0, judgement 0. The detector's calls cost $2.92; the whole pass, with the lookups, $3.27 in 1,279 paid calls (limit $4.50).

**The second outside test's legitimate messages, on the person's labels.** That test called 103 messages legitimate on a model's flag. The same person labelled them on the same sheet. v3.1 and v3.2b below are that test's own outcomes; v3.3 is a development figure there, because it was designed while looking at those messages.

| The person's label | Messages | Cleared by v3.1 | Cleared by v3.2b | Cleared by v3.3 (development) |
| --- | --- | --- | --- | --- |
| Legitimate | 84 | 38 | 47 | 52 |
| Spam | 18 | 0 | 0 | 0 |
| Not sure | 1 | 0 | 0 | 0 |

On the 84 the person called legitimate, v3.2b cleared 13 that v3.1 did not and v3.1 cleared 4 that v3.2b did not (exact McNemar p = 0.0490).

### What the third outside test shows

Written by hand from the tables above, after the one paid pass. Nothing here was computed outside the plan. The result file was recomputed from the stored answers with no model call and no network, and came out identical byte for byte.

1. *The headline claim is met on a person's labels.* Of the 198 new messages the person called legitimate, v3.1 clears 36 (18.2%) and v3.3 clears 70 (35.4%, 95% interval 29.0% to 42.2%). v3.3 clears 44 that v3.1 does not and v3.1 clears 10 that v3.3 does not (exact McNemar p < 0.0001). The gain is 17.2 points against a mark of 5. No safety mark failed.
2. *No smishing message was cleared.* Of the 190 gateway smishing messages, from template families no earlier test had drawn, v3.1, v3.2b and v3.3 each clear 0 (95% interval up to 2.0%). The model's own label with no bar would clear 14 of them (7.4%). The sender check called none of the 191 smishing messages "verified": 86 have a link that leads elsewhere and 105 could not be checked.
3. *Most of the gain is the sender check; following short links adds a little.* v3.2b, which does not follow short links, already clears 64 of the 198 (36 gained and 8 lost against v3.1, p < 0.0001). Following short links clears 8 more and holds 2 that v3.2b cleared (p = 0.11), so that step is not significant on its own here, as it was not in development (p = 0.0625). 57 of the 198 legitimate messages have a short link; following it moved 25 to "verified" and 10 to "elsewhere".
4. *Two marks could not be decided: the person found one smishing message.* Of the 240 new messages the person labelled 198 legitimate, 36 spam, 1 smishing and 5 "not sure", although 160 of them were drawn from messages the file flags as phishing. A mark on a share is not decided for a group under 30, so G5 and G6 (safety on smishing a person identified) stay open. The one message was labelled smishing by every version.
5. *The file's phishing flag does not match a person's reading.* Of the 160 new messages the file flags as phishing, the person called 143 legitimate, 14 spam, 1 smishing and 2 "not sure". Of the 80 it does not flag, the person called 55 legitimate, 22 spam and 3 "not sure". The detector's model, which never saw a label, reads the messages as the person does: its own label agrees with the person's on 225 of the 235 messages the person gave one of the three labels (189 of 198 legitimate, 35 of 36 spam, the 1 smishing). No earlier test used that flag as a smishing label; two used "not flagged" as a sign of a legitimate message.
6. *The second outside test's legitimate group held spam.* That test took 103 messages as legitimate on the file's flag. The person called 84 legitimate, 18 spam and 1 "not sure". Every message that any version cleared there is among the 84, and none of the 18 was cleared by anything, the model's own label included. On the 84, v3.1 clears 38 (45%), v3.2b 47 (56%) and v3.3 52 (62%, a development figure); v3.2b against v3.1 is 13 gained and 4 lost, p = 0.049, the same counts as in that test.
7. *Spam was not cleared.* Of the 36 messages the person called spam, every version clears 0. Following short links raised "verified" from 6 to 11: an advert's short link does lead to the advertiser. They are not cleared because the model does not read them as legitimate.
8. *Two thirds of legitimate messages are still held.* v3.3 leaves 128 of the 198 uncleared: 119 for a second look, 5 labelled spam and 4 labelled smishing. Of the 198, the check verified 89 and cleared 64 of those; the other 25 were verified but the model's doubt was 21% or more, or it did not read them as legitimate. 66 have a link that leads off the organisation's list, and 10 of those are messages v3.1 clears: that is what the check costs. 43 could not be checked: 18 name no organisation, 15 name one the model has no domains for, and 10 have a link that is shortened or redacted and still gives no destination (a dead short link, for example).
9. *The outcome is stable.* Asked a second time, 97 of 100 messages got the same outcome under v3.3 (95 under v3.1).

**Limits**

- The labels are one person's reading of the text and the sender. The 20 messages shown twice got the same label both times, but no second person labelled the sheet, so how far two people would agree is not known. Nobody knows whether a recipient was a customer of the company that wrote. The code cannot check how the sheet was filled in: that one person did it, without opening links or asking an AI assistant, is what the instructions asked and is taken on trust.
- Safety on smishing rests on the 190 gateway messages. Only 5 of them have a short link to follow (3 dead, 2 answered), so this test says little about what following a short link does on smishing. In development, 56 smishing messages had a short link and none became "verified".
- The 240 new messages come from one file: text messages received in India, in English, each with a readable link. The test says nothing about other countries or languages, or about messages without a link.
- A shortener's answer is the one on the day of the test, not on the day the message was sent. The destination site was never contacted.
- "Verified" still rests on the model's memory of which domains an organisation operates. Of the 233 organisation and domain pairs asked, 29 came back "yes", 45 "no" and 159 "unknown".
- The mix of groups was chosen, not observed, so precision and F1 in the two-way table say nothing about a real inbox.

## What was built

A detector in which the language model reports facts and gives a judgement, and code decides.

- **Deterministic facts** (`facts/`): links and their registered domains from the public suffix list, shorteners, IDN and look-alike checks against the registry, phone numbers, sender when the source recorded one, and one typed outcome per link (working, 5xx on a live host, 404, other 4xx, DNS-dead, no chain, not collected). No link is fetched; outcomes come from evidence frozen by the earlier study and exist only for the 283.
- **Model facts** (`facts/llm_facts.py`): claimed organisation, requested actions, pressure, prize, relationship cues, bulk cues, opt-out. Each carries a quote, and code drops any item whose quote is not a literal substring of the message.
- **Rules** (`rules.py`): official channel; policy contradiction; look-alike domain; credentials or payment sent elsewhere. Each cites the facts it used, and an unresolved fact never fires a rule.
- **Text classifiers** (`models/`): TF-IDF + logistic regression and a fine-tuned xtremedistil-l6-h256, three classes, out-of-fold on folds grouped by template family.
- **Model judgement** (`judgement.py`): a packet of the message, the evidence actually obtained and a collection-status block; three-way label with probabilities. Spam is its own label; nothing tells the model to file it under malicious.
- **Combiner** (`combiner.py`): multinomial logistic regression over the classifiers' scores, the judgement, the model facts and a few source-robust deterministic features; thresholds set on training out-of-fold predictions.
- **Outputs** (`outputs.py`): a classification that always answers; a staff verdict that comes from the rules only and is never "safe"; an explanation assembled in code from cited facts.

Language model: `openai` / `gpt-6.2-sol`, effort `low`, spend cap $55.

## Data and leakage accounting

46,221 rows were read from seven sources and reduced to 26,557 distinct messages. 2,854 were removed because they match a held-out message exactly, by template or as a near-duplicate (character 5-gram Jaccard at or above 0.4), 228 were held out for conflicting labels, and template and near-duplicate deduplication left **14,692** training messages.

| Pool | Total | ham | spam | smishing |
| --- | --- | --- | --- | --- |
| All sources | 14692 | 4756 | 1272 | 8664 |
| Without IMC25 | 6178 | 4756 | 404 | 1018 |
| Without Munoz-Islam and IMC25 | 6038 | 4756 | 357 | 925 |

Residual overlap between the final pool and each held-out set, re-checked independently by brute force:

| Held-out set | Messages | Exact | Template | Near-duplicate | Highest remaining similarity |
| --- | --- | --- | --- | --- | --- |
| ncsu_neighbours | 866 | 0 | 0 | 0 | 0.3972 |
| test_283 | 283 | 0 | 0 | 0 | 0.3983 |
| transfer_209 | 209 | 0 | 0 | 0 | 0.3983 |

220 of the 283 also appear in the NCSU release ({'exact': 170, 'near': 2, 'template': 48}), and 267 of the 283 have a copy or near-duplicate in some other public source. All of those copies were excluded from training. Details: `reports/phase1_corpus.md`.

Folds: 5, stratified by label and grouped by template family; 0 families are split across folds.

## Training-side results

Everything in this section is measured on training data only, out-of-fold.

| Model | Pool | Messages | Out-of-fold accuracy | ham recall | spam recall | smishing recall |
| --- | --- | --- | --- | --- | --- | --- |
| tfidf | all | 14692 | 0.8981 | 0.9596 | 0.5692 | 0.9126 |
| tfidf | core | 6038 | 0.9551 | 0.9851 | 0.7171 | 0.8930 |
| transformer | all | 14692 | 0.8859 | - | - | - |
| transformer | core | 6038 | 0.9137 | - | - | - |

Model calls run on a stratified subset of 2,648 training messages ({'ham': 944, 'smishing': 1000, 'spam': 704}); sample weights restore the pool's proportions.

| Stratum | In pool | Sampled | Weight |
| --- | --- | --- | --- |
| ham/hard | 144 | 144 | 1.0 |
| ham/other | 4612 | 800 | 5.765 |
| smishing/core | 1018 | 500 | 2.036 |
| smishing/imc25 | 7646 | 500 | 15.292 |
| spam/core | 404 | 404 | 1.0 |
| spam/imc25 | 868 | 300 | 2.8933 |

Combiner fitted on 2,648 rows with answers from `gpt-6.2-sol`. Rows without model facts: 0; without a judgement: 0. Model quotes offered: 7,099; dropped as non-literal: 5.

| Combiner | Specificity target | t_smishing | t_spam | Smishing recall | Ham kept as ham | Spam called spam | Malicious recall (binary view) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| full | 0.95 | 0.7785 | 0.0163 | 0.853 | 0.951 | 0.800 | 0.977 |
| full | 0.9 | 0.5584 | 0.0029 | 0.920 | 0.901 | 0.627 | 0.988 |
| full | 0.98 | 0.9381 | 0.2035 | 0.700 | 0.980 | 0.919 | 0.942 |
| no_extended_sources | 0.95 | 0.0728 | 0.0220 | 0.977 | 0.950 | 0.445 | 0.988 |
| no_extended_sources | 0.9 | 0.0101 | 0.0056 | 0.987 | 0.901 | 0.140 | 0.992 |
| no_extended_sources | 0.98 | 0.4187 | 0.1878 | 0.936 | 0.981 | 0.745 | 0.982 |
| no_judgement | 0.95 | 0.8259 | 0.0838 | 0.815 | 0.950 | 0.805 | 0.969 |
| no_judgement | 0.9 | 0.5989 | 0.0185 | 0.902 | 0.901 | 0.634 | 0.980 |
| no_judgement | 0.98 | 0.9334 | 0.4789 | 0.681 | 0.981 | 0.882 | 0.914 |
| no_llm | 0.95 | 0.8106 | 0.0859 | 0.823 | 0.951 | 0.788 | 0.967 |
| no_llm | 0.9 | 0.6243 | 0.0298 | 0.900 | 0.901 | 0.628 | 0.983 |
| no_llm | 0.98 | 0.9351 | 0.4617 | 0.679 | 0.981 | 0.863 | 0.928 |
| no_transformer | 0.95 | 0.7948 | 0.0199 | 0.836 | 0.950 | 0.806 | 0.978 |
| no_transformer | 0.9 | 0.5687 | 0.0039 | 0.911 | 0.901 | 0.625 | 0.988 |
| no_transformer | 0.98 | 0.9334 | 0.2537 | 0.702 | 0.980 | 0.916 | 0.939 |

Largest standardised coefficients for the smishing class in the full combiner: `judge_log_p_phishing` +0.75, `tfidf_logp_ham` -0.60, `judge_log_p_legitimate` -0.54, `det_n_links` -0.53, `tfidf_logp_smishing` +0.49, `det_has_link` +0.40, `det_has_phone` +0.36, `facts_action_credentials` -0.29.

Rules on the training subset (firings by true label):

| Rule | Fired | By label |
| --- | --- | --- |
| lookalike_domain | 9 | {'smishing': 9} |
| official_channel | 0 | {} |
| policy_contradiction | 7 | {'smishing': 7} |
| sent_elsewhere | 10 | {'smishing': 10} |

Full combiner at the primary thresholds, out of fold, by whether the message has a readable link (weighted shares; the count is the number of subset rows):

| True label | Readable link | Rows | Called ham | Called spam | Called smishing |
| --- | --- | --- | --- | --- | --- |
| ham | yes | 18 | 0.767 | 0.058 | 0.175 |
| ham | no | 926 | 0.955 | 0.037 | 0.009 |
| smishing | yes | 322 | 0.000 | 0.270 | 0.730 |
| smishing | no | 678 | 0.028 | 0.110 | 0.863 |
| spam | yes | 95 | 0.000 | 0.796 | 0.204 |
| spam | no | 609 | 0.010 | 0.800 | 0.190 |

The model's own label on the training subset, weighted: smishing recall 0.531, ham kept as ham 0.996, spam called spam 0.580.

## Results on the held-out sets

Model: `gpt-6.2-sol`. Total model spend for the build and the evaluation: $19.40.

### The 283 (development set, contaminated)

Gold labels: {'ham': 34, 'smishing': 133, 'spam': 116}.

**Binary view (spam counted as malicious), matched 267.** Intervals are 95% bootstrap.

| System | TP/FP/FN/TN | Recall | Specificity | Balanced accuracy | MCC | No answer |
| --- | --- | --- | --- | --- | --- | --- |
| Detector (primary operating point) | 233/25/0/9 | 1.000 [1.000, 1.000] | 0.265 [0.120, 0.423] | 0.632 [0.560, 0.712] | 0.489 [0.328, 0.626] | 0 |
| Detector, 0.90 training-specificity point | 233/30/0/4 | 1.000 [1.000, 1.000] | 0.118 [0.026, 0.235] | 0.559 [0.513, 0.618] | 0.323 [0.161, 0.461] | 0 |
| Detector, 0.98 training-specificity point | 232/24/1/10 | 0.996 [0.987, 1.000] | 0.294 [0.143, 0.455] | 0.645 [0.569, 0.725] | 0.486 [0.305, 0.634] | 0 |
| Adopted P0 (earlier study) | 231/7/2/27 | 0.991 [0.978, 1.000] | 0.794 [0.650, 0.926] | 0.893 [0.821, 0.959] | 0.842 [0.732, 0.933] | 0 |
| Frozen P0 (earlier study) | 225/11/8/23 | 0.966 [0.940, 0.987] | 0.676 [0.516, 0.833] | 0.821 [0.739, 0.899] | 0.668 [0.523, 0.800] | 0 |
| Adopted P1 (earlier study) | 231/9/2/25 | 0.991 [0.978, 1.000] | 0.735 [0.581, 0.882] | 0.863 [0.785, 0.936] | 0.804 [0.683, 0.906] | 0 |
| Same model, plain prompt, message only | 222/3/11/31 | 0.953 [0.924, 0.978] | 0.912 [0.806, 1.000] | 0.932 [0.876, 0.977] | 0.792 [0.678, 0.887] | 0 |
| Same model, evidence packet, judgement alone | 220/1/13/33 | 0.944 [0.913, 0.970] | 0.971 [0.903, 1.000] | 0.957 [0.920, 0.983] | 0.808 [0.708, 0.893] | 0 |
| TF-IDF + logistic regression | 233/31/0/3 | 1.000 [1.000, 1.000] | 0.088 [0.000, 0.194] | 0.544 [0.500, 0.597] | 0.279 [0.151, 0.422] | 0 |
| Fine-tuned transformer alone | 231/34/2/0 | 0.991 [0.978, 1.000] | 0.000 [0.000, 0.000] | 0.496 [0.489, 0.500] | -0.033 [-0.056, -0.020] | 0 |
| Ablation: no rules | 233/25/0/9 | 1.000 [1.000, 1.000] | 0.265 [0.120, 0.423] | 0.632 [0.560, 0.712] | 0.489 [0.328, 0.626] | 0 |
| Ablation: no model features in the combiner | 233/34/0/0 | 1.000 [1.000, 1.000] | 0.000 [0.000, 0.000] | 0.500 [0.500, 0.500] | n/a | 0 |
| Ablation: no model anywhere | 233/34/0/0 | 1.000 [1.000, 1.000] | 0.000 [0.000, 0.000] | 0.500 [0.500, 0.500] | n/a | 0 |
| Ablation: no transformer | 233/26/0/8 | 1.000 [1.000, 1.000] | 0.235 [0.097, 0.385] | 0.618 [0.548, 0.692] | 0.460 [0.294, 0.596] | 0 |
| Ablation: no judgement feature | 233/32/0/2 | 1.000 [1.000, 1.000] | 0.059 [0.000, 0.148] | 0.529 [0.500, 0.574] | 0.227 [0.144, 0.368] | 0 |
| Ablation: no Munoz-Islam / IMC25 training data | 233/22/0/12 | 1.000 [1.000, 1.000] | 0.353 [0.192, 0.519] | 0.676 [0.596, 0.759] | 0.568 [0.418, 0.699] | 0 |

**Binary view (spam counted as malicious), all messages.** Intervals are 95% bootstrap.

| System | TP/FP/FN/TN | Recall | Specificity | Balanced accuracy | MCC | No answer |
| --- | --- | --- | --- | --- | --- | --- |
| Detector (primary operating point) | 249/25/0/9 | 1.000 [1.000, 1.000] | 0.265 [0.122, 0.419] | 0.632 [0.561, 0.710] | 0.490 [0.333, 0.626] | 0 |
| Detector, 0.90 training-specificity point | 249/30/0/4 | 1.000 [1.000, 1.000] | 0.118 [0.026, 0.240] | 0.559 [0.513, 0.620] | 0.324 [0.164, 0.467] | 0 |
| Detector, 0.98 training-specificity point | 248/24/1/10 | 0.996 [0.988, 1.000] | 0.294 [0.147, 0.455] | 0.645 [0.571, 0.725] | 0.488 [0.315, 0.635] | 0 |
| Adopted P0 (earlier study) | 232/7/17/27 | 0.932 [0.898, 0.960] | 0.794 [0.655, 0.921] | 0.863 [0.792, 0.930] | 0.651 [0.517, 0.772] | 15 |
| Frozen P0 (earlier study) | 241/11/8/23 | 0.968 [0.944, 0.988] | 0.676 [0.512, 0.829] | 0.822 [0.737, 0.900] | 0.671 [0.520, 0.801] | 0 |
| Adopted P1 (earlier study) | 231/9/18/25 | 0.928 [0.894, 0.958] | 0.735 [0.581, 0.875] | 0.832 [0.753, 0.905] | 0.601 [0.459, 0.731] | 16 |
| Same model, plain prompt, message only | 238/3/11/31 | 0.956 [0.928, 0.980] | 0.912 [0.806, 1.000] | 0.934 [0.879, 0.979] | 0.793 [0.682, 0.891] | 0 |
| Same model, evidence packet, judgement alone | 236/1/13/33 | 0.948 [0.919, 0.973] | 0.971 [0.905, 1.000] | 0.959 [0.923, 0.984] | 0.809 [0.710, 0.896] | 0 |
| TF-IDF + logistic regression | 249/31/0/3 | 1.000 [1.000, 1.000] | 0.088 [0.000, 0.194] | 0.544 [0.500, 0.597] | 0.280 [0.154, 0.422] | 0 |
| Fine-tuned transformer alone | 247/34/2/0 | 0.992 [0.980, 1.000] | 0.000 [0.000, 0.000] | 0.496 [0.490, 0.500] | -0.031 [-0.052, -0.019] | 0 |
| Ablation: no rules | 249/25/0/9 | 1.000 [1.000, 1.000] | 0.265 [0.122, 0.419] | 0.632 [0.561, 0.710] | 0.490 [0.333, 0.626] | 0 |
| Ablation: no model features in the combiner | 249/34/0/0 | 1.000 [1.000, 1.000] | 0.000 [0.000, 0.000] | 0.500 [0.500, 0.500] | n/a | 0 |
| Ablation: no model anywhere | 249/34/0/0 | 1.000 [1.000, 1.000] | 0.000 [0.000, 0.000] | 0.500 [0.500, 0.500] | n/a | 0 |
| Ablation: no transformer | 249/26/0/8 | 1.000 [1.000, 1.000] | 0.235 [0.100, 0.389] | 0.618 [0.550, 0.694] | 0.462 [0.299, 0.600] | 0 |
| Ablation: no judgement feature | 249/32/0/2 | 1.000 [1.000, 1.000] | 0.059 [0.000, 0.152] | 0.529 [0.500, 0.576] | 0.228 [0.145, 0.376] | 0 |
| Ablation: no Munoz-Islam / IMC25 training data | 249/22/0/12 | 1.000 [1.000, 1.000] | 0.353 [0.194, 0.517] | 0.676 [0.597, 0.759] | 0.569 [0.420, 0.698] | 0 |

**Threat view (smishing against everything else), all messages.**

| System | TP/FP/FN/TN | Recall | Specificity | Balanced accuracy | MCC | No answer |
| --- | --- | --- | --- | --- | --- | --- |
| Detector (primary operating point) | 92/37/41/113 | 0.692 [0.612, 0.769] | 0.753 [0.683, 0.820] | 0.723 [0.669, 0.774] | 0.446 [0.340, 0.548] | 0 |
| Detector, 0.90 training-specificity point | 98/46/35/104 | 0.737 [0.661, 0.810] | 0.693 [0.619, 0.766] | 0.715 [0.661, 0.766] | 0.429 [0.321, 0.532] | 0 |
| Detector, 0.98 training-specificity point | 82/27/51/123 | 0.617 [0.533, 0.699] | 0.820 [0.756, 0.878] | 0.718 [0.666, 0.768] | 0.448 [0.342, 0.549] | 0 |
| Adopted P0 (earlier study) | 78/8/55/142 | 0.586 [0.503, 0.671] | 0.947 [0.907, 0.980] | 0.767 [0.719, 0.812] | 0.579 [0.488, 0.663] | 15 |
| Adopted P1 (earlier study) | 77/10/56/140 | 0.579 [0.493, 0.664] | 0.933 [0.890, 0.970] | 0.756 [0.708, 0.803] | 0.554 [0.461, 0.643] | 16 |
| Same model, plain prompt, message only | 93/9/40/141 | 0.699 [0.619, 0.776] | 0.940 [0.899, 0.974] | 0.820 [0.774, 0.862] | 0.665 [0.578, 0.744] | 0 |
| Same model, evidence packet, judgement alone | 90/9/43/141 | 0.677 [0.596, 0.755] | 0.940 [0.899, 0.974] | 0.808 [0.763, 0.851] | 0.645 [0.559, 0.726] | 0 |
| TF-IDF + logistic regression | 104/61/29/89 | 0.782 [0.709, 0.851] | 0.593 [0.512, 0.671] | 0.688 [0.633, 0.740] | 0.380 [0.271, 0.484] | 0 |
| Fine-tuned transformer alone | 95/52/38/98 | 0.714 [0.635, 0.790] | 0.653 [0.576, 0.728] | 0.684 [0.629, 0.738] | 0.367 [0.257, 0.474] | 0 |
| Ablation: no rules | 92/37/41/113 | 0.692 [0.612, 0.769] | 0.753 [0.683, 0.820] | 0.723 [0.669, 0.774] | 0.446 [0.340, 0.548] | 0 |
| Ablation: no model features in the combiner | 93/38/40/112 | 0.699 [0.618, 0.775] | 0.747 [0.677, 0.814] | 0.723 [0.669, 0.774] | 0.446 [0.338, 0.548] | 0 |
| Ablation: no model anywhere | 93/38/40/112 | 0.699 [0.618, 0.775] | 0.747 [0.677, 0.814] | 0.723 [0.669, 0.774] | 0.446 [0.338, 0.548] | 0 |
| Ablation: no transformer | 93/35/40/115 | 0.699 [0.619, 0.776] | 0.767 [0.698, 0.831] | 0.733 [0.680, 0.784] | 0.467 [0.361, 0.568] | 0 |
| Ablation: no judgement feature | 95/40/38/110 | 0.714 [0.634, 0.790] | 0.733 [0.660, 0.801] | 0.724 [0.671, 0.774] | 0.447 [0.342, 0.548] | 0 |
| Ablation: no Munoz-Islam / IMC25 training data | 128/74/5/76 | 0.962 [0.927, 0.992] | 0.507 [0.428, 0.587] | 0.735 [0.691, 0.777] | 0.518 [0.435, 0.595] | 0 |

**Paired comparisons, binary view, matched 267.**

| Detector against | n | Only detector right | Only the other right | McNemar exact p | Balanced accuracy difference [95% CI] |
| --- | --- | --- | --- | --- | --- |
| Adopted P0 (earlier study) | 267 | 2 | 18 | 0.0004 | -0.260 [-0.347, -0.176] |
| Frozen P0 (earlier study) | 267 | 8 | 14 | 0.2863 | -0.189 [-0.275, -0.107] |
| Same model, plain prompt, message only | 267 | 11 | 22 | 0.0801 | -0.300 [-0.381, -0.216] |
| Same model, evidence packet, judgement alone | 267 | 13 | 24 | 0.0989 | -0.325 [-0.402, -0.244] |
| TF-IDF + logistic regression | 267 | 6 | 0 | 0.0312 | 0.088 [0.029, 0.156] |
| Ablation: no rules | 267 | 0 | 0 | 1.0000 | 0.000 [0.000, 0.000] |
| Ablation: no model features in the combiner | 267 | 9 | 0 | 0.0039 | 0.132 [0.060, 0.212] |
| Ablation: no model anywhere | 267 | 9 | 0 | 0.0039 | 0.132 [0.060, 0.212] |
| Ablation: no transformer | 267 | 1 | 0 | 1.0000 | 0.015 [0.000, 0.050] |
| Ablation: no Munoz-Islam / IMC25 training data | 267 | 2 | 5 | 0.4531 | -0.044 [-0.121, 0.031] |

**Paired comparisons, binary view, all messages.**

| Detector against | n | Only detector right | Only the other right | McNemar exact p | Balanced accuracy difference [95% CI] |
| --- | --- | --- | --- | --- | --- |
| Adopted P0 (earlier study) | 268 | 2 | 18 | 0.0004 | -0.260 [-0.347, -0.177] |
| Frozen P0 (earlier study) | 283 | 8 | 14 | 0.2863 | -0.190 [-0.277, -0.105] |
| Same model, plain prompt, message only | 283 | 11 | 22 | 0.0801 | -0.301 [-0.383, -0.216] |
| Same model, evidence packet, judgement alone | 283 | 13 | 24 | 0.0989 | -0.327 [-0.402, -0.244] |
| TF-IDF + logistic regression | 283 | 6 | 0 | 0.0312 | 0.088 [0.029, 0.156] |
| Ablation: no rules | 283 | 0 | 0 | 1.0000 | 0.000 [0.000, 0.000] |
| Ablation: no model features in the combiner | 283 | 9 | 0 | 0.0039 | 0.132 [0.061, 0.210] |
| Ablation: no model anywhere | 283 | 9 | 0 | 0.0039 | 0.132 [0.061, 0.210] |
| Ablation: no transformer | 283 | 1 | 0 | 1.0000 | 0.015 [0.000, 0.050] |
| Ablation: no Munoz-Islam / IMC25 training data | 283 | 2 | 5 | 0.4531 | -0.044 [-0.121, 0.031] |

**By stratum, binary view.**

| Stratum | System | n | TP/FP/FN/TN | Recall | Specificity |
| --- | --- | --- | --- | --- | --- |
| conforming | Detector (primary operating point) | 205 | 188/9/0/8 | 1.000 | 0.471 |
| conforming | Adopted P0 (earlier study) | 205 | 176/1/12/16 | 0.936 | 0.941 |
| conforming | Same model, plain prompt, message only | 205 | 180/1/8/16 | 0.957 | 0.941 |
| conforming | TF-IDF + logistic regression | 205 | 188/14/0/3 | 1.000 | 0.176 |
| unreachable | Detector (primary operating point) | 78 | 61/16/0/1 | 1.000 | 0.059 |
| unreachable | Adopted P0 (earlier study) | 78 | 56/6/5/11 | 0.918 | 0.647 |
| unreachable | Same model, plain prompt, message only | 78 | 58/2/3/15 | 0.951 | 0.882 |
| unreachable | TF-IDF + logistic regression | 78 | 61/17/0/0 | 1.000 | 0.000 |

**Detector, three-way.** Rows are gold labels, columns are predictions.

| Gold | ham | spam | smishing | Recall | Precision |
| --- | --- | --- | --- | --- | --- |
| ham | 9 | 1 | 24 | 0.265 | 1.000 |
| spam | 0 | 103 | 13 | 0.888 | 0.710 |
| smishing | 0 | 41 | 92 | 0.692 | 0.713 |

**Staff verdict.**

| Verdict | Messages | Gold labels |
| --- | --- | --- |
| can't verify | 275 | {'ham': 34, 'smishing': 125, 'spam': 116} |
| contradicts official policy | 8 | {'smishing': 8} |
| matches official channels | 0 | {} |

Abstention rate ("can't verify"): 0.972 [0.945, 0.986]. Rules fired, by gold label: {'lookalike_domain': {'smishing': 1}, 'official_channel': {}, 'policy_contradiction': {'smishing': 2}, 'sent_elsewhere': {'smishing': 7}}.

**Grounding.** 1461 of 1461 factual statements in the explanations can be re-checked against the message or the registry (rate 1.000); 283 of 283 explanations have no unsupported statement. The model offered 1068 quotes; 2 were not literal and were dropped (literal rate 0.998). Messages without model facts: 0; without a judgement: 0.

**Cost and latency per call.**

| Stage | Calls | Mean cost (USD) | Median latency (s) | 95th percentile (s) | Errors |
| --- | --- | --- | --- | --- | --- |
| facts | 283 | 0.00395 | 2.584 | 3.555 | 0 |
| judgement | 283 | 0.00395 | 2.091 | 2.46 | 0 |
| plain_baseline | 283 | 0.00163 | 1.949 | 2.415 | 0 |

**NCSU sensitivity.** 13 legitimate messages of this set also appear in the NCSU release.

| Treatment | System | TP/FP/FN/TN | Recall | Specificity | Balanced accuracy |
| --- | --- | --- | --- | --- | --- |
| excluded | Detector (primary operating point) | 249/14/0/7 | 1.000 | 0.333 | 0.667 |
| excluded | Adopted P0 (earlier study) | 232/4/17/17 | 0.932 | 0.810 | 0.871 |
| excluded | Frozen P0 (earlier study) | 241/4/8/17 | 0.968 | 0.810 | 0.889 |
| excluded | Same model, plain prompt, message only | 238/0/11/21 | 0.956 | 1.000 | 0.978 |
| excluded | TF-IDF + logistic regression | 249/18/0/3 | 1.000 | 0.143 | 0.571 |
| relabelled malicious | Detector (primary operating point) | 260/14/2/7 | 0.992 | 0.333 | 0.663 |
| relabelled malicious | Adopted P0 (earlier study) | 235/4/27/17 | 0.897 | 0.810 | 0.853 |
| relabelled malicious | Frozen P0 (earlier study) | 248/4/14/17 | 0.947 | 0.810 | 0.878 |
| relabelled malicious | Same model, plain prompt, message only | 241/0/21/21 | 0.920 | 1.000 | 0.960 |
| relabelled malicious | TF-IDF + logistic regression | 262/18/0/3 | 1.000 | 0.143 | 0.571 |

### Transfer 209 (clean test)

Gold labels: {'ham': 100, 'smishing': 72, 'spam': 37}.

**Binary view (spam counted as malicious), all messages.** Intervals are 95% bootstrap.

| System | TP/FP/FN/TN | Recall | Specificity | Balanced accuracy | MCC | No answer |
| --- | --- | --- | --- | --- | --- | --- |
| Detector (primary operating point) | 109/4/0/96 | 1.000 [1.000, 1.000] | 0.960 [0.917, 0.991] | 0.980 [0.958, 0.995] | 0.962 [0.925, 0.990] | 0 |
| Detector, 0.90 training-specificity point | 109/10/0/90 | 1.000 [1.000, 1.000] | 0.900 [0.837, 0.956] | 0.950 [0.918, 0.978] | 0.908 [0.849, 0.961] | 0 |
| Detector, 0.98 training-specificity point | 109/0/0/100 | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 0 |
| Same model, plain prompt, message only | 106/0/3/100 | 0.972 [0.937, 1.000] | 1.000 [1.000, 1.000] | 0.986 [0.968, 1.000] | 0.972 [0.935, 1.000] | 0 |
| Same model, evidence packet, judgement alone | 106/0/3/100 | 0.972 [0.937, 1.000] | 1.000 [1.000, 1.000] | 0.986 [0.968, 1.000] | 0.972 [0.935, 1.000] | 0 |
| TF-IDF + logistic regression | 107/4/2/96 | 0.982 [0.952, 1.000] | 0.960 [0.917, 0.991] | 0.971 [0.945, 0.991] | 0.943 [0.894, 0.981] | 0 |
| Fine-tuned transformer alone | 107/6/2/94 | 0.982 [0.953, 1.000] | 0.940 [0.889, 0.981] | 0.961 [0.932, 0.985] | 0.924 [0.868, 0.971] | 0 |
| Ablation: no rules | 109/4/0/96 | 1.000 [1.000, 1.000] | 0.960 [0.917, 0.991] | 0.980 [0.958, 0.995] | 0.962 [0.925, 0.990] | 0 |
| Ablation: no model features in the combiner | 109/5/0/95 | 1.000 [1.000, 1.000] | 0.950 [0.903, 0.990] | 0.975 [0.952, 0.995] | 0.953 [0.909, 0.990] | 0 |
| Ablation: no model anywhere | 109/5/0/95 | 1.000 [1.000, 1.000] | 0.950 [0.903, 0.990] | 0.975 [0.952, 0.995] | 0.953 [0.909, 0.990] | 0 |
| Ablation: no transformer | 109/3/0/97 | 1.000 [1.000, 1.000] | 0.970 [0.932, 1.000] | 0.985 [0.966, 1.000] | 0.972 [0.935, 1.000] | 0 |
| Ablation: no judgement feature | 109/7/0/93 | 1.000 [1.000, 1.000] | 0.930 [0.876, 0.978] | 0.965 [0.938, 0.989] | 0.935 [0.888, 0.981] | 0 |
| Ablation: no Munoz-Islam / IMC25 training data | 109/6/0/94 | 1.000 [1.000, 1.000] | 0.940 [0.887, 0.980] | 0.970 [0.943, 0.990] | 0.944 [0.898, 0.981] | 0 |

**Threat view (smishing against everything else), all messages.**

| System | TP/FP/FN/TN | Recall | Specificity | Balanced accuracy | MCC | No answer |
| --- | --- | --- | --- | --- | --- | --- |
| Detector (primary operating point) | 71/5/1/132 | 0.986 [0.955, 1.000] | 0.964 [0.928, 0.993] | 0.975 [0.952, 0.993] | 0.938 [0.884, 0.980] | 0 |
| Detector, 0.90 training-specificity point | 72/14/0/123 | 1.000 [1.000, 1.000] | 0.898 [0.843, 0.945] | 0.949 [0.921, 0.972] | 0.867 [0.800, 0.924] | 0 |
| Detector, 0.98 training-specificity point | 71/0/1/137 | 0.986 [0.955, 1.000] | 1.000 [1.000, 1.000] | 0.993 [0.977, 1.000] | 0.989 [0.967, 1.000] | 0 |
| Same model, plain prompt, message only | 71/1/1/136 | 0.986 [0.954, 1.000] | 0.993 [0.977, 1.000] | 0.989 [0.972, 1.000] | 0.979 [0.946, 1.000] | 0 |
| Same model, evidence packet, judgement alone | 71/0/1/137 | 0.986 [0.954, 1.000] | 1.000 [1.000, 1.000] | 0.993 [0.977, 1.000] | 0.989 [0.967, 1.000] | 0 |
| TF-IDF + logistic regression | 72/15/0/122 | 1.000 [1.000, 1.000] | 0.891 [0.837, 0.940] | 0.945 [0.918, 0.970] | 0.858 [0.793, 0.921] | 0 |
| Fine-tuned transformer alone | 72/14/0/123 | 1.000 [1.000, 1.000] | 0.898 [0.844, 0.946] | 0.949 [0.922, 0.973] | 0.867 [0.802, 0.928] | 0 |
| Ablation: no rules | 71/5/1/132 | 0.986 [0.955, 1.000] | 0.964 [0.928, 0.993] | 0.975 [0.952, 0.993] | 0.938 [0.884, 0.980] | 0 |
| Ablation: no model features in the combiner | 72/5/0/132 | 1.000 [1.000, 1.000] | 0.964 [0.928, 0.993] | 0.982 [0.964, 0.996] | 0.949 [0.903, 0.989] | 0 |
| Ablation: no model anywhere | 72/5/0/132 | 1.000 [1.000, 1.000] | 0.964 [0.928, 0.993] | 0.982 [0.964, 0.996] | 0.949 [0.903, 0.989] | 0 |
| Ablation: no transformer | 72/4/0/133 | 1.000 [1.000, 1.000] | 0.971 [0.939, 0.993] | 0.985 [0.969, 0.997] | 0.959 [0.915, 0.990] | 0 |
| Ablation: no judgement feature | 71/5/1/132 | 0.986 [0.955, 1.000] | 0.964 [0.930, 0.993] | 0.975 [0.953, 0.993] | 0.938 [0.886, 0.980] | 0 |
| Ablation: no Munoz-Islam / IMC25 training data | 72/30/0/107 | 1.000 [1.000, 1.000] | 0.781 [0.710, 0.847] | 0.891 [0.855, 0.924] | 0.743 [0.669, 0.815] | 0 |

**Paired comparisons, binary view, all messages.**

| Detector against | n | Only detector right | Only the other right | McNemar exact p | Balanced accuracy difference [95% CI] |
| --- | --- | --- | --- | --- | --- |
| Same model, plain prompt, message only | 209 | 3 | 4 | 1.0000 | -0.006 [-0.031, 0.018] |
| Same model, evidence packet, judgement alone | 209 | 3 | 4 | 1.0000 | -0.006 [-0.031, 0.018] |
| TF-IDF + logistic regression | 209 | 5 | 3 | 0.7266 | 0.009 [-0.018, 0.038] |
| Ablation: no rules | 209 | 0 | 0 | 1.0000 | 0.000 [0.000, 0.000] |
| Ablation: no model features in the combiner | 209 | 4 | 3 | 1.0000 | 0.005 [-0.021, 0.031] |
| Ablation: no model anywhere | 209 | 4 | 3 | 1.0000 | 0.005 [-0.021, 0.031] |
| Ablation: no transformer | 209 | 0 | 1 | 1.0000 | -0.005 [-0.016, 0.000] |
| Ablation: no Munoz-Islam / IMC25 training data | 209 | 4 | 2 | 0.6875 | 0.010 [-0.014, 0.036] |

**By stratum, binary view.**

| Stratum | System | n | TP/FP/FN/TN | Recall | Specificity |
| --- | --- | --- | --- | --- | --- |
| source: imc25 | Detector (primary operating point) | 109 | 109/0/0/0 | 1.000 | n/a |
| source: imc25 | Same model, plain prompt, message only | 109 | 106/0/3/0 | 0.972 | n/a |
| source: imc25 | TF-IDF + logistic regression | 109 | 107/0/2/0 | 0.982 | n/a |
| source: nus | Detector (primary operating point) | 100 | 0/4/0/96 | n/a | 0.960 |
| source: nus | Same model, plain prompt, message only | 100 | 0/0/0/100 | n/a | 1.000 |
| source: nus | TF-IDF + logistic regression | 100 | 0/4/0/96 | n/a | 0.960 |

**Detector, three-way.** Rows are gold labels, columns are predictions.

| Gold | ham | spam | smishing | Recall | Precision |
| --- | --- | --- | --- | --- | --- |
| ham | 96 | 2 | 2 | 0.960 | 1.000 |
| spam | 0 | 34 | 3 | 0.919 | 0.919 |
| smishing | 0 | 1 | 71 | 0.986 | 0.934 |

**Staff verdict.**

| Verdict | Messages | Gold labels |
| --- | --- | --- |
| can't verify | 209 | {'ham': 100, 'smishing': 72, 'spam': 37} |
| contradicts official policy | 0 | {} |
| matches official channels | 0 | {} |

Abstention rate ("can't verify"): 1.000 [0.982, 1.000]. Rules fired, by gold label: {'lookalike_domain': {}, 'official_channel': {}, 'policy_contradiction': {}, 'sent_elsewhere': {}}.

**Grounding.** 555 of 555 factual statements in the explanations can be re-checked against the message or the registry (rate 1.000); 209 of 209 explanations have no unsupported statement. The model offered 591 quotes; 1 were not literal and were dropped (literal rate 0.998). Messages without model facts: 0; without a judgement: 0.

**Cost and latency per call.**

| Stage | Calls | Mean cost (USD) | Median latency (s) | 95th percentile (s) | Errors |
| --- | --- | --- | --- | --- | --- |
| facts | 209 | 0.00369 | 2.294 | 3.074 | 0 |
| judgement | 209 | 0.00205 | 1.936 | 2.507 | 0 |
| plain_baseline | 209 | 0.00152 | 1.814 | 2.376 | 0 |

## Deviations

Every departure from the brief and every look at held-out data is listed in `DEVIATIONS.md`. The ones that bear on how the results should be read:

- Held-out texts (never labels) were read during the build for leakage exclusion, for mapping link evidence, and for an offline dry build of the held-out requests before the freeze.
- The language model was changed twice before any paid call: Claude Opus 5.5 to Claude Sonnet 5.5, then, because the available account could call neither, to OpenAI `gpt-6.2-sol`. Every model-derived number in this report, including the plain-prompt baseline, comes from that one model.
- Model calls ran on a stratified training subset of 2,648 messages, not the whole pool.
- Training packets carry no link evidence; it exists only for the 283.
- The freeze was written and committed before the evaluation, but at the user's instruction the evaluation ran without a separate human review of the freeze.

## Limits

- **The 283 is a contaminated development set.** Earlier systems were tuned on it and this design follows lessons measured on it. A result on the 283 says how the detector does on messages its design has already seen described; it is not an estimate of performance on new messages.
- **The transfer set confounds source with class.** Its legitimate half is one corpus without anonymisation tags and its malicious half is another with them. The tags are mapped to neutral tokens before any model sees them, and the ablation without IMC25 training data is the check on what remains, but the confound cannot be removed.
- **Legitimate messages with links are rare in training.** Only 59 legitimate training messages carry a readable link, while every legitimate message in the 283 has one. Thresholds set at a specificity target on training data will not deliver that specificity on link-bearing legitimate messages.
- **Link evidence exists only for the 283.** The combiner learned how much to trust the model's judgement from packets with no link evidence; the rules that need a link's end point can fire only on the 283.
- **The registry is small.** 18 organisations with one reviewed domain each and three reviewed policies. The staff verdict can commit only on messages that name one of them, so a high abstention rate is expected and is by design.
- **Spam is the thin class** (1,272 training messages, 404 outside IMC25), and the line between pushy marketing and smishing is where the classifiers are weakest.
- **No sender information.** Only one training source records a sender and the registry has no reviewed sender IDs, so the sender check in the official-channel rule can only block the rule, never confirm it.
- **The language model may have seen the held-out messages.** Both held-out sets are drawn from public collections. A model that scores well on them from the message alone may partly be recalling them, and nothing in this evaluation can separate that from skill.
- **One model, one run.** Model answers are cached and replayed; run-to-run variation of the model was not measured.

## Reproducing

See `README.md`. Hashes of the code, data manifests, model files, thresholds and the analysis plan are in `FREEZE.json`; `py -m detector.freeze verify` re-checks them.
