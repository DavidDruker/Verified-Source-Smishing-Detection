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
