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

### What follows for the design

- **Held:** facts with literal quotes (grounding), the four rules (no false firing), and the judgement over a packet with a collection-status block.
- **Failed:** deciding with a combiner learned on public corpora whose legitimate messages do not resemble the legitimate messages the detector will meet.
- **Not tested, and not testable on these sets any more:** letting the judgement decide with the rules on top, or adding institutional legitimate messages with links to training. The 283 has now been seen by this design too, so either change needs fresh messages to be evaluated honestly.
