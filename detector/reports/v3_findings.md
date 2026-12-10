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
