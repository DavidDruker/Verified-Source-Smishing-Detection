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
