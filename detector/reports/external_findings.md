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
