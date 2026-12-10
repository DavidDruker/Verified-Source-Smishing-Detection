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
