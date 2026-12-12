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
