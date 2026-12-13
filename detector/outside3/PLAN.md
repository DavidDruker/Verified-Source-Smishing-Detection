# Third outside test (v3.3 on messages a person labelled): plan fixed before any label existed

Written on 2026-12-13 (UTC). At this point:

- the 240 new messages had been chosen by rule and put on a labelling sheet (commit `a442728`), and the sheet had been handed over. No filled-in sheet had come back, so no label existed;
- no model call had been made on any message of this test, and no shortener had been asked about a link for it. The whole path had been rehearsed with the free stand-in model, made-up labels and made-up link answers; a rehearsal's numbers mean nothing and were not looked at, apart from the counts that show the code ran;
- two reviews of the code before the freeze, and a check by rule after them, counted the short links in the test's messages by shortening service and by form: 77 different links by the link reader alone, all of them plain addresses of a listed shortener, none written so that it cannot be clicked. No link was printed or read. One of them also occurs in a message already run, so the shortener had been asked about it during development. The paid pass asks about every link itself, keeps its answers in its own file, and neither reads nor writes the development answers.

This file is hashed in `FREEZE_OUTSIDE3.json`. The run refuses to start if this file, the code in `detector/outside3/`, v3.3's code (`live/resolve.py`, `live/check.py`), the v3.2b rule under it (`dev/sender.py`), a manifest, the list of messages or the sheet's key has changed since the freeze, or if an earlier freeze no longer verifies.

## What is being tested

**v3.3 against v3.1.** v3.1 and v3.2b are not changed for this test.

- **v3.1** is the code and the 6% bar frozen in `v3/FREEZE_V31.json`. A message the model reads as legitimate is cleared only if the model's doubt is under 6%. Otherwise it goes to a second look.
- **v3.2b** is the version the second outside test tested (`dev/sender.py`, with the 21% limit). For a message the model read as legitimate, it asks the model which web domains the named organisation operates, and, for a link whose domain is not on that list, whether that organisation operates that domain. Then code decides: every link on a domain of the organisation ("verified") clears the message if the doubt is under 21%; a link on another domain ("elsewhere") holds it for a second look; anything else ("not checked") leaves v3.1's outcome.
- **v3.3** is v3.2b with one addition (`live/check.py`). v3.2b cannot check a message whose link is a public short link (bit.ly and the like), because the link does not show where it goes. v3.3 asks the shortening service where the link points (`live/resolve.py`) and then treats that destination exactly as if it had been written in the message. Nothing else differs.

What v3.3 contacts, and what it does not:

- It sends one request to a host only if that host, or the registered domain it belongs to, is on the detector's fixed list of public link shorteners (so `brand.app.link` counts, because `app.link` is on the list). It reads the status and the address the shortener points to, never a page. If that address is another shortener, it asks that one too, up to five times.
- It never contacts the site a link leads to, and it never opens a link that is not a public short link.
- An address is used only if every program would read it the same way. One with a backslash or a control character, a login part, or a host part with a space or another unusual character is "unreadable", because a browser could take it to a different site than the check does. A redirect is followed only when it is written in one of three plain forms (`http(s)://host...`, `//host...`, `/path`); any other form is unreadable too. Nothing is concluded from an unreadable address.
- A short link that is dead, that leads to a page of the shortener itself, that points to an app instead of a site, that is unreadable or that could not be asked leaves the message "not checked", as in v3.2b. A short link that leads to an address in any spelling (`203.0.113.7`, `0x7f.0.0.1`), or to a name that is under no public suffix, counts as "elsewhere": neither is any organisation's domain.
- One case is stricter than v3.2b. If the model lists a public shortener as the organisation's own (goo.gl for Google, say), v3.2b takes such a link as the organisation's. Anyone can make a link on a public shortener, so v3.3 judges it by where it leads whenever the shortener says where. v3.2b's reading is kept only when there is nothing to go on: the link was not asked about, could not be asked, or is dead. When the shortener answers with something that is not a destination (a page of its own, an unreadable address, a chain that is too long), the message is "not checked", because the maker of a link can cause those answers on purpose.
- A link that a collection wrote so that it cannot be clicked (`bit[.]ly/x`, `hxxp://`) is put back the way the detector's own link reader does it.
- Known limit, not tested here: some services on the list (`app.link`, `onelink.me`, `rebrand.ly`) can send a phone somewhere else than a plain request, and a shortener can tell this check from a phone by its request. The check sees where a plain request is sent, on the day it asks.

Also reported, without pass marks: v3.2b on the same messages, v3.3 against v3.2b (what following short links adds), and the model's reading on its own.

Not in this test: Wikidata as a source for an organisation's domains (`live/wikidata.py`). On messages already run it called a third as many legitimate messages verified as the model's memory when used alone (15 against 45 of 103) and changed almost nothing when added to it (51 cleared against 52), so it stays a development figure.

## Why this run

The second outside test found that v3.2b cleared 47 of 103 new legitimate messages where v3.1 cleared 38 (p = 0.049), and no smishing. Two things were left open.

1. "Legitimate" there meant a flag set by a model. No person had labelled the messages.
2. 16 of the 31 legitimate messages that v3.2b could not check had a shortened or redacted link.

On messages already run, following short links moved v3.2b's count of cleared legitimate messages from 47 to 52 of 103 (second outside test), from 76 to 77 of 214 (first outside test) and from 30 to 31 of 41 (confirmation run, legitimate messages with a link). It cleared no further smishing message in any of the three sets: of 56 smishing messages with a short link, none became "verified" and 11 became "elsewhere". Those are development figures, because v3.3 was built while looking at those sets (`reports/dev_live.json`).

This run asks the question on messages nothing has seen, with a person's labels.

## The messages

The counts are in `manifests/outside3_manifest.json` and `manifests/outside3_labelling_manifest.json`, both hashed in the freeze. Every rule is mechanical. No message was kept or dropped by reading it.

**New messages (240).** From the full Hugging Face file used in the second outside test (`gandharvbakshi/SMS-dataset-OTP-OTP_INTENT_Phishing`, MIT). A message is real (not generated), in English, shows a readable link, and shares no template family with anything used before: every training-source row, the 283, the transfer 209, the reviewer-dropped candidates, and every candidate of the first and the second outside tests. One message per family. The file's own fields set only how many came from each of three groups, 80 each: not flagged as phishing; flagged, from a named sender ID; flagged, from another sender or none. **Their label in this test is the person's, not the file's.**

**Gateway smishing (190).** One message from every template family of the gateway smishing file that neither earlier outside test drew. Its label is the source's.

The judgement is asked a second time for 100 of the 430 messages.

**Every message is scored from its text alone.** The model is given no sender.

## The labels

- The sheet shows a number, the sender the phone displayed (when the collection kept it) and the message. It shows no flag, no group and no output of the detector. Its first tab tells the person how to decide between smishing, spam, legitimate and "not sure", and forbids opening links and asking an AI assistant.
- The 240 new messages are mixed in one random order with the 103 legitimate messages of the second outside test. 20 messages appear twice, far apart.
- One label per message, by rule (`labels.py`): the label on its row; for a message shown twice, that label only if it was given both times, otherwise "not sure"; a row left empty is "not sure".
- A "not sure" message is in none of the groups (legitimate, spam, smishing) that G1 to G8 are decided on. Their number is reported. G9 counts every repeated message, whatever its label, because it measures the detector and not the labels.
- `py -m detector.outside3.sheet read` stores the labels only if the sheet has no fault (a changed message, a missing row, a word that is not a label) and is finished (at most 5% of its rows empty). The paid pass does not start until they are stored, and it records their hash. So no output of the detector on these messages exists when the labels are given.
- The marks are decided on the first sheet stored. It is never replaced: the reader refuses another sheet in its place, and the analysis refuses to run on labels other than the ones the paid pass started with.
- If a second person labels a fresh copy, it is stored beside the first and used only to report how often the two agree (share of messages and Cohen's kappa).
- The report will say who labelled. If it is the author of the study, that is a limit: they know the design, though no output of the detector on these messages.

## What this test can and cannot show

- The labels are one person's reading of the text and the sender. They are better than a model's flag, but they are not ground truth, and nobody knows whether the recipient was a customer of the company that wrote.
- The person sees the sender; the detector does not. A message the person could judge only from its sender is a harder case for the detector than for them.
- The new messages come from the same collection as one group of each earlier outside test. This is a test on unseen messages with checked labels, not on a new country or a new kind of sender.
- The gateway smishing left over is the rarest templates: the families the first two tests did not draw.
- The messages are years old, so many short links are dead (83 of 249 in development). A system that asks when the message arrives would find more of them alive. The gain measured here from following links is the gain on old messages.
- Some services on the shortener list send different visitors to different places, by device or country. The check sees where a plain request is sent.
- v3.3's evidence that a domain belongs to an organisation is still what the model remembers. This test does not make that memory a verified fact.
- How many messages the person will put in each group is not known. A mark on a share is decided only for a group of at least 30 messages; below that it is reported as not decided.

## Pass marks

"v3.3" below is the version under test. Shares are of the messages in the named group. Each mark is decided on counts, so rounding cannot tip one.

| | Mark | Why this number |
| --- | --- | --- |
| G1 | On the messages the person labelled legitimate, v3.3 clears more that v3.1 does not than the reverse (exact McNemar test, p < 0.05). | This is the question of the run. |
| G2 | v3.3's cleared share of the messages the person labelled legitimate is at least 5 points above v3.1's. | The second outside test's mark (F2). There the gain was 8.7 points for v3.2b; in development, following short links cleared up to 5 more messages of 103. |
| G3 | v3.3 clears at most 3% of the gateway smishing. | The mark of both earlier outside tests. v3.1 cleared 2 of 500 there, v3.2b 1 of 500. |
| G4 | v3.3's cleared share of the gateway smishing is at most 1 point above v3.1's. | The second outside test's mark (F4). |
| G5 | v3.3 clears at most 5% of the messages the person labelled smishing. | In the confirmation run v3.2b cleared 9 of 354 smishing messages with intact text (2.5%). The mark is twice that, because this group is small and rests on one person's reading. |
| G6 | v3.3's cleared share of the messages the person labelled smishing is at most 2 points above v3.1's. | The check must not open a door. In the confirmation run v3.2b cleared 4 more than v3.1 of 354 (1.1 points). |
| G7 | v3.3's cleared share of the messages the person labelled spam is at most 2 points above v3.1's. | The second outside test's mark (F6). In development, following short links called many more spam messages "verified" (their short links lead to the advertiser's own site) but cleared none of them, because the model had read them as spam. |
| G8 | The sender check calls at most 1% of the smishing messages "verified" (gateway and person-labelled together). | The second outside test's mark (F7): 0 of 200 there, 0 of 300 in the first outside test, 4 of 754 in the confirmation run. |
| G9 | Asked twice, v3.3 gives the same outcome for at least 90% of the repeated messages. | The mark of both earlier outside tests. |

There is no mark on the share of person-labelled spam that is cleared. Whether an advert from a real company is spam or a legitimate message depends on whether the recipient was its customer, which neither the person nor the detector can see. The share is reported for all systems.

**How the result will be read.**

- "The sender check with short links followed clears more legitimate messages than v3.1 at no cost in safety" will be said only if G1 is met and none of G3, G4, G5, G6, G7 and G8 is failed. If one of G5, G6 and G7 could not be decided because its group had fewer than 30 messages, the report says so next to the claim.
- If no safety mark is failed but G1 is not met, the result is: no demonstrated gain on messages a person labelled.
- If G3, G4, G5, G6, G7 or G8 is failed, the result is: the check is not safe as built.
- What following short links adds to v3.2b is reported with its own paired test and has no mark. In development it was 5 messages of 103 (p = 0.06), so this test is not expected to settle it.

**The second outside test on the person's labels.** The 103 legitimate messages of that test are on the same sheet. The report will say how many of them the person labelled legitimate, spam, smishing and "not sure", and how many of each v3.1 and v3.2b had cleared. No mark is attached. v3.3's count on those messages is a development figure.

## Cost and limits

- Two model calls per message (facts, judgement), 100 repeated judgements, one lookup per organisation name not looked up before and one per organisation and domain pair not looked up before: 960 calls plus the lookups. At the rates measured so far that is about $2.75, and about $3.40 with an allowance of $0.0015 per message for the lookups.
- $52.44 has been spent. The frozen configuration's cap is $55. On 2026-12-12 the user stated that $9.20 more may be spent, which was $61.57 in total (`DEVIATIONS.md`, entry 34). The frozen configuration is not edited; this run sets its own cap in code: it may spend at most $4.50 and never pass $61.57. It does not start unless the estimate is at most $3.90, because the meter sets aside the worst case of the calls in flight.
- Link requests go only to public shorteners, as described above. The answers this test obtains are kept in its own file as they come, with the time each was obtained, and their hash is written into the result. A run that stops part-way asks only about the links it has no answer for. The analysis can be redone from that file without the network, and a replay with answers missing never replaces a complete result.
- A shortener's certificate is always checked, against the `certifi` list of root certificates (the list the development answers were obtained with). The run does not start if that list is not installed.
- The paid pass runs once. If more than 1% of the messages, or more than 2% of either kind of lookup, come back without a usable answer, or if more than 2% of the short links could not be asked because of a fault on the way to the shortener, the result is marked incomplete and only what is missing is retried.

## Order of work

1. This plan, the code and the list of messages are committed and frozen (`detector.outside3.freeze write`) before any label exists.
2. The person fills in the sheet. `py -m detector.outside3.sheet read <file>` checks it and stores the labels.
3. `py -m detector.outside3.run --run`: the paid pass and the link requests, once.
4. The report.
