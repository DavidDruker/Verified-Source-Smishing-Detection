# Evidence-First Smishing Detector

Can you make an AI text-message scam detector better by making it actually check whether the company being impersonated says what the text claims it says? I built a version that does this, tested it against a reproduction of an existing research system, and got an honest, mostly-inconclusive answer.

## The idea

Most "AI catches scam texts" demos work the same way: feed the message (plus maybe the link it contains) to a language model and ask "is this a scam?" That's roughly what **SmishX**, a 2025 research system from a paper called *"Can You Walk Me Through It?"* (Wang et al., SOUPS 2025), does — and it does it well. But when I read through its code, one gap stood out: when a message claims to be from, say, your bank or a delivery company, the system never actually checks what that bank or delivery company *says about itself*. It searches the web for the brand name and calls it a day.

So I built an extension: alongside everything SmishX already does, this version also tries to look up the real organization's own official guidance ("we will never ask for your password by text," that kind of thing) and checks whether the message matches a known scam pattern. I called the original reproduction **P0** and the extended version **P1**.

## What I actually tested

I reran SmishX's exact pipeline as a baseline (P0), then ran P1 on the same 283 real text messages (34 legit, 133 phishing texts, 116 spam) and compared the two, message by message. I also tested a third version — P0 with just a bug fix (how it represents "I couldn't check this link" to the model) and none of the new lookup features — to figure out which part of P1 was actually doing the work.

## What I found

| | P0 (baseline) | P1 (with lookups) |
|---|---|---|
| Catches scam texts (recall) | 96.6% | 99.1% |
| Leaves real texts alone (specificity) | 67.6% | 73.5% |
| Overall reliability score (MCC, 0–1) | 0.668 | 0.804 |

On paper, P1 wins across the board. But three things kept me from calling that a real win:

- **It's close, but doesn't quite clear the standard bar.** The two systems disagreed on 14 of the 283 messages, and a standard significance test says there's about a 6% chance this exact pattern would show up even if P1 wasn't really better. The usual cutoff for "probably not random" is 5%, so this misses it — but only just. (Correction: an earlier pass of this write-up accidentally compared P0 against an abandoned draft version of P1 instead of the one actually being reported, which made this look like a much bigger 27%-chance coin flip. Fixed now, using the same 267 messages both systems actually completed.)
- **The bug fix alone did most of the work.** The bare-bones version (P0 + bug fix, no lookups) actually beat *both* P0 and full P1 on the two most reliable summary scores. The fancy new evidence-lookup feature — the part I actually set out to test — didn't clearly help on top of that fix, and by a couple of metrics it slightly hurt.
- **The improvement doesn't hold up in every slice of the data.** When I split the 283 messages by how they were collected, the smaller and more carefully-collected batch showed P1 causing *more* false alarms than P0, not fewer. The overall "P1 wins" headline is mostly coming from a larger, less carefully controlled batch of messages added later.

I also had a blinded reviewer (a fresh pass with no access to which system produced which answer) check whether the model's *stated reasons* for each verdict were actually backed up by the evidence it retrieved. Neither P0 nor P1 passed that check on a single one of the 283 cases — every verdict was confident, but every explanation contained at least one claim the evidence didn't actually establish. That's a good reminder that "got the right answer" and "reasoned correctly to get there" aren't the same thing.

## So what's the takeaway?

The honest version: fixing a data-formatting bug measurably improved the detector, and that's a real, useful, low-risk finding. Adding the fancier "check what the company actually says" feature is a good idea that didn't prove itself yet — it needs a bigger, cleaner test to know if it actually helps or if I got a lucky sample. I'd rather report that clearly than round it up to "I built an AI that beats existing scam detectors," which isn't what the data supports.

## What's in this repo

- `Verified-Source_Evidence_Smishing_Detection_Druker.pdf` — the full write-up, with all the stats, caveats, and appendices, written up the way a research paper would be.
- `paper.tex` — the LaTeX source for the write-up above.
- `make_figure.py` / `recall_specificity_clean.pdf` — the script and resulting chart comparing the three system versions (P0, bug-fix-only, P1) on recall and specificity.
- `main_p0_p1_report.md`, `p1_vs_smishx.md`, `case_for_p1.md`, `presentation_set.md` — the working notes and analysis this write-up was built from.
- `main_p0_p1_results.json` — the raw numbers behind every table.
- `Evidence_First_Scam_Message_Companion_Expanded_Research.docx` — an earlier business-side exploration of whether this could be a real consumer product (separate from the technical evaluation above, and a much rougher first pass).

## If I kept going

The next real step isn't more features — it's a cleaner test: a fresh batch of messages the fix wasn't tuned on, more real (not synthetic) examples of legitimate messages to test against, and a second look at exactly why the evidence-lookup feature keeps flagging real messages as scams (a pattern I found: it treats "I couldn't verify this" as if it meant "this is fake," which isn't the same thing).

One thing worth being upfront about: it's tempting to say "with a bigger budget this would clearly prove P1 is better." That's only half true. More data would settle the question — but honestly, in whichever direction turns out to be real, not necessarily in P1's favor. The bare-bones bug-fix version already beat full P1 on the two most reliable scores here, so a bigger test might just as easily confirm that the fancy evidence-lookup feature doesn't help, not that it does. And some of what's shaky about this result isn't a money problem at all: the fix was tuned on the same 283 messages it's being graded on, and the two batches of messages got blended together in a way that hides a reversed result in the smaller, cleaner batch. Those need a redesigned test, not a bigger version of this one. More funding would buy an honest answer — not a guaranteed win.

## Credit where due

Built on top of and evaluated against [SmishX](https://github.com/yizhu-joy/SmishX) (Wang et al., SOUPS 2025, MIT licensed). Scam-text loss figures referenced in the longer write-up come from the FTC, the Canadian Anti-Fraud Centre, and Pew Research.
