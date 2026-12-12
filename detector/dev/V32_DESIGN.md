# v3.2 (development): the sender's own domains as evidence

Written on 2026-12-11, before the first lookup call. This is a development design, not a pre-registered test: every set it is scored on has already been seen.

## Why

On the 283, adopted P0 clears 27 of the 34 legitimate messages and misses 2 malicious ones. v3.1 clears 18 and misses none. Moving v3.1's bar reaches P0's level (26 cleared, 2 missed at 16%) but does not pass it, and costs safety on the other sets. A single number for the model's doubt is not enough.

What the model cannot do from the text is check where a link goes. In the external test it read 171 of 214 legitimate messages as legitimate and still left a median doubt of 8%. The frozen registry holds too few organisations to help: none of the 34 legitimate messages in the 283 names one of them.

## The rule

Fixed before any call. It has no tuned number.

1. **A list of each organisation's own domains.** For every organisation a message names (from the model's facts, backed by a literal quote), take the frozen registry's reviewed domains if it is there. Otherwise ask the model once, showing it **only the organisation's name, never the message**, for the domains that organisation itself operates, including short-link domains it owns. An unrecognised or ambiguous name gets no list. A name that itself contains a domain gets no list.
2. **One of three states per message.**
   - *verified*: it names an organisation with a list, shows at least one link, no link is redacted, and every link goes to a domain on the list.
   - *elsewhere*: it names an organisation with a list, and at least one link goes to a plain domain or an address that is not on the list.
   - *not checked*: anything else (no organisation, no list, a shortened or redacted link, no link).

   A bare "word.word" that may not be a link at all (the frozen link reader marks it low confidence) is left out, as the frozen rules leave it out. Where the earlier study recorded where a link ended (the 283 only), that end point is the domain checked.
3. **The decision.** v3.1 is unchanged except for a message the model read as legitimate:
   - *verified*: cleared, whatever the doubt.
   - *elsewhere*: second look, whatever the doubt.
   - *not checked*: cleared only under the frozen 6% bar.

Because the model lists the domains without seeing the message, nothing written in a message can add a domain to the list.

## What is reported

- On the 283 (the matched 267): legitimate cleared and malicious cleared for adopted P0, adopted P1, v3.1 and v3.2, and v3.2 against P0 by exact McNemar.
- On the transfer 209, the confirmation run's fresh messages and the external test: the same counts for v3.1 and v3.2.
- The state by label in every set.
- Two variants, for sensitivity only: *verified* loosens but *elsewhere* does not hold; *verified* clears only under 21% doubt.
- A check of a sample of the model's lists against public sources.

## Limits known in advance

- A list from a model's memory is not first-party evidence. It can be wrong or out of date.
- Spam from a real business that links to its own site will be *verified*. If the model also reads it as legitimate it is cleared, and the binary view counts that as a miss.
- Every figure is a development figure. Confirming v3.2 needs legitimate messages with links that have not been used.

## v3.2b: asking about one organisation and one domain (added 2026-12-11, after v3.2's result, before any pair lookup)

### Why

v3.2's lists turned out too short. Asked for an organisation's domains from the name alone, the model gives the main site and little else. Legitimate messages then land in *elsewhere* because their link uses the organisation's own short-link domain or country site, which the list lacks. On the outside messages 51 of 214 legitimate messages are *elsewhere* and 28 name an organisation with no list.

### The rule

Fixed before any pair lookup. It has no tuned number.

1. **Pairs.** For every message that names an organisation and shows a link to a plain domain that is not already on that organisation's list, the pair (organisation name, registered domain) is looked up once. The model is shown **the name and the domain and nothing else**, and answers *yes*, *no* or *unknown* to "does this organisation itself operate this domain". Only *yes* counts. Links through a public shortener, links to an address and redacted links are not looked up: where they go is unknown.
2. **State.** A domain is the organisation's own when it is on the list or its pair was answered *yes*. *Verified* and *elsewhere* are then decided as in v3.2. An organisation with no list can now be *verified*, when every link's pair is *yes*; otherwise it stays *not checked*.
3. **Decision.** Unchanged from v3.2.

### The control

The pair lookup is shown a domain taken from the message, so a look-alike domain could in principle be answered *yes*. The messages labelled smishing and spam are the control: every one of their pairs is looked up by the same rule, and the report counts how many malicious messages become *verified*. The pairs are collected without reading any label.

### What is reported

The same tables as for v3.2, for "v3.2b" and for "v3.2b, verified under 21% doubt", and the pair answers by the true label of the message.

## Added after v3.2b's result (2026-12-11): post hoc rows

Two rows in `v32.py` are marked "post hoc". They were added after v3.2b had been scored and are not part of either rule above:
v3.2b with a verified message cleared only under 21% doubt, and a bar of 11% or 16% (in place of the frozen 6%) for every message
the check did not verify. A message whose link goes elsewhere is still held. They show what a higher bar buys and costs; they are
not candidates fixed in advance.

`prior.py` also scores the detector at other bars on the outside messages (`detector_at_other_bars`) and runs adopted P0's prompt
on the detector's own model (`adopted_p0_same_model`). Both were added after the first text-only results had been seen.
