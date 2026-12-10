"""Small, pure readings of one processed message that the v3 code shares.

Nothing here calls a model or reads a file. Each function looks only at what
the facts layer and the judgement already produced for the message.
"""

from __future__ import annotations

from ..llm_run import Processed

# Asks that can cost the reader something by themselves. "click", "call" and "reply" are not in this list:
# an ordinary notice asks for them too.
RISKY_ASKS = ("pay", "credentials", "personal_info", "download")

NO_LINK_NO_ASK = "no link, asks nothing"
NO_LINK_PLAIN_ASK = "no link, asks only to call or reply"
NO_LINK_CUE = "no link, but pressure, a prize or a risky ask"
LINK_NO_CUE = "link, no pressure, prize or risky ask"
LINK_CUE = "link with pressure, a prize or a risky ask"
EVIDENCE_KINDS = (NO_LINK_NO_ASK, NO_LINK_PLAIN_ASK, NO_LINK_CUE, LINK_NO_CUE, LINK_CUE)
# The kinds in which the text itself gives a reader nothing to hold against the message.
NOTHING_TO_HOLD = (NO_LINK_NO_ASK, NO_LINK_PLAIN_ASK, LINK_NO_CUE)


def has_readable_link(processed: Processed) -> bool:
    return bool(processed.det.urls)


def has_any_link(processed: Processed) -> bool:
    """A link the message shows, or one the source replaced by a tag before release."""

    return bool(processed.det.urls) or processed.det.placeholders.get("url", 0) > 0


def has_cue(processed: Processed) -> bool:
    """Pressure, a prize, or an ask that can cost the reader something."""

    facts = processed.facts
    return bool(facts.threat_or_urgency) or bool(facts.prize_or_reward) or any(facts.has_action(a) for a in RISKY_ASKS)


def evidence_kind(processed: Processed) -> str:
    """What the text itself offers a reader, from the verified facts. One of ``EVIDENCE_KINDS``."""

    link, cue = has_any_link(processed), has_cue(processed)
    if link:
        return LINK_CUE if cue else LINK_NO_CUE
    if cue:
        return NO_LINK_CUE
    return NO_LINK_PLAIN_ASK if processed.facts.actions else NO_LINK_NO_ASK


def doubt_percent(processed: Processed) -> int | None:
    """How much the model left for "not legitimate", in whole percent. None when it gave no usable answer.

    The model states three percentages. ``judgement.parse`` rescales them to sum
    to one, so this is 100 minus its share for "legitimate", rounded to a whole
    percent so that a threshold compares integers and not floating-point dust.
    """

    judgement = processed.judgement
    if not judgement.available:
        return None
    return int(round((1.0 - judgement.p_legitimate) * 100))


def names_organisation_and_points_somewhere(processed: Processed) -> bool:
    """An organisation is named and the reader is sent to a link or a number.

    Kept for the investigation only. It describes most legitimate notices as
    well as most smishing, so it is not used to decide anything.
    """

    det, facts = processed.det, processed.facts
    channel = has_any_link(processed) or bool(det.phones) or det.placeholders.get("phone", 0) > 0
    return bool(facts.claimed_org_name) and channel and bool(facts.actions)
