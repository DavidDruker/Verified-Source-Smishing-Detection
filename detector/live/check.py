"""v3.3 (development): v3.2b's sender check, with shortened links followed through their shortener.

v3.2b cannot check a message whose link is a public short link, because the
link does not show where it goes. Here the shortener's own answer
(``resolve.py``) fills that in, and the destination is then treated exactly as
if it had been written in the message: on the organisation's list, confirmed by
a pair lookup, or elsewhere. Nothing else changes. With no stored answers these
functions give v3.2b's result for every message (a test holds that).

One case is stricter than v3.2b. When a public shortener is itself on the
organisation's list (the model may list goo.gl for Google), v3.2b takes the
link as the organisation's own. But anyone can make a link on a public
shortener, so here such a link is judged by where it leads whenever the
shortener says where. v3.2b's reading is kept only when there is nothing to
go on: the link was not asked about, could not be asked, or is dead. When the
shortener answers with something that is not a destination (a page of its own,
an unreadable address, a chain that is too long), the message is "not
checked", because the maker of a link can cause those answers on purpose.
"""

from __future__ import annotations

from .. import rules as rules_mod
from ..dev import sender
from ..llm_run import Processed
from . import resolve

NOT_ASKED = "not asked"
NOTHING_TO_GO_ON = (NOT_ASKED, resolve.ERROR, resolve.DEAD)  # outcomes after which v3.2b's reading of a listed shortener is kept


def short_links(processed: list[Processed]) -> list[str]:
    """Every public short link in the messages whose end point is not already known. Reads no label."""

    out = []
    for p in processed:
        for url, link in sender.checked_links(p):
            domain, _ = rules_mod.destination(url, link)
            if domain is None and url.is_shortener:
                out.append(url.raw)
    return out


def _destination(url, link, listed: frozenset, answers: dict[str, dict]) -> tuple[str | None, bool, str | None]:
    """``(registered domain or None, the link is an address, outcome of the live check or None)`` for one link."""

    domain, _ = rules_mod.destination(url, link)
    if domain is None and url.is_shortener:
        answer = answers.get(resolve.normalise(url.raw))
        outcome = answer["outcome"] if answer is not None else NOT_ASKED
        if outcome == resolve.RESOLVED:
            found = answer["destination_registered_domain"]
            return found, found is None, resolve.RESOLVED
        if url.registered_domain in listed and outcome in NOTHING_TO_GO_ON:
            return url.registered_domain, False, None  # a shortener on the organisation's own list, as in v3.2b
        return None, False, outcome
    return domain, bool(domain is None and url.is_ip), None


def pairs_in(processed: list[Processed], lists: dict[str, sender.OrgDomains], answers: dict[str, dict]) -> dict[tuple[str, str], str]:
    """v3.2b's (organisation, domain) pairs, plus one for every short link's destination that is not on its organisation's list."""

    out = dict(sender.pairs_in(processed, lists))
    for p in processed:
        name = p.facts.claimed_org_name if p.facts.available else ""
        if not sender.usable_name(name):
            continue
        org = lists.get(sender.org_key(name))
        listed = org.domains if org is not None else frozenset()
        for url, link in sender.checked_links(p):
            domain, _, outcome = _destination(url, link, listed, answers)
            if outcome == resolve.RESOLVED and domain is not None and domain not in listed:
                out.setdefault((sender.org_key(name), domain), name.strip())
    return out


def state_of(p: Processed, lists: dict[str, sender.OrgDomains], yes: frozenset[tuple[str, str]],
             answers: dict[str, dict]) -> tuple[str, str]:
    """``(state, reason)`` for one message: v3.2b's states, with short links followed."""

    name = p.facts.claimed_org_name if p.facts.available else ""
    if not sender.usable_name(name):
        return sender.NOT_CHECKED, "names no organisation"
    key = sender.org_key(name)
    org = lists.get(key)
    listed = org.domains if org is not None else frozenset()
    links = sender.checked_links(p)
    if not links and not p.det.placeholders.get("url", 0):
        return sender.NOT_CHECKED, "no link"
    unknown = bool(p.det.placeholders.get("url", 0))
    off = False
    for url, link in links:
        domain, address, _ = _destination(url, link, listed, answers)
        if domain is None:
            if address:
                off = True
            else:
                unknown = True
        elif domain not in listed and (key, domain) not in yes:
            off = True
    if off:
        if listed:
            return sender.ELSEWHERE, "a link goes to a domain that is not the organisation's"
        return sender.NOT_CHECKED, "no list of domains for the organisation it names"
    if unknown:
        return sender.NOT_CHECKED, "a link is shortened or redacted, so where it goes is unknown"
    return sender.VERIFIED, "every link goes to a domain of the organisation"
