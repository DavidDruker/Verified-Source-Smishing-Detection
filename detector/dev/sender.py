"""v3.2 (development): does a message's link go to a domain the named organisation itself operates?

The list of an organisation's domains comes from the frozen registry when the
organisation is in it, and otherwise from one model call that is shown only
the organisation's name. The model never sees the message when it writes the
list, so nothing in a message can put a domain on it. Code then compares.

See ``V32_DESIGN.md`` for the rule. Development only.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .. import psl as psl_mod
from .. import registry as registry_mod
from .. import rules as rules_mod
from ..llm import base as llm_base
from ..llm_run import Processed
from ..v3 import policy, signals

STAGE = "org_domains"
VERIFIED, ELSEWHERE, NOT_CHECKED = "verified", "elsewhere", "not checked"
STATES = (VERIFIED, ELSEWHERE, NOT_CHECKED)

SYSTEM = """You help build a reference list of the web domains that organisations themselves operate.

You are given only the name of an organisation as it was written in a text message. You are not shown the message.

Answer from what you know. List a domain only if you are confident that this organisation itself operates it for its customers: its main websites, and short-link domains that it owns and uses in its own messages. Give registrable domains only, such as "example.com" or "example.co.in": no paths and no subdomains.

If you do not recognise the organisation, if the name could mean several different organisations, or if it is a placeholder and not a name, say so and list no domains. Do not guess. A wrong domain is worse than an empty list."""

SCHEMA = {
    "type": "object",
    "properties": {
        "recognised": {"type": "boolean", "description": "true only if the name identifies one organisation you know"},
        "ambiguous": {"type": "boolean", "description": "true if the name could mean several different organisations"},
        "canonical_name": {"type": "string"},
        "country": {"type": "string", "description": "main country, or empty"},
        "official_domains": {"type": "array", "items": {"type": "string"}},
        "own_shortlink_domains": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["recognised", "ambiguous", "canonical_name", "country", "official_domains", "own_shortlink_domains"],
    "additionalProperties": False,
}

PAIR_STAGE = "org_domain_pair"
PAIR_SYSTEM = """You help check whether a web domain belongs to an organisation.

You are given the name of an organisation as it was written in a text message, and one web domain. You are not shown the message.

Answer from what you know. Say "yes" only if you are confident that this organisation itself operates this domain for its customers: one of its own websites, including a country site, or a short-link domain that it owns and uses in its own messages. A domain that merely contains the organisation's name, or resembles one of its domains, is not evidence: fraudsters register look-alike domains. Say "no" if you know the domain belongs to someone else, or is a general service that anyone can use, such as a public link shortener, a form or site builder, or a file host. Say "unknown" if you do not recognise the domain or are not sure. A wrong "yes" is much worse than an "unknown"."""

PAIR_SCHEMA = {
    "type": "object",
    "properties": {
        "operated_by_the_organisation": {"type": "string", "enum": ["yes", "no", "unknown"]},
        "organisation": {"type": "string", "description": "the organisation you take the name to mean, or empty"},
        "what_the_domain_is": {"type": "string", "description": "a few words, or empty when you do not recognise it"},
    },
    "required": ["operated_by_the_organisation", "organisation", "what_the_domain_is"],
    "additionalProperties": False,
}

_DOMAIN_IN_NAME = re.compile(r"[a-z0-9-]+\.[a-z]{2,}", re.IGNORECASE)
_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)


def org_key(name: str) -> str:
    return registry_mod._key(name)


def usable_name(name: str) -> bool:
    """A name worth looking up: not empty, not a placeholder, and not itself a domain."""

    name = (name or "").strip()
    return bool(org_key(name)) and "<" not in name and not _DOMAIN_IN_NAME.search(name)


def build_request(name: str, config: dict) -> llm_base.LLMRequest:
    return llm_base.LLMRequest(stage=STAGE, system=SYSTEM, user=f"<organisation_name>\n{name.strip()}\n</organisation_name>",
                               schema=SCHEMA, schema_name="organisation_domains", max_tokens=2000,
                               effort=config.get("effort", "low"), item_id=org_key(name))


def registered(value: str, suffix_list: psl_mod.PublicSuffixList) -> str | None:
    """The registered domain of something the model wrote as a domain, or None when it is not one."""

    host = _SCHEME.sub("", (value or "").strip().lower())
    host = re.split(r"[/?#\s]", host, maxsplit=1)[0].split("@")[-1].split(":")[0].strip(".")
    if not host or "." not in host or ".." in host:
        return None
    try:
        _, domain, listed = suffix_list.split(psl_mod.to_ascii(host))
    except (UnicodeError, ValueError):
        return None
    return domain if listed and domain else None


@dataclass(frozen=True)
class OrgDomains:
    name: str
    source: str  # "registry" (reviewed) or "model" (its memory, from the name alone)
    domains: frozenset[str] = frozenset()

    @property
    def known(self) -> bool:
        return bool(self.domains)


def parse(name: str, response: llm_base.LLMResponse | None, suffix_list: psl_mod.PublicSuffixList) -> OrgDomains:
    data = response.data if response is not None else None
    if not data or not data.get("recognised") or data.get("ambiguous"):
        return OrgDomains(name, "model")
    found = {registered(value, suffix_list) for value in [*data.get("official_domains", []), *data.get("own_shortlink_domains", [])]}
    return OrgDomains(str(data.get("canonical_name") or name), "model", frozenset(d for d in found if d))


def names_in(processed: list[Processed]) -> dict[str, str]:
    """``{key: first spelling}`` of every organisation the messages name. Reads no label."""

    out: dict[str, str] = {}
    for p in processed:
        name = p.facts.claimed_org_name if p.facts.available else ""
        if usable_name(name):
            out.setdefault(org_key(name), name.strip())
    return out


def requests_for(names: dict[str, str], registry, config: dict) -> dict[str, llm_base.LLMRequest]:
    """One request per organisation the frozen registry does not already hold."""

    return {key: build_request(name, config) for key, name in sorted(names.items()) if registry.resolve(name) is None}


def lists_from(names: dict[str, str], responses: dict[str, llm_base.LLMResponse | None], registry,
               suffix_list: psl_mod.PublicSuffixList) -> dict[str, OrgDomains]:
    out = {}
    for key, name in names.items():
        org = registry.resolve(name)
        if org is not None:
            out[key] = OrgDomains(org.canonical_name, "registry", frozenset(org.official_domains))
        else:
            out[key] = parse(name, responses.get(key), suffix_list)
    return out


def pair_request(name: str, domain: str, config: dict) -> llm_base.LLMRequest:
    user = f"<organisation_name>\n{name.strip()}\n</organisation_name>\n<domain>\n{domain}\n</domain>"
    return llm_base.LLMRequest(stage=PAIR_STAGE, system=PAIR_SYSTEM, user=user, schema=PAIR_SCHEMA, schema_name="organisation_domain_pair",
                               max_tokens=2000, effort=config.get("effort", "low"), item_id=f"{org_key(name)}|{domain}")


def checked_links(p: Processed) -> list[tuple]:
    """The message's links without the bare "word.word" pieces that may not be links at all."""

    return [(url, link) for url, link in zip(p.det.urls, p.det.links) if not url.low_confidence]


def pairs_in(processed: list[Processed], lists: dict[str, OrgDomains]) -> dict[tuple[str, str], str]:
    """``{(organisation key, domain): name as written}`` for every plain-domain link not already on its organisation's list.

    Reads no label. A link whose end point is unknown (public shortener, address, redacted) gives no pair.
    """

    out: dict[tuple[str, str], str] = {}
    for p in processed:
        name = p.facts.claimed_org_name if p.facts.available else ""
        if not usable_name(name):
            continue
        org = lists.get(org_key(name))
        for url, link in checked_links(p):
            domain, _ = rules_mod.destination(url, link)
            if domain is not None and not (org is not None and domain in org.domains):
                out.setdefault((org_key(name), domain), name.strip())
    return out


def pair_answer(response: llm_base.LLMResponse | None) -> str:
    data = response.data if response is not None else None
    answer = (data or {}).get("operated_by_the_organisation")
    return answer if answer in ("yes", "no", "unknown") else "no answer"


def state_of(p: Processed, lists: dict[str, OrgDomains], yes: frozenset[tuple[str, str]] | None = None) -> tuple[str, str]:
    """``(state, reason)`` for one message.

    ``yes`` holds the (organisation key, domain) pairs the pair lookup answered "yes" (v3.2b). With ``yes=None`` this is
    v3.2: only the organisation's list counts.
    """

    if yes is not None:
        return _state_with_pairs(p, lists, yes)

    name = p.facts.claimed_org_name if p.facts.available else ""
    if not usable_name(name):
        return NOT_CHECKED, "names no organisation"
    org = lists.get(org_key(name))
    if org is None or not org.known:
        return NOT_CHECKED, "no list of domains for the organisation it names"
    # A bare "word.word" that may not be a link at all is left out, as the frozen rules leave it out.
    links = [(url, link) for url, link in zip(p.det.urls, p.det.links) if not url.low_confidence]
    if not links and not p.det.placeholders.get("url", 0):
        return NOT_CHECKED, "no link"
    unknown = bool(p.det.placeholders.get("url", 0))
    for url, link in links:
        domain, _ = rules_mod.destination(url, link)
        if domain is None and url.is_shortener and url.registered_domain in org.domains:
            domain = url.registered_domain  # the organisation's own short-link domain
        if domain is None:
            if url.is_ip:
                return ELSEWHERE, "a link goes to an address, not a domain"
            unknown = True
        elif domain not in org.domains:
            return ELSEWHERE, "a link goes to a domain that is not on the organisation's list"
    if unknown:
        return NOT_CHECKED, "a link is shortened or redacted, so where it goes is unknown"
    return VERIFIED, "every link goes to a domain on the organisation's list"


def _state_with_pairs(p: Processed, lists: dict[str, OrgDomains], yes: frozenset[tuple[str, str]]) -> tuple[str, str]:
    name = p.facts.claimed_org_name if p.facts.available else ""
    if not usable_name(name):
        return NOT_CHECKED, "names no organisation"
    key = org_key(name)
    org = lists.get(key)
    listed = org.domains if org is not None else frozenset()
    links = checked_links(p)
    if not links and not p.det.placeholders.get("url", 0):
        return NOT_CHECKED, "no link"
    unknown = bool(p.det.placeholders.get("url", 0))
    off = False
    for url, link in links:
        domain, _ = rules_mod.destination(url, link)
        if domain is None and url.is_shortener and url.registered_domain in listed:
            domain = url.registered_domain
        if domain is None:
            if url.is_ip:
                off = True
            else:
                unknown = True
        elif domain not in listed and (key, domain) not in yes:
            off = True
    if off:
        if listed:
            return ELSEWHERE, "a link goes to a domain that is not the organisation's"
        return NOT_CHECKED, "no list of domains for the organisation it names"
    if unknown:
        return NOT_CHECKED, "a link is shortened or redacted, so where it goes is unknown"
    return VERIFIED, "every link goes to a domain of the organisation"


def decide(p: Processed, state: str, *, clear_below: int, verified_below: int | None = None, hold_elsewhere: bool = True) -> str:
    """v3.1's outcome, changed only for a message the model read as legitimate (see V32_DESIGN.md).

    ``verified_below=None`` clears a verified message whatever the doubt.
    """

    base = policy.decide(p, None, clear_below=clear_below).outcome
    if policy.judgement_label(p) != "ham" or base not in (policy.LEGITIMATE, policy.SECOND_LOOK):
        return base
    if state == VERIFIED:
        doubt = signals.doubt_percent(p)
        return policy.LEGITIMATE if verified_below is None or (doubt is not None and doubt < verified_below) else policy.SECOND_LOOK
    if state == ELSEWHERE and hold_elsewhere:
        return policy.SECOND_LOOK
    return base
