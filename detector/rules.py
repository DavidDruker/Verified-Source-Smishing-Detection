"""Four rules, written in code. Each one cites the facts it used.

1. official_channel       the organisation the message claims is in the registry,
                          every link ends on one of its reviewed domains, and the
                          sender matches when a sender is known.
2. policy_contradiction   a reviewed, current policy says the organisation never
                          asks for X by text, and the message asks for X.
3. lookalike_domain       a link imitates a registry organisation's domain.
4. sent_elsewhere         the message asks for credentials or payment in the name
                          of a registry organisation, and a link ends on a domain
                          that is known and is not that organisation's.

An unresolved fact never fires a rule. A rule that could not be decided says
which fact was missing in ``unresolved``; it does not guess. Rule 1 does not add
a "no impersonation found" field anywhere: when it fires, the question is simply
not asked.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from .facts.deterministic import DeterministicFacts
from .facts.llm_facts import LLMFacts
from .facts.links import LinkEvidence
from .facts.urls import UrlFact
from .registry import Organization, Registry

RULES = ("official_channel", "policy_contradiction", "lookalike_domain", "sent_elsewhere")
CONTRADICTION_RULES = RULES[1:]

VERDICT_CONTRADICTS = "contradicts official policy"
VERDICT_MATCHES = "matches official channels"
VERDICT_UNVERIFIED = "can't verify"


@dataclass
class Citation:
    kind: str  # quote | link | registry | policy | sender
    text: str  # human-readable, built only from stored facts
    data: dict = field(default_factory=dict)


@dataclass
class RuleResult:
    rule: str
    fired: bool = False
    statement: str = ""
    citations: list[Citation] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return asdict(self)


def claimed_organization(llm: LLMFacts, registry: Registry) -> tuple[Organization | None, str]:
    """The registry organisation the message claims, and why not when there is none."""

    if not llm.available:
        return None, "claimed organisation: model facts unavailable"
    if not llm.claimed_org_name:
        return None, "claimed organisation: none stated with a literal quote"
    org = registry.resolve(llm.claimed_org_name)
    if org is None:
        return None, "claimed organisation: not in the registry"
    # The name the model gave must be backed by the text it quoted, not by its own inference.
    in_quote = any(found.canonical_name == org.canonical_name for found, _, _ in registry.mentions(llm.claimed_org_quote))
    if not in_quote and registry.resolve(llm.claimed_org_quote) is not org:
        return None, "claimed organisation: the quoted text does not name it"
    return org, ""


def destination(url: UrlFact, link: LinkEvidence) -> tuple[str | None, str]:
    """The registered domain a link sends the reader to, or (None, reason) when that is unknown."""

    if link.final_known and link.final_registered_domain:
        return link.final_registered_domain, ""
    if link.final_known:
        return None, f"{url.raw}: the recorded end point has no registered domain"
    if url.is_ip:
        return None, f"{url.raw}: an address, not a domain"
    if url.is_shortener:
        return None, f"{url.raw}: a shortened link whose end point was not collected"
    return url.registered_domain, ""


def _link_citation(url: UrlFact, link: LinkEvidence, domain: str | None) -> Citation:
    seen = f"ends on {domain}" if link.final_known else f"written domain {domain}; end point not collected"
    return Citation("link", f"link {url.raw!r}: {seen} (outcome: {link.outcome})",
                    {"url": url.raw, "registered_domain": url.registered_domain, "destination": domain,
                     "outcome": link.outcome, "final_known": link.final_known})


def rule_official_channel(det: DeterministicFacts, llm: LLMFacts, registry: Registry) -> RuleResult:
    result = RuleResult("official_channel")
    org, why = claimed_organization(llm, registry)
    if org is None:
        result.unresolved.append(why)
        return result
    if det.placeholders.get("url", 0):
        result.unresolved.append("a link was redacted from the message, so its destination is unknown")
    if not det.urls and not result.unresolved:
        result.unresolved.append("no link in the message, so there is no channel to check")
    citations = [Citation("quote", f"claims to be from {org.canonical_name}: {llm.claimed_org_quote!r}",
                          {"organization": org.canonical_name, "quote": llm.claimed_org_quote})]
    all_official = bool(det.urls)
    for url, link in zip(det.urls, det.links):
        domain, unknown = destination(url, link)
        if domain is None:
            result.unresolved.append(unknown)
            all_official = False
            continue
        if domain not in org.official_domains:
            all_official = False
            continue
        citations.append(_link_citation(url, link, domain))
        citations.append(Citation("registry", f"{domain} is a reviewed domain of {org.canonical_name}",
                                  {"organization": org.canonical_name, "domain": domain}))
    if det.sender["known"]:
        if det.sender["value"] in org.official_senders:
            citations.append(Citation("sender", f"sender {det.sender['value']!r} is a reviewed sender of {org.canonical_name}",
                                      {"sender": det.sender["value"]}))
        else:
            result.unresolved.append("sender is known but the registry has no reviewed sender to match it against")
    if all_official and not result.unresolved:
        result.fired = True
        result.statement = f"The message claims {org.canonical_name} and every link ends on a reviewed {org.canonical_name} domain."
        result.citations = citations
    return result


def rule_policy_contradiction(det: DeterministicFacts, llm: LLMFacts, registry: Registry) -> RuleResult:
    result = RuleResult("policy_contradiction")
    org, why = claimed_organization(llm, registry)
    if org is None:
        result.unresolved.append(why)
        return result
    policies = registry.policies_for(org)
    if not policies:
        result.unresolved.append(f"no reviewed policy on file for {org.canonical_name}")
        return result
    for policy in policies:
        if policy.status(registry.as_of) != "current":
            result.unresolved.append(f"policy {policy.id}: review expired (last reviewed {policy.reviewed_at[:10]})")
            continue
        for action in policy.prohibited_actions:
            quotes = llm.actions.get(action) or []
            if not quotes:
                continue
            result.fired = True
            result.statement = (f"{org.canonical_name} states it never asks for this by text, "
                                f"and the message asks for it ({action}).")
            result.citations = [
                Citation("quote", f"claims to be from {org.canonical_name}: {llm.claimed_org_quote!r}",
                         {"organization": org.canonical_name, "quote": llm.claimed_org_quote}),
                Citation("quote", f"asks the reader to {action}: {quotes[0]!r}", {"action": action, "quote": quotes[0]}),
                Citation("policy", f"{org.canonical_name} policy ({policy.source_url}, reviewed {policy.reviewed_at[:10]}): "
                                   f"{policy.excerpt!r}",
                         {"policy_id": policy.id, "source_url": policy.source_url, "reviewed_at": policy.reviewed_at[:10]}),
            ]
            return result
    return result


def rule_lookalike_domain(det: DeterministicFacts, llm: LLMFacts, registry: Registry) -> RuleResult:
    result = RuleResult("lookalike_domain")
    named = {mention["organization"] for mention in det.org_mentions}
    org, _ = claimed_organization(llm, registry)
    if org is not None:
        named.add(org.canonical_name)
    for url, link in zip(det.urls, det.links):
        if url.low_confidence:
            continue
        candidates = [(asdict(hit), url.registered_domain, "has the registered domain") for hit in url.lookalikes]
        if link.final_known and link.final_registered_domain != url.registered_domain:
            # The link was followed and ends somewhere else: the end point is checked too.
            candidates += [(hit, link.final_registered_domain, "ends on") for hit in link.final_lookalikes]
        for hit, domain, wording in candidates:
            if not hit["strong"] and hit["organization"] not in named:
                result.unresolved.append(f"{url.raw}: resembles {hit['organization']} ({hit['kind']}) but the message does not name it")
                continue
            official = next(o for o in registry.organizations if o.canonical_name == hit["organization"]).official_domains
            result.fired = True
            result.statement = f"A link imitates {hit['organization']}'s domain without being it."
            result.citations = [
                Citation("link", f"link {url.raw!r} {wording} {domain}, "
                                 f"which resembles {hit['brand_token']!r} ({hit['kind'].replace('_', ' ')})",
                         {"url": url.raw, "registered_domain": domain, "kind": hit["kind"],
                          "brand_token": hit["brand_token"], "distance": hit["distance"]}),
                Citation("registry", f"{hit['organization']}'s reviewed domain is {', '.join(official)}",
                         {"organization": hit["organization"], "official_domains": list(official)}),
            ]
            return result
    return result


def rule_sent_elsewhere(det: DeterministicFacts, llm: LLMFacts, registry: Registry) -> RuleResult:
    result = RuleResult("sent_elsewhere")
    org, why = claimed_organization(llm, registry)
    if org is None:
        result.unresolved.append(why)
        return result
    asked = [(action, llm.actions[action][0]) for action in ("credentials", "pay") if llm.actions.get(action)]
    if not asked:
        return result
    elsewhere: list[tuple[UrlFact, LinkEvidence, str]] = []
    for url, link in zip(det.urls, det.links):
        if url.low_confidence:
            continue
        domain, unknown = destination(url, link)
        if domain is None:
            result.unresolved.append(unknown)
            continue
        if domain in org.official_domains:
            return result  # at least one link is the organisation's own: not "sent elsewhere"
        if domain in org.affiliated_domains:
            result.unresolved.append(f"{domain}: possibly {org.canonical_name}'s, not reviewed")
            continue
        elsewhere.append((url, link, domain))
    if det.placeholders.get("url", 0):
        result.unresolved.append("a link was redacted from the message, so its destination is unknown")
    if elsewhere and not any("not reviewed" in note for note in result.unresolved):
        url, link, domain = elsewhere[0]
        action, quote = asked[0]
        result.fired = True
        result.statement = (f"The message asks for {'payment' if action == 'pay' else 'credentials'} in "
                            f"{org.canonical_name}'s name, and the link leads to {domain}, which is not a {org.canonical_name} domain.")
        result.citations = [
            Citation("quote", f"claims to be from {org.canonical_name}: {llm.claimed_org_quote!r}",
                     {"organization": org.canonical_name, "quote": llm.claimed_org_quote}),
            Citation("quote", f"asks the reader to {action}: {quote!r}", {"action": action, "quote": quote}),
            _link_citation(url, link, domain),
            Citation("registry", f"{org.canonical_name}'s reviewed domain is {', '.join(org.official_domains)}",
                     {"organization": org.canonical_name, "official_domains": list(org.official_domains)}),
        ]
    return result


def evaluate(det: DeterministicFacts, llm: LLMFacts, registry: Registry) -> list[RuleResult]:
    return [
        rule_official_channel(det, llm, registry),
        rule_policy_contradiction(det, llm, registry),
        rule_lookalike_domain(det, llm, registry),
        rule_sent_elsewhere(det, llm, registry),
    ]


def staff_verdict(results: list[RuleResult]) -> tuple[str, list[RuleResult]]:
    """The staff verdict and the rule results that support it.

    The verdict is never "safe". When the official-channel rule and a
    contradiction rule both fire, the evidence conflicts and the verdict is
    "can't verify", with both sides cited.
    """

    official = [r for r in results if r.fired and r.rule == "official_channel"]
    contradiction = [r for r in results if r.fired and r.rule in CONTRADICTION_RULES]
    if contradiction and not official:
        return VERDICT_CONTRADICTS, contradiction
    if official and not contradiction:
        return VERDICT_MATCHES, official
    return VERDICT_UNVERIFIED, official + contradiction
