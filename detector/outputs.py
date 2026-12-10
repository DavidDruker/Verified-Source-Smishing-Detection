"""The three things the detector hands back for a message.

1. Classification: ham, spam or smishing, with probabilities. It always answers.
2. Staff verdict: "contradicts official policy", "matches official channels" or
   "can't verify". It comes from the rules only and is never "safe".
3. Explanation: a list of statements, each built in code from a stored fact and
   carrying that fact as its support. No sentence is written by a model.

Spam is a separate axis. It never reaches the staff verdict, and it counts as
malicious only in ``collapse``, the binary view kept for comparison with the
earlier paper.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

import numpy as np

from . import combiner as combiner_mod
from . import folds as folds_mod
from . import rules as rules_mod
from .llm_run import Processed

RULE_FLOOR = 0.97  # p(smishing) after a contradiction rule fires
RULE_CEILING = 0.02  # p(smishing) after the official-channel rule fires
HAM, SPAM, SMISHING = combiner_mod.HAM, combiner_mod.SPAM, combiner_mod.SMISHING
JUDGEMENT_TO_LABEL = {"phishing": "smishing", "spam": "spam", "legitimate": "ham"}


def collapse(label: str) -> str:
    """Binary view for comparison with the earlier paper: spam counts as malicious."""

    if label in ("smishing", "spam", "phishing", "malicious"):
        return "malicious"
    if label in ("ham", "legitimate"):
        return "legitimate"
    raise ValueError(f"unknown label {label!r}")


def threat(label: str) -> str:
    """The threat axis: only smishing is a threat; spam is not."""

    return "threat" if label in ("smishing", "phishing") else "no_threat"


def apply_rules(proba: np.ndarray, verdict: str) -> np.ndarray:
    """Move p(smishing) when a rule has decided the threat question; keep the ham:spam ratio."""

    p = np.array(proba, dtype=np.float64)
    if verdict == rules_mod.VERDICT_CONTRADICTS:
        target = max(p[SMISHING], RULE_FLOOR)
    elif verdict == rules_mod.VERDICT_MATCHES:
        target = min(p[SMISHING], RULE_CEILING)
    else:
        return p
    rest = p[HAM] + p[SPAM]
    scale = (1.0 - target) / rest if rest > 0 else 0.0
    p[HAM], p[SPAM], p[SMISHING] = p[HAM] * scale, p[SPAM] * scale, target
    if rest <= 0:
        p[HAM] = 1.0 - target
    return p


def classify(proba: np.ndarray, thresholds: dict, verdict: str, *, use_rules: bool = True) -> tuple[str, np.ndarray]:
    """Final label and probabilities. A fired rule decides the threat question outright."""

    p = apply_rules(proba, verdict) if use_rules else np.array(proba, dtype=np.float64)
    index = int(combiner_mod.decide(p[None, :], thresholds)[0])
    if use_rules and verdict == rules_mod.VERDICT_CONTRADICTS:
        index = SMISHING
    elif use_rules and verdict == rules_mod.VERDICT_MATCHES and index == SMISHING:
        index = SPAM if combiner_mod.spam_score(p[None, :])[0] >= thresholds["t_spam"] else HAM
    return folds_mod.LABELS[index], p


@dataclass
class Statement:
    text: str
    kind: str  # score | rule | quote | link | registry | policy | sender | unresolved
    support: dict = field(default_factory=dict)


@dataclass
class Decision:
    uid: str
    label: str
    probabilities: dict
    staff_verdict: str
    rules_fired: list[str]
    explanation: list[Statement]

    def as_dict(self) -> dict:
        return asdict(self)


_FACT_WORDING = {
    "threat_or_urgency": "States a penalty or a deadline",
    "prize_or_reward": "Says the reader has won or is owed something",
    "bulk_promo": "Reads as bulk advertising",
    "opt_out": "Gives a way to stop further messages",
}


def explain(processed: Processed, label: str, proba: np.ndarray, verdict: str, supporting: list[rules_mod.RuleResult],
            *, used_rules: bool = True) -> list[Statement]:
    """Assemble the explanation from stored facts only."""

    out = [Statement(
        f"Classified as {label}: p(smishing)={proba[SMISHING]:.2f}, p(spam)={proba[SPAM]:.2f}, p(ham)={proba[HAM]:.2f}.",
        "score", {"probabilities": {name: round(float(proba[i]), 4) for i, name in enumerate(folds_mod.LABELS)}},
    )]
    if used_rules:
        out.append(Statement(f"Staff verdict: {verdict}.", "rule", {"rules": [r.rule for r in supporting]}))
        for result in supporting:
            out.append(Statement(result.statement, "rule", {"rule": result.rule}))
            out += [Statement(citation.text, citation.kind, citation.data) for citation in result.citations]
    facts, det = processed.facts, processed.det
    if facts.claimed_org_quote:
        out.append(Statement(f"Names a sender organisation: {facts.claimed_org_quote!r}.", "quote", {"quote": facts.claimed_org_quote}))
    for action, quotes in facts.actions.items():
        out.append(Statement(f"Asks the reader to {action}: {quotes[0]!r}.", "quote", {"quote": quotes[0]}))
    for name, wording in _FACT_WORDING.items():
        quote = getattr(facts, name)
        if quote:
            out.append(Statement(f"{wording}: {quote!r}.", "quote", {"quote": quote}))
    for kind, quotes in facts.relationship.items():
        out.append(Statement(f"Refers to an existing relationship ({kind.replace('_', ' ')}): {quotes[0]!r}.", "quote", {"quote": quotes[0]}))
    for url, link in zip(det.urls, det.links):
        if url.low_confidence:
            continue
        where = f"ends on {link.final_registered_domain}" if link.final_known and link.final_registered_domain else "end point not checked"
        out.append(Statement(f"Contains the link {url.raw!r} (registered domain {url.registered_domain or 'none'}; {where}).",
                             "link", {"url": url.raw, "registered_domain": url.registered_domain, "outcome": link.outcome}))
    if used_rules and verdict == rules_mod.VERDICT_UNVERIFIED:
        notes = [note for result in processed.rules for note in result.unresolved][:4]
        for note in dict.fromkeys(notes):
            out.append(Statement(f"Could not be checked: {note}.", "unresolved", {}))
    return out


def grounded(statement: Statement, processed: Processed, registry) -> bool | None:
    """Whether a statement's support can be re-checked against the message and the registry.

    Returns None for statements that make no factual claim about the message
    (scores, the verdict line, notes on what could not be checked).
    """

    support, text = statement.support, processed.item.text
    if statement.kind in ("score", "unresolved") or (statement.kind == "rule" and "quote" not in support):
        return None
    if statement.kind == "quote":
        return bool(support.get("quote")) and support["quote"] in text
    if statement.kind == "link":
        return any(url.raw == support.get("url") and (url.start < 0 or url.raw in text) for url in processed.det.urls)
    if statement.kind == "registry":
        org = next((o for o in registry.organizations if o.canonical_name == support.get("organization")), None)
        domains = support.get("official_domains") or [support.get("domain")]
        return org is not None and all(domain in org.official_domains for domain in domains)
    if statement.kind == "policy":
        return any(policy.id == support.get("policy_id") for policy in registry.policies)
    if statement.kind == "sender":
        return processed.det.sender.get("value") == support.get("sender")
    return False


def decide(processed: Processed, proba: np.ndarray, thresholds: dict, *, use_rules: bool = True) -> Decision:
    verdict, supporting = rules_mod.staff_verdict(processed.rules)
    label, adjusted = classify(proba, thresholds, verdict, use_rules=use_rules)
    return Decision(
        uid=processed.item.uid, label=label,
        probabilities={name: round(float(adjusted[i]), 6) for i, name in enumerate(folds_mod.LABELS)},
        staff_verdict=verdict if use_rules else rules_mod.VERDICT_UNVERIFIED,
        rules_fired=[r.rule for r in processed.rules if r.fired] if use_rules else [],
        explanation=explain(processed, label, adjusted, verdict, supporting, used_rules=use_rules),
    )
