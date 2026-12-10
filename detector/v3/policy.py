"""Who decides, in v3: the model's judgement. Rules can only raise. Classifiers can only ask.

Why (all from the v2 evaluation, ``reports/findings.md``):

- v2 let a learned combiner decide. On the 283 it overruled a correct judgement
  on 24 legitimate messages and labelled 23 of them smishing. Here the
  judgement's label is the label, and no learned threshold sits between them.
- A contradiction rule still makes a message smishing outright; the rules never
  misfired. No rule lowers an outcome: the official-channel rule has never
  fired on real data, so nothing is cleared on its word. If it fires while the
  model reads the message as smishing, a person decides.
- The text classifier survives only as a second opinion. When the judgement
  says legitimate and the second opinion says malicious, the message is neither
  cleared nor labelled malicious: it goes to "second look". That keeps the one
  property v2 had and the model alone lacks (nothing malicious is cleared
  silently) without putting a smishing label on a legitimate message.
- Every explanation opens with what the outcome rests on: a verified fact, the
  model's reading only, or an unresolved disagreement.

v3.1 (after ``investigate``): the second opinion is the model's own doubt.

- The classifier turned out to flag messages by their style. It cannot tell a
  legitimate notice from a malicious one, so it sent nearly every notice to
  second look. In v3.1 it is not consulted.
- The judgement states three percentages. A message the model read as
  legitimate is cleared only when the share it left for "not legitimate" is
  under a bar (``clear_below``, in whole percent). At or over the bar the
  message goes to second look, on "the model's own doubt".
- Passing ``clear_below=None`` gives v3 as it was; nothing else changes.

This module is pure: no model call, no file access.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

import numpy as np

from .. import outputs as outputs_mod
from .. import rules as rules_mod
from ..llm_run import Processed
from . import signals

LEGITIMATE, SECOND_LOOK, SPAM, SMISHING = "legitimate", "second look", "spam", "smishing"
OUTCOMES = (LEGITIMATE, SECOND_LOOK, SPAM, SMISHING)
OUTCOME_WORDING = {
    LEGITIMATE: "cleared as legitimate",
    SECOND_LOOK: "needs a second look",
    SPAM: "flagged as spam",
    SMISHING: "flagged as smishing",
}

BASIS_VERIFIED = "a verified fact"
BASIS_READING = "the model's reading only"
BASIS_DISAGREEMENT = "an unresolved disagreement"
BASIS_CONFLICT = "a verified fact against the model's reading"
BASIS_NO_ANSWER = "no model answer"
BASIS_DOUBT = "the model's own doubt"
BASES = (BASIS_VERIFIED, BASIS_READING, BASIS_DISAGREEMENT, BASIS_CONFLICT, BASIS_NO_ANSWER, BASIS_DOUBT)

# The label words used by the rest of the package (ham / spam / smishing), in a reader's words.
PLAIN = {"ham": "legitimate", "spam": "spam", "smishing": "smishing"}
# Statement kinds that make no factual claim about the message, so there is nothing to re-check.
NON_FACTUAL = ("outcome", "basis", "second_opinion", "score", "unresolved")


@dataclass
class Statement:
    text: str
    kind: str  # outcome | basis | second_opinion | score | rule | quote | link | registry | policy | sender | unresolved
    role: str  # basis: what the outcome rests on; limits: what could not be checked; context: what the message contains
    support: dict = field(default_factory=dict)


@dataclass
class Triage:
    uid: str
    outcome: str  # one of OUTCOMES
    basis: str  # one of BASES
    judgement_label: str | None  # ham / spam / smishing as the model gave it; None when it gave no usable answer
    second_opinion: str | None  # ham / spam / smishing from the text classifier; None when it was not run
    staff_verdict: str
    rules_fired: list[str]
    explanation: list[Statement]
    doubt_percent: int | None = None  # what the model left for "not legitimate"; None when it gave no usable answer
    clear_below: int | None = None  # the bar for clearing, in whole percent; None when the doubt rule is off (v3)

    def as_dict(self) -> dict:
        return asdict(self)


def judgement_label(processed: Processed) -> str | None:
    judgement = processed.judgement
    return outputs_mod.JUDGEMENT_TO_LABEL[judgement.label] if judgement.available else None


def outcome_for(label: str | None, verdict: str, second_opinion: str | None, *, doubt: int | None = None,
                clear_below: int | None = None) -> tuple[str, str]:
    """The outcome and what it rests on. ``label`` is the judgement's ham / spam / smishing, or None.

    ``doubt`` and ``clear_below`` are whole percentages. With ``clear_below`` set, a message read as legitimate is
    cleared only when ``doubt < clear_below``; a missing ``doubt`` is never enough to clear.
    """

    if verdict == rules_mod.VERDICT_CONTRADICTS:
        return SMISHING, BASIS_VERIFIED
    if label is None:
        return SECOND_LOOK, BASIS_NO_ANSWER
    if verdict == rules_mod.VERDICT_MATCHES and label == "smishing":
        return SECOND_LOOK, BASIS_CONFLICT
    if label == "ham":
        if clear_below is not None and (doubt is None or doubt >= clear_below):
            return SECOND_LOOK, BASIS_DOUBT
        if second_opinion in ("spam", "smishing"):
            return SECOND_LOOK, BASIS_DISAGREEMENT
        return LEGITIMATE, BASIS_READING
    return (SMISHING if label == "smishing" else SPAM), BASIS_READING


def _rule_statements(results: list[rules_mod.RuleResult]) -> list[Statement]:
    out = []
    for result in results:
        out.append(Statement(result.statement, "rule", "basis", {"rule": result.rule}))
        out += [Statement(citation.text, citation.kind, "basis", citation.data) for citation in result.citations]
    return out


def _estimate(processed: Processed) -> Statement:
    j = processed.judgement
    return Statement(f"The model's own estimate: phishing {j.p_phishing:.2f}, spam {j.p_spam:.2f}, legitimate {j.p_legitimate:.2f}.",
                     "score", "basis", {"p_phishing": j.p_phishing, "p_spam": j.p_spam, "p_legitimate": j.p_legitimate})


def explain(processed: Processed, outcome: str, basis: str, label: str | None, second_opinion: str | None,
            verdict: str, supporting: list[rules_mod.RuleResult], *, doubt: int | None = None,
            clear_below: int | None = None) -> list[Statement]:
    """The explanation, assembled in code. It opens with the outcome and with what the outcome rests on."""

    out = [Statement(f"Outcome: {OUTCOME_WORDING[outcome]}.", "outcome", "basis", {"outcome": outcome})]
    evidence = " and of the link evidence that was collected" if processed.det.link_evidence_collected else ""
    opinion = Statement("", "second_opinion", "basis", {"second_opinion": second_opinion})

    if basis == BASIS_VERIFIED:
        out.append(Statement("This rests on a verified fact, listed next.", "basis", "basis", {"basis": basis}))
        out += _rule_statements(supporting)
        if label is not None and label != "smishing":
            out.append(Statement(f"The model read the message as {PLAIN[label]}; the verified fact takes precedence.",
                                 "basis", "basis", {"judgement": label}))
    elif basis == BASIS_READING:
        out.append(Statement(f"This rests on the model's reading of the message{evidence} only. "
                             "No claim in the message was verified against the registry.", "basis", "basis", {"basis": basis}))
        out.append(_estimate(processed))
        if outcome == LEGITIMATE and clear_below is not None:
            out.append(Statement(f"The model left {doubt}% for phishing or spam, under the {clear_below}% bar for clearing.",
                                 "score", "basis", {"doubt_percent": doubt, "clear_below": clear_below}))
        if second_opinion is not None:
            if outcome == LEGITIMATE:
                opinion.text = "The text classifier agrees: it scores the message as legitimate."
            elif second_opinion == "ham":
                opinion.text = "The text classifier scores the message as legitimate. A classifier cannot lower an outcome."
            else:
                opinion.text = f"The text classifier scores the message as {PLAIN[second_opinion]}. It does not set the outcome."
            out.append(opinion)
    elif basis == BASIS_DISAGREEMENT:
        out.append(Statement(f"The model read the message{evidence} as legitimate, and the text classifier scores it as "
                             f"{PLAIN[second_opinion]}. Neither is a verified fact, so the message is not cleared and is not "
                             "labelled malicious.", "basis", "basis", {"basis": basis}))
        out.append(_estimate(processed))
    elif basis == BASIS_DOUBT:
        out.append(Statement(f"The model read the message{evidence} as legitimate but left {doubt}% for phishing or spam. "
                             f"A message is cleared only under {clear_below}%, so this one is not cleared and is not labelled "
                             "malicious.", "basis", "basis", {"basis": basis, "doubt_percent": doubt, "clear_below": clear_below}))
        out.append(_estimate(processed))
    elif basis == BASIS_CONFLICT:
        out.append(Statement("A link in the message goes to the named organisation's reviewed domain, but the model read the "
                             "message as smishing. The two conflict, so a person should decide.", "basis", "basis", {"basis": basis}))
        out += _rule_statements(supporting)
        out.append(_estimate(processed))
    else:  # BASIS_NO_ANSWER
        why = processed.judgement.unavailable_reason or "no answer"
        out.append(Statement(f"The model gave no usable answer ({why}), so nothing is cleared.", "basis", "basis", {"basis": basis}))

    limits = "limits" if verdict == rules_mod.VERDICT_UNVERIFIED else "basis"
    out.append(Statement(f"Staff verdict: {verdict}.", "rule", limits, {"rules": [r.rule for r in supporting]}))
    if verdict == rules_mod.VERDICT_UNVERIFIED:
        # Rules that fired on both sides cancel out; they are shown, but they decide nothing.
        out += [Statement(s.text, s.kind, "limits", s.support) for s in _rule_statements(supporting)]
        notes = [note for result in processed.rules for note in result.unresolved][:4]
        out += [Statement(f"Could not be checked: {note}.", "unresolved", "limits") for note in dict.fromkeys(notes)]

    # What the message contains: the same quoted facts and links v2 lists, worded by the frozen module.
    context = outputs_mod.explain(processed, "", np.zeros(3), verdict, [], used_rules=False)[1:]
    out += [Statement(s.text, s.kind, "context", s.support) for s in context]
    return out


def decide(processed: Processed, second_opinion: str | None = None, *, clear_below: int | None = None) -> Triage:
    """The triage of one message.

    ``second_opinion=None`` means the text classifier was not consulted. ``clear_below`` turns on the v3.1 rule: a
    message the model read as legitimate is cleared only when its doubt is under that many percent.
    """

    verdict, supporting = rules_mod.staff_verdict(processed.rules)
    label = judgement_label(processed)
    doubt = signals.doubt_percent(processed)
    outcome, basis = outcome_for(label, verdict, second_opinion, doubt=doubt, clear_below=clear_below)
    return Triage(
        uid=processed.item.uid, outcome=outcome, basis=basis, judgement_label=label, second_opinion=second_opinion,
        staff_verdict=verdict, rules_fired=[r.rule for r in processed.rules if r.fired],
        explanation=explain(processed, outcome, basis, label, second_opinion, verdict, supporting, doubt=doubt,
                            clear_below=clear_below),
        doubt_percent=doubt, clear_below=clear_below,
    )


def grounded(statement: Statement, processed: Processed, registry) -> bool | None:
    """Whether a statement can be re-checked against the message and the registry; None when it claims no fact."""

    if statement.kind in NON_FACTUAL:
        return None
    return outputs_mod.grounded(statement, processed, registry)


def render(triage: Triage) -> str:
    """Plain text for a reader: the outcome, what it rests on, what could not be checked, what the message contains."""

    sections = (("basis", f"{OUTCOME_WORDING[triage.outcome].capitalize()}. Rests on {triage.basis}."),
                ("limits", "Could not be checked"), ("context", "In the message"))
    lines = []
    for role, title in sections:
        rows = [s.text for s in triage.explanation if s.role == role and s.kind != "outcome"]
        if rows:
            lines += [title if role == "basis" else title + ":"] + [f"  - {row}" for row in rows]
    return "\n".join(lines)
