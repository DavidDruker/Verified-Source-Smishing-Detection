"""The combiner's input: one row of numbers per message, in named groups.

Groups can be switched off one at a time, which is how the ablations are run.

Only source-robust deterministic features go in. Whether a link is a shortener,
an IP address or a look-alike can only be computed when the link is readable,
and in this corpus readability follows the source (IMC25 links are redacted),
so a learned model would read those features as "which dataset is this". They
are used by the rules, in code, and are deliberately absent here. A redacted
link counts as a link, a redacted number as a number.
"""

from __future__ import annotations

import math

import numpy as np

from . import folds as folds_mod
from .facts.llm_facts import ACTIONS, RELATIONSHIP_KINDS
from .llm_run import Processed
from .paths import artifact

GROUPS = ("tfidf", "transformer", "judgement", "llm_facts", "det")
_EPS = 0.01


def names() -> list[tuple[str, str]]:
    """``(group, feature name)`` for every column, in order."""

    out = [("tfidf", f"tfidf_logp_{label}") for label in folds_mod.LABELS]
    out += [("transformer", f"transformer_logp_{label}") for label in folds_mod.LABELS]
    out += [("judgement", name) for name in ("judge_available", "judge_log_p_phishing", "judge_log_p_spam", "judge_log_p_legitimate")]
    out += [("llm_facts", "facts_available"), ("llm_facts", "facts_claimed_org"), ("llm_facts", "facts_claimed_org_in_registry")]
    out += [("llm_facts", f"facts_action_{action}") for action in ACTIONS]
    out += [("llm_facts", f"facts_{name}") for name in ("threat_or_urgency", "prize_or_reward", "bulk_promo", "opt_out")]
    out += [("llm_facts", f"facts_rel_{kind}") for kind in RELATIONSHIP_KINDS]
    out += [("det", name) for name in ("det_has_link", "det_n_links", "det_has_phone", "det_has_email", "det_log_chars",
                                       "det_upper_ratio", "det_exclamations", "det_has_currency")]
    return out


def row(processed: Processed, tfidf_logp, transformer_logp, registry) -> list[float]:
    det, facts, judgement = processed.det, processed.facts, processed.judgement
    values = [float(v) for v in tfidf_logp] + [float(v) for v in transformer_logp]
    if judgement.available:
        values += [1.0, math.log(judgement.p_phishing + _EPS), math.log(judgement.p_spam + _EPS), math.log(judgement.p_legitimate + _EPS)]
    else:  # no judgement: a flat, uninformative reading, flagged as unavailable
        values += [0.0] + [math.log(1 / 3 + _EPS)] * 3
    in_registry = bool(facts.claimed_org_name) and registry.resolve(facts.claimed_org_name) is not None
    values += [float(facts.available), float(bool(facts.claimed_org_name)), float(in_registry)]
    values += [float(facts.has_action(action)) for action in ACTIONS]
    values += [float(bool(getattr(facts, name))) for name in ("threat_or_urgency", "prize_or_reward", "bulk_promo", "opt_out")]
    values += [float(bool(facts.relationship.get(kind))) for kind in RELATIONSHIP_KINDS]
    n_links = len(det.urls) + det.placeholders.get("url", 0)
    values += [
        float(n_links > 0), float(min(n_links, 3)),
        float(bool(det.phones) or det.placeholders.get("phone", 0) > 0),
        float(bool(det.emails) or det.placeholders.get("email", 0) > 0),
        math.log(max(det.stats.get("chars", 1), 1)),
        float(det.stats.get("upper_ratio", 0.0)),
        float(min(det.stats.get("exclamations", 0), 5)),
        float(det.stats.get("has_currency", False)),
    ]
    return values


def matrix(processed: list[Processed], tfidf_logp: np.ndarray, transformer_logp: np.ndarray, registry) -> np.ndarray:
    return np.array([row(p, tfidf_logp[i], transformer_logp[i], registry) for i, p in enumerate(processed)], dtype=np.float64)


def columns(groups: tuple[str, ...]) -> list[int]:
    return [index for index, (group, _) in enumerate(names()) if group in groups]


def oof_scores(model: str, variant: str, uids: list[str]) -> np.ndarray:
    """Out-of-fold log-probabilities of a base model for the given training uids."""

    import json

    directory = artifact("models", model, variant, ".keep").parent
    order = {uid: index for index, uid in enumerate(json.loads((directory / "uids.json").read_text(encoding="utf-8")))}
    scores = np.load(directory / "oof_logp.npy")
    return scores[[order[uid] for uid in uids]]
