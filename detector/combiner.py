"""The learned combiner and its thresholds, fitted on training data only.

A multinomial logistic regression over the feature groups. It is cross-fitted
on the shared folds, so every training message gets a probability from a
combiner that did not see it, and the thresholds are read off those
out-of-fold probabilities at a fixed specificity target. The held-out sets play
no part here.

Decision rule
    smishing  if p(smishing) >= t_smishing
    spam      else if p(spam) / (p(spam) + p(ham)) >= t_spam
    ham       otherwise

t_smishing is the lowest threshold at which at most (1 - target) of the
training messages that are not smishing (ham and spam, weighted back to the
pool) are called smishing. t_spam is then the lowest threshold at which at most
(1 - target) of training ham is called anything other than ham.
"""

from __future__ import annotations

import json

import joblib
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from . import features as features_mod
from . import folds as folds_mod
from .paths import artifact, sha256_file

HAM, SPAM, SMISHING = (folds_mod.LABEL_INDEX[name] for name in ("ham", "spam", "smishing"))
SPECIFICITY_TARGETS = (0.95, 0.90, 0.98)  # the first is the primary operating point
HPARAMS = {"C": 1.0, "max_iter": 5000}

VARIANTS = {
    # name: (feature groups, base-model variant, restrict rows to the core pool)
    "full": (("tfidf", "transformer", "judgement", "llm_facts", "det"), "all", False),
    "no_llm": (("tfidf", "transformer", "det"), "all", False),
    "no_transformer": (("tfidf", "judgement", "llm_facts", "det"), "all", False),
    "no_judgement": (("tfidf", "transformer", "llm_facts", "det"), "all", False),
    "no_extended_sources": (("tfidf", "transformer", "judgement", "llm_facts", "det"), "core", True),
}


def _model():
    return make_pipeline(StandardScaler(), LogisticRegression(C=HPARAMS["C"], max_iter=HPARAMS["max_iter"]))


def _fit(X, y, w):
    model = _model()
    model.fit(X, y, logisticregression__sample_weight=w)
    return model


def _proba(model, X) -> np.ndarray:
    """Probabilities in the fixed label order, also when a fold lacks a class."""

    out = np.zeros((len(X), len(folds_mod.LABELS)))
    out[:, model[-1].classes_] = model.predict_proba(X)
    return out


def cross_fit(X: np.ndarray, y: np.ndarray, w: np.ndarray, fold: np.ndarray):
    """Out-of-fold probabilities and the final model fitted on every row."""

    oof = np.zeros((len(y), len(folds_mod.LABELS)))
    for k in sorted(set(fold.tolist())):
        held = fold == k
        oof[held] = _proba(_fit(X[~held], y[~held], w[~held]), X[held])
    return oof, _fit(X, y, w)


def _lowest_threshold(scores: np.ndarray, weights: np.ndarray, allowed_rate: float) -> float:
    """Lowest t such that the weighted share of ``scores >= t`` is at most ``allowed_rate``."""

    if len(scores) == 0:
        return 0.5
    order = np.argsort(-scores)
    sorted_scores, cumulative = scores[order], np.cumsum(weights[order]) / weights.sum()
    # Flagging everything with score >= sorted_scores[i] flags a share cumulative[j], j the last tie of i.
    best = float(np.nextafter(sorted_scores[0], 2.0))  # flag nothing
    for i in range(len(sorted_scores)):
        last_tie = np.searchsorted(-sorted_scores, -sorted_scores[i], side="right") - 1
        if cumulative[last_tie] <= allowed_rate + 1e-12:
            best = float(sorted_scores[i])
        else:
            break
    return best


def spam_score(proba: np.ndarray) -> np.ndarray:
    return proba[:, SPAM] / np.clip(proba[:, SPAM] + proba[:, HAM], 1e-12, None)


def thresholds(oof: np.ndarray, y: np.ndarray, w: np.ndarray, target: float) -> dict:
    not_smishing = y != SMISHING
    t_smishing = _lowest_threshold(oof[not_smishing, SMISHING], w[not_smishing], 1.0 - target)
    ham = y == HAM
    ham_called_smishing = oof[ham, SMISHING] >= t_smishing
    used = float(w[ham][ham_called_smishing].sum() / w[ham].sum()) if ham.any() else 0.0
    # Ham already called smishing uses up part of the allowance; the rest is for ham called spam.
    remaining = ham & ~(oof[:, SMISHING] >= t_smishing)
    budget = max(0.0, (1.0 - target) - used) * w[ham].sum() / max(w[remaining].sum(), 1e-12) if remaining.any() else 0.0
    t_spam = _lowest_threshold(spam_score(oof[remaining]), w[remaining], budget)
    return {"specificity_target": target, "t_smishing": t_smishing, "t_spam": t_spam}


def decide(proba: np.ndarray, t: dict) -> np.ndarray:
    """Label index per row under thresholds ``t``."""

    labels = np.full(len(proba), HAM)
    labels[spam_score(proba) >= t["t_spam"]] = SPAM
    labels[proba[:, SMISHING] >= t["t_smishing"]] = SMISHING
    return labels


def training_summary(oof: np.ndarray, y: np.ndarray, w: np.ndarray, t: dict) -> dict:
    """Weighted out-of-fold performance on the training subset at thresholds ``t``."""

    predicted = decide(oof, t)
    rate = lambda mask, hit: float(w[mask & hit].sum() / w[mask].sum()) if mask.any() else None
    return {
        "smishing_recall": rate(y == SMISHING, predicted == SMISHING),
        "non_smishing_called_smishing": rate(y != SMISHING, predicted == SMISHING),
        "ham_kept_as_ham": rate(y == HAM, predicted == HAM),
        "spam_called_spam": rate(y == SPAM, predicted == SPAM),
        "spam_called_smishing": rate(y == SPAM, predicted == SMISHING),
        "malicious_recall_binary_view": rate(y != HAM, predicted != HAM),
    }


def fit_all(X: np.ndarray, y: np.ndarray, w: np.ndarray, fold: np.ndarray, core_mask: np.ndarray,
            X_core: np.ndarray | None, tag: str) -> dict:
    """Fit every variant, write models and thresholds, return the summary that goes in the manifest."""

    summary = {}
    directory = artifact("combiner", tag, ".keep").parent
    for name, (groups, base_variant, core_only) in VARIANTS.items():
        columns = features_mod.columns(groups)
        if core_only:
            if X_core is None:
                continue
            rows = core_mask
            Xv, yv, wv, fv = X_core[rows][:, columns], y[rows], w[rows], fold[rows]
        else:
            Xv, yv, wv, fv = X[:, columns], y, w, fold
        oof, final = cross_fit(Xv, yv, wv, fv)
        table = [thresholds(oof, yv, wv, target) for target in SPECIFICITY_TARGETS]
        joblib.dump({"model": final, "columns": columns, "groups": groups, "base_variant": base_variant}, directory / f"{name}.joblib")
        np.save(directory / f"{name}_oof.npy", oof)
        coefficients = final[-1].coef_
        feature_names = [features_mod.names()[c][1] for c in columns]
        summary[name] = {
            "groups": list(groups), "base_variant": base_variant, "n_rows": int(len(yv)),
            "thresholds": table,
            "training_oof": {str(t["specificity_target"]): training_summary(oof, yv, wv, t) for t in table},
            "model_sha256": sha256_file(directory / f"{name}.joblib"),
            "largest_smishing_coefficients": sorted(
                ((feature_names[i], round(float(coefficients[list(final[-1].classes_).index(SMISHING)][i]), 3))
                 for i in range(len(feature_names))), key=lambda item: -abs(item[1]))[:8]
            if SMISHING in final[-1].classes_ else [],
        }
    (directory / "summary.json").write_text(json.dumps(summary, indent=1, sort_keys=True), encoding="utf-8")
    return summary


def load(tag: str, name: str = "full") -> dict:
    return joblib.load(artifact("combiner", tag, f"{name}.joblib"))


def load_summary(tag: str) -> dict:
    return json.loads(artifact("combiner", tag, "summary.json").read_text(encoding="utf-8"))


def predict(bundle: dict, X: np.ndarray) -> np.ndarray:
    return _proba(bundle["model"], X[:, bundle["columns"]])
