"""TF-IDF + logistic regression: the plain text baseline, three classes.

Reads ``textnorm.model_view`` text like the transformer, on the same folds, so
the two are comparable and neither can use a raw link or an anonymisation tag.
Out-of-fold log-probabilities feed the combiner; the final fit is the baseline
that is evaluated on the held-out sets after the freeze.

Run:  py -m detector.models.tfidf
"""

from __future__ import annotations

import json

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline

from .. import folds as folds_mod
from ..corpus import load_pool
from ..paths import artifact, sha256_file
from ..textnorm import model_view

HPARAMS = {
    "word_ngram": [1, 2],
    "char_ngram": [3, 5],
    "min_df": 2,
    "sublinear_tf": True,
    "C": 10.0,
    "class_weight": "balanced",
    "max_iter": 2000,
}


def make_pipeline() -> Pipeline:
    features = FeatureUnion([
        ("word", TfidfVectorizer(preprocessor=model_view, analyzer="word", token_pattern=r"(?u)\b\w+\b|[$£€₹¥!?]",
                                 lowercase=True, ngram_range=tuple(HPARAMS["word_ngram"]), min_df=HPARAMS["min_df"],
                                 sublinear_tf=HPARAMS["sublinear_tf"])),
        ("char", TfidfVectorizer(preprocessor=model_view, analyzer="char_wb", lowercase=True,
                                 ngram_range=tuple(HPARAMS["char_ngram"]), min_df=HPARAMS["min_df"],
                                 sublinear_tf=HPARAMS["sublinear_tf"])),
    ])
    classifier = LogisticRegression(C=HPARAMS["C"], class_weight=HPARAMS["class_weight"], max_iter=HPARAMS["max_iter"])
    return Pipeline([("features", features), ("classifier", classifier)])


def _log_proba(model: Pipeline, texts: list[str]) -> np.ndarray:
    return np.log(np.clip(model.predict_proba(texts), 1e-9, 1.0)).astype(np.float32)


def run_variant(variant: str) -> dict:
    pool = load_pool()
    if variant == "core":
        pool = [row for row in pool if row["in_core_ablation"]]
    fold_of = folds_mod.load()
    texts = [row["text"] for row in pool]
    y = np.array([folds_mod.LABEL_INDEX[row["label"]] for row in pool])
    fold = np.array([fold_of[row["uid"]] for row in pool])
    out_dir = artifact("models", "tfidf", variant, ".keep").parent

    oof = np.zeros((len(pool), len(folds_mod.LABELS)), dtype=np.float32)
    for k in range(folds_mod.N_FOLDS):
        train_idx, held_idx = np.nonzero(fold != k)[0], np.nonzero(fold == k)[0]
        model = make_pipeline().fit([texts[i] for i in train_idx], y[train_idx])
        oof[held_idx] = _log_proba(model, [texts[i] for i in held_idx])
    final = make_pipeline().fit(texts, y)
    np.save(out_dir / "oof_logp.npy", oof)
    (out_dir / "uids.json").write_text(json.dumps([row["uid"] for row in pool]), encoding="utf-8")
    joblib.dump(final, out_dir / "final.joblib")

    predicted = oof.argmax(axis=1)
    per_class = {label: float((predicted[y == index] == index).mean()) for label, index in folds_mod.LABEL_INDEX.items()}
    record = {
        "variant": variant, "hparams": HPARAMS, "n": len(pool),
        "oof_accuracy": float((predicted == y).mean()), "oof_recall_per_class": per_class,
        "oof_logp_sha256": sha256_file(out_dir / "oof_logp.npy"),
        "final_model_sha256": sha256_file(out_dir / "final.joblib"),
    }
    (out_dir / "record.json").write_text(json.dumps(record, indent=1, sort_keys=True), encoding="utf-8")
    return record


def load_final(variant: str = "all"):
    model = joblib.load(artifact("models", "tfidf", variant, "final.joblib"))
    return lambda texts: _log_proba(model, list(texts))


if __name__ == "__main__":
    for name in ("all", "core"):
        print(json.dumps(run_variant(name), indent=1, sort_keys=True))
