"""One fixed fold assignment shared by every model that produces out-of-fold output.

Folds are stratified by label and grouped by template family, so two messages
from the same family are never on opposite sides of a split. The assignment is
written once and reused by the TF-IDF model, the transformer, the LLM-feature
subset and the combiner; if any of them drew its own folds, the combiner would
be fitted on features that had seen its training labels.
"""

from __future__ import annotations

import collections
import json

import numpy as np
from sklearn.model_selection import StratifiedGroupKFold

from .corpus import load_pool
from .paths import PACKAGE_ROOT, artifact, sha256_file

N_FOLDS = 5
SEED = 20261209
LABELS = ("ham", "spam", "smishing")
LABEL_INDEX = {label: index for index, label in enumerate(LABELS)}


def assign(pool: list[dict]) -> dict[str, int]:
    y = np.array([LABEL_INDEX[row["label"]] for row in pool])
    groups = np.array([row["family"] for row in pool])
    splitter = StratifiedGroupKFold(n_splits=N_FOLDS, shuffle=True, random_state=SEED)
    folds: dict[str, int] = {}
    for fold, (_, held) in enumerate(splitter.split(np.zeros(len(pool)), y, groups)):
        for index in held:
            folds[pool[index]["uid"]] = fold
    return folds


def build() -> dict:
    pool = load_pool()
    folds = assign(pool)
    path = artifact("models", "folds.json")
    path.write_text(json.dumps(folds, sort_keys=True), encoding="utf-8")
    table = collections.defaultdict(collections.Counter)
    family_folds = collections.defaultdict(set)
    for row in pool:
        table[folds[row["uid"]]][row["label"]] += 1
        family_folds[row["family"]].add(folds[row["uid"]])
    summary = {
        "schema": "detector.folds/1",
        "n_folds": N_FOLDS,
        "seed": SEED,
        "splitter": "sklearn StratifiedGroupKFold(shuffle=True), groups = template family",
        "per_fold": {str(k): dict(table[k]) for k in sorted(table)},
        "families_split_across_folds": sum(len(v) > 1 for v in family_folds.values()),
        "sha256": sha256_file(path),
    }
    (PACKAGE_ROOT / "manifests" / "folds_manifest.json").write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def load() -> dict[str, int]:
    return json.loads(artifact("models", "folds.json").read_text(encoding="utf-8"))


if __name__ == "__main__":
    print(json.dumps(build(), indent=1))
