"""The stratified training subset that gets model calls.

Calling the model on all 14,692 training messages would cost several times the
approved budget, so it runs on about 2,500 of them. The subset is drawn by
label and source group, at most one message per template family, with spam and
the hard legitimate messages over-sampled because they are scarce and are where
the detector is weakest. Each sampled row carries a weight (stratum size over
sample size) so that anything fitted on the subset still describes the pool.

Run:  py -m detector.subset
"""

from __future__ import annotations

import collections
import json
import random

from .corpus import load_pool
from .paths import PACKAGE_ROOT, artifact, sha256_file

SEED = 20261209
# stratum -> number of messages to draw
PLAN = {
    "ham/hard": 10_000,  # every hard legitimate message (the stratum is small)
    "ham/other": 800,
    "spam/core": 10_000,  # every spam message outside IMC25 (about 400)
    "spam/imc25": 300,
    "smishing/core": 500,
    "smishing/imc25": 500,
}


def stratum(row: dict) -> str:
    label = row["label"]
    if label == "ham":
        return "ham/hard" if "hard_ham" in row["sources"] else "ham/other"
    return f"{label}/{'core' if row['in_core_ablation'] or set(row['sources']) - {'imc25'} else 'imc25'}"


def draw(pool: list[dict]) -> list[dict]:
    rng = random.Random(SEED)
    by_stratum: dict[str, list[dict]] = collections.defaultdict(list)
    for row in pool:
        by_stratum[stratum(row)].append(row)
    chosen = []
    for name in sorted(by_stratum):
        rows = sorted(by_stratum[name], key=lambda r: r["uid"])
        rng.shuffle(rows)
        picked, families = [], set()
        for row in rows:  # one message per template family first, for variety
            if len(picked) >= PLAN[name]:
                break
            if row["family"] not in families:
                families.add(row["family"])
                picked.append(row)
        for row in rows:  # then fill up if the stratum has fewer families than the quota
            if len(picked) >= PLAN[name]:
                break
            if row not in picked:
                picked.append(row)
        weight = len(rows) / len(picked)
        chosen += [{"uid": row["uid"], "stratum": name, "weight": round(weight, 6)} for row in picked]
    return chosen


def build() -> dict:
    pool = load_pool()
    chosen = draw(pool)
    path = artifact("subset", "train_subset.json")
    path.write_text(json.dumps(chosen, sort_keys=True), encoding="utf-8")
    label_of = {row["uid"]: row["label"] for row in pool}
    sizes = collections.Counter(stratum(row) for row in pool)
    taken = collections.Counter(item["stratum"] for item in chosen)
    summary = {
        "schema": "detector.subset/1", "seed": SEED, "n": len(chosen),
        "by_label": dict(collections.Counter(label_of[item["uid"]] for item in chosen)),
        "strata": {name: {"pool": sizes[name], "sampled": taken[name], "weight": round(sizes[name] / taken[name], 4)}
                   for name in sorted(sizes)},
        "sha256": sha256_file(path),
    }
    (PACKAGE_ROOT / "manifests" / "subset_manifest.json").write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def load() -> list[dict]:
    return json.loads(artifact("subset", "train_subset.json").read_text(encoding="utf-8"))


if __name__ == "__main__":
    print(json.dumps(build(), indent=1))
