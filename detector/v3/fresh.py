"""Draw the fresh messages for the v3.1 confirmation run. No model call, no label beyond the pool's own.

    py -m detector.v3.fresh

"Fresh" means the language model has never been asked about the message. The
training pool holds 14,692 messages and the model was run on 2,648 of them, so
about 12,000 are left. This draws from those, by label and source, and only
from template families that have no member in the 2,648: nothing that helped
set v3.1's bar can reappear here in another wording.

Strata (one message per template family):

- ``ham/link``         every legitimate message that shows a readable link
- ``ham/smishx``       legitimate messages from the SmishX file, no link
- ``ham/other``        the other legitimate messages, no link
- ``smishing/core``    every smishing message from the sources with intact text
- ``smishing/imc25``   IMC25 smishing
- ``spam/imc25``       IMC25 spam

The pool has no unused spam outside IMC25 and no unused hand-written
legitimate message; those two groups cannot be confirmed here.

A second group is the earlier project's reviewer-dropped transfer candidates
that have no cached answer (see ``investigate``). They are not a test set: the
reviewer excluded them before any prediction.

Writes the uid list to the gitignored ``artifacts/v3/fresh_sample.json`` and a
manifest of counts and a hash to ``manifests/v31_fresh_manifest.json``.
"""

from __future__ import annotations

import collections
import json
import random

from .. import registry as registry_mod
from .. import subset as subset_mod
from ..corpus import load_pool
from ..facts import deterministic as det_mod
from ..paths import PACKAGE_ROOT, artifact, sha256_file
from . import investigate

SEED = 20261210
ALL = 10**9
PLAN = {"ham/link": ALL, "ham/smishx": 200, "ham/other": 400, "smishing/core": ALL, "smishing/imc25": 400, "spam/imc25": 200}
REPEATS = 400  # fresh messages whose judgement is asked a second time, to measure run-to-run change
MANIFEST = PACKAGE_ROOT / "manifests" / "v31_fresh_manifest.json"


def stratum(row: dict, readable_link: bool) -> str:
    base = subset_mod.stratum(row)
    if base.startswith("ham/"):
        if readable_link:
            return "ham/link"
        return "ham/smishx" if row["representative_source"] == "smishx" else "ham/other"
    return base


def draw(pool: list[dict], used_uids: set[str], dropped_keys: set[str], registry) -> tuple[list[dict], dict]:
    """The fresh sample and, per stratum, how many rows were eligible."""

    used_families = {row["family"] for row in pool if row["uid"] in used_uids}
    by_stratum: dict[str, list[dict]] = collections.defaultdict(list)
    for row in pool:
        if row["uid"] in used_uids or row["family"] in used_families or investigate.text_key(row["text"]) in dropped_keys:
            continue
        readable = row["label"] == "ham" and bool(det_mod.extract(row["text"], registry).urls)
        by_stratum[stratum(row, readable)].append(row)
    rng = random.Random(SEED)
    chosen, eligible = [], {}
    for name in sorted(by_stratum):
        rows = sorted(by_stratum[name], key=lambda r: r["uid"])
        rng.shuffle(rows)
        picked, families = [], set()
        for row in rows:
            if len(picked) >= PLAN.get(name, 0):
                break
            if row["family"] not in families:
                families.add(row["family"])
                picked.append(row)
        eligible[name] = len(rows)
        if picked:
            weight = len(rows) / len(picked)
            chosen += [{"uid": row["uid"], "stratum": name, "weight": round(weight, 6), "group": "fresh"} for row in picked]
    return chosen, eligible


def dropped_group(pool: list[dict], used_uids: set[str]) -> list[dict]:
    """Reviewer-dropped transfer candidates that have no cached answer. Text is kept only for those outside the pool."""

    by_key = {investigate.text_key(row["text"]): row for row in pool}
    group = []
    for key, entry in sorted(investigate.reviewer_dropped().items(), key=lambda kv: kv[1]["case_id"]):
        row = by_key.get(key)
        if row is not None and row["uid"] in used_uids:
            continue  # already answered during training; reported by ``investigate``
        record = {"uid": row["uid"] if row is not None else "DROPPED-" + entry["case_id"], "stratum": "reviewer_dropped",
                  "weight": 1.0, "group": "reviewer_dropped", "source_label": entry["label"], "in_pool": row is not None}
        if row is None:
            record["text"] = entry["text"]
        group.append(record)
    return group


def build() -> dict:
    registry = registry_mod.default()
    pool = load_pool()
    used = {entry["uid"] for entry in subset_mod.load()}
    dropped = investigate.reviewer_dropped()
    fresh, eligible = draw(pool, used, set(dropped), registry)
    rng = random.Random(SEED + 1)
    repeat = set(rng.sample([entry["uid"] for entry in fresh], min(REPEATS, len(fresh))))
    for entry in fresh:
        entry["repeat"] = entry["uid"] in repeat
    extra = dropped_group(pool, used)
    sample = fresh + extra
    if len({entry["uid"] for entry in sample}) != len(sample):
        raise SystemExit("a message was drawn twice")
    path = artifact("v3", "fresh_sample.json")
    path.write_text(json.dumps(sample, sort_keys=True, ensure_ascii=False), encoding="utf-8")

    row_of = {row["uid"]: row for row in pool}
    taken = collections.Counter(entry["stratum"] for entry in fresh)
    source = collections.Counter((entry["stratum"], row_of[entry["uid"]]["representative_source"]) for entry in fresh)
    manifest = {
        "schema": "detector.v31_fresh/1", "seed": SEED,
        "rule": "pool rows the model was never asked about, from template families with no member in the training subset; "
                "one message per family",
        "fresh_messages": len(fresh),
        "strata": {name: {"eligible_rows": eligible[name], "sampled": taken[name],
                          "weight": round(eligible[name] / taken[name], 4) if taken[name] else None,
                          "by_source": {src: n for (s, src), n in sorted(source.items()) if s == name}}
                   for name in sorted(eligible)},
        "not_available": {"spam/core": "every spam message outside IMC25 is already in the training subset",
                          "ham/hard": "every hand-written legitimate message is already in the training subset"},
        "repeat_judgement_messages": len(repeat),
        "reviewer_dropped": {"messages": len(extra), "in_pool": sum(entry["in_pool"] for entry in extra),
                             "by_source_label": dict(sorted(collections.Counter(entry["source_label"] for entry in extra).items())),
                             "already_cached_and_left_out": len(dropped) - len(extra)},
        "model_calls_planned": {"facts": len(sample), "judgement": len(sample), "judgement_repeat": len(repeat),
                                "total": 2 * len(sample) + len(repeat)},
        "sha256": sha256_file(path),
    }
    MANIFEST.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return manifest


def load() -> list[dict]:
    return json.loads(artifact("v3", "fresh_sample.json").read_text(encoding="utf-8"))


if __name__ == "__main__":
    print(json.dumps(build(), indent=1))
