"""Choose the messages of the third outside test. No model call, no network; no message is read to choose it.

    py -m detector.outside3.build

Two kinds of message:

- ``new/...``         the 240 messages from the full Hugging Face file that a person is labelling
                      (``sample.py`` chose them by rule; nothing has been run on them). Their label will be
                      the person's. The file's own flag only set how many came from each of three groups.
- ``smishing/ncsu``   gateway smishing: one message from every template family that neither the first nor
                      the second outside test drew.

The second outside test's candidates and families are rebuilt from the files
on disk, and the build stops if any of its messages lands in another family
than the one it was drawn from. The new messages were already screened against
every candidate of that test, the leftover smishing included; that is checked
again here.

Writes ``artifacts/outside3/sample.json`` (gitignored: it holds message text)
and ``manifests/outside3_manifest.json`` (counts and hashes only).
"""

from __future__ import annotations

import collections
import json
import random

from .. import registry as registry_mod
from ..corpus import load_config
from ..external import build as first
from ..outside2 import build as second
from ..outside2 import ingest
from ..paths import PACKAGE_ROOT, artifact, sha256_file
from . import sample as labelling

SEED = 20261214
SMISHING = second.SMISHING
NEW_GROUPS = (labelling.UNFLAGGED, labelling.FLAGGED_NAMED, labelling.FLAGGED_OTHER)
MAX_SMISHING = 200  # at most this many families
REPEATS = 100  # messages whose judgement is asked a second time
MANIFEST = PACKAGE_ROOT / "manifests" / "outside3_manifest.json"
SAMPLE = ("outside3", "sample.json")


def leftover_smishing(registry, config: dict, records: list[dict]) -> tuple[list[dict], dict]:
    """The smishing candidates of the second outside test whose family it did not draw. Rebuilt from files; no model call."""

    legit, _ = second.new_legit(records, registry)
    anchors, undrawn, consumed = second.first_test_pool(registry, config)
    old = second.carried(undrawn)
    anchors = {**anchors, "first_outside_test": [row["text"] for row in consumed]}
    kept, _ = first.screen(legit + old, anchors, config)
    for row in kept:
        row["family"] = "FF" + row["family"][2:]
    family = {row["uid"]: row["family"] for row in kept}
    drawn = second.load()
    moved = [row["uid"] for row in drawn if family.get(row["uid"]) != row["family"]]
    if moved:
        raise SystemExit(f"the second outside test's families cannot be rebuilt as they were ({len(moved)} of its messages moved); "
                         "nothing is chosen")
    taken = {row["family"] for row in drawn}
    pool = [row for row in kept if row["stratum"] == SMISHING]
    left = [row for row in pool if row["family"] not in taken]
    return left, {"candidates": len(pool), "families": len({row["family"] for row in pool}),
                  "families_drawn_by_the_second_test": len({row["family"] for row in pool} & taken),
                  "left_messages": len(left), "left_families": len({row["family"] for row in left})}


def draw(rows: list[dict], limit: int = MAX_SMISHING, seed: int = SEED) -> list[dict]:
    """One message per family, in a seeded random order, up to ``limit`` families."""

    members = sorted(rows, key=lambda row: row["uid"])
    random.Random(seed).shuffle(members)
    picked, families = [], set()
    for row in members:
        if len(picked) >= limit:
            break
        if row["family"] not in families:
            families.add(row["family"])
            picked.append(row)
    return picked


def assemble(new: list[dict], smishing: list[dict], repeats: int = REPEATS, seed: int = SEED) -> list[dict]:
    """The test's messages under their own identifiers, with the ones to ask twice marked."""

    rows = [{"uid": row["uid"], "stratum": row["stratum"], "source": row["source"], "text": row["text"], "family": row["family"],
             "gold": labelling.UNLABELLED} for row in new]
    rows += [{"uid": "X3-" + row["uid"].split("-", 1)[1], "stratum": SMISHING, "source": row["source"], "text": row["text"],
              "family": "GF" + row["family"][2:], "gold": "smishing"} for row in smishing]
    if len({row["uid"] for row in rows}) != len(rows):
        raise SystemExit("a message was drawn twice")
    again = set(random.Random(seed + 1).sample(sorted(row["uid"] for row in rows), min(repeats, len(rows))))
    for row in rows:
        row["repeat"] = row["uid"] in again
    return rows


def build() -> dict:
    registry = registry_mod.default()
    config = load_config()
    downloaded = ingest.summary()
    if ingest.sha256(ingest.FILE) != downloaded["sha256"]:
        raise SystemExit("the downloaded file is not the one that was read by detector.outside2.ingest")
    chosen = labelling.load()
    labelling_manifest = json.loads(labelling.MANIFEST.read_text(encoding="utf-8"))
    if sha256_file(artifact(*labelling.SAMPLE)) != labelling_manifest["sample_sha256"]:
        raise SystemExit("the labelling sample is not the one its manifest describes")
    new = [row for row in chosen["messages"] if row["stratum"] in NEW_GROUPS]

    left, pool = leftover_smishing(registry, config, ingest.load())
    smishing = draw(left)
    # The new messages were screened against every candidate of the second test. Check it again against what is drawn here.
    _, dropped = first.screen([dict(row) for row in new], {"smishing_of_this_test": [row["text"] for row in smishing]}, config)
    if dropped:
        raise SystemExit(f"a new message resembles a smishing message of this test ({dropped}); nothing is chosen")

    rows = assemble(new, smishing)
    path = artifact(*SAMPLE)
    path.write_text(json.dumps(rows, sort_keys=True, ensure_ascii=False), encoding="utf-8")
    by_group = collections.Counter(row["stratum"] for row in rows)
    second_manifest = json.loads(second.MANIFEST.read_text(encoding="utf-8"))
    manifest = {
        "schema": "detector.outside3_sample/1", "seed": SEED,
        "files": {"hf_full": {key: downloaded[key] for key in ("file", "origin", "licence", "bytes", "sha256", "rows")},
                  "ncsu": second_manifest["files"]["ncsu"]},
        "rules": {"new": "the messages on the labelling sheet that nothing has used (manifests/outside3_labelling_manifest.json); "
                         "their label is the person's",
                  "smishing": "one message from every template family of the second outside test's smishing candidates that it did "
                              f"not draw, in a seeded random order, at most {MAX_SMISHING} families",
                  "check": f"no new message is the same message, the same template or within Jaccard {config['tau_exclude']} of a "
                           "smishing message of this test"},
        "labelling_sample_sha256": labelling_manifest["sample_sha256"],
        "second_outside_test_smishing_pool": pool,
        "strata": {group: {"sampled": by_group[group]} for group in (*NEW_GROUPS, SMISHING)},
        "messages": len(rows), "repeat_judgement_messages": sum(row["repeat"] for row in rows),
        "model_calls_planned": {"facts": len(rows), "judgement": len(rows), "judgement_repeat": sum(row["repeat"] for row in rows),
                                "organisation_and_pair_lookups": "not known before the facts are read"},
        "sample_sha256": sha256_file(path),
    }
    MANIFEST.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return manifest


def load() -> list[dict]:
    return json.loads(artifact(*SAMPLE).read_text(encoding="utf-8"))


if __name__ == "__main__":
    print(json.dumps(build(), indent=1))
