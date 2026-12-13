"""Choose the messages a person will label. No model call; no message is read to choose it.

    py -m detector.outside3.sample

Two kinds of message go on the sheet, mixed in one random order so the person
cannot tell them apart:

- ``review/second_test_legit``  the legitimate messages of the second outside test. Their label so far is a
                                model's flag; a person's label lets that test be scored again on checked labels.
- ``new/...``                   messages from the same full Hugging Face file that no model and no design decision
                                has seen. Three groups by the file's own fields: not flagged as phishing; flagged,
                                from a named sender ID; flagged, from any other sender or none.

A new message must be real (not generated), in English, show a readable link,
and share no template family with anything used before: every training-source
row, the 283, the transfer 209, the reviewer-dropped candidates, and every
candidate of the first and the second outside tests. One message is drawn per
family, across the three groups together. The file's flag only sets how many
messages come from each group; the person never sees it.

Some messages appear twice on the sheet, far apart, to measure how often the
person gives the same message the same label.

Writes ``artifacts/labelling/sample.json`` (gitignored: it holds message text)
and ``manifests/outside3_labelling_manifest.json`` (counts and hashes only).
"""

from __future__ import annotations

import collections
import json
import random

from .. import registry as registry_mod
from .. import textnorm
from ..corpus import load_config
from ..external import build as first
from ..outside2 import build as second
from ..outside2 import ingest
from ..paths import PACKAGE_ROOT, artifact, sha256_file

SEED = 20261213
REVIEW = "review/second_test_legit"
UNFLAGGED, FLAGGED_NAMED, FLAGGED_OTHER = "new/unflagged", "new/flagged_named_sender", "new/flagged_other_sender"
PLAN = {UNFLAGGED: 80, FLAGGED_NAMED: 80, FLAGGED_OTHER: 80}  # at most this many families per group
REPEATS = 20  # messages shown a second time
REPEAT_FROM, REPEAT_AFTER = 0.40, 0.60  # a repeat's first showing is in the first 40% of the sheet, its second in the last 40%
UNLABELLED = "unlabelled"
MANIFEST = PACKAGE_ROOT / "manifests" / "outside3_labelling_manifest.json"
SAMPLE = ("labelling", "sample.json")


def group_of(record: dict) -> str | None:
    """The group of a row of the full file by its own fields, or None when it cannot be a candidate. Fail-closed."""

    meta = record["meta"]
    if meta["status"] not in second.REAL_STATUSES:
        return None
    if record["source_label"] == "not_phishing":
        return UNFLAGGED
    if record["source_label"] == "phishing":
        return FLAGGED_NAMED if first.named_sender(meta["sender"]) else FLAGGED_OTHER
    return None


def new_candidates(records: list[dict], registry) -> tuple[list[dict], dict]:
    """Every real row in English with a readable link, one per distinct text."""

    funnel: collections.Counter = collections.Counter()
    by_group: collections.Counter = collections.Counter()
    out, seen = [], set()
    for record in records:
        group = group_of(record)
        if group is None:
            funnel["not_a_real_message_or_flag_unrecognised"] += 1
            continue
        text = record["text"]
        funnel["real_messages"] += 1
        if not first.english(text):
            continue
        funnel["in_english"] += 1
        if not first.readable_link(text, registry):
            continue
        funnel["with_readable_link"] += 1
        key = textnorm.canonical_sha256(text)
        if key in seen:
            continue
        seen.add(key)
        funnel["distinct_texts"] += 1
        by_group[group] += 1
        out.append({"uid": f"X3-hf_full-{record['row']}", "stratum": group, "source": "hf_full", "text": text, "gold": UNLABELLED,
                    "sender": record["meta"]["sender"].strip()})
    return out, {"rows": len(records), **dict(funnel), "distinct_texts_by_group": dict(sorted(by_group.items()))}


def second_test_pool(registry, config: dict, records: list[dict]) -> tuple[dict[str, list[str]], list[dict]]:
    """Rebuild the second outside test's candidates (no model call). Returns everything used before, and its drawn messages."""

    legit, _ = second.new_legit(records, registry)
    anchors, undrawn, consumed = second.first_test_pool(registry, config)
    old = second.carried(undrawn)
    anchors = {**anchors, "first_outside_test": [row["text"] for row in consumed]}
    kept, _ = first.screen(legit + old, anchors, config)
    family = {row["uid"]: "FF" + row["family"][2:] for row in kept}
    drawn = second.load()
    moved = [row["uid"] for row in drawn if family.get(row["uid"]) != row["family"]]
    if moved:
        raise SystemExit(f"the second outside test's families cannot be rebuilt as they were ({len(moved)} of its messages moved); "
                         "nothing is chosen")
    return {**anchors, "second_outside_test": [row["text"] for row in legit + old]}, drawn


def draw(rows: list[dict], plan: dict[str, int] | None = None, seed: int = SEED) -> tuple[list[dict], dict]:
    """One message per family across all groups, in a seeded random order, up to each group's number."""

    plan = PLAN if plan is None else plan
    members = sorted(rows, key=lambda row: row["uid"])
    random.Random(seed).shuffle(members)
    picked, families, taken = [], set(), collections.Counter()
    for row in members:
        if row["family"] in families or taken[row["stratum"]] >= plan.get(row["stratum"], 0):
            continue
        families.add(row["family"])
        taken[row["stratum"]] += 1
        picked.append(row)
    counts = {group: {"eligible_messages": sum(row["stratum"] == group for row in rows),
                      "families_with_a_member": len({row["family"] for row in rows if row["stratum"] == group}),
                      "sampled": taken[group]} for group in sorted(plan)}
    return picked, counts


def order(uids: list[str], repeats: int = REPEATS, seed: int = SEED) -> list[dict]:
    """The rows of the sheet: every message once in a seeded random order, and some a second time much further down."""

    rng = random.Random(seed + 1)
    once = sorted(uids)
    rng.shuffle(once)
    early, late = int(len(once) * REPEAT_FROM), int(len(once) * REPEAT_AFTER)
    again = rng.sample(once[:early], min(repeats, early))
    tail = [(uid, False) for uid in once[late:]] + [(uid, True) for uid in again]
    rng.shuffle(tail)
    rows = [(uid, False) for uid in once[:late]] + tail
    return [{"id": f"M{position:03d}", "uid": uid, "repeat": repeat} for position, (uid, repeat) in enumerate(rows, start=1)]


def build() -> dict:
    registry = registry_mod.default()
    config = load_config()
    downloaded = ingest.summary()
    if ingest.sha256(ingest.FILE) != downloaded["sha256"]:
        raise SystemExit("the downloaded file is not the one that was read by detector.outside2.ingest")
    records = ingest.load()
    anchors, drawn = second_test_pool(registry, config, records)

    sender_of = {f"X2-hf_full-{record['row']}": record["meta"]["sender"].strip() for record in records}
    review = [{"uid": row["uid"], "stratum": REVIEW, "source": row["source"], "text": row["text"], "gold": UNLABELLED,
               "sender": sender_of[row["uid"]]} for row in drawn if row["stratum"] == second.LEGIT]

    candidates, funnel = new_candidates(records, registry)
    kept, dropped = first.screen(candidates, anchors, config)
    for row in kept:
        row["family"] = "LF" + row["family"][2:]
    new, counts = draw(kept)

    messages = review + new
    if len({row["uid"] for row in messages}) != len(messages):
        raise SystemExit("a message was drawn twice")
    sheet = order([row["uid"] for row in messages])
    sample = {"messages": messages, "sheet": sheet}
    path = artifact(*SAMPLE)
    path.write_text(json.dumps(sample, sort_keys=True, ensure_ascii=False), encoding="utf-8")

    manifest = {
        "schema": "detector.outside3_labelling_sample/1", "seed": SEED,
        "file": {key: downloaded[key] for key in ("file", "origin", "licence", "bytes", "sha256", "rows")},
        "rules": {"real": "status is one of " + ", ".join(second.REAL_STATUSES),
                  "groups": "by the file's phishing flag and whether the sender is a named sender ID; the person labelling sees neither "
                            "the flag nor the group",
                  "english": "at least 97% ASCII characters and two different common English function words",
                  "readable_link": "the detector's link finder reports a link it is confident about",
                  "exclusion": f"same message, same template, or Jaccard >= {config['tau_exclude']} on {config['ngram']}-grams of the template, "
                               "against every training-source row, the 283, the transfer 209, the reviewer-dropped candidates and every "
                               "candidate of the first and the second outside tests",
                  "family": f"single linkage at Jaccard >= {config['tau_family']}; one message per family across the three groups",
                  "order": "one seeded random order for all messages; a repeated message is shown first in the first "
                           f"{REPEAT_FROM:.0%} of the sheet and again in the last {1 - REPEAT_AFTER:.0%}"},
        "used_before_texts": {name: len(texts) for name, texts in anchors.items()},
        "review": {REVIEW: len(review)},
        "new": {"funnel": funnel, "dropped_as_used_before": dropped, "eligible_messages": len(kept),
                "eligible_families": len({row["family"] for row in kept}), "groups": counts},
        "messages": len(messages), "shown_twice": sum(row["repeat"] for row in sheet), "sheet_rows": len(sheet),
        "model_calls": 0,
        "sample_sha256": sha256_file(path),
    }
    MANIFEST.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return manifest


def load() -> dict:
    return json.loads(artifact(*SAMPLE).read_text(encoding="utf-8"))


if __name__ == "__main__":
    print(json.dumps(build(), indent=1))
