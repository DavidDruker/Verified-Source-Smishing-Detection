"""Choose the messages of the second outside test. No model call; no label is read beyond each source's own.

    py -m detector.outside2.build

Every rule here is mechanical and is the first outside test's rule
(``external/build.py``), whose functions are used unchanged. No message is
kept or dropped because of how it reads.

Groups (one message per template family):

- ``legit/hf_full``         the full Hugging Face file: a real (not generated) message that arrived from a named
                            sender ID, that the source does not flag as phishing, in English, with a readable link
- ``smishing/ncsu``         gateway smishing from the families the first outside test did not draw
- ``spam/revised_indian``   spam with links from the families the first outside test did not draw

"Not generated" is fail-closed: a row counts as real only when its status is one
of the two values the preview file gives to real messages. A status this code
has not seen is treated as generated.

Nothing that resembles a message used before may enter. On top of the first
test's screen (every training-source row, the 283, the transfer 209, the
reviewer-dropped candidates), a candidate is dropped when it is the same
message, the same template or in the same template family as any candidate of
the first outside test other than the members of its undrawn smishing and spam
families. That removes the 664 messages, everything in their families, and the
preview file's rows.

Writes ``artifacts/external_full/sample.json`` (gitignored: it holds message
text) and ``manifests/outside2_manifest.json`` (counts and hashes only).
"""

from __future__ import annotations

import collections
import json
import random

from .. import registry as registry_mod
from .. import sources, textnorm
from ..corpus import load_config
from ..external import build as first
from ..paths import PACKAGE_ROOT, artifact, sha256_file, source_path
from . import ingest

SEED = 20261212
LEGIT, SMISHING, SPAM = "legit/hf_full", "smishing/ncsu", "spam/revised_indian"
PLAN = {LEGIT: 300, SMISHING: 200, SPAM: 100}  # at most this many families per group
GOLD = {LEGIT: "ham", SMISHING: "smishing", SPAM: "spam"}
REPEATS = 100  # messages whose judgement is asked a second time
REAL_STATUSES = ("auto_not_otp", "success")  # what the preview file calls a message that was not generated
MANIFEST = PACKAGE_ROOT / "manifests" / "outside2_manifest.json"
SAMPLE = ("external_full", "sample.json")


def source_rule(record: dict) -> str:
    """``"passes"``, or why a row of the full file is not a legitimate candidate. Uses the source's own fields only."""

    meta = record["meta"]
    if meta["status"] == "synthetic":
        return "generated"
    if meta["status"] not in REAL_STATUSES:
        return "status_not_in_the_preview_file"
    if record["source_label"] != "not_phishing":
        return "flagged_phishing" if record["source_label"] == "phishing" else "flag_unrecognised"
    if not first.named_sender(meta["sender"]):
        return "no_named_sender"
    return "passes"


def new_legit(records: list[dict], registry) -> tuple[list[dict], dict]:
    """Every row that passes the source rule, the language test and the link test, one per distinct text."""

    by_rule: collections.Counter = collections.Counter()
    funnel: collections.Counter = collections.Counter()
    out, seen = [], set()
    for record in records:
        verdict = source_rule(record)
        by_rule[verdict] += 1
        if verdict != "passes":
            continue
        text = record["text"]
        funnel["by_source_rule"] += 1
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
        out.append({"uid": f"X2-hf_full-{record['row']}", "stratum": LEGIT, "source": "hf_full", "text": text, "gold": GOLD[LEGIT]})
    return out, {"rows": len(records), "source_rule": dict(sorted(by_rule.items())), **dict(funnel)}


def first_test_pool(registry, config: dict) -> tuple[dict[str, list[str]], list[dict], list[dict]]:
    """Rebuild the first outside test's candidates and families (no model call).

    Returns what was used before that test, the members of the families it did not draw, and every other candidate of it.
    """

    rows, _ = first.candidates(registry)
    anchors = first.used_before()
    kept, _ = first.screen(rows, anchors, config)
    family = {row["uid"]: row["family"] for row in kept}
    drawn = first.load()
    # The rebuild must put every drawn message in the family it was drawn from.
    moved = [row["uid"] for row in drawn if family.get(row["uid"]) != row["family"]]
    if moved:
        raise SystemExit(f"the first outside test's families cannot be rebuilt as they were ({len(moved)} of its messages moved); "
                         "nothing is chosen")
    drawn_families = {row["family"] for row in drawn}
    undrawn = [row for row in kept if row["family"] not in drawn_families]
    left = {row["uid"] for row in undrawn}
    return anchors, undrawn, [row for row in rows if row["uid"] not in left]


def carried(undrawn: list[dict]) -> list[dict]:
    """The undrawn smishing and spam messages as candidates of this test, under new identifiers."""

    return [{"uid": "X2-" + row["uid"].split("-", 1)[1], "stratum": row["stratum"], "source": row["source"], "text": row["text"],
             "gold": row["gold"]} for row in undrawn if row["stratum"] in (SMISHING, SPAM)]


def draw(rows: list[dict], plan: dict[str, int] | None = None, seed: int = SEED) -> tuple[list[dict], dict]:
    plan = PLAN if plan is None else plan
    by_group: dict[str, list[dict]] = collections.defaultdict(list)
    for row in rows:
        by_group[row["stratum"]].append(row)
    rng = random.Random(seed)
    chosen, counts = [], {}
    for group in sorted(by_group):
        members = sorted(by_group[group], key=lambda row: row["uid"])
        rng.shuffle(members)
        picked, families = [], set()
        for row in members:
            if len(picked) >= plan.get(group, 0):
                break
            if row["family"] not in families:
                families.add(row["family"])
                picked.append(row)
        counts[group] = {"eligible_messages": len(members), "eligible_families": len({row["family"] for row in members}),
                         "sampled": len(picked)}
        chosen += picked
    return chosen, counts


def _families(rows: list[dict]) -> dict:
    out: dict[str, dict] = {}
    for group in sorted({row["stratum"] for row in rows}):
        members = [row for row in rows if row["stratum"] == group]
        out[group] = {"messages": len(members), "families": len({row["family"] for row in members})}
    return out


def build() -> dict:
    registry = registry_mod.default()
    config = load_config()
    downloaded = ingest.summary()
    if ingest.sha256(ingest.FILE) != downloaded["sha256"]:
        raise SystemExit("the downloaded file is not the one that was read by detector.outside2.ingest")
    legit, funnel = new_legit(ingest.load(), registry)
    anchors, undrawn, consumed = first_test_pool(registry, config)
    old = carried(undrawn)
    anchors = {**anchors, "first_outside_test": [row["text"] for row in consumed]}
    kept, dropped = first.screen(legit + old, anchors, config)
    for row in kept:
        row["family"] = "FF" + row["family"][2:]
    sample, counts = draw(kept)
    rng = random.Random(SEED + 1)
    repeat = set(rng.sample([row["uid"] for row in sample], min(REPEATS, len(sample))))
    for row in sample:
        row["repeat"] = row["uid"] in repeat
    if len({row["uid"] for row in sample}) != len(sample):
        raise SystemExit("a message was drawn twice")
    path = artifact(*SAMPLE)
    path.write_text(json.dumps(sample, sort_keys=True, ensure_ascii=False), encoding="utf-8")

    carried_in = collections.Counter(row["stratum"] for row in old)
    ncsu = next(spec for spec in sources.SOURCES if spec.name == "ncsu")
    first_manifest = json.loads(first.MANIFEST.read_text(encoding="utf-8"))
    manifest = {
        "schema": "detector.outside2_sample/1", "seed": SEED,
        "files": {"hf_full": {key: downloaded[key] for key in ("file", "origin", "licence", "bytes", "sha256", "rows", "rows_on_the_card",
                                                               "by_status", "by_source_label", "with_a_sender")},
                  "ncsu": {"file": "phishing_messages.csv", "origin": "https://github.com/wspr-ncsu/sms-phishing (already on disk)",
                           "licence": "MIT", "sha256": sha256_file(source_path(ncsu.path))},
                  "revised_indian": first_manifest["files"]["revised_indian"]},
        "rules": {"legitimate": "status is one of " + ", ".join(REAL_STATUSES) + "; not flagged as phishing; arrived from a named sender ID",
                  "english": "at least 97% ASCII characters and two different common English function words",
                  "readable_link": "the detector's link finder reports a link it is confident about",
                  "exclusion": f"same message, same template, or Jaccard >= {config['tau_exclude']} on {config['ngram']}-grams of the template, "
                               "against every training-source row, the 283, the transfer 209, the reviewer-dropped candidates, and every "
                               "candidate of the first outside test except the members of its undrawn smishing and spam families",
                  "family": f"single linkage at Jaccard >= {config['tau_family']}; one message per family; a family with two labels is dropped"},
        "used_before_texts": {name: len(texts) for name, texts in anchors.items()},
        "first_outside_test_pool": {"undrawn": _families(undrawn), "other_candidates": len(consumed)},
        "strata": {group: {"gold": GOLD[group], **(funnel if group == LEGIT else {"carried_from_undrawn_families": carried_in[group]}),
                           "dropped_as_used_before": dropped.get(group, {}), **counts.get(group, {"eligible_messages": 0, "eligible_families": 0,
                                                                                                    "sampled": 0})}
                   for group in sorted(GOLD)},
        "messages": len(sample), "repeat_judgement_messages": len(repeat),
        "model_calls_planned": {"facts": len(sample), "judgement": len(sample), "judgement_repeat": len(repeat),
                                "organisation_and_pair_lookups": "not known before the facts are read"},
        "sample_sha256": sha256_file(path),
    }
    MANIFEST.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return manifest


def load() -> list[dict]:
    return json.loads(artifact(*SAMPLE).read_text(encoding="utf-8"))


if __name__ == "__main__":
    print(json.dumps(build(), indent=1))
