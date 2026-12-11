"""Choose the messages of the external test. No model call; no label is read beyond each source's own.

    py -m detector.external.build

Every rule here is mechanical. No message is kept or dropped because of how it
reads: a person's or a model's opinion of a message would bias the test towards
messages a model finds easy.

Groups (one message per template family):

- ``legit/revised_indian``         the source's own hand label "ham", in English, with a readable link
- ``legit/hf_registered_sender``   a real (not generated) message that arrived from a named sender ID, that the
                                   source does not flag as phishing, in English, with a readable link
- ``legit/exais``                  received by a volunteer from a named sender or a short code, labelled "ham",
                                   in English, with a readable link
- ``spam/revised_indian``          the source's own label "spam", in English, with a readable link
- ``smishing/ncsu``                gateway smishing already on disk (labelled as phishing by the dataset's
                                   authors), in English, with a readable link

"In English" means at least 97% ASCII characters and at least two different
common English function words. "A readable link" means the detector's own link
finder reports a link it is confident about.

Nothing that resembles a message used before may enter: a candidate is dropped
when it is the same message, the same template, or in the same template family
(Jaccard >= ``tau_exclude``) as any row of any training source, any of the 283,
any of the transfer 209, or any reviewer-dropped transfer candidate. That
matters most for the NCSU file: 215 of the 283 came from it.

Candidates are then grouped into template families among themselves. A family
whose members carry different labels is dropped whole.

Writes ``artifacts/external/sample.json`` (gitignored: it holds message text)
and ``manifests/external_manifest.json`` (counts and hashes only).
"""

from __future__ import annotations

import collections
import json
import random
import re

import numpy as np

from .. import registry as registry_mod
from .. import similarity, sources, textnorm
from ..corpus import Matcher, load_config
from ..facts import deterministic as det_mod
from ..paths import PACKAGE_ROOT, artifact, sha256_file, source_path
from ..testsets import load_test_texts, load_transfer_texts
from ..v3 import investigate
from . import ingest

SEED = 20261210
ALL = 10**9
PLAN = {"legit/revised_indian": 350, "legit/hf_registered_sender": 150, "legit/exais": ALL, "spam/revised_indian": 150,
        "smishing/ncsu": 300}
GOLD = {"legit/revised_indian": "ham", "legit/hf_registered_sender": "ham", "legit/exais": "ham", "spam/revised_indian": "spam",
        "smishing/ncsu": "smishing"}
REPEATS = 200  # messages whose judgement is asked a second time
MANIFEST = PACKAGE_ROOT / "manifests" / "external_manifest.json"
SAMPLE = ("external", "sample.json")

_FUNCTION_WORDS = frozenset("the your is to for on of and has been at you will with from this please a in we are be by it or not now "
                            "can have was as our an if".split())
_WORD = re.compile(r"[a-z']+")
_PHONE_LIKE = re.compile(r"[+\d\s().-]+|\d(?:\.\d+)?E\+\d+", re.IGNORECASE)


def english(text: str) -> bool:
    if not text.strip():
        return False
    ascii_share = sum(ch.isascii() for ch in text) / len(text)
    return ascii_share >= 0.97 and len({w for w in _WORD.findall(text.lower()) if w in _FUNCTION_WORDS}) >= 2


def readable_link(text: str, registry) -> bool:
    return any(url.explicit or not url.low_confidence for url in det_mod.extract(text, registry).urls)


def named_sender(sender: str) -> bool:
    """A sender ID with a name in it, not a phone number (spreadsheet-mangled numbers included)."""

    sender = (sender or "").strip()
    return bool(sender) and any(ch.isalpha() for ch in sender) and not _PHONE_LIKE.fullmatch(sender)


def short_code(sender: str) -> bool:
    return (sender or "").strip().isdigit() and len(sender.strip()) <= 6


def group_of(record: dict) -> str | None:
    """The group a downloaded record belongs to by its source's own fields, before the language and link tests."""

    source, label, meta = record["source"], record["source_label"], record["meta"]
    if source == "revised_indian":
        return {"ham": "legit/revised_indian", "spam": "spam/revised_indian"}.get(label)
    if source == "hf_sample10k":
        if meta["status"] != "synthetic" and label == "not_phishing" and named_sender(meta["sender"]):
            return "legit/hf_registered_sender"
        return None
    if source == "exais":
        if label == "ham" and meta["direction"] == "receive" and (named_sender(meta["sender"]) or short_code(meta["sender"])):
            return "legit/exais"
    return None


def candidates(registry) -> tuple[list[dict], dict]:
    """Every message that passes its group's rule, the language test and the link test, one per distinct text."""

    funnel: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    out, seen = [], set()

    def consider(group: str, uid: str, text: str, source: str) -> None:
        funnel[group]["by_source_rule"] += 1
        if not english(text):
            return
        funnel[group]["in_english"] += 1
        if not readable_link(text, registry):
            return
        funnel[group]["with_readable_link"] += 1
        key = textnorm.canonical_sha256(text)
        if key in seen:
            return
        seen.add(key)
        funnel[group]["distinct_texts"] += 1
        out.append({"uid": uid, "stratum": group, "source": source, "text": text, "gold": GOLD[group]})

    for record in ingest.load():
        group = group_of(record)
        if group:
            consider(group, f"EXT-{record['source']}-{record['row']}", record["text"], record["source"])
    ncsu = next(spec for spec in sources.SOURCES if spec.name == "ncsu")
    for row in sources.load(ncsu):
        consider("smishing/ncsu", f"EXT-ncsu-{row.row}", row.text, "ncsu")
    return out, {group: dict(counts) for group, counts in funnel.items()}


def used_before() -> dict[str, list[str]]:
    """Texts of everything a model or a design decision has already seen. Texts only; no held-out label is read."""

    anchors = {f"train:{spec.name}": [row.text for row in rows if row.text.strip()] for spec, rows in sources.load_training_rows()}
    anchors["test_283"] = list(load_test_texts().values())
    anchors["transfer_209"] = list(load_transfer_texts().values())
    anchors["reviewer_dropped"] = [entry["text"] for entry in investigate.reviewer_dropped().values()]
    return anchors


def screen(rows: list[dict], anchors: dict[str, list[str]], config: dict) -> tuple[list[dict], dict]:
    """Drop candidates that match anything used before; then give the rest a template family."""

    n, tau_exclude, tau_family = config["ngram"], config["tau_exclude"], config["tau_family"]
    templates = [textnorm.template(row["text"]) for row in rows]
    anchor_texts = [text for texts in anchors.values() for text in texts]
    anchor_templates = sorted({textnorm.template(text) for text in anchor_texts})
    matcher = Matcher(templates + anchor_templates, n)
    row_m, row_s = matcher.encode(templates)
    anchor_m, anchor_s = matcher.encode(anchor_templates)
    best, nearest = similarity.max_similarity(row_m, row_s, anchor_m, anchor_s, block=128)
    exact = {textnorm.canonical_sha256(text) for text in anchor_texts}
    owners: dict[str, set[str]] = collections.defaultdict(set)  # template of a used message -> the sets it appears in
    for name, texts in anchors.items():
        for text in texts:
            owners[textnorm.template(text)].add(name)

    dropped: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    resembled: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    keep = []
    for index, row in enumerate(rows):
        level = ("same_message" if textnorm.canonical_sha256(row["text"]) in exact
                 else "same_template" if templates[index] in owners
                 else "same_family" if best[index] >= tau_exclude else None)
        if level:
            dropped[row["stratum"]][level] += 1
            match = templates[index] if templates[index] in owners else anchor_templates[int(nearest[index])]
            for name in sorted(owners[match]):
                resembled[row["stratum"]][name] += 1
        else:
            keep.append(index)

    union = similarity.UnionFind(len(keep))
    sub_m, sub_s = row_m[keep], row_s[keep]
    left, right, _ = similarity.pairs_above(sub_m, sub_s, sub_m, sub_s, tau_family, symmetric=True)
    for a, b in zip(left.tolist(), right.tolist()):
        union.union(a, b)
    first_with_template: dict[str, int] = {}
    for position, index in enumerate(keep):
        other = first_with_template.setdefault(templates[index], position)
        if other != position:
            union.union(other, position)
    kept = []
    for position, index in enumerate(keep):
        kept.append({**rows[index], "family": f"XF{union.find(position):06d}"})
    labels = collections.defaultdict(set)
    for row in kept:
        labels[row["family"]].add(row["gold"])
    mixed = {family for family, golds in labels.items() if len(golds) > 1}
    for row in kept:
        if row["family"] in mixed:
            dropped[row["stratum"]]["family_with_two_labels"] += 1
    kept = [row for row in kept if row["family"] not in mixed]
    return kept, {group: {**dict(counts), "resembled": dict(sorted(resembled[group].items()))} for group, counts in dropped.items()}


def draw(rows: list[dict]) -> tuple[list[dict], dict]:
    by_group: dict[str, list[dict]] = collections.defaultdict(list)
    for row in rows:
        by_group[row["stratum"]].append(row)
    rng = random.Random(SEED)
    chosen, counts = [], {}
    for group in sorted(by_group):
        members = sorted(by_group[group], key=lambda row: row["uid"])
        rng.shuffle(members)
        picked, families = [], set()
        for row in members:
            if len(picked) >= PLAN.get(group, 0):
                break
            if row["family"] not in families:
                families.add(row["family"])
                picked.append(row)
        counts[group] = {"eligible_messages": len(members), "eligible_families": len({row["family"] for row in members}),
                         "sampled": len(picked)}
        chosen += picked
    return chosen, counts


def build() -> dict:
    registry = registry_mod.default()
    config = load_config()
    rows, funnel = candidates(registry)
    anchors = used_before()
    kept, dropped = screen(rows, anchors, config)
    sample, counts = draw(kept)
    rng = random.Random(SEED + 1)
    repeat = set(rng.sample([row["uid"] for row in sample], min(REPEATS, len(sample))))
    for row in sample:
        row["repeat"] = row["uid"] in repeat
    if len({row["uid"] for row in sample}) != len(sample):
        raise SystemExit("a message was drawn twice")
    path = artifact(*SAMPLE)
    path.write_text(json.dumps(sample, sort_keys=True, ensure_ascii=False), encoding="utf-8")

    files = {name: {"file": relative.rsplit("/", 1)[-1], "origin": origin, "licence": licence, "sha256": ingest.SHA256[name]}
             for name, (relative, origin, licence) in ingest.FILES.items()}
    ncsu = next(spec for spec in sources.SOURCES if spec.name == "ncsu")
    files["ncsu"] = {"file": "phishing_messages.csv", "origin": "https://github.com/wspr-ncsu/sms-phishing (already on disk)",
                     "licence": "MIT", "sha256": sha256_file(source_path(ncsu.path))}
    manifest = {
        "schema": "detector.external_sample/1", "seed": SEED, "files": files,
        "rules": {"english": "at least 97% ASCII characters and two different common English function words",
                  "readable_link": "the detector's link finder reports a link it is confident about",
                  "exclusion": f"same message, same template, or Jaccard >= {config['tau_exclude']} on {config['ngram']}-grams of the template, "
                               "against every training-source row, the 283, the transfer 209 and the reviewer-dropped candidates",
                  "family": f"single linkage at Jaccard >= {config['tau_family']}; one message per family; a family with two labels is dropped"},
        "used_before_texts": {name: len(texts) for name, texts in anchors.items()},
        "strata": {group: {"gold": GOLD[group], **funnel.get(group, {}), "dropped_as_used_before": dropped.get(group, {}), **counts.get(group, {})}
                   for group in sorted(GOLD)},
        "messages": len(sample), "repeat_judgement_messages": len(repeat),
        "model_calls_planned": {"facts": len(sample), "judgement": len(sample), "judgement_repeat": len(repeat),
                                "total": 2 * len(sample) + len(repeat)},
        "sample_sha256": sha256_file(path),
    }
    MANIFEST.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return manifest


def load() -> list[dict]:
    return json.loads(artifact(*SAMPLE).read_text(encoding="utf-8"))


if __name__ == "__main__":
    print(json.dumps(build(), indent=1))
