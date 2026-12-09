"""Training-pool builder with three-level deduplication and a leakage proof.

Order of operations
-------------------
1. Load every training source, drop empty and unlabelled rows.
2. Exact level: rows with the same canonical text become one *unit* that keeps
   the full provenance (every source and row it came from).
3. Label resolution. A unit whose sources disagree is a cross-source label
   conflict and is held out. The same test is repeated at template level.
4. Leakage exclusion against the 283, the transfer 209 and their NCSU
   neighbours, at exact, template and near-duplicate level. This runs on every
   unit *before* any representative is chosen, so a discarded duplicate cannot
   hide a leak behind the representative that replaced it.
5. Template and near-duplicate deduplication, within a label.
6. Template-family IDs by single linkage, across labels.
7. An independent brute-force re-check of the final pool, written out as the
   leakage report.

No gold label of any test or transfer message is read here.
"""

from __future__ import annotations

import collections
import datetime as _dt
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from . import similarity, sources, textnorm
from .paths import CONFIG_DIR, PACKAGE_ROOT, artifact, sha256_file, source_path
from .testsets import load_test_texts, load_transfer_texts

MANIFEST_DIR = PACKAGE_ROOT / "manifests"
OLD_INVENTORY = "SS:research_extension/three_system_v1/confirmation/exclusion_messages.jsonl"


def load_config() -> dict:
    return json.loads((CONFIG_DIR / "corpus.json").read_text(encoding="utf-8"))


@dataclass
class Unit:
    """One distinct canonical text with everything known about where it came from."""

    sha: str
    text: str
    template: str
    template_sha: str
    rows: list[sources.Row]
    label: str | None = None
    coarse_only: bool = False
    status: str = "candidate"  # candidate | kept | <drop reason>
    detail: dict = field(default_factory=dict)
    cluster_sources: set[str] = field(default_factory=set)
    merged_rows: int = 0
    merged_units: int = 1
    family: str = ""

    @property
    def uid(self) -> str:
        return textnorm.ID_PREFIX + self.sha[:16].upper()

    @property
    def source_set(self) -> set[str]:
        return {row.source for row in self.rows}

    @property
    def priority(self) -> tuple[int, str]:
        return (min(sources.SOURCE_PRIORITY[s] for s in self.source_set), self.sha)


def resolve_label(rows: list[sources.Row]) -> tuple[str | None, bool, bool]:
    """Return ``(label, coarse_only, conflict)`` for the rows of one text.

    A coarse label (UCI ``spam`` = "not ham") is compatible with ``spam`` and
    with ``smishing`` from a three-class source, and the three-class label wins.
    """

    fine = {row.label for row in rows if row.label and not row.coarse}
    coarse = {row.label for row in rows if row.label and row.coarse}
    if len(fine) > 1:
        return None, False, True
    if len(fine) == 1:
        label = next(iter(fine))
        if coarse and label == "ham":
            return None, False, True  # ham in one source, "not ham" in another
        return label, False, False
    if len(coarse) == 1:
        return next(iter(coarse)), True, False
    if len(coarse) > 1:
        return None, True, True
    return None, False, False


def _representative(rows: list[sources.Row]) -> sources.Row:
    order = {row: index for index, row in enumerate(rows)}
    return min(rows, key=lambda row: (sources.SOURCE_PRIORITY[row.source], order[row]))


def build_units(rows_by_source: dict[str, list[sources.Row]]) -> tuple[list[Unit], dict]:
    grouped: dict[str, list[sources.Row]] = collections.OrderedDict()
    funnel: dict[str, dict] = {}
    for name, rows in rows_by_source.items():
        stats = {"rows": len(rows), "empty": 0, "unlabelled": 0, "skipped": collections.Counter(),
                 "labels": collections.Counter()}
        for row in rows:
            if not row.text.strip():
                stats["empty"] += 1
                continue
            if row.skip:
                stats["skipped"][row.skip] += 1
                continue
            if row.label is None:
                stats["unlabelled"] += 1
                continue
            stats["labels"][row.label] += 1
            grouped.setdefault(textnorm.canonical_sha256(row.text), []).append(row)
        stats["labels"] = dict(stats["labels"])
        stats["skipped"] = dict(stats["skipped"])
        funnel[name] = stats
    units = []
    for sha, rows in grouped.items():
        text = _representative(rows).text
        template = textnorm.template(text)
        units.append(Unit(sha=sha, text=text, template=template, template_sha=_template_sha(template), rows=rows))
    return units, funnel


def _template_sha(template: str) -> str:
    return hashlib.sha256(template.encode("utf-8")).hexdigest()


class Matcher:
    """Shared n-gram space for units and every anchor set."""

    def __init__(self, texts: list[str], n: int):
        self.n = n
        self.vectorizer = similarity.fit_vectorizer(texts, n)

    def encode(self, templates: list[str]):
        matrix = similarity.incidence(self.vectorizer, templates, self.n)
        sizes = similarity.shingle_sizes(templates, self.n)
        return matrix, sizes


def build(write: bool = True) -> dict:
    config = load_config()
    n = config["ngram"]
    tau_dup, tau_fam, tau_ex = config["tau_dup"], config["tau_family"], config["tau_exclude"]

    # ---- 1. load ---------------------------------------------------------
    rows_by_source: dict[str, list[sources.Row]] = {}
    source_files = {}
    for spec in sources.SOURCES:
        path = source_path(spec.path)
        source_files[spec.name] = {
            "path": spec.path,
            "sha256": sha256_file(path),
            "bytes": path.stat().st_size,
            "role": spec.role,
            "group": spec.group,
            "note": spec.note,
        }
        if spec.role == "train" and spec.name in config["train_sources"]:
            rows_by_source[spec.name] = sources.load(spec)
    ncsu_rows = sources.load(next(s for s in sources.SOURCES if s.name == "ncsu"))

    # ---- 2. exact level --------------------------------------------------
    units, funnel = build_units(rows_by_source)
    for unit in units:
        unit.cluster_sources = set(unit.source_set)
        unit.merged_rows = len(unit.rows)
    stage = collections.OrderedDict()
    stage["rows_loaded"] = sum(f["rows"] for f in funnel.values())
    stage["rows_empty_or_unlabelled"] = sum(f["empty"] + f["unlabelled"] for f in funnel.values())
    stage["rows_skipped_not_a_single_message"] = sum(sum(f["skipped"].values()) for f in funnel.values())
    stage["exact_units"] = len(units)

    # ---- 3. label resolution and conflicts -------------------------------
    for unit in units:
        label, coarse_only, conflict = resolve_label(unit.rows)
        unit.label, unit.coarse_only = label, coarse_only
        if conflict:
            unit.status = "conflict_exact"
            unit.detail = {"labels": sorted({f"{r.source}:{r.label}" for r in unit.rows})}
    by_template: dict[str, list[Unit]] = collections.defaultdict(list)
    for unit in units:
        if unit.status == "candidate":
            by_template[unit.template_sha].append(unit)
    for members in by_template.values():
        fine = {u.label for u in members if not u.coarse_only}
        coarse = {u.label for u in members if u.coarse_only}
        conflict = len(fine) > 1 or (fine == {"ham"} and "spam" in coarse) or (not fine and len(coarse) > 1)
        if conflict:
            for unit in members:
                unit.status = "conflict_template"
                unit.detail = {"labels": sorted({f"{r.source}:{r.label}" for m in members for r in m.rows})}
        elif fine and coarse:
            # a coarse "spam" unit sharing a template with a three-class unit takes its label
            for unit in members:
                if unit.coarse_only:
                    unit.label = next(iter(fine))
    stage["conflict_exact_units"] = sum(u.status == "conflict_exact" for u in units)
    stage["conflict_template_units"] = sum(u.status == "conflict_template" for u in units)

    # ---- 4. leakage exclusion --------------------------------------------
    test = load_test_texts()
    transfer = load_transfer_texts()
    anchors = {"test_283": test, "transfer_209": transfer}
    anchor_templates = {name: [textnorm.template(t) for t in texts.values()] for name, texts in anchors.items()}
    ncsu_texts = list(collections.OrderedDict((textnorm.canonical_sha256(r.text), r.text) for r in ncsu_rows if r.text.strip()).items())
    ncsu_templates = [textnorm.template(text) for _, text in ncsu_texts]

    matcher = Matcher([u.template for u in units] + sum(anchor_templates.values(), []) + ncsu_templates, n)
    unit_m, unit_s = matcher.encode([u.template for u in units])

    # NCSU neighbours of the held-out messages become anchors themselves (one hop).
    held_templates = anchor_templates["test_283"] + anchor_templates["transfer_209"]
    held_shas = {textnorm.canonical_sha256(t) for texts in anchors.values() for t in texts.values()}
    held_tsha = {_template_sha(t) for t in held_templates}
    held_m, held_s = matcher.encode(held_templates)
    ncsu_m, ncsu_s = matcher.encode(ncsu_templates)
    ncsu_best, _ = similarity.max_similarity(ncsu_m, ncsu_s, held_m, held_s)
    ncsu_anchor_idx = [
        i
        for i, (sha, _) in enumerate(ncsu_texts)
        if sha in held_shas or _template_sha(ncsu_templates[i]) in held_tsha or ncsu_best[i] >= config["ncsu_anchor_tau"]
    ]
    if config["ncsu_hop"]:
        anchors["ncsu_neighbours"] = {ncsu_texts[i][0]: ncsu_texts[i][1] for i in ncsu_anchor_idx}
        anchor_templates["ncsu_neighbours"] = [ncsu_templates[i] for i in ncsu_anchor_idx]

    # Which held-out messages appear in NCSU at all (needed for the sensitivity analysis; no labels).
    ncsu_sha_set = {sha for sha, _ in ncsu_texts}
    ncsu_tsha_set = {_template_sha(t) for t in ncsu_templates}
    held_vs_ncsu, _ = similarity.max_similarity(held_m, held_s, ncsu_m, ncsu_s)
    in_ncsu = {}
    for index, (cid, text) in enumerate(list(test.items()) + list(transfer.items())):
        level = (
            "exact" if textnorm.canonical_sha256(text) in ncsu_sha_set
            else "template" if _template_sha(held_templates[index]) in ncsu_tsha_set
            else "near" if held_vs_ncsu[index] >= tau_dup
            else None
        )
        if level:
            in_ncsu[cid] = level

    exclusion_counts: dict[str, dict[str, int]] = {}
    for name, texts in anchors.items():
        shas = {textnorm.canonical_sha256(t) for t in texts.values()}
        tshas = {_template_sha(t) for t in anchor_templates[name]}
        a_m, a_s = matcher.encode(anchor_templates[name])
        best, _ = similarity.max_similarity(unit_m, unit_s, a_m, a_s)
        counts = collections.Counter()
        for index, unit in enumerate(units):
            level = (
                "exact" if unit.sha in shas
                else "template" if unit.template_sha in tshas
                else "near" if best[index] >= tau_ex
                else None
            )
            if level is None:
                continue
            counts[level] += 1
            if not unit.status.startswith("leak"):
                # a unit already held out as a conflict is still recorded as a leak: leak wins
                unit.status = f"leak_{name}"
                unit.detail = {"level": level, "similarity": round(float(best[index]), 4)}
        exclusion_counts[name] = dict(counts)
    stage["excluded_leakage_units"] = sum(u.status.startswith("leak") for u in units)

    # ---- 5. template and near-duplicate deduplication, within a label ----
    live = [u for u in units if u.status == "candidate"]
    stage["candidates_after_conflicts_and_leakage"] = len(live)
    groups: dict[tuple[str, str], list[Unit]] = collections.defaultdict(list)
    for unit in live:
        groups[(unit.template_sha, unit.label)].append(unit)
    reps: list[Unit] = []
    for members in groups.values():
        members.sort(key=lambda u: u.priority)
        leader = members[0]
        for other in members[1:]:
            other.status = "dup_template"
            other.detail = {"kept": leader.uid}
            leader.cluster_sources |= other.cluster_sources
            leader.merged_rows += other.merged_rows
            leader.merged_units += other.merged_units
        reps.append(leader)
    stage["after_template_dedupe"] = len(reps)

    reps.sort(key=lambda u: u.priority)
    rep_m, rep_s = matcher.encode([u.template for u in reps])
    pi, pj, pv = similarity.pairs_above(rep_m, rep_s, rep_m, rep_s, min(tau_dup, tau_fam), symmetric=True)
    stage["candidate_pairs_at_family_threshold"] = int(len(pi))
    neighbours: dict[int, list[int]] = collections.defaultdict(list)
    for i, j, v in zip(pi.tolist(), pj.tolist(), pv.tolist()):
        if v >= tau_dup and reps[i].label == reps[j].label:
            neighbours[j].append(i)  # i < j, and reps is in priority order
    kept_flag = np.ones(len(reps), dtype=bool)
    for j in range(len(reps)):
        leaders = [i for i in neighbours.get(j, ()) if kept_flag[i]]
        if leaders:
            leader = reps[min(leaders)]
            kept_flag[j] = False
            reps[j].status = "dup_near"
            reps[j].detail = {"kept": leader.uid}
            leader.cluster_sources |= reps[j].cluster_sources
            leader.merged_rows += reps[j].merged_rows
            leader.merged_units += reps[j].merged_units
    stage["after_near_duplicate_dedupe"] = int(kept_flag.sum())

    # ---- 6. template families (single linkage, across labels) ------------
    kept_index = {i: k for k, i in enumerate(np.nonzero(kept_flag)[0].tolist())}
    pool = [reps[i] for i in kept_index]
    uf = similarity.UnionFind(len(pool))
    for i, j, v in zip(pi.tolist(), pj.tolist(), pv.tolist()):
        if v >= tau_fam and i in kept_index and j in kept_index:
            uf.union(kept_index[i], kept_index[j])
    by_tsha: dict[str, int] = {}
    for k, unit in enumerate(pool):
        if unit.template_sha in by_tsha:
            uf.union(by_tsha[unit.template_sha], k)
        else:
            by_tsha[unit.template_sha] = k
    members_of: dict[int, list[int]] = collections.defaultdict(list)
    for k in range(len(pool)):
        members_of[uf.find(k)].append(k)
    for members in members_of.values():
        family = "FAM-" + min(pool[k].sha for k in members)[:12].upper()
        for k in members:
            pool[k].family = family
            pool[k].status = "kept"
    family_sizes = sorted((len(m) for m in members_of.values()), reverse=True)

    # ---- 7. independent leakage re-check on the final pool ---------------
    pool_m, pool_s = matcher.encode([u.template for u in pool])
    core_mask = np.array([bool(u.cluster_sources - sources.EXTENDED_SOURCES) for u in pool])
    leakage = {"thresholds": {"tau_dup": tau_dup, "tau_family": tau_fam, "tau_exclude": tau_ex}, "against": {}}
    pool_shas = {u.sha for u in pool}
    pool_tshas = {u.template_sha for u in pool}
    for name, texts in anchors.items():
        shas = {textnorm.canonical_sha256(t) for t in texts.values()}
        tshas = {_template_sha(t) for t in anchor_templates[name]}
        a_m, a_s = matcher.encode(anchor_templates[name])
        best, _ = similarity.max_similarity(pool_m, pool_s, a_m, a_s) if len(texts) else (np.zeros(len(pool)), None)
        leakage["against"][name] = {
            "anchor_messages": len(texts),
            "exact_matches": len(pool_shas & shas),
            "template_matches": len(pool_tshas & tshas),
            "near_duplicate_matches_at_tau_exclude": int((best >= tau_ex).sum()),
            "max_similarity_to_any_anchor": round(float(best.max()), 4) if len(pool) else 0.0,
            "max_similarity_core_only_pool": round(float(best[core_mask].max()), 4) if core_mask.any() else 0.0,
            "excluded_units_by_level": exclusion_counts.get(name, {}),
        }
    leakage["zero_overlap"] = all(
        block["exact_matches"] == 0 and block["template_matches"] == 0 and block["near_duplicate_matches_at_tau_exclude"] == 0
        for block in leakage["against"].values()
    )
    leakage["held_out_messages_found_in_ncsu"] = {
        "test_283": dict(collections.Counter(level for cid, level in in_ncsu.items() if cid in test)),
        "transfer_209": dict(collections.Counter(level for cid, level in in_ncsu.items() if cid in transfer)),
    }
    leakage["ncsu"] = {"distinct_messages": len(ncsu_texts), "neighbour_anchors": len(ncsu_anchor_idx)}

    # where each held-out message has a copy among the training sources
    unit_by_sha = {u.sha: u for u in units}
    found_elsewhere = collections.Counter()
    appears_any = 0
    for cid, text in test.items():
        hit_sources = set()
        unit = unit_by_sha.get(textnorm.canonical_sha256(text))
        if unit:
            hit_sources |= unit.source_set - {"smishx"}
        if cid in in_ncsu and in_ncsu[cid] == "exact":
            hit_sources.add("ncsu")
        for s in hit_sources:
            found_elsewhere[s] += 1
        appears_any += bool(hit_sources)
    leakage["test_283_exact_copies_outside_smishx"] = {"any": appears_any, "by_source": dict(found_elsewhere)}
    # The same question at any level (exact, template, or near-duplicate at tau_dup),
    # against every other distinct text in the training sources and in NCSU.
    test_shas = [textnorm.canonical_sha256(text) for text in test.values()]
    test_sha_set = set(test_shas)
    others = [u for u in units if u.sha not in test_sha_set]
    o_m, o_s = matcher.encode([u.template for u in others])
    t_m, t_s = matcher.encode(anchor_templates["test_283"])
    near_other, _ = similarity.max_similarity(t_m, t_s, o_m, o_s)
    other_tshas = {u.template_sha for u in others}
    any_level = 0
    for index, (cid, sha) in enumerate(zip(test, test_shas)):
        unit = unit_by_sha.get(sha)
        hit = (
            bool(unit and unit.source_set - {"smishx"})
            or cid in in_ncsu
            or _template_sha(anchor_templates["test_283"][index]) in other_tshas
            or near_other[index] >= tau_dup
        )
        any_level += bool(hit)
    leakage["test_283_with_a_copy_or_near_duplicate_elsewhere"] = any_level

    # cross-check against the earlier project's inventory
    inventory_path = source_path(OLD_INVENTORY)
    inv = [json.loads(line) for line in inventory_path.read_text(encoding="utf-8").split(chr(10)) if line.strip()]
    inv_shas = {textnorm.canonical_sha256(record["text"]) for record in inv}
    held_all = {textnorm.canonical_sha256(t) for t in list(test.values()) + list(transfer.values())}
    leakage["old_inventory_cross_check"] = {
        "inventory_messages": len(inv),
        "inventory_sha256": sha256_file(inventory_path),
        "test_283_in_inventory": len({textnorm.canonical_sha256(t) for t in test.values()} & inv_shas),
        "transfer_209_in_inventory": len({textnorm.canonical_sha256(t) for t in transfer.values()} & inv_shas),
        "inventory_messages_that_are_held_out_and_in_pool": len(inv_shas & held_all & pool_shas),
        "inventory_messages_in_final_pool": len(inv_shas & pool_shas),
        "note": "The inventory lists every text the earlier project ever used for development, not only test items. "
                "Inventory texts that are not in the 283 or the 209 are legitimate training data here.",
    }

    # ---- counts ----------------------------------------------------------
    def table(selected: list[Unit]) -> dict:
        out = {"total": len(selected), "by_label": dict(collections.Counter(u.label for u in selected))}
        by_source = collections.defaultdict(collections.Counter)
        for u in selected:
            by_source[_representative(u.rows).source][u.label] += 1
        out["by_representative_source"] = {s: dict(c) for s, c in sorted(by_source.items())}
        return out

    status_counts = collections.Counter(u.status for u in units)
    status_by_source = collections.defaultdict(collections.Counter)
    for u in units:
        status_by_source[_representative(u.rows).source][u.status] += 1
    no_imc = [u for u in pool if u.cluster_sources - {"imc25"}]
    core = [u for u in pool if u.cluster_sources - sources.EXTENDED_SOURCES]
    counts = {
        "pool_all": table(pool),
        "pool_without_imc25": table(no_imc),
        "pool_core_ablation_without_munoz_islam_and_imc25": table(core),
        "held_out_conflicts": {
            "exact": status_counts["conflict_exact"],
            "template": status_counts["conflict_template"],
            "exact_if_uci_spam_were_not_coarse": sum(
                len({r.label for r in u.rows if r.label}) > 1 for u in units
            ),
        },
        "unit_status": dict(status_counts),
        "unit_status_by_representative_source": {s: dict(c) for s, c in sorted(status_by_source.items())},
        "families": {
            "count": len(members_of),
            "largest": family_sizes[:10],
            "singletons": sum(size == 1 for size in family_sizes),
            "share_of_pool_in_largest": round(family_sizes[0] / max(1, len(pool)), 4),
        },
    }

    # nearest-neighbour histogram that justifies the thresholds (all distinct templates, pre-exclusion)
    distinct_templates = list(collections.OrderedDict((u.template_sha, u.template) for u in units).values())
    d_m, d_s = matcher.encode(distinct_templates)
    nn, _ = similarity.max_similarity(d_m, d_s, d_m, d_s, exclude_self=True)
    hist, edges = np.histogram(nn, bins=np.linspace(0.0, 1.0, 21))
    histogram = [{"from": round(float(a), 2), "to": round(float(a) + 0.05, 2), "count": int(c)} for a, c in zip(edges, hist)]

    manifest = {
        "schema": "detector.corpus_manifest/1",
        "built_utc": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        "config": config,
        "config_sha256": sha256_file(CONFIG_DIR / "corpus.json"),
        "sources": {name: {**source_files[name], **funnel.get(name, {})} for name in source_files},
        "held_out_inputs": {
            "test_283_cases": {"path": "SS:research_extension/data/cases.jsonl",
                               "sha256": sha256_file(source_path("SS:research_extension/data/cases.jsonl"))},
            "transfer_209_cases": {"path": "SS:research_extension/data/transfer/cases.jsonl",
                                   "sha256": sha256_file(source_path("SS:research_extension/data/transfer/cases.jsonl"))},
        },
        "funnel": stage,
        "counts": counts,
        "nearest_neighbour_similarity_histogram": histogram,
        "artifacts": {},
    }

    if write:
        def dump(name: str, records: list[dict]) -> Path:
            path = artifact("corpus", name)
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                for record in records:
                    handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
            return path

        pool_sorted = sorted(pool, key=lambda u: u.uid)
        pool_path = dump("pool.jsonl", [
            {
                "uid": u.uid, "text": u.text, "label": u.label, "family": u.family,
                "template_sha256": u.template_sha, "sources": sorted(u.source_set),
                "cluster_sources": sorted(u.cluster_sources), "merged_rows": u.merged_rows,
                "merged_units": u.merged_units, "representative_source": _representative(u.rows).source,
                "in_core_ablation": bool(u.cluster_sources - sources.EXTENDED_SOURCES),
                "meta": _representative(u.rows).meta,
            }
            for u in pool_sorted
        ])
        held = dump("held_out_conflicts.jsonl", [
            {"uid": u.uid, "text": u.text, "status": u.status, **u.detail}
            for u in sorted(units, key=lambda u: u.uid) if u.status.startswith("conflict")
        ])
        excluded = dump("excluded_leakage.jsonl", [
            {"uid": u.uid, "text": u.text, "status": u.status, "label": u.label, **u.detail}
            for u in sorted(units, key=lambda u: u.uid) if u.status.startswith("leak")
        ])
        dropped = dump("dropped_duplicates.jsonl", [
            {"uid": u.uid, "status": u.status, **u.detail}
            for u in sorted(units, key=lambda u: u.uid) if u.status.startswith("dup")
        ])
        ncsu_map = artifact("corpus", "held_out_in_ncsu.json")
        ncsu_map.write_text(json.dumps(in_ncsu, indent=1, sort_keys=True), encoding="utf-8")
        for label, path in (("pool", pool_path), ("held_out_conflicts", held), ("excluded_leakage", excluded),
                            ("dropped_duplicates", dropped), ("held_out_in_ncsu", ncsu_map)):
            manifest["artifacts"][label] = {"file": f"artifacts/corpus/{path.name}", "sha256": sha256_file(path),
                                            "bytes": path.stat().st_size}
        MANIFEST_DIR.mkdir(exist_ok=True)
        (MANIFEST_DIR / "corpus_manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        (MANIFEST_DIR / "leakage_report.json").write_text(json.dumps(leakage, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return {"manifest": manifest, "leakage": leakage}


def load_pool() -> list[dict]:
    path = artifact("corpus", "pool.jsonl")
    return [json.loads(line) for line in path.read_text(encoding="utf-8").split(chr(10)) if line.strip()]


if __name__ == "__main__":
    result = build()
    print(json.dumps({"funnel": result["manifest"]["funnel"], "counts": result["manifest"]["counts"],
                      "leakage": result["leakage"]}, indent=1))
