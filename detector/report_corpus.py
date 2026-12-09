"""Render ``reports/phase1_corpus.md`` from the two committed manifests. No message text."""

from __future__ import annotations

import json

from .paths import PACKAGE_ROOT

MANIFEST = PACKAGE_ROOT / "manifests" / "corpus_manifest.json"
LEAKAGE = PACKAGE_ROOT / "manifests" / "leakage_report.json"
OUT = PACKAGE_ROOT / "reports" / "phase1_corpus.md"

LABELS = ("ham", "spam", "smishing")


def _row(cells) -> str:
    return "| " + " | ".join(str(c) for c in cells) + " |"


def render() -> str:
    m = json.loads(MANIFEST.read_text(encoding="utf-8"))
    leak = json.loads(LEAKAGE.read_text(encoding="utf-8"))
    cfg, funnel, counts = m["config"], m["funnel"], m["counts"]
    lines = [
        "# Phase 1: training pool and leakage accounting",
        "",
        f"Generated from `manifests/corpus_manifest.json` (built {m['built_utc']}). "
        "Counts and hashes only; no message text is stored in git.",
        "",
        "## Sources",
        "",
        _row(["Source", "Role", "Rows read", "ham", "spam", "smishing", "Skipped", "SHA-256 (first 12)"]),
        _row(["---"] * 8),
    ]
    for name, s in m["sources"].items():
        labels = s.get("labels", {})
        skipped = sum(s.get("skipped", {}).values()) + s.get("empty", 0) + s.get("unlabelled", 0)
        lines.append(_row([name, s["role"] if s["group"] == "none" else f"{s['role']} ({s['group']})",
                           s.get("rows", "-"), *(labels.get(l, 0) if labels else "-" for l in LABELS),
                           skipped if "rows" in s else "-", s["sha256"][:12]]))
    lines += [
        "",
        "IMC25 is read for English rows only; 78 rows that hold a list of several messages and 1 row "
        "without a scam type are skipped. UCI `spam` is a two-class label and is treated as *not ham*: "
        "it defers to a three-class source that calls the same text spam or smishing.",
        "",
        "## Funnel",
        "",
        _row(["Stage", "Count"]),
        _row(["---", "---"]),
    ]
    names = {
        "rows_loaded": "Rows loaded",
        "rows_empty_or_unlabelled": "Rows dropped: empty or unlabelled",
        "rows_skipped_not_a_single_message": "Rows dropped: not a single message",
        "exact_units": "Distinct messages (exact level)",
        "conflict_exact_units": "Label conflicts found, same text",
        "conflict_template_units": "Label conflicts found, same template",
        "excluded_leakage_units": "Excluded as leakage (test, transfer, NCSU neighbours)",
        "candidates_after_conflicts_and_leakage": "Candidates left",
        "after_template_dedupe": "After template-level dedupe",
        "after_near_duplicate_dedupe": "After near-duplicate dedupe = final pool",
    }
    for key, label in names.items():
        lines.append(_row([label, f"{funnel[key]:,}"]))
    held = counts["held_out_conflicts"]
    lines += [
        "",
        f"Held out as label conflicts after leakage takes precedence: {held['exact']} same-text and "
        f"{held['template']} same-template ({held['exact'] + held['template']} in all). Counting UCI `spam` as a "
        f"three-class label would instead give {held['exact_if_uci_spam_were_not_coarse']} same-text conflicts.",
        "",
        "## Final pool",
        "",
        _row(["Pool", "Total", "ham", "spam", "smishing"]),
        _row(["---"] * 5),
    ]
    for key, label in (("pool_all", "All sources"), ("pool_without_imc25", "Without IMC25"),
                       ("pool_core_ablation_without_munoz_islam_and_imc25", "Ablation: without Munoz-Islam and IMC25")):
        block = counts[key]
        lines.append(_row([label, f"{block['total']:,}", *(f"{block['by_label'].get(l, 0):,}" for l in LABELS)]))
    fam = counts["families"]
    lines += [
        "",
        f"Template families: {fam['count']:,} ({fam['singletons']:,} singletons; largest {fam['largest'][0]}, "
        f"{fam['share_of_pool_in_largest']:.1%} of the pool). Every CV split groups by family.",
        "",
        "## Thresholds",
        "",
        f"Character {cfg['ngram']}-gram Jaccard on the masked template, computed exactly (no MinHash sketch).",
        "",
        f"- `tau_dup = {cfg['tau_dup']}`: {cfg['threshold_rationale']['tau_dup']}",
        f"- `tau_family = {cfg['tau_family']}`: {cfg['threshold_rationale']['tau_family']}",
        f"- `tau_exclude = {cfg['tau_exclude']}`: {cfg['threshold_rationale']['tau_exclude']}",
        "",
        "Nearest-neighbour similarity of every distinct template (before any exclusion):",
        "",
        "```",
    ]
    hist = m["nearest_neighbour_similarity_histogram"]
    peak = max(b["count"] for b in hist)
    for b in hist:
        lines.append(f"{b['from']:.2f}-{b['to']:.2f} {b['count']:6d} " + "#" * round(50 * b["count"] / peak))
    lines += ["```", "", "## Leakage report", "",
              _row(["Held-out set", "Messages", "Exact", "Template", f"Near (>= {cfg['tau_exclude']})",
                    "Highest similarity left", "Units excluded"]),
              _row(["---"] * 7)]
    for name, block in leak["against"].items():
        excluded = block["excluded_units_by_level"]
        lines.append(_row([name, block["anchor_messages"], block["exact_matches"], block["template_matches"],
                           block["near_duplicate_matches_at_tau_exclude"], block["max_similarity_to_any_anchor"],
                           f"{sum(excluded.values()):,} ({excluded.get('exact', 0)} exact, "
                           f"{excluded.get('template', 0)} template, {excluded.get('near', 0)} near)"]))
    in_ncsu = leak["held_out_messages_found_in_ncsu"]["test_283"]
    copies = leak["test_283_exact_copies_outside_smishx"]
    inv = leak["old_inventory_cross_check"]
    lines += [
        "",
        f"**Zero overlap at every level: {leak['zero_overlap']}.** The check is an independent brute-force pass over "
        "the final pool, run after the pool is built. Exclusion runs before any duplicate is discarded, so a dropped "
        "duplicate cannot hide a leak behind its representative.",
        "",
        f"- `ncsu_neighbours` are the {leak['ncsu']['neighbour_anchors']} NCSU messages (of "
        f"{leak['ncsu']['distinct_messages']:,} distinct) that are copies or near-duplicates of a held-out message. "
        "They are treated as held-out too, which removes campaign-mates of test messages from training.",
        f"- {sum(in_ncsu.values())} of the 283 appear in NCSU ({in_ncsu.get('exact', 0)} exact, "
        f"{in_ncsu.get('template', 0)} template, {in_ncsu.get('near', 0)} near).",
        f"- {copies['any']} of the 283 have an exact copy outside SmishX "
        f"({', '.join(f'{k} {v}' for k, v in sorted(copies['by_source'].items()))}); "
        f"{leak['test_283_with_a_copy_or_near_duplicate_elsewhere']} have a copy or near-duplicate somewhere. "
        "Matching by row number would not have found them.",
        f"- Earlier inventory cross-check: all {inv['test_283_in_inventory']} test and "
        f"{inv['transfer_209_in_inventory']} transfer messages are in it, and "
        f"{inv['inventory_messages_that_are_held_out_and_in_pool']} of them are in the pool. "
        f"{inv['inventory_messages_in_final_pool']:,} other inventory texts are in the pool: they are earlier "
        "development material, not test items.",
        "",
        "## Artefacts (gitignored)",
        "",
        _row(["File", "SHA-256"]),
        _row(["---", "---"]),
    ]
    for block in m["artifacts"].values():
        lines.append(_row([f"`{block['file']}`", f"`{block['sha256']}`"]))
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(render(), encoding="utf-8", newline="\n")
    print(f"wrote {OUT}")
