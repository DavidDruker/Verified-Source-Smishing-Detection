"""The held-out sets: the 283, its matched-267 subset, and the transfer 209.

Two access levels exist on purpose.

``load_*_texts``  returns IDs and message text only. The corpus builder needs
                  the text to exclude leakage; it never needs a label.
``load_*_labelled`` returns gold labels and the earlier systems' predictions.
                  Only the evaluation code, after the freeze, may call it. Every
                  call is appended to ``artifacts/test_access_log.jsonl`` so an
                  early look cannot happen silently.
"""

from __future__ import annotations

import datetime as _dt
import json
from dataclasses import dataclass
from pathlib import Path

from .paths import ARTIFACTS, PACKAGE_ROOT, artifact, source_path
from .textnorm import case_id

STRATA = "ARCH:smishx_full_replication/stratified_analysis_v1/case_level_strata.jsonl"
OBSERVATIONS = "ARCH:smishx_full_replication/real_data_arm_v1/observations.jsonl"
TEST_CASES = "SS:research_extension/data/cases.jsonl"
TEST_LABELS = "SS:research_extension/data/labels.jsonl"
TRANSFER_CASES = "SS:research_extension/data/transfer/cases.jsonl"
TRANSFER_LABELS = "SS:research_extension/data/transfer/labels.jsonl"

GOLD_TO_LABEL = {"legitimate": "ham", "ham": "ham", "spam": "spam", "smishing": "smishing"}

EXPECTED_283 = {"ham": 34, "smishing": 133, "spam": 116}
EXPECTED_267 = {"ham": 34, "smishing": 120, "spam": 113}
EXPECTED_TRANSFER = {"ham": 100, "spam": 37, "smishing": 72}
# Frozen P0 on the matched 267 with spam counted as malicious.
EXPECTED_FROZEN_P0_267 = {"tp": 225, "fp": 11, "fn": 8, "tn": 23}


def _jsonl(spec: str) -> list[dict]:
    path = source_path(spec)
    # Split on LF only: str.splitlines() also breaks on U+2028 / U+0085 inside message text.
    return [json.loads(line) for line in path.read_text(encoding="utf-8").split(chr(10)) if line.strip()]


def load_test_texts() -> dict[str, str]:
    """``{case_id: text}`` for the 283. No labels."""

    cases = {record["case_id"]: record["text"] for record in _jsonl(TEST_CASES)}
    mismatched = [cid for cid, text in cases.items() if case_id(text) != cid]
    if mismatched:
        raise ValueError(f"{len(mismatched)} test case IDs do not match their canonical text hash")
    return cases


def load_transfer_texts() -> dict[str, str]:
    """``{case_id: text}`` for the transfer 209. No labels."""

    return {record["case_id"]: record["text"] for record in _jsonl(TRANSFER_CASES)}


def matched_267_ids() -> list[str]:
    """IDs that have both an adopted-P0 and an adopted-P1 observation. No labels are returned."""

    arms: dict[str, set[str]] = {"p0": set(), "p1": set()}
    for record in _jsonl(OBSERVATIONS):
        if record["arm"] in arms:
            arms[record["arm"]].add(record["neutral_case_id"])
    return sorted(arms["p0"] & arms["p1"])


@dataclass(frozen=True)
class TestCase:
    case_id: str
    text: str
    label: str  # ham / spam / smishing
    stratum: str  # conforming / unreachable (from reachable_link), or "transfer"
    in_267: bool = False
    cohort: str = ""
    frozen_p0: str | None = None  # malicious / legitimate
    adopted_p0: str | None = None  # phishing / spam / legitimate (three-way label)
    adopted_p1: str | None = None
    source: str = ""


def _log_access(what: str, reason: str) -> None:
    freeze = PACKAGE_ROOT / "FREEZE.json"
    entry = {
        "utc": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        "what": what,
        "reason": reason,
        "freeze_present": freeze.exists(),
    }
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    with open(artifact("test_access_log.jsonl"), "a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")


def load_test_labelled(reason: str) -> list[TestCase]:
    """Gold labels and prior predictions for the 283. Logged."""

    _log_access("test_283_labels", reason)
    texts = load_test_texts()
    strata = {record["neutral_case_id"]: record for record in _jsonl(STRATA)}
    if set(strata) != set(texts):
        raise ValueError("strata file and case file disagree on the 283 IDs")
    labels = {record["case_id"]: record["label"] for record in _jsonl(TEST_LABELS)}
    adopted: dict[str, dict[str, str]] = {"p0": {}, "p1": {}}
    for record in _jsonl(OBSERVATIONS):
        if record["arm"] in adopted:
            adopted[record["arm"]][record["neutral_case_id"]] = record["label"]
    matched = set(adopted["p0"]) & set(adopted["p1"])
    cases = []
    for cid in sorted(texts):
        row = strata[cid]
        label = GOLD_TO_LABEL[row["gold"]]
        if labels[cid] != label:
            raise ValueError(f"label files disagree for {cid}")
        cases.append(
            TestCase(
                case_id=cid,
                text=texts[cid],
                label=label,
                stratum="conforming" if row["reachable_link"] else "unreachable",
                in_267=cid in matched,
                cohort=row["cohort"],
                frozen_p0=row["p0_prediction"],
                adopted_p0=adopted["p0"].get(cid),
                adopted_p1=adopted["p1"].get(cid),
                source="smishx",
            )
        )
    return cases


def load_transfer_labelled(reason: str) -> list[TestCase]:
    """Gold labels for the transfer 209. Logged."""

    _log_access("transfer_209_labels", reason)
    texts = load_transfer_texts()
    cases = []
    for record in _jsonl(TRANSFER_LABELS):
        cases.append(
            TestCase(
                case_id=record["case_id"],
                text=texts[record["case_id"]],
                label=GOLD_TO_LABEL[record["label"]],
                stratum="transfer",
                source=record.get("source", ""),
            )
        )
    return sorted(cases, key=lambda case: case.case_id)


def verify_counts(reason: str = "phase1 count verification required by the build brief") -> dict:
    """Reproduce the published counts. Reads labels and the *earlier* systems' predictions only."""

    from collections import Counter

    cases = load_test_labelled(reason)
    transfer = load_transfer_labelled(reason)
    c283 = dict(Counter(case.label for case in cases))
    matched = [case for case in cases if case.in_267]
    c267 = dict(Counter(case.label for case in matched))

    def confusion(pairs):
        out = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
        for gold_malicious, predicted_malicious in pairs:
            key = ("t" if gold_malicious == predicted_malicious else "f") + ("p" if predicted_malicious else "n")
            out[key] += 1
        return out

    frozen = confusion((case.label != "ham", case.frozen_p0 != "legitimate") for case in matched)
    adopted_p0 = confusion((case.label != "ham", case.adopted_p0 != "legitimate") for case in matched)
    adopted_p1 = confusion((case.label != "ham", case.adopted_p1 != "legitimate") for case in matched)
    report = {
        "test_283": c283,
        "matched_267": c267,
        "matched_267_malicious": sum(case.label != "ham" for case in matched),
        "strata_283": dict(Counter(case.stratum for case in cases)),
        "strata_267": dict(Counter(case.stratum for case in matched)),
        "frozen_p0_on_267": frozen,
        "adopted_p0_on_267": adopted_p0,
        "adopted_p1_on_267": adopted_p1,
        "transfer_209": dict(Counter(case.label for case in transfer)),
        "transfer_by_source": dict(Counter(f"{case.source}:{case.label}" for case in transfer)),
        "checks": {
            "283_counts": c283 == EXPECTED_283,
            "267_counts": c267 == EXPECTED_267,
            "frozen_p0_267": frozen == EXPECTED_FROZEN_P0_267,
            "transfer_counts": dict(Counter(case.label for case in transfer)) == EXPECTED_TRANSFER,
            "ids_match_canonical_hash": True,
        },
    }
    report["all_checks_pass"] = all(report["checks"].values())
    return report
