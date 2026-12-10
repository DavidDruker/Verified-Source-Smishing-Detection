"""The freeze file: everything the evaluation depends on, hashed before it runs.

    py -m detector.freeze write     write detector/FREEZE.json
    py -m detector.freeze verify    re-hash and list anything that changed since

``evaluate`` refuses to run without a freeze file whose hashes still match.
Writing the file does not read any held-out label or prediction.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import subprocess
import sys

from . import combiner as combiner_mod
from . import judgement as judgement_mod
from .facts import links as links_mod
from .facts import llm_facts as facts_mod
from .llm import base as llm_base
from .paths import ARTIFACTS, PACKAGE_ROOT, REPO_ROOT, sha256_file

FREEZE_PATH = PACKAGE_ROOT / "FREEZE.json"
PLAN_PATH = PACKAGE_ROOT / "ANALYSIS_PLAN.md"
# Files whose content decides the result. The freeze file itself, reports and the two modules that
# only render reports from results already written are excluded.
CODE_GLOBS = ("*.py", "facts/*.py", "llm/*.py", "models/*.py", "config/*.json", "data/registry/*.json", "ANALYSIS_PLAN.md")
EXCLUDED_CODE = ("config/paths.local.json", "report.py", "report_corpus.py")
MANIFESTS = ("corpus_manifest.json", "leakage_report.json", "folds_manifest.json", "subset_manifest.json", "combiner_manifest.json")


def _sha_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha_text_file(path) -> str:
    """SHA-256 of a text file with line endings normalised, so a checkout with CRLF hashes the same."""

    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def _git(*args: str) -> str:
    try:
        return subprocess.run(["git", *args], cwd=REPO_ROOT, capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        return ""


def code_hashes() -> dict[str, str]:
    files = sorted({path for pattern in CODE_GLOBS for path in PACKAGE_ROOT.glob(pattern)})
    return {path.relative_to(PACKAGE_ROOT).as_posix(): sha_text_file(path) for path in files
            if path.relative_to(PACKAGE_ROOT).as_posix() not in EXCLUDED_CODE}


def artefact_hashes(tag: str) -> dict[str, str]:
    wanted = [
        ("corpus/pool.jsonl",), ("models/folds.json",), ("subset/train_subset.json",), ("psl/public_suffix_list.dat",),
        ("models/tfidf/all/final.joblib",), ("models/tfidf/core/final.joblib",),
        ("models/transformer/all/final/model.safetensors",), ("models/transformer/core/final/model.safetensors",),
    ]
    wanted += [(f"combiner/{tag}/{name}.joblib",) for name in combiner_mod.VARIANTS]
    out = {}
    for (relative,) in wanted:
        path = ARTIFACTS / relative
        out[relative] = sha256_file(path) if path.exists() else "MISSING"
    for variant in ("all", "core"):  # the tokenizer and model configuration saved next to the weights
        for path in sorted((ARTIFACTS / "models" / "transformer" / variant / "final").glob("*")):
            if path.is_file():
                out.setdefault(path.relative_to(ARTIFACTS).as_posix(), sha256_file(path))
    return out


def build() -> dict:
    config = llm_base.load_config()
    manifest = json.loads((PACKAGE_ROOT / "manifests" / "combiner_manifest.json").read_text(encoding="utf-8"))
    tag = manifest["run_tag"]
    access_log = ARTIFACTS / "test_access_log.jsonl"
    return {
        "schema": "detector.freeze/1",
        "created_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "git_commit": _git("rev-parse", "HEAD"),
        "git_dirty_files": [line for line in _git("status", "--porcelain").splitlines() if line.strip()],
        "run_tag": tag,
        "llm": {
            "provider": config["provider"], "model": config["model"], "effort": config.get("effort"),
            "facts_prompt_version": facts_mod.PROMPT_VERSION,
            "facts_prompt_sha256": _sha_text(facts_mod.SYSTEM + json.dumps(facts_mod.SCHEMA, sort_keys=True)),
            "judgement_prompt_version": judgement_mod.PROMPT_VERSION,
            "judgement_prompt_sha256": _sha_text(judgement_mod.SYSTEM + json.dumps(judgement_mod.SCHEMA, sort_keys=True)),
            "plain_baseline_prompt_sha256": _sha_text(judgement_mod.PLAIN_SYSTEM + json.dumps(judgement_mod.SCHEMA, sort_keys=True)),
        },
        "thresholds": {name: block["thresholds"] for name, block in manifest["variants"].items()},
        "primary_specificity_target": combiner_mod.SPECIFICITY_TARGETS[0],
        "analysis_plan_sha256": sha_text_file(PLAN_PATH),
        "code": code_hashes(),
        "manifests": {name: sha_text_file(PACKAGE_ROOT / "manifests" / name) for name in MANIFESTS},
        "artefacts": artefact_hashes(tag),
        "link_evidence": links_mod.default_store().digest(),
        "held_out_access_log": {
            "entries_at_freeze": len(access_log.read_text(encoding="utf-8").splitlines()) if access_log.exists() else 0,
            "sha256_at_freeze": sha256_file(access_log) if access_log.exists() else "",
        },
    }


def write() -> dict:
    record = build()
    missing = [name for name, digest in record["artefacts"].items() if digest == "MISSING"]
    if missing:
        raise SystemExit(f"cannot freeze: artefacts missing: {missing}")
    FREEZE_PATH.write_text(json.dumps(record, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return record


def verify() -> list[str]:
    """Differences between the freeze file and the current state. Empty means nothing moved."""

    if not FREEZE_PATH.exists():
        return ["FREEZE.json does not exist"]
    frozen = json.loads(FREEZE_PATH.read_text(encoding="utf-8"))
    current = build()
    problems = []
    for section in ("code", "manifests", "artefacts"):
        for name in sorted(set(frozen[section]) | set(current[section])):
            if frozen[section].get(name) != current[section].get(name):
                problems.append(f"{section}: {name} changed since the freeze")
    for key in ("llm", "thresholds", "analysis_plan_sha256", "run_tag", "link_evidence"):
        if frozen[key] != current[key]:
            problems.append(f"{key} changed since the freeze")
    return problems


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else "verify"
    if command == "write":
        record = write()
        print(f"written {FREEZE_PATH} ({len(record['code'])} code files, {len(record['artefacts'])} artefacts)")
    else:
        problems = verify()
        print("freeze intact" if not problems else "\n".join(problems))
        sys.exit(1 if problems else 0)
