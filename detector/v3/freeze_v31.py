"""The v3.1 freeze: everything the confirmation run depends on, hashed before it runs.

    py -m detector.v3.freeze_v31 write     write detector/v3/FREEZE_V31.json
    py -m detector.v3.freeze_v31 verify    re-hash and list anything that changed since

``confirm --run`` refuses to make a paid call unless this file exists and still
matches. It covers the v3 code, the clearing bar, the plan with its pass marks,
and the list of fresh messages. The v2 code it builds on (prompts, facts, rules,
the model configuration) is covered by ``FREEZE.json``, which must still verify.
Writing or checking the file reads no label and makes no model call.
"""

from __future__ import annotations

import datetime as dt
import json
import sys

from .. import freeze as freeze_mod
from ..paths import PACKAGE_ROOT, artifact, sha256_file

PATH = PACKAGE_ROOT / "v3" / "FREEZE_V31.json"
PLAN = PACKAGE_ROOT / "v3" / "CONFIRMATION_PLAN.md"
FILES = ("v3/v31.json", "v3/CONFIRMATION_PLAN.md", "manifests/v31_fresh_manifest.json")


def build() -> dict:
    code = {path.relative_to(PACKAGE_ROOT).as_posix(): freeze_mod.sha_text_file(path)
            for path in sorted((PACKAGE_ROOT / "v3").glob("*.py"))}
    files = {name: freeze_mod.sha_text_file(PACKAGE_ROOT / name) if (PACKAGE_ROOT / name).exists() else "MISSING" for name in FILES}
    sample = artifact("v3", "fresh_sample.json")
    bar = json.loads((PACKAGE_ROOT / "v3" / "v31.json").read_text(encoding="utf-8")) if (PACKAGE_ROOT / "v3" / "v31.json").exists() else {}
    return {
        "schema": "detector.freeze_v31/1",
        "code": code,
        "files": files,
        "fresh_sample_sha256": sha256_file(sample) if sample.exists() else "MISSING",
        "clear_below": bar.get("clear_below"),
        "v2_freeze_sha256": freeze_mod.sha_text_file(freeze_mod.FREEZE_PATH),
        "v2_freeze_intact": not freeze_mod.verify(),
    }


def write() -> dict:
    record = build()
    missing = [name for name, digest in record["files"].items() if digest == "MISSING"]
    if missing or record["fresh_sample_sha256"] == "MISSING":
        raise SystemExit(f"cannot freeze: missing {missing or 'the fresh sample'}")
    if not record["v2_freeze_intact"]:
        raise SystemExit("cannot freeze: the v2 freeze no longer verifies")
    record["frozen_at_utc"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    record["git_commit_before_freeze"] = freeze_mod._git("rev-parse", "HEAD")
    PATH.write_text(json.dumps(record, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return record


def verify() -> list[str]:
    """Differences between the v3.1 freeze file and the current state. Empty means nothing moved."""

    if not PATH.exists():
        return ["FREEZE_V31.json does not exist"]
    frozen, current = json.loads(PATH.read_text(encoding="utf-8")), build()
    problems = []
    for section in ("code", "files"):
        for name in sorted(set(frozen[section]) | set(current[section])):
            if frozen[section].get(name) != current[section].get(name):
                problems.append(f"{section}: {name} changed since the v3.1 freeze")
    for key in ("fresh_sample_sha256", "clear_below", "v2_freeze_sha256"):
        if frozen[key] != current[key]:
            problems.append(f"{key} changed since the v3.1 freeze")
    if not current["v2_freeze_intact"]:
        problems.append("the v2 freeze no longer verifies")
    return problems


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else "verify"
    if command == "write":
        record = write()
        print(f"written {PATH} ({len(record['code'])} code files, bar {record['clear_below']}%)")
    else:
        problems = verify()
        print("v3.1 freeze intact" if not problems else "\n".join(problems))
        sys.exit(1 if problems else 0)
