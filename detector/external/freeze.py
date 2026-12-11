"""The freeze of the external test: everything the run depends on, hashed before it runs.

    py -m detector.external.freeze write     write detector/external/FREEZE_EXTERNAL.json
    py -m detector.external.freeze verify    re-hash and list anything that changed since

``run --run`` refuses to make a paid call unless this file exists and still
matches. It covers this package's code, the plan with its pass marks, the
manifest and the list of messages. v3.1 itself (the decision code and the bar)
is covered by ``v3/FREEZE_V31.json`` and the code under it by ``FREEZE.json``;
both must still verify. Writing or checking reads no label and makes no model call.
"""

from __future__ import annotations

import datetime as dt
import json
import sys

from .. import freeze as freeze_mod
from ..paths import PACKAGE_ROOT, artifact, sha256_file
from ..v3 import freeze_v31

PATH = PACKAGE_ROOT / "external" / "FREEZE_EXTERNAL.json"
FILES = ("external/PLAN.md", "manifests/external_manifest.json")
SAMPLE = ("external", "sample.json")


def build() -> dict:
    code = {path.relative_to(PACKAGE_ROOT).as_posix(): freeze_mod.sha_text_file(path)
            for path in sorted((PACKAGE_ROOT / "external").glob("*.py"))}
    files = {name: freeze_mod.sha_text_file(PACKAGE_ROOT / name) if (PACKAGE_ROOT / name).exists() else "MISSING" for name in FILES}
    sample = artifact(*SAMPLE)
    return {
        "schema": "detector.freeze_external/1",
        "code": code,
        "files": files,
        "sample_sha256": sha256_file(sample) if sample.exists() else "MISSING",
        "v31_freeze_sha256": freeze_mod.sha_text_file(freeze_v31.PATH),
        "v31_freeze_intact": not freeze_v31.verify(),
    }


def write() -> dict:
    record = build()
    missing = [name for name, digest in record["files"].items() if digest == "MISSING"]
    if missing or record["sample_sha256"] == "MISSING":
        raise SystemExit(f"cannot freeze: missing {missing or 'the sample'}")
    if not record["v31_freeze_intact"]:
        raise SystemExit("cannot freeze: the v3.1 freeze (or the v2 freeze under it) no longer verifies")
    record["frozen_at_utc"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    record["git_commit_before_freeze"] = freeze_mod._git("rev-parse", "HEAD")
    PATH.write_text(json.dumps(record, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return record


def verify() -> list[str]:
    """Differences between the freeze file and the current state. Empty means nothing moved."""

    if not PATH.exists():
        return ["FREEZE_EXTERNAL.json does not exist"]
    frozen, current = json.loads(PATH.read_text(encoding="utf-8")), build()
    problems = []
    for section in ("code", "files"):
        for name in sorted(set(frozen[section]) | set(current[section])):
            if frozen[section].get(name) != current[section].get(name):
                problems.append(f"{section}: {name} changed since the external-test freeze")
    for key in ("sample_sha256", "v31_freeze_sha256"):
        if frozen[key] != current[key]:
            problems.append(f"{key} changed since the external-test freeze")
    if not current["v31_freeze_intact"]:
        problems.append("the v3.1 freeze (or the v2 freeze under it) no longer verifies")
    return problems


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else "verify"
    if command == "write":
        record = write()
        print(f"written {PATH} ({len(record['code'])} code files)")
    else:
        problems = verify()
        print("external-test freeze intact" if not problems else "\n".join(problems))
        sys.exit(1 if problems else 0)
