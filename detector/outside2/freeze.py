"""The freeze of the second outside test: everything the run depends on, hashed before it runs.

    py -m detector.outside2.freeze write     write detector/outside2/FREEZE_OUTSIDE2.json
    py -m detector.outside2.freeze verify    re-hash and list anything that changed since

``run --run`` refuses to make a paid call unless this file exists and still
matches. It covers this package's code, the v3.2b rule and its two lookup
prompts (``dev/sender.py``), the plan with its pass marks, the manifest and the
list of messages. v3.1 and the first outside test stay under their own freezes,
which must still verify. Writing or checking reads no label and makes no model call.
"""

from __future__ import annotations

import datetime as dt
import json
import sys

from .. import freeze as freeze_mod
from ..external import freeze as freeze_external
from ..paths import PACKAGE_ROOT, artifact, sha256_file
from ..v3 import freeze_v31

PATH = PACKAGE_ROOT / "outside2" / "FREEZE_OUTSIDE2.json"
CODE = ("dev/sender.py",)  # v3.2b itself, outside this package
FILES = ("outside2/PLAN.md", "manifests/outside2_manifest.json", "dev/V32_DESIGN.md")
SAMPLE = ("external_full", "sample.json")


def build() -> dict:
    code = {path.relative_to(PACKAGE_ROOT).as_posix(): freeze_mod.sha_text_file(path)
            for path in [*sorted((PACKAGE_ROOT / "outside2").glob("*.py")), *(PACKAGE_ROOT / name for name in CODE)]}
    files = {name: freeze_mod.sha_text_file(PACKAGE_ROOT / name) if (PACKAGE_ROOT / name).exists() else "MISSING" for name in FILES}
    sample = artifact(*SAMPLE)
    return {
        "schema": "detector.freeze_outside2/1",
        "code": code,
        "files": files,
        "sample_sha256": sha256_file(sample) if sample.exists() else "MISSING",
        "v31_freeze_sha256": freeze_mod.sha_text_file(freeze_v31.PATH),
        "v31_freeze_intact": not freeze_v31.verify(),
        "external_freeze_intact": not freeze_external.verify(),
    }


def write() -> dict:
    record = build()
    missing = [name for name, digest in record["files"].items() if digest == "MISSING"]
    if missing or record["sample_sha256"] == "MISSING":
        raise SystemExit(f"cannot freeze: missing {missing or 'the sample'}")
    if not (record["v31_freeze_intact"] and record["external_freeze_intact"]):
        raise SystemExit("cannot freeze: an earlier freeze (v2, v3.1 or the first outside test) no longer verifies")
    record["frozen_at_utc"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    record["git_commit_before_freeze"] = freeze_mod._git("rev-parse", "HEAD")
    PATH.write_text(json.dumps(record, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return record


def verify() -> list[str]:
    """Differences between the freeze file and the current state. Empty means nothing moved."""

    if not PATH.exists():
        return ["FREEZE_OUTSIDE2.json does not exist"]
    frozen, current = json.loads(PATH.read_text(encoding="utf-8")), build()
    problems = []
    for section in ("code", "files"):
        for name in sorted(set(frozen[section]) | set(current[section])):
            if frozen[section].get(name) != current[section].get(name):
                problems.append(f"{section}: {name} changed since the second-outside-test freeze")
    for key in ("sample_sha256", "v31_freeze_sha256"):
        if frozen[key] != current[key]:
            problems.append(f"{key} changed since the second-outside-test freeze")
    if not current["v31_freeze_intact"]:
        problems.append("the v3.1 freeze (or the v2 freeze under it) no longer verifies")
    if not current["external_freeze_intact"]:
        problems.append("the first outside test's freeze no longer verifies")
    return problems


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else "verify"
    if command == "write":
        record = write()
        print(f"written {PATH} ({len(record['code'])} code files)")
    else:
        problems = verify()
        print("second-outside-test freeze intact" if not problems else "\n".join(problems))
        sys.exit(1 if problems else 0)
