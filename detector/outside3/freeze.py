"""The freeze of the third outside test: everything the run depends on, hashed before it runs.

    py -m detector.outside3.freeze write     write detector/outside3/FREEZE_OUTSIDE3.json
    py -m detector.outside3.freeze verify    re-hash and list anything that changed since

``run --run`` refuses to make a paid call or a link request unless this file
exists and still matches. It covers this package's code (the sheet's reader
and the label rule included), v3.3's two files (``live/resolve.py``,
``live/check.py``), the v3.2b rule under it (``dev/sender.py``), the plan with
its pass marks, the two manifests, the list of messages, and the sheet's
private key, which says which row is which message. The three earlier freezes
must still verify. Writing or checking reads no label and makes no model call.

The person's labels are not in the freeze: they do not exist when it is
written. The run records their hash when it starts.
"""

from __future__ import annotations

import datetime as dt
import json
import sys

from .. import freeze as freeze_mod
from ..external import freeze as freeze_external
from ..outside2 import freeze as freeze_second
from ..paths import PACKAGE_ROOT, artifact, sha256_file
from ..v3 import freeze_v31

PATH = PACKAGE_ROOT / "outside3" / "FREEZE_OUTSIDE3.json"
CODE = ("live/__init__.py", "live/resolve.py", "live/check.py", "dev/sender.py")  # v3.3 and the rule under it, outside this package
FILES = ("outside3/PLAN.md", "manifests/outside3_manifest.json", "manifests/outside3_labelling_manifest.json")
DATA = {"sample": ("outside3", "sample.json"), "labelling_sample": ("labelling", "sample.json"), "sheet_key": ("labelling", "key.json")}


def build() -> dict:
    code = {path.relative_to(PACKAGE_ROOT).as_posix(): freeze_mod.sha_text_file(path)
            for path in [*sorted((PACKAGE_ROOT / "outside3").glob("*.py")), *(PACKAGE_ROOT / name for name in CODE)]}
    files = {name: freeze_mod.sha_text_file(PACKAGE_ROOT / name) if (PACKAGE_ROOT / name).exists() else "MISSING" for name in FILES}
    data = {name: sha256_file(artifact(*parts)) if artifact(*parts).exists() else "MISSING" for name, parts in DATA.items()}
    return {
        "schema": "detector.freeze_outside3/1",
        "code": code,
        "files": files,
        "data": data,
        "v31_freeze_sha256": freeze_mod.sha_text_file(freeze_v31.PATH),
        "second_freeze_sha256": freeze_mod.sha_text_file(freeze_second.PATH),
        "v31_freeze_intact": not freeze_v31.verify(),
        "external_freeze_intact": not freeze_external.verify(),
        "second_freeze_intact": not freeze_second.verify(),
    }


def write() -> dict:
    record = build()
    missing = [name for section in ("files", "data") for name, digest in record[section].items() if digest == "MISSING"]
    if missing:
        raise SystemExit(f"cannot freeze: missing {missing}")
    if not (record["v31_freeze_intact"] and record["external_freeze_intact"] and record["second_freeze_intact"]):
        raise SystemExit("cannot freeze: an earlier freeze (v2, v3.1, the first or the second outside test) no longer verifies")
    record["frozen_at_utc"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    record["git_commit_before_freeze"] = freeze_mod._git("rev-parse", "HEAD")
    PATH.write_text(json.dumps(record, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return record


def verify() -> list[str]:
    """Differences between the freeze file and the current state. Empty means nothing moved."""

    if not PATH.exists():
        return ["FREEZE_OUTSIDE3.json does not exist"]
    frozen, current = json.loads(PATH.read_text(encoding="utf-8")), build()
    problems = []
    for section in ("code", "files", "data"):
        for name in sorted(set(frozen[section]) | set(current[section])):
            if frozen[section].get(name) != current[section].get(name):
                problems.append(f"{section}: {name} changed since the third-outside-test freeze")
    for key in ("v31_freeze_sha256", "second_freeze_sha256"):
        if frozen[key] != current[key]:
            problems.append(f"{key} changed since the third-outside-test freeze")
    if not current["v31_freeze_intact"]:
        problems.append("the v3.1 freeze (or the v2 freeze under it) no longer verifies")
    if not current["external_freeze_intact"]:
        problems.append("the first outside test's freeze no longer verifies")
    if not current["second_freeze_intact"]:
        problems.append("the second outside test's freeze no longer verifies")
    return problems


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else "verify"
    if command == "write":
        record = write()
        print(f"written {PATH} ({len(record['code'])} code files)")
    else:
        problems = verify()
        print("third-outside-test freeze intact" if not problems else "\n".join(problems))
        sys.exit(1 if problems else 0)
