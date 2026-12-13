"""One label per message from a filled-in labelling sheet. No model call; the rule is mechanical.

- A message shown once has the label on its row.
- A message shown twice has that label only if the person gave it both times. If the two labels differ, the
  message counts as "not sure".
- A row left empty counts as "not sure".

A "not sure" message is in none of the groups (legitimate, spam, smishing) that the marks on shares are decided on.

The labels the test is decided on are the first sheet stored. A second person's
sheet, if there is one, is used only to report how often the two agree.
"""

from __future__ import annotations

import collections
import hashlib
import json

from ..paths import artifact
from . import sheet

LEGITIMATE, SPAM, SMISHING, UNSURE = "legitimate", "spam", "smishing", "not sure"
GOLD = {LEGITIMATE: "ham", SPAM: "spam", SMISHING: "smishing"}  # the detector's names for the three labels


def per_message(labels: dict[str, dict], key: dict[str, dict]) -> tuple[dict[str, str], dict]:
    """``({uid: label}, how consistent the person was)`` from the sheet's rows and its private key."""

    rows: dict[str, list[str]] = collections.defaultdict(list)
    for number in sorted(key):
        rows[key[number]["uid"]].append((labels.get(number) or {}).get("label") or UNSURE)
    out, pairs = {}, collections.Counter()
    for uid, given in rows.items():
        if len(set(given)) == 1:
            out[uid] = given[0]
        else:
            out[uid] = UNSURE
        if len(given) > 1:
            pairs[" / ".join(sorted(given))] += 1
    twice = sum(pairs.values())
    same = sum(count for pair, count in pairs.items() if len(set(pair.split(" / "))) == 1)
    empty = sum(not (labels.get(number) or {}).get("label") for number in key)
    return out, {"rows": len(key), "rows_left_empty": int(empty), "messages": len(out), "shown_twice": int(twice),
                 "same_label_both_times": int(same), "pairs_of_labels": dict(sorted(pairs.items())),
                 "labels": dict(sorted(collections.Counter(out.values()).items()))}


def stored() -> bool:
    return artifact(*sheet.LABELS_OUT).exists()


def sha256() -> str:
    return hashlib.sha256(artifact(*sheet.LABELS_OUT).read_bytes()).hexdigest()


def agreement(first: dict[str, str], second: dict[str, str]) -> dict:
    """How often two people gave a message the same label, with Cohen's kappa. Counts only."""

    uids = sorted(set(first) & set(second))
    table = collections.Counter((first[uid], second[uid]) for uid in uids)
    n = len(uids)
    same = sum(count for (a, b), count in table.items() if a == b)
    names = sorted({name for pair in table for name in pair})
    chance = sum(sum(c for (a, _), c in table.items() if a == name) * sum(c for (_, b), c in table.items() if b == name)
                 for name in names) / (n * n) if n else 0.0
    kappa = ((same / n - chance) / (1 - chance)) if n and chance < 1 else None
    return {"messages": n, "same_label": int(same), "share": (same / n if n else None), "cohens_kappa": kappa,
            "first_by_second": {f"{a} / {b}": int(count) for (a, b), count in sorted(table.items())}}


def second_person() -> dict | None:
    """The second sheet's labels per message, when one was stored (``sheet read --second``)."""

    path = artifact(*sheet.SECOND_OUT)
    if not path.exists():
        return None
    key = json.loads(artifact(*sheet.KEY).read_text(encoding="utf-8"))
    return per_message(json.loads(path.read_text(encoding="utf-8"))["labels"], key)[0]


def load() -> tuple[dict[str, str], dict]:
    """The stored labels (``py -m detector.outside3.sheet read <file>`` stores them only if the sheet has no fault)."""

    if not stored():
        raise SystemExit("no labels are stored yet: run  py -m detector.outside3.sheet read <the filled-in sheet>  first")
    data = json.loads(artifact(*sheet.LABELS_OUT).read_text(encoding="utf-8"))
    key = json.loads(artifact(*sheet.KEY).read_text(encoding="utf-8"))
    out, block = per_message(data["labels"], key)
    other = second_person()
    return out, {**block, "sheet_sha256": data["summary"]["sha256"], "labels_file_sha256": sha256(),
                 "second_person": agreement(out, other) if other is not None else None}
