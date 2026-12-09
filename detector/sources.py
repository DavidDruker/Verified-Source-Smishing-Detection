"""Loaders for every text source. Each returns ``Row`` records and nothing else.

A loader never filters on content beyond what the source itself defines (for
example IMC25's ``language`` column) and never looks at the test sets. Label
mapping to ham / spam / smishing happens here because it is a property of the
source's own vocabulary.

``coarse`` marks a label that the source drew from a two-class vocabulary. UCI
is the only such source: its ``spam`` means "not ham" and predates the
spam / smishing split, so it cannot contradict a three-class source that calls
the same text ``smishing``.
"""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable

from .paths import source_path

csv.field_size_limit(1 << 30)

LABELS = ("ham", "spam", "smishing")


@dataclass(frozen=True)
class Row:
    source: str
    row: str  # position or native identifier inside the source file
    text: str
    label: str | None  # ham / spam / smishing, or None when the source is unlabelled
    raw_label: str = ""
    coarse: bool = False
    skip: str = ""  # non-empty: the row is not a usable single message; the value says why
    meta: dict = field(default_factory=dict, compare=False, hash=False)


@dataclass(frozen=True)
class SourceSpec:
    name: str
    path: str  # "ARCH:relative" or "SS:relative"
    loader: Callable[[Path], list[Row]]
    role: str  # train | leakage_only
    group: str  # core | extended | none
    note: str = ""


def _decode_mixed(raw: bytes) -> str:
    """Decode a file that is mostly UTF-8 with stray single-byte characters."""

    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        pass
    lines = []
    for line in raw.split(b"\n"):
        try:
            lines.append(line.decode("utf-8"))
        except UnicodeDecodeError:
            lines.append(line.decode("cp1252", errors="replace"))
    return "\n".join(lines)


def _read_csv(path: Path) -> list[dict[str, str]]:
    text = _decode_mixed(path.read_bytes())
    return list(csv.DictReader(io.StringIO(text, newline="")))


_THREE_CLASS = {
    "ham": "ham",
    "legitimate": "ham",
    "legit": "ham",
    "spam": "spam",
    "smishing": "smishing",
    "phishing": "smishing",
}


def _map3(value: str) -> str | None:
    return _THREE_CLASS.get(value.strip().casefold())


def load_smishx(path: Path) -> list[Row]:
    rows = []
    for index, record in enumerate(_read_csv(path)):
        rows.append(Row("smishx", str(index), record["SMS"], _map3(record["label"]), record["label"]))
    return rows


def load_uci(path: Path) -> list[Row]:
    rows = []
    for index, line in enumerate(path.read_text(encoding="utf-8").split("\n")):
        if not line.strip():
            continue
        raw_label, _, text = line.partition("\t")
        label = {"ham": "ham", "spam": "spam"}.get(raw_label.strip())
        rows.append(Row("uci", str(index), text, label, raw_label, coarse=(label == "spam")))
    return rows


def _load_label_text(name: str) -> Callable[[Path], list[Row]]:
    def loader(path: Path) -> list[Row]:
        rows = []
        for index, record in enumerate(_read_csv(path)):
            rows.append(Row(name, str(index), record["TEXT"], _map3(record["LABEL"]), record["LABEL"]))
        return rows

    return loader


def load_smishtank(path: Path) -> list[Row]:
    """All rows are user-reported smishing. ``MainText`` is the message body."""

    rows = []
    for index, record in enumerate(_read_csv(path)):
        text = record.get("MainText") or record.get("Fulltext") or ""
        meta = {
            "sender": (record.get("Sender") or "").strip(),
            "sender_type": (record.get("SenderType") or "").strip(),
            "url_field": (record.get("Url") or "").strip(),
        }
        rows.append(Row("smishtank", record.get("messageid") or str(index), text, "smishing", "smishing", meta=meta))
    return rows


def load_imc25(path: Path) -> list[Row]:
    """English rows only. ``scam_type == spam`` is spam; every other type is smishing."""

    rows = []
    for index, record in enumerate(_read_csv(path)):
        if (record.get("language") or "").strip() != "English":
            continue
        scam_type = (record.get("scam_type") or "").strip().casefold()
        if not scam_type:
            label = None
        elif scam_type == "spam":
            label = "spam"
        else:
            label = "smishing"
        meta = {"sender_type": (record.get("sender_id") or "").strip(), "scam_type": scam_type}
        text = record.get("text") or ""
        # 116 English rows hold a Python-list dump of several messages, not one SMS.
        skip = "multi_message_list" if text.lstrip().startswith("['") or text.lstrip().startswith('["') else ""
        rows.append(Row("imc25", str(index), text, label, scam_type, skip=skip, meta=meta))
    return rows


def load_hard_ham(path: Path) -> list[Row]:
    rows = []
    for record in json.loads(path.read_text(encoding="utf-8")):
        rows.append(Row("hard_ham", record["id"], record["text"], _map3(record["label"]), record["label"]))
    return rows


def load_ncsu(path: Path) -> list[Row]:
    """Unlabelled. Loaded for leakage matching only and never trained on."""

    rows = []
    for index, record in enumerate(_read_csv(path)):
        rows.append(Row("ncsu", record.get("messageID") or str(index), record.get("message") or "", None))
    return rows


SOURCES: tuple[SourceSpec, ...] = (
    SourceSpec("smishx", "ARCH:external_references/SmishX/data/dataset.csv", load_smishx, "train", "core",
               "1,200 rows; the 283 test messages are a subset and are removed by text matching"),
    SourceSpec("uci", "ARCH:sources/uci-sms-spam-collection/SMSSpamCollection", load_uci, "train", "core",
               "two-class; spam is a coarse label"),
    SourceSpec("mendeley", "ARCH:sources/feasibility_audit/mendeley_sms_phishing_mirror_v1/Dataset_5971.csv",
               _load_label_text("mendeley"), "train", "core", "Mishra & Soni"),
    SourceSpec("munoz_islam",
               "SS:scratch_dataset_balanced/A Balanced Dataset for Spam and Smishing Detection/Dataset_10191.csv",
               _load_label_text("munoz_islam"), "train", "extended", "partly LLM-generated"),
    SourceSpec("smishtank", "ARCH:sources/dhard4_smishtank_dataset.csv", load_smishtank, "train", "core",
               "all smishing"),
    SourceSpec("imc25", "ARCH:sources/feasibility_audit/imc25_smishing_ccby4.csv", load_imc25, "train", "extended",
               "English rows only; <URL> placeholders; no legitimate messages"),
    SourceSpec("hard_ham", "SS:smishsentinel/ml_models/hard_ham_training_v1.json", load_hard_ham, "train", "core",
               "145 hand-written legitimate messages"),
    SourceSpec("ncsu", "ARCH:sources/wspr-ncsu-sms-phishing/phishing_messages.csv", load_ncsu, "leakage_only", "none",
               "unlabelled; never trained on"),
)

# Lower number wins when one representative must stand for several duplicates.
# Core sources come first so that a duplicate cluster with any core member is
# represented by a core member and survives the "no Munoz-Islam / IMC25" ablation.
SOURCE_PRIORITY = {"smishx": 0, "mendeley": 1, "uci": 2, "smishtank": 3, "hard_ham": 4, "munoz_islam": 5, "imc25": 6}
EXTENDED_SOURCES = frozenset({"munoz_islam", "imc25"})


def load(spec: SourceSpec) -> list[Row]:
    return spec.loader(source_path(spec.path))


def load_training_rows() -> Iterable[tuple[SourceSpec, list[Row]]]:
    for spec in SOURCES:
        if spec.role == "train":
            yield spec, load(spec)
