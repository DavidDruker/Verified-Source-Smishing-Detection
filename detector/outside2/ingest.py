"""Turn the full Hugging Face file into a list of messages. Standard library only; no model call.

    py -I -c "import sys, runpy; sys.path.insert(0, sys.argv[1]); runpy.run_module('detector.outside2.ingest', run_name='__main__')" <repo root>

The download is data from the internet, so this step imports nothing but the
standard library. It refuses a file whose columns are not the ones the
dataset's card lists, and it keeps every field as the source wrote it: nothing
is judged here.

Source: Hugging Face ``gandharvbakshi/SMS-dataset-OTP-OTP_INTENT_Phishing``,
``classification_results_with_phishing_llm_balanced_with_sender.csv`` (MIT; access is granted
by the dataset's author on request). It is the full file behind the 10,000-row
preview used in the first outside test.

Writes ``artifacts/external_full/normalised.jsonl`` and ``artifacts/external_full/ingest.json``
(both gitignored) and returns counts.
"""

from __future__ import annotations

import collections
import csv
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "artifacts" / "external_full"
FILE = ROOT / "hf_full" / "classification_results_with_phishing_llm_balanced_with_sender.csv"
OUT = ROOT / "normalised.jsonl"
SUMMARY = ROOT / "ingest.json"
ORIGIN = "https://huggingface.co/datasets/gandharvbakshi/SMS-dataset-OTP-OTP_INTENT_Phishing"
LICENCE = "MIT"
COLUMNS = ("original_index", "sms_text", "predicted_is_otp", "predicted_otp_intent", "classification_status", "batch_number",
           "is_phishing_original", "sender")
ROWS_ON_THE_CARD = 73470
_FLAG = {"true": "phishing", "false": "not_phishing"}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def read(path: Path) -> list[dict]:
    csv.field_size_limit(10**9)
    # "utf-8-sig" drops a byte-order mark at the start of the file, if there is one; otherwise it reads as UTF-8.
    with open(path, encoding="utf-8-sig", errors="replace", newline="") as handle:
        reader = csv.DictReader(handle)
        found = tuple(name.strip() for name in (reader.fieldnames or ()))
        if set(found) != set(COLUMNS):
            raise SystemExit(f"{path.name} does not have the expected columns; found {sorted(found)}")
        rows = list(reader)
    out = []
    for index, row in enumerate(rows):
        row = {(key or "").strip(): (value or "") for key, value in row.items() if key is not None}
        out.append({"source": "hf_full", "row": index, "text": row["sms_text"],
                    # Anything but a plain true/false is kept as "unrecognised", which no rule accepts.
                    "source_label": _FLAG.get(row["is_phishing_original"].strip().lower(), "unrecognised"),
                    "meta": {"sender": row["sender"], "status": row["classification_status"].strip(), "intent": row["predicted_otp_intent"],
                             "original_index": row["original_index"], "batch": row["batch_number"]}})
    return out


def build(path: Path = FILE) -> dict:
    if not path.exists():
        raise SystemExit(f"{path} is not there: the file has not been downloaded")
    records = read(path)
    with open(OUT, "w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
    summary = {"file": path.name, "origin": ORIGIN, "licence": LICENCE, "bytes": path.stat().st_size, "sha256": sha256(path),
               "rows": len(records), "rows_on_the_card": ROWS_ON_THE_CARD,
               "by_status": dict(sorted(collections.Counter(r["meta"]["status"] for r in records).items())),
               "by_source_label": dict(sorted(collections.Counter(r["source_label"] for r in records).items())),
               "with_a_sender": sum(bool(r["meta"]["sender"].strip()) for r in records),
               "normalised_sha256": ""}
    summary["normalised_sha256"] = sha256(OUT)
    SUMMARY.write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return summary


def summary() -> dict:
    return json.loads(SUMMARY.read_text(encoding="utf-8"))


def load() -> list[dict]:
    with open(OUT, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle]


if __name__ == "__main__":
    print(json.dumps(build(), indent=1))
