"""Turn the three downloaded files into one list of messages. Standard library only; no model call.

    py -I -c "import sys, runpy; sys.path.insert(0, sys.argv[1]); runpy.run_module('detector.external.ingest', run_name='__main__')" <repo root>

(or ``py -m detector.external.ingest``). The downloads are data from the
internet, so this step imports nothing but the standard library and this
package's own reader, opens the archive in memory, and checks each file
against the hash recorded when it was downloaded.

Sources (downloaded 2026-12-10, with the user's approval):

- ``hf_sample10k``    Hugging Face ``gandharvbakshi/SMS-dataset-sample-10k``, ``sample_10k.csv``. MIT.
- ``revised_indian``  GitHub ``shshnk158/Multilingual-SMS-spam-detection-using-RNN``, ``Resources/revisedindiandataset.xls``.
                      No licence stated.
- ``exais``           GitHub ``AbayomiAlli/SMS-Spam-Dataset``, ``ExAIS_SMS Spam Dataset.zip``. No licence stated.

Writes ``artifacts/external/normalised.jsonl`` (gitignored: it holds message
text) and returns counts. Each record keeps the source's own label and fields;
nothing is judged here.
"""

from __future__ import annotations

import collections
import csv
import hashlib
import io
import json
import zipfile
from pathlib import Path

from . import xls

ROOT = Path(__file__).resolve().parent.parent / "artifacts" / "external"
OUT = ROOT / "normalised.jsonl"

FILES = {
    "hf_sample10k": ("hf_sample10k/sample_10k.csv", "https://huggingface.co/datasets/gandharvbakshi/SMS-dataset-sample-10k", "MIT"),
    "revised_indian": ("revised_indian/revisedindiandataset.xls",
                       "https://github.com/shshnk158/Multilingual-SMS-spam-detection-using-RNN (Resources/)", "none stated"),
    "exais": ("exais/ExAIS_SMS_Spam_Dataset.zip", "https://github.com/AbayomiAlli/SMS-Spam-Dataset", "none stated"),
}
SHA256 = {
    "hf_sample10k": "e5133915120cac8adb2cb5baff0ec9c96658fab961d943c32e11d757d0f222d9",
    "revised_indian": "a376aa19325035b77929b63f2acc551a825b12b061f814dfefd531ac8f061b63",
    "exais": "5911f5bb8ec6a6bf29068de1a44f27cad660d2334a446f2e3cf11220d8bdf222",
}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _hf(path: Path) -> list[dict]:
    csv.field_size_limit(10**9)
    with open(path, encoding="utf-8", errors="replace", newline="") as handle:
        rows = list(csv.DictReader(handle))
    return [{"source": "hf_sample10k", "row": index, "text": row["sms_text"] or "",
             "source_label": "phishing" if row["is_phishing_original"] == "True" else "not_phishing",
             "meta": {"sender": row["sender"], "status": row["classification_status"], "intent": row["predicted_otp_intent"],
                      "original_index": row["original_index"]}} for index, row in enumerate(rows)]


def _revised_indian(path: Path) -> list[dict]:
    table = xls.sheets(path)[0]
    if [str(c).strip().lower() for c in table[0]] != ["code", "label", "msg"]:
        raise SystemExit("revisedindiandataset.xls does not have the expected columns")
    out = []
    for index, (code, label, text) in enumerate(table[1:]):
        out.append({"source": "revised_indian", "row": index, "text": "" if text is None else str(text),
                    "source_label": str(label).strip().lower(), "meta": {"code": None if code is None else int(float(code))}})
    return out


def _exais(path: Path) -> list[dict]:
    """One file per volunteer, no header: kind, direction, sender, sender, date, id, label, text."""

    out = []
    with zipfile.ZipFile(path) as archive:
        names = sorted(n for n in archive.namelist() if n.lower().endswith(".csv") and "/USER " in n)
        for name in names:
            user = name.rsplit("/", 1)[-1][:-4]
            rows = list(csv.reader(io.StringIO(archive.read(name).decode("utf-8", "replace"))))
            for index, row in enumerate(rows):
                if len(row) < 8:
                    continue
                text = ",".join(cell for cell in row[7:] if cell != "")
                out.append({"source": "exais", "row": len(out), "text": text, "source_label": row[6].strip().lower(),
                            "meta": {"user": user, "line": index, "direction": row[1].strip().lower(), "sender": row[2].strip(),
                                     "date": row[4].strip()}})
    return out


READERS = {"hf_sample10k": _hf, "revised_indian": _revised_indian, "exais": _exais}


def build() -> dict:
    counts, records = {}, []
    for name, (relative, origin, licence) in FILES.items():
        path = ROOT / relative
        digest = sha256(path)
        if SHA256[name] and digest != SHA256[name]:
            raise SystemExit(f"{relative} is not the file that was downloaded on 2026-12-10")
        rows = READERS[name](path)
        records += rows
        counts[name] = {"file": relative.rsplit("/", 1)[-1], "origin": origin, "licence": licence, "bytes": path.stat().st_size,
                        "sha256": digest, "rows": len(rows),
                        "by_source_label": dict(sorted(collections.Counter(r["source_label"] for r in rows).items()))}
    with open(OUT, "w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
    return {"files": counts, "records": len(records), "normalised_sha256": sha256(OUT)}


def load() -> list[dict]:
    with open(OUT, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle]


if __name__ == "__main__":
    print(json.dumps(build(), indent=1))
