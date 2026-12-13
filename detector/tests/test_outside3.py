"""Offline unit tests for the labelling sample and its sheet.

Every message below is made up for the test. Nothing here calls a model, downloads a file or reads the data folders.

Run:  py -m unittest discover -s detector/tests -t .
"""

from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock
from xml.sax.saxutils import escape

from detector.outside3 import sample, sheet

MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PKG = "http://schemas.openxmlformats.org/package/2006/relationships"


def record(status: str = "success", label: str = "not_phishing", sender: str = "AD-ACMEBK") -> dict:
    return {"source": "hf_full", "row": 0, "text": "x", "source_label": label,
            "meta": {"sender": sender, "status": status, "intent": "NOT_OTP", "original_index": "1", "batch": "1"}}


def candidate(uid: str, group: str, family: str) -> dict:
    return {"uid": uid, "stratum": group, "family": family, "text": uid, "gold": sample.UNLABELLED, "sender": ""}


ROWS = [{"id": "M001", "sender": "AD-ACMEBK", "text": "Your parcel is at the depot. Track it: https://acme.example/t/1"},
        {"id": "M002", "sender": "", "text": "=1+1 & <b>\"quoted\"</b>\r\nsecond line\x07 with a bell"},
        {"id": "M003", "sender": "+15550100", "text": "Third message, shown once."}]


def key_for(rows: list[dict]) -> dict:
    return {row["id"]: {"uid": f"u{n}", "repeat": False, "group": "g", "text_fingerprint": sheet.fingerprint(row["text"])}
            for n, row in enumerate(rows)}


def excel_style_workbook(path: Path, cells: list[list[str | None]]) -> None:
    """A workbook laid out the way Excel saves one: text in a shared-strings part, cells that point into it."""

    strings: list[str] = []

    def ref(text: str) -> int:
        if text not in strings:
            strings.append(text)
        return strings.index(text)

    body = ""
    for r, row in enumerate(cells, start=1):
        body += f'<row r="{r}">' + "".join(f'<c r="{"ABCDE"[c]}{r}" t="s"><v>{ref(text)}</v></c>'
                                           for c, text in enumerate(row) if text is not None) + "</row>"
    # The second string is stored as two formatted runs with a phonetic note, as Excel does after an edit in the cell.
    items = "".join(f"<si><r><t>{escape(text[:3])}</t></r><r><t xml:space=\"preserve\">{escape(text[3:])}</t></r>"
                    "<rPh><t>IGNORED</t></rPh></si>"
                    if n == 1 else f'<si><t xml:space="preserve">{escape(text)}</t></si>' for n, text in enumerate(strings))
    parts = {
        "[Content_Types].xml": '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>',
        "xl/workbook.xml": f'<workbook xmlns="{MAIN}" xmlns:r="{REL}"><sheets><sheet name="Instructions" sheetId="1" r:id="rId7"/>'
                           f'<sheet name="Messages" sheetId="2" r:id="rId9"/></sheets></workbook>',
        "xl/_rels/workbook.xml.rels": f'<Relationships xmlns="{PKG}"><Relationship Id="rId7" Target="worksheets/sheet1.xml"/>'
                                      f'<Relationship Id="rId9" Target="/xl/worksheets/sheet5.xml"/></Relationships>',
        "xl/worksheets/sheet1.xml": f'<worksheet xmlns="{MAIN}"><sheetData/></worksheet>',
        "xl/worksheets/sheet5.xml": f'<worksheet xmlns="{MAIN}"><sheetData>{body}</sheetData></worksheet>',
        "xl/sharedStrings.xml": f'<sst xmlns="{MAIN}">{items}</sst>',
    }
    with zipfile.ZipFile(path, "w") as archive:
        for name, text in parts.items():
            archive.writestr(name, text)


class GroupTests(unittest.TestCase):
    def test_groups_follow_the_flag_and_the_sender(self):
        self.assertEqual(sample.group_of(record()), sample.UNFLAGGED)
        self.assertEqual(sample.group_of(record(sender="")), sample.UNFLAGGED)
        self.assertEqual(sample.group_of(record(label="phishing")), sample.FLAGGED_NAMED)
        self.assertEqual(sample.group_of(record(label="phishing", sender="+15550100")), sample.FLAGGED_OTHER)
        self.assertEqual(sample.group_of(record(label="phishing", sender="")), sample.FLAGGED_OTHER)

    def test_generated_rows_and_unknown_values_are_never_candidates(self):
        self.assertIsNone(sample.group_of(record(status="synthetic")))
        self.assertIsNone(sample.group_of(record(status="something new")))
        self.assertIsNone(sample.group_of(record(label="unrecognised")))


class DrawTests(unittest.TestCase):
    def test_one_message_per_family_across_the_groups(self):
        rows = [candidate("a1", sample.UNFLAGGED, "F1"), candidate("a2", sample.FLAGGED_NAMED, "F1"),
                candidate("b1", sample.FLAGGED_NAMED, "F2"), candidate("c1", sample.FLAGGED_OTHER, "F3"),
                candidate("c2", sample.FLAGGED_OTHER, "F3")]
        picked, counts = sample.draw(rows, {sample.UNFLAGGED: 5, sample.FLAGGED_NAMED: 5, sample.FLAGGED_OTHER: 5}, seed=3)
        self.assertEqual(sorted(row["family"] for row in picked), ["F1", "F2", "F3"])
        self.assertEqual(sum(block["sampled"] for block in counts.values()), 3)

    def test_a_group_never_gets_more_than_its_number(self):
        rows = [candidate(f"u{n}", sample.UNFLAGGED, f"F{n}") for n in range(30)] + [candidate("n1", sample.FLAGGED_NAMED, "G1")]
        picked, counts = sample.draw(rows, {sample.UNFLAGGED: 4, sample.FLAGGED_NAMED: 4, sample.FLAGGED_OTHER: 4}, seed=3)
        self.assertEqual(counts[sample.UNFLAGGED]["sampled"], 4)
        self.assertEqual(counts[sample.FLAGGED_NAMED]["sampled"], 1)
        self.assertEqual(counts[sample.FLAGGED_OTHER]["sampled"], 0)
        self.assertEqual(len(picked), 5)

    def test_the_draw_is_the_same_every_time(self):
        rows = [candidate(f"u{n}", sample.UNFLAGGED, f"F{n % 7}") for n in range(40)]
        first, _ = sample.draw(rows, seed=11)
        again, _ = sample.draw(list(reversed(rows)), seed=11)
        self.assertEqual([row["uid"] for row in first], [row["uid"] for row in again])


class OrderTests(unittest.TestCase):
    def test_every_message_is_shown_once_and_some_twice_far_apart(self):
        uids = [f"u{n:03d}" for n in range(100)]
        rows = sample.order(uids, repeats=10, seed=5)
        self.assertEqual(len(rows), 110)
        self.assertEqual([row["id"] for row in rows], [f"M{n:03d}" for n in range(1, 111)])
        self.assertEqual(sorted(row["uid"] for row in rows if not row["repeat"]), uids)
        position = {(row["uid"], row["repeat"]): index for index, row in enumerate(rows)}
        twice = [row["uid"] for row in rows if row["repeat"]]
        self.assertEqual(len(set(twice)), 10)
        for uid in twice:
            self.assertLess(position[(uid, False)], 40)
            self.assertGreaterEqual(position[(uid, True)], 60)

    def test_the_order_does_not_depend_on_how_the_messages_were_listed(self):
        uids = [f"u{n:03d}" for n in range(50)]
        self.assertEqual(sample.order(uids, repeats=5, seed=2), sample.order(list(reversed(uids)), repeats=5, seed=2))


class SheetTests(unittest.TestCase):
    def test_the_sheet_reads_back_and_shows_nothing_but_number_sender_and_text(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sheet.xlsx"
            sheet.write_workbook(path, ROWS)
            cells = sheet.read_cells(path)
            with zipfile.ZipFile(path) as archive:
                everything = "".join(archive.read(name).decode("utf-8") for name in archive.namelist())
        self.assertEqual([cells[(column, 1)] for column in "ABCDE"], list(sheet.HEADERS))
        self.assertEqual([cells[("A", n)] for n in (2, 3, 4)], ["M001", "M002", "M003"])
        self.assertEqual(cells[("B", 2)], "AD-ACMEBK")
        self.assertEqual(cells[("B", 3)], sheet.NO_SENDER)
        self.assertEqual(cells[("C", 2)], ROWS[0]["text"])
        self.assertNotIn(("D", 2), cells)
        for hidden in ("uid", "flagged", "review", "X2-", "X3-", "group"):
            self.assertNotIn(hidden, everything)

    def test_a_message_that_looks_like_a_formula_is_stored_as_text(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sheet.xlsx"
            sheet.write_workbook(path, ROWS)
            with zipfile.ZipFile(path) as archive:
                xml = archive.read("xl/worksheets/sheet2.xml").decode("utf-8")
            cells = sheet.read_cells(path)
        self.assertIn('<c r="C3" s="2" t="inlineStr">', xml)
        self.assertNotIn("<f>", xml)
        self.assertEqual(cells[("C", 3)], "=1+1 & <b>\"quoted\"</b>\nsecond line  with a bell")

    def test_the_same_rows_give_the_same_file(self):
        with tempfile.TemporaryDirectory() as folder:
            one, two = Path(folder) / "one.xlsx", Path(folder) / "two.xlsx"
            sheet.write_workbook(one, ROWS)
            sheet.write_workbook(two, ROWS)
            self.assertEqual(one.read_bytes(), two.read_bytes())

    def test_the_instructions_name_every_label_and_the_number_of_rows(self):
        text = " ".join(body.format(rows=3) if "{rows}" in body else body for _, body in sheet.INSTRUCTIONS)
        for label in sheet.LABELS:
            self.assertIn(label + ":", text)
        self.assertIn("There are 3 rows", text)
        self.assertIn("Do NOT open any link", text)


class ReadLabelsTests(unittest.TestCase):
    def filled(self, folder: str, labels: list[str | None], rows=ROWS, texts: list[str] | None = None) -> Path:
        path = Path(folder) / "filled.xlsx"
        texts = [sheet.clean(text) for text in (texts or [row["text"] for row in rows])]  # a bell character cannot be put in XML
        cells = [list(sheet.HEADERS)] + [[row["id"], row["sender"] or sheet.NO_SENDER, text, label, None]
                                         for row, text, label in zip(rows, texts, labels)]
        excel_style_workbook(path, cells)
        return path

    def test_labels_are_read_from_a_workbook_saved_by_excel(self):
        with tempfile.TemporaryDirectory() as folder:
            path = self.filled(folder, ["legitimate", " Not  Sure ", "SMISHING"])
            labels, problems = sheet.read_labels(path, key_for(ROWS))
            header = sheet.read_cells(path)[("B", 1)]
        self.assertEqual(header, sheet.HEADERS[1])  # stored as two formatted runs and a phonetic note
        self.assertEqual(problems, [])
        self.assertEqual([labels[n]["label"] for n in ("M001", "M002", "M003")], ["legitimate", "not sure", "smishing"])

    def test_an_empty_label_is_kept_as_empty(self):
        with tempfile.TemporaryDirectory() as folder:
            labels, problems = sheet.read_labels(self.filled(folder, ["spam", None, None]), key_for(ROWS))
        self.assertEqual(problems, [])
        self.assertEqual([labels[n]["label"] for n in ("M001", "M002", "M003")], ["spam", None, None])

    def test_a_word_that_is_not_a_label_is_reported(self):
        with tempfile.TemporaryDirectory() as folder:
            labels, problems = sheet.read_labels(self.filled(folder, ["spam", "scam", "spam"]), key_for(ROWS))
        self.assertEqual(len(problems), 1)
        self.assertIn("M002", problems[0])
        self.assertIsNone(labels["M002"]["label"])

    def test_a_changed_message_a_missing_row_and_a_repeated_number_are_reported(self):
        with tempfile.TemporaryDirectory() as folder:
            changed = self.filled(folder, ["spam", "spam", "spam"], texts=["Different text", ROWS[1]["text"], ROWS[2]["text"]])
            _, problems = sheet.read_labels(changed, key_for(ROWS))
            self.assertTrue(any("M001" in p and "changed" in p for p in problems))
            missing = self.filled(folder, ["spam", "spam"], rows=ROWS[:2])
            _, problems = sheet.read_labels(missing, key_for(ROWS))
            self.assertEqual(problems, ["M003 is missing from the sheet"])
            twice = self.filled(folder, ["spam", "spam", "spam"], rows=[ROWS[0], ROWS[0], ROWS[2]])
            _, problems = sheet.read_labels(twice, key_for(ROWS))
            self.assertTrue(any("also in row" in p for p in problems))
            self.assertIn("M002 is missing from the sheet", problems)

    def test_how_excel_stores_a_line_break_does_not_count_as_a_change(self):
        row = {"id": "M001", "sender": "", "text": "line one\nline two"}
        with tempfile.TemporaryDirectory() as folder:
            path = self.filled(folder, ["legitimate"], rows=[row], texts=["line one_x000D_\nline two"])
            labels, problems = sheet.read_labels(path, key_for([row]))
        self.assertEqual(problems, [])
        self.assertEqual(labels["M001"]["label"], "legitimate")


class StoreTests(ReadLabelsTests):
    """``sheet.read`` with the key and the stored labels in a temporary folder."""

    def read(self, folder: str, labels: list[str | None] | None, name: str = "filled.xlsx", second: bool = False,
             copy_of: str | None = None) -> dict:
        store = Path(folder) / "store"
        store.mkdir(exist_ok=True)
        (store / "key.json").write_text(json.dumps(key_for(ROWS)), encoding="utf-8")
        path = Path(folder) / name
        if copy_of:  # the very same file, byte for byte (a workbook written twice differs in its time stamps)
            path.write_bytes((Path(folder) / copy_of).read_bytes())
        else:
            made = self.filled(folder, labels)
            if made != path:
                made.replace(path)
        with mock.patch.object(sheet, "artifact", lambda *parts: store / parts[-1]), mock.patch.object(sheet, "MAX_EMPTY", 0.34):
            return sheet.read(path, second=second)

    def test_the_first_sheet_stored_is_never_replaced(self):
        with tempfile.TemporaryDirectory() as folder:
            stored_file = Path(folder) / "store" / "labels.json"
            first = self.read(folder, ["legitimate", "spam", "smishing"])
            before = stored_file.read_bytes()
            again = self.read(folder, None, name="copy.xlsx", copy_of="filled.xlsx")  # the same file under another name
            unchanged = stored_file.read_bytes() == before
            other = self.read(folder, ["spam", "spam", "smishing"], name="edited.xlsx")
            stored = json.loads(stored_file.read_text(encoding="utf-8"))
        self.assertEqual((first["stored_as"], again["stored_as"], other["stored_as"]), ("labels.json", "labels.json", None))
        self.assertTrue(unchanged)  # the stored file is what the paid pass records the hash of
        self.assertIn("not replaced", other["problems"][0])
        self.assertEqual(stored["labels"]["M001"]["label"], "legitimate")

    def test_a_second_persons_sheet_is_stored_beside_the_first(self):
        with tempfile.TemporaryDirectory() as folder:
            self.read(folder, ["legitimate", "spam", "smishing"])
            same = self.read(folder, None, name="copy.xlsx", second=True, copy_of="filled.xlsx")
            second = self.read(folder, ["spam", "spam", "smishing"], name="second.xlsx", second=True)
            names = sorted(path.name for path in (Path(folder) / "store").iterdir())
        self.assertIsNone(same["stored_as"])  # the first person's file is not a second person's
        self.assertIn("first sheet", same["problems"][0])
        self.assertEqual(second["stored_as"], "labels_second.json")
        self.assertEqual(names, ["key.json", "labels.json", "labels_second.json"])

    def test_a_sheet_that_is_not_finished_is_not_stored(self):
        with tempfile.TemporaryDirectory() as folder:
            mostly_empty = self.read(folder, [None, None, "smishing"], name="two.xlsx")
            one_empty = self.read(folder, ["legitimate", None, "smishing"], name="one.xlsx")
        self.assertIsNone(mostly_empty["stored_as"])
        self.assertIn("not finished", mostly_empty["problems"][0])
        self.assertEqual(one_empty["stored_as"], "labels.json")  # one row in three is under the limit set for this test


if __name__ == "__main__":
    unittest.main()
