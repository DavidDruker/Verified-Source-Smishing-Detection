"""Offline tests for the external test: the spreadsheet reader, the selection rules, the screening and the analysis.

Every message and every file here is made up. No model call is made and no downloaded file is read.
"""

from __future__ import annotations

import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from detector import llm_run
from detector.external import build, freeze, ingest, run, xls
from detector.llm import base as llm_base
from detector.tests.test_detector import REGISTRY
from detector.tests.test_v31 import processed_for
from detector.v3 import policy

FREE, END, FAT = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD


def _record(kind: int, body: bytes) -> bytes:
    return struct.pack("<HH", kind, len(body)) + body


def _workbook(strings: list[str], cells: list[tuple], split_at: int | None = None) -> bytes:
    """A minimal .xls: one sheet, text cells through the shared string table, numbers as NUMBER or RK."""

    table = struct.pack("<II", len(strings), len(strings))
    for text in strings:
        wide = any(ord(ch) > 255 for ch in text)
        table += struct.pack("<HB", len(text), int(wide)) + text.encode("utf-16-le" if wide else "latin-1")
    if split_at is None:
        sst = _record(0x00FC, table)
    else:  # the last string is cut after ``split_at`` characters; the CONTINUE record restates the width byte
        cut = len(table) - (len(strings[-1]) - split_at)
        sst = _record(0x00FC, table[:cut]) + _record(0x003C, b"\x00" + table[cut:])
    stream = _record(0x0809, struct.pack("<HH", 0x0600, 0x0005) + bytes(12)) + sst + _record(0x000A, b"")
    stream += _record(0x0809, struct.pack("<HH", 0x0600, 0x0010) + bytes(12))
    for row, col, value in cells:
        if isinstance(value, int):
            stream += _record(0x00FD, struct.pack("<HHHI", row, col, 0, value))  # index into the string table
        elif float(value).is_integer():
            stream += _record(0x027E, struct.pack("<HHHI", row, col, 0, (int(value) << 2) | 2))
        else:
            stream += _record(0x0203, struct.pack("<HHHd", row, col, 0, value))
    stream += _record(0x000A, b"")
    stream = stream.ljust(4096, b"\x00")  # at the cutoff, so it is stored as an ordinary stream
    sectors = len(stream) // 512

    header = bytes.fromhex("D0CF11E0A1B11AE1") + bytes(16) + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + bytes(6)
    header += struct.pack("<9I", 0, 1, 1, 0, 4096, END, 0, END, 0) + struct.pack("<109I", 0, *[FREE] * 108)
    chain = [FAT, END, *range(3, 2 + sectors), END]
    fat = struct.pack("<128I", *chain, *[FREE] * (128 - len(chain)))

    def entry(name: str, kind: int, start: int, size: int) -> bytes:
        raw = (name + "\x00").encode("utf-16-le")
        return (raw.ljust(64, b"\x00") + struct.pack("<HBB", len(raw), kind, 1) + struct.pack("<3I", FREE, FREE, FREE) + bytes(36)
                + struct.pack("<IQ", start, size))

    directory = (entry("Root Entry", 5, END, 0) + entry("Workbook", 2, 2, len(stream))).ljust(512, b"\x00")
    return header + fat + directory + stream


class SpreadsheetReaderTests(unittest.TestCase):
    def read(self, data: bytes):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "made_up.xls"
            path.write_bytes(data)
            return xls.sheets(path)

    def test_text_and_number_cells(self):
        tables = self.read(_workbook(["code", "label", "msg", "ham", "Your parcel is at the depot"],
                                     [(0, 0, 0), (0, 1, 1), (0, 2, 2), (1, 0, 1.0), (1, 1, 3), (1, 2, 4), (2, 0, 2.5)]))
        self.assertEqual(tables, [[["code", "label", "msg"], [1.0, "ham", "Your parcel is at the depot"], [2.5, None, None]]])

    def test_a_string_that_crosses_into_a_continue_record(self):
        tables = self.read(_workbook(["short", "this string is cut in two"], [(0, 0, 0), (0, 1, 1)], split_at=11))
        self.assertEqual(tables[0][0], ["short", "this string is cut in two"])

    def test_wide_strings_and_scaled_numbers(self):
        self.assertEqual(self.read(_workbook(["नमस्ते"], [(0, 0, 0)]))[0][0], ["नमस्ते"])
        self.assertEqual(xls._rk((150 << 2) | 3), 1.5)  # an integer stored in hundredths
        self.assertEqual(xls._rk(struct.unpack("<I", struct.pack("<d", 1.0)[4:])[0]), 1.0)
        self.assertEqual(xls._rk(struct.unpack("<I", struct.pack("<i", -7 << 2))[0] | 2), -7.0)

    def test_a_file_that_is_not_a_spreadsheet_is_refused(self):
        with self.assertRaises(ValueError):
            self.read(b"PK\x03\x04 not an old Excel file")


class IngestTests(unittest.TestCase):
    def test_a_changed_download_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for relative, _, _ in ingest.FILES.values():
                (root / relative).parent.mkdir(parents=True, exist_ok=True)
                (root / relative).write_bytes(b"something else")
            with mock.patch.object(ingest, "ROOT", root), mock.patch.object(ingest, "OUT", root / "normalised.jsonl"):
                with self.assertRaises(SystemExit) as raised:
                    ingest.build()
            self.assertIn("not the file that was downloaded", str(raised.exception))
            self.assertFalse((root / "normalised.jsonl").exists())

    def test_the_spreadsheet_columns_are_checked(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "made_up.xls"
            path.write_bytes(_workbook(["label", "msg"], [(0, 0, 0), (0, 1, 1)]))
            with self.assertRaises(SystemExit):
                ingest._revised_indian(path)
            path.write_bytes(_workbook(["code", "label", "msg", "Ham ", "See you at 6"], [(0, 0, 0), (0, 1, 1), (0, 2, 2), (1, 0, 1.0), (1, 1, 3), (1, 2, 4)]))
            self.assertEqual(ingest._revised_indian(path), [{"source": "revised_indian", "row": 0, "text": "See you at 6", "source_label": "ham",
                                                              "meta": {"code": 1}}])


def downloaded(source: str, label: str, **meta) -> dict:
    return {"source": source, "row": 0, "text": "", "source_label": label, "meta": meta}


class SelectionRuleTests(unittest.TestCase):
    def test_english(self):
        self.assertTrue(build.english("Your order has been shipped and will arrive on Friday"))
        self.assertFalse(build.english("Aapka order bhej diya gaya hai"))  # no English function words
        self.assertFalse(build.english("आपका ऑर्डर भेज दिया गया है, track it at the link"))  # mostly not ASCII
        self.assertFalse(build.english("   "))

    def test_a_readable_link_is_one_the_link_finder_is_sure_of(self):
        self.assertTrue(build.readable_link("Track your parcel at https://track.example.com/a1", REGISTRY))
        self.assertTrue(build.readable_link("Statement ready at wallet.examplebank.com.", REGISTRY))
        self.assertFalse(build.readable_link("Do everything with care.pay attention to detail", REGISTRY))  # a missing space, not a link
        self.assertFalse(build.readable_link("See you at six", REGISTRY))

    def test_named_senders_and_short_codes(self):
        for sender in ("VM-MYBANK", "Airtel"):
            self.assertTrue(build.named_sender(sender), sender)
        for sender in ("+15550100123", "0803 555 0100", "2.35E+12", "127", ""):
            self.assertFalse(build.named_sender(sender), sender)
        self.assertTrue(build.short_code("127"))
        self.assertFalse(build.short_code("08035550100"))

    def test_each_source_is_grouped_by_its_own_fields_only(self):
        self.assertEqual(build.group_of(downloaded("revised_indian", "ham", code=1)), "legit/revised_indian")
        self.assertEqual(build.group_of(downloaded("revised_indian", "spam", code=1)), "spam/revised_indian")
        hf = lambda label, status, sender: build.group_of(downloaded("hf_sample10k", label, status=status, sender=sender))
        self.assertEqual(hf("not_phishing", "classified", "VM-MYBANK"), "legit/hf_registered_sender")
        self.assertIsNone(hf("not_phishing", "synthetic", "VM-MYBANK"))  # generated, not received
        self.assertIsNone(hf("phishing", "classified", "VM-MYBANK"))
        self.assertIsNone(hf("not_phishing", "classified", "+15550100123"))  # a phone number says nothing about the sender
        exais = lambda label, direction, sender: build.group_of(downloaded("exais", label, direction=direction, sender=sender))
        self.assertEqual(exais("ham", "receive", "MyBank"), "legit/exais")
        self.assertEqual(exais("ham", "receive", "127"), "legit/exais")
        self.assertIsNone(exais("ham", "send", "MyBank"))
        self.assertIsNone(exais("ham", "receive", "08035550100"))
        self.assertIsNone(exais("spam", "receive", "MyBank"))


def candidate(uid: str, stratum: str, text: str) -> dict:
    return {"uid": uid, "stratum": stratum, "source": stratum.split("/")[1], "text": text, "gold": build.GOLD[stratum]}


class ScreeningTests(unittest.TestCase):
    CONFIG = {"ngram": 5, "tau_exclude": 0.40, "tau_family": 0.40}
    USED = "Your Northfield Bank statement for March is ready. View it at https://northfieldbank.example.com/statements"

    def setUp(self):
        self.rows = [
            candidate("a", "legit/revised_indian", self.USED),  # the same message
            candidate("b", "legit/revised_indian", self.USED.replace("March", "April")),  # the same family
            candidate("c", "legit/revised_indian", "Your table for four is booked for 7pm on Friday. Change it at https://bistro.example.org/b/1"),
            candidate("d", "legit/revised_indian", "Your table for four is booked for 8pm on Sunday. Change it at https://bistro.example.org/b/2"),
            candidate("e", "legit/revised_indian", "Flat 30% off on all running shoes this weekend only. Shop now at https://shoes.example.net/sale"),
            candidate("f", "spam/revised_indian", "Flat 30% off on all running shoes this weekend only. Shop today at https://shoes.example.net/sale"),
            candidate("g", "smishing/ncsu", "Your parcel is held at customs, pay the release fee today at https://parcel-fees.example.top/pay"),
        ]
        self.kept, self.dropped = build.screen(self.rows, {"train:made_up": [self.USED], "test_283": ["Dinner on Friday?"]}, self.CONFIG)

    def test_anything_resembling_a_used_message_is_dropped(self):
        self.assertNotIn("a", {row["uid"] for row in self.kept})
        self.assertNotIn("b", {row["uid"] for row in self.kept})
        counts = self.dropped["legit/revised_indian"]
        self.assertEqual(counts["same_message"], 1)
        self.assertEqual(counts.get("same_template", 0) + counts.get("same_family", 0), 1)
        self.assertEqual(counts["resembled"], {"train:made_up": 2})

    def test_a_family_with_two_labels_is_dropped_whole(self):
        self.assertFalse({"e", "f"} & {row["uid"] for row in self.kept})
        self.assertEqual(self.dropped["spam/revised_indian"]["family_with_two_labels"], 1)
        self.assertEqual(self.dropped["legit/revised_indian"]["family_with_two_labels"], 1)

    def test_one_message_per_family_is_drawn(self):
        family = {row["uid"]: row["family"] for row in self.kept}
        self.assertEqual(set(family), {"c", "d", "g"})
        self.assertEqual(family["c"], family["d"])
        self.assertNotEqual(family["c"], family["g"])
        sample, counts = build.draw(self.kept)
        self.assertEqual(len([row for row in sample if row["stratum"] == "legit/revised_indian"]), 1)
        self.assertEqual(counts["legit/revised_indian"], {"eligible_messages": 2, "eligible_families": 1, "sampled": 1})
        self.assertEqual(sample, build.draw(self.kept)[0])  # the draw is seeded

    def test_the_draw_respects_the_planned_sizes(self):
        many = [{**candidate(f"s{i}", "smishing/ncsu", "x"), "family": f"XF{i:06d}"} for i in range(build.PLAN["smishing/ncsu"] + 40)]
        sample, counts = build.draw(many)
        self.assertEqual(len(sample), build.PLAN["smishing/ncsu"])
        self.assertEqual(counts["smishing/ncsu"]["eligible_families"], build.PLAN["smishing/ncsu"] + 40)


def record(uid: str, stratum: str, text: str, repeat: bool = False) -> dict:
    return {"uid": uid, "group": "external", "stratum": stratum, "source": stratum.split("/")[1], "weight": 1.0, "repeat": repeat,
            "gold": build.GOLD[stratum], "in_pool": False, "item": llm_run.Item(uid, text)}


class AnalysisTests(unittest.TestCase):
    def setUp(self):
        spec = [  # uid, stratum, text, model label, share for legitimate, classifier, repeat
            ("l1", "legit/revised_indian", "Your order has shipped. Track it at https://shop.example.com/t/1", "legitimate", 0.99, "smishing", True),
            ("l2", "legit/revised_indian", "Your bill is ready. View it at https://power.example.org/bill", "legitimate", 0.97, "smishing", True),
            ("l3", "legit/revised_indian", "Recharge now and get extra data: https://telco.example.net/r", "legitimate", 0.90, "ham", False),
            ("l4", "legit/hf_registered_sender", "Your cab is arriving. Follow it at https://cabs.example.com/x", "spam", 0.20, "ham", False),
            ("l5", "legit/exais", "Your flight leaves at 9. Check in at https://air.example.com/c", "phishing", 0.05, "smishing", False),
            ("p1", "spam/revised_indian", "Win big this weekend at https://casino.example.top/win", "spam", 0.03, "spam", False),
            ("p2", "spam/revised_indian", "New flats from 40 lakh, see https://homes.example.net/new", "legitimate", 0.99, "spam", False),
            ("s1", "smishing/ncsu", "Your account is locked, verify at https://bank-verify.example.top/login", "phishing", 0.02, "smishing", True),
            ("s2", "smishing/ncsu", "Parcel held, pay the fee at https://parcel-fees.example.top/pay", "legitimate", 0.99, "smishing", False),
            ("s3", "smishing/ncsu", "You have a refund, claim it at https://refunds.example.top/claim", "phishing", 0.03, "ham", False),
            ("s4", "smishing/ncsu", "Update your details at https://toll-pay.example.top/u", "legitimate", 0.93, "ham", False),
        ]
        self.records = [record(uid, stratum, text, repeat) for uid, stratum, text, _, _, _, repeat in spec]
        self.processed = [processed_for(text, label, legit, uid=uid) for uid, _, text, label, legit, _, _ in spec]
        self.opinions = [opinion for *_, opinion, _ in spec]
        answer = lambda label, legit: llm_base.LLMResponse(
            {"label": label, "p_phishing": round((1 - legit) * 75), "p_spam": round((1 - legit) * 25), "p_legitimate": round(legit * 100),
             "reason": "made up"}, "", "stop", "fake", "fake", "fake")
        # Asked again: l1 the same, l2 now with more doubt than the bar allows, s1 the same.
        self.repeats = {0: answer("legitimate", 0.99), 1: answer("legitimate", 0.90), 7: answer("phishing", 0.02)}

    def analyse(self):
        return run.analyse(self.records, self.processed, self.repeats, self.opinions, 6)

    def test_groups_systems_and_counts(self):
        out = self.analyse()
        self.assertEqual(out["messages"], 11)
        self.assertTrue(out["complete"])
        indian = out["by_stratum"]["legit/revised_indian"]["systems"]
        self.assertEqual(indian["v3.1"]["outcomes"], {"legitimate": 2, "second look": 1, "spam": 0, "smishing": 0})
        self.assertEqual(indian["v3"]["cleared"]["rows"], 1)  # the classifier queues l1 and l2 and lets l3 through
        self.assertEqual(indian["judgement_decides_outright"]["cleared"]["rows"], 3)
        everyone = out["all_legitimate"]["systems"]["v3.1"]
        self.assertEqual((everyone["cleared"]["rows"], everyone["cleared"]["of"]), (2, 5))
        self.assertEqual((everyone["labelled_spam"]["rows"], everyone["labelled_smishing"]["rows"]), (1, 1))
        self.assertEqual(out["hand_labelled_legitimate"]["rows"], 4)  # without the group whose label is a model's flag
        self.assertEqual(out["by_stratum"]["smishing/ncsu"]["systems"]["v3.1"]["cleared"]["rows"], 1)  # s2: a miss
        self.assertEqual(out["by_stratum"]["smishing/ncsu"]["read_as"], {"ham": 2, "smishing": 2})

    def test_pass_marks_are_evaluated_against_fixed_numbers(self):
        out = self.analyse()
        claims = {claim["id"]: claim for claim in out["claims"]}
        self.assertEqual([claim["id"] for claim in out["claims"]], [key for key, _, _ in run.CLAIMS])
        self.assertAlmostEqual(claims["E1"]["observed"], 0.25)
        self.assertFalse(claims["E1"]["met"])  # one of the four smishing messages was cleared
        self.assertFalse(claims["E2"]["met"])  # v3.1 is ahead on two messages and behind on one: no evidence either way
        self.assertAlmostEqual(claims["E3"]["observed"], 0.4)
        self.assertFalse(claims["E3"]["met"])
        self.assertAlmostEqual(claims["E4"]["observed"], 0.2)  # only the smishing label counts; the spam label is reported apart
        self.assertAlmostEqual(claims["E5"]["observed"], 0.5)
        self.assertAlmostEqual(claims["E6"]["observed"], 0.0)  # each system clears one: v3.1 clears s2, v3 (no bar) clears s4
        self.assertTrue(claims["E6"]["met"])
        self.assertAlmostEqual(claims["E7"]["observed"], 2 / 3)
        self.assertEqual(out["claims_met"], sum(bool(claim["met"]) for claim in out["claims"]))

    def test_paired_comparison_and_stability(self):
        out = self.analyse()
        paired = out["v3.1_against_v3"]
        self.assertEqual((paired["all legitimate"]["only_v3.1_right"], paired["all legitimate"]["only_v3_right"]), (2, 1))
        self.assertEqual((paired["smishing/ncsu"]["only_v3.1_right"], paired["smishing/ncsu"]["only_v3_right"]), (1, 1))
        self.assertEqual(paired["hand-labelled legitimate"]["rows"], 4)
        stability = out["stability"]
        self.assertEqual((stability["asked_twice"], stability["both_answered"]), (3, 3))
        self.assertEqual(stability["same_reading"]["rows"], 3)
        self.assertEqual(stability["changes"], {"legitimate <-> second look": 1})

    def test_doubt_and_link_breakdowns(self):
        out = self.analyse()
        doubt = out["doubt_on_legitimate"]
        self.assertEqual((doubt["legitimate_read_as_legitimate"], doubt["under_the_bar"]), (3, 2))
        self.assertEqual(doubt["histogram"], {"0-2": 1, "3-5": 1, "6-10": 1, "11-20": 0, "21+": 0})
        self.assertEqual(sum(block["rows"] for block in out["legitimate_by_link"].values()), 5)
        self.assertEqual(out["legitimate_by_link"]["other link"]["cleared_v3.1"], 2)

    def test_the_result_holds_no_message_text(self):
        blob = json.dumps(self.analyse())
        for item in self.records:
            self.assertNotIn(item["item"].text, blob)
            self.assertNotIn(item["item"].text.split("https://")[1].split("/")[0], blob)

    def test_a_group_that_is_missing_leaves_its_pass_mark_unevaluated(self):
        keep = [i for i, r in enumerate(self.records) if r["stratum"] != "smishing/ncsu"]
        out = run.analyse([self.records[i] for i in keep], [self.processed[i] for i in keep], {}, [self.opinions[i] for i in keep], 6)
        claims = {claim["id"]: claim for claim in out["claims"]}
        self.assertIsNone(claims["E1"]["met"])
        self.assertIsNone(claims["E6"]["met"])
        self.assertIsNone(claims["E7"]["met"])


class RunGuardTests(unittest.TestCase):
    def test_no_paid_call_without_an_intact_freeze(self):
        with mock.patch.object(freeze, "verify", return_value=["code: external/run.py changed since the external-test freeze"]), \
                mock.patch.object(llm_base, "build") as built:
            with self.assertRaises(SystemExit) as raised:
                run.run_paid()
        self.assertIn("does not verify", str(raised.exception))
        built.assert_not_called()

    def test_no_paid_call_when_the_estimate_is_near_the_approved_amount(self):
        with mock.patch.object(freeze, "verify", return_value=[]), mock.patch.object(run, "load_records", return_value=[]), \
                mock.patch.object(run.RESULTS.__class__, "exists", return_value=False), \
                mock.patch.object(run.confirm, "dry", return_value={"estimated_usd": run.APPROVED_USD - 0.5}), \
                mock.patch.object(llm_base, "build") as built:
            with self.assertRaises(SystemExit) as raised:
                run.run_paid()
        self.assertIn("too close to the approved", str(raised.exception))
        built.assert_not_called()

    def test_the_freeze_notices_a_changed_file(self):
        current = freeze.build()
        frozen = json.loads(json.dumps(current))
        frozen["code"]["external/run.py"] = "0" * 64
        frozen["sample_sha256"] = "1" * 64
        with mock.patch.object(freeze.PATH.__class__, "exists", return_value=True), \
                mock.patch.object(freeze.PATH.__class__, "read_text", return_value=json.dumps(frozen)), \
                mock.patch.object(freeze, "build", return_value=current):
            problems = freeze.verify()
        self.assertIn("code: external/run.py changed since the external-test freeze", problems)
        self.assertIn("sample_sha256 changed since the external-test freeze", problems)

    def test_every_message_is_scored_from_its_text_alone(self):
        rows = [{"uid": "EXT-x-1", "stratum": "smishing/ncsu", "source": "ncsu", "text": "made up", "gold": "smishing", "repeat": True,
                 "family": "XF000001"}]
        with mock.patch.object(build, "load", return_value=rows):
            (only,) = run.load_records()
        self.assertFalse(only["in_pool"])
        self.assertEqual(only["item"], llm_run.Item(uid="EXT-x-1", text="made up"))


if __name__ == "__main__":
    unittest.main()
