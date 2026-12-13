"""Offline unit tests for the second outside test: the reader, the selection rules and the analysis.

Every message below is made up for the test. Nothing here calls a model, downloads a file or reads the data folders.

Run:  py -m unittest discover -s detector/tests -t .
"""

from __future__ import annotations

import csv
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from detector.dev import sender
from detector.outside2 import build, ingest, run
from detector.tests.test_detector import REGISTRY
from detector.tests.test_dev import ACME, LISTS, NO_LINK, OTHER, OWN, SHORT
from detector.tests.test_v31 import processed_for
from detector.v3 import policy

ROW = {"original_index": "7", "sms_text": OWN, "predicted_is_otp": "False", "predicted_otp_intent": "NOT_OTP",
       "classification_status": "success", "batch_number": "1", "is_phishing_original": "False", "sender": "AD-ACMEBK"}


def write_csv(folder: str, rows: list[dict], columns=ingest.COLUMNS, encoding: str = "utf-8") -> Path:
    path = Path(folder) / "file.csv"
    with open(path, "w", encoding=encoding, newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(columns))
        writer.writeheader()
        writer.writerows(rows)
    return path


def record(status: str = "success", label: str = "not_phishing", sender_id: str = "AD-ACMEBK", text: str = OWN, row: int = 0) -> dict:
    return {"source": "hf_full", "row": row, "text": text, "source_label": label,
            "meta": {"sender": sender_id, "status": status, "intent": "NOT_OTP", "original_index": "1", "batch": "1"}}


class ReaderTests(unittest.TestCase):
    def test_rows_keep_the_source_fields(self):
        with tempfile.TemporaryDirectory() as folder:
            rows = ingest.read(write_csv(folder, [ROW, {**ROW, "is_phishing_original": " TRUE ", "sender": ""}]))
        self.assertEqual([r["source_label"] for r in rows], ["not_phishing", "phishing"])
        self.assertEqual(rows[0]["text"], OWN)
        self.assertEqual(rows[0]["meta"]["sender"], "AD-ACMEBK")
        self.assertEqual(rows[0]["meta"]["status"], "success")
        self.assertEqual([r["row"] for r in rows], [0, 1])

    def test_a_file_that_starts_with_a_byte_order_mark_reads_the_same(self):
        with tempfile.TemporaryDirectory() as folder:
            plain = ingest.read(write_csv(folder, [ROW]))
            marked_path = write_csv(folder, [ROW], encoding="utf-8-sig")
            self.assertEqual(marked_path.read_bytes()[:3], b"\xef\xbb\xbf")
            self.assertEqual(ingest.read(marked_path), plain)

    def test_a_flag_that_is_not_true_or_false_is_not_read_as_legitimate(self):
        with tempfile.TemporaryDirectory() as folder:
            rows = ingest.read(write_csv(folder, [{**ROW, "is_phishing_original": value} for value in ("", "0", "no", "maybe")]))
        self.assertEqual({r["source_label"] for r in rows}, {"unrecognised"})
        self.assertTrue(all(build.source_rule(r) == "flag_unrecognised" for r in rows))

    def test_a_file_with_other_columns_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            path = write_csv(folder, [{"text": "x", "label": "ham"}], columns=("text", "label"))
            with self.assertRaises(SystemExit):
                ingest.read(path)

    def test_the_summary_holds_counts_and_the_hash_and_no_text(self):
        with tempfile.TemporaryDirectory() as folder:
            path = write_csv(folder, [ROW, {**ROW, "classification_status": "synthetic", "sender": ""}])
            with mock.patch.object(ingest, "OUT", Path(folder) / "normalised.jsonl"), \
                    mock.patch.object(ingest, "SUMMARY", Path(folder) / "ingest.json"):
                summary = ingest.build(path)
                self.assertEqual(ingest.summary(), summary)
                self.assertEqual(len(ingest.load()), 2)
        self.assertEqual(summary["rows"], 2)
        self.assertEqual(summary["by_status"], {"success": 1, "synthetic": 1})
        self.assertEqual(summary["with_a_sender"], 1)
        self.assertEqual(len(summary["sha256"]), 64)
        self.assertNotIn("acmebank", str(summary).lower())


class SourceRuleTests(unittest.TestCase):
    def test_a_real_unflagged_message_from_a_named_sender_passes(self):
        self.assertEqual(build.source_rule(record()), "passes")
        self.assertEqual(build.source_rule(record(status="auto_not_otp")), "passes")

    def test_generated_rows_and_unknown_statuses_are_left_out(self):
        self.assertEqual(build.source_rule(record(status="synthetic")), "generated")
        # Fail-closed: a status the preview file never showed is not taken to mean "real".
        self.assertEqual(build.source_rule(record(status="augmented")), "status_not_in_the_preview_file")
        self.assertEqual(build.source_rule(record(status="")), "status_not_in_the_preview_file")

    def test_flagged_rows_and_rows_without_a_named_sender_are_left_out(self):
        self.assertEqual(build.source_rule(record(label="phishing")), "flagged_phishing")
        self.assertEqual(build.source_rule(record(label="unrecognised")), "flag_unrecognised")
        for sender_id in ("", "+919876543210", "9.87654E+11", "56161"):
            self.assertEqual(build.source_rule(record(sender_id=sender_id)), "no_named_sender")


class CandidateTests(unittest.TestCase):
    def test_only_english_messages_with_a_readable_link_are_candidates_once_each(self):
        records = [record(row=0), record(row=1), record(row=2, text=NO_LINK), record(row=3, text="आपका खाता https://www.acmebank.com/x"),
                   record(row=4, status="synthetic"), record(row=5, text=SHORT)]
        rows, funnel = build.new_legit(records, REGISTRY)
        self.assertEqual([r["uid"] for r in rows], ["X2-hf_full-0", "X2-hf_full-5"])
        self.assertTrue(all(r["gold"] == "ham" and r["stratum"] == build.LEGIT for r in rows))
        self.assertEqual(funnel["rows"], 6)
        self.assertEqual(funnel["source_rule"], {"generated": 1, "passes": 5})
        self.assertEqual((funnel["by_source_rule"], funnel["in_english"], funnel["with_readable_link"], funnel["distinct_texts"]), (5, 4, 3, 2))

    def test_undrawn_smishing_and_spam_are_carried_under_new_identifiers(self):
        undrawn = [{"uid": "EXT-ncsu-12", "stratum": build.SMISHING, "source": "ncsu", "text": "a", "gold": "smishing", "family": "XF000001"},
                   {"uid": "EXT-revised_indian-3", "stratum": build.SPAM, "source": "revised_indian", "text": "b", "gold": "spam",
                    "family": "XF000002"},
                   {"uid": "EXT-exais-9", "stratum": "legit/exais", "source": "exais", "text": "c", "gold": "ham", "family": "XF000003"}]
        rows = build.carried(undrawn)
        self.assertEqual([r["uid"] for r in rows], ["X2-ncsu-12", "X2-revised_indian-3"])
        self.assertTrue(all("family" not in r for r in rows))


class DrawTests(unittest.TestCase):
    ROWS = [{"uid": f"u{i:02d}", "stratum": build.LEGIT if i < 12 else build.SMISHING, "family": f"F{i // 2}"} for i in range(20)]

    def test_one_message_per_family_up_to_the_planned_number(self):
        sample, counts = build.draw(self.ROWS, {build.LEGIT: 4, build.SMISHING: 99})
        legit = [r for r in sample if r["stratum"] == build.LEGIT]
        self.assertEqual(len(legit), 4)
        self.assertEqual(len({r["family"] for r in sample}), len(sample))
        self.assertEqual(counts[build.LEGIT], {"eligible_messages": 12, "eligible_families": 6, "sampled": 4})
        self.assertEqual(counts[build.SMISHING], {"eligible_messages": 8, "eligible_families": 4, "sampled": 4})

    def test_the_draw_depends_only_on_the_seed(self):
        plan = {build.LEGIT: 3, build.SMISHING: 2}
        first = [r["uid"] for r in build.draw(self.ROWS, plan)[0]]
        self.assertEqual(first, [r["uid"] for r in build.draw(list(reversed(self.ROWS)), plan)[0]])
        self.assertNotEqual(first, [r["uid"] for r in build.draw(self.ROWS, plan, seed=1)[0]])

    def test_the_planned_sizes_fit_the_approved_amount(self):
        messages = sum(build.PLAN.values())
        worst = messages * (0.0059 + run.LOOKUPS_PER_MESSAGE_USD) + build.REPEATS * 0.0021
        self.assertLessEqual(worst, run.APPROVED_USD - run.MARGIN_USD)


def case(text: str, label: str, legitimate: float, gold: str, stratum: str) -> tuple[dict, object]:
    return ({"uid": text[:8], "gold": gold, "stratum": stratum, "repeat": False}, processed_for(text, label, legitimate, org=ACME))


class AnalysisTests(unittest.TestCase):
    """Six made-up messages; the organisation's list holds acmebank.com and acme.ly, and no pair lookup said yes."""

    def setUp(self):
        cases = [
            case(OWN, "legitimate", 0.90, "ham", run.LEGIT),        # verified, doubt 10: only v3.2b clears it
            case(SHORT, "legitimate", 0.99, "ham", run.LEGIT),      # not checked, doubt 1: both clear it
            case(OTHER, "legitimate", 0.99, "ham", run.LEGIT),      # elsewhere: v3.1 clears it, v3.2b holds it
            case(OTHER, "phishing", 0.02, "smishing", run.SMISHING),  # read as smishing: the check does not touch it
            case(OWN, "legitimate", 0.90, "smishing", run.SMISHING),  # a smishing message the check verifies
            case(OWN, "spam", 0.05, "spam", run.SPAM),
        ]
        self.records, self.processed = [c[0] for c in cases], [c[1] for c in cases]
        self.results = run.analyse(self.records, self.processed, {}, LISTS, {}, 6)

    def cleared(self, stratum: str, system: str) -> int:
        return self.results["by_stratum"][stratum]["systems"][system]["cleared"]["rows"]

    def test_outcomes_per_system(self):
        self.assertEqual((self.cleared(run.LEGIT, run.BASE), self.cleared(run.LEGIT, run.PRIMARY)), (2, 2))
        self.assertEqual((self.cleared(run.SMISHING, run.BASE), self.cleared(run.SMISHING, run.PRIMARY)), (0, 1))
        self.assertEqual((self.cleared(run.SPAM, run.BASE), self.cleared(run.SPAM, run.PRIMARY)), (0, 0))
        self.assertEqual(self.results["by_stratum"][run.SPAM]["systems"][run.PRIMARY]["outcomes"][policy.SPAM], 1)
        self.assertEqual(self.cleared(run.LEGIT, run.ALONE), 3)

    def test_the_paired_comparison_counts_each_direction(self):
        pair = self.results["against_v3.1"][run.LEGIT][run.PRIMARY]
        self.assertEqual((pair["only_this_right"], pair["only_v3.1_right"]), (1, 1))
        pair = self.results["against_v3.1"][run.SMISHING][run.PRIMARY]
        self.assertEqual((pair["only_this_right"], pair["only_v3.1_right"]), (0, 1))

    def test_the_sender_check_is_reported_by_group(self):
        check = self.results["sender_check"]
        self.assertEqual(check["state_by_stratum"][run.LEGIT], {sender.VERIFIED: 1, sender.ELSEWHERE: 1, sender.NOT_CHECKED: 1})
        self.assertEqual(check["state_by_stratum"][run.SMISHING][sender.VERIFIED], 1)
        self.assertEqual(check["held_because_elsewhere"][run.LEGIT], 1)
        self.assertEqual(check["verified_and_cleared"], {run.LEGIT: 1, run.SMISHING: 1, run.SPAM: 0})

    def test_the_pass_marks(self):
        met = {c["id"]: c["met"] for c in self.results["claims"]}
        observed = {c["id"]: c["observed"] for c in self.results["claims"]}
        self.assertFalse(met["F1"])  # one each way is no difference
        self.assertFalse(met["F2"])
        self.assertEqual(observed["F3"], 0.5)
        self.assertFalse(met["F3"])
        self.assertFalse(met["F4"])
        self.assertTrue(met["F5"])
        self.assertTrue(met["F6"])
        self.assertFalse(met["F7"])
        self.assertIsNone(met["F8"])  # nothing was asked twice
        self.assertIs(self.results["more_cleared_at_no_cost_in_safety"], False)
        self.assertEqual(len(self.results["claims"]), len(run.CLAIMS))

    def test_a_pair_answer_of_yes_verifies_a_link_off_the_list(self):
        yes = {(sender.org_key("Acme Bank"), "acmebank-statements.xyz"): "yes"}
        results = run.analyse(self.records, self.processed, {}, LISTS, yes, 6)
        self.assertEqual(results["sender_check"]["state_by_stratum"][run.LEGIT][sender.ELSEWHERE], 0)
        self.assertEqual(results["sender_check"]["verified_by_a_pair"][run.LEGIT], 1)
        no = {(sender.org_key("Acme Bank"), "acmebank-statements.xyz"): "unknown"}
        self.assertEqual(run.analyse(self.records, self.processed, {}, LISTS, no, 6)["sender_check"], self.results["sender_check"]
                         | {"pair_answers_by_stratum": {run.LEGIT: {"unknown": 1}, run.SMISHING: {"unknown": 1}, run.SPAM: {}}})

    def test_precision_and_recall_count_a_cleared_malicious_message_as_a_miss(self):
        counts = self.results["binary"][run.PRIMARY]
        self.assertEqual((counts["tp"], counts["fp"], counts["fn"], counts["tn"]), (2, 1, 1, 2))
        counts = self.results["binary"][run.BASE]
        self.assertEqual((counts["tp"], counts["fp"], counts["fn"], counts["tn"]), (3, 1, 0, 2))

    def test_the_result_holds_no_message_text(self):
        text = str(self.results).lower()
        self.assertNotIn("acmebank", text)
        self.assertNotIn("statement", text)


if __name__ == "__main__":
    unittest.main()
