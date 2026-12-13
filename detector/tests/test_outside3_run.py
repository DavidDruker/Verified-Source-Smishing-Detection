"""Offline tests for the third outside test: the label rule, the choice of messages, the analysis and its pass marks.

Every message here is made up. No model call and no network request is made.

Run:  py -m unittest discover -s detector/tests -t .
"""

from __future__ import annotations

import unittest
from unittest import mock

from detector.dev import sender
from detector.live import resolve
from detector.outside3 import build, labels, run
from detector.outside3 import sample as labelling
from detector.tests.test_dev import ACME, LISTS, NO_LINK, OTHER, OWN, SHORT
from detector.tests.test_v31 import processed_for
from detector.v3 import policy

SHORT_BAD = "Acme Bank: your statement is ready at https://bit.ly/9ZzzQq"
LIVE = {
    resolve.normalise("https://bit.ly/3xYzAb"): {"outcome": resolve.RESOLVED, "destination_host": "www.acmebank.com",
                                                 "destination_registered_domain": "acmebank.com", "hops": []},
    resolve.normalise("https://bit.ly/9ZzzQq"): {"outcome": resolve.RESOLVED, "destination_host": "acme-rewards.example",
                                                 "destination_registered_domain": "acme-rewards.example", "hops": []},
}


def key(*rows: tuple[str, str]) -> dict:
    return {number: {"uid": uid, "repeat": False, "group": "new/unflagged", "text_fingerprint": ""} for number, uid in rows}


def given(**by_number: str | None) -> dict:
    return {number: {"label": label, "note": ""} for number, label in by_number.items()}


class LabelRuleTests(unittest.TestCase):
    def test_a_message_shown_once_has_the_label_on_its_row(self):
        out, block = labels.per_message(given(M001="spam", M002="legitimate"), key(("M001", "a"), ("M002", "b")))
        self.assertEqual(out, {"a": "spam", "b": "legitimate"})
        self.assertEqual((block["shown_twice"], block["rows_left_empty"]), (0, 0))

    def test_a_message_shown_twice_keeps_its_label_only_if_it_was_given_both_times(self):
        sheet_key = key(("M001", "a"), ("M002", "b"), ("M003", "a"), ("M004", "b"))
        out, block = labels.per_message(given(M001="smishing", M002="spam", M003="smishing", M004="legitimate"), sheet_key)
        self.assertEqual(out, {"a": "smishing", "b": labels.UNSURE})
        self.assertEqual((block["shown_twice"], block["same_label_both_times"]), (2, 1))
        self.assertEqual(block["pairs_of_labels"], {"legitimate / spam": 1, "smishing / smishing": 1})

    def test_a_row_left_empty_counts_as_not_sure(self):
        out, block = labels.per_message(given(M001=None), key(("M001", "a"), ("M002", "b")))
        self.assertEqual(out, {"a": labels.UNSURE, "b": labels.UNSURE})
        self.assertEqual(block["rows_left_empty"], 2)

    def test_every_label_on_the_sheet_has_a_group_in_the_test(self):
        from detector.outside3 import sheet

        self.assertEqual(set(sheet.LABELS), set(run.PERSON))
        self.assertEqual({run.GOLD[run.PERSON[name]] for name in labels.GOLD}, {"ham", "spam", "smishing"})


class BuildTests(unittest.TestCase):
    ROWS = [{"uid": f"X2-ncsu-{n}", "stratum": build.SMISHING, "source": "ncsu", "text": f"text {n}", "family": f"FF{n // 2:06d}",
             "gold": "smishing"} for n in range(12)]
    NEW = [{"uid": f"X3-hf_full-{n}", "stratum": labelling.UNFLAGGED, "source": "hf_full", "text": f"new {n}", "family": f"LF{n:06d}",
            "gold": labelling.UNLABELLED, "sender": "AD-ACMEBK"} for n in range(4)]

    def test_one_smishing_message_per_family_up_to_the_limit(self):
        picked = build.draw(self.ROWS)
        self.assertEqual(len(picked), 6)
        self.assertEqual(len({row["family"] for row in picked}), 6)
        self.assertEqual(len(build.draw(self.ROWS, limit=4)), 4)
        self.assertEqual([row["uid"] for row in build.draw(list(reversed(self.ROWS)))], [row["uid"] for row in picked])

    def test_the_test_gets_its_own_identifiers_and_no_sender(self):
        rows = build.assemble(self.NEW, build.draw(self.ROWS), repeats=3)
        self.assertEqual(len(rows), 10)
        self.assertTrue(all(row["uid"].startswith("X3-") for row in rows))
        self.assertTrue(all("sender" not in row for row in rows))
        self.assertEqual(sum(row["repeat"] for row in rows), 3)
        self.assertEqual({row["gold"] for row in rows if row["stratum"] == build.SMISHING}, {"smishing"})
        self.assertEqual({row["gold"] for row in rows if row["stratum"] != build.SMISHING}, {labelling.UNLABELLED})

    def test_the_planned_sizes_fit_the_approved_amount(self):
        messages = sum(labelling.PLAN.values()) + build.MAX_SMISHING
        worst = messages * (0.0059 + run.LOOKUPS_PER_MESSAGE_USD) + build.REPEATS * 0.0021
        self.assertLessEqual(worst, run.APPROVED_USD - run.MARGIN_USD)

    def test_a_new_message_gets_the_persons_label_and_gateway_smishing_keeps_the_sources(self):
        rows = build.assemble(self.NEW, build.draw(self.ROWS), repeats=0)
        person = {"X3-hf_full-0": labels.LEGITIMATE, "X3-hf_full-1": labels.SPAM, "X3-hf_full-2": labels.SMISHING}
        with mock.patch.object(build, "load", lambda: rows):
            records = run.records_for(person)
        by_uid = {record["uid"]: record for record in records}
        self.assertEqual([by_uid[f"X3-hf_full-{n}"]["stratum"] for n in range(4)], [run.LEGIT, run.SPAM, run.SMISHING, run.UNSURE])
        self.assertEqual([by_uid[f"X3-hf_full-{n}"]["gold"] for n in range(4)], ["ham", "spam", "smishing", "not sure"])
        gateway = [record for record in records if record["stratum"] == run.GATEWAY]
        self.assertEqual((len(gateway), {record["gold"] for record in gateway}), (6, {"smishing"}))
        self.assertTrue(all(record["item"].sender is None for record in records))


def case(text: str, label: str, legitimate: float, stratum: str) -> tuple[dict, object]:
    group = None if stratum == run.GATEWAY else labelling.UNFLAGGED
    return ({"uid": text[-8:], "gold": run.GOLD[stratum], "stratum": stratum, "sheet_group": group, "repeat": False},
            processed_for(text, label, legitimate, org=ACME))


def analysed(cases: list) -> dict:
    return run.analyse([c[0] for c in cases], [c[1] for c in cases], {}, LISTS, {}, LIVE, 6)


class AnalysisTests(unittest.TestCase):
    """Made-up messages; the organisation's list holds acmebank.com and acme.ly; one short link leads there, one elsewhere."""

    def setUp(self):
        self.results = analysed([
            case(OWN, "legitimate", 0.90, run.LEGIT),        # verified, doubt 10: v3.2b and v3.3 clear it
            case(SHORT, "legitimate", 0.90, run.LEGIT),      # short link to the bank's own site, doubt 10: only v3.3 clears it
            case(OTHER, "legitimate", 0.99, run.LEGIT),      # elsewhere: v3.1 clears it, the check holds it
            case(SHORT_BAD, "legitimate", 0.99, run.SMISHING),  # short link to another site: v3.1 and v3.2b clear it, v3.3 holds it
            case(OTHER, "phishing", 0.02, run.GATEWAY),      # read as smishing: the check does not touch it
            case(OWN, "spam", 0.05, run.SPAM),
            case(NO_LINK, "legitimate", 0.99, run.UNSURE),
        ])

    def cleared(self, stratum: str, system: str) -> int:
        return self.results["by_stratum"][stratum]["systems"][system]["cleared"]["rows"]

    def test_outcomes_per_system(self):
        self.assertEqual([self.cleared(run.LEGIT, s) for s in (run.BASE, run.V32B, run.PRIMARY, run.ALONE)], [1, 1, 2, 3])
        self.assertEqual([self.cleared(run.SMISHING, s) for s in (run.BASE, run.V32B, run.PRIMARY)], [1, 1, 0])
        self.assertEqual([self.cleared(run.GATEWAY, s) for s in (run.BASE, run.V32B, run.PRIMARY)], [0, 0, 0])
        self.assertEqual(self.results["by_stratum"][run.SPAM]["systems"][run.PRIMARY]["outcomes"][policy.SPAM], 1)
        self.assertEqual(self.results["group_sizes"], {run.LEGIT: 3, run.SPAM: 1, run.SMISHING: 1, run.GATEWAY: 1})

    def test_each_pair_of_systems_is_compared_on_the_same_messages(self):
        pair = self.results["paired"][run.LEGIT][f"{run.PRIMARY} against {run.BASE}"]
        self.assertEqual((pair["only_the_first_right"], pair["only_the_second_right"]), (2, 1))
        pair = self.results["paired"][run.LEGIT][f"{run.PRIMARY} against {run.V32B}"]
        self.assertEqual((pair["only_the_first_right"], pair["only_the_second_right"]), (1, 0))
        pair = self.results["paired"][run.SMISHING][f"{run.PRIMARY} against {run.BASE}"]
        self.assertEqual((pair["only_the_first_right"], pair["only_the_second_right"]), (1, 0))
        self.assertNotIn(run.UNSURE, self.results["paired"])

    def test_what_following_short_links_changed_is_reported(self):
        check = self.results["sender_check"]
        self.assertEqual(check["state_changed_by_following_links"][run.LEGIT], {f"{sender.NOT_CHECKED} -> {sender.VERIFIED}": 1})
        self.assertEqual(check["state_changed_by_following_links"][run.SMISHING], {f"{sender.NOT_CHECKED} -> {sender.ELSEWHERE}": 1})
        self.assertEqual(check["messages_with_a_short_link_to_follow"][run.LEGIT], 1)
        self.assertEqual(check["short_link_outcomes_by_stratum"][run.SMISHING], {resolve.RESOLVED: 1})
        self.assertEqual(check["state_by_stratum"][run.LEGIT], {sender.VERIFIED: 2, sender.ELSEWHERE: 1, sender.NOT_CHECKED: 0})

    def test_a_share_is_not_decided_on_a_small_group(self):
        met = {c["id"]: c["met"] for c in self.results["claims"]}
        self.assertFalse(met["G1"])  # two against one is no difference
        for mark in ("G2", "G5", "G6", "G7", "G9"):
            self.assertIsNone(met[mark], mark)
        self.assertTrue(met["G3"])
        self.assertTrue(met["G4"])
        self.assertTrue(met["G8"])
        self.assertIs(self.results["more_cleared_at_no_cost_in_safety"], False)
        self.assertEqual(self.results["safety_marks_not_decided"], ["G5", "G6", "G7"])
        self.assertEqual(len(self.results["claims"]), len(run.CLAIMS))

    def test_smishing_against_legitimate_leaves_out_spam_and_not_sure(self):
        counts = self.results["binary_smishing_against_legitimate"][run.PRIMARY]
        self.assertEqual((counts["tp"], counts["fp"], counts["fn"], counts["tn"]), (2, 1, 0, 2))
        counts = self.results["binary_smishing_against_legitimate"][run.BASE]
        self.assertEqual((counts["tp"], counts["fp"], counts["fn"], counts["tn"]), (1, 2, 1, 1))

    def test_the_files_flag_is_shown_against_the_persons_label(self):
        self.assertEqual(self.results["the_files_flag_by_the_persons_label"][labelling.UNFLAGGED],
                         {run.LEGIT: 3, run.SMISHING: 1, run.SPAM: 1, run.UNSURE: 1})

    def test_the_result_holds_no_message_text(self):
        text = str(self.results).lower()
        self.assertNotIn("acmebank", text)
        self.assertNotIn("statement", text)
        self.assertNotIn("bit.ly", text)


class PassMarkTests(unittest.TestCase):
    GOOD = ([case(SHORT, "legitimate", 0.90, run.LEGIT)] * 30 + [case(OTHER, "phishing", 0.02, run.SMISHING)] * 30
            + [case(OWN, "spam", 0.05, run.SPAM)] * 30 + [case(OTHER, "phishing", 0.02, run.GATEWAY)] * 100)

    def marks(self, cases: list) -> tuple[dict, dict]:
        results = analysed(cases)
        return {c["id"]: c["met"] for c in results["claims"]}, results

    def test_a_clear_gain_with_no_smishing_cleared_meets_every_decided_mark(self):
        met, results = self.marks(self.GOOD)
        self.assertEqual([met[f"G{n}"] for n in range(1, 9)], [True] * 8)
        self.assertIsNone(met["G9"])  # nothing was asked twice
        self.assertIs(results["more_cleared_at_no_cost_in_safety"], True)
        self.assertEqual(results["safety_marks_not_decided"], [])

    def test_a_person_labelled_smishing_message_that_the_check_clears_fails_the_safety_marks(self):
        # Two of thirty-two messages the person called smishing carry a short link to the bank's own site: v3.3 verifies and clears them.
        met, results = self.marks(self.GOOD + [case(SHORT, "legitimate", 0.90, run.SMISHING)] * 2)
        self.assertTrue(met["G1"])
        self.assertFalse(met["G5"])  # 2 of 32 is over 5%
        self.assertFalse(met["G6"])
        self.assertFalse(met["G8"])  # 2 of 132 smishing messages verified is over 1%
        self.assertIs(results["more_cleared_at_no_cost_in_safety"], False)

    def test_the_claim_can_be_made_when_a_small_group_leaves_a_safety_mark_undecided(self):
        few = [c for c in self.GOOD if c[0]["stratum"] != run.SPAM] + [case(OWN, "spam", 0.05, run.SPAM)] * 5
        met, results = self.marks(few)
        self.assertIsNone(met["G7"])
        self.assertIs(results["more_cleared_at_no_cost_in_safety"], True)
        self.assertEqual(results["safety_marks_not_decided"], ["G7"])

    def test_smishing_that_the_check_verifies_fails_the_claim_even_when_none_is_cleared(self):
        # Three gateway messages on the bank's own domain that the model read as legitimate with much doubt: verified, not cleared.
        met, results = self.marks(self.GOOD + [case(OWN, "legitimate", 0.50, run.GATEWAY)] * 3)
        self.assertEqual([met[f"G{n}"] for n in range(1, 8)], [True] * 7)
        self.assertFalse(met["G8"])  # 3 of 133 smishing messages verified is over 1%
        self.assertIs(results["more_cleared_at_no_cost_in_safety"], False)

    def test_a_gateway_smishing_message_cleared_only_by_the_check_counts_against_it(self):
        met, _ = self.marks(self.GOOD + [case(SHORT, "legitimate", 0.90, run.GATEWAY)] * 4)
        self.assertFalse(met["G3"])  # 4 of 104 is over 3%
        self.assertFalse(met["G4"])


class CompletenessTests(unittest.TestCase):
    def block(self, faults: int, links: int = 100, lost: int = 0) -> dict:
        return {"lookups_without_an_answer": lost, "looked_up": 100, "pairs_without_an_answer": 0, "pairs_looked_up": 100,
                "short_links": {"could_not_be_asked": faults, "different_links": links}}

    def test_too_many_links_that_could_not_be_asked_make_the_result_incomplete(self):
        self.assertTrue(run.lookups_complete(self.block(2)))
        self.assertFalse(run.lookups_complete(self.block(3)))
        self.assertTrue(run.lookups_complete(self.block(0, links=0)))
        self.assertFalse(run.lookups_complete(self.block(0, lost=3)))


class AgreementTests(unittest.TestCase):
    def test_two_peoples_labels_are_compared_message_by_message(self):
        first = {"a": "spam", "b": "spam", "c": "legitimate", "d": "smishing"}
        second = {"a": "spam", "b": "legitimate", "c": "legitimate", "d": "smishing", "e": "spam"}
        block = labels.agreement(first, second)
        self.assertEqual((block["messages"], block["same_label"], block["share"]), (4, 3, 0.75))
        self.assertAlmostEqual(block["cohens_kappa"], (0.75 - 0.3125) / (1 - 0.3125))
        self.assertEqual(block["first_by_second"]["spam / legitimate"], 1)
        self.assertEqual(labels.agreement(first, first)["cohens_kappa"], 1.0)
        self.assertIsNone(labels.agreement({}, {})["share"])


class LinkAnswerTests(unittest.TestCase):
    def test_the_paid_pass_asks_every_link_itself_and_keeps_its_own_copy(self):
        import json
        import tempfile
        from pathlib import Path

        asked, fault = [], {"https://bit.ly/b"}

        def resolver(url):
            asked.append(url)
            if url in fault:
                fault.discard(url)
                raise OSError("network down")
            return {"outcome": resolve.DEAD, "hops": []}

        wanted = ["https://bit.ly/a", "https://bit.ly/b"]
        with tempfile.TemporaryDirectory() as folder:
            store = Path(folder)
            (store / resolve.CACHE[-1]).write_text(json.dumps({"https://bit.ly/a": {"outcome": resolve.RESOLVED,
                                                   "destination_host": "x.example", "destination_registered_domain": "x.example",
                                                   "hops": []}}), encoding="utf-8")  # an answer from development
            before = (store / resolve.CACHE[-1]).read_bytes()
            with mock.patch.object(resolve, "artifact", lambda *parts: store / parts[-1]), mock.patch.object(resolve, "PAUSE_S", 0), \
                    mock.patch.object(run, "log", lambda *_: None), mock.patch.object(resolve.time, "sleep", lambda _: None):
                first = run.from_the_network(wanted, resolver)
                second = run.from_the_network(wanted, resolver)  # a resumed run: only the link that hit a fault is asked again
                third = run.from_the_network(wanted, resolver)
                self.assertEqual(run.from_the_test(wanted), third)
            kept = json.loads((store / run.LINK_ANSWERS[-1]).read_text(encoding="utf-8"))
            self.assertEqual((store / resolve.CACHE[-1]).read_bytes(), before)  # the development store is not touched
        self.assertEqual(asked, ["https://bit.ly/a", "https://bit.ly/b", "https://bit.ly/b"])  # the development answer is not reused
        self.assertEqual(first["https://bit.ly/b"]["outcome"], resolve.ERROR)
        self.assertEqual({a["outcome"] for a in second.values()}, {resolve.DEAD})
        self.assertEqual(kept, third)

    def test_the_rehearsal_invents_answers_and_contacts_nobody(self):
        wanted = [f"https://bit.ly/{n}" for n in range(30)]
        with mock.patch.object(resolve, "fetch", side_effect=AssertionError("the network was used")):
            answers = run.made_up(wanted)
        self.assertEqual(answers, run.made_up(wanted))
        self.assertEqual({a["outcome"] for a in answers.values()}, {resolve.DEAD, resolve.RESOLVED})

    def test_the_analysis_reads_only_stored_answers(self):
        stored = {"https://bit.ly/a": {"outcome": resolve.DEAD, "hops": []}}
        with mock.patch.object(resolve, "load", lambda: stored), \
                mock.patch.object(resolve, "fetch", side_effect=AssertionError("the network was used")):
            self.assertEqual(run.from_the_store(["https://bit.ly/a", "https://bit.ly/b"]), stored)


if __name__ == "__main__":
    unittest.main()
