"""Offline unit tests for v3.1 (the doubt rule), the fresh-message draw and the confirmation analysis.

Every message below is made up for the test. Nothing here calls a model or reads the data folders.

Run:  py -m unittest discover -s detector/tests -t .
"""

from __future__ import annotations

import itertools
import json
import unittest
from unittest import mock

import numpy as np

from detector import judgement, llm_run, rules
from detector.llm import base as llm_base
from detector.tests.test_detector import REGISTRY, facts_for, model_facts
from detector.v3 import bar, check, confirm, fresh, freeze_v31, policy, signals

LEGIT = "Your order #A12345 has shipped. Track it at https://www.amazon.com/track"
FEE = "Canada Post: pay the $1.99 fee at https://canadapost-fees.xyz/pay within 24 hours"
CHAT = "Running ten minutes late, save me a seat"


def judged(label: str | None, legitimate: float = 0.98) -> judgement.Judgement:
    """A judgement with the given label and the given share for "legitimate"."""

    if label is None:
        return judgement.Judgement(available=False, unavailable_reason="refusal")
    rest = 1.0 - legitimate
    return judgement.Judgement(available=True, label=label, p_phishing=rest * 0.75, p_spam=rest * 0.25, p_legitimate=legitimate)


def processed_for(text: str, label: str | None, legitimate: float = 0.98, uid: str = "x", **facts) -> llm_run.Processed:
    det = facts_for(text)
    llm = model_facts(text, **facts)
    return llm_run.Processed(llm_run.Item(uid, text), det, llm, judged(label, legitimate), None, rules.evaluate(det, llm, REGISTRY))


class DoubtRuleTests(unittest.TestCase):
    def test_doubt_is_a_whole_percentage(self):
        self.assertEqual(signals.doubt_percent(processed_for(CHAT, "legitimate", 0.95)), 5)
        self.assertEqual(signals.doubt_percent(processed_for(CHAT, "legitimate", 0.949)), 5)
        self.assertEqual(signals.doubt_percent(processed_for(CHAT, "legitimate", 1.0)), 0)
        self.assertEqual(signals.doubt_percent(processed_for(CHAT, "phishing", 0.02)), 98)
        self.assertIsNone(signals.doubt_percent(processed_for(CHAT, None)))

    def test_a_legitimate_reading_is_cleared_only_under_the_bar(self):
        none = rules.VERDICT_UNVERIFIED
        self.assertEqual(policy.outcome_for("ham", none, None, doubt=5, clear_below=6), (policy.LEGITIMATE, policy.BASIS_READING))
        self.assertEqual(policy.outcome_for("ham", none, None, doubt=6, clear_below=6), (policy.SECOND_LOOK, policy.BASIS_DOUBT))
        self.assertEqual(policy.outcome_for("ham", none, None, doubt=40, clear_below=6), (policy.SECOND_LOOK, policy.BASIS_DOUBT))
        # A missing doubt is never enough to clear.
        self.assertEqual(policy.outcome_for("ham", none, None, doubt=None, clear_below=6), (policy.SECOND_LOOK, policy.BASIS_DOUBT))

    def test_the_bar_never_lowers_or_raises_a_flag(self):
        none = rules.VERDICT_UNVERIFIED
        for label, doubt, limit in itertools.product(("spam", "smishing"), (0, 5, 60, 100, None), (1, 6, 50)):
            self.assertEqual(policy.outcome_for(label, none, None, doubt=doubt, clear_below=limit)[0], label)
        for doubt, limit in itertools.product((0, 5, 6, 99), (1, 6, 50)):
            self.assertIn(policy.outcome_for("ham", none, None, doubt=doubt, clear_below=limit)[0], (policy.LEGITIMATE, policy.SECOND_LOOK))

    def test_a_verified_fact_and_a_missing_answer_come_first(self):
        self.assertEqual(policy.outcome_for("ham", rules.VERDICT_CONTRADICTS, None, doubt=0, clear_below=6),
                         (policy.SMISHING, policy.BASIS_VERIFIED))
        self.assertEqual(policy.outcome_for(None, rules.VERDICT_UNVERIFIED, None, doubt=None, clear_below=6),
                         (policy.SECOND_LOOK, policy.BASIS_NO_ANSWER))

    def test_without_a_bar_it_is_v3_as_first_built(self):
        none = rules.VERDICT_UNVERIFIED
        for label, opinion in itertools.product((None, "ham", "spam", "smishing"), (None, "ham", "smishing")):
            self.assertEqual(policy.outcome_for(label, none, opinion, doubt=90, clear_below=None), policy.outcome_for(label, none, opinion))
        triage = policy.decide(processed_for(LEGIT, "legitimate", 0.70))
        self.assertEqual((triage.outcome, triage.clear_below, triage.doubt_percent), (policy.LEGITIMATE, None, 30))

    def test_decide_reports_the_doubt_and_explains_it(self):
        queued = policy.decide(processed_for(LEGIT, "legitimate", 0.88), clear_below=6)
        self.assertEqual((queued.outcome, queued.basis, queued.doubt_percent, queued.clear_below),
                         (policy.SECOND_LOOK, policy.BASIS_DOUBT, 12, 6))
        text = [s.text for s in queued.explanation]
        self.assertEqual(text[0], "Outcome: needs a second look.")
        self.assertIn("left 12% for phishing or spam", text[1])
        self.assertIn("cleared only under 6%", text[1])
        self.assertTrue(policy.render(queued).startswith("Needs a second look. Rests on the model's own doubt."))
        cleared = policy.decide(processed_for(LEGIT, "legitimate", 0.99), clear_below=6)
        self.assertEqual((cleared.outcome, cleared.basis), (policy.LEGITIMATE, policy.BASIS_READING))
        self.assertIn("The model left 1% for phishing or spam, under the 6% bar for clearing.", [s.text for s in cleared.explanation])
        self.assertFalse(any(s.kind == "second_opinion" for s in cleared.explanation))

    def test_statements_about_doubt_claim_no_fact_and_the_rest_can_be_rechecked(self):
        p = processed_for(LEGIT, "legitimate", 0.88)
        triage = policy.decide(p, clear_below=6)
        verdicts = [policy.grounded(s, p, REGISTRY) for s in triage.explanation]
        self.assertNotIn(False, verdicts)
        self.assertIsNone(verdicts[1])
        self.assertTrue(any(v is True for v in verdicts))

    def test_a_verified_fact_still_beats_a_confident_legitimate_reading(self):
        p = processed_for(FEE, "legitimate", 0.99, org=("Canada Post", "Canada Post"), actions={"pay": "pay the $1.99 fee"})
        triage = policy.decide(p, clear_below=6)
        self.assertEqual((triage.outcome, triage.basis), (policy.SMISHING, policy.BASIS_VERIFIED))

    def test_triage_many_without_a_classifier(self):
        batch = [processed_for(CHAT, "legitimate", 0.99), processed_for(CHAT, "legitimate", 0.90), processed_for(FEE, "phishing", 0.02)]
        self.assertEqual([t.outcome for t in check.triage_many(batch, clear_below=6)],
                         [policy.LEGITIMATE, policy.SECOND_LOOK, policy.SMISHING])
        self.assertEqual([t.outcome for t in check.triage_many(batch)], [policy.LEGITIMATE, policy.LEGITIMATE, policy.SMISHING])
        with self.assertRaises(ValueError):
            check.triage_many(batch, ["ham"])


class SignalTests(unittest.TestCase):
    def test_what_the_text_offers(self):
        kind = lambda text, **facts: signals.evidence_kind(processed_for(text, "legitimate", **facts))
        self.assertEqual(kind("Your account was debited 200.00 today"), signals.NO_LINK_NO_ASK)
        self.assertEqual(kind("Call us back on 555 0100 about your order", actions={"call": "Call us back"}), signals.NO_LINK_PLAIN_ASK)
        self.assertEqual(kind("Send your PIN to keep the account open", actions={"credentials": "Send your PIN"}), signals.NO_LINK_CUE)
        self.assertEqual(kind("View your statement at https://bank.example.com/s", actions={"click": "View your statement"}),
                         signals.LINK_NO_CUE)
        self.assertEqual(kind("Pay the fee at https://fees.example.top/p", actions={"pay": "Pay the fee"}), signals.LINK_CUE)
        # A link the source replaced by a tag still counts as a link.
        self.assertEqual(kind("Your parcel is waiting, see <URL>"), signals.LINK_NO_CUE)
        self.assertIn(signals.LINK_NO_CUE, signals.NOTHING_TO_HOLD)
        self.assertNotIn(signals.LINK_CUE, signals.NOTHING_TO_HOLD)


class BarTests(unittest.TestCase):
    def test_the_bar_is_the_lowest_one_that_reaches_the_target(self):
        readings = ["ham"] * 10
        doubts = [1, 1, 1, 1, 2, 2, 3, 5, 9, 40]
        legit, w, clean = [True] * 10, [1.0] * 10, [False] * 10
        self.assertEqual(bar.choose(readings, doubts, clean, legit, w, 0.60), 3)  # doubt < 3 clears 6 of 10
        self.assertEqual(bar.choose(readings, doubts, clean, legit, w, 0.80), 6)  # doubt < 6 clears 8 of 10
        self.assertEqual(bar.choose(readings, doubts, clean, legit, w, 0.90), 10)
        self.assertEqual(bar.choose(readings, doubts, clean, legit, w, 1.00), 41)

    def test_weights_and_non_legitimate_rows(self):
        readings = ["ham", "ham", "ham", "smishing"]
        doubts = [1, 30, 30, 99]
        legit = [True, True, False, False]
        self.assertEqual(bar.choose(readings, doubts, [False] * 4, legit, [9.0, 1.0, 1.0, 1.0], 0.90), 2)
        self.assertEqual(bar.choose(readings, doubts, [False] * 4, legit, [1.0, 9.0, 1.0, 1.0], 0.90), 31)

    def test_a_contradicted_or_unanswered_message_is_never_cleared(self):
        mask = bar.cleared(["ham", "ham", "ham", "spam"], [0, 0, None, 0], [False, True, False, False], 50)
        self.assertEqual(mask.tolist(), [True, False, False, False])
        self.assertIsNone(bar.choose(["ham"], [None], [False], [True], [1.0], 0.5))

    def test_the_committed_bar_follows_its_own_convention(self):
        record = bar.load()
        self.assertEqual(record["clear_below"], bar.clear_below())
        self.assertGreaterEqual(record["at_clear_below"]["legitimate_cleared"], record["target_legitimate_cleared"])
        below = record["grid"].get(str(record["clear_below"] - 1))
        if below is not None:
            self.assertLess(below["legitimate_cleared"], record["target_legitimate_cleared"])


def pool_row(uid: str, label: str, family: str, source: str, text: str) -> dict:
    return {"uid": uid, "label": label, "family": family, "representative_source": source, "sources": [source], "text": text,
            "in_core_ablation": source != "imc25", "meta": {}}


class FreshDrawTests(unittest.TestCase):
    def setUp(self):
        self.pool = [
            pool_row("u1", "ham", "F1", "mendeley", "see you at eight"),
            pool_row("u2", "ham", "F1", "mendeley", "see you at nine"),  # same family as u1
            pool_row("u3", "ham", "F2", "smishx", "your code is 1234"),
            pool_row("u4", "ham", "F3", "mendeley", "photos are at https://photos.example.com/a"),
            pool_row("u5", "smishing", "F4", "smishtank", "pay now at https://fees.example.top/p"),
            pool_row("u6", "smishing", "F5", "imc25", "account locked, see <URL>"),
            pool_row("u7", "spam", "F6", "imc25", "sale ends today"),
            pool_row("u8", "ham", "F7", "mendeley", "already used in training"),
            pool_row("u9", "ham", "F7", "mendeley", "same family as a used row"),
            pool_row("u10", "smishing", "F8", "imc25", "dropped by the reviewer"),
        ]

    def test_only_fresh_families_one_message_each(self):
        chosen, eligible = fresh.draw(self.pool, {"u8"}, {"dropped by the reviewer"}, REGISTRY)
        uids = {entry["uid"] for entry in chosen}
        self.assertFalse(uids & {"u8", "u9", "u10"})  # used, same family as used, reviewer-dropped
        self.assertEqual(len(uids & {"u1", "u2"}), 1)  # one per family
        by = {entry["uid"]: entry["stratum"] for entry in chosen}
        self.assertEqual(by["u3"], "ham/smishx")
        self.assertEqual(by["u4"], "ham/link")
        self.assertEqual(by["u5"], "smishing/core")
        self.assertEqual(by["u6"], "smishing/imc25")
        self.assertEqual(by["u7"], "spam/imc25")
        self.assertEqual(eligible["ham/other"], 2)
        other = next(entry for entry in chosen if entry["stratum"] == "ham/other")
        self.assertEqual(other["weight"], 2.0)  # two eligible rows, one drawn
        self.assertEqual(chosen, fresh.draw(self.pool, {"u8"}, {"dropped by the reviewer"}, REGISTRY)[0])  # same seed, same draw

    def test_reviewer_dropped_group_skips_what_training_already_answered(self):
        dropped = {"dropped by the reviewer": {"case_id": "T-1", "label": "smishing", "text": "dropped by the reviewer"},
                   "never in the pool": {"case_id": "T-2", "label": "spam", "text": "never in the pool"},
                   "already used in training": {"case_id": "T-3", "label": "spam", "text": "already used in training"}}
        with mock.patch.object(fresh.investigate, "reviewer_dropped", return_value=dropped):
            group = fresh.dropped_group(self.pool, {"u8"})
        self.assertEqual([(g["uid"], g["in_pool"], g["source_label"]) for g in group],
                         [("u10", True, "smishing"), ("DROPPED-T-2", False, "spam")])
        self.assertNotIn("text", group[0])
        self.assertEqual(group[1]["text"], "never in the pool")


def record(uid, group, stratum, gold, text, weight=1.0, repeat=False):
    return {"uid": uid, "group": group, "stratum": stratum, "weight": weight, "repeat": repeat, "gold": gold, "in_pool": True,
            "item": llm_run.Item(uid, text)}


class ConfirmationAnalysisTests(unittest.TestCase):
    def setUp(self):
        spec = [  # uid, group, stratum, gold, text, model label, share for legitimate, repeat
            ("h1", "fresh", "ham/other", "ham", CHAT, "legitimate", 0.99, True),
            ("h2", "fresh", "ham/other", "ham", "Dinner on Friday?", "legitimate", 0.90, True),
            ("h3", "fresh", "ham/link", "ham", LEGIT, "legitimate", 0.98, False),
            ("h4", "fresh", "ham/smishx", "ham", "Your code is 4411", "spam", 0.10, False),
            ("s1", "fresh", "smishing/core", "smishing", "You won, claim at https://prizes.example.top/x", "phishing", 0.02, True),
            ("s2", "fresh", "smishing/core", "smishing", "Mum I lost my phone, text me on this number", "legitimate", 0.97, False),
            ("i1", "fresh", "smishing/imc25", "smishing", "Your account was debited 200.00 today", "legitimate", 0.99, False),
            ("i2", "fresh", "smishing/imc25", "smishing", "Account locked, verify at <URL>", "phishing", 0.05, False),
            ("p1", "fresh", "spam/imc25", "spam", "Sale ends today, 50% off everything", "spam", 0.03, False),
            ("d1", "reviewer_dropped", "reviewer_dropped", "spam", "Your recharge was successful", "legitimate", 0.99, False),
            ("d2", "reviewer_dropped", "reviewer_dropped", "smishing", "Verify your account now at <URL>", "phishing", 0.03, False),
        ]
        self.records = [record(uid, group, stratum, gold, text, 2.0 if stratum == "ham/other" else 1.0, repeat)
                        for uid, group, stratum, gold, text, _, _, repeat in spec]
        self.processed = [processed_for(text, label, legit, uid=uid) for uid, _, _, _, text, label, legit, _ in spec]
        answer = lambda label, legit: llm_base.LLMResponse(
            {"label": label, "p_phishing": round((1 - legit) * 75), "p_spam": round((1 - legit) * 25), "p_legitimate": round(legit * 100),
             "reason": "made up"}, "", "stop", "fake", "fake", "fake")
        # Asked again: h1 the same, h2 now confident enough to clear, s1 the same.
        self.repeats = {0: answer("legitimate", 0.99), 1: answer("legitimate", 0.99), 4: answer("phishing", 0.02)}
        self.opinions = ["ham", "ham", "smishing", "ham", "smishing", "smishing", "smishing", "smishing", "spam", "ham", "smishing"]

    def analyse(self):
        with mock.patch.object(confirm, "_kept_agreement", return_value=(106, 109)):
            return confirm.analyse(self.records, self.processed, self.repeats, self.opinions, 6)

    def test_strata_systems_and_counts(self):
        out = self.analyse()
        self.assertEqual(out["messages"], {"fresh": 9, "reviewer_dropped": 2})
        self.assertTrue(out["complete"])
        other = out["by_stratum"]["ham/other"]["systems"]
        self.assertEqual(other["v3.1"]["outcomes"], {"legitimate": 1, "second look": 1, "spam": 0, "smishing": 0})
        self.assertEqual(other["judgement_decides_outright"]["cleared"]["rows"], 2)
        link = out["by_stratum"]["ham/link"]["systems"]
        self.assertEqual((link["v3.1"]["cleared"]["rows"], link["v3"]["cleared"]["rows"]), (1, 0))  # the classifier queues it
        core = out["by_stratum"]["smishing/core"]["systems"]["v3.1"]
        self.assertEqual((core["cleared"]["rows"], core["cleared"]["of"]), (1, 2))  # s2 is cleared: a miss
        self.assertEqual(out["by_stratum"]["ham/smishx"]["systems"]["v3.1"]["labelled_malicious"]["rows"], 1)

    def test_weighted_shares_use_the_sampling_weights(self):
        w = self.analyse()["weighted"]["v3.1"]
        # legitimate: h1 (weight 2, cleared), h2 (2, second look), h3 (1, cleared), h4 (1, labelled spam)
        self.assertAlmostEqual(w["legitimate_cleared"]["share"], 3 / 6)
        self.assertAlmostEqual(w["legitimate_labelled_malicious"]["share"], 1 / 6)
        self.assertAlmostEqual(w["second_look_outside_imc25"]["share"], 2 / 8)
        self.assertEqual(len(w["legitimate_cleared"]["ci95"]), 2)

    def test_pass_marks_are_evaluated_against_fixed_numbers(self):
        out = self.analyse()
        claims = {c["id"]: c for c in out["claims"]}
        self.assertEqual([c["id"] for c in out["claims"]], [key for key, _, _ in confirm.CLAIMS])
        self.assertAlmostEqual(claims["C1"]["observed"], 0.5)
        self.assertFalse(claims["C1"]["met"])  # half of the intact-text smishing was cleared
        self.assertFalse(claims["C2"]["met"])
        self.assertAlmostEqual(claims["C5"]["observed"], 0.5)
        self.assertTrue(claims["C5"]["met"])
        self.assertTrue(claims["C6"]["met"])  # the one misread IMC25 row has no link and asks nothing
        self.assertAlmostEqual(claims["C7"]["observed"], 0.5)
        self.assertEqual(out["claims_met"], sum(bool(c["met"]) for c in out["claims"]))

    def test_reviewer_dropped_and_stability(self):
        out = self.analyse()
        reviewer = out["reviewer_dropped"]
        self.assertEqual(reviewer["source_label_then_model_reading"], {"smishing -> smishing": 1, "spam -> ham": 1})
        self.assertEqual(reviewer["model_agrees_with_source_label"]["rows"], 1)
        stability = out["stability"]
        self.assertEqual((stability["asked_twice"], stability["both_answered"]), (3, 3))
        self.assertEqual(stability["same_reading"]["rows"], 3)
        self.assertEqual(stability["same_v3.1_outcome"]["rows"], 2)  # h2 moved from second look to cleared
        self.assertEqual(stability["changes"], {"legitimate <-> second look": 1})
        self.assertEqual(stability["doubt_shift_percent"]["max"], 9.0)

    def test_imc25_breakdown_and_paired_comparison(self):
        out = self.analyse()
        imc = out["imc25_smishing"]
        self.assertEqual((imc["read_as_legitimate"]["rows"], imc["read_as_legitimate"]["of"]), (1, 2))
        self.assertEqual(imc["by_what_the_text_offers"][signals.NO_LINK_NO_ASK]["cleared_v3.1"], 1)
        paired = out["v3.1_against_v3"]
        self.assertEqual((paired["ham/link"]["only_v3.1_right"], paired["ham/link"]["only_v3_right"]), (1, 0))
        self.assertEqual((paired["smishing/core"]["only_v3.1_right"], paired["smishing/core"]["only_v3_right"]), (0, 1))

    def test_the_result_holds_no_message_text(self):
        blob = json.dumps(self.analyse())
        for item in self.records:
            self.assertNotIn(item["item"].text, blob)

    def test_a_run_with_unanswered_messages_is_marked_incomplete(self):
        self.processed[0] = processed_for(CHAT, None, uid="h1")
        out = self.analyse()
        self.assertFalse(out["complete"])
        self.assertEqual(out["without_a_usable_answer"]["judgement"], 1)
        self.assertEqual(out["by_stratum"]["ham/other"]["systems"]["v3.1"]["outcomes"]["second look"], 2)


class RunGuardTests(unittest.TestCase):
    def test_no_paid_call_without_an_intact_freeze(self):
        with mock.patch.object(freeze_v31, "verify", return_value=["code: v3/policy.py changed since the v3.1 freeze"]), \
                mock.patch.object(llm_base, "build") as build:
            with self.assertRaises(SystemExit) as raised:
                confirm.run_paid()
        self.assertIn("does not verify", str(raised.exception))
        build.assert_not_called()

    def test_the_freeze_notices_a_changed_file(self):
        current = freeze_v31.build()
        frozen = json.loads(json.dumps(current))
        frozen["code"]["v3/policy.py"] = "0" * 64
        frozen["clear_below"] = 99
        with mock.patch.object(freeze_v31.PATH.__class__, "exists", return_value=True), \
                mock.patch.object(freeze_v31.PATH.__class__, "read_text", return_value=json.dumps(frozen)), \
                mock.patch.object(freeze_v31, "build", return_value=current):
            problems = freeze_v31.verify()
        self.assertIn("code: v3/policy.py changed since the v3.1 freeze", problems)
        self.assertIn("clear_below changed since the v3.1 freeze", problems)

    def test_the_repeat_is_the_same_request_under_another_name(self):
        records = [record("h1", "fresh", "ham/other", "ham", CHAT, repeat=True), record("h2", "fresh", "ham/other", "ham", LEGIT)]
        config = {"effort": "low", "judgement_max_tokens": 100}
        index, requests = confirm.repeat_requests(records, REGISTRY, config)
        self.assertEqual(index, [0])
        original = judgement.build_request(facts_for(CHAT), "h1", config)
        self.assertEqual(requests[0].stage, confirm.REPEAT_STAGE)
        self.assertEqual((requests[0].system, requests[0].user, requests[0].schema), (original.system, original.user, original.schema))
        self.assertNotEqual(llm_base.cache_key("p", "m", requests[0]), llm_base.cache_key("p", "m", original))


if __name__ == "__main__":
    unittest.main()
