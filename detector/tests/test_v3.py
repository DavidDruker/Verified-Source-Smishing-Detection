"""Offline unit tests for the v3 decision layer. Every message below is made up for the test.

Run:  py -m unittest discover -s detector/tests -t .
"""

from __future__ import annotations

import itertools
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import numpy as np

from detector import combiner, features, judgement, llm_run, psl, rules
from detector.llm import base as llm_base
from detector.llm.fake_provider import FakeProvider
from detector.tests.test_detector import REGISTRY, SUFFIXES, facts_for, model_facts
from detector.v3 import check, devscore, policy

LEGIT = "Your order #A12345 has shipped. Track it at https://www.amazon.com/track"
FEE = "Canada Post: pay the $1.99 fee at https://canadapost-fees.xyz/pay within 24 hours"


def read_as(label: str | None) -> judgement.Judgement:
    if label is None:
        return judgement.Judgement(available=False, unavailable_reason="refusal")
    p = {"phishing": 0.01, "spam": 0.01, "legitimate": 0.01, label: 0.98}
    return judgement.Judgement(available=True, label=label, p_phishing=p["phishing"], p_spam=p["spam"], p_legitimate=p["legitimate"])


def processed_for(text: str, label: str | None, **facts) -> llm_run.Processed:
    det = facts_for(text)
    llm = model_facts(text, **facts)
    return llm_run.Processed(llm_run.Item("x", text), det, llm, read_as(label), None, rules.evaluate(det, llm, REGISTRY))


class PolicyTests(unittest.TestCase):
    def test_the_judgement_decides(self):
        none = rules.VERDICT_UNVERIFIED
        self.assertEqual(policy.outcome_for("ham", none, "ham"), (policy.LEGITIMATE, policy.BASIS_READING))
        self.assertEqual(policy.outcome_for("ham", none, None), (policy.LEGITIMATE, policy.BASIS_READING))
        self.assertEqual(policy.outcome_for("spam", none, "ham"), (policy.SPAM, policy.BASIS_READING))
        self.assertEqual(policy.outcome_for("smishing", none, "ham"), (policy.SMISHING, policy.BASIS_READING))
        self.assertEqual(policy.outcome_for("spam", none, "smishing"), (policy.SPAM, policy.BASIS_READING))

    def test_a_classifier_can_only_ask_for_a_second_look(self):
        none = rules.VERDICT_UNVERIFIED
        for opinion in ("spam", "smishing"):
            self.assertEqual(policy.outcome_for("ham", none, opinion), (policy.SECOND_LOOK, policy.BASIS_DISAGREEMENT))
        # Whatever the classifier says, a message the model read as legitimate never gets a malicious outcome from it,
        # and a message the model flagged is never cleared by it.
        for label, opinion in itertools.product(("ham", "spam", "smishing"), (None, "ham", "spam", "smishing")):
            outcome, _ = policy.outcome_for(label, none, opinion)
            if label == "ham":
                self.assertIn(outcome, (policy.LEGITIMATE, policy.SECOND_LOOK))
            else:
                self.assertEqual(outcome, label)

    def test_rules_only_raise(self):
        for label, opinion in itertools.product((None, "ham", "spam", "smishing"), (None, "ham", "smishing")):
            self.assertEqual(policy.outcome_for(label, rules.VERDICT_CONTRADICTS, opinion), (policy.SMISHING, policy.BASIS_VERIFIED))
        # The official-channel rule clears nothing; against a smishing reading it asks for a person.
        matches = rules.VERDICT_MATCHES
        self.assertEqual(policy.outcome_for("smishing", matches, "ham"), (policy.SECOND_LOOK, policy.BASIS_CONFLICT))
        self.assertEqual(policy.outcome_for("ham", matches, "smishing"), (policy.SECOND_LOOK, policy.BASIS_DISAGREEMENT))
        self.assertEqual(policy.outcome_for("ham", matches, "ham"), (policy.LEGITIMATE, policy.BASIS_READING))
        self.assertEqual(policy.outcome_for("spam", matches, "ham"), (policy.SPAM, policy.BASIS_READING))

    def test_no_answer_is_never_cleared(self):
        self.assertEqual(policy.outcome_for(None, rules.VERDICT_UNVERIFIED, "ham"), (policy.SECOND_LOOK, policy.BASIS_NO_ANSWER))
        triage = policy.decide(processed_for(LEGIT, None), "ham")
        self.assertEqual(triage.outcome, policy.SECOND_LOOK)
        self.assertIn("no usable answer (refusal)", " ".join(s.text for s in triage.explanation))

    def test_a_verified_fact_beats_the_reading_and_says_so(self):
        p = processed_for(FEE, "legitimate", org=("Canada Post", "Canada Post"), actions={"pay": "pay the $1.99 fee"})
        triage = policy.decide(p, "ham")
        self.assertEqual((triage.outcome, triage.basis), (policy.SMISHING, policy.BASIS_VERIFIED))
        self.assertEqual(triage.staff_verdict, rules.VERDICT_CONTRADICTS)
        text = [s.text for s in triage.explanation]
        self.assertEqual(text[0], "Outcome: flagged as smishing.")
        self.assertEqual(text[1], "This rests on a verified fact, listed next.")
        self.assertIn("The model read the message as legitimate; the verified fact takes precedence.", text)
        self.assertTrue(any(s.kind == "registry" and s.role == "basis" for s in triage.explanation))

    def test_disagreement_is_not_cleared_and_not_labelled(self):
        triage = policy.decide(processed_for(LEGIT, "legitimate"), "smishing")
        self.assertEqual((triage.outcome, triage.basis), (policy.SECOND_LOOK, policy.BASIS_DISAGREEMENT))
        self.assertEqual((triage.judgement_label, triage.second_opinion), ("ham", "smishing"))
        text = [s.text for s in triage.explanation]
        self.assertEqual(text[0], "Outcome: needs a second look.")
        self.assertIn("Neither is a verified fact", text[1])
        self.assertNotIn("Outcome: flagged as smishing.", text)

    def test_explanation_says_when_nothing_was_verified(self):
        cleared = policy.decide(processed_for(LEGIT, "legitimate"), "ham")
        self.assertEqual(cleared.outcome, policy.LEGITIMATE)
        text = [s.text for s in cleared.explanation]
        self.assertIn("No claim in the message was verified against the registry.", text[1])
        self.assertIn("The text classifier agrees: it scores the message as legitimate.", text)
        flagged = policy.decide(processed_for("You won! Claim your prize now at http://prizes.example.top", "phishing"), "ham")
        self.assertEqual((flagged.outcome, flagged.basis), (policy.SMISHING, policy.BASIS_READING))
        self.assertIn("The text classifier scores the message as legitimate. A classifier cannot lower an outcome.",
                      [s.text for s in flagged.explanation])
        outright = policy.decide(processed_for(LEGIT, "legitimate"))
        self.assertFalse(any(s.kind == "second_opinion" for s in outright.explanation))

    def test_every_statement_has_a_role_and_can_be_rechecked(self):
        p = processed_for(FEE, "phishing", org=("Canada Post", "Canada Post"), actions={"pay": "pay the $1.99 fee"})
        for opinion in (None, "ham", "smishing"):
            triage = policy.decide(p, opinion)
            self.assertTrue(all(s.role in ("basis", "limits", "context") for s in triage.explanation))
            self.assertEqual([s.kind for s in triage.explanation[:2]], ["outcome", "basis"])
            verdicts = [policy.grounded(s, p, REGISTRY) for s in triage.explanation]
            self.assertNotIn(False, verdicts)
            self.assertGreaterEqual(sum(v is True for v in verdicts), 3)
        self.assertTrue(any(s.role == "context" and s.kind == "link" for s in triage.explanation))
        tampered = policy.Statement("Asks the reader to pay: 'send money now'.", "quote", "context", {"quote": "send money now"})
        self.assertFalse(policy.grounded(tampered, p, REGISTRY))
        self.assertIsNone(policy.grounded(triage.explanation[0], p, REGISTRY))

    def test_render_separates_basis_from_context(self):
        rendered = policy.render(policy.decide(processed_for(LEGIT, "legitimate"), "smishing"))
        self.assertTrue(rendered.startswith("Needs a second look. Rests on an unresolved disagreement."))
        self.assertLess(rendered.index("Could not be checked:"), rendered.index("In the message:"))
        self.assertIn("https://www.amazon.com/track", rendered.split("In the message:")[1])


class _Together(FakeProvider):
    """Answers only once both calls are in flight, so a caller that sends them one after the other fails."""

    def __init__(self):
        super().__init__()
        self.barrier = threading.Barrier(2, timeout=5)
        self.stages = []

    def complete(self, request):
        self.barrier.wait()
        self.stages.append(request.stage)
        return super().complete(request)


class _NoJudgement(FakeProvider):
    def complete(self, request):
        if request.stage == "judgement":
            raise TimeoutError("the model did not answer in time")
        return super().complete(request)


class CheckTests(unittest.TestCase):
    CONFIG = {"spend_cap_usd": 5.0, "price_per_mtok": {"input": 0.0, "output": 0.0}, "workers": 2}

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        root = Path(self.directory.name)

        def fake_artifact(*parts):
            path = root.joinpath(*parts)
            path.parent.mkdir(parents=True, exist_ok=True)
            return path

        self.patches = [mock.patch.object(llm_base, "artifact", fake_artifact), mock.patch.object(psl, "default", lambda: SUFFIXES)]
        for patch in self.patches:
            patch.start()

    def tearDown(self):
        for patch in self.patches:
            patch.stop()
        self.directory.cleanup()

    def test_the_two_calls_go_out_side_by_side(self):
        provider = _Together()
        llm = llm_base.CachedLLM(provider, self.CONFIG)
        processed, timing = check.process_one(llm_run.Item("m", FEE), llm, REGISTRY)
        self.assertEqual(sorted(provider.stages), ["facts", "judgement"])
        self.assertTrue(processed.facts.available and processed.judgement.available)
        self.assertIsNone(processed.plain)
        self.assertEqual(set(timing), {"waited_s", "facts_s", "judgement_s"})
        self.assertEqual(set(processed.calls), {"facts", "judgement"})

    def test_check_returns_a_triage(self):
        llm = llm_base.CachedLLM(FakeProvider(), self.CONFIG)
        triage, _ = check.check("Hi Sam, are we still on for dinner at 7?", llm, registry=REGISTRY)
        self.assertIn(triage.outcome, policy.OUTCOMES)
        self.assertIsNone(triage.second_opinion)
        self.assertEqual(triage.explanation[0].kind, "outcome")

    def test_a_failed_call_is_not_cleared_and_not_cached(self):
        llm = llm_base.CachedLLM(_NoJudgement(), self.CONFIG)
        triage, _ = check.check("Hi Sam, are we still on for dinner at 7?", llm, registry=REGISTRY)
        self.assertEqual((triage.outcome, triage.basis), (policy.SECOND_LOOK, policy.BASIS_NO_ANSWER))
        self.assertIn("TimeoutError", " ".join(s.text for s in triage.explanation))
        recovered, _ = check.check("Hi Sam, are we still on for dinner at 7?", llm_base.CachedLLM(FakeProvider(), self.CONFIG), registry=REGISTRY)
        self.assertNotEqual(recovered.basis, policy.BASIS_NO_ANSWER)

    def test_second_opinion_does_not_read_the_transformer(self):
        groups = ("tfidf", "judgement", "llm_facts", "det")
        columns = features.columns(groups)
        rng = np.random.default_rng(3)
        y = np.arange(60) % 3
        X = rng.normal(size=(60, len(features.names())))
        X[:, 0] += 3.0 * (y == 0)  # the first TF-IDF column tracks ham
        model = combiner._fit(X[:, columns], y, np.ones(60))
        second = object.__new__(check.SecondOpinion)
        second.bundle = {"model": model, "columns": columns, "groups": groups, "base_variant": "all"}
        second.thresholds, second.registry = {"t_smishing": 0.5, "t_spam": 0.5}, REGISTRY
        second.tfidf = lambda texts: np.log(np.full((len(texts), 3), 1 / 3))
        processed = [processed_for(LEGIT, "legitimate"), processed_for(FEE, "phishing")]
        labels = second.labels(processed)
        self.assertEqual(len(labels), 2)
        self.assertTrue(set(labels) <= {"ham", "spam", "smishing"})
        self.assertEqual(second.labels([]), [])
        with mock.patch.object(combiner, "load", lambda tag, variant: {"groups": ("tfidf", "transformer"), "base_variant": "all"}):
            with self.assertRaises(ValueError):
                check.SecondOpinion("tag", REGISTRY, variant="full")

    def test_one_opinion_per_message(self):
        with self.assertRaises(ValueError):
            check.triage_many([processed_for(LEGIT, "legitimate")], [])


class DevScoreTests(unittest.TestCase):
    GOLD = ["ham", "ham", "ham", "ham", "spam", "spam", "smishing", "smishing", "smishing", "smishing"]
    OUTCOMES = [policy.LEGITIMATE, policy.LEGITIMATE, policy.SECOND_LOOK, policy.SMISHING, policy.SPAM, policy.LEGITIMATE,
                policy.SMISHING, policy.SMISHING, policy.SPAM, policy.SECOND_LOOK]

    def test_rates_and_counts(self):
        s = devscore.summarise(self.GOLD, self.OUTCOMES, intervals=True)
        self.assertEqual(s["counts"]["ham"], {policy.LEGITIMATE: 2, policy.SECOND_LOOK: 1, policy.SPAM: 0, policy.SMISHING: 1})
        self.assertEqual((s["malicious_cleared"]["rows"], s["malicious_cleared"]["of"]), (1, 6))
        self.assertEqual(s["smishing_cleared"]["rows"], 0)
        self.assertAlmostEqual(s["legitimate_cleared"]["share"], 0.5)
        self.assertAlmostEqual(s["legitimate_labelled_malicious"]["share"], 0.25)
        self.assertEqual(s["second_look"]["rows"], 2)
        self.assertAlmostEqual(s["smishing_outcome_is_smishing"]["share"], 2 / 3)
        flagged, cleared = s["binary"]["second_look_counts_as_flagged"], s["binary"]["second_look_counts_as_cleared"]
        self.assertEqual((flagged["tp"], flagged["fn"], flagged["tn"], flagged["fp"]), (5, 1, 2, 2))
        self.assertEqual((cleared["tp"], cleared["fn"], cleared["tn"], cleared["fp"]), (4, 2, 3, 1))
        self.assertIn("balanced_accuracy", flagged["ci95"])

    def test_weights_change_shares_not_rows(self):
        weights = np.ones(len(self.GOLD))
        weights[0] = 7.0  # one cleared legitimate message stands for seven
        s = devscore.summarise(self.GOLD, self.OUTCOMES, weights)
        self.assertTrue(s["weighted"])
        self.assertAlmostEqual(s["legitimate_cleared"]["share"], 8 / 10)
        self.assertEqual(s["legitimate_cleared"]["rows"], 2)
        self.assertNotIn("binary", s)

    def test_three_systems_on_the_same_messages(self):
        processed = [processed_for(LEGIT, "legitimate"), processed_for(LEGIT, "legitimate"),
                     processed_for(FEE, "legitimate", org=("Canada Post", "Canada Post"), actions={"pay": "pay the $1.99 fee"}),
                     processed_for("50% off all shoes this weekend only!", "spam")]
        gold = ["ham", "ham", "smishing", "spam"]
        block, triages = devscore.score(gold, processed, ["ham", "smishing", "ham", "spam"], ["smishing", "smishing", "smishing", None],
                                        REGISTRY, slices={"first_two": np.array([True, True, False, False])})
        self.assertEqual([t.outcome for t in triages], [policy.LEGITIMATE, policy.SECOND_LOOK, policy.SMISHING, policy.SPAM])
        self.assertEqual(set(block["systems"]), {"v3", "judgement_decides_outright", "v2_detector"})
        self.assertEqual(block["systems"]["judgement_decides_outright"]["counts"]["ham"][policy.LEGITIMATE], 2)
        self.assertEqual(block["systems"]["v2_detector"]["counts"]["ham"][policy.SMISHING], 2)
        self.assertEqual(block["systems"]["v2_detector"]["counts"]["spam"][policy.SECOND_LOOK], 1)  # no answer is not cleared
        self.assertEqual(block["basis_by_gold"][policy.BASIS_VERIFIED], {"smishing": 1})
        self.assertEqual(block["grounding"]["grounded_factual_statements"], block["grounding"]["factual_statements"])
        self.assertEqual(block["slices"]["first_two"]["v3"]["n"], 2)


if __name__ == "__main__":
    unittest.main()
