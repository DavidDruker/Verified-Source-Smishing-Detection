"""Offline unit tests for the facts layer, rules, outputs, statistics and the model plumbing.

Nothing here touches the network, the datasets or the held-out sets. Every
message below is made up for the test.

Run:  py -m unittest discover -s detector/tests -t .
"""

from __future__ import annotations

import datetime as dt
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import numpy as np

from detector import combiner, judgement, outputs, psl, registry, rules, stats
from detector.facts import deterministic as det_mod
from detector.facts import links as links_mod
from detector.facts import llm_facts
from detector.facts import urls as urls_mod
from detector.llm import base as llm_base
from detector.llm.fake_provider import FakeProvider

SUFFIXES = psl.PublicSuffixList(
    "// test list\ncom\nnet\norg\nca\nuk\nco.uk\nxyz\ntop\nly\nio\ngov\nco\nme\nclick\n*.ck\n!www.ck\nblogspot.com\n"
)
REGISTRY = registry.load(as_of=dt.date(2026, 12, 9))


def facts_for(text: str, **kwargs) -> det_mod.DeterministicFacts:
    return det_mod.extract(text, REGISTRY, suffix_list=SUFFIXES, **kwargs)


def model_facts(text: str, *, org: tuple[str, str] | None = None, actions: dict | None = None) -> llm_facts.LLMFacts:
    data = {
        "claimed_organization": {"name": org[0], "quote": org[1]} if org else {"name": "", "quote": ""},
        "requested_actions": [{"action": a, "quote": q} for a, q in (actions or {}).items()],
        "threat_or_urgency": {"present": False, "quote": ""}, "prize_or_reward": {"present": False, "quote": ""},
        "relationship_cues": [], "bulk_promo": {"present": False, "quote": ""}, "opt_out": {"present": False, "quote": ""},
    }
    return llm_facts.verify(data, text)


def artifact_for(url: str, chain: list[tuple[int, str]], limitations: list[str] | None = None) -> dict:
    return {"original_url": url, "normalized_url": url, "redirect_chain": [{"status_code": s, "url": u} for s, u in chain],
            "limitations": limitations or [], "html_text": "non", "html_summary": "", "screenshot_description": "", "whois_text": ""}


class PublicSuffixTests(unittest.TestCase):
    def test_multi_label_suffix(self):
        self.assertEqual(SUFFIXES.split("a.b.example.co.uk"), ("co.uk", "example.co.uk", True))
        self.assertEqual(SUFFIXES.registered_domain("www.example.com"), "example.com")

    def test_wildcard_and_exception(self):
        self.assertEqual(SUFFIXES.split("shop.foo.ck")[:2], ("foo.ck", "shop.foo.ck"))
        self.assertEqual(SUFFIXES.split("www.ck")[:2], ("ck", "www.ck"))

    def test_suffix_itself_and_unknown_suffix(self):
        self.assertIsNone(SUFFIXES.registered_domain("co.uk"))
        self.assertFalse(SUFFIXES.is_known_suffix("report.pdf"))

    def test_private_suffix(self):
        self.assertEqual(SUFFIXES.registered_domain("amazon.blogspot.com"), "amazon.blogspot.com")


class UrlExtractionTests(unittest.TestCase):
    def test_scheme_bare_and_defanged(self):
        found = facts_for("Go to https://example.com/a, then example.org/path or hxxp://bad[.]example[.]net/x.").urls
        self.assertEqual([u.registered_domain for u in found], ["example.com", "example.org", "example.net"])
        self.assertTrue(found[2].defanged)
        self.assertEqual(found[0].raw, "https://example.com/a")

    def test_not_links(self):
        self.assertEqual(facts_for("See you at 5.Call me. e.g. the file report.pdf, Mr.Smith, 10.30 a.m.").urls, [])
        self.assertEqual(facts_for("mail me at jane.doe@example.org").urls, [])

    def test_run_on_sentence_is_low_confidence(self):
        found = facts_for("Win now.click here").urls
        self.assertTrue(all(u.low_confidence for u in found))

    def test_space_broken_link_is_repaired(self):
        found = facts_for("App: https://apps.a pple.com/us/app/x").urls
        self.assertEqual(found[0].registered_domain, "apple.com")
        self.assertTrue(found[0].repaired)

    def test_userinfo_and_shortener(self):
        found = facts_for("http://rbc.com@evil.example.net/x and bit.ly/3abc").urls
        self.assertTrue(found[0].has_userinfo)
        self.assertEqual(found[0].registered_domain, "example.net")
        self.assertTrue(found[1].is_shortener)

    def test_redacted_link_counts_as_link(self):
        facts = facts_for("Claim at <URL> today")
        self.assertEqual(facts.urls, [])
        self.assertTrue(facts.has_link)

    def test_owner(self):
        found = facts_for("https://www.rbc.com/x and https://my.rbcroyalbank.com/y").urls
        self.assertEqual((found[0].owner, found[0].owner_kind), ("RBC Royal Bank", "official"))
        self.assertEqual((found[1].owner, found[1].owner_kind), ("RBC Royal Bank", "affiliated"))


class LookalikeTests(unittest.TestCase):
    def kinds(self, text: str) -> set[tuple[str, str, bool]]:
        return {(hit.organization, hit.kind, hit.strong) for url in facts_for(text).urls for hit in url.lookalikes}

    def test_homoglyph_digit_and_cyrillic(self):
        self.assertIn(("PayPal", "homoglyph", True), self.kinds("http://paypa1.com/login"))
        self.assertIn(("Apple", "homoglyph", True), self.kinds("http://аpple.com/id"))

    def test_edit_distance_strength_depends_on_length(self):
        self.assertIn(("Netflix", "edit_distance", True), self.kinds("netfliix.com/billing"))
        self.assertIn(("Apple", "edit_distance", False), self.kinds("apply.com/now"))

    def test_embedded_official_domain(self):
        self.assertIn(("RBC Royal Bank", "embedded_official_domain", True), self.kinds("https://rbc.com.secure-login.xyz/v"))

    def test_brand_component_is_weak(self):
        self.assertIn(("United States Postal Service", "brand_component", False), self.kinds("usps-tracking-help.com/x"))

    def test_real_domains_are_not_lookalikes(self):
        self.assertEqual(self.kinds("https://www.netflix.com/account and https://amzn.to/abc"), set())
        self.assertEqual(self.kinds("https://startups.io/x and https://std-communications.com/y"), set())

    def test_osa_distance(self):
        self.assertEqual(urls_mod.osa_distance("netflix", "netfilx"), 1)  # transposition
        self.assertEqual(urls_mod.osa_distance("paypal", "paypal"), 0)
        self.assertEqual(urls_mod.osa_distance("abc", "xyzuvw"), 3)  # capped


class LinkOutcomeTests(unittest.TestCase):
    def test_every_outcome(self):
        cases = {
            "working": artifact_for("http://a.com", [(301, "http://a.com"), (200, "https://a.com/")]),
            "http_5xx_live_host": artifact_for("http://a.com", [(503, "http://a.com")]),
            "http_404": artifact_for("http://a.com", [(404, "http://a.com")]),
            "http_4xx_other": artifact_for("http://a.com", [(403, "http://a.com")]),
            "dns_dead": artifact_for("http://a.com", [], ["DNS resolution failed"]),
            "no_chain": artifact_for("http://a.com", [], ["HEAD request failed"]),
        }
        for expected, artifact in cases.items():
            self.assertEqual(links_mod.classify(artifact)[0], expected)

    def test_not_collected_is_the_default(self):
        facts = facts_for("see https://example.com/a")
        self.assertFalse(facts.link_evidence_collected)
        self.assertEqual([link.outcome for link in facts.links], ["not_collected"])
        self.assertFalse(facts.links[0].final_known)

    def test_final_domain_from_chain(self):
        artifact = artifact_for("http://bit.ly/3abc", [(301, "http://bit.ly/3abc"), (200, "https://www.rbc.com/login")])
        facts = facts_for("RBC: http://bit.ly/3abc", artifacts=[artifact])
        link = facts.links[0]
        self.assertEqual((link.outcome, link.final_registered_domain, link.final_owner_kind), ("working", "rbc.com", "official"))

    def test_absent_sentinel_is_empty(self):
        artifact = artifact_for("http://a.com", [(200, "http://a.com")])
        self.assertEqual(links_mod.from_artifact(artifact, REGISTRY, SUFFIXES).page_text, "")


class QuoteVerificationTests(unittest.TestCase):
    TEXT = "RBC Alert: verify your account at https://rbc-secure.xyz/login within 24 hours."

    def test_literal_quotes_are_kept(self):
        facts = model_facts(self.TEXT, org=("RBC", "RBC Alert"), actions={"click": "https://rbc-secure.xyz/login"})
        self.assertEqual(facts.claimed_org_quote, "RBC Alert")
        self.assertTrue(facts.has_action("click"))
        self.assertEqual((facts.quotes_offered, facts.quotes_dropped), (2, 0))

    def test_non_literal_quotes_are_dropped(self):
        for bad in ("rbc alert", "verify  your account", "Verify your account now", "", "   ", "verify your account…"):
            facts = model_facts(self.TEXT, actions={"credentials": bad})
            self.assertFalse(facts.has_action("credentials"), bad)
            self.assertEqual(facts.quotes_dropped, 1)
            self.assertEqual(facts.dropped[0]["field"], "requested_actions")

    def test_org_without_literal_quote_is_dropped(self):
        facts = model_facts(self.TEXT, org=("Royal Bank of Canada", "Royal Bank of Canada"))
        self.assertEqual(facts.claimed_org_name, "")

    def test_flags_need_a_quote(self):
        data = {"claimed_organization": {"name": "", "quote": ""}, "requested_actions": [], "relationship_cues": [],
                "threat_or_urgency": {"present": True, "quote": "within 24 hours"},
                "prize_or_reward": {"present": True, "quote": "you have won"},
                "bulk_promo": {"present": False, "quote": "verify"}, "opt_out": {"present": False, "quote": ""}}
        facts = llm_facts.verify(data, self.TEXT)
        self.assertEqual(facts.threat_or_urgency, "within 24 hours")
        self.assertEqual(facts.prize_or_reward, "")
        self.assertEqual(facts.bulk_promo, "")

    def test_no_answer_is_unavailable_not_empty(self):
        facts = llm_facts.verify(None, self.TEXT, reason="refusal")
        self.assertFalse(facts.available)
        self.assertEqual(facts.unavailable_reason, "refusal")

    def test_schema_requires_every_field(self):
        self.assertEqual(set(llm_facts.SCHEMA["required"]), set(llm_facts.SCHEMA["properties"]))
        self.assertFalse(llm_facts.SCHEMA["additionalProperties"])


class RuleTests(unittest.TestCase):
    def run_rules(self, text, *, org=None, actions=None, artifacts=None, sender=None, llm=None, reg=REGISTRY):
        det = facts_for(text, artifacts=artifacts, sender=sender)
        llm = llm if llm is not None else model_facts(text, org=org, actions=actions)
        results = rules.evaluate(det, llm, reg)
        return {r.rule: r for r in results}, rules.staff_verdict(results)[0]

    def test_official_channel_fires(self):
        text = "RBC: your statement is ready at https://www.rbc.com/statements"
        results, verdict = self.run_rules(text, org=("RBC", "RBC"))
        self.assertTrue(results["official_channel"].fired)
        self.assertEqual(verdict, rules.VERDICT_MATCHES)
        self.assertTrue(any(c.kind == "registry" for c in results["official_channel"].citations))

    def test_official_channel_needs_every_link_official(self):
        text = "RBC: see https://www.rbc.com/a and https://example.net/b"
        results, verdict = self.run_rules(text, org=("RBC", "RBC"))
        self.assertFalse(results["official_channel"].fired)
        self.assertEqual(verdict, rules.VERDICT_UNVERIFIED)

    def test_unresolved_facts_never_fire(self):
        official = "RBC: your statement is ready at https://www.rbc.com/statements"
        # no model facts at all
        results, _ = self.run_rules(official, llm=llm_facts.LLMFacts(available=False))
        self.assertFalse(any(results[name].fired for name in ("official_channel", "policy_contradiction", "sent_elsewhere")))
        self.assertTrue(results["official_channel"].unresolved)
        # a shortened link whose end point nobody collected
        results, _ = self.run_rules("RBC: verify your card at bit.ly/3abc", org=("RBC", "RBC"), actions={"credentials": "verify your card"})
        self.assertFalse(results["official_channel"].fired)
        self.assertFalse(results["sent_elsewhere"].fired)
        # a redacted link
        results, _ = self.run_rules("RBC: verify your card at <URL>", org=("RBC", "RBC"), actions={"credentials": "verify your card"})
        self.assertFalse(results["sent_elsewhere"].fired)
        self.assertFalse(results["official_channel"].fired)
        # a known sender that the registry cannot confirm
        results, _ = self.run_rules(official, org=("RBC", "RBC"), sender={"value": "+15551234567", "type": "phone"})
        self.assertFalse(results["official_channel"].fired)
        # an organisation the model named without it being in the quoted text
        results, _ = self.run_rules("Your bank: pay at https://example.net/pay", org=("RBC", "Your bank"), actions={"pay": "pay"})
        self.assertFalse(results["sent_elsewhere"].fired)

    def test_shortener_resolved_to_official_domain(self):
        artifact = artifact_for("http://bit.ly/3abc", [(301, "http://bit.ly/3abc"), (200, "https://www.rbc.com/login")])
        results, verdict = self.run_rules("RBC: sign in at http://bit.ly/3abc", org=("RBC", "RBC"), artifacts=[artifact])
        self.assertTrue(results["official_channel"].fired)
        self.assertEqual(verdict, rules.VERDICT_MATCHES)

    def test_policy_contradiction(self):
        text = "Netflix: reply with your card number to keep watching"
        results, verdict = self.run_rules(text, org=("Netflix", "Netflix"), actions={"credentials": "reply with your card number"})
        self.assertTrue(results["policy_contradiction"].fired)
        self.assertEqual(verdict, rules.VERDICT_CONTRADICTS)
        kinds = [c.kind for c in results["policy_contradiction"].citations]
        self.assertEqual(kinds, ["quote", "quote", "policy"])

    def test_stale_policy_does_not_fire(self):
        stale = registry.load(as_of=dt.date(2027, 6, 1))
        text = "Netflix: reply with your card number to keep watching"
        results, verdict = self.run_rules(text, org=("Netflix", "Netflix"), actions={"credentials": "reply with your card number"}, reg=stale)
        self.assertFalse(results["policy_contradiction"].fired)
        self.assertTrue(any("review expired" in note for note in results["policy_contradiction"].unresolved))
        self.assertEqual(verdict, rules.VERDICT_UNVERIFIED)

    def test_lookalike_strong_fires_alone_weak_needs_the_name(self):
        results, verdict = self.run_rules("Account locked: http://paypa1.com/login", llm=llm_facts.LLMFacts(available=False))
        self.assertTrue(results["lookalike_domain"].fired)
        self.assertEqual(verdict, rules.VERDICT_CONTRADICTS)
        results, _ = self.run_rules("Parcel waiting: usps-tracking-help.com/x", llm=llm_facts.LLMFacts(available=False))
        self.assertFalse(results["lookalike_domain"].fired)
        results, _ = self.run_rules("USPS parcel waiting: usps-tracking-help.com/x", llm=llm_facts.LLMFacts(available=False))
        self.assertTrue(results["lookalike_domain"].fired)

    def test_lookalike_at_the_end_of_a_redirect(self):
        artifact = artifact_for("http://bit.ly/3abc", [(301, "http://bit.ly/3abc"), (200, "http://paypa1.com/login")])
        results, _ = self.run_rules("Account locked: http://bit.ly/3abc", artifacts=[artifact], llm=llm_facts.LLMFacts(available=False))
        self.assertTrue(results["lookalike_domain"].fired)

    def test_sent_elsewhere(self):
        text = "Canada Post: pay the $1.99 fee at https://parcel-fees.xyz/pay"
        results, verdict = self.run_rules(text, org=("Canada Post", "Canada Post"), actions={"pay": "pay the $1.99 fee"})
        self.assertTrue(results["sent_elsewhere"].fired)
        self.assertTrue(results["policy_contradiction"].fired)
        self.assertEqual(verdict, rules.VERDICT_CONTRADICTS)

    def test_sent_elsewhere_needs_the_request(self):
        text = "Canada Post: track your parcel at https://parcel-fees.xyz/track"
        results, _ = self.run_rules(text, org=("Canada Post", "Canada Post"), actions={"click": "track your parcel"})
        self.assertFalse(results["sent_elsewhere"].fired)

    def test_affiliated_domain_blocks_sent_elsewhere_and_official(self):
        text = "RBC: confirm your PIN at https://my.rbcroyalbank.com/x"
        results, verdict = self.run_rules(text, org=("RBC", "RBC"), actions={"credentials": "confirm your PIN"})
        self.assertFalse(results["sent_elsewhere"].fired)
        self.assertFalse(results["official_channel"].fired)
        self.assertEqual(verdict, rules.VERDICT_UNVERIFIED)

    def test_conflict_is_cant_verify(self):
        text = "Netflix: reply with your card number or visit https://www.netflix.com/account"
        results, verdict = self.run_rules(text, org=("Netflix", "Netflix"), actions={"credentials": "reply with your card number"})
        self.assertTrue(results["official_channel"].fired and results["policy_contradiction"].fired)
        self.assertEqual(verdict, rules.VERDICT_UNVERIFIED)

    def test_every_fired_rule_cites_facts(self):
        text = "Canada Post: pay the $1.99 fee at https://canadapost-fees.xyz/pay"
        results, _ = self.run_rules(text, org=("Canada Post", "Canada Post"), actions={"pay": "pay the $1.99 fee"})
        for result in results.values():
            if result.fired:
                self.assertTrue(result.citations, result.rule)
                self.assertTrue(result.statement)

    def test_verdict_is_never_safe(self):
        allowed = {rules.VERDICT_CONTRADICTS, rules.VERDICT_MATCHES, rules.VERDICT_UNVERIFIED}
        self.assertNotIn("safe", " ".join(allowed).lower())
        _, verdict = self.run_rules("ok see you at 6", llm=llm_facts.LLMFacts(available=True))
        self.assertEqual(verdict, rules.VERDICT_UNVERIFIED)


class OutputTests(unittest.TestCase):
    THRESHOLDS = {"t_smishing": 0.5, "t_spam": 0.5}

    def test_collapse_and_threat(self):
        self.assertEqual([outputs.collapse(x) for x in ("smishing", "spam", "ham", "phishing", "legitimate")],
                         ["malicious", "malicious", "legitimate", "malicious", "legitimate"])
        self.assertEqual([outputs.threat(x) for x in ("smishing", "spam", "ham")], ["threat", "no_threat", "no_threat"])
        with self.assertRaises(ValueError):
            outputs.collapse("unknown")

    def test_thresholds_decide(self):
        p = lambda ham, spam, smishing: np.array([ham, spam, smishing])
        self.assertEqual(outputs.classify(p(0.2, 0.2, 0.6), self.THRESHOLDS, rules.VERDICT_UNVERIFIED)[0], "smishing")
        self.assertEqual(outputs.classify(p(0.2, 0.6, 0.2), self.THRESHOLDS, rules.VERDICT_UNVERIFIED)[0], "spam")
        self.assertEqual(outputs.classify(p(0.7, 0.2, 0.1), self.THRESHOLDS, rules.VERDICT_UNVERIFIED)[0], "ham")

    def test_rules_decide_the_threat_question(self):
        low = np.array([0.8, 0.15, 0.05])
        label, adjusted = outputs.classify(low, self.THRESHOLDS, rules.VERDICT_CONTRADICTS)
        self.assertEqual(label, "smishing")
        self.assertAlmostEqual(adjusted.sum(), 1.0)
        self.assertGreaterEqual(adjusted[outputs.SMISHING], outputs.RULE_FLOOR)
        high = np.array([0.1, 0.1, 0.8])
        label, adjusted = outputs.classify(high, self.THRESHOLDS, rules.VERDICT_MATCHES)
        self.assertNotEqual(label, "smishing")
        self.assertLessEqual(adjusted[outputs.SMISHING], outputs.RULE_CEILING)
        self.assertEqual(outputs.classify(high, self.THRESHOLDS, rules.VERDICT_CONTRADICTS, use_rules=False)[0], "smishing")
        self.assertEqual(outputs.classify(low, self.THRESHOLDS, rules.VERDICT_CONTRADICTS, use_rules=False)[0], "ham")

    def test_spam_never_reaches_the_staff_verdict(self):
        det = facts_for("50% off everything this weekend at https://shop.example.com Reply STOP to opt out")
        facts = llm_facts.verify({"claimed_organization": {"name": "", "quote": ""}, "requested_actions": [], "relationship_cues": [],
                                  "threat_or_urgency": {"present": False, "quote": ""}, "prize_or_reward": {"present": False, "quote": ""},
                                  "bulk_promo": {"present": True, "quote": "50% off"}, "opt_out": {"present": True, "quote": "Reply STOP"}}, det.text)
        verdict, _ = rules.staff_verdict(rules.evaluate(det, facts, REGISTRY))
        self.assertEqual(verdict, rules.VERDICT_UNVERIFIED)

    def test_explanation_is_built_from_facts_and_grounded(self):
        from detector import llm_run

        text = "Canada Post: pay the $1.99 fee at https://canadapost-fees.xyz/pay within 24 hours"
        det = facts_for(text)
        facts = model_facts(text, org=("Canada Post", "Canada Post"), actions={"pay": "pay the $1.99 fee"})
        processed = llm_run.Processed(llm_run.Item("x", text), det, facts, judgement.Judgement(), None, rules.evaluate(det, facts, REGISTRY))
        decision = outputs.decide(processed, np.array([0.3, 0.2, 0.5]), self.THRESHOLDS)
        self.assertEqual(decision.staff_verdict, rules.VERDICT_CONTRADICTS)
        self.assertEqual(decision.label, "smishing")
        checks = [outputs.grounded(s, processed, REGISTRY) for s in decision.explanation]
        self.assertNotIn(False, checks)
        self.assertGreaterEqual(sum(c is True for c in checks), 5)
        tampered = outputs.Statement("Asks the reader to pay: 'send money now'.", "quote", {"quote": "send money now"})
        self.assertFalse(outputs.grounded(tampered, processed, REGISTRY))


class JudgementTests(unittest.TestCase):
    def test_probabilities_are_clamped_and_rescaled(self):
        j = judgement.parse({"label": "spam", "p_phishing": 30, "p_spam": 90, "p_legitimate": -5, "reason": "x"})
        self.assertTrue(j.available)
        self.assertAlmostEqual(j.p_phishing + j.p_spam + j.p_legitimate, 1.0)
        self.assertAlmostEqual(j.p_spam, 0.75)

    def test_bad_answers_are_unavailable(self):
        self.assertFalse(judgement.parse({"label": "malicious"}).available)
        self.assertFalse(judgement.parse(None).available)

    def test_packet_marks_missing_evidence_unresolved(self):
        packet = judgement.build_packet(facts_for("RBC: sign in at https://rbc-secure.xyz/login"))
        self.assertIn("NOT COLLECTED", packet)
        self.assertIn("UNRESOLVED", packet)
        artifact = artifact_for("https://rbc-secure.xyz/login", [], ["DNS resolution failed"])
        packet = judgement.build_packet(facts_for("RBC: sign in at https://rbc-secure.xyz/login", artifacts=[artifact]))
        self.assertIn("name resolved: no", packet)
        self.assertIn("UNRESOLVED: end point", packet)

    def test_packet_carries_no_rule_or_lookalike_output(self):
        packet = judgement.build_packet(facts_for("PayPal: account limited http://paypa1.com/login")).lower()
        for leaked in ("look-alike", "lookalike", "homoglyph", "impersonat", "official domain", "registry", "rule"):
            self.assertNotIn(leaked, packet)

    def test_prompts_do_not_file_spam_under_malicious(self):
        for prompt in (judgement.SYSTEM, judgement.PLAIN_SYSTEM, llm_facts.SYSTEM):
            self.assertNotIn("malicious", prompt.lower())
        self.assertEqual(set(judgement.SCHEMA["properties"]["label"]["enum"]), {"phishing", "spam", "legitimate"})


class CombinerTests(unittest.TestCase):
    def test_lowest_threshold_respects_the_allowance(self):
        rng = np.random.default_rng(0)
        scores, weights = rng.random(500), rng.random(500) + 0.5
        for allowed in (0.0, 0.05, 0.2):
            t = combiner._lowest_threshold(scores, weights, allowed)
            flagged = weights[scores >= t].sum() / weights.sum()
            self.assertLessEqual(flagged, allowed + 1e-9)
            lower = np.sort(scores[scores < t])
            if len(lower):  # one step lower would break the allowance
                self.assertGreater(weights[scores >= lower[-1]].sum() / weights.sum(), allowed)

    def test_thresholds_hit_the_target_on_training_data(self):
        rng = np.random.default_rng(1)
        n = 3000
        y = rng.integers(0, 3, n)
        logits = rng.normal(0, 1, (n, 3))
        logits[np.arange(n), y] += 2.0
        proba = np.exp(logits) / np.exp(logits).sum(axis=1, keepdims=True)
        w = np.ones(n)
        t = combiner.thresholds(proba, y, w, 0.95)
        predicted = combiner.decide(proba, t)
        self.assertLessEqual((predicted[y != combiner.SMISHING] == combiner.SMISHING).mean(), 0.05 + 1e-9)
        self.assertLessEqual((predicted[y == combiner.HAM] != combiner.HAM).mean(), 0.05 + 1e-9)

    def test_cross_fit_shapes(self):
        rng = np.random.default_rng(2)
        X, y = rng.normal(size=(300, 5)), rng.integers(0, 3, 300)
        X[np.arange(300), y] += 2.0
        oof, final = combiner.cross_fit(X, y, np.ones(300), np.arange(300) % 5)
        self.assertEqual(oof.shape, (300, 3))
        np.testing.assert_allclose(oof.sum(axis=1), 1.0, atol=1e-6)
        self.assertGreater((oof.argmax(axis=1) == y).mean(), 0.6)


class StatsTests(unittest.TestCase):
    def test_metrics(self):
        y = np.array([1] * 233 + [0] * 34, dtype=bool)
        pred = np.array([1] * 231 + [0] * 2 + [1] * 7 + [0] * 27, dtype=bool)
        m = stats.metrics(y, pred)
        self.assertEqual((m["tp"], m["fp"], m["fn"], m["tn"]), (231, 7, 2, 27))
        self.assertAlmostEqual(m["recall"], 231 / 233)
        self.assertAlmostEqual(m["specificity"], 27 / 34)
        self.assertAlmostEqual(m["balanced_accuracy"], (231 / 233 + 27 / 34) / 2)
        self.assertAlmostEqual(m["mcc"], (231 * 27 - 7 * 2) / np.sqrt(238 * 233 * 34 * 29))

    def test_mcnemar_exact(self):
        a = np.array([True] * 12 + [False] * 0 + [True] * 50)
        b = np.array([False] * 12 + [True] * 0 + [True] * 50)
        result = stats.mcnemar_exact(a, b)
        self.assertEqual((result["only_a_correct"], result["only_b_correct"]), (12, 0))
        self.assertAlmostEqual(result["p_value"], 2 * 0.5**12)
        self.assertEqual(stats.mcnemar_exact(a, a)["p_value"], 1.0)
        mixed = stats.mcnemar_exact(np.array([True, True, True, False]), np.array([False, False, False, True]))
        self.assertAlmostEqual(mixed["p_value"], 2 * (1 + 4) / 16)

    def test_bootstrap_brackets_the_point_estimate(self):
        rng = np.random.default_rng(3)
        y = rng.random(400) < 0.7
        pred = np.where(rng.random(400) < 0.9, y, ~y)
        ci = stats.bootstrap_ci(y, pred, samples=500)
        point = stats.metrics(y, pred)
        for name in ("recall", "specificity", "balanced_accuracy", "mcc"):
            self.assertLessEqual(ci[name][0], point[name])
            self.assertGreaterEqual(ci[name][1], point[name])
        delta = stats.paired_bootstrap_difference(y, pred, pred, samples=200)
        self.assertEqual(delta["balanced_accuracy"]["difference"], 0.0)

    def test_wilson_and_per_class(self):
        low, high = stats.wilson(27, 34)
        self.assertTrue(low < 27 / 34 < high)
        table = stats.per_class(["ham", "spam", "smishing", "spam"], ["ham", "smishing", "smishing", "spam"], ("ham", "spam", "smishing"))
        self.assertEqual(table["spam"]["recall"], 0.5)
        self.assertEqual(table["smishing"]["precision"], 0.5)


class FreezeTests(unittest.TestCase):
    RECORD = {
        "code": {"rules.py": "aa", "outputs.py": "bb"}, "manifests": {"corpus_manifest.json": "cc"},
        "artefacts": {"combiner/x/full.joblib": "dd"}, "llm": {"model": "m", "facts_prompt_sha256": "ee"},
        "thresholds": {"full": [{"specificity_target": 0.95, "t_smishing": 0.5, "t_spam": 0.4}]},
        "analysis_plan_sha256": "ff", "run_tag": "x", "link_evidence": {"cases": 2, "sha256": "gg"},
    }

    def check(self, current: dict) -> list[str]:
        import json

        from detector import freeze

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "FREEZE.json"
            path.write_text(json.dumps(self.RECORD), encoding="utf-8")
            with mock.patch.object(freeze, "FREEZE_PATH", path), mock.patch.object(freeze, "build", lambda: current):
                return freeze.verify()

    def test_nothing_moved(self):
        import copy

        self.assertEqual(self.check(copy.deepcopy(self.RECORD)), [])

    def test_every_kind_of_change_is_reported(self):
        import copy

        changes = {
            "code edited": lambda r: r["code"].update({"rules.py": "zz"}),
            "code file added": lambda r: r["code"].update({"new.py": "zz"}),
            "code file removed": lambda r: r["code"].pop("outputs.py"),
            "manifest": lambda r: r["manifests"].update({"corpus_manifest.json": "zz"}),
            "model file": lambda r: r["artefacts"].update({"combiner/x/full.joblib": "zz"}),
            "prompt": lambda r: r["llm"].update({"facts_prompt_sha256": "zz"}),
            "model name": lambda r: r["llm"].update({"model": "other"}),
            "threshold": lambda r: r["thresholds"]["full"][0].update({"t_smishing": 0.6}),
            "plan": lambda r: r.update({"analysis_plan_sha256": "zz"}),
            "link evidence": lambda r: r.update({"link_evidence": {"cases": 2, "sha256": "zz"}}),
        }
        for name, change in changes.items():
            current = copy.deepcopy(self.RECORD)
            change(current)
            self.assertTrue(self.check(current), name)

    def test_missing_freeze_blocks_the_evaluation(self):
        from detector import freeze

        with mock.patch.object(freeze, "FREEZE_PATH", Path("does-not-exist") / "FREEZE.json"):
            self.assertEqual(freeze.verify(), ["FREEZE.json does not exist"])

    def test_text_hash_ignores_line_endings(self):
        from detector import freeze

        with tempfile.TemporaryDirectory() as directory:
            unix, windows = Path(directory) / "a.py", Path(directory) / "b.py"
            unix.write_bytes(b"x = 1\ny = 2\n")
            windows.write_bytes(b"x = 1\r\ny = 2\r\n")
            self.assertEqual(freeze.sha_text_file(unix), freeze.sha_text_file(windows))

    def test_evidence_digest_follows_the_evidence(self):
        a = links_mod.EvidenceStore({"c1": {"url_artifacts": [{"original_url": "http://a.com"}], "brand_search": None}})
        b = links_mod.EvidenceStore({"c1": {"url_artifacts": [{"original_url": "http://b.com"}], "brand_search": None}})
        self.assertEqual(a.digest()["cases"], 1)
        self.assertNotEqual(a.digest()["sha256"], b.digest()["sha256"])
        self.assertEqual(a.digest(), links_mod.EvidenceStore(dict(a.by_case)).digest())


class _PricedProvider(FakeProvider):
    """The stand-in model, but billed: used to test the cache and the spend cap."""

    name = "priced-fake"

    def __init__(self):
        super().__init__()
        self.calls = 0

    def complete(self, request):
        self.calls += 1
        response = super().complete(request)
        response.usage = {"input": 0, "output": request.max_tokens, "cache_read": 0, "cache_write": 0}
        return response


class ModelPlumbingTests(unittest.TestCase):
    # Priced so that one stand-in call costs exactly $2.00 (3,000 output tokens), against a $5 cap.
    CONFIG = {"spend_cap_usd": 5.0, "price_per_mtok": {"input": 0.0, "output": 2_000_000 / 3000}, "workers": 2}

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        root = Path(self.directory.name)

        def fake_artifact(*parts):
            path = root.joinpath(*parts)
            path.parent.mkdir(parents=True, exist_ok=True)
            return path

        self.fake_artifact = fake_artifact
        self.patch = mock.patch.object(llm_base, "artifact", fake_artifact)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        self.directory.cleanup()

    def request(self, text: str) -> llm_base.LLMRequest:
        return llm_facts.build_request(text, "id", {})

    def test_cache_hit_costs_nothing(self):
        provider = _PricedProvider()
        llm = llm_base.CachedLLM(provider, self.CONFIG)
        first = llm.complete(self.request("Netflix: verify your account"))
        second = llm.complete(self.request("Netflix: verify your account"))
        self.assertFalse(first.cached)
        self.assertTrue(second.cached)
        self.assertEqual(provider.calls, 1)
        self.assertAlmostEqual(llm.meter.spent(), 2.0)
        self.assertEqual(first.data, second.data)

    def test_cache_key_changes_with_prompt_and_model(self):
        request = self.request("hello")
        other = llm_facts.build_request("hello!", "id", {})
        self.assertNotEqual(llm_base.cache_key("p", "m", request), llm_base.cache_key("p", "m", other))
        self.assertNotEqual(llm_base.cache_key("p", "m", request), llm_base.cache_key("p", "m2", request))
        same = llm_facts.build_request("hello", "another-id", {})
        self.assertEqual(llm_base.cache_key("p", "m", request), llm_base.cache_key("p", "m", same))

    def test_spend_cap_stops_the_run(self):
        provider = _PricedProvider()
        llm = llm_base.CachedLLM(provider, self.CONFIG)
        results = llm.run_many([self.request(f"message number {i}") for i in range(10)], workers=3)
        self.assertLessEqual(llm.meter.spent(), self.CONFIG["spend_cap_usd"])
        self.assertEqual(provider.calls, 2)  # a third call could reach $6, so it is never made
        self.assertIn(None, results)
        with self.assertRaises(llm_base.SpendCapReached):
            llm.complete(self.request("one more"))

    def test_a_run_that_keeps_failing_is_aborted(self):
        class Broken(_PricedProvider):
            def complete(self, request):
                self.calls += 1
                raise RuntimeError("authentication failed for the configured credentials")

        provider = Broken()
        llm = llm_base.CachedLLM(provider, self.CONFIG)
        with self.assertRaises(llm_base.RunAborted):
            llm.run_many([self.request(f"message number {i}") for i in range(200)], workers=2)
        self.assertLess(provider.calls, 30)
        self.assertEqual(llm.meter.spent(), 0.0)

    def test_offline_replay_never_calls_out(self):
        provider = _PricedProvider()
        llm_base.CachedLLM(provider, self.CONFIG).complete(self.request("cached message"))
        offline = llm_base.CachedLLM(provider, self.CONFIG, offline=True)
        self.assertTrue(offline.complete(self.request("cached message")).cached)
        with self.assertRaises(RuntimeError):
            offline.complete(self.request("never seen"))
        self.assertEqual(provider.calls, 1)

    def test_end_to_end_with_the_stand_in_model(self):
        from detector import evaluate, features, llm_run, testsets

        texts = {
            "a": "Netflix: your account is suspended. Verify your password at http://netfliix.com/login immediately",
            "b": "50% off all shoes this weekend only! Shop at https://shoes.example.com Reply STOP to opt out",
            "c": "Hi Sam, are we still on for dinner at 7?",
            "d": "Canada Post: pay the $1.99 fee at https://parcel-fees.xyz/pay",
            "e": "Your order #A12345 has shipped. Track it at https://www.amazon.com/track",
            "f": "URGENT: you have won a prize, click <URL> to claim",
        }
        gold = {"a": "smishing", "b": "spam", "c": "ham", "d": "smishing", "e": "ham", "f": "smishing"}
        llm = llm_base.CachedLLM(FakeProvider(), self.CONFIG)
        with mock.patch.object(psl, "default", lambda: SUFFIXES):
            items = [llm_run.Item(uid, text) for uid, text in texts.items()]
            processed = llm_run.process(items, llm, plain=True, registry=REGISTRY, log=lambda *_: None)
        self.assertTrue(all(p.facts.available and p.judgement.available and p.plain.available for p in processed))
        rng = np.random.default_rng(4)
        y = np.array([folds_index(gold[p.item.uid]) for p in processed])
        logp = np.log(np.full((len(processed), 3), 0.1))
        logp[np.arange(len(processed)), y] = np.log(0.8)
        X = features.matrix(processed, logp, logp, REGISTRY)
        self.assertEqual(X.shape[1], len(features.names()))
        bundles, thresholds = {}, {}
        train_X = np.vstack([X + rng.normal(0, 0.05, X.shape) for _ in range(20)])
        train_y = np.tile(y, 20)
        for name, (groups, base_variant, _) in combiner.VARIANTS.items():
            columns = features.columns(groups)
            oof, final = combiner.cross_fit(train_X[:, columns], train_y, np.ones(len(train_y)), np.arange(len(train_y)) % 5)
            bundles[name] = {"model": final, "columns": columns, "groups": groups, "base_variant": "all"}
            thresholds[name] = [combiner.thresholds(oof, train_y, np.ones(len(train_y)), t) for t in combiner.SPECIFICITY_TARGETS]
        systems, decisions = evaluate.predict_all(processed, {"all": (logp, logp)}, bundles, thresholds, REGISTRY)
        self.assertEqual(len(systems["detector"]), len(texts))
        cases = [testsets.TestCase(case_id=uid, text=text, label=gold[uid], stratum="conforming", in_267=True,
                                   frozen_p0="malicious", adopted_p0="phishing", adopted_p1="spam") for uid, text in texts.items()]
        report = evaluate.analyse(cases, systems, decisions, processed, REGISTRY, ncsu_ids={"c"})
        self.assertEqual(report["n"], 6)
        self.assertIn("adopted_p0", report["systems"])
        self.assertIn("detector_vs_adopted_p0", report["paired"])
        self.assertEqual(report["ncsu_sensitivity"]["n_affected"], 1)
        self.assertEqual(report["grounding"]["grounded_factual_statements"], report["grounding"]["factual_statements"])
        verdicts = {d.uid: d.staff_verdict for d in decisions["detector"]}
        self.assertEqual(verdicts["c"], rules.VERDICT_UNVERIFIED)
        self.assertEqual(verdicts["a"], rules.VERDICT_CONTRADICTS)  # netfliix.com is one edit from netflix.com
        self.assertEqual({d.uid: d.label for d in decisions["detector"]}["a"], "smishing")

        # The report reads exactly what the evaluation and the combiner write.
        from detector import pipeline
        from detector import report as report_mod

        rendered = "\n".join(report_mod._results_sections({"sets": {"test_283": report}}))
        for expected in ("Adopted P0", "McNemar exact p", "Staff verdict", "Grounding", "NCSU sensitivity", "matched 267"):
            self.assertIn(expected, rendered)
        headline = " ".join(report_mod._headline({"sets": {"test_283": report}}))
        for expected in ("## Headline", "The 283, matched 267", "primary comparison fixed in the analysis plan", "exact McNemar", "Balanced accuracy difference"):
            self.assertIn(expected, headline)
        weights = np.ones(len(train_y))
        with mock.patch.object(combiner, "artifact", self.fake_artifact):
            summary = combiner.fit_all(train_X, train_y, weights, np.arange(len(train_y)) % 5,
                                       np.ones(len(train_y), dtype=bool), train_X, "unit")
        self.assertEqual(set(summary), set(combiner.VARIANTS))
        manifest = {
            "model": {"model": "stand-in"}, "subset_rows": len(train_y), "rows_without_model_facts": 0, "rows_without_judgement": 0,
            "variants": summary, "quotes": {"offered": 10, "dropped_non_literal": 1},
            "rules_on_training_subset": pipeline.rule_table(processed, [gold[p.item.uid] for p in processed], [1.0] * len(processed)),
            "judgement_alone_on_subset": pipeline.judgement_alone(processed, y, np.ones(len(y))),
            "training_oof_by_link": {"ham_with_readable_link": {"n": 2, "called_ham": 0.5, "called_spam": 0.0, "called_smishing": 0.5},
                                     "ham_without_readable_link": {"n": 0}},
        }
        rendered = "\n".join(report_mod._combiner_section(manifest))
        for expected in ("t_smishing", "no_extended_sources", "lookalike_domain", "The model's own label", "Readable link"):
            self.assertIn(expected, rendered)


def _claude_with_transport(handler):
    """An AnthropicProvider whose HTTP layer is a local function. No network, no key."""

    import importlib
    import inspect

    import anthropic

    from detector.llm.anthropic_provider import AnthropicProvider

    source = Path(inspect.getsourcefile(anthropic._base_client)).read_text(encoding="utf-8")
    http = importlib.import_module("httpx2" if "import httpx2" in source else "httpx")
    provider = AnthropicProvider.__new__(AnthropicProvider)
    provider.name, provider.model = "anthropic", "claude-test"
    provider.client = anthropic.Anthropic(api_key="not-a-real-key", max_retries=0,
                                          http_client=http.Client(transport=http.MockTransport(handler)))
    return provider, http


try:
    import anthropic as _anthropic  # noqa: F401
    HAVE_ANTHROPIC = True
except ImportError:
    HAVE_ANTHROPIC = False


@unittest.skipUnless(HAVE_ANTHROPIC, "the anthropic package is not installed")
class ClaudeProviderTests(unittest.TestCase):
    TEXT = "Netflix: your account is suspended. Verify your password at http://netfliix.com/login immediately"
    ANSWER = {
        "claimed_organization": {"name": "Netflix", "quote": "Netflix"},
        "requested_actions": [{"action": "credentials", "quote": "Verify your password"}],
        "threat_or_urgency": {"present": True, "quote": "immediately"}, "prize_or_reward": {"present": False, "quote": ""},
        "relationship_cues": [], "bulk_promo": {"present": False, "quote": ""}, "opt_out": {"present": False, "quote": ""},
    }

    def message(self, stop_reason: str, text: str) -> dict:
        return {
            "id": "msg_test", "type": "message", "role": "assistant", "model": "claude-test-served",
            "content": [{"type": "thinking", "thinking": "", "signature": "s"}, {"type": "text", "text": text}],
            "stop_reason": stop_reason, "stop_sequence": None,
            "usage": {"input_tokens": 900, "output_tokens": 210, "cache_read_input_tokens": 40, "cache_creation_input_tokens": 0},
        }

    def run_with(self, status: int, payload: dict):
        import json

        seen = {}

        def handler(request):
            seen["body"] = json.loads(request.content)
            return http.Response(status, json=payload)

        provider, http = _claude_with_transport(handler)
        request = llm_facts.build_request(self.TEXT, "id", {"facts_max_tokens": 3000, "effort": "low"})
        return provider.complete(request), seen

    def test_answer_is_read_past_the_thinking_block(self):
        import json

        response, seen = self.run_with(200, self.message("end_turn", json.dumps(self.ANSWER)))
        self.assertEqual(response.error, "")
        self.assertEqual(response.usage, {"input": 900, "output": 210, "cache_read": 40, "cache_write": 0})
        self.assertEqual(response.served_model, "claude-test-served")
        facts = llm_facts.from_response(response, self.TEXT)
        self.assertTrue(facts.available)
        self.assertEqual(facts.claimed_org_name, "Netflix")
        self.assertEqual(facts.quotes_dropped, 0)
        body = seen["body"]
        self.assertEqual(body["output_config"]["effort"], "low")
        self.assertEqual(body["output_config"]["format"]["type"], "json_schema")
        self.assertNotIn("thinking", body)  # adaptive by default; an explicit setting is rejected by current models
        self.assertNotIn("temperature", body)
        self.assertEqual(body["system"][0]["cache_control"], {"type": "ephemeral"})
        self.assertIn(self.TEXT, body["messages"][0]["content"])

    def test_refusal_and_cut_off_answers_are_not_parsed(self):
        for stop_reason in ("refusal", "max_tokens"):
            response, _ = self.run_with(200, self.message(stop_reason, '{"claimed_organization": {"name": "Netfl'))
            self.assertIsNone(response.data, stop_reason)
            self.assertEqual(response.stop_reason, stop_reason)
            facts = llm_facts.from_response(response, self.TEXT)
            self.assertFalse(facts.available, stop_reason)

    def test_rejected_request_is_an_error_not_a_crash(self):
        error = {"type": "error", "error": {"type": "invalid_request_error", "message": "schema not supported"}}
        response, _ = self.run_with(400, error)
        self.assertTrue(response.error.startswith("bad_request"))
        self.assertIsNone(response.data)

    def test_bad_credentials_stop_the_run(self):
        error = {"type": "error", "error": {"type": "authentication_error", "message": "invalid x-api-key"}}
        with self.assertRaises(RuntimeError):
            self.run_with(401, error)


class OpenAIProviderTests(unittest.TestCase):
    """The OpenAI provider against a local transport. No network; the key below is a placeholder."""

    TEXT = "Netflix: your account is suspended. Verify your password at http://netfliix.com/login immediately"

    def provider(self, replies: list):
        import httpx

        from detector.llm.openai_provider import OpenAIProvider

        seen = []

        def handler(request):
            seen.append(request)
            status, payload, *headers = replies[min(len(seen), len(replies)) - 1]
            return httpx.Response(status, json=payload, headers=headers[0] if headers else None)

        provider = OpenAIProvider({"model": "gpt-test", "max_retries": 3}, transport=httpx.MockTransport(handler))
        provider.sleep = lambda seconds: None
        return provider, seen

    def completed(self, text: str, status: str = "completed", **extra) -> dict:
        return {
            "id": "resp_test", "object": "response", "status": status, "model": "gpt-test-served",
            "output": [{"type": "reasoning", "summary": []},
                       {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": text}]}],
            "usage": {"input_tokens": 1000, "input_tokens_details": {"cached_tokens": 400},
                      "output_tokens": 300, "output_tokens_details": {"reasoning_tokens": 120}, "total_tokens": 1300},
            **extra,
        }

    def call(self, replies: list):
        provider, seen = self.provider(replies)
        request = llm_facts.build_request(self.TEXT, "id", {"facts_max_tokens": 6000, "effort": "low"})
        with mock.patch.dict("os.environ", {"OPENAI_API_KEY": "placeholder-not-a-key"}):
            return provider.complete(request), seen

    def test_answer_usage_and_request_shape(self):
        import json

        response, seen = self.call([(200, self.completed(json.dumps(ClaudeProviderTests.ANSWER)))])
        self.assertEqual((response.error, response.stop_reason), ("", "end_turn"))
        # 400 of the 1,000 input tokens were cached; reasoning tokens are inside the 300 output tokens.
        self.assertEqual(response.usage, {"input": 600, "output": 300, "cache_read": 400, "cache_write": 0, "reasoning": 120,
                                          "retries": 0})
        rates = {"input": 2.0, "output": 10.0, "cache_read": 0.1, "cache_write": 0.0}
        self.assertAlmostEqual(llm_base.price(response.usage, rates), (600 * 2 + 300 * 10 + 400 * 0.1) / 1e6)
        self.assertTrue(llm_facts.from_response(response, self.TEXT).available)
        body = json.loads(seen[0].content)
        self.assertEqual(body["model"], "gpt-test")
        self.assertEqual(body["reasoning"], {"effort": "low"})
        self.assertEqual(body["max_output_tokens"], 6000)
        self.assertIs(body["store"], False)
        fmt = body["text"]["format"]
        self.assertEqual((fmt["type"], fmt["strict"], fmt["name"]), ("json_schema", True, "sms_facts"))
        self.assertRegex(fmt["name"], r"^[A-Za-z0-9_-]{1,64}$")
        self.assertIn(self.TEXT, body["input"])
        self.assertEqual(seen[0].headers["authorization"], "Bearer placeholder-not-a-key")

    def test_schemas_meet_strict_mode(self):
        def objects(node):
            if isinstance(node, dict):
                if node.get("type") == "object":
                    yield node
                for value in node.values():
                    yield from objects(value)
            elif isinstance(node, list):
                for value in node:
                    yield from objects(value)

        for schema in (llm_facts.SCHEMA, judgement.SCHEMA):
            self.assertEqual(schema["type"], "object")
            for node in objects(schema):
                self.assertIs(node.get("additionalProperties"), False)
                self.assertEqual(sorted(node["required"]), sorted(node["properties"]))

    def test_cut_off_and_refused_answers_are_not_parsed(self):
        cut = self.completed('{"claimed_organization": {"na', status="incomplete", incomplete_details={"reason": "max_output_tokens"})
        response, _ = self.call([(200, cut)])
        self.assertIsNone(response.data)
        self.assertEqual(response.stop_reason, "incomplete:max_output_tokens")
        refusal = self.completed("")
        refusal["output"][1]["content"] = [{"type": "refusal", "refusal": "I can't help with that."}]
        response, _ = self.call([(200, refusal)])
        self.assertIsNone(response.data)
        self.assertEqual(response.stop_reason, "refusal")
        self.assertEqual(response.error, "")

    def test_rate_limit_is_retried_then_succeeds(self):
        import json

        limited = {"error": {"type": "rate_limit_error", "code": "rate_limit_exceeded", "message": "slow down"}}
        response, seen = self.call([(429, limited, {"retry-after": "2"}), (500, {"error": {"type": "server_error"}}),
                                    (200, self.completed(json.dumps(ClaudeProviderTests.ANSWER)))])
        self.assertEqual(len(seen), 3)
        self.assertEqual(response.stop_reason, "end_turn")
        self.assertEqual(response.usage["retries"], 2)

    def test_rejected_request_is_reported_without_retrying(self):
        bad = {"error": {"type": "invalid_request_error", "code": "unsupported_value", "message": "effort 'none' is not supported"}}
        response, seen = self.call([(400, bad)])
        self.assertEqual(len(seen), 1)
        self.assertTrue(response.error.startswith("bad_request: unsupported_value"))

    def test_bad_key_missing_model_and_empty_account_stop_the_run(self):
        cases = [
            (401, {"error": {"type": "invalid_request_error", "code": "invalid_api_key", "message": "Incorrect API key"}}),
            (404, {"error": {"type": "invalid_request_error", "code": "model_not_found", "message": "no such model"}}),
            (429, {"error": {"type": "insufficient_quota", "code": "insufficient_quota", "message": "check your plan"}}),
        ]
        for status, payload in cases:
            with self.assertRaises(RuntimeError, msg=status):
                self.call([(status, payload)])

    def test_access_check_reads_metadata_only(self):
        for status, expected in ((200, True), (401, False), (404, False)):
            provider, seen = self.provider([(status, {"id": "gpt-test"} if status == 200 else {"error": {"code": "x"}})])
            with mock.patch.dict("os.environ", {"OPENAI_API_KEY": "placeholder-not-a-key"}):
                ok, detail = provider.check_access()
            self.assertIs(ok, expected, status)
            self.assertEqual((seen[0].method, str(seen[0].url)), ("GET", "https://api.openai.com/v1/models/gpt-test"))
            self.assertNotIn("placeholder", detail)

    def test_missing_key_is_an_error_before_any_request(self):
        provider, seen = self.provider([(200, self.completed("{}"))])
        with mock.patch.dict("os.environ", {}, clear=True):
            with self.assertRaises(RuntimeError):
                provider.complete(llm_facts.build_request(self.TEXT, "id", {}))
        self.assertEqual(seen, [])


class KeyEntryTests(unittest.TestCase):
    def test_paste_is_cleaned_and_checked(self):
        from detector import setkey

        self.assertEqual(setkey.clean('  "abc123"  ' + chr(10)), "abc123")
        self.assertEqual(setkey.problem(""), "nothing was entered")
        self.assertIn("cut in two", setkey.problem("abcdefghijklmnop qrstuvwxyz"))
        self.assertIn("too short", setkey.problem("abc"))
        self.assertEqual(setkey.problem("x" * 40), "")

    def test_stored_key_replaces_a_stale_one(self):
        from detector import setkey

        with mock.patch.object(setkey.llm_base, "load_config", lambda: {"provider": "openai"}), \
                mock.patch.object(setkey, "stored_user_value", lambda name: "new-value"), \
                mock.patch.dict("os.environ", {"OPENAI_API_KEY": "old-value"}):
            import os

            self.assertEqual(setkey.use_stored_key(), "OPENAI_API_KEY")
            self.assertEqual(os.environ["OPENAI_API_KEY"], "new-value")
            self.assertEqual(setkey.use_stored_key(), "")  # already in use

    def test_no_stored_key_leaves_the_environment_alone(self):
        from detector import setkey

        with mock.patch.object(setkey.llm_base, "load_config", lambda: {"provider": "openai"}), \
                mock.patch.object(setkey, "stored_user_value", lambda name: ""), \
                mock.patch.dict("os.environ", {"OPENAI_API_KEY": "from-the-terminal"}):
            import os

            self.assertEqual(setkey.use_stored_key(), "")
            self.assertEqual(os.environ["OPENAI_API_KEY"], "from-the-terminal")


def folds_index(label: str) -> int:
    from detector import folds

    return folds.LABEL_INDEX[label]


if __name__ == "__main__":
    unittest.main()
