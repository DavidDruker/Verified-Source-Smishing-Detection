"""Offline tests for the development work after the external test: the own-domain check and the P0/P1 comparison run.

Every message here is made up. No model call is made. The tests that load the earlier project's prompt builders are
skipped where that project's files are not on the machine.
"""

from __future__ import annotations

import json
import unittest
from unittest import mock

import httpx
import numpy as np

from detector.dev import bars, prior, sender, v32
from detector.llm import base as llm_base
from detector.tests.test_detector import REGISTRY, SUFFIXES
from detector.tests.test_v31 import processed_for
from detector.v3 import policy

ACME = ("Acme Bank", "Acme Bank")
LISTS = {sender.org_key("Acme Bank"): sender.OrgDomains("Acme Bank", "model", frozenset({"acmebank.com", "acme.ly"}))}
OWN = "Acme Bank: your statement is ready at https://www.acmebank.com/statements"
OTHER = "Acme Bank: your statement is ready at https://acmebank-statements.xyz/view"
SHORT = "Acme Bank: your statement is ready at https://bit.ly/3xYzAb"
OWN_SHORT = "Acme Bank: your statement is ready at https://acme.ly/3xYzAb"
BOTH = "Acme Bank: view at https://www.acmebank.com/statements or https://acmebank-statements.xyz/view"
NO_LINK = "Acme Bank: your statement is ready in the app."


def answer(**data) -> llm_base.LLMResponse:
    return llm_base.LLMResponse(data=data, raw_text=json.dumps(data), stop_reason="end_turn", provider="openai", model="m", served_model="m")


class OrganisationListTests(unittest.TestCase):
    def test_names_that_are_not_looked_up(self):
        self.assertTrue(sender.usable_name("Acme Bank"))
        for name in ("", "   ", "<named_entity>", "Amazon.in", "secure-acme-login.com"):
            self.assertFalse(sender.usable_name(name), name)

    def test_the_lookup_is_shown_the_name_and_nothing_else(self):
        request = sender.build_request("Acme Bank", {"effort": "low"})
        self.assertEqual(request.user, "<organisation_name>\nAcme Bank\n</organisation_name>")
        self.assertEqual(request.stage, sender.STAGE)
        self.assertNotIn("statement", request.user + request.system)

    def test_what_the_model_wrote_is_reduced_to_registered_domains(self):
        self.assertEqual(sender.registered("https://WWW.Example.co.uk/path?x=1", SUFFIXES), "example.co.uk")
        self.assertEqual(sender.registered("mail.example.com:8443", SUFFIXES), "example.com")
        for value in ("", "not a domain", "example.madeuptld", "com", "exa..mple.com"):
            self.assertIsNone(sender.registered(value, SUFFIXES), value)

    def test_an_unrecognised_or_ambiguous_name_gets_no_list(self):
        fields = {"canonical_name": "Acme Bank", "country": "", "official_domains": ["www.acmebank.com"], "own_shortlink_domains": ["acme.ly"]}
        self.assertEqual(sender.parse("Acme Bank", answer(recognised=True, ambiguous=False, **fields), SUFFIXES).domains,
                         frozenset({"acmebank.com", "acme.ly"}))
        self.assertFalse(sender.parse("Acme Bank", answer(recognised=False, ambiguous=False, **fields), SUFFIXES).known)
        self.assertFalse(sender.parse("Acme Bank", answer(recognised=True, ambiguous=True, **fields), SUFFIXES).known)
        self.assertFalse(sender.parse("Acme Bank", None, SUFFIXES).known)

    def test_an_organisation_in_the_frozen_registry_keeps_its_reviewed_list(self):
        org = REGISTRY.organizations[0]
        names = {sender.org_key(org.canonical_name): org.canonical_name, sender.org_key("Acme Bank"): "Acme Bank"}
        self.assertEqual(list(sender.requests_for(names, REGISTRY, {})), [sender.org_key("Acme Bank")])
        lists = sender.lists_from(names, {}, REGISTRY, SUFFIXES)
        self.assertEqual(lists[sender.org_key(org.canonical_name)].source, "registry")
        self.assertEqual(lists[sender.org_key(org.canonical_name)].domains, frozenset(org.official_domains))
        self.assertFalse(lists[sender.org_key("Acme Bank")].known)


class StateTests(unittest.TestCase):
    def state(self, text: str, org=ACME, lists=LISTS) -> str:
        return sender.state_of(processed_for(text, "legitimate", org=org), lists)[0]

    def test_every_link_on_the_list_is_verified(self):
        self.assertEqual(self.state(OWN), sender.VERIFIED)
        self.assertEqual(self.state(OWN_SHORT), sender.VERIFIED)

    def test_a_link_off_the_list_is_elsewhere_even_beside_one_that_is_on_it(self):
        self.assertEqual(self.state(OTHER), sender.ELSEWHERE)
        self.assertEqual(self.state(BOTH), sender.ELSEWHERE)

    def test_what_cannot_be_checked_is_not_checked(self):
        self.assertEqual(self.state(SHORT), sender.NOT_CHECKED)
        self.assertEqual(self.state(NO_LINK), sender.NOT_CHECKED)
        self.assertEqual(self.state(OWN, org=None), sender.NOT_CHECKED)
        self.assertEqual(self.state(OWN, lists={}), sender.NOT_CHECKED)
        self.assertEqual(self.state(OWN, lists={sender.org_key("Acme Bank"): sender.OrgDomains("Acme Bank", "model")}), sender.NOT_CHECKED)

    def test_a_message_cannot_name_its_own_domain_as_the_organisation(self):
        text = "acmebank-statements.xyz: your statement is ready at https://acmebank-statements.xyz/view"
        lists = {sender.org_key("acmebank-statements.xyz"): sender.OrgDomains("x", "model", frozenset({"acmebank-statements.xyz"}))}
        self.assertEqual(self.state(text, org=("acmebank-statements.xyz", "acmebank-statements.xyz"), lists=lists), sender.NOT_CHECKED)


class PairTests(unittest.TestCase):
    KEY = sender.org_key("Acme Bank")
    OFF = "acmebank-statements.xyz"

    def test_the_pair_lookup_is_shown_the_name_and_the_domain_and_nothing_else(self):
        request = sender.pair_request("Acme Bank", self.OFF, {"effort": "low"})
        self.assertEqual(request.user, f"<organisation_name>\nAcme Bank\n</organisation_name>\n<domain>\n{self.OFF}\n</domain>")
        self.assertEqual(request.stage, sender.PAIR_STAGE)
        self.assertNotIn("is ready", request.user + request.system)  # nothing else of the message

    def test_only_plain_domains_off_the_list_are_looked_up(self):
        pairs = lambda text, org=ACME, lists=LISTS: sender.pairs_in([processed_for(text, "legitimate", org=org)], lists)
        self.assertEqual(pairs(OTHER), {(self.KEY, self.OFF): "Acme Bank"})
        self.assertEqual(pairs(BOTH), {(self.KEY, self.OFF): "Acme Bank"})
        self.assertEqual(pairs(OWN), {})
        self.assertEqual(pairs(SHORT), {})  # a public shortener: where it goes is unknown
        self.assertEqual(pairs(NO_LINK), {})
        self.assertEqual(pairs(OTHER, org=None), {})
        self.assertEqual(pairs(OWN, lists={}), {(self.KEY, "acmebank.com"): "Acme Bank"})  # no list: every plain domain is asked about

    def test_only_a_yes_counts(self):
        self.assertEqual(sender.pair_answer(answer(operated_by_the_organisation="yes", organisation="", what_the_domain_is="")), "yes")
        self.assertEqual(sender.pair_answer(answer(operated_by_the_organisation="maybe")), "no answer")
        self.assertEqual(sender.pair_answer(None), "no answer")

    def state(self, text: str, yes=frozenset(), lists=LISTS) -> str:
        return sender.state_of(processed_for(text, "legitimate", org=ACME), lists, frozenset(yes))[0]

    def test_a_yes_makes_the_domain_the_organisations(self):
        self.assertEqual(self.state(OTHER), sender.ELSEWHERE)
        self.assertEqual(self.state(OTHER, {(self.KEY, self.OFF)}), sender.VERIFIED)
        self.assertEqual(self.state(BOTH, {(self.KEY, self.OFF)}), sender.VERIFIED)
        self.assertEqual(self.state(OTHER, {(sender.org_key("Other Bank"), self.OFF)}), sender.ELSEWHERE)  # a yes for another organisation

    def test_an_organisation_with_no_list_is_verified_only_by_a_yes_for_every_link(self):
        self.assertEqual(self.state(OWN, lists={}), sender.NOT_CHECKED)
        self.assertEqual(self.state(OWN, {(self.KEY, "acmebank.com")}, lists={}), sender.VERIFIED)
        self.assertEqual(self.state(BOTH, {(self.KEY, "acmebank.com")}, lists={}), sender.NOT_CHECKED)

    def test_what_cannot_be_followed_stays_not_checked(self):
        self.assertEqual(self.state(SHORT, {(self.KEY, "bit.ly")}), sender.NOT_CHECKED)
        self.assertEqual(self.state(NO_LINK, {(self.KEY, self.OFF)}), sender.NOT_CHECKED)

    def test_without_pairs_the_state_is_v32s(self):
        for text in (OWN, OTHER, SHORT, OWN_SHORT, BOTH, NO_LINK):
            p = processed_for(text, "legitimate", org=ACME)
            self.assertEqual(sender.state_of(p, LISTS, frozenset())[0], sender.state_of(p, LISTS)[0], text)


class DecisionTests(unittest.TestCase):
    def outcome(self, text: str, label: str, legitimate: float, **options) -> str:
        p = processed_for(text, label, legitimate, org=ACME)
        return sender.decide(p, sender.state_of(p, LISTS)[0], clear_below=6, **options)

    def test_verified_is_cleared_whatever_the_doubt(self):
        self.assertEqual(self.outcome(OWN, "legitimate", 0.70), policy.LEGITIMATE)
        self.assertEqual(self.outcome(OWN, "legitimate", 0.70, verified_below=21), policy.SECOND_LOOK)
        self.assertEqual(self.outcome(OWN, "legitimate", 0.85, verified_below=21), policy.LEGITIMATE)

    def test_elsewhere_is_held_whatever_the_doubt(self):
        self.assertEqual(self.outcome(OTHER, "legitimate", 0.99), policy.SECOND_LOOK)
        self.assertEqual(self.outcome(OTHER, "legitimate", 0.99, hold_elsewhere=False), policy.LEGITIMATE)

    def test_not_checked_keeps_the_frozen_bar(self):
        self.assertEqual(self.outcome(SHORT, "legitimate", 0.99), policy.LEGITIMATE)
        self.assertEqual(self.outcome(SHORT, "legitimate", 0.90), policy.SECOND_LOOK)

    def test_a_flag_is_never_lowered(self):
        for label, expected in (("phishing", policy.SMISHING), ("spam", policy.SPAM)):
            self.assertEqual(self.outcome(OWN, label, 0.02), expected)
        p = processed_for(OWN, None, org=ACME)
        self.assertEqual(sender.decide(p, sender.VERIFIED, clear_below=6), policy.SECOND_LOOK)


class CountingTests(unittest.TestCase):
    def test_binary_counts_a_cleared_malicious_message_as_a_miss(self):
        gold = np.array(["ham", "ham", "spam", "smishing", "smishing"])
        cleared = np.array([True, False, True, False, False])
        got = v32.binary(gold, cleared, np.ones(5, dtype=bool))
        self.assertEqual((got["tp"], got["fp"], got["fn"], got["tn"]), (2, 1, 1, 1))
        self.assertAlmostEqual(got["specificity"], 0.5)
        self.assertAlmostEqual(got["recall"], 2 / 3)
        mask = np.array([True, True, True, True, False])
        for key, value in bars.binary(gold, cleared, mask).items():  # the bar check counts the same way
            self.assertAlmostEqual(value, v32.binary(gold, cleared, mask)[key], msg=key)

    def test_a_post_hoc_system_changes_only_the_bar_for_what_was_not_verified(self):
        options = dict(v32.SYSTEMS["post hoc: v3.2b, verified under 21%, the rest under 11%"])
        self.assertEqual((options.pop("pairs"), options.pop("clear_below")), (True, 11))
        p = processed_for(SHORT, "legitimate", 0.92, org=ACME)  # not checked, doubt 8%
        self.assertEqual(sender.decide(p, sender.NOT_CHECKED, clear_below=6, **options), policy.SECOND_LOOK)
        self.assertEqual(sender.decide(p, sender.NOT_CHECKED, clear_below=11, **options), policy.LEGITIMATE)
        self.assertEqual(sender.decide(p, sender.ELSEWHERE, clear_below=11, **options), policy.SECOND_LOOK)

    def test_counts_by_label_respect_the_mask(self):
        gold = np.array(["ham", "ham", "spam"])
        got = bars.counts(gold, np.array([True, True, True]), np.array([True, False, True]))
        self.assertEqual(got["legitimate"], {"cleared": 1, "of": 1})
        self.assertEqual(got["spam"], {"cleared": 1, "of": 1})
        self.assertEqual(got["smishing"], {"cleared": 0, "of": 0})


class EarlierStudyCallTests(unittest.TestCase):
    def test_the_request_has_the_earlier_studys_shape(self):
        seen = []

        def handler(request):
            seen.append(json.loads(request.content))
            return httpx.Response(200, json={"status": "completed", "model": prior.MODEL, "usage": {"input_tokens": 10, "output_tokens": 5},
                                             "output": [{"type": "message", "content": [{"type": "output_text", "text": '{"category": "legitimate"}'}]}]})

        with mock.patch.dict("os.environ", {"OPENAI_API_KEY": "not-a-real-key"}):
            provider = prior.EarlierProvider(prior.config(), transport=httpx.MockTransport(handler))
            response = provider.complete(llm_base.LLMRequest(stage="prior_frozen_p0", system="", user="PROMPT", schema={"type": "object"},
                                                             schema_name="smishx_decision", max_tokens=1400, effort="none"))
        body = seen[0]
        self.assertEqual(sorted(body), ["input", "max_output_tokens", "model", "store", "text"])
        self.assertEqual(body["input"], [{"role": "user", "content": "PROMPT"}])
        self.assertEqual((body["model"], body["store"], body["max_output_tokens"]), (prior.MODEL, False, 1400))
        self.assertEqual(body["text"]["format"]["name"], "smishx_decision")
        self.assertEqual(response.data, {"category": "legitimate"})

    def test_the_same_model_arm_keeps_the_reasoning_setting(self):
        seen = []

        def handler(request):
            seen.append(json.loads(request.content))
            return httpx.Response(200, json={"status": "completed", "model": "m", "usage": {}, "output": []})

        with mock.patch.dict("os.environ", {"OPENAI_API_KEY": "not-a-real-key"}):
            provider = prior.EarlierProvider(prior.config(prior.SAME_MODEL), transport=httpx.MockTransport(handler), reasoning=True)
            provider.complete(llm_base.LLMRequest(stage="s", system="", user="PROMPT", schema={"type": "object"}, schema_name="n",
                                                  max_tokens=6000, effort="low"))
        self.assertEqual(seen[0]["reasoning"], {"effort": "low"})
        self.assertEqual(seen[0]["input"], [{"role": "user", "content": "PROMPT"}])
        self.assertNotIn("instructions", seen[0])

    def test_the_comparison_model_is_priced_apart_from_the_detectors(self):
        settings = prior.config()
        self.assertEqual(settings["model"], prior.MODEL)
        self.assertEqual(settings["price_per_mtok"]["input"], 2.5)
        self.assertEqual(settings["spend_cap_usd"], llm_base.load_config()["spend_cap_usd"])
        self.assertNotEqual(llm_base.load_config()["model"], prior.MODEL)

    def test_a_changed_source_file_is_refused(self):
        with mock.patch.dict(prior.SOURCES, {"prompts": (prior.SOURCES["prompts"][0], "0" * 64)}):
            try:
                prior.source_path(prior.SOURCES["prompts"][0]).read_bytes()
            except (OSError, KeyError, ValueError):
                self.skipTest("the earlier project's files are not on this machine")
            with self.assertRaises(SystemExit):
                prior._read("prompts")


def _builders():
    try:
        return prior.load_builders()
    except (OSError, KeyError, ValueError):
        return None


class EarlierStudyPromptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.b = _builders()
        if cls.b is None:
            raise unittest.SkipTest("the earlier project's files are not on this machine")

    def test_the_three_prompts_are_text_only(self):
        prompts, has_evidence = prior.prompts_for("x", OTHER, self.b)
        self.assertEqual(sorted(prompts), ["adopted_p0", "adopted_p0_same_model", "adopted_p1", "frozen_p0"])
        self.assertEqual(prompts[prior.SAME_MODEL], prompts["adopted_p0"])
        for prompt in prompts.values():
            self.assertIn(f"SMS to be analyzed: {OTHER}", prompt)
            self.assertIn("Number of URLs: 0", prompt)
            self.assertIn("NOT ATTEMPTED", prompt)
        self.assertNotIn("OUTPUT TAXONOMY", prompts["frozen_p0"])
        self.assertIn("OUTPUT TAXONOMY", prompts["adopted_p0"])
        self.assertTrue(prompts["adopted_p1"].startswith(prompts["adopted_p0"]))
        self.assertIn("ADDITIONAL P1 EVIDENCE", prompts["adopted_p1"])
        self.assertFalse(has_evidence)  # "Acme Bank" is not one of the earlier project's organisations

    def test_schemas_and_verdicts(self):
        prompts, _ = prior.prompts_for("x", OTHER, self.b)
        frozen = prior.request_for("frozen_p0", "x", prompts["frozen_p0"], self.b)
        adopted = prior.request_for("adopted_p1", "x", prompts["adopted_p1"], self.b)
        adopted_p0 = prior.request_for("adopted_p0", "x", prompts["adopted_p0"], self.b)
        self.assertEqual(frozen.schema["properties"]["category"]["enum"], ["malicious", "legitimate"])
        self.assertEqual(adopted.schema["properties"]["label"]["enum"], ["phishing", "spam", "legitimate"])
        self.assertEqual((frozen.max_tokens, frozen.system, frozen.stage), (1400, "", "prior_frozen_p0"))
        same = prior.request_for(prior.SAME_MODEL, "x", prompts[prior.SAME_MODEL], self.b)
        own = llm_base.load_config()
        self.assertEqual((same.max_tokens, same.effort, same.user), (own["judgement_max_tokens"], own["effort"], adopted_p0.user))
        self.assertEqual(prior.config(prior.SAME_MODEL)["model"], own["model"])
        self.assertEqual(prior.verdict("frozen_p0", answer(category="malicious"), self.b), ("malicious", None))
        self.assertEqual(prior.verdict("adopted_p0", answer(label="spam"), self.b), ("malicious", "spam"))
        self.assertEqual(prior.verdict("adopted_p0", answer(label="legitimate"), self.b), ("legitimate", "legitimate"))
        self.assertEqual(prior.verdict("adopted_p0", answer(label="other"), self.b), (None, None))
        self.assertEqual(prior.verdict("adopted_p0", None, self.b), (None, None))


if __name__ == "__main__":
    unittest.main()
