"""Offline tests for the live short-link check. No network: every "shortener answer" below is made up by the test.

Run:  py -m unittest discover -s detector/tests -t .
"""

from __future__ import annotations

import ssl
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from detector.dev import sender
from detector.live import check, resolve
from detector.tests.test_detector import SUFFIXES
from detector.tests.test_dev import ACME, BOTH, LISTS, NO_LINK, OTHER, OWN, OWN_SHORT, SHORT
from detector.tests.test_v31 import processed_for

SHORT_KEY = resolve.normalise("https://bit.ly/3xYzAb")


class Shortener:
    """Stands in for the network: a table of address -> (status, Location). Records every host it is asked."""

    def __init__(self, table: dict[tuple[str, str], tuple[int, str | None]]):
        self.table, self.asked = table, []

    def __call__(self, host: str, target: str) -> tuple[int, str | None]:
        self.asked.append((host, target))
        return self.table[(host, target)]


def run(raw: str, table: dict, public=lambda host: True) -> tuple[dict, Shortener]:
    net = Shortener(table)
    return resolve.resolve_one(raw, fetch=net, public=public, suffix_list=SUFFIXES), net


def resolved_to(domain: str | None) -> dict:
    return {SHORT_KEY: {"outcome": resolve.RESOLVED, "destination_host": domain or "203.0.113.7", "destination_registered_domain": domain,
                        "hops": [{"host": "bit.ly", "status": 301}]}}


class ResolveTests(unittest.TestCase):
    def test_the_destination_is_read_from_the_shortener_and_never_contacted(self):
        answer, net = run("http://bit.ly/abc", {("bit.ly", "/abc"): (301, "https://www.acmebank.com/statements?id=7")})
        self.assertEqual(answer["outcome"], resolve.RESOLVED)
        self.assertEqual(answer["destination_host"], "www.acmebank.com")
        self.assertEqual(answer["destination_registered_domain"], "acmebank.com")
        self.assertEqual(net.asked, [("bit.ly", "/abc")])

    def test_one_shortener_may_point_to_another(self):
        answer, net = run("bit.ly/abc", {("bit.ly", "/abc"): (302, "https://tinyurl.com/xyz"),
                                        ("tinyurl.com", "/xyz"): (301, "http://example.co.uk/a")})
        self.assertEqual((answer["outcome"], answer["destination_registered_domain"]), (resolve.RESOLVED, "example.co.uk"))
        self.assertEqual([host for host, _ in net.asked], ["bit.ly", "tinyurl.com"])
        self.assertEqual([hop["status"] for hop in answer["hops"]], [302, 301])

    def test_a_link_that_is_not_a_public_shortener_is_never_opened(self):
        for raw in ("https://acmebank-statements.xyz/view", "https://www.acmebank.com/x", "http://203.0.113.7/login"):
            answer, net = run(raw, {})
            self.assertEqual(answer["outcome"], resolve.REFUSED, raw)
            self.assertEqual(net.asked, [], raw)

    def test_a_shortener_name_that_resolves_to_a_private_address_is_not_contacted(self):
        answer, net = run("https://bit.ly/abc", {}, public=lambda host: False)
        self.assertEqual(answer["outcome"], resolve.REFUSED)
        self.assertEqual(net.asked, [])

    def test_a_dead_link_and_a_warning_page_are_not_destinations(self):
        self.assertEqual(run("https://bit.ly/gone", {("bit.ly", "/gone"): (404, None)})[0]["outcome"], resolve.DEAD)
        self.assertEqual(run("https://bit.ly/gone", {("bit.ly", "/gone"): (410, None)})[0]["outcome"], resolve.DEAD)
        self.assertEqual(run("https://bit.ly/page", {("bit.ly", "/page"): (200, None)})[0]["outcome"], resolve.NOT_A_REDIRECT)
        # The shortener sends a flagged link to its own warning page: still not a destination.
        answer, _ = run("https://bit.ly/bad", {("bit.ly", "/bad"): (302, "https://bitly.com/a/warning?hash=bad"),
                                             ("bitly.com", "/a/warning?hash=bad"): (200, None)})
        self.assertEqual(answer["outcome"], resolve.NOT_A_REDIRECT)

    def test_a_chain_of_shorteners_stops_after_a_few_hops(self):
        table = {("bit.ly", f"/{n}"): (301, f"https://bit.ly/{n + 1}") for n in range(20)}
        answer, net = run("https://bit.ly/0", table)
        self.assertEqual(answer["outcome"], resolve.TOO_MANY_HOPS)
        self.assertEqual(len(net.asked), resolve.MAX_HOPS)

    def test_a_network_error_is_an_error_and_not_a_destination(self):
        def broken(host, target):
            raise TimeoutError("timed out")

        answer = resolve.resolve_one("https://bit.ly/abc", fetch=broken, public=lambda host: True, suffix_list=SUFFIXES)
        self.assertEqual((answer["outcome"], answer["detail"]), (resolve.ERROR, "TimeoutError"))

    def test_a_destination_that_is_an_address_has_no_registered_domain(self):
        answer, _ = run("https://bit.ly/ip", {("bit.ly", "/ip"): (301, "http://203.0.113.7/login")})
        self.assertEqual(answer["outcome"], resolve.RESOLVED)
        self.assertIsNone(answer["destination_registered_domain"])

    def test_a_relative_redirect_stays_on_the_shortener(self):
        answer, net = run("https://bit.ly/a", {("bit.ly", "/a"): (301, "/b"), ("bit.ly", "/b"): (301, "https://example.com/")})
        self.assertEqual((answer["outcome"], answer["destination_registered_domain"]), (resolve.RESOLVED, "example.com"))
        self.assertEqual(net.asked, [("bit.ly", "/a"), ("bit.ly", "/b")])

    def test_a_shortener_address_with_a_login_or_an_odd_port_is_refused(self):
        for raw in ("https://user:pw@bit.ly/abc", "https://bit.ly:8443/abc"):
            answer, net = run(raw, {})
            self.assertEqual(answer["outcome"], resolve.REFUSED, raw)
            self.assertEqual(net.asked, [], raw)

    def test_the_request_line_is_plain_ascii(self):
        answer, net = run("https://bit.ly/café x", {("bit.ly", "/caf%C3%A9%20x"): (301, "https://example.com/")})
        self.assertEqual(answer["outcome"], resolve.RESOLVED)

    def test_links_are_keyed_the_same_however_they_were_written(self):
        for raw in ("bit.ly/abc", "http://bit.ly/abc", "HTTPS://bit.ly/abc", "hxxp://bit.ly/abc", "  https://bit.ly/abc "):
            self.assertEqual(resolve.normalise(raw), "https://bit.ly/abc", raw)


class StoredAnswerTests(unittest.TestCase):
    def test_a_link_is_asked_once_and_then_replayed(self):
        calls = []

        def resolver(url):
            calls.append(url)
            return {"outcome": resolve.DEAD, "hops": []}

        with tempfile.TemporaryDirectory() as folder:
            with mock.patch.object(resolve, "artifact", lambda *parts: Path(folder) / parts[-1]):
                first = resolve.resolve_many(["bit.ly/a", "http://bit.ly/a", "bit.ly/b"], log=lambda _: None, resolver=resolver, pause=0)
                again = resolve.resolve_many(["https://bit.ly/b", "bit.ly/a"], log=lambda _: None, resolver=resolver, pause=0)
        self.assertEqual(sorted(calls), ["https://bit.ly/a", "https://bit.ly/b"])
        self.assertEqual(first, again)
        self.assertTrue(all("asked_utc" in answer for answer in first.values()))

    def test_a_stored_fault_can_be_asked_about_again(self):
        outcomes = iter([resolve.ERROR, resolve.RESOLVED])
        calls = []

        def resolver(url):
            calls.append(url)
            return {"outcome": next(outcomes), "hops": []}

        with tempfile.TemporaryDirectory() as folder:
            with mock.patch.object(resolve, "artifact", lambda *parts: Path(folder) / parts[-1]):
                quiet = {"log": lambda _: None, "resolver": resolver, "pause": 0}
                self.assertEqual(resolve.resolve_many(["bit.ly/a"], **quiet)["https://bit.ly/a"]["outcome"], resolve.ERROR)
                self.assertEqual(resolve.resolve_many(["bit.ly/a"], **quiet)["https://bit.ly/a"]["outcome"], resolve.ERROR)
                self.assertEqual(resolve.resolve_many(["bit.ly/a"], again=(resolve.ERROR,), **quiet)["https://bit.ly/a"]["outcome"],
                                 resolve.RESOLVED)
        self.assertEqual(len(calls), 2)

    def test_certificates_are_always_checked(self):
        context = resolve.tls_context()
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)


class CheckTests(unittest.TestCase):
    def state(self, text: str, answers: dict, yes=frozenset()) -> str:
        return check.state_of(processed_for(text, "legitimate", org=ACME), LISTS, yes, answers)[0]

    def test_without_stored_answers_the_result_is_v32b_for_every_kind_of_message(self):
        for text in (OWN, OTHER, SHORT, OWN_SHORT, BOTH, NO_LINK):
            for org in (ACME, ("", ""), ("Unlisted Shop", "Unlisted Shop")):
                for yes in (frozenset(), frozenset({(sender.org_key("Acme Bank"), "acmebank-statements.xyz")})):
                    p = processed_for(text, "legitimate", org=org)
                    self.assertEqual(check.state_of(p, LISTS, yes, {}), sender.state_of(p, LISTS, yes), (text, org))
                    self.assertEqual(check.pairs_in([p], LISTS, {}), sender.pairs_in([p], LISTS), (text, org))

    def test_a_short_link_to_the_organisations_own_domain_is_verified(self):
        self.assertEqual(self.state(SHORT, {}), sender.NOT_CHECKED)
        self.assertEqual(self.state(SHORT, resolved_to("acmebank.com")), sender.VERIFIED)

    def test_a_short_link_to_another_domain_is_elsewhere_unless_a_pair_lookup_confirms_it(self):
        self.assertEqual(self.state(SHORT, resolved_to("acmebank-statements.xyz")), sender.ELSEWHERE)
        yes = frozenset({(sender.org_key("Acme Bank"), "acmebank-statements.xyz")})
        self.assertEqual(self.state(SHORT, resolved_to("acmebank-statements.xyz"), yes), sender.VERIFIED)

    def test_a_short_link_to_an_address_is_elsewhere(self):
        self.assertEqual(self.state(SHORT, resolved_to(None)), sender.ELSEWHERE)

    def test_a_short_link_that_did_not_resolve_stays_not_checked(self):
        for outcome in (resolve.DEAD, resolve.NOT_A_REDIRECT, resolve.ERROR, resolve.TOO_MANY_HOPS, resolve.REFUSED):
            self.assertEqual(self.state(SHORT, {SHORT_KEY: {"outcome": outcome, "hops": []}}), sender.NOT_CHECKED, outcome)

    def test_only_short_links_are_listed_for_asking(self):
        processed = [processed_for(text, "legitimate", org=ACME) for text in (OWN, OTHER, SHORT, NO_LINK)]
        self.assertEqual(check.short_links(processed), ["https://bit.ly/3xYzAb"])

    def test_a_resolved_destination_off_the_list_becomes_a_pair_to_look_up(self):
        p = processed_for(SHORT, "legitimate", org=ACME)
        self.assertEqual(check.pairs_in([p], LISTS, resolved_to("acme-rewards.example")),
                         {(sender.org_key("Acme Bank"), "acme-rewards.example"): "Acme Bank"})
        self.assertEqual(check.pairs_in([p], LISTS, resolved_to("acmebank.com")), {})
        self.assertEqual(check.pairs_in([p], LISTS, resolved_to(None)), {})


if __name__ == "__main__":
    unittest.main()
