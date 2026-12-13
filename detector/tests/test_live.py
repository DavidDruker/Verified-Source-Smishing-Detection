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
from detector.live import check, resolve, wikidata
from detector.tests.test_detector import REGISTRY, SUFFIXES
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


def claim(site, rank: str = "normal") -> dict:
    return {"rank": rank, "mainsnak": {"datavalue": {"value": site}}}


class Wikidata:
    """Stands in for Wikidata: search hits by matched text, and each item's official-website claims."""

    def __init__(self, hits: list[tuple[str, str]], claims: dict[str, list[dict]]):
        self.hits, self.claims, self.asked = hits, claims, []

    def __call__(self, params: dict[str, str]) -> dict:
        self.asked.append(params)
        if params["action"] == "wbsearchentities":
            return {"search": [{"id": item, "match": {"text": text}} for item, text in self.hits]}
        return {"entities": {item: {"claims": {wikidata.WEBSITE: self.claims.get(item, [])}} for item in params["ids"].split("|")}}


class WikidataTests(unittest.TestCase):
    def test_only_an_item_whose_label_or_alias_is_the_name_counts(self):
        source = Wikidata([("Q1", "Acme Bank"), ("Q2", "Acme Bank of Commerce"), ("Q3", "ACME bank.")],
                          {"Q1": [claim("https://www.acmebank.com/")], "Q2": [claim("https://acmecommerce.example/")],
                           "Q3": [claim("http://acme.co.uk/en")]})
        answer = wikidata.lookup("Acme Bank", get=source)
        self.assertEqual([item["id"] for item in answer["items"]], ["Q1", "Q3"])
        self.assertEqual(wikidata.domains(answer, SUFFIXES), frozenset({"acmebank.com", "acme.co.uk"}))
        self.assertEqual(source.asked[1]["ids"], "Q1|Q3")

    def test_the_search_is_sent_the_name_and_nothing_else_from_the_message(self):
        source = Wikidata([], {})
        wikidata.lookup("  Acme Bank ", get=source)
        self.assertEqual(len(source.asked), 1)  # no item counted, so no second request
        self.assertEqual(source.asked[0]["search"], "Acme Bank")

    def test_a_name_with_no_counted_item_gets_no_list(self):
        answer = wikidata.lookup("Acme Bank", get=Wikidata([("Q2", "Acme Bank of Commerce")], {"Q2": [claim("https://x.example/")]}))
        self.assertEqual(answer["items"], [])
        self.assertEqual(wikidata.domains(answer, SUFFIXES), frozenset())
        self.assertEqual(wikidata.domains(None, SUFFIXES), frozenset())
        self.assertEqual(wikidata.domains({"error": "TimeoutError"}, SUFFIXES), frozenset())

    def test_a_withdrawn_website_and_a_value_that_is_not_text_are_left_out(self):
        source = Wikidata([("Q1", "Acme Bank")], {"Q1": [claim("https://old-acme.example/", rank="deprecated"), claim({"id": "Q9"}),
                                                        claim("https://www.acmebank.com/")]})
        self.assertEqual(wikidata.lookup("Acme Bank", get=source)["items"], [{"id": "Q1", "websites": ["https://www.acmebank.com/"]}])

    def test_the_reviewed_registry_comes_first_and_no_model_answer_is_used(self):
        org = REGISTRY.organizations[0]
        names = {sender.org_key(org.canonical_name): org.canonical_name, sender.org_key("Acme Bank"): "Acme Bank",
                 sender.org_key("Unlisted Shop"): "Unlisted Shop"}
        answers = {sender.org_key(org.canonical_name): {"items": [{"id": "Q7", "websites": ["https://not-the-registry.example/"]}]},
                   sender.org_key("Acme Bank"): {"items": [{"id": "Q1", "websites": ["https://www.acmebank.com/"]}]}}
        lists = wikidata.lists_from(names, answers, REGISTRY, SUFFIXES)
        self.assertEqual(lists[sender.org_key(org.canonical_name)].source, "registry")
        self.assertEqual(lists[sender.org_key(org.canonical_name)].domains, frozenset(org.official_domains))
        self.assertEqual((lists[sender.org_key("Acme Bank")].source, lists[sender.org_key("Acme Bank")].domains),
                         (wikidata.SOURCE, frozenset({"acmebank.com"})))
        self.assertFalse(lists[sender.org_key("Unlisted Shop")].known)

    def test_a_name_is_searched_once_and_a_failed_search_is_made_again(self):
        searched, fetched = [], []

        def search(name):
            searched.append(name)
            if len(searched) == 1:
                raise TimeoutError("timed out")
            return {"searched": 1, "ids": ["Q1"]}

        def websites(ids):
            fetched.append(list(ids))
            return {item: ["https://www.acmebank.com/"] for item in ids}

        names = {"acme bank": "Acme Bank"}
        with tempfile.TemporaryDirectory() as folder:
            with mock.patch.object(wikidata, "artifact", lambda *parts: Path(folder) / parts[-1]):
                quiet = {"log": lambda _: None, "search": search, "websites": websites, "pause": 0, "sleep": lambda _: None}
                first = wikidata.lookup_many(names, **quiet)["acme bank"]
                self.assertEqual(first["error"], "TimeoutError")
                self.assertFalse(wikidata.complete(first))
                for _ in range(2):
                    answer = wikidata.lookup_many(names, **quiet)["acme bank"]
                    self.assertEqual(answer["items"], [{"id": "Q1", "websites": ["https://www.acmebank.com/"]}])
        self.assertEqual(searched, ["Acme Bank", "Acme Bank"])
        self.assertEqual(fetched, [["Q1"]])

    def test_websites_are_read_many_items_to_a_request_and_a_failed_batch_is_read_on_the_next_run(self):
        fetched, fail = [], [True]

        def websites(ids):
            fetched.append(len(ids))
            if fail[0]:
                raise TimeoutError("timed out")
            return {item: [] for item in ids}

        names = {f"org {n}": f"Org {n}" for n in range(wikidata.BATCH + 5)}
        search = lambda name: {"searched": 1, "ids": ["Q" + name.split()[1]]}
        with tempfile.TemporaryDirectory() as folder:
            with mock.patch.object(wikidata, "artifact", lambda *parts: Path(folder) / parts[-1]):
                quiet = {"log": lambda _: None, "search": search, "websites": websites, "pause": 0, "sleep": lambda _: None}
                self.assertFalse(any(wikidata.complete(a) for a in wikidata.lookup_many(names, **quiet).values()))
                fail[0] = False
                self.assertTrue(all(wikidata.complete(a) for a in wikidata.lookup_many(names, **quiet).values()))
        self.assertEqual(fetched, [wikidata.BATCH, 5, wikidata.BATCH, 5])

    def test_a_slow_down_answer_is_waited_out_and_a_lasting_one_stops_the_run(self):
        class Response:
            def __init__(self, status, body=b"", retry=None):
                self.status, self.body, self.retry = status, body, retry

            def read(self, limit):
                return self.body

            def getheader(self, name):
                return self.retry

        class Connection:
            queue: list = []
            made = 0

            def __init__(self, host, timeout, context):
                type(self).made += 1
                self.host, self.context = host, context

            def request(self, method, target, headers):
                self.sent = (method, target, headers)

            def getresponse(self):
                return type(self).queue.pop(0)

            def close(self):
                pass

        waits = []
        with mock.patch.object(wikidata.http.client, "HTTPSConnection", Connection):
            Connection.queue = [Response(429, retry="3"), Response(200, b'{"search": []}')]
            self.assertEqual(wikidata.get({"action": "wbsearchentities"}, sleep=waits.append), {"search": []})
            self.assertEqual(waits, [5])  # never less than five seconds
            Connection.queue = [Response(429, retry="30") for _ in range(wikidata.RETRIES + 1)]
            Connection.made = 0
            with self.assertRaises(wikidata.Busy):
                wikidata.get({"action": "wbsearchentities"}, sleep=waits.append)
            self.assertEqual(Connection.made, wikidata.RETRIES + 1)
            self.assertTrue(all(wait <= wikidata.MAX_WAIT_S for wait in waits))


class UnionTests(unittest.TestCase):
    def test_two_sources_together_hold_every_domain_of_either(self):
        from detector.live import dev

        key = sender.org_key("Acme Bank")
        other = {key: sender.OrgDomains("Acme Bank", wikidata.SOURCE, frozenset({"acme.co.uk"}))}
        both = dev.union(LISTS, other)
        self.assertEqual(both[key].domains, frozenset({"acmebank.com", "acme.ly", "acme.co.uk"}))
        self.assertEqual(dev.union(LISTS, {})[key].domains, LISTS[key].domains)


if __name__ == "__main__":
    unittest.main()
