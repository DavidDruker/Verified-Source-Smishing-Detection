"""Offline tests for normalisation, deduplication and leakage matching.

Every message here is synthetic. Nothing reads ARCH, SS or the artefact store.
"""

import unittest

import numpy as np

from detector import similarity, textnorm
from detector.corpus import resolve_label
from detector.sources import Row


class CanonicalId(unittest.TestCase):
    def test_id_format_and_invariance(self):
        a = textnorm.case_id("  Your parcel   is WAITING\n")
        b = textnorm.case_id("your parcel is waiting")
        self.assertEqual(a, b)
        self.assertRegex(a, r"^SMX-LINK-[0-9A-F]{16}$")

    def test_id_matches_reference_construction(self):
        import hashlib

        text = "Hello  World"
        expected = "SMX-LINK-" + hashlib.sha256("hello world".encode()).hexdigest()[:16].upper()
        self.assertEqual(textnorm.case_id(text), expected)

    def test_distinct_text_distinct_id(self):
        self.assertNotEqual(textnorm.case_id("pay 5 dollars"), textnorm.case_id("pay 6 dollars"))


class TemplateLevel(unittest.TestCase):
    def test_link_number_and_name_are_masked(self):
        a = "Hi Daniel, your parcel 88231 is held. Pay $4.10 at https://post-pay.example.com/a?id=1"
        b = "Hi Priya, your parcel 10027 is held. Pay $9.99 at bit.ly/3xYz"
        self.assertEqual(textnorm.template(a), textnorm.template(b))
        self.assertNotEqual(textnorm.case_id(a), textnorm.case_id(b))

    def test_different_wording_is_a_different_template(self):
        a = "Your parcel is held, pay at bit.ly/abc"
        b = "Your account is locked, verify at bit.ly/abc"
        self.assertNotEqual(textnorm.template(a), textnorm.template(b))

    def test_greeting_followed_by_a_common_word_is_not_a_name(self):
        self.assertIn("customer", textnorm.template("Dear Customer, your bill is ready"))

    def test_anonymisation_tags_match_real_values(self):
        redacted = "Dear user your account will be blocked <DATE_TIME> update PAN at <URL> or call <PHONE_NUMBER>"
        real = "Dear user your account will be blocked 12/03 update PAN at http://sbi-kyc.example.in/x or call 9876543210"
        self.assertEqual(textnorm.template(redacted), textnorm.template(real))

    def test_bracketed_sender_tag_is_not_a_placeholder(self):
        self.assertFalse(textnorm.has_placeholder("[Netflix] your payment failed"))
        self.assertTrue(textnorm.has_placeholder("click <URL> now"))

    def test_model_view_hides_source_fingerprints(self):
        redacted = textnorm.model_view("Dear <NAMED_ENTITY> customer, pay at <URL> before <DATE_TIME>")
        real = textnorm.model_view("Dear customer, pay at https://x.example.com/p before 5pm")
        self.assertEqual(redacted, real)
        self.assertNotIn("<", redacted)


class NearDuplicateLevel(unittest.TestCase):
    def _sim(self, a, b):
        templates = [textnorm.template(a), textnorm.template(b)]
        vectorizer = similarity.fit_vectorizer(templates)
        m = similarity.incidence(vectorizer, templates)
        s = similarity.shingle_sizes(templates)
        best, _ = similarity.max_similarity(m[:1], s[:1], m[1:], s[1:])
        return float(best[0])

    def test_jaccard_matches_a_direct_set_computation(self):
        a, b = "the quick brown fox jumps", "the quick brown dog jumps"
        ga = {a[i : i + 5] for i in range(len(a) - 4)}
        gb = {b[i : i + 5] for i in range(len(b) - 4)}
        self.assertAlmostEqual(self._sim(a, b), len(ga & gb) / len(ga | gb), places=5)

    def test_edited_copy_is_above_the_duplicate_threshold(self):
        a = "USPS: your package could not be delivered due to an incomplete address. Update it here: usps-help.example.com"
        b = "USPS - your package could not be delivered because of an incomplete address. Please update it here: usps-fix.example.net"
        self.assertGreaterEqual(self._sim(a, b), 0.5)

    def test_unrelated_messages_are_below_the_exclusion_threshold(self):
        a = "USPS: your package could not be delivered due to an incomplete address."
        b = "Are we still on for dinner on Friday? Mum says bring the dessert."
        self.assertLess(self._sim(a, b), 0.4)

    def test_very_short_messages_still_compare(self):
        self.assertEqual(self._sim("ok", "OK!"), 1.0)
        self.assertLess(self._sim("ok", "no"), 0.4)

    def test_pairs_above_symmetric_yields_each_pair_once(self):
        texts = ["alpha beta gamma delta", "alpha beta gamma delta!", "totally different content here"]
        templates = [textnorm.template(t) for t in texts]
        vectorizer = similarity.fit_vectorizer(templates)
        m = similarity.incidence(vectorizer, templates)
        s = similarity.shingle_sizes(templates)
        i, j, v = similarity.pairs_above(m, s, m, s, 0.5, symmetric=True)
        self.assertEqual(list(zip(i.tolist(), j.tolist())), [(0, 1)])
        self.assertTrue(np.all(v >= 0.5))

    def test_union_find_groups_chains(self):
        uf = similarity.UnionFind(5)
        uf.union(0, 1)
        uf.union(1, 2)
        self.assertEqual(uf.find(2), uf.find(0))
        self.assertNotEqual(uf.find(3), uf.find(0))


class LabelResolution(unittest.TestCase):
    def test_agreeing_sources(self):
        rows = [Row("mendeley", "1", "x", "spam"), Row("munoz_islam", "2", "x", "spam")]
        self.assertEqual(resolve_label(rows), ("spam", False, False))

    def test_three_class_disagreement_is_a_conflict(self):
        rows = [Row("mendeley", "1", "x", "spam"), Row("smishx", "2", "x", "smishing")]
        self.assertTrue(resolve_label(rows)[2])

    def test_coarse_spam_defers_to_three_class_smishing(self):
        rows = [Row("uci", "1", "x", "spam", coarse=True), Row("mendeley", "2", "x", "smishing")]
        self.assertEqual(resolve_label(rows), ("smishing", False, False))

    def test_coarse_spam_against_ham_is_a_conflict(self):
        rows = [Row("uci", "1", "x", "spam", coarse=True), Row("mendeley", "2", "x", "ham")]
        self.assertTrue(resolve_label(rows)[2])

    def test_coarse_only_keeps_its_label_and_is_flagged(self):
        rows = [Row("uci", "1", "x", "spam", coarse=True)]
        self.assertEqual(resolve_label(rows), ("spam", True, False))


class LeakageExclusion(unittest.TestCase):
    """The exclusion rule itself, on a toy pool: exact, template and near-duplicate copies all go."""

    def test_all_three_levels_are_caught(self):
        held_out = "Hi Sam, your FedEx parcel 4471 is on hold. Pay the $2.99 fee at fedex-pay.example.com/t"
        pool = {
            "exact": "hi sam, your fedex parcel 4471 is on hold.  Pay the $2.99 fee at fedex-pay.example.com/t",
            "template": "Hi Maria, your FedEx parcel 9020 is on hold. Pay the $7.50 fee at bit.ly/zzz",
            "near": "Hello, your FedEx parcel 9020 is currently on hold. Please pay the $7.50 fee at bit.ly/zzz today",
            "clean": "Reminder: your dental appointment is on Tuesday at 3pm. Reply C to confirm.",
        }
        held_template = textnorm.template(held_out)
        templates = {k: textnorm.template(v) for k, v in pool.items()}
        vectorizer = similarity.fit_vectorizer([held_template] + list(templates.values()))
        hm = similarity.incidence(vectorizer, [held_template])
        hs = similarity.shingle_sizes([held_template])
        pm = similarity.incidence(vectorizer, list(templates.values()))
        ps = similarity.shingle_sizes(list(templates.values()))
        best, _ = similarity.max_similarity(pm, ps, hm, hs)
        verdict = {}
        for (name, text), sim in zip(pool.items(), best):
            if textnorm.canonical(text) == textnorm.canonical(held_out):
                verdict[name] = "exact"
            elif templates[name] == held_template:
                verdict[name] = "template"
            elif sim >= 0.40:
                verdict[name] = "near"
            else:
                verdict[name] = None
        self.assertEqual(verdict, {"exact": "exact", "template": "template", "near": "near", "clean": None})


if __name__ == "__main__":
    unittest.main()
