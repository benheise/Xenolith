import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from xenolith import candidates as cand  # noqa: E402
from xenolith import catalog  # noqa: E402
from xenolith.__main__ import kev_coverage  # noqa: E402
from xenolith.versions import check as range_check  # noqa: E402


def _entry(**over):
    e = {"id": "x", "name": "X", "cves": ["CVE-2026-1111"], "status": "not-exploited", "why": "w",
         "recheck": "r", "since": "2026-11-01", "checked": "2026-12-01", "sources": ["https://example.com"]}
    e.update(over)
    return e


class CandidatesTest(unittest.TestCase):
    def test_shipped_file_is_valid(self):
        cfg = cand.load(ROOT / "catalog" / "candidates.yaml")
        tracked = set(catalog.load().cve_to_component)
        self.assertEqual(cand.validate(cfg, tracked), [])
        self.assertTrue(any(c["status"] == "waiting-for-cve" for c in cfg["candidates"]))

    def test_errors(self):
        def errs(**over):
            return cand.validate({"candidates": [_entry(**over)]}, {"CVE-2026-9999"})
        self.assertEqual(errs(), [])
        self.assertTrue(any("status must be" in e for e in errs(status="maybe")))
        self.assertTrue(any("already on the watchlist" in e for e in errs(cves=["CVE-2026-9999"])))
        self.assertTrue(any("not a CVE ID" in e for e in errs(cves=["GHSA-aaaa-bbbb-cccc"])))
        self.assertTrue(any("cves is not empty" in e for e in errs(status="waiting-for-cve", ids=["GHSA-a"])))
        self.assertTrue(any("needs the advisory" in e for e in errs(status="waiting-for-cve", cves=[])))
        self.assertTrue(any("YYYY-MM-DD" in e for e in errs(since="Nov 1")))
        self.assertTrue(any("earlier than since" in e for e in errs(checked="2026-10-01")))
        self.assertTrue(any("https://" in e for e in errs(sources=["http://example.com"])))
        self.assertTrue(any("unexpected field" in e for e in errs(note="stray")))
        self.assertTrue(any("why is required" in e for e in errs(why="")))
        dup = cand.validate({"candidates": [_entry(), _entry()]}, set())
        self.assertTrue(any("duplicate id" in e for e in dup))

    def test_cve_status(self):
        cfg = {"candidates": [_entry(id="a", cves=["cve-2026-1"]), _entry(id="b", cves=[], status="waiting-for-cve")]}
        self.assertEqual(cand.cve_status(cfg), {"CVE-2026-1": ("a", "not-exploited")})


class KevCoverageTest(unittest.TestCase):
    KEV = [
        {"cveID": "CVE-2026-1", "vendorProject": "WordPress", "product": "Core", "dateAdded": "2026-07-21"},
        {"cveID": "CVE-2026-2", "vendorProject": "WordPress", "product": "WordPress Core", "dateAdded": "2026-11-03"},
        {"cveID": "CVE-2026-3", "vendorProject": "WordPress", "product": "Core", "dateAdded": "2026-09-25"},
        {"cveID": "CVE-2015-1", "vendorProject": "Microsoft", "product": "Windows", "dateAdded": "2022-03-03"},
        {"cveID": "CVE-2016-1", "vendorProject": "Microsoft", "product": "Windows", "dateAdded": "2022-03-03"},
        {"cveID": "CVE-2017-1", "vendorProject": "Microsoft", "product": "Windows", "dateAdded": "2022-03-03"},
        {"cveID": "CVE-2018-1", "vendorProject": "Microsoft", "product": "Windows", "dateAdded": "2022-03-03"},
        {"cveID": "CVE-2026-4", "vendorProject": "Acme", "product": "Gateway", "dateAdded": "2026-12-01"},
    ]

    def test_spellings_grouped_and_recent_ranked(self):
        c = kev_coverage(self.KEV, tracked={"CVE-2026-4"}, products={}, today="2026-12-05",
                         candidates={"CVE-2026-2": ("wp", "follow-up")})
        top = dict(c["top_untracked"])
        self.assertEqual(top["Microsoft | Windows"], 4)
        wp = [k for k in top if "WordPress" in k]
        self.assertEqual(len(wp), 1)                     # "Core" and "WordPress Core" are one product
        self.assertEqual(top[wp[0]], 3)
        recent = c["recent_untracked"]
        self.assertEqual(len(recent), 1)                 # Windows entries are old; Acme is tracked
        self.assertEqual([e["cve"] for e in recent[0]["entries"]], ["CVE-2026-2", "CVE-2026-3", "CVE-2026-1"])
        self.assertEqual(recent[0]["entries"][0]["candidate"], ("wp", "follow-up"))

    def test_window(self):
        # 40 days back from 5 December keeps the 3 November and 1 December entries; equal counts
        # rank the newer entry first.
        c = kev_coverage(self.KEV, tracked=set(), products={}, today="2026-12-05", recent_days=40)
        products = [g["product"] for g in c["recent_untracked"]]
        self.assertEqual(products, ["Acme | Gateway", "WordPress | Core / WordPress | WordPress Core"])
        self.assertEqual(sum(len(g["entries"]) for g in c["recent_untracked"]), 2)


class WordPressRangesTest(unittest.TestCase):
    def test_ranges(self):
        wp = catalog.load().components["wordpress"].affected
        hit = range_check(["6.9.4"], wp)
        self.assertEqual(hit["status"], "in_range")
        self.assertIn("CVE-2026-63030", hit["cves"])
        self.assertNotIn("CVE-2026-63030", range_check(["6.9.5"], wp)["cves"])
        self.assertIn("CVE-2026-60137", range_check(["6.8.5"], wp)["cves"])
        self.assertNotIn("CVE-2026-63030", range_check(["6.8.5"], wp)["cves"])
        self.assertIn("CVE-2026-87902", range_check(["6.9.8"], wp)["cves"])
        self.assertNotIn("CVE-2026-87902", range_check(["6.9.9"], wp)["cves"])   # backport fix
        self.assertIn("CVE-2026-119977", range_check(["7.1.3"], wp)["cves"])
        self.assertEqual(range_check(["7.1.4"], wp)["status"], "outside")

    def test_names(self):
        cat = catalog.load()
        for name in ("WordPress", "wordpress-core", "johnpbloch/wordpress-core"):
            self.assertEqual(cat.match_component(name), "wordpress", name)
        for name in ("wordpress-seo", "bitnami/bitnami-docker-wordpress", "wp-cli"):
            self.assertNotEqual(cat.match_component(name), "wordpress", name)


if __name__ == "__main__":
    unittest.main()
