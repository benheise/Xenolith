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


class AddedCandidatesTest(unittest.TestCase):
    """The candidates added on 5 December 2026: names match cleanly and ranges follow the records."""

    def setUp(self):
        self.cat = catalog.load()

    def hits(self, cid, version):
        return range_check([version], self.cat.components[cid].affected)

    def test_names(self):
        m = self.cat.match_component
        for name in ("ruby", "Ruby", "ruby3.1", "libruby2.7"):
            self.assertEqual(m(name), "ruby", name)
        for name in ("ruby-saml", "concurrent-ruby", "rubyzip", "JRuby Parser 0.5.4", "mri", "rubygems"):
            self.assertNotEqual(m(name), "ruby", name)
        for name, ver in (("Apache XML-RPC Client Library", "3.1.2"), ("Apache xmlrpc", ""),
                          ("xmlrpc-client", "3.1.3"), ("org.apache.xmlrpc:xmlrpc-common", "3.1.3")):
            self.assertEqual(m(name, ver), "apache-xmlrpc", name)
        for name, ver in (("XmlRPC", "2.0.1"), ("github.com/kolo/xmlrpc", ""), ("libxmlrpc", ""),
                          ("xmlrpc-epi toolkit", ""), ("xmlrpc-client", "1.2.0")):
            self.assertNotEqual(m(name, ver), "apache-xmlrpc", name)
        for name in ("tianocore/edk2", "edk2", "EDK II", "tianocore/edk2edk2-stable202108", "EDK II UDK2010.SR1"):
            self.assertEqual(m(name), "edk2", name)
        for name in ("TianoCore edk", "jljusten/edk2"):
            self.assertNotEqual(m(name), "edk2", name)
        for name, cid in (("Drupal", "drupal"), ("drupal/core", "drupal"), ("roundcubemail", "roundcube"),
                          ("GeoServer", "geoserver"), ("exim4-daemon-heavy", "exim"), ("TYPO3 CMS", "typo3"),
                          ("cacti", "cacti"), ("Idunno.AntiCsrf", "idunno-anticsrf")):
            self.assertEqual(m(name), cid, name)

    def test_ranges(self):
        self.assertIn("CVE-2026-132825", self.hits("ruby", "3.3.13")["cves"])
        self.assertEqual(self.hits("ruby", "3.3.14")["status"], "outside")
        self.assertIn("CVE-2026-126714", self.hits("php", "8.3.36")["cves"])
        self.assertNotIn("CVE-2026-126714", self.hits("php", "8.3.37")["cves"])
        self.assertIn("CVE-2026-42945", self.hits("nginx", "1.30.0")["cves"])
        self.assertNotIn("CVE-2026-42945", self.hits("nginx", "1.31.2")["cves"])
        d = self.hits("drupal", "11.4.13")["cves"]
        self.assertIn("CVE-2026-136716", d)
        self.assertNotIn("CVE-2026-132165", d)
        self.assertIn("CVE-2018-7600", self.hits("drupal", "7.57")["cves"])
        self.assertIn("CVE-2025-49113", self.hits("roundcube", "1.6.10")["cves"])
        self.assertIn("CVE-2024-42009", self.hits("roundcube", "1.6.7")["cves"])
        self.assertNotIn("CVE-2024-42009", self.hits("roundcube", "1.6.8")["cves"])
        self.assertIn("CVE-2026-129243", self.hits("geoserver", "2.27.6")["cves"])
        self.assertEqual(self.hits("geoserver", "3.0.2")["status"], "outside")
        self.assertIn("CVE-2019-10149", self.hits("exim", "4.91")["cves"])
        self.assertNotIn("CVE-2019-10149", self.hits("exim", "4.92.3")["cves"])
        self.assertIn("CVE-2026-125160", self.hits("typo3", "13.4.39")["cves"])
        self.assertEqual(self.hits("typo3", "8.7.1")["status"], "outside")
        self.assertIn("CVE-2022-46169", self.hits("cacti", "1.2.22")["cves"])
        self.assertIn("CVE-2026-131914", self.hits("idunno-anticsrf", "0.9.1.0")["cves"])
        self.assertIn("CVE-2019-17570", self.hits("apache-xmlrpc", "3.1.2")["cves"])
        self.assertEqual(self.hits("edk2", "202405")["status"], "unknown")   # unranged: no flag by version

    def test_engines_have_no_ranges(self):
        for cid in ("vmware-esx", "sap-netweaver"):
            comp = self.cat.components[cid]
            self.assertEqual(comp.notices_names, [])
            self.assertEqual(comp.affected, [])


if __name__ == "__main__":
    unittest.main()
