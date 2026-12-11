import unittest
from datetime import date

from xenolith import build, candidates, catalog


def incident(ids, advisories=None):
    inc = {"name": "x", "cves": list(ids)}
    if advisories is not None:
        inc["advisories"] = advisories
    return inc


GOOD = {"url": "https://github.com/o/r/security/advisories/GHSA-aaaa-bbbb-cccc", "published": "2026-11-29",
        "cvss": {"score": 8.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}}


class AdvisoryIds(unittest.TestCase):
    def test_is_cve(self):
        self.assertTrue(catalog.is_cve("CVE-2026-137827"))
        self.assertFalse(catalog.is_cve("GHSA-5X85-G4VC-GQ53"))
        self.assertFalse(catalog.is_cve("CVE-2026-1"))

    def test_valid_advisory_ids_pass(self):
        catalog._check_advisories("c", [incident(["CVE-2026-1111", "GHSA-AAAA-BBBB-CCCC"], {"GHSA-AAAA-BBBB-CCCC": GOOD})])
        catalog._check_advisories("c", [incident(["APEREO-CAS-2026-09-08"], {"APEREO-CAS-2026-09-08": {
            "url": "https://apereo.github.io/2026/09/08/vuln/", "published": "2026-09-08"}})])   # cvss is optional

    def test_invalid_ones_are_refused(self):
        bad = [
            [incident(["GHSA-AAAA-BBBB-CCCC"])],                                        # no advisories entry
            [incident(["GHSA-AAAA-BBBB-CCCC"], {"GHSA-AAAA-BBBB-CCCC": {"url": "http://x", "published": "2026-11-29"}})],
            [incident(["GHSA-AAAA-BBBB-CCCC"], {"GHSA-AAAA-BBBB-CCCC": {**GOOD, "published": "29 Nov"}})],
            [incident(["GHSA-AAAA-BBBB-CCCC"], {"GHSA-AAAA-BBBB-CCCC": {**GOOD, "published": date(2026, 11, 29)}})],  # unquoted YAML date
            [incident(["GHSA-AAAA-BBBB-CCCC"], {"GHSA-AAAA-BBBB-CCCC": {**GOOD, "cvss": {"score": 8.8, "vector": "AV:N"}}})],
            [incident(["not an id"], {})],
            [incident(["CVE-2026-1111"], {"GHSA-AAAA-BBBB-CCCC": GOOD})],                 # an entry for an ID not listed
        ]
        for incs in bad:
            with self.subTest(incs):
                with self.assertRaises(ValueError):
                    catalog._check_advisories("c", incs)

    def test_build_reads_details_from_the_advisory(self):
        det = build._advisory_details({**GOOD, "title": "SQL injection"})
        self.assertEqual(det["published"], "2026-11-29")
        self.assertEqual(det["description"], "SQL injection")
        self.assertEqual(det["cvss"], {"score": 8.8, "vector": GOOD["cvss"]["vector"], "version": "3.1", "severity": "High"})
        self.assertNotIn("cvss", build._advisory_details({"url": "https://x", "published": "2026-09-08"}))

    def test_catalog_lists_only_cves_for_the_fetchers(self):
        cat = catalog.load()
        self.assertIn("GHSA-5X85-G4VC-GQ53", cat.cve_to_component)
        self.assertNotIn("GHSA-5X85-G4VC-GQ53", cat.cve_ids)
        self.assertTrue(all(catalog.is_cve(c) for c in cat.cve_ids))
        self.assertTrue(cat.advisory("GHSA-5X85-G4VC-GQ53")["url"].startswith("https://github.com/Cacti/"))


class CandidateAging(unittest.TestCase):
    def test_triage(self):
        cfg = {"candidates": [
            {"id": "new", "status": "not-exploited", "since": "2026-12-01", "checked": "2026-12-01"},
            {"id": "changed", "status": "not-exploited", "since": "2026-09-01", "checked": "2026-12-05"},
            {"id": "quiet", "status": "not-exploited", "since": "2026-09-01", "checked": "2026-10-01"},
            {"id": "cve", "status": "waiting-for-cve", "since": "2026-01-01", "checked": "2026-01-01"},
            {"id": "ben", "status": "needs-decision", "since": "2026-12-01", "checked": "2026-12-01"},
            {"id": "out", "status": "out-of-scope", "since": "2026-12-01", "checked": "2026-12-01"},
        ]}
        got = {k: [c["id"] for c in v] for k, v in candidates.triage(cfg, date(2026, 12, 11)).items()}
        self.assertEqual(got, {"active": ["new", "changed", "cve"], "dormant": ["quiet"], "ben": ["ben"], "out": ["out"]})


if __name__ == "__main__":
    unittest.main()
