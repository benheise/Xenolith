import unittest
from datetime import date
from types import SimpleNamespace

from xenolith import advisories


def vuln(id, published, aliases=(), sev="HIGH", **kw):
    v = {"id": id, "published": published + "T00:00:00Z", "aliases": list(aliases), "summary": f"{id} summary"}
    if sev:
        v["database_specific"] = {"severity": sev}
    v.update(kw)
    return v


class PackagePurl(unittest.TestCase):
    def test_ecosystems_and_cleanup(self):
        self.assertEqual(advisories.package_purl("pkg:npm/react-server-dom-webpack"), "pkg:npm/react-server-dom-webpack")
        self.assertEqual(advisories.package_purl("pkg:maven/org.apache.tomcat/tomcat-catalina@{version}?type=jar"),
                         "pkg:maven/org.apache.tomcat/tomcat-catalina")
        self.assertEqual(advisories.package_purl("pkg:npm/%40angular/core@17.0.0"), "pkg:npm/%40angular/core")
        self.assertIsNone(advisories.package_purl("pkg:generic/openssl@{version}"))
        self.assertIsNone(advisories.package_purl("pkg:github/nginx/nginx"))
        self.assertIsNone(advisories.package_purl(""))


class Gaps(unittest.TestCase):
    since = date(2026, 11, 1)

    def test_lists_only_new_untracked_serious_advisories(self):
        results = {"react-server-components": [
            vuln("GHSA-new", "2026-11-10", ["CVE-2026-126187"], "CRITICAL"),
            vuln("GHSA-tracked", "2026-11-12", ["CVE-2025-55182"], "CRITICAL"),
            vuln("GHSA-old", "2026-07-24", ["CVE-2026-44907"]),
            vuln("GHSA-moderate", "2026-11-20", ["CVE-2026-1"], "MODERATE"),
            vuln("GHSA-gone", "2026-11-21", ["CVE-2026-2"], withdrawn="2026-11-22T00:00:00Z"),
            vuln("GHSA-cand", "2026-11-23", ["CVE-2026-3"]),
        ]}
        cands = {"CVE-2026-3": ("rsc-dos", "follow-up")}
        got = advisories.gaps(results, {"CVE-2025-55182"}, cands, self.since)
        self.assertEqual([g["id"] for g in got], ["GHSA-new"])
        self.assertEqual(got[0]["cves"], ["CVE-2026-126187"])
        got = advisories.gaps(results, {"CVE-2025-55182"}, cands, self.since, include_candidates=True)
        self.assertEqual([(g["id"], g["candidate"]) for g in got],
                         [("GHSA-new", None), ("GHSA-cand", ("rsc-dos", "follow-up"))])
        self.assertEqual([g["id"] for g in advisories.gaps(results, {"CVE-2025-55182"}, {}, self.since, min_severity="CRITICAL")], ["GHSA-new"])

    def test_unrated_advisories_borrow_a_rating_for_the_same_cve(self):
        results = {"drupal": [
            vuln("DRUPAL-CORE-2026-017", "2026-11-19", ["CVE-2026-9"], sev=None),
            vuln("GHSA-drupal", "2026-11-18", ["CVE-2026-9"], "CRITICAL"),
            vuln("DRUPAL-CORE-2026-018", "2026-11-19", [], sev=None),
        ]}
        got = advisories.gaps(results, set(), {}, self.since)
        self.assertEqual([(g["id"], g["severity"]) for g in got], [("DRUPAL-CORE-2026-017", "CRITICAL")])  # one per CVE
        got = advisories.gaps(results, set(), {}, self.since, unrated=True)
        self.assertIn("DRUPAL-CORE-2026-018", [g["id"] for g in got])

    def test_critical_first_then_newest(self):
        results = {"a": [vuln("H1", "2026-11-05", ["CVE-2026-11"]), vuln("C1", "2026-11-02", ["CVE-2026-12"], "CRITICAL"),
                         vuln("H2", "2026-11-09", ["CVE-2026-13"])]}
        self.assertEqual([g["id"] for g in advisories.gaps(results, set(), {}, self.since)], ["C1", "H2", "H1"])


class Run(unittest.TestCase):
    def test_pages_and_errors(self):
        cat = SimpleNamespace(
            components={"rsc": SimpleNamespace(id="rsc", purl="pkg:npm/react-server-dom-webpack"),
                        "ssl": SimpleNamespace(id="ssl", purl="pkg:generic/openssl"),
                        "broken": SimpleNamespace(id="broken", purl="pkg:pypi/broken")},
            cve_to_component={"CVE-2025-55182": "rsc"})
        calls = []

        def post(url, payload):
            calls.append(payload)
            if payload["package"]["purl"] == "pkg:pypi/broken":
                raise advisories.fetch.FetchError("offline")
            if "page_token" not in payload:
                return {"vulns": [vuln("GHSA-a", "2026-12-08", ["CVE-2025-55182"], "CRITICAL")], "next_page_token": "t"}
            return {"vulns": [vuln("GHSA-b", "2026-12-08", ["CVE-2026-126187"], "CRITICAL")]}

        found, errors, checked = advisories.run(cat, {}, 3, post=post, today=date(2026, 12, 9))
        self.assertEqual(checked, 2)                               # the generic purl is not queried
        self.assertEqual([g["id"] for g in found], ["GHSA-b"])    # second page read; tracked CVE dropped
        self.assertEqual(len(errors), 1)
        self.assertIn("broken", errors[0])


if __name__ == "__main__":
    unittest.main()
