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


class SecurityPages(unittest.TestCase):
    def test_pages_osv_does_not_cover(self):
        comps = [
            SimpleNamespace(id="nginx", purl="pkg:github/nginx/nginx", security_page="",
                            upstream="https://nginx.org/en/security_advisories.html"),
            SimpleNamespace(id="fortios", purl="", security_page="https://example.com/ir.xml", upstream=""),
            SimpleNamespace(id="windows", purl="", security_page="", upstream="https://example.com/win", cve_watch=False),
            SimpleNamespace(id="fortimail", purl="", security_page="https://example.com/ir.xml", upstream=""),
            # a package purl with its own non-GitHub advisory page: OSV never sees those posts
            SimpleNamespace(id="apereo-cas", purl="pkg:maven/org.apereo.cas/cas-server-core",
                            security_page="https://apereo.github.io/", upstream="https://apereo.github.io/cas/"),
            # GitHub advisory pages reach OSV through the GitHub Advisory Database
            SimpleNamespace(id="vite", purl="pkg:npm/vite",
                            security_page="https://github.com/vitejs/vite/security/advisories", upstream=""),
            SimpleNamespace(id="log4j", purl="pkg:maven/org.apache.logging.log4j/log4j-core",
                            security_page="", upstream="https://logging.apache.org/security.html"),
        ]
        self.assertEqual(advisories.security_pages(comps), {
            "https://nginx.org/en/security_advisories.html": ["nginx"],
            "https://example.com/ir.xml": ["fortios", "fortimail"],
            "https://apereo.github.io/": ["apereo-cas"],
        })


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


class MorePackages(unittest.TestCase):
    def test_queryable_includes_osv_packages_once(self):
        comps = [SimpleNamespace(id="geoserver", purl="pkg:maven/org.geoserver/gs-main",
                                 osv_packages=["pkg:maven/org.geoserver.security/gs-sec-jdbc",
                                               "pkg:maven/org.geoserver/gs-main", "pkg:generic/x"]),
                 SimpleNamespace(id="old", purl="pkg:npm/left-pad")]   # no osv_packages attribute
        self.assertEqual(advisories.queryable(comps),
                         [("geoserver", "pkg:maven/org.geoserver/gs-main"),
                          ("geoserver", "pkg:maven/org.geoserver.security/gs-sec-jdbc"),
                          ("old", "pkg:npm/left-pad")])

    def test_affected_purl(self):
        self.assertEqual(advisories.affected_purl({"ecosystem": "Maven", "name": "org.geoserver.web:gs-web-app"}),
                         "pkg:maven/org.geoserver.web/gs-web-app")
        self.assertEqual(advisories.affected_purl({"ecosystem": "npm", "name": "@angular/core"}), "pkg:npm/%40angular/core")
        self.assertEqual(advisories.affected_purl({"purl": "pkg:pypi/langflow-base@1.0"}), "pkg:pypi/langflow-base")
        self.assertIsNone(advisories.affected_purl({"ecosystem": "PyPI", "name": "x"}))

    def test_siblings_same_group_or_below_only(self):
        v = {"affected": [
            {"package": {"ecosystem": "Maven", "name": "org.geoserver:gs-main"}},
            {"package": {"ecosystem": "Maven", "name": "org.geoserver:gs-wms"}},
            {"package": {"ecosystem": "Maven", "name": "org.geoserver.web:gs-web-app"}},
            {"package": {"ecosystem": "Maven", "name": "org.geotools:gt-main"}},          # another project
            {"package": {"ecosystem": "Maven", "name": "org.geoserverx:gs-evil"}},        # prefix but not below
        ]}
        self.assertEqual(advisories.siblings("pkg:maven/org.geoserver/gs-main", [v]),
                         ["pkg:maven/org.geoserver.web/gs-web-app", "pkg:maven/org.geoserver/gs-wms"])
        self.assertEqual(advisories.siblings("pkg:npm/react-server-dom-webpack", [v]), [])   # unscoped npm: none
        s = {"affected": [{"package": {"ecosystem": "npm", "name": "@scope/b"}},
                          {"package": {"ecosystem": "npm", "name": "@other/c"}}]}
        self.assertEqual(advisories.siblings("pkg:npm/%40scope/a", [s]), ["pkg:npm/%40scope/b"])

    def test_run_follows_siblings_one_level(self):
        cat = SimpleNamespace(
            components={"geoserver": SimpleNamespace(id="geoserver", purl="pkg:maven/org.geoserver/gs-main",
                                                     osv_packages=["pkg:maven/org.geoserver.security/gs-sec-jdbc"])},
            cve_to_component={})
        asked = []

        def post(url, payload):
            purl = payload["package"]["purl"]
            asked.append(purl)
            if purl.endswith("gs-main"):
                v = vuln("GHSA-main", "2026-12-09", ["CVE-2026-129245"], "CRITICAL")
                v["affected"] = [{"package": {"ecosystem": "Maven", "name": "org.geoserver:gs-wms"}}]
                return {"vulns": [v]}
            if purl.endswith("gs-wms"):
                v = vuln("GHSA-wms", "2026-12-09", ["CVE-2026-1"], "HIGH")
                v["affected"] = [{"package": {"ecosystem": "Maven", "name": "org.geoserver:gs-deeper"}}]
                return {"vulns": [v]}
            if purl.endswith("gs-sec-jdbc"):
                return {"vulns": [vuln("GHSA-jdbc", "2026-12-09", ["CVE-2026-129242"], "HIGH")]}
            return {"vulns": []}

        found, errors, checked = advisories.run(cat, {}, 3, post=post, today=date(2026, 12, 10))
        self.assertEqual(sorted(g["id"] for g in found), ["GHSA-jdbc", "GHSA-main", "GHSA-wms"])
        self.assertNotIn("pkg:maven/org.geoserver/gs-deeper", asked)    # siblings of siblings are not followed
        self.assertEqual(checked, 3)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
