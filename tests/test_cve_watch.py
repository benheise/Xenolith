import io
import json
import unittest
import zipfile
from datetime import date
from types import SimpleNamespace

from xenolith import cve_watch, fetch


def record(cve, published, affected=(), title="", cvss=None, adp=None, other=None, state="PUBLISHED", adp_cpes=()):
    cna = {"affected": list(affected), "title": title, "descriptions": [{"lang": "en", "value": f"{cve} text"}]}
    metrics = []
    if cvss:
        metrics.append(cvss)
    if other:
        metrics.append({"other": other})
    cna["metrics"] = metrics
    adps = []
    if adp or adp_cpes:
        a = {"metrics": [adp] if adp else []}
        if adp_cpes:
            a["affected"] = [{"vendor": "x", "product": "y", "cpes": list(adp_cpes),
                              "versions": [{"version": "1", "status": "affected"}]}]
        adps.append(a)
    return {"cveMetadata": {"cveId": cve, "state": state, "datePublished": published + "T12:00:00Z"},
            "containers": {"cna": cna, "adp": adps}}


def aff(vendor="", product="", package="", status="affected", cpes=()):
    e = {"vendor": vendor, "product": product, "versions": [{"version": "1.0", "status": status}]}
    if package:
        e["packageName"] = package
    if cpes:
        e["cpes"] = list(cpes)
    return e


def v31(score, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"):
    return {"cvssV3_1": {"baseScore": score, "vectorString": vector}}


def comp(id, products=(), cpe="", purl="pkg:generic/x", watch=True):
    return SimpleNamespace(id=id, cve_products=cve_watch.validate(id, list(products)), cpe=cpe, purl=purl,
                           cve_watch=watch)


HTTPD = comp("apache-httpd", [{"vendor": "Apache Software Foundation", "product": "Apache HTTP Server"},
                              {"package": "httpd"}], cpe="cpe:2.3:a:apache:http_server")


class Matching(unittest.TestCase):
    def test_vendor_and_product_as_the_cna_writes_them(self):
        m = cve_watch.Matcher(HTTPD)
        self.assertTrue(m.matches(record("CVE-1", "2026-12-10", [aff("Apache Software Foundation", "Apache HTTP Server")])))
        self.assertTrue(m.matches(record("CVE-1", "2026-12-10", [aff("apache software foundation", "apache-http-server")])))
        self.assertFalse(m.matches(record("CVE-1", "2026-12-10", [aff("Apache Software Foundation", "Apache Tomcat")])))
        self.assertFalse(m.matches(record("CVE-1", "2026-12-10", [aff("Other Corp", "Apache HTTP Server")])))

    def test_placeholder_vendor_matches_any(self):
        m = cve_watch.Matcher(HTTPD)
        self.assertTrue(m.matches(record("CVE-1", "2026-12-10", [aff("n/a", "Apache HTTP Server")])))
        self.assertTrue(m.matches(record("CVE-1", "2026-12-10", [aff("[UNKNOWN]", "Apache HTTP Server")])))

    def test_package_name_and_cpes(self):
        m = cve_watch.Matcher(HTTPD)
        rhel = aff("Red Hat", "Red Hat Enterprise Linux 9", package="httpd")
        self.assertTrue(m.matches(record("CVE-1", "2026-12-10", [rhel])))
        self.assertTrue(m.matches(record("CVE-1", "2026-12-10", [aff("n/a", "n/a")],
                                         adp_cpes=["cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"])))
        self.assertTrue(m.matches(record("CVE-1", "2026-12-10",
                                         [aff("x", "y", cpes=["cpe:2.3:a:apache:http_server:2.4.71:*:*:*:*:*:*:*"])])))

    def test_unaffected_entries_are_ignored(self):
        m = cve_watch.Matcher(HTTPD)
        self.assertFalse(m.matches(record("CVE-1", "2026-12-10",
                                          [aff("Apache Software Foundation", "Apache HTTP Server", status="unaffected")])))

    def test_a_product_named_by_its_fixed_releases_is_affected(self):
        """Mozilla's records say only from which release on a product is safe (CVE-2026-113867)."""
        m = cve_watch.Matcher(HTTPD)

        def matches(default=None, **version):
            entry = {**aff("Apache Software Foundation", "Apache HTTP Server"), "versions": [{"status": "unaffected", **version}]}
            return m.matches(record("CVE-1", "2026-12-10", [{**entry, "defaultStatus": default} if default else entry]))
        self.assertTrue(matches(version="153.5.1", lessThanOrEqual="153.*"))
        self.assertTrue(matches(version="2.5.3", lessThan="*", default="unknown"))
        self.assertFalse(matches(version="2.5.3", lessThan="*", default="unaffected"))
        self.assertFalse(matches(version="0", lessThan="*", default="unknown"))
        self.assertFalse(matches(version="unspecified", lessThan="18.3R1"))
        self.assertFalse(matches(version="All"))

    def test_prefix_and_alternatives(self):
        m = cve_watch.Matcher(comp("f5-tmm", [{"vendor": "F5", "product": "BIG-IP*"}]))
        self.assertTrue(m.matches(record("CVE-1", "2026-12-10", [aff("F5", "BIG-IP Next for Kubernetes")])))
        self.assertFalse(m.matches(record("CVE-1", "2026-12-10", [aff("F5", "NGINX Plus")])))
        m = cve_watch.Matcher(comp("fortios", [{"vendor": "Fortinet", "product": ["FortiOS", "FortiProxy"]}]))
        self.assertTrue(m.matches(record("CVE-1", "2026-12-10", [aff("Fortinet", "FortiProxy")])))
        self.assertFalse(m.matches(record("CVE-1", "2026-12-10", [aff("Fortinet", "FortiWeb")])))

    def test_title_words_for_records_that_list_windows_builds(self):
        m = cve_watch.Matcher(comp("iis", [{"vendor": "Microsoft", "title": ["Internet Information Services", "HTTP.sys", "IIS"]}]))
        win = [aff("Microsoft", "Windows Server 2022")]
        self.assertTrue(m.matches(record("CVE-1", "2026-12-08", win, title="Windows HTTP.sys Remote Code Execution Vulnerability")))
        self.assertTrue(m.matches(record("CVE-1", "2026-12-08", win, title="Windows IIS Tampering Vulnerability")))
        self.assertFalse(m.matches(record("CVE-1", "2026-12-08", win, title="Windows Kernel Elevation of Privilege Vulnerability")))
        self.assertFalse(m.matches(record("CVE-1", "2026-12-08", win, title="Windows CIISX Vulnerability")))   # whole words
        self.assertFalse(m.matches(record("CVE-1", "2026-12-08", [aff("Other", "Thing")],
                                          title="Internet Information Services flaw")))

    def test_covered_skips_osv_components_and_opt_outs(self):
        comps = [comp("a", purl="pkg:npm/react"), comp("b"), comp("c", watch=False)]
        got = cve_watch.covered(comps, lambda p: p.startswith("pkg:npm/"))
        self.assertEqual([m.id for m in got], ["b"])

    def test_covered_keeps_osv_components_that_list_cve_products(self):
        products = [{"vendor": ["Grafana"], "product": ["Grafana OSS"]}]
        comps = [comp("a", products, purl="pkg:golang/github.com/grafana/grafana"),
                 comp("c", products, purl="pkg:golang/c", watch=False)]
        got = cve_watch.covered(comps, lambda p: True)
        self.assertEqual([m.id for m in got], ["a"])
        self.assertTrue(got[0].matches(record("CVE-1", "2026-12-22", [aff("Grafana", "Grafana OSS")])))

    def test_validate(self):
        for bad in ([{"vendor": "Only"}], [{"product": ""}], [{"nonsense": "x"}], ["string"], {"product": "x"}):
            with self.assertRaises(ValueError):
                cve_watch.validate("x", bad)
        self.assertEqual(cve_watch.validate("x", [{"vendor": "A", "product": ["B", "C"]}]),
                         [{"vendor": ["A"], "product": ["B", "C"]}])


class Severity(unittest.TestCase):
    def test_cna_then_adp_then_words(self):
        s = cve_watch.severity(record("CVE-1", "2026-12-10", cvss=v31(7.5, "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")))
        self.assertEqual((s["severity"], s["score"], s["av"], s["source"]), ("HIGH", 7.5, "L", "CNA"))
        s = cve_watch.severity(record("CVE-1", "2026-12-10", adp=v31(9.8)))
        self.assertEqual((s["severity"], s["av"], s["source"]), ("CRITICAL", "N", "ADP"))
        s = cve_watch.severity(record("CVE-1", "2026-12-10",
                                      other={"type": "Textual description of severity", "content": {"text": "important"}}))
        self.assertEqual((s["severity"], s["score"], s["source"]), ("HIGH", None, "text"))
        s = cve_watch.severity(record("CVE-1", "2026-12-10",
                                      other={"type": "Red Hat severity rating", "content": {"value": "Critical"}}))
        self.assertEqual(s["severity"], "CRITICAL")
        s = cve_watch.severity(record("CVE-1", "2026-12-10", other={"type": "ssvc", "content": {"text": "high"}}))
        self.assertEqual(s["severity"], "UNKNOWN")

    def test_newest_cvss_version_wins(self):
        r = record("CVE-1", "2026-12-10", cvss={"cvssV3_1": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N"},
                                               "cvssV4_0": {"baseScore": 6.9, "baseSeverity": "MEDIUM",
                                                            "vectorString": "CVSS:4.0/AV:A"}})
        s = cve_watch.severity(r)
        self.assertEqual((s["severity"], s["score"], s["av"]), ("MEDIUM", 6.9, "A"))


class Gaps(unittest.TestCase):
    def test_filters(self):
        m = [cve_watch.Matcher(HTTPD)]
        a = [aff("Apache Software Foundation", "Apache HTTP Server")]
        recs = {
            "CVE-NEW": record("CVE-NEW", "2026-12-10", a, title="mod_http2 RCE", adp=v31(9.8)),
            "CVE-TRACKED": record("CVE-TRACKED", "2026-12-10", a, adp=v31(9.8)),
            "CVE-CAND": record("CVE-CAND", "2026-12-10", a, adp=v31(7.5)),
            "CVE-LOW": record("CVE-LOW", "2026-12-10", a, adp=v31(5.3)),
            "CVE-LOCAL": record("CVE-LOCAL", "2026-12-10", a, adp=v31(7.8, "CVSS:3.1/AV:L/AC:L")),
            "CVE-WORDS": record("CVE-WORDS", "2026-12-09", a, other={"type": "x", "content": {"text": "critical"}}),
            "CVE-NONE": record("CVE-NONE", "2026-12-09", a),
            "CVE-OTHER": record("CVE-OTHER", "2026-12-10", [aff("Nobody", "Else")], adp=v31(9.8)),
        }
        skipped = {}
        got = cve_watch.gaps(m, recs, {"CVE-TRACKED"}, {"CVE-CAND": ("c", "not-exploited")}, skipped=skipped)
        self.assertEqual([g["id"] for g in got], ["CVE-NEW", "CVE-WORDS"])
        self.assertEqual(got[0]["summary"], "mod_http2 RCE")
        self.assertEqual((got[1]["score"], got[1]["source"]), (None, "text"))
        self.assertEqual(skipped, {"vector": 1})
        got = cve_watch.gaps(m, recs, set(), {"CVE-CAND": ("c", "x")}, include_candidates=True, unrated=True,
                             any_vector=True)
        self.assertEqual({g["id"] for g in got}, {"CVE-NEW", "CVE-TRACKED", "CVE-CAND", "CVE-LOCAL", "CVE-WORDS", "CVE-NONE"})
        got = cve_watch.gaps(m, recs, set(), {}, min_severity="CRITICAL")
        self.assertEqual({g["id"] for g in got}, {"CVE-NEW", "CVE-TRACKED", "CVE-WORDS"})


def make_zip(records):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for r in records:
            zf.writestr(f"deltaCves/{r['cveMetadata']['cveId']}.json", json.dumps(r))
    return buf.getvalue()


class LoadRecords(unittest.TestCase):
    def test_archives_then_delta_log(self):
        a = [aff("Apache Software Foundation", "Apache HTTP Server")]
        old = record("CVE-OLD", "2026-12-01", a)
        first = record("CVE-A", "2026-12-08", a, title="first version")
        newer = record("CVE-A", "2026-12-08", a, title="updated version")
        rejected = record("CVE-R", "2026-12-08", a, state="REJECTED")
        y_new = record("CVE-Y", "2026-12-10", a)          # yesterday: no archive yet, so from the log
        t_new = record("CVE-T", "2026-12-11", a)
        today_update = record("CVE-A", "2026-12-08", a, title="today's version")
        log = [
            {"fetchTime": "2026-12-11T03:00:00Z", "new": [{"cveId": "CVE-T", "githubLink": "https://x/CVE-T.json"}],
             "updated": [{"cveId": "CVE-A", "githubLink": "https://x/CVE-A.json"},
                         {"cveId": "CVE-OLD", "githubLink": "https://x/CVE-OLD.json"}]},
            {"fetchTime": "2026-12-10T22:00:00Z", "new": [{"cveId": "CVE-Y", "githubLink": "https://x/CVE-Y.json"}]},
            {"fetchTime": "2026-12-09T22:00:00Z", "new": [{"cveId": "CVE-NOT-FETCHED", "githubLink": "https://x/n.json"}]},
        ]
        served = {
            cve_watch.DELTA_ZIP.format(day="2026-12-08"): make_zip([first, rejected, old]),
            cve_watch.DELTA_ZIP.format(day="2026-12-09"): make_zip([newer]),
            cve_watch.DELTA_LOG: json.dumps(log).encode(),
            "https://x/CVE-T.json": json.dumps(t_new).encode(),
            "https://x/CVE-A.json": json.dumps(today_update).encode(),
            "https://x/CVE-Y.json": json.dumps(y_new).encode(),
        }
        asked = []

        def get(url, **kw):
            asked.append(url)
            if url not in served:
                raise fetch.FetchError(f"{url}: 404")
            return served[url]

        recs, errors = cve_watch.load_records(date(2026, 12, 8), date(2026, 12, 11), get)
        self.assertEqual(sorted(recs), ["CVE-A", "CVE-T", "CVE-Y"])
        self.assertEqual(recs["CVE-A"]["containers"]["cna"]["title"], "today's version")
        self.assertEqual(errors, [])                       # yesterday's archive missing is expected
        self.assertNotIn("https://x/n.json", asked)          # 9 December came from its archive
        self.assertNotIn("https://x/CVE-OLD.json", asked)    # updated, but published before the window

    def test_older_missing_archive_is_reported_and_log_failure_is_an_error(self):
        def get(url, **kw):
            raise fetch.FetchError(f"{url}: unreachable")
        recs, errors = cve_watch.load_records(date(2026, 12, 8), date(2026, 12, 11), get)
        self.assertEqual(recs, {})
        self.assertTrue(any("delta log" in e for e in errors))


class Catalog(unittest.TestCase):
    def test_every_component_osv_misses_has_products_and_a_page(self):
        from xenolith import catalog
        from xenolith.advisories import package_purl
        for comp in catalog.load().components.values():
            if package_purl(comp.purl or "") is not None:
                continue
            with self.subTest(comp.id):
                self.assertTrue(comp.cve_products or not comp.cve_watch, "needs cve_products (or cve_watch: false)")
                self.assertTrue((comp.security_page or comp.upstream).startswith("https://"),
                                "needs an https security_page or upstream")


if __name__ == "__main__":
    unittest.main()
