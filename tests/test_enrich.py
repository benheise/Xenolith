"""Enrichment parsing, BOD 26-04 deadlines, method 1.2 and the change log."""

import json
import tempfile
import unittest
from pathlib import Path

from xenolith import bod, history, scoring
from xenolith.sources import enrich


def record(options=None, version="2.0.3", cna_cwe=None, adp_cwe=None, title="CISA ADP Vulnrichment"):
    adp = {"title": title, "providerMetadata": {"shortName": "CISA-ADP"}, "metrics": []}
    if options is not None:
        adp["metrics"].append({"other": {"type": "ssvc", "content": {"role": "CISA Coordinator", "version": version,
                                                                    "options": options, "timestamp": "2026-10-13T19:40:04.830018Z"}}})
    if adp_cwe:
        adp["problemTypes"] = [{"descriptions": [{"type": "CWE", "cweId": adp_cwe}]}]
    cna = {"references": [{"url": "https://vendor.example/advisory", "tags": ["vendor-advisory"]},
                          {"url": "http://insecure.example/x", "tags": ["exploit"]}]}
    if cna_cwe:
        cna["problemTypes"] = [{"descriptions": [{"type": "CWE", "cweId": cna_cwe}]}]
    program = {"title": "CVE Program Container", "providerMetadata": {"shortName": "CVE"},
               "references": [{"url": "https://github.com/x/y/commit/1", "tags": ["patch", "x_transferred"]}]}
    return {"cveMetadata": {"dateUpdated": "2026-10-13T20:00:00Z"}, "containers": {"cna": cna, "adp": [program, adp]}}


class Parse(unittest.TestCase):
    def test_ssvc_from_the_cisa_container(self):
        got = enrich.ssvc(record([{"Exploitation": "active"}, {"Automatable": "no"}, {"Technical Impact": "total"}]))
        self.assertEqual(got, {"e": "active", "a": "no", "i": "total", "v": "2.0.3", "ts": "2026-10-13"})

    def test_unreadable_assessments_are_not_guessed(self):
        self.assertIsNone(enrich.ssvc(record()))                                                    # not assessed
        self.assertIsNone(enrich.ssvc(record([{"Exploitation": "active"}], version="2.0.3")))       # a decision point missing
        full = [{"Exploitation": "none"}, {"Automatable": "yes"}, {"Technical Impact": "partial"}]
        self.assertIsNone(enrich.ssvc(record(full, version="3.0.0")))                               # a tree this code does not know
        self.assertIsNone(enrich.ssvc(record([{"Exploitation": "maybe"}, *full[1:]])))              # a value outside the tree
        other = record(full)
        other["containers"]["adp"][1]["providerMetadata"]["shortName"] = "SOMEONE-ELSE"
        self.assertIsNone(enrich.ssvc(other))                                                       # only CISA's assessment is read

    def test_cwe_and_tagged_references(self):
        rec = record([], cna_cwe="CWE-502", adp_cwe="CWE-20")
        self.assertEqual(enrich.cwes(rec), ["CWE-502", "CWE-20"])                                   # the CNA's first
        self.assertEqual(enrich.references(rec), {"advisory": ["https://vendor.example/advisory"], "patch": ["https://github.com/x/y/commit/1"]})

    def test_a_failed_source_keeps_the_last_good_values(self):
        previous = {"cves": {"CVE-2026-0001": {"ssvc": {"e": "poc", "a": "no", "i": "total", "v": "2.0.3", "ts": "2026-10-01"},
                                               "kev": {"due": "2026-10-20", "action": "Patch."}, "x": {"msf": [{"t": "exploit", "p": "m.rb"}]}}},
                    "sources": {"kev": {"ok": "2026-11-29"}}}
        real = enrich.fetch.get_json, enrich.fetch.get_text, enrich.fetch.get
        def refuse(*a, **k):
            raise enrich.fetch.FetchError("403")
        enrich.fetch.get_json = enrich.fetch.get_text = enrich.fetch.get = refuse
        try:
            out = enrich.run(["CVE-2026-0001"], previous, "2026-11-30", records={})
        finally:
            enrich.fetch.get_json, enrich.fetch.get_text, enrich.fetch.get = real
        row = out["cves"]["CVE-2026-0001"]
        self.assertEqual(row["ssvc"]["e"], "poc")
        self.assertEqual(row["kev"]["due"], "2026-10-20")
        self.assertEqual(row["x"]["msf"][0]["p"], "m.rb")
        self.assertEqual(out["sources"]["kev"], {"ok": "2026-11-29", "failed": "2026-11-30",
                                                 "error": "www.cisa.gov: 403; raw.githubusercontent.com: 403"})

    def test_skipping_sightings_keeps_recent_counts(self):
        previous = {"cves": {"CVE-2026-0001": {"sight": {"checked": "2026-11-28", "n": 5, "x": 0, "x30": 0}},
                             "CVE-2026-0002": {"sight": {"checked": "2026-11-20", "n": 9, "x": 0, "x30": 0}}},
                    "sources": {"circl": {"ok": "2026-11-28"}}}
        real = enrich.fetch.get_json, enrich.fetch.get_text, enrich.fetch.get
        def refuse(*a, **k):
            raise enrich.fetch.FetchError("403")
        enrich.fetch.get_json = enrich.fetch.get_text = enrich.fetch.get = refuse
        try:
            out = enrich.run(["CVE-2026-0001", "CVE-2026-0002"], previous, "2026-11-30", records={}, watch=[])
        finally:
            enrich.fetch.get_json, enrich.fetch.get_text, enrich.fetch.get = real
        self.assertEqual(out["cves"]["CVE-2026-0001"]["sight"]["n"], 5)        # under a week old: kept
        self.assertNotIn("sight", out["cves"]["CVE-2026-0002"])                 # ten days old: dropped
        self.assertEqual(out["sources"]["circl"], {"ok": "2026-11-28"})         # no lookup, so no new date


class Deadlines(unittest.TestCase):
    def test_table_rows(self):
        self.assertEqual(len(bod.TABLE), 16)
        self.assertEqual(bod.deadlines(True, "yes", "total"), {"x": [3, True], "n": [3, True]})
        self.assertEqual(bod.deadlines(True, "no", "total"), {"x": [3, True], "n": [14, False]})
        self.assertEqual(bod.deadlines(True, "no", "partial"), {"x": [14, False], "n": [14, False]})
        self.assertEqual(bod.deadlines(False, "yes", "total"), {"x": [3, False], "n": [60, False]})
        self.assertEqual(bod.deadlines(False, "no", "partial"), {"x": [60, False], "n": [bod.UPGRADE, False]})

    def test_no_default_when_cisa_has_not_assessed(self):
        self.assertIsNone(bod.deadlines(True, None, None))
        self.assertIsNone(bod.deadlines(False, "yes", None))


class Method12(unittest.TestCase):
    common = dict(today="2026-11-30", published="2026-11-20", cvss=8.0, products=10)

    def test_severity_uses_cisa_answers_when_present(self):
        none = scoring.score(**self.common)
        self.assertEqual(none["s"], 12.0)                                                           # CVSS alone: 15 x 0.8
        low = scoring.score(**self.common, ssvc={"e": "none", "a": "no", "i": "partial"})
        high = scoring.score(**self.common, ssvc={"e": "none", "a": "yes", "i": "total"})
        self.assertEqual((low["s"], high["s"]), (7.2, 13.2))                                        # 9 x 0.8, then +3 +3
        self.assertEqual(scoring.score(**self.common, ssvc={"e": "none", "a": "yes", "i": "total"}, method="1.1")["s"], 12.0)

    def test_assertion_of_exploitation_outside_kev(self):
        # method 1.2 capped these at the estimate maximum; 1.3 counts them as confirmations (see test_scoring.Method13)
        s = scoring.score(**self.common, ssvc={"e": "active", "a": "no", "i": "total", "ts": "2026-11-25"}, method="1.2")
        self.assertEqual((s["basis"], s["x"], s["devk"]), ("ssvc", scoring.NOT_KEV_MAX, "ssvc"))
        s = scoring.score(**self.common, listed="2026-11-28", method="1.2")
        self.assertEqual((s["basis"], s["x"], s["dev"]), ("euvd", scoring.NOT_KEV_MAX, "2026-11-28"))
        poc = scoring.score(**self.common, ssvc={"e": "poc", "a": "no", "i": "total"})
        self.assertEqual(poc["x"], 0)                                                               # a public PoC is a flag, not points
        self.assertLess(s["x"], scoring.KEV_POINTS)


class ChangeLog(unittest.TestCase):
    old = {"e": 0.02, "sc": {"t": 50}, "ssvc": {"e": "none", "a": "no", "i": "total", "ts": "2026-10-08"},
           "bod": {"x": [14, False], "n": [0, False]}, "cvss": {"score": 8.1}}
    new = {"e": 0.3, "k": "2026-10-13", "sc": {"t": 78}, "ssvc": {"e": "active", "a": "no", "i": "total", "ts": "2026-10-13"},
           "bod": {"x": [3, True], "n": [14, False]}, "cvss": {"score": 8.1}, "xp": {"msf": []}}

    def test_diff_names_what_moved(self):
        text = [t for _, t in history.diff(self.old, self.new)]
        self.assertIn("Added to CISA KEV (2026-10-13)", text)
        self.assertIn("CISA exploitation assessment: no known exploitation → exploited in the wild", text)
        self.assertIn("Federal deadline (BOD 26-04): internet-facing 14 days → 3 days and forensic triage; internal next system upgrade → 14 days", text)
        self.assertIn("Metasploit module published", text)
        self.assertIn("EPSS rose from 2.00% to 30.0%", text)                                        # a move of ten points or more, as a probability
        self.assertIn("Threat score band: Medium → Critical (78)", text)
        self.assertEqual(history.diff(self.new, self.new), [])

    def test_first_run_seeds_and_reruns_do_not_repeat(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "history" / "changes.jsonl"
            self.assertEqual(history.update(path, {"CVE-1": self.old}, {"CVE-1": self.new}, "2026-10-13"), [])     # first run: log created, nothing claimed
            log = history.update(path, {"CVE-1": self.old}, {"CVE-1": self.new}, "2026-10-14")
            self.assertEqual(len(log), 6)
            self.assertEqual(len(history.update(path, {"CVE-1": self.old}, {"CVE-1": self.new}, "2026-10-14")), 6)  # same day, same facts
            self.assertEqual(len(path.read_text(encoding="utf-8").splitlines()), 6)
            self.assertEqual(history.per_cve(log)["CVE-1"][0][0], "2026-10-14")
            quiet = history.update(path, {"CVE-2": self.old}, {"CVE-2": self.new}, "2026-10-15", same_method=False)
            self.assertNotIn("score", {e["kind"] for e in quiet if e["cve"] == "CVE-2"})                             # a method change is not an event


class Tree(unittest.TestCase):
    def test_cisa_coordinator_tree(self):
        from collections import Counter
        from xenolith import ssvc_tree
        self.assertEqual(len(ssvc_tree.TREE), 12)                                      # 12 combinations x 3 mission levels = 36 rows
        self.assertEqual(Counter(d for row in ssvc_tree.TREE.values() for d in row), {"Track": 18, "Attend": 10, "Track*": 4, "Act": 4})
        self.assertEqual(ssvc_tree.outcomes({"e": "active", "a": "yes", "i": "total"}), ["Attend", "Act", "Act"])
        self.assertEqual(ssvc_tree.outcomes({"e": "none", "a": "no", "i": "partial"}), ["Track", "Track", "Track"])
        self.assertTrue(all("Act" not in row for (e, _, _), row in ssvc_tree.TREE.items() if e != "active"))   # Act needs active exploitation
        self.assertIsNone(ssvc_tree.outcomes(None))


class Vex(unittest.TestCase):
    def test_statements_become_cyclonedx_vex(self):
        from types import SimpleNamespace
        from xenolith import build
        cat = SimpleNamespace(components={"lib": SimpleNamespace(id="lib", name="Lib")})
        rows = [{"component": "lib", "product_key": "acme/app", "product": "App", "supplier": "Acme", "cves": {"CVE-2026-1": "fixed", "CVE-2026-2": "unknown"},
                 "source_url": "https://acme.example/adv", "updated": "2026-11-20", "version": "fixed: 2.1"},
                {"component": "lib", "product_key": "acme/box", "product": "Box", "supplier": "Acme", "cves": {"CVE-2026-1": "fixed"},
                 "source_url": "https://acme.example/adv", "updated": "2026-11-22"},
                {"component": "lib", "product_key": "beta/tool", "product": "Tool", "cves": {"CVE-2026-1": "absent"}, "source_url": "https://beta.example/x", "updated": "2026-11-21"}]
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(build.write_vex(Path(d), cat, rows, "2026-12-01"), 1)
            doc = json.loads((Path(d) / "vex" / "lib.cdx.json").read_text(encoding="utf-8"))
        self.assertEqual((doc["bomFormat"], doc["specVersion"]), ("CycloneDX", "1.6"))
        self.assertEqual([c["bom-ref"] for c in doc["components"]], ["product:acme/app", "product:acme/box", "product:beta/tool"])
        fixed, absent = sorted(doc["vulnerabilities"], key=lambda v: v["analysis"]["state"], reverse=True)
        self.assertEqual((fixed["analysis"]["state"], [a["ref"] for a in fixed["affects"]]), ("resolved", ["product:acme/app", "product:acme/box"]))
        self.assertEqual(fixed["analysis"]["lastUpdated"], "2026-11-22T00:00:00Z")
        self.assertEqual((absent["analysis"]["state"], absent["analysis"]["justification"]), ("not_affected", "code_not_present"))
        self.assertEqual(len(doc["vulnerabilities"]), 2)                                 # "unknown" is not a VEX statement


class Sightings(unittest.TestCase):
    def test_counts_only_and_source_labels(self):
        pages = {"": {"metadata": {"count": 50}, "data": [{}]},
                 "&type=exploited": {"metadata": {"count": 7}, "data": [{"creation_timestamp": "2026-11-29T00:00:00+00:00", "source": "The Shadowserver (honeypot/exploited-vulnerabilities) - (2026-11-29)", "content": "text that is not kept"}]},
                 "&type=exploited&date_from=2026-10-31": {"metadata": {"count": 2}, "data": []}}
        real, pause = enrich.fetch.get_json, enrich.CIRCL_PAUSE
        enrich.fetch.get_json = lambda url, **k: pages[url.split("per_page=1")[1]]
        enrich.CIRCL_PAUSE = 0
        try:
            got = enrich.sightings(["CVE-2026-1"], "2026-11-30")
        finally:
            enrich.fetch.get_json, enrich.CIRCL_PAUSE = real, pause
        self.assertEqual(got, {"CVE-2026-1": {"checked": "2026-11-30", "n": 50, "x": 7, "last": "2026-11-29", "src": "Shadowserver honeypots", "x30": 2}})
        self.assertEqual(enrich._sighting_source("https://bsky.app/profile/x"), "bsky.app")
        self.assertEqual(enrich._sighting_source("Telegram/abc"), "Telegram")


if __name__ == "__main__":
    unittest.main()
