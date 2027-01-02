import json
import sys
import tempfile
import unittest
from itertools import chain, repeat
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from xenolith import build, catalog  # noqa: E402
from xenolith.model import make_assertion, product_key, verdict, write_ndjson  # noqa: E402
from xenolith.sources import community, csaf, ncsc_markdown  # noqa: E402

SCHEMA = json.loads((ROOT / "schema" / "assertion.schema.json").read_text())
STATUS_ENUM = set(SCHEMA["$defs"]["status"]["enum"])


def check_schema(t: unittest.TestCase, a: dict) -> None:
    for field in SCHEMA["required"]:
        t.assertIn(field, a)
    t.assertTrue(set(a) <= set(SCHEMA["properties"]), set(a) - set(SCHEMA["properties"]))
    t.assertIn(a["verdict"], STATUS_ENUM)
    for st in a["cves"].values():
        t.assertIn(st, STATUS_ENUM)
    t.assertIn(a["evidence"], SCHEMA["properties"]["evidence"]["enum"])
    t.assertRegex(a["product_key"], SCHEMA["properties"]["product_key"]["pattern"])


class CatalogTest(unittest.TestCase):
    def test_catalog_loads_and_cves_are_unique(self):
        cat = catalog.load()
        self.assertIn("php", cat.components)
        self.assertEqual(cat.cve_to_component["CVE-2026-111497"], "brotli")
        self.assertEqual(cat.cve_to_component["CVE-2021-4104"], "log4j-1")
        self.assertTrue(set(cat.sources) >= {"csaf", "community", "ncsc-nl-php2shell"})


class ModelTest(unittest.TestCase):
    def test_verdict_priority(self):
        self.assertEqual(verdict(["fixed", "affected"]), "affected")
        self.assertEqual(verdict(["not_affected", "fixed"]), "fixed")
        self.assertEqual(verdict([]), "unknown")

    def test_product_key(self):
        self.assertEqual(product_key("Café Systems GmbH", "Gateway OS 7.x"), "cafe-systems/gateway-os-7-x")

    def test_identity_merges_variants(self):
        same = [("Palo Alto Networks, Inc.", "PAN-OS"), ("Palo Alto", "PAN-OS Software"), ("palo alto networks", "Palo Alto Networks PAN-OS")]
        self.assertEqual({product_key(s, p) for s, p in same}, {"palo-alto-networks/pan-os"})
        self.assertEqual(product_key("Ivanti", "Pulse Connect Secure"), product_key("Ivanti", "Ivanti Connect Secure"))
        self.assertEqual(product_key("Cisco Systems, Inc.", "Cisco Adaptive Security Appliance (ASA) Software"),
                         "cisco/adaptive-security-appliance")
        self.assertEqual(product_key("Zoom", "Zoom"), "zoom/zoom")   # never strip a product down to nothing

    def test_make_assertion_rejects_bad_status(self):
        with self.assertRaises(ValueError):
            make_assertion(component="php", supplier="A", product="B", cves={"CVE-2026-109618": "broken"},
                           evidence="tracker", source="x", source_url="https://x", updated="2026-01-01")


class NcscMarkdownTest(unittest.TestCase):
    TABLE = """# List
| Supplier | Product | Version (see Status) | Status CVE-2021-4104 | Status CVE-2021-44228 | Notes | Links |
|:---------|:--------|:--------------------:|:----:|:----:|:------|------:|
|Acme|Widget Server|2.1|Not vuln|Fix|Upgrade to 2.2<br>see advisory|[source](<https://acme.example/sa-1>)|
|Acme|Widget \\| Pro||||Contact vendor||
"""

    def test_parse_and_split_by_component(self):
        cat = catalog.load()
        with tempfile.TemporaryDirectory() as d:
            sw = Path(d) / "software"
            sw.mkdir()
            (sw / "software_list_a.md").write_text(self.TABLE, encoding="utf-8")
            rows, stats = ncsc_markdown.ingest(Path(d), source_id="ncsc-nl-log4shell", repo_url="https://github.com/x/y",
                                               default_component="log4j-core", catalog=cat, as_of="2022-06-15")
        self.assertEqual(stats["rows"], 2)
        by = {(a["product"], a["component"]): a for a in rows}
        self.assertEqual(by[("Widget Server", "log4j-core")]["verdict"], "fixed")
        self.assertTrue(by[("Widget Server", "log4j-core")]["contains"])
        self.assertEqual(by[("Widget Server", "log4j-1")]["verdict"], "not_affected")
        self.assertEqual(by[("Widget Server", "log4j-core")]["references"], ["https://acme.example/sa-1"])
        self.assertEqual(by[("Widget | Pro", "log4j-core")]["verdict"], "unknown")
        for a in rows:
            check_schema(self, a)


class CsafTest(unittest.TestCase):
    DOC = {
        "document": {"publisher": {"name": "Acme PSIRT"}, "title": "Brotli in Acme products",
                     "tracking": {"current_release_date": "2026-10-30T10:00:00Z"}},
        "product_tree": {
            "branches": [{"category": "vendor", "name": "Acme", "branches": [
                {"category": "product_name", "name": "Gateway OS", "branches": [
                    {"category": "product_version", "name": "7.2.9", "product": {"product_id": "GW-729", "name": "Acme Gateway OS 7.2.9"}},
                    {"category": "product_version", "name": "7.2.10", "product": {"product_id": "GW-7210", "name": "Acme Gateway OS 7.2.10"}},
                ]},
                {"category": "product_name", "name": "Badge Reader", "product": {"product_id": "BR", "name": "Acme Badge Reader"}},
                {"category": "product_name", "name": "Console", "product": {"product_id": "CON", "name": "Acme Console"}},
            ]}],
        },
        "vulnerabilities": [
            {"cve": "CVE-2026-111497",
             "product_status": {"known_affected": ["GW-729", "CON"], "fixed": ["GW-7210"], "known_not_affected": ["BR"]},
             "remediations": [{"category": "workaround", "details": "Turn off response compression.", "product_ids": ["CON"]}],
             "flags": [{"label": "component_not_present", "product_ids": ["BR"]}]},
            {"cve": "CVE-2099-0001", "product_status": {"known_affected": ["GW-729"]}},
        ],
    }

    def test_parse_advisory(self):
        cat = catalog.load()
        rows, cves = csaf.parse_advisory(self.DOC, "https://acme.example/csaf/a.json", cat.cve_to_component, "Acme")
        self.assertEqual(cves, ["CVE-2026-111497", "CVE-2099-0001"])
        by = {a["product"]: a for a in rows}
        self.assertEqual(set(by), {"Gateway OS", "Badge Reader", "Console"})
        self.assertEqual(by["Gateway OS"]["verdict"], "fixed")          # a fixed version exists
        self.assertIn("7.2.10", by["Gateway OS"]["version"])
        self.assertEqual(by["Console"]["verdict"], "workaround")
        self.assertEqual(by["Badge Reader"]["verdict"], "absent")
        self.assertIs(by["Badge Reader"]["contains"], False)
        self.assertEqual(by["Gateway OS"]["updated"], "2026-10-30")
        for a in rows:
            check_schema(self, a)

    def test_an_odd_file_or_list_costs_only_itself(self):
        """What the last crawl stored from it stays, the other files and vendors are read, and the next crawl asks again."""
        urls = [f"https://acme.example/csaf/{n}.json" for n in "ab"]
        answers = {"https://acme.example/meta.json": {}, "https://odd.example/meta.json": {}, **{u: self.DOC for u in urls}}
        lines, config = [], "providers:\n" + "".join(f"  - {{name: {n}, metadata: 'https://{n.lower()}.example/meta.json'}}\n" for n in ("Odd", "Acme"))
        saved = csaf.fetch.get_json, csaf.list_documents
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "providers.yaml").write_text(config, encoding="utf-8")

            def crawl(release):
                csaf.fetch.get_json = lambda url, **_: answers[url]
                csaf.list_documents = lambda meta, unread=None, log=None: [(u, release) for u in urls] if meta is answers["https://acme.example/meta.json"] else [][0]
                results = csaf.crawl(Path(d) / "providers.yaml", catalog=catalog.load(), data_dir=Path(d), discover=False, log=lines.append)
                rows = [json.loads(line) for line in (Path(d) / "assertions" / "csaf" / "acme.ndjson").read_text().splitlines()]
                return results, sorted({a["source_url"] for a in rows}), json.loads((Path(d) / "state" / "csaf" / "acme.json").read_text())
            try:
                (odd, acme), stored, _ = crawl("1")
                self.assertIn("IndexError", odd["error"])
                self.assertEqual((acme["fetched"], acme["errors"], stored), (2, 0, urls))
                answers[urls[0]] = {**self.DOC, "vulnerabilities": "none"}
                (_, acme), stored, state = crawl("2")
            finally:
                csaf.fetch.get_json, csaf.list_documents = saved
        self.assertEqual((acme["fetched"], acme["errors"], stored), (1, 1, urls))
        self.assertEqual([state[u]["r"] for u in urls], ["1", "2"])
        self.assertTrue(any(urls[0] in line for line in lines), lines)

    def _crawler(self, folder, web, names=("Acme",)):
        """crawl(listed URLs, release) for vendors on servers made of a dict: (results, URLs with rows, URLs asked for)."""
        (Path(folder) / "providers.yaml").write_text("providers:\n" + "".join(f"  - {{name: {n}, metadata: 'https://{n.lower()}.csaf.example/meta.json'}}\n" for n in names), encoding="utf-8")
        asked, watched = [], catalog.load()

        def get_json(url, **_):
            asked.append(url)
            if isinstance(web.get(url), Exception):
                raise web[url]
            return web.get(url, {})
        saved = csaf.fetch.get_json, csaf.list_documents
        self.addCleanup(lambda: (setattr(csaf.fetch, "get_json", saved[0]), setattr(csaf, "list_documents", saved[1])))

        def crawl(listed, release="1", unreadable=(), **more):
            asked.clear()
            csaf.fetch.get_json = get_json
            csaf.list_documents = lambda meta, unread=None, log=None: unread.extend(unreadable) or [(u, release) for u in listed]
            results = csaf.crawl(Path(folder) / "providers.yaml", catalog=watched, data_dir=Path(folder), discover=False, log=lambda *_: None, **more)
            store = Path(folder) / "assertions" / "csaf" / "acme.ndjson"
            return results, sorted({json.loads(line)["source_url"][-6:-5] for line in store.read_text().splitlines()}) if store.exists() else [], sorted(u[-6:-5] for u in asked if "/csaf/" in u)
        return crawl

    def test_an_answer_that_is_no_advisory_takes_nothing_away(self):
        urls = [f"https://acme.csaf.example/csaf/{n}.json" for n in "ab"]
        for answer in ({}, {"error": "rate limit exceeded"}, []):
            with tempfile.TemporaryDirectory() as d, self.subTest(answer=answer):
                web = {u: self.DOC for u in urls}
                crawl = self._crawler(d, web)
                self.assertEqual(crawl(urls)[1:], (["a", "b"], ["a", "b"]))
                web[urls[0]] = answer
                (stats,), stored, _ = crawl(urls, "2")
                self.assertEqual((stats["fetched"], stats["errors"], stored), (1, 1, ["a", "b"]))
                web[urls[0]] = self.DOC
                self.assertEqual(crawl(urls, "2")[1:], (["a", "b"], ["a"]))                 # asked for again, the next day

    def test_a_provider_with_a_run_of_its_own_is_read_when_it_is_named(self):
        with tempfile.TemporaryDirectory() as d:
            crawl = self._crawler(d, {}, names=("Acme", "Beta"))
            config = Path(d) / "providers.yaml"
            config.write_text(config.read_text().replace("name: Beta,", "name: Beta, apart: true,"))
            self.assertEqual([r["provider"] for r in crawl([])[0]], ["Acme"])
            self.assertEqual([r["provider"] for r in crawl([], only=["Beta"])[0]], ["Beta"])

    def test_a_provider_with_a_run_of_its_own_isnt_read_under_an_aggregators_address(self):
        found = [{"name": n, "metadata": m} for n, m in (("Beta Inc.", "https://www.beta.example/.well-known/csaf/provider-metadata.json"), ("Gamma", "https://gamma.example/meta.json"))]
        with tempfile.TemporaryDirectory() as d, mock.patch.object(csaf, "discover_providers", lambda _: found):
            config = Path(d) / "providers.yaml"
            config.write_text("discover_from_aggregators: [https://a.example/]\nproviders:\n  - {name: Beta, metadata: 'https://csaf.beta.example/meta.json', apart: true}\n")
            self.assertEqual([p["name"] for p in csaf.load_providers(config)], ["Beta", "Gamma"])
            config.write_text(config.read_text().replace(", apart: true", ""))
            self.assertEqual([p["name"] for p in csaf.load_providers(config)], ["Beta", "Beta Inc.", "Gamma"])

    def test_an_advisory_is_read_again_although_its_date_is_the_same(self):
        """And nothing else is asked for: neither one that is new, nor another provider."""
        urls = [f"https://acme.csaf.example/csaf/{n}.json" for n in "abc"]
        with tempfile.TemporaryDirectory() as d:
            web = {u: self.DOC for u in urls}
            crawl = self._crawler(d, web, names=("Beta", "Acme"))
            crawl(urls[:2])
            results, stored, asked = crawl(urls, again={urls[0], "https://elsewhere.example/a.json"})
            self.assertEqual(([r["provider"] for r in results], stored, asked), (["Beta", "Acme"], ["a", "b"], ["a", "a"]))
            Path(d, "state", "csaf", "beta.json").unlink()
            results, stored, asked = crawl(urls, again={urls[0]})
            self.assertEqual(([r["provider"] for r in results], stored, asked), (["Acme"], ["a", "b"], ["a"]))
            self.assertEqual(crawl(urls)[1:], (["a", "b", "c"], ["a", "b", "c", "c"]))

    def test_a_withdrawn_advisory_takes_its_rows_along(self):
        urls = [f"https://acme.csaf.example/csaf/{n}.json" for n in "abcdefghi"]
        with tempfile.TemporaryDirectory() as d:
            crawl = self._crawler(d, {u: self.DOC for u in urls})
            self.assertEqual(crawl(urls)[1], [*"abcdefghi"])
            self.assertEqual(crawl(urls[1:], unreadable=["a folder"])[1], [*"abcdefghi"])
            self.assertEqual(crawl(urls[1:])[1], [*"bcdefghi"])
            (result,), rows = crawl(urls[5:])[:2]
            self.assertEqual(rows, [*"bcdefghi"])                                             # four at once: more likely a list cut short
            self.assertIn("4 of 8 stored advisories are no longer in its list", result["held"][0])
            self.assertEqual(crawl(urls)[1:], ([*"abcdefghi"], ["a"]))                       # it is back
            self.assertEqual(crawl(urls[5:], accept=True)[1], [*"fghi"])                     # somebody has looked

    def test_advisories_that_lose_every_statement_at_once_are_not_believed(self):
        """Their maker keeps the statements elsewhere now. Those of a CVE that has left the watchlist go without a word."""
        urls = [f"https://acme.csaf.example/csaf/{n}.json" for n in "abcdefgh"]
        with tempfile.TemporaryDirectory() as d:
            web = {u: self.DOC for u in urls}
            crawl, store, state = self._crawler(d, web), Path(d) / "assertions" / "csaf" / "acme.ndjson", Path(d) / "state" / "csaf" / "acme.json"
            crawl(urls)
            web.update(dict.fromkeys(urls[:3], {**self.DOC, "vulnerabilities": []}))
            (result,), rows, _ = crawl(urls, "2")
            self.assertEqual((result.get("held"), rows), (None, [*"defgh"]))
            web.update(dict.fromkeys(urls[3:7], {**self.DOC, "vulnerabilities": []}))
            (result,), rows, _ = crawl(urls, "3")
            self.assertEqual(rows, [*"defgh"])
            self.assertTrue(result["held"][0].startswith("Acme: 4 advisories have no statement any more; "), result)
            self.assertEqual(crawl(urls, "3", only=["Acme"], accept=True)[1], ["h"])
            web.update({u: self.DOC for u in urls})
            crawl(urls, "4")
            for file in (store, state):
                file.write_text(file.read_text().replace("CVE-2026-111497", "CVE-1999-0001"))
            web.update(dict.fromkeys(urls, json.loads(json.dumps(self.DOC).replace("CVE-2026-111497", "CVE-1999-0001"))))
            (result,), rows, asked = crawl(urls, "4")
            self.assertEqual((result.get("error"), rows, asked), (None, [], [*"abcdefgh"]))

    def test_a_crawl_ends_in_time_and_leaves_a_silent_site_alone(self):
        url = "https://acme.csaf.example/csaf/a.json"
        with tempfile.TemporaryDirectory() as d:
            web = {url: self.DOC, "https://beta.csaf.example/meta.json": csaf.fetch.NoAnswer("timed out")}
            crawl = self._crawler(d, web, ("Beta", "Acme", "Gamma"))
            beta, acme, gamma = crawl([url])[0]
            self.assertIn("timed out", beta["error"])
            self.assertEqual([acme["error"], gamma["error"]], ["csaf.example did not answer"] * 2)
            web["https://beta.csaf.example/meta.json"] = {}
            clock = iter([0, *[61] * 9])
            saved, csaf.time.monotonic = csaf.time.monotonic, lambda: next(clock)
            try:
                results = crawl([url], minutes=1)[0]
            finally:
                csaf.time.monotonic = saved
            self.assertEqual([r["error"] for r in results], ["this run had no time left for it"] * 3)
            self.assertEqual([r["error"] for r in crawl([url], minutes=0)[0]], ["this run had no time left for it"] * 3)

    def test_a_provider_of_which_nothing_could_be_read_was_not_read(self):
        """Its list, or every file: the run that reads only Microsoft's would end green otherwise."""
        urls = [f"https://acme.csaf.example/csaf/{n}.json" for n in "abcde"]
        with tempfile.TemporaryDirectory() as d, mock.patch.object(csaf.fetch, "SLOWLY", {"acme.csaf.example": 30}):
            web = {u: self.DOC for u in urls}
            crawl = self._crawler(d, web)
            self.assertEqual(crawl(urls)[1], [*"abcde"])
            self.assertEqual(crawl([], unreadable=["changes.csv: HTTP 403"])[:2], ([{"provider": "Acme", "error": "changes.csv: HTTP 403"}], [*"abcde"]))
            self.assertEqual(crawl([])[:2], ([{"provider": "Acme", "error": "lists no advisories, where 5 were read before"}], [*"abcde"]))
            refused = csaf.fetch.FetchError("HTTP 403")
            web.update({u: refused for u in urls[:3]})                                         # a slow site is left alone after three
            (result,), rows, asked = crawl(urls, "2")
            self.assertEqual((rows, asked), ([*"abcde"], [*"abc"]))
            self.assertEqual(result, {"provider": "Acme", "error": "csaf.example answers with errors: 5 documents wait for the next run"})
            (result,), rows, asked = crawl(urls, "2")                                          # they come last the next day
            self.assertEqual((result["fetched"], result["errors"], rows), (2, 3, [*"abcde"]))

    def test_a_file_that_always_fails_is_not_the_site(self):
        """On a quiet night the broken ones are all that is asked for. Until another file comes through, nobody knows that it isn't the site."""
        urls = [f"https://acme.csaf.example/csaf/{n}.json" for n in "abc"]
        with tempfile.TemporaryDirectory() as d, mock.patch.object(csaf.fetch, "SLOWLY", {"acme.csaf.example": 30}):
            web = {urls[0]: self.DOC, **dict.fromkeys(urls[1:], csaf.fetch.FetchError("HTTP 500"))}
            crawl = self._crawler(d, web)
            said = {"provider": "Acme", "error": "csaf.example answers with errors: 1 documents wait for the next run"}
            self.assertEqual([crawl(urls[1:2])[0] for _ in range(2)], [[said]] * 2)
            (result,), *_ = crawl(urls)
            self.assertEqual((result["fetched"], result["errors"]), (1, 2))
            for _ in range(2):
                (result,), _, asked = crawl(urls)
                self.assertEqual((result.get("error"), result["fetched"], result["errors"], asked), (None, 0, 2, ["b", "c"]))
            web[urls[0]] = csaf.fetch.FetchError("HTTP 403")
            self.assertEqual(crawl(urls, "2")[0][0]["error"], "csaf.example answers with errors: 3 documents wait for the next run")

    def test_a_file_that_isnt_there_is_not_the_site(self):
        """The one new advisory of the night, listed before it is up: that takes no other night's news and no week's warning."""
        urls = [f"https://acme.csaf.example/csaf/{n}.json" for n in "ab"]
        with tempfile.TemporaryDirectory() as d:
            web = {urls[0]: self.DOC}
            crawl = self._crawler(d, web)
            crawl(urls[:1])
            for code, error in ((404, None), (410, None), (503, "csaf.example answers with errors: 1 documents wait for the next run")):
                with self.subTest(code=code), mock.patch.object(csaf.fetch.FetchError, "code", code):
                    web[urls[1]] = csaf.fetch.FetchError(f"HTTP {code}")
                    (result,), rows, asked = crawl(urls)
                    self.assertEqual((result.get("error"), rows, asked), (error, ["a"], ["b"]))
                    place = Path(d) / "state" / "csaf" / "acme.json"
                    place.write_text(json.dumps({u: st for u, st in json.loads(place.read_text()).items() if u != urls[1]}))        # as on its first night

    def test_a_provider_that_has_not_answered_for_a_week_is_one_for_a_person(self):
        """Red Hat's list and Amazon's, for example, which the feeds of every CVE read elsewhere."""
        url = "https://acme.csaf.example/csaf/a.json"
        with tempfile.TemporaryDirectory() as d:
            web = {url: self.DOC, "https://beta.csaf.example/meta.json": csaf.fetch.FetchError("HTTP 404")}
            crawl, days = self._crawler(d, web, ("Acme", "Beta")), iter(range(1, 32))

            class Clock(csaf.datetime):
                @classmethod
                def now(cls, tz=None):
                    return cls(2026, 12, next(days), 7, tzinfo=tz)
            unread = lambda: json.loads((Path(d) / "state" / "unread.json").read_text())
            with mock.patch.object(csaf, "datetime", Clock):
                nights = [crawl([url])[0][1] for _ in range(9)]
                self.assertEqual((unread(), [night.get("held") for night in nights]), ({"Beta": "2026-12-01"}, [None] * 7 + [["Beta: not read any more since 2026-12-01: HTTP 404"]] * 2))
                web["https://beta.csaf.example/meta.json"] = {}
                crawl([url], again={"https://elsewhere.example/a.json"})                      # nobody was asked
                self.assertEqual(unread(), {"Beta": "2026-12-01"})
                self.assertNotIn("error", crawl([url])[0][1])
                self.assertEqual(unread(), {})

    def test_a_provider_whose_news_is_not_believed_is_not_read_until_somebody_has_looked(self):
        """The others are. With its time cut short, or a lot of other news, the odd advisories would come in one after the other."""
        urls = [f"https://acme.csaf.example/csaf/{n}.json" for n in "abcdefghijkl"]
        said = lambda status: {**self.DOC, "vulnerabilities": [{"cve": "CVE-2026-111497", "product_status": {status: ["CSAFPID-1"]}}]}
        with tempfile.TemporaryDirectory() as d:
            web = {u: said("known_affected") for u in urls}
            crawl, place = self._crawler(d, web, ("Acme", "Beta")), Path(d) / "state" / "csaf" / "acme.json"
            verdicts = lambda: {json.loads(line)["verdict"] for line in (Path(d) / "assertions" / "csaf" / "acme.ndjson").read_text().splitlines()}
            crawl(urls)
            before = json.loads(place.read_text())
            web.update({u: said("fixed") for u in urls})
            why, look = "12 of 12 advisories have another answer at once than before", 'the stored rows are kept until somebody has looked (`csaf --accept --only "Acme"` takes the news in)'
            (acme, beta), rows, asked = crawl(urls, "2")
            self.assertEqual((acme["held"], len(beta["held"]), verdicts(), len(rows), len(asked)), ([f"Acme: {why}; {look}"], 1, {"affected"}, 12, 24))
            (beta,), _, asked = crawl(urls, "2", only=["Beta"], accept=True)
            self.assertEqual((beta["fetched"], "error" in beta, verdicts()), (12, False, {"affected"}))
            after = json.loads(place.read_text())
            since = after.pop("held").pop("since")
            self.assertEqual((after, json.loads(place.read_text())["held"]), (before, {"since": since, "why": why}))
            told = f"held back since {since}: {why}; {look}"
            for more in ({}, {"max_fetch": 3}, {"minutes": 0}):
                results, rows, asked = crawl(urls, "2", **more)
                acme, beta = sorted(results, key=lambda r: r["provider"])
                self.assertEqual((acme, "held" in beta, len(rows), asked), ({"provider": "Acme", "error": told, "held": [f"Acme: {told}"]}, False, 12, []))
                self.assertEqual(json.loads(place.read_text()), {**before, "held": {"since": since, "why": why}})
            for more in ({"accept": True}, {"full": True}):                                                   # somebody means the others
                self.assertIn(told, [r.get("error") for r in crawl(urls, "2", **more)[0]])
            self.assertEqual([r["provider"] for r in crawl(urls, again={urls[0]})[0]], ["Beta"])              # which lists the same one here
            self.assertFalse((Path(d) / "state" / "unread.json").exists() and "Acme" in (Path(d) / "state" / "unread.json").read_text())
            web["https://acme.csaf.example/meta.json"] = csaf.fetch.FetchError("HTTP 503")
            self.assertIn("HTTP 503", crawl(urls, "2", only=["Acme"], accept=True)[0][0]["error"])             # it could not be read: the mark stays
            self.assertEqual(json.loads(place.read_text()), {**before, "held": {"since": since, "why": why}})
            web["https://acme.csaf.example/meta.json"] = {}
            web.update(dict.fromkeys(urls, csaf.fetch.Busy("HTTP 429")))                                       # nor when its files could not
            self.assertIn("asked for fewer requests", crawl(urls, "2", only=["Acme"], accept=True)[0][0]["error"])
            self.assertEqual(json.loads(place.read_text()), {**before, "held": {"since": since, "why": why}})
            web.update({u: said("fixed") for u in urls})
            with mock.patch.object(csaf.time, "monotonic", mock.Mock(side_effect=chain([0, 0], repeat(61)))):  # nor when the list took all the time
                (acme,), *_ = crawl(urls, "2", only=["Acme"], accept=True, minutes=1)
            self.assertEqual((acme.get("error"), acme["remaining"], json.loads(place.read_text())), (None, 12, {**before, "held": {"since": since, "why": why}}))
            (acme,), rows, asked = crawl(urls, "2", only=["Acme"], accept=True)
            self.assertEqual((acme["fetched"], "error" in acme, verdicts(), len(rows)), (12, False, {"fixed"}, 12))
            self.assertNotIn("held", json.loads(place.read_text()))
            self.assertEqual([r.get("error") for r in crawl(urls, "2")[0]], [None, None])
            web.update({u: said("known_affected") for u in urls})
            self.assertIn(why, crawl(urls, "3", only=["Acme"])[0][0]["error"])
            (acme,), rows, asked = crawl(urls, "3", only=["Acme"], full=True)                                  # reads everything again, and believes it
            self.assertEqual((acme["fetched"], "error" in acme, verdicts()), (12, False, {"affected"}))

    def test_news_under_an_old_date_is_doubted_too(self):
        urls = [f"https://acme.csaf.example/csaf/{n}.json" for n in "abcdefghijkl"]
        with tempfile.TemporaryDirectory() as d:
            web = {u: self.DOC for u in urls}
            crawl = self._crawler(d, web)
            crawl(urls)
            web.update({u: {**self.DOC, "vulnerabilities": [{"cve": "CVE-2026-111497", "product_status": {"known_not_affected": ["GW-729", "CON"]}}]} for u in urls})
            self.assertIn("12 of 12 advisories have another answer", crawl(urls, again=set(urls))[0][0]["held"][0])

    def test_the_watchlist_waits_with_the_statements_on_every_cve(self):
        """They have read hundreds of a vendor's advisories and found their news odd. The few on the watchlist's CVEs wouldn't look it."""
        url, mark = "https://acme.csaf.example/csaf/a.json", {"held": {"since": "2026-12-12", "why": "60 of 200 advisories have another answer"}}
        with tempfile.TemporaryDirectory() as d:
            crawl, config, state = self._crawler(d, {url: self.DOC}, ("Acme", "Beta")), Path(d) / "providers.yaml", Path(d) / "state" / "statements"
            state.mkdir(parents=True)
            told = "held back since 2026-12-12: 60 of 200 advisories have another answer; its rows on the watchlist wait with its statements on every CVE"
            for own_feed, places in (("", {"vendors": {"providers": {"Acme": mark, "Beta": {}}}}), (" own_feed: acme-linux,", {"acme-linux": mark, "vendors": {"providers": {"Beta": {}}}})):
                config.write_text(config.read_text().replace("name: Acme,", f"name: Acme,{own_feed}"))
                for feed, place in places.items():
                    (state / f"{feed}.json").write_text(json.dumps(place))
                results, rows, _ = crawl([url])
                acme, beta = sorted(results, key=lambda r: r["provider"])
                self.assertEqual((acme, beta["errors"], rows), ({"provider": "Acme", "error": told, "held": [f"Acme: {told}"]}, 0, []))
            self.assertEqual((crawl([url], accept=True)[1], crawl([url], only=["Acme"])[1], crawl([url], only=["Acme"], accept=True)[1]), ([], [], ["a"]))

    def test_a_provider_without_time_left_waits(self):
        urls = [f"https://acme.csaf.example/csaf/{n}.json" for n in "ab"]
        with tempfile.TemporaryDirectory() as d:
            crawl, clock = self._crawler(d, {u: self.DOC for u in urls}, ("Acme", "Beta")), [0.0]
            steps, listed = iter((0, 100, 0)), csaf._read_so_far                          # crawl() looks at each provider's state, crawl_provider() again
            with mock.patch.object(csaf.time, "monotonic", lambda: clock[0]), mock.patch.object(csaf, "_read_so_far", lambda *a: clock.__setitem__(0, clock[0] + next(steps)) or listed(*a)):
                first, second = crawl(urls, minutes=1)[0]                                    # the one after its list, the other before
        self.assertEqual((first["remaining"], first["errors"], second["waits"]), (2, 0, True))

    def test_a_site_that_wants_fewer_requests_is_left_alone(self):
        urls, asked = [f"https://acme.example/csaf/{n}.json" for n in range(5)], []

        def get_json(url, **_):
            if url not in urls:
                return {}
            asked.append(url)
            if len(asked) == 3:
                raise csaf.fetch.Busy(f"{url}: HTTP 429")
            return self.DOC
        saved = csaf.fetch.get_json, csaf.list_documents, csaf.fetch.SLOWLY
        with tempfile.TemporaryDirectory() as d:
            csaf.fetch.get_json, csaf.list_documents, csaf.fetch.SLOWLY = get_json, lambda meta, unread=None, log=None: [(u, "1") for u in urls], {"acme.example": 30}
            try:
                stats = csaf.crawl_provider({"name": "Acme", "metadata": "https://acme.example/meta.json"}, catalog=catalog.load(),
                                            data_dir=Path(d), log=lambda *_: None)
            finally:
                csaf.fetch.get_json, csaf.list_documents, csaf.fetch.SLOWLY = saved
        self.assertEqual((len(asked), stats["fetched"], stats["errors"], stats["remaining"]), (3, 2, 0, 3))

    def test_relationship_names_use_platform(self):
        doc = {"document": {"publisher": {"name": "Vendor"}, "tracking": {}},
               "product_tree": {
                   "branches": [{"category": "vendor", "name": "Vendor", "branches": [
                       {"category": "product_name", "name": "Suite 9", "product": {"product_id": "S9", "name": "Suite 9"}},
                       {"category": "product_version", "name": "brotli-1.1.0", "product": {"product_id": "B", "name": "brotli-1.1.0"}}]}],
                   "relationships": [{"category": "default_component_of", "product_reference": "B",
                                      "relates_to_product_reference": "S9",
                                      "full_product_name": {"product_id": "S9:B", "name": "Suite 9 / brotli"}}]},
               "vulnerabilities": [{"cve": "CVE-2026-111497", "product_status": {"fixed": ["S9:B"]}}]}
        cat = catalog.load()
        rows, _ = csaf.parse_advisory(doc, "https://v.example/x.json", cat.cve_to_component, "Vendor")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["product"], "Suite 9")
        self.assertIn("brotli-1.1.0", rows[0]["version"])

    def test_a_product_filed_under_a_sort_or_a_release(self):
        """Vendors put "Firmware" or a release where the product's name belongs."""
        for path, full, expected in (
                ([("vendor", "Jumo"), ("product_family", "Hardware"), ("product_name", "variTRON500 touch")], "", ("Jumo", "variTRON500 touch", "")),
                ([("vendor", "iba"), ("product_family", "ibaLogic"), ("product_name", "5.7.3")], "ibaLogic 5.7.3", ("iba", "ibaLogic", "5.7.3")),
                ([("vendor", "ABB"), ("product_name", "Ability OPTIMAX"), ("product_name", "6.1"), ("product_version_range", "vers:all/*")], "", ("ABB", "Ability OPTIMAX", "6.1")),
                ([("vendor", "ABB"), ("product_family", "ABB M2M Gateway"), ("product_name", "SW"), ("product_version_range", "<=5.0.3")], "", ("ABB", "ABB M2M Gateway SW", "<=5.0.3")),
                ([("vendor", "Phoenix Contact"), ("product_name", "Software"), ("product_version_range", "<2025.3.1")], "DaUM <2025.3.1", ("Phoenix Contact", "DaUM", "<2025.3.1")),
                ([("vendor", "WAGO"), ("product_name", "Firmware"), ("product_version_range", "<04.07.01")], "WAGO Firmware <04.07.01", ("WAGO", "Firmware", "<04.07.01")),
                ([("vendor", "Generic Vendor"), ("product_name", "VisuNet RM")], "", (None, "VisuNet RM", "")),
                ([("vendor", "GeutebrÃ¼ck"), ("product_name", " G-Cam ")], "", ("Geutebrück", "G-Cam", ""))):
            info = csaf._from_path(path, full)
            self.assertEqual((info["vendor"], info["product"], info["version"]), expected)

    def test_a_device_installed_on_its_firmware_stays_the_product(self):
        leaf = lambda name, pid: {"category": "product_name", "name": name, "product": {"product_id": pid, "name": name}}
        names, _ = csaf.index_product_tree({
            "branches": [{"category": "vendor", "name": "MB connect line", "branches": [leaf("mbNET", "D"), {"category": "product_name", "name": "Firmware", "branches": [
                {"category": "product_version", "name": "8.2.0", "product": {"product_id": "F", "name": "Firmware 8.2.0"}}]}]}],
            "relationships": [{"category": "installed_on", "product_reference": "D", "relates_to_product_reference": "F", "full_product_name": {"product_id": "D:F", "name": "mbNET on Firmware 8.2.0"}}]})
        self.assertEqual((names["D:F"]["product"], names["D:F"]["version"]), ("mbNET", "Firmware 8.2.0"))

    def test_another_makers_program_on_windows_is_the_product(self):
        """Schneider's sevd-2023-101-04 files its software under APC, which is neither the publisher nor in the title."""
        leaf = lambda vendor, name, version, pid: {"category": "vendor", "name": vendor, "branches": [{"category": "product_name", "name": name, "branches": [
            {"category": "product_version", "name": version, "product": {"product_id": pid, "name": f"{vendor} {name} {version}"}}]}]}
        on = lambda a, b: {"category": "installed_on", "product_reference": a, "relates_to_product_reference": b, "full_product_name": {"product_id": f"{a}:{b}", "name": f"{a} on {b}"}}
        names, _ = csaf.index_product_tree({
            "branches": [leaf("APC", "Easy UPS", "2.5", "E"), leaf("Microsoft", "Windows Server", "2022", "W"), leaf("Microsoft", "Exchange Server", "2019", "X"), leaf("Siemens", "RUGGEDCOM", "V2", "R")],
            "relationships": [on("E", "W"), on("X", "W"), on("E", "R")]}, "Schneider Electric", "Easy UPS Online Monitoring Software")
        self.assertEqual((names["E:W"]["vendor"], names["E:W"]["product"], names["E:W"]["version"]), ("APC", "Easy UPS", "2.5 on Windows Server 2022"))
        self.assertEqual(names["X:W"]["product"], "Windows Server")       # both are Microsoft's, as before
        self.assertEqual(names["E:R"]["product"], "RUGGEDCOM")

    def test_a_coordinators_advisory_and_names_that_name_nothing(self):
        cat = catalog.load()
        doc = json.loads(json.dumps(self.DOC))
        doc["document"]["publisher"] = {"name": "CISA", "category": "coordinator"}
        doc["product_tree"]["branches"][0]["name"] = "multiple"
        doc["product_tree"]["branches"][0]["branches"][1]["name"] = "No product currently identified as affected"
        rows, _ = csaf.parse_advisory(doc, "https://acme.example/csaf/a.json", cat.cve_to_component, "CISA")
        self.assertEqual({(a["supplier"], a["product"]) for a in rows}, {("Several vendors", "Gateway OS"), ("Several vendors", "Console")})

    def test_a_remediations_text_decides_the_verdict(self):
        cat = catalog.load()
        doc = json.loads(json.dumps(self.DOC))
        doc["vulnerabilities"][0]["remediations"] = [
            {"category": "vendor_fix", "details": "ABB does not plan to release an update for this product.", "product_ids": ["CON"]}]
        rows, _ = csaf.parse_advisory(doc, "https://acme.example/csaf/a.json", cat.cve_to_component, "Acme")
        self.assertEqual({a["product"]: a["verdict"] for a in rows}["Console"], "affected")

    def test_filename_cve(self):
        self.assertEqual(csaf._filename_cve("https://x/2026/msrc_cve-2026-111497.json"), "CVE-2026-111497")
        self.assertIsNone(csaf._filename_cve("https://x/2026/cisco-sa-php.json"))


class CommunityTest(unittest.TestCase):
    def write(self, d, body):
        p = Path(d) / "assertions.csv"
        p.write_text(",".join(community.COLUMNS) + "\n" + body, encoding="utf-8")
        return p

    def test_valid_and_invalid_rows(self):
        cat = catalog.load()
        with tempfile.TemporaryDirectory() as d:
            p = self.write(d, "brotli,Acme,Gateway OS,7.2.x,fixed,CVE-2026-111497,vendor-advisory,https://acme.example/sa,2026-10-30,\n"
                              "brotli,Acme,Badge,,present,,notices-file,https://acme.example/notices.pdf,2026-10-01,bundles 1.0.9\n"
                              "nosuch,Acme,X,,fixed,,,https://x,2026-01-01,\n"
                              "php,Acme,Y,,fixed,CVE-2026-111497,,https://x,2026-01-01,\n"
                              "php,Acme,Z,,fixed,,,http://insecure,2026-01-01,\n")
            rows, errors = community.load(p, cat)
        self.assertEqual(len(rows), 2)
        self.assertEqual(len(errors), 3)
        self.assertEqual(rows[1]["verdict"], "present")
        self.assertTrue(rows[1]["contains"])
        for a in rows:
            check_schema(self, a)

    def test_exploitation_column(self):
        cat = catalog.load()
        with tempfile.TemporaryDirectory() as d:
            p = self.write(d, "openjdk,Acme,Portal,,affected,CVE-2026-114938,community,https://lab.example/post,2026-11-20,,demonstrated_preauth\n"
                              "openjdk,Acme,Hub,,fixed,CVE-2026-114938,vendor-advisory,https://acme.example/sa,2026-11-20,,exploited\n"
                              "openjdk,Acme,Bad,,affected,CVE-2026-114938,,https://x.example,2026-11-20,,rumoured\n"
                              "openjdk,Acme,NoCve,,present,,,https://x.example,2026-11-20,,exploited\n")
            rows, errors = community.load(p, cat)
            legacy = Path(d) / "legacy.csv"
            legacy.write_text(",".join(community.LEGACY_COLUMNS) + "\n"
                              "openjdk,Acme,Old,,affected,CVE-2026-114938,,https://x.example,2026-11-20,\n", encoding="utf-8")
            old_rows, old_errors = community.load(legacy, cat)
        self.assertEqual([r.get("exploitation") for r in rows], ["demonstrated_preauth", "exploited"])
        self.assertEqual(rows[1]["verdict"], "fixed")   # a fix being out does not clear the signal
        self.assertEqual(len(errors), 2)
        self.assertEqual((len(old_rows), old_errors), (1, []))
        self.assertNotIn("exploitation", old_rows[0])

    def test_repo_csv_is_valid(self):
        rows, errors = community.load(ROOT / "community" / "assertions.csv", catalog.load())
        self.assertEqual(errors, [])


class EpssTest(unittest.TestCase):
    def test_details_pick_cna_score_then_adp(self):
        from xenolith.sources import epss
        rec = {"cveMetadata": {"datePublished": "2026-11-19T15:17:25.407Z"},
               "containers": {"cna": {"descriptions": [{"lang": "en", "value": "An  example\nflaw."}], "metrics": []},
                              "adp": [{"metrics": [{"cvssV3_1": {"baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N"}}]}]}}
        d = epss.details(rec)
        self.assertEqual((d["published"], d["description"]), ("2026-11-19", "An example flaw."))
        self.assertEqual((d["cvss"]["score"], d["cvss"]["severity"], d["cvss"]["version"]), (9.8, "Critical", "3.1"))
        rec["containers"]["cna"]["metrics"] = [{"cvssV4_0": {"baseScore": 9.3, "baseSeverity": "CRITICAL", "vectorString": "CVSS:4.0/AV:N"}}]
        self.assertEqual(epss.details(rec)["cvss"]["version"], "4.0")          # newest CVSS version wins
        self.assertNotIn("cvss", epss.details({"containers": {"cna": {}}}))


class ThreatFeedTest(unittest.TestCase):
    def test_feed_ranks_by_newest_signal(self):
        from xenolith import build as build_mod
        from xenolith.model import make_assertion
        cat = catalog.load()
        mk = lambda product, cve, date, level, url="https://lab.example/post": make_assertion(
            component="openjdk", supplier="Acme", product=product, cves={cve: "affected"}, evidence="community",
            source="community", source_url=url, updated=date, exploitation=level)
        rows = [mk("Portal", "CVE-2026-114938", "2026-11-17", "demonstrated_preauth"),
                mk("Hub", "CVE-2026-114938", "2026-11-19", "attempted")]
        kev = {"CVE-2021-44228": {"added": "2021-12-10", "ransomware": True, "name": "Apache Log4j2 Remote Code Execution Vulnerability"}}
        threats, watching = build_mod.build_threats(cat, rows, kev)
        self.assertEqual([t["c"] for t in threats], ["openjdk", "log4j-core"])          # newest signal first
        self.assertEqual((threats[0]["level"], threats[0]["date"], threats[0]["flagged_total"]), ("attempted", "2026-11-19", 2))
        self.assertEqual((threats[1]["level"], threats[1]["kev"], threats[1].get("ransomware")), ("exploited", "2021-12-10", True))
        self.assertTrue(all(w["c"] != "openjdk" for w in watching))                      # a flaw with a signal is not "watching"
        # The feeds carry one entry per logged event, not the list itself.
        import tempfile, xml.etree.ElementTree as ET
        with tempfile.TemporaryDirectory() as tmp:
            changes = [{"date": "2026-11-19", "cve": "CVE-2026-114938", "kind": "report", "text": "Exploit attempts reported", "head": ["OpenJDK", "Java4Shell"]},
                       {"date": "2021-12-10", "cve": "CVE-2021-44228", "kind": "kev", "text": "Added to CISA KEV (2021-12-10)", "head": ["Log4j", "Log4Shell"]}]
            cards = {"CVE-2021-44228": {"c": "log4j-core", "i": "Log4Shell", "k": "2021-12-10", "rw": True, "n": 3, "u": 1, "sc": {"t": 60, "x": 30, "r": 0, "p": 15, "s": 15}}}
            build_mod.build_feeds(threats, Path(tmp), changes, cards)
            feed = json.loads((Path(tmp) / "feed.json").read_text())
            self.assertEqual([i["date_modified"] for i in feed["items"]], ["2026-11-19T00:00:00Z", "2021-12-10T00:00:00Z"])
            self.assertIn("CVE-2021-44228", feed["items"][1]["content_text"])
            self.assertEqual(feed["items"][1]["title"], "Log4Shell (Log4j): Added to CISA KEV (2021-12-10)")
            self.assertEqual((feed["items"][1]["_xenolith"]["ransomware"], feed["items"][0]["_xenolith"]["ransomware"]), ("Known", "Unknown"))   # never "No"
            ns = {"a": "http://www.w3.org/2005/Atom"}
            entries = ET.parse(Path(tmp) / "feed.xml").getroot().findall("a:entry", ns)
            self.assertEqual([e.find("a:id", ns).text for e in entries], [i["id"] for i in feed["items"]])
            self.assertEqual(len({i["id"] for i in feed["items"]}), 2)
        relay = [mk("Portal", "CVE-2021-44228", "2026-11-20", "exploited", "https://github.com/cisagov/kev-data/blob/main/known_exploited_vulnerabilities.csv")]
        self.assertEqual(build_mod.build_threats(cat, relay, kev)[0][0]["date"], "2021-12-10")   # a KEV relay row keeps KEV's date


class BuildTest(unittest.TestCase):
    def test_a_vendors_own_file_beats_an_older_copy(self):
        def row(status, source="csaf", publisher="Acme PSIRT", provider="Acme", cve="CVE-2021-44228", product="Gateway OS", **more):
            return make_assertion(**{"component": "log4j-core", "supplier": "Acme", "product": product, "cves": {cve: status}, "evidence": "vendor-advisory", "source": source, "category": provider,
                                     "source_url": f"https://{provider}.example/{status}.json".replace(" ", "-"), "updated": "2022-06-15", "publisher": publisher, **more})
        cisa = {"publisher": "CISA", "provider": "CISA (ICS advisories)"}
        shown = lambda *rows: self._shown(rows)
        self.assertEqual(shown(row("fixed"), row("workaround", **cisa)), {"fixed"})                     # CISA's copy still has the state of the day it was made
        self.assertEqual(shown(row("affected"), row("fixed", **cisa)), {"affected"})
        self.assertEqual(shown(row("fixed", updated="2022-01-01"), row("affected", source="cisa-log4j", evidence="tracker")), {"fixed"})
        self.assertEqual(shown(row("fixed"), row("affected", source="ncsc-nl-php2shell", evidence="tracker")), {"fixed", "affected"})      # a list that is kept up can know more
        self.assertEqual(shown(row("workaround", **cisa)), {"workaround"})                              # no word of the vendor's own
        self.assertEqual(shown(row("fixed", product="Other"), row("workaround", **cisa)), {"fixed", "workaround"})
        self.assertEqual(shown(row("fixed", publisher="Siemens ProductCERT", provider="Siemens ProductCERT"), row("affected", **cisa)), {"fixed", "affected"})    # not Acme's word
        both = row("workaround", **cisa)
        both["cves"]["CVE-2021-45046"] = "fixed"
        self.assertEqual(shown(row("fixed"), both), {"fixed"})                                          # and the rest of the copy's row stays

    def _shown(self, rows):
        with tempfile.TemporaryDirectory() as d:
            write_ndjson(Path(d) / "assertions" / "x.ndjson", rows)
            loaded = build.load_assertions(Path(d))
        self.assertTrue(all(a["verdict"] in a["cves"].values() for a in loaded))
        return {status for a in loaded for status in a["cves"].values()}

    def test_build_outputs(self):
        cat = catalog.load()
        a1 = make_assertion(component="brotli", supplier="Acme", product="Gateway OS", cves={"CVE-2026-111497": "fixed"},
                            evidence="vendor-advisory", source="csaf", source_url="https://acme.example/a.json",
                            updated="2026-10-30", publisher="Acme PSIRT")
        a2 = dict(a1, id="0" * 16, source_url="https://acme.example/vex.json", updated="2026-10-31")
        a3 = make_assertion(component="brotli", supplier="Acme", product="Gateway OS", cves={"CVE-2026-111497": "affected"},
                            evidence="tracker", source="ncsc-nl-php2shell", source_url="https://t", updated="2026-11-01")
        with tempfile.TemporaryDirectory() as d:
            data, out = Path(d) / "data", Path(d) / "out"
            write_ndjson(data / "assertions" / "x.ndjson", [a1, a2, a3])
            write_ndjson(data / "spine" / "products.ndjson", [
                {"key": "acme/gateway-os", "supplier": "Acme", "product": "Gateway OS", "cve_count": 12, "kev_count": 1},
                {"key": "other/thing", "supplier": "Other", "product": "Thing", "cve_count": 50, "kev_count": 0},
                {"key": "small/thing", "supplier": "Small", "product": "Thing", "cve_count": 2, "kev_count": 0}])
            counts = build.build(cat, data, out, spine_min_cves=10)
            products = json.loads((out / "products.json").read_text())
            comp = json.loads((out / "components" / "brotli.json").read_text())
            meta = json.loads((out / "meta.json").read_text())
        self.assertEqual(counts["assertions"], 2)  # advisory + VEX duplicate collapsed
        by = {p["k"]: p for p in products}
        self.assertEqual(by["acme/gateway-os"]["c"]["brotli"], "fixed")  # vendor advisory outranks tracker
        self.assertEqual(by["acme/gateway-os"]["kev"], 1)
        self.assertIn("other/thing", by)
        self.assertNotIn("small/thing", by)
        csaf_row = next(r for r in comp if r["src"] == "csaf")
        self.assertEqual(csaf_row["d"], "2026-10-31")
        self.assertIn("https://acme.example/a.json", csaf_row["r"])
        self.assertTrue(any(c["id"] == "brotli" and c["contains"] == 2 for c in meta["components"]))


if __name__ == "__main__":
    unittest.main()


from xenolith.sources import notices  # noqa: E402


class NoticesExtractTest(unittest.TestCase):
    def comps(self, body, ctype="text/plain", url="https://v.example/notices.txt"):
        comps, used, kind = notices.extract(body.encode() if isinstance(body, str) else body, ctype, url)
        return {(c["name"], c["version"]) for c in comps}, used

    def test_html_table(self):
        html = """<html><body><table><tr><th>NAME</th><th>VERSION</th><th>LICENSE TYPE</th></tr>
        <tr><td>brotli</td><td>1.0.6</td><td>MIT</td></tr><tr><td>php</td><td>7.4.33</td><td>PHP</td></tr></table></body></html>"""
        got, used = self.comps(html, "text/html", "https://v.example/x.html")
        self.assertEqual(got, {("brotli", "1.0.6"), ("php", "7.4.33")})
        self.assertEqual(used, ["html_table"])
        # the text fallback keeps the rows too (flattened rows are separated by blank lines)
        self.assertEqual(set(notices.ex_pipe_table(notices.html_to_text(html))), {("brotli", "1.0.6"), ("php", "7.4.33")})

    def test_dotted_toc_skips_license_entries(self):
        text = ("Table of Contents\n7-Zip (win32) 9.20 ........................ 12\n"
                "Apache Xerces-C++ XML Parser 2.7.0 ............ 12\ncURL 7.13.1 ............ 13\n"
                "BSD 3-Clause License ............ 40\n")
        got, _ = self.comps(text)
        self.assertEqual(got, {("7-Zip (win32)", "9.20"), ("Apache Xerces-C++ XML Parser", "2.7.0"), ("cURL", "7.13.1")})

    def test_numbered_toc_needs_license_subentry(self):
        text = ("1.12 e2fsprogs 1.41.14 :30\n     1.12.1 Available under license\n"
                "1.13 HK2 Implementation Utilities 2.4.0-b31\n 1.13.1 Available under license\n"
                "1.14 openssl 1.0.2k\n 1.14.1 Notifications\n"
                "1. Redistributions of source code must retain\n")
        got, used = self.comps(text)
        self.assertEqual(got, {("e2fsprogs", "1.41.14"), ("HK2 Implementation Utilities", "2.4.0-b31"), ("openssl", "1.0.2k")})
        self.assertIn("numbered_toc", used)

    def test_gt_list_and_tpn(self):
        got, _ = self.comps("   >>> libcurl-7.56.1\n   >>> expat-2.2.0\n   >>> GNU General Public License, V2.0\n")
        self.assertEqual(got, {("libcurl", "7.56.1"), ("expat", "2.2.0")})
        got, _ = self.comps("%% brotli version 1.0.9 (https://github.com/google/brotli) NOTICES AND INFORMATION BEGIN HERE\n"
                            "%% zlib 1.2.13 NOTICES, INFORMATION, AND LICENSE BEGIN HERE\n")
        self.assertEqual(got, {("brotli", "1.0.9"), ("zlib", "1.2.13")})

    def test_prose_only_when_nothing_structured(self):
        html = "<html><body><p>This product includes OpenSSL, developed by the OpenSSL Project.</p><p>This product includes curl software, copyright Daniel.</p></body></html>"
        got, used = self.comps(html, "text/html", "https://v.example/ack.html")
        self.assertEqual(got, {("OpenSSL", ""), ("curl", "")})
        self.assertEqual(used, ["includes_prose"])

    def test_sboms(self):
        cdx = json.dumps({"bomFormat": "CycloneDX", "components": [
            {"name": "log4j-core", "group": "org.apache.logging.log4j", "version": "2.14.1"},
            {"name": "outer", "version": "1", "components": [{"name": "brotli", "version": "1.1.0"}]}]})
        got, used = self.comps(cdx, "application/json", "https://v.example/bom.json")
        self.assertIn(("org.apache.logging.log4j:log4j-core", "2.14.1"), got)
        self.assertIn(("brotli", "1.1.0"), got)
        self.assertEqual(used, ["sbom"])
        spdx = json.dumps({"spdxVersion": "SPDX-2.3", "packages": [{"name": "php", "versionInfo": "8.3.1"}]})
        got, _ = self.comps(spdx, "application/json", "https://v.example/sbom.spdx.json")
        self.assertEqual(got, {("php", "8.3.1")})

    def test_split_name_version(self):
        self.assertEqual(notices.split_name_version("Datejs 1.0 Alpha-1"), ("Datejs", "1.0 Alpha-1"))
        self.assertEqual(notices.split_name_version("stblinux-3.3-1.3 3.3-x.x"), ("stblinux-3.3-1.3", "3.3-x.x"))
        self.assertEqual(notices.split_name_version("ethtool 3.4.1 :June 13, 2012"), ("ethtool", "3.4.1"))


class NoticesMatchTest(unittest.TestCase):
    def test_matching(self):
        cat = catalog.load()
        self.assertEqual(cat.match_component("curl-minimal", "7.61.1"), "curl")
        self.assertEqual(cat.match_component("log4j", "1.2.17"), "log4j-1")
        self.assertEqual(cat.match_component("Apache Log4j", "2.17.1"), "log4j-core")
        self.assertEqual(cat.match_component("org.apache.logging.log4j:log4j-core", "2.14.1"), "log4j-core")
        self.assertEqual(cat.match_component("libbrotlidec", ""), "brotli")
        self.assertIsNone(cat.match_component("phpseclib", ""))
        self.assertIsNone(cat.match_component("bzip2", "1.0.8"))
        self.assertEqual(cat.match_component("zlib", "1.2.13"), "zlib")
        self.assertIsNone(cat.match_component("zlib", "3.2.3"))            # the Ruby gem
        self.assertIsNone(cat.match_component("zlib-ng", "2.1.5"))

    def test_assertions_and_inventory_build(self):
        cat = catalog.load()
        with tempfile.TemporaryDirectory() as d:
            data, out = Path(d) / "data", Path(d) / "out"
            inv = {"supplier": "Acme", "product": "Gateway OS", "version": "7.2", "url": "https://acme.example/oss.html",
                   "retrieved": "2026-11-08", "extractors": ["html_table"],
                   "components": [{"name": "php", "version": "7.4.33"}, {"name": "php-cli", "version": "7.4.33"},
                                  {"name": "bzip2", "version": "1.0.8"}]}
            path = notices.inventory_path(data, inv)
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps(inv))
            rows, stats = notices.assertions(cat, data)
            self.assertEqual(stats["components"], 3)
            self.assertEqual(len(rows), 1)
            a = rows[0]
            self.assertEqual((a["component"], a["verdict"], a["contains"], a["evidence"]), ("php", "present", True, "notices-file"))
            self.assertEqual(a["component_version"], "7.4.33")
            check_schema(self, a)
            write_ndjson(data / "assertions" / "notices.ndjson", rows)
            build.build(cat, data, out)
            self.assertTrue((out / "xenolith-cyclonedx.zip").exists() and (out / "xenolith-spdx.zip").exists())
            products = {p["k"]: p for p in json.loads((out / "products.json").read_text())}
            self.assertEqual(products["acme/gateway-os"]["inv"], 3)
            names = json.loads((out / "inventory_names.json").read_text())
            self.assertIn("bzip2", names["n"])
            shard = json.loads((out / "inventory_idx" / f"{build.name_shard('bzip2'):02x}.json").read_text())
            self.assertEqual(names["p"][shard["bzip2"][0][0]], "acme/gateway-os")
            feed = json.loads((out / "feed.json").read_text())
            self.assertEqual(feed["version"], "https://jsonfeed.org/version/1.1")
            import xml.etree.ElementTree as ET
            self.assertEqual(ET.parse(out / "feed.xml").getroot().tag, "{http://www.w3.org/2005/Atom}feed")
            self.assertTrue((out / "inventory" / "acme__gateway-os.json").exists())



from xenolith.versions import check as range_check, version_key  # noqa: E402


class VersionRangeTest(unittest.TestCase):
    def test_ordering(self):
        self.assertLess(version_key("2.0-beta9"), version_key("2.0"))
        self.assertLess(version_key("1.1.1"), version_key("1.1.1g"))
        self.assertLess(version_key("8.0p1"), version_key("8.5p1"))
        self.assertLess(version_key("1.0.9"), version_key("1.0.10"))
        self.assertLess(version_key("0:2.28-225.el8"), version_key("2.34"))
        self.assertIsNone(version_key("Display Manager dependent"))

    def test_catalog_ranges(self):
        cat = catalog.load()
        brotli = cat.components["brotli"].affected
        self.assertEqual(range_check(["1.0.6"], brotli)["status"], "in_range")
        self.assertEqual(range_check(["1.0.10"], brotli)["status"], "outside")
        self.assertEqual(range_check(["1.2.1"], brotli)["status"], "outside")
        self.assertEqual(range_check([""], brotli)["status"], "unknown")
        log4j = cat.components["log4j-core"].affected
        hit = range_check(["2.14.1"], log4j)
        self.assertEqual(hit["status"], "in_range")
        self.assertIn("CVE-2021-44228", hit["cves"])
        self.assertNotIn("CVE-2021-44228", range_check(["2.16.0"], log4j)["cves"])
        self.assertIn("CVE-2021-44832", range_check(["2.16.0"], log4j)["cves"])
        ssh = cat.components["openssh"].affected
        self.assertEqual(range_check(["9.7p1"], ssh)["status"], "in_range")
        self.assertEqual(range_check(["8.0p1"], ssh)["status"], "outside")
        php = cat.components["php"].affected
        self.assertEqual(range_check(["8.3.35"], php)["status"], "in_range")
        # 8.3.36 fixes PHP2Shell but not phpAfterShell (CVE-2026-126714, fixed in 8.3.37) or
        # escape2shell (CVE-2026-128988, fixed in 8.3.38)
        self.assertEqual(range_check(["8.3.36"], php)["cves"], ["CVE-2026-128988", "CVE-2026-126714"])
        self.assertEqual(range_check(["8.3.37"], php)["cves"], ["CVE-2026-128988"])
        self.assertEqual(range_check(["8.3.38"], php)["status"], "outside")


from xenolith import crosswalk  # noqa: E402
from xenolith.sources import cvelist  # noqa: E402


class CrosswalkTest(unittest.TestCase):
    def test_cpe_parsing(self):
        self.assertEqual(cvelist.cpe_vendor_product("cpe:2.3:o:paloaltonetworks:pan-os:10.1.0:*:*:*:*:*:*:*"), "paloaltonetworks:pan-os")
        self.assertEqual(cvelist.cpe_vendor_product("cpe:/a:redhat:ansible_automation_platform:2.4::el8"), "redhat:ansible_automation_platform")
        self.assertIsNone(cvelist.cpe_vendor_product("cpe:2.3:a:*:*:*"))
        self.assertEqual(crosswalk.normalize_cpe("Microsoft:Windows_10"), "microsoft:windows_10")

    def test_adp_assignment(self):
        got = cvelist.assign_adp_cpes(["Firefox", "Firefox ESR"], ["cpe:2.3:a:mozilla:firefox:*", "cpe:2.3:a:mozilla:firefox_esr:*"])
        self.assertEqual(got, {0: ["mozilla:firefox"], 1: ["mozilla:firefox_esr"]})
        self.assertEqual(cvelist.assign_adp_cpes(["Chrome"], ["cpe:2.3:o:fedoraproject:fedora:38"]), {})

    def test_links_and_guards(self):
        links = {
            "microsoft:windows_server_2016": {"microsoft/windows-server-2016", "microsoft/windows-server-2016-server-core-installation"},
            "microsoft:excel": {"microsoft/excel-2010", "microsoft/excel-2016"},
            "acme:gateway_os": {"acme/gateway-os", "other-vendor/gateway-os"},
            "acme:everything": {f"acme/product-{i}" for i in range(8)},
            "ibm:mq_appliance": {"ibm/mq", "ibm/mq-appliance"},
        }
        remap, clusters = crosswalk.build(links, {"microsoft/windows-server-2016": 10})
        self.assertEqual(remap, {"microsoft/windows-server-2016-server-core-installation": "microsoft/windows-server-2016"})
        self.assertEqual(len(clusters), 1)

    def test_csaf_cpe_capture(self):
        doc = {"document": {"publisher": {"name": "Acme"}, "tracking": {}},
               "product_tree": {"branches": [{"category": "vendor", "name": "Acme", "branches": [
                   {"category": "product_name", "name": "Gateway OS", "product": {
                       "product_id": "GW", "name": "Gateway OS",
                       "product_identification_helper": {"cpe": "cpe:2.3:o:acme:gateway_os:7.2:*:*:*:*:*:*:*"}}}]}]},
               "vulnerabilities": [{"cve": "CVE-2026-111497", "product_status": {"known_affected": ["GW"]}}]}
        rows, _ = csaf.parse_advisory(doc, "https://acme.example/a.json", catalog.load().cve_to_component, "Acme")
        self.assertEqual(rows[0]["cpes"], ["acme:gateway_os"])
        check_schema(self, rows[0])


from xenolith.sources import community_sbom  # noqa: E402


class CommunitySbomTest(unittest.TestCase):
    EXAMPLE = ROOT / "community" / "examples" / "example-binary-scan.cdx.json"

    def test_example_is_valid_and_becomes_statements(self):
        cat = catalog.load()
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            target = repo / "community" / "sboms" / "example-networks" / "gateway.cdx.json"
            target.parent.mkdir(parents=True)
            target.write_text(self.EXAMPLE.read_text())
            invs, errors = community_sbom.load_all(repo)
            self.assertEqual(errors, [])
            self.assertEqual(invs[0]["evidence"], "binary-scan")
            community_sbom.write_inventories(invs, repo / "data")
            rows, _ = notices.assertions(cat, repo / "data")
        by = {a["component"]: a for a in rows}
        self.assertEqual(set(by), {"brotli", "openssl", "php", "zlib"})
        self.assertEqual(by["brotli"]["evidence"], "binary-scan")
        self.assertEqual(by["brotli"]["component_version"], "1.0.9")
        for a in rows:
            check_schema(self, a)

    def test_missing_fields_are_reported(self):
        bom = json.loads(self.EXAMPLE.read_text())
        bom["metadata"]["properties"] = [p for p in bom["metadata"]["properties"] if p["name"] != "xenolith:attestation"]
        del bom["metadata"]["component"]["version"]
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            target = repo / "community" / "sboms" / "x.cdx.json"
            target.parent.mkdir(parents=True)
            target.write_text(json.dumps(bom))
            invs, errors = community_sbom.load_all(repo)
        self.assertEqual(invs, [])
        self.assertTrue(any("attestation" in e for e in errors))
        self.assertTrue(any("metadata.component.version" in e for e in errors))

    def test_low_confidence_findings_stay_out_of_statements(self):
        """xenolith-scan marks each finding with a confidence; below 0.7 it stays in the inventory only."""
        cat = catalog.load()
        bom = json.loads(self.EXAMPLE.read_text())
        bom["components"] = [
            {"type": "library", "name": "openssl", "version": "3.0.13", "purl": "pkg:generic/openssl@3.0.13",
             "evidence": {"identity": [{"field": "purl", "confidence": 0.9, "methods": [{"technique": "binary-analysis", "confidence": 0.9}]}]},
             "properties": [{"name": "xenolith:found_by", "value": "xenolith-fingerprint"}]},
            {"type": "library", "name": "log4j-core", "group": "org.apache.logging.log4j", "version": "2.14.1",
             "evidence": {"identity": [{"field": "purl", "confidence": 0.5, "methods": [{"technique": "filename", "confidence": 0.5}]}]},
             "properties": [{"name": "xenolith:confidence", "value": "0.50"}]},
            {"type": "library", "name": "brotli", "version": "1.0.9",
             "properties": [{"name": "xenolith:confidence", "value": "0.6"}]},
        ]
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            target = repo / "community" / "sboms" / "example-networks" / "gateway.cdx.json"
            target.parent.mkdir(parents=True)
            target.write_text(json.dumps(bom))
            invs, errors = community_sbom.load_all(repo)
            self.assertEqual(errors, [])
            comps = {c["name"]: c for c in invs[0]["components"]}
            self.assertEqual(comps["openssl"]["confidence"], 0.9)
            self.assertEqual(comps["openssl"]["found_by"], "xenolith-fingerprint")
            self.assertEqual(comps["org.apache.logging.log4j:log4j-core"]["confidence"], 0.5)
            self.assertEqual(comps["brotli"]["confidence"], 0.6)
            community_sbom.write_inventories(invs, repo / "data")
            rows, _ = notices.assertions(cat, repo / "data")
        self.assertEqual({a["component"] for a in rows}, {"openssl"})   # low-confidence findings make no statement


from xenolith import prepare  # noqa: E402


class PrepareTest(unittest.TestCase):
    SYFT = {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"timestamp": "2026-11-01T00:00:00Z",
                     "tools": {"components": [{"type": "application", "author": "anchore", "name": "syft", "version": "1.33.0"}]},
                     "component": {"type": "file", "name": "/home/alice/work/acme-fw_extract"}},
        "components": [
            {"type": "library", "name": "brotli", "version": "1.0.9", "purl": "pkg:generic/brotli@1.0.9",
             "properties": [{"name": "syft:package:foundBy", "value": "binary-classifier-cataloger"},
                            {"name": "syft:location:0:path", "value": "/home/alice/work/acme-fw_extract/usr/lib/libbrotlidec.so.1"}]},
            {"type": "library", "name": "openssl", "version": "3.0.13",
             "cpe": "cpe:2.3:a:openssl:openssl:3.0.13:*:*:*:*:*:*:*",
             "components": [{"type": "library", "name": "zlib", "version": "1.2.13"}]},
            {"type": "library", "name": "brotli", "version": "1.0.9", "purl": "pkg:generic/brotli@1.0.9"},
            {"type": "file", "name": "/home/alice/work/acme-fw_extract/etc/passwd"},
        ],
    }
    SPDX = {
        "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT",
        "creationInfo": {"creators": ["Organization: Anchore, Inc", "Tool: syft-1.33.0"]},
        "documentDescribes": ["SPDXRef-root"],
        "packages": [
            {"SPDXID": "SPDXRef-root", "name": "/scan/root"},
            {"SPDXID": "SPDXRef-php", "name": "php", "versionInfo": "8.2.20",
             "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:generic/php@8.2.20"}]},
        ],
    }

    def _run(self, scan, attest=True, **kw):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "scan.json").write_text(json.dumps(scan))
            fw = root / "acme-fw-7.2.9.bin"
            fw.write_bytes(b"firmware")
            args = type("A", (), dict(scan=str(root / "scan.json"), supplier="Acme Networks", product="Acme Gateway OS",
                                      version="7.2.9", artifact=str(fw), artifact_sha256=None, evidence="binary-scan",
                                      source_url=None, product_type="firmware", attest=attest, output=None, **kw))
            code = prepare.run(args, root, catalog.load())
            out = root / "community" / "sboms" / "acme-networks" / "acme-gateway-os--7-2-9.cdx.json"
            doc = json.loads(out.read_text())
            invs, errors = community_sbom.load_all(root)
        return code, doc, invs, errors

    def test_syft_output_becomes_valid_submission(self):
        code, doc, invs, errors = self._run(self.SYFT)
        self.assertEqual((code, errors), (0, []))
        text = json.dumps(doc)
        self.assertNotIn("/home/alice", text)                 # no host paths survive
        self.assertNotIn("passwd", text)                      # file entries dropped
        names = [(c["name"], c.get("version")) for c in doc["components"]]
        self.assertEqual(names, [("brotli", "1.0.9"), ("openssl", "3.0.13"), ("zlib", "1.2.13")])
        props = {p["name"]: p["value"] for p in doc["metadata"]["properties"]}
        self.assertEqual(props["xenolith:artifact"], "acme-fw-7.2.9.bin")
        self.assertEqual(props["xenolith:artifact_sha256"], prepare.hashlib.sha256(b"firmware").hexdigest())
        self.assertEqual([t["name"] for t in doc["metadata"]["tools"]["components"]], ["syft", "xenolith prepare"])
        self.assertEqual(invs[0]["product"], "Acme Gateway OS")

    def test_without_attest_is_not_ready(self):
        code, doc, invs, errors = self._run(self.SYFT, attest=False)
        self.assertEqual(code, 1)
        self.assertTrue(any("attestation" in e for e in errors))

    def test_spdx_input(self):
        code, doc, _, errors = self._run(self.SPDX)
        self.assertEqual((code, errors), (0, []))
        self.assertEqual([c["name"] for c in doc["components"]], ["php"])
        self.assertEqual(doc["metadata"]["tools"]["components"][0], {"type": "application", "name": "syft", "version": "1.33.0"})


class CrosswalkReleaseTest(unittest.TestCase):
    def test_service_packs_stay_apart(self):
        links = {"redhat:jboss_data_virtualization": {"red-hat/jboss-data-virtualization-6-4-8-sp1",
                                                      "red-hat/jboss-data-virtualization-6-4-8-sp2"}}
        remap, clusters = crosswalk.build(links, {})
        self.assertEqual((remap, clusters), ({}, []))


import io as _io  # noqa: E402
import struct as _struct  # noqa: E402
import tarfile as _tarfile  # noqa: E402
import zipfile as _zipfile  # noqa: E402

from xenolith import fingerprint as fpm  # noqa: E402


def make_elf(functions: dict[str, bytes], imports=(), machine=0x3E) -> bytes:
    """Minimal little-endian ELF64 shared object that defines `functions` and imports `imports`."""
    text = b"".join(code.ljust(16, b"\x90") for code in functions.values())
    names = list(functions) + list(imports)
    dynstr, offsets = b"\x00", []
    for n in names:
        offsets.append(len(dynstr))
        dynstr += n.encode() + b"\x00"
    text_off, str_off = 0x100, 0x100 + len(text)
    sym_off = (str_off + len(dynstr) + 7) & ~7
    syms = b"\x00" * 24
    for i, n in enumerate(names):
        defined = n in functions
        syms += _struct.pack("<IBBHQQ", offsets[i], 0x12, 0, 1 if defined else 0,
                             text_off + 16 * i if defined else 0, 16 if defined else 0)
    sh_off = (sym_off + len(syms) + 7) & ~7
    total = sh_off + 64 * 4
    header = b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + _struct.pack(
        "<HHIQQQIHHHHHH", 3, machine, 1, 0, 0x40, sh_off, 0, 64, 56, 1, 64, 4, 0)
    phdr = _struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, total, total, 0x1000)
    shdrs = b"\x00" * 64
    shdrs += _struct.pack("<IIQQQQIIQQ", 0, 1, 6, text_off, text_off, len(text), 0, 0, 16, 0)
    shdrs += _struct.pack("<IIQQQQIIQQ", 0, 3, 2, str_off, str_off, len(dynstr), 0, 0, 1, 0)
    shdrs += _struct.pack("<IIQQQQIIQQ", 0, 11, 2, sym_off, sym_off, len(syms), 2, 1, 8, 24)
    out = bytearray(total)
    out[0:64] = header
    out[64:64 + 56] = phdr
    out[text_off:text_off + len(text)] = text
    out[str_off:str_off + len(dynstr)] = dynstr
    out[sym_off:sym_off + len(syms)] = syms
    out[sh_off:sh_off + len(shdrs)] = shdrs
    return bytes(out)


def jar(entries: dict[str, bytes]) -> bytes:
    buf = _io.BytesIO()
    with _zipfile.ZipFile(buf, "w") as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()


def make_pe(functions: dict[str, bytes], machine=0x8664) -> bytes:
    """Minimal PE32+ DLL with one section exporting `functions` (code first, then the export directory)."""
    text = b"".join(code.ljust(16, b"\xcc") for code in functions.values())
    va, raw = 0x1000, 0x200
    names = sorted(functions)
    order = list(functions)
    edir = va + len(text)
    afun = edir + 40
    anames = afun + 4 * len(order)
    aords = anames + 4 * len(names)
    strs = aords + 2 * len(names)
    blob, name_rvas = b"", []
    for n in names:
        name_rvas.append(strs + len(blob))
        blob += n.encode() + b"\x00"
    exp = _struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, 0, 1, len(order), len(names), afun, anames, aords)
    exp += b"".join(_struct.pack("<I", va + 16 * i) for i in range(len(order)))
    exp += b"".join(_struct.pack("<I", r) for r in name_rvas)
    exp += b"".join(_struct.pack("<H", order.index(n)) for n in names)
    section = text + exp + blob
    size = (len(section) + 0x1FF) & ~0x1FF
    opt = bytearray(240)
    _struct.pack_into("<H", opt, 0, 0x20B)
    _struct.pack_into("<I", opt, 108, 16)
    _struct.pack_into("<II", opt, 112, edir, len(exp) + len(blob))
    coff = _struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, len(opt), 0x2022)
    shdr = _struct.pack("<8sIIIIIIHHI", b".text", len(section), va, size, raw, 0, 0, 0, 0, 0x60000020)
    head = bytearray(raw)
    head[0:2] = b"MZ"
    _struct.pack_into("<I", head, 0x3C, 0x40)
    hdr = b"PE\x00\x00" + coff + bytes(opt) + shdr
    head[0x40:0x40 + len(hdr)] = hdr
    return bytes(head) + section.ljust(size, b"\x00")


class FingerprintTest(unittest.TestCase):
    def setUp(self):
        self.fps = fpm.load()

    def scan(self, files: dict[str, bytes]) -> dict[tuple[str, str], dict]:
        with tempfile.TemporaryDirectory() as d:
            for rel, data in files.items():
                p = Path(d) / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)
            s = fpm.Scanner(self.fps)
            s.scan(Path(d))
        return {(g["component"], g["version"]): g for g in fpm.summarize(s.findings)}

    def test_version_strings(self):
        elf = b"\x7fELF" + b"\x00" * 60
        found = self.scan({
            "lib/libcrypto.so.1.1": elf + b"OpenSSL 1.1.1k  25 Mar 2021\x00OPENSSLDIR: \"/usr/lib/ssl\"\x00",
            "lib/libcurl.so.4": elf + b"libcurl/7.88.1\x00",
            "lib/libc.so.6": elf + b"GNU C Library (GNU libc) stable release version 2.36.\x00",
            "bin/php-fpm": elf + b"X-Powered-By: PHP/8.1.2\x00OpenSSL 3.0.2 15 Mar 2022\x00",   # header copy only
            "bin/sshd": elf + b"OpenSSH_9.3p1\x00/etc/ssh/sshd_config\x00",
            "bin/putty": elf + b"OpenSSH_2.3\x00",                                          # bug table, not OpenSSH
            "bin/xz": elf + b"xz (XZ Utils) 5.6.1\x00",
            # static curl 8 with only curl_version_info()'s bare string (Splunk's splunkd)
            "bin/splunkd": elf + b"libcurl lacks IDN support\x00alt-svc\x008.5.0\x00AsynchDNS\x00curl_version_info\x00",
        })
        self.assertEqual(set(found), {("openssl", "1.1.1k"), ("curl", "7.88.1"), ("glibc", "2.36"),
                                      ("php", "8.1.2"), ("openssh", "9.3p1"), ("xz", "5.6.1"), ("curl", "8.5.0")})
        self.assertEqual(found[("curl", "8.5.0")]["confidence"], 0.8)

    def test_version_probes_and_symbols(self):
        x86 = b"\xf3\x0f\x1e\xfa\xb8" + _struct.pack("<I", 0x1000009) + b"\xc3"
        arm = b"".join(_struct.pack("<I", i) for i in (0x52800120, 0x72A02000, 0xD65F03C0))   # movz/movk/ret
        found = self.scan({
            "a/libbrotlidec.so.1": make_elf({"BrotliDecoderVersion": x86, "BrotliDecoderDecompressStream": b"\xc3"}),
            "b/libbrotlidec.so.1": make_elf({"BrotliDecoderVersion": arm}, machine=0xB7),
            "c/libwebp.so.7": make_elf({"WebPGetDecoderVersion": b"\xb8\x02\x03\x01\x00\xc3"}),
            "d/liblzma.so.5": make_elf({"lzma_version_number": b"\xb8" + _struct.pack("<I", 50060012) + b"\xc3"}),
            # a program that only imports Brotli is not a copy of it
            "e/app": make_elf({"main": b"\xc3"}, imports=["BrotliDecoderDecompressStream", "BrotliDecoderVersion"]),
            # stripped static copy: only the built-in dictionary remains
            "f/firmware.bin": b"\x7fELF" + b"\x00" * 60 + b"timedownlifeleftbackcodedatashowonlysitecityopenjustlikefreeworktextyear",
        })
        self.assertIn(("brotli", "1.0.9"), found)
        self.assertEqual(len(found[("brotli", "1.0.9")]["locations"]), 2)       # x86-64 and AArch64
        self.assertIn(("libwebp", "1.3.2"), found)
        self.assertIn(("xz", "5.6.1"), found)
        self.assertEqual(found[("brotli", "")]["locations"], ["f/firmware.bin"])
        self.assertTrue(found[("brotli", "")]["notes"])

    def test_pe_export_probes(self):
        found = self.scan({
            "win/brotlidec.dll": make_pe({"BrotliDecoderVersion": b"\xb8\x00\x20\x00\x01\xc3",      # Wireshark's 1.2.0
                                          "BrotliDecoderDecompressStream": b"\xc3"}),
            "win/libwebp.dll": make_pe({"WebPGetDecoderVersion": b"\xb8\x02\x03\x01\x00\xc3"}),
            "win/arm64/liblzma.dll": make_pe({"lzma_version_number": b"".join(
                _struct.pack("<I", i) for i in (0x52800000 | (0x3ED4 << 5), 0x72A00000 | (0x2FB << 5), 0xD65F03C0))}, machine=0xAA64),
            "win/app.exe": make_pe({"main": b"\xc3"}),
        })
        self.assertIn(("brotli", "1.2.0"), found)
        self.assertIn(("libwebp", "1.3.2"), found)
        self.assertIn(("xz", "5.2.5"), found)          # 50020052 = 0x02FB3ED4, built by movz/movk
        self.assertNotIn(("brotli", ""), found)

    def test_string_probes_and_windows_libraries(self):
        lit = lambda pre, s: pre + s.encode() + b"\x00"  # noqa: E731
        found = self.scan({
            # push rbp; mov rbp,rsp; lea rax,[rip+2]; pop rbp; ret; "8.2.0" (Pillow's libharfbuzz)
            "lib/libharfbuzz.so": make_elf({"hb_version_string": lit(b"\x55\x48\x89\xe5\x48\x8d\x05\x02\x00\x00\x00\x5d\xc3", "8.2.0")}),
            "win/opus.dll": make_pe({"opus_get_version_string": lit(b"\x48\x8d\x05\x01\x00\x00\x00\xc3", "libopus 1.5.1")}),
            "win/lz4.dll": make_pe({"LZ4_versionNumber": b"\xb8\xf8\x2a\x00\x00\xc3"}),
            "win/zstd.dll": make_pe({"ZSTD_versionNumber": b"\xb8\x0a\x29\x00\x00\xc3"}),
            "win/libssh.dll": b"\x7fELF" + b"\x00" * 60 + b"SSH-2.0-libssh_0.12.2\x00",
            "win/gnutls.dll": b"\x7fELF" + b"\x00" * 60 + b"Enabled GnuTLS 3.8.13 logging...\x00",
            "win/lua54.dll": b"\x7fELF" + b"\x00" * 60 + b"$LuaVersion: Lua 5.4.6  Copyright (C) 1994-2023 Lua.org, PUC-Rio $\x00",
            "win/krb5_64.dll": b"\x7fELF" + b"\x00" * 60 + b"KRB5_BRAND: krb5-1.22.1-final 1.22.1 [date unknown]\x00",
            "lib/libother.so": make_elf({"hb_version_string": b"\x31\xc0\xc3"}),     # computes, not a literal
        })
        self.assertEqual(set(found), {("harfbuzz", "8.2.0"), ("opus", "1.5.1"), ("lz4", "1.10.0"), ("zstd", "1.5.6"),
                                      ("libssh", "0.12.2"), ("gnutls", "3.8.13"), ("lua", "5.4.6"), ("krb5", "1.22.1")})

    def test_common_library_fingerprints(self):
        elf = b"\x7fELF" + b"\x00" * 60
        found = self.scan({
            "lib/libz.so.1": elf + b" deflate 1.2.11 Copyright 1995-2017 Jean-loup Gailly and Mark Adler \x00",
            "lib/libpng16.so": elf + b" libpng version 1.6.40 - June 21, 2023\x00Application built with libpng-\x00",
            "bin/viewer": elf + b"libpng version 1.6.40\x00",                       # a program quoting png.h
            "lib/libtiff.so": elf + b"LIBTIFF, Version 4.5.1\x00",
            "lib/libjpeg.so": elf + b"libjpeg-turbo version 2.1.5.1 (build 20230701)\x00",
            "lib/libbz2.so": elf + b"1.0.8, 13-Jul-2019\x00bzip2/libbzip2: internal error number %d.\x00",
            "lib/libarchive.so": elf + b"libarchive 3.6.2\x00",
            "lib/libexpat.so": elf + b"expat_2.9.0\x00",
            "win/zlib-ng2.dll": elf + b" deflate 1.2.13 Copyright 1995-2022 Jean-loup Gailly and Mark Adler \x00 zlib-ng 2.1.5\x00",
            "app/code": elf + b"%s/%s Chrome/%s Electron/32.2.1\x00Chrome/128.0.6613.186 Electron/32.2.1\x00"
                              b"ELECTRON_RUN_AS_NODE\x00https://nodejs.org/download/release/v20.18.0/node-v20.18.0-headers.tar.gz\x00",
            "lib/libsqlite3.so": make_elf({"sqlite3_libversion_number": b"\xb8" + _struct.pack("<I", 3041002) + b"\xc3"}),
            "lib/liblcms2.so": make_elf({"cmsGetEncodedCMMversion": b"\xb8" + _struct.pack("<I", 2150) + b"\xc3"}),
            "lib/libpq.so": make_elf({"PQlibVersion": b"\xb8" + _struct.pack("<I", 160000) + b"\xc3"}),
        })
        want = {("zlib", "1.2.11"), ("libpng", "1.6.40"), ("libtiff", "4.5.1"), ("libjpeg-turbo", "2.1.5.1"), ("bzip2", "1.0.8"),
                ("libarchive", "3.6.2"), ("expat", "2.9.0"), ("zlib-ng", "2.1.5"), ("electron", "32.2.1"), ("chromium", "128.0.6613.186"),
                ("nodejs", "20.18.0"), ("sqlite", "3.41.2"), ("lcms2", "2.15"), ("libpq", "16.0")}
        self.assertEqual(set(found), want)
        self.assertEqual(found[("libpng", "1.6.40")]["locations"], ["lib/libpng16.so"])
        # a finding is linked when, and only when, the census tracks the component it names
        cat = catalog.load()
        doc = fpm.to_cyclonedx(list(found.values()), self.fps, "x", cat)
        for c in doc["components"]:
            linked = {p["value"] for p in c["properties"] if p["name"] == "xenolith:component"}
            want = cat.match_component(c["name"], c.get("version", ""), by_name_only=not c.get("version"))
            self.assertEqual(linked, {want} if want else set(), c["name"])

    def test_archives(self):
        log4j = jar({"META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties": b"groupId=org.apache.logging.log4j\nversion=2.14.1\n",
                     "org/apache/logging/log4j/core/lookup/JndiLookup.class": b"\xca\xfe\xba\xbe"})
        spring = jar({"META-INF/MANIFEST.MF": b"Implementation-Title: spring-beans\nImplementation-Version: 5.3.17\n",
                      "org/springframework/beans/BeanWrapperImpl.class": b"\xca\xfe\xba\xbe"})
        other = jar({"META-INF/MANIFEST.MF": b"Implementation-Title: other\nImplementation-Version: 9.9\n"})
        shaded = jar({"com/acme/shaded/org/apache/log4j/net/SocketNode.class": b"\xca\xfe\xba\xbe"})
        war = jar({"WEB-INF/lib/log4j-core-2.14.1.jar": log4j, "WEB-INF/lib/spring-beans-5.3.17.jar": spring,
                   "WEB-INF/lib/other.jar": other, "WEB-INF/lib/agent-all.jar": shaded})
        tgz = _io.BytesIO()
        with _tarfile.open(fileobj=tgz, mode="w:gz") as t:
            for name, data in {"opt/app/app.war": war,
                               "web/node_modules/react-server-dom-webpack/package.json": b'{"version": "19.0.0"}'}.items():
                info = _tarfile.TarInfo(name)
                info.size = len(data)
                t.addfile(info, _io.BytesIO(data))
        found = self.scan({"product.tgz": tgz.getvalue()})
        self.assertIn(("log4j-core", "2.14.1"), found)
        self.assertIn(("spring-framework", "5.3.17"), found)
        self.assertIn(("react-server-components", "19.0.0"), found)
        self.assertIn(("log4j-1", ""), found)                                  # shaded copy, version unknown
        self.assertNotIn(("log4j-core", ""), found)                            # same jar already gave the version
        self.assertNotIn(("spring-framework", "9.9"), found)                   # other jar's manifest

    def test_sibling_version(self):
        # Next.js strips "version" from the React packages it vendors; the version comes
        # from the React build next to them (stable and experimental channels)
        c = "package/dist/compiled/"
        tree = {c + "react-server-dom-webpack/package.json": b'{"name": "react-server-dom-webpack-builtin"}',
                c + "react-server-dom-webpack-experimental/package.json": b'{"name": "x"}',
                c + "react/cjs/react.production.js": b'exports.version = "19.0.0-rc-66855b96-20241106";',
                c + "react-experimental/cjs/react.production.js": b'exports.version = "19.0.0-experimental-66855b96-20241106";'}
        found = self.scan(tree)
        rc = found[("react-server-components", "19.0.0-rc-66855b96-20241106")]
        self.assertEqual(rc["confidence"], 0.8)
        self.assertTrue(rc["notes"])
        self.assertIn(("react-server-components", "0.0.0-experimental-66855b96-20241106"), found)  # npm's name
        self.assertNotIn(("react-server-components", ""), found)
        # the same layout inside a zip resolves through the archive
        found = self.scan({"next.zip": jar(tree)})
        self.assertIn(("react-server-components", "19.0.0-rc-66855b96-20241106"), found)
        # and inside a tarball (the npm layout)
        tgz = _io.BytesIO()
        with _tarfile.open(fileobj=tgz, mode="w:gz") as t:
            for name, data in tree.items():
                info = _tarfile.TarInfo(name)
                info.size = len(data)
                t.addfile(info, _io.BytesIO(data))
        found = self.scan({"next-15.0.4.tgz": tgz.getvalue()})
        self.assertIn(("react-server-components", "0.0.0-experimental-66855b96-20241106"), found)
        self.assertNotIn(("react-server-components", ""), found)
        # without the sibling: presence only, at the rule's own confidence
        del tree[c + "react/cjs/react.production.js"]
        found = self.scan(tree)
        self.assertEqual(found[("react-server-components", "")]["confidence"], 0.9)

    def test_java_runtimes(self):
        # build strings as real libjvm.so / jvm.dll files carry them (Temurin, SapMachine, Oracle 8),
        # a vendor tag in its own parentheses, and OpenJ9, which is not HotSpot
        elf, pe = b"\x7fELF" + b"\x00" * 60, b"MZ" + b"\x00" * 62
        jni = b"\x00JNI_CreateJavaVM\x00"
        found = self.scan({
            "a/lib/server/libjvm.so": elf + jni + b"OpenJDK 64-Bit Server VM (17.0.15+6) for linux-amd64 JRE (17.0.15+6), "
                                                  b"built on Apr 15 2025 00:00:00 by \"admin\" with gcc 10.3.0\x00",
            "b/bin/server/jvm.dll": pe + jni + b"OpenJDK 64-Bit Server VM (21.0.7+6-LTS) for windows-amd64 JRE (21.0.7+6-LTS), "
                                               b"built on 2025-04-15T00:00:00Z by \"admin\" with MS VC++ 17.7 (VS2022)\x00",
            "c/lib/server/libjvm.so": elf + jni + b"Java HotSpot(TM) 64-Bit Server VM (25.401-b10) for linux-amd64 JRE "
                                                  b"(1.8.0_401-b10), built on Dec 19 2023 by \"java_re\" with gcc 7.3.0\x00",
            "d/lib/server/libjvm.so": elf + jni + b"OpenJDK 64-Bit Server VM (17.0.13+11-LTS) for linux-amd64 JRE "
                                                  b"(Zulu17.54+33-CA) (17.0.13+11-LTS), built on 2024-10-07 by \"zulu_re\"\x00",
            # the same text in a program that doesn't define the JVM (an hs_err log reader)
            "e/bin/logviewer": elf + b"OpenJDK 64-Bit Server VM (21.0.1+12) for linux-amd64 JRE (21.0.1+12), built on x\x00",
            "f/lib/default/libj9vm29.so": elf + b"Eclipse OpenJ9 VM\x00openj9-0.51.0\x0017.0.15+6\x00",
        })
        self.assertEqual({k for k in found if k[0] in ("openjdk", "openj9")},
                         {("openjdk", "17.0.15+6"), ("openjdk", "21.0.7+6-LTS"), ("openjdk", "1.8.0_401-b10"),
                          ("openjdk", "17.0.13+11-LTS"), ("openj9", "0.51.0")})
        cat = catalog.load()
        self.assertEqual(cat.match_component(found[("openjdk", "17.0.15+6")]["name"], "17.0.15+6"), "openjdk")
        self.assertIsNone(cat.match_component(found[("openj9", "0.51.0")]["name"], "0.51.0"))

    def test_november_2026_rules(self):
        """Strings as they sit in Debian 12 builds (and Firefox ESR's platform.ini)."""
        elf = lambda body: b"\x7fELF" + b"\x00" * 60 + body
        found = self.scan({
            "usr/bin/git": elf(b"\x00git/2.39.5\x00GIT_USER_AGENT\x00\x002.39.5\x00"),
            "usr/sbin/named": elf(b"\x00libjemalloc.so.2\x00libisc-9.18.49-1~deb12u3-Debian.so\x00"),
            "usr/sbin/telnetd": elf(b"\x002.4\x00GNU inetutils\x00<bug-inetutils@gnu.org>\x00"),
            "usr/share/perl5/Image/ExifTool.pm": b"package Image::ExifTool;\n$VERSION = '12.57';\n",
            "opt/app/platform.ini": b"[Build]\nBuildID=20261103151912\nMilestone=153.7.0\n",
            "opt/other/platform.ini": b"[Platform]\nName=something else\n",
            "usr/lib/libwebkit2gtk-4.1.so.0": elf(b"(lambda at /build/reproducible-path/webkit2gtk-2.50.6/Source/WebCore/x.h:1)\x00"),
            "usr/sbin/dnsmasq": elf(b"/etc/dnsmasq.conf\x00dnsmasq-2.90\x00version.bind\x00Simon Kelley\x00"),
            "usr/lib/libsamba-util.so.0": elf(b"\x00LIBBSD_0.5\x00SAMBA_4.17.12_DEBIAN_SAMBA4\x00TEVENT_0.13.0\x00"),
            "usr/bin/sudo": elf(b"Sudo version %s\n\x001.9.13p3\x00Configure options: %s\n\x00"),
            "usr/bin/rsync": elf(b"protocol version mismatch -- is your shell clean?\x00\x003.5.0\x00copyright\x00"),
            "usr/lib/libnetsnmp.so.40": elf(b"NET-SNMP version: %s\x00\x00\x005.9.3\x00container.c\x00"),
            "usr/bin/curl-like": elf(b"\x003.5.0\x00no rsync text here\x00"),
            "opt/tv/libQt5WebEngineCore.so.5": elf(b"Mozilla/5.0 QtWebEngine/5.15.19 Chrome/87.0.4280.144 Safari/537.36\x00"),
            "opt/google/chrome/chrome": elf(b"(KHTML, like Gecko) %s Safari/537.36\x00158.0.8127.36\x00toString()"),
        })
        want = {("git", "2.39.5"), ("bind", "9.18.49"), ("inetutils", "2.4"), ("exiftool", "12.57"), ("gecko", "153.7.0"),
                ("webkit", "2.50.6"), ("dnsmasq", "2.90"), ("samba", "4.17.12"), ("sudo", "1.9.13p3"), ("rsync", "3.5.0"),
                ("net-snmp", "5.9.3"), ("chromium", "158.0.8127.36")}
        self.assertEqual(want - set(found), set())
        self.assertEqual({k for k in found if k[0] in {w[0] for w in want}}, want)   # one platform.ini, one rsync
        self.assertIn(("qtwebengine", "5.15.19"), found)                   # Qt's fork is not a Chromium patch level
        self.assertNotIn(("chromium", "87.0.4280.144"), found)

    def test_distribution_packages_are_marked(self):
        from xenolith.sources import notices as nmod
        self.assertTrue(nmod.is_distro_component({"name": "zlib", "version": "1-1", "found_by": "syft:dpkg-db-cataloger"}))
        self.assertTrue(nmod.is_distro_component({"name": "zlib", "version": "1.2.13", "pkg": "distro"}))
        self.assertTrue(nmod.is_distro_component({"name": "glibc", "version": "2.36-9+deb12u13"}))
        self.assertFalse(nmod.is_distro_component({"name": "zlib", "version": "1.2.13", "found_by": "java-archive-cataloger"}))

    def test_findings_are_linked_by_the_census(self):
        """The census decides what is tracked (Ben, 18 December 2026); the pack has no say. A
        finding is linked when catalog/components.yaml matches the name it reports."""
        cat = catalog.load()
        self.assertTrue(all(not hasattr(fp, "watchlist") for fp in self.fps))
        summary = [{"component": cid, "name": name, "group": "", "version": version, "confidence": 0.9,
                    "techniques": {"binary-analysis"}, "locations": ["x"], "evidence": [], "notes": set()}
                   for cid, name, version in (("zlib", "zlib", "1.2.13"), ("zlib", "zlib", ""), ("sqlite", "sqlite", "3.45.1"),
                                              ("samba", "samba", "4.17.12"))]
        doc = fpm.to_cyclonedx(summary, self.fps, "x", cat)
        links = [{p["value"] for p in c["properties"] if p["name"] == "xenolith:component"} for c in doc["components"]]
        want = [cat.match_component(g["name"], g["version"], by_name_only=not g["version"]) for g in summary]
        self.assertEqual(links, [{w} if w else set() for w in want])
        # a catalog that does not track a component leaves its findings unlinked, whatever the pack says
        class Empty:
            def match_component(self, *a, **k):
                return None
        bare = fpm.to_cyclonedx(summary, self.fps, "x", Empty())
        self.assertFalse(any(p["name"] == "xenolith:component" for c in bare["components"] for p in c["properties"]))
        self.assertIsNone(fpm.census_link("", "zlib", "3.0.0", cat))       # Ruby's zlib gem, by the census's version rule
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d) / "pack.yaml"
            bad.write_text("components:\n  foo:\n    name: foo\n    watchlist: false\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "watchlist key is no longer used"):
                fpm.load(bad)

    def test_findings_become_a_valid_submission(self):
        elf = b"\x7fELF" + b"\x00" * 60 + b"OpenSSL 3.0.13 30 Jan 2024\x00OPENSSLDIR: \"/x\"\x00"
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "fw").mkdir()
            (root / "fw" / "libcrypto.so.3").write_bytes(elf)
            s = fpm.Scanner(self.fps)
            s.scan(root / "fw")
            doc = fpm.to_cyclonedx(fpm.summarize(s.findings), self.fps, "fw")
            self.assertEqual(doc["components"][0]["evidence"]["occurrences"][0]["location"], "libcrypto.so.3")
            out = prepare.prepare(doc, supplier="Acme", product="Gateway", version="1.0", artifact="fw.bin",
                                  artifact_sha256="a" * 64, attest=True)
            inv, errors = community_sbom.check(out, "community/sboms/acme/gateway--1-0.cdx.json")
        self.assertEqual(errors, [])
        self.assertEqual(inv["components"], [{"name": "openssl", "version": "3.0.13", "confidence": 0.9, "found_by": "xenolith-fingerprint"}])
        self.assertNotIn("occurrences", json.dumps(out))                       # paths stay local


class NewNoticesFormatsTest(unittest.TestCase):
    def test_netapp_component_license(self):
        text = ("Components:\nComponent\nLicense\nabab 2.0.6\nBSD 3-clause \"New\" or \"Revised\" License\n"
                "acl (access control list)\n2.2.51\nGNU Lesser General Public License v2.1 only\n"
                "ACPICA\n(BSD 3-clause \"New\" or \"Revised\" License AND Intel License)\n"
                "@babel/plugin-transform-log\nical-assignment-operators 7.25.9\nMIT License\n"
                "xen-utils-3.2-1\n4.17.5+23-ga4e5191dc0\nGNU General Public License v2.0 only\n"
                "AGPGART Driver Routines\nUnspecified\nMIT License\n\n3\nbrotli 1.0.9\nMIT License\n"
                "Licenses:\nApache License 2.0 ...\nbogus 9.9\n")
        rows = notices.ex_component_license(text)
        self.assertEqual(rows, [("abab", "2.0.6"), ("acl (access control list)", "2.2.51"), ("ACPICA", ""),
                                ("@babel/plugin-transform-logical-assignment-operators", "7.25.9"),
                                ("xen-utils-3.2-1", "4.17.5+23-ga4e5191dc0"), ("AGPGART Driver Routines", ""),
                                ("brotli", "1.0.9")])

    def test_source_archive_listing(self):
        html = ('<html><head><title>Index of /ESeries/v11.70</title></head><body><a href="?C=N;O=D">Name</a>'
                '<a href="glibc-2.19-18+deb8u10.tar.gz">x</a><a href="h2-1.4.198-sources.jar">x</a>'
                '<a href="ESeries_v11.70_1607925826596.tgz">x</a><a href="PacHelper.js">x</a>'
                '<a href="linux_distro/">x</a></body></html>').encode()
        comps, used, kind = notices.extract(html, "text/html", "https://opensource.netapp.com/x/v11.70/")
        self.assertEqual((kind, used), ("listing", ["source_archives"]))
        self.assertEqual({(c["name"], c["version"]) for c in comps}, {("glibc", "2.19-18+deb8u10"), ("h2", "1.4.198")})

    def test_extreme_formats(self):
        text = ("jedis 2.9.0: https://github.com/xetorthio/jedis MIT License\n"
                "Apache Karaf :: Shell SSH 3.0.7: http://www.apache.org/karaf/ Apache License 2.0\n"
                "Packages that use this license: (acl (access control list) 2.3.1, D-Bus\n1.14.8, OpenSSL 3.0.10)\n")
        self.assertEqual(notices.ex_url_lines(text), [("jedis", "2.9.0"), ("Apache Karaf :: Shell SSH", "3.0.7")])
        self.assertEqual(notices.ex_license_groups(text), [("acl (access control list)", "2.3.1"), ("D-Bus", "1.14.8"),
                                                           ("OpenSSL", "3.0.10")])

    def test_black_duck_components(self):
        text = ("Components:\n\ngreenlet 3.2.5: http://pypi.python.org/pypi/greenlet : (Python Software\nFoundation License 2.0 AND MIT License)\n"
                "CRaSH 1.0.0-beta21 : GNU Lesser General Public License v2.1 or later\n"
                "ISeC AC User Controls vNext : Ivanti Internal\n"
                "JamesNK/Newtonsoft.Json 13.0.1 : MIT License\nMeeting at 10:30 : room 4\n\nLicenses:\n")
        rows = notices.ex_bd_components(text)
        self.assertEqual(rows, [("greenlet", "3.2.5"), ("CRaSH", "1.0.0-beta21"), ("JamesNK/Newtonsoft.Json", "13.0.1")])
        comps, used, kind = notices.extract(text.encode(), "text/plain", "https://help.example.com/attribution.txt")
        self.assertIn("bd_components", used)
        self.assertNotIn("component_license", used)     # the NetApp parser is skipped on Black Duck reports

    def test_table_lines(self):
        text = ("C Libraries for Gateway 6.17.3 SP10\nComponent Library/Dependency License\n"
                "Gateway Server libcrypto 1.0.2r OpenSSL License\nGateway\nNavigator charset 1.15.0.0 LGPL\n"
                "Gateway 6.17.3\n Axway Inc. 2022  4\n\nName Version License\n"
                "log4j-core-2.10.0.jar 2.10.0 Apache 2.0 License\njmxri-1.2.1.jar 1.2.1\nOracle Binary (Java SE and\nJavaFX)\n"
                "iaik_jce_full-5.61.jar 5,61 IAIK Commercial License\n")
        rows = notices.ex_table_lines(text)
        self.assertIn(("libcrypto", "1.0.2r"), rows)
        self.assertIn(("charset", "1.15.0.0"), rows)
        self.assertIn(("log4j-core", "2.10.0"), rows)
        self.assertIn(("jmxri", "1.2.1"), rows)
        self.assertIn(("iaik_jce_full", "5.61"), rows)
        self.assertNotIn(("Inc.", "2022"), rows)

    def test_name_version_lines(self):
        html = ("<html><body><p>The installer installs the following third party applications:</p><ul>"
                "<li><p>.NET Core 8.0.11</p></li><li><p>Apache Tomcat 10.1.48</p></li><li><p>Eclipse Temurin JRE 21.0.4+7</p></li>"
                "<li><p>IIS Server Roles (using Server Manager on Windows)</p></li><li><p>MongoDB 7.0</p><p>For more information see KB 1.</p></li>"
                "<li><p>Document Version 3.0</p></li><li><p>Putty 0.81</p></li></ul></body></html>").encode()
        comps, used, kind = notices.extract(html, "text/html", "https://documentation.example.com/third_party.html")
        self.assertEqual(used, ["name_version_lines"])
        self.assertEqual({(c["name"], c["version"]) for c in comps},
                         {(".NET Core", "8.0.11"), ("Apache Tomcat", "10.1.48"), ("Eclipse Temurin JRE", "21.0.4+7"),
                          ("MongoDB", "7.0"), ("Putty", "0.81")})
        # Without the third-party gate, or with structured data present, it stays quiet.
        self.assertEqual(notices.ex_name_version_lines("Apache Tomcat 10.1.48\nMongoDB 7.0\nPutty 0.81\n"), [])

    def test_bmc_product_library_table(self):
        html = ("<table><tr><th>Product/Library</th><th>Version</th><th>License terms and conditions</th><td></td></tr>"
                "<tr><td>@angular/core</td><td>18.2.13</td><td><a href='x'>@angular/core license text</a></td><td></td></tr>"
                "<tr><td>log4j-core</td><td>2.24.3</td><td>Apache 2.0</td><td></td></tr></table>").encode()
        comps, used, kind = notices.extract(html, "text/html", "https://docs.helixops.ai/bin/x/Third-party-product-terms-of-use/")
        self.assertEqual(used, ["html_table"])
        self.assertEqual([(c["name"], c["version"]) for c in comps], [("@angular/core", "18.2.13"), ("log4j-core", "2.24.3")])

    def test_jar_names_and_component_json(self):
        self.assertEqual(notices.ex_jar_names("commons-lang3-3. 18.0.jar 3.18.0 strings\ncommons-text-\n1.10.0.jar"),
                         [("commons-lang3", "3.18.0"), ("commons-text", "1.10.0")])
        body = json.dumps({"components": [{"name": "log4j-core", "version": "2.17.1"}], "licenses": []}).encode()
        comps, used, kind = notices.extract(body, "application/json", "https://www.veeam.com/services/license/content?file=x")
        self.assertEqual(comps, [{"name": "log4j-core", "version": "2.17.1"}])

    def test_java_xz_is_not_xz_utils(self):
        cat = catalog.load()
        self.assertIsNone(cat.match_component("xz", "1.10"))           # org.tukaani:xz (Java)
        self.assertEqual(cat.match_component("xz", "5.2.4"), "xz")


from xenolith.sources import apple as apple_src  # noqa: E402
from xenolith import fetch as fetch_mod  # noqa: E402


class MoreNoticesFormatsTest(unittest.TestCase):
    def test_homepage_table(self):
        text = ("MLNX_OFED:23.10-2 - Embedded Software Components\n"
                "Component name Component version name Home Page License names\n"
                "DPDK 22.11 https://www.dpdk.org BSD 3-clause \"New\" or \"Revised\" License\n"
                "OpenFabrics Enterprise Distribution - OFED 0.12, 4.16.0 https://www.openfabrics.org/downloads/rdmac\nm/\n"
                "(BSD 2-clause \"Simplified\" License OR GNU\nGeneral Public License v2.0 only)\n"
                "iproute2 6.1.0, 6.4.0 http://www.linuxfoundation.org/collaborate/wo\nrkgroups/networking/iproute2\n")
        rows = notices.ex_homepage_table(text)
        self.assertEqual(rows, [("DPDK", "22.11"), ("OpenFabrics Enterprise Distribution - OFED", "0.12"),
                                ("OpenFabrics Enterprise Distribution - OFED", "4.16.0"), ("iproute2", "6.1.0"), ("iproute2", "6.4.0")])

    def test_dll_names_and_toc_cleanup(self):
        text = ("Contents\n1 ST Introduction ........ 5\n2 Conformance Claims ........ 7\n"
                "Appendix B: List of Third-Party Libraries ........ 39\n\nAppendix B: List of Third-Party Libraries\nPVWA\n"
                "Autofac.dll\nBouncyCastle.Crypto.dll\nlog4net.dll\nCyberArk Security Target\nPage 40 of 41\nNewtonsoft.Json.dll\n")
        rows = notices.ex_dll_names(text)
        self.assertEqual(rows, [("Autofac", ""), ("BouncyCastle.Crypto", ""), ("log4net", ""), ("Newtonsoft.Json", "")])
        comps, used, kind = notices.extract(text.encode(), "text/plain", "https://example.com/security-target.txt")
        self.assertEqual(used, ["dll_names"])            # the numbered section headings are not components
        self.assertEqual(sorted(c["name"] for c in comps), ["Autofac", "BouncyCastle.Crypto", "Newtonsoft.Json", "log4net"])

    def test_siemens_numbered_toc(self):
        text = ("1. Third Party Software Components ............ 4\n1.1 Apache Xerces – Version 1.0.3 ............ 4\n"
                "1.12 libHaru – Version 2.3.0 RC2 ............ 41\n1.8 Angular 19.2.14 ............ 8\n")
        self.assertEqual(notices.ex_dotted_toc(text), [("Apache Xerces", "1.0.3"), ("libHaru", "2.3.0 RC2"), ("Angular", "19.2.14")])

    def test_discover_product_and_version_from_url(self):
        page = ('<a href="https://content.mellanox.com/Legal/MLNX_OFED/license_MLNX_OFED_24.10-0.pdf">License</a>'
                '<a href="https://content.mellanox.com/Legal/MFT/license_MFT_LINUX_mft-4.30.0.pdf">License</a>'
                '<a href="https://content.mellanox.com/Legal/license_HPCX_ucx_hpcx_v2.21.pdf">License</a>'
                '<a href="https://content.mellanox.com/Legal/3rdPartyNotice_MLNX_OFED_24.10-0.pdf">Notice</a>')
        rule = {"supplier": "NVIDIA", "index": "https://docs.nvidia.com/x", "link": r"/Legal/(?:[^/]+/)?license_[^/]+\.pdf$",
                "title": ".", "product_prefix": "NVIDIA ",
                "product_from_url": r"license_(?P<product>[A-Za-z][A-Za-z0-9_\-]*?)_(?:hpcx_?|mft-|open_sm_)?v?\d[\w.\-]*\.pdf$",
                "version_from_url": r"_(?:hpcx_?|mft-|open_sm_)?v?(?P<version>\d[\w.\-]*)\.pdf$"}
        original = fetch_mod.get_text
        fetch_mod.get_text = lambda url, **kw: page
        try:
            docs = notices.discover(rule, log=lambda *a: None)
        finally:
            fetch_mod.get_text = original
        self.assertEqual([(d["product"], d["version"]) for d in docs],
                         [("NVIDIA MLNX OFED", "24.10-0"), ("NVIDIA MFT LINUX", "4.30.0"), ("NVIDIA HPCX ucx", "2.21")])


class AppleSourceTest(unittest.TestCase):
    def test_releases_object_and_resolvers(self):
        js = ('!function(){}({1:[function(e,i,s){i.exports={macOS:{"macOS Tahoe 26":{"macOS 26.5":{AppleFileSystemDriver:"31",'
              'OpenSSH:"354.120.2",curl:"166.0.0.0.1"},"macOS 26.4":{OpenSSH:"354.100.6"}}},iOS:{"iOS 26":{"iOS 26.5":{WebKit:"7626.1"}}}}},{}]})')
        html = '<script src="/scripts/head.js"></script><script src="/scripts/main.built.abc.js"></script>'
        files = {
            "https://opensource.apple.com/releases/": html, "https://opensource.apple.com/scripts/main.built.abc.js": js,
            apple_src.RAW.format(project="OpenSSH", tag="354.120.2", path="openssh/version.h"):
                '#define SSH_VERSION\t"OpenSSH_10.2"\n#define SSH_PORTABLE\t"p1"\n',
            apple_src.RAW.format(project="OpenSSH", tag="354.100.6", path="openssh/version.h"): '#define SSH_VERSION "OpenSSH_10.2"\n',
            apple_src.RAW.format(project="curl", tag="166.0.0.0.1", path="curl/include/curl/curlver.h"): '#define LIBCURL_VERSION "8.7.1"\n',
        }

        def fake_get_text(url, **kw):
            if url in files:
                return files[url]
            raise fetch_mod.FetchError(url)

        original, cache = fetch_mod.get_text, apple_src.CACHE
        fetch_mod.get_text = fake_get_text
        apple_src.CACHE = Path(tempfile.mkdtemp()) / "apple_resolve.json"
        try:
            data = apple_src.releases_data()
            self.assertEqual(data["macOS"]["macOS Tahoe 26"]["macOS 26.5"]["OpenSSH"], "354.120.2")
            docs = apple_src.discover({"supplier": "Apple", "products": {"macOS": {"latest": 2}, "iOS": {"latest": 1}}}, log=lambda *a: None)
        finally:
            fetch_mod.get_text = original
            apple_src.CACHE = cache
        self.assertEqual([(d["product"], d["version"]) for d in docs], [("macOS", "26.5"), ("macOS", "26.4"), ("iOS", "26.5")])
        comps = {c["name"]: c for c in docs[0]["components"]}
        self.assertEqual(comps["OpenSSH"]["version"], "10.2p1")
        self.assertEqual(comps["curl"]["version"], "8.7.1")
        self.assertEqual(comps["AppleFileSystemDriver"]["version"], "")      # Apple tags are never versions
        self.assertEqual(comps["AppleFileSystemDriver"]["apple"], "AppleFileSystemDriver-31")
        self.assertEqual(docs[1]["components"][0], {"name": "OpenSSH", "version": "10.2", "apple": "OpenSSH-354.100.6"})
        self.assertTrue(docs[0]["url"].startswith("https://opensource.apple.com/releases/#macos-26.5"))


from xenolith import wanted as wanted_mod  # noqa: E402


class WantedTest(unittest.TestCase):
    CFG = {"vendors": [{"supplier": "Acme", "blocked": "login", "detail": "Behind a login.", "where": "Admin UI > Legal",
                        "products": [
                            {"product": "Gateway", "key": "acme/gateway", "guesses": [
                                {"component": "openssl", "confidence": "likely", "basis": "TLS VPN"},
                                {"component": "openssh", "confidence": "likely", "basis": "SSH admin"},
                                {"name": "Apache Tomcat", "confidence": "named", "basis": "Install guide", "version": "9.0"}]},
                            {"product": "Console", "guesses": [{"component": "curl", "confidence": "possible", "basis": "Agent"}]}]}]}

    def test_shipped_list_is_valid(self):
        cat = catalog.load()
        cfg = wanted_mod.load(ROOT / "catalog" / "wanted.yaml")
        self.assertEqual(wanted_mod.validate(cfg, set(cat.components)), [])
        self.assertGreater(sum(len(v["products"]) for v in cfg["vendors"]), 20)

    def test_validation_errors(self):
        bad = {"vendors": [{"supplier": "X", "blocked": "nope", "products": [{"product": "Y", "guesses": [
            {"component": "not-a-component", "confidence": "sure", "basis": ""},
            {"component": "openssl", "name": "also", "confidence": "likely", "basis": "b"},
            {"component": "curl", "confidence": "named", "basis": "b"}]}]}]}
        errors = " | ".join(wanted_mod.validate(bad, {"openssl", "curl"}))
        for needle in ("blocked must be", "unknown component", "confidence must be", "basis", "exactly one of", "needs a source"):
            self.assertIn(needle, errors)

    def test_build_drops_verified_guesses_and_fulfils(self):
        names = {"openssl": "OpenSSL", "openssh": "OpenSSH", "curl": "curl"}
        out = wanted_mod.build(self.CFG, component_names=names, remap={},
                               statements={"acme/gateway": {"openssh": "fixed"}},
                               inventories={"acme/console"}, known_keys={"acme/gateway"})
        by = {e["p"]: e for e in out["entries"]}
        gw = by["Gateway"]
        self.assertEqual(gw["status"], "wanted")
        self.assertTrue(gw["linked"])
        self.assertEqual([v["c"] for v in gw["verified"]], ["openssh"])
        self.assertEqual([g["n"] for g in gw["guesses"]], ["OpenSSL", "Apache Tomcat"])   # openssh guess dropped
        self.assertEqual(by["Console"]["status"], "fulfilled")                             # a component list arrived
        self.assertEqual(by["Console"]["k"], "acme/console")
        self.assertEqual(out["counts"], {"wanted": 1, "fulfilled": 1, "guesses": 2})
        self.assertEqual(out["entries"][0]["p"], "Console")                               # fulfilled listed first

    def test_guesses_never_reach_statements(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            build.build(catalog.load(), ROOT / "data", out)
            wanted = json.loads((out / "wanted.json").read_text())
            products = json.loads((out / "products.json").read_text())
            self.assertTrue(any(p.get("w") for p in products))
            guessed = {(e["k"], g["c"]) for e in wanted["entries"] for g in e["guesses"] if g.get("c")}
            for cid in {c for _, c in guessed}:
                rows = json.loads((out / "components" / f"{cid}.json").read_text())
                keys = {r["k"] for r in (rows if isinstance(rows, list) else rows.get("rows", []))}
                self.assertFalse({k for k, c in guessed if c == cid} & keys, cid)


class ResearchQueueTest(unittest.TestCase):
    def test_shipped_queue_is_valid(self):
        cfg = wanted_mod.load(ROOT / "catalog" / "research_queue.yaml")
        self.assertEqual(wanted_mod.validate_queue(cfg), [])
        self.assertGreater(len(cfg["products"]), 30)

    def test_unquoted_comma_is_caught(self):
        import yaml
        cfg = yaml.safe_load("sources: [{id: kev, name: x, url: 'https://x'}]\n"
                             "products:\n  - {supplier: A, product: B (one, two), category: C, why: [kev], status: not-checked}\n")
        self.assertTrue(any("unexpected field" in e for e in wanted_mod.validate_queue(cfg)))

    def test_queue_ordering_and_links(self):
        cfg = {"sources": [{"id": "kev"}], "products": [
            {"supplier": "A", "product": "Low", "key": "a/low", "category": "x", "why": ["kev"], "status": "not-checked"},
            {"supplier": "B", "product": "High", "key": "b/high", "category": "x", "why": ["kev"], "status": "not-checked"},
            {"supplier": "C", "product": "Lead", "category": "x", "why": [], "status": "lead-found"}]}
        q = wanted_mod.build_queue(cfg, products={"a/low": {"kev": 1}, "b/high": {"kev": 9}}, remap={})
        self.assertEqual([i["p"] for i in q["items"]], ["Lead", "High", "Low"])
        self.assertNotIn("k", q["items"][0])                 # not in the registry: no link
