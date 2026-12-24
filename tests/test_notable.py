import io
import json
import unittest
import zipfile
from datetime import date

from xenolith import fetch, notable

TODAY = date(2026, 12, 23)
NO_LOGIN = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def record(cve, product="Ops Manager", score=9.8, vector=NO_LOGIN, published="2026-12-22", cna="mongodb", ssvc=None):
    adp = [{"metrics": [{"other": {"type": "ssvc", "content": {"options": [{"Exploitation": ssvc}]}}}]}] if ssvc else []
    return {"cveMetadata": {"cveId": cve, "state": "PUBLISHED", "assignerShortName": cna,
                            "datePublished": published + "T10:00:00Z"},
            "containers": {"cna": {"title": f"{product} flaw", "affected": [{"vendor": "V", "product": product}],
                                   "metrics": [{"cvssV3_1": {"baseScore": score, "vectorString": vector}}]},
                           "adp": adp}}


def item(url, day="22 Dec 2026", title="T"):
    return f"<item><title><![CDATA[{title}]]></title><link>{url}</link><pubDate>Tue, {day} 10:00:00 +0000</pubDate></item>"


class Feeds(unittest.TestCase):
    def test_items_keep_recent_articles_on_the_feeds_own_host(self):
        text = "<rss>" + item("https://news.example/a", title="A &amp; B") + item("https://news.example/old", "01 Dec 2026") \
            + item("https://evil.example/x") + item("http://news.example/plain") + "</rss>"
        self.assertEqual(notable.feed_items(text, date(2026, 12, 21), "news.example"),
                         [{"url": "https://news.example/a", "title": "A & B", "date": "2026-12-22"}])

    def test_article_text_is_preferred_to_the_rest_of_the_page(self):
        page = "<nav>CVE-2026-1111</nav><article class='x'>cve-2026-2222</article><aside>CVE-2026-3333</aside>"
        self.assertEqual(notable.article_cves(page), ["CVE-2026-2222"])
        self.assertEqual(notable.article_cves("<nav>CVE-2026-1111</nav><div class='articlebody clear'>CVE-2026-2222</div>"),
                         ["CVE-2026-2222"])
        self.assertEqual(notable.article_cves("<p>CVE-2026-1111</p>"), ["CVE-2026-1111"])

    def test_roundups_are_skipped_and_failures_reported(self):
        host = notable.NEWS_FEEDS["SecurityWeek"][1]
        pages = {notable.NEWS_FEEDS["SecurityWeek"][0]: item(f"https://{host}/one") + item(f"https://{host}/many")
                 + item(f"https://{host}/gone"),
                 f"https://{host}/one": "CVE-2026-1111",
                 f"https://{host}/many": " ".join(f"CVE-2026-{n}" for n in range(2000, 2000 + notable.ROUNDUP + 1))}

        def get(url, **kw):
            if url not in pages:
                raise fetch.FetchError(f"{url}: 403")
            return pages[url]
        found, errors, read = notable.from_news(date(2026, 12, 21), get)
        self.assertEqual(found, {"CVE-2026-1111": [f"SecurityWeek https://{host}/one"]})
        self.assertEqual(read, 2)
        self.assertEqual(len(errors), len(notable.NEWS_FEEDS))      # three feeds down, one article down


class Leads(unittest.TestCase):
    def test_critical_no_login(self):
        self.assertTrue(notable.critical_no_login(record("CVE-2026-1")))
        self.assertFalse(notable.critical_no_login(record("CVE-2026-1", score=8.9)))
        self.assertFalse(notable.critical_no_login(record("CVE-2026-1", vector=NO_LOGIN.replace("PR:N", "PR:L"))))
        self.assertFalse(notable.critical_no_login(record("CVE-2026-1", vector=NO_LOGIN.replace("UI:N", "UI:R"))))
        self.assertFalse(notable.critical_no_login(record("CVE-2026-1", cna="Wordfence")))

    def test_run_lists_only_unknown_flaws_with_the_news_first(self):
        recs = [record("CVE-2026-155101", ssvc="none"), record("CVE-2026-1001", "Tracked"),
                record("CVE-2026-1002", "Candidate"), record("CVE-2026-1003", "Minor", score=5.0),
                record("CVE-2026-1004", "Newsworthy", score=7.5)]
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for r in recs:
                zf.writestr(r["cveMetadata"]["cveId"] + ".json", json.dumps(r))
        old = record("CVE-2020-9999", "Old", published="2020-01-01")

        def get(url, **kw):
            if url.endswith(".zip"):
                return buf.getvalue()
            if url.endswith("/2020/9xxx/CVE-2020-9999.json"):
                return json.dumps(old).encode()
            if url.endswith("deltaLog.json"):
                return b"[]"
            raise fetch.FetchError(url)

        def get_text(url, **kw):
            feed, host = notable.NEWS_FEEDS["BleepingComputer"]
            if url == feed:
                return item(f"https://{host}/n")
            if url == f"https://{host}/n":
                return "CVE-2026-1004 CVE-2026-1001 CVE-2026-7777"
            raise fetch.FetchError(url)

        def get_json(url, **kw):
            return [{"vulnerability": "cve-2020-9999", "count": 500}, {"vulnerability": "GHSA-x", "count": 3}]
        leads, errors, n = notable.run({"CVE-2026-1001"}, {"CVE-2026-1002": ("c", "s")}, 2, TODAY, get, get_text, get_json)
        self.assertEqual([x["id"] for x in leads], ["CVE-2026-1004", "CVE-2026-7777", "CVE-2026-155101"])
        self.assertEqual(leads[1]["summary"], "no public CVE record yet")
        self.assertEqual((leads[2]["score"], leads[2]["ssvc"], leads[2]["product"]), (9.8, "none", "V Ops Manager"))
        self.assertEqual(n["articles"], 1)

    def test_circl_failure_is_reported_not_fatal(self):
        def down(url, **kw):
            raise fetch.FetchError("down")
        leads, errors, n = notable.run(set(), {}, 1, TODAY, down, down, down)
        self.assertEqual(leads, [])
        self.assertTrue(any("CIRCL" in e for e in errors))
        self.assertEqual(n, {"articles": 0, "sighted": 0, "records": 0})


if __name__ == "__main__":
    unittest.main()
