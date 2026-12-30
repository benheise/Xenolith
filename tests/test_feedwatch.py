"""The hourly feed watch: what counts as new, what gets a line, and what other people's text can't do."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from xenolith import catalog, cve_watch, feedwatch, fetch

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime(2026, 12, 30, 20, 17, tzinfo=timezone.utc)
NO_LOGIN = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def record(cve, score=9.8, vector=NO_LOGIN, cna="acme", product="Widget", published="2026-12-30"):
    metrics = [{"cvssV3_1": {"baseScore": score, "vectorString": vector}}] if score is not None else []
    return {"cveMetadata": {"cveId": cve, "state": "PUBLISHED", "assignerShortName": cna, "datePublished": published + "T10:00:00Z"},
            "containers": {"cna": {"title": f"{product} flaw", "affected": [{"vendor": "V", "product": product}], "metrics": metrics}}}


def rss(*items):
    return ("<rss><channel>" + "".join(
        f"<item><guid>{g}</guid><title><![CDATA[{t}]]></title><link>https://feed.example/{g}</link><description>{d}</description>"
        f"<pubDate>Wed, {day} Dec 2026 10:00:00 +0000</pubDate></item>" for g, t, d, day in items) + "</channel></rss>").encode()


class World:
    """The network: addresses and what they answer, and the CVE records there are."""

    def __init__(self):
        self.pages, self.records, self.asked, self.log = {}, {}, [], []

    def get(self, url, marks, *, limit, data=None):
        self.asked.append(url)
        got = self.pages.get(url)
        if got is None:
            error = fetch.FetchError(f"{url}: 403")
            error.code = 403
            raise error
        if marks.get("etag") == str(hash(got)):
            return None, marks
        return got, {"etag": str(hash(got))}

    def get_record(self, url, **_):
        if url == cve_watch.DELTA_LOG:
            return json.dumps(self.log).encode()
        cve = url.rsplit("/", 1)[-1].removesuffix(".json")
        if cve not in self.records:
            raise fetch.FetchError(f"{url}: 404")
        return json.dumps(self.records[cve]).encode()


COMPONENT = SimpleNamespace(id="widget", upstream="https://github.com/acme/widget", security_page="", purl="", cpe="", cve_products=[{"product": ["Widget"]}],
                            cve_watch=True, osv_packages=[])
CAT = SimpleNamespace(reviewed={"CVE-2026-0001": "widget"}, cve_to_component={"CVE-2026-0001": "widget"}, components={"widget": COMPONENT})
FEED = {"id": "f", "name": "Feed", "kind": "news", "reader": "feed", "url": "https://feed.example/rss"}


@pytest.fixture
def world():
    return World()


def watch(world, state, feeds, now=NOW, candidates=None, days=None):
    w = feedwatch.Watch(CAT, candidates or {}, state, now, get=world.get, get_record=world.get_record, days=days)
    w.feeds([dict(f) for f in feeds])
    return w


def hour(world, state, feeds, n, **kw):
    return watch(world, state, feeds, now=NOW + timedelta(hours=n), **kw)


def test_the_catalog_is_valid_and_names_components_that_exist():
    feeds = feedwatch.load(ROOT / "catalog" / "watch_feeds.yaml")
    assert len(feeds) > 80
    known = catalog.load().components
    assert [(f["id"], c) for f in feeds for c in f.get("components") or [] if c not in known] == []


@pytest.mark.parametrize("wrong", ["id: Bad Id", "kind: rumour", "url: http://plain.example/", "colour: red", "reader: page", "reader: json", "only: often"])
def test_a_typing_error_in_the_catalog_is_an_error(tmp_path, wrong):
    entry = {"id": "x", "name": "X", "kind": "news", "url": "https://x.example/"}
    key, value = wrong.split(": ")
    path = tmp_path / "feeds.yaml"
    path.write_text(json.dumps({"feeds": [{**entry, key: value}]}))
    with pytest.raises(ValueError):
        feedwatch.load(path)


def test_the_first_read_is_silent_and_later_ones_tell_only_what_is_new(world):
    state = feedwatch.empty_state()
    world.records["CVE-2026-1111"] = world.records["CVE-2026-2222"] = record("CVE-2026-1111")
    world.pages[FEED["url"]] = rss(("a", "Old CVE-2026-1111", "", 29))
    assert watch(world, state, [FEED]).leads == []
    w = hour(world, state, [FEED], 1)
    assert w.leads == [] and w.counts["unchanged"] == 1
    world.pages[FEED["url"]] = rss(("b", "New CVE-2026-2222", "", 30), ("a", "Old CVE-2026-1111", "", 29))
    assert [x.cves for x in hour(world, state, [FEED], 2).leads] == [["CVE-2026-2222"]]
    world.pages[FEED["url"]] += b" "
    assert hour(world, state, [FEED], 3).leads == []


def test_a_cve_added_to_a_known_article_is_new(world):
    state = feedwatch.empty_state()
    world.records["CVE-2026-2222"] = record("CVE-2026-2222")
    world.pages[FEED["url"]] = rss(("a", "PaperCut under attack", "", 24))
    watch(world, state, [FEED])
    world.pages[FEED["url"]] = rss(("a", "PaperCut under attack", "Now CVE-2026-2222", 24))
    assert [x.cves for x in hour(world, state, [FEED], 1).leads] == [["CVE-2026-2222"]]


def test_a_flaw_is_told_again_only_when_the_news_is_stronger(world):
    kev = {"id": "kev", "name": "CISA KEV", "kind": "kev", "reader": "json", "url": "https://kev.example/", "key": "id", "cve": "id", "empty": True}
    code = {**kev, "id": "code", "name": "Code", "kind": "exploit", "url": "https://code.example/"}
    state, feeds = feedwatch.empty_state(), [FEED, code, kev]
    cve = "CVE-2026-2222"
    world.records[cve] = record(cve)
    world.pages = {FEED["url"]: rss(("z", "Nothing", "", 29)), kev["url"]: b"[]", code["url"]: b"[]"}
    watch(world, state, feeds)
    world.pages[FEED["url"]] = rss(("a", cve, "", 30), ("b", f"Also {cve}", "", 30))
    assert [x.kind for x in hour(world, state, feeds, 1).leads] == [feedwatch.COVERAGE]
    world.pages[code["url"]] = json.dumps([{"id": cve}]).encode()
    assert [x.kind for x in hour(world, state, feeds, 2).leads] == [feedwatch.CODE]
    world.pages[FEED["url"]] = rss(("c", f"Again {cve}", "", 30))
    assert hour(world, state, feeds, 3).leads == []
    world.pages[kev["url"]] = json.dumps([{"id": cve}]).encode()
    assert [x.kind for x in hour(world, state, feeds, 4).leads] == [feedwatch.KEV]


def test_two_sources_of_one_hour_share_a_line_and_the_strongest_leads(world):
    kev = {"id": "kev", "name": "CISA KEV", "kind": "kev", "reader": "json", "url": "https://kev.example/", "key": "id", "cve": "id", "empty": True}
    state = feedwatch.empty_state()
    world.records["CVE-2026-2222"] = record("CVE-2026-2222")
    world.pages = {FEED["url"]: rss(("z", "Nothing", "", 29)), kev["url"]: b"[]"}
    watch(world, state, [FEED, kev])
    world.pages = {FEED["url"]: rss(("a", "CVE-2026-2222", "", 30)), kev["url"]: b'[{"id": "CVE-2026-2222"}]'}
    (lead,) = hour(world, state, [FEED, kev], 1).leads
    assert lead.kind == feedwatch.KEV and [s for s, _ in lead.links] == ["CISA KEV", "Feed"]


def test_what_a_list_held_before_the_watch_began_is_not_news_from_another(world):
    lists = [{"id": i, "name": i, "kind": k, "reader": "json", "url": f"https://{i}.example/", "key": "id", "cve": "id", "empty": True}
             for i, k in (("kev", "kev"), ("enisa", "exploited"))]
    state = feedwatch.empty_state()
    world.pages = {"https://kev.example/": b'[{"id": "CVE-2021-44228"}]', "https://enisa.example/": b"[]"}
    watch(world, state, lists)
    world.pages["https://enisa.example/"] = b'[{"id": "CVE-2021-44228"}]'
    assert hour(world, state, lists, 1).leads == []


@pytest.mark.parametrize("title, rec, told", [
    ("CVE-2026-2222", 9.8, True), ("CVE-2026-2222", 5.3, False), ("CVE-2026-2222", None, True), ("CVE-2026-2222", "missing", True),
    ("CVE-2026-0001", 9.8, False),                                   # on the watchlist
    ("A nameless bug is exploited in the wild", "missing", True), ("Ten tips for a safer holiday", "missing", False)])
def test_what_an_article_has_to_say_to_get_a_line(world, title, rec, told):
    state = feedwatch.empty_state()
    if rec != "missing":
        world.records["CVE-2026-2222"] = record("CVE-2026-2222", rec)
    world.pages[FEED["url"]] = rss(("z", "Nothing", "", 29))
    watch(world, state, [FEED])
    world.pages[FEED["url"]] = rss(("a", title, "", 30))
    assert bool(hour(world, state, [FEED], 1).leads) is told


def test_a_components_own_feed_tells_advisories_without_a_cve(world):
    own = {**FEED, "kind": "advisory", "components": ["widget"]}
    for feed, told in ((own, 1), ({**own, "only": "cve"}, 0), ({**own, "only": "exploited"}, 0)):
        state = feedwatch.empty_state()
        world.pages[FEED["url"]] = rss(("z", "Nothing", "", 29))
        watch(world, state, [feed])
        world.pages[FEED["url"]] = rss(("a", "Security release 1.2", "", 30))
        assert len(hour(world, state, [feed], 1).leads) == told


def test_circls_rows_are_worth_what_their_list_is_worth():
    f = {"id": "c", "name": "CIRCL", "url": "https://c.example", "kind": "reported", "reader": "json", "list": "data", "key": "v", "origin": "o", "cve": "v"}
    cisa, previdian = "405284c2-e461-4670-8979-7fd2c9755a60", "caeb2787-0d58-4236-9039-7c86c3e566f3"
    items = feedwatch.read(json.dumps({"data": [{"v": "CVE-2026-1", "o": cisa}, {"v": "CVE-2026-1", "o": previdian}, {"v": "CVE-2026-1", "o": "new"}]}).encode(), f)
    assert [i.kind for i in items] == [feedwatch.KEV, feedwatch.REPORTED, feedwatch.REPORTED] and len({i.key for i in items}) == 3


def test_a_feed_that_fails_keeps_its_memory_and_is_named_once_after_a_day(world):
    state = feedwatch.empty_state()
    world.records["CVE-2026-2222"] = record("CVE-2026-2222")
    page = rss(("a", "Known", "", 29))
    world.pages[FEED["url"]] = page
    watch(world, state, [FEED])
    del world.pages[FEED["url"]]
    assert hour(world, state, [FEED], 1).told_off == []
    world.pages[FEED["url"]] = b"<html>Are you a robot?</html>"            # an answer without items is a failure as well
    assert len(hour(world, state, [FEED], 26).told_off) == 1
    assert hour(world, state, [FEED], 27).told_off == []
    world.pages[FEED["url"]] = rss(("b", "CVE-2026-2222", "", 30), ("a", "Known", "", 29))
    assert [x.cves for x in hour(world, state, [FEED], 28).leads] == [["CVE-2026-2222"]]


def test_a_changed_pattern_reads_an_unchanged_page_again(world):
    page = {"id": "p", "name": "P", "kind": "advisory", "reader": "page", "url": "https://p.example/", "pattern": "(A-\\d+)", "components": ["widget"]}
    state = feedwatch.empty_state()
    world.pages[page["url"]] = b"A-1 B-2"
    watch(world, state, [page])
    assert [x.title for x in hour(world, state, [{**page, "pattern": "([AB]-\\d+)"}], 1).leads] == ["B-2"]


def test_keys_that_left_a_feed_are_forgotten_and_present_ones_are_not():
    mem, item = {"ok": "x"}, feedwatch.Item("a")
    gone = feedwatch.Item("gone")
    day = NOW.date()
    feedwatch.remember(mem, [item, gone], day)
    later = day + timedelta(days=feedwatch.FORGET_DAYS + 1)
    assert feedwatch.remember(mem, [item], later) == [] and len(mem["seen"]) == 1


def test_a_broken_memory_stops_the_run_instead_of_starting_over(tmp_path):
    path = tmp_path / "state.json"
    path.write_text("{")
    with pytest.raises(ValueError):
        feedwatch.load_state(path)
    path.write_text('{"version": 9}')
    with pytest.raises(ValueError):
        feedwatch.load_state(path)


def test_feeds_in_atom_and_rdf_are_read():
    atom = b"""<feed xmlns="http://www.w3.org/2005/Atom"><entry><id>1</id><title type="html">A &amp;amp; B</title><link rel="self" href="https://x.example/s"/>
      <link href="/a"/><updated>2026-12-30T10:00:00Z</updated><summary>cve-2026-1234</summary></entry></feed>"""
    (item,) = feedwatch.read_feed(atom, {"url": "https://x.example/feed"})
    assert (item.key, item.title, item.url, item.day, item.cves) == ("1", "A & B", "https://x.example/a", "2026-12-30", ["CVE-2026-1234"])
    rdf = b"""<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns="http://purl.org/rss/1.0/" xmlns:dc="http://purl.org/dc/elements/1.1/">
      <item rdf:about="https://x.example/1"><title>T</title><link>https://x.example/1</link><dc:date>2026-12-29T01:00:00+09:00</dc:date></item></rdf:RDF>"""
    (item,) = feedwatch.read_feed(rdf, {"url": "https://x.example/feed"})
    assert (item.key, item.day) == ("https://x.example/1", "2026-12-29")


@pytest.mark.parametrize("body", [b'<!DOCTYPE r [<!ENTITY a "b">]><rss><item><title>&a;</title></item></rss>',
                                  '<!DOCTYPE r [<!ENTITY a "b">]><rss><item><title>&a;</title></item></rss>'.encode("utf-16")])
def test_entities_are_refused(body):
    with pytest.raises(ValueError):
        feedwatch.read_feed(body, {"url": "https://x.example/"})


def test_a_title_can_neither_ping_nor_command_nor_break_out(world):
    evil = "@everyone `x` \n::set-output name=a::b ##[add-mask]c <img src=x> ![p](https://t.example)\u202e CVE-2026-2222"
    state = feedwatch.empty_state()
    world.pages[FEED["url"]] = rss(("z", "Nothing", "", 29))
    watch(world, state, [FEED])
    world.pages[FEED["url"]] = rss(("a", evil, "", 30))
    (part,) = feedwatch.report(hour(world, state, [FEED], 1))
    (line,) = [x for x in part.splitlines() if x.startswith("- ")]
    title = line.split("`")[1]
    assert line.count("`") == 2 and "@everyone" in title and "![p]" in title
    assert "##[" not in part and "\u202e" not in part and not any(x.lstrip().startswith("::") for x in part.splitlines())


@pytest.mark.parametrize("url, linked", [("https://x.example/a b)c", True), ("javascript:alert(1)", False), ("https://user@x.example/", False),
                                         ("https://github.com/a/b/issues/1", False), ("https://github.com/a/b/security/advisories/GHSA-1", True)])
def test_links(url, linked):
    got = feedwatch.link("A [name](x)", url)
    assert got.startswith("[") is linked and (not linked or got.count(")") == 1 + got.split("](")[0].count(")"))


def delta(day, hours, new=(), updated=()):
    link = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/x/{}.json"
    return {"fetchTime": f"{day}T{hours:02}:00:00.000Z", "new": [{"cveId": c, "githubLink": link.format(c)} for c in new],
            "updated": [{"cveId": c, "githubLink": link.format(c)} for c in updated]}


def cve_list(world, state, n=0):
    w = feedwatch.Watch(CAT, {}, state, NOW + timedelta(hours=n), get=world.get, get_record=world.get_record)
    w.cve_list()
    return w


def test_the_cve_list_tells_a_record_once_it_has_its_score(world):
    state = feedwatch.empty_state()
    world.log = [delta("2026-12-30", 18, new=["CVE-2026-3000"])]
    assert cve_list(world, state).leads == []                                    # the first run starts from here
    world.log.append(delta("2026-12-30", 19, new=["CVE-2026-3001", "CVE-2026-3002"]))
    world.records = {"CVE-2026-3001": record("CVE-2026-3001", None, product="Other"), "CVE-2026-3002": record("CVE-2026-3002", 8.1)}
    assert [(x.cves, x.components) for x in cve_list(world, state, 1).leads] == [(["CVE-2026-3002"], ["widget"])]
    world.log.append(delta("2026-12-30", 20, updated=["CVE-2026-3001", "CVE-2019-1"]))      # CISA's score arrives; an old record is corrected
    world.records["CVE-2026-3001"] = record("CVE-2026-3001", 9.8, product="Other")
    (lead,) = cve_list(world, state, 2).leads
    assert lead.cves == ["CVE-2026-3001"] and feedwatch.MINOR in lead.notes
    assert cve_list(world, state, 3).leads == []


def test_records_that_could_not_be_read_are_read_again(world):
    state = feedwatch.empty_state()
    world.log = [delta("2026-12-30", 18)]
    cve_list(world, state)
    new = [f"CVE-2026-{n}" for n in range(4000, 4010)]
    world.log.append(delta("2026-12-30", 19, new=new))
    assert "cve-list" in cve_list(world, state, 1).failed
    world.records = {c: record(c) for c in new}
    assert len(cve_list(world, state, 2).leads) == 10


def test_minor_records_wait_for_better_company(world):
    state = feedwatch.empty_state()
    minor = feedwatch.Lead(feedwatch.COVERAGE, ["CVE-2026-1"], "Small thing", [("CVE list", "https://x.example/")], [], [feedwatch.MINOR])

    def said(n, *leads):
        w = feedwatch.Watch(CAT, {}, state, NOW + timedelta(hours=n), get=world.get, get_record=world.get_record)
        w.leads = list(leads)
        return "".join(feedwatch.report(w))
    assert said(0, minor) == "" and said(1) == ""
    assert "Small thing" in said(2, feedwatch.Lead(feedwatch.KEV, ["CVE-2026-2"], "Big", [("CISA KEV", "https://x.example/")], []))
    assert said(3) == "" and said(4, minor) == "" and "Small thing" in said(4 + feedwatch.HOLD_HOURS)


def test_a_long_report_is_split_into_comments(world):
    w = feedwatch.Watch(CAT, {}, feedwatch.empty_state(), NOW, get=world.get, get_record=world.get_record)
    w.leads = [feedwatch.Lead(feedwatch.KEV, [f"CVE-2026-{n}"], "x" * 150, [("CISA KEV", "https://x.example/" + "y" * 200)], []) for n in range(1000, 1400)]
    parts = feedwatch.report(w)
    assert len(parts) > 1 and all(len(p) < 65_536 for p in parts) and sum(p.count("**CVE-") for p in parts) == 400


def test_github_projects_and_their_advisories(world):
    assert feedwatch.github_projects([COMPONENT]) == {"acme/widget": ["widget"]}
    url = "https://api.github.com/repos/acme/widget/security-advisories?state=published&sort=published&direction=desc&per_page=30"

    def advisory(n, severity, cve=None):
        return {"ghsa_id": f"GHSA-{n}", "cve_id": cve, "summary": f"Flaw {n}", "severity": severity, "state": "published",
                "html_url": f"https://github.com/acme/widget/security/advisories/GHSA-{n}", "published_at": "2026-12-30T10:00:00Z"}
    state = feedwatch.empty_state()

    def run(n):
        w = feedwatch.Watch(CAT, {}, state, NOW + timedelta(hours=n), get=world.get, get_record=world.get_record)
        w.github(True)
        return [x.title for x in w.leads]
    world.pages[url] = b"[]"                                                      # a project without advisories: read, and nothing in it
    assert run(0) == []
    world.pages[url] = json.dumps([advisory(1, "high"), advisory(2, "low"), advisory(3, "medium", "CVE-2026-5000"), advisory(4, "critical", "CVE-2026-0001")]).encode()
    assert run(1) == ["Flaw 1"]


def test_a_run_in_which_most_sources_fail_is_a_failed_run(world):
    w = watch(world, feedwatch.empty_state(), [FEED])
    assert feedwatch.broken(w)
