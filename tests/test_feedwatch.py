"""The hourly feed watch: what counts as new, what gets a line, and what other people's text can't do."""

import gzip
import io
import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from xenolith import catalog, cve_watch, feedwatch, fetch, notable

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
        self.pages, self.records, self.asked, self.log, self.refusal, self.closed = {}, {}, [], [], 404, 403

    def get(self, url, marks, *, limit, data=None):
        self.asked.append(url)
        got = self.pages.get(url)
        if got is None:
            error = fetch.FetchError(f"{url}: {self.closed}")
            error.code = self.closed
            raise error
        if marks.get("etag") == str(hash(got)):
            return None, marks
        return got, {"etag": str(hash(got))}

    def get_record(self, url, **_):
        if url == cve_watch.DELTA_LOG:
            return json.dumps(self.log).encode()
        cve = url.rsplit("/", 1)[-1].removesuffix(".json")
        if cve not in self.records:
            error = fetch.FetchError(f"{url}: {self.refusal}")
            error.code = self.refusal
            raise error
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
    world.pages[FEED["url"]] = rss(("d", f"{cve} now exploited in the wild", "", 30))
    assert [x.kind for x in hour(world, state, feeds, 2.5).leads] == [feedwatch.SPOKEN]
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


def test_a_changed_pattern_reads_an_unchanged_page_again_and_takes_it_as_known(world):
    page = {"id": "p", "name": "P", "kind": "advisory", "reader": "page", "url": "https://p.example/", "pattern": "(A-\\d+)", "components": ["widget"]}
    state = feedwatch.empty_state()
    world.pages[page["url"]] = b"A-1 B-2"
    watch(world, state, [page])
    page = {**page, "pattern": "([AB]-\\d+)"}
    w = hour(world, state, [page], 1)
    assert w.leads == [] and "other keys" in w.told_off[0]
    world.pages[page["url"]] = b"A-1 B-2 B-3"
    assert [x.title for x in hour(world, state, [page], 2).leads] == ["B-3"]


def test_a_page_whose_keys_all_change_is_a_changed_page_and_a_feed_that_was_overrun_says_so(world):
    page = {"id": "p", "name": "P", "kind": "advisory", "reader": "page", "url": "https://p.example/", "pattern": "([a-z]+-\\d+)", "components": ["widget"]}
    state = feedwatch.empty_state()
    world.pages = {page["url"]: " ".join(f"a-{n}" for n in range(300)).encode(), FEED["url"]: rss(*((f"a{n}", "T", "", 29) for n in range(9)))}
    watch(world, state, [page, FEED])
    world.pages = {page["url"]: " ".join(f"b-{n}" for n in range(300)).encode(), FEED["url"]: rss(*((f"b{n}", "T", "", 29) for n in range(9)))}
    w = hour(world, state, [page, FEED], 1)
    assert w.leads == [] and len(w.told_off) == 2 and "changed page" in w.told_off[0] and "come and gone" in w.told_off[1]


def test_one_source_cannot_flood_the_report_and_what_it_loses_is_not_told(world):
    own = {**FEED, "kind": "advisory", "components": ["widget"]}
    state = feedwatch.empty_state()
    cves = [f"CVE-2026-{n}" for n in range(6000, 6100)]
    world.pages[FEED["url"]] = rss(("z", "Nothing", "", 29))
    watch(world, state, [own])
    world.pages[FEED["url"]] = rss(("z", "Nothing", "", 29), *((c, c, "", 30) for c in cves))
    w = hour(world, state, [own], 1)
    assert len(w.leads) == feedwatch.FLOOD and "75 further entries were left out" in "".join(feedwatch.report(w)) and len(state["cves"]) == feedwatch.FLOOD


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
    assert lead.cves == ["CVE-2026-3001"] and lead.kind == feedwatch.MINOR
    assert cve_list(world, state, 3).leads == []


def test_a_vendor_that_only_the_cve_list_can_be_asked_about_gets_a_few_lines(world):
    state, new = feedwatch.empty_state(), [f"CVE-2026-{n}" for n in range(5000, 5013)]
    world.log = [delta("2026-12-30", 18)]
    def read(n):
        w = feedwatch.Watch(CAT, {"CVE-2026-5011": "noted"}, state, NOW + timedelta(hours=n), get=world.get, get_record=world.get_record)
        w.vendors = {"dell": "Dell"}
        w.cve_list()
        return [x for x in w.leads if x.kind == feedwatch.COVERAGE]
    assert read(0) == []
    login = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    world.records = {c: record(c, 7.5, login, cna="Dell", product="PowerThing") for c in new}
    world.records[new[3]] = record(new[3], 8.8, login, cna="dell", product="PowerThing")
    world.records[new[10]] = record(new[10], 6.9, login, cna="dell", product="PowerThing")      # below the floor; 5011 is a candidate
    world.records[new[12]] = record(new[12], 8.8, login, cna="other", product="PowerThing")     # not a vendor on the list
    world.log.append(delta("2026-12-30", 19, new=new))
    first, second = read(1)
    assert first.title.startswith("Dell: ") and first.title.endswith("(and 7 more)") and first.cves[0] == new[3]
    assert sorted(first.cves + second.cves) == sorted(set(new) - {new[10], new[11], new[12]})
    world.log.append(delta("2026-12-30", 20, updated=new))
    assert read(2) == []


def test_microsofts_critical_flaws_get_a_line_each_unless_only_microsoft_runs_the_product(world):
    state, click = feedwatch.empty_state(), "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N"
    world.log = [delta("2026-12-30", 18)]
    ids = [f"CVE-2026-{n}" for n in range(6000, 6007)]

    def read(n):
        w = feedwatch.Watch(CAT, {ids[5]: "noted"}, state, NOW + timedelta(hours=n), get=world.get, get_record=world.get_record)
        w.critical = {"microsoft"}
        w.cve_list()
        return {x.cves[0]: x.kind for x in w.leads if len(x.cves) == 1}
    assert read(0) == {}
    world.records = {c: record(c, 9.8, cna="Microsoft", product="Exchange Server") for c in ids}
    world.records[ids[1]] = record(ids[1], 9.3, click, cna="microsoft", product="Exchange Server")
    world.records[ids[2]] = record(ids[2], 8.8, cna="microsoft", product="Windows")
    world.records[ids[3]]["containers"]["cna"]["tags"] = ["exclusively-hosted-service"]
    world.records[ids[4]] = record(ids[4], 9.8, cna="other", product="Exchange Server")
    world.log.append(delta("2026-12-30", 19, new=ids))
    assert read(1) == {ids[0]: feedwatch.COVERAGE, ids[1]: feedwatch.COVERAGE, ids[3]: feedwatch.MINOR, ids[4]: feedwatch.MINOR, ids[6]: feedwatch.COVERAGE}
    world.records[ids[2]] = record(ids[2], 9.1, cna="microsoft", product="Windows")                 # scored higher later
    world.log.append(delta("2026-12-30", 20, updated=ids))
    assert read(2) == {ids[2]: feedwatch.COVERAGE}


def test_a_folded_line_goes_when_its_flaw_gets_a_better_one():
    state = feedwatch.empty_state()
    for n, kind in enumerate((feedwatch.MINOR, feedwatch.COVERAGE)):
        w = feedwatch.Watch(CAT, {}, state, NOW + timedelta(hours=n))
        w.leads = [feedwatch.Lead(kind, ["CVE-2026-6000"], "Exchange", [("CVE list", "https://x.example/")], [])]
        if not n:
            w.leads.append(feedwatch.Lead(kind, ["CVE-2026-60001"], "Other", [("CVE list", "https://x.example/")], []))
        text = "".join(feedwatch.report(w))
        assert bool(text) is bool(n)
    assert text.count("**CVE-2026-6000**") == 1 and "no login needed (1)" in text and "**CVE-2026-60001**" in text


def test_odd_tags_do_not_stop_the_reading():
    for tags, hosted in ((None, False), (5, False), (True, False), ("exclusively-hosted-service", False), (["x", "exclusively-hosted-service"], True)):
        assert feedwatch.hosted_only({"containers": {"cna": {"tags": tags}}}) is hosted


def test_an_open_list_has_a_line_per_subject_and_counts_for_nothing_else(world):
    feed = {**FEED, "id": "fd", "name": "FD", "kind": "post", "skip": "^APPLE-SA-\\S+ (?!macOS)"}
    index = {**feed, "id": "fd-i", "reader": "page", "url": "https://feed.example/{month}/", "pattern": '<a name="(\\d+)">(?P<title>[^<]+)', "link": "{url}{key}", "empty": True}
    news, state = {**FEED, "url": "https://feed.example/news"}, feedwatch.empty_state()
    page = "https://feed.example/2026/Dec/"

    def run(n, posts, listed="", other=()):
        world.pages |= {feed["url"]: rss(("z", "Old", "", 29), *posts), page: ('<a name="0">Old' + listed).encode(), news["url"]: rss(("z", "Old", "", 29), *other)}
        w = hour(world, state, [feed, index, news], n)
        return w, [(x.title, x.cves, x.post) for x in w.leads]

    world.records = {"CVE-2026-8001": record("CVE-2026-8001", 5.0), "CVE-2026-8002": record("CVE-2026-8002", 9.8)}
    assert run(0, [])[1] == []
    w, got = run(1, [("b", "Re: Acme actively exploited 0day", "", 30), ("a", "Acme actively exploited 0day", "attackers exploit this in the wild", 30), ("c", "Old and watched CVE-2026-0001", "", 30),
                     ("d", "Low CVE-2026-8001", "", 30), ("e", "Big CVE-2026-8002", "", 30), ("f", "APPLE-SA-12-30-2026-1 iOS 27", "", 30), ("g", "APPLE-SA-12-30-2026-2 macOS 27", "", 30)],
                 '<a name="1">Acme actively exploited 0day<a name="2">Only in the index', [("n", "Acme fixes CVE-2026-8002", "", 30)])
    assert sorted(got) == sorted([("Acme actively exploited 0day", [], True), ("Old and watched CVE-2026-0001", ["CVE-2026-0001"], True), ("Low CVE-2026-8001", ["CVE-2026-8001"], True),
                                  ("Big CVE-2026-8002", ["CVE-2026-8002"], True), ("APPLE-SA-12-30-2026-2 macOS 27", [], True), ("Only in the index", [], True),
                                  ("Acme fixes CVE-2026-8002", ["CVE-2026-8002"], False)])
    assert state["cves"] == {"CVE-2026-8002": feedwatch.COVERAGE}                       # the article's doing, not the post's
    text = "".join(feedwatch.report(w))
    assert "speak of exploitation" not in text and text.index("Other high") < text.index("anyone can post there") and "(6)" in text
    w, got = run(2, [("h", "RE: Re: Only in the index", "", 30), ("i", "[FD] AW: Never seen", "", 30), ("j", "Only in the index", "", 30)])
    assert got == [] and sum("has had its line" in line for line in w.log) == 3


def test_a_post_past_the_limit_is_counted_once_and_an_empty_index_hides_no_gap(world):
    feed = {**FEED, "id": "fd", "name": "FD", "kind": "post"}
    index = {**feed, "id": "fd-i", "reader": "page", "url": "https://feed.example/i", "pattern": '<a name="(\\d+)">(?P<title>[^<]+)', "link": "{url}{key}", "empty": True}
    state = feedwatch.empty_state()
    world.pages = {feed["url"]: rss(("z", "Old", "", 29)), index["url"]: b'<a name="0">Old'}
    hour(world, state, [feed, index], 0)
    world.pages = {feed["url"]: rss(*((f"p{n}", f"Post {n}", "", 30) for n in range(30))), index["url"]: "".join(f'<a name="{n + 1}">Post {n}' for n in range(30)).encode()}
    w = hour(world, state, [feed, index], 1)
    assert len(w.leads) == feedwatch.FLOOD and w.over == {"FD": 5} and not w.told_off
    world.pages = {feed["url"]: rss(*((f"q{n}", f"Next {n}", "", 30) for n in range(6))), index["url"]: b"<html>changed</html>"}
    assert any("come and gone" in x for x in hour(world, state, [feed, index], 2).told_off)


def test_a_post_does_not_bring_the_folded_list_out_early():
    state, post = feedwatch.empty_state(), feedwatch.Lead(feedwatch.COVERAGE, [], "Post", [("FD", "https://x.example/")], [], post=True)
    for n, leads in enumerate(([feedwatch.Lead(feedwatch.MINOR, ["CVE-2026-6000"], "Big", [("CVE list", "https://x.example/")], [])], [post])):
        w = feedwatch.Watch(CAT, {}, state, NOW + timedelta(hours=n))
        w.leads = leads
        text = "".join(feedwatch.report(w))
    assert "Post" in text and "CVE-2026-6000" not in text and len(state["held"]["lines"]) == 1


def test_a_list_kept_by_the_month_reads_the_old_page_in_the_first_days():
    f = {"url": "https://x.example/{month}/"}
    assert feedwatch.addresses(f, {"ok": "2026-10-15T00:00:00+00:00"}, datetime(2027, 1, 5, tzinfo=timezone.utc)) == [
        f"https://x.example/{m}/" for m in ("2026/Oct", "2026/Nov", "2026/Dec", "2027/Jan")]
    for day, pages in ((1, ["2026/Dec", "2027/Jan"]), (4, ["2027/Jan"])):
        now = datetime(2027, 1, day, 3, tzinfo=timezone.utc)
        assert feedwatch.addresses(f, {"ok": (now - timedelta(hours=1)).isoformat()}, now) == [f"https://x.example/{p}/" for p in pages]


def test_the_list_of_critical_cnas_is_checked(tmp_path):
    assert feedwatch.load_critical(ROOT / "catalog" / "watch_feeds.yaml") == {"microsoft"}
    path = tmp_path / "feeds.yaml"
    path.write_text("critical_by_cve_list: microsoft")
    with pytest.raises(ValueError):
        feedwatch.load_critical(path)


def test_the_vendor_list_is_read_without_case_and_checked(tmp_path):
    path = tmp_path / "feeds.yaml"
    path.write_text("vendors_by_cve_list: {ProgressSoftware: Progress}")
    assert feedwatch.load_vendors(path) == {"progresssoftware": "Progress"}
    path.write_text("vendors_by_cve_list: [adobe]")
    with pytest.raises(ValueError):
        feedwatch.load_vendors(path)


def test_a_csaf_file_says_its_title_day_and_flaws_in_fields(world):
    feed = {"id": "c", "name": "CISA", "kind": "advisory", "reader": "page", "url": "https://feed.example/changes.csv",
            "pattern": r'(?m)^"?((?P<path>\d{4}/[\w.-]+\.json)"?,"?[\w:.+-]+)', "link": "https://feed.example/{path}", "article": "feed.example"}
    state, many = feedwatch.empty_state(), [f"CVE-2026-{n}" for n in range(7000, 7014)]

    def csaf(title, cves, day="2026-12-29T10:00:00Z"):
        return json.dumps({"document": {"title": title, "notes": [{"text": "like CVE-2026-9999"}], "tracking": {"initial_release_date": day}},
                           "vulnerabilities": [{"cve": c} for c in cves]}).encode()

    def run(n, **files):
        world.pages[feed["url"]] = "".join(f'"2026/{x}.json","2026-12-{30 if x == "old" else n}"\n' for x in [*files, "old"]).encode()
        world.pages |= {f"https://feed.example/2026/{x}.json": body for x, body in files.items()}
        return [(x.title, len(x.cves) + x.more, x.cves[0]) for x in hour(world, state, [feed], n).leads]

    assert run(0) == []
    assert run(1, a=csaf("Acme PLC", many), b=csaf("Acme HMI", ["CVE-2026-7100", many[0]])) == [("Acme PLC", 14, many[0]), ("Acme HMI", 1, "CVE-2026-7100")]
    assert run(2, c=csaf("Moved here", ["CVE-2026-7200"], "2025-01-22T10:00:00Z")) == []
    for n, broken in ((3, csaf("Cut off", ["CVE-2026-7300"])[:-3]), (4, b'{"message": "try later"}')):       # asked for again
        assert run(n, d=broken) == [] and state["sources"]["c"]["articles"]
        assert run(n + 2, d=b"\xef\xbb\xbf" + csaf(f"Whole {n}", [f"CVE-2026-730{n}"])) == [(f"Whole {n}", 1, f"CVE-2026-730{n}")]
    assert run(7, b=csaf("Acme HMI", ["CVE-2026-7100", "CVE-2026-7101"])) == [("Acme HMI", 1, "CVE-2026-7101")]          # a revision
    ten = {f"x{i}": csaf(f"Old {i}", [f"CVE-2024-80{i:02}"], "2024-01-02T00:00:00Z") for i in range(10)}
    assert run(8, **ten) == [] and run(9, **ten) == []                                  # also those that waited for a second run


def test_only_a_csaf_address_is_read_as_csaf(world, monkeypatch):
    feed, state = {**FEED, "article": "feed.example"}, feedwatch.empty_state()
    monkeypatch.setattr(feedwatch.time, "sleep", lambda s: None)
    world.pages[feed["url"]] = rss(("old", "Old", "https://feed.example/old", ""))
    hour(world, state, [feed], 0)
    world.pages[feed["url"]] = rss(("a", "New flaw CVE-2026-2222", "https://feed.example/a", ""), ("old", "Old", "https://feed.example/old", ""))
    world.pages["https://feed.example/a"] = b'{"error": "soft block"}'
    assert [x.cves for x in hour(world, state, [feed], 1).leads] == [["CVE-2026-2222"]]


def test_a_long_advisory_is_told_and_a_long_article_is_not(world):
    many = [f"CVE-2026-{n}" for n in range(3000, 3060)]
    for kind, told in (("advisory", 40), ("news", 0)):
        feed, state = {**FEED, "kind": kind, "article": "feed.example"}, feedwatch.empty_state()
        world.pages[feed["url"]] = rss(("old", "Old", "https://feed.example/old", ""))
        hour(world, state, [feed], 0)
        world.pages[feed["url"]] = rss(("a", "Kernel update", "https://feed.example/a", ""), ("old", "Old", "https://feed.example/old", ""))
        world.pages["https://feed.example/a"] = f"<article>{' '.join(many)}</article>".encode()
        w = hour(world, state, [feed], 1)
        assert sum(len(x.cves) + x.more for x in w.leads) == told
        assert any("only the newest 40" in line for line in w.log) is bool(told)


def test_a_posts_hashtag_names_a_cve_and_a_post_without_a_link_keeps_an_address():
    f = {"reader": "json", "url": "https://x.example/", "list": "feed", "key": "id", "title": "t", "cve": "t", "link": "{to}", "home": "https://x.example/me"}
    (a, b) = feedwatch.read(json.dumps({"feed": [{"id": 1, "t": "Fix it #CVE202652728 #KEV2026", "to": "https://y.example/"}, {"id": 2, "t": "Hi"}]}).encode(), f)
    assert (a.cves, a.url, b.url) == (["CVE-2026-52728"], "https://y.example/", "https://x.example/me")


def test_records_that_could_not_be_read_are_read_again(world):
    new = [f"CVE-2026-{n}" for n in range(4000, 4040)]
    for lost, whole_run in ((40, True), (4, False)):
        state = feedwatch.empty_state()
        world.log, world.records, world.refusal = [delta("2026-12-30", 18)], {c: record(c) for c in new[lost:]}, 503
        cve_list(world, state)
        world.log.append(delta("2026-12-30", 19, new=new))
        w = cve_list(world, state, 1)
        assert ("cve-list" in w.failed) is whole_run
        world.records = {c: record(c) for c in new}
        assert len(w.leads) + len(cve_list(world, state, 2).leads) == 40
        assert not state["sources"]["cve-list"]["again"]


def test_minor_records_wait_for_better_company(world):
    state = feedwatch.empty_state()
    minor = feedwatch.Lead(feedwatch.MINOR, ["CVE-2026-1111"], "Small thing", [("CVE list", "https://x.example/")], [])

    def said(n, *leads):
        w = feedwatch.Watch(CAT, {}, state, NOW + timedelta(hours=n), get=world.get, get_record=world.get_record)
        w.leads = list(leads)
        return "".join(feedwatch.report(w))
    assert said(0, minor) == "" and said(1) == ""
    assert "Small thing" in said(2, feedwatch.Lead(feedwatch.KEV, ["CVE-2026-2222"], "Big", [("CISA KEV", "https://x.example/")], []))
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


# --- what the review of 30 December 2026 found


def test_digits_of_other_scripts_are_no_cve_and_an_odd_entry_costs_only_itself(world, monkeypatch):
    state = feedwatch.empty_state()
    world.pages[FEED["url"]] = rss(("z", "Nothing", "", 29))
    watch(world, state, [FEED])
    world.records["CVE-2026-2222"] = record("CVE-2026-2222")
    world.pages[FEED["url"]] = rss(("a", "CVE-2026-\u0661\u0662\u0663\u0664 bug", "", 30), ("b", "CVE-2026-2222", "", 30), ("c", "CVE-2026-" + "9" * 5000, "", 30), ("d", "trips", "", 30))
    judge = feedwatch.Watch.judge
    monkeypatch.setattr(feedwatch.Watch, "judge", lambda self, f, i, g: 1 / 0 if i.title == "trips" else judge(self, f, i, g))
    w = hour(world, state, [FEED], 1)
    assert [x.cves for x in w.leads] == [["CVE-2026-2222"]] and "could not be judged" in w.told_off[0]


def test_no_line_is_too_long_for_a_comment(world):
    w = feedwatch.Watch(CAT, {}, feedwatch.empty_state(), NOW, get=world.get, get_record=world.get_record)
    w.leads = [feedwatch.Lead(feedwatch.KEV, ["CVE-2026-1111"], "t" * 90_000, [("n" * 90_000, "https://x.example/" + "y" * 70_000)] * 9, ["c" * 90_000])]
    w.look("z" * 90_000)
    assert all(len(p) < 20_000 for p in feedwatch.report(w))


def test_a_service_that_is_down_is_left_alone_after_a_few_failures(world, monkeypatch):
    asked = []

    def post(*a, **kw):
        asked.append(kw)
        raise fetch.FetchError("503")
    cat = SimpleNamespace(**{**vars(CAT), "components": {f"c{n}": SimpleNamespace(**{**vars(COMPONENT), "id": f"c{n}", "purl": f"pkg:npm/p{n}"}) for n in range(90)}})
    w = feedwatch.Watch(cat, {}, feedwatch.empty_state(), NOW, get=world.get, get_record=world.get_record, post=post)
    w.osv()
    assert len(asked) == 5 and asked[0]["timeout"] <= 20 and "osv" in w.failed


@pytest.mark.parametrize("text, said", [
    ("Now actively exploited in the wild", True), ("A zero-day in Widget", True), ("Attackers exploited the flaw", True), ("Active exploitation observed", True),
    ("We are not aware of this being exploited in the wild", False), ("The flaw could be exploited by anyone", False), ("There is no evidence that it was exploited", False),
    ("A critical Ivanti flaw that could allow remote code execution is being actively exploited", True),
    ("A bug that may let attackers run code has come under active exploitation in the wild", True),
    ("Attackers can bypass authentication in a vulnerability exploited in the wild since Monday", True),
    ("Unpatched Widget flaw without a fix is actively exploited", True), ("Hackers exploit critical RCE flaw in ByteDance AI agent", True),
    ("Hackers Are Exploiting a Vulnerability", True), ("Attackers could exploit this", False), ("It is not known to be exploited", False),
    ("The vendor has seen no reports of the flaw being exploited", False), ("To exploit the flaw, an attacker needs a login", False),
    ("Third Ivanti flaw to be exploited in the wild this year", True), ("CISA: the flaw is known to be exploited in the wild", True),
    ("The bug is believed to be actively exploited", True), ("CVE-2026-1111 appears to be exploited by ransomware gangs", True),
    ("Hackers began to actively exploit the flaw", True), ("Threat actors were observed exploiting the flaw", True),
    ("There is no public patch for the flaw, which is being actively exploited in the wild", True),
    ("No known fix exists for the vulnerability exploited in the wild", True), ("Hackers successfully exploited the bug", True),
    ("Attackers exploiting the flaw since Monday stole data", True), ("The bug has not been patched and is exploited", True),
    ("No exploitation in the wild has been observed", False), ("There is no in-the-wild exploitation", False),
    ("Microsoft has not observed exploitation in the wild", False), ("We have not seen any exploitation in the wild", False),
    ("We do not believe this was exploited in the wild", False), ("There have not been any reports of exploitation in the wild", False),
    ("The vendor is not currently aware of any exploitation in the wild", False), ("Not believed to have been exploited", False),
    ("No customers were exploited", False), ("Attackers exploiting this vulnerability could gain root", False),
    ("A file that, when exploited, runs code", False), ("An attacker who successfully exploited this vulnerability could take control", False),
    ("Reported by Trend Zero Day Initiative", False), ("How is it exploited? An attacker sends a request", False),
    ("How is CVE-2026-1111 being exploited?", False), ("How was the flaw exploited by attackers since May", True), ("The flaw is likely to be exploited", False),
    ("It hasn't been exploited", False), ("It is not theoretical. The bug was exploited on Monday", True), ("Exploit code is public", False)])
def test_what_speaks_of_exploitation(text, said):
    assert feedwatch.speaks_of_exploitation(text) is said


def test_exploitation_is_told_after_coverage_after_a_minor_line_for_watched_flaws_and_below_the_floor(world):
    state = feedwatch.empty_state()
    world.records = {"CVE-2026-2222": record("CVE-2026-2222"), "CVE-2026-3333": record("CVE-2026-3333", 6.5)}
    state["cves"] = {"CVE-2026-2222": feedwatch.COVERAGE, "CVE-2026-4444": feedwatch.MINOR}
    world.pages[FEED["url"]] = rss(("z", "Nothing", "", 29))
    watch(world, state, [FEED])
    told = ["CVE-2026-0001", "CVE-2026-2222", "CVE-2026-3333", "CVE-2026-4444"]
    world.pages[FEED["url"]] = rss(*((c, f"{c} is now exploited", "", 30) for c in told))
    leads = hour(world, state, [FEED], 1).leads
    assert sorted(x.cves[0] for x in leads) == told and {x.kind for x in leads} == {feedwatch.SPOKEN}


def test_code_for_an_old_flaw_that_is_watched_is_told(world):
    code = {"id": "m", "name": "M", "kind": "exploit", "reader": "json", "url": "https://m.example/", "key": "id", "cve": "id", "empty": True}
    state = feedwatch.empty_state()
    world.pages[code["url"]] = b"[]"
    watch(world, state, [code])
    world.pages[code["url"]] = b'[{"id": "CVE-2026-0001"}]'
    assert len(hour(world, state, [code], 1).leads) == 1
    assert not any(f.get("day") for f in feedwatch.load(ROOT / "catalog" / "watch_feeds.yaml") if f["kind"] == "exploit")


def test_a_long_list_shows_the_highest_and_only_what_it_shows_counts_as_told(world):
    cves = [f"CVE-2026-{n}" for n in range(7000, 7060)]
    world.records = {c: record(c, 9.8 if c == cves[-1] else 7.5 if n % 2 else 5.0) for n, c in enumerate(cves)}
    state, own = feedwatch.empty_state(), {**FEED, "kind": "advisory"}
    world.pages[FEED["url"]] = rss(("z", "Nothing", "", 29))
    watch(world, state, [own])
    world.pages[FEED["url"]] = rss(("a", "Sixty fixes", " ".join(cves), 30))
    (lead,) = hour(world, state, [own], 1).leads
    assert lead.cves[0] == cves[-1] and len(lead.cves) == feedwatch.SHOWN and lead.more == 30 - feedwatch.SHOWN
    assert set(state["cves"]) == set(lead.cves)


def test_a_record_that_was_not_read_is_not_called_missing_and_a_rejected_one_is_no_lead(world):
    state = feedwatch.empty_state()
    world.pages[FEED["url"]] = rss(("z", "Nothing", "", 29))
    watch(world, state, [FEED])
    world.records["CVE-2026-2222"] = {"cveMetadata": {"cveId": "CVE-2026-2222", "state": "REJECTED"}, "containers": {"cna": {}}}
    world.pages[FEED["url"]] = rss(("a", "CVE-2026-2222", "", 30), ("b", "CVE-2026-3333", "", 30))
    world.refusal = 429
    text = "".join(feedwatch.report(hour(world, state, [FEED], 1)))
    assert "CVE-2026-2222" not in text and "record not read" in text and "no public record" not in text


def test_articles_are_opened_until_they_have_been_read(world, monkeypatch):
    monkeypatch.setattr(feedwatch.time, "sleep", lambda s: None)
    feed = {**FEED, "article": "feed.example"}
    state = feedwatch.empty_state()
    world.pages[FEED["url"]] = rss(("z", "Nothing", "", 29))
    watch(world, state, [feed])
    names = [f"n{n}" for n in range(12)]
    world.records = {f"CVE-2026-{8000 + n}": record(f"CVE-2026-{8000 + n}") for n in range(12)}
    world.pages[FEED["url"]] = rss(*((n, f"Story {n}", "", 30) for n in names))
    pages = {f"https://feed.example/{n}": f"<nav>CVE-2026-9999</nav><article>cve-2026-{8000 + i}</article>".encode() for i, n in enumerate(names)}
    world.pages.update({u: p for u, p in pages.items() if not u.endswith("n0")})        # one that refuses, and more than one run opens
    got = [x.cves[0] for x in hour(world, state, [feed], 1).leads]
    assert len(got) == feedwatch.OPENED - 1
    got += [x.cves[0] for x in hour(world, state, [feed], 2).leads]
    world.pages.update(pages)
    got += [x.cves[0] for x in hour(world, state, [feed], 3).leads]                       # the feed itself answers "unchanged"
    assert sorted(got) == sorted(world.records) and "articles" not in state["sources"]["f"]


def test_a_window_grows_with_the_gap_and_a_new_quarter_reads_the_old_one_too():
    f = {"url": "https://x.example/{quarter}?from={since}&d={days}"}
    assert feedwatch.addresses(f, {}, NOW) == ["https://x.example/2026/q4?from=2026-12-27&d=3"]
    assert feedwatch.addresses(f, {"ok": "2026-12-20T20:17+00:00"}, NOW)[0].endswith("d=12")
    for day, ok, quarters in ((1, 1, 2), (4, 4, 1), (4, 0, 2)):
        now, last = datetime(2027, 1, day, 0, 17, tzinfo=timezone.utc), datetime(2026, 12, 31, 23, 17, tzinfo=timezone.utc) + timedelta(days=ok)
        assert len(feedwatch.addresses({"url": "https://x.example/{quarter}/"}, {"ok": last.isoformat()}, now)) == quarters


def test_a_message_of_a_quarters_last_hours_is_told(world):
    f = {"id": "i", "name": "oss", "kind": "advisory", "reader": "page", "url": "https://s.example/{quarter}/", "pattern": "<(\\d+)>(?P<title>[^<]+)", "link": "{url}{key}", "empty": True}
    state, eve = feedwatch.empty_state(), datetime(2026, 12, 31, 23, 17, tzinfo=timezone.utc)
    world.closed = 404
    world.pages["https://s.example/2026/q4/"] = b"<1>CVE-2026-1111"
    watch(world, state, [f], now=eve)
    world.pages["https://s.example/2026/q4/"] += b"<2>CVE-2026-2222"
    w = watch(world, state, [f], now=eve + timedelta(hours=1))                      # the new quarter's page isn't there yet
    assert [x.cves for x in w.leads] == [["CVE-2026-2222"]] and w.leads[0].links[0][1] == "https://s.example/2026/q4/2" and not w.failed
    world.pages["https://s.example/2027/q1/"] = b"<1>CVE-2026-3333"
    assert [x.cves for x in watch(world, state, [f], now=eve + timedelta(hours=9)).leads] == [["CVE-2026-3333"]]


def test_an_answer_without_its_list_is_a_failure_even_where_nothing_may_be_in_it():
    f = {"id": "c", "name": "C", "url": "https://c.example", "kind": "reported", "reader": "json", "list": "data", "key": "v", "empty": True}
    assert feedwatch.read(b'{"data": []}', f) == []
    with pytest.raises(ValueError):
        feedwatch.read(b'{"error": "no"}', f)


def test_hostile_text_takes_no_time():
    start = time.monotonic()
    feedwatch.read_feed(b"<rss>" + b"<item><title>&lt;" + b"&lt;" * 400_000 + b"</title></item></rss>", {"url": "https://x.example/"})
    feedwatch.read_feed(b"<rss>" + b"<item><title>x</title>" * 20_000 + b"</item>" * 20_000 + b"</rss>", {"url": "https://x.example/"})
    notable.article_cves("<article " * 400_000)
    notable.article_cves("articlebody" * 400_000)
    feedwatch.speaks_of_exploitation("no " * 100_000)
    assert time.monotonic() - start < 5


def test_an_answer_in_several_gzip_members_is_read_whole(monkeypatch):
    class Answer(io.BytesIO):
        headers, length = {"Content-Encoding": "gzip"}, 0
    monkeypatch.setattr(fetch, "urlopen", lambda *_: Answer(gzip.compress(b"a" * 100) + gzip.compress(b"b" * 100)))
    assert fetch.get_if_new("https://x.example/", {}, limit=1000)[0] == b"a" * 100 + b"b" * 100
    with pytest.raises(fetch.FetchError):
        fetch.get_if_new("https://x.example/", {}, limit=150)


# --- what the second review found


def opened(world, state, feed, text, page, n=1):
    world.records.setdefault("CVE-2026-2222", record("CVE-2026-2222"))
    world.pages[FEED["url"]] = rss(("z", "Nothing", "", 29))
    watch(world, state, [feed])
    world.pages[FEED["url"]] = rss(("a", text, "", 30))
    world.pages["https://feed.example/a"] = page
    return hour(world, state, [feed], n)


def test_what_a_page_adds_never_costs_the_feeds_own_cves_their_line(world):
    feed, many = {**FEED, "article": "feed.example"}, " ".join(f"CVE-2020-{n}" for n in range(1000, 1014)).encode()
    for page in (many, b"<article>" + many + b"</article>"):
        assert [x.cves for x in opened(world, feedwatch.empty_state(), feed, "CVE-2026-2222 is exploited", page).leads] == [["CVE-2026-2222"]]
    # a page that doesn't mark up its text adds nothing to a feed that names the flaw
    (lead,) = opened(world, feedwatch.empty_state(), feed, "CVE-2026-2222 is exploited", b"<p>CVE-2026-2222 <aside>CVE-2026-7777").leads
    assert lead.cves == ["CVE-2026-2222"]


def test_an_articles_text_is_found_between_the_cards_of_others():
    page = "<nav>CVE-2026-1111</nav><div class='articlebody'>CVE-2026-2222</div><article class='latest'>CVE-2026-3333</article>"
    assert notable.article_cves(page) == ["CVE-2026-2222"]
    assert notable.article_cves("<article>card</article><div id=articlebody>CVE-2026-2222</div>") == ["CVE-2026-2222"]


def test_a_site_that_refuses_its_articles_is_named_now_and_then_and_not_remembered_without_end(world, monkeypatch):
    monkeypatch.setattr(feedwatch.time, "sleep", lambda s: None)
    feed, state, said = {**FEED, "article": "feed.example"}, feedwatch.empty_state(), []
    for h in range(24 * 10):
        world.pages[FEED["url"]] = rss(*((f"n{h - n}", f"Story {h - n}", "", 30) for n in range(20)))
        said += hour(world, state, [feed], h).told_off
    assert 1 <= len(said) <= 2 and "could not be opened" in said[0] and len(state["sources"]["f"]["articles"]) <= feedwatch.WAITING


def test_exploitation_read_in_a_long_entry_survives_the_wait_for_its_article(world):
    feed, state = {**FEED, "article": "feed.example"}, feedwatch.empty_state()
    world.pages[FEED["url"]] = rss(("z", "Nothing", "", 29))
    watch(world, state, [feed])
    world.pages[FEED["url"]] = rss(("a", "A story", "x " * 2000 + "It is exploited in the wild", 30))
    assert hour(world, state, [feed], 1).leads == []
    state = json.loads(json.dumps(state))
    world.pages["https://feed.example/a"] = b"<article>CVE-2026-0001</article>"                  # on the watchlist
    assert [(x.kind, x.cves) for x in hour(world, state, [feed], 2).leads] == [(feedwatch.SPOKEN, ["CVE-2026-0001"])]


def test_one_malformed_entry_record_link_or_reply_costs_only_itself(world):
    state = feedwatch.empty_state()
    odd = {"id": "o", "name": "Odd", "kind": "advisory", "reader": "json", "url": "https://o.example/", "key": "k", "title": "k", "empty": True, "components": ["widget"]}
    world.pages = {odd["url"]: b"[]", FEED["url"]: rss(("z", "Nothing", "", 29))}
    watch(world, state, [odd, FEED])
    world.records["CVE-2026-2222"] = record("CVE-2026-2222")
    world.pages = {odd["url"]: b'[{"k": "\\ud800 bad"}]',
                   FEED["url"]: rss(("b", "CVE-2026-2222", "", 30)).replace(b"<channel>", b"<channel><item><guid>x</guid><title>t</title><link>https://[x</link></item>")}
    w = hour(world, state, [odd, FEED], 1)
    assert "CVE-2026-2222" in "".join(feedwatch.report(w)).encode().decode() and not w.failed
    json.dumps(state).encode()
    world.log = [delta("2026-12-30", 18)]
    cve_list(world, state)
    bad = record("CVE-2026-3001")
    bad["containers"]["cna"]["affected"] = bad["containers"]["cna"]["metrics"] = [None]
    world.log.append(delta("2026-12-30", 19, new=["CVE-2026-3001", "CVE-2026-3002"]))
    world.records.update({"CVE-2026-3001": bad, "CVE-2026-3002": record("CVE-2026-3002")})
    w = cve_list(world, state, 2)
    assert [x.cves for x in w.leads] == [["CVE-2026-3002"]] and "malformed" in w.told_off[0]


def test_a_source_that_breaks_off_leaves_the_others_their_say(monkeypatch, world):
    monkeypatch.setattr(feedwatch.Watch, "osv", lambda self: 1 / 0)
    world.log = [delta("2026-12-30", 18)]
    w = feedwatch.run(CAT, {}, [], feedwatch.empty_state(), NOW, get=world.get, get_record=world.get_record)
    assert "osv" in w.failed and "cve-list" in w.state["sources"] and "broke off" in w.told_off[0]


def test_a_first_read_of_exploit_code_does_not_silence_other_news(world):
    code = {"id": "m", "name": "M", "kind": "exploit", "reader": "json", "url": "https://m.example/", "key": "id", "cve": "id", "empty": True}
    state = feedwatch.empty_state()
    world.pages = {code["url"]: b'[{"id": "CVE-2026-2222"}]', FEED["url"]: rss(("z", "Nothing", "", 29))}
    watch(world, state, [code, FEED])
    world.pages[FEED["url"]] = rss(("a", "CVE-2026-2222 actively exploited", "", 30))
    assert len(hour(world, state, [code, FEED], 1).leads) == 1


def test_an_advisory_without_a_cve_is_told_once_whoever_brings_it(world):
    first, second = {**FEED, "components": ["widget"], "kind": "advisory"}, {**FEED, "id": "g", "url": "https://feed.example/other", "components": ["widget"], "kind": "advisory"}
    state = feedwatch.empty_state()
    nothing = rss(("z", "Nothing", "", 29))
    world.pages = {first["url"]: nothing, second["url"]: nothing}
    watch(world, state, [first, second])
    world.pages[first["url"]] = rss(("a", "Widget flaw", "", 30))
    assert len(hour(world, state, [first, second], 1).leads) == 1
    world.pages[second["url"]] = rss(("b", "Re: Widget flaw", "", 30))
    assert hour(world, state, [first, second], 2).leads == []
    w = feedwatch.Watch(CAT, {}, state, NOW, get=world.get, get_record=world.get_record)
    f, ghsa = {"kind": "advisory", "components": ["widget"]}, "GHSA-aaaa-bbbb-cccc"
    w.lines["GitHub: a/b"] = feedwatch.FLOOD                                  # past its lines, so it tells nothing
    for name, key in (("GitHub: a/b", ghsa), ("OSV", ghsa), ("GitHub: c/d", ghsa), ("Blog", "1"), ("Blog", "2")):
        w.judge({**f, "name": name}, feedwatch.Item(key, "T"), None)
    assert [x.links[0][0] for x in w.leads] == ["OSV", "Blog", "Blog"]


def test_a_huge_feed_stops_asking_for_records(world):
    state = feedwatch.empty_state()
    world.pages[FEED["url"]] = rss(("z", "Nothing", "", 29))
    watch(world, state, [FEED])
    cves = [f"CVE-2026-{n}" for n in range(10_000, 12_000)]
    world.records = {c: record(c, 5.0) for c in cves}
    world.pages[FEED["url"]] = rss(("z", "Nothing", "", 29), *((c, c, "", 30) for c in cves))
    w = hour(world, state, [FEED], 1)
    assert len(w._records) == feedwatch.LOOKUPS and "1600 further entries" in "".join(feedwatch.report(w))


# --- what the third review found


def test_an_advisory_with_hundreds_of_cves_gets_its_line(world):
    cves = [f"CVE-2026-{n}" for n in range(10_000, 10_450)]
    world.records = {c: record(c) for c in cves}
    w = feedwatch.Watch(CAT, {}, feedwatch.empty_state(), NOW, get=world.get, get_record=world.get_record)
    w.twins = set()
    w.judge({"name": "Feed", "kind": "advisory"}, feedwatch.Item("a", "Quarterly update", cves=cves), None)
    w.judge({"name": "Feed", "kind": "advisory"}, feedwatch.Item("b", "Another", cves=["CVE-2026-2222"]), None)
    assert [len(x.cves) + x.more for x in w.leads] == [450] and w.over == {"Feed": 1}


def test_a_page_read_late_knows_that_its_entry_named_the_flaw(world):
    feed, state = {**FEED, "article": "feed.example"}, feedwatch.empty_state()
    world.records["CVE-2026-2222"] = record("CVE-2026-2222")
    world.pages[FEED["url"]] = rss(("z", "Nothing", "", 29))
    watch(world, state, [feed])
    world.pages[FEED["url"]] = rss(("a", "CVE-2026-2222 is exploited", "", 30))
    assert len(hour(world, state, [feed], 1).leads) == 1
    world.pages["https://feed.example/a"] = b"<p>CVE-2026-2222 <div>CVE-2026-7777"
    assert hour(world, state, [feed], 2).leads == []


def test_a_sites_banner_is_not_every_articles_flaw(world, monkeypatch):
    monkeypatch.setattr(feedwatch.time, "sleep", lambda s: None)
    feed, state = {**FEED, "article": "feed.example"}, feedwatch.empty_state()
    world.pages[FEED["url"]] = rss(("z", "Nothing", "", 29))
    watch(world, state, [feed])
    for x in "abc":
        world.pages["https://feed.example/" + x] = b"<div>New: CVE-2026-7777</div>" + (b"<p>CVE-2026-2222" if x == "c" else b"")
    world.pages[FEED["url"]] = rss(("a", "One", "", 30), ("b", "Two", "", 30))
    assert hour(world, state, [feed], 1).leads == []
    world.pages[FEED["url"]] = rss(("c", "Three", "", 30))
    assert [x.cves for x in hour(world, state, [feed], 2).leads] == [["CVE-2026-2222"]]


def test_a_weekly_recap_is_left_out_whatever_its_page_names(world):
    many = " ".join(f"CVE-2020-{n}" for n in range(1000, 1014))
    feed = {**FEED, "article": "feed.example"}
    assert opened(world, feedwatch.empty_state(), feed, "Weekly recap: zero-days and more " + many, b"<article>CVE-2020-1000</article>").leads == []


def test_articles_that_are_gone_do_not_hold_up_the_others(world, monkeypatch):
    monkeypatch.setattr(feedwatch.time, "sleep", lambda s: None)
    world.closed = 404
    feed, state = {**FEED, "article": "feed.example"}, feedwatch.empty_state()
    world.records["CVE-2026-2222"] = record("CVE-2026-2222")
    world.pages[FEED["url"]] = rss(("z", "Nothing", "", 29))
    watch(world, state, [feed])
    world.pages[FEED["url"]] = rss(*((f"dead{n}", f"Dead {n}", "", 30) for n in range(9)))
    hour(world, state, [feed], 1)
    world.pages["https://feed.example/good"] = b"<article>CVE-2026-2222</article>"
    world.pages[FEED["url"]] = rss(("good", "Good", "", 30))
    assert len(hour(world, state, [feed], 2).leads) == 1


def test_a_flaw_named_in_passing_can_still_make_news(world):
    feed, state = {**FEED, "article": "feed.example"}, feedwatch.empty_state()
    world.records["CVE-2026-7777"] = record("CVE-2026-7777")
    w = opened(world, state, feed, "CVE-2026-2222 is exploited", b"<article>CVE-2026-2222, unlike CVE-2026-7777</article>")
    assert w.leads[0].cves == ["CVE-2026-2222", "CVE-2026-7777"]
    world.pages[FEED["url"]] = rss(("b", "CVE-2026-7777 now exploited in the wild", "", 30))
    assert [x.cves for x in hour(world, state, [feed], 2).leads] == [["CVE-2026-7777"]]
    world.pages[FEED["url"]] = rss(("c", "CVE-2026-7777 still exploited in the wild", "", 30))
    assert hour(world, state, [feed], 3).leads == []


def test_an_articles_text_is_not_looked_for_in_styles_menus_or_related_posts():
    for page, cves in (("<head><style>.articlebody{}</style></head><body><nav>CVE-2026-1111</nav><article>CVE-2026-2222</article>", ["CVE-2026-2222"]),
                       ("<article><div class=articlebody>none</div></article><div>Trending CVE-2026-1111</div>", []),
                       ("<p>CVE-2026-2222</p><aside>CVE-2026-1111</aside><navigation>CVE-2026-3333</navigation>", ["CVE-2026-2222", "CVE-2026-3333"])):
        assert notable.article_cves(page) == cves
    for hostile in ("<nav ", "<nav></nav>", "<script", "<aside><nav></aside></nav>"):
        notable.article_cves(hostile * 150_000)


def test_a_malformed_record_does_not_cost_its_neighbour_the_line(world):
    bad = record("CVE-2026-2222")
    bad["containers"]["cna"]["metrics"] = [None]
    world.records.update({"CVE-2026-2222": bad, "CVE-2026-3333": record("CVE-2026-3333")})
    state = feedwatch.empty_state()
    world.pages[FEED["url"]] = rss(("z", "Nothing", "", 29))
    watch(world, state, [FEED])
    world.pages[FEED["url"]] = rss(("a", "CVE-2026-2222 CVE-2026-3333", "", 30))
    w = hour(world, state, [FEED], 1)
    assert sorted(w.leads[0].cves) == ["CVE-2026-2222", "CVE-2026-3333"] and feedwatch.report(w)


def test_the_memory_of_the_first_version_is_taken_over(tmp_path):
    path = tmp_path / "s.json"
    path.write_text(json.dumps({"version": 1, "sources": {"f": {"ok": "x"}}, "cves": {f"CVE-2026-000{n}": n for n in range(1, 6)}}))
    state = feedwatch.load_state(path)
    assert list(state["cves"].values()) == [feedwatch.COVERAGE, feedwatch.CODE, feedwatch.REPORTED, feedwatch.LISTED, feedwatch.KEV]
    assert state["version"] == 2 and state["sources"] == {"f": {"ok": "x"}}
