"""The census pages in a real browser: selecting a statement, filtering, paging.

Runs on a built site (`python -m xenolith build`), in the browser that XENOLITH_CHROMIUM names or in Playwright's own
(`python -m playwright install chromium`). Without either it is skipped. The check of pull requests names one, and then a
browser that is missing or doesn't start is an error. Everything is served from the working tree on the loopback interface. The
browser knows no other host, so nothing outside is contacted, and a page that tries to reach one fails its test.
"""

import contextlib
import functools
import http.server
import importlib
import json
import os
import re
import threading
from datetime import date, timedelta
from pathlib import Path
from urllib.parse import urlsplit

import pytest

CHROMIUM = os.environ.get("XENOLITH_CHROMIUM")
sync_api = importlib.import_module("playwright.sync_api") if CHROMIUM else pytest.importorskip("playwright.sync_api")
DOCS = Path(__file__).resolve().parent.parent / "docs"


@pytest.fixture(scope="module")
def site():
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(DOCS))
    handler.log_message = lambda *a, **k: None
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)       # port 0: the system picks a free one, and it is listening on return
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}/index.html"
    server.shutdown()


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        try:
            # Chrome asks accounts.google.com for something whenever it starts. Here it finds no host but this one.
            b = p.chromium.launch(executable_path=CHROMIUM or None, args=["--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"])
        except Exception as e:                                                   # the package without its browser
            if CHROMIUM:
                raise
            pytest.skip(f"Chromium is not installed for Playwright: {e}")
        yield b
        b.close()


@contextlib.contextmanager
def page_at(browser, width, height=1000):
    ctx = browser.new_context(viewport={"width": width, "height": height})
    page = ctx.new_page()
    errors, outside = [], []
    page.on("pageerror", lambda e: errors.append(str(e)))
    ctx.on("request", lambda r: outside.append(r.url) if urlsplit(r.url).hostname not in (None, "127.0.0.1") else None)
    ctx.on("console", lambda m: outside.append(m.text) if "Content Security Policy" in m.text else None)      # what the page's own policy refuses never becomes a request
    yield page
    ctx.close()
    assert not errors and not outside, (errors, outside)


def wait_for(page, held):
    """Until the page has asked for the file that a test holds back, for 30 seconds at most."""
    for _ in range(3000):
        if held:
            return
        page.wait_for_timeout(10)
    raise AssertionError("the page never asked for the file")


def products():
    return json.loads((DOCS / "data" / "products.json").read_text(encoding="utf-8"))


def a_product(pred):
    """A product key whose statements satisfy `pred`, found in the data and not named in the test."""
    best = None
    for f in sorted((DOCS / "data" / "components").glob("*.json")):
        rows = json.loads(f.read_text(encoding="utf-8"))
        rows = rows if isinstance(rows, list) else rows.get("rows", [])
        by = {}
        for r in rows:
            by.setdefault(r["k"], []).append(r)
        for key, mine in by.items():
            if pred(mine):
                return key
    return best


def test_a_request_to_another_host_fails_the_test(site, browser):
    """Both kinds: a host that the page's policy allows (the lookup asks it about a CVE off the watchlist), and one that it refuses."""
    with pytest.raises(AssertionError, match="raw.githubusercontent.com"), page_at(browser, 1440) as page:
        with page.expect_request("https://raw.githubusercontent.com/**"):
            page.goto(site + "#v=CVE-2018-1000001")
    with pytest.raises(AssertionError, match="other.example"), page_at(browser, 1440) as page:
        page.goto(site + "#score")
        with page.expect_console_message(lambda m: "Content Security Policy" in m.text):
            page.evaluate("fetch('https://other.example/x').catch(() => 0)")


def test_selecting_a_statement_shows_it_beside_the_table_or_under_its_row(site, browser):
    with page_at(browser, 1500) as page:
        page.goto(site + "#c=dotnet-framework")
        page.wait_for_selector("#rows tr[data-i]")
        page.wait_for_selector("#st-h")
        first = page.inner_text("#rows tr[data-i='0'] a.name")
        assert page.inner_text("#st-h") == first                                  # the pane opens on the first row
        page.focus("#rows tr[data-i='3'] a.name")
        page.keyboard.press("Enter")
        assert page.inner_text("#st-h") == page.inner_text("#rows tr[data-i='3'] a.name")
        assert page.get_attribute("#rows tr[data-i='3'] a.name", "aria-current") == "true"
        assert page.get_attribute("#rows tr[data-i='3'] a.name", "aria-expanded") is None
        assert page.evaluate("document.activeElement.id") == "st-detail"         # from the keyboard, focus goes to the pane
        page.click("#st-detail [data-row]")
        assert page.evaluate("document.activeElement.closest('tr').dataset.i") == "3"
        assert page.locator("#rows tr.sel").count() == 1 and page.locator("#rows tr.drow").count() == 0
    with page_at(browser, 1300) as page:                                          # no room for the pane beside six columns
        page.goto(site + "#c=dotnet-framework")
        page.wait_for_selector("#rows tr[data-i]")
        assert not page.is_visible("#st-detail") and page.locator("#rows tr.drow").count() == 0
        assert page.get_attribute("#rows tr[data-i='2'] a.name", "aria-expanded") == "false"
        page.click("#rows tr[data-i='2'] a.name")
        assert page.locator("#rows tr[data-i='2'] + tr.drow").count() == 1
        assert page.get_attribute("#rows tr[data-i='2'] a.name", "aria-expanded") == "true"
        page.click("#rows tr[data-i='2'] a.name")                                 # pressing it again closes it
        assert page.locator("#rows tr.drow").count() == 0
        box = page.evaluate("(() => { const s = document.querySelector('.stt').closest('.tscroll'); return [s.scrollWidth, s.clientWidth, document.documentElement.scrollWidth, innerWidth]; })()")
        assert box[0] <= box[1] + 1 and box[2] <= box[3]                          # nothing scrolls sideways


def test_product_filters_hide_rows_and_a_reopened_row_opens_at_once(site, browser):
    key = a_product(lambda rows: len({r["st"] for r in rows}) >= 2 and len(rows) >= 4)
    assert key
    with page_at(browser, 1440) as page:
        page.goto(site + "#p=" + key)
        page.wait_for_selector("#prows tr[data-i]")
        rows = page.locator("#prows tr[data-i]")
        total = rows.count()
        chip = page.locator("[data-pf]:not([data-pf='']):not([data-pf='vr'])").first
        want, n = chip.get_attribute("data-pf"), int(chip.locator(".muted").inner_text().replace(",", ""))
        assert 0 < n < total
        page.click("#prows tr[data-i]:not([hidden]) [data-st] >> nth=0")
        assert page.locator("#prows tr.drow").count() == 1
        chip.click()
        shown = page.locator("#prows tr[data-i]:not([hidden])")
        assert shown.count() == min(n, 50) and page.locator("#prows tr.drow").count() == 0
        assert all(want in (s or "").split() for s in shown.evaluate_all("els => els.map(e => e.dataset.s)"))
        assert chip.get_attribute("aria-pressed") == "true"
        shown.first.locator("[data-st]").click()                                  # one press, not two, after a filter change
        assert page.locator("#prows tr.drow").count() == 1
        page.click("[data-pf='']")
        assert page.locator("#prows tr[data-i]:not([hidden])").count() == min(total, 50)


def test_a_hidden_button_is_not_drawn(site, browser):
    key = max(products(), key=lambda p: p["n"])["k"]                              # more than 50 statements, or there is no button
    with page_at(browser, 1440) as page:
        page.goto(site + "#p=" + key)
        page.wait_for_selector("#prows tr[data-i]")
        assert page.locator("#prows tr[data-i][hidden]").count()
        page.click("#pst-all")
        assert not page.is_visible("#pst-all")
        assert page.locator("#prows tr[data-i][hidden]").count() == 0


def test_old_product_address_opens_the_current_page(site, browser):
    key = a_product(lambda rows: True)
    name = next(p["p"] for p in products() if p["k"] == key)
    with page_at(browser, 1440) as page:
        page.route("**/data/moved.json", lambda r: r.fulfill(json={"old/name": key}))
        page.goto(site + "#p=old%2Fname")
        page.get_by_role("heading", name=name, exact=True, level=1).wait_for()
        assert page.evaluate("new URLSearchParams(location.hash.slice(1)).get('p')") == key
        page.evaluate("location.hash = '#p=no%2Fsuch'")
        page.get_by_role("heading", name="No product at this address").wait_for()


LONGER = {"acme|Acme": [["Web Server 7.1", 3, 0]], "other|Other": [["Box", 1, 0]], "bx|<b>X</b>": [["<i>Mail</i>", 1, 0, "mail"]],
          "x1|X1": [["Firmware", 1, 0]], "x2|X2": [["Firmware", 9, 0]], "x3|X3": [["Firmware", 2, 1]], "acme-ltd|Acme Ltd": [["Firmware", 0, 0]]}


@contextlib.contextmanager
def acme(site, browser, more=lambda r: r.fulfill(json=LONGER), width=1440):
    """The census with a few of Acme's products. `more` answers the request for the longer list."""
    names = ("Web", "Web Server", "Web Server 7", "Web Server 7.0 on Linux 9", "Mail Server", "Box 2", "OS 14", "OS 18", "OS 9", "<OS> 15", "OS 21", "OS 22", "OS Tools")
    with page_at(browser, width) as page:
        page.route("**/data/products.json", lambda r: r.fulfill(json=[{"k": "acme/" + "-".join(re.findall("[a-z0-9]+", n.lower())), "s": "Acme", "p": n, "c": {}, "n": 1} for n in names]))
        page.route("**/data/products_more.json", more)
        page.goto(site + "#census")
        page.wait_for_selector("#app h1")
        yield page


def open_dead(page, key):
    page.evaluate("k => { document.querySelector('#app').innerHTML = ''; location.hash = '#p=' + encodeURIComponent(k); }", key)
    page.get_by_role("heading", name="No product at this address").wait_for()


def offered(page):
    """The names under each heading, in the page's order."""
    return {h: names for h, *names in page.evaluate("[...document.querySelectorAll('#app h2')].map(h => [h.textContent, ...[...h.nextElementSibling.querySelectorAll('a')].map(a => a.textContent)])")}


# Functions, not bare expressions: Playwright evaluates those again and again with eval, which the page's policy refuses.
DONE = "() => /^No product here, /.test(document.querySelector('#status').textContent)"
CLOSEST, ANOTHER, OTHERS, LATER = "Closest by name", "The same name at another supplier", "The same name at other suppliers", "Also in CVE records and vendors' feeds"
CAUTION = "A close name isn't proof of the same product"


def test_an_address_without_a_product_shows_the_closest_names(site, browser):
    with acme(site, browser) as page:
        def at(key):
            open_dead(page, key)
            page.wait_for_function(DONE)
            found = offered(page)
            n = sum(map(len, found.values()))
            assert page.inner_text("#status") == f"No product here, {n or 'no'} close name{'' if n == 1 else 's'}"
            assert page.get_by_text(CAUTION).count() == bool(n)
            return found
        assert at("acme/web-server-7-1-on-linux-10") == {CLOSEST: ["Web Server 7.0 on Linux 9", "Web Server 7", "Web Server"], LATER: ["Web Server 7.1"]}
        assert at("acme/mail-server-9-lts") == {CLOSEST: ["Mail Server"]} and at("acme/mail-relay-server") == {CLOSEST: ["Mail Server"]}
        assert at("acme/mail-relay") == {}                                                             # one word of two is too little
        assert at("acme/web-proxy-tools") == {} and at("acme/fast-tools-web") == {CLOSEST: ["Web"]}       # a single word says little, unless it ends the name
        assert at("acme/web-10-proxy-tools") == {CLOSEST: ["Web"]}                                       # or a release's number follows
        assert at("acme/os-17") == {CLOSEST: ["OS 18", "<OS> 15", "OS 14", "OS 21", "OS 22"]}              # the nearest release first, and five at most
        assert not page.locator("#app os").count() and page.get_by_role("link", name="Search for “os”").count()
        assert at("acme/os-17-9") == {CLOSEST: ["OS 18", "<OS> 15", "OS 14", "OS 21", "OS 22"]}              # the 9 of "OS 9" is not this 9
        assert at("acme/os-14-9")[CLOSEST][0] == "OS 14"
        assert at("acme/mail-ser") == {CLOSEST: ["Mail Server"]} and at("acme/w") == {CLOSEST: ["Web", "Web Server", "Web Server 7", "Web Server 7.0 on Linux 9"], LATER: ["Web Server 7.1"]}    # cut off
        assert at("acme/box") == {CLOSEST: ["Box 2"], LATER: ["Box, from Other"]}
        assert at("acme/other-box") == {LATER: ["Box, from Other"]} and at("acme/an-other-box") == {} and at("acme/acme-box-3") == {CLOSEST: ["Box 2"]}
        assert at("acme/firmware") == {LATER: ["Firmware, from Acme Ltd", "Firmware, from X3", "Firmware, from X2"]}  # its own namesake, then CISA's list, then the number of CVEs
        assert at("nobody/web-server") == {ANOTHER: ["Web Server, from Acme"]} and at("nobody/none") == {}
        assert at("nobody/mail") == {LATER: ["<i>Mail</i>, from <b>X</b>"]} and not page.locator("#app i, #app b").count()
        def search(key):
            at(key)
            link = page.locator("#app a[href^='#q=']")
            return link.inner_text() if link.count() else None
        assert search("acme/tools-2") == "Search for “tools”" and search("nobody/none") is None           # what finds nothing isn't offered
        assert search("acme/relay") == search("acme") == "Search for “acme”" and page.get_by_role("link", name="browse the census").count()
        at("acme/box")
        assert page.get_by_role("link", name="Search for “box”").get_attribute("href") == "#q=box"
        page.click("text=Box 2")
        page.get_by_role("heading", name="Box 2", exact=True).wait_for()


def test_a_link_that_was_changed_on_its_way_finds_its_product(site, browser):
    with acme(site, browser) as page:
        for link in ("Acme/Mail_Server.", "acme/mail-server/", " acme/-mail--server-"):
            page.evaluate("k => { location.hash = '#p=' + encodeURIComponent(k); }", link)
            page.get_by_role("heading", name="Mail Server", exact=True).wait_for()
            assert page.evaluate("location.hash") == "#p=acme%2Fmail-server"
            page.evaluate("location.hash = '#census'")
            page.get_by_role("heading", name="Mail Server", exact=True).wait_for(state="detached")
        open_dead(page, "acme/\u202e<img src=x>Call 1-800" + "y" * 200)                     # and nobody can put a sentence of their own on the page
        assert page.inner_text(".lost") == "acme/img-src-x-call-1-800" + "y" * 94 + "…" and page.evaluate("location.hash").startswith("#p=acme%2F%E2%80%AE")
        for key in ("constructor", "\u202e"):
            open_dead(page, key)
            assert offered(page) == {} and page.locator(".lost").all_inner_texts() == ["constructor"][:key.isascii()] and not page.locator("a[href^='#q=']").count()


def test_the_closest_names_do_not_wait_for_the_longer_list(site, browser):
    held = []
    with acme(site, browser, lambda r: held.append(r)) as page:
        open_dead(page, "acme/web-server-7-1")
        first = {CLOSEST: ["Web Server 7", "Web Server", "Web Server 7.0 on Linux 9"]}
        assert offered(page) == first and page.get_by_text(CAUTION).count() == 1
        page.wait_for_function("() => document.activeElement.tagName === 'H1' && document.title.startsWith('No product at this address')")
        page.evaluate("window.links = [...document.querySelectorAll('#app a')]")
        held.pop().fulfill(json={"acme|Acme": [["Web Server 7.1 LTS", 3, 0]]})
        page.wait_for_function(DONE)
        assert offered(page) == {**first, LATER: ["Web Server 7.1 LTS"]} and page.get_by_text(CAUTION).count() == 1
        assert page.evaluate("links.length && links.every(a => a.isConnected)") and page.evaluate("document.activeElement.tagName") == "H1"
    with acme(site, browser, lambda r: held.append(r)) as page:                                  # a reader who has gone on is left alone
        for answer in (lambda r: r.fulfill(json={}), lambda r: r.abort()):
            open_dead(page, "acme/mail")
            page.evaluate("location.hash = '#p=acme%2Fbox-2'")
            page.get_by_role("heading", name="Box 2", exact=True).wait_for()
            said = page.inner_text("#status")
            page.evaluate("void (window.asked = moreProducts().catch(() => 0))")
            answer(held.pop())
            page.evaluate("asked.then(() => new Promise(done => setTimeout(done)))")
            assert page.inner_text("#app h1") == "Box 2" and page.inner_text("#status") == said
            page.evaluate("moreList = null")
    down = [True]
    with acme(site, browser, lambda r: r.abort() if down else r.fulfill(json={"acme|Acme": [["Mail Relay", 3, 0]]})) as page:
        open_dead(page, "acme/mail")
        page.get_by_text("The longer product list did not load, so some products may be missing here.").wait_for()
        assert offered(page) == {CLOSEST: ["Mail Server"]} and page.inner_text("#status") == "The longer product list did not load"
        down.clear()                                                                             # the next page asks again
        open_dead(page, "acme/mail-9")
        page.wait_for_function(DONE)
        assert offered(page) == {CLOSEST: ["Mail Server"], LATER: ["Mail Relay"]}


def test_nothing_moves_when_the_longer_list_arrives(site, browser):
    where = "() => [...document.querySelectorAll('#app h1, #app h2, #app a')].map(e => Math.round(e.getBoundingClientRect().top))"
    for width in (320, 375, 1440):
        held = []
        with acme(site, browser, lambda r: held.append(r), width) as page:
            open_dead(page, "acme/web-server-7-1")
            before = page.evaluate(where)
            held.pop().fulfill(json=LONGER)
            page.wait_for_function(DONE)
            assert len(before) > 5 and page.evaluate(where)[:len(before)] == before


@pytest.mark.parametrize("answer", ["continue_", "abort"])
def test_a_page_that_loads_late_is_not_drawn_over_the_next_one(site, browser, answer):
    """What the reader opened last stays, whether the file that the page before it waits for comes late or not at all."""
    product = a_product(lambda rows: True).replace("/", "%2F")
    waits_for = {f"#p={product}": "components/*", "#p=no%2Fsuch": "product_cves/*", "#c=log4j-core": "components/*", "#v=CVE-2021-44228": "cves", "#all": "cves", "#changes": "changes", "#w=list": "wanted",
                 "#q=zip": "products_more", "#census": "products"}
    drawn = "() => [document.title, document.querySelector('#status').textContent, document.querySelector('#app').innerHTML]"
    for address, file in waits_for.items():
        held = []
        with page_at(browser, 1440) as page:
            page.route(f"**/data/{file}.json", lambda r: held.append(r))
            page.goto(site + "#score")
            page.get_by_role("heading", level=1).wait_for()
            page.evaluate("() => { const load = loadJSON; window.loads = [productsReady.catch(() => 0)]; loadJSON = path => { const job = load(path); loads.push(job.catch(() => 0)); return job; }; }")
            page.evaluate("h => { location.hash = h; }", address)
            wait_for(page, held)
            page.evaluate("location.hash = '#score'")
            page.wait_for_function("() => document.title.startsWith('How the threat score works')")
            before = page.evaluate(drawn)
            for r in held:
                getattr(r, answer)()
            # Every file is there or given up, and whoever waited for one has gone on, perhaps to the next.
            page.evaluate("async () => { for (let n = -1; n !== loads.length;) { n = loads.length; await Promise.all(loads); await new Promise(done => setTimeout(done)); } }")
            assert page.evaluate(drawn) == before, address


def test_a_search_says_that_it_is_searching(site, browser):
    held = []
    with acme(site, browser, lambda r: held.append(r)) as page:
        page.evaluate("location.hash = '#q=box'")
        page.wait_for_function("() => document.querySelector('#status').textContent === 'Searching…'")
        wait_for(page, held)
        held.pop().fulfill(json=LONGER)
        page.get_by_role("heading", name="Also in CVE records").wait_for()
        assert "2 products" in page.inner_text("#status")
        for search in ("x3 firmware", "webserver71"):                                              # by the supplier's name too, and however it is spelled
            page.evaluate("q => { location.hash = '#q=' + encodeURIComponent(q); }", search)
            page.wait_for_function("() => /, 1 product, /.test(document.querySelector('#status').textContent)")


def test_a_card_names_a_component_that_got_its_id_from_cisas_words(site, browser):
    made_up = [{"id": "kev-acme-phone", "name": "Acme Phone"}, {"id": "kev-acme-long", "name": "Acme " + "Phone and " * 9}]
    with page_at(browser, 1440) as page:
        page.route("**/data/meta.json", lambda r: r.fulfill(json=(meta := r.fetch().json()) | {"components": meta["components"] + [{**meta["components"][0], **c} for c in made_up]}))
        page.route("**/data/products.json", lambda r: r.fulfill(json=[{"k": "acme/suite", "s": "Acme", "p": "Suite", "n": 3, "c": {**dict.fromkeys((c["id"] for c in made_up), "affected"), "log4j-core": "fixed"}}]))
        page.goto(site + "#q=Acme+Suite")
        page.wait_for_selector(".cst")
        assert page.locator(".cst").all_inner_texts() == ["Acme Phone: affected, no fix", "Acme Phone and Phone and Phone and Phon…: affected, no fix", "log4j-core: fix released"]


def open_product(page, site, **entry):
    """The page of a product that only the CVE lists know, with this list."""
    page.route("**/data/product_cves/*.json", lambda r: r.fulfill(json={"example/suite": {"s": "Example", "p": "Suite", "v": [], "c": [], "x": "", "t": "", **entry}}))
    page.goto(site + "#p=example%2Fsuite")
    page.wait_for_selector("#cves h2")
    return [" ".join(x.split()) for x in page.locator(".kpi").all_inner_texts()]


def test_a_product_page_counts_what_is_open_on_all_of_it(site, browser):
    """NetApp's pages opened with "0 statements with no fix", the watchlist's count, above lists full of open flaws."""
    with page_at(browser, 1440) as page:
        tiles = open_product(page, site, v=["2026-5", "2026-4", "2026-3", "2026-2", "2026-1"], c=[8, 9.8, 7, 5, None], x="nnnnn", t="lam-f", n=["2025-1"], k={"CVE-2026-4": "2026-12-01"},
                             note="This list is incomplete.")
        assert tiles == ["5 CVEs on this product 1 in CISA KEV", "2 CVEs with no fix stated 1 more fixed in part; a statement on 5"]
        assert page.inner_text("#cves .notice") == "This list is incomplete."
        page.click(".kpi:nth-child(2)")                                             # leads to the open ones, and to those of which nobody says whether there is a fix
        assert page.locator("#pcv-out a.id").all_inner_texts() == ["CVE-2026-4", "CVE-2026-5"] and page.evaluate("document.activeElement.id") == "pcv-title"


def test_a_count_with_flaws_of_releases_in_it_opens_both_lists(site, browser):
    """StorageGRID's 57 open flaws led to its list of all 402, beside the releases."""
    with page_at(browser, 1440) as page:
        open_product(page, site, v=["2026-4", "2026-3"], c=[9.8, 7], x="nn", t="fa", all=[3, 0, 3, 2, 0], r=[["Suite 9", "example/suite-9", 2, 1]])
        page.click(".kpi:nth-child(2)")
        assert page.locator("#pcv-out a.id").all_inner_texts() == ["CVE-2026-3"] and page.locator("#cves details[open] li").count() == 1


def test_a_product_counts_the_flaws_of_its_releases_too(site, browser):
    """Ubuntu's page said "0 CVEs with no fix": it had two CVEs of its own, and Ubuntu 24.04 LTS 17,000 open ones."""
    with page_at(browser, 1440) as page:
        tiles = open_product(page, site, v=["2026-4"], c=[9.8], x="n", t="f", all=[30, 2, 28, 12, 1],
                             r=[["Suite 4.2", "example/suite-4-2", 1, 1], *([f"Suite {n}", f"example/suite-{n}", 1200, 0] for n in range(20, 0, -1))])
        assert tiles == ["30 CVEs on this product and its 21 releases 2 in CISA KEV", "12 CVEs with no fix stated 1 more fixed in part; a statement on 28"]
        assert not page.locator("#cves details[open]").count() and "its releases' lists have more" in page.inner_text("#cves")
        page.click(".kpi:nth-child(2)")                                             # its own list has none of the 12, so this leads to the releases
        page.wait_for_selector("#cves details[open]")
        assert page.locator("#cves details li").all_inner_texts()[:2] == ["Suite 4.2 1 CVE, 1 with no fix stated", "Suite 20 1,200 CVEs"]
        assert page.locator("#cves details a").first.get_attribute("href") == "#p=example%2Fsuite-4-2"


def test_a_product_known_by_its_releases_leads_to_them(site, browser):
    with page_at(browser, 390) as page:
        assert open_product(page, site, r=[[f"Suite {n}", f"example/suite-{n}", n, 0] for n in range(20, 0, -1)], all=[20, 0, 20, 0, 0]) == [
            "20 CVEs on this product and its 20 releases 0 in CISA KEV", "0 CVEs with no fix stated a statement on 20"]
        assert "isn't built yet" not in page.inner_text("#cves") and not page.locator("#cves details[open]").count()       # a long list is folded
        page.click("#cves summary")
        assert page.locator("#cves details a").count() == 20 and page.evaluate("document.documentElement.scrollWidth <= innerWidth")


def test_the_watchlists_own_count_stands_where_no_feed_speaks(site, browser):
    key = next(p["k"] for p in products() if p["c"] and not p.get("vs"))
    with page_at(browser, 1440) as page:
        page.goto(site + "#p=" + key.replace("/", "%2F"))
        page.wait_for_selector(".kpis")
        assert "statements with no fix" in page.inner_text(".kpis") and "with no fix stated" not in page.inner_text(".kpis")


# ---------------------------------------------------------------- what vendors say, on a CVE's page

CVE = "CVE-2021-44228"                    # on the watchlist, so its page asks no outside service

FEEDS = [
    {"id": "vendor", "name": "Example Vendor", "page": "https://vendor.example/{cve}", "file": "https://vendor.example/{cve_lower}.json", "read": "2026-12-24", "terms": "CC BY 4.0"},
    {"id": "agency", "name": "Example Agency", "copy": True, "file": "https://agency.example/{cve}.json", "read": "2026-12-24", "terms": "Facts only"},
    {"id": "slow", "name": "Slow Vendor", "read": "2026-12-01"},
    {"id": "behind", "name": "Busy Vendor", "read": "2026-12-24", "left": 1500},
]
PRODUCTS = [["Example", name, "example/" + name.lower().replace(" ", "-").replace(".", "-")] for name in
            ("Two Packages", "Partly Clear", "Suite", "Suite 4.1", "Suite 4.2", "Free Of It", "Same One", "Same Two", "Listed Only", "Refused")]
STATEMENTS = [
    ["vendor", "2026-12-20", [["a", "0", "log4j-core"], ["f", "0", "log4j-web 2.17.1"],          # one package fixed, the other not
                              ["p", "1", "before 7.0"], ["n", "1", ""],                          # clear in some versions only
                              ["n", "2,3", ""], ["f", "4", "4.2.9"],                             # the product is clear, one of its releases was not
                              ["x", "5", ""], ["f", "6-7", "8.1"], ["d", "9", ""]]],
    ["agency", "2026-12-19", [["l", "8", "< 3.2"], ["n", "5", ""]]],
]


def open_cve(page, site, *, wait="#sayers", feeds=FEEDS, **entry):
    """The CVE's page with this entry in the "every CVE" file, whatever today's build holds."""
    file = {"p": PRODUCTS, "d": [], "c": {CVE.split("-")[2]: {"b": ["2021-12-10", "apache", 10.0, "3.1a", "ayt"], **entry}}}
    page.route("**/data/cve/**", lambda r: r.fulfill(json=file))
    page.route("**/data/feeds.json", lambda r: r.fulfill(json=feeds))
    page.goto(f"{site}#v={CVE}")
    page.wait_for_selector(wait)


def test_statements_are_named_for_what_they_say(site, browser):
    with page_at(browser, 1440) as page:
        open_cve(page, site, s=STATEMENTS)
        labels = page.locator("#said [data-say]:not([data-say=''])").all_inner_texts()
        assert [" ".join(x.split()) for x in labels] == ["Affected, no fix named 1", "No fix planned 1", "Fix released 4", "Affected, fix not stated 1",
                                                         "Not affected in part 1", "Not affected 4", "Not present 1"]
        page.click("#said [data-say='l']")
        assert page.locator("#sayers details").count() == 1 and "Listed Only" in page.inner_text("#sayers") and "collects others' statements" in page.inner_text("#sayers")
        assert "Slow Vendor (last read" in page.inner_text("#said")               # a feed that has gone quiet is not passed off as read today
        assert "Busy Vendor (1,500 changed files not read yet)" in page.inner_text("#said")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")


def test_vex_download_gives_a_product_one_state(site, browser):
    with page_at(browser, 1440) as page:
        open_cve(page, site, s=STATEMENTS)
        with page.expect_download() as d:
            page.click("#sayvex")
        vex = json.loads(Path(d.value.path()).read_text(encoding="utf-8"))
    names = {c["bom-ref"]: c["name"] for c in vex["components"]}
    said = {names[a["ref"]]: (v["analysis"]["state"], v["analysis"]["detail"]) for v in vex["vulnerabilities"] for a in v["affects"]}
    assert len(said) == sum(len(v["affects"]) for v in vex["vulnerabilities"]) == len(names)
    assert {n: s for n, (s, _) in said.items()} == {
        "Two Packages": "exploitable", "Refused": "exploitable", "Listed Only": "exploitable", "Suite 4.1": "not_affected", "Suite 4.2": "resolved",
        "Free Of It": "not_affected", "Same One": "resolved", "Same Two": "resolved"}
    detail = said["Two Packages"][1]
    assert "log4j-core" in detail and "log4j-web 2.17.1" in detail and detail.index("log4j-core") < detail.index("log4j-web")
    left = next(p["value"] for p in vex["metadata"]["properties"] if p["name"] == "xenolith:left-out")
    assert "example/partly-clear" in left and "example/suite" in left.split(", ")[-1]
    same = next(v for v in vex["vulnerabilities"] if any(names[a["ref"]] == "Same One" for a in v["affects"]))
    assert [names[a["ref"]] for a in same["affects"]] == ["Same One", "Same Two"] and same["analysis"]["response"] == ["update"]
    refused = next(v for v in vex["vulnerabilities"] if any(names[a["ref"]] == "Refused" for a in v["affects"]))
    assert refused["analysis"]["response"] == ["will_not_fix"]


def test_a_feeds_note_stands_under_its_statements(site, browser):
    """IBM's table names AIX for the flaws of OpenSSH and Java. Its page says that VIOS has them, too."""
    aix = next(f for f in json.loads((DOCS / "data" / "feeds.json").read_text(encoding="utf-8")) if f["id"] == "aix")
    with page_at(browser, 1440) as page:
        open_cve(page, site, wait="#sayers .saybody p", feeds=[aix, FEEDS[0]], s=[["aix", "2026-12-20", [["f", "0", "7.2.0.1"]]], ["vendor", "2026-12-20", [["f", "1", "2"]]]])
        said = {b.locator("summary > b").inner_text(): b.locator(".saybody p").inner_text() for b in page.locator("#sayers details").all()}
        assert "name VIOS too" in said["IBM AIX and VIOS"] and "VIOS" not in said["Example Vendor"]


def test_a_card_does_not_call_cisas_listing_a_vendor_statement(site, browser):
    def card(route):
        data = route.fetch().json()
        data["cves"][CVE] = {**data["cves"][CVE], "n": 1, "u": 0, "st": None}
        route.fulfill(json=data)
    with page_at(browser, 1440) as page:
        page.route("**/data/cves.json", card)
        page.route("**/data/meta.json", lambda r: r.fulfill(json={**r.fetch().json(), "threats": [], "earlier": []}))
        open_cve(page, site, s=STATEMENTS)
        text = " ".join(page.inner_text("#app").split())
        assert "1 product named by CISA, no vendor statement counted" in text and "hold no vendor statement on it. The product that CISA names counts in the score" in text


def test_who_uses_it_says_what_each_name_is(site, browser):
    table = "https://reports.example/table"
    with page_at(browser, 1440) as page:
        page.route("**/data/signals.json", lambda r: r.fulfill(json=[{"id": "gangs", "name": "Example Matrix"}, {"id": "rules", "name": "Example Rules"}]))
        open_cve(page, site, wait="#signals:not([hidden])", g=[["gangs", "ransomware", "", "Example Gang", "https://reports.example/1"], ["gangs", "ransomware", "", "Mora_001 (access broker)", table],
                                                              ["gangs", "ransomware", "", "Hafnium (suspected state actor)", table], ["rules", "log", "", "Suspicious <b>JNDI</b> lookup", table]])
        rows = [" ".join(x.split()) for x in page.locator("#signals .sig li").all_inner_texts()]
        assert rows[:3] == ["Example Gang ransomware group, Example Matrix", "Mora_001 access broker, Example Matrix", "Hafnium suspected state actor, Example Matrix"]
        assert rows[3].startswith("Suspicious <b>JNDI</b> lookup")                  # text from outside is shown, not run


def test_an_exploited_entry_nobody_reviewed_says_so(site, browser):
    def card(route):
        answer = route.fetch()
        data = answer.json()
        data["cves"][CVE] = {**data["cves"][CVE], "unreviewed": True}
        route.fulfill(json=data)
    with page_at(browser, 1440) as page:
        page.route("**/data/cves.json", card)
        open_cve(page, site, s=STATEMENTS)
        assert "Nobody has reviewed the entry" in page.inner_text("#app")
        assert "reviewed statements, counted once" not in page.inner_text("#app")


def test_feeds_that_stopped_are_named_on_the_front_page(site, browser):
    def meta(read):
        def answer(route):
            data = route.fetch().json()
            assert set(data["counts"]["every_cve"]["read"].values()) != {""}            # where the build puts it
            data["counts"]["every_cve"]["read"] = read
            route.fulfill(json=data)
        return answer
    today, old = (str(date.today() - timedelta(days=n)) for n in (0, 9))
    for read, expected in (({"Example Vendor": today, "Slow Vendor": old, "Lost Vendor": ""}, ["Slow Vendor (last read", "Lost Vendor (last read never)"]), ({"Example Vendor": today}, [])):
        with page_at(browser, 1440) as page:
            page.route("**/data/meta.json", meta(read))
            page.goto(site)
            page.wait_for_selector("#app h1")
            text = page.inner_text("#app")
            assert all(x in text for x in expected) and "Example Vendor (last read" not in text
            assert ("not read lately" in text) is bool(expected)


def test_enter_right_after_typing_opens_the_result(site, browser):
    with page_at(browser, 1440) as page:
        page.goto(site)
        page.wait_for_selector("#app h1")
        for text, expected in ((CVE.lower(), f"#v={CVE}"), ("log4j-core", "#c=log4j-core"), ("no such product", "#q=no+such+product")):
            page.fill("#q", text)                                                   # in one go, as a paste does
            page.press("#q", "Enter")
            page.wait_for_function("h => location.hash === h", arg=expected)
            page.wait_for_timeout(300)                                              # past the pause after which typing alone searches
            assert page.evaluate("location.hash") == expected


def test_a_package_repository_is_not_called_the_vendors_notices(site, browser):
    """Only two products have such statements today, so another one's are made into them."""
    key = next(p["k"] for p in products() if p.get("inv") and p["c"])
    with page_at(browser, 1440) as page:
        for folder in ("components", "inventory"):
            page.route(f"**/data/{folder}/*.json", lambda r: r.fulfill(json=[{**row, "e": "package-index"} for row in r.fetch().json()]))
        page.goto(site + "#p=" + key)
        page.wait_for_selector("#prows tr[data-i]")
        page.wait_for_function("() => document.body.innerText.includes('What installing the product takes')")
        assert "Package repository" in page.inner_text("#prows")
