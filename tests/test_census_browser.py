"""The census pages in a real browser: selecting a statement, filtering, paging.

Runs where Playwright and its Chromium are installed (a developer's machine; `pip install playwright
&& playwright install chromium`) and is skipped elsewhere, CI included. Everything is served from
the working tree on the loopback interface; nothing outside it is contacted.
"""

import contextlib
import functools
import http.server
import json
import threading
from pathlib import Path

import pytest

sync_api = pytest.importorskip("playwright.sync_api")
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
            b = p.chromium.launch()
        except Exception as e:                                                   # the package without its browser
            pytest.skip(f"Chromium is not installed for Playwright: {e}")
        yield b
        b.close()


@contextlib.contextmanager
def page_at(browser, width, height=1000):
    ctx = browser.new_context(viewport={"width": width, "height": height})
    page = ctx.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    yield page
    ctx.close()
    assert not errors, errors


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
    key = a_product(lambda rows: False) or "palo-alto-networks/panorama"
    with page_at(browser, 1440) as page:
        page.goto(site + "#p=" + key)
        page.wait_for_selector("#prows tr[data-i]")
        if page.locator("#pst-all").count():
            page.click("#pst-all")
            assert not page.is_visible("#pst-all")
            assert page.locator("#prows tr[data-i][hidden]").count() == 0


def test_old_product_address_opens_the_current_page(site, browser):
    key = a_product(lambda rows: True)
    with page_at(browser, 1440) as page:
        page.route("**/data/moved.json", lambda r: r.fulfill(json={"old/name": key}))
        page.goto(site + "#p=old%2Fname")
        page.wait_for_function("k => new URLSearchParams(location.hash.slice(1)).get('p') === k", arg=key)
        page.wait_for_function("document.querySelector('#app h1, main h1')?.textContent !== 'Unknown product'")
        page.evaluate("location.hash = '#p=no%2Fsuch'")
        page.get_by_role("heading", name="Unknown product").wait_for()
