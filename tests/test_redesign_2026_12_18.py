"""The December 2026 redesign: what the build adds for the Threats table, the change log and the feeds."""

import csv
import io
import json
import re
from pathlib import Path

import pytest

from xenolith import build, history, scoring

ROOT = Path(__file__).resolve().parent.parent
PAGE = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")


def item(c, cve, score, **more):
    return {"c": c, "component": c.title(), "title": f"{c} flaw", "cves": [cve], "level": "exploited",
            "score": {"t": score, "x": 35.0, "r": 25.0, "p": 5.0, "s": 10.0, "v": cve}, **more}


def test_an_epss_event_is_a_ten_point_move_not_a_band():
    assert scoring.EPSS_JUMP == 0.10
    assert history.epss_move(0.059, 0.252) == "EPSS rose from 5.90% to 25.2%"
    assert history.epss_move(0.30, 0.20) == "EPSS fell from 30.0% to 20.0%"            # 0.3 - 0.2 is 0.0999… in floats
    assert history.epss_move(0.009, 0.011) is None                                     # crossing 1% was an invented line
    assert history.epss_move(None, 0.5) is None
    assert history.pct(0.99999) == "99.9%"                                             # never printed as 100%
    assert not any("band" in text for kind, text in history.diff({"e": 0.02}, {"e": 0.3}) if kind == "epss")


def test_old_band_entries_are_restated_or_left_out_and_the_log_is_not_rewritten():
    daily = {"dates": ["2026-12-15", "2026-12-16", "2026-12-17"], "s": {"CVE-1": [0.059, 0.059, 0.252], "CVE-2": [0.008, 0.009, 0.016]}}
    big = {"date": "2026-12-17", "cve": "CVE-1", "kind": "epss", "text": "EPSS band: medium → high (25.2%)"}
    small = {"date": "2026-12-17", "cve": "CVE-2", "kind": "epss", "text": "EPSS band: low → medium (1.6%)"}
    shown = history.present(big, daily)
    assert shown["text"] == "EPSS rose from 5.90% to 25.2%" and shown["id_text"] == big["text"]
    assert history.present(small, daily) is None
    assert history.present(big, {}) is None                                            # no series to read the move from
    assert "id_text" not in big                                                        # the logged entry itself is untouched
    other = {"date": "2026-12-17", "cve": "CVE-1", "kind": "kev", "text": "Added to CISA KEV (2026-12-16)"}
    assert history.present(other)["text"] == other["text"]


def test_an_old_entry_is_matched_to_the_day_its_score_arrived():
    e = {"date": "2026-12-17", "cve": "CVE-1", "kind": "epss", "text": "EPSS band: medium → high (25.2%)"}
    # the build that logged 25.2% ran a day after that score; the newest day has moved on
    late = {"dates": ["2026-12-15", "2026-12-16", "2026-12-17"], "s": {"CVE-1": [0.059, 0.252, 0.26]}}
    assert history.present(e, late)["text"] == "EPSS rose from 5.90% to 25.2%"
    # the score is still there the next day: the flat day after the move is not the move (review finding F1)
    flat = {"dates": ["2026-12-15", "2026-12-16", "2026-12-17"], "s": {"CVE-1": [0.059, 0.252, 0.252]}}
    assert history.legacy_scores(e, flat) == (0.059, 0.252)
    # the card it was compared with was days old: the score before is the nearest one in the band the entry names
    stale = {"dates": ["2026-12-13", "2026-12-14", "2026-12-15", "2026-12-16", "2026-12-17"], "s": {"CVE-1": [0.71, 0.71, 0.37, 0.385, 0.385]}}
    drop = {"date": "2026-12-17", "cve": "CVE-1", "kind": "epss", "text": "EPSS band: critical → high (38.5%)"}
    assert history.present(drop, stale)["text"] == "EPSS fell from 71.0% to 38.5%"


def test_scores_written_into_an_old_entry_outlive_the_series():
    e = {"date": "2026-10-02", "cve": "CVE-1", "kind": "epss", "text": "EPSS band: medium → critical (92.5%)", "was": 0.037, "now": 0.925}
    shown = history.present(e, {})                                                     # the 90-day series no longer reaches that day
    assert shown["text"] == "EPSS rose from 3.70% to 92.5%" and "was" not in shown and shown["id_text"] == e["text"]


def test_every_old_entry_in_the_log_carries_scores_that_agree_with_its_words():
    old = [json.loads(line) for line in (ROOT / "data" / "history" / "changes.jsonl").read_text(encoding="utf-8").splitlines()
           if history.LEGACY_EPSS in line]
    assert old
    for e in old:
        named = re.match(r"EPSS band: (\w+) → \w+ \(([\d.]+)%\)", e["text"])
        lo, hi = history.LEGACY_BANDS[named.group(1)]
        assert lo <= e["was"] < hi and round(e["now"] * 100, 1) == float(named.group(2)), e


def test_rank_events_and_the_day_before(tmp_path):
    path = tmp_path / "history" / "ranks.json"
    day1 = [item("a", "CVE-1", 90), item("b", "CVE-2", 80), item("c", "CVE-3", 79), item("d", "CVE-4", 78), item("e", "CVE-5", 70)]
    assert history.ranks_update(path, "2026-12-17", day1) == (None, [])                # nothing earlier to compare with
    day2 = [item("a", "CVE-1", 91), item("e", "CVE-5", 85), item("b", "CVE-2", 80), item("c", "CVE-3", 79), item("f", "CVE-6", 75)]
    prev_day, prev = history.ranks_update(path, "2026-12-18", day2)
    assert prev_day == "2026-12-17" and [p["id"] for p in prev] == ["a/CVE-1", "b/CVE-2", "c/CVE-3", "d/CVE-4", "e/CVE-5"]
    events = dict(history.rank_events(prev, day2, {"d/CVE-4": 60}))
    assert events == {"CVE-5": "Rose 3 places to rank 2 (score 70 to 85)", "CVE-6": "Entered the top 5 at rank 5 (score 75)",
                      "CVE-4": "Left the top 5 (was rank 4; score 78 to 60)"}          # one place down is not an event
    # a second build on the same day compares with the same earlier day, and keeps its last list
    assert history.ranks_update(path, "2026-12-18", day2[:3])[0] == "2026-12-17"
    assert len(json.loads(path.read_text())["days"]["2026-12-18"]) == 3


def test_a_days_rank_events_follow_its_last_build(tmp_path):
    path = tmp_path / "changes.jsonl"
    kept = '{"date": "2026-12-17", "cve": "CVE-0", "kind": "rank", "text": "Entered the top 15 at rank 9 (score 77)"}'
    other = '{"date": "2026-12-18", "cve": "CVE-7", "kind": "kev", "text": "Added to CISA KEV (2026-12-17)", "extra":   1}'
    path.write_text(kept + "\n" + other + "\n")
    log = [json.loads(kept), json.loads(other)]
    log = history.set_ranks(path, log, "2026-12-18", [("CVE-A", "Entered the top 15 at rank 15 (score 73)")])
    # a later build the same day ranks fresh data: the early event goes, the day's final one stays (review finding F2)
    log = history.set_ranks(path, log, "2026-12-18", [("CVE-B", "Entered the top 15 at rank 15 (score 74)")])
    assert [(e["cve"], e["kind"]) for e in log] == [("CVE-0", "rank"), ("CVE-7", "kev"), ("CVE-B", "rank")]
    lines = path.read_text().splitlines()
    assert lines[:2] == [kept, other] and len(lines) == 3                              # no other line is touched, not even its spacing
    before = path.read_text()
    assert history.set_ranks(path, log, "2026-12-18", [("CVE-B", "Entered the top 15 at rank 15 (score 74)")]) == log and path.read_text() == before
    assert history.set_ranks(path, log, "2026-12-18", [])[-1]["cve"] == "CVE-7" and len(path.read_text().splitlines()) == 2
    # one feed entry for a flaw entering the list, whatever rank the day ends on
    ids = {history.present({"date": "2026-12-18", "cve": "CVE-B", "kind": "rank", "text": t})["id_text"]
           for t in ("Entered the top 15 at rank 3 (score 81)", "Entered the top 15 at rank 4 (score 80)")}
    assert ids == {"Entered"}


def test_short_names_drop_the_parentheses():
    assert build.short_names("Cisco Secure Firewall ASA (also inside FTD)", "VPN web server remote code execution (December 2026)") == \
        ["Cisco Secure Firewall ASA", "VPN web server remote code execution"]
    assert build.short_names("(odd)", "") == ["(odd)", ""]                             # never an empty product name


def test_row_details_and_the_four_figures():
    today = "2026-12-18"
    cards = {
        "CVE-1": {"c": "a", "i": "x", "e": 0.25, "pc": 0.98, "k": "2026-12-16", "kx": {"due": "2026-12-19"}, "d": "Words. " * 200,
                  "cvss": {"score": 9.8, "version": "3.1", "vector": "CVSS:3.1/AV:N", "severity": "Critical"}, "pub": "2026-12-01"},
        "CVE-2": {"c": "a", "i": "x", "k": "2026-12-01", "kx": {"due": "2026-12-04"}},
        "CVE-9": {"c": "z", "i": "y", "k": "2026-12-10", "kx": {"due": "2026-12-25"}},
    }
    t = {**item("a", "CVE-1", 81), "cves": ["CVE-2", "CVE-1"], "ransomware": True}
    daily = {"dates": [f"d{i}" for i in range(40)], "s": {"CVE-1": [None] * 5 + [0.01 * i for i in range(35)]}}
    status = {("a", "CVE-1"): {"p1": "fixed", "p2": "affected"}, ("a", "CVE-2"): {"p1": "affected", "p3": "not_affected", "p4": "under_investigation"}}
    build.row_details(t, cards, daily, status, today, {("a", "CVE-1"): "2026-12-17"})
    assert t["head"] == ["A", "a flaw"] and t["due"] == "2026-12-19"                   # the next date still ahead, not the one that passed
    assert len(t["ev"]["s"]) == 30 and t["ev"]["pc"] == 0.98
    assert t["st"] == {"a": 2, "i": 1, "n": 1} and sum(t["st"].values()) == 4          # each product once, at its worst status
    assert t["dues"] == ["2026-12-04", "2026-12-19"] and t["ev"]["from"] == "d10"      # every due date, for the reader's own "today"
    assert len(t["d"]) <= 421 and t["cv"]["version"] == "3.1" and t["rep"] == "2026-12-17" and t["k"] == "2026-12-16"
    assert t["own"] == {"due": "2026-12-19"}                                           # the scored CVE's own KEV entry
    k = build.kpis([t, item("b", "CVE-9", 70, prev=[2, 70])], cards, today)
    assert (k["new"], k["rw"], k["kev7"], k["due7"], k["due_peak"]) == (1, 1, 1, 2, ["2026-12-25", 1])
    assert k["dues"] == {"2026-12-19": 1, "2026-12-25": 1}                             # by day; 4 December is too far back to matter
    bare = item("c", "CVE-3", 50)
    build.row_details(bare, {"CVE-3": {"c": "c", "i": "y", "cvss": {"version": "3.1"}}}, {}, {}, today)
    assert "cv" not in bare                                                            # a CVSS record with no score is not a score


def test_top15_files(tmp_path):
    t = {**item("a", "CVE-1", 81), "title": "=cmd()", "head": ["A", "=cmd()"], "prev": [3, 80], "k": "2026-12-16", "due": "2026-12-19", "own": {"due": "2026-12-19"},
         "ev": {"e": 0.25, "pc": 0.98, "s": []}, "products": 4, "unfixed": 1}
    build.write_top15(tmp_path, [t, item("b", "CVE-2", 70)], "2026-12-18")
    doc = json.loads((tmp_path / "top15.json").read_text())
    assert doc["count"] == 2 and doc["scoringMethod"] == scoring.VERSION
    first, second = doc["vulnerabilities"]
    assert (first["rank"], first["previousRank"], first["cveID"], first["dateAdded"], first["dueDate"], first["band"]) == (1, 3, "CVE-1", "2026-12-16", "2026-12-19", "Critical")
    assert second["previousRank"] is None and {v["knownRansomwareCampaignUse"] for v in doc["vulnerabilities"]} == {"Unknown"}
    rows = list(csv.DictReader(io.StringIO((tmp_path / "top15.csv").read_text())))
    assert list(rows[0]) == build.TOP15_COLUMNS and rows[0]["vulnerabilityName"] == "'=cmd()"    # a spreadsheet will not run it
    assert rows[0]["otherCveIDs"] == "" and rows[1]["previousRank"] == ""
    # a listed sibling CVE does not lend its KEV entry to the scored one (review finding F12)
    sibling = {**item("a", "CVE-B", 80), "cves": ["CVE-A", "CVE-B"], "kev": "2026-12-01", "ransomware": True, "due": "2026-12-22"}
    row = build.top15_rows([sibling])[0]
    assert (row["cveID"], row["dateAdded"], row["dueDate"], row["knownRansomwareCampaignUse"]) == ("CVE-B", None, None, "Unknown")


def test_a_feed_id_outlives_a_rewording(tmp_path):
    old = {"date": "2026-12-17", "cve": "CVE-1", "kind": "epss", "text": "EPSS band: medium → high (25.2%)"}
    shown = history.present(old, {"dates": ["2026-12-16", "2026-12-17"], "s": {"CVE-1": [0.059, 0.252]}})
    build.build_feeds([], tmp_path, [shown], {})
    got = json.loads((tmp_path / "feed.json").read_text())["items"][0]
    assert got["id"].endswith(f"/epss/{abs(build.hash_text(old['text'])) % 10**8}") and "EPSS rose" in got["title"]


def test_the_page_follows_the_redesign_rules():
    assert not re.search(r"epssBand|epssTag|EPSS_HELP|EPSS band", PAGE)                # EPSS is a probability and a percentile
    threats = PAGE[PAGE.index("function showThreats("):PAGE.index("async function showChanges(")]
    assert 'class="thr" role="table"' in PAGE and threats.count('role="columnheader" scope="col"') == 7
    assert 'role="rowheader" scope="row"' in PAGE
    assert '.band.critical { color: var(--crit); }' in PAGE                            # the band word is the only red
    assert ".tscore.critical" not in PAGE and ".thr .mv.new { font-weight: 700; color: var(--ink); }" in PAGE
    assert not re.search(r"\.(badge|tile|metrics|etag|ebar)[^{]*\{[^}]*var\(--(affected|crit)\)", PAGE.replace(".badge.v-", ""))
    assert 'aria-live="polite"' in PAGE and "prefers-color-scheme: dark" in PAGE and "@media print" in PAGE
    sizes = {m for line in PAGE.split("<style>")[1].split("</style>")[0].splitlines() if ".echart" not in line
             for m in re.findall(r"font-size: ?([0-9.]+(?:px|pt))", line)}
    assert sizes <= {"13px", "15px", "20px", "28px", "36px", "11pt"}, sizes            # five sizes, and one for paper (axis labels inside the EPSS chart are apart)
    for href in ("data/feed.xml", "data/feed.json", "data/top15.json", "data/top15.csv", "data/cves.csv"):
        assert f'href="{href}"' in PAGE
    assert re.search(r"try \{ const m = JSON\.parse\(localStorage\.getItem", PAGE) and re.search(r"try \{ localStorage\.setItem", PAGE)
    assert "Math.min(e * 100, 99.9)" in PAGE and "Object.hasOwn(EVENT_KINDS, kind)" in PAGE


def test_ten_points_exactly_is_a_jump_for_the_score_and_for_the_log():
    from xenolith.sources import epss
    assert epss.jumps_from({"CVE-1": {"2026-01-01": 0.2, "2026-01-02": 0.3}}, 0.10) == {"CVE-1": "2026-01-02"}    # 0.3 - 0.2 is 0.0999… in floats
    assert history.epss_move(0.2, 0.3)


def test_the_feed_date_moves_only_when_its_entries_do(tmp_path):
    one = {"date": "2026-12-17", "cve": "CVE-1", "kind": "kev", "text": "Added to CISA KEV (2026-12-16)", "id_text": "Added to CISA KEV (2026-12-16)"}
    two = {"date": "2026-12-18", "cve": "CVE-2", "kind": "rank", "text": "Entered the top 15 at rank 3 (score 81)", "id_text": "Entered"}
    read = lambda: json.loads((tmp_path / "feed.json").read_text())["_xenolith"]["updated"]
    build.build_feeds([], tmp_path, [one], {}, built="2026-12-17T01:00:00Z")
    build.build_feeds([], tmp_path, [one], {}, built="2026-12-17T09:00:00Z")
    assert read() == "2026-12-17T01:00:00Z"                                            # same entries: nothing to announce
    build.build_feeds([], tmp_path, [two, one], {}, built="2026-12-18T01:00:00Z")
    assert read() == "2026-12-18T01:00:00Z" and "<updated>2026-12-18T01:00:00Z</updated>" in (tmp_path / "feed.xml").read_text()


def test_every_font_shipped_is_used_and_licensed():
    fonts = sorted(f.name for f in (ROOT / "docs" / "fonts").glob("*.woff2"))
    assert fonts == ["atkinson-hyperlegible-mono-latin-wght-normal.woff2"]
    assert all(f"url(fonts/{name})" in PAGE for name in fonts)
    assert "The Atkinson Hyperlegible Mono Project Authors" in (ROOT / "docs" / "fonts" / "OFL.txt").read_text(encoding="utf-8")
    assert "Hyperlegible Next" not in PAGE


# ---------------------------------------------------------------- second pass: one flaw renderer, short names, sorting, footer

def test_a_short_name_set_by_hand_wins_and_kev_names_lose_their_vendor():
    assert build.short_names("SAP NetWeaver Application Server and SAP kernel (including Web Dispatcher)", "Long title (2026)",
                             "SAP NetWeaver and SAP kernel", "") == ["SAP NetWeaver and SAP kernel", "Long title"]
    assert build.short_names("Apache HTTP Server", "mod_rewrite filesystem mapping (x)", "", "mod_rewrite code execution") == ["Apache HTTP Server", "mod_rewrite code execution"]
    f5 = {"vendor": "F5", "product": "BIG-IP", "name": "F5 BIG-IP Incorrect Use of Privileged APIs Vulnerability"}
    assert build.kev_flaw_name(f5, "F5 BIG-IP and BIG-IQ management interface") == "Incorrect Use of Privileged APIs"
    assert build.kev_flaw_name(f5) == "F5 BIG-IP Incorrect Use of Privileged APIs"          # nothing known about the row: nothing dropped
    assert build.kev_flaw_name({"vendor": "Acme", "product": "Widget", "name": "Acme Widget Vulnerability"}, "Acme Widget") == "Acme Widget"   # never stripped to nothing
    assert build.kev_flaw_name({"name": "Something Vulnerabilities"}) == "Something"


def test_a_kev_name_keeps_the_words_that_tell_the_flaw_apart():
    """Review of 487148b, F5: the lead is dropped only when the row's product name already says
    every word of it, and never down to a clause."""
    name = build.kev_flaw_name
    # the flaw is in another product than the row's: the product stays
    assert name({"vendor": "Check Point", "product": "SmartConsole", "name": "Check Point SmartConsole Improper Authentication Vulnerability"},
                "Check Point Gaia") == "SmartConsole Improper Authentication"
    assert name({"vendor": "Microsoft", "product": "HTTP Protocol Stack", "name": "Microsoft HTTP Protocol Stack Remote Code Execution Vulnerability"},
                "Microsoft IIS and HTTP.sys") == "HTTP Protocol Stack Remote Code Execution"
    assert name({"vendor": "Google", "product": "Chromium V8", "name": "Google Chromium V8 Type Confusion Vulnerability"}, "Chromium") == "Google Chromium V8 Type Confusion"
    # what is left would start as a clause: drop less, or nothing
    java = {"vendor": "Oracle", "product": "Java SE", "name": "Oracle Java SE and Java SE Embedded Remote Code Execution Vulnerability"}
    assert name(java, "Oracle Java SE") == "Java SE and Java SE Embedded Remote Code Execution"          # only the vendor goes
    assert name(java, "OpenJDK / HotSpot Java runtime") == "Oracle Java SE and Java SE Embedded Remote Code Execution"
    ios = {"vendor": "Cisco", "product": "IOS", "name": "Cisco IOS Software for Cisco Integrated Services Routers Denial-of-Service Vulnerability"}
    assert name(ios, "Cisco IOS and IOS XE") == "IOS Software for Cisco Integrated Services Routers Denial-of-Service"
    assert name({"vendor": "Acme", "product": "Widget", "name": "Acme Widget for the cloud Code Execution Vulnerability"}, "Acme Widget") == "Widget for the cloud Code Execution"
    cards = json.loads((ROOT / "docs" / "data" / "cves.json").read_text(encoding="utf-8"))["cves"]
    assert not [c["hd"][1] for c in cards.values() if re.match(r"(and|for|or|software|of|in)\s", c["hd"][1], re.I)]


def test_the_catalog_carries_short_names_and_every_card_has_row_names():
    from xenolith import catalog
    cat = catalog.load()
    assert cat.components["f5-tmm"].short == "F5 BIG-IP TMM"
    assert cat.components["f5-control-plane"].short == ""          # a short name must not drop BIG-IQ, which the component covers
    assert all(len(c.short) < len(c.name) for c in cat.components.values() if c.short)
    cards = json.loads((ROOT / "docs" / "data" / "cves.json").read_text(encoding="utf-8"))["cves"]
    assert all(len(c.get("hd", [])) == 2 and all(c["hd"]) for c in cards.values())
    assert sum(sum(c["st"].values()) for c in cards.values() if "st" in c) > 0


def test_one_renderer_draws_the_pane_and_the_cve_page():
    assert PAGE.count("function flawSections(t, page) {") == 1
    assert "flawSections(t, false)" in PAGE and "flawSections(t, true)" in PAGE and "function flawFromCard(id, r) {" in PAGE
    for gone in ("cisaBlock", "SSVC_WORDS", 'class="tile"', ".cvecard", 'class="tiles"'):   # the old card and its typed glyphs
        assert gone not in PAGE, gone
    assert not re.search(r"[●◐○]", PAGE)                                              # marks are drawn, never typed


def test_the_table_sorts_and_says_so():
    for key in ("rank", "due", "unfixed", "products", "epss"):
        assert f'["{key}", ' in PAGE
    assert PAGE.count('class="thbtn" data-sort=') == 4 and 'setAttribute("aria-sort"' in PAGE and '<select id="thr-sort">' in PAGE
    assert 'h.set("ts", threatState.sort)' in PAGE


def test_the_footer_is_short_and_the_long_lists_have_a_page():
    foot = PAGE[PAGE.index("function renderFooter() {"):PAGE.index("function showAbout() {")]
    assert "<ul>" not in foot and "META.sources" not in foot and 'href="#about"' in foot and foot.count("<p") == 2
    about = PAGE[PAGE.index("function showAbout() {"):PAGE.index("// ---------------------------------------------------------------- boot")]
    assert "META.sources" in about and "META.comparables" in about and "DATA_LICENSE.md" in about


# ---------------------------------------------------------------- review of the second pass (487148b)

def _fn(name: str) -> str:
    start = PAGE.index(f"function {name}(")
    return PAGE[start:PAGE.index("\n}\n", start)]


def test_the_evidence_line_follows_what_the_score_counted_as_confirmed():
    """F1: a flaw on the EU exploited list scored 35 of 40 as confirmed and read "None known"."""
    ev = _fn("evidence")
    for basis in ('sc.basis === "kev"', 'sc.basis === "ssvc"', 'sc.basis === "euvd"', 'sc.basis === "statement" && sc.act != null'):
        assert basis in ev, basis
    assert 'const level = confirmed ? "exploited" : t.level;' in ev
    cards = json.loads((ROOT / "docs" / "data" / "cves.json").read_text(encoding="utf-8"))["cves"]
    known = {"kev", "ssvc", "euvd", "statement", "lev", "epss", "weaponized", "sold", "none", "poc", "attempted"}
    assert {c["sc"].get("basis") for c in cards.values() if "sc" in c} <= known          # a new basis must be given its words here


def test_the_cve_that_leads_a_row_is_drawn_from_the_row():
    """F2, F15: the pane and the page must not give different counts or names for one flaw."""
    fn = _fn("flawFromCard")
    assert "if (idx >= 0) return { ...META.threats[idx], rank: idx + 1, id, card: r, adv: r.adv };" in fn
    assert "kev: !r.k && item && item.kev ? item.kev : undefined" in fn


def test_a_cve_page_keeps_its_dates_and_its_heading_order():
    """F6, F13, F16."""
    fs = _fn("flawSections")
    assert "events.length ? `<section>" in fs and "events.length > 1" not in fs
    assert 'H = page ? "h2" : "h3"' in fs and "<section><h3>" not in fs
    assert "<section><h3>" not in _fn("showCve")
    assert "`no change in ${n}`" in PAGE


def test_sorting_on_a_phone_and_on_a_tablet():
    """F3, F4, F12."""
    assert '<label class="sortby" for="thr-sort">' in PAGE and ".frow { display: block; }" in PAGE
    assert "b.tabIndex = ROWS_AS_BLOCKS.matches ? -1 : 0" in PAGE
    assert re.search(r"\.tscroll \{[^}]*overflow-x: auto", PAGE)
    assert 'threatState.sort !== "rank" && !sel && first ? +first.dataset.i : threatState.sel' in PAGE


def test_values_from_the_data_are_escaped_or_made_numbers():
    """F9."""
    assert "|| esc(x);" in PAGE and "${esc(sv.i)} control" in PAGE and "[k, Number(n) || 0]" in PAGE


def test_the_worked_example_adds_tenths_as_tenths():
    """F8: 40 + 22.8 + 9.6 + 12.1 is 84.5 and the score is 85; the page said otherwise."""
    assert "Math.round((es.x + es.r + es.p + es.s) * 10) / 10" in PAGE
    assert "rounded from the sum before that" not in PAGE
    from xenolith import scoring
    assert scoring._whole(40 + 22.8 + 9.6 + 12.1) == 85


def test_the_feed_date_moves_when_a_title_does(tmp_path):
    """F10: a retitled entry is a changed entry."""
    src = (ROOT / "xenolith" / "build.py").read_text(encoding="utf-8")
    assert '[(i["id"], i.get("title")) for i in old.get("items", [])] == [(i["id"], i["title"]) for i in items]' in src


def test_source_lists_keep_their_rule():
    """The review called `.sources li` unused and it was removed without a check; the Why page's
    numbered sources use it, and without it their addresses ran off a phone."""
    assert ".sources li { margin: 4px 0; overflow-wrap: anywhere; }" in PAGE
    assert PAGE.count('class="small sources"') == 2


# ---------------------------------------------------------------- census pages: one status palette, tables with a detail pane
#
# The review of the census pages changed five behaviours (hues swapped, order reversed, a mark on
# every row, selection off, a filter that hides nothing) and every test still passed: they only
# looked for strings. The tests below run the page's own functions under Node. Those that open the
# pages in a browser are in test_census_browser.py.

import shutil
import subprocess

NODE = shutil.which("node")


def _js(names, expr):
    """Evaluate `expr` with the named top-level declarations of the page's script in scope."""
    parts = []
    for name in names:
        m = re.search(rf"^(?:function {re.escape(name)}\(|const {re.escape(name)} = )", PAGE, re.M)
        assert m, name
        end = PAGE.index("\n}\n", m.start()) + 2 if PAGE.startswith("function", m.start()) else PAGE.index(";\n", m.start()) + 1
        if PAGE.startswith("const", m.start()) and PAGE[m.end()] == "{":                 # an object literal over several lines
            end = PAGE.index("\n};\n", m.start()) + 3
        parts.append(PAGE[m.start():end])
    stubs = 'const esc = s => String(s ?? ""); const fmt = n => String(n); const ico = () => "";'
    out = subprocess.run([NODE, "-e", stubs + "\n".join(parts) + f"\nconsole.log(JSON.stringify({expr}))"], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")


def _token(name: str, dark: bool = False) -> str:
    block = PAGE[PAGE.index("@media (prefers-color-scheme: dark)"):] if dark else PAGE
    return re.search(rf"--{name}: (#[0-9A-Fa-f]{{6}})", block).group(1).upper()


def test_each_status_has_its_own_hue_and_none_is_green():
    """One palette: the statement bar's five Okabe-Ito hues. A swap of two hues must fail here."""
    assert {k: _token(k) for k in ("st-aff", "st-run", "st-fix", "st-not", "st-inv")} == {
        "st-aff": "#D55E00", "st-run": "#E69F00", "st-fix": "#0072B2", "st-not": "#56B4E9", "st-inv": "#8A8A8A"}
    rule = lambda status: re.search(rf"\.sw-{status}[^{{]*\{{([^}}]*)\}}", PAGE).group(1)
    assert "var(--st-aff)" in rule("affected") and "gradient" not in rule("affected")
    assert "var(--st-fix)" in rule("fixed") and "var(--st-run)" in rule("runtime_dependent") and "var(--st-not)" in rule("not_affected")
    assert "var(--st-aff)" in rule("workaround") and "repeating-linear-gradient" in rule("workaround")          # the affected hue, hatched
    assert "var(--st-inv)" in rule("under_investigation") and "repeating-linear-gradient" in rule("under_investigation")
    assert "background" not in rule("present")                                                                   # an outline: nothing is claimed
    for token in ("st-aff", "st-run", "st-fix", "st-not", "st-inv"):
        r, g, b = (int(_token(token)[i:i + 2], 16) for i in (1, 3, 5))
        assert not (g > r and g > b), token                                                                      # no status is green
    for gone in ("function badge(", "function statementCard(", ".v-affected", ".v-fixed", "--investigating", "--runtime:"):
        assert gone not in PAGE, gone


@needs_node
def test_a_status_is_a_word_beside_its_square():
    marks = _js(["VERDICTS", "statusMark"], '["affected","workaround","fixed","under_investigation","runtime_dependent","present","not_affected","absent","unknown"].map(k => statusMark(k))')
    words = ["Affected, no fix", "Workaround only", "Fix released", "Investigating", "Uses host runtime", "Contains, not assessed", "Not affected", "Not present", "No status"]
    for key, word, html in zip("affected workaround fixed under_investigation runtime_dependent present not_affected absent unknown".split(), words, marks):
        assert f'class="sw sw-{key}"' in html and html.endswith(f"</i>{word}</span>"), html


@needs_node
def test_rows_that_want_attention_come_first_and_a_cve_under_investigation_counts():
    rows = {"nofix": {"st": "affected", "c": {"CVE-1": "affected"}}, "work": {"st": "workaround", "c": {"CVE-1": "workaround"}},
            "looking": {"st": "under_investigation", "c": {"CVE-1": "under_investigation"}},
            "fixed_but": {"st": "fixed", "c": {"CVE-1": "fixed", "CVE-2": "under_investigation"}},       # the Citrix Log4Shell row
            "range": {"st": "present", "rc": "in_range"}, "fixed": {"st": "fixed", "c": {"CVE-1": "fixed"}}, "contains": {"st": "present"}}
    got = _js(["STATUS_ORDER", "statusOrder", "VERDICTS", "statusMark", "statuses", "hasStatus", "attention", "mixedStatuses", "statusCell"],
              f"(rows => ({{rank: Object.fromEntries(Object.entries(rows).map(([k, r]) => [k, attention(r)])), cell: statusCell(rows.fixed_but), plain: statusCell(rows.fixed), has: hasStatus(rows.fixed_but, 'under_investigation')}}))({json.dumps(rows)})")
    assert got["rank"] == {"nofix": 0, "work": 0, "looking": 1, "fixed_but": 1, "range": 2, "fixed": 3, "contains": 4}
    assert "Fix released" in got["cell"] and "1 CVE investigating" in got["cell"] and "CVE" not in got["plain"] and got["has"] is True
    assert 'attention(a) - attention(b)' in _fn("showProduct") and 'r => hasStatus(r, "under_investigation")' in PAGE


@needs_node
def test_an_exploitation_mark_belongs_to_the_row_the_report_is_about():
    rows = {"named": {"c": {"CVE-1": "affected"}, "px": "exploited", "pxc": ["CVE-1"]},
            "other_flaw": {"c": {"CVE-2": "not_affected"}, "px": "exploited", "pxc": ["CVE-1"]},        # F5: not affected by another CVE
            "no_flaw": {"px": "exploited", "pxc": ["CVE-1"]},
            "own_weaker": {"c": {"CVE-3": "affected"}, "x": "demonstrated_postauth", "px": "demonstrated_preauth", "pxc": ["CVE-9"]},   # Samba
            "none": {"c": {"CVE-1": "fixed"}}}
    got = _js(["ownReport"], f"Object.fromEntries(Object.entries({json.dumps(rows)}).map(([k, r]) => [k, ownReport(r)]))")
    assert got == {"named": "exploited", "other_flaw": None, "no_flaw": None, "own_weaker": "demonstrated_postauth", "none": None}
    flaw = _fn("showProduct")
    assert "In CISA KEV</span>` : \"\"}${rm ?" in flaw                       # both marks when both apply, not one or the other


@needs_node
def test_the_version_column_says_whose_version_it_is():
    """A notices row read "11.1 / lists a vulnerable version": 11.1 was the product, the vulnerable version the component's."""
    got = _js(["versionCell"], '[{e: "notices-file", v: "11.1", cv: "7.0.69", rc: "in_range", rcv: ["7.0.69"]}, {e: "advisory", v: "14.1 before 14.1-73.64"}, {e: "notices-file", v: "11.1"}, {}].map(versionCell)')
    assert "component 7.0.69" in got[0] and "product version 11.1" in got[0] and "in a vulnerable range" in got[0]
    assert got[0].index("component 7.0.69") < got[0].index("product version 11.1")
    assert ">14.1 before 14.1-73.64<" in got[1] and "product version" not in got[1]
    assert "product version 11.1" in got[2] and "not stated" in got[3]


def test_only_host_components_offer_the_runs_on_it_filter():
    assert '(f[0] !== "hosted" || HOSTS[id] || f[0] === filt[0])' in _fn("showComponent")


def test_component_and_product_pages_are_tables_with_a_detail():
    comp, prod = _fn("showComponent"), _fn("showProduct")
    assert '<table class="thr stt" role="table">' in comp and 'id="st-detail"' in comp and 'class="inc"' in comp and "statusBar(" in comp and "statusKey(" in comp
    assert '<table class="thr stt prod" role="table">' in prod and 'data-pf="vr"' in prod and 'id="pst-all"' in prod
    detail = _fn("statementDetail")
    for section in ("Version or fix", "Flaw by flaw", "What the source says", "Exploitation reports", "Source, and how it reached the census"):
        assert f"<h3>{section}</h3>" in detail, section
    assert 'view.startsWith("c:") || view.startsWith("p:") ? "" : "narrow"' in PAGE      # full width, like Threats
    assert "[hidden] { display: none !important; }" in PAGE                               # a hidden button is hidden, whatever its class


def test_a_long_notices_list_opens_short():
    inv = _fn("renderInventory")
    assert "const cap = whole || t ? 400 : 30;" in inv and "all.hidden = rows.length <= cap || cap === 400;" in inv


def test_the_page_has_one_total_of_scored_cves():
    """The Threats tab said "1,630 scored flaws" (watchlist entries) above the table and "2,029 scored CVEs" under it."""
    script = re.sub(r"^\s*//.*$", "", PAGE, flags=re.M)
    assert script.count("META.counts.scored_cves") == 2                                # read in scoredCves(), brought up to date where the list is loaded
    assert not re.search(r"\d\s+(?:scored|watched)\s+(?:flaws|CVEs|entries)", script)   # never typed in by hand
    assert re.findall(r"\$\{[^{}]*\}\s+(?:scored|watched)\s+(?:flaws|CVEs|entries)", script) == ["${fmt(META.counts.scored_cves)} scored CVEs"]
    assert script.count("${scoredCves()}") == 4                                        # the lead, the deadlines tile, the link to the list, the list
    assert "scored_items" not in script and "k.watched" not in script
    data = ROOT / "docs" / "data"
    total = json.loads((data / "meta.json").read_text(encoding="utf-8"))["counts"]["scored_cves"]
    cards = json.loads((data / "cves.json").read_text(encoding="utf-8"))["cves"]
    with (data / "cves.csv").open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    assert total == len(cards) == len(rows) and all("sc" in c for c in cards.values())  # the list, the export and the total agree, and each has a score
