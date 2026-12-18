"""The December 2026 redesign: what the build adds for the Threats table, the change log and the feeds."""

import csv
import io
import json
import re
from pathlib import Path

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


def test_an_old_entry_is_matched_to_the_day_it_named():
    # the build that logged 25.2% ran a day after that score; the newest day has moved on
    daily = {"dates": ["2026-12-15", "2026-12-16", "2026-12-17"], "s": {"CVE-1": [0.059, 0.252, 0.26]}}
    e = {"date": "2026-12-17", "cve": "CVE-1", "kind": "epss", "text": "EPSS band: medium → high (25.2%)"}
    assert history.present(e, daily)["text"] == "EPSS rose from 5.90% to 25.2%"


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


def test_the_first_build_of_a_day_decides_its_rank_events(tmp_path):
    path = tmp_path / "changes.jsonl"
    path.write_text("")
    log = history.append_ranks(path, [], "2026-12-18", [("CVE-6", "Entered the top 15 at rank 3 (score 81)")])
    again = history.append_ranks(path, log, "2026-12-18", [("CVE-6", "Entered the top 15 at rank 4 (score 80)")])
    assert [e["text"] for e in again] == ["Entered the top 15 at rank 3 (score 81)"]
    assert len(path.read_text().splitlines()) == 1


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
    assert len(t["d"]) <= 421 and t["cv"]["version"] == "3.1" and t["rep"] == "2026-12-17" and t["k"] == "2026-12-16"
    k = build.kpis([t, item("b", "CVE-9", 70, prev=[2, 70])], cards, today)
    assert (k["new"], k["rw"], k["kev7"], k["due7"], k["due_peak"]) == (1, 1, 1, 2, ["2026-12-25", 1])


def test_top15_files(tmp_path):
    t = {**item("a", "CVE-1", 81), "title": "=cmd()", "head": ["A", "=cmd()"], "prev": [3, 80], "k": "2026-12-16", "due": "2026-12-19",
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


def test_a_feed_id_outlives_a_rewording(tmp_path):
    old = {"date": "2026-12-17", "cve": "CVE-1", "kind": "epss", "text": "EPSS band: medium → high (25.2%)"}
    shown = history.present(old, {"dates": ["2026-12-16", "2026-12-17"], "s": {"CVE-1": [0.059, 0.252]}})
    build.build_feeds([], tmp_path, [shown], {})
    got = json.loads((tmp_path / "feed.json").read_text())["items"][0]
    assert got["id"].endswith(f"/epss/{abs(build.hash_text(old['text'])) % 10**8}") and "EPSS rose" in got["title"]


def test_the_page_follows_the_redesign_rules():
    assert not re.search(r"epssBand|epssTag|EPSS_HELP|EPSS band", PAGE)                # EPSS is a probability and a percentile
    assert 'class="thr" role="table"' in PAGE and PAGE.count('role="columnheader" scope="col"') == 7
    assert 'role="rowheader" scope="row"' in PAGE
    assert '.band.critical { color: var(--crit); }' in PAGE                            # the band word is the only red
    assert "background: var(--affected)" not in PAGE and ".tscore.critical" not in PAGE
    assert 'aria-live="polite"' in PAGE and "prefers-color-scheme: dark" in PAGE and "@media print" in PAGE
    sizes = {m for line in PAGE.split("<style>")[1].split("</style>")[0].splitlines() if ".echart" not in line
             for m in re.findall(r"font-size: ?([0-9.]+(?:px|pt))", line)}
    assert sizes <= {"13px", "15px", "20px", "28px", "36px", "11pt"}, sizes            # five sizes, and one for paper
    for href in ("data/feed.xml", "data/feed.json", "data/top15.json", "data/top15.csv", "data/cves.csv"):
        assert f'href="{href}"' in PAGE
    assert re.search(r"try \{ return localStorage\.getItem", PAGE) and re.search(r"try \{ localStorage\.setItem", PAGE)
