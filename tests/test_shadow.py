"""The second set of weights that runs in the background, and what VulnCheck's own CVE records say."""

from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest

from xenolith import catalog, cvebase, cvesite, fetch, scoring, shadow, sweep

ROOT = Path(__file__).resolve().parents[1]
DAY = "2026-12-31"


def row(cve, published="2026-12-01", score="9.8", ssvc=""):
    return {"cve": cve, "published": published, "score": score, "ssvc": ssvc, "cna": "x", "basis": ""}


def test_both_sets_of_weights_divide_the_same_hundred_points():
    assert set(scoring.SHADOW) == set(scoring.WEIGHTS) and sum(scoring.SHADOW.values()) == sum(scoring.WEIGHTS.values()) == 100
    assert "shadow" not in scoring.method()
    assert shadow.second({"x": 40, "r": 25, "p": 20, "s": 15}) == pytest.approx(100)
    assert shadow.second({"x": 20, "r": 0, "s": 15}) == pytest.approx(45)


def test_a_flaw_that_cisa_calls_active_outranks_one_with_a_little_more_epss():
    active = shadow.score_one(row("CVE-2026-1001", ssvc="ayt"), {}, [(DAY, 0.02)], DAY)
    quiet = shadow.score_one(row("CVE-2026-1002", ssvc="nnp"), {}, [(DAY, 0.03)], DAY)
    assert active["basis"] == "ssvc" and active["x"] >= scoring.KEV_BASE > quiet["x"]


def test_the_orders_leave_out_kev_and_what_was_not_there_that_day():
    rows = [row("CVE-2026-1001"), row("CVE-2026-1002", published="2020-01-01"), row("CVE-2026-1003"), row("CVE-2026-1004", published="2027-01-01"), row("CVE-2026-1005")]
    today = {"CVE-2026-1001": 0.1, "CVE-2026-1002": 0.4, "CVE-2026-1003": 0.9, "CVE-2026-1004": 0.9}
    got, n = shadow.orders(rows, {}, {"CVE-2026-1003"}, [(DAY, today)], DAY)
    assert n == 2 and set(got) == set(shadow.ORDERS)
    assert got["epss"] == ["CVE-2026-1002", "CVE-2026-1001"] and got["new_by_epss"] == ["CVE-2026-1001", "CVE-2026-1002"]


def test_a_snapshot_is_settled_by_the_listings_of_its_thirty_days_only():
    snap = {"day": "2026-12-01", **shadow.stamp(), "flaws": 9,
            "orders": {"score": ["A", "B"], "second": ["B", "A"], "epss": ["C"], "new_by_epss": []}}
    kev = {"A": "2026-12-01", "B": "2026-12-31", "C": "2027-01-01", "D": "2026-12-20", "E": "2026-12-20"}
    done = shadow.settle(snap, kev, {"A": "2026-01-01", "B": "2026-01-01", "D": "2026-12-15", "E": "2026-11-30"})
    assert done["until"] == "2026-12-31" and done["listed"] == 3 and done["not_published_yet"] == 1
    assert done["places"] == {"B": [2, 1, None, None], "E": [None] * 4}
    s = shadow.summary([done, {**done, "weights": {"exploitation": 1}}, {**done, "method": "0"}, {**done, "against": {}}, {**done, "rules": 0}])
    assert s["snapshots"] == 1 and s["listings"] == 2 and s["found"]["second"] == {15: 1, 100: 1, 1000: 1} and s["found"]["epss"][1000] == 0


def test_the_result_is_read_once_when_there_are_enough_listings():
    def month(n, place):
        return {**shadow.stamp(), "places": {f"CVE-{n}-{i}": place for i in range(150)}}
    better, worse = [None, 5, None, None], [5, None, None, None]
    assert shadow.summary([month(1, better)])["lead"] is None
    s = shadow.summary([month(1, better), month(2, better), month(3, worse)])
    assert s["listings"] == 300 and s["lead"] == (1, 1)


def test_a_flaw_that_vulncheck_or_the_eu_calls_exploited_is_confirmed_as_on_the_site():
    for entry, basis in (({"vc": {"added": "2026-09-09"}}, "statement"), ({"eu": {"id": "E", "added": "2026-09-09"}}, "euvd")):
        assert shadow.score_one(row("CVE-2026-1001"), entry, [(DAY, 0.001)], DAY)["basis"] == basis


def world(tmp_path, monkeypatch, kev, read="2027-12-31"):
    for d in ("spine", "history", "cves"):
        (tmp_path / d).mkdir(exist_ok=True)
    (tmp_path / "spine" / "enrich.json").write_text(json.dumps({"sources": {"kev": {"ok": read}}}))
    (tmp_path / "spine" / "lookup.json").write_text(json.dumps({"cves": {c: {"k": {"a": d}} for c, d in kev.items()}}))
    monkeypatch.setattr(cvebase, "years", lambda d: [2026])
    monkeypatch.setattr(cvebase, "read_year", lambda d, y: [row("CVE-2026-1001", published="2026-01-01"), row("CVE-2026-1002", published="2026-01-01")])


def test_a_run_waits_thirty_days_settles_and_starts_again(tmp_path, monkeypatch):
    asked = []

    def get(url, timeout=0):
        asked.append(url)
        return gzip.compress(b"#x\ncve,epss,percentile\nCVE-2026-1001,0.5,0.9\nCVE-2026-1002,0.1,0.5\n")
    world(tmp_path, monkeypatch, {})
    path = tmp_path / "history" / shadow.FILE
    assert shadow.run(tmp_path, "2026-12-31", get) and len(shadow.load(path)["open"]) == 1
    first, n = path.read_bytes(), len(asked)
    assert shadow.run(tmp_path, "2027-01-29", get) and path.read_bytes() == first and len(asked) == n
    world(tmp_path, monkeypatch, {"CVE-2026-1002": "2027-01-10"})
    assert shadow.run(tmp_path, "2027-01-30", get) and [len(shadow.load(path)[k]) for k in ("open", "done")] == [2, 0]     # its last day isn't over
    world(tmp_path, monkeypatch, {}, read="2027-01-30")                    # CISA's file wasn't read since: nothing is settled on an old copy
    assert shadow.run(tmp_path, "2027-01-31", get) and not shadow.load(path)["done"]
    world(tmp_path, monkeypatch, {"CVE-2026-1002": "2027-01-10"})
    assert shadow.run(tmp_path, "2027-01-31", get)
    store = shadow.load(path)
    assert [s["day"] for s in store["open"]] == ["2027-01-30"] and store["done"][0]["places"] == {"CVE-2026-1002": [2, 2, 2, 2]}


def test_no_snapshot_is_taken_without_epss(tmp_path, monkeypatch):
    def get(url, timeout=0):
        raise fetch.FetchError("down")
    world(tmp_path, monkeypatch, {})
    assert not shadow.run(tmp_path, DAY, get, log=lambda *_: None)
    assert shadow.load(tmp_path / "history" / shadow.FILE)["open"] == []


def test_the_report_reads_the_stored_file():
    cards = json.loads((ROOT / "docs" / "data" / "cves.json").read_text(encoding="utf-8")) if (ROOT / "docs" / "data" / "cves.json").exists() else {}
    lines = shadow.report(shadow.load(ROOT / "data" / "history" / shadow.FILE), cards.get("cves", cards), DAY)
    assert "40/25/20/15" in lines[0] and "20/25/20/35" in lines[0]


def record(cna="VulnCheck", tags=(cvebase.VULNCHECK_TAG,), text="Exploitation evidence was first observed by the Shadowserver Foundation on 2026-09-09 (UTC)."):
    return {"cveMetadata": {"cveId": "CVE-2026-1001", "datePublished": "2026-09-15T00:00:00Z"}, "containers": {"cna": {
        "providerMetadata": {"shortName": cna}, "tags": list(tags), "descriptions": [{"value": f"Bad. {text}"}],
        "affected": [{"vendor": "Acme", "product": "Box"}], "metrics": [{"cvssV4_0": {"baseScore": 9.3, "vectorString": "CVSS:4.0/AV:N"}}]}}}


def test_only_vulnchecks_own_records_speak_for_vulncheck(tmp_path):
    said = cvebase.vulncheck_row(record())
    assert said == {"cve": "CVE-2026-1001", "published": "2026-09-15", "score": said["score"], "seen": "2026-09-09", "vendor": "Acme", "product": "Box"}
    assert cvebase.vulncheck_row(record(cna="GitHub_M")) is None and cvebase.vulncheck_row(record(tags=())) is None and cvebase.vulncheck_row({}) is None
    assert cvebase.vulncheck_row(record(text="Nothing more."))["seen"] == ""
    (tmp_path / "spine").mkdir()
    cvebase.write_vulncheck(tmp_path, [said])
    assert cvebase.read_vulncheck(tmp_path) == [said]
    assert cvesite._evidence("CVE-2026-1001", None, {"CVE-2026-1001": {"vc": {"added": "2026-09-09"}}}) == "a"


def test_the_sweep_names_what_vulncheck_calls_exploited_and_nobody_sorted(tmp_path):
    (tmp_path / "spine").mkdir()
    (tmp_path / "spine" / "lookup.json").write_text(json.dumps({"cves": {"CVE-2026-1003": {"k": {"a": "2026-01-01"}}}}))
    base = {"published": "2026-09-15", "seen": "", "vendor": "Acme", "product": "Box"}
    cvebase.write_vulncheck(tmp_path, [{**base, "cve": f"CVE-2026-100{i}", "score": s} for i, s in ((1, "9.3"), (2, "6.9"), (3, "9.3"), (4, "9.3"), (5, ""))])
    got = sweep.called(catalog.load(), {"CVE-2026-1004"}, tmp_path)
    assert [r["cve"] for r in got] == ["CVE-2026-1001"] and got[0]["component"] is None
    on_list = next(c for c in sorted(catalog.load().reviewed) if c.startswith("CVE-"))
    cvebase.write_vulncheck(tmp_path, [{**base, "cve": on_list, "score": "9.3"}])
    assert [len(sweep.called(catalog.load(), {}, tmp_path, stated)) for stated in (None, set(), {on_list})] == [0, 1, 0]


def test_every_stored_flaw_of_vulnchecks_is_in_the_lookup_index():
    index = json.loads((ROOT / "data" / "spine" / "lookup.json").read_text(encoding="utf-8"))["cves"]
    assert not [r["cve"] for r in cvebase.read_vulncheck(ROOT / "data") if "vc" not in index.get(r["cve"], {})]
