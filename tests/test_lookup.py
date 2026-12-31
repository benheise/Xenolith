"""The CVE lookup: its daily index, and the browser's copy of the score against the Python it mirrors."""

import json
import random
import re
import shutil
import subprocess
from datetime import date, timedelta
from pathlib import Path

import pytest

from xenolith import bod, build, scoring, ssvc_tree
from xenolith.sources import enrich, epss

ROOT = Path(__file__).resolve().parent.parent
PAGE = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
LOGIC = re.search(r"/\* lookup-logic:.*?/\* end lookup-logic \*/", PAGE, re.S).group(0)
TODAY = "2026-12-23"
needs_node = pytest.mark.skipif(not shutil.which("node"), reason="Node.js is not installed")


def in_browser_code(expression: str, cases: list) -> list:
    """`expression` evaluated for each case `c`, with the page's own functions and the published weights `m`."""
    program = f"""{LOGIC}
const m = {json.dumps(scoring.method())};
const cases = JSON.parse(require("fs").readFileSync(0, "utf8"));
process.stdout.write(JSON.stringify(cases.map(c => {expression})));"""
    run = subprocess.run(["node", "-e", program], input=json.dumps(cases), capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr
    return json.loads(run.stdout)


def day(rng, back):
    return (date.fromisoformat(TODAY) - timedelta(days=rng.randrange(back))).isoformat()


@needs_node
def test_the_page_scores_like_scoring_py():
    rng = random.Random(145930)
    cases = []
    for _ in range(4000):
        maybe = lambda make, odds=0.5: make() if rng.random() < odds else None      # noqa: E731
        cases.append({
            "today": TODAY, "kev": maybe(lambda: day(rng, 400), 0.3), "ransomware": rng.random() < 0.3,
            "epss": maybe(lambda: round(rng.choice([rng.random(), rng.random() / 50]), 5), 0.9), "lev90": maybe(lambda: round(rng.random(), 5)),
            "high": maybe(lambda: day(rng, 90), 0.2), "published": maybe(lambda: day(rng, 200), 0.95),
            "cvss": maybe(lambda: rng.randrange(0, 101) / 10, 0.9), "vector": rng.choice(["CVSS:3.1/AV:N/AC:L/PR:N/UI:N", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N", None]),
            "ssvc": maybe(lambda: {"e": rng.choice(["none", "poc", "active"]), "a": rng.choice(["yes", "no"]), "i": rng.choice(["partial", "total"]), "ts": day(rng, 200)}, 0.8),
            "listed": maybe(lambda: day(rng, 300), 0.1), "reported": maybe(lambda: day(rng, 300), 0.1), "sight": maybe(lambda: {"n": 3, "x": 1, "x30": rng.randrange(2)}, 0.3),
            "xp": maybe(lambda: rng.choice([{"msf": [{"t": "exploit", "p": "x"}]}, {"msf": [{"t": "auxiliary", "p": "x"}]}, {"nuclei": "x"}]), 0.3)})
    for case in cases:
        if case["kev"]:
            case["listed"] = None           # the build passes an EU listing only for a flaw outside KEV
    for case, got in zip(cases, in_browser_code("lookupScore(c, m)", cases)):
        want = scoring.score(today=TODAY, kev_added=case["kev"], ransomware=case["ransomware"], epss=case["epss"], lev_recent_value=case["lev90"],
                             epss_high=case["high"], published=case["published"], cvss=case["cvss"], cvss_vector=case["vector"], ssvc=case["ssvc"],
                             listed=case["listed"], level="exploited" if case["reported"] else None, level_date=case["reported"], sight=case["sight"], xp=case["xp"])
        assert got == want, case


@needs_node
def test_the_page_works_out_lev_and_epss_highs_like_the_pipeline():
    rng = random.Random(41)
    cases = []
    for _ in range(300):
        first = date.fromisoformat(day(rng, 120))
        level, daily = rng.random() / 3, {}
        for n in range((date.fromisoformat(TODAY) - first).days + 1):
            if rng.random() < 0.05:
                level = rng.random()
            if n == 0 or rng.random() > 0.03:                 # FIRST misses a day now and then
                daily[(first + timedelta(days=n)).isoformat()] = round(level, 5)
        cases.append({"daily": daily, "d0": first.isoformat()})
    levs = in_browser_code(f'lookupLev(c.daily, c.d0, "{TODAY}", m)', cases)
    highs = in_browser_code("lookupHigh(c.daily, m)", cases)
    for case, got_lev, got_high in zip(cases, levs, highs):
        assert got_lev == scoring.lev_recent(case["daily"], case["d0"], TODAY)
        end = max(case["daily"])
        kept = {d: v for d, v in case["daily"].items() if d > (date.fromisoformat(end) - timedelta(days=90)).isoformat()}
        store = {"dates": sorted(kept), "s": {"CVE-1": [kept[d] for d in sorted(kept)]}}
        assert got_high == epss.highs_from(store, scoring.EPSS_JUMP, {"CVE-1": {"h": case["daily"]}}).get("CVE-1")


def record(**cna):
    """CVE-2026-145930 as published, cut to the parts that are read."""
    return {"cveMetadata": {"state": "PUBLISHED", "datePublished": "2026-12-16T15:12:16.406Z"}, "containers": {
        "cna": {"title": "tls: set the copy cursor before cloning plaintext", "descriptions": [{"lang": "en", "value": "In the Linux kernel,\n\n" + "tls " * 200}],
                "metrics": [{"cvssV3_1": {"baseScore": 7.8, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}}],
                "references": [{"url": "https://git.kernel.org/stable/c/6d1f", "tags": ["patch"]}, {"url": "http://plain.example/", "tags": ["patch"]}],
                "affected": [{"vendor": "Linux", "product": "Linux", "defaultStatus": "unaffected", "versions": [{"version": "d829", "lessThan": "6d1f", "status": "affected", "versionType": "git"}]},
                             {"vendor": "Linux", "product": "Linux", "defaultStatus": "affected", "versions": [
                                 {"version": "4.20", "status": "affected"}, {"version": "0", "lessThan": "4.20", "status": "unaffected"},
                                 {"version": "6.1.195", "lessThanOrEqual": "6.1.*", "status": "unaffected"}, {"version": "7.4", "lessThanOrEqual": "*", "status": "unaffected"}]}], **cna},
        "adp": [{"providerMetadata": {"shortName": "CISA-ADP"},
                 "problemTypes": [{"descriptions": [{"cweId": "CWE-787", "description": "CWE-787 Out-of-bounds Write"}]}],
                 "references": [{"url": "https://agus.red/DirtyWrap#fix", "tags": ["exploit"]}],
                 "metrics": [{"other": {"type": "ssvc", "content": {"timestamp": "2026-12-17T00:00:00+00:00", "version": "2.0.3",
                              "options": [{"Exploitation": "poc"}, {"Automatable": "no"}, {"Technical Impact": "total"}]}}}]}]}}


@needs_node
def test_the_page_reads_a_record_like_the_pipeline():
    newer = record(metrics=[{"cvssV3_1": {"baseScore": 9.8}}, {"cvssV4_0": {"baseScore": 8.7, "vectorString": "CVSS:4.0/AV:N"}}])
    unscored = record(metrics=[], problemTypes=[{"descriptions": [{"cweId": "CWE-20"}]}])
    future = record()
    future["containers"]["adp"][0]["metrics"][0]["other"]["content"]["version"] = "3.0.0"
    records = [record(), newer, unscored, future]
    for rec, got in zip(records, in_browser_code('readRecord(c, "2.0.3")', records)):
        want, sv = epss.details(rec), enrich.ssvc(rec)
        assert got["d"] == want["description"] and got["pub"] == want["published"]
        assert (got.get("cvss") or {}).get("score") == (want.get("cvss") or {}).get("score")
        assert (got.get("cvss") or {}).get("vector") == (want.get("cvss") or {}).get("vector")
        assert got.get("ssvc") == ({k: sv[k] for k in ("e", "a", "i", "ts")} if sv else None)
        assert [c[0] for c in got["cwe"]] == enrich.cwes(rec)
        assert got["refs"] == enrich.references(rec)
    linux = in_browser_code('readRecord(c, "2.0.3")', [record()])[0]
    assert linux["cisaExploit"] == ["https://agus.red/DirtyWrap#fix"] and "kev" not in linux
    assert linux["affected"] == [{"name": "Linux", "yes": ["4.20"], "no": ["before 4.20", "6.1.195 to 6.1.*", "7.4 and later"], "git": True, "all": False, "rest": True, "only": "", "unk": []}]


@needs_node
def test_a_kev_entry_in_the_record_counts_before_the_daily_copy_has_it():
    rec = record()
    rec["containers"]["adp"][0]["metrics"].append({"other": {"type": "kev", "content": {"dateAdded": "2026-12-23", "reference": "https://www.cisa.gov/"}}})
    assert in_browser_code('readRecord(c, "2.0.3").kev', [rec]) == ["2026-12-23"]


@needs_node
def test_exploit_db_entries_come_from_links_and_never_from_a_copy_of_its_index():
    rec = record()
    rec["containers"]["cna"]["references"] += [{"url": "https://www.exploit-db.com/exploits/46333"}, {"url": "http://exploit-db.com/exploits/50383/"},
                                                {"url": "https://www.exploit-db.com/exploits/46333"}, {"url": "https://evil.example/exploit-db.com/exploits/1"},
                                                {"url": "https://www.exploit-db.com/exploits/7\"><img>"}]
    assert in_browser_code('readRecord(c, "2.0.3").edb', [rec, record()]) == [["50383", "46333"], []]
    held = json.loads((ROOT / "data" / "spine" / "lookup.json").read_text(encoding="utf-8"))["cves"]
    assert set().union(*held.values()) <= set(enrich.LOOKUP_KEYS) and "edb" not in enrich.LOOKUP_KEYS


def test_the_index_covers_every_cve_and_keeps_what_could_not_be_read():
    kev = enrich.kev_index({"vulnerabilities": [{"cveID": "CVE-2026-138442", "dateAdded": "2026-12-22", "vulnerabilityName": "ServiceNow  AI Platform", "dueDate": "2026-12-25",
                                                 "knownRansomwareCampaignUse": "Unknown", "forensicTriage": "Yes"}, {"cveID": "not a CVE"}]})
    assert kev == {"CVE-2026-138442": {"a": "2026-12-22", "n": "ServiceNow AI Platform", "d": "2026-12-25", "ft": True}}
    before = {"kev": "old", "cves": {"CVE-2020-1234": {"k": {"a": "2021-01-01"}, "u": "http/x.yaml"}}}
    index = enrich.lookup_index(before, {"k": kev, "m": {"CVE-2026-138442": [{"t": "exploit", "p": "y.rb"}]}, "eu": {}}, "2026.12.22")
    assert index["kev"] == "2026.12.22"
    assert index["cves"] == {"CVE-2020-1234": {"u": "http/x.yaml"}, "CVE-2026-138442": {"k": kev["CVE-2026-138442"], "m": [{"t": "exploit", "p": "y.rb"}]}}
    assert enrich.lookup_index(before, {}, "")["kev"] == "old"                    # nothing read: nothing lost
    assert json.loads(enrich.dump_lookup(index)) == index


def test_one_run_fills_the_index_from_the_same_downloads(monkeypatch):
    entries = [{"cveID": f"CVE-2020-{n}", "dateAdded": "2021-01-01"} for n in range(1000, 1000 + enrich.KEV_MIN_ENTRIES)]
    pages = {enrich.KEV_JSON: {"catalogVersion": "v", "vulnerabilities": entries}, enrich.KEV_JSON_SOURCES[0]: {"vulnerabilities": []},
             enrich.METASPLOIT: {"a": {"type": "exploit", "path": "/m.rb", "references": ["CVE-2020-1000", "CVE-2019-9999", "URL-x"]}},
             enrich.EUVD_KEV: [{"cveId": "CVE-2020-1000", "euvdId": "E1", "dateAdded": "2021-01-01", "sources": ["cisa_kev"]},
                               {"cveId": "CVE-2019-9999", "euvdId": "E2", "dateAdded": "2021-01-02", "sources": ["cisa_kev", "eukev_kev"]}]}

    def refuse(url, **k):
        raise enrich.fetch.FetchError("403")
    monkeypatch.setattr(enrich.fetch, "get_json", lambda url, **k: pages[url] if url in pages else refuse(url))
    monkeypatch.setattr(enrich.fetch, "get_text", lambda url, **k: '{"ID":"CVE-2019-9999","file_path":"http/n.yaml"}' if url == enrich.NUCLEI else refuse(url))
    monkeypatch.setattr(enrich.fetch, "get", refuse)
    monkeypatch.setattr(enrich, "INDEX_MIN_ENTRIES", 1)
    full = {}
    out = enrich.run(["CVE-2020-1000"], {}, TODAY, records={}, full=full)
    assert set(out["cves"]) == {"CVE-2020-1000"} and out["cves"]["CVE-2020-1000"]["x"]["msf"] == [{"t": "exploit", "p": "m.rb"}]
    assert len(full["k"]) == enrich.KEV_MIN_ENTRIES and set(full["m"]) == {"CVE-2020-1000", "CVE-2019-9999"} and full["u"] == {"CVE-2019-9999": "http/n.yaml"}
    assert full["eu"] == {"CVE-2019-9999": {"id": "E2", "added": "2021-01-02"}}     # a copy of KEV is not an EU listing


def test_an_empty_answer_is_a_failure_not_an_empty_list(monkeypatch):
    monkeypatch.setattr(enrich.fetch, "get_json", lambda url, **k: [] if url == enrich.EUVD_KEV else {})
    monkeypatch.setattr(enrich.fetch, "get_text", lambda url, **k: "<html>busy</html>")
    monkeypatch.setattr(enrich.fetch, "get", lambda url, **k: b"")
    held = {"id": "E", "added": "2025-07-01", "src": ["eukev_kev"]}
    before = {"cves": {"CVE-2025-52913": {"euvd": held, "x": {"msf": [{"t": "exploit", "p": "a.rb"}], "nuclei": "n.yaml"}}}, "sources": {"msf": {"ok": "2026-12-22"}}}
    full = {}
    out = enrich.run(["CVE-2025-52913"], before, TODAY, records={}, full=full)
    assert full == {} and out["cves"]["CVE-2025-52913"]["euvd"] == held
    assert out["cves"]["CVE-2025-52913"]["x"]["msf"] and out["cves"]["CVE-2025-52913"]["x"]["nuclei"]
    assert out["sources"]["msf"]["ok"] == "2026-12-22" and all(out["sources"][s]["failed"] == TODAY for s in ("msf", "nuclei", "euvd"))
    index = {"kev": "v", "cves": {"CVE-2025-52913": {"eu": {"id": "E", "added": "2025-07-01"}}}}
    assert enrich.lookup_index(index, full) == index


@needs_node
def test_affected_products_say_which_are_not_and_keep_platforms_apart():
    lists = [[{"vendor": "Red Hat", "product": "RHEL 9", "defaultStatus": "unaffected"}, {"vendor": "V", "product": "Q"},
              {"vendor": "V", "product": "P", "platforms": ["Windows"], "defaultStatus": "affected"},
              {"vendor": "V", "product": "P", "platforms": ["macOS"], "versions": [{"version": "1.0", "status": "affected"}, {"version": "2.0", "status": "unknown"}]}]]
    got = {(r["name"], r["only"]): r for r in in_browser_code("readAffected(c)", lists)[0]}
    assert got["Red Hat RHEL 9", ""]["no"] == ["all versions"] and got["V Q", ""]["unk"] == ["all versions"]
    assert got["V P", "Windows"]["all"] and (got["V P", "macOS"]["yes"], got["V P", "macOS"]["unk"]) == (["1.0"], ["2.0"])
    assert list(got)[:2] == [("V P", "Windows"), ("V P", "macOS")]                 # what is affected comes first


@needs_node
def test_an_unreadable_assessment_and_cisas_own_product_list_are_told_apart():
    rec = record(affected=[{"vendor": "n/a", "product": "n/a"}])
    rec["containers"]["adp"][0]["affected"] = [{"vendor": "wwbn", "product": "avideo", "versions": [{"version": "12.4", "lessThanOrEqual": "14.2", "status": "affected"}]}]
    rec["containers"]["adp"][0]["metrics"][0]["other"]["content"]["version"] = "2.0.4"
    got = in_browser_code('readRecord(c, "2.0.3")', [rec])[0]
    assert got["ssvcUnread"] and "ssvc" not in got
    assert got["affectedBy"] == "CISA" and got["affected"][0]["yes"] == ["12.4 to 14.2"]


def test_a_missing_year_file_can_only_mean_a_failed_load(tmp_path):
    assert build.write_lookup(tmp_path, {}, TODAY) == 0 and not (tmp_path / "lookup").exists()
    build.write_lookup(tmp_path, {"kev": "v", "cves": {"CVE-2020-1000": {"u": "x"}}}, TODAY)
    assert {p.stem for p in (tmp_path / "lookup").glob("*.json")} == {str(y) for y in range(1999, 2028)}
    assert json.loads((tmp_path / "lookup" / "2020.json").read_text()) == {"kev": "v", "cves": {"CVE-2020-1000": {"u": "x"}}}


def test_the_page_gets_the_directive_and_the_tree_from_the_code():
    assert bod.table()["0101"] == [14, False] and bod.table()["1111"] == [3, True] and len(bod.table()) == 16
    assert ssvc_tree.table()["poc/no/total"] == ["Track", "Track*", "Attend"] and len(ssvc_tree.table()) == 12


def test_the_policy_opens_only_the_hosts_the_lookup_reads():
    policy = re.search(r"connect-src ([^;]*);", PAGE).group(1).split()
    assert policy == ["'self'", "https://raw.githubusercontent.com", "https://api.first.org", "https://vulnerability.circl.lu"]


@needs_node
def test_a_flaw_that_vulncheck_calls_exploited_gets_a_yes_that_names_vulncheck():
    base = {"id": "CVE-2026-1", "refs": {}, "unread": []}
    cases = [{"kevRead": True, "r": {**base, "vc": {"added": "2026-09-09", "seen": "2026-09-09"}}}, {"kevRead": True, "r": {**base, "vc": {"added": "2026-09-15"}}},
             {"kevRead": True, "r": {**base, "vc": {"added": "2026-09-09"}, "k": "2026-10-01"}}, {"kevRead": True, "r": base},
             {"kevRead": True, "r": {**base, "vc": {"added": "2026-09-09"}, "ssvc": {"e": "poc", "vr": {"e": "active"}}}}]
    page = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    verdict = page[page.index("function lookupVerdict("):page.index("// The two exploit collections")]
    said = in_browser_code("(() => { const [fmtDate, epssPct, bodText, esc, fmt, listWords] = Array(6).fill(String); " + verdict + " return lookupVerdict(c); })()", cases)
    assert [s[0] for s in said] == ["exploited", "exploited", "exploited", "none", "exploited"]
    assert "VulnCheck" in said[0][1] and "first attack" in said[0][2] and "first attack" not in said[1][2] and "CISA" in said[2][2]
