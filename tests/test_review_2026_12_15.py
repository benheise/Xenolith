"""Regressions for the defects found by the independent review of 15 December 2026."""

import json
import re
import subprocess
import sys
import urllib.request
from datetime import date
from pathlib import Path

import pytest

from xenolith import bar, catalog, fetch, scoring
from xenolith.model import dedupe, make_assertion
from xenolith.sources import community, csaf, epss
from xenolith.versions import check, in_range, version_key

ROOT = Path(__file__).resolve().parent.parent
PAGE = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")


# ---------------------------------------------------------------- versions

def test_padded_versions_are_the_same_release():
    assert version_key("1.10") == version_key("1.10.0") == version_key("1.10.0.0")
    assert not in_range("1.10", {"introduced": "0", "fixed": "1.10.0"})          # commons-text 1.10 is the fix
    assert in_range("1.4.0", {"introduced": "0", "last_affected": "1.4"})        # Axis 1.4.0 is Axis 1.4
    assert in_range("2.0", {"introduced": "2.0.0", "fixed": "2.1"})
    assert check(["1.10"], [{"cves": ["CVE-2022-42889"], "ranges": [{"introduced": "1.5", "fixed": "1.10.0"}]}])["status"] == "outside"


def test_ordering_around_the_padding_rule():
    k = version_key
    assert k("2.0-beta9") == k("2.0.0-beta9") and k("2.0-beta9") < k("2.0") < k("2.0.1")
    assert k("1.0") < k("1.0g") < k("1.1") and k("1.1.1") < k("1.1.1g") < k("1.1.2")   # post-release letters keep their zeros
    assert k("9.0.0.M1") < k("9.0.0") < k("9.0.1") and k("0") < k("0.0.1") < k("0.1") and k("9.9") < k("10.0")


def test_a_commit_hash_is_not_a_version():
    assert version_key("3839ecf") is None and version_key("20240101") is not None
    assert check(["3839ecf"], [{"cves": ["CVE-1"], "ranges": [{"introduced": "0", "fixed": "5"}]}])["status"] == "unknown"


# ---------------------------------------------------------------- CSAF product names

def _doc(relationships, status):
    return {"document": {"publisher": {"name": "Schneider Electric CPCERT"}, "title": "t", "tracking": {"current_release_date": "2026-12-04"}},
            "product_tree": {
                "branches": [
                    {"category": "vendor", "name": "Schneider Electric", "branches": [{"category": "product_name", "name": "DCE Virtual Appliance",
                        "branches": [{"category": "product_version", "name": "9.0", "product": {"product_id": "7", "name": "DCE 9.0"}}]}]},
                    {"category": "vendor", "name": "Microsoft", "branches": [{"category": "product_name", "name": "Hyper-V",
                        "product": {"product_id": "11", "name": "Hyper-V"}}]}],
                "relationships": relationships},
            "vulnerabilities": [{"cve": "CVE-2026-114938", "product_status": {"known_affected": status}}]}


def test_installed_on_names_the_installed_product_not_the_platform():
    cve_map = {"CVE-2026-114938": "openjdk"}
    rel = [{"category": "installed_on", "product_reference": "7", "relates_to_product_reference": "11",
            "full_product_name": {"product_id": "13", "name": "DCE on Hyper-V"}}]
    (row,), _ = csaf.parse_advisory(_doc(rel, ["13"]), "https://example.com/a.json", cve_map, "Schneider Electric")
    assert (row["supplier"], row["product"]) == ("Schneider Electric", "DCE Virtual Appliance")
    assert "on Hyper-V" in row["version"]
    # Red Hat's package-in-a-product convention is unchanged: the platform is the product.
    rel[0]["category"] = "default_component_of"
    (row,), _ = csaf.parse_advisory(_doc(rel, ["13"]), "https://example.com/a.json", cve_map, "Schneider Electric")
    assert (row["supplier"], row["product"]) == ("Microsoft", "Hyper-V")


def test_installed_on_keeps_the_vendors_own_device_as_the_product():
    cve_map = {"CVE-2026-114938": "openjdk"}
    doc = _doc([{"category": "installed_on", "product_reference": "7", "relates_to_product_reference": "11",
                 "full_product_name": {"product_id": "13", "name": "x"}}], ["13"])
    # A Microsoft advisory about third-party software on Hyper-V is about Hyper-V (Siemens and FortiOS on RUGGEDCOM).
    doc["document"]["publisher"]["name"] = "Microsoft Security Response Center"
    (row,), _ = csaf.parse_advisory(doc, "https://example.com/a.json", cve_map, "Microsoft")
    assert (row["supplier"], row["product"]) == ("Microsoft", "Hyper-V")
    # A coordinator's republication: the vendor its title starts with decides.
    doc["document"]["publisher"]["name"], doc["document"]["title"] = "CISA", "Schneider Electric Oracle Java SE and OpenJDK"
    (row,), _ = csaf.parse_advisory(doc, "https://example.com/a.json", cve_map, "CISA (ICS advisories)")
    assert (row["supplier"], row["product"]) == ("Schneider Electric", "DCE Virtual Appliance")
    # Both sides the publisher's own (firmware on its device, Cisco software on Cisco hardware): the platform, as before.
    for b in doc["product_tree"]["branches"]:
        b["name"] = "Cisco"
    doc["document"]["publisher"]["name"], doc["document"]["title"] = "Cisco", "t"
    (row,), _ = csaf.parse_advisory(doc, "https://example.com/a.json", cve_map, "Cisco")
    assert (row["supplier"], row["product"]) == ("Cisco", "Hyper-V")


def test_a_title_that_names_both_makers_does_not_decide_against_the_publisher():
    def product(title, category="installed_with", publisher="Schneider Electric CPCERT", platform="Microsoft"):
        doc = _doc([{"category": category, "product_reference": "7", "relates_to_product_reference": "11", "full_product_name": {"product_id": "13", "name": "x"}}], ["13"])
        doc["document"].update(title=title, publisher={"name": publisher})
        doc["product_tree"]["branches"][1]["name"] = platform
        (row,), _ = csaf.parse_advisory(doc, "https://example.com/a.json", {"CVE-2026-114938": "openjdk"}, "x")
        return row["product"]
    assert product("Schneider Electric: products affected by Microsoft vulnerabilities") == "DCE Virtual Appliance"          # Trumpf on Wibu's CodeMeter
    assert product("Schneider Electric: products affected by Microsoft vulnerabilities", publisher="CERT@VDE") == "Hyper-V"      # both named, neither the publisher's
    assert product("Schneider Electric: Hyper-V Cluster and Hyper-V Edge", platform="VMT") == "DCE Virtual Appliance"
    assert product("Schneider Electric: VMT Hyper-V has several vulnerabilities", platform="VMT") == "Hyper-V"                # the subject, named in full (Pepperl+Fuchs)
    assert product("t", "external_component_of") == "DCE Virtual Appliance"                                                    # the wrong way round (Endress+Hauser)
    assert product("t", "external_component_of", publisher="Microsoft") == "Hyper-V"


def test_composite_product_ids_resolve_to_names():
    doc = {"document": {"publisher": {"name": "Microsoft Security Response Center"}, "title": "t", "tracking": {"current_release_date": "2021-10-08"}},
           "product_tree": {"branches": [{"category": "vendor", "name": "Microsoft", "branches": [
               {"category": "product_name", "name": "Azure Linux", "branches": [{"category": "product_version", "name": "1.0", "product": {"product_id": "16820", "name": "CBL Mariner 1.0"}}]},
               {"category": "product_name", "name": "httpd", "branches": [
                   {"category": "product_version_range", "name": "<cm1 httpd 2.4.51-1", "product": {"product_id": "1", "name": "httpd"}},
                   {"category": "product_version", "name": "cm1 httpd 2.4.51-1", "product": {"product_id": "18987", "name": "httpd"}}]}]}]},
           "vulnerabilities": [{"cve": "CVE-2021-41773", "product_status": {"fixed": ["18987-16820"], "known_affected": ["16820-1"]}}]}
    (row,), _ = csaf.parse_advisory(doc, "https://example.com/v.json", {"CVE-2021-41773": "apache-httpd"}, "Microsoft")
    assert (row["supplier"], row["product"]) == ("Microsoft", "Azure Linux")       # was "16820-1" under the publisher's name


def test_a_product_id_the_advisory_never_defines_is_skipped():
    doc = {"document": {"title": "t", "publisher": {"name": "P"}, "tracking": {"id": "x"}},
           "product_tree": {"full_product_names": [{"product_id": "7", "name": "Real product"}]},
           "vulnerabilities": [{"cve": "CVE-2026-31431", "product_status": {"known_affected": ["0-5", "7"]}}]}
    rows, _ = csaf.parse_advisory(doc, "https://example.com/a.json", {"CVE-2026-31431": "linux-kernel"}, "Microsoft")
    assert [r["product"] for r in rows] == ["Real product"]


def test_no_stored_statement_is_named_by_a_raw_product_id():
    """Microsoft's VEX files join two of their own numbers ("18987-16820") for a package in a release. Other vendors'
    item numbers can look the same (WAGO's 751-9301 is its Compact Controller 100), so only Microsoft's are checked."""
    for path in (ROOT / "data" / "assertions" / "csaf").glob("*.ndjson"):
        for line in path.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            assert not (row["product_key"].startswith("microsoft/") and re.fullmatch(r"\d+-\d+", row["product"])), path.name


# ---------------------------------------------------------------- statement dates and merged rows

def test_statement_dates_must_be_real_and_not_in_the_future():
    today = date(2026, 12, 15)
    assert community.bad_date("2026-12-15", today) is None and community.bad_date("2026-12-16", today) is None   # a day ahead of UTC
    assert "not a calendar day" in community.bad_date("2026-02-31", today)
    assert "future" in community.bad_date("2031-01-01", today)
    assert community.bad_date("15/12/2026", today) == "must be YYYY-MM-DD"


def test_merged_rows_keep_each_note():
    row = lambda cve, note: make_assertion(component="iis", supplier="Optimizely", product="Hosted", cves={cve: "fixed"}, evidence="community",
                                           source="community", source_url="https://example.com/a", updated="2026-12-14", notes=note)
    (merged,) = dedupe([row("CVE-2026-105519", "Update applied."), row("CVE-2026-145705", "Not reachable over HTTP/1.1.")])
    assert set(merged["cves"]) == {"CVE-2026-105519", "CVE-2026-145705"}
    assert "Update applied." in merged["notes"] and "Not reachable" in merged["notes"]


def test_every_stored_row_fits_the_published_schema():
    schema = json.loads((ROOT / "schema" / "assertion.schema.json").read_text())
    props, ids = schema["properties"], re.compile(schema["properties"]["cves"]["propertyNames"]["pattern"])
    for path in (ROOT / "data" / "assertions").rglob("*.ndjson"):
        for line in path.read_text(encoding="utf-8").splitlines():
            a = json.loads(line)
            assert not set(a) - set(props), (path.name, set(a) - set(props))
            assert not set(schema["required"]) - set(a)
            assert all(ids.match(c) for c in a["cves"]), (path.name, list(a["cves"]))
            assert a.get("exploitation") in (None, *props["exploitation"]["enum"])
            assert len(a["notes"]) <= props["notes"]["maxLength"]


# ---------------------------------------------------------------- scoring arithmetic and feeds

def test_half_points_round_up_and_versions_compare_as_numbers():
    assert [scoring._whole(x) for x in (74.5, 71.5, 54.5, 74.4, 0.5)] == [75, 72, 55, 74, 1]
    assert scoring.band(scoring._whole(74.5)) == "Critical"
    assert scoring._ver("1.10") > scoring._ver("1.3") > scoring._ver("1.2")


def test_an_exact_ten_point_rise_counts_as_a_high():
    daily = {"dates": ["2026-12-01", "2026-12-02"], "s": {"CVE-1": [0.2, 0.3], "CVE-2": [0.05, 0.15], "CVE-3": [0.2, 0.29]}}
    assert epss.highs_from(daily, 0.1) == {"CVE-1": "2026-12-02", "CVE-2": "2026-12-02"}


def test_an_empty_epss_answer_does_not_replace_the_stored_scores():
    old = {"date": "2026-12-14", "scores": {f"CVE-{i}": [0.1, 0.5] for i in range(100)}}
    assert "no scores" in epss.plausible({"date": "", "scores": {}}, old)
    assert "only 50 of the 100" in epss.plausible({"date": "2026-12-15", "scores": dict(list(old["scores"].items())[:50])}, old)
    assert epss.plausible({"date": "2026-12-15", "scores": dict(list(old["scores"].items())[:95])}, old) is None
    assert epss.plausible(old, {}) is None                                      # first run


def test_a_future_dated_report_never_becomes_the_newest_development(tmp_path):
    from xenolith import build
    from xenolith.model import write_ndjson
    cat = catalog.load()
    row = lambda day, i: {"id": f"r{i}", "component": "php", "supplier": "Acme", "product": f"P{i}", "product_key": f"acme/p{i}", "version": "",
                          "cves": {"CVE-2026-109618": "affected"}, "verdict": "affected", "contains": True, "evidence": "community",
                          "source": "community", "publisher": "", "source_url": f"https://example.com/{i}", "references": [], "notes": "",
                          "updated": day, "exploitation": "exploited"}
    data, out = tmp_path / "data", tmp_path / "out"
    write_ndjson(data / "assertions" / "x.ndjson", [row("2026-11-12", 1), row("2031-01-01", 2)])
    write_ndjson(data / "spine" / "products.ndjson", [])
    build.build(cat, data, out)
    card = json.loads((out / "cves.json").read_text())["cves"]["CVE-2026-109618"]
    assert card["sc"]["dev"] == "2026-11-12" and card["sc"]["devk"] == "report"
    threats = json.loads((out / "meta.json").read_text())["threats"] + json.loads((out / "meta.json").read_text())["earlier"]
    assert all(t["date"] <= date.today().isoformat() for t in threats if t.get("date"))


# ---------------------------------------------------------------- fetch, entry rule, site

def test_the_github_token_does_not_follow_a_redirect_to_another_host():
    req = urllib.request.Request("https://api.github.com/repos/x/y/zipball", headers={"Authorization": "Bearer t", "User-Agent": "u"})
    away = fetch._Redirects().redirect_request(req, None, 302, "Found", {}, "https://codeload.github.com/x/y/zip")
    assert "Authorization" not in away.headers and "User-agent" in away.headers
    same = fetch._Redirects().redirect_request(req, None, 302, "Found", {}, "https://api.github.com/other")
    assert same.headers["Authorization"] == "Bearer t"


def test_the_entry_rule_report_reads_the_cve_record():
    cat = catalog.load()
    details = {c: {"cvss": {"score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}} for c in cat.cve_ids}
    assert bar.outside(cat, details, {}, set())["components"] == [] or all(
        any(r["score"] is None for r in c["cves"]) for c in bar.outside(cat, details, {}, set())["components"])   # advisory-ID flaws aside
    local = {c: {"cvss": {"score": 8.4, "vector": "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}} for c in cat.cve_ids}
    tika = [c for c in bar.outside(cat, local, {}, set())["components"] if c["id"] == "tika"]
    assert tika and tika[0]["cves"][0]["av"] == "L"
    assert not [c for c in bar.outside(cat, local, {cve: {} for cve in cat.components["tika"].cves}, set())["components"] if c["id"] == "tika"]


def test_the_page_allows_only_its_own_script():
    assert subprocess.run([sys.executable, str(ROOT / "tools" / "csp_hash.py")], capture_output=True).returncode == 0
    assert PAGE.count("<script") == 1 and "script-src 'sha256-" in PAGE and "'unsafe-inline'; img-src" in PAGE
    assert not re.search(r"\son[a-z]+=\"", PAGE)                       # inline handlers would be blocked by the policy


def test_the_all_filter_takes_only_known_names_from_the_address_bar():
    assert 'filter(k => ALL_FILTERS.some(f => f[0] === k))' in PAGE
    assert 'href="#all=${esc([...next].join(","))}"' in PAGE


def test_ci_runs_every_test_and_gates_the_site_on_them():
    import yaml
    refresh = yaml.safe_load((ROOT / ".github" / "workflows" / "refresh.yml").read_text())
    jobs = refresh["jobs"]
    assert "test" in jobs["publish"]["needs"] and jobs["refresh"]["needs"] == "test"
    assert refresh["permissions"] == {"contents": "read"} and jobs["refresh"]["permissions"] == {"contents": "write"}
    for wf in (ROOT / ".github" / "workflows").glob("*.yml"):
        text = wf.read_text()
        assert "unittest discover" not in text                           # it skipped the pytest-style test files
        for uses in re.findall(r"uses:\s*(\S+)", text):
            assert re.search(r"@[0-9a-f]{40}$", uses), f"{wf.name}: {uses} is not pinned to a commit"
