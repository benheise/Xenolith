"""Every published CVE: its stored line, the product NVD names for it, the KEV flaws no rule lets in, and the site's files."""

import gzip
import io
import json
import re
import zipfile
from pathlib import Path

import pytest
import yaml
from test_redesign_2026_12_18 import _js, needs_node

from xenolith import __main__ as cli
from xenolith import build, catalog, cvebase, cvesite, fetch, identity, kev_fill, scoring, signals
from xenolith.build import name_shard
from xenolith.model import make_assertion, product_key, read_ndjson, write_ndjson
from xenolith.sources import cvelist
from xenolith.statements import readers
from xenolith.statements.store import Store

ROOT = Path(__file__).resolve().parent.parent
QUIET = {"log": lambda *_: None}


def _record(cve: str, vendor="Acme", product="Gateway", cna="acme", score=None, adp=None, state="PUBLISHED") -> dict:
    metrics = [{"cvssV3_1": {"baseScore": score}}] if score else []
    return {"cveMetadata": {"state": state, "cveId": cve, "datePublished": "2026-01-02T00:00:00Z"},
            "containers": {"cna": {"providerMetadata": {"shortName": cna}, "affected": [{"vendor": vendor, "product": product}], "metrics": metrics}, "adp": adp or []}}


def _nvd_file(*entries: tuple) -> dict:
    """entries: (CVE, score, [vendor:product, ...])"""
    return {"vulnerabilities": [{"cve": {"id": cve, "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": score}}]} if score else {},
                                         "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": f"cpe:2.3:a:{vp}:*:*:*:*:*:*:*:*"} for vp in cpes]
                                                                       + [{"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}]}]}]}} for cve, score, cpes in entries]}


# ---------------------------------------------------------------- one line a CVE

def test_scores_say_who_gave_them():
    cisa = [{"providerMetadata": {"shortName": "CISA-ADP"},
             "metrics": [{"cvssV3_1": {"baseScore": 7.5}}, {"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "active"}, {"Automatable": "yes"}, {"Technical Impact": "total"}]}}}]}]
    other = [{"providerMetadata": {"shortName": "redhat-SADP"}, "metrics": [{"cvssV3_1": {"baseScore": 6.0}}]}]
    nvd = cvebase.nvd_entries(_nvd_file(("CVE-2026-1003", 9.8, ["acme:gateway"]), ("CVE-2026-1001", 5.0, [])))
    rows = [cvebase.row(r, nvd) for r in (_record("CVE-2026-1001", score=8.1, adp=cisa), _record("CVE-2026-1002", adp=cisa), _record("CVE-2026-1003", "n/a", "n/a"), _record("CVE-2026-1004"))]
    assert [(r["score"], r["basis"], r["ssvc"], r["cpes"]) for r in rows] == [
        ("8.1", "3.1c", "ayt", []), ("7.5", "3.1a", "ayt", []), ("9.8", "3.1n", "", ["acme:gateway"]), ("", "", "", [])]
    assert cvebase.row(_record("CVE-2026-1006", adp=other))["basis"] == "3.1o"                                     # another contributor's score is not CISA's
    assert cvebase.row(_record("CVE-2026-1006", adp=other + cisa))["score"] == "7.5"
    assert cvebase.row(_record("CVE-2026-1005", state="REJECTED")) is None


def test_what_nvd_said_is_kept_until_it_is_read_again(tmp_path):
    record = _record("CVE-2026-1003", "n/a", "n/a")
    first = cvebase.row(record, cvebase.nvd_entries(_nvd_file(("CVE-2026-1003", 9.8, ["acme:gateway"]))))
    cvebase.write(tmp_path, [first, cvebase.row(_record("CVE-2025-10000")), cvebase.row(_record("CVE-2025-9999"))])
    assert (tmp_path / "cves" / "2025.tsv").read_text() == "9999\t2026-01-02\tacme\n10000\t2026-01-02\tacme\n"
    before = cvebase.read(tmp_path)
    assert before["CVE-2026-1003"] == first
    assert cvebase.row(record, {}, before) == first                                          # the daily file of changes doesn't name it
    assert cvebase.row(record, {"CVE-2026-1003": ("6.1", "3.1n", ["acme:other"])}, before)["score"] == "6.1"
    taken_back = cvebase.row(record, cvebase.nvd_entries(_nvd_file(("CVE-2026-1003", None, ["acme:gateway"]))), before)
    assert (taken_back["score"], taken_back["basis"], taken_back["cpes"]) == ("", "", ["acme:gateway"])
    cvebase.write(tmp_path, [first])
    assert cvebase.years(tmp_path) == [2026]


def test_nvd_files_that_fail_are_skipped(tmp_path, monkeypatch):
    (tmp_path / "2025.json.gz").write_bytes(gzip.compress(json.dumps(_nvd_file(("CVE-2025-1", 5.5, ["a:b"]))).encode()))
    (tmp_path / "2024.json.gz").write_bytes(gzip.compress(b'{"vulnerabilities": []}'))                             # an answer without a CVE is a failure too

    def get(url, **_):
        raise fetch.FetchError("HTTP 503")
    monkeypatch.setattr(fetch, "get", get)
    seen, said = [], []
    assert cvebase.fetch_nvd([2025, 2026, 2024], tmp_path, log=said.append, also=seen.append) == {"CVE-2025-1": ("5.5", "3.1n", ["a:b"])}
    assert len(seen) == 1 and "2026" in said[0] and "2024" in said[1]


def test_records_come_from_the_daily_archive(tmp_path):
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as z:
        z.writestr("cves/2026/1xxx/CVE-2026-1001.json", json.dumps(_record("CVE-2026-1001")))
        z.writestr("cves/delta.json", "{}")
        z.writestr("cves/2026/1xxx/CVE-2026-1002.json", "{cut off")
    path = tmp_path / "all.zip"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("cves.zip", inner.getvalue())
    assert [r["cveMetadata"]["cveId"] for r in cvelist.iter_records(path)] == ["CVE-2026-1001"]


def test_nvd_names_the_product_a_record_leaves_out(tmp_path):
    folder = tmp_path / "cves"
    folder.mkdir()
    named = _record("CVE-2026-1001", "Phoenix Contact", "FL Switch")
    named["containers"]["cna"]["affected"][0]["cpes"] = ["cpe:2.3:h:phoenixcontact:fl_switch:*:*:*:*:*:*:*:*"]
    for r in (named, _record("CVE-2026-1002", "n/a", "n/a"), _record("CVE-2026-1003", "n/a", "n/a"), _record("CVE-2026-1004", "n/a", "n/a"),
              _record("CVE-2026-1005", "nextcloud", "security-advisories", cna="GitHub_M"), _record("CVE-2026-1006", "acme", "widget", cna="GitHub_M")):
        (folder / f"{r['cveMetadata']['cveId']}.json").write_text(json.dumps(r))
    nvd = cvebase.nvd_entries(_nvd_file(("CVE-2026-1002", 5.0, ["phoenixcontact:fl_switch"]), ("CVE-2026-1003", 5.0, ["phoenixcontact:axc_f"]), ("CVE-2026-1005", 5.0, ["nextcloud:nextcloud_server"])))
    base: list[dict] = []
    out, stats = cvelist.build(folder, [], min_cves=1, nvd=nvd, base=base)
    got = {p["key"]: p["cves"] for p in out}
    assert got["phoenix-contact/fl-switch"] == ["CVE-2026-1001", "CVE-2026-1002"]                    # NVD's CPE is the one the CNA gave
    assert got["phoenix-contact/axc-f"] == ["CVE-2026-1003"]                                         # and its supplier is spelled as the records spell it
    assert got["nextcloud/server"] == ["CVE-2026-1005"] and got["acme/widget"] == ["CVE-2026-1006"]  # a repository of advisories is no product
    assert len(base) == 6 and stats["names_no_product"] == 1                                         # CVE-2026-1004: nobody names one


def test_products_with_few_cves_and_withdrawn_ids_are_kept_apart(tmp_path):
    folder, data = tmp_path / "cves", tmp_path / "data"
    folder.mkdir(), (data / "spine").mkdir(parents=True), (data / "cves").mkdir()
    withdrawn = _record("CVE-2026-1005")
    withdrawn["cveMetadata"]["state"] = "REJECTED"
    models = ", ".join(f"NP-P{n}" for n in range(200))
    for r in (*(_record(f"CVE-2026-100{n}", "Acme", "Gateway") for n in (1, 2, 3)), _record("CVE-2026-1004", "Tiny\tSoft", f"Tool\n {models}"), withdrawn):
        (folder / f"{r['cveMetadata']['cveId']}.json").write_text(json.dumps(r))
    few, rejected = [], []
    out, _ = cvelist.build(folder, [], min_cves=3, few=few, rejected=rejected)
    assert [p["key"] for p in out] == ["acme/gateway"] and [(len(f), f[2]) for f in few] == [(3, ["CVE-2026-1004"])] and rejected == ["CVE-2026-1005"]
    cvelist.write_few(data, few), cvebase.write_rejected(data, [*rejected, "CVE-1999-7"])
    ((supplier, product, cves),) = cvelist.read_few(data)
    assert supplier == "Tiny Soft" and product.startswith("Tool NP-P0, NP-P1") and len(product) == cvelist.LONGEST_NAME and cves == ["CVE-2026-1004"]
    assert (data / "cves" / "rejected.txt").read_text() == "CVE-1999-7\nCVE-2026-1005\n" and cvebase.years(data) == []


def _registry(tmp_path, *records: dict, nvd=None, kev=()) -> dict[str, dict]:
    folder = tmp_path / "cves"
    folder.mkdir()
    for r in records:
        (folder / f"{r['cveMetadata']['cveId']}.json").write_text(json.dumps(r))
    out, _ = cvelist.build(folder, list(kev), min_cves=1, nvd=nvd)
    return {p["key"]: p for p in out}


def test_a_cpe_that_names_another_product_moves_no_cve(tmp_path, monkeypatch):
    """Alibaba's records for its Next components carry the CPE of the 1990s NeXT computer."""
    alibaba = _record("CVE-2026-1001", "Alibaba Fusion", "Next")
    alibaba["containers"]["cna"]["affected"][0]["cpes"] = ["cpe:2.3:a:next:next:*:*:*:*:*:*:*:*"]
    nvd = cvebase.nvd_entries(_nvd_file(("CVE-1999-1001", 7.2, ["next:next"])))
    tied = _registry(tmp_path / "a", alibaba, _record("CVE-1999-1001", "n/a", "n/a"), nvd=nvd) if (tmp_path / "a").mkdir() is None else {}
    assert tied["alibaba-fusion/next"]["cves"] == ["CVE-2026-1001"] and tied["next/next"]["cves"] == ["CVE-1999-1001"]
    monkeypatch.setattr(cvelist, "cpe_apart", dict)
    untied = _registry(tmp_path / "b", alibaba, _record("CVE-1999-1001", "n/a", "n/a"), nvd=nvd) if (tmp_path / "b").mkdir() is None else {}
    assert untied["alibaba-fusion/next"]["cves"] == ["CVE-1999-1001", "CVE-2026-1001"]              # what the list in identity.yaml prevents


def test_the_list_of_wrong_cpes_names_products_by_their_keys():
    apart = yaml.safe_load(identity.IDENTITY_FILE.read_text(encoding="utf-8"))["cpe_apart"]
    for key, cpes in apart.items():
        supplier, _, product = key.partition("/")
        assert identity.canonical_supplier(supplier.replace("-", " ")) == supplier.replace("-", " ") and re.fullmatch(r"[a-z0-9-]+", product) and cpes, key      # an alias would never match
        assert all(re.fullmatch(r"[^:\s]+:[^:\s]+", c) and c == c.lower() for c in cpes), key


def test_a_product_named_only_as_unaffected_is_not_listed(tmp_path):
    record = _record("CVE-2026-1001", "Acme", "Gateway")
    record["containers"]["cna"]["affected"] = [
        {"vendor": "Acme", "product": "Gateway", "defaultStatus": "unaffected", "versions": [{"version": "1.0", "status": "affected"}]},
        {"vendor": "Acme", "product": "Cloud", "defaultStatus": "unaffected"},
        {"vendor": "Acme", "product": "Console", "versions": [{"version": "All", "status": "unaffected"}]},
        {"vendor": "Acme", "product": "Browser", "versions": [{"version": "102", "status": "unaffected"}]}]          # Mozilla's way to say "fixed in 102"
    assert set(_registry(tmp_path, record)) == {"acme/gateway", "acme/browser"}


@pytest.mark.parametrize("written,meant", [
    ("Geutebr&#195;&#188;ck", "Geutebrück"), ("GeutebrÃ¼ck", "Geutebrück"), ("Tom &amp; Jerry", "Tom & Jerry"), ('15\\" monitor', '15" monitor'),
    ("libstdc%2B%2B-devel", "libstdc++-devel"), ("100% Coverage", "100% Coverage"), (" GP-ProEX ", "GP-ProEX"), ("Señal", "Señal")])
def test_garbled_names_are_put_right(written, meant):
    assert identity.decoded(written) == meant


def test_names_made_from_a_cpe():
    assert [cvelist.cpe_label(n) for n in ("internet_explorer", "ios", "big-ip_access_policy_manager", "hp-ux", "tcp%2fip")] == [
        "Internet Explorer", "IOS", "BIG-IP Access Policy Manager", "HP-UX", "Tcp/ip"]


def test_names_without_a_latin_letter_are_not_taken_for_one(tmp_path):
    chinese, thai = "上海灵当信息科技有限公司", "ระบบบัญชีออนไลน์"
    assert len({identity.canonical_supplier(n) for n in (chinese, thai, "ООО НПО Ритм", "-")}) == 4
    assert identity.product_key("Acme", "评论小秘书") != identity.product_key("Acme", "简数采集器") != identity.product_key("Acme", "") == "acme/all-products"
    nvd = cvebase.nvd_entries(_nvd_file(("CVE-2017-1001", 7.2, ["-:wireless_ip_camera"]), ("CVE-2019-1001", 7.2, ["intel:-"]), ("CVE-2022-1001", 5.0, ["*:hard_drive"])))
    found = _registry(tmp_path, _record("CVE-2024-1001", chinese, "Lingdang CRM"), *(_record(c, "n/a", "n/a") for c in ("CVE-2017-1001", "CVE-2019-1001", "CVE-2022-1001")), nvd=nvd)
    assert {(p["supplier"], p["product"]) for p in found.values()} == {
        (chinese, "Lingdang CRM"), ("Unspecified vendor", "Wireless IP Camera"), ("Intel", "Unspecified product"), ("Unspecified vendor", "Hard Drive")}


def test_one_word_supplier_spellings():
    assert identity.canonical_supplier("phoenixcontact") == identity.canonical_supplier("Phoenix Contact GmbH & Co. KG") == "phoenix contact"
    assert identity.supplier_label("dlink") == "D-Link"
    assert identity.canonical_supplier("Power Admin") != identity.canonical_supplier("poweradmin")       # two vendors
    labels = yaml.safe_load(identity.IDENTITY_FILE.read_text(encoding="utf-8"))["supplier_spelling"]
    assert len({re.sub(r"[^a-z0-9]", "", s.lower()) for s in labels}) == len(labels)


# ---------------------------------------------------------------- the rest of KEV

def _kev(cve: str, vendor: str, product: str, action="Apply updates per vendor instructions.") -> dict:
    return {"cveID": cve, "vendorProject": vendor, "product": product, "dateAdded": "2026-01-05", "requiredAction": action}


def test_kev_plan_joins_products_and_not_libraries():
    product = catalog.Component(id="plex", name="Plex")
    library = catalog.Component(id="log4j-core", name="Log4j", notices_names=["log4j-core"])
    kev = [_kev("CVE-2020-1", "Plex", "Media Server"), _kev("CVE-2020-2", "Plex", "Media Server"), _kev("CVE-2021-1", "Apache", "Log4j2"), _kev("CVE-2021-2", "Apache", "Log4j2"),
           _kev("CVE-2019-10", "D-Link", "Multiple Routers"), _kev("CVE-2019-9", "D-Link", "Multiple  Routers")]
    plan = kev_fill.plan(kev, {"CVE-2020-1": "plex", "CVE-2021-1": "log4j-core"}, {"plex": product, "log4j-core": library})
    assert plan["joined"] == {"plex": ["CVE-2020-2"]}
    assert [(c["id"], c["name"], c["cves"]) for c in plan["components"]] == [
        ("kev-apache-log4j2", "Apache Log4j2", ["CVE-2021-2"]), ("kev-d-link-several-products", "D-Link (several products)", ["CVE-2019-9", "CVE-2019-10"])]
    rows = kev_fill.assertions(kev, {"CVE-2020-2": "plex", "CVE-2019-9": "kev-d-link-several-products"})
    assert [(r["component"], r["product"], r["exploitation"], r["source"]) for r in rows] == [("plex", "Media Server", "exploited", "cisa-kev")]      # "Multiple Routers" names no product


@pytest.mark.parametrize("action,status", [
    ("Apply updates per vendor instructions.", "unknown"), ("The impacted product is end-of-life and should be disconnected if still in use.", "affected"),
    ("This vulnerability affects legacy D-Link products. All associated hardware revisions have reached their end-of-life (EOL) or end-of-service (EOS) life cycle and should be retired and replaced per vendor instructions.", "affected"),
    ("The impacted product could be end-of-life (EoL) and/or end-of-service (EoS). Users should discontinue product utilization if a current mitigation is unavailable.", "unknown"),
    ("Disconnect public-facing versions of SharePoint Server that have reached their end-of-life (EOL) or end-of-service (EOS) to include SharePoint Server 2013 and earlier versions. For supported versions, please follow the mitigations.", "unknown"),
    ("For Adobe Acrobat and Reader, apply updates per vendor instructions. For Adobe Flash Player, the impacted product is end-of-life and should be disconnected if still in use.", "unknown"),
    ("Apply mitigations per vendor instructions, follow applicable BOD 22-01 guidance for cloud services, or discontinue use of the product if mitigations are unavailable.", "unknown")])
def test_kev_action_says_no_more_than_it_does(action, status):
    assert kev_fill.status_of(action) == status


def test_every_kev_entry_is_in_the_census():
    cat = catalog.load()
    listed = set(json.loads((ROOT / "data" / "spine" / "kev_watchlist.json").read_text(encoding="utf-8"))["cves"])
    rest = yaml.safe_load((ROOT / "catalog" / "kev_rest.yaml").read_text(encoding="utf-8"))
    held = [c for cves in rest["joined"].values() for c in cves] + [c for e in rest["components"] for c in e["cves"]]
    assert held and len(held) == len(set(held))
    assert set(held) <= set(cat.cve_to_component) and set(held) <= listed
    assert set(rest["joined"]) <= set(cat.components)


def test_the_rest_of_kev_gives_no_version_ranges():
    cat = catalog.load()
    assert set(cat.filled) and not set(cat.filled) & set(cat.entered)
    assert set(cat.filled) | set(cat.entered) == set(cat.cve_to_component)
    assert all(not cat.components[c].affected and not cat.components[c].notices_names for c in cat.filled.values() if cat.components[c].fill)


def test_the_list_of_reviewed_flaws_can_be_read():
    entries = yaml.safe_load((ROOT / "catalog" / "kev_reviewed.yaml").read_text(encoding="utf-8"))
    cves = [c for e in entries for c in e["cves"]]
    assert len(cves) == len(set(cves)) and all(catalog.is_cve(c) for c in cves)
    assert all(e["by"] and str(e["date"]) >= "2026-12-25" for e in entries)


@pytest.fixture
def rest_of_kev(tmp_path):
    """A watchlist of one entry written by hand and four flaws that CISA's list brought in, two of them not reviewed yet."""
    (tmp_path / "components.yaml").write_text("components:\n- {id: plex, name: Plex, incidents: [{name: Old flaw, year: 2020, cves: [CVE-2020-1111]}]}\n")
    (tmp_path / "kev_rest.yaml").write_text(kev_fill.dump({"joined": {"plex": ["CVE-2020-2222", "CVE-2026-3333"]}, "components": [
        {"id": "kev-acme-camera", "name": "Acme Camera", "vendor": "Acme", "product": "Camera", "cves": ["CVE-2026-5555"]},
        {"id": "kev-acme-router", "name": "Acme Router", "vendor": "Acme", "product": "Router", "cves": ["CVE-2026-4444"]}]}))
    (tmp_path / "kev_reviewed.yaml").write_text("- {by: Ben, date: 2026-12-25, cves: [CVE-2020-2222, cve-2026-4444]}\n")
    (tmp_path / "sources.yaml").write_text("sources: []\n")
    return catalog.load(tmp_path)


def test_a_flaw_is_open_until_somebody_has_looked_at_it(rest_of_kev):
    cat = rest_of_kev
    assert (set(cat.entered), set(cat.filled)) == ({"CVE-2020-1111"}, {"CVE-2020-2222", "CVE-2026-3333", "CVE-2026-4444", "CVE-2026-5555"})
    assert set(cat.cve_to_component) - set(cat.reviewed) == {"CVE-2026-3333", "CVE-2026-5555"}
    named = {c: inc["name"] for comp in cat.components.values() for inc in comp.incidents for c in inc["cves"]}
    assert (named["CVE-2020-2222"], named["CVE-2026-3333"]) == (catalog.KEV_FILL_INCIDENT, catalog.KEV_NEW_INCIDENT)


def test_the_refresh_keeps_a_reviewed_flaw_in_its_place(rest_of_kev, tmp_path, monkeypatch):
    """Only an entry in components.yaml takes a flaw out of kev_rest.yaml. A review leaves it there, with CISA's row."""
    (tmp_path / "catalog").mkdir()
    for name in ("components.yaml", "kev_rest.yaml", "kev_reviewed.yaml", "sources.yaml"):
        (tmp_path / name).rename(tmp_path / "catalog" / name)
    load = catalog.load
    monkeypatch.setattr(cli, "ROOT", tmp_path)
    monkeypatch.setattr(cli, "DATA", tmp_path / "data")
    monkeypatch.setattr(cli.catalog_mod, "load", lambda: load(tmp_path / "catalog"))
    before = yaml.safe_load((tmp_path / "catalog" / "kev_rest.yaml").read_text())
    listed = [_kev(c, "Plex", "Media Server") for c in ("CVE-2020-1111", "CVE-2020-2222", "CVE-2026-3333")] + [_kev("CVE-2026-4444", "Acme", "Router"), _kev("CVE-2026-5555", "Acme", "Camera")]
    assert cli._fill_kev(listed) == (4, 2)
    assert yaml.safe_load((tmp_path / "catalog" / "kev_rest.yaml").read_text()) == before
    assert {c for r in read_ndjson(tmp_path / "data" / "assertions" / "trackers" / "cisa-kev.ndjson") for c in r["cves"]} == set(rest_of_kev.filled)


def test_a_flaw_that_the_watchlist_takes_over_leaves_no_row_behind(rest_of_kev, tmp_path):
    """The product's page would show the ID of an entry that is gone, with a link that leads nowhere."""
    listed = [_kev("CVE-2026-4444", "Acme", "Router"), _kev("CVE-2026-5555", "Acme", "Camera")]
    write_ndjson(tmp_path / "data" / "assertions" / "rows.ndjson", kev_fill.assertions(listed, rest_of_kev.filled))
    del rest_of_kev.components["kev-acme-router"]
    build.build(rest_of_kev, tmp_path / "data", tmp_path / "out")
    assert {p["k"]: list(p["c"]) for p in json.loads((tmp_path / "out" / "products.json").read_text())} == {"acme/camera": ["kev-acme-camera"]}
    assert {f.stem for f in (tmp_path / "out" / "components").iterdir()} == {"plex", "kev-acme-camera"}


def _row(cve: str, status: str, product="Media Server", **more) -> dict:
    return make_assertion(**{"component": "plex", "supplier": "Plex", "product": product, "version": "", "cves": {cve: status}, "evidence": "vendor-advisory", "source": "community",
                             "publisher": "Plex", "source_url": "https://plex.example/1", "updated": "2020-05-02", "notes": "", **more})


def test_cisas_product_counts_for_every_flaw_in_its_list(rest_of_kev, tmp_path):
    """Entered by hand or brought in by the list, with a row that has CISA's word or without one, and whatever CISA calls the product."""
    gone = "The impacted product is end-of-life and should be disconnected if still in use."
    listed = [_kev("CVE-2020-1111", "Plex", "Media Server"), _kev("CVE-2020-2222", "Plex", "Media Server"), _kev("CVE-2026-3333", "Plex", "Multiple Products", gone),
              _kev("CVE-2026-4444", "Acme", "Router", gone), _kev("CVE-2026-5555", "Acme", "Camera")]
    data, out = tmp_path / "data", tmp_path / "out"
    (data / "spine").mkdir(parents=True)
    (data / "spine" / "kev_watchlist.json").write_text(json.dumps({"cves": {r["cveID"]: {"added": r["dateAdded"], "vendor": r["vendorProject"], "product": r["product"], "name": "A Vulnerability"} for r in listed}}))
    (data / "spine" / "enrich.json").write_text(json.dumps({"cves": {r["cveID"]: {"kev": {"due": "2026-02-01", "action": r["requiredAction"]}} for r in listed}}))

    def cards(*rows):
        write_ndjson(data / "assertions" / "rows.ndjson", [*kev_fill.assertions(listed, rest_of_kev.filled), *rows])
        build.build(rest_of_kev, data, out)
        return {c: (r["n"], r["u"], r.get("st"), "unreviewed" in r) for c, r in json.loads((out / "cves.json").read_text())["cves"].items()}

    assert cards(_row("CVE-2020-2222", "fixed"), _row("CVE-2020-2222", "not_affected", "Client")) == {
        "CVE-2020-1111": (1, 0, None, False),                                  # entered by hand, and nobody typed CISA's word
        "CVE-2020-2222": (2, 0, {"f": 1, "n": 1}, False),                      # its vendor speaks of the product CISA names, and of another
        "CVE-2026-3333": (1, 1, None, True),                                   # "Multiple Products", which have no row
        "CVE-2026-4444": (1, 1, None, False), "CVE-2026-5555": (1, 0, None, True)}
    scores = {c: r["sc"]["p"] for c, r in json.loads((out / "cves.json").read_text())["cves"].items()}
    assert scores["CVE-2020-1111"] == scores["CVE-2026-5555"] == 1.2 and scores["CVE-2026-3333"] == scores["CVE-2026-4444"] == 2.4
    meta = json.loads((out / "meta.json").read_text())
    assert {c["id"] for c in meta["components"] if c.get("unreviewed")} == {"kev-acme-camera"}                # plex has reviewed flaws, too
    assert {t["cves"][0]: (t["products"], t["unfixed"]) for t in meta["threats"] + meta["earlier"]} == {
        "CVE-2020-1111": (1, 0), "CVE-2020-2222": (2, 0), "CVE-2026-3333": (1, 1), "CVE-2026-4444": (1, 1), "CVE-2026-5555": (1, 0)}
    # CISA's word typed by hand, under another name and with a status of its own: it counts once, like the others, and is no vendor's statement.
    for status in ("fixed", "affected"):
        typed = _row("CVE-2020-1111", status, "Plex Media Server for Windows", source_url=kev_fill.KEV_PAGE, exploitation="exploited")
        assert cards(typed)["CVE-2020-1111"] == (1, 0, None, False)
    # A vendor's name for the product that CISA means, and one for another product.
    assert cards(_row("CVE-2020-1111", "fixed", "Media Server 4"))["CVE-2020-1111"] == (1, 0, {"f": 1}, False)
    assert cards(_row("CVE-2020-1111", "fixed", "Media Player"))["CVE-2020-1111"] == (2, 0, {"f": 1}, False)
    assert cards(_row("CVE-2026-3333", "fixed", "Client"))["CVE-2026-3333"] == (1, 1, {"f": 1}, True)           # "Multiple Products" are those that the vendor names


@pytest.mark.parametrize("vendor, product, rows, named", [
    ("Citrix", "ADC and NetScaler Gateway", ["NetScaler Gateway Plug-in", "NetScaler ADC"], "citrix/netscaler-adc"), ("Apple", "iOS", ["iOS and iPadOS", "tvOS"], "apple/ios-and-ipados"),
    ("Cisco", "IOS XE Web UI", ["IOS XR Software"], "cisco/ios-xe-web-ui"), ("Microsoft", "Windows", ["Windows Server 2019", "Windows 11"], "microsoft/windows-11"),
    ("Acme", "Multiple Products", ["Router"], "acme/router"), ("Acme", "Router", [], "acme/router")])
def test_cisas_name_for_a_product_that_a_vendor_names(vendor, product, rows, named):
    others = [{"product_key": product_key(s, p), "product": p} for s, p in [("Other", product), *((vendor, r) for r in rows)]]
    assert kev_fill._named(product_key(vendor, product), product, others) == named


def test_a_flaw_from_kev_competes_like_one_entered_by_hand(rest_of_kev):
    """Reviewed or not. The product that CISA names counts in both cases."""
    added = {"CVE-2020-1111": "2020-05-01", "CVE-2020-2222": "2020-05-01", "CVE-2026-3333": "2026-12-20", "CVE-2026-4444": "2026-12-20", "CVE-2026-5555": "2026-12-20"}
    kev = [{**_kev(cve, "Plex" if cid == "plex" else "Acme", "Media Server" if cid == "plex" else "Router"), "dateAdded": added[cve]} for cve, cid in rest_of_kev.filled.items()]
    rows = kev_fill.assertions(kev, rest_of_kev.filled)
    by_hand = {**next(r for r in rows if r["component"] == "plex"), "cves": {"CVE-2020-1111": "fixed"}, "source": "community"}
    items, _ = build.build_threats(rest_of_kev, [*rows, by_hand], {c: {"added": day, "name": "Example Vulnerability"} for c, day in added.items()}, limit=None)
    assert {t["cves"][0]: (t["products"], t.get("unreviewed", False)) for t in items} == {
        "CVE-2020-1111": (1, False), "CVE-2020-2222": (1, False), "CVE-2026-3333": (1, True), "CVE-2026-4444": (1, False), "CVE-2026-5555": (1, True)}
    cards = {c: {"n": 1, "u": 0, "sc": scoring.score(today="2026-12-25", kev_added=day, cvss=7.0, products=1)} for c, day in added.items()}
    top, rest = build.rank_threats(items, [], cards, today="2026-12-25")
    assert {t["cves"][0] for t in top} == {"CVE-2026-3333", "CVE-2026-4444", "CVE-2026-5555"}
    assert {t["cves"][0] for t in rest} == {"CVE-2020-1111", "CVE-2020-2222"} and rest[0]["score"]["t"] == rest[1]["score"]["t"]


def test_a_kev_entry_filed_under_the_wrong_product_is_put_right(tmp_path):
    """CISA files the SmartScreen flaw under Defender. The CVE record says Windows."""
    (tmp_path / "kev.json").write_text(json.dumps({"vulnerabilities": [_kev("CVE-2022-44698", "Microsoft", "Defender"), _kev("CVE-2021-1647", "Microsoft", "Defender")]}))
    assert [r["product"] for r in cvelist.load_kev(tmp_path / "kev.json")] == ["Windows", "Defender"]


def test_kev_list_as_csv_or_json(tmp_path):
    entry = _kev("CVE-2026-1", "Acme", "Gateway")
    (tmp_path / "kev.json").write_text(json.dumps({"vulnerabilities": [entry]}))
    (tmp_path / "kev.csv").write_text(",".join(entry) + "\n" + ",".join(entry.values()) + "\n")
    assert cvelist.load_kev(tmp_path / "kev.json")[0]["cveID"] == cvelist.load_kev(tmp_path / "kev.csv")[0]["cveID"] == "CVE-2026-1"


# ---------------------------------------------------------------- the site's files

@pytest.fixture
def site(tmp_path):
    """Two feeds, a registry entry, one library match and one detection rule, written by cvesite."""
    data, out = tmp_path / "data", tmp_path / "out"
    out.mkdir()
    cvebase.write(data, [{"cve": f"CVE-2026-{n}", "published": "2026-01-02", "cna": "acme", "score": s, "basis": "3.1c" if s else "", "ssvc": x, "cpes": []}
                         for n, s, x in ((1001, "9.8", "ayt"), (1002, "5.0", "pnp"), (1003, "", ""), (2001, "7.0", ""))])
    own = Store(data / "statements" / "acme")
    linux = {("Acme", "Linux 9")}
    own.put("CVE-2026-1001", "2026-02-01", {("f", "fixed in 2"): {("Acme", "Gateway")}, ("a", ""): {("Acme", "Console")}})
    own.put("CVE-2026-1002", "2026-02-01", {("n", ""): {("Acme", "Gateway")}, ("f", "openssl 3.0.2-1"): linux, ("d", "openssl-compat"): linux})
    own.put("CVE-2026-1003", "2026-02-01", {("n", ""): {("Acme", "Gateway"), ("Acme", "Console")}, ("a", ""): {("Acme", "Console 4")}, ("f", "openssl 3.0.2-1"): linux, ("n", "zlib"): linux}, "https://acme.example/2027/cve-2026-1003.json")
    own.put("CVE-2026-1099", "2026-02-01", {("a", ""): {("Acme", "Gateway")}})
    cvebase.write_rejected(data, ["CVE-2026-1099"])
    own.save()
    copy = Store(data / "statements" / "copy")
    copy.put_document("https://cert.example/1.json", "r", "2026-03-01", "An advisory", "CERT", "https://cert.example/1", [("CVE-2026-1001", {("a", "all"): {("Acme", "Gateway"), ("Other", "Box")}})])
    copy.save()
    config = tmp_path / "feeds.yaml"
    config.write_text(yaml.safe_dump({"feeds": [{"id": "acme", "name": "Acme", "covers": "Acme's", "terms": "T", "terms_url": "https://acme.example/t"}, {"id": "copy", "name": "CERT", "republished": True}]}))
    (data / "spine").mkdir()
    (data / "spine" / "lookup.json").write_text(json.dumps({"cves": {"CVE-2026-1001": {"k": {"a": "2026-01-05"}}, "CVE-2026-1002": {"m": ["x"]}}}))
    (tmp_path / "epss.csv").write_text("#model_version:v4,score_date:2026-12-23T00:00:00Z\ncve,epss,percentile\nCVE-2026-1001,0.94321,0.99\nCVE-2026-1002,0.0004,0.1\n")
    spine = {"acme/gateway": {"supplier": "Acme", "product": "Gateway", "cves": ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-2001"], "kev_cves": {"CVE-2026-1001": "2026-01-05"}}}
    lists = {"acme/gateway": [("2.0", [(0, "openssl", "3.0.1", ("CVE-2026-2001", "CVE-2099-1"))]), ("1.0", [(0, "openssl", "3.0.1", ("CVE-2026-2001",)), (4, "zlib", "1.2", ("CVE-2026-1001",))])]}
    counts, sizes, newest = cvesite.write(
        data, out, config=config, providers=tmp_path / "none.yaml", products=[{"k": "acme/gateway", "s": "Acme", "p": "Gateway"}], spine_by_key=spine, remap={}, shard_of=lambda k: name_shard(k, cvesite.SHARDS),
        few={"acme/widget": {"supplier": "acme", "product": "Widget", "cves": ["CVE-2026-2001"]}, "tiny/tool": {"supplier": "Tiny", "product": "Tool", "cves": ["CVE-2026-1002"]},
             "acme/console": {"supplier": "acme", "product": "The console", "cves": ["CVE-2026-1002"]}},
        epss_file=tmp_path / "epss.csv", packages={"CVE-2026-1003": [("npm", "left-pad", " || ".join(f"={n}.0" for n in range(20)), "GHSA-1")]}, component_lists=lists,
        signals={"CVE-2026-1001": [["sigma", "log", "1", "A rule", "https://rules.example/1"]]}, **QUIET)
    return {"out": out, "counts": counts, "sizes": sizes, "newest": newest, "load": lambda *p: json.loads(out.joinpath(*p).read_text())}


def test_cve_files(site):
    block = site["load"]("cve", "2026", "10.json")
    product = lambda n: block["p"][int(n)][1]
    entry = block["c"]["1001"]
    assert entry["b"] == ["2026-01-02", "acme", 9.8, "3.1c", "ayt"]
    own, copy = entry["s"]
    assert [(g[0], product(g[1]), g[2]) for g in own[2]] == [("a", "Console", ""), ("f", "Gateway", "fixed in 2")]
    assert [(g[0], product(g[1]), g[2], block["d"][g[3]][0]) for g in copy[2]] == [("a", "Box", "all", "CERT")]          # Acme's own word on its Gateway stands
    assert entry["g"] == [["sigma", "log", "1", "A rule", "https://rules.example/1"]]
    assert [(product(i), parts) for i, parts in entry["l"]] == [("Gateway", [["zlib", "1.2", ["1.0"]]])]
    (package,) = block["c"]["1003"]["o"]
    assert package[2].endswith("|| +8") and package[3] == "GHSA-1"                                    # a long list of versions is cut, and says so
    assert site["load"]("cve", "2026", "20.json")["c"]["2001"]["l"][0][1] == [["openssl", "3.0.1", ["2.0", "1.0"]]]
    assert len(own) == len(copy) == 3 and block["c"]["1003"]["s"][0][3] == "https://acme.example/2027/cve-2026-1003.json"      # a file that the feed's pattern doesn't lead to


@needs_node
def test_a_statement_links_to_the_vendors_own_file():
    feeds = [{"id": "acme", "name": "Acme", "file": "https://acme.example/{year}/{cve_lower}.json"}, {"id": "none", "name": "Nobody"}]
    entry = {"p": [["Acme", "Gateway", "acme/gateway"]], "d": [], "s": [["acme", "2026-02-01", [["f", "0", ""]]], ["none", "2026-02-01", [["a", "0", ""]]]]}
    elsewhere = {**entry, "s": [["acme", "2026-02-01", [["f", "0", ""]], "https://acme.example/2027/cve-2026-1003.json"]]}
    links = f"[{json.dumps(entry)}, {json.dumps(elsewhere)}].map(e => saidBlocks(e, {json.dumps(feeds)}).map(b => feedUrl(b.file, 'CVE-2026-1003')))"
    assert _js(["norm", "squash", "SAYS", "SAY_ORDER", "unpack", "feedUrl", "saidBlocks"], links) == [["https://acme.example/2026/cve-2026-1003.json", ""], ["https://acme.example/2027/cve-2026-1003.json"]]


def test_a_copy_gives_way_to_the_makers_own_word_alone(tmp_path):
    """CVE-2018-10612: Festo's advisory on its controllers names the CODESYS runtime in them, and CODESYS's own releases with the fix
    stood only in CISA's copy. A copy also stays where the maker's advisory on the CVE is about another of its products."""
    cisa, codesys, festo = "CISA (ICS advisories)", "3S-Smart Software Solutions GmbH", "Festo SE & Co. KG"
    def left(*documents):
        store = Store(tmp_path / f"{len(list(tmp_path.iterdir()))}")
        for n, (provider, *products) in enumerate(documents):
            store.put_document(f"https://x.example/{n}.json", "r", "2026-01-01", "An advisory", provider, "", [("CVE-2018-10612", {("a", ""): set(products)})])
        feed = cvesite._Feed({"id": "vendors", "kind": "advisories"}, store, {}, {cisa})
        ((cve, date, groups),) = store.entries(2018)
        return {store.products.rows[i][1] for _, _, rows in cvesite._own_rows([(feed, date, groups)]) for g in rows if feed.is_copy(g) for i in g[1]}
    copy = (cisa, (codesys, "CODESYS Control RTE V3"), ("Festo", "Controller CECC-D"))
    assert left(copy) == {"CODESYS Control RTE V3", "Controller CECC-D"}
    assert left(copy, (festo, (codesys, "CODESYS Control RTE V3"), ("Festo", "Festo Controller CECC-D, all versions"))) == {"CODESYS Control RTE V3"}
    assert left(copy, ("CODESYS GmbH", (codesys, "Control RTE V3"))) == {"Controller CECC-D"}
    assert left(copy, ("CODESYS GmbH", (codesys, "CODESYS HMI V3"), (codesys, "CODESYS"))) == {"CODESYS Control RTE V3", "Controller CECC-D"}


def test_a_feed_on_some_of_a_vendors_products_silences_no_copy_on_the_others(tmp_path):
    """IBM's table is about AIX and VIOS. With it, what NCSC-NL lists of Db2, MQ and 124 more had gone from the pages of the same CVEs."""
    own, copy = Store(tmp_path / "own"), Store(tmp_path / "copy")
    own.put("CVE-2014-0160", "2014-04-10", {("f", "fixed in 1.0.1.502"): {("IBM", "AIX"), ("IBM", "AIX 7.1")}})
    copy.put("CVE-2014-0160", "2014-04-09", {("l", ""): {("IBM", "AIX"), ("IBM", "DB2"), ("Other", "Box")}})
    def left(**config):
        feeds = [cvesite._Feed({"id": "own", **config}, own, {}, set()), cvesite._Feed({"id": "copy", "republished": True}, copy, {}, set())]
        entries = [(feed, *next(iter(feed.store.entries(2014)))[1:]) for feed in feeds]
        return {copy.products.rows[i][1] for feed, _, rows in cvesite._own_rows(entries) if feed.id == "copy" for g in rows for i in g[1]}
    assert left() == {"Box"} and left(partial=True) == {"DB2", "Box"}


def test_product_files(site):
    shard = site["load"]("product_cves", f"{name_shard('acme/gateway', cvesite.SHARDS):03x}.json")["acme/gateway"]
    # Newest first; "not affected" apart, but not 1002, which the CVE record names the product for: there the vendor's word counts for some releases.
    assert shard["v"] == ["2026-2001", "2026-1002", "2026-1001"] and shard["n"] == ["2026-1003"]
    assert shard["c"] == [7.0, 5.0, 9.8] and shard["e"] == [None, 0.04, 94.3] and shard["x"] == "nmk" and shard["t"] == "-pf"
    assert shard["k"] == {"CVE-2026-1001": "2026-01-05"} and site["sizes"]["acme/gateway"] == (3, 1, 3, 0, 0, 0)
    console = site["load"]("product_cves", f"{name_shard('acme/console', cvesite.SHARDS):03x}.json")["acme/console"]
    assert (console["v"], console["t"], console.get("n")) == (["2026-1003", "2026-1002", "2026-1001"], "a-a", None)          # cleared, and its release 4 is affected; 1002's record names it
    linux = site["load"]("product_cves", f"{name_shard('acme/linux-9', cvesite.SHARDS):03x}.json")["acme/linux-9"]
    assert (linux["v"], linux["t"]) == (["2026-1003", "2026-1002"], "f" + cvesite.MIXED)                         # in 1002 one package has a fix and another gets none
    more = site["load"]("products_more.json")
    assert more == {"acme|Acme": [["Console", 3, 1], ["Console 4", 1, 0], ["Linux 9", 2, 0], ["Widget", 1, 0]], "other|Other": [["Box", 1, 1]], "tiny|Tiny": [["Tool", 1, 0]]}


def test_the_longer_product_list_reads_back_as_it_was_written(tmp_path):
    names = {"acme/box": ("Acme", "Box"), "acme/crate": ("Acme", "Acme Crate"), "b-corp/a-b": ("B|Corp", "A & B"), "b-corp/shown": ("B|Corp", "Shown")}
    cvesite._write_more(tmp_path, names, dict.fromkeys(names, (2, 1)), {"b-corp/shown"})
    assert {e["k"]: (e["s"], e["p"]) for e in cvesite.read_more(tmp_path)} == {k: v for k, v in names.items() if k != "b-corp/shown"}


@pytest.mark.parametrize("big", [2500, 3])
def test_a_product_answered_for_release_by_release(tmp_path, monkeypatch, big):
    """IBM answers for AIX 7.2 and 7.3 where they differ, and a CVE's record names AIX: the product's list gives the worst of their
    answers for a CVE it has, unless there is one on the product itself, and leads to each release."""
    monkeypatch.setattr(cvesite, "BIG", big)
    ids = [f"CVE-2026-{n}" for n in range(1001, 1007)]
    codes = lambda said: [at * cvesite.CODE + cvesite.STATUSES.index(status) for at, status in said]
    names = {"ibm/aix": "AIX", "ibm/aix-7-2": "AIX 7.2", "ibm/aix-7-10": "AIX 7.10", "ibm/aix-toolbox": "AIX Toolbox", "ibm/powerha": "PowerHA", "ibm/powerha-7": "PowerHA 7"}
    stated = {"ibm/aix": codes([(0, "n")]), "ibm/aix-7-2": codes([(0, "f"), (1, "f"), (2, "n"), (3, "f"), (5, "a")]), "ibm/aix-7-10": codes([(1, "f"), (2, "x"), (3, "d")]),
              "ibm/aix-toolbox": codes([(4, "a")]), "ibm/powerha-7": codes([(4, "f")])}
    sizes = cvesite._write_products(tmp_path, {k: ("IBM", name) for k, name in names.items()}, stated, {"ibm/aix": {"cves": ids[:5]}}, ids, {c: i for i, c in enumerate(ids)}, [""] * 6, ["n"] * 6,
                                    {}, {}, lambda k: name_shard(k, cvesite.SHARDS), {"ibm/aix", "ibm/powerha"})
    load = lambda *path: json.loads(tmp_path.joinpath("product_cves", *path).read_text())
    entry = load(f"{name_shard('ibm/aix', cvesite.SHARDS):03x}.json")["ibm/aix"]
    assert entry["r"] == [["AIX 7.10", "ibm/aix-7-10", 2, 1], ["AIX 7.2", "ibm/aix-7-2", 4, 1]]               # the newest first; the toolbox is another product
    own = load("big", "ibm__aix.json") if big == 3 else entry
    assert (own["v"], own["t"]) == (["2026-1005", "2026-1004", "2026-1003", "2026-1002", "2026-1001"], "-" + cvesite.MIXED + "pfp")      # 1006 is AIX 7.2's alone
    assert sizes["ibm/aix"] == (*entry["all"], 2) == (6, 0, 5, 1, 1, 2) and sizes["ibm/aix-7-2"] == (4, 0, 5, 1, 0, 0)      # and 1006 is counted
    powerha = load(f"{name_shard('ibm/powerha', cvesite.SHARDS):03x}.json")["ibm/powerha"]
    assert (powerha["v"], powerha["r"], sizes["ibm/powerha"]) == ([], [["PowerHA 7", "ibm/powerha-7", 1, 0]], (1, 0, 1, 0, 0, 1))      # known by its release only
    assert "all" not in load(f"{name_shard('ibm/aix-7-2', cvesite.SHARDS):03x}.json")["ibm/aix-7-2"]


@pytest.mark.parametrize("own, release, shown", [("f", "d", "m"), ("f", "a", "m"), ("n", "a", "a"), ("p", "i", "i"), ("a", "f", "m"), ("a", "w", "a"),      # an open release shows
                                                 ("n", "f", "p"), ("f", "n", "f"), ("n", "x", None), ("", "l", "l"), ("l", "l", "l"),
                                                 ("f", "l", "m"), ("l", "f", "m"), ("fl", "f", "f"), ("n", "l", "p"), ("p", "l", "p")])        # nobody says that the other one has the fix
def test_a_product_is_not_fixed_while_one_of_its_releases_is_open(tmp_path, own, release, shown):
    """StorageGRID's page said "Fix released" about CVE-2020-2830, and its release StorageGRID 9 gets none."""
    code = lambda letters: [cvesite.STATUSES.index(letter) for letter in letters]
    sizes = cvesite._write_products(tmp_path, {"netapp/storagegrid": ("NetApp", "StorageGRID"), "netapp/storagegrid-9": ("NetApp", "StorageGRID 9")},
                                    {**({"netapp/storagegrid": code(own)} if own else {}), "netapp/storagegrid-9": code(release)}, {} if own else {"netapp/storagegrid": {"cves": ["CVE-2020-2830"]}},
                                    ["CVE-2020-2830"], {"CVE-2020-2830": 0}, [""], ["n"], {}, {"CVE-2020-2830": {"k": {"a": "2026-01-01"}}}, lambda k: 0, notes={"netapp/storagegrid": "It lacks some."})
    entries = json.loads((tmp_path / "product_cves" / "000.json").read_text())
    entry = entries["netapp/storagegrid"]
    assert (entry["t"], entry.get("n")) == ((shown, None) if shown else ("", ["2020-2830"]))
    assert {e["note"] for e in entries.values()} == {"It lacks some."}
    open_, part = {"m": (0, 1), "a": (1, 0), "i": (1, 0), "l": (1, 0)}.get(shown, (0, 0))
    assert sizes["netapp/storagegrid"] == (int(bool(shown)), int(bool(shown)), 1, open_, part, 1)


@needs_node
def test_a_service_pack_and_a_version_are_releases_too():
    """SUSE Linux Enterprise 15 read "Fix released" for 1,618 CVEs that are open in one of its service packs. Microsoft answers for "Windows 11 Version 24H2 for
    x64-based Systems", and for the 4,983 CVEs whose records name "Windows 11 Version 24H2" its page said that there is no statement.
    Siemens writes "SIMATIC WinCC V17", and 13 flaws in CISA's KEV weren't on Exchange Server 2019's page but on those of its cumulative updates."""
    names = {"example/suite": (["7", "7-3", "sp7", "sp-3", "sp7-ltss", "service-pack-2", "version-22h2-for-x64-based-systems", "version1", "update-3", "cu-19", "cu10", "v2", "v17-and-earlier",
                                "v-4-0-rhel-v-3-as", "versions-7-5-0-and-earlier", "ver-2-10-x-series", "rel-1-mr", "release-24177-07", "patch-4", "cumulative-update-15", "update-rollup-30",
                                "for-32-bit-systems", "for-64-bit-editions", "for-arm64-based-systems", "for-x64-based-systems-cu-30", "click-to-run-for-32-bit-editions", "server-core-installation",
                                "installed-on-linux"],
                               ["r2", "plug-in-7", "spare-2", "server-2019", "versions", "u6-access-point", "viewer-v2", "3d", "3d-flipbook", "for-linux", "for-sap", "for-arm64-eus", "server"]),
             "example/server-2019": (["1", "0-1", "v2", "32-bit-edition", "cumulative-update-1"], []), "example/box-g64": (["1", "v5"], []),
             "example/d2-250": (["10-x", "10-slot", "000-001", "7kg8500-0aa00", "1756-l8z", "version-2", "2gsfp"], ["1", "28-firmware", "48-pwr", "v2", "v-2", "2-6gk5408-2fd00"]),      # a model number
             "intel/xeon-e3-1505l": (["10510u", "version-2"], ["v5", "v5-firmware"]), "google/chromium": (["88-0-4324", "version-2"], ["v8", "webgl"]),
             "siemens/ros": ([], ["v3-12", "v4-0-for-product-rsg2488"]), "festo/control-block-cpx-cec-c1": ([], ["v3"]), "siemens/simatic-wincc": (["v8-1"], ["oa-v3-19"])}
    for product, (yes, no) in names.items():
        keys = sorted([product, "example/suitecase-7", "example/other-7", *(f"{product}-{x}" for x in yes + no)])
        assert sorted(cvesite.releases_of(product, keys)) == sorted(f"{product}-{x}" for x in yes)
        assert _js(["releaseOf"], f"{json.dumps(keys)}.filter(k => releaseOf(k, {json.dumps(product)}))") == [k for k in keys if k in cvesite.releases_of(product, keys)]
    windows = ["1909", "2004", "20H2", "21H1", "22H2"]                          # as they came out
    assert sorted(reversed(windows), key=lambda v: cvesite._numbers(f"-version-{v.lower()}-for-32-bit-systems")) == windows
    assert _js(["SAYS", "SAY_ORDER", "worse", "joint", "across"], '[across("f", "l"), across("l", "f"), across("m", "l"), across("f", "a"), across("f", "n"), across("", "f"), joint("l", "f")]') == [
        "m", "m", "m", "m", "f", "f", "f"]


def test_what_cisa_names_is_one_product_in_reach():
    """Its entry on CVE-2018-13382 names FortiOS and FortiProxy, and those on others with the same facts name one."""
    def reach(*rows):
        products, unfixed = build.in_reach([{"component": "c", "source": source, "cves": {"CVE-2018-13382": status}, "product_key": key} for source, key, status in rows])
        return len(products["c", "CVE-2018-13382"]), len(unfixed["c", "CVE-2018-13382"])
    cisa, vendor = kev_fill.SOURCE, "community"
    two = [(cisa, "fortinet/fortios", "present"), (cisa, "fortinet/fortiproxy", "present")]
    assert reach(*two) == reach(two[0]) == (1, 0)
    assert reach(*two, (vendor, "fortinet/fortios", "fixed")) == (2, 0) and reach(*two, *((vendor, key, "fixed") for _, key, _ in two)) == (2, 0)
    assert reach(two[0], (cisa, "fortinet/fortiproxy", "affected")) == (1, 1)                                         # out of support, says CISA
    assert reach(*two, (vendor, "fortinet/fortiweb", "affected")) == (2, 1)


@needs_node
def test_reach_says_which_products_only_cisa_names():
    say = lambda *a: _js(["reachWords"], f"reachWords({', '.join(map(json.dumps, a))})")
    assert say(3, 1, {"f": 2, "a": 1}) == "3 products with a vendor statement, 1 with no fix stated"
    assert say(3, 1, {"f": 2}) == "3 products: 2 with a vendor statement, 1 named by CISA; 1 with no fix stated"
    # The page's other table may have an agency's word on it, so it isn't "only CISA", and nobody has said that the product has a fix.
    assert say(1, 0, None) == "1 product named by CISA, no vendor statement counted" and say(1, 1, None) == "1 product named by CISA, no vendor statement counted, 1 with no fix stated"
    assert say(0, 0, None) == "0 products with a vendor statement, 0 with no fix stated"


def test_names_the_site_shows_lead_back_to_their_product():
    labels = identity.product_labels()
    assert labels["netapp/brocade-san-navigator"] == "Brocade SAN Navigator (SANnav)"
    assert {key: identity.product_key(key.split("/")[0], label) for key, label in labels.items()} == {key: key for key in labels}


def test_a_withdrawn_cve_has_a_page_and_no_place_in_lists_or_counts(site):
    block = site["load"]("cve", "2026", "10.json")
    ((_, _, ((status, product, _),)),) = block["c"]["1099"]["s"]
    assert (status, block["p"][int(product)][1]) == ("a", "Gateway")
    gateway = site["load"]("product_cves", f"{name_shard('acme/gateway', cvesite.SHARDS):03x}.json")["acme/gateway"]
    assert "2026-1099" not in gateway["v"] + gateway["n"]


def test_library_files(site):
    found = site["load"]("library_cves", "acme__gateway.json")
    assert found["v"] == ["2026-1001", "2026-2001"] and found["m"] == [{"0": "1"}, {"0": "1", "4": "0"}]            # CVE-2099-1 was never published
    assert site["newest"] == {"acme/gateway": [1, 1, 0]}
    counts = site["counts"]
    assert (counts["cves"], counts["scored"], counts["kev"], counts["stated"], counts["listing"], counts["listed"], counts["rules"], counts["packages"]) == (4, 3, 1, 3, 1, 2, 1, 1)


def test_the_site_says_when_each_source_was_last_read(tmp_path):
    state = tmp_path / "data/state/statements"
    state.mkdir(parents=True)
    (state / "vendors.json").write_text(json.dumps({"read": "2026-12-24T07:00:00Z", "providers": {"Acme": {"read": "2026-12-24", "documents": 3}, "Gone": {"read": "2026-11-02", "documents": 1}}}))
    (state / "acme.json").write_text(json.dumps({"read": "2026-12-01T07:00:00Z"}))
    count, read = cvesite._write_feeds(tmp_path / "data", tmp_path, [{"id": "vendors", "name": "Vendors"}, {"id": "acme", "name": "Acme's feed"}])
    assert count == 2 and read == {"Vendors": "2026-12-24", "Gone": "2026-11-02", "Acme's feed": "2026-12-01"}         # a vendor that stopped answering has its own day


def test_stored_rows_fit_the_page():
    """The page's own tables of letters are the pipeline's: a new status or kind needs a label there."""
    page = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    labels = re.search(r"const SAYS = \{(.*?)\n\};", page, re.S)
    assert labels, "the page's list of statuses has moved"
    assert "".join(re.findall(r"\b(\w): \[\"", labels.group(1))) == readers.WORST.replace("f", cvesite.MIXED + "f")
    for kind in signals.KINDS:
        assert f'"{kind}"' in page, kind
