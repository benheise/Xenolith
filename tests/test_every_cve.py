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

from xenolith import build, catalog, cvebase, cvesite, fetch, identity, kev_fill, scoring, signals
from xenolith.build import name_shard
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
    """A watchlist of one entry written by hand and three flaws that CISA's list brought in, one of them not reviewed yet."""
    (tmp_path / "components.yaml").write_text("components:\n- {id: plex, name: Plex, incidents: [{name: Old flaw, year: 2020, cves: [CVE-2020-1111]}]}\n")
    (tmp_path / "kev_rest.yaml").write_text(kev_fill.dump({"joined": {"plex": ["CVE-2020-2222", "CVE-2026-3333"]}, "components": [
        {"id": "kev-acme-router", "name": "Acme Router", "vendor": "Acme", "product": "Router", "cves": ["CVE-2026-4444"]}]}))
    (tmp_path / "kev_reviewed.yaml").write_text("- {by: Ben, date: 2026-12-25, cves: [CVE-2020-2222, cve-2026-4444]}\n")
    (tmp_path / "sources.yaml").write_text("sources: []\n")
    return catalog.load(tmp_path)


def test_a_flaw_is_open_until_somebody_has_looked_at_it(rest_of_kev):
    cat = rest_of_kev
    assert (set(cat.entered), set(cat.filled)) == ({"CVE-2020-1111"}, {"CVE-2020-2222", "CVE-2026-3333", "CVE-2026-4444"})
    assert set(cat.cve_to_component) - set(cat.reviewed) == {"CVE-2026-3333"}
    named = {c: inc["name"] for comp in cat.components.values() for inc in comp.incidents for c in inc["cves"]}
    assert (named["CVE-2020-2222"], named["CVE-2026-3333"]) == (catalog.KEV_FILL_INCIDENT, catalog.KEV_NEW_INCIDENT)


def test_a_flaw_from_kev_competes_like_one_entered_by_hand(rest_of_kev):
    """Reviewed or not. The product that CISA names counts in both cases."""
    added = {"CVE-2020-1111": "2020-05-01", "CVE-2020-2222": "2020-05-01", "CVE-2026-3333": "2026-12-20", "CVE-2026-4444": "2026-12-20"}
    kev = [{**_kev(cve, "Plex" if cid == "plex" else "Acme", "Media Server" if cid == "plex" else "Router"), "dateAdded": added[cve]} for cve, cid in rest_of_kev.filled.items()]
    rows = kev_fill.assertions(kev, rest_of_kev.filled)
    by_hand = {**next(r for r in rows if r["component"] == "plex"), "cves": {"CVE-2020-1111": "fixed"}, "source": "community"}
    items, _ = build.build_threats(rest_of_kev, [*rows, by_hand], {c: {"added": day, "name": "Example Vulnerability"} for c, day in added.items()}, limit=None)
    assert {t["cves"][0]: (t["products"], t.get("unreviewed", False)) for t in items} == {
        "CVE-2020-1111": (1, False), "CVE-2020-2222": (1, False), "CVE-2026-3333": (1, True), "CVE-2026-4444": (1, False)}
    cards = {c: {"n": 1, "u": 0, "sc": scoring.score(today="2026-12-25", kev_added=day, cvss=7.0, products=1)} for c, day in added.items()}
    top, rest = build.rank_threats(items, [], cards, today="2026-12-25")
    assert {t["cves"][0] for t in top} == {"CVE-2026-3333", "CVE-2026-4444"}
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


def test_product_files(site):
    shard = site["load"]("product_cves", f"{name_shard('acme/gateway', cvesite.SHARDS):03x}.json")["acme/gateway"]
    # Newest first; "not affected" apart, but not 1002, which the CVE record names the product for: there the vendor's word counts for some releases.
    assert shard["v"] == ["2026-2001", "2026-1002", "2026-1001"] and shard["n"] == ["2026-1003"]
    assert shard["c"] == [7.0, 5.0, 9.8] and shard["e"] == [None, 0.04, 94.3] and shard["x"] == "nmk" and shard["t"] == "-pf"
    assert shard["k"] == {"CVE-2026-1001": "2026-01-05"} and site["sizes"]["acme/gateway"] == (3, 1, 3)
    console = site["load"]("product_cves", f"{name_shard('acme/console', cvesite.SHARDS):03x}.json")["acme/console"]
    assert (console["v"], console["t"], console.get("n")) == (["2026-1003", "2026-1002", "2026-1001"], "p-a", None)          # its release 4 is affected; 1002's record names it
    linux = site["load"]("product_cves", f"{name_shard('acme/linux-9', cvesite.SHARDS):03x}.json")["acme/linux-9"]
    assert (linux["v"], linux["t"]) == (["2026-1003", "2026-1002"], "f" + cvesite.MIXED)                         # in 1002 one package has a fix and another gets none
    more = site["load"]("products_more.json")
    assert more == {"acme|Acme": [["Console", 3, 1], ["Console 4", 1, 0], ["Linux 9", 2, 0], ["Widget", 1, 0]], "other|Other": [["Box", 1, 1]], "tiny|Tiny": [["Tool", 1, 0]]}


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
