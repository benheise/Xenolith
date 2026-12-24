"""CVE lists behind a product's counts, and the other names a product goes by (Bomgar)."""

import json

from xenolith import build, catalog, cvesite, identity
from xenolith.model import write_ndjson
from xenolith.sources import cvelist


def _record(cve, vendor, product):
    return {"cveMetadata": {"state": "PUBLISHED", "cveId": cve, "datePublished": "2026-01-02T00:00:00Z"},
            "containers": {"cna": {"providerMetadata": {"shortName": "acme"},
                                   "affected": [{"vendor": vendor, "product": product}]}}}


def test_cve_order_is_numeric():
    ids = ["CVE-2026-10000", "CVE-2025-99999", "CVE-2026-1234"]
    assert sorted(ids, key=cvelist.cve_order) == ["CVE-2025-99999", "CVE-2026-1234", "CVE-2026-10000"]


def test_spine_keeps_ids_and_kev_dates(tmp_path):
    cves = tmp_path / "cves" / "2026" / "1xxx"
    cves.mkdir(parents=True)
    for n in (1001, 1002, 1003):
        (cves / f"CVE-2026-{n}.json").write_text(json.dumps(_record(f"CVE-2026-{n}", "Acme", "Gateway")))
    kev = [{"cveID": "CVE-2026-1002", "vendorProject": "Acme", "product": "Gateway", "dateAdded": "2026-03-04"}]
    out, _ = cvelist.build(tmp_path / "cves", kev, min_cves=1)
    (gw,) = [p for p in out if p["key"] == "acme/gateway"]
    assert gw["cves"] == ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"]
    assert gw["kev_cves"] == {"CVE-2026-1002": "2026-03-04"}
    assert (gw["cve_count"], gw["kev_count"]) == (3, 1)


def test_bomgar_names_resolve_to_beyondtrust():
    assert identity.product_key("Bomgar", "Bomgar Remote Support") == "beyondtrust/remote-support"
    assert identity.product_key("BeyondTrust", "Bomgar Privileged Remote Access") == "beyondtrust/privileged-remote-access"
    keys = {identity.product_key("BeyondTrust", p) for p in (
        "Remote Support(RS) & Privileged Remote Access(PRA)", "Privileged Remote Access (PRA) and Remote Support (RS)",
        "Remote Support (RS) and Privileged Remote Access (PRA)")}
    assert keys == {"beyondtrust/remote-support-and-privileged-remote-access"}
    assert "bomgar" in identity.product_aliases("beyondtrust/remote-support")


def test_build_unites_merged_entries_and_writes_shards(tmp_path):
    data, out = tmp_path / "data", tmp_path / "out"
    write_ndjson(data / "assertions" / "x.ndjson", [])
    write_ndjson(data / "spine" / "products.ndjson", [
        {"key": "beyondtrust/remote-support-privileged-remote-access", "supplier": "BeyondTrust",
         "product": "Remote Support(RS) & Privileged Remote Access(PRA)", "cve_count": 2, "kev_count": 1,
         "cves": ["CVE-2024-12356", "CVE-2025-1"], "kev_cves": {"CVE-2024-12356": "2024-12-19"}},
        {"key": "beyondtrust/privileged-remote-access-and-remote-support", "supplier": "BeyondTrust",
         "product": "Privileged Remote Access (PRA) and Remote Support (RS)", "cve_count": 2, "kev_count": 2,
         "cves": ["CVE-2024-12356", "CVE-2026-23900"], "kev_cves": {"CVE-2024-12356": "2024-12-19", "CVE-2026-23900": "2026-02-13"}},
        {"key": "beyondtrust/remote-support", "supplier": "BeyondTrust", "product": "Remote Support", "cve_count": 12, "kev_count": 0,
         "cves": [f"CVE-2025-{n}" for n in range(100, 112)], "kev_cves": {}},
    ])
    build.build(catalog.load(), data, out, spine_min_cves=10)
    by = {p["k"]: p for p in json.loads((out / "products.json").read_text())}
    pair = by["beyondtrust/remote-support-and-privileged-remote-access"]
    assert (pair["cv"], pair["kev"]) == (3, 2)                     # united, not the larger count
    assert "Remote Support(RS) & Privileged Remote Access(PRA)" in pair["a"] or pair["p"].startswith("Remote Support(RS)")
    assert "bomgar" in by["beyondtrust/remote-support"]["a"]
    shard = json.loads((out / "product_cves" / f"{build.name_shard(pair['k'], cvesite.SHARDS):03x}.json").read_text())
    assert shard[pair["k"]]["v"] == ["2026-23900", "2025-1", "2024-12356"]               # newest first
    assert shard[pair["k"]]["k"] == {"CVE-2024-12356": "2024-12-19", "CVE-2026-23900": "2026-02-13"}


def test_old_spine_without_lists_keeps_counts(tmp_path):
    data, out = tmp_path / "data", tmp_path / "out"
    write_ndjson(data / "assertions" / "x.ndjson", [])
    write_ndjson(data / "spine" / "products.ndjson", [
        {"key": "a/x", "supplier": "A", "product": "X", "cve_count": 40, "kev_count": 1}])
    build.build(catalog.load(), data, out, spine_min_cves=10)
    by = {p["k"]: p for p in json.loads((out / "products.json").read_text())}
    assert by["a/x"]["cv"] == 40
    assert not list((out / "product_cves").glob("*.json"))
