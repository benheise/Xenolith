"""Products that run on IIS (iis-inventory and hand-listed rows), and the NemesIIS link to them."""

import json

from xenolith import build, catalog, identity
from xenolith.model import write_ndjson
from xenolith.sources import iis_inventory


def _vex(ref, tier, category="required_for_setup", aspnet="required_by_vendor_doc", priority="P1"):
    props = {"evidence-tier": tier, "category": category, "install-dependency": "required_for_named_role",
             "aspnet-framework": aspnet, "nemesiis-priority": priority, "state": "affected"}
    return {"id": "CVE-2026-142748", "affects": [{"ref": ref}],
            "advisories": [{"title": "Vendor documentation", "url": f"https://docs.example.com/{ref}"}],
            "analysis": {"lastUpdated": "2026-12-09T00:00:00Z"},
            "properties": [{"name": f"iis-inventory:{k}", "value": v} for k, v in props.items()]}


def _catalog_file(repo, name="iis-vendor-inventory-v2.cdx.json"):
    doc = {"bomFormat": "CycloneDX", "metadata": {"timestamp": "2026-12-10T00:00:00Z"},
           "components": [
               {"type": "platform", "bom-ref": "platform-microsoft-iis", "name": "IIS", "supplier": {"name": "Microsoft"}},
               {"type": "application", "bom-ref": "a", "name": "StoreFront", "supplier": {"name": "Citrix"}},
               {"type": "application", "bom-ref": "b", "name": "Grafana behind an IIS reverse proxy", "supplier": {"name": "Grafana Labs"}},
               {"type": "application", "bom-ref": "c", "name": "eSchoolPlus", "supplier": {"name": "PowerSchool"}},
           ],
           "vulnerabilities": [
               {"id": "CVE-2026-142748", "affects": [{"ref": "platform-microsoft-iis"}]},
               _vex("a", "1", aspnet="enabled_by_installer"),
               _vex("b", "2", category="confirmed_deployment_option", aspnet="not_required", priority="P3"),
               _vex("c", "4", category="anecdotal_use", aspnet="named_in_third_party_advisory"),
           ]}
    (repo / name).write_text(json.dumps(doc))


def test_ingest_records_hosting_not_cve_status(tmp_path):
    _catalog_file(tmp_path)
    (tmp_path / "iis-vendor-inventory.cdx.json").write_text("{}")     # older v1 is ignored
    rows, stats = iis_inventory.ingest(tmp_path, catalog=catalog.load(), commit="abc123")
    assert stats == {"products": 3, "skipped_weak_evidence": 1, "assertions": 3}
    by = {r["product"]: r for r in rows if r["component"] == "iis"}
    assert set(by) == {"StoreFront", "Grafana"}                      # reverse-proxy wording leaves the name
    # Only the product whose installer turns on ASP.NET also goes on the ASP.NET host list.
    assert [r["product"] for r in rows if r["component"] == "aspnet-framework"] == ["StoreFront"]
    for r in rows:
        assert (r["verdict"], r["cves"]) == ("runtime_dependent", {})
        assert r["source_url"].endswith("/blob/abc123/iis-vendor-inventory-v2.cdx.json")
        assert r["references"][0].startswith("https://docs.example.com/")
        assert r["updated"] == "2026-12-09"
    assert "installer turns on ASP.NET" in by["StoreFront"]["notes"]
    assert by["Grafana"]["notes"].startswith("Vendor documentation supports IIS as a reverse proxy")
    assert "doesn't need ASP.NET" in by["Grafana"]["notes"]


def test_inventory_spellings_join_existing_products():
    assert identity.product_key("Microsoft", "Exchange Server Mailbox role") == "microsoft/exchange-server"
    assert identity.product_key("Sitecore", "Experience Platform (XP 10.x)") == "sitecore/experience-platform"
    assert identity.product_key("Progress Software Corporation", "Sitefinity") == identity.product_key("Progress", "Sitefinity CMS")


def test_every_hosts_entry_is_a_component():
    cat = catalog.load()
    for comp in cat.components.values():
        for inc in comp.incidents:
            for host in inc.get("hosts", []):
                assert host in cat.components, f"{comp.id}: {inc['name']} names unknown host {host}"
    (nemesiis,) = [i for i in cat.components["dotnet-framework"].incidents if i["name"] == "NemesIIS"]
    assert nemesiis["hosts"] == ["iis", "aspnet-framework"]


def test_build_links_nemesiis_to_iis_hosts(tmp_path):
    data, out = tmp_path / "data", tmp_path / "out"
    _catalog_file(tmp_path)
    rows, _ = iis_inventory.ingest(tmp_path, catalog=catalog.load())
    windows = {"id": "w", "component": "iis", "supplier": "Microsoft", "product": "Windows Server 2022",
               "product_key": "microsoft/windows-server-2022", "version": "", "cves": {"CVE-2026-145705": "fixed"},
               "verdict": "fixed", "contains": True, "evidence": "vendor-advisory", "source": "csaf", "publisher": "Microsoft",
               "source_url": "https://msrc.microsoft.com/x", "references": [], "notes": "", "updated": "2026-12-08"}
    write_ndjson(data / "assertions" / "x.ndjson", rows + [windows])
    write_ndjson(data / "spine" / "products.ndjson", [])
    build.build(catalog.load(), data, out)
    card = json.loads((out / "cves.json").read_text())["cves"]["CVE-2026-142748"]
    assert card["hp"] == {"iis": 2, "aspnet-framework": 1}   # Windows' own fixed row is not a hosted product
    assert card["n"] == 0                        # hosting rows are not statements on the CVE
    meta = json.loads((out / "meta.json").read_text())
    (dotnet,) = [c for c in meta["components"] if c["id"] == "dotnet-framework"]
    (inc,) = [i for i in dotnet["incidents"] if i["name"] == "NemesIIS"]
    assert inc["hp"] == {"iis": 2, "aspnet-framework": 1} and "hosts" not in inc


def test_system_web_packages_mark_aspnet_hosts():
    cat = catalog.load()
    for name in ("Microsoft ASP.NET MVC", "microsoft.aspnet.webapi.webhost", "Microsoft.Owin.Host.SystemWeb",
                 "asp.net mvc 5.x, web api 2.x, web pages 3.x, and razor 3.x", "Telerik.Web.UI"):
        assert cat.match_component(name.lower()) == "aspnet-framework", name
    # ASP.NET Core and self-hosted OWIN or Web API don't run on System.Web.
    for name in ("microsoft.aspnetcore.mvc", "microsoft.owin.host.httplistener", "microsoft.aspnet.webapi.selfhost", "asp.net core"):
        assert cat.match_component(name) != "aspnet-framework", name
