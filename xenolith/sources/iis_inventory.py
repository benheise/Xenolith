"""Ingest malwarejake/nemesiis-vendor-watchlist: products that run on Microsoft IIS.

The repository is a CycloneDX catalog (CC0-1.0) of vendor software whose install or
system-requirements documentation requires or supports IIS, compiled for NemesIIS
(CVE-2026-142748). Each product has a VEX record, but its "affected" state is the
catalog's own reading of install documentation, not a vendor statement about the CVE.

So every product is recorded against the `iis` component as `runtime_dependent` with
no CVE: the product runs on the customer's IIS, and the server is what gets patched. A product
the catalog reads as serving ASP.NET on .NET Framework is also recorded against
`aspnet-framework`, the list NemesIIS actually reaches.
The catalog's structured fields (why IIS is needed, whether ASP.NET on .NET Framework is
documented, its NemesIIS priority) become a short note. Products that rest only on
forum, partner or third-party reports (evidence tier 4) are left out.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..catalog import Catalog
from ..model import make_assertion
from .community import bad_date

SOURCE_ID = "iis-inventory"
REPO_URL = "https://github.com/malwarejake/nemesiis-vendor-watchlist"
COMPONENT = "iis"
PREFIX = "iis-inventory:"
VENDOR_DOC_TIERS = {"1", "2", "3"}   # 4: forum, partner or third-party report only

WHY_IIS = {
    "required_for_setup": "Vendor documentation requires IIS",
    "confirmed_use": "Vendor documentation says it runs on IIS",
    "confirmed_deployment_option": "Vendor documentation supports IIS as an optional host",
}
HOW = {
    "required_for_named_role": "for the role named here",
    "required_for_hosting": "to host it",
    "installer_handles_iis": "and its installer sets IIS up",
    "optional_web_tier": "as an optional web tier",
    "required_if_full_iis_selected": "when full IIS is chosen at install",
}
ASPNET = {
    "application_is_aspnet_framework": "It is an ASP.NET application on .NET Framework, so NemesIIS reaches it until the server is patched.",
    "required_by_vendor_doc": "The documentation also requires ASP.NET on .NET Framework, so NemesIIS reaches it until the server is patched.",
    "enabled_by_installer": "Its installer turns on ASP.NET on .NET Framework, so NemesIIS reaches it until the server is patched.",
    "named_in_third_party_advisory": "A third-party advisory names it for NemesIIS; check whether ASP.NET on .NET Framework is on.",
    "not_stated": "The documentation doesn't say whether it needs ASP.NET on .NET Framework: check the server.",
    "not_required": "It doesn't need ASP.NET on .NET Framework; NemesIIS reaches the server only if something else turns it on.",
    "unverified": "Whether it uses ASP.NET on .NET Framework isn't confirmed: check the server.",
}
PROXY = re.compile(r"\s+behind an IIS reverse proxy$", re.I)
# Catalog readings that say the product serves ASP.NET on .NET Framework: those products are
# also listed on the aspnet-framework host list.
SERVES_ASPNET = {"application_is_aspnet_framework", "required_by_vendor_doc", "enabled_by_installer"}
ASPNET_COMPONENT = "aspnet-framework"


def newest_catalog(repo: Path) -> Path | None:
    """The highest-numbered iis-vendor-inventory[-vN].cdx.json in the clone."""
    def num(p: Path) -> int:
        m = re.search(r"-v(\d+)\.cdx\.json$", p.name)
        return int(m.group(1)) if m else 1
    files = sorted(repo.glob("iis-vendor-inventory*.cdx.json"), key=num)
    return files[-1] if files else None


def note(props: dict[str, str], proxy: bool) -> str:
    why = WHY_IIS.get(props.get("category", ""), "Vendor documentation names IIS")
    if proxy:
        why = "Vendor documentation supports IIS as a reverse proxy in front of it"
    how = HOW.get(props.get("install-dependency", ""), "")
    parts = [f"{why}{' ' + how if how and not proxy else ''}."]
    if props.get("aspnet-framework") in ASPNET:
        parts.append(ASPNET[props["aspnet-framework"]])
    if props.get("nemesiis-priority"):
        parts.append(f"Catalog priority {props['nemesiis-priority']} for NemesIIS.")
    return " ".join(parts)


def ingest(repo: Path, *, catalog: Catalog, commit: str = "main", as_of: str = "") -> tuple[list[dict], dict]:
    stats = {"products": 0, "skipped_weak_evidence": 0, "skipped_malformed": 0, "assertions": 0}
    path = newest_catalog(repo)
    if path is None or COMPONENT not in catalog.components:
        return [], stats
    doc = json.loads(path.read_text(encoding="utf-8"))
    apps = {c["bom-ref"]: c for c in doc.get("components") or [] if c.get("type") == "application"}
    fallback_date = str((doc.get("metadata") or {}).get("timestamp") or as_of)[:10]
    out: list[dict] = []
    seen: set[str] = set()
    for vuln in doc.get("vulnerabilities") or []:
        props = {p["name"][len(PREFIX):]: str(p.get("value") or "")
                 for p in vuln.get("properties") or [] if str(p.get("name", "")).startswith(PREFIX)}
        for ref in (a.get("ref") for a in vuln.get("affects") or []):
            comp = apps.get(ref)
            if not comp or ref in seen:
                continue
            seen.add(ref)
            stats["products"] += 1
            if props.get("evidence-tier") not in VENDOR_DOC_TIERS:
                stats["skipped_weak_evidence"] += 1
                continue
            name = str(comp.get("name") or "").strip()
            supplier = str((comp.get("supplier") or {}).get("name") or "").strip()
            updated = str((vuln.get("analysis") or {}).get("lastUpdated") or fallback_date)[:10]
            if not name or not supplier or len(name) > 160 or len(supplier) > 120 or bad_date(updated):
                stats["skipped_malformed"] += 1     # an unnamed product, an absurd name or an impossible date
                continue
            proxy = bool(PROXY.search(name))
            refs = [str(r.get("url")) for r in (vuln.get("advisories") or []) + (comp.get("externalReferences") or [])
                    if str(r.get("url", "")).startswith("https://")]
            hosts = [COMPONENT] + ([ASPNET_COMPONENT] if props.get("aspnet-framework") in SERVES_ASPNET
                                   and ASPNET_COMPONENT in catalog.components else [])
            for host in hosts:
                out.append(make_assertion(
                    component=host,
                    supplier=supplier,
                    product=PROXY.sub("", name),
                    version=props.get("versions-documented", ""),
                    cves={},
                    status="runtime_dependent",
                    evidence="tracker",
                    source=SOURCE_ID,
                    source_url=f"{REPO_URL}/blob/{commit}/{path.name}",
                    references=list(dict.fromkeys(refs)),
                    notes=note(props, proxy),
                    updated=updated,
                    found_via="hand-listed",
                    discovery_path=[REPO_URL],
                ))
    stats["assertions"] = len(out)
    return out, stats


def shrunk(new: list[dict], old: list[dict], share: float = 0.75) -> str | None:
    """Why a fresh ingest should not replace the stored rows, or None when it may.

    The catalog is one person's repository, read at its newest commit. A file that was emptied,
    truncated or replaced would otherwise wipe the host lists on the next refresh, so an ingest
    that keeps fewer than three quarters of the stored products is refused until someone looks.
    """
    had = {a["product_key"] for a in old}
    got = {a["product_key"] for a in new}
    if had and len(got & had) < share * len(had):
        return f"only {len(got & had)} of the {len(had)} stored products are still listed"
    return None
