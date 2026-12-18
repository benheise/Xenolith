"""Load the component watchlist and source registry from catalog/."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
CATALOG = ROOT / "catalog"

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
# A flaw exploited before it has a CVE is tracked under its advisory ID (a GitHub advisory, or the
# vendor's own ID) until one is assigned (Ben's decision, 11 December 2026). The incident gives the
# advisory's link, date and CVSS score under `advisories:`, since there is no CVE record to read.
ADVISORY_ID_RE = re.compile(r"^[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+$")
FULL_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
CVSS_VECTOR_RE = re.compile(r"^CVSS:(3\.[01]|4\.0)/")


def is_cve(vuln_id: str) -> bool:
    return bool(FULL_CVE_RE.match(vuln_id or ""))


def _check_advisories(comp_id: str, incidents: list[dict]) -> None:
    """Every ID in an incident's `cves` that isn't a CVE needs an `advisories` entry: url, published,
    and optionally cvss {score, vector} and title."""
    for inc in incidents:
        adv = inc.get("advisories") or {}
        if not isinstance(adv, dict):
            raise ValueError(f"component {comp_id}: advisories must map advisory IDs to their details")
        ids = [str(c).upper() for c in inc.get("cves", [])]
        for vid in ids:
            if is_cve(vid):
                continue
            where = f"component {comp_id}, incident {inc.get('name')!r}: {vid}"
            if not ADVISORY_ID_RE.match(vid):
                raise ValueError(f"{where} is neither a CVE nor an advisory ID")
            a = adv.get(vid)
            if not isinstance(a, dict) or not str(a.get("url", "")).startswith("https://") \
                    or not isinstance(a.get("published"), str) \
                    or not re.match(r"^\d{4}-\d{2}-\d{2}$", a["published"]):
                raise ValueError(f"{where} needs an advisories entry with an https url and a published date")
            cvss = a.get("cvss")
            if cvss is not None and (not isinstance(cvss, dict) or not isinstance(cvss.get("score"), (int, float))
                                     or not CVSS_VECTOR_RE.match(str(cvss.get("vector", "")))):
                raise ValueError(f"{where}: cvss must be {{score, vector}} with a CVSS 3.x or 4.0 vector")
        extra = set(adv) - set(ids)
        if extra:
            raise ValueError(f"component {comp_id}, incident {inc.get('name')!r}: advisories for IDs not in cves: {sorted(extra)}")


@dataclass
class Component:
    id: str
    name: str
    short: str = ""           # a shorter name for a table row, when the full one runs long
    upstream: str = ""
    purl: str = ""
    cpe: str = ""
    aliases: list[str] = field(default_factory=list)
    keywords: list[str] = field(default_factory=list)   # site search only: what people type to find it
    incidents: list[dict] = field(default_factory=list)
    notices_names: list = field(default_factory=list)
    version_style: str = ""   # "java": drop build/packaging suffixes before range checks
    osv_packages: list[str] = field(default_factory=list)   # more package purls `advisories` asks OSV about
    cve_products: list[dict] = field(default_factory=list)  # how CVE records name it (`advisories`, cve_watch.py)
    cve_watch: bool = True                                   # false: left out of the CVE list check (browsers)
    security_page: str = ""                                  # its own advisory page, when `upstream` isn't one

    @property
    def cves(self) -> list[str]:
        return [c.upper() for inc in self.incidents for c in inc.get("cves", [])]

    @property
    def affected(self) -> list[dict]:
        """Affected version ranges from all incidents: [{cves, ranges: [{introduced, fixed|last_affected}]}]."""
        return [a for inc in self.incidents for a in inc.get("affected", [])]

    def matchers(self) -> list[tuple[re.Pattern, re.Pattern | None]]:
        out = []
        for entry in self.notices_names:
            if isinstance(entry, dict):
                out.append((re.compile(entry["pattern"], re.I),
                            re.compile(entry["version"], re.I) if entry.get("version") else None))
            else:
                out.append((re.compile(entry, re.I), None))
        return out


def normalize_name(name: str) -> str:
    """Lowercase, trim and collapse whitespace in a third-party component name."""
    return re.sub(r"\s+", " ", (name or "").strip().lower())


def name_variants(name: str) -> list[str]:
    """Names are matched whole. Coordinates (org.apache.logging.log4j:log4j-core,
    github.com/google/brotli) need their own patterns: the last segment alone is
    often a different project (org.tukaani:xz is XZ for Java, not XZ Utils)."""
    return [normalize_name(name)]


@dataclass
class Catalog:
    components: dict[str, Component]
    sources: dict[str, dict]

    @property
    def cve_to_component(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for comp in self.components.values():
            for cve in comp.cves:
                if cve in out and out[cve] != comp.id:
                    raise ValueError(f"{cve} is listed under both {out[cve]} and {comp.id}")
                out[cve] = comp.id
        return out

    @property
    def watchlist(self) -> set[str]:
        return set(self.cve_to_component)

    @property
    def cve_ids(self) -> list[str]:
        """The watchlist's CVE IDs only: what EPSS, KEV, the CVE list and CISA's enrichment know."""
        return sorted(v for v in self.cve_to_component if is_cve(v))

    def advisory(self, vuln_id: str) -> dict | None:
        """The `advisories` entry for an ID tracked before it has a CVE, or None."""
        for comp in self.components.values():
            for inc in comp.incidents:
                a = (inc.get("advisories") or {}).get(vuln_id)
                if a:
                    return a
        return None

    def match_component(self, name: str, version: str = "", by_name_only: bool = False) -> str | None:
        """Return the watchlist component id a third-party component name refers to, if any.

        by_name_only skips the version rules. They tell a component from another project with
        the same package name (zlib the C library from Ruby's zlib gem); a fingerprint finding
        without a version is the component's own code, so for it the name is enough."""
        if not hasattr(self, "_matchers"):
            self._matchers = [(c.id, m) for c in self.components.values() for m in c.matchers()]
        for variant in name_variants(name):
            for cid, (pattern, vpattern) in self._matchers:
                if pattern.fullmatch(variant) and (by_name_only or vpattern is None or vpattern.match(version or "")):
                    return cid
        return None


def _strings(entry: dict, key: str) -> list[str]:
    value = entry.get(key) or []
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise ValueError(f"component {entry.get('id')}: {key} must be a list of non-empty strings")
    return list(value)


def _flag(entry: dict, key: str, default: bool) -> bool:
    value = entry.get(key, default)
    if not isinstance(value, bool):
        raise ValueError(f"component {entry.get('id')}: {key} must be true or false")
    return value


def load(catalog_dir: Path = CATALOG) -> Catalog:
    from . import cve_watch
    comps_raw = yaml.safe_load((catalog_dir / "components.yaml").read_text(encoding="utf-8"))
    comps: dict[str, Component] = {}
    for c in comps_raw["components"]:
        if c["id"] in comps:
            raise ValueError(f"duplicate component id {c['id']}")
        comps[c["id"]] = Component(
            id=c["id"],
            name=c["name"],
            upstream=c.get("upstream", ""),
            purl=c.get("purl", ""),
            cpe=c.get("cpe", ""),
            short=str(c.get("short", "") or ""),
            aliases=list(c.get("aliases", [])),
            keywords=_strings(c, "keywords"),
            incidents=list(c.get("incidents", [])),
            notices_names=list(c.get("notices_names", [])),
            version_style=c.get("version_style", ""),
            osv_packages=_strings(c, "osv_packages"),
            cve_products=cve_watch.validate(c["id"], c.get("cve_products") or []),
            cve_watch=_flag(c, "cve_watch", True),
            security_page=c.get("security_page", "") or "",
        )
        comps[c["id"]].matchers()  # validate regexes at load time
        _check_advisories(c["id"], comps[c["id"]].incidents)
    src_raw = yaml.safe_load((catalog_dir / "sources.yaml").read_text(encoding="utf-8"))
    sources = {s["id"]: s for s in src_raw["sources"]}
    cat = Catalog(components=comps, sources=sources)
    _ = cat.cve_to_component  # validate: each CVE maps to one component
    return cat


def normalize_cve(text: str) -> str | None:
    m = CVE_RE.search(text or "")
    return m.group(0).upper() if m else None
