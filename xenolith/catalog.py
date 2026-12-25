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


# The incidents that hold the KEV entries the watchlist's rules leave out (catalog/kev_rest.yaml, kev_fill.py):
# those that somebody has looked at (catalog/kev_reviewed.yaml), and those that CISA has added since.
KEV_FILL_INCIDENT = "Other exploited flaws (CISA KEV)"
KEV_NEW_INCIDENT = "Exploited flaws not reviewed yet (CISA KEV)"
KEV_CATALOG = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"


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
    not_packages: list[str] = field(default_factory=list)   # package URLs of something else with its name (a client library)
    version_style: str = ""   # "java": drop build/packaging suffixes before range checks
    osv_packages: list[str] = field(default_factory=list)   # more package purls `advisories` asks OSV about
    cve_products: list[dict] = field(default_factory=list)  # how CVE records name it (`advisories`, cve_watch.py)
    cve_watch: bool = True                                   # false: left out of the CVE list check (browsers)
    security_page: str = ""                                  # its own advisory page, when `upstream` isn't one
    fill: bool = False                                       # from kev_rest.yaml: listed because CISA KEV names it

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
    def filled(self) -> dict[str, str]:
        """{CVE: component} for the flaws that only catalog/kev_rest.yaml lists."""
        return {c.upper(): comp.id for comp in self.components.values() for inc in comp.incidents if inc.get("fill") for c in inc["cves"]}

    @property
    def entered(self) -> dict[str, str]:
        """{CVE: component} for the flaws in components.yaml, which have an entry written by hand."""
        filled = self.filled
        return {c: cid for c, cid in self.cve_to_component.items() if c not in filled}

    @property
    def reviewed(self) -> dict[str, str]:
        """{CVE: component} for the flaws that somebody has looked at. The checks that look for work use this: a flaw
        that CISA KEV brought in on its own needs a look until catalog/kev_reviewed.yaml names it."""
        new = {c.upper() for comp in self.components.values() for inc in comp.incidents if inc.get("unreviewed") for c in inc["cves"]}
        return {c: cid for c, cid in self.cve_to_component.items() if c not in new}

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

    def match_component(self, name: str, version: str = "", by_name_only: bool = False, purl: str = "") -> str | None:
        """Return the watchlist component id a third-party component name refers to, if any.

        by_name_only skips the version rules. They tell a component from another project with
        the same package name (zlib the C library from Ruby's zlib gem); a fingerprint finding
        without a version is the component's own code, so for it the name is enough.

        purl, where the list gives one, rules out a Helm chart (its version is the chart's, not the
        program's) and the packages a component's `not_packages` names."""
        if purl.startswith("pkg:helm/"):
            return None
        if not hasattr(self, "_matchers"):
            self._matchers = [(c.id, m) for c in self.components.values() for m in c.matchers()]
            self._named: dict[str, list[tuple[str, re.Pattern | None]]] = {}
        for variant in name_variants(name):
            if variant not in self._named:           # inventories repeat the same names thousands of times
                self._named[variant] = [(cid, vpattern) for cid, (pattern, vpattern) in self._matchers if pattern.fullmatch(variant)]
            for cid, vpattern in self._named[variant]:
                if purl and purl in self.components[cid].not_packages:
                    continue
                if by_name_only or vpattern is None or vpattern.match(version or ""):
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


def kev_reviewed(path: Path) -> set[str]:
    """The flaws of catalog/kev_rest.yaml that somebody has looked at."""
    entries = (yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else None) or []
    return {c.upper() for e in entries for c in e["cves"]}


def _add_kev_rest(comps: dict[str, Component], path: Path, reviewed: set[str]) -> None:
    """Add the flaws of catalog/kev_rest.yaml. A flaw that components.yaml has since taken in is skipped, so
    the file never has to be corrected by hand; `kev --fill` rewrites it in the daily refresh."""
    raw = (yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else None) or {}
    have = {c for comp in comps.values() for c in comp.cves}

    def incidents(cves: list[str]) -> list[dict]:
        cves = [c for c in cves if c.upper() not in have]
        known, new = ([c for c in cves if (c.upper() in reviewed) == seen] for seen in (True, False))
        return [{"name": name, "year": max(int(c.split("-")[1]) for c in held), "cves": held, "fill": True, **more}
                for name, held, more in ((KEV_FILL_INCIDENT, known, {"note": "Every CVE here is one CISA lists as exploited."}),
                                         (KEV_NEW_INCIDENT, new, {"unreviewed": True, "note": "CISA lists every CVE here as exploited. Nobody has reviewed them yet."})) if held]

    for cid, cves in (raw.get("joined") or {}).items():
        if cid in comps:
            comps[cid].incidents += incidents(cves)
    for e in raw.get("components") or []:
        found = incidents(e["cves"])
        if found and e["id"] not in comps:
            comps[e["id"]] = Component(id=e["id"], name=e["name"], upstream=KEV_CATALOG, incidents=found, cve_watch=False, fill=True)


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
            not_packages=_strings(c, "not_packages"),
            version_style=c.get("version_style", ""),
            osv_packages=_strings(c, "osv_packages"),
            cve_products=cve_watch.validate(c["id"], c.get("cve_products") or []),
            cve_watch=_flag(c, "cve_watch", True),
            security_page=c.get("security_page", "") or "",
        )
        comps[c["id"]].matchers()  # validate regexes at load time
        _check_advisories(c["id"], comps[c["id"]].incidents)
    _add_kev_rest(comps, catalog_dir / "kev_rest.yaml", kev_reviewed(catalog_dir / "kev_reviewed.yaml"))
    src_raw = yaml.safe_load((catalog_dir / "sources.yaml").read_text(encoding="utf-8"))
    sources = {s["id"]: s for s in src_raw["sources"]}
    cat = Catalog(components=comps, sources=sources)
    _ = cat.cve_to_component  # validate: each CVE maps to one component
    return cat


def normalize_cve(text: str) -> str | None:
    m = CVE_RE.search(text or "")
    return m.group(0).upper() if m else None
