"""New advisories for watchlist packages: flaws the daily watch has not looked at yet.

The daily watch finds new flaws through CISA KEV and news of exploitation. A critical flaw in a
watchlist component that is neither exploited nor in the news slips past both: React Server
Components' typed-array RCE (CVE-2026-126187, November 2026) went a month without being added
or recorded as a candidate. This asks OSV, for every watchlist component published in a package
ecosystem OSV indexes, which advisories appeared in the last few days, and lists the ones whose
CVEs are neither on the watchlist nor in catalog/candidates.yaml. Each one it lists needs a
decision: add it to the component, or record it as a candidate.

A project often files advisories under more packages than the one in the component's purl
(GeoServer under gs-main, gs-wfs, gs-restconfig, gs-sec-jdbc...): on 10 December 2026 three of five
new GeoServer advisories were missed that way. So each component is also asked about the packages
in its `osv_packages` list, and about sibling packages (the same Maven group or below it, or the
same npm scope) that its own advisories name.

Components identified only by a generic or GitHub purl (OpenSSL, nginx, first-party engines)
aren't in OSV; cve_watch.py reads the CVE list for those, by the vendor and product names in each
component's `cve_products`. It also reads it for a package component that lists `cve_products`,
because OSV misses some of their flaws.
"""

from __future__ import annotations

from datetime import date, timedelta

from . import fetch

OSV_QUERY = "https://api.osv.dev/v1/query"
ECOSYSTEMS = ("npm", "maven", "pypi", "gem", "golang", "nuget", "composer")
SEVERITY_RANK = {"CRITICAL": 3, "HIGH": 2, "MODERATE": 1, "MEDIUM": 1, "LOW": 0}


def package_purl(purl: str) -> str | None:
    """The purl without version, qualifiers or subpath, if OSV indexes its ecosystem."""
    if not purl.startswith("pkg:"):
        return None
    base = purl.split("#", 1)[0].split("?", 1)[0]
    kind = base[4:].split("/", 1)[0].lower()
    if kind not in ECOSYSTEMS or "/" not in base[4:]:
        return None
    head, _, last = base.rpartition("/")
    return f"{head}/{last.split('@', 1)[0]}"


def security_pages(components) -> dict[str, list[str]]:
    """Advisory page -> component ids, for the pages the daily watch reads by hand: every
    component OSV doesn't cover (its `security_page`, else its `upstream`), and a component OSV
    does cover when it names a `security_page` outside GitHub's advisory pages, since a project
    that posts its own advisories without a GHSA or CVE (Apereo CAS's blog) never reaches OSV."""
    pages: dict[str, list[str]] = {}
    for comp in components:
        if package_purl(comp.purl or "") is None:
            # A component kept out of the CVE list check needs its own page to be read daily.
            watched = getattr(comp, "cve_watch", True)
            url = comp.security_page or (comp.upstream if watched else "")
        elif comp.security_page and not comp.security_page.startswith("https://github.com/"):
            url = comp.security_page
        else:
            url = ""
        if url:
            pages.setdefault(url, []).append(comp.id)
    return pages


def queryable(components) -> list[tuple[str, str]]:
    """(component id, package purl) for each package of each watchlist component OSV can answer
    for: the component's purl, then its `osv_packages`."""
    out = []
    for comp in components:
        seen = set()
        for raw in [getattr(comp, "purl", "") or ""] + list(getattr(comp, "osv_packages", []) or []):
            purl = package_purl(raw)
            if purl and purl not in seen:
                seen.add(purl)
                out.append((comp.id, purl))
    return out


def affected_purl(package: dict) -> str | None:
    """A package purl for an OSV `affected[].package`, from its purl or its ecosystem and name."""
    if package.get("purl"):
        return package_purl(package["purl"])
    eco, name = (package.get("ecosystem") or "").lower(), package.get("name") or ""
    if eco == "maven" and ":" in name:
        group, artifact = name.split(":", 1)
        return f"pkg:maven/{group}/{artifact}"
    if eco == "npm" and name:
        return "pkg:npm/" + name.replace("@", "%40", 1) if name.startswith("@") else f"pkg:npm/{name}"
    return None


def _family(purl: str) -> tuple[str, str] | None:
    """(ecosystem, namespace) that siblings share: a Maven group, an npm scope. None otherwise."""
    parts = purl[4:].split("/")
    if parts[0] == "maven" and len(parts) == 3:
        return ("maven", parts[1])
    if parts[0] == "npm" and len(parts) == 3:
        return ("npm", parts[1])
    return None


def siblings(purl: str, vulns: list[dict]) -> list[str]:
    """Other packages of the same project named in `vulns`: the same Maven group or a group below
    it (org.geoserver.security under org.geoserver), or the same npm scope."""
    fam = _family(purl)
    if not fam:
        return []
    eco, ns = fam
    out: set[str] = set()
    for v in vulns:
        for a in v.get("affected") or []:
            other = affected_purl(a.get("package") or {})
            ofam = _family(other) if other else None
            if not other or other == purl or not ofam or ofam[0] != eco:
                continue
            if ofam[1] == ns or (eco == "maven" and ofam[1].startswith(ns + ".")):
                out.add(other)
    return sorted(out)


def query(purl: str, post=fetch.post_json) -> list[dict]:
    """Every OSV advisory for one package (all pages)."""
    vulns: list[dict] = []
    payload: dict = {"package": {"purl": purl}}
    for _ in range(50):
        reply = post(OSV_QUERY, payload)
        vulns += reply.get("vulns") or []
        token = reply.get("next_page_token")
        if not token:
            break
        payload = {"package": {"purl": purl}, "page_token": token}
    return vulns


def _cves(v: dict) -> list[str]:
    ids = {a.upper() for a in v.get("aliases") or [] if a.upper().startswith("CVE-")}
    if str(v.get("id", "")).upper().startswith("CVE-"):
        ids.add(v["id"].upper())
    return sorted(ids)


def severity(v: dict) -> str:
    """The advisory's own rating (GitHub's database_specific.severity), or UNKNOWN."""
    s = str((v.get("database_specific") or {}).get("severity") or "").upper()
    return s if s in SEVERITY_RANK else "UNKNOWN"


def gaps(results: dict[str, list[dict]], tracked: set[str], candidates: dict[str, tuple[str, str]],
         since: date, min_severity: str = "HIGH", include_candidates: bool = False,
         unrated: bool = False) -> list[dict]:
    """Advisories published on or after `since`, rated at least `min_severity`, whose CVEs are not
    on the watchlist. An unrated advisory counts with the rating of a rated one for the same CVE,
    and is otherwise left out unless `unrated`. Advisories that share a CVE are listed once;
    candidates are left out unless include_candidates."""
    floor = SEVERITY_RANK[min_severity.upper()]
    out: list[dict] = []
    seen: set[tuple] = set()
    for comp, vulns in sorted(results.items()):
        # an unrated advisory (Drupal's own, PyPI's, Go's) takes the rating of a rated one for the same CVE
        rated: dict[str, str] = {}
        for v in vulns:
            if severity(v) != "UNKNOWN":
                for c in _cves(v):
                    if SEVERITY_RANK[severity(v)] > SEVERITY_RANK.get(rated.get(c, "LOW"), -1) or c not in rated:
                        rated[c] = severity(v)
        for v in sorted(vulns, key=lambda v: v.get("published", ""), reverse=True):
            if v.get("withdrawn"):
                continue
            published = str(v.get("published") or "")[:10]
            if not published or published < since.isoformat():
                continue
            cves = _cves(v)
            sev = severity(v)
            if sev == "UNKNOWN":
                sev = max((rated[c] for c in cves if c in rated), key=lambda r: SEVERITY_RANK[r], default="UNKNOWN")
            if sev == "UNKNOWN" and not unrated:
                continue
            if sev != "UNKNOWN" and SEVERITY_RANK[sev] < floor:
                continue
            if cves and all(c in tracked for c in cves):
                continue
            key = (comp, tuple(cves) or (v.get("id"),))
            if key in seen:
                continue
            seen.add(key)
            cand = next((candidates[c] for c in cves if c in candidates), None)
            if cand and not include_candidates:
                continue
            out.append({"component": comp, "id": v.get("id", ""), "cves": cves, "severity": sev,
                        "published": published, "summary": " ".join(str(v.get("summary") or "").split())[:110],
                        "candidate": cand})
    out.sort(key=lambda g: g["published"], reverse=True)           # newest first ...
    out.sort(key=lambda g: -SEVERITY_RANK.get(g["severity"], 2))      # ... within each severity
    return out


def run(cat, candidates: dict[str, tuple[str, str]], days: int, min_severity: str = "HIGH",
        include_candidates: bool = False, unrated: bool = False, post=fetch.post_json,
        today: date | None = None) -> tuple[list[dict], list[str], int]:
    """(gaps, errors, packages checked). An empty gaps list with errors means OSV could not be read."""
    since = (today or date.today()) - timedelta(days=days) if days > 0 else date(1970, 1, 1)
    results: dict[str, list[dict]] = {}
    errors: list[str] = []
    pairs = queryable(cat.components.values())
    asked: set[tuple[str, str]] = set(pairs)
    for comp, purl in pairs:
        try:
            found = query(purl, post)
        except fetch.FetchError as e:
            errors.append(f"{comp} ({purl}): {e}")
            continue
        results.setdefault(comp, []).extend(found)
        for sib in siblings(purl, found):          # one level: packages the project's own advisories name
            if (comp, sib) in asked:
                continue
            asked.add((comp, sib))
            try:
                results[comp].extend(query(sib, post))
            except fetch.FetchError as e:
                errors.append(f"{comp} ({sib}): {e}")
    return (gaps(results, set(cat.cve_to_component), candidates, since, min_severity, include_candidates, unrated),
            errors, len(asked))
