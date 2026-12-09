"""New advisories for watchlist packages: flaws the daily watch has not looked at yet.

The daily watch finds new flaws through CISA KEV and news of exploitation. A critical flaw in a
watchlist component that is neither exploited nor in the news slips past both: React Server
Components' typed-array RCE (CVE-2026-126187, November 2026) went a month without being added
or recorded as a candidate. This asks OSV, for every watchlist component published in a package
ecosystem OSV indexes, which advisories appeared in the last few days, and lists the ones whose
CVEs are neither on the watchlist nor in catalog/candidates.yaml. Each one it lists needs a
decision: add it to the component, or record it as a candidate.

Components identified only by a generic or GitHub purl (OpenSSL, nginx, first-party engines)
are not covered; KEV and the vendors' own advisory feeds remain the way in for those.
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


def queryable(components) -> list[tuple[str, str]]:
    """(component id, package purl) for each watchlist component OSV can answer for."""
    out = []
    for comp in components:
        purl = package_purl(getattr(comp, "purl", "") or "")
        if purl:
            out.append((comp.id, purl))
    return out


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
    for comp, purl in pairs:
        try:
            results.setdefault(comp, []).extend(query(purl, post))
        except fetch.FetchError as e:
            errors.append(f"{comp} ({purl}): {e}")
    return (gaps(results, set(cat.cve_to_component), candidates, since, min_severity, include_candidates, unrated),
            errors, len(pairs))
