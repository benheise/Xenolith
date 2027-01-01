"""New CVE records for watchlist components OSV doesn't index: the second half of `advisories`.

`advisories` asks OSV about every component published in a package ecosystem. The rest (Apache
httpd, OpenSSL, nginx, the vendor engines: 68 of 117 components in December 2026) have only a
generic or GitHub purl, and their flaws reached the daily watch only through CISA KEV or the news.
Apache httpd's CVE-2026-119618 (a mod_http2 heap corruption with a public proof of concept) went a
month unseen that way, and CVE-2026-137827 (9.8) a day.

The OSV half also misses flaws in some components it does cover: it never listed Grafana's
CVE-2026-142621 (9.2) or dozens of Langflow, LiteLLM, GeoServer and TYPO3 records (found 23 December
2026). So a
component with a package purl is read here too when it lists `cve_products`.

This reads the CVE list itself (CVEProject/cvelistV5): every record published in the last few days,
from the project's end-of-day delta archives, plus today's new records from its delta log. A record
belongs to a component when an `affected` entry names one of the component's products, as given in
its `cve_products` list:

    cve_products:
      - {vendor: Apache Software Foundation, product: Apache HTTP Server}   # as the CNA writes them
      - {package: httpd}                     # affected[].packageName (Red Hat's records list RHEL)
      - {vendor: Fortinet, product: [FortiOS, FortiProxy]}    # lists are alternatives
      - {vendor: F5, product: "BIG-IP*"}     # a trailing * matches by prefix
      - {cpe: "palo_alto_networks:pan-os"}   # CPE vendor:product, from the CNA or CISA's ADP container
      - {vendor: Microsoft, title: HTTP.sys} # words in the record's title (Microsoft lists Windows builds)

The keys in one entry must all match; entries are alternatives. Names are compared case-blind with
punctuation ignored, and a placeholder vendor ("n/a", "unknown") matches any vendor, since MITRE's
records often leave it empty. The component's own `cpe` always counts too. Entries whose versions
are all unaffected are ignored, except where they start at the release with the fix and leave the
earlier ones open, as Mozilla writes its records. `cve_watch: false` leaves a component out: the browsers, whose
records CISA scores 9.6 by the dozen each month, and whose exploited flaws arrive through KEV.

Severity is the record's CVSS: the CNA's, or CISA's ADP score when the CNA gives none, newest CVSS
version first, as CONTRIBUTING.md reads "reachable over the network". Records whose attack vector
is local, adjacent or physical can't meet that bar, so they are counted, not listed
(`--any-vector` lists them). A record with no score at all uses the CNA's own rating words
("critical", "important") and is marked as unscored, since such a record waits in the candidates
file as needs-decision.
"""

from __future__ import annotations

import io
import json
import re
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta

from . import fetch
from .sources.cvelist import PLACEHOLDERS, cpe_vendor_product

DELTA_ZIP = ("https://github.com/CVEProject/cvelistV5/releases/download/"
             "cve_{day}_at_end_of_day/{day}_delta_CVEs_at_end_of_day.zip")
DELTA_LOG = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"
MAX_DAYS = 30            # the delta log covers about 30 days; the archives go further back, but slowly
WORKERS = 16
SEVERITY_RANK = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 0}
WORDS = {"critical": "CRITICAL", "high": "HIGH", "important": "HIGH", "moderate": "MEDIUM",
         "medium": "MEDIUM", "low": "LOW"}
ENTRY_KEYS = {"vendor", "product", "package", "cpe", "title"}


def norm(text: str) -> str:
    return " ".join(re.sub(r"[^a-z0-9]+", " ", (text or "").lower()).split())


PLACEHOLDER_NAMES = {norm(p) for p in PLACEHOLDERS}      # "n/a", "unknown", "[UNKNOWN]", empty


def _alternatives(value) -> list[str]:
    return [value] if isinstance(value, str) else list(value or [])


def validate(comp_id: str, entries) -> list[dict]:
    """Check a component's `cve_products` and return it as a list of dicts of string lists."""
    if not isinstance(entries, list):
        raise ValueError(f"component {comp_id}: cve_products must be a list")
    out = []
    for e in entries:
        if not isinstance(e, dict) or not e or set(e) - ENTRY_KEYS or set(e) == {"vendor"}:
            raise ValueError(f"component {comp_id}: bad cve_products entry {e!r} (keys: {sorted(ENTRY_KEYS)},"
                             " and more than a vendor)")
        clean = {}
        for k, v in e.items():
            alts = _alternatives(v)
            if not alts or not all(isinstance(a, str) and a.strip() for a in alts):
                raise ValueError(f"component {comp_id}: cve_products {k} must be a string or a list of strings")
            clean[k] = alts
        out.append(clean)
    return out


def _name_match(pattern: str, value: str) -> bool:
    if pattern.endswith("*"):
        p = norm(pattern[:-1])
        return bool(p) and norm(value).startswith(p)
    return norm(pattern) == norm(value) != ""


def _words_in(pattern: str, text: str) -> bool:
    p, t = norm(pattern).split(), norm(text).split()
    return bool(p) and any(t[i:i + len(p)] == p for i in range(len(t) - len(p) + 1))


def _fixed_from(version: dict) -> bool:
    """"158.0.1 up to *: unaffected": the release with the fix and everything after it. One that starts at 0 clears the whole product."""
    return str(version.get("status", "")).lower() == "unaffected" and bool(version.get("lessThan") or version.get("lessThanOrEqual")) \
        and re.search(r"[1-9]", str(version.get("version") or "")) is not None


def _is_affected(entry: dict) -> bool:
    versions = entry.get("versions") or []
    default = str(entry.get("defaultStatus") or "unknown").lower()          # the CVE format's own reading of a missing one
    if default == "affected" or not versions:
        return True
    return any(str(v.get("status", "")).lower() == "affected" or v.get("changes") or default == "unknown" and _fixed_from(v) for v in versions)


def identities(record: dict) -> tuple[list[dict], str]:
    """The record's affected entries (vendor, product, package, cpes) and its title."""
    cont = record.get("containers") or {}
    cna = cont.get("cna") or {}
    out = []
    for entry in cna.get("affected") or []:
        if _is_affected(entry):
            out.append({"vendor": entry.get("vendor") or "", "product": entry.get("product") or "",
                        "package": entry.get("packageName") or "",
                        "cpes": [c for c in (cpe_vendor_product(x) for x in entry.get("cpes") or []) if c]})
    for adp in cont.get("adp") or []:
        for entry in adp.get("affected") or []:                # CISA's Vulnrichment adds CPEs
            cpes = [c for c in (cpe_vendor_product(x) for x in entry.get("cpes") or []) if c]
            if cpes and _is_affected(entry):
                out.append({"vendor": "", "product": "", "package": "", "cpes": cpes})
    return out, cna.get("title") or ""


class Matcher:
    def __init__(self, comp):
        self.id = comp.id
        self.entries = list(getattr(comp, "cve_products", []) or [])
        own = cpe_vendor_product(getattr(comp, "cpe", "") or "")
        if own:
            self.entries.append({"cpe": [own]})

    def _entry_matches(self, want: dict, ids: list[dict], title: str) -> bool:
        if "title" in want and not any(_words_in(p, title) for p in want["title"]):
            return False
        if set(want) == {"title"}:
            return True
        for got in ids:
            if "cpe" in want and not any(c.lower() in got["cpes"] for c in want["cpe"]):
                continue
            if "package" in want and not any(_name_match(p, got["package"]) for p in want["package"]):
                continue
            if "product" in want and not any(_name_match(p, got["product"]) for p in want["product"]):
                continue
            if "vendor" in want:
                if not got["vendor"] and set(want) <= {"vendor", "title"}:
                    continue                      # a CPE-only ADP entry says nothing about the vendor
                if norm(got["vendor"]) not in PLACEHOLDER_NAMES and \
                        not any(_name_match(p, got["vendor"]) for p in want["vendor"]):
                    continue
            return True
        return False

    def matches(self, record: dict) -> bool:
        ids, title = identities(record)
        return any(self._entry_matches(w, ids, title) for w in self.entries)


def _cvss_items(container: dict) -> list[tuple[float, str, float, str]]:
    """(version, severity, score, vector) for each CVSS metric in a container."""
    out = []
    for m in container.get("metrics") or []:
        for key, val in m.items():
            if not key.startswith("cvssV") or not isinstance(val, dict):
                continue
            try:
                version = float(key[5:].replace("_", "."))
                score = float(val.get("baseScore"))
            except (TypeError, ValueError):
                continue
            sev = str(val.get("baseSeverity") or "").upper()
            if sev not in SEVERITY_RANK:
                sev = "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW"
            out.append((version, sev, score, val.get("vectorString") or ""))
    return out


def severity(record: dict) -> dict:
    """{severity, score, vector, av, source}: the CNA's CVSS, else CISA's ADP CVSS, else the CNA's own
    rating words (source 'text', no score), else UNKNOWN."""
    cont = record.get("containers") or {}
    cna = cont.get("cna") or {}
    for source, containers in (("CNA", [cna]), ("ADP", cont.get("adp") or [])):
        items = [i for c in containers for i in _cvss_items(c)]
        if items:
            version, sev, score, vector = max(items, key=lambda i: i[0])
            av = re.search(r"AV:([NALP])", vector)
            return {"severity": sev, "score": score, "vector": vector, "av": av.group(1) if av else "",
                    "source": source}
    # Apache ("Textual description of severity"), Red Hat ("Red Hat severity rating") and OpenSSL (a
    # link to its policy) put a rating word in an `other` metric; SSVC and KEV entries are not ratings.
    for m in cna.get("metrics") or []:
        other = m.get("other") or {}
        content = other.get("content")
        if str(other.get("type", "")).lower() in ("ssvc", "kev") or not isinstance(content, dict):
            continue
        word = str(content.get("text") or content.get("value") or content.get("other") or "").strip().lower()
        if word in WORDS:
            return {"severity": WORDS[word], "score": None, "vector": "", "av": "", "source": "text"}
    return {"severity": "UNKNOWN", "score": None, "vector": "", "av": "", "source": ""}


def _published(record: dict) -> str:
    return str((record.get("cveMetadata") or {}).get("datePublished") or "")[:10]


def _keep(record: dict, since: date, out: dict) -> None:
    meta = record.get("cveMetadata") or {}
    cve = str(meta.get("cveId") or "").upper()
    if cve and meta.get("state") == "PUBLISHED" and _published(record) >= since.isoformat():
        out[cve] = record


def load_records(since: date, today: date, get=fetch.get) -> tuple[dict[str, dict], list[str]]:
    """Records published on or after `since`, newest version of each: the end-of-day archives for
    the days before today, then today's (and any missing day's) new records from the delta log."""
    records: dict[str, dict] = {}
    errors: list[str] = []
    missing: list[str] = []
    day = since
    while day < today:
        try:
            body = get(DELTA_ZIP.format(day=day.isoformat()), timeout=120)
            with zipfile.ZipFile(io.BytesIO(body)) as zf:
                for name in sorted(zf.namelist()):
                    if name.endswith(".json"):
                        try:
                            _keep(json.loads(zf.read(name).decode("utf-8-sig")), since, records)
                        except (UnicodeDecodeError, json.JSONDecodeError):
                            errors.append(f"{day}: unreadable {name}")
        except (fetch.FetchError, zipfile.BadZipFile):
            missing.append(day.isoformat())      # not published yet (it appears soon after midnight UTC)
        day += timedelta(days=1)
    days = set(missing) | {today.isoformat()}
    try:
        log = json.loads(get(DELTA_LOG, timeout=120).decode("utf-8-sig"))
    except (fetch.FetchError, UnicodeDecodeError, json.JSONDecodeError) as e:
        errors.append(f"CVE list delta log: {e}")
        return records, errors
    links: dict[str, str] = {}
    for batch in log if isinstance(log, list) else []:
        if str(batch.get("fetchTime", ""))[:10] not in days:
            continue
        for item in batch.get("new") or []:
            links[str(item.get("cveId", "")).upper()] = item.get("githubLink") or ""
        for item in batch.get("updated") or []:      # a newer version of a record already in the window
            cve = str(item.get("cveId", "")).upper()
            if cve in records:
                links[cve] = item.get("githubLink") or ""

    def one(item):
        cve, url = item
        try:
            return cve, json.loads(get(url, retries=1).decode("utf-8-sig")), None
        except (fetch.FetchError, UnicodeDecodeError, json.JSONDecodeError) as e:
            return cve, None, str(e)

    failed = 0
    with ThreadPoolExecutor(WORKERS) as pool:
        for cve, record, err in pool.map(one, [(c, u) for c, u in links.items() if u.startswith("https://")]):
            if record:
                _keep(record, since, records)
            else:
                failed += 1
    if failed:
        errors.append(f"CVE list: {failed} of {len(links)} new records from the delta log could not be read")
    # Yesterday's archive is normally published shortly after midnight UTC, so its absence early in
    # the day is expected; an older day missing is worth saying (its records came from the log).
    late = [d for d in missing if d != (today - timedelta(days=1)).isoformat()]
    if late:
        errors.append(f"CVE list: no end-of-day archive for {', '.join(late)}; read its new records from the delta log")
    return records, errors


def covered(components, osv_queryable) -> list[Matcher]:
    """A matcher for every component OSV can't answer for (no package-ecosystem purl), and for every
    component that lists `cve_products`: OSV gets some projects' flaws late or never (Grafana,
    Langflow, LiteLLM). Components with `cve_watch: false` are left out."""
    return [Matcher(c) for c in components
            if getattr(c, "cve_watch", True)
            and (getattr(c, "cve_products", None) or not osv_queryable(getattr(c, "purl", "") or ""))]


def gaps(matchers: list[Matcher], records: dict[str, dict], tracked: set[str],
         candidates: dict[str, tuple[str, str]], min_severity: str = "HIGH",
         include_candidates: bool = False, unrated: bool = False, any_vector: bool = False,
         skipped: dict | None = None) -> list[dict]:
    """Records naming a covered component, rated at least `min_severity`, whose CVE is neither
    tracked nor (unless include_candidates) a candidate. A record whose CVSS attack vector is local,
    adjacent or physical can't meet the watchlist's network bar and is only counted in
    `skipped["vector"]`, unless any_vector."""
    out = []
    floor = SEVERITY_RANK[min_severity.upper()]
    for cve, record in records.items():
        if cve in tracked:
            continue
        cand = candidates.get(cve)
        if cand and not include_candidates:
            continue
        hits = [m for m in matchers if m.matches(record)]
        if not hits:
            continue
        sev = severity(record)
        if sev["severity"] == "UNKNOWN":
            if not unrated:
                continue
        elif SEVERITY_RANK[sev["severity"]] < floor:
            continue
        if sev["av"] and sev["av"] != "N" and not any_vector:
            if skipped is not None:
                skipped["vector"] = skipped.get("vector", 0) + 1
            continue
        cna = (record.get("containers") or {}).get("cna") or {}
        desc = next((d.get("value", "") for d in cna.get("descriptions") or [] if d.get("lang", "en").startswith("en")), "")
        out.append({"component": ", ".join(m.id for m in hits), "id": cve, "cves": [cve],
                    "severity": sev["severity"], "score": sev["score"], "av": sev["av"], "source": sev["source"],
                    "published": _published(record),
                    "summary": " ".join((cna.get("title") or desc).split())[:110], "candidate": cand})
    out.sort(key=lambda g: g["published"], reverse=True)
    out.sort(key=lambda g: -SEVERITY_RANK.get(g["severity"], 2))
    return out


def run(cat, candidates, days: int, min_severity: str = "HIGH", include_candidates: bool = False,
        unrated: bool = False, any_vector: bool = False, get=fetch.get, today: date | None = None,
        osv_queryable=None):
    """(gaps, errors, components checked, records read, records left out for their attack vector)."""
    from .advisories import package_purl
    today = today or date.today()
    days = min(days if days > 0 else MAX_DAYS, MAX_DAYS)
    since = today - timedelta(days=days)
    matchers = covered(cat.components.values(), osv_queryable or (lambda p: package_purl(p) is not None))
    records, errors = load_records(since, today, get)
    skipped: dict = {}
    found = gaps(matchers, records, set(cat.reviewed), candidates, min_severity, include_candidates,
                 unrated, any_vector, skipped)
    return found, errors, len(matchers), len(records), skipped.get("vector", 0)
