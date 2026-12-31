"""Enrichment for the watchlist CVEs, from free public sources that need no login.

    CVE record (CVEProject/cvelistV5)   CISA's SSVC assessment (the CISA-ADP "Vulnrichment" container),
                                        CWE, and references tagged exploit / patch / vendor-advisory
    cisagov/vulnrichment                the same SSVC assessment, as a cross-check (the two can drift)
    CISA KEV feed (JSON)                due date, required action and forensic-triage flag for KEV entries
                                        (cisa.gov, with the cisagov/kev-data mirror as fallback)
    rapid7/metasploit-framework         which CVEs have a Metasploit module
    projectdiscovery/nuclei-templates   which CVEs have a Nuclei detection template
    Exploit-DB                          which CVEs have a public exploit entry
    ENISA EUVD                          the EU's exploited-vulnerabilities list (CISA KEV plus EU CSIRT entries)
    MITRE CWE                           weakness names
    CIRCL Vulnerability-Lookup          sighting counts, for the CVEs on the Threats tab only

Every source is optional: when one cannot be fetched, the values from the last good run are kept
and the source is marked with the day it was last reached. Nothing here retries through a refusal.
"""

from __future__ import annotations

from urllib.parse import urlparse

import csv
import io
import json
import re
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import date

from .. import fetch

CVE_RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}/{cve}.json"
VULNRICHMENT_RAW = "https://raw.githubusercontent.com/cisagov/vulnrichment/develop/{year}/{bucket}/{cve}.json"
KEV_JSON_SOURCES = (   # CISA's feed first; the mirror can trail it by a day. The larger catalog wins.
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
)
KEV_JSON = KEV_JSON_SOURCES[-1]
KEV_MIN_ENTRIES = 1000
METASPLOIT = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
NUCLEI = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"
EXPLOITDB = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
EUVD_KEV = "https://euvdservices.enisa.europa.eu/api/kev/dump"
CWE_CSV = "https://cwe.mitre.org/data/csv/1000.csv.zip"
CIRCL_SIGHTINGS = "https://vulnerability.circl.lu/api/sighting/?vuln_id={cve}&per_page=1"
CIRCL_PAUSE = 3.5                  # seconds between requests: CIRCL's published limit is 20 a minute for anonymous clients
CIRCL_MAX = 30                     # CVEs looked up per run. CIRCL asks clients not to enumerate the API.

SSVC_VERSIONS = {"2.0.3"}          # the CISA Coordinator tree this code knows how to read
SSVC_VALUES = {"e": {"none", "poc", "active"}, "a": {"yes", "no"}, "i": {"partial", "total"}}
SSVC_KEYS = {"exploitation": "e", "automatable": "a", "technical impact": "i", "technicalimpact": "i"}
RECHECK_DAYS = 7                   # how often the Vulnrichment repository copy is compared
REF_TAGS = {"exploit": "exploit", "patch": "patch", "vendor-advisory": "advisory"}
REF_LIMIT = 3
INDEX_MIN_ENTRIES = 1000            # Metasploit, Nuclei and the EU list each hold thousands; fewer means a broken answer, not news
LOOKUP_KEYS = ("k", "m", "u", "eu", "vc")      # what lookup_index keeps per CVE


def is_cve(text: str) -> bool:
    return bool(re.fullmatch(r"CVE-\d{4}-\d{4,}", text))


def _url(template: str, cve: str) -> str:
    year, num = cve.split("-")[1:]
    return template.format(year=year, bucket=num[:-3] + "xxx", cve=cve)


def _cisa(record: dict) -> dict | None:
    """The CISA-ADP container, found by its publisher name. The container's title is never used."""
    for adp in record.get("containers", {}).get("adp", []):
        if (adp.get("providerMetadata") or {}).get("shortName") == "CISA-ADP":
            return adp
    return None


def ssvc(record: dict) -> dict | None:
    """CISA's SSVC decision points from a CVE record: {"e": none|poc|active, "a": yes|no, "i": partial|total, "v", "ts"}.

    None when CISA has not assessed the CVE, or when the block is a version or shape this code
    does not know: an unreadable assessment is shown as "not assessed", never guessed.
    """
    adp = _cisa(record)
    for m in (adp or {}).get("metrics", []):
        other = m.get("other") or {}
        if other.get("type") != "ssvc":
            continue
        content = other.get("content") or {}
        if content.get("version") not in SSVC_VERSIONS:
            return None
        out = {}
        for opt in content.get("options", []):
            for k, v in opt.items():
                key = SSVC_KEYS.get(str(k).lower())
                if key and str(v).lower() in SSVC_VALUES[key]:
                    out[key] = str(v).lower()
        if len(out) != 3:
            return None
        return {**out, "v": content["version"], "ts": (content.get("timestamp") or "")[:10]}
    return None


def cwes(record: dict) -> list[str]:
    """CWE IDs: the CNA's own first, then CISA's. Order kept, duplicates dropped."""
    out: list[str] = []
    containers = [record.get("containers", {}).get("cna", {})] + ([c] if (c := _cisa(record)) else [])
    for c in containers:
        for pt in c.get("problemTypes", []):
            for d in pt.get("descriptions", []):
                cid = (d.get("cweId") or "").upper()
                if cid.startswith("CWE-") and cid[4:].isdigit() and cid not in out:
                    out.append(cid)
    return out


def references(record: dict) -> dict[str, list[str]]:
    """Up to three links each for the tags exploit, patch and vendor-advisory, from the CNA and CVE Program containers."""
    out: dict[str, list[str]] = {}
    cont = record.get("containers", {})
    for c in [cont.get("cna", {})] + [a for a in cont.get("adp", []) if (a.get("providerMetadata") or {}).get("shortName") == "CVE"]:
        for ref in c.get("references", []):
            url = ref.get("url") or ""
            if not url.startswith("https://"):
                continue
            for tag in ref.get("tags") or []:
                kind = REF_TAGS.get(tag)
                if kind and url not in out.setdefault(kind, []) and len(out[kind]) < REF_LIMIT:
                    out[kind].append(url)
    return {k: v for k, v in out.items() if v}


def _get_record(template: str, cve: str) -> dict | None:
    try:
        return json.loads(fetch.get_text(_url(template, cve), timeout=40))
    except Exception:
        return None


def fetch_records(cves: list[str]) -> dict[str, dict]:
    """Today's CVE records, for the parts this module and the CVE details read."""
    with ThreadPoolExecutor(max_workers=8) as pool:
        return {c: r for c, r in zip(cves, pool.map(lambda c: _get_record(CVE_RAW, c), cves)) if r}


def cross_check(cves: list[str], previous: dict[str, dict], today: str) -> dict[str, dict]:
    """The SSVC values in cisagov/vulnrichment, re-read weekly: {cve: {"e","a","i","ts","checked"} or {"missing": True, "checked"}}."""
    def due(c: str) -> bool:
        seen = (previous.get(c) or {}).get("checked")
        return not seen or (date.fromisoformat(today) - date.fromisoformat(seen)).days >= RECHECK_DAYS
    todo = [c for c in cves if due(c)]
    out = {c: previous[c] for c in cves if c in previous}
    with ThreadPoolExecutor(max_workers=8) as pool:
        for c, rec in zip(todo, pool.map(lambda c: _get_record(VULNRICHMENT_RAW, c), todo)):
            s = ssvc(rec) if rec else None
            out[c] = {**({k: s[k] for k in ("e", "a", "i", "ts")} if s else {"missing": True}), "checked": today}
    return out


def kev_catalog(sources: tuple[str, ...] = KEV_JSON_SOURCES, get=None) -> dict:
    """The largest plausible KEV JSON catalog among `sources`; raises when none can be read."""
    get = get or (lambda url: fetch.get_json(url, timeout=120))
    best, errors = None, []
    for url in sources:
        try:
            data = get(url)
            n = len(data.get("vulnerabilities") or [])
            if n < KEV_MIN_ENTRIES:
                raise ValueError(f"not a KEV catalog ({n} entries)")
        except Exception as e:   # one source down or blocked: try the next
            errors.append(f"{urlparse(url).netloc}: {e}")
            continue
        if best is None or n > len(best["vulnerabilities"]):
            best = data
    if best is None:
        raise RuntimeError("; ".join(errors))
    return best


def kev_fields(cves: set[str], *, data: dict | None = None) -> tuple[dict[str, dict], dict]:
    data = data if data is not None else kev_catalog()
    out = {}
    for v in data.get("vulnerabilities", []):
        cve = (v.get("cveID") or "").upper()
        if cve in cves:
            out[cve] = {"due": v.get("dueDate", ""), "action": " ".join((v.get("requiredAction") or "").split()),
                        **({"ft": True} if (v.get("forensicTriage") or "").lower() == "yes" else {})}
    return out, {"version": data.get("catalogVersion", ""), "count": data.get("count", 0)}


def kev_index(data: dict) -> dict[str, dict]:
    """Every KEV entry, short: {cve: {"a": day added, "n": name, "d": due date, "rw": ransomware, "ft": forensic triage}}."""
    out = {}
    for v in data.get("vulnerabilities", []):
        cve = (v.get("cveID") or "").upper()
        if is_cve(cve):
            out[cve] = {"a": v.get("dateAdded", ""), "n": " ".join((v.get("vulnerabilityName") or "").split()), "d": v.get("dueDate", ""),
                        **({"rw": True} if (v.get("knownRansomwareCampaignUse") or "").lower() == "known" else {}),
                        **({"ft": True} if (v.get("forensicTriage") or "").lower() == "yes" else {})}
    return out


def lookup_index(previous: dict, full: dict[str, dict], kev_version: str = "") -> dict:
    """What the site's CVE lookup needs about every CVE, not just the watchlist: {"kev": edition, "cves": {cve: entry}}.

    An entry holds "k" (CISA KEV), "m" (Metasploit modules), "u" (Nuclei template) and "eu" (on the
    EU exploited list through an EU source, not as a copy of KEV), "vc" (VulnCheck's own CVE record calls it exploited). `full` has the sources read in
    this run; one that could not be read keeps what `previous` held. Exploit-DB is left out: its
    index is GPL-2.0, and copying all of it is a different thing from naming a watchlist CVE's entries.
    """
    entries: dict[str, dict] = {}
    for key in LOOKUP_KEYS:
        got = full.get(key)
        if got is None:
            got = {c: v[key] for c, v in previous.get("cves", {}).items() if key in v}
        for cve, value in got.items():
            entries.setdefault(cve, {})[key] = value
    order = sorted(entries, key=lambda c: (int(c.split("-")[1]), int(c.split("-")[2])))
    return {"kev": kev_version if "k" in full else previous.get("kev", ""), "cves": {c: entries[c] for c in order}}


def dump_lookup(index: dict) -> str:
    """One CVE per line, so a day's commit shows as small line changes."""
    rows = ",\n".join(f"{json.dumps(c)}:{json.dumps(v, separators=(',', ':'), ensure_ascii=False)}" for c, v in index["cves"].items())
    return '{"kev":' + json.dumps(index["kev"]) + ',"cves":{\n' + rows + "\n}}\n"


def metasploit(cves: set[str] | None) -> dict[str, list[dict]]:
    """{cve: modules}, for the CVEs in `cves`, or every CVE when it is None."""
    out: dict[str, list[dict]] = {}
    for mod in fetch.get_json(METASPLOIT, timeout=180).values():
        if mod.get("type") not in ("exploit", "auxiliary"):
            continue
        for ref in mod.get("references", []):
            cve = ref.upper()
            if (cve in cves) if cves is not None else is_cve(cve):
                out.setdefault(cve, []).append({"t": mod["type"], "p": (mod.get("path") or "").lstrip("/")})
    return {c: sorted(v, key=lambda m: (m["t"] != "exploit", m["p"]))[:REF_LIMIT] for c, v in out.items()}


def nuclei(cves: set[str] | None) -> dict[str, str]:
    """{cve: template path}, for the CVEs in `cves`, or every CVE when it is None."""
    out = {}
    for line in fetch.get_text(NUCLEI, timeout=120).splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        cve = (row.get("ID") or "").upper()
        if ((cve in cves) if cves is not None else is_cve(cve)) and row.get("file_path"):
            out[cve] = row["file_path"]
    return out


def exploitdb(cves: set[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for row in csv.DictReader(io.StringIO(fetch.get_text(EXPLOITDB, timeout=180))):
        for code in (row.get("codes") or "").split(";"):
            cve = code.strip().upper()
            if cve in cves and row.get("id", "").isdigit():
                out.setdefault(cve, []).append(row["id"])
    return {c: sorted(v, key=int, reverse=True)[:REF_LIMIT] for c, v in out.items()}


def euvd(cves: set[str] | None) -> dict[str, dict]:
    """{cve: its entry on the EU list}, for the CVEs in `cves`, or every CVE when it is None."""
    out = {}
    for row in fetch.get_json(EUVD_KEV, timeout=120):
        cve = (row.get("cveId") or "").upper()
        if (cve in cves) if cves is not None else is_cve(cve):
            out[cve] = {"id": row.get("euvdId", ""), "added": (row.get("dateAdded") or "")[:10], "src": sorted(row.get("sources") or [])}
    return out


def _sighting_source(source: str) -> str:
    s = source.lower()
    if "shadowserver" in s:
        return "Shadowserver honeypots"
    if "known-exploited-vulnerabilities-catalog" in s:
        return "a known-exploited catalogue"
    if "exploit-db" in s:
        return "Exploit-DB"
    if s.startswith("http"):
        return s.split("/")[2]
    return source.split("/")[0].strip()[:30] or "an unnamed source"


def sightings(cves: list[str], today: str) -> dict[str, dict]:
    """Sighting counts from CIRCL's Vulnerability-Lookup for a short list of CVEs.

    {cve: {"n": all sightings, "x": typed "exploited", "x30": of those, in the last 30 days,
           "last": day of the newest "exploited" sighting, "src": where it came from, "checked": today}}
    Only counts are kept. The sightings themselves (posts, honeypot records) stay with CIRCL.
    """
    import time
    from datetime import timedelta
    since = (date.fromisoformat(today) - timedelta(days=30)).isoformat()
    out: dict[str, dict] = {}
    for cve in cves[:CIRCL_MAX]:
        base = CIRCL_SIGHTINGS.format(cve=cve)
        row = {"checked": today}
        for key, extra in (("n", ""), ("x", "&type=exploited"), ("x30", f"&type=exploited&date_from={since}")):
            data = fetch.get_json(base + extra, timeout=40, retries=0)
            row[key] = int(data.get("metadata", {}).get("count", 0))
            if key == "x" and data.get("data"):
                newest = data["data"][0]
                row["last"] = (newest.get("creation_timestamp") or "")[:10]
                row["src"] = _sighting_source(newest.get("source") or "")
            time.sleep(CIRCL_PAUSE)
        out[cve] = row
    return out


def cwe_names() -> dict[str, str]:
    z = zipfile.ZipFile(io.BytesIO(fetch.get(CWE_CSV, timeout=120)))
    text = z.read(z.namelist()[0]).decode("utf-8", errors="replace")
    return {f"CWE-{r['CWE-ID']}": r["Name"] for r in csv.DictReader(io.StringIO(text)) if (r.get("CWE-ID") or "").isdigit()}


def run(cves: list[str], previous: dict, today: str, records: dict[str, dict] | None = None, watch: list[str] | None = None,
        full: dict[str, dict] | None = None) -> dict:
    """Build the enrichment file. `previous` is the last run's file; whatever cannot be refreshed is carried over.

    `full`, when given, is filled with each source's entries for every CVE, for `lookup_index`."""
    want = set(cves)
    full = full if full is not None else {}
    prev = previous.get("cves", {})
    sources = dict(previous.get("sources", {}))
    out: dict[str, dict] = {c: {} for c in cves}

    def part(name: str, key: str, getter):
        """Run one source. On failure keep each CVE's previous value and leave the source's last-good day alone."""
        try:
            got = getter()
            sources[name] = {"ok": today}
        except Exception as e:
            got = {c: prev[c][key] for c in cves if key in prev.get(c, {})}
            sources[name] = {**sources.get(name, {}), "failed": today, "error": str(e)[:120]}
        for c, v in got.items():
            if c in out and v:
                out[c][key] = v

    # CVE records: SSVC, CWE, tagged references
    records = records if records is not None else fetch_records(cves)
    if len(records) >= len(cves) * 0.9:
        sources["cve"] = {"ok": today}
    else:
        sources["cve"] = {**sources.get("cve", {}), "failed": today, "error": f"{len(records)} of {len(cves)} records fetched"}
    for c in cves:
        rec = records.get(c)
        if not rec:                                   # keep yesterday's reading of this record
            for key in ("ssvc", "cwe", "refs", "updated"):
                if key in prev.get(c, {}):
                    out[c][key] = prev[c][key]
            continue
        for key, val in (("ssvc", ssvc(rec)), ("cwe", cwes(rec)), ("refs", references(rec)),
                         ("updated", (rec.get("cveMetadata", {}).get("dateUpdated") or "")[:10])):
            if val:
                out[c][key] = val

    part("vulnrichment", "vr", lambda: cross_check(cves, {c: prev[c]["vr"] for c in cves if "vr" in prev.get(c, {})}, today))
    meta = dict(previous.get("kev", {}))

    def _kev():
        nonlocal meta
        data = kev_catalog()
        got, meta = kev_fields(want, data=data)
        full["k"] = kev_index(data)
        return got
    part("kev", "kev", _kev)

    def _every(key: str, getter) -> dict:
        """Read a source once for every CVE, keep that for the lookup, and return the watchlist's part."""
        got = getter(None)
        if len(got) < INDEX_MIN_ENTRIES:
            raise ValueError(f"only {len(got)} CVEs in the answer")
        full[key] = got
        return {c: v for c, v in full[key].items() if c in want}

    def _euvd() -> dict:
        got = euvd(None)
        if len(got) < INDEX_MIN_ENTRIES:
            raise ValueError(f"only {len(got)} CVEs in the answer")
        full["eu"] = {c: {"id": v["id"], "added": v["added"]} for c, v in got.items() if any(s != "cisa_kev" for s in v["src"])}
        return {c: v for c, v in got.items() if c in want}
    exploit: dict[str, dict] = {}
    for name, getter in (("msf", lambda: _every("m", metasploit)), ("nuclei", lambda: _every("u", nuclei)), ("edb", lambda: exploitdb(want))):
        try:
            for c, v in getter().items():
                exploit.setdefault(c, {})[name] = v
            sources[name] = {"ok": today}
        except Exception as e:
            for c in cves:
                if name in prev.get(c, {}).get("x", {}):
                    exploit.setdefault(c, {})[name] = prev[c]["x"][name]
            sources[name] = {**sources.get(name, {}), "failed": today, "error": str(e)[:120]}
    for c, v in exploit.items():
        out[c]["x"] = v
    part("euvd", "euvd", _euvd)
    # Sightings, for the CVEs currently listed on the Threats tab; a week-old count is dropped.
    keep = {c: prev[c]["sight"] for c in cves if "sight" in prev.get(c, {})
            and (date.fromisoformat(today) - date.fromisoformat(prev[c]["sight"]["checked"])).days < 7}
    if watch:
        part("circl", "sight", lambda: {**keep, **sightings([c for c in watch if c in want], today)})
    else:            # lookup skipped (--no-sightings): keep the stored counts under the same rule
        for c, v in keep.items():
            out[c]["sight"] = v

    names = dict(previous.get("cwe_names", {}))
    used = {w for v in out.values() for w in v.get("cwe", [])}
    try:
        all_names = cwe_names()
        names = {w: all_names[w] for w in sorted(used) if w in all_names}
        sources["cwe"] = {"ok": today}
    except Exception as e:
        sources["cwe"] = {**sources.get("cwe", {}), "failed": today, "error": str(e)[:120]}

    return {"fetched": today, "kev": meta, "sources": dict(sorted(sources.items())), "cwe_names": names,
            "cves": {c: out[c] for c in sorted(out)}}
