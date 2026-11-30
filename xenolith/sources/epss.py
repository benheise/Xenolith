"""EPSS scores and CVE record details for the watchlist CVEs.

EPSS (FIRST.org) is a daily forecast of the chance a CVE is exploited in the next 30 days.
It is fetched fresh on every run. CVE record details (CVSS, publication date, description)
change rarely, so they are cached and only missing ones are fetched.
"""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .. import fetch

EPSS_API = "https://api.first.org/data/v1/epss"
CVE_RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}/{cve}.json"
BATCH = 80   # CVE IDs per request (the API caps the query string)


def fetch_epss(cves: list[str]) -> dict:
    """{"date": "YYYY-MM-DD", "scores": {cve: [probability, percentile]}}; CVEs FIRST has not scored are left out."""
    scores: dict[str, list[float]] = {}
    date = ""
    for i in range(0, len(cves), BATCH):
        data = fetch.get_json(f"{EPSS_API}?cve={','.join(cves[i:i + BATCH])}&limit={BATCH}", timeout=60)
        for row in data.get("data", []):
            scores[row["cve"].upper()] = [round(float(row["epss"]), 5), round(float(row["percentile"]), 5)]
            date = max(date, row.get("date", ""))
    return {"date": date, "scores": dict(sorted(scores.items()))}


def _cvss(record: dict) -> dict:
    """The newest CVSS score in the record: the CNA's own if present, otherwise an ADP's (CISA Vulnrichment)."""
    containers = [record["containers"].get("cna", {})] + list(record["containers"].get("adp", []))
    for want in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
        for c in containers:
            for m in c.get("metrics", []):
                v = m.get(want)
                if isinstance(v, dict) and v.get("baseScore") is not None:
                    return {"score": float(v["baseScore"]), "severity": (v.get("baseSeverity") or "").title(),
                            "version": want[5:].replace("_", "."), "vector": v.get("vectorString", "")}
    return {}


def details(record: dict) -> dict:
    cna = record["containers"].get("cna", {})
    desc = next((d.get("value", "") for d in cna.get("descriptions", []) if (d.get("lang") or "en").lower().startswith("en")), "")
    desc = " ".join(desc.split())
    return {
        "published": (record.get("cveMetadata", {}).get("datePublished") or "")[:10],
        "description": desc if len(desc) <= 600 else desc[:599].rstrip() + "…",
        **({"cvss": c} if (c := _cvss(record)) else {}),
    }


def fetch_details(cves: list[str], cache: dict[str, dict]) -> dict[str, dict]:
    """Add record details for CVEs not in `cache`; a CVE whose record cannot be fetched is skipped and retried next run."""
    def one(cve: str):
        year, num = cve.split("-")[1:]
        try:
            return cve, details(json.loads(fetch.get_text(CVE_RAW.format(year=year, bucket=num[:-3] + "xxx", cve=cve), timeout=40)))
        except Exception:
            return cve, None
    missing = [c for c in cves if c not in cache]
    with ThreadPoolExecutor(max_workers=8) as pool:
        for cve, d in pool.map(one, missing):
            if d:
                cache[cve] = d
    return {c: cache[c] for c in sorted(cache) if c in set(cves)}


# ---------------------------------------------------------------- EPSS history, for LEV and recency

EPSS_ARCHIVE = "https://epss.empiricalsecurity.com/epss_scores-{date}.csv.gz"   # FIRST's daily files
EPSS_START = "2021-04-14"   # the first day EPSS published scores
EPSS_ALL = "2022-02-04"     # EPSS v2: the first day every published CVE had a score


def _api_on(cves: list[str], day: str) -> dict[str, float]:
    out: dict[str, float] = {}
    for i in range(0, len(cves), BATCH):
        try:
            data = fetch.get_json(f"{EPSS_API}?cve={','.join(cves[i:i + BATCH])}&date={day}&limit={BATCH}", timeout=60)
        except fetch.FetchError:
            continue            # the API answers 422 for a day it holds nothing on; the daily file is tried next
        for row in data.get("data", []):
            out[row["cve"].upper()] = round(float(row["epss"]), 5)
    return out


def _archive_on(cves: list[str], day: str) -> dict[str, float]:
    """The same day from the daily file, for the days the API has a gap."""
    import gzip
    want, out = set(cves), {}
    try:
        text = gzip.decompress(fetch.get(EPSS_ARCHIVE.format(date=day), timeout=120)).decode("utf-8", errors="replace")
    except Exception:
        return out
    for line in text.splitlines():
        cve, _, rest = line.partition(",")
        if cve in want:
            try:
                out[cve] = round(float(rest.split(",")[0]), 5)
            except ValueError:
                pass
    return out


def scores_on(cves: list[str], day: str) -> dict[str, float]:
    got = _api_on(cves, day)
    missing = [c for c in cves if c not in got]
    if missing:
        got.update(_archive_on(missing, day))
    return got


def fetch_history(cves: list[str], published: dict[str, str], cache: dict[str, dict], today: str) -> dict[str, dict]:
    """Keep, for each CVE, the EPSS score on the first day of every 30-day window since it was first scored.

    cache: {cve: {"d0": first scored day, "h": {day: score or None}}}. Only missing days are fetched,
    so after the first run this costs a request on the days a CVE starts a new window. None marks a
    day FIRST published no score for the CVE, so it is not asked for again.
    """
    from collections import defaultdict
    from datetime import date, timedelta
    from .. import scoring

    # First scored day: try the publication day and the ten days after it.
    todo = [c for c in cves if not cache.get(c, {}).get("d0")]
    for offset in range(0, 12):
        by_day: dict[str, list[str]] = defaultdict(list)
        for c in todo:
            start = max(published.get(c) or EPSS_START, EPSS_START)
            day = (date.fromisoformat(start) + timedelta(days=offset)).isoformat()
            if offset == 11:        # an older CVE the first EPSS model did not cover
                if start >= EPSS_ALL:
                    continue
                day = EPSS_ALL
            if day <= today:
                by_day[day].append(c)
        for day, group in by_day.items():
            for c, v in scores_on(group, day).items():
                cache[c] = {"d0": day, "h": {day: v}}
        todo = [c for c in todo if not cache.get(c, {}).get("d0")]
        if not todo:
            break

    need: dict[str, list[str]] = defaultdict(list)
    for c in cves:
        rec = cache.get(c)
        if not rec or not rec.get("d0"):
            continue
        for day in scoring.lev_dates(rec["d0"], today):
            if day not in rec["h"]:
                need[day].append(c)
    settled = (date.fromisoformat(today) - timedelta(days=2)).isoformat()
    for day, group in sorted(need.items()):
        got = scores_on(group, day)
        for c in group:
            if c in got:
                cache[c]["h"][day] = got[c]
            elif day <= settled:
                cache[c]["h"][day] = None
    return {c: {"d0": cache[c]["d0"], "h": dict(sorted(cache[c]["h"].items()))} for c in sorted(cves) if cache.get(c, {}).get("d0")}


def fetch_jumps(cves: list[str], threshold: float) -> dict[str, str]:
    """{cve: the newest day in the last 30 on which its EPSS score rose by `threshold` or more}."""
    out: dict[str, str] = {}
    for i in range(0, len(cves), BATCH):
        data = fetch.get_json(f"{EPSS_API}?cve={','.join(cves[i:i + BATCH])}&scope=time-series&limit={BATCH}", timeout=90)
        for row in data.get("data", []):
            series = [(row.get("date", ""), float(row["epss"]))] + [(p["date"], float(p["epss"])) for p in row.get("time-series", [])]
            series.sort(reverse=True)
            for (day, now), (_, before) in zip(series, series[1:]):
                if now - before >= threshold:
                    out[row["cve"].upper()] = day
                    break
    return dict(sorted(out.items()))
