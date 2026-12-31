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
from ..views import vendor_text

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


def plausible(new: dict, old: dict, share: float = 0.9) -> str | None:
    """Why a fetched EPSS file should not replace the stored one, or None when it may.

    FIRST's API answers 200 with an empty list when it is unwell. Writing that would strip the
    EPSS basis from every unconfirmed flaw, so a fetch that returns no date, or loses more than a
    tenth of the CVEs scored yesterday, is refused and the stored file is kept.
    """
    had = set((old or {}).get("scores") or {})
    got = set(new.get("scores") or {})
    if not new.get("date") or not got:
        return "the API returned no scores"
    if had and len(got & had) < share * len(had):
        return f"only {len(got & had)} of the {len(had)} CVEs scored before came back"
    return None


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
        **vendor_text(record),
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


SERIES_DAYS = 90     # days of daily scores kept per CVE for the trend chart


def fetch_series(cves: list[str]) -> dict[str, dict[str, float]]:
    """{cve: {day: score}} for about the last 30 days, from FIRST's time-series scope."""
    out: dict[str, dict[str, float]] = {}
    for i in range(0, len(cves), BATCH):
        data = fetch.get_json(f"{EPSS_API}?cve={','.join(cves[i:i + BATCH])}&scope=time-series&limit={BATCH}", timeout=90)
        for row in data.get("data", []):
            days = {p["date"]: float(p["epss"]) for p in row.get("time-series", []) if p.get("date")}
            if row.get("date"):
                days[row["date"]] = float(row["epss"])
            out[row["cve"].upper()] = dict(sorted(days.items()))
    return dict(sorted(out.items()))


def jumps_from(series: dict[str, dict[str, float]], threshold: float) -> dict[str, str]:
    """{cve: the newest day on which its EPSS score rose by `threshold` or more over the day before}."""
    out: dict[str, str] = {}
    for cve, days in series.items():
        seq = sorted(days.items(), reverse=True)
        for (day, now), (_, before) in zip(seq, seq[1:]):
            if round(now - before, 5) >= threshold:      # 0.3 - 0.2 is 0.09999… in floats
                out[cve] = day
                break
    return dict(sorted(out.items()))


def highs_from(daily: dict, threshold: float, history: dict | None = None, days: int = 90) -> dict[str, str]:
    """{cve: the newest day its EPSS score rose by `threshold` or more over the day before AND went
    above every score of the `days` days before it} (threat score method 1.3).

    A fall and a recovery to the same level is not news: FIRST's scores for many CVEs dropped on
    25 November 2026 and came back to exactly their old values on 1 December, which counted as a
    jump under the old rule. `daily` is the rolling store ({"dates", "s"}); `history` is the LEV
    store ({cve: {"d0", "h": {day: score}}}), which adds one older score per 30-day window.
    """
    from datetime import date, timedelta
    out: dict[str, str] = {}
    dates = daily.get("dates") or []
    for cve, row in (daily.get("s") or {}).items():
        seq = [(d, v) for d, v in zip(dates, row) if v is not None]
        known = dict(seq)
        for d, v in ((history or {}).get(cve, {}).get("h") or {}).items():
            if v is not None:
                known.setdefault(d, v)
        for i in range(len(seq) - 1, 0, -1):
            day, now = seq[i]
            if round(now - seq[i - 1][1], 5) < threshold:    # 0.3 - 0.2 is 0.09999… in floats
                continue
            start = (date.fromisoformat(day) - timedelta(days=days)).isoformat()
            before = [v for d, v in known.items() if start <= d < day]
            if not before or now > max(before):
                out[cve] = day
                break
    return dict(sorted(out.items()))


def fetch_jumps(cves: list[str], threshold: float) -> dict[str, str]:
    """{cve: the newest day in the last 30 on which its EPSS score rose by `threshold` or more}."""
    return jumps_from(fetch_series(cves), threshold)


def merge_daily(store: dict, series: dict[str, dict[str, float]], keep: int = SERIES_DAYS) -> dict:
    """Fold freshly fetched daily scores into the rolling store and trim it to the newest `keep` days.

    The store is {"dates": [day, ...], "s": {cve: [score or None, one per day]}}. A day already
    stored keeps its value unless the fetch has one too; a CVE the fetch missed keeps what it had.
    """
    flat: dict[str, dict[str, float]] = {}
    for cve, row in (store.get("s") or {}).items():
        flat[cve] = {d: v for d, v in zip(store.get("dates") or [], row) if v is not None}
    for cve, days in series.items():
        flat.setdefault(cve, {}).update(days)
    dates = sorted({d for days in flat.values() for d in days})[-keep:]
    return {"dates": dates,
            "s": {cve: [round(days[d], 5) if d in days else None for d in dates]
                  for cve, days in sorted(flat.items()) if any(d in days for d in dates)}}


def dump_daily(store: dict) -> str:
    """One CVE per line, so a day's commit shows as small line changes."""
    rows = ",\n".join(f"{json.dumps(c)}:{json.dumps(r, separators=(',', ':'))}" for c, r in store["s"].items())
    extra = "".join(f'{json.dumps(k)}:{json.dumps(v, separators=(",", ":"))},\n' for k, v in store.items() if k not in ("dates", "s"))
    return '{"dates":' + json.dumps(store["dates"], separators=(",", ":")) + ',\n' + extra + '"s":{\n' + rows + "\n}}\n"


def changes(dates: list[str], row: list, spans: tuple[int, ...] = (1, 7, 30)) -> list:
    """The newest score minus the score `span` days before it, for each span; None where no score that old is kept.

    The earlier score is the one on that day, or the nearest day before it that has one.
    """
    from datetime import date, timedelta
    have = [(d, v) for d, v in zip(dates, row) if v is not None]
    if not have:
        return [None] * len(spans)
    last_day, last = have[-1]
    out = []
    for span in spans:
        cut = (date.fromisoformat(last_day) - timedelta(days=span)).isoformat()
        before = [v for d, v in have[:-1] if d <= cut]
        out.append(round(last - before[-1], 5) if before and dates[0] <= cut else None)
    return out


WIDE_MOVE = 0.01     # a CVE "moved" on a day when its score changed by a point or more
WIDE_SHARE = 0.25    # a day is model-wide when this share of the stored CVEs moved on it


def wide_days(store: dict) -> dict[str, int]:
    """{day: CVEs that moved} for days on which a quarter or more of the stored CVEs moved at once.

    A move on such a day reflects a rescoring across EPSS, not news about one vulnerability.
    """
    dates, rows = store.get("dates") or [], list((store.get("s") or {}).values())
    out: dict[str, int] = {}
    for i in range(1, len(dates)):
        pairs = [(r[i - 1], r[i]) for r in rows if r[i] is not None and r[i - 1] is not None]
        moved = sum(1 for a, b in pairs if abs(b - a) >= WIDE_MOVE)
        if pairs and moved / len(pairs) >= WIDE_SHARE:
            out[dates[i]] = moved
    return out

