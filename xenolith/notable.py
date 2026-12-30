"""Notable new vulnerabilities the watchlist doesn't have, as leads for the daily watch.

`advisories` only looks at components already on the watchlist, and CISA KEV only lists what is
already exploited. A critical flaw in anything else is invisible to both: MongoDB Ops Manager's
password-reset flaw (CVE-2026-155101, 9.8, December 2026) was never seen. This reads three outside
lists and prints every CVE that is neither on the watchlist nor in catalog/candidates.yaml:

- security news feeds (NEWS_FEEDS): each article of the last few days is opened and its CVE IDs
  read, since the feeds' own summaries rarely give them. An article naming more than ROUNDUP
  CVEs (a Patch Tuesday list, a weekly recap) says little about any one of them and is skipped.
- CIRCL's most-sighted list: the CVEs most mentioned in posts, scanners and honeypots. Only recent
  CVEs count, since old ones are scanned for all the time.
- the CVE list itself: records rated 9.0 or higher that need no login and no user action. The news
  can be a day or more behind; this isn't. CNAs that mostly file plugins and small web projects
  (QUIET_CNAS) are left out here, and still show up when the news or CIRCL picks one up.

Everything printed is a lead, never evidence: an article or a sighting count sets no exploitation
level. A single product's flaw needs to meet its own bar (CONTRIBUTING.md), which most don't.
"""

from __future__ import annotations

import html
import json
import re
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta
from email.utils import parsedate_to_datetime

from . import cve_watch, fetch

# name -> (feed, host its articles are on; nothing else is opened)
NEWS_FEEDS = {
    "The Hacker News": ("https://feeds.feedburner.com/TheHackersNews", "thehackernews.com"),
    "BleepingComputer": ("https://www.bleepingcomputer.com/feed/", "www.bleepingcomputer.com"),
    "SecurityWeek": ("https://www.securityweek.com/feed/", "www.securityweek.com"),
    "Security Affairs": ("https://securityaffairs.com/feed", "securityaffairs.com"),
}
CIRCL_MOST = ("https://vulnerability.circl.lu/api/stats/vulnerability/most_sighted"
              "?date_from={since}&output=json&limit=40")
RECORD = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{block}xxx/{cve}.json"
QUIET_CNAS = {"wordfence", "patchstack", "wpscan", "vuldb"}
ROUNDUP = 12
RECENT_DAYS = 60         # how old a CVE from CIRCL's list may be
WORKERS = 12
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,10}(?![0-9])", re.I)      # not \d, which takes the digits of every script


def _tag(name: str, text: str) -> str:
    m = re.search(rf"<{name}(?:\s[^>]*)?>(.*?)</{name}>", text, re.S)
    return html.unescape(re.sub(r"<!\[CDATA\[|\]\]>", "", m.group(1))).strip() if m else ""


def feed_items(text: str, since: date, host: str) -> list[dict]:
    """The feed's articles published on or after `since` (or undated) on `host`: {url, title, date}."""
    out = []
    for item in re.findall(r"<item[\s>].*?</item>", text, re.S):
        url = _tag("link", item)
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https" or parts.hostname != host:
            continue
        try:
            day = parsedate_to_datetime(_tag("pubDate", item)).date().isoformat()
        except (TypeError, ValueError):
            day = ""
        if day and day < since.isoformat():
            continue
        out.append({"url": url, "title": _tag("title", item), "date": day})
    return out


def _without(page: str, low: str, tags: tuple[str, ...]) -> str:
    """The page without these elements. Found by searching for words, not with a pattern, which a page made for it could
    keep busy for minutes."""
    cuts = []
    for tag in tags:
        at = 0
        while (a := low.find("<" + tag, at)) >= 0:
            if low[a + len(tag) + 1:a + len(tag) + 2] not in (">", " ", "\n", "\t", "\r", "/"):      # <navigation>
                at = a + 1
                continue
            if (b := low.find(f"</{tag}", a)) < 0:
                break
            cuts.append((a, b))
            at = b
    out, at = [], 0
    for a, b in sorted(cuts):
        if a >= at:
            out.append(page[at:a])
        at = max(at, b)
    return "".join([*out, page[at:]])


def article_text(page: str) -> tuple[str, bool]:
    """(the article's own text, True) where the page marks it up, else (what is left of the page without its menus, False)."""
    page = page[:2_000_000]
    page = page[max(0, page.lower().find("<body")):]
    page = _without(page, page.lower(), ("script", "style", "nav", "aside", "footer"))
    low = page.lower()
    start, body = low.find("<article"), low.find("articlebody")
    end = low.find("</article", start) if start >= 0 else -1
    if body >= 0 and not 0 <= start < body < end:
        end = low.find("<article", body)              # The Hacker News follows its text with cards for other articles
        return page[body:end if end >= 0 else len(page)], True
    return (page[start:end], True) if end >= 0 else (page, False)


def article_cves(page: str) -> list[str]:
    """CVE IDs in the article's own text where it is marked up, else in the whole page."""
    return sorted({c.upper() for c in CVE.findall(article_text(page)[0])})


def from_news(since: date, get=fetch.get_text) -> tuple[dict[str, list[str]], list[str], int]:
    """(CVE -> the sources and article addresses naming it, errors, articles read)."""
    found: dict[str, list[str]] = {}
    errors: list[str] = []
    articles = []
    for name, (feed, host) in NEWS_FEEDS.items():
        try:
            text = get(feed)
        except fetch.FetchError as e:
            errors.append(f"{name}: {e}")
            continue
        if not re.search(r"<item[\s>]", text):
            errors.append(f"{name}: the feed has no articles")
            continue
        articles += [(name, a) for a in feed_items(text, since, host)]

    def one(entry):
        name, a = entry
        try:
            return name, a, article_cves(get(a["url"], retries=1))
        except fetch.FetchError as e:
            return name, a, e

    failed: dict[str, int] = {}
    with ThreadPoolExecutor(WORKERS) as pool:
        for name, a, cves in pool.map(one, articles):
            if isinstance(cves, Exception):
                failed[name] = failed.get(name, 0) + 1
            elif len(cves) <= ROUNDUP:
                for c in cves:
                    found.setdefault(c, []).append(f"{name} {a['url']}")
    errors += [f"{name}: {n} articles could not be read" for name, n in failed.items()]
    return found, errors, len(articles) - sum(failed.values())


def from_circl(since: date, get=fetch.get_json) -> dict[str, int]:
    """CVE -> sightings since `since`, for CIRCL's 40 most-sighted."""
    rows = get(CIRCL_MOST.format(since=since.isoformat()))
    if not isinstance(rows, list):
        raise fetch.FetchError("CIRCL: unexpected reply")
    return {str(r.get("vulnerability", "")).upper(): int(r.get("count") or 0) for r in rows
            if CVE.fullmatch(str(r.get("vulnerability", "")))}


def no_login(vector: str) -> bool:
    """Network reachable, no privileges, no user action, in a CVSS 3 or 4 vector."""
    return all(p in vector.split("/") for p in ("AV:N", "PR:N", "UI:N"))


def critical_no_login(record: dict) -> bool:
    cna = ((record.get("cveMetadata") or {}).get("assignerShortName") or "").lower()
    sev = cve_watch.severity(record)
    return cna not in QUIET_CNAS and (sev["score"] or 0) >= 9 and no_login(sev["vector"])


def ssvc_exploitation(record: dict) -> str:
    """CISA's SSVC exploitation value (none, poc, active), or '' before CISA has assessed it."""
    for adp in (record.get("containers") or {}).get("adp") or []:
        for m in adp.get("metrics") or []:
            other = m.get("other") or {}
            if str(other.get("type", "")).lower() == "ssvc":
                for opt in (other.get("content") or {}).get("options") or []:
                    if "Exploitation" in opt:
                        return str(opt["Exploitation"]).lower()
    return ""


def describe(cve: str, record: dict) -> dict:
    ids, title = cve_watch.identities(record)
    cna = (record.get("containers") or {}).get("cna") or {}
    desc = next((d.get("value", "") for d in cna.get("descriptions") or []
                 if d.get("lang", "en").startswith("en")), "")
    named = next((i for i in ids if i["product"]), None)
    sev = cve_watch.severity(record)
    return {"id": cve, "published": cve_watch._published(record), "score": sev["score"], "vector": sev["vector"],
            "product": f"{named['vendor']} {named['product']}".strip() if named else "",
            "ssvc": ssvc_exploitation(record), "summary": " ".join((title or desc).split())[:110]}


def _record(cve: str, get) -> dict | None:
    _, year, number = cve.split("-")
    try:
        return json.loads(get(RECORD.format(year=year, block=number[:-3], cve=cve), retries=1).decode("utf-8-sig"))
    except (fetch.FetchError, UnicodeDecodeError, json.JSONDecodeError):
        return None


def run(tracked: set[str], candidates: dict, days: int, today: date | None = None, get=fetch.get,
        get_text=fetch.get_text, get_json=fetch.get_json) -> tuple[list[dict], list[str], dict]:
    """(leads, errors, counts). Leads named in the news or sighted come first, then critical records."""
    today = today or date.today()
    since = today - timedelta(days=days)
    news, errors, narticles = from_news(since, get_text)
    try:
        sighted = from_circl(since, get_json)
    except fetch.FetchError as e:
        sighted = {}
        errors.append(f"CIRCL most-sighted list: {e}")
    records, cve_errors = cve_watch.load_records(since, today, get)
    errors += cve_errors

    known = set(tracked) | set(candidates)
    named = {c for c in set(news) | set(sighted) if c not in known}
    with ThreadPoolExecutor(WORKERS) as pool:
        missing = sorted(named - set(records))
        for cve, record in zip(missing, pool.map(lambda c: _record(c, get), missing)):
            if record:
                records[cve] = record

    oldest = (today - timedelta(days=RECENT_DAYS)).isoformat()
    leads = []
    for cve in named | {c for c, r in records.items() if c not in known and critical_no_login(r)}:
        record = records.get(cve)
        if record is None:
            lead = {"id": cve, "published": "", "score": None, "vector": "", "product": "", "ssvc": "",
                    "summary": "no public CVE record yet"}
        else:
            lead = describe(cve, record)
        if cve not in news and lead["published"] and lead["published"] < oldest:
            continue
        lead.update(news=news.get(cve, []), sightings=sighted.get(cve, 0))
        leads.append(lead)
    leads.sort(key=lambda x: (not x["news"], -x["sightings"], -(x["score"] or 0), x["id"]))
    return leads, errors, {"articles": narticles, "sighted": len(sighted), "records": len(records)}
