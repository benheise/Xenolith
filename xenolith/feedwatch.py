"""What is new in the feeds since the last run: the hourly watch (.github/workflows/feeds.yml).

`advisories` and `notable` ask what the last few days brought and print it all again on every run, which suits
the nightly watch. This one remembers. It reads the feeds of catalog/watch_feeds.yaml, the CVE list's delta log, OSV and
the security advisories of the components' GitHub projects, and reports only what it hasn't seen before.

There is no judgement in it. The same feeds and the same memory give the same report, and every line is a lead
for somebody to check against the watchlist's rules (CONTRIBUTING.md). "On an exploited list" names the list; it
is not Xenolith's word that a flaw is exploited, and nothing here writes to the census.

How it decides what to say:

- **An item is new** when its key (the feed's own ID, or its address) hasn't been seen in that feed. A CVE added
  to an item later is new as well: write-ups are often published first and get their CVE IDs days after.
- **A feed's first read is silent.** Everything in it is remembered and nothing is reported.
- **A CVE is told once per kind of news**, and again only when stronger news comes: coverage or an advisory, then exploit
  code, then a text that speaks of exploitation, then a list that reports attacks, then ENISA's list, then CISA KEV.
  Ten articles about one flaw are one line, and so is an advisory without a CVE that comes in twice.
- **Flaws the watchlist already has** are told only when the news is about exploitation or exploit code.
- **Advisories and coverage** count from 7.0 on, unless they speak of exploitation. A flaw without a public record or a
  score is told, because the advisory may be hours ahead of the record.
- **Vendors whose own pages can't be read** (`vendors_by_cve_list` in the list of feeds) are followed by the CVE records they
  file: new ones from 7.0 on are told as a few lines per vendor, whether or not a product is watched.
- **Microsoft's critical flaws** (`critical_by_cve_list`) get a line each from 9.0 on, with or without a login or a click, unless
  another source has told them or Microsoft tags the record as a service that only it runs.
- **A list on which anyone can post** (kind `post`) has a section of its own. Every subject gets one line there, whatever CVE it
  names or doesn't, since a flaw without one is what such a list is read for. Replies and the subjects that `skip` names get none. Nothing in it counts as told, so the vendor's
  advisory still gets its line, and nothing in it counts as exploited.
- **Only what a line shows counts as told.** The CVEs behind "and 9 more" can still be told by their own advisory.
- **Silence is a fault.** A feed that can't be read, or in which nothing is found, keeps its memory, and is named in the
  report when that has lasted a day.

The feeds are other people's text. It is parsed without external entities, cut, stripped of control characters and
printed as code, so that a title can neither ping anybody nor give the runner a command.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
import time
import urllib.parse
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

import yaml

from . import advisories, cve_watch, fetch, notable

# How strong a piece of news is. MINOR: a critical record from the CVE list alone, in nothing that is watched; most are small
# projects. SPOKEN: an article or advisory that speaks of exploitation.
MINOR, COVERAGE, CODE, SPOKEN, REPORTED, LISTED, KEV = 1, 2, 3, 4, 5, 6, 7
KINDS = {"news": COVERAGE, "post": COVERAGE, "advisory": COVERAGE, "exploit": CODE, "reported": REPORTED, "exploited": LISTED, "kev": KEV}
READERS = {"feed", "page", "json", "ndjson"}
CVE = notable.CVE
FLOOR = 7.0
CRITICAL = 9.0
HOLD_HOURS = 12          # how long MINOR lines wait for something better to be posted with
OLD_DAYS = 30            # an article older than this under a new key has only moved
FORGET_DAYS = 90         # a key that has been gone from its feed for this long
STAMP_DAYS = 7           # how often a key's day is renewed: every hour would rewrite the whole memory
SILENT_HOURS = 24        # how long a source may fail before the report says so
LIMIT = 40 << 20         # bytes in one answer
FIELD = 200_000          # characters of one field that are looked at
WAITING = 60             # articles per feed that wait to be opened
LOOKUPS = 400            # CVE records that one source may have looked up in one run
MANY = 40                # CVEs of one advisory that are looked at, the newest; a distribution's kernel update names 1,500
OPENED = 8               # articles opened per feed and run, to look for their CVE IDs; the rest waits for the next
TRIES = 12               # how often an article or a CVE record that can't be read is asked for again
CVE_BATCH = 1200         # records read from the CVE list per run; the rest waits for the next
UNSURE = 0.5             # an article that speaks of exploitation also names flaws that nobody exploits: how much less those count for
SHOWN = 8                # CVEs named in one line
FLOOD, CVE_FLOOD = 25, 200    # lines one source, and the CVE list, may fill in one run: a vendor's quarterly update is no fault
SECONDS = 15 * 60        # the run's own time, well inside the workflow's
WORKERS = 10
IN_THE_WILD = re.compile(
    r"\bin[- ]the[- ]wild\b|\bzero[- ]?day|\b0-?day|\bexploited\b|\bactive(?:ly)? exploit|\bmass[- ]exploit|\bunder (?:active )?(?:attack|exploitation)"
    r"|\b(?:hackers?|attackers?|actors?|criminals?|gangs?|groups?)\s+(?:(?:are|is|was|were|have|has|been|now|observed|seen|caught|actively|began|begin|started?|also)\s+){0,4}"
    r"exploit(?:s|ing)?\b", re.I)
# "could be exploited", "not aware of exploitation in the wild": taken out before the search above. The denial has to be about
# the exploiting itself: "a flaw that could allow code execution is being exploited" says that it is, and so does "known to be
# exploited". The sentences that this has to get right are in tests/test_feedwatch.py.
_DENIED = r"\W+exploit\w*(?:\s+in[- ]the[- ]wild)?"
_ANY = r"(?:\s+(?:any|known|confirmed|public|publicly|active|actively|observed|reported|further|wide|widespread|in[- ]the[- ]wild|customers?|users?|systems?|was|were|been|being)){0,4}"
NOT_SAID = re.compile("|".join((
    r"\bzero[- ]day initiative\b",
    r"\b(?:not\s+(?:\w+\s+)?aware|unaware|no\s+(?:\w+\s+)?(?:evidence|indications?|reports?|signs?|proof|knowledge))\b[^.;:!?<>]{0,80}?" + _DENIED,
    r"\b(?:no|without)" + _ANY + _DENIED,
    r"\b(?:not|never|cannot|\w{1,12}n['\u2019]t)(?:\s+(?:yet|been|be|being|currently|known|to|have|has|had|actively|widely|publicly|is|was|were|appear|seem"
    r"|observed?|seen?|detected|confirmed|received|believed?|think|aware|of|any|active|reports?|evidence|signs?|this|that|it|the|flaw|bug|issue|vulnerability)){0,8}" + _DENIED,
    r"\b(?:could|can|may|might|would|if|likely\s+to|expected\s+to|easy\s+to|possible\s+to)(?:\s+(?:also|then|be|still|easily|potentially|remotely|actively|successfully"
    r"|it|is|was|they|this|the|flaw|vulnerability)){0,5}" + _DENIED,
    r"\bhow\s+(?:is|are|can|could|might)\s+(?:it|they|(?:this|the|these)(?:\s+\w+)?|CVE-[\d-]+)\s+(?:be(?:ing)?\s+)?exploited\b(?=\s*\?)",
    r"\b(?:when|once)\s+(?:successfully\s+)?exploited\b",
    r"\ban?\s+(?:[\w-]+\s+){0,3}(?:attacker|actor|adversary)\s+(?:who|that)\s+(?:has\s+|had\s+)?(?:successfully\s+)?exploit\w*",
    r"\b(?:attackers?|hackers?|actors?)\s+(?:successfully\s+)?exploiting\s+(?:this|the|these|such)\s+(?:\w+\s+){0,3}(?:could|can|may|might)\b")), re.I)
# CIRCL's names for whose list a row comes from, and what the list's word is worth: ENISA and CISA confirm, the others report.
CIRCL_ORIGINS = {
    "405284c2-e461-4670-8979-7fd2c9755a60": ("CISA KEV", KEV),
    "cce329bf-df49-4c6e-a027-80be2e6483bd": ("ENISA's exploited list", LISTED),
    "1a89b78e-f703-45f3-bb86-59eb712668bd": ("CIRCL", REPORTED),
    "c8fb6bf1-f81f-4cb8-95b1-eadbb3b54ee8": ("Shadowserver's honeypots", REPORTED),
    "caeb2787-0d58-4236-9039-7c86c3e566f3": ("Previdian", REPORTED),
    "fc16d4f5-594d-5807-9bf1-71af4407c589": ("SiberKapan", REPORTED),
}


@dataclass
class Item:
    key: str
    title: str = ""
    url: str = ""
    day: str = ""                       # YYYY-MM-DD, or "" when the feed doesn't say
    text: str = ""
    cves: list[str] = field(default_factory=list)
    kind: int | None = None             # when a row's own origin decides, not its feed
    source: str = ""
    component: str = ""
    severity: str = ""                  # the publisher's own word, for an advisory without a score
    page: list[str] = field(default_factory=list)      # the CVEs that only the opened article names
    wild: bool | None = None            # whether it speaks of exploitation, when that was read earlier
    told: bool = False                  # it was judged by its feed entry, and its article is still to be opened
    named: bool = False                 # that entry named CVEs itself


@dataclass
class Lead:
    kind: int
    cves: list[str]
    title: str
    links: list[tuple[str, str]]        # (source, address)
    components: list[str]
    more: int = 0                       # CVEs that the line only counts
    post: bool = False                  # from a list on which anyone can post


def cves_in(text: str) -> list[str]:
    return sorted({c.upper() for c in CVE.findall(text or "")})


def speaks_of_exploitation(text: str) -> bool:
    return bool(IN_THE_WILD.search(NOT_SAID.sub(" ", text or "")))


# ---- the catalog of feeds ----

def load(path: Path) -> list[dict]:
    """The feeds, checked: a typing error must fail the pull request, not a run at night."""
    feeds = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("feeds") or []
    ids: set[str] = set()
    known = {"id", "name", "url", "kind", "reader", "components", "pattern", "link", "list", "key", "title", "day", "cve",
             "origin", "every", "article", "only", "body", "days_back", "empty", "home", "skip"}
    for f in feeds:
        who = f"watch_feeds.yaml: {f.get('id')}"
        if bad := set(f) - known:
            raise ValueError(f"{who}: unknown {', '.join(sorted(bad))}")
        if not re.fullmatch(r"[a-z0-9-]+", str(f.get("id") or "")) or f["id"] in ids:
            raise ValueError(f"{who}: the id is missing, not a slug, or used twice")
        ids.add(f["id"])
        if not f.get("name") or not str(f.get("url", "")).startswith("https://"):
            raise ValueError(f"{who}: needs a name and an https address")
        if f.get("kind") not in KINDS or f.setdefault("reader", "feed") not in READERS:
            raise ValueError(f"{who}: unknown kind or reader")
        if f["reader"] == "page" and re.compile(f.get("pattern") or "").groups < 1:
            raise ValueError(f"{who}: a page needs a pattern with a group")
        if f["reader"] in ("json", "ndjson") and not f.get("key"):
            raise ValueError(f"{who}: needs a key")
        if f.get("skip") and (f["kind"] != "post" or not re.compile(f["skip"])):
            raise ValueError(f"{who}: `skip` is for posts")
        if f.get("only") not in (None, "exploited", "cve"):
            raise ValueError(f"{who}: `only` can be `exploited` or `cve`")
    return feeds


def load_vendors(path: Path) -> dict[str, str]:
    """{CNA: name} of the vendors whose own pages can't be read, so that the CVE list has to bring their news."""
    found = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("vendors_by_cve_list") or {}
    if not isinstance(found, dict) or not all(isinstance(k, str) and isinstance(v, str) and v for k, v in found.items()):
        raise ValueError(f"{path}: vendors_by_cve_list needs `short name of the CNA: name of the vendor`")
    return {k.lower(): v for k, v in found.items()}


def load_critical(path: Path) -> set[str]:
    """The CNAs whose critical flaws get a line each, unless they are in a service that only the vendor runs."""
    found = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("critical_by_cve_list") or []
    if not isinstance(found, list) or not all(isinstance(k, str) and k for k in found):
        raise ValueError(f"{path}: critical_by_cve_list needs a list of CNAs' short names")
    return {k.lower() for k in found}


def hosted_only(record: dict) -> bool:
    """Whether the vendor says that the flaw is in a service nobody else runs, such as Exchange Online."""
    tags = ((record.get("containers") or {}).get("cna") or {}).get("tags")
    return isinstance(tags, list) and "exclusively-hosted-service" in tags


# ---- readers: an answer's body -> its items ----

def _plain(text: str) -> str:
    return " ".join(html.unescape(re.sub(r"<[^<>]*>", " ", html.unescape((text or "")[:FIELD]))).split())


def _day(text) -> str:
    """The day in any of the forms the feeds use, or "" (an odd date costs the date, not the item)."""
    if isinstance(text, (int, float)):
        try:
            return datetime.fromtimestamp(text, timezone.utc).date().isoformat()
        except (OverflowError, OSError, ValueError):
            return ""
    text = str(text or "").strip()
    if m := re.match(r"(\d{4})[-/](\d\d)[-/](\d\d)", text):
        try:
            return date(*map(int, m.groups())).isoformat()
        except ValueError:
            return ""
    if m := re.match(r"(\d{1,2}) ([A-Z][a-z]{2})[a-z]* (\d{4})$", text):
        text = " ".join(m.groups()) + " 00:00:00 +0000"
    try:
        return parsedate_to_datetime(text).date().isoformat()
    except (TypeError, ValueError, IndexError):
        return ""


def _name(el) -> str:
    return el.tag.rsplit("}", 1)[-1].lower() if isinstance(el.tag, str) else ""


def read_feed(body: bytes, f: dict) -> list[Item]:
    """RSS 0.9 to 2.0 and Atom."""
    # An internal entity can swell to gigabytes, and no feed needs one. Expat reads UTF-16 as well, in which the
    # search below would miss it.
    if b"\0" in body[:4096] or re.search(rb"<!ENTITY", body, re.I):
        raise ValueError("the feed declares entities, or isn't UTF-8")
    out = []
    todo = [ET.fromstring(body.strip())]
    while todo:
        el = todo.pop()
        if _name(el) not in ("item", "entry"):       # what is inside an item is part of it, items included
            todo += reversed(el)
            continue
        got: dict[str, str] = {}
        links: list[tuple[str, str]] = []
        for child in el:
            name = _name(child)
            text = "".join(child.itertext()).strip()[:FIELD]
            if name == "link":
                links.append((child.get("rel") or "alternate", child.get("href") or text))
            elif text and name not in got:
                got[name] = text
        url = next((u for rel, u in links if rel == "alternate" and u), links[0][1] if links else "")
        about = next((v for k, v in el.attrib.items() if k.endswith("}about")), "")
        try:
            url = urllib.parse.urljoin(f["url"], url or about) if url or about else f.get("link") or f["url"]
            urllib.parse.urlsplit(url)
        except ValueError:                           # an address that isn't one costs the link, not the feed
            url = ""
        words = " ".join(v for k, v in got.items() if k in ("description", "summary", "content", "encoded", "category"))
        title = _plain(got.get("title", ""))
        key = got.get("guid") or got.get("id") or about or url or title
        if key:
            out.append(Item(key, title, url, _day(got.get("pubdate") or got.get("published") or got.get("date") or got.get("updated")),
                            _plain(words), cves_in(f"{title} {words} {url}")))
    return out


def read_page(body: bytes, f: dict) -> list[Item]:
    """A list on a page: the pattern's first group is the key, a named group `title` the title. A key that holds more than
    the address needs, such as the day of the last change, has the address's part in a group `path`."""
    out: dict[str, Item] = {}
    for m in re.finditer(f["pattern"], body.decode("utf-8", errors="replace")):
        key = html.unescape(m.group(1))
        title = _plain(m.groupdict().get("title") or "") or key
        url = f["link"].replace("{key}", key).replace("{path}", html.unescape(m.groupdict().get("path") or "")) if f.get("link") else f["url"]
        out.setdefault(key, Item(key, title, url, "", "", cves_in(f"{key} {title}")))
    return list(out.values())


def _dig(doc, path: str):
    for part in filter(None, str(path or "").split(".")):
        doc = doc.get(part) if isinstance(doc, dict) else doc[int(part)] if isinstance(doc, list) and part.isdigit() and int(part) < len(doc) else None
    return doc


HASHTAG = re.compile(r"#CVE((?:19|20)\d{2})(\d{4,7})\b")          # a hashtag can't hold a hyphen


def read_json(body: bytes, f: dict) -> list[Item]:
    """A JSON list (or an object whose values are the rows; `_key` is then the name). `ndjson` has a row per line."""
    text = body.decode("utf-8-sig")
    doc = [json.loads(line) for line in text.splitlines() if line.strip()] if f["reader"] == "ndjson" else json.loads(text)
    rows = _dig(doc, f.get("list", ""))
    if not isinstance(rows, (list, dict)):
        raise ValueError("the answer has no such list: the source has changed, or says what is wrong with it")
    if isinstance(rows, dict):
        rows = [{**v, "_key": k} for k, v in rows.items() if isinstance(v, dict)]
    out = []
    for r in rows:
        key = str(_dig(r, f["key"]) or "")
        if not key:
            continue
        said = _dig(r, f["cve"]) if f.get("cve") else r
        parts = {m: str(_dig(r, m) or "") for m in re.findall(r"\{([\w.]+)\}", f.get("link") or "")}
        link = re.sub(r"\{([\w.]+)\}", lambda m: urllib.parse.quote(parts[m.group(1)], safe=":/?=&%"), f.get("link") or f["url"]) if all(parts.values()) else f.get("home", "")
        item = Item(key, _plain(str(_dig(r, f.get("title", "")) or "")) if f.get("title") else "", link, _day(_dig(r, f["day"])) if f.get("day") else "",
                    "", cves_in(HASHTAG.sub(r"CVE-\1-\2", json.dumps(said))))
        if f.get("origin"):
            who = str(_dig(r, f["origin"]) or "")
            item.source, item.kind = CIRCL_ORIGINS.get(who, ("a list CIRCL added", REPORTED))
            item.key = f"{key} {who}"
        out.append(item)
    return out


def read_csaf(item: Item, body: str) -> None:
    """What a CSAF advisory says about itself. Its CVEs are the entry's own: however many, and also in another advisory."""
    doc = json.loads(body)
    day = _day(_dig(doc, "document.tracking.initial_release_date"))
    if not day:
        raise ValueError("not a CSAF advisory")                       # so it is asked for again
    item.cves = sorted({*item.cves, *cves_in(json.dumps([v.get("cve") for v in doc.get("vulnerabilities") or [] if isinstance(v, dict)]))})
    if item.title in item.key:
        item.title = _plain(str(_dig(doc, "document.title") or "")) or item.title
    # Its list gave nothing to judge it by, so it is judged now, by its age as well, however long it has waited.
    item.day, item.told = item.day or day, False


def read(body: bytes, f: dict) -> list[Item]:
    items = {"feed": read_feed, "page": read_page, "json": read_json, "ndjson": read_json}[f["reader"]](body, f)
    if not items and not f.get("empty"):
        raise ValueError("nothing found in the answer: the feed has changed, or is empty")
    return items


# ---- the memory ----

def empty_state() -> dict:
    return {"version": 2, "sources": {}, "cves": {}}


def load_state(path: Path | None) -> dict:
    """The memory of the last run. A file that is there and can't be read is an error: starting again would silently
    skip whatever came in between."""
    if path is None or not path.exists():
        return empty_state()
    state = json.loads(path.read_text(encoding="utf-8"))
    if state.get("version") == 1:                  # the first day's version counted the kinds of news otherwise
        state["cves"] = {c: {1: COVERAGE, 2: CODE, 3: REPORTED, 4: LISTED, 5: KEV}[k] for c, k in state["cves"].items()}
        state["version"] = 2
    if state.get("version") != 2:
        raise ValueError(f"{path}: not a state file of this version")
    return state


def _token(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:12]


def remember(mem: dict, items: list[Item], today: date) -> list[tuple[Item, list[str] | None]]:
    """The items that are new, each with None, or known ones with the CVEs they have gained. Updates the memory."""
    seen: dict[str, int] = mem.setdefault("seen", {})
    first, now = "ok" not in mem, today.toordinal()
    mem["overflow"] = not first and len(items) >= 5 and not any(_token(i.key) in seen for i in items)
    new = []
    for item in items:
        t = _token(item.key)
        tokens = {_token(f"{item.key} {c}"): c for c in item.cves}
        if t not in seen:
            new.append((item, None))
        elif gained := [c for k, c in tokens.items() if k not in seen]:
            new.append((item, gained))
        for k in (t, *tokens):
            if now - seen.get(k, 0) >= STAMP_DAYS:
                seen[k] = now
    for k in [k for k, d in seen.items() if now - d > FORGET_DAYS]:
        del seen[k]
    return [] if first else new


# ---- the run ----

def _due(f: dict, mem: dict, now: datetime) -> bool:
    if f.get("every", 1) <= 1 or "ok" not in mem or mem.get("failing"):
        return True
    return now - datetime.fromisoformat(mem["ok"]) >= timedelta(hours=f["every"] - 0.5)


SHAPE = ("url", "reader", "pattern", "list", "key", "origin")      # what decides an item's key


REPLY = re.compile(r"(?:\[[\w -]{1,30}\] *)?(?:re|aw|fwd?)(?:\[\d+\])? *:", re.I)
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def addresses(f: dict, mem: dict, now: datetime) -> list[str]:
    """The feed's address for this run. A window reaches back over the time since the last answer. A list kept by the
    quarter or by the month has two in its first days: seclists turns its page hours after midnight UTC."""
    ok = datetime.fromisoformat(mem["ok"]) if "ok" in mem else now
    back = min(max(f.get("days_back", 3), (now - ok).days + 2 if "ok" in mem else 0), 30)
    url = f["url"].replace("{since}", (now.date() - timedelta(days=back)).isoformat()).replace("{days}", str(back))
    days = sorted({ok, *(now - timedelta(days=n) for n in (2, *range(28, min((now - ok).days, 366), 28))), now})
    return list(dict.fromkeys(url.replace("{quarter}", f"{d.year}/q{(d.month + 2) // 3}").replace("{month}", f"{d.year}/{MONTHS[d.month - 1]}") for d in days))


def _read_one(f: dict, mem: dict, now: datetime, get) -> tuple[list[Item] | None, dict, str]:
    """(items or None when nothing has changed, the answer's validators, what went wrong)."""
    urls = addresses(f, mem, now)
    # The validators belong to the reading, too: a changed pattern has to see the page again.
    how = _token(urls[-1] + json.dumps(f, sort_keys=True))
    marks = mem.get("marks") or {}
    marks = marks if marks.get("how") == how and len(urls) == 1 else {}
    out, tags = [], {}
    try:
        for n, url in enumerate(urls):
            try:
                body, tags = get(url, marks, limit=LIMIT, data=json.dumps(f["body"]).encode() if f.get("body") else None)
            except fetch.FetchError as e:
                if n and n == len(urls) - 1 and e.code == 404:      # the page of the new quarter or month isn't there yet
                    continue
                raise
            if body is None:
                return None, marks, ""
            items = read(body, {**f, "url": url, "link": (f.get("link") or "").replace("{url}", url)})
            if "{quarter}" in f["url"] or "{month}" in f["url"]:            # its numbers start again
                for i in items:
                    i.key = f"{url} {i.key}"
            out += items
        return out, {**tags, "how": how} if len(urls) == 1 else {}, ""
    except Exception as e:  # noqa: BLE001 - one odd feed must cost only itself
        return None, marks, f"{type(e).__name__}: {e}"


class Patience:
    """A way to ask one service many things that gives up on it: after `strikes` failures in a row, or when its time is up."""

    def __init__(self, ask, until: float, strikes: int = 5, **how):
        self.ask, self.until, self.strikes, self.how, self.failed = ask, until, strikes, how, 0

    def __call__(self, *args, **kw):
        if self.failed >= self.strikes or time.monotonic() > self.until:
            raise fetch.FetchError("not asked: it stopped answering, or the run's time was up")
        try:
            got = self.ask(*args, **{**kw, **self.how})
        except fetch.FetchError as e:
            self.failed = 0 if e.code in (404, 410) else self.failed + 1
            raise
        self.failed = 0
        return got


def usable(cve: str, record: dict) -> None:
    """Raises on a record in which something isn't of the kind that the watch goes by."""
    (record.get("cveMetadata") or {}).get("state")
    cve_watch.severity(record), notable.describe(cve, record), notable.critical_no_login(record), cve_watch.identities(record)


def github_projects(components) -> dict[str, list[str]]:
    """{owner/repository: components} for the components that name a GitHub project."""
    out: dict[str, list[str]] = {}
    for c in components:
        for url in (c.upstream, c.security_page):
            if m := re.match(r"https://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?(?:/|$)", url or ""):
                who = out.setdefault("/".join(m.groups()), [])
                if c.id not in who:
                    who.append(c.id)
    return out


def github_items(body: bytes, _f: dict) -> list[Item]:
    out = []
    for a in json.loads(body):
        if a.get("state") == "published" or a.get("published_at"):
            out.append(Item(a["ghsa_id"], a.get("summary") or "", a.get("html_url") or "", _day(a.get("published_at")), "",
                            [a["cve_id"].upper()] if a.get("cve_id") else [], severity=str(a.get("severity") or "").upper()))
    return out


class Watch:
    def __init__(self, cat, candidates: dict, state: dict, now: datetime, *, days: int | None = None, get=fetch.get_if_new,
                 get_record=fetch.get, post=fetch.post_json):
        self.cat, self.candidates, self.state, self.now, self.today = cat, candidates, state, now, now.date()
        self.days = days                # a trial: report what the last days brought, as if it were new
        self.until = time.monotonic() + SECONDS
        self.get = get
        self.get_record = Patience(get_record, self.until, 10, timeout=30, retries=1)
        self.post = Patience(post, min(self.until, time.monotonic() + 12 * 60), 5, timeout=20, retries=1)
        self.tracked = set(cat.reviewed)
        self.vendors: dict[str, str] = {}       # CNA -> vendor, for those that only the CVE list can be asked about
        self.critical: set[str] = set()         # CNAs whose critical flaws get a line each
        self.leads: list[Lead] = []
        self.failed: dict[str, str] = {}
        self.told_off: list[str] = []
        self.counts = {"sources": 0, "unchanged": 0, "items": 0, "new": 0, "muted": 0}
        self.log: list[str] = []
        self._records: dict[str, dict | None] = {}
        self._unread: set[str] = set()          # CVEs whose record is there, or may be, and couldn't be read
        self.lines: dict[str, int] = {}         # per source: how many leads it has given,
        self.lookups: dict[str, int] = {}       # and how many records were looked up for it
        self.over: dict[str, int] = {}          # entries of a source that is past its limits
        self.twins: set[str] = set()            # names that two feeds share

    # -- bookkeeping

    def _mem(self, source: str) -> dict:
        return self.state["sources"].setdefault(source, {})

    def _ok(self, mem: dict) -> None:
        mem["ok"] = self.now.isoformat(timespec="minutes")
        mem.pop("failing", None)
        mem.pop("told", None)

    def _fail(self, source: str, name: str, why: str) -> None:
        mem = self._mem(source)
        self.failed[source] = why[:300]
        since = mem.setdefault("failing", self.now.isoformat(timespec="minutes"))
        if not mem.get("told") and self.now - datetime.fromisoformat(since) >= timedelta(hours=SILENT_HOURS):
            mem["told"] = True
            self.told_off.append(f"{name} [{source}] has not been read since {since[:16].replace('T', ' ')} UTC ({why[:160]})")

    def look(self, text: str) -> None:
        self.told_off.append(text)

    def _news(self, mem: dict, items: list[Item]) -> list[tuple[Item, list[str] | None]]:
        new = remember(mem, items, self.today)
        if self.days is not None:
            since = (self.today - timedelta(days=self.days)).isoformat()
            new = [(i, None) for i in items if i.day >= since]
        return new

    # -- what is worth a line

    def record(self, cve: str) -> dict | None:
        if cve not in self._records:
            _, year, number = cve.split("-")
            self._records[cve] = None
            try:
                r = json.loads(self.get_record(notable.RECORD.format(year=year, block=number[:-3], cve=cve)).decode("utf-8-sig"))
                usable(cve, r)
                self._records[cve] = r
            except Exception as e:  # noqa: BLE001 - a malformed record is one that couldn't be read
                if getattr(e, "code", None) != 404:
                    self._unread.add(cve)
        return self._records[cve]

    def score(self, cve: str) -> float | None:
        r = self.record(cve)
        return cve_watch.severity(r)["score"] if r else None

    def rejected(self, cve: str) -> bool:
        r = self.record(cve)
        return bool(r) and (r.get("cveMetadata") or {}).get("state") == "REJECTED"

    def look_up(self, source: str, cves: list[str]) -> None:
        cves = [c for c in cves if c not in self._records]
        self.lookups[source] = self.lookups.get(source, 0) + len(cves)
        with ThreadPoolExecutor(WORKERS) as pool:
            list(pool.map(self.record, cves))

    def stronger(self, cves: list[str], kind: float) -> list[str]:
        return [c for c in cves if self.state["cves"].get(c, 0) < kind]

    @staticmethod
    def most(source: str) -> int:
        return CVE_FLOOD if source.startswith("CVE list") else FLOOD

    def beyond(self, source: str, title: str, cves: list[str], url: str) -> None:
        """What a source brings past its lines or its lookups is only in the log. It doesn't count as told, so that other
        sources can still bring it."""
        self.over[source] = self.over.get(source, 0) + 1
        if self.over[source] <= 500:
            self.log.append(f"beyond the limits of {source}: {title[:200]} {' '.join(cves[:20])} {url[:300]}")

    def subject(self, f: dict, item: Item) -> str | None:
        """What an advisory without a CVE can be known by in another source. GitHub's has a number of GitHub's, which OSV uses
        as well, and two feeds of one list have the same subjects. (Titles alone don't do: Apereo gives several one title.)"""
        if m := re.search(r"GHSA(?:-[a-z0-9]{4}){3}", item.key, re.I):
            return _token(m.group(0).upper())
        if f["name"] in self.twins or f["kind"] == "post":
            return _token(f"{f['name']} {re.sub(r'^(?:re|fwd?): *', '', item.title.lower())}")
        return None

    def tell_nameless(self, f: dict, item: Item, kind: int, source: str, comps) -> None:
        """A line for an advisory without a CVE, once, whichever source brings it first."""
        titles, now, subject = self.state.setdefault("titles", {}), self.today.toordinal(), self.subject(f, item)
        for k in [k for k, d in titles.items() if now - d > FORGET_DAYS]:
            del titles[k]
        if subject in titles:
            self.mute()
        elif self.tell(kind, [], item.title, source, item.url, comps) and subject:
            titles[subject] = now

    def tell(self, kind: int, cves: list[str], title: str, source: str, url: str, components=(), unsure=()) -> bool:
        """A line in the report, unless the source has had all of its lines. The CVEs that it names, the highest first, count
        as told; those it only counts don't. The `unsure` count for a little less, so that surer news can still follow."""
        if self.lines.get(source, 0) >= self.most(source):
            self.beyond(source, title, cves, url)
            return False
        self.lines[source] = self.lines.get(source, 0) + 1
        cves = sorted(cves, key=lambda c: (c not in self.tracked and c not in self.candidates, -(self.score(c) or FLOOR), c))
        shown = cves[:SHOWN]
        for c in shown:
            self.state["cves"][c] = max(kind - UNSURE if c in unsure else kind, self.state["cves"].get(c, 0))
        self.leads.append(Lead(kind, shown, title, [(source, url)], list(components), len(cves) - len(shown)))
        return True

    def judge_post(self, f: dict, item: Item, gained: list[str] | None) -> None:
        """One line per subject. The list's index has no dates and comes second, so what the feed says of a subject stands."""
        old = item.day and item.day < (self.today - timedelta(days=OLD_DAYS)).isoformat()
        if gained is not None or (f.get("skip") and re.search(f["skip"], item.title)):
            return self.mute()
        titles, subject = self.state.setdefault("titles", {}), self.subject(f, item)
        if REPLY.match(item.title) or subject in titles:    # an answer, or the same message from the list's other feed, or posted twice
            self.log.append(f"{f['id']}: a reply, or a subject that has had its line: {item.title[:200]} {item.url[:300]}")
            return self.mute()
        titles[subject] = self.today.toordinal()
        if old:
            return self.mute()
        if self.lines.get(f["name"], 0) >= self.most(f["name"]):
            return self.beyond(f["name"], item.title, item.cves, item.url)
        self.lines[f["name"]] = self.lines.get(f["name"], 0) + 1
        cves = sorted(item.cves, key=lambda c: (c not in self.tracked and c not in self.candidates, c))
        self.leads.append(Lead(COVERAGE, cves[:SHOWN], item.title, [(f["name"], item.url)], [], len(cves[SHOWN:]), post=True))

    def spoken(self, item: Item) -> bool:
        if item.wild is None:
            item.wild = speaks_of_exploitation(f"{item.title}. {item.text}")
        return item.wild

    def strength(self, f: dict, item: Item) -> int:
        kind = item.kind or KINDS[f["kind"]]
        return SPOKEN if kind == COVERAGE and f["kind"] != "post" and self.spoken(item) else kind

    def judge(self, f: dict, item: Item, gained: list[str] | None) -> None:
        if f["kind"] == "post":
            return self.judge_post(f, item, gained)
        kind = self.strength(f, item)
        source = item.source or f["name"]
        comps = [item.component] if item.component else f.get("components") or []
        wild = kind == SPOKEN
        cves = item.cves if gained is None else gained
        if f["kind"] == "news" and len(cves) > notable.ROUNDUP:
            return self.mute()
        # What the page adds is less sure than what the feed says, and never costs the feed's own CVEs their line.
        more = [c for c in item.page if c not in cves]
        if len(more) > notable.ROUNDUP and f["kind"] == "news":
            more = []
        if len(more) > MANY:                                 # an advisory is about all of them, a kernel update about 1,500
            self.log.append(f"{f['id']}: of {len(more)} CVEs only the newest {MANY} looked at: {item.url}")
            more = sorted(more, key=lambda c: [-int(n) for n in c.split("-")[1:]])[:MANY]
        unsure = set(more) if wild and (cves or item.named or len(more) > 1) else set()
        cves = [*cves, *more]
        if kind in (COVERAGE, SPOKEN) and not item.told and gained is None and item.day and item.day < (self.today - timedelta(days=OLD_DAYS)).isoformat():
            return self.mute()
        if (f.get("only") == "exploited" and not wild) or (f.get("only") == "cve" and not cves):
            return self.mute()
        if self.lookups.get(source, 0) >= LOOKUPS:
            return self.beyond(source, item.title, cves, item.url)
        if kind in (COVERAGE, SPOKEN):
            if not cves:
                if (gained is None and not item.told and item.severity not in ("LOW", "MODERATE", "MEDIUM")
                        and (comps or speaks_of_exploitation(item.title))):
                    self.tell_nameless(f, item, kind, source, comps)
                else:
                    self.mute()
                return
            fresh = cves if wild else [c for c in cves if c not in self.tracked]
            cves = [c for c in fresh if self.stronger([c], kind - UNSURE if c in unsure else kind)]
            if not cves:
                return self.also(fresh, source, item.url)
            self.look_up(source, cves)
            cves = [c for c in cves if not self.rejected(c)]
            if not wild:
                unscored = 0 if item.severity in ("LOW", "MODERATE", "MEDIUM") else FLOOR      # the publisher's word stands in for a score
                cves = [c for c in cves if (self.score(c) or unscored) >= FLOOR]
            if not cves:
                return self.mute()
        else:
            fresh = cves
            cves = self.stronger(cves, kind)
            if not cves:
                return self.also(fresh, source, item.url)
            if kind in (CODE, REPORTED):
                # Exploit code and honeypot hits name old and small things by the dozen.
                cves = [c for c in cves if c in self.tracked or c in self.candidates or self.matters(c)]
                if not cves:
                    return self.mute()
        self.tell(kind, cves, item.title, source, item.url, comps, unsure)

    def matters(self, cve: str) -> bool:
        if int(cve.split("-")[1]) < self.today.year - 1 or self.rejected(cve):
            return False
        r = self.record(cve)
        if r is None:
            return True
        cna = ((r.get("cveMetadata") or {}).get("assignerShortName") or "").lower()
        return cna not in notable.QUIET_CNAS and (cve_watch.severity(r)["score"] or FLOOR) >= FLOOR

    def judge_all(self, news) -> None:
        """The strongest first, so that a flaw's first line is the one that matters and the rest become links on it. Of
        two alike the one that names its CVEs itself, not only on its page, comes first."""
        for f, i, g in sorted(news, key=lambda n: (-self.strength(n[0], n[1]), not n[1].cves)):
            try:
                self.judge(f, i, g)
            except Exception as e:  # noqa: BLE001 - an entry that trips the rules must not cost the others their line
                self.look(f"{f['name']}: an entry could not be judged ({type(e).__name__}): {i.title[:120]} {i.url[:200]}")

    def mute(self) -> None:
        self.counts["muted"] += 1

    def also(self, cves: list[str], source: str, url: str) -> None:
        """Another source for a flaw that this very run tells: a second link, not a second line."""
        for lead in self.leads:
            if set(cves) & set(lead.cves) and not lead.post:
                if source not in [s for s, _ in lead.links]:
                    lead.links.append((source, url))
                return
        self.mute()

    # -- the sources

    def feeds(self, feeds: list[dict]) -> None:
        names = [f["name"] for f in feeds]
        self.twins = {n for n in names if names.count(n) > 1}
        due = [f for f in feeds if self.days is not None or _due(f, self._mem(f["id"]), self.now)]
        by_host: dict[str, list[dict]] = {}
        for f in due:
            self._mem(f["id"])                     # the threads below only read the memory
            by_host.setdefault(urllib.parse.urlsplit(f["url"]).hostname or "", []).append(f)

        def host(group: list[dict]):               # a site is asked one thing at a time
            out = []
            for n, f in enumerate(group):
                if n:
                    time.sleep(1)
                if time.monotonic() > self.until - SECONDS / 2:
                    out.append((f, (None, {}, "not asked: the run's time for the feeds was up")))
                    continue
                out.append((f, _read_one(f, {} if self.days is not None else self._mem(f["id"]), self.now, self.get)))
            return out

        with ThreadPoolExecutor(WORKERS) as pool:
            answers = {f["id"]: got for group in pool.map(host, by_host.values()) for f, got in group}
        news = []
        for f in due:                              # in the catalog's order, whichever answered first
            try:
                self._take(f, *answers[f["id"]], feeds, answers, news)
            except Exception as e:  # noqa: BLE001 - one odd feed must cost only itself
                self._fail(f["id"], f["name"], f"{type(e).__name__}: {e}")
        self._open_articles(news)
        self.judge_all(news)

    def _take(self, f: dict, items, marks: dict, why: str, feeds, answers, into: list) -> None:
        """Compare one feed's answer with its memory; what is new goes `into` the list to be judged."""
        mem = self._mem(f["id"])
        self.counts["sources"] += 1
        if why:
            self._fail(f["id"], f["name"], why)
            self.log.append(f"{f['id']}: FAILED {why}")
            return
        mem["marks"] = marks
        if items is None:
            self.counts["unchanged"] += 1
            self._ok(mem)
            self.log.append(f"{f['id']}: unchanged")
            into += [(f, i, None) for i in self._waiting(mem)]
            return
        shape = _token(json.dumps([f.get(k) for k in SHAPE]))
        if mem.get("shape", shape) != shape:
            mem.pop("ok", None)
            mem.pop("seen", None)
            self.look(f"{f['name']}: its entry in watch_feeds.yaml reads other keys now, so all {len(items)} items were taken as known")
        mem["shape"] = shape
        first = "ok" not in mem
        new = self._news(mem, items)
        twin = next((g["id"] for g in feeds if g["name"] == f["name"] and g["id"] != f["id"]), None)      # it holds what this one has lost
        if mem.pop("overflow", False) and not f.get("empty") and self.days is None and (twin not in answers or answers[twin][2] or answers[twin][0] == []):
            if f["reader"] == "feed":
                self.look(f"{f['name']}: nothing in it was there an hour ago, so something may have come and gone in between")
            else:
                self.look(f"{f['name']}: every item has another key than before, which a changed page explains better than news; all {len(items)} were taken as known")
                new = []
        self._ok(mem)
        # What an exploited list held before the watch began isn't news from another list either. Exploit code says less: a flaw
        # that has some can still make news.
        if first and self.days is None:
            for i in items:
                if (kind := i.kind or KINDS[f["kind"]]) >= REPORTED:
                    for c in i.cves:
                        self.state["cves"][c] = max(kind, self.state["cves"].get(c, 0))
        self.counts["items"] += len(items)
        self.counts["new"] += len(new)
        self.log.append(f"{f['id']}: {len(items)} items, {sum(bool(i.cves) for i in items)} with a CVE, {len(new)} new, newest {max((i.day for i in items), default='') or '?'}"
                        + (", first read" if first else ""))
        into += [(f, i, g) for i, g in new] + [(f, i, None) for i in self._waiting(mem)]

    def _waiting(self, mem: dict) -> list[Item]:
        """The articles that earlier runs didn't get to, or that didn't answer, the oldest first."""
        return [Item(**i, told=True) for i in mem.get("articles", [])]

    def _open_articles(self, news) -> None:
        """A new article is opened, on the feed's own site, to look for its CVE IDs: few feeds name them all. One that can't
        be opened now is judged by its feed entry, and what its page adds is judged when it has been read."""
        todo: dict[str, list[tuple[dict, Item]]] = {}
        for f, i, g in news:
            parts = urllib.parse.urlsplit(i.url)
            if f.get("article") and g is None and parts.scheme == "https" and parts.hostname == f["article"]:
                todo.setdefault(f["id"], []).append((f, i))
        for group in todo.values():                          # those that have waited come first,
            group.sort(key=lambda x: not x[1].told)

        def one(feed):                                       # but after the others when they have failed before
            refused, tried = 0, self.state["sources"][feed].get("tries", {})
            for n, (f, item) in enumerate(sorted(todo[feed], key=lambda x: tried.get(x[1].url, 0))):
                if n >= OPENED or refused == 3 or time.monotonic() > self.until - SECONDS / 3:
                    return
                if n:
                    time.sleep(1)
                try:
                    body, _ = self.get(item.url, {}, limit=LIMIT, data=None)
                    page = (body or b"").decode("utf-8-sig", errors="replace")
                    if item.url.endswith(".json"):          # a CSAF file, which says in fields what a page says in prose
                        read_csaf(item, page)
                        read.add(id(item))
                        refused = 0
                        if not item.cves:
                            self.log.append(f"{f['id']}: no CVE in {item.title}, {item.url}")
                        continue
                    text, marked = notable.article_text(page)
                    found = cves_in(text)
                    # A page that doesn't mark its text up has other articles' CVEs around it.
                    if marked:
                        item.page = found
                    elif not (item.cves or item.named):
                        item.page, around[id(item)] = found, found
                    read.add(id(item))
                    refused = 0
                    if not found:
                        self.log.append(f"{f['id']}: no CVE in {item.url}")
                except Exception as e:  # noqa: BLE001 - the feed entry still stands
                    failed[id(item)] = str(e)
                    refused += getattr(e, "code", None) not in (404, 410)        # those say something about the page, not the site

        read: set[int] = set()
        failed: dict[int, str] = {}
        around: dict[int, list[str]] = {}
        for feed in todo:
            self._mem(feed)                        # the threads only read the memory
        with ThreadPoolExecutor(WORKERS) as pool:
            list(pool.map(one, list(todo)))
        for feed, group in todo.items():
            mem = self._mem(feed)
            # A CVE that stands on two pages of a site that doesn't mark its text up is in the banner or the list of latest posts.
            pages = [(i, around[id(i)]) for _, i in group if id(i) in around]
            before = mem.get("around", [])
            for i, found in pages:
                i.page = [c for c in found if c not in before and sum(c in other for _, other in pages) == 1]
            if pages:
                mem["around"] = [*before, *sorted({c for _, found in pages for c in found} - set(before))][-200:]
            tries, wait, count, lost = mem.get("tries", {}), [], {}, 0
            for _, i in group:
                if id(i) in read:
                    continue
                n = tries.get(i.url, 0) + (id(i) in failed)
                if id(i) in failed:
                    self.log.append(f"article not read: {i.url}: {failed[id(i)]}")
                if n >= TRIES:
                    lost += 1
                    self.log.append(f"given up: {i.title} {i.url}")
                    continue
                wait.append({"key": i.key[:300], "title": i.title[:300], "url": i.url, "day": i.day, "wild": self.spoken(i), "named": bool(i.cves) or i.named})
                count[i.url] = n
            for i in wait[:-WAITING]:
                lost += 1
                self.log.append(f"given up, too many are waiting: {i['title']} {i['url']}")
            wait = wait[-WAITING:]
            mem["articles"], mem["tries"] = wait, {i["url"]: count[i["url"]] for i in wait}
            if not wait:
                del mem["articles"], mem["tries"]
            if lost:
                mem["lost"] = mem.get("lost", 0) + lost
            said = mem.get("lost_said")
            if mem.get("lost") and (not said or self.now - datetime.fromisoformat(said) >= timedelta(days=7)):
                self.look(f"{group[0][0]['name']}: {mem.pop('lost')} articles could not be opened, or not in time, so CVEs that only their pages name are missing. The runs' logs name them")
                mem["lost_said"] = self.now.isoformat(timespec="minutes")

    def github(self, token: bool) -> None:
        """The advisories of the components' own GitHub projects. GitHub's reviewed database, which OSV reads, gets some
        of them days later or never."""
        if not token:
            self.log.append("github: no token, not read")
            return
        projects = github_projects(self.cat.components.values())
        news = []

        def one(repo: str):
            if time.monotonic() > self.until:
                return repo, None, {}, "not asked: the run's time was up"
            f = {"id": f"github:{repo}", "url": f"https://api.github.com/repos/{repo}/security-advisories?state=published&sort=published&direction=desc&per_page=30",
                 "reader": "github"}
            mem = self._mem(f["id"])
            try:
                body, marks = self.get(f["url"], {} if self.days is not None else mem.get("marks") or {}, limit=LIMIT, data=None)
                return repo, None if body is None else github_items(body, f), marks, ""
            except fetch.FetchError as e:
                return repo, None, {}, "moved, or gone" if e.code == 404 else str(e)
            except (ValueError, KeyError, TypeError, AttributeError) as e:
                return repo, None, {}, f"{type(e).__name__}: {e}"

        for repo in projects:
            self._mem(f"github:{repo}")            # the threads below only read the memory
        with ThreadPoolExecutor(4) as pool:
            got = list(pool.map(one, projects))
        bad = [why for _, _, _, why in got if why]
        self.counts["sources"] += len(got)
        self.log.append(f"github: {len(got)} projects, {sum(len(i or []) for _, i, _, _ in got)} advisories, "
                        f"{sum(i is None and not why for _, i, _, why in got)} unchanged, {len(bad)} not read" + (f" ({bad[0]})" if bad else ""))
        for repo, items, marks, why in got:
            mem = self._mem(f"github:{repo}")
            if why:
                self._fail(f"github:{repo}", f"GitHub advisories of {repo}", why)
                continue
            if items is not None:
                new = self._news(mem, items)
                self.counts["new"] += len(new)
                mem["marks"] = marks
                mem.pop("overflow", None)
                f = {"id": "github", "name": f"GitHub: {repo}", "kind": "advisory", "components": projects[repo]}
                news += [(f, i, g) for i, g in new]
            self._ok(mem)
        self.judge_all(news)

    def cve_list(self) -> None:
        """New and changed CVE records since the last run: high ones in the watchlist's components, and critical
        ones in anything that need no login and no click. A record gets its score, or CISA's, hours after it is published."""
        mem = self._mem("cve-list")
        self.counts["sources"] += 1
        try:
            log = json.loads(self.get_record(cve_watch.DELTA_LOG, timeout=120).decode("utf-8-sig"))
            batches = sorted((b for b in log if b.get("fetchTime")), key=lambda b: b["fetchTime"])
            if not batches:
                raise ValueError("the delta log is empty")
        except (fetch.FetchError, ValueError, AttributeError, TypeError) as e:
            return self._fail("cve-list", "CVE list", str(e))
        since = mem.get("cursor")
        if self.days is not None:
            since = (self.now - timedelta(days=self.days)).strftime("%Y-%m-%dT%H:%M:%S")
        if since is None:
            mem["cursor"] = batches[-1]["fetchTime"]
            self.log.append("cve-list: first read")
            return self._ok(mem)
        # Old records are corrected by the thousand. An update counts for a record that the log, which goes back 30 days, has as new.
        born = {str(i.get("cveId", "")).upper() for b in batches for i in b.get("new") or []}
        links: dict[str, str] = {}
        cursor, left = since, 0
        for b in batches:
            if b["fetchTime"] <= since:
                continue
            changed = {str(i.get("cveId", "")).upper(): i.get("githubLink") or "" for part in ("new", "updated") for i in b.get(part) or []}
            changed = {c: u for c, u in changed.items() if c in born and u.startswith("https://raw.githubusercontent.com/CVEProject/")}
            if left or (links and len(links) + len(changed) > CVE_BATCH):
                left += 1
                continue
            links.update(changed)
            cursor = b["fetchTime"]

        def one(pair):
            try:
                return json.loads(self.get_record(pair[1], retries=1).decode("utf-8-sig"))
            except (fetch.FetchError, ValueError):
                return None

        again = mem.get("again", {})                      # {CVE: [address, how often it was asked for]}
        links = {**{c: u for c, (u, _) in again.items()}, **links}
        with ThreadPoolExecutor(WORKERS) as pool:
            got = dict(zip(links, pool.map(one, links.items())))
        missing = [c for c, r in got.items() if r is None]
        if len(missing) > max(20, len(links) // 2):       # the cursor stays: the next run reads them again
            return self._fail("cve-list", "CVE list", f"{len(missing)} of {len(links)} records could not be read")
        mem["again"] = {c: [links[c], again.get(c, ["", 0])[1] + 1] for c in missing}
        for c in [c for c, (_, n) in mem["again"].items() if n >= TRIES]:
            del mem["again"][c]
            self.look(f"CVE list: the record of {c} could not be read in {TRIES} runs")
        oldest = (self.today - timedelta(days=OLD_DAYS)).isoformat()
        for c, r in got.items():
            try:
                if r:
                    usable(c, r)
            except Exception as e:  # noqa: BLE001 - one malformed record must not keep the others from being told
                got[c] = None
                self.look(f"CVE list: the record of {c} is malformed ({type(e).__name__})")
        records = {c: r for c, r in got.items() if r and (r.get("cveMetadata") or {}).get("state") == "PUBLISHED" and cve_watch._published(r) >= oldest}
        self._records.update(records)
        found = cve_watch.gaps(cve_watch.covered(self.cat.components.values(), advisories.package_purl), records, self.tracked, self.candidates)
        page = "https://www.cve.org/CVERecord?id="
        for g in found:
            if self.stronger([g["id"]], COVERAGE):
                self.tell(COVERAGE, [g["id"]], g["summary"], "CVE list", page + g["id"], [g["component"]])
        by_vendor: dict[str, list[str]] = {}
        for c, r in sorted(records.items()):
            cna = str((r.get("cveMetadata") or {}).get("assignerShortName") or "").lower()
            if (cna in self.vendors and c not in self.tracked and c not in self.candidates and (cve_watch.severity(r)["score"] or 0) >= FLOOR
                    and self.stronger([c], COVERAGE)):
                by_vendor.setdefault(self.vendors[cna], []).append(c)
        for vendor, cves in sorted(by_vendor.items()):     # a patch day is a few lines, and each names what it counts
            cves.sort(key=lambda c: (-self.score(c), c))
            for n in range(0, len(cves), SHOWN):
                some = cves[n:n + SHOWN]
                self.tell(COVERAGE, some, f"{vendor}: {notable.describe(some[0], records[some[0]])['summary']}" + (f" (and {len(some) - 1} more)" if some[1:] else ""),
                          "CVE list", page + some[0])
        for c, r in sorted(records.items()):
            cna = str((r.get("cveMetadata") or {}).get("assignerShortName") or "").lower()
            if (cna in self.critical and c not in self.tracked and c not in self.candidates and (cve_watch.severity(r)["score"] or 0) >= CRITICAL
                    and not hosted_only(r) and self.stronger([c], COVERAGE)):
                self.tell(COVERAGE, [c], notable.describe(c, r)["summary"], "CVE list", page + c)
        for c, r in sorted(records.items()):
            if c not in self.tracked and c not in self.candidates and notable.critical_no_login(r) and self.stronger([c], MINOR):
                self.tell(MINOR, [c], notable.describe(c, r)["summary"], "CVE list", page + c)
        mem["cursor"] = cursor
        self._ok(mem)
        self.log.append(f"cve-list: {len(links)} changed records, {len(records)} published in the last {OLD_DAYS} days, {len(missing)} not read"
                        + (f", {left} batches left for the next run" if left else ""))

    def osv(self) -> None:
        """Advisories for the watchlist's packages. Asked every three hours: it takes a request per package."""
        f = {"id": "osv", "name": "OSV", "kind": "advisory", "every": 3}
        mem = self._mem("osv")
        if self.days is None and not _due(f, mem, self.now):
            return
        self.counts["sources"] += 1
        found, errors, checked = advisories.run(self.cat, self.candidates, self.days if self.days is not None else 14, post=self.post, today=self.today)
        self.log.append(f"osv: {checked} packages, {len(found)} advisories, {len(errors)} not read")
        if errors and len(errors) * 4 > checked:
            return self._fail("osv", "OSV", f"{len(errors)} of {checked} packages could not be read: {errors[0]}")
        # One package that never answers is a source that isn't read.
        bad = {e.split("): ")[0] + ")": e for e in errors}
        mem["packages"] = {p: mem.get("packages", {}).get(p, [self.now.isoformat(timespec="minutes"), False]) for p in bad}
        for p, (since, told) in mem["packages"].items():
            if not told and self.now - datetime.fromisoformat(since) >= timedelta(hours=SILENT_HOURS):
                mem["packages"][p] = [since, True]
                self.look(f"OSV has not answered for {p} since {since[:16].replace('T', ' ')} UTC")
        items = [Item(g["id"], g["summary"], f"https://osv.dev/vulnerability/{g['id']}", g["published"], "", g["cves"], component=g["component"], severity=g["severity"])
                 for g in found]
        self.judge_all([(f, i, g) for i, g in self._news(mem, items)])
        mem.pop("overflow", None)
        self._ok(mem)


# ---- the report ----

def clean(text: str, length: int = 160) -> str:
    """Somebody else's text on one line of ours: no control or invisible characters, no code fence, and not the
    older form of a command to the runner, which works in the middle of a line as well (`::` works only at its start)."""
    text = "".join(c if c.isprintable() else " " for c in str(text or ""))
    text = " ".join(text.replace("`", "'").replace("##[", "# #[").split())
    return text if len(text) <= length else text[:length - 1].rstrip() + "…"


def link(name: str, url: str) -> str:
    """A Markdown link, or the name alone. A link to somebody's issue or commit on GitHub would leave a mention there."""
    name = re.sub(r"[^\w .,:/'()+&-]", "", clean(name, 60))
    url = "https://" + url[7:] if (url or "").startswith("http://") else url or ""
    parts = urllib.parse.urlsplit(url)
    if len(url) > 500 or parts.scheme != "https" or not re.fullmatch(r"[A-Za-z0-9.-]+", parts.netloc):
        return name
    if parts.hostname == "github.com" and re.search(r"/(?:issues|pull|commit|discussions)/", parts.path):
        return name
    return f"[{name}]({urllib.parse.quote(url, safe=':/?=&%#~+,;@!$-._')})"


def describe(w: Watch, lead: Lead) -> str:
    bits = []
    for c in lead.cves:
        r = w.record(c)
        score = cve_watch.severity(r)["score"] if r else None
        rated = ("record not read" if c in w._unread else "no public record") if r is None else "no score" if score is None else f"{score:.1f}"
        where = "watched" if c in w.tracked else f"candidate {clean(w.candidates[c][0], 40)}" if c in w.candidates else "not on the watchlist"
        bits.append(f"**{c}** ({rated}, {where})")
    if lead.more:
        bits.append(f"and {lead.more} more")
    title = clean(lead.title)
    if not title and lead.cves and (r := w.record(lead.cves[0])):
        title = clean(notable.describe(lead.cves[0], r)["summary"])
    comps = lead.components or sorted({w.cat.cve_to_component[c] for c in lead.cves if c in w.cat.cve_to_component})
    tail = f" · component: {clean(', '.join(comps[:4]), 200)}" + (" and others" if len(comps) > 4 else "") if comps else ""
    return ("- " + (", ".join(bits) + ": " if bits else "") + (f"`{title}` " if title else "") + "· " + ", ".join(link(*x) for x in lead.links[:6]) + tail)[:6000]


def shown(w: Watch, lead: Lead) -> str:
    try:
        return describe(w, lead)
    except Exception as e:  # noqa: BLE001 - one odd entry must not cost the report
        return f"- {', '.join(f'**{c}**' for c in lead.cves)} (its line could not be written: {type(e).__name__})"


SECTIONS = (
    ("New in CISA KEV", lambda x: x.kind == KEV),
    ("New on ENISA's exploited list", lambda x: x.kind == LISTED),
    ("Reported as exploited or attacked by others (a lead, not a confirmation)", lambda x: x.kind == REPORTED),
    ("Articles and advisories that speak of exploitation (their word; read them)", lambda x: x.kind == SPOKEN),
    ("Exploit code published", lambda x: x.kind == CODE),
    ("Advisories and coverage for watched components", lambda x: x.kind == COVERAGE and x.components),
    ("Other high or unscored flaws", lambda x: x.kind == COVERAGE and not x.components and not x.post),
    ("Posts on an open mailing list (anyone can post there; nobody has confirmed them)", lambda x: x.post),
)
RECORDS = "Other new records rated 9.0 or higher, no login needed"
PART = 60_000            # GitHub takes 65,536 characters in one comment


def report(w: Watch) -> list[str]:
    """The report in parts that each fit into a comment, or [] when there is nothing to tell. Empties `held`."""
    lines: list[str] = []
    for title, belongs in SECTIONS:
        rows = [shown(w, x) for x in w.leads if belongs(x)]
        if rows:
            lines += [f"### {title} ({len(rows)})", "", *rows, ""]
    # A day has about 25 of the last kind. They are no reason to write to anybody, so they go along with the next lead.
    held = w.state.setdefault("held", {"since": "", "lines": []})
    above = [f"**{c}**" for x in w.leads if x.kind > MINOR and not x.post for c in x.cves]         # a line that waited, and has a better one now
    held["lines"] = [line for line in held["lines"] if not any(c in line for c in above)]
    held["lines"] += [shown(w, x) for x in w.leads if x.kind == MINOR]
    held["since"] = held["since"] or (w.now.isoformat(timespec="minutes") if held["lines"] else "")
    waited = bool(held["lines"]) and w.now - datetime.fromisoformat(held["since"]) >= timedelta(hours=HOLD_HOURS)
    look = [*w.told_off, *(f"{who} had more than fits here; {n} further entries were left out (the run's log names the first 500)" for who, n in w.over.items())]
    if w.days is not None:                         # a trial has no yesterday to compare with, so it names every failure
        look += [f"{who}: {why}" for who, why in w.failed.items()]
    if look:
        lines += ["### Sources that need a look", "", *(f"- `{clean(x, 400)}`" for x in look), ""]
    if held["lines"] and (look or waited or any(x.kind > MINOR and not x.post for x in w.leads) or w.days is not None):
        lines += ["<details><summary>" + f"{RECORDS} ({len(held['lines'])})" + "</summary>", "", *held["lines"], "", "</details>"]
        w.state["held"] = {"since": "", "lines": []}
    if not lines:
        return []
    head = f"**{w.now:%Y-%m-%d %H:%M} UTC**"
    parts, size = [[head, ""]], 0
    for line in lines:
        if size + len(line) > PART:
            parts.append([head + " (continued)", ""])
            size = 0
        parts[-1].append(line)
        size += len(line) + 1
    return ["\n".join(p).rstrip() + "\n" for p in parts]


def broken(w: Watch) -> bool:
    """Most sources failed: that is the run's fault or the network's, and worth a red run."""
    return len(w.failed) * 2 > w.counts["sources"]


def run(cat, candidates: dict, feeds: list[dict], state: dict, now: datetime, *, token: bool = False, vendors: dict[str, str] | None = None,
        critical: set[str] | None = None, **kw) -> Watch:
    w = Watch(cat, candidates, state, now, **kw)
    w.vendors, w.critical = vendors or {}, critical or set()
    state["at"] = now.isoformat(timespec="seconds")          # which of two memories is the newer one
    for source, name, ask in (("feeds", "Feeds", lambda: w.feeds(feeds)), ("github", "GitHub advisories", lambda: w.github(token)),
                              ("cve-list", "CVE list", w.cve_list), ("osv", "OSV", w.osv)):
        try:
            ask()
        except Exception as e:  # noqa: BLE001 - what the others brought is told all the same
            w._fail(source, name, f"{type(e).__name__}: {e}")
            w.look(f"{name}: the reading broke off ({type(e).__name__}: {e})")
    return w
