"""Does the census say what its sources say, and does it go on saying it?

  known answers   catalog/known_answers.jsonl holds statements that somebody has compared with the advisory itself, with the words
                  that decide. While the advisory is the same version, the census has to give the same answer: a change of ours that
                  turns one around fails the check.
  two readings    The watchlist's crawl and the every-CVE feed read the same advisories apart from each other. Of the same version
                  they have to say the same.
  second reader   statements/second.py looks only for words that speak against "an update is out". Where it finds some in an advisory
                  that the census calls fixed, the statement is disputed until somebody has read it.
  the pages       What a CVE's page, a product's list and the watchlist show has to be what the stored statements say.

None of this proves a statement right. For that somebody has to read the advisory, and `sample` picks what to read next: what is
disputed, what changed since it was read, announcements that must have come true or not by now, news on exploited flaws, and some at
random, which measure how often the census is wrong. `record` puts what they found into the known answers."""

from __future__ import annotations

import csv
import hashlib
import json
import random
import time
from collections import Counter, defaultdict
from datetime import date
from functools import lru_cache
from pathlib import Path
from typing import Callable, Collection, Iterable, Iterator, NamedTuple

from . import cvebase, fetch
from .build import name_shard
from .cvesite import BLOCK, OPEN, SHARDS, releases_of
from .identity import product_key
from .model import read_ndjson
from .statements import remedies
from .statements.readers import STATUS, WORST
from .statements.store import Store, _write_lines, cve_key, unpack

LETTER = {word: letter for letter, word in STATUS.items()}
FIELDS = ("file", "feed", "release", "seen", "cves", "products", "says", "quote", "note", "was", "settles", "read", "by")      # of a known answer, in this order
QUOTE = 240                           # characters of a vendor's text that a known answer keeps
FRESH = 21                            # days that a statement counts as new in a sample
BY_HAND = "community/assertions.csv"
OWN_FEED = {"red-hat": "redhat", "microsoft": "microsoft", "amazon-linux": "amazon"}      # a provider of the watchlist -> the feed that reads its files for every CVE
LEFT_OUT = 0.1                        # the share of a vendor's known answers that the site may lack
COPIES, ENOUGH = 0.25, 10             # what it has to have of a republisher's, of whom the vendor's own word replaces the copy, and of how many answers that says anything
Product = tuple[str, str]             # (supplier, product)


def words(said: Iterable[str]) -> str:
    """The letters of the statement store -> "fixed, not affected in part"."""
    return ", ".join(STATUS[s] for s in sorted(said, key=WORST.index)) or "nothing"


def letters(says: str) -> frozenset[str]:
    return frozenset(LETTER[word.strip()] for word in says.split(","))


def _version(release: str) -> str:
    """A stored release without what was put right by hand in the file."""
    return release.split(" corrected: ")[0]


def digest(sentence: str) -> str:
    return hashlib.sha256(sentence.encode()).hexdigest()[:8]


# ---------------------------------------------------------------- what the census says

class Census:
    """The stored statements, asked by advisory (or feed), CVE and product."""

    def __init__(self, data_dir: Path):
        self.data_dir = data_dir
        self.feeds = sorted(p.name for p in (data_dir / "statements").iterdir() if p.is_dir())

    @lru_cache(maxsize=None)
    def store(self, feed: str) -> Store:
        return Store(self.data_dir / "statements" / feed)

    @lru_cache(maxsize=None)
    def documents(self) -> dict[str, tuple[str, int]]:
        """The address of each advisory -> its feed and its number there."""
        return {row[0]: (feed, n) for feed in self.feeds for n, row in enumerate(self.store(feed).documents.rows)}

    def feed_of(self, where: str) -> str:
        return where if where in self.feeds else self.documents().get(where, ("", 0))[0]

    def release(self, where: str, cve: str) -> str:
        """Which version of its source a statement was read from, as the vendor's list of files tells it: for a feed with a file per CVE, the
        day that this file gives. Empty where a source has no such thing."""
        if where in self.feeds:
            return self.store(where).year(cve_key(cve)[0]).get(cve, [cve, ""])[1]
        feed, n = self.documents().get(where, ("", 0))
        return _version(self.store(feed).documents.rows[n][1]) if feed else ""

    @lru_cache(maxsize=None)
    def held_back(self) -> tuple[set[str], set[str]]:
        """The sources whose news waits for somebody (see statements/drift.py): the feeds and the vendors of the `vendors` feed, and the watchlist's
        providers by the name of their file. What they last read stays as it was."""
        read = lambda folder: {path.stem: json.loads(path.read_text(encoding="utf-8")) for path in (self.data_dir / "state" / folder).glob("*.json")}
        feeds = read("statements")
        vendors = (feeds.get("vendors") or {}).get("providers") or {}
        return {name for name, place in (feeds | vendors).items() if place.get("held")}, {name for name, place in read("csaf").items() if place.get("held")}

    @lru_cache(maxsize=None)
    def crawled(self) -> dict[str, dict]:
        """The address of each advisory that the watchlist has read -> what its crawl notes of it: "r" the version, "pv" that of our reader."""
        return {url: read for path in sorted((self.data_dir / "state" / "csaf").glob("*.json")) for url, read in json.loads(path.read_text(encoding="utf-8")).items()}

    def says(self, where: str, cve: str) -> dict[Product, set[str]]:
        if where in self.feeds:
            return self.store(where).answers(cve)
        feed, n = self.documents().get(where, ("", 0))
        return self.store(feed).answers(cve, n) if feed else {}

    def statements(self, feed: str, cve: str) -> list[dict]:
        """What a feed says about a CVE, one entry for each group of products with the same answer."""
        store = self.store(feed)
        entry = store.year(cve_key(cve)[0]).get(cve)
        out = []
        for status, numbers, detail, *document in entry[2] if entry else ():
            row = store.documents.rows[document[0]] if document else [feed, "", entry[1]]
            out.append({"where": row[0], "cves": [cve], "products": [tuple(store.products.rows[n]) for n in unpack(numbers)],
                        "status": status, "detail": detail, "date": row[2]})
        return out


# ---------------------------------------------------------------- known answers

def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []


def save(path: Path, known: list[dict]) -> None:
    ordered = [{k: a[k] for k in FIELDS if a.get(k)} for a in known]
    _write_lines(path, sorted(ordered, key=lambda a: (_where(a), a["cves"], json.dumps(a["products"]), a["says"])))


def _where(answer: dict) -> str:
    return answer.get("file") or answer["feed"]


def _products(answer: dict) -> list[Product]:
    return [(supplier, product) for supplier, products in answer["products"].items() for product in products]


def _keys(answer: dict) -> Iterator[tuple[str, str, str, str]]:
    """(advisory or feed, CVE, supplier, product) of everything that a known answer is about."""
    return ((_where(answer), cve, *product) for cve in answer["cves"] for product in _products(answer))


OPTIONAL = ("release", "seen", "note", "was", "settles")


def problems(known: list[dict]) -> list[str]:
    """What is wrong with the list itself."""
    out, seen = [] if known else ["there are no known answers to compare with"], {}
    for n, a in enumerate(known, 1):
        if not all(a.get(k) for k in ("cves", "products", "says", "quote", "read", "by")) or not (a.get("file") or a.get("feed")) or set(a) - set(FIELDS):
            out.append(f"line {n}: needs file or feed, cves, products, says, quote, read and by, and may have {', '.join(OPTIONAL)}")
            continue
        if unknown := [w.strip() for field in ("says", "was") for w in a.get(field, "fixed").split(",") if w.strip() not in LETTER]:
            out.append(f"line {n}: no status is called {unknown[0]!r}; there are {', '.join(LETTER)}")
        if len(a["quote"]) > QUOTE:
            out.append(f"line {n}: the quote is longer than {QUOTE} characters")
        out += [f"line {n}: {key[1]} {key[3]} is in line {seen[key]} too" for key in _keys(a) if seen.setdefault(key, n) != n]
    return out


class Finding(NamedTuple):
    answer: dict
    cve: str
    product: Product
    now: frozenset[str]               # what the census says
    same: bool                        # of the same version of the advisory

    def __str__(self) -> str:
        a = self.answer
        return f"{_where(a)} {self.cve} {' '.join(self.product)}: \"{a['says']}\" when it was read on {a['read']}, and the census says \"{words(self.now)}\""


def compare(known: list[dict], census: Census) -> tuple[int, list[Finding]]:
    """How many statements still say what they said when somebody read them, and the others."""
    right, found = 0, []
    for a in known:
        expected = letters(a["says"])
        for cve in a["cves"]:
            said, release = census.says(_where(a), cve), census.release(_where(a), cve)
            for product in _products(a):
                now = frozenset(said.get(product, ()))
                if now == expected:
                    right += 1
                else:
                    found.append(Finding(a, cve, product, now, bool(release) and release == a.get("seen", a.get("release"))))
    return right, found


def follow(known: list[dict], census: Census) -> int:
    """Note the newest version of each advisory that says the same as the one that was read ("seen"). Vendors date their files anew all the time,
    and without this the list would soon speak of old versions only, where a turned answer is the vendor's news and no error of ours."""
    moved = 0
    for a in known:
        releases = {census.release(_where(a), cve) for cve in a["cves"]}
        if releases != {a.get("seen", a.get("release", ""))} and len(releases) == 1 and "" not in releases and not compare([a], census)[1]:
            a["seen"], moved = releases.pop(), moved + 1
    return moved


# ---------------------------------------------------------------- two readings

def watchlist_status(said: Iterable[str]) -> set[str]:
    """What the watchlist may say of a product with these letters. A fix that is out wins there, "no fix planned" and "affected versions listed"
    may come with a workaround, and "in part" is a footnote."""
    said = set(said)
    if "f" in said:
        return {"fixed"}
    if said & set("adlw"):
        return {status for status, among in (("affected", "adl"), ("workaround", "dlw")) if said & set(among)}
    return {"under_investigation"} if "i" in said else {"absent"} if said == {"x"} else {"not_affected", "absent"}


def _same_product(supplier: str, product: str) -> str:
    """What the two readings of a product have in common: "PTZOptics PTZOptics VL Fixed Camera" is PTZOptics' "VL Fixed Camera"."""
    while product.lower().startswith(f"{supplier.lower()} "):
        product = product[len(supplier) + 1:]
    return product_key(supplier, product)


def _of_product(answers: dict[Product, set[str]], supplier: str, product: str, alike: bool) -> set[str]:
    """What a reading says of a product: of the one with that name, or else, with `alike`, of those that only write it in another way. "SIPROTEC 5
    7SA82 (CP150)" has a fix that the same device with a CP100 doesn't get."""
    plain = lambda *name: " ".join(" ".join(name).lower().split())
    if not (named := [said for name, said in answers.items() if plain(*name) == plain(supplier, product)]) and alike:
        key = _same_product(supplier, product)
        named = [said for name, said in answers.items() if _same_product(*name) == key]
    return set().union(*named)


def address(config: dict, kind: str, cve: str) -> str:
    """A feed's pattern for the file ("file") or the readable page ("page") of a CVE, filled in."""
    return (config.get(kind) or "").replace("{year}", cve[4:8]).replace("{cve_lower}", cve.lower()).replace("{cve}", cve)


def disagreements(census: Census, configs: Iterable[dict] = (), feed: str = "vendors") -> tuple[int, list[str], Counter]:
    """The watchlist's rows against the every-CVE feed's, where both read the same version of an advisory with the same version of our code. Also
    says why the others are not compared: where the news of one of the two is held back, it is that one's last reading that is behind."""
    agree, differ, skipped, config = 0, [], Counter(), {c["id"]: c for c in configs}
    feeds_held, crawls_held = census.held_back()
    for path in sorted((census.data_dir / "assertions" / "csaf").glob("*.ndjson")):
        if not (census.data_dir / "state" / "csaf" / f"{path.stem}.json").exists():
            differ.append(f"data/state/csaf/{path.stem}.json is missing: without it nobody knows which version of an advisory the watchlist has read")
        own = OWN_FEED.get(path.stem, "")
        for row in read_ndjson(path):
            url, crawled = row["source_url"], census.crawled().get(row["source_url"]) or {}
            document = census.store(feed).document(url)
            for cve, status in row["cves"].items():
                if not cve.startswith("CVE-"):         # a flaw that the watchlist has under the vendor's own number
                    skipped["are about a flaw without a CVE ID"] += 1
                    continue
                if path.stem in crawls_held or (own or document and document[4]) in feeds_held:
                    skipped["are of a source whose news is held back"] += 1
                    continue
                if own:                                # a feed with a file per CVE, which it dates by the day
                    file = census.store(own).file(cve) or address(config.get(own, {}), "file", cve)
                    where, same = own, url == file and census.release(own, cve) == row["updated"][:10]
                else:
                    where, same = url, bool(document) and document[1] == crawled.get("r") and document[6] == str(crawled.get("pv"))
                if not same:
                    skipped["were read in different versions or files"] += 1
                    continue
                said = _of_product(census.says(where, cve), row["supplier"], row["product"], alike=not own)
                if own and not said:
                    skipped["have no product of this name in the vendor's own feed"] += 1
                elif said and status in watchlist_status(said):
                    agree += 1
                else:
                    differ.append(f"{url} {cve} {row['supplier']} {row['product']}: the watchlist says \"{status}\", and the feed says \"{words(said)}\"")
    return agree, differ, skipped


# ---------------------------------------------------------------- what somebody should read

DISPUTED = "disputed: "


def disputes(census: Census, known: list[dict], feed: str = "vendors") -> list[dict]:
    """The "fixed" statements that the second reader doubts, one entry for each sentence that nobody has settled. A known answer settles the
    sentences that it was read for, whatever version of the advisory they stand in, and no others."""
    settled = {(*key, sentence) for a in known for key in _keys(a) for sentence in a.get("settles", ())}
    return [{"where": url, "cves": left, "products": [(supplier, product)], "why": f"{DISPUTED}{sentence}"}
            for url, doubts in sorted(census.store(feed).disputed.items()) for cves, supplier, product, sentence in doubts
            if (left := [cve for cve in cves if (url, cve, supplier, product, digest(sentence)) not in settled])]


def overdue(census: Census, known: list[dict], today: str) -> list[dict]:
    """Known answers of half a year ago and more that wait for an update: it may be out by now, and the advisory may never say so."""
    out = []
    for a in known:
        if "fixed" not in a["says"] and remedies.kept(a["read"], today) == "fix":
            feed, first = census.feed_of(_where(a)), a["cves"][0]
            if feed and any("announced" in s["detail"] and s["where"] == _where(a) for s in census.statements(feed, first)):
                out.append({"where": _where(a), "cves": [first], "products": _products(a)[:1], "why": f"an update was announced when it was read on {a['read']}"})
    return out


def sample(census: Census, known: list[dict], number: int, seed: int, *, exploited: set[str], configs: list[dict], hand: Path, today: str) -> list[dict]:
    """A worksheet of `number` statements to compare with their sources: a third at most is what the checks point to, a quarter news on exploited
    flaws, an eighth rows that were entered by hand, and the rest is drawn at random."""
    draw, sheet, taken = random.Random(seed), [], {key for a in known for key in _keys(a)}
    config = {c["id"]: c for c in configs}

    def add(found: dict, why: str) -> None:
        cve, product = found["cves"][0], draw.choice(sorted(found["products"]))
        where, feed = found["where"], census.feed_of(found["where"])
        pattern = lambda kind: address(config.get(feed, {}), kind, cve)
        document = census.store(feed).document(where) if where != feed else None
        details = [s["detail"] for s in census.statements(feed, cve) if s["where"] == where and product in s["products"] and s["detail"]]
        sheet.append({"id": len(sheet) + 1, "why": why, "source": document[0] if document else census.store(feed).file(cve) or pattern("file"),
                      "page": document and document[5] or pattern("page"), "file" if document else "feed": where, "release": census.release(where, cve),
                      "cves": found["cves"], "products": {product[0]: [product[1]]}, "we_say": words(census.says(where, cve).get(product, ())),
                      "detail": "; ".join(details), "should_say": "", "quote": "", "note": ""})

    changed = [{"where": _where(f.answer), "cves": [f.cve], "products": [f.product], "why": f"changed since {f.answer['read']}, when it said \"{f.answer['says']}\""}
               for f in compare(known, census)[1] if f.now]
    pointed = disputes(census, known) + changed + overdue(census, known, today)
    for found in draw.sample(pointed, min(len(pointed), number // 3)):
        add(found, found["why"])

    news = [s for cve in sorted(exploited) for feed in census.feeds for s in census.statements(feed, cve)
            if s["status"] in "fnx" and s["date"] and 0 <= _days(today) - _days(s["date"]) <= FRESH and not any((s["where"], cve, *p) in taken for p in s["products"])]
    for found in draw.sample(news, min(len(news), number // 4)):
        add(found, "new, and the flaw is exploited")

    with hand.open(encoding="utf-8", newline="") as f:
        rows = list(enumerate(csv.DictReader(f), 2))
    for line, r in draw.sample(rows, min(len(rows), number // 8)):
        sheet.append({"id": len(sheet) + 1, "why": "random, entered by hand", "source": r["source_url"], "page": "", "row": f"{BY_HAND}, line {line}",
                      "cves": r["cves"].split(), "products": {r["supplier"]: [r["product"]]}, "we_say": r["status"], "detail": "; ".join(filter(None, (r["versions"], r["notes"]))),
                      "should_say": "", "quote": "", "note": ""})

    cves = {feed: found for feed in census.feeds if (found := census.store(feed).cves())}
    while cves and len(sheet) < number:
        feed = "vendors" if "vendors" in cves and draw.random() < 0.5 else draw.choice(sorted(cves))
        add(draw.choice(census.statements(feed, draw.choice(cves[feed]))), "random")
    return sheet


def _days(day: str) -> int:
    return date.fromisoformat(day[:10]).toordinal()


def record(sheet: list[dict], known: list[dict], *, by: str, day: str) -> tuple[list[dict], dict]:
    """The known answers with a filled-in worksheet, and how it went. `should_say` is what the source says, in the words of `we_say`; an item without
    it was not read. A new answer replaces the one that was known. Rows entered by hand are only counted: the list keeps its own evidence."""
    read = [item for item in sheet if item.get("should_say")]
    split = lambda says: {word.strip() for word in says.split(",")}
    wrong = [item for item in read if split(item["should_say"]) != split(item["we_say"])]
    new = [{**{k: item[k] for k in ("file", "feed", "release", "cves", "products", "quote", "note") if item.get(k)}, "says": item["should_say"],
            **({"was": item["we_say"]} if item in wrong else {}), **({"settles": [digest(item["why"][len(DISPUTED):])]} if item["why"].startswith(DISPUTED) else {}),
            "read": day, "by": by} for item in read if not item.get("row")]
    before: dict[tuple, set[str]] = defaultdict(set)       # what older answers have settled stays settled
    for a in known:
        for key in _keys(a) if a.get("settles") else ():
            before[key] |= set(a["settles"])
    for a in new:
        if settles := set(a.get("settles", ())).union(*(before[key] for key in _keys(a) if key in before)):
            a["settles"] = sorted(settles)
    again, kept = {key for a in new for key in _keys(a)}, []
    for a in known:
        left = [key for key in _keys(a) if key not in again]
        if len(left) == len(a["cves"]) * len(_products(a)):
            kept.append(a)
            continue
        for cve in a["cves"]:                              # what the older answer said of other CVEs and products stays
            products: dict[str, list[str]] = defaultdict(list)
            for _, _, supplier, product in (key for key in left if key[1] == cve):
                products[supplier].append(product)
            if products:
                kept.append({**a, "cves": [cve], "products": dict(products)})
    at_random = [item for item in read if item["why"].startswith("random")]
    return kept + new, {"day": day, "by": by, "read": len(read), "wrong": len(wrong), "random": len(at_random), "random_wrong": sum(item in wrong for item in at_random)}


# ---------------------------------------------------------------- the published site

class Shown(NamedTuple):
    right: int                        # statements that the site shows as they are stored
    wrong: list[str]
    missing: list[str]                # and those that it doesn't show
    sources: dict[str, Counter]       # provider or feed -> how many of its known answers are "shown", at least in part, and "missing"
    lost: list[str]                   # files that could not be read

    def errors(self, copies: Iterable[str] = ()) -> list[str]:
        """What is wrong, and whose statements are missing. `copies` are the providers and feeds that republish what vendors say."""
        out, copies = list(self.wrong), set(copies)
        for source, n in sorted(self.sources.items()):
            every = n["shown"] + n["missing"]
            if (every >= ENOUGH and n["shown"] < every * COPIES) if source in copies else n["missing"] > max(1, every * LEFT_OUT):
                out.append(f"only {n['shown']} of {every} known answers from {source} are on the site")
        if out or not self.right:
            out += [f"not on the site: {m}" for m in self.missing[:3]]
        return out if self.right else out + ["none of the known answers is on the site"]


def published(known: list[dict], census: Census, get: Callable[[str], object], *, lists: bool = True, copies: Collection[str] = ()) -> Shown:
    """What the site shows for the known answers: a CVE's page, a product's list and the watchlist's rows. It has to be what the stored statements
    say. So an advisory that its vendor has changed since it was read doesn't keep the site from being published: `audit` lists it. `get` reads one
    of the site's data files; without `lists` no product's list is asked for. `copies` are the feeds that republish what vendors say."""
    components = {cve: c["id"] for c in get("meta.json")["components"] for incident in c["incidents"] for cve in incident["cves"]}
    todo = sorted((cve_key(cve), cve, n) for n, a in enumerate(known) for cve in a["cves"])
    out, listed_as = Shown(0, [], [], defaultdict(Counter), []), []
    found: dict[int, bool] = {}                                  # known answer -> whether the site shows any of it

    def read(name: str):
        try:
            return get(name)
        except (fetch.FetchError, OSError) as e:
            if name not in out.lost:
                out.lost.append(f"{name}: {e}")

    right = 0
    for (year, number), cve, n in todo:
        if (block := read(f"cve/{year}/{number // BLOCK}.json")) is None:
            continue
        a, where = known[n], _where(known[n])
        stored, same = census.says(where, cve), census.release(where, cve) == a.get("seen", a.get("release"))
        now: dict[str, set[str]] = defaultdict(set)              # product -> what the page says it has from this advisory or feed
        page: dict[str, set[str]] = defaultdict(set)             # a product's address on the site -> and from all of them
        leads: dict[str, set[str]] = defaultdict(set)            # product -> its address
        repeated: set[str] = set()                               # the addresses that a copy lists as affected
        for feed, _, groups, *_ in block["c"].get(cve.split("-")[2], {}).get("s", ()):
            for status, numbers, _, *document in groups:
                for supplier, product, at in (block["p"][i] for i in unpack(numbers)):
                    page[at].add(status)
                    if status == "l" and feed in copies:
                        repeated.add(at)
                    if (block["d"][document[0]][2] if document else feed) == where:
                        for name in (product_key(supplier, product), product):         # the site may write the supplier in another way
                            now[name].add(status)
                            leads[name].add(at)
        # The watchlist may have read another version of the advisory than the feed.
        rows = (read(f"components/{components[cve]}.json") or ()) if a.get("file") and cve in components and _version(census.crawled().get(where, {}).get("r", "")) == census.release(where, cve) else ()
        for product in _products(a):
            expected = letters(a["says"]) if same else frozenset(stored.get(product, ()))
            if not expected:
                continue                                        # the vendor took it back
            key, what = product_key(*product), f"{cve} {' '.join(product)}"
            listed = {r["c"][cve] for r in rows if r["u"] == where and r["k"] == key and cve in r["c"]}
            name = key if key in now or len(leads.get(product[1], ())) != 1 else product[1]
            alike = [p for p in stored if (product_key(*p) if name == key else p[1]) == name]
            if name in now and now[name] != expected and not (len(alike) > 1 and now[name] == set().union(*(stored[p] for p in alike))):
                out.wrong.append(f"{what}: its page says \"{words(now[name])}\", and {where} \"{words(expected)}\"")
            elif listed - watchlist_status(expected):
                out.wrong.append(f"{what}: the watchlist shows \"{', '.join(sorted(listed))}\", and {where} says \"{words(expected)}\"")
            elif name in now or listed:
                right, found[n] = right + 1, True
                for at in leads.get(name, ()):
                    releases = [frozenset(page[r]) for r in releases_of(at, sorted(page))]
                    repeats = at in repeated and page[at] == {"l"} and any(said - set("pnx") for said in releases)       # as in _write_products
                    own = frozenset() if repeats else frozenset(page[at])
                    listed_as.append((name_shard(at, SHARDS), at, cve, own, frozenset(releases)))
            else:
                found.setdefault(n, False)
                out.missing.append(f"{what}, from {where}")
    for n, shown in found.items():
        document = census.store("vendors").document(known[n]["file"]) if known[n].get("file") else None
        out.sources[document[4] if document else known[n].get("feed", "advisories that are gone")]["shown" if shown else "missing"] += 1
    withdrawn = cvebase.read_rejected(census.data_dir)            # their pages keep what vendors said, and no list has them
    for shard, key, cve, said, releases in sorted(set(listed_as), key=lambda t: t[:3]) if lists else ():
        if (products := read(f"product_cves/{shard:03x}.json")) is None:
            continue
        entry = products.get(key)
        if entry and "big" in entry:
            entry = read(f"product_cves/big/{entry['big']}.json")
        elif not entry and cve not in withdrawn:
            out.wrong.append(f"{cve} {key}: the product has no list of its CVEs")
        if entry:
            each, of_releases = {min(s, key=WORST.index) for s in (said, *releases) if s}, frozenset().union(*releases)
            in_part = each >= {"f", "l"} and not each & set(OPEN) and (not said or bool(said & {"f", "l"}))      # one has a fix, and of another nobody says it
            if not said or (said | of_releases).intersection(OPEN):      # the worst answer for the product or any of its releases stands in the list
                said |= of_releases
            short, worst = cve[4:], min(said, key=WORST.index)
            shows = "n" if short in entry.get("n", ()) else entry["t"][entry["v"].index(short)] if short in entry["v"] else ""
            # "m": some of it has a fix, the rest is open. And what the CVE's own record names is at best "not affected in part".
            if shows not in ({""} if cve in withdrawn else {"n", "p"} if worst in "nx" else {"m"} if in_part or worst in OPEN and "f" in said else {worst}):
                out.wrong.append(f"{cve} {key}: the product's own list says \"{STATUS.get(shows, shows or 'nothing')}\", and the CVE's page \"{words(said)}\"")
    return out._replace(right=right)


def reader(site: str) -> Callable[[str], object]:
    """Reads the data files of a published site, or of a folder with one."""
    @lru_cache(maxsize=32)
    def get(name: str):
        return json.loads(Path(site, "data", name).read_text(encoding="utf-8")) if Path(site).is_dir() else fetch.get_json(f"{site.rstrip('/')}/data/{name}")
    return get


def wait_for(site: str, built: str, minutes: float = 10, log=print) -> bool:
    """Whether the site shows the build of `built`, asked every quarter of a minute: a new page takes a while to get through GitHub's cache."""
    until = time.monotonic() + 60 * minutes
    while (now := fetch.get_json(f"{site.rstrip('/')}/data/meta.json?{int(time.time())}")["built"]) < built:
        if time.monotonic() > until:
            log(f"the site still shows the build of {now}, not that of {built}")
            return False
        time.sleep(15)
    return True


# ---------------------------------------------------------------- a change of ours

def turned(before: Path, now: Path, feed: str = "vendors") -> dict[tuple[str, str], list[str]]:
    """(old answer, new answer) -> the statements that turned around although their source is the same version: the work of a change to the code or
    to the corrections. `before` and `now` are data folders. A feed that doesn't say which version it has read (`undated`) is compared as it is:
    there it may be the vendor's news as well."""
    old, new = (Store(folder / "statements" / feed) for folder in (before, now))
    same = {n: new.documents.index[row[0],] for n, row in enumerate(old.documents.rows) if row[1] and _version((new.document(row[0]) or ["", ""])[1]) == _version(row[1])}
    out: dict[tuple[str, str], list[str]] = defaultdict(list)
    for year in old.year_files():
        for cve, day, groups in old.entries(year):
            if any(len(group) > 3 for group in groups):
                both = [(old.documents.rows[n][0], old.answers(cve, n), new.answers(cve, same[n])) for n in sorted({group[3] for group in groups} & same.keys())]
            else:
                both = [(feed, old.answers(cve), new.answers(cve))] if day == new.year(year).get(cve, [cve, None])[1] else []
            for where, x, y in both:
                for product in sorted(p for p in x.keys() | y.keys() if x.get(p) != y.get(p)):
                    out[words(x.get(product, ())), words(y.get(product, ()))].append(f"{where} {cve} {' '.join(product)}")
        old.years.clear(), new.years.clear()
    return dict(out)


def undated(census: Census, feed: str) -> bool:
    """Whether a feed leaves open which version of its source it has read, so that nobody can tell its news from a mistake of ours."""
    store = census.store(feed)
    return not store.documents.rows and not any(day for year in store.year_files() for _, day, _ in store.entries(year))


def moved_answers(before: list[dict], now: list[dict]) -> Counter:
    """(old answer, new answer, advisory or feed) -> how many known answers a change turns around or takes out of the list ("gone"): whoever looks at
    the change has to see that the measure moved, too."""
    says = {key: a["says"] for a in now for key in _keys(a)}
    return Counter((a["says"], new, _where(a)) for a in before for key in _keys(a) if (new := says.get(key, "gone")) == "gone" or letters(new) != letters(a["says"]))
