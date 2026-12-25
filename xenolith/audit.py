"""Does the census say what its sources say, and does it go on saying it?

  known answers   catalog/known_answers.jsonl holds statements that somebody has compared with the advisory itself, with the words
                  that decide. While the advisory is the same version, the census has to give the same answer: a change of ours that
                  turns one around fails the check.
  two readings    The watchlist's crawl and the every-CVE feed read the same advisories apart from each other. Of the same version
                  they have to say the same.
  second reader   statements/second.py looks only for words that speak against "an update is out". Where it finds some in an advisory
                  that the census calls fixed, the statement is disputed until somebody has read it.

None of this proves a statement right. For that somebody has to read the advisory, and `sample` picks what to read next: what is
disputed, what changed since it was read, announcements that must have come true or not by now, news on exploited flaws, and some at
random, which measure how often the census is wrong. `record` puts what they found into the known answers."""

from __future__ import annotations

import csv
import json
import random
import time
from collections import defaultdict
from datetime import date
from functools import lru_cache
from pathlib import Path
from typing import Callable, Iterable, Iterator, NamedTuple

from . import fetch
from .cvesite import BLOCK
from .identity import product_key
from .model import read_ndjson
from .statements import remedies
from .statements.readers import STATUS, WORST
from .statements.store import Store, _write_lines, cve_key, unpack

LETTER = {word: letter for letter, word in STATUS.items()}
FIELDS = ("file", "feed", "release", "cves", "products", "says", "quote", "note", "was", "read", "by")      # of a known answer, in this order
QUOTE = 240                           # characters of a vendor's text that a known answer keeps
FRESH = 21                            # days that a statement counts as new in a sample
BY_HAND = "community/assertions.csv"
Product = tuple[str, str]             # (supplier, product)


def words(said: Iterable[str]) -> str:
    """The letters of the statement store -> "fixed, not affected in part"."""
    return ", ".join(STATUS[s] for s in sorted(said, key=WORST.index)) or "nothing"


def letters(says: str) -> frozenset[str]:
    return frozenset(LETTER[word.strip()] for word in says.split(","))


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
        return self.store(feed).documents.rows[n][1].split(" corrected: ")[0] if feed else ""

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


def problems(known: list[dict]) -> list[str]:
    """What is wrong with the list itself."""
    out, seen = [], {}
    for n, a in enumerate(known, 1):
        if not all(a.get(k) for k in ("cves", "products", "says", "quote", "read", "by")) or not (a.get("file") or a.get("feed")) or set(a) - set(FIELDS):
            out.append(f"line {n}: needs file or feed, cves, products, says, quote, read and by, and may have release, note and was")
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
                    found.append(Finding(a, cve, product, now, bool(release) and release == a.get("release")))
    return right, found


def follow(known: list[dict], census: Census) -> int:
    """Move answers on to the newest version of their advisory where it says the same as before. Vendors date their files anew all the time, and
    without this the list would soon speak of old versions only, where a turned answer is the vendor's news and no error of ours."""
    moved = 0
    for a in known:
        releases = {census.release(_where(a), cve) for cve in a["cves"]}
        if releases != {a.get("release", "")} and len(releases) == 1 and not compare([a], census)[1]:
            a["release"], moved = releases.pop(), moved + 1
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


def disagreements(census: Census, feed: str = "vendors") -> tuple[int, list[str]]:
    """The watchlist's rows against the every-CVE feed's, where both read the same version of an advisory."""
    agree, differ = 0, []
    for path in sorted((census.data_dir / "assertions" / "csaf").glob("*.ndjson")):
        state = census.data_dir / "state" / "csaf" / f"{path.stem}.json"
        read = json.loads(state.read_text(encoding="utf-8")) if state.exists() else {}
        for row in read_ndjson(path):
            url, key = row["source_url"], _same_product(row["supplier"], row["product"])
            document = census.store(feed).document(url)
            if not document or document[1] != (read.get(url) or {}).get("r"):
                continue
            for cve, status in row["cves"].items():
                said = {letter for product, found in census.says(url, cve).items() if _same_product(*product) == key for letter in found}
                if said and status in watchlist_status(said):
                    agree += 1
                else:
                    differ.append(f"{url} {cve} {row['supplier']} {row['product']}: the watchlist says \"{status}\", and the feed says \"{words(said)}\"")
    return agree, differ


# ---------------------------------------------------------------- what somebody should read

def disputes(census: Census, known: list[dict], feed: str = "vendors") -> list[dict]:
    """The "fixed" statements that the second reader doubts and nobody has settled, one entry for each sentence."""
    settled = {(*key, a.get("release", "")) for a in known for key in _keys(a)}
    return [{"where": url, "cves": left, "products": [(supplier, product)], "why": f"disputed: {sentence}"}
            for url, doubts in sorted(census.store(feed).disputed.items()) for cves, supplier, product, sentence in doubts
            if (left := [cve for cve in cves if (url, cve, supplier, product, census.release(url, cve)) not in settled])]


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
        address = lambda kind: (config.get(feed, {}).get(kind) or "").replace("{year}", cve[4:8]).replace("{cve_lower}", cve.lower()).replace("{cve}", cve)
        document = census.store(feed).document(where) if where != feed else None
        details = [s["detail"] for s in census.statements(feed, cve) if s["where"] == where and product in s["products"] and s["detail"]]
        sheet.append({"id": len(sheet) + 1, "why": why, "source": document[0] if document else census.store(feed).file(cve) or address("file"),
                      "page": document and document[5] or address("page"), "file" if document else "feed": where, "release": census.release(where, cve),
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
            **({"was": item["we_say"]} if item in wrong else {}), "read": day, "by": by} for item in read if not item.get("row")]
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

def published(known: list[dict], get: Callable[[str], object]) -> tuple[int, list[str]]:
    """Known answers against what the site shows: a CVE's page, and the watchlist's rows about it. An advisory that the site leaves out, because
    the vendor speaks for itself elsewhere, is no error. `get` reads one of the site's data files."""
    components = {cve: c["id"] for c in get("meta.json")["components"] for incident in c["incidents"] for cve in incident["cves"]}
    todo = sorted(((cve_key(cve), cve, a) for a in known if a.get("file") for cve in a["cves"]), key=lambda t: t[:2])
    right, wrong = 0, []
    for (year, number), cve, a in todo:
        block, expected = get(f"cve/{year}/{number // BLOCK}.json"), letters(a["says"])
        now: dict[str, set[str]] = defaultdict(set)
        for _, _, groups, *_ in block["c"].get(cve.split("-")[2], {}).get("s", ()):
            for status, numbers, _, *document in groups:
                if document and block["d"][document[0]][2] == a["file"]:
                    for n in unpack(numbers):
                        now[product_key(*block["p"][n][:2])].add(status)
        rows = get(f"components/{components[cve]}.json") if cve in components else ()
        for product in _products(a):
            key = product_key(*product)
            listed = {r["c"][cve] for r in rows if r["u"] == a["file"] and r["k"] == key and cve in r["c"]}
            if key in now and now[key] != expected:
                wrong.append(f"{cve} {' '.join(product)}: its page says \"{words(now[key])}\", and {a['file']} \"{a['says']}\"")
            elif listed - watchlist_status(expected):
                wrong.append(f"{cve} {' '.join(product)}: the watchlist shows \"{', '.join(sorted(listed))}\", and {a['file']} says \"{a['says']}\"")
            else:
                right += key in now or bool(listed)
    return right, wrong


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

def turned(before: Census, now: Census, feed: str = "vendors") -> dict[tuple[str, str], list[str]]:
    """(old answer, new answer) -> the statements that turned around although the advisory is the same version: the work of a change to the code or to
    the corrections."""
    old, new = before.store(feed), now.store(feed)
    same = {n: new.documents.index[row[0],] for n, row in enumerate(old.documents.rows) if row[1] and (new.document(row[0]) or ["", ""])[1] == row[1]}
    out: dict[tuple[str, str], list[str]] = defaultdict(list)
    for cve in old.cves():
        for n in sorted({group[3] for group in old.year(cve_key(cve)[0])[cve][2]} & same.keys()):
            x, y = old.answers(cve, n), new.answers(cve, same[n])
            for product in sorted(p for p in x.keys() | y.keys() if x.get(p) != y.get(p)):
                out[words(x.get(product, ())), words(y.get(product, ()))].append(f"{old.documents.rows[n][0]} {cve} {' '.join(product)}")
    return dict(out)
