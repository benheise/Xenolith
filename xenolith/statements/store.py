"""The committed store of vendor statements: data/statements/<feed>/.

    products.tsv     one product per line, "supplier<TAB>product"; a product's number is its line, from 0.
                     Lines are only ever added, so the numbers in the year files keep their meaning.
    documents.tsv    for feeds whose advisories cover several CVEs, numbered the same way:
                     "url<TAB>release<TAB>date<TAB>title<TAB>provider<TAB>page<TAB>reader". `release` is what the
                     provider's list says about the file, to tell when it changed; `page` is the readable page, when it is
                     not the url; `reader` is the version of our own code that read it (csaf.PARSER_VERSION).
                     A document that changes keeps its line; one that is withdrawn keeps its number and loses its
                     release and its rows.
    disputed.jsonl   for the same feeds, what the second reader (second.py) holds against a "fixed", by document:
                     ["url", [[["CVE-2024-6387"], "supplier", "product", "the vendor's sentence"]]]
    <year>.ndjson    one line per CVE, by CVE number:
                     ["CVE-2024-6387", "2026-12-10", [["f", "1-6,9", "openssh 9.6p1-150600.6.9.1"], ["n", "12-15", ""]]]
                     Each group is [status, products, detail] and, in feeds with documents, [..., document number].
                     Statuses are the letters of readers.STATUS. A line ends in the address of the CVE's file where the
                     feed's `file` pattern (catalog/statement_feeds.yaml) doesn't lead to it.

Plain sorted text, one CVE per line: a day's changes are a small diff, and Git packs them well.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Iterable, Iterator

from . import drift
from .readers import WORST, Rows


def cve_key(cve: str) -> tuple[int, int]:
    _, year, number = cve.split("-")
    return int(year), int(number)


def pack(numbers: Iterable[int]) -> str:
    """{1,2,3,4,9} -> '1-4,9'."""
    out: list[str] = []
    start = last = None
    for n in sorted(set(numbers)):
        if last is not None and n == last + 1:
            last = n
            continue
        if start is not None:
            out.append(str(start) if start == last else f"{start}-{last}")
        start = last = n
    if start is not None:
        out.append(str(start) if start == last else f"{start}-{last}")
    return ",".join(out)


def unpack(text: str) -> list[int]:
    out: list[int] = []
    for part in text.split(",") if text else []:
        a, _, b = part.partition("-")
        out.extend(range(int(a), int(b or a) + 1))
    return out


def _field(text: str) -> str:
    return " ".join((text or "").split())


def _by_unit(cve: str, groups: list[list]) -> dict[int | str, list[list]]:
    """A CVE's groups by the number of the document that has them. In a feed without documents all of them are the CVE's."""
    out: dict[int | str, list[list]] = defaultdict(list)
    for g in groups:
        out[g[3] if len(g) > 3 else cve].append(g)
    return out


def _letters(groups: list[list]) -> dict[tuple, set[str]]:
    """(document or None, product number) -> status letters, of a CVE's groups."""
    out: dict[tuple, set[str]] = defaultdict(set)
    for status, numbers, _, *document in groups:
        for n in unpack(numbers):
            out[(*document, n)].add(status)
    return out


def _write_lines(path: Path, rows: list) -> None:
    """One JSON value per line; no file where there is nothing to say."""
    if rows:
        path.write_text("".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n" for r in rows), encoding="utf-8")
    else:
        path.unlink(missing_ok=True)


class Table:
    """An append-only list of lines, each known by its number."""

    def __init__(self, path: Path, width: int, key_width: int):
        self.path, self.width, self.key_width = path, width, key_width
        self.rows: list[list[str]] = []
        if path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                self.rows.append((line.split("\t") + [""] * width)[:width])
        self.index = {tuple(r[:key_width]): i for i, r in enumerate(self.rows)}

    def number(self, *fields: str) -> int:
        row = [_field(f) for f in fields] + [""] * (self.width - len(fields))
        key = tuple(row[: self.key_width])
        n = self.index.get(key)
        if n is None:
            n = self.index[key] = len(self.rows)
            self.rows.append(row)
        elif len(fields) > self.key_width:
            self.rows[n] = row
        return n

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text("".join("\t".join(r) + "\n" for r in self.rows), encoding="utf-8")


class Store:
    """One feed's statements. Load what is there, change it, save it."""

    def __init__(self, folder: Path):
        self.folder = folder
        self.products = Table(folder / "products.tsv", 2, 2)
        self.documents = Table(folder / "documents.tsv", 7, 1)
        self.years: dict[int, dict[str, list]] = {}
        self._dirty: set[int] = set()
        self._read: set[int | str] = set()                      # what was read since it was loaded: numbers of documents or, in a feed without them, CVEs
        self._where: dict[int, set[str]] | None = None          # document -> the CVEs it has rows for
        disputes = folder / "disputed.jsonl"
        self.disputed: dict[str, list] = dict(map(json.loads, disputes.read_text(encoding="utf-8").splitlines())) if disputes.exists() else {}

    # -- reading

    def year_files(self) -> list[int]:
        return sorted(int(p.stem) for p in self.folder.glob("*.ndjson"))

    def year(self, year: int) -> dict[str, list]:
        if year not in self.years:
            path = self.folder / f"{year}.ndjson"
            rows = (json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()) if path.exists() else ()
            self.years[year] = {r[0]: r for r in rows}
        return self.years[year]

    def entries(self, year: int) -> Iterator[tuple[str, str, list[list]]]:
        """(CVE, date, groups) for a year, groups as stored."""
        for cve, date, groups, *_ in self.year(year).values():
            yield cve, date, groups

    def file(self, cve: str) -> str:
        """The address of a CVE's file, where the feed's `file` pattern doesn't lead to it."""
        return "".join(self.year(cve_key(cve)[0]).get(cve, [])[3:])

    def cves(self) -> list[str]:
        """Every CVE the store has a statement on."""
        return [cve for y in sorted(set(self.year_files()) | set(self.years)) for cve in self.year(y)]

    def answers(self, cve: str, document: int | None = None) -> dict[tuple[str, str], set[str]]:
        """(supplier, product) -> the status letters that a CVE has for it, in one document or in all."""
        out: dict[tuple[str, str], set[str]] = defaultdict(set)
        for group in self.year(cve_key(cve)[0]).get(cve, [cve, "", []])[2]:
            if document is None or group[3:] == [document]:
                for n in unpack(group[1]):
                    out[tuple(self.products.rows[n])].add(group[0])
        return dict(out)

    def changes(self, *, settling: bool = False) -> tuple[Counter, int, str]:
        """What became of the stored answers of each advisory that was read again (see drift.change), how many advisories with an answer are on disk,
        and "advisories". A feed without them has CVEs instead: one advisory of NetApp's names 129, and is one piece of news. To be asked before
        save()."""
        became: dict[int | str, str] = {}
        for path in self.folder.glob("*.ndjson"):
            held = self.year(int(path.stem))
            for line in path.read_text(encoding="utf-8").splitlines():
                cve, _, groups, *_ = json.loads(line)
                now = _by_unit(cve, held[cve][2]) if cve in held else {}
                for unit, then in _by_unit(cve, groups).items():
                    same = now.get(unit, then) == then
                    news = "" if same else drift.change(_letters(then), _letters(now[unit]), settling=settling)
                    became[unit] = max(became.get(unit, ""), news, key=drift.NEWS.index)
        return Counter(became[unit] for unit in became.keys() & self._read), len(became), "advisories" if self.documents.rows else "CVEs"

    # -- writing

    def _groups(self, rows: Rows, document: int | None = None) -> list[list]:
        out = []
        for (status, detail), products in rows.items():
            numbers = pack(self.products.number(s, p) for s, p in products)
            out.append([status, numbers, detail] + ([document] if document is not None else []))
        out.sort(key=lambda g: (WORST.index(g[0]), g[2], g[1]))
        return out

    def put(self, cve: str, date: str, rows: Rows, file: str = "") -> None:
        """Replace a CVE's statements (feeds with one document per CVE). `file` as in file()."""
        year = cve_key(cve)[0]
        said = [self._groups(rows)] + ([file] if file else [])
        held = self.year(year)
        self._read.add(cve)
        if held.get(cve, [])[2:] != said:
            held[cve] = [cve, date, *said]
            self._dirty.add(year)

    def holds(self, cve: str) -> bool:
        return bool(cve) and cve in self.year(cve_key(cve)[0])

    def drop(self, cve: str) -> bool:
        """Take a CVE out, when the vendor took its statement back. Whether there was one."""
        year = cve_key(cve)[0]
        held = self.year(year).pop(cve, None) is not None
        if held:
            self._dirty.add(year)
        return held

    def clear(self) -> None:
        """Start over from a complete download; products and documents keep their numbers."""
        for y in self.year_files():
            self.years[y] = {}
            self._dirty.add(y)
        self._where = {}

    def change(self, url: str, records: list[tuple[str, Rows]]) -> str:
        """What an advisory's new statements make of its stored ones (see drift.change)."""
        self._index_documents()
        n = self.documents.index.get((_field(url),))
        before = {(cve, *p): said for cve in self._where.get(n, ()) for p, said in self.answers(cve, n).items()}
        after: dict[tuple, set[str]] = defaultdict(set)
        for cve, rows in records if before else ():
            for (status, _), products in rows.items():
                for supplier, product in products:
                    after[cve, _field(supplier), _field(product)].add(status)
        return drift.change(before, after)

    def put_document(self, url: str, release: str, date: str, title: str, provider: str, page: str,
                     records: list[tuple[str, Rows]], disputed: Iterable[list] = (), reader: str = "") -> None:
        """Replace one advisory's statements, across every CVE it names, and what the second reader holds against them."""
        self.drop_document(url)
        n = self.documents.number(url, release, date, title, provider, page, reader)
        self._read.add(n)
        for cve, rows in records:
            if not rows:                                             # named, and nothing said about any product
                continue
            year = cve_key(cve)[0]
            held = self.year(year).setdefault(cve, [cve, date, []])
            held[2] = sorted(held[2] + self._groups(rows, n), key=lambda g: (WORST.index(g[0]), g[3], g[2], g[1]))
            held[1] = max(held[1], date)
            self._where[n].add(cve)
            self._dirty.add(year)
        if disputed := list(disputed):
            self.disputed[url] = disputed

    def document(self, url: str) -> list[str] | None:
        """[url, release, date, title, provider, page, reader] of an advisory, when it is stored."""
        n = self.documents.index.get((_field(url),))
        return self.documents.rows[n] if n is not None else None

    def withdraw_document(self, url: str) -> None:
        """Take back an advisory that its provider no longer lists. Without a release it is read again if it returns."""
        self.drop_document(url)
        self.document(url)[1] = ""

    def _index_documents(self) -> None:
        if self._where is None:
            self._where = {}
            for y in self.year_files():
                for cve, _, groups in self.entries(y):
                    for g in groups:
                        self._where.setdefault(g[3], set()).add(cve)

    def speaks(self, url: str) -> bool:
        """Whether the store has a statement from an advisory."""
        self._index_documents()
        return bool(self._where.get(self.documents.index.get((_field(url),))))

    def drop_document(self, url: str) -> None:
        self.disputed.pop(url, None)
        self._index_documents()
        n = self.documents.index.get((_field(url),))
        for cve in self._where.get(n, ()):
            year = cve_key(cve)[0]
            held = self.year(year).get(cve)
            if held:
                held[2] = [g for g in held[2] if g[3] != n]
                if not held[2]:
                    del self.year(year)[cve]
                self._dirty.add(year)
        self._where[n if n is not None else len(self.documents.rows)] = set()

    def save(self) -> dict:
        self.folder.mkdir(parents=True, exist_ok=True)
        self.products.save()
        if self.documents.rows:
            self.documents.save()
            _write_lines(self.folder / "disputed.jsonl", sorted(self.disputed.items()))
        for y in sorted(self._dirty):
            rows = [self.years[y][c] for c in sorted(self.years[y], key=cve_key)]
            _write_lines(self.folder / f"{y}.ndjson", rows)
        self._dirty.clear()
        return self.counts()

    def counts(self) -> dict:
        """How much the feed says: CVEs, products, and CVE-product pairs by status."""
        pairs: dict[str, int] = defaultdict(int)
        cves = 0
        used: set[int] = set()
        for y in sorted(set(self.year_files()) | set(self.years)):
            for _, _, groups in self.entries(y):
                cves += 1
                for g in groups:
                    ids = unpack(g[1])
                    used.update(ids)
                    pairs[g[0]] += len(ids)
        return {"cves": cves, "products": len(used), "pairs": {k: pairs[k] for k in WORST if pairs[k]}}
