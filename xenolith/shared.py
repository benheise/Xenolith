"""Which components do vendors ship that the watchlist lacks?

The watchlist's first group is software that products of different vendors bundle. This ranks every component in the stored
component lists by how many products contain it, and picks out those whose flaws meet the bar for a shared component
(CONTRIBUTING.md, "What belongs on the watchlist"): 7.0 or higher, reached over the network, and exploited or with public exploit
code. `python -m xenolith triage --cves` writes the result to data/triage/components.tsv. It is a proposal, like the rest of triage.

A component is known by its package URL, by a reviewed name (catalog/library_names.yaml) or, in a distribution's lists, by the name of the
distribution's package. Its flaws come from OSV.dev, from NVD's ranges for the projects library_names.yaml names, and from Debian's
statements. A flaw in a component that none of these name is not seen here.
"""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path

from . import libraries
from .build import iter_inventories
from .catalog import normalize_name
from .identity import product_key
from .statements.store import Store

# What a distribution says of a flaw covers every product built on it, so its statements don't count as other vendors'.
DISTRIBUTIONS = frozenset("amazon azurelinux debian docker gke redhat suse ubuntu".split())
# Maven groups whose artifacts are one project under one version, where a flaw is filed under whichever module holds it.
FAMILIES = ("io.netty:", "org.bouncycastle:", "org.eclipse.jetty:", "org.eclipse.jetty.")
MIN_VENDORS = 2                     # "listed in at least two of the stored vendor inventories"
FIELDS = ("rank", "component", "products", "vendors", "exposed", "flaws", "attacked", "newest", "named_by", "best", "cves", "in")


def family(key: tuple[str, str]) -> tuple[str, str]:
    """A module as the project it belongs to."""
    if key[0] == "Maven":
        for f in FAMILIES:
            if key[1].startswith(f):
                return "Maven", f.rstrip(":.")
    if key == ("npm", "lodash-es"):
        return "npm", "lodash"
    return key


def label(key: tuple[str, str]) -> str:
    kind, name = key
    return {"nvd": name.split(":")[-1], "distro": name, "": name}.get(kind, f"{name} ({kind})")


class Lists:
    """What the stored component lists hold: {component: the products}, without what the watchlist has."""

    def __init__(self, cat, data_dir: Path, names_file: Path):
        self.cat = cat
        self.names = libraries.Names(cat, names_file)
        self.advisories = libraries.Advisories(data_dir)
        self.products: dict[tuple[str, str], set[str]] = defaultdict(set)
        self.exposed: dict[tuple[str, str], dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))      # component -> CVE -> products that list an affected version
        self.lists = self.entries = 0
        everything: set[str] = set()
        for _, inv in iter_inventories(data_dir):
            self.lists += 1
            product = product_key(inv["supplier"], inv["product"])
            everything.add(product)
            hit = libraries.match(inv["components"], self.names, self.advisories)
            for i, c in enumerate(inv["components"]):
                self.entries += 1
                if (key := self.key(c)) is None:
                    continue
                self.products[key].add(product)
                for cve in hit.get(i, ()):
                    self.exposed[key][cve].add(product)
        self.count = len(everything)

    def key(self, c: dict) -> tuple[str, str] | None:
        """The project a listed component is, or None for one on the watchlist."""
        if self.cat.match_component(c["name"], c.get("version") or "", purl=c.get("purl") or ""):
            return None
        for target in self.names.of(c):
            return family((target[0], self.advisories.package(*target) or target[1]))
        return self.package(c["name"]) if c.get("pkg") == "distro" else ("", normalize_name(c["name"]))

    def package(self, name: str) -> tuple[str, str]:
        """A distribution's package as the project it is, when library_names.yaml says so."""
        name = normalize_name(name)
        for _, targets in self.names.named.get(name, []):
            if targets[0][0] == libraries.NVD:
                return targets[0]
        return "distro", name

    def vendors(self, key: tuple[str, str]) -> set[str]:
        return {p.split("/")[0] for p in self.products.get(key, ())}


def debian(data_dir: Path) -> dict[str, set[str]]:
    """{CVE: the source packages that Debian files it under and doesn't call unaffected}"""
    out: dict[str, set[str]] = defaultdict(set)
    store = Store(data_dir / "statements" / "debian")
    for year in store.year_files():
        for cve, _, groups in store.entries(year):
            for status, _, text, *_ in groups:
                if status != "n":
                    out[cve] |= {part.split(" ")[0] for part in re.sub(r"\(\+\d+ more\)", "", text).split(", ") if part.strip()}
    return out


def named_by(data_dir: Path, cves: set[str]) -> dict[str, set[str]]:
    """{CVE: the vendors, without the distributions, that say a product of theirs has or had it}"""
    out: dict[str, set[str]] = defaultdict(set)
    for folder in sorted((data_dir / "statements").iterdir()):
        if folder.is_dir() and folder.name not in DISTRIBUTIONS:
            store = Store(folder)
            for year in store.year_files():
                held = store.year(year)
                for cve in cves & held.keys():
                    for (supplier, product), status in store.answers(cve).items():
                        if status - {"n"}:
                            out[cve].add(product_key(supplier, product).split("/")[0])
    return out


def meets(row: dict) -> bool:
    """Whether a judged flaw meets the bar for a shared component."""
    said = set(row["evidence"].split("+")) - {"", "eu", "vulncheck-note", "record"}
    return bool(said) and row["score"] is not None and float(row["score"]) >= 7 and row["reach"] != ""


CONFIRMED = {"kev", "vulncheck", "cisa", "statement"}


def rank(lists: Lists, rows: list[dict], decided: set[str], data_dir: Path) -> list[dict]:
    """The components off the watchlist whose flaws meet the bar and that two vendors ship, those in most vendors' products first.
    `decided`: the CVEs on the watchlist or in candidates.yaml."""
    good = {r["cve"]: r for r in rows if r["cve"] not in decided and r["answer"] != "out" and not r["component"] and meets(r)}
    flaws: dict[tuple[str, str], set[str]] = defaultdict(set)
    for key, held in lists.advisories.rows.items():
        flaws[family(key)] |= {cve for cve, _, _ in held} & good.keys()
    for cve, packages in debian(data_dir).items():
        if cve in good:
            for p in packages:
                flaws[lists.package(p)].add(cve)
    flaws = {k: v for k, v in flaws.items() if v and len(lists.vendors(k)) >= MIN_VENDORS}
    named = named_by(data_dir, set().union(*flaws.values()) if flaws else set())
    out = []
    for key, cves in flaws.items():
        attacked = {c for c in cves if set(good[c]["evidence"].split("+")) & CONFIRMED}
        order = sorted(cves, key=lambda c: (c in attacked, float(good[c]["score"]), good[c]["published"], c), reverse=True)
        if key[0] not in ("distro", "nvd") and not any(lists.exposed[key].get(c) for c in cves):
            continue                                        # the lists say which version they hold, and none is affected
        exposed = set().union(*(lists.exposed[key].get(c, set()) for c in cves)) 
        out.append({"component": label(key), "products": len(lists.products[key]), "vendors": len(lists.vendors(key)), "exposed": len(exposed), "flaws": len(cves),
                    "attacked": len(attacked), "newest": max(good[c]["published"] for c in cves), "named_by": len(set().union(*(named.get(c, set()) for c in cves))),
                    "best": good[order[0]]["title"], "cves": " ".join(order[:12]), "in": ", ".join(sorted(exposed or lists.products[key])[:6])})
    out.sort(key=lambda r: (-r["vendors"], -r["products"], r["component"]))
    return [{"rank": i, **r} for i, r in enumerate(out, 1)]
