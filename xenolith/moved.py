"""Product addresses that changed, so links to the old ones keep working.

A product's address on the site is its key (#p=<key>), and a key changes when an alias in
catalog/identity.yaml, a name rule or a shared CPE joins, splits or renames products. Every build
compares the product list it is about to replace with the new one: for each key that is gone, the
old entry's names are put through today's rules, and if that leads to a live product the change
goes in the ledger, data/history/moved_products.json. The ledger is only added to. The site reads
docs/data/moved.json, the same list with chains followed and dead ends left out.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

from .identity import product_key


def find(entry: dict, live: set[str], remap: dict[str, str]) -> str | None:
    """Where the product of an old products.json entry lives now, or None."""
    supplier, _, product = entry["k"].partition("/")
    names = [(entry["s"], entry["p"]), (supplier.replace("-", " "), product.replace("-", " "))]
    for key in (product_key(s, p) for s, p in names):
        key = remap.get(key, key)
        if key in live and key != entry["k"]:
            return key
    return None


def resolve(ledger: dict[str, str], live: set[str]) -> dict[str, str]:
    """Old address -> live address. An address in use again is that product's, not a redirect."""
    out = {}
    for old in ledger:
        if old in live:
            continue
        key, seen = old, set()
        while key in ledger and key not in live and key not in seen:
            seen.add(key)
            key = ledger[key]
        if key in live:
            out[old] = key
    return out


def load(path: Path) -> dict[str, str]:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def update(previous: Iterable[dict], live: set[str], remap: dict[str, str], ledger_path: Path) -> tuple[dict[str, str], list[str]]:
    """Add this build's moves to the ledger. Returns (redirects for the site, lost addresses):
    products with statements or an inventory whose old address now leads nowhere."""
    ledger = load(ledger_path)
    before = dict(ledger)
    gone = [e for e in previous if e["k"] not in live]
    for entry in gone:
        if (to := find(entry, live, remap)):
            ledger[entry["k"]] = to
    if ledger != before:
        ledger_path.parent.mkdir(parents=True, exist_ok=True)
        ledger_path.write_text(json.dumps(dict(sorted(ledger.items())), ensure_ascii=False, indent=0) + "\n", encoding="utf-8")
    redirects = resolve(ledger, live)
    lost = sorted(e["k"] for e in gone if (e.get("n") or e.get("inv")) and e["k"] not in redirects)
    return redirects, lost
