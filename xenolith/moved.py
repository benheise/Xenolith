"""Product addresses that changed, so links to the old ones keep working.

A product's address on the site is its key (#p=<key>), and a key changes when an alias in
catalog/identity.yaml, a name rule or a shared CPE joins, splits or renames products. Every build
compares the product list it is about to replace with the new one. A key that is gone goes in the
ledger, data/history/moved_products.json, with the names its page showed. Those names are put
through today's rules on every build, so a forward follows later renames and a corrected mistake.
That list has one product in seven. The others are known from CVE records or vendors' feeds alone,
and for them it takes tools/check_moved.py, which compares every address before and after a change.
What the nightly data renames among them isn't recorded: such an address opens a page that shows the
closest names.

The ledger is {old key: [current key or null, supplier, product]}. Null means the rules find no live
product: it was removed, or its source renamed it or dropped it. Such an address, too, opens the page
with the closest names. An entry stays for good, unless a product has its address again and today's
rules no longer lead the old names elsewhere. For a rename the rules can't connect, add the pair to
catalog/moved_products.yaml, which wins over the ledger.

Not noticed: two products trading names, since both addresses stay in use.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

import yaml

from .identity import product_key


def find(old: str, supplier: str, product: str, live: set[str], remap: dict[str, str]) -> str | None:
    """Where the product that had the address `old` lives now, or None."""
    sup, _, prod = old.partition("/")
    for s, p in ((supplier, product), (sup.replace("-", " "), prod.replace("-", " "))):
        key = product_key(s, p)
        key = remap.get(key, key)
        if key in live and key != old:
            return key
    return None


def resolve(pairs: dict[str, str], live: set[str]) -> dict[str, str]:
    """Old address -> live address, chains followed. An address in use again is that product's."""
    out = {}
    for old in pairs:
        if old in live:
            continue
        key, seen = old, set()
        while key in pairs and key not in live and key not in seen:
            seen.add(key)
            key = pairs[key]
        if key in live:
            out[old] = key
    return out


def load(path: Path) -> dict[str, list]:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def save(path: Path, ledger: dict[str, list]) -> None:
    """One entry a line, so changes are readable and merge cleanly."""
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = ",\n".join(f"{json.dumps(k, ensure_ascii=False)}: {json.dumps(v, ensure_ascii=False)}" for k, v in sorted(ledger.items()))
    path.write_text("{\n" + lines + "\n}\n" if lines else "{}\n", encoding="utf-8")


def load_manual(path: Path) -> dict[str, str]:
    return dict(yaml.safe_load(path.read_text(encoding="utf-8")) or {}) if path.exists() else {}


def update(previous: Iterable[dict], live: set[str], remap: dict[str, str], ledger_path: Path,
           manual: dict[str, str] | None = None) -> tuple[dict[str, str], list[str]]:
    """Bring the ledger up to date. Returns (redirects for the site, newly lost addresses):
    products with statements or an inventory whose old address leads nowhere."""
    ledger = load(ledger_path)
    before = {k: list(v) for k, v in ledger.items()}
    manual = manual or {}
    gone = {e["k"]: e for e in previous if e["k"] not in live}
    for key, e in gone.items():
        if (e.get("n") or e.get("inv")) or key in ledger or find(key, e["s"], e["p"], live, remap):
            ledger[key] = [None, e["s"], e["p"]]           # an entry from before is about the product that had the address then
    for old, (to, supplier, product) in list(ledger.items()):
        to = find(old, supplier, product, live, remap) or (to if old not in live else None)
        if to or old not in live:
            ledger[old] = [to, supplier, product]
        else:
            del ledger[old]
    if ledger != before:
        save(ledger_path, ledger)
    redirects = resolve({**{k: v[0] for k, v in ledger.items() if v[0]}, **manual}, live)
    lost = sorted(k for k, e in gone.items() if (e.get("n") or e.get("inv")) and k not in redirects)
    return redirects, lost
