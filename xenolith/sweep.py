"""Flaws with a public exploit that no daily check brought up, from what the census already stores.

`advisories` leaves out the components marked `cve_watch: false` (most came with the KEV backfill), `notable` and the
hourly feed watch tell what is new on the day, and a feed's first reading is silent. So a flaw that was there before
those checks existed, in a product known to be attacked, can stay unnoticed: Ivanti Virtual Traffic Manager's
CVE-2026-141275 (9.8, no login) was on none of the lists for three weeks. This goes back instead of forward. It takes
every CVE that data/spine/lookup.json knows a Metasploit exploit module or a Nuclei template for, keeps those that CISA
calls automatable with total impact, reads their records, and prints those that are rated 9.0 or higher, need no login
and no user action, and are neither on the watchlist nor in catalog/candidates.yaml.

A line is a lead. It says that a public tool exists, never that somebody is attacked with it.
"""

from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import cve_watch, cvebase, fetch, notable
from .identity import product_key
from .model import read_ndjson
from .sources import cvelist

WORKERS = 12
# Words of a component's name that say nothing about which product it is.
FILLER = set("a and apache based by com community core data edition enterprise for formerly in including inc management manager "
             "microsoft of on oracle platform red hat server service shared software system systems the to vmware web with".split())


def armed(entry: dict) -> list[str]:
    """What is public for a CVE in lookup.json: "metasploit" for an exploit module (not a scanner), "nuclei" for a template."""
    return (["metasploit"] if any(m.get("t") == "exploit" for m in entry.get("m") or []) else []) + (["nuclei"] if entry.get("u") else [])


def pick(lookup: dict[str, dict], rows: dict[str, dict], known: set[str], since: str) -> list[str]:
    """The CVEs whose records are worth reading: published since then, armed, automatable with total impact, not known, not in KEV."""
    return sorted((c for c, e in lookup.items() if c not in known and not e.get("k") and armed(e)
                   and (r := rows.get(c)) and r["published"] >= since and r["ssvc"][1:] == "yt"), key=cvelist.cve_order)


def _words(text: str) -> list[str]:
    return re.findall(r"[a-z0-9][a-z0-9.+-]*", re.sub(r"\([^)]*\)", " ", text.lower()))


class Products:
    """Which component of the watchlist a CVE record is about: by the names in its `cve_products`, by a product that one of its own flaws
    is filed under, or by the words of its name in what the record says of itself."""

    def __init__(self, components, data_dir: Path):
        self.matchers = [cve_watch.Matcher(c) for c in components]
        # A library's flaws are filed under the many products that ship it, so only entries that stand for a product count here.
        single = [c for c in components if not c.notices_names and not c.affected]
        self.names = {c.id: (set(_words(c.name)), names) for c in single if (names := set(_words(c.name)) - FILLER)}
        self.full = {c.id: c.name for c in single}
        homes = {cve: c.id for c in single for cve in c.cves}
        filed: dict[str, dict[str, int]] = {}
        listed = [(p["supplier"], p["product"], p.get("cves") or []) for p in read_ndjson(data_dir / "spine" / "products.ndjson")]
        for supplier, product, cves in listed + cvelist.read_few(data_dir):
            for cve in cves:
                if cve in homes:
                    held = filed.setdefault(product_key(supplier, product), {})
                    held[homes[cve]] = held.get(homes[cve], 0) + 1
        self.filed = {key: next(iter(held)) for key, held in filed.items() if len(held) == 1}

    def of(self, record: dict) -> str | None:
        for m in self.matchers:
            if m.entries and m.matches(record):
                return m.id
        ids, title = cve_watch.identities(record)
        for i in ids:
            if i["product"] and (cid := self.filed.get(product_key(i["vendor"], i["product"]))):
                return cid
        cna = (record.get("containers") or {}).get("cna") or {}
        # Its whole name in the first sentences, for a record that names a part of the product (Oracle's name the module), or the
        # telling words of it in the title and the product names. One common word on its own ("omi", "windows") proves nothing.
        named = set(_words(" ".join([title, *(f"{i['vendor']} {i['product']}" for i in ids)])))
        said = " ".join(d.get("value", "")[:300] for d in cna.get("descriptions") or [])
        hits = [(len(whole), cid) for cid, (whole, telling) in self.names.items()
                if (len(whole) > 1 and " ".join(_words(self.full[cid])) in " ".join(_words(said))) or
                (telling <= named and (len(telling) > 1 or whole == telling and any(whole in (set(_words(i["product"])), set(_words(i["vendor"]))) for i in ids)))]
        return max(hits)[1] if hits else None


def run(cat, candidates, lookup: dict[str, dict], data_dir: Path, since: str, get=fetch.get) -> tuple[list[dict], list[str], int]:
    """(leads, the CVEs whose record couldn't be read, records read). Leads in a listed product come first, newest first."""
    rows = {c: r for y in cvebase.years(data_dir) if y >= int(since[:4]) - 2 for r in cvebase.read_year(data_dir, y) for c in [r["cve"]]}
    todo = pick(lookup, rows, set(cat.reviewed) | set(candidates), since)
    products = Products([c for c in cat.components.values() if not c.fill], data_dir)
    leads, unread = [], []
    with ThreadPoolExecutor(WORKERS) as pool:
        for cve, record in zip(todo, pool.map(lambda c: notable._record(c, get), todo)):
            if record is None:
                unread.append(cve)
            elif notable.critical_no_login(record):
                leads.append({**notable.describe(cve, record), "component": products.of(record), "armed": armed(lookup[cve])})
    leads.sort(key=lambda x: x["published"], reverse=True)
    leads.sort(key=lambda x: not x["component"])
    return leads, unread, len(todo) - len(unread)


def called(cat, candidates, data_dir: Path, stated: set[str] | None = None) -> list[dict]:
    """The flaws rated 7.0 or higher that a CVE record of VulnCheck's own calls exploited, and that are in neither KEV, the watchlist nor the candidates.
    With `stated`, the CVEs that a statement calls exploited, one on the watchlist that lacks such a statement is listed too."""
    known = (set(cat.reviewed) if stated is None else set(cat.reviewed) & stated) | set(candidates)
    lookup = json.loads((data_dir / "spine" / "lookup.json").read_text(encoding="utf-8"))["cves"]
    products = Products([c for c in cat.components.values() if not c.fill], data_dir)
    out = [{**r, "component": products.filed.get(product_key(r["vendor"], r["product"]))} for r in cvebase.read_vulncheck(data_dir)
           if r["cve"] not in known and r["score"] and float(r["score"]) >= 7.0 and not (lookup.get(r["cve"]) or {}).get("k")]
    out.sort(key=lambda r: r["published"], reverse=True)
    return sorted(out, key=lambda r: not r["component"])
