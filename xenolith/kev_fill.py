"""A place in the census for every flaw in CISA's Known Exploited Vulnerabilities list.

catalog/components.yaml is the watchlist: chosen by the rules in CONTRIBUTING.md and written by hand. Those
rules leave out flaws rated below 7.0, retired and niche products, home and phone products, cloud services
and protocol flaws. They are exploited all the same, and somebody runs them. So the refresh writes the rest
of KEV to catalog/kev_rest.yaml: a flaw in a product the watchlist already has joins that entry, and the
others get one entry per product, named as CISA names it.

These entries have a page, a card and a score, and compete for the Threats list like every other flaw. They
give no version ranges. catalog/kev_reviewed.yaml says which of them somebody has looked at. One that CISA has
added since says on its card that nobody has, and the checks that look for work (advisories, notable, kev
--coverage) go on naming it. A flaw added to components.yaml leaves this file on the next run.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict

import yaml

from .identity import name_words
from .model import make_assertion, product_key, slug, stamp

KEV_PAGE = "https://github.com/cisagov/kev-data/blob/main/known_exploited_vulnerabilities.csv"
SOURCE = "cisa-kev"           # of the rows below: CISA's word that a product is attacked, which is not a statement by its vendor
SAME_PRODUCT = 0.95           # a KEV product joins an entry when this share of its listed flaws is already there
VAGUE = re.compile(r"(?:multiple|various|several)\b", re.I)          # "Multiple Products", "Multiple Routers": names no product
RETIRED = re.compile(r"\bimpacted products? (?:is|are)\b[^.]*\bend.of.(?:life|service)|\ball associated hardware revisions have reached their end", re.I)
SUPPORTED = re.compile(r"\bapply updates\b|\bsupported versions\b", re.I)
HEADER = """\
# Written by `python -m xenolith kev --fill` in the daily refresh. Don't edit it by hand.
#
# The flaws in CISA's Known Exploited Vulnerabilities list that the watchlist's rules leave out (see
# CONTRIBUTING.md, "The rest of KEV"). Who has looked at them is in kev_reviewed.yaml. To give one a full
# entry, add it to components.yaml: the next run drops it here.
"""


def _words(text: str) -> str:
    return " ".join((text or "").split())


def display_name(vendor: str, product: str) -> str:
    """'Plex' + 'Media Server' -> 'Plex Media Server'; the vendor isn't said twice."""
    vendor, product = _words(vendor), _words(product)
    if VAGUE.match(product):
        return f"{vendor} (several products)"
    return product if product.lower().startswith(vendor.lower()) else f"{vendor} {product}"


def _order(cve: str) -> tuple[int, int]:
    _, year, number = cve.split("-")
    return int(year), int(number)


def plan(kev: list[dict], entered: dict[str, str], components: dict) -> dict:
    """What catalog/kev_rest.yaml should hold.

    `entered` maps the CVEs of components.yaml to their component; `components` are that file's entries.
    A flaw joins an entry only when nearly all of the same KEV product's flaws are there, and the entry
    stands for a product: a library or engine matched by name or version would flag its users wrongly."""
    homes: dict[tuple[str, str], Counter] = defaultdict(Counter)
    for r in kev:
        cid = entered.get(r["cveID"].upper())
        if cid:
            homes[(_words(r["vendorProject"]), _words(r["product"]))][cid] += 1
    joined: dict[str, list[str]] = defaultdict(list)
    fresh: dict[str, dict] = {}
    for r in kev:
        cve = r["cveID"].upper()
        if cve in entered:
            continue
        vendor, product = _words(r["vendorProject"]), _words(r["product"])
        votes = homes.get((vendor, product))
        if votes:
            cid, n = votes.most_common(1)[0]
            comp = components[cid]
            if n / sum(votes.values()) >= SAME_PRODUCT and not comp.notices_names and not comp.affected:
                joined[cid].append(cve)
                continue
        cid = "kev-" + slug(display_name(vendor, product))[:60].strip("-")
        entry = fresh.setdefault(cid, {"id": cid, "name": display_name(vendor, product), "vendor": vendor, "product": product, "cves": []})
        entry["cves"].append(cve)
    return {"joined": {c: sorted(v, key=_order) for c, v in sorted(joined.items())},
            "components": [{**e, "cves": sorted(e["cves"], key=_order)} for _, e in sorted(fresh.items())]}


def dump(planned: dict) -> str:
    return HEADER + yaml.safe_dump(planned, sort_keys=False, allow_unicode=True, width=120, default_flow_style=None)


def status_of(action: str) -> str:
    """What CISA's required action says about the product. "Apply updates per vendor instructions" is its standard
    sentence up to 2024, also for products that never got an update (D-Link DNS-320), so it says nothing about a fix.
    Where it retires a part of the product only (SharePoint 2013, the Flash Player in Adobe Reader), it doesn't either."""
    return "affected" if RETIRED.search(action) and not SUPPORTED.search(action) else "unknown"


def assertions(kev: list[dict], filled: dict[str, str]) -> list[dict]:
    """One row per product and component for the flaws in `filled` ({CVE: component}): CISA says the product
    is being exploited. KEV entries for "multiple products" name none, so they get no row."""
    rows: dict[tuple[str, str, str], dict] = {}
    for r in kev:
        cve = r["cveID"].upper()
        cid = filled.get(cve)
        vendor, product = _words(r["vendorProject"]), _words(r["product"])
        if not cid or VAGUE.match(product):
            continue
        held = rows.setdefault((cid, vendor, product), {"cves": {}, "date": ""})
        held["cves"][cve] = status_of(r.get("requiredAction") or "")
        held["date"] = max(held["date"], r.get("dateAdded") or "")
    out = []
    for (cid, vendor, product), held in sorted(rows.items()):
        a = make_assertion(component=cid, supplier=vendor, product=product, version="", cves=held["cves"], evidence="tracker",
                           source=SOURCE, publisher="CISA", source_url=KEV_PAGE, updated=held["date"], exploitation="exploited",
                           notes="CISA lists " + ("this" if len(held["cves"]) == 1 else "each of these") + " as exploited in this product.")
        out.append(stamp(a, "auto-discovered", [KEV_PAGE]))
    return out


def _named(key: str, product: str, rows: list[dict]) -> str:
    """The product of `rows` that CISA's name means: "ADC and NetScaler Gateway" is NetScaler ADC, "iOS" is iOS and iPadOS, and "Multiple Products"
    are any. The nearest name of the same vendor wins; without one it is the product with this key."""
    vendor = key.split("/", 1)[0]
    words = frozenset() if VAGUE.match(product) else name_words(vendor, product)
    near = [(len(words ^ theirs), a["product_key"]) for a in rows if a["product_key"].split("/", 1)[0] == vendor
            and (words <= (theirs := name_words(vendor, a["product"])) or theirs <= words)]
    return key if any(k == key for _, k in near) else min(near)[1] if near else key


def counted(watched: dict[str, str], kev: dict[str, dict], actions: dict[str, str], rows: list[dict], remap: dict[str, str]) -> list[dict]:
    """The rows as the score and the cards count them. CISA's word on a listed flaw counts alike, whoever entered it and in whatever words: one
    product (build.in_reach), open only where CISA says that its support has ended, and no statement by its vendor. A listed flaw without such a
    row gets one here, "Multiple Products" included. `watched` maps CVEs to components, `actions` CVEs to CISA's required action."""
    out, said, on = [], set(), defaultdict(list)
    for a in rows:
        if a["source_url"] == KEV_PAGE:
            a = {**a, "source": SOURCE, "cves": {cve: status_of(actions.get(cve, "")) for cve in a["cves"]}}
            said |= {(a["component"], cve) for cve in a["cves"]}
        for cve in a["cves"]:
            on[a["component"], cve].append(a)
        out.append(a)
    for cve, cid in sorted(watched.items()):
        if cve in kev and (cid, cve) not in said:
            vendor, product = _words(kev[cve]["vendor"]), _words(kev[cve]["product"])
            key = product_key(vendor, product)
            out.append({"component": cid, "cves": {cve: status_of(actions.get(cve, ""))}, "source": SOURCE, "source_url": KEV_PAGE,
                        "product_key": _named(remap.get(key, key), product, on[cid, cve])})
    return out
