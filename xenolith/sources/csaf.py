"""Crawl CSAF 2.x providers and turn statements about watchlist CVEs into assertions.

A vendor advisory that says "product P is known_affected / fixed /
known_not_affected by CVE-X", where CVE-X belongs to a watchlist component,
is evidence about whether P embeds that component. This is the main automated
source of composition facts for closed-source products.

Crawling is incremental. Per provider, data/state/csaf/<provider>.json records
each document's release date and the CVEs it mentions, so unchanged documents
are not fetched again. Extracted assertions live in
data/assertions/csaf/<provider>.ndjson and are replaced per document when
that document changes.
"""

from __future__ import annotations

import csv
import hashlib
import html
import io
import json
import re
import time
from collections import Counter, defaultdict
from datetime import date, datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Iterable
from urllib.parse import urljoin

import yaml

from .. import fetch
from ..catalog import Catalog
from ..identity import decoded
from ..model import VERDICT_PRIORITY, make_assertion, read_ndjson, slug, stamp, write_ndjson
from ..statements import cisco, drift, names as releases, packages, remedies, subjects

SOURCE_ID = "csaf"
# Bump when parse_advisory extracts more: documents that matched the watchlist
# are re-fetched once so their stored statements pick up the new fields.
# 2: CPEs from product_identification_helper; 3: CPE 2.2 URIs; 4: installed_on names the installed product, A-B
# product IDs; 5: "fixed" and "workaround" only where a remediation's text offers one; 6: and offers it to this product;
# 7: Cisco's tables of releases, updates that leave a flaw out, "fixed" releases that are only announced; 8: a Red Hat
# release takes in the fixes of its repositories, a new hardware version is no update
# The statement store keeps the same number for each advisory in the "vendors" feed: bump it for a change to anything in
# xenolith/statements/ that reads one, too.
PARSER_VERSION = 8
# Relationship categories where product_reference can be the product the statement is about
# (see _installed_is_the_product). For the component categories (default_component_of and the
# like, Red Hat's package-in-a-product) the product is always relates_to_product_reference.
INSTALLED = {"installed_on", "installed_with"}

CSAF_STATUS = {
    "known_affected": "affected",
    "first_affected": "affected",
    "last_affected": "affected",
    "fixed": "fixed",
    "first_fixed": "fixed",
    "recommended": "fixed",
    "known_not_affected": "not_affected",
    "under_investigation": "under_investigation",
}
VERSION_CATEGORIES = {"product_version", "product_version_range", "service_pack", "patch_level"}
PUBLIC_TLP = {"WHITE", "CLEAR"}
RESTRICTED_TLP_DIRS = ("amber", "amber+strict", "green", "red")
FILENAME_CVE = re.compile(r"cve-(\d{4})-(\d{4,})", re.IGNORECASE)
GONE = 0.02              # a provider's list that lacks more than this share of the stored advisories is not believed
CATALOG = Path(__file__).resolve().parent.parent.parent / "catalog"
CORRECTIONS = CATALOG / "csaf_corrections.yaml"
MICROSOFT_PRODUCTS = CATALOG / "microsoft_products.yaml"


# ---------------------------------------------------------------- product tree

def _cpe_vp(cpe: str | None) -> str | None:
    from .cvelist import cpe_vendor_product
    return cpe_vendor_product(cpe) if cpe else None


# What some vendors file products under, or call a part of one: "Software > ibaPDA", "ABB M2M Gateway > SW".
SORT_OF_PRODUCT = re.compile(r"(?:hard|soft|firm)ware|[hsf]w", re.I)
# A template's example text that a vendor left in the file, or a coordinator's word for "more than one".
NO_VENDOR = re.compile(r"\s*(?:(?:generic[ _])?vendor(?:[ _]name)?|n/?a|unknown|unspecified|(?:multiple|various|several)(?: open source| vendors)?)\s*", re.I)
# Entries under a product branch that name no product.
NO_PRODUCT = re.compile(r"no product currently identified as affected|affected product\(s\)|cve reference score|n/a", re.I)
SEVERAL = "Several vendors"          # whose a product is when a coordinator names no vendor
BARE_VERSION = re.compile(r"v?\d+(?:\.\d+)+", re.I)


def _from_path(path: list[tuple[str, str]], full_name: str, helper: dict | None = None) -> dict:
    """Vendor, product and version from the branches that lead to an ID. The product is the last branch filed as a
    name that is one; a release filed as a name ("ibaLogic > 5.7.3") goes with the version."""
    vendor = next((n for c, n in reversed(path) if c == "vendor" and not NO_VENDOR.fullmatch(n)), None)
    named = [n for kind in ("product_name", "product_family") for c, n in reversed(path) if c == kind and n]
    named += [n for c, n in reversed(path) if c not in VERSION_CATEGORIES and c != "vendor" and n and n not in named]
    names = [n for n in named if not SORT_OF_PRODUCT.fullmatch(n.strip())]
    product = next((n for n in names if not BARE_VERSION.fullmatch(n.strip())), None) or next(iter(names), None)
    versions = [n for c, n in path if c in VERSION_CATEGORIES and n]
    if names and names[0] != product and (not versions or versions == ["vers:all/*"]):
        versions = [names[0]]
    kind, last = next(((c, n.strip()) for c, n in reversed(path) if c not in VERSION_CATEGORIES), ("", ""))
    if product and kind == "product_name" and SORT_OF_PRODUCT.fullmatch(last):
        product = f"{product} {last}"
    if not product:
        product = next(iter(named), None) or full_name
        if product.lower() == "software":                # "Software > DaUM 2025.3.1", but "Software > WAGO Software FW16"
            name = re.split(r"\s*(?:[<>=]|\bvers:|\b(?:v|fw)?\d)", full_name, maxsplit=1, flags=re.I)[0]
            name = name.removeprefix(vendor or "").strip()
            product = name if name and not SORT_OF_PRODUCT.fullmatch(name) else product
    return {"vendor": vendor and decoded(vendor), "product": decoded(product), "version": " ".join(versions),
            "cpe": (helper or {}).get("cpe")}


def unnamed_supplier(document: dict, publisher: str) -> str:
    """Whose a product without a vendor is: the publisher's, unless that is a coordinator."""
    return SEVERAL if (document.get("publisher") or {}).get("category") in ("coordinator", "other") else publisher


def last_revision(tracking: dict) -> str:
    """When a file last changed, by its own history: for a vendor whose files are written anew without a change.
    Palo Alto Networks dates the only entry of its older files with the moment they were written, in its own time
    zone; there the first release counts."""
    written = str((tracking.get("generator") or {}).get("date") or "")[13:19]                 # ":08:57"
    dates = [d for r in tracking.get("revision_history") or [] if (d := str(r.get("date") or "")) and not (written and d[13:19] == written)]
    return max(dates, default=str(tracking.get("initial_release_date") or ""))


def is_advisory(doc) -> bool:
    """Whether an answer is a CSAF file at all, not an error message or an empty object."""
    return isinstance(doc, dict) and isinstance(doc.get("document"), dict)


# ---------------------------------------------------------------- what a file gets wrong, and what only a person can read

@lru_cache(maxsize=1)
def _corrections() -> dict[str, dict]:
    """{file name: {"cves": {the ID it names: the one it is about}, "makers": {the maker it names: the right one},
    "offers": [an entry of "remedies", ...]}}, from catalog/csaf_corrections.yaml."""
    known, out = yaml.safe_load(CORRECTIONS.read_text(encoding="utf-8")), {}
    of = lambda c: out.setdefault(c["file"], {"cves": {}, "makers": {}, "offers": []})
    for kind, section in (("cves", "corrections"), ("makers", "makers")):
        for c in known[section]:
            of(c)[kind][c["says"]] = c["means"]
    for c in known["remedies"]:
        of(c)["offers"].append(c)
    return out


def _file_name(url: str) -> str:
    return url.rsplit("/", 1)[-1]


def correct(doc: dict, url: str) -> None:
    """Put right the CVE IDs and makers that a supplier's file names by mistake, and note what its texts offer where that was
    read by hand. What was read by hand holds as long as the file still says the words it was read from."""
    known = _corrections().get(_file_name(url))
    if not known:
        return
    branches = list((doc.get("product_tree") or {}).get("branches") or [])
    for b in branches:                                    # and those below, which it adds as it goes
        if b.get("category") == "vendor":
            b["name"] = known["makers"].get(b.get("name"), b.get("name"))
        branches += b.get("branches") or []
    vulns = doc.get("vulnerabilities") or []
    texts = [r.get("details") for v in vulns for r in v.get("remediations") or []]
    document = doc.get("document") or {}
    texts += [n.get("text") for part in (document, *vulns) for n in part.get("notes") or []]
    texts += [r.get("summary") for r in (document.get("tracking") or {}).get("revision_history") or []]
    said = "\n".join(" ".join(str(t).split()) for t in texts)
    for vuln in vulns:
        vuln["cve"] = known["cves"].get(vuln.get("cve"), vuln.get("cve"))
        held = [c for c in known["offers"] if vuln["cve"] in c.get("cves", [vuln["cve"]]) and c["text"] in said]
        if held:
            vuln[remedies.BY_HAND] = [(c.get("products", ".*"), frozenset(c["offers"])) for c in held]
        for flag, kinds, instead in (("listed_early", remedies.RELEASED, None), ("listed_as_safe", ("known_not_affected",), "fixed")):
            if patterns := [c.get("products", ".*") for c in held if c.get(flag)]:
                names, status = index_product_tree(doc.get("product_tree") or {})[0], vuln.get("product_status") or {}
                meant = {pid for kind in kinds for pid in status.get(kind) or [] if any(re.fullmatch(p, (names.get(pid) or {}).get("product") or pid) for p in patterns)}
                vuln["product_status"] = {**status, **{kind: [pid for pid in status[kind] or [] if pid not in meant] for kind in kinds if kind in status},
                                          **({instead: [*(status.get(instead) or []), *sorted(meant)]} if instead else {})}


def corrected_cve(url: str, cve: str) -> str:
    """The CVE that a supplier's file means by an ID."""
    return (_corrections().get(_file_name(url)) or {"cves": {}})["cves"].get(cve, cve)


def corrected_release(url: str, release: str) -> str:
    """A file's release as it is stored, to tell when to read it again: a new correction counts as a change."""
    known = _corrections().get(_file_name(url))
    if not known:
        return release
    entries = [*sorted(known["cves"].values()), *sorted(known["makers"].values()), *(hashlib.sha256(json.dumps(c, sort_keys=True).encode()).hexdigest()[:8] for c in known["offers"])]
    return f"{release} corrected: {' '.join(entries)}"


@lru_cache(maxsize=1)
def _microsoft_products() -> dict[str, dict]:
    known = yaml.safe_load(MICROSOFT_PRODUCTS.read_text(encoding="utf-8"))
    return {**known, "products": {str(number): name for number, name in known["products"].items()}}


def _plain(text: str) -> str:
    """A text without its HTML and Markdown marks, the way a person copies it from the page."""
    return re.sub(r" (?=[.,;:)])", "", " ".join(html.unescape(re.sub(r"<[^>]+>|\*\*", " ", text)).split()))


def _told(doc: dict, says: dict | None) -> bool:
    """Whether an advisory's text still has the words that a person read as "this is how you get the update"."""
    texts = (n.get("text") or "" for part in (doc.get("document") or {}, *(doc.get("vulnerabilities") or [])) for n in part.get("notes") or [])
    return bool(says) and ("source" in says or any(_plain(says["text"]) in _plain(text) for text in texts))


def _without_update(doc: dict, vuln: dict, named: dict[str, dict]) -> list[str]:
    """The products that one of Microsoft's files lists as fixed, asks customers to act on, and names no update for.

    That is how the file for Exchange CVE-2026-145693 looked while Microsoft's own blog said that the fix was still to come.
    Files about cloud services say "Not required" and are left alone."""
    action = next((str(n.get("text") or "") for n in (doc.get("document") or {}).get("notes") or [] if n.get("title") == "Customer Action"), "")
    updates = {pid for r in vuln.get("remediations") or [] if r.get("category") == "vendor_fix" for pid in r.get("product_ids") or []}
    if not action.startswith("Required") or updates - set(named):      # an update for a product that the file does not name
        return []
    updated = {named[pid]["product"] for pid in updates}
    return [pid for pid in (vuln.get("product_status") or {}).get("fixed") or []
            if pid not in updates and not (pid in named and (named[pid]["product"] in updated or named[pid].get("version")))]


def name_products(doc: dict) -> None:
    """Name the products that some of Microsoft's files list by number only, from catalog/microsoft_products.yaml, and take
    back "fixed" where no update is named. Their "known_affected" products are counted from 1 in every file, and those numbers
    mean nothing."""
    known, tree = _microsoft_products(), doc.get("product_tree") or {}
    named, found = index_product_tree(tree)[0], {}
    for vuln in doc.get("vulnerabilities") or []:
        cve, status = str(vuln.get("cve") or "").upper(), vuln.get("product_status") or {}
        numbers = sorted({pid for pids in status.values() for pid in pids or [] if pid not in named and not re.fullmatch(r"\d{1,3}", pid)})
        listed = known["files"].get(cve) or []
        rest = iter([*listed, *listed[-1:] * len(numbers)])
        found.update({pid: name for pid in numbers if (name := known["products"].get(pid) or next(rest, ""))})
        named_now = {**{pid: i["product"] for pid, i in named.items()}, **found}
        if says := known["not_fixed"].get(cve):
            pids = [pid for pid in status.get("fixed") or [] if named_now.get(pid) in says.get("products", [named_now.get(pid)])]
            others = status if "products" in says else {}
            status = vuln["product_status"] = {"fixed": [p for p in others.get("fixed") or [] if p not in pids], "known_affected": [*(others.get("known_affected") or []), *pids]}
            vuln["remediations"] = [*((vuln.get("remediations") or []) if others else []), {"category": says["category"], "details": says["text"], "product_ids": pids}]
        if silent := [] if _told(doc, known["fixed_by_text"].get(cve)) else _without_update(doc, vuln, named):
            vuln["product_status"] = {**status, "fixed": [p for p in status["fixed"] if p not in silent], "known_affected": [*(status.get("known_affected") or []), *silent]}
            vuln[remedies.BY_HAND] = [(re.escape(named_now[p]), frozenset({"unclear"})) for p in silent if p in named_now] + list(vuln.get(remedies.BY_HAND) or ())
    if found:
        doc["product_tree"] = {**tree, "full_product_names": [*(tree.get("full_product_names") or []), *({"product_id": pid, "name": name} for pid, name in found.items())]}


# "PAN-OS None" under "affected": Palo Alto Networks' way to say that no version is affected.
NO_VERSION = re.compile(r"(?:^|\s)none$", re.I)


def version_for(info: dict, status: str) -> str:
    """A product's version label under one status.

    Palo Alto Networks gives one product ID to a branch's affected range ("<12.2.4") and to the
    releases that fix it (">=12.2.4"), and lists that ID as both affected and fixed. Reading the
    label without the status would call the fixed release affected."""
    choices = [v for v in info.get("versions") or () if not NO_VERSION.search(v)]
    if not choices:
        return info.get("version") or ""
    below = [v for v in choices if "<" in v]
    rest = [v for v in choices if "<" not in v]
    pick = rest if status == "fixed" else below if status == "affected" else choices
    return ", ".join(pick or choices)


def undefined_products(pids: Iterable[str], pattern: str = "") -> dict[str, dict]:
    """What to call the product IDs that a document uses and never defines: the product a provider's
    `product_ids` pattern finds in one ("PANW-PAN-OS-464"), else the ID itself. A bare number is left out."""
    out = {}
    for pid in pids:
        if m := re.match(pattern, pid) if pattern else None:
            name = m["product"] if m["product"] == "PAN-OS" else m["product"].replace("-", " ")
        elif re.fullmatch(r"\d+(?:-\d+)*", pid):
            continue
        else:
            name = pid
        out[pid] = {"vendor": None, "product": name, "version": ""}
    return out


def _words(text: str) -> str:
    return f" {' '.join(re.sub(r'[^a-z0-9 ]+', ' ', text.lower()).split())} "


def is_issuer(vendor: str | None, issuer: str) -> bool:
    """True when the vendor is the one the advisory comes from (its publisher, or for a
    coordinator's republication the vendor its title starts with)."""
    v, text = _words(vendor or "").split(), _words(issuer)
    return bool(v) and (f" {' '.join(v)} " in text or (len(v[0]) >= 3 and f" {v[0]} " in text))


def _installed_is_the_product(comp: dict, plat: dict | None, publisher: str, title: str) -> bool:
    """For "A installed on B", whether the statement is about A.

    It is about the advisory vendor's own product. Schneider's appliance installed on Hyper-V is
    about the appliance; FortiOS installed on a Siemens RUGGEDCOM, in a Siemens advisory, is
    about the RUGGEDCOM. When both sides are the vendor's (firmware on its own device, Cisco
    software on Cisco hardware) the device or platform stays the product, as before. It also does when
    the title names it in full: "Pepperl+Fuchs: VMT MSS and VMT IS", of CodeMeter installed with VMT's MSS.
    Else the title counts only where neither side is the publisher's, in a coordinator's file: "TRUMPF:
    Multiple products affected by Wibu CodeMeter vulnerabilities" names both makers. Another maker's program
    on Microsoft's Windows is always itself the product: Schneider files its Easy UPS software under APC.
    """
    if plat is None or plat.get("vendor") == "Microsoft" and re.match(r"windows\b", plat["product"], re.I) and comp.get("vendor") not in (None, "Microsoft"):
        return True
    comp_named, plat_named = (bool(side.get("vendor")) and _words(f"{side['vendor']} {side['product']}") in _words(title) for side in (comp, plat))
    if plat_named and not comp_named:
        return False
    for issuer in (publisher, title):
        mine, theirs = is_issuer(comp.get("vendor"), issuer), is_issuer(plat.get("vendor"), issuer)
        if mine or theirs:
            return mine and not theirs
    return bool(comp.get("vendor")) and not plat.get("vendor")


_COMPANIES = re.compile(r"\s*;\s*|\s*,\s*(?:and\s+)?|\s+and\s+")
_LEGAL_FORM = re.compile(r"(?:inc|llc|ltd|co|corp|gmbh|ag|kg|s\.?a|a (?:subsidiary|division|brand|company) of|an affiliate of)\b.*", re.I)


def whose(vendor: str | None, product: str) -> str | None:
    """The maker of a product that is filed under several companies ("ABB ; Cisco ; Moxa" > "Moxa Linux-based computers")."""
    companies = [c for c in _COMPANIES.split(vendor or "") if c and not _LEGAL_FORM.fullmatch(c)]
    return next((c for c in companies if len(companies) > 1 and re.match(rf"{re.escape(c)}(?!\w)", product, re.I)), vendor)


# "Series B", or somebody else's operating system: what a product is a part of, or runs on, filed as its name.
_NOT_ON_ITS_OWN = re.compile(r"(?:series|revision|rev\.?) \w{1,3}|os|windows (?:2000|xp|vista|server|7|8|10|11)\b.*", re.I)


def _subject(title: str, vendor: str) -> str:
    """The product that an advisory's title names: "Rockwell Automation 1734-AENTR Series B and Series C"."""
    name = re.sub(r"\s*\((?:update|revision)\b[^)]*\)\s*$", "", title, flags=re.I)
    return name[len(vendor):].strip() if name.lower().startswith(vendor.lower() + " ") else ""


def index_product_tree(pt: dict, issuer: str = "", title: str = "") -> tuple[dict[str, dict], dict[str, list[str]]]:
    """Return (product_id -> {vendor, product, version}, group_id -> [product_id]).

    `issuer` is the advisory's publisher, used to tell whose product an "installed on" relationship is about. So is the
    `title`, which also names a product that the tree has only by a part."""
    names: dict[str, dict] = {}

    def walk(branches, path):
        for b in branches or []:
            p = path + [(b.get("category", ""), str(b.get("name", "")))]
            prod = b.get("product") or {}
            if prod.get("product_id"):
                info = _from_path(p, prod.get("name", ""), prod.get("product_identification_helper"))
                old = names.get(prod["product_id"])
                if old and (old["vendor"], old["product"]) == (info["vendor"], info["product"]) and old["version"] != info["version"]:
                    # One ID for the affected range and for the release that fixes it: keep both, see version_for.
                    info["versions"] = (old.get("versions") or [old["version"]]) + [info["version"]]
                names[prod["product_id"]] = info
            walk(b.get("branches"), p)

    walk(pt.get("branches"), [])
    for fp in pt.get("full_product_names") or []:
        if fp.get("product_id"):
            names.setdefault(fp["product_id"], {"vendor": None, "product": fp.get("name", ""), "version": "",
                                                "cpe": (fp.get("product_identification_helper") or {}).get("cpe")})
    for rel in pt.get("relationships") or []:
        fp = rel.get("full_product_name") or {}
        pid = fp.get("product_id")
        if not pid:
            continue
        comp = names.get(rel.get("product_reference"))
        plat = names.get(rel.get("relates_to_product_reference"))
        if comp and plat and SORT_OF_PRODUCT.fullmatch(plat["product"]) and not SORT_OF_PRODUCT.fullmatch(comp["product"]):
            comp, plat = plat, comp                       # "mbNET installed on Firmware 8.2.0"
        turned = rel.get("category") == "external_component_of" and comp and plat and is_issuer(comp["vendor"], issuer) and not is_issuer(plat["vendor"], issuer)
        if turned or rel.get("category") in INSTALLED and comp and _installed_is_the_product(comp, plat, issuer, title):
            # "P installed on H" where P is the advisory vendor's own product and H another
            # vendor's platform (Hyper-V, a ProLiant server): the statement is about P, and H
            # goes in the version label. Endress+Hauser turns a component around: "DeviceCare external component of Codemeter".
            on = " ".join(x for x in ((plat or {}).get("product"), (plat or {}).get("version")) if x)
            names[pid] = {"vendor": comp["vendor"], "product": comp["product"],
                          "version": " ".join(x for x in (comp["version"], f"on {on}" if on else "") if x),
                          "cpe": comp.get("cpe")}
        elif plat:
            comp_label = ""
            if comp:
                comp_label = " ".join(x for x in (comp["product"], comp["version"]) if x and x != plat["product"])
            names[pid] = {"vendor": plat["vendor"] or (comp or {}).get("vendor"),
                          "product": plat["product"],
                          "version": " ".join(x for x in (plat["version"], comp_label) if x),
                          "cpe": plat.get("cpe")}
        else:
            names.setdefault(pid, {"vendor": None, "product": fp.get("name", ""), "version": "", "cpe": None})
    for info in names.values():
        info["vendor"] = whose(info["vendor"], info["product"])
        if title and info["vendor"] and _NOT_ON_ITS_OWN.fullmatch(info["product"]) and "microsoft" not in info["vendor"].lower() and (subject := _subject(title, info["vendor"])):
            info.update(product=subject, version=f"{info['product']} {info['version']}".strip())
    groups = {g["group_id"]: list(g.get("product_ids") or []) for g in pt.get("product_groups") or [] if g.get("group_id")}
    return names, groups


def _composites(pids: set[str], names: dict[str, dict]) -> dict[str, dict]:
    """Names for "A-B" product IDs that no relationship defines (Microsoft's 2021 to 2025 VEX files
    for Azure Linux write "18987-16820" for package 18987 in release 16820, in either order).

    The release is the half that turns up in more of the document's IDs; with one ID to go on,
    the half with the shorter version label ("1.0" against "cm1 httpd 2.4.51-1").
    """
    pairs = {}
    for pid in pids:
        a, _, b = pid.partition("-")
        if pid not in names and a in names and b in names:
            pairs[pid] = (a, b)
    seen = Counter(x for pair in pairs.values() for x in pair)
    out = {}
    for pid, (a, b) in pairs.items():
        plat, comp = sorted((a, b), key=lambda x: (-seen[x], len(names[x]["version"]), x))
        p, c = names[plat], names[comp]
        label = " ".join(x for x in (c["product"], c["version"]) if x)
        out[pid] = {"vendor": p["vendor"] or c["vendor"], "product": p["product"],
                    "version": " ".join(x for x in (p["version"], label) if x), "cpe": p.get("cpe")}
    return out


def _expand(ids: list[str] | None, group_ids: list[str] | None, groups: dict[str, list[str]]) -> set[str]:
    out = set(ids or [])
    for g in group_ids or []:
        out.update(groups.get(g, []))
    return out


def _package_labels(by_status: dict[str, set[str]], title: str = "") -> dict[str, list[str]]:
    """Shorten one release's version labels when they name RPM packages.

    Red Hat and Amazon Linux list every binary, debug and source package of a fix for each architecture, and each
    label carries the package's name twice ("x86_64 httpd-0:2.4.57-11.el9_4.x86_64", "ruby3.0/ruby ruby").
    statements/packages.py says what stands for them all. A binary package numbered apart from its source
    (kernel-livepatch, aspnetcore-runtime) is left out with the rest; the VEX file the row links to lists them.
    """
    refs = {st: [max(label.split(), key=len) for label in labels] for st, labels in by_status.items()}      # the longest word: the one with the repository
    sources = packages.source_names(ref for of_status in refs.values() for ref in of_status)
    return {st: packages.labels(found, True, title) for st, found in packages.without_debug({st: packages.gather(r, sources) for st, r in refs.items()}).items()}


def _names_no_build(label: str) -> bool:
    """"acroread acroread": a package without the build that has the fix."""
    return not packages.package(max(label.split(), key=len))[1]


def _with_repositories(rows: dict[tuple[str, str, str], dict[str, dict[str, tuple[str, str]]]], cpes: dict[tuple[str, str, str], set[str]]) -> None:
    """Put what Red Hat says of a release's repositories into the row of the release, too.

    The packages with a fix stand under the repositories ("Red Hat Enterprise Linux Server (v. 6)": openssl), and the others
    under the release itself ("Red Hat Enterprise Linux 6": openssl098e). Read on its own, the second row said that RHEL 6
    is not affected by Heartbleed."""
    release = {key: {releases.red_hat(key[2], cpe) for cpe in cpes.get(key) or ("",)} for key in rows}
    for key, per_cve in rows.items():
        for other, theirs in rows.items():
            if other != key and other[:2] == key[:2] and key[2] in release[other]:
                for cve, versions in per_cve.items():
                    for label, says in (theirs.get(cve) or {}).items():
                        versions.setdefault(label, says)


# What a row says of its versions where the status alone would mislead: "fixed: <V3.0" would call the open ones the fixed ones, and
# "workaround" doesn't tell whether to wait for an update.
UPDATE_OUT = "affected, update out"
NO_FIX_PLANNED = {status: f"{status}, no fix planned" for status in ("affected", "workaround")}


def _rollup(statuses: list[str]) -> str:
    """Product-level status across versions: a published fix wins, then workaround."""
    s = set(statuses)
    if "fixed" in s:
        return "fixed"
    if "workaround" in s:
        return "workaround"
    for st in VERDICT_PRIORITY:
        if st in s:
            return st
    return "unknown"


def parse_advisory(doc: dict, url: str, cve_map: dict[str, str], provider: str, *, supplier: str = "",
                   skip_products: Iterable[str] = (), rpm_labels: bool = False, product_ids: str = "", reader: str = "",
                   loose_categories: bool = False, regenerated: bool = False) -> tuple[list[dict], list[str]]:
    """Return (assertions, all CVE IDs mentioned in the document).

    The keyword arguments are per-provider settings from catalog/csaf_providers.yaml: `supplier`
    names the vendor in place of the product tree's and the publisher's, `skip_products` leaves
    out products by name, `rpm_labels` shortens RPM package names. The others are described there."""
    correct(doc, url)
    if provider == "Microsoft":
        name_products(doc)
    document = doc.get("document") or {}
    publisher = (document.get("publisher") or {}).get("name") or provider
    tracking = document.get("tracking") or {}
    updated = str(regenerated and last_revision(tracking) or tracking.get("current_release_date") or tracking.get("initial_release_date") or "")[:10]
    title = document.get("title") or tracking.get("id") or ""
    names, groups = index_product_tree(doc.get("product_tree") or {}, publisher, title)
    if reader == "cisco":
        doc, _ = cisco.corrected(doc, {pid: info["product"] for pid, info in names.items()})
    loose_categories = loose_categories and not remedies.republished(doc)
    used = {pid for v in doc.get("vulnerabilities") or [] for pids in (v.get("product_status") or {}).values() for pid in pids or []}
    names.update(_composites(used, names))
    doc, names = remedies.postponed(remedies.overruled(doc, names, groups), names)
    names.update(undefined_products(used - names.keys(), product_ids))
    products = subjects.Products({pid: (info["vendor"] or "", info["product"] or pid) for pid, info in names.items() if pid in used})

    skipped, unnamed = set(skip_products), unnamed_supplier(document, publisher)
    azure = packages.azure_packages(doc) if provider == "Microsoft" else {}
    all_cves: list[str] = []
    # (component, supplier, product) -> {cve: {version: (status, what the row says of the version)}}
    rows: dict[tuple[str, str, str], dict[str, dict[str, tuple[str, str]]]] = {}
    row_cpes: dict[tuple[str, str, str], set[str]] = {}
    remarks: dict[tuple[str, str, str], str] = {}                # what the watchlist has no status for, so the row says it
    for vuln in doc.get("vulnerabilities") or []:
        cve = str(vuln.get("cve") or "").upper()
        if cve:
            all_cves.append(cve)
        comp = cve_map.get(cve)
        if not comp:
            continue
        offers = remedies.superseded(vuln, remedies.offers(vuln, groups, products, loose=loose_categories), names)
        azure_fixes = packages.azure_fixes(vuln, azure)
        absent: set[str] = set()
        for f in vuln.get("flags") or []:
            if f.get("label") == "component_not_present":
                absent |= _expand(f.get("product_ids"), f.get("group_ids"), groups)
        for category, pids in (vuln.get("product_status") or {}).items():
            base = CSAF_STATUS.get(category)
            if base is None:
                continue
            for pid in pids or []:
                st = base
                if base == "affected":
                    offered = offers.get(pid, ())
                    st = next((meant for offer, meant in (("fix", "fixed"), ("clear", "not_affected"), ("advice", "workaround")) if offer in offered), st)
                elif base == "not_affected" and pid in absent:
                    st = "absent"
                info = names.get(pid)
                if info is None or info["product"] in skipped or NO_PRODUCT.fullmatch(info["product"]):
                    continue                                     # Microsoft's file for CVE-2026-31431 lists "0-5" and defines no such product
                v = version_for(info, base)
                if pid in azure:
                    *package, build = azure[pid]
                    if st not in ("fixed", "not_affected", "absent") and tuple(package) in azure_fixes:
                        continue                                 # listed once as affected, and once more with the fix
                    v = " ".join(filter(None, (package[0].split()[-1], package[1], azure_fixes.get(tuple(package)) if st == "fixed" else build)))
                if NO_VERSION.search(v):
                    continue
                key = (comp, supplier or info["vendor"] or unnamed, info["product"] or pid)
                if info.get("cpe"):
                    row_cpes.setdefault(key, set()).add(info["cpe"])
                versions = rows.setdefault(key, {}).setdefault(cve, {})
                told = st
                if base == "affected" and st == "fixed" and pid not in azure:                # an Azure Linux label names the build with the fix
                    told = UPDATE_OUT
                elif base == "affected" and "never" in offered:
                    told = NO_FIX_PLANNED.get(st, st)
                    if not v and told != st:
                        remarks.setdefault(key, "no fix is planned")
                elif base == "affected" and st in NO_FIX_PLANNED and "unclear" in offered:
                    remarks[key] = remedies.UNCLEAR
                listed = [x for x in (versions.get(v), (st, told)) if x]
                # A product without version labels stands under "affected" and under "fixed": its maker has a fixed release (PAN-OS CVE-2017-15944).
                # So does a package that Red Hat lists by its name alone, once with an erratum and once more without.
                released = [x for x in listed if x == ("fixed", "fixed")]
                versions[v] = released[0] if released and (not v or rpm_labels and _names_no_build(v)) else min(reversed(listed), key=lambda x: VERDICT_PRIORITY.index(x[0]))

    if provider == "Red Hat":
        _with_repositories(rows, row_cpes)
    out = []
    named = {vendor for _, vendor, product in rows if not SORT_OF_PRODUCT.fullmatch(product)}
    for (comp, vendor, product), per_cve in rows.items():
        if vendor in named and SORT_OF_PRODUCT.fullmatch(product):       # "Firmware", next to the devices it runs on
            continue
        cves = {cve: _rollup([st for st, _ in vmap.values()]) for cve, vmap in per_cve.items()}
        by_status: dict[str, set[str]] = {}
        for vmap in per_cve.values():
            for ver, (_, told) in vmap.items():
                if ver:
                    by_status.setdefault(told, set()).add(ver)
        said = _package_labels(by_status, title) if rpm_labels else {st: sorted(vs) for st, vs in by_status.items()}
        order = (*VERDICT_PRIORITY[:VERDICT_PRIORITY.index("fixed")], *NO_FIX_PLANNED.values(), UPDATE_OUT, *VERDICT_PRIORITY)
        version = "; ".join(
            f"{st.replace('_', ' ')}: {', '.join(vs[:8])}{' …' if len(vs) > 8 else ''}"
            for st, vs in sorted(said.items(), key=lambda kv: order.index(kv[0]))
        )
        if remark := remarks.get((comp, vendor, product)):
            version = f"{version[:298 - len(remark)]}; {remark}" if version else remark
        out.append(make_assertion(
            component=comp,
            supplier=vendor,
            product=product,
            version=version,
            version_limit=600 if rpm_labels else 300,
            cves=cves,
            evidence="vendor-advisory",
            source=SOURCE_ID,
            publisher=publisher,
            source_url=url,
            notes=title,
            category=provider,
            updated=updated,
            cpes={name for cpe in row_cpes.get((comp, vendor, product), ()) if (name := _cpe_vp(cpe))},
        ))
    return out, sorted(set(all_cves))


# ---------------------------------------------------------------- discovery

def list_documents(meta: dict, unread: list[str] | None = None, log=print) -> list[tuple[str, str]]:
    """Enumerate (document URL, release date) from a provider-metadata.json.

    A distribution that fails (for example an access-restricted feed) is
    skipped, and named in `unread`; the provider's other distributions are still read.
    """
    docs: dict[str, str] = {}
    failed = unread if unread is not None else []
    for dist in meta.get("distributions") or []:
        directory = str(dist.get("directory_url") or "").lower()
        if any(f"/{tlp}/" in directory + "/" for tlp in RESTRICTED_TLP_DIRS):
            continue  # TLP-restricted directory; needs credentials by design
        try:
            _read_distribution(dist, docs)
        except fetch.FetchError as e:
            failed.append(str(e))
    if failed:
        log(f"  ! {len(failed)} distribution(s) unreadable, e.g. {failed[0]}")
    return sorted(docs.items())


def _read_distribution(dist: dict, docs: dict[str, str]) -> None:
    directory = dist.get("directory_url")
    if directory:
        base = directory if directory.endswith("/") else directory + "/"
        text = fetch.get_text(urljoin(base, "changes.csv"), timeout=120)
        for row in csv.reader(io.StringIO(text)):
            if len(row) >= 2 and row[0].strip().endswith(".json"):
                docs[urljoin(base, row[0].strip())] = row[1].strip()
    rolie = dist.get("rolie") or {}
    for feed in rolie.get("feeds") or []:
        if str(feed.get("tlp_label", "")).upper() not in PUBLIC_TLP:
            continue
        data = fetch.get_json(feed["url"], timeout=120)
        for entry in (data.get("feed") or {}).get("entry") or []:
            href = (entry.get("content") or {}).get("src")
            if not href:
                href = next((l.get("href") for l in entry.get("link") or [] if l.get("rel") == "self"), None)
            if href and href.endswith(".json"):
                docs[href] = str(entry.get("updated") or "")


def discover_providers(aggregator_url: str) -> list[dict]:
    data = fetch.get_json(aggregator_url)
    out = []
    for entry in (data.get("csaf_providers") or []) + (data.get("csaf_publishers") or []):
        m = entry.get("metadata") or {}
        if m.get("url"):
            out.append({"name": (m.get("publisher") or {}).get("name") or m["url"], "metadata": m["url"]})
    return out


def load_providers(config_path: Path, *, discover: bool = True) -> list[dict]:
    cfg = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    defaults = cfg.get("defaults") or {}
    exclude = set(cfg.get("exclude") or [])
    providers = []
    seen = set()
    for p in cfg.get("providers") or []:
        providers.append({**defaults, **p, "found_via": "hand-listed", "discovery_path": [p["metadata"]]})
        seen.add(p["metadata"])
    apart = {fetch.site(p["metadata"]) for p in providers if p.get("apart")}      # read by a run of its own, however an aggregator spells its address
    if discover:
        for agg in cfg.get("discover_from_aggregators") or []:
            try:
                for p in discover_providers(agg):
                    if p["metadata"] not in seen and p["metadata"] not in exclude and fetch.site(p["metadata"]) not in apart:
                        providers.append({**defaults, **p, "found_via": "auto-discovered",
                                          "discovery_path": [agg, p["metadata"]]})
                        seen.add(p["metadata"])
            except fetch.FetchError as e:
                print(f"  ! aggregator {agg}: {e}")
    return providers


# ---------------------------------------------------------------- crawl

def _filename_cve(url: str) -> str | None:
    m = FILENAME_CVE.search(url.rsplit("/", 1)[-1])
    return f"CVE-{m.group(1)}-{m.group(2)}" if m else None


def _answers(rows: Iterable[dict]) -> dict[str, dict[tuple[str, str], set[str]]]:
    """{address of the advisory: {(CVE, product): statuses}} of watchlist rows."""
    out: dict[str, dict[tuple[str, str], set[str]]] = defaultdict(lambda: defaultdict(set))
    for a in rows:
        for cve, status in a["cves"].items():
            out[a["source_url"]][cve, a["product_key"]].add(status)
    return out


HELD = "held"
PROVIDER_OPTIONS = ("supplier", "rpm_labels", "product_ids", "reader", "loose_categories", "regenerated")      # what parse_advisory takes


def _read_so_far(data_dir: Path, provider: dict) -> tuple[Path, dict[str, dict]]:
    """The file with a provider's state, and what it has: {address of an advisory: which version of it was read, and the CVEs in it}. Under HELD it
    has the mark of a provider whose news is not believed (see statements/drift.py)."""
    path = data_dir / "state" / "csaf" / f"{slug(provider['name'])}.json"
    return path, json.loads(path.read_text()) if path.exists() else {}


def _write_state(path: Path, state: dict[str, dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, sort_keys=True, separators=(",", ":")) + "\n")


def _look(provider: dict) -> str:
    return f"the stored rows are kept until somebody has looked (`csaf --accept --only \"{provider['name']}\"` takes the news in)"


def _marks_of_feeds(data_dir: Path) -> dict[str, dict]:
    """The marks that the statements on every CVE have (statements/feeds.py), by feed and by vendor: both read the same files."""
    feeds = {path.stem: json.loads(path.read_text(encoding="utf-8")) for path in (data_dir / "state" / "statements").glob("*.json")}
    return {name: place[HELD] for name, place in (feeds | ((feeds.get("vendors") or {}).get("providers") or {})).items() if place.get(HELD)}


def crawl_provider(provider: dict, *, catalog: Catalog, data_dir: Path,
                   max_fetch: int | None = None, until: float | None = None, full: bool = False, accept: bool = False, again: set[str] | None = None,
                   log=print) -> dict:
    """Read a provider's new and changed advisories or, with `again`, those at these addresses, changed or not, or with `full` all of the watchlist's.
    With `accept` they are believed however much they turn around."""
    cve_map = catalog.cve_to_component
    watch = set(cve_map)
    state_path, state = _read_so_far(data_dir, provider)
    mark = {HELD: held} if (held := state.pop(HELD, None)) else {}         # stays when nothing could be read
    store_path = data_dir / "assertions" / "csaf" / f"{state_path.stem}.ndjson"
    stats = {"provider": provider["name"], "documents": 0, "candidates": 0, "fetched": 0,
             "errors": 0, "assertions": 0, "remaining": 0}

    meta = fetch.get_json(provider["metadata"])
    unread: list[str] = []
    docs = [(u, corrected_release(u, r)) for u, r in list_documents(meta, unread, log=log)]
    if not docs and (unread or state):
        raise fetch.FetchError(unread[0] if unread else f"lists no advisories, where {len(state)} were read before")
    stats["documents"] = len(docs)
    listed = {u for u, _ in docs}
    if provider.get("mode", "full") == "cve-filename":
        docs = [(u, r) for u, r in docs if _filename_cve(u) in watch]
    if provider.get("skip_documents"):
        docs = [(u, r) for u, r in docs if not re.search(provider["skip_documents"], u)]

    def needs(url: str, release: str) -> bool:
        if again is not None:
            return url in again
        st = state.get(url)
        if st is None or st.get("r") != release:
            return True
        if st.get("x") and (full or st.get("pv", 1) < PARSER_VERSION):
            return True
        return set(st.get("c", [])) & watch != set(st.get("x", []))

    todo = sorted(((u, r) for u, r in docs if needs(u, r)), key=lambda ur: ur[1], reverse=True)
    todo.sort(key=lambda ur: "failed" in state.get(ur[0], {}))       # what failed before comes last
    stats["candidates"] = len(todo)
    cap = max_fetch if max_fetch is not None else int(provider.get("max_fetch", 1500))
    batch, rest = todo[:cap], todo[cap:]
    stats["remaining"] = len(rest)

    existing = list(read_ndjson(store_path))
    refreshed: set[str] = set()
    new_assertions: list[dict] = []
    same_parser = {u for u, st in state.items() if st.get("pv") == PARSER_VERSION}       # a change of ours may turn any number of answers

    why: list[str] = []
    refused = 0
    release = dict(batch)
    for url, doc, error in fetch.many(release, why, until=until):
        try:
            if doc is None:
                raise error
            if not is_advisory(doc):
                raise fetch.FetchError(f"{url}: not a CSAF file")
            assertions, cves = parse_advisory(
                doc, url, cve_map, provider["name"], skip_products=provider.get("skip_products") or (),
                **{k: provider[k] for k in PROVIDER_OPTIONS if provider.get(k)})
        except Exception as e:  # noqa: BLE001 - one odd file costs only itself: its stored rows stay, and the next run asks again
            stats["errors"] += 1
            refused += doc is None and getattr(error, "code", None) not in (404, 410) and "failed" not in state.get(url, {})
            state.setdefault(url, {})["failed"] = True
            if stats["errors"] <= 5:
                log(f"  ! {e if isinstance(e, fetch.FetchError) else f'{url}: {type(e).__name__}: {e}'}")
            continue
        stats["fetched"] += 1
        state[url] = {"r": release[url], "c": cves, "x": sorted(set(cves) & watch), "pv": PARSER_VERSION}
        refreshed.add(url)
        new_assertions.extend(assertions)
    if not stats["fetched"] and (refused or stats["errors"] < len(batch) and why != [fetch.LATER]):       # nothing was read
        if stats["errors"] < len(batch):
            _write_state(state_path, {**state, **mark})              # what failed comes last tomorrow
        # else it was the site's doing: only what fails beside others that are read is a broken file
        raise fetch.FetchError(f"{fetch.site(provider['metadata'])} {(why or ['answers with errors'])[0]}: {len(batch)} documents wait for the next run")
    answers = lambda rows: _answers(a for a in rows if a["source_url"] in same_parser)
    before, after, stored = answers(existing), answers(new_assertions), len({a["source_url"] for a in existing})
    changes = Counter(drift.change(before[u], after[u]) for u in before.keys() & after.keys())
    emptied = [u for u in refreshed & before.keys() - after.keys() if any(cve in watch for cve, _ in before[u])]      # and not those of a CVE that has left the watchlist
    odd = f"{len(emptied)} advisories have no statement any more" if len(emptied) > max(3, stored * GONE) else drift.too_many(changes, stored, "advisories")
    if odd and not accept:
        raise drift.Held(odd)
    if why:
        waiting = len(batch) - stats["fetched"] - stats["errors"]
        stats["remaining"] += waiting
        log(f"  ! {provider['name']} {why[0]}: {waiting} documents wait for the next run")

    kept = [a for a in existing if a["source_url"] not in refreshed]
    sources = {a["source_url"] for a in kept}
    gone = sources - listed if listed and not unread else set()
    if len(gone) > max(3, len(sources) * GONE) and not accept:
        stats["held"] = [f"{provider['name']}: {len(gone)} of {len(sources)} stored advisories are no longer in its list; {_look(provider)}"]
        log(f"  ! {stats['held'][0]}")
    elif gone:
        log(f"  {len(gone)} withdrawn, e.g. {sorted(gone)[0]}")
        kept = [a for a in kept if a["source_url"] not in gone]
        state = {u: s for u, s in state.items() if u not in gone}
    merged = kept + new_assertions
    if provider.get("found_via"):
        # The trail to every advisory: (aggregator ->) provider-metadata.json -> the document.
        for a in merged:
            stamp(a, provider["found_via"], provider.get("discovery_path", []))
    stats["assertions"] = len(merged)
    write_ndjson(store_path, sorted(merged, key=lambda a: (a["component"], a["product_key"], a["source_url"])))
    _write_state(state_path, {**state, **({} if stats["fetched"] or not batch else mark)})
    return stats


def crawl(config_path: Path, *, catalog: Catalog, data_dir: Path, only: list[str] | None = None,
          max_fetch: int | None = None, minutes: float | None = None, discover: bool = True, full: bool = False, accept: bool = False,
          again: set[str] | None = None, log=print) -> list[dict]:
    """Read every provider, or those in `only`: one that is read `apart` has to be named. After `minutes` no new file is asked for, and the rest
    waits for the next run. Every day starts with another provider then, so that a slow one doesn't cost the same ones their turn each time.
    With `again`, only the advisories at these addresses are read, and no provider without one of them is asked for anything. With `accept` the news is
    taken in however much it turns around; with `full` as well, and the watchlist's advisories are read again. A provider whose news is held back, here
    or in the statements on every CVE, is left alone unless it is in `only`.
    A result with an `error` is a provider that was not read: with `waits` when only the time was up, with `held` when somebody has to look, because the
    news isn't believed or because there has been none for a week (data/state/unread.json has the first day of each that wasn't read)."""
    accept = accept or full
    until = time.monotonic() + 60 * minutes if minutes is not None else None
    results, marks = [], _marks_of_feeds(data_dir)
    unread_path, today = data_dir / "state" / "unread.json", datetime.now(timezone.utc).date()
    unread = json.loads(unread_path.read_text(encoding="utf-8")) if unread_path.exists() else {}
    silent: set[str] = set()                              # sites that did not answer: 35 of the providers share certvde.com
    providers = load_providers(config_path, discover=discover)
    if until is not None and providers:
        first = datetime.now(timezone.utc).toordinal() % len(providers)
        providers = providers[first:] + providers[:first]
    for p in providers:
        if not any(o.lower() in p["name"].lower() for o in only) if only else p.get("apart"):
            continue
        place, so_far = _read_so_far(data_dir, p)
        in_feed = marks.get(p.get("own_feed") or p["name"])
        if (mark := so_far.get(HELD) or in_feed) and not (accept and only):      # nothing more is read, whether there is time left for the others or not
            if again is None:
                what = f"{drift.told(mark)}; {_look(p) if so_far.get(HELD) else 'its rows on the watchlist wait with its statements on every CVE'}"
                log(f"- {p['name']}\n  ! {what}")
                results.append({"provider": p["name"], "error": what, "held": [f"{p['name']}: {what}"]})
            continue
        if again is not None and not again & so_far.keys():
            continue
        log(f"- {p['name']} ({p.get('mode', 'full')})")
        where = fetch.site(p["metadata"])
        try:
            if until is not None and time.monotonic() > until:
                raise fetch.NoTime("this run had no time left for it")
            if where in silent:
                raise fetch.FetchError(f"{where} did not answer")
            st = crawl_provider(p, catalog=catalog, data_dir=data_dir, max_fetch=max_fetch, until=until, full=full, accept=accept, again=again, log=log)
        except Exception as e:  # noqa: BLE001 - nor does one vendor's odd list stop the others
            silent |= {where} if isinstance(e, fetch.NoAnswer) else set()
            what = str(e) if isinstance(e, fetch.FetchError) else f"{type(e).__name__}: {e}"
            if held := isinstance(e, drift.Held):
                _write_state(place, {**so_far, HELD: drift.mark(today.isoformat(), what)})
                what += f"; {_look(p)}"
            else:
                since = unread.setdefault(p["name"], today.isoformat()) if again is None else today.isoformat()
                if long := (today - date.fromisoformat(since)).days >= drift.SILENT:
                    what = f"not read any more since {since}: {what}"
            log(f"  ! skipped: {what}")
            results.append({"provider": p["name"], "error": what, **({"held": [f"{p['name']}: {what}"]} if held or long else {}),
                            **({"waits": True} if isinstance(e, fetch.NoTime) else {})})
            continue
        if again is None:
            unread.pop(p["name"], None)
        log(f"  {st['fetched']} fetched, {st['remaining']} queued for later runs, "
            f"{st['assertions']} assertions stored, {st['errors']} errors")
        results.append(st)
    if unread or unread_path.exists():
        unread_path.parent.mkdir(parents=True, exist_ok=True)
        unread_path.write_text(json.dumps(unread, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    return results


def stamp_existing(config_path: Path, data_dir: Path) -> int:
    """Add provenance to stored statements that have none, without fetching.

    Providers listed in the config are hand-listed (their metadata URL is known);
    the rest came from an aggregator, so the aggregator starts their trail. The next
    crawl replaces this with the full path (aggregator, provider metadata).
    """
    cfg = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    listed = {slug(p["name"]): p for p in load_providers(config_path, discover=False)}
    aggregators = list(cfg.get("discover_from_aggregators") or [])
    changed = 0
    for store in sorted((data_dir / "assertions" / "csaf").glob("*.ndjson")):
        rows = list(read_ndjson(store))
        p = listed.get(store.stem)
        fv, path = (p["found_via"], p["discovery_path"]) if p else ("auto-discovered", aggregators[:1])
        n = 0
        for a in rows:
            if not a.get("found_via"):
                stamp(a, fv, path)
                n += 1
        if n:
            write_ndjson(store, rows)
            changed += n
    return changed


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
