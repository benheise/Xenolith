"""Read vendors' machine-readable statements (CSAF, OpenVEX, Debian's tracker) into one small shape.

Every reader returns records: {"cve", "date", "title", "rows"}, where rows maps (status, detail) to the
set of (supplier, product) it holds for. Nothing is rolled up: a product with a fix for one package and
none for another appears under both statuses, because the open half is what a reader needs to see.

Statuses are one letter, listed in STATUS, worst first.
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Callable, Iterable

from ..sources.csaf import (NO_PRODUCT, NO_VERSION, SEVERAL, SORT_OF_PRODUCT, _composites, index_product_tree, name_products, undefined_products,
                            unnamed_supplier, version_for)
from . import cisco as cisco_files, remedies
from .names import LEGACY, PRO
from .packages import AZURE_LABEL, Packages, azure_fixes, azure_packages, clip, gather, package_label, some, source_names, version_numbers, without_debug
from .cisco import MODEL
from .remedies import UNCLEAR, offers, republished
from .subjects import Products

STATUS = {
    "a": "affected",                 # affected, and the vendor names no fix or workaround
    "d": "no fix planned",           # affected, and the vendor says it will not fix it
    "w": "workaround",               # affected, with a workaround or mitigation only
    "i": "under investigation",
    "f": "fixed",                    # a fixed version is out
    "l": "affected versions listed", # the source names the affected versions and never says whether there is a fix
    "p": "not affected in part",     # not affected in the versions or parts named; that says nothing about the others
    "n": "not affected",
    "x": "component not present",    # not affected, because the product does not have the component
}
WORST = "adwiflpnx"
CSAF = {"known_affected": "a", "first_affected": "a", "last_affected": "a", "fixed": "f", "first_fixed": "f",
        "recommended": "f", "known_not_affected": "n", "under_investigation": "i"}
CVE = re.compile(r"CVE-\d{4}-\d{4,}")

Record = dict
Rows = dict[tuple[str, str], set[tuple[str, str]]]


def worst(statuses: Iterable[str]) -> str:
    """The one status to show for a product with several: the one that still needs work wins."""
    return min(statuses, key=WORST.index)


def worse_of(one: dict[str, Rows], other: dict[str, Rows]) -> dict[str, Rows]:
    """The statements of `one`, but those of `other` for each CVE and product where they are worse news. What `other` alone speaks about counts when it
    is open."""
    out: dict[str, Rows] = {}
    for cve in {**one, **other}:
        a, b = ({product: [row for row, products in rows.items() if product in products] for product in set().union(*rows.values())} if rows else {}
                for rows in (one.get(cve), other.get(cve)))
        rank = lambda rows: WORST.index(worst(status for status, _ in rows)) if rows else WORST.index("f")
        rows: Rows = {}
        for product in a.keys() | b.keys():
            for row in (b if product in b and rank(b[product]) < rank(a.get(product)) else a).get(product, ()):
                rows.setdefault(row, set()).add(product)
        if rows or cve in one:
            out[cve] = rows
    return out


def plain_name(name: str, supplier: str = "") -> str:
    """A product's name without a CPE's backslashes ("notepad\\+\\+") or its supplier said twice ("Axis Axis OS")."""
    name = re.sub(r"\\(\W|$)", r"\1", re.sub(r"\s+", " ", name)).strip()
    twice = supplier and re.match(rf"{re.escape(supplier)} (?={re.escape(supplier)}\W)", name, re.I)
    return name[twice.end():] if twice else name


# ---------------------------------------------------------------- packages in a distribution's release

KERNEL_SIDE = re.compile(r"kernel-(?:source|macros|devel|syms|obs-build|docs)(?:-(?P<flavour>[a-z]\w*))?$")      # SUSE


def _still_open(packages: Packages, fixed: Packages) -> Packages:
    """The packages of an "affected" row that have no update in the same release. SUSE leaves a package under
    known_affected once its update is out (its own CVE page then says "Released"), and Red Hat does at times. SUSE's
    kernel sources and headers go with the kernel they belong to."""
    def out(name: str) -> bool:
        side = KERNEL_SIDE.match(name)
        return name in fixed or bool(side and f"kernel-{side['flavour'] or 'default'}" in fixed)
    return {n: v for n, v in packages.items() if not out(n)}


def _walk(product_tree: dict) -> dict[str, tuple[str, str, str]]:
    """product_id -> (vendor, product name, CPE), from the branches and full_product_names."""
    names: dict[str, tuple[str, str, str]] = {}
    stack = [(b, "", "") for b in product_tree.get("branches") or []]
    while stack:
        b, vendor, product = stack.pop()
        category, name = b.get("category"), str(b.get("name", ""))
        vendor = name if category == "vendor" else vendor
        product = name if category == "product_name" else product
        leaf = b.get("product")
        if leaf and leaf.get("product_id"):
            names[leaf["product_id"]] = (vendor, product or leaf.get("name") or name,
                                         (leaf.get("product_identification_helper") or {}).get("cpe") or "")
        stack.extend((x, vendor, product) for x in b.get("branches") or [])
    for full in product_tree.get("full_product_names") or []:
        if full.get("product_id"):
            names.setdefault(full["product_id"], ("", full.get("name", ""), (full.get("product_identification_helper") or {}).get("cpe") or ""))
    return names


def _refine(status: str, offered: Iterable[str], absent: bool) -> str:
    """What the remediations add to a product status. A vendor that will not fix a product says so
    under known_affected, and the reader should not have to guess it from a missing fix."""
    if status == "a":
        for offer, meant in (("fix", "f"), ("clear", "n"), ("never", "d"), ("unclear", "l"), ("advice", "w")):
            if offer in offered:
                return meant
    if status == "n" and absent:
        return "x"
    return status


def _absent(vuln: dict, groups: dict[str, list[str]]) -> set[str]:
    out: set[str] = set()
    for f in vuln.get("flags") or []:
        if f.get("label") == "component_not_present":
            out.update(f.get("product_ids") or [])
            for g in f.get("group_ids") or []:
                out.update(groups.get(g, []))
    return out


def distro_csaf(doc: dict, supplier: str, release: Callable[[str, str], str | None]) -> list[Record]:
    """A distribution's VEX file: packages as components of a release.

    `release(product name, CPE)` gives the release's name, or None for a product to leave out."""
    document, tree = doc.get("document") or {}, doc.get("product_tree") or {}
    tracking = document.get("tracking") or {}
    names = _walk(tree)
    relation = {(r.get("full_product_name") or {}).get("product_id"): (r.get("product_reference") or "", r.get("relates_to_product_reference") or "")
                for r in tree.get("relationships") or []}
    groups = {g["group_id"]: list(g.get("product_ids") or []) for g in tree.get("product_groups") or [] if g.get("group_id")}
    out = []
    for vuln in doc.get("vulnerabilities") or []:
        cve = str(vuln.get("cve") or "").upper()
        if not CVE.fullmatch(cve):
            continue
        offered, absent, title = offers(vuln, groups), _absent(vuln, groups), str(vuln.get("title") or document.get("title") or "")
        found: dict[str, dict[str, set[str]]] = {}                             # release -> status -> component IDs
        for category, pids in (vuln.get("product_status") or {}).items():
            base = CSAF.get(category)
            if not base:
                continue
            for pid in pids or []:
                component = ""
                if pid in relation:
                    component, platform = relation[pid]
                    _, product, cpe = names.get(platform) or ("", platform, "")
                elif pid in names:
                    _, product, cpe = names[pid]
                else:                                  # "release:package-version", with no relationship to define it
                    product, _, component = pid.partition(":")
                    cpe = ""
                name = release(product, cpe)
                if not name:
                    continue
                status = _refine(base, offered.get(pid, ()), pid in absent)
                refs = found.setdefault(name, {}).setdefault(status, set())
                if component:
                    refs.add(component)
        rows: Rows = defaultdict(set)
        for name, by in found.items():
            sources = source_names(ref for refs in by.values() for ref in refs)
            by_status = without_debug({status: gather(refs, sources) for status, refs in by.items()})
            for status, packages in by_status.items():
                if packages and status in "adwi":
                    packages = _still_open(packages, by_status.get("f", {}))
                    if not packages:
                        continue
                rows[(status, package_label(packages, status == "f", title))].add((supplier, name))
        if rows:
            out.append({"cve": cve, "date": str(tracking.get("current_release_date") or "")[:10], "title": document.get("title") or "", "rows": dict(rows)})
    return out


# ---------------------------------------------------------------- vendors' own products

REPEATED_BRANCH = re.compile(r"\b(\d+(?:\.\d+)+) (?=\1[.(])")      # Cisco: branch 9.13, release 9.13.1
WINDOWS_BUILD = re.compile(r"\bvers:microsoft/\d+\.\d+\.\d+\.\d+")                  # NCSC-NL calls the build of a Windows update affected: as a rule the one with the fix, for CVE-2025-59287 the one before
ONE_RELEASE = re.compile(r"(?<!\S)(?:>=)?([^\s<>=|,]+) <=\1(?=$| [<>=(])")          # "22.6r2 <=22.6r2": from a release up to the same one


def _plain_range(v: str) -> str:
    """'vers:semver/>=4.2|<5.0' -> '>=4.2 <5.0', also inside a longer label ('Firmware vers:generic/<5.0')."""
    v = WINDOWS_BUILD.sub("", v)
    v = re.sub(r"\bvers:(?:all:?|unknown)/\*", "all versions" if "vers:all" in v else "", v)        # "vers:all:/*" is HPE's
    v = re.sub(r"(?<=\S)\|(?=[<>=!\d])", " ", re.sub(r"\bvers:[\w.+-]+/", "", v)).strip()
    return ONE_RELEASE.sub(r"\1", REPEATED_BRANCH.sub("", v))


def _versions(versions: Iterable[str], product: str = "", keep_all: bool = False) -> str:
    """The version labels of one row, sorted, without the product's name in front ("PAN-OS>=12.2.4")."""
    keep = set()
    for v in versions:
        v = _plain_range(v or "")
        if product and v.lower().startswith(product.lower()):
            v = v[len(product):].lstrip(" /")
        if v and v not in ("*", "-") and "://" not in v:           # Microsoft: "<https://aka.ms/OfficeSecurityReleases"
            keep.add("all versions" if v.lower() in ("all", "all versions", "allversions", "<*") else v)
    return some(sorted(keep, key=_version_order), len(keep) if keep_all else 4)


# A "not affected" row that covers the product as a whole: it names no version, or says that it means all of them.
# "10.2 all versions" is one branch, and "all versions Firmware <2.1" is some of a device's firmware.
WHOLE = re.compile(r"(?:all versions )?(?:(?!v?\d)[^,<>=]*? )?all versions", re.I)


def _whole(versions: str) -> bool:
    return not versions or any(WHOLE.fullmatch(v) for v in versions.split(", "))


def _version_order(label: str) -> tuple:
    return tuple(-int(n) for n in re.findall(r"\d+", label)[:4]), label      # newest branch first


# A "fixed" entry that says there will be no fix (NVIDIA: "No LTS update version will be available").
NO_FIX_LABEL = re.compile(r"\bno\b.*\b(?:update|fix|patch|version)\b.*\b(?:available|planned|released?|provided)\b|will not be fixed|won'?t fix", re.I)


MS_FIX = re.compile(r"^(?P<build>[\w.()\s-]{1,40}):(?P<kind>(?!\s*https?:)[^:]+):")
MS_KB = re.compile(r"(?:/help/|[?&]q=KB|^KB)(\d{6,8})", re.I)


def microsoft_fix(remediation: dict) -> str:
    """'KB5126657, build 10.0.19044.7807, hotpatch' from a remediation of Microsoft's CSAF files."""
    details, url = str(remediation.get("details") or ""), str(remediation.get("url") or "")
    kb, m = MS_KB.search(url) or MS_KB.search(details), MS_FIX.match(details)
    parts = []
    if kb:
        parts.append(f"KB{kb[1]}")
    if m and re.search(r"\d", m["build"]):
        parts.append(f"build {m['build'].strip()}")
    if m and "hotpatch" in m["kind"].lower():
        parts.append("hotpatch")
    return ", ".join(parts)


def vendor_csaf(doc: dict, publisher: str = "", *, supplier: str = "", skip: Iterable[str] = (), microsoft: bool = False,
                product_ids: str = "", loose_categories: bool = False, keep_all: bool = False) -> list[Record]:
    """An advisory or VEX file about the vendor's own products: product, version range and status.

    A product with a fixed release is one row, "fixed in 4.7.6; affected <=4.7.5"; versions the vendor
    says it will not fix keep a row of their own. `product_ids` is a pattern that finds the product's
    name in an ID the document uses and never defines (Palo Alto's files from before 2020).
    `loose_categories` is for a publisher whose remediation categories say little (see remedies.py);
    `keep_all` keeps every version in the text, for a caller that shortens it later."""
    document = doc.get("document") or {}
    publisher = publisher or (document.get("publisher") or {}).get("name") or ""
    tracking = document.get("tracking") or {}
    title = document.get("title") or tracking.get("id") or ""
    tree = doc.get("product_tree") or {}
    names, groups = index_product_tree(tree, (document.get("publisher") or {}).get("name") or publisher, title)
    used = {p for v in doc.get("vulnerabilities") or [] for ids in (v.get("product_status") or {}).values() for p in ids or []}
    names.update(_composites(used, names))
    doc, names = remedies.postponed(remedies.overruled(doc, names, groups), names)
    names.update(undefined_products(used - names.keys(), product_ids))
    skipped = set(skip)
    unnamed = unnamed_supplier(document, publisher)
    loose_categories = loose_categories and not republished(doc)
    products = Products({pid: (info["vendor"] or "", info["product"] or pid) for pid, info in names.items() if pid in used})
    date = str(tracking.get("current_release_date") or tracking.get("initial_release_date") or "")[:10]
    out = []
    for vuln in doc.get("vulnerabilities") or []:
        cve = str(vuln.get("cve") or "").upper()
        if not CVE.fullmatch(cve):
            continue
        offered = remedies.superseded(vuln, offers(vuln, groups, products, loose=loose_categories), names)
        absent = _absent(vuln, groups)
        updates: dict[str, set[str]] = defaultdict(set)
        if microsoft:
            for r in vuln.get("remediations") or []:
                if r.get("category") == "vendor_fix" and (label := microsoft_fix(r)):
                    for pid in r.get("product_ids") or []:
                        updates[pid].add(label)
        held: dict[tuple[str, str], dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))    # product -> status -> versions
        fixes: dict[tuple[str, str], set[str]] = defaultdict(set)
        fixed_in: dict[tuple[str, str], set[str]] = defaultdict(set)
        announced: set[tuple[tuple[str, str], str]] = set()          # (product, status) with an update that is still to come
        ids: dict[tuple[str, str], set[str]] = defaultdict(set)      # what the file calls each product
        for category, pids in (vuln.get("product_status") or {}).items():
            base = CSAF.get(category)
            if not base:
                continue
            for pid in pids or []:
                info = names.get(pid)
                if info is None:
                    continue
                name = plain_name(info["product"] or pid, supplier or info["vendor"] or publisher)
                if name in skipped or NO_PRODUCT.fullmatch(name):
                    continue
                product = (supplier or info["vendor"] or unnamed, name)
                version = version_for(info, {"a": "affected", "f": "fixed"}.get(base, base))
                if NO_VERSION.search(version) or AZURE_LABEL.search(name) or AZURE_LABEL.search(version):       # Microsoft's packages: azure_linux reads those
                    continue
                ids[product].add(pid)
                if base == "f" and NO_FIX_LABEL.search(version):
                    held[product]["d"].add(re.sub(r"^.*?\bno\b.*$", "", version, flags=re.I))
                elif base == "f":
                    fixed_in[product].add(version)
                    held[product]["f"]
                else:
                    status = _refine(base, offered.get(pid, ()), pid in absent)
                    held[product][status].add("" if "clear" in offered.get(pid, ()) else version)          # "This product is not affected", whatever the version
                    fixes[product] |= updates.get(pid, set())
                    if status in "aw" and "planned" in offered.get(pid, ()):
                        announced.add((product, status))
        rows: Rows = defaultdict(set)
        named = {supplier for supplier, name in held if not SORT_OF_PRODUCT.fullmatch(name)}
        for product, by_status in held.items():
            if product[0] in named and SORT_OF_PRODUCT.fullmatch(product[1]):      # "Firmware", next to the devices it runs on
                continue
            if product in fixed_in:                  # a fixed release is out, whatever the affected range's own remediation says
                for status in "awl":
                    by_status["f"] |= by_status.pop(status, set())
            for status, versions in by_status.items():
                text = _versions(versions, product[1], keep_all)
                if status == "f":
                    to = _versions(fixed_in[product], product[1], keep_all)
                    if microsoft and fixes[product]:
                        text = "; ".join(sorted(fixes[product])[:3])
                    elif to:
                        # A "fixed" entry with only an upper bound ("<1.5.3") is the range that was open, not the release that closes it.
                        text = (f"listed as fixed: {to}" if to.startswith("<") else f"fixed in {to}") + (f"; affected {text}" if text else "")
                    elif text:
                        text = f"affected {text}; an update is out"
                elif status in "nx" and not _whole(text):
                    status, text = "p", f"{text}: component not present" if status == "x" else text
                elif status == "n" and by_status.keys() & set("adwifl"):            # Palo Alto's "All", for a platform that the file doesn't name
                    status, text = "p", "some versions or platforms, which the file doesn't name"
                elif status == "l":
                    text = f"{text}; {UNCLEAR}" if text else UNCLEAR
                elif (product, status) in announced:
                    text = f"{text}; a fix is announced" if text else "a fix is announced"
                rows[(status, text if keep_all else clip(text))].add(product)
        if rows:
            out.append({"cve": cve, "date": date, "title": title, "rows": dict(rows), "ids": dict(ids)})
    return out


def microsoft(doc: dict) -> list[Record]:
    """One of Microsoft's advisories, with the KB article and build of each update."""
    name_products(doc)
    return vendor_csaf(doc, "Microsoft", supplier="Microsoft", microsoft=True)


COMMON_WORDS = {"cisco", "series", "software", "firmware", "small", "business", "the", "and", "for", "with", "router", "routers", "switch", "switches", "products",
                "security", "appliance", "appliances", "system", "threat", "defense", "unified"}


def cisco(doc: dict, **options) -> list[Record]:
    """One of Cisco's files, read with what its own text says about products that get no update (statements/cisco.py)."""
    names, _ = index_product_tree(doc.get("product_tree") or {})
    doc, refused = cisco_files.corrected(doc, {pid: info["product"] for pid, info in names.items()})
    out = vendor_csaf(doc, **options)
    for r in out if refused else ():
        rows = r["rows"]
        products = {p for (status, _), names in rows.items() if status == "f" for p in names}
        for what, meant in refused:
            status = {"never": "d", "none": "a"}[what]
            models = list(dict.fromkeys(m.group() for m in MODEL.finditer(meant)))
            words = set(re.findall(r"[a-z][a-z0-9-]+", meant.lower())) | {m.group().lower() for x in models if (m := re.match(r"[A-Z]+", x))}
            score = {p: len((set(re.findall(r"[a-z][a-z0-9-]+", p[1].lower())) - COMMON_WORDS) & words) for p in products}
            best = [p for p in products if len(products) == 1 or score[p] and score[p] == max(score.values())]
            if len(best) == 1:
                name = some(models, 6) if models else re.sub(r"^(?:the )?Cisco ", "", meant).strip(" ,:()")
                label = f"no {'fix' if status == 'd' else 'update yet'} for {name or 'some models or releases, see the advisory'}"
                rows.setdefault((status, clip(label)), set()).add(best[0])
    return out


NVIDIA_VERSION = [
    (re.compile(r"^All (?:driver )?versions? (?:prior to|before)(?: release)? (.+)$", re.I), r"before \1"),
    (re.compile(r"^All (?:driver )?versions? (?:prior to and including|up to and including|up to) (.+)$", re.I), r"up to \1"),
    (re.compile(r"^(\S+?)\(All (?:driver )?versions? (?:prior to|up to) and including ([^()]+)\).*$", re.I), r"up to \1 (\2)"),
    (re.compile(r"^R?(\S+?)\(All driver versions prior to ([^()]+?)\s*\)$", re.I), r"\1 before \2"),
    (re.compile(r"(?<=\w)\("), " ("),
]


def nvidia(doc: dict, **options) -> list[Record]:
    """A bulletin in NVIDIA's own layout: the branch above a version is the platform, the version's branch is
    named after the product, and the version itself is in the product's name."""
    branches = []
    for vendor in (doc.get("product_tree") or {}).get("branches") or []:
        for platform in vendor.get("branches") or []:
            if platform.get("category") != "architecture":
                branches += [b for b in platform.get("branches") or [] if b.get("product")]
                continue
            where = re.sub(r"\s*\(.*$", "", platform.get("name", "")).strip()
            for b in platform.get("branches") or []:
                name = str(b.get("name") or "").strip()
                version = str((b.get("product") or {}).get("name") or "").strip()
                for pattern, plain in NVIDIA_VERSION:
                    version = pattern.sub(plain, version)
                if where and where.lower() not in ("all", "all platforms", "any", "n/a") and where.lower() not in name.lower():
                    name = f"{name} ({clip(where, 60)})"
                branches.append({"category": "product_name", "name": name, "branches": [
                    {"category": "product_version", "name": version, "product": {"name": f"{name} {version}", "product_id": b["product"]["product_id"]}}]})
    return vendor_csaf({**doc, "product_tree": {"branches": [{"category": "vendor", "name": "NVIDIA", "branches": branches}]}}, **options)


FORTINET_FIX = re.compile(r"^(?P<product>.+?) (?P<branch>\d+\.\d+)(?:\.\w+)?: Upgrade to (?P<upcoming>upcoming )?\s*(?P<version>\d+(?:\.\d+)+)", re.M)


def fortinet(doc: dict, **options) -> list[Record]:
    """One of Fortinet's files. It lists the first fixed releases as "not affected", and names them again,
    with the ones still to come, in the text of the fix. That text decides what is fixed here."""
    vulns, releases = [], {}
    for v in doc.get("vulnerabilities") or []:
        status = dict(v.get("product_status") or {})
        text = "\n".join(str(r.get("details") or "") for r in v.get("remediations") or [] if r.get("category") == "vendor_fix")
        named = {(m["product"], m["version"], bool(m["upcoming"])) for m in FORTINET_FIX.finditer(text)}
        out = {p for p, _, upcoming in named if not upcoming}            # products with at least one fixed release out
        listed = {f"{p}-{u}{n}" for p, n, _ in named for u in ("", "upcoming ")}
        status["known_not_affected"] = [i for i in status.get("known_not_affected") or [] if re.sub(r"\s+", " ", i) not in listed]
        for p in sorted({p for p, _, _ in named}):
            versions = {n: upcoming for q, n, upcoming in sorted(named) if q == p}
            labels = [f"{n} upcoming" if upcoming else n for n, upcoming in versions.items()] if p in out \
                else ["fix planned in " + ", ".join(sorted(versions, key=_version_order))]
            category = "fixed" if p in out else "known_affected"
            for label in labels:
                releases[f"{p}|{label}"] = (p, label)
            status[category] = [*(status.get(category) or []), *(f"{p}|{label}" for label in labels)]
        # The fix is written against the product as a whole, so it says nothing about a single range.
        vulns.append({**v, "product_status": status, "remediations": [r for r in v.get("remediations") or [] if r.get("category") != "vendor_fix"]})
    tree = dict(doc.get("product_tree") or {})
    tree["branches"] = [*(tree.get("branches") or []), {"category": "vendor", "name": "Fortinet", "branches": [
        {"category": "product_name", "name": p, "branches": [{"category": "product_version", "name": label, "product": {"name": f"{p} {label}", "product_id": pid}}]}
        for pid, (p, label) in releases.items()]}]
    return vendor_csaf({**doc, "product_tree": tree, "vulnerabilities": vulns}, **options)


# What names a product in NVD's CPEs ("connect_secure", "veeam_backup_\\&_replication"), not in a vendor's own words.
CPE_NAME = re.compile(r"[a-z0-9]+(?:[.-][a-z0-9]+)*|[a-z0-9.\\&/+!()-]*_[a-z0-9_.\\&/+!()-]*")
# A range that ends before a release ("<12.2.0.334") names the first release without the flaw.
OPEN_RANGE = re.compile(r"(?<![<>=])<(?!=)\s*v?\d", re.I)


# IBM X-Force gives one text to every product with a library in it: "upgrade to the latest version of log4j (2.15.0 or later) available from
# the apache web site see references." That is a release of Log4j, and none of the 533 products listed for CVE-2021-44228.
X_FORCE = re.compile(r"\bsee references\b", re.I)
ITS_LIBRARY = re.compile(r"\blatest version of (?P<name>[^(]+?) ?\(", re.I)
AFFECTED_PART = re.compile(r"(?:^|; )affected (?P<versions>.+?)(?:; an update is out)?$")
# A range that names no version: a CVE record's default, and Microsoft's "10.0.0 <publication", up to the day it was published.
NO_RANGE = re.compile(r"unknown|unspecified|(?:\S+ )?<publication", re.I)


def _plain(version: str) -> str:
    """">=12.2.3 <=12.2.14" and "v12.2.3 <=12.2.14" are one range."""
    return re.sub(r"^>=", "", version.lower()).replace("v", "")


def _library_advice(doc: dict) -> dict:
    """The file with X-Force's remedies on the library they are about, and off the products that contain it."""
    words = lambda text: set(re.findall(r"[a-z0-9]+", text.lower()))
    names: dict[str, dict] = {}
    vulns = []
    for v in doc.get("vulnerabilities") or []:
        kept = []
        for r in v.get("remediations") or []:
            details = str(r.get("details") or "")
            if X_FORCE.search(details):
                names = names or index_product_tree(doc.get("product_tree") or {}, "", "")[0]
                library = ITS_LIBRARY.search(details)
                its = lambda pid: words(library["name"]) <= words(names.get(pid, {}).get("product") or "") <= words(details)
                r = {**r, "product_ids": [pid for pid in r.get("product_ids") or [] if library and its(pid)]}
                if not r["product_ids"]:
                    continue
            kept.append(r)
        vulns.append({**v, "remediations": kept})
    return {**doc, "vulnerabilities": vulns}


def ncsc_nl(doc: dict) -> list[Record]:
    """A file of NCSC-NL's vulnerability portal: what vendors, the CVE record and NVD say about one CVE,
    merged. For vendors with no open feed of their own (Ivanti, Citrix, F5, Juniper, Broadcom, SAP) it is
    the only machine-readable copy. The same product turns up once per source, so the entries that only
    repeat an NVD name or give no version are left out next to better ones.

    The files carry ranges and say nothing about fixes. Where every range ends before a named release, that
    release has the fix, and the product counts as fixed. Anything else is "affected versions listed": no
    fix is named because this source never names one, not because the vendor has none. For Windows it does,
    by the update's KB number."""
    def told(r: dict) -> str:                                # Microsoft's updates by number alone, Red Hat's by the erratum's address
        details, url = str(r.get("details") or ""), str(r.get("url") or "")
        return re.sub(r"^\d{6,8}$", r"KB\g<0>", details) + (f" {url}" if "/errata/RH" in url and url not in details else "")

    doc = _library_advice(doc)
    vulns = [{**v, "remediations": [{**r, "details": told(r)} for r in v.get("remediations") or []]} for v in doc.get("vulnerabilities") or []]
    out = []
    for r in vendor_csaf({**doc, "vulnerabilities": vulns}, keep_all=True, microsoft=True):
        rows: Rows = defaultdict(set)
        makers = {supplier for products in r["rows"].values() for supplier, _ in products} - {SEVERAL}
        remedied: dict[tuple[str, str], set[str]] = defaultdict(set)           # product -> its versions that have a fix
        for (status, detail), products in r["rows"].items():
            for p in products if status == "f" else ():
                remedied[p] |= {_plain(x) for x in m["versions"].split(", ")} if (m := AFFECTED_PART.search(detail)) else set()
        for (status, detail), products in r["rows"].items():
            ranges = [x for x in detail.split(", ") if x and not NO_RANGE.fullmatch(x)]
            text = some(ranges, 4)
            if status == "a":
                ends = ranges and all(OPEN_RANGE.search(x) for x in ranges)
                status, text = ("f", f"affected {text}; later versions are not") if ends else ("l", text)
                if status == "l":          # listed twice: "vers:cisco/9.22.1.2" with the vendor's fix, "vers:unknown/9.22.1.2" with none
                    products = {p for p in products if p not in remedied or not {_plain(x) for x in ranges} <= remedied[p]}
            keep = {(next((m for m in makers if p[0] == SEVERAL and p[1].lower().startswith(f"{m.lower()} ")), p[0]), p[1])
                    for p in products if not CPE_NAME.fullmatch(p[1])}          # "n/a / VMware ESXi", as some CVE records have it
            if keep:
                rows[(status, clip(text))] |= keep
        told = {(status, p) for (status, detail), products in rows.items() if detail for p in products}
        named = any(supplier != SEVERAL for products in rows.values() for supplier, _ in products)
        rows = {k: kept for k, v in rows.items() if (kept := {p for p in v if (k[1] or (k[0], p) not in told) and not (named and p[0] == SEVERAL)})}
        if rows:
            out.append({**r, "rows": rows})
    return out


def azure_linux(doc: dict) -> list[Record]:
    """The Azure Linux half of a file in Microsoft's VEX directory: packages in a release.

    The directory also repeats the advisories for Windows and the rest, which vendor_csaf reads."""
    document, listed = doc.get("document") or {}, azure_packages(doc)
    out = []
    for vuln in doc.get("vulnerabilities") or []:
        cve = str(vuln.get("cve") or "").upper()
        if not CVE.fullmatch(cve):
            continue
        offered, absent, fixes = offers(vuln, {}), _absent(vuln, {}), azure_fixes(vuln, listed)
        held: dict[tuple[str, str], dict[str, str]] = defaultdict(dict)       # (release, package) -> status -> build
        for category, pids in (vuln.get("product_status") or {}).items():
            for pid in (pids or []) if category in CSAF else ():
                if pid not in listed:
                    continue
                *package, build = listed[pid]
                status = _refine(CSAF[category], offered.get(pid, ()), pid in absent)
                if status not in "fnx" and tuple(package) in fixes:          # listed once as affected, and once more with the fix
                    continue
                builds = held[tuple(package)]
                builds[status] = fixes.get(tuple(package), "") if status == "f" else max(builds.get(status, ""), build, key=version_numbers)
        found: dict[tuple[str, str], Packages] = defaultdict(dict)
        for (release, name), of_status in held.items():
            for status, build in of_status.items():            # one build of a package can be affected and a later one not
                found[(release, status)][name] = (build if status == "f" or len(of_status) > 1 else "", True)
        rows: Rows = defaultdict(set)
        for (release, status), packages in found.items():
            rows[(status, package_label(packages, True))].add(("Microsoft", release))
        if rows:
            out.append({"cve": cve, "date": str((document.get("tracking") or {}).get("current_release_date") or "")[:10], "title": document.get("title") or "", "rows": dict(rows)})
    return out


# ---------------------------------------------------------------- Ubuntu (OpenVEX) and Debian

UBUNTU_STATUS = {"affected": "a", "fixed": "f", "not_affected": "n", "under_investigation": "i"}
UBUNTU_PURL = re.compile(r"^pkg:deb/ubuntu/(?P<name>[^@?]+)(?:@(?P<version>[^?]+))?\?(?P<rest>.*)$")
WONT_FIX = re.compile(r"decided to not fix|will not (?:be )?fix|won'?t fix|no fix (?:is )?planned|no longer supported|end of (?:standard )?(?:support|life)|out of (?:standard )?support", re.I)


def ubuntu_vex(doc: dict, release: Callable[[str], tuple[str, str] | None]) -> list[Record]:
    """One of Ubuntu's OpenVEX files (vex/cve/<year>/CVE-*.json): source packages per release.

    A `fixed` product there carries the archive's current version, not the first one with the fix, so no
    version is kept: it would mislead, and change on every upload."""
    said: dict[str, dict[tuple[str, str], dict[str, str]]] = defaultdict(lambda: defaultdict(dict))      # CVE -> (release, package) -> the subscription it takes -> status
    for s in doc.get("statements") or []:
        v = s.get("vulnerability") or {}
        cve = str(v.get("name") if isinstance(v, dict) else v or "").upper()
        base = UBUNTU_STATUS.get(s.get("status"))
        if not base or not CVE.fullmatch(cve):
            continue
        note = " ".join(str(s.get(k) or "") for k in ("status_notes", "impact_statement", "action_statement"))
        if base == "a" and WONT_FIX.search(note):
            base = "d"
        if base == "n" and (s.get("justification") == "component_not_present" or "does not exist in the archive" in note):
            base = "x"
        for p in s.get("products") or []:
            m = UBUNTU_PURL.match(p.get("@id", "") if isinstance(p, dict) else str(p))
            if not m or "arch=source" not in m["rest"]:
                continue
            distro = re.search(r"(?:^|&)distro=([^&]+)", m["rest"])
            named = release(distro.group(1)) if distro else None
            if named:
                said[cve][(named[0], m["name"])][named[1]] = base
    out = []
    for cve, answers in said.items():
        held: dict[str, dict[str, Packages]] = defaultdict(lambda: defaultdict(dict))       # release -> status -> packages, each with who gets it
        for (name, package), by_archive in answers.items():
            for status, whose in _ubuntu_package(by_archive).items():
                held[name][status][package] = (whose, True)
        rows: Rows = defaultdict(set)
        for name, by_status in held.items():
            packages, retired = _ubuntu_release(by_status)
            for status, of_status in packages.items():
                label = "; ".join((f"{whose}: " if whose else "") + package_label({n: v for n, v in of_status.items() if v[0] == whose}, False)
                                  for whose in sorted({v[0] for v in of_status.values()}))
                if status == "n" and retired:
                    status, label = "p", f"{label}; retired kernel packages are affected and get no fix"
                rows[(status, clip(label))].add(("Canonical", name))
        out.append({"cve": cve, "date": str(doc.get("timestamp") or "")[:10], "title": "", "rows": dict(rows)})
    return out


def _ubuntu_package(by_archive: dict[str, str]) -> dict[str, str]:
    """{status: "", or who it is for} for one package of a release, from what the public archive and the ones for
    subscribers say, {subscription: status}. An archive that has given up on the package ("no longer supported", "decided
    to not fix it") leaves the answer to the next. A package open in one and fixed in the next is one line, the fix's.
    Where two answers stand, each version being another, the subscribers' says that it is theirs."""
    order = [a for a in ("", PRO, LEGACY) if a in by_archive]
    out: dict[str, str] = {}
    for i, archive in enumerate(order):
        status, later = by_archive[archive], {by_archive[a] for a in order[i + 1:]} - {"x"}
        if not (status == "d" and later or status in "ai" and "f" in later):
            out.setdefault(status, archive)
    if len(out) > 1:
        out.pop("x", None)
    return {status: archive and (f"only with {archive}" if status == "f" else f"with {archive}" if len(out) > 1 else "") for status, archive in out.items()}


def _ubuntu_release(held: dict[str, Packages]) -> tuple[dict[str, Packages], bool]:
    """One release's packages by status, without the lines that only repeat or blur the answer, and whether
    retired kernel packages were left out that are affected.

    The files name every kernel flavour the release ever had, most of them retired ("will not fix",
    "not in the archive"). Where the release's own kernel has an answer, those are left out."""
    main = {s for s, packages in held.items() if "linux" in packages}
    out = {}
    retired = False
    for status, packages in held.items():
        if main and status in "dx" and status not in main:
            kept = {n: v for n, v in packages.items() if not n.startswith("linux-")}
            retired = retired or status == "d" and len(kept) < len(packages)
            packages = kept
        if packages:
            out[status] = packages
    if len(out) > 1:
        out.pop("x", None)        # "not in the archive" matters only when it is the whole answer
    return out, retired


def debian_tracker(tracker: dict, release: Callable[[str], str]) -> dict[str, Rows]:
    """Debian's security tracker (one JSON file): CVE -> rows. The tracker has no dates."""
    held: dict[str, dict[tuple[str, str], Packages]] = defaultdict(lambda: defaultdict(dict))
    for source, cves in tracker.items():
        for cve, entry in cves.items():
            if not CVE.fullmatch(cve):
                continue                       # TEMP-... entries wait for a CVE
            for code, r in (entry.get("releases") or {}).items():
                fixed = r.get("fixed_version") or ""
                if r.get("status") == "resolved":
                    status = "n" if fixed == "0" else "f"
                elif r.get("status") == "open":
                    status = "d" if r.get("nodsa_reason") == "ignored" or r.get("urgency") == "end-of-life" else "a"
                else:
                    status = "i"
                note = " (minor, no advisory planned)" if status == "a" and (r.get("urgency") == "unimportant" or r.get("nodsa")) else ""
                held[cve][(release(code), status)][source] = ((fixed if status == "f" else "") + note, True)      # with its epoch: dpkg shows and compares it
    out: dict[str, Rows] = {}
    for cve, by in held.items():
        rows: Rows = defaultdict(set)
        for (name, status), packages in by.items():
            rows[(status, package_label(packages, status in "fa"))].add(("Debian", name))
        out[cve] = dict(rows)
    return out
