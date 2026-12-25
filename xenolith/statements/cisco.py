"""Cisco's CSAF files, read with what their own text says about each product.

Every file says "Cisco has released software updates that address this vulnerability" of every product in it, also where its text
says that there is no update, never will be, or that the product is not affected. The text decides here. It says so in three places:
a sentence ("Cisco has not released and will not release software updates for ..."), the table of an advisory about somebody else's
component ("Catalyst Center | 3.2.4 (TBD)", "Ultra Services Platform | No fix planned."), and the list under "Cisco has confirmed
that this vulnerability does not affect the following Cisco products".
"""

from __future__ import annotations

import re
from datetime import date
from typing import NamedTuple

from .remedies import BY_HAND, kept, over_by

NO_FIX = re.compile(
    r"\b(?:has|have) not (?:released )?and (?P<never>will not) (?:release|provide)\b|\b(?P<never2>will not) (?:release|provide|fix)\b|\bno fixes (?P<never3>will) be provided\b"
    r"|\b(?:has|have|had) not released\b[^.]*\bupdates\b|\bno fix is available for\b|\bno fixed (?:firmware|software) available\b", re.I)
FIX = re.compile(r"\bhas (?:also )?released (?:\w+ ){0,3}?updates\b|\bpatches (?:are|were) available\b|\bFixed Release Availability\b", re.I)
ASIDE = re.compile(r"\bSMUs?\b|Software Maintenance Upgrade|\bSnort 2\b|\bWBS\d|security-hardened|\bother affected\b", re.I)
FOR = re.compile(r"\b(?:for|in) (?:the |any |standalone )*(?P<name>(?:Cisco|Meraki) [^.;]{3,300}?)(?:,? to address\b|,? because\b|, Cisco (?:has|will)\b|, as\b| releases?\b|[.;]|$)")
CATEGORY = {"never": "no_fix_planned", "none": "none_available"}
MODEL = re.compile(r"\b(?!CSC|CVE)(?:[A-Z]{1,5}[ -]?\d{2,5}|\d{3,5})[A-Z]{0,3}(?:-[A-Z\d]{1,3})?\b(?!\.\d|\()")


def _notes(doc: dict) -> list[tuple[str, str]]:
    return [(str(n.get("title") or ""), str(n.get("text") or "")) for n in (doc.get("document") or {}).get("notes") or [] if n.get("title") != "Legal Disclaimer"]


# ---------------------------------------------------------------- sentences

def refusals(doc: dict) -> tuple[str, list[tuple[str, str]]]:
    """What an advisory's text says about products that get no update: ("never" or "none" for all of them, or "",
    [(the same, the products meant), ...] where updates are out for the others)."""
    fixed, said = False, []
    for _, text in _notes(doc):
        lines = [" ".join(x.split()) for x in text.splitlines() if x.strip()]
        for i, line in enumerate(lines):
            fixed = fixed or bool(FIX.search(line))
            sentences = re.split(r"(?<=\.)\s+(?=[A-Z])", line)
            for n, sentence in enumerate(sentences):
                m = NO_FIX.search(sentence)
                if not m or ASIDE.search(sentence):
                    continue
                named = FOR.search(sentence)
                if named:
                    meant = named["name"]
                elif "following" in line:                                 # "The following products ...", then a list
                    meant = ", ".join(x for x in lines[i + 1: i + 9] if len(x) < 90 and not x.endswith("."))
                elif n and MODEL.search(sentences[n - 1]):                # "The RV042 is past its end of life. For this reason ..."
                    meant = sentences[n - 1]
                else:                                                     # a table row, or a heading above
                    meant = sentence[: m.start()] if m.start() > 40 else lines[i - 1] if i and len(lines[i - 1]) < 200 else ""
                said.append(("never" if m["never"] or m["never2"] or m["never3"] else "none", re.sub(r"\[[^]]*\]|\bCSC\w+|\(\)", "", meant)))
    if said and not fixed:
        return ("never" if any(what == "never" for what, _ in said) else "none"), []
    return "", list(dict.fromkeys(said))


def _bare(name: str) -> list[str]:
    return re.sub(r"\b(?:cisco|software|the)\b|[^a-z0-9]+", " ", name.lower()).split()


# ---------------------------------------------------------------- the tables of affected products

# "Cisco Product  Status or Bug ID  Fixed Release Information": two spaces between columns, six or more between rows.
_HEAD = re.compile(r"\bProducts? {2}(?P<columns>(?! )[^\n]{3,160}?) {6,}")
_ANSWERS = re.compile(r"\bfixed (?:release|software)|\badditional information|^status$", re.I)
_LINK = re.compile(r'\s*\["?https?:[^\]]*\]|\(<sup>[^<]*</sup>\)|\bCSC[a-z]{2}\d{5}\b')
_NOT_AFFECTED = re.compile(r"\W*not (?:affected|impacted|vulnerable)\b", re.I)
_NEVER = re.compile(r"\bno(?:ne|t)?\b[^.]*\bplanned\b|\bwill not be (?:made available|released|fixed|provided)\b|\bno (?:fix|fixed \w+|update) (?:is )?available\b", re.I)
_DONE = re.compile(r"\bremediated\b|\bfix(?:es)? (?:has been |have been |was |were )?deployed\b|\bno customer action (?:is )?(?:required|needed)\b|\bapply\b[^.]*\bupdate\b", re.I)
_SHIELD = re.compile(r"\bshield\b[^.]*\bavailable\b|\bworkaround\b", re.I)            # "Shield available": a rule that blocks the attack until the update
_COMING = re.compile(r"\((?P<when>[^()]*(?:\bTBD\b|\bTBA\b|\bfuture\b|\b20\d\d\b)[^()]*)\)|\bTBD\b|\bplanned\b|\bupcoming\b", re.I)
_THIRD_PARTY = 8                      # rows of a table that lists what one component does to all of Cisco's products


def _line_says(line: str, written: str, today: str) -> str:
    """What a line of a table's last column says about an update, in the words of remedies.remedy."""
    line = _LINK.sub("", line).strip()
    if _NOT_AFFECTED.match(line):
        return "clear"
    if _NEVER.search(line):
        return "never"
    if _DONE.search(line):
        return "fix"
    if _SHIELD.search(line):
        return "advice"
    coming = _COMING.search(line)
    if coming:
        when = coming["when"] or ""
        return kept(over_by(when, written), today) if re.search(r"20\d\d", when) else "planned"      # 4.2.10 (Nov 2026) became 4.2.10 (Dec 2026)
    return "fix" if re.search(r"\d", line) and len(line) < 80 else ""


def _cell_says(lines: list[str], written: str, today: str) -> frozenset[str]:
    """What the lines of one cell say together. One line for each release branch: a fix that is out for one of them is a fix."""
    says = {_line_says(line, written, today) for line in lines} - {""}
    if "fix" in says:
        return frozenset({"unclear"} if "never" in says else {"fix"})
    for answer in ("planned", "unclear", "never", "clear"):
        if answer in says:
            return frozenset({answer} | says & {"advice"})
    return frozenset(says)


class Row(NamedTuple):
    name: str                          # what the table calls the product
    says: frozenset[str]               # what it says about an update, in the words of remedies.offers
    many: bool                         # one of many, in the table of an advisory about somebody else's component


def tables(doc: dict, today: str = "") -> list[Row]:
    """The rows of the tables that list an advisory's products."""
    today = today or date.today().isoformat()
    written = str(((doc.get("document") or {}).get("tracking") or {}).get("current_release_date") or today)[:10]
    out = []
    for title, text in _notes(doc):
        text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\xa0", " ")
        heads = list(_HEAD.finditer(text))
        for head, following in zip(heads, [*heads[1:], None]):
            columns = [c for c in re.split(r" {2,}", head["columns"].strip()) if c]
            at = next((n for n, c in enumerate(columns, 1) if _ANSWERS.search(c)), 0)
            if not at:
                continue
            rows: list[list[str]] = []
            for raw in re.split(r" {6,}", text[head.end(): following.start() if following else len(text)]):
                cells = [c.strip() for c in raw.split("  ")]
                if rows and len(cells) == 1 and len(rows[-1]) == 1 and _line_says(cells[0], written, today):        # an empty cell between a name and its release
                    rows[-1] += [""] * (at - 1) + cells
                else:
                    rows.append(cells)
            found = []
            for cells in rows:
                name = _LINK.sub("", cells[0]).strip()
                if not name or len(cells) < 2:                             # a heading: "Network Management and Provisioning"
                    continue
                refused = any(_NOT_AFFECTED.match(line) for cell in cells[1:at] for line in cell.split("\n"))         # "Catalyst SD-WAN Manager | Not affected | -"
                found.append((name, frozenset({"clear"}) if refused else _cell_says(cells[at].split("\n") if len(cells) > at else [], written, today)))
            many = title in ("Vulnerable Products", "Affected Products") and len(found) >= _THIRD_PARTY
            out += [Row(name, says, many) for name, says in found]
    return out


# ---------------------------------------------------------------- which products of the file a name means

# What Cisco calls a product in its files, and in the texts of its advisories.
RENAMED = {
    "Cisco Cloud Native Broadband Router": ["Cloud Native Broadband Network Gateway"],
    "Cisco IOS XE Catalyst SD-WAN": ["IOS XE SD-WAN Software"],
    "Cisco Identity Services Engine Software": ["ISE"],
    "Cisco Intelligent Node Manager": ["iNode Manager"],
    "Cisco Secure Email": ["Email Security Appliance"],
    "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software": ["Adaptive Security Appliance"],
    "Cisco Secure Firewall Threat Defense (FTD) Software": ["Firepower Threat Defense"],
    "Cisco Smart License Utility": ["License On-Prem"],
    "Cisco TelePresence Video Communication Server (VCS) Expressway": ["Expressway Series"],
    "Cisco Ultra Gateway Platform": ["Ultra Services Platform"],
    "Cisco WAE Automation": ["WAN Automation Engine"],
}
# The table lists the parts of these, the devices that run them, or what they are a part of.
LISTED_AS = {
    "Cisco Crosswork Network Change Automation": ["Crosswork Network Controller"],
    "Cisco Firepower Extensible Operating System (FXOS)": ["FXOS Software for Firepower 4100/9300 Series Appliances"],
    "Cisco IP phone": ["IP Phone"],
    "Cisco NX-OS Software": ["Nexus Series Switches", "Nexus Platform Switches"],
    "Cisco Secure Endpoint Private Cloud Administration Portal": ["Secure Endpoint Private Cloud"],
    "Cisco Secure Endpoint Private Cloud Console": ["Secure Endpoint Private Cloud"],
    "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software": ["Adaptive Security Virtual Appliance"],
    "Cisco Session Initiation Protocol (SIP) Software": ["IP Phone", "SIP Phone", "IP Conference Phone"],
    "Cisco TelePresence Video Communication Server (VCS) Expressway": ["Expressway Select Series"],
    "Cisco Unified Computing System (Managed)": ["UCS Fabric Interconnect", "UCS Manager"],
}
_FILLER = frozenset("cisco software firmware the series of and appliance appliances".split())
_FIRMWARE = re.compile(r"\bwith \w+ firmware\b", re.I)
_NOT_VULNERABLE = re.compile(r"\bdo(?:es)? not affect the following (?:Cisco )?products:\s*\n(?P<list>.*)", re.S)


def _words(name: str) -> frozenset[str]:
    return frozenset(w[:-1] if len(w) > 4 and w.endswith("s") and not w.endswith("ss") else w for w in re.findall(r"[a-z0-9]+", name.lower()) if w not in _FILLER)


def _names(name: str) -> list[frozenset[str]]:
    """The names that a name is made of: "Nexus Dashboard Fabric Controller (NDFC), formerly Data Center Network Manager (DCNM)"."""
    pieces = [p for part in re.split(r"\(?\bformerly\b|\n", name) for p in (re.sub(r"\([^)]*\)", " ", part), *re.findall(r"\(([^)]{3,})\)", part))]
    return [w for p in pieces for piece in dict.fromkeys((p, *p.split(", "))) if (w := _words(piece))]


def _rows_for(product: str, rows: list[Row]) -> list[Row]:
    """The rows about a product. A row with its very name counts before one that says more, such as "Nexus 3000/9000 Series
    Switches in standalone NX-OS mode", unless it leaves the release out."""
    mine = [w for name in (product, *RENAMED.get(product, ()), *LISTED_AS.get(product, ())) for w in _names(name)]
    same = [r for r in rows if any(w in mine for w in _names(r.name))]
    if any(r.says for r in same):
        return same
    return same + [r for r in rows if r not in same and any(len(m) > 1 and m < w for w in _names(r.name) for m in mine)]


def not_vulnerable(doc: dict) -> list[str]:
    """The products listed under "Cisco has confirmed that this vulnerability does not affect the following Cisco products"."""
    listed = [m["list"] for _, text in _notes(doc) if (m := _NOT_VULNERABLE.search(text.replace("\r\n", "\n")))]
    return [name for text in listed for item in re.split(r" {4,}|\n", text) if (name := _LINK.sub("", item).strip()) and len(name) < 120]


def _same_name(product: str, listed: str) -> bool:
    """Whether a list names just this product. "ASR 5000 Series" is a router, and "ASR 5000 Series Software" runs on others, too."""
    if "series" in listed.lower() and ("software" in product.lower()) != ("software" in listed.lower()):
        return False
    return any(w in _names(listed) for name in (product, *RENAMED.get(product, ())) for w in _names(name))


def by_the_text(doc: dict, products: dict[str, str], today: str = "") -> tuple[dict[str, frozenset[str]], list[tuple[str, str]]]:
    """(product name -> what the advisory's tables and lists offer it, where that is not simply "an update is out",
    [("never" or "none", the models that the table refuses), ...] where an update is out for others of the same name)."""
    rows, cleared = tables(doc, today), not_vulnerable(doc)
    divided = any(r.says != {"fix"} for r in rows if r.says)
    vulnerable = " ".join(re.findall(r"[a-z0-9]+", " ".join(text for title, text in _notes(doc) if title != "Products Confirmed Not Vulnerable").lower()))
    out, inside = {}, []
    for product in dict.fromkeys(products.values()):
        parts = product.split(" / ")                                   # "Cisco Unified Communications Manager / Cisco Unity Connection"
        mine = [r for part in parts for r in _rows_for(part, rows)]
        says = frozenset().union(*(r.says for r in mine))
        if "fix" in says:
            inside += [("never" if "never" in r.says else "none", r.name) for r in mine if r.says & {"never", "planned", "unclear"}]
        elif says:
            open_ = says - {"advice", "clear"} or says & {"clear"}
            out[product] = (frozenset({"planned"}) if "planned" in open_ else open_ if len(open_) < 2 else frozenset({"unclear"})) | says & {"advice"}
        elif all(any(_same_name(part, name) for name in cleared) for part in parts) and not any(_written_out(part, vulnerable) for part in parts):
            out[product] = frozenset({"clear"})
        elif (kind := _FIRMWARE.search(product)) and kind[0].lower() not in vulnerable and any(kind[0].lower() in name.lower() for name in cleared):
            out[product] = frozenset({"clear"})                        # the list names every phone "with Multiplatform Firmware", model by model
        elif divided or not mine and any(r.many for r in rows):        # the table lists the affected products, and this one is not there
            out[product] = frozenset({"unclear"})
    return out, inside


def _written_out(product: str, text: str) -> bool:
    """Whether a text names a product, without the brackets and what stands behind them."""
    return f" {' '.join(re.findall(r'[a-z0-9]+', re.sub(r'^Cisco |[(,].*', '', product).lower()))} " in f" {text} "


# "no Cisco products were found to be affected by the vulnerabilities identified by the following ... CVE IDs", "Cisco has reviewed
# CVE-2021-45105 and CVE-2021-44832 and has determined that no Cisco products or cloud offerings are impacted by these vulnerabilities"
_NONE_AFFECTED = re.compile(r"\bno (?:Cisco )?products(?: or [a-z ]+)? (?:are|were|have been)(?: currently)?(?: known| found)?(?: to be)? (?:affected|impacted) by\b[^.:]*(?P<list>:(?:\s*CVE-\d{4}-\d{4,})+)?", re.I)
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")


def without_products(doc: dict) -> set[str]:
    """The CVEs of an advisory that affect none of Cisco's products, by its own words."""
    own = {str(v.get("cve") or "") for v in doc.get("vulnerabilities") or []}
    out = set()
    for _, text in _notes(doc):
        for m in _NONE_AFFECTED.finditer(text):
            named = _CVE.findall(text[max(text.rfind(". ", 0, m.start()), text.rfind("\n", 0, m.start())) + 1: m.end()])
            out |= set(named) if named else own if len(own) == 1 else set()
    return out & own


# ---------------------------------------------------------------- the file, put right

def corrected(doc: dict, products: dict[str, str]) -> tuple[dict, list[tuple[str, str]]]:
    """One of Cisco's files with its remediations put right. `products` maps its product IDs to product names.

    Where the text excludes models that the file lists only as part of a family, what it says comes back beside the file."""
    everything, some = refusals(doc)
    refused = dict.fromkeys(products, everything) if everything else {}
    inside = []
    for what, meant in some:
        numbers = {n for m in MODEL.finditer(meant) if len(n := re.sub(r"\D", "", m.group())) > 2}
        own = {name for name in products.values() if numbers & set(re.findall(r"\d{3,}", name)) or _bare(meant) in map(_bare, (name, *RENAMED.get(name, ())))}        # listed on their own
        if own and own < set(products.values()):
            refused.update((pid, what) for pid, name in products.items() if name in own)
        else:
            inside.append((what, meant))
    found, unlike = by_the_text(doc, products)
    said, spared = [(re.escape(name), offers) for name, offers in found.items()], without_products(doc)
    if refused or said or spared:
        doc = {**doc, "vulnerabilities": [{**v, "remediations": _without_fix(v.get("remediations") or [], refused),
                                           BY_HAND: ([(".*", frozenset({"clear"}))] if v.get("cve") in spared else said) + list(v.get(BY_HAND) or ())}
                                          for v in doc.get("vulnerabilities") or []]}
    told = {m.group() for _, meant in inside for m in MODEL.finditer(meant)}
    return doc, inside + [(what, name) for what, name in unlike if not (models := {m.group() for m in MODEL.finditer(name)}) or models - told]


def _without_fix(remediations: list[dict], refused: dict[str, str]) -> list[dict]:
    out = []
    for r in remediations:
        ids = {"": [], "never": [], "none": []}
        for pid in r.get("product_ids") or []:
            ids[refused.get(pid, "") if r.get("category") == "vendor_fix" else ""].append(pid)
        out += [{**r, "product_ids": pids, **({"category": CATEGORY[what], "details": ""} if what else {})} for what, pids in ids.items() if pids]
    return out
