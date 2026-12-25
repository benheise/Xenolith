"""NetApp's security advisories, from the list that its advisory site reads itself: https://security.netapp.com.

An advisory sorts NetApp's whole range, some 180 products, into three lists: affected, under investigation and not affected. For
the affected ones it links the releases that have the fix, or says that no fix is planned. Three things need care:

- One product can stand in a list several times, by platform ("Active IQ Unified Manager for Linux"), version ("... 7.3 and above")
  or model ("FAS/AFF BIOS - A320"). It is one product here, and a row names the part it is about where the parts differ.
- An advisory on several CVEs has one list for all of them. Only at times does its text say that a product is affected by some of
  the CVEs; without that, the row says that it speaks for all of them together.
- A link can lead to a release, to an article with a workaround, or to nothing yet, and the sentence beside it can say that the
  release does not fix this CVE.
"""

from __future__ import annotations

import html
import json
import re
import time
from collections import defaultdict
from pathlib import Path
from typing import Iterable, Iterator, NamedTuple
from urllib.parse import unquote, urlsplit

from .. import fetch
from . import remedies
from .packages import clip, some, version_numbers
from .readers import CVE, Rows

PAGE = 100                             # advisories in one answer
ADVISORY = "https://security.netapp.com/advisory/"


class Item(NamedTuple):
    """A line of NetApp's product lists: the product, and the platform, version or model that the line is about."""
    name: str
    part: str = ""


# ---------------------------------------------------------------- products

FORMERLY = re.compile(r"\s*\(formerly ([^()]*)\)?")
FAMILY = re.compile(r"^(?:AFF|FAS|ASA)(?:/(?:AFF|FAS|ASA))*(?= )")                  # "AFF", "FAS/AFF" and "AFF/ASA/FAS" BIOS: one line of controllers
MODELS = re.compile(r"(?P<name>.*(?:\bBIOS|\bLOADER|\bService Processor|\(BMC\)|\bFibreBridge))\s*[-–]?\s+(?P<part>\S.*)")
IN_BRACKETS = re.compile(r"(?P<name>NetApp Console Agent Container|E-Series SANtricity Management Plug-ins|OnCommand Performance Manager|StorageGRID ?9) \((?P<part>.+)\)")
VERSIONS = re.compile(r"(?P<name>.+?)(?: for)? (?P<part>\d+\.(?:\d+|x)(?: and (?:above|below))?)")
PLATFORM = re.compile(r"(?P<name>(?:Active IQ|OnCommand) Unified Manager|OnCommand Performance Manager|SAN Host Utilities|SRA Plugin|SnapManager for Oracle"
                      r"|Storage Replication Adapter for Clustered Data ONTAP)(?: for)? (?P<part>(?:Microsoft )?Windows|(?:Unix and )?Linux|VMware vSphere|ESX)")
SPELLINGS = ((re.compile(r"^[if](?=NetApp |OnCommand )"), ""), (re.compile(r"^Host Utilities - SAN\b"), "SAN Host Utilities"),
             (re.compile(r" - \(BMC\)"), " (BMC)"), (re.compile(r"\bSolidFire, Enterprise SDS & HCI\b"), "SolidFire & HCI"), (re.compile(r"^StorageGRID9\b"), "StorageGRID 9"),
             (re.compile(r"\bInsights and Data (?:Secure|Security Platform) Storage Workload\b"), "Insights Storage Workload"))
RENAMED = {"Clustered Data ONTAP Antivirus Connector": "ONTAP Antivirus Connector"}      # that NetApp's lists don't call "formerly"


def item(product: str) -> Item:
    """"Active IQ Unified Manager (formerly OnCommand Unified Manager) for Windows 7.3 and above" -> (Active IQ Unified Manager, Windows 7.3 and above)."""
    name = FORMERLY.sub("", " ".join(product.split()))
    for pattern, right in SPELLINGS:
        name = pattern.sub(right, name)
    name, parts = FAMILY.sub("FAS/AFF", name), []
    for pattern in (IN_BRACKETS, MODELS, VERSIONS, PLATFORM):
        if m := pattern.fullmatch(name):
            name = m["name"]
            parts.insert(0, m["part"].replace("Microsoft Windows", "Windows"))
    return Item(name, " ".join(parts))


def _former_names(products: Iterable[str]) -> dict[str, str]:
    """{former name: name} from NetApp's own "ONTAP 9 (formerly Clustered Data ONTAP)"."""
    return RENAMED | {item(m[1]).name: item(p).name for p in products if (m := FORMERLY.search(p))}


# ---------------------------------------------------------------- which of an advisory's CVEs a product has

# "affected only by", "only affected by", "affected by only", "only found to be affected by", "Affected only in version 1.0.6 by"
ONLY = re.compile(r"\b(?:affected|impacted|vulnerable) (?:only (?:in versions? [\d.]+ )?(?:by|to)|(?:by|to) only)\b|\bonly (?:found to be )?(?:affected|impacted|vulnerable)\b", re.I)
NOT = re.compile(r"\bnot (?:affected|impacted|vulnerable) (?:by|to)\b|\bNo versions of .+ are affected by\b|\bCVEs except\b|\bno impact\b|\baffects: none\b|\baffected platforms: none\b", re.I)
NAMES_ALL = re.compile(r"\baffected (?:in all full support versions|only in versions [\d.]+ and higher): CVE|\baffected by CVE[-\d]+(?:(?:,? and|,| &) CVE[-\d]+)*\s*\.?$", re.I)
# Read by hand: one advisory has a table with a CVE for each product, the other says "Both Clustered Data ONTAP and Clustered Data ONTAP".
BY_HAND = {
    "ntap-20160412-0001": {"Data ONTAP operating in 7-Mode": {"CVE-2016-3400"}, "Clustered Data ONTAP": {"CVE-2016-3997"}, "StorageGRID": {"CVE-2016-2118"},
                           "StorageGRID 9": {"CVE-2016-2118"}, "NetApp Cloud Backup": {"CVE-2016-3998"}},
    "ntap-20160722-0001": {"Data ONTAP operating in 7-Mode": {"CVE-2016-4954"}, "Clustered Data ONTAP": {"CVE-2016-4954"}},
}


def _lines(text: str) -> list[str]:
    """The lines of an HTML text; an empty one stands between paragraphs."""
    text = re.sub(r"\s+", " ", (text or "").replace(">br>", "<br>"))
    return [" ".join(html.unescape(re.sub(r"<[^>]*>|<br\b", " ", line)).split()) for line in re.split(r"<br\s*/?>|</?p\b[^>]*>|</li>", text)]


def _sentences(line: str) -> list[str]:
    return re.split(r"(?<=\.) (?=[A-Z])", line)


class Limits:
    """What an advisory's text says about its CVEs, product by product."""

    def __init__(self) -> None:
        self.only: dict[Item, set[str]] = defaultdict(set)           # affected by these alone
        self.named: dict[Item, set[str]] = defaultdict(set)          # the text names these, and doesn't say "only"
        self.spared: dict[Item, set[str]] = defaultdict(set)         # not affected by these
        self.unread: list[str] = []                                  # sentences whose product isn't among the advisory's: for the tests

    def says(self, i: Item, cve: str) -> str:
        """"yes" when the text has sorted the CVEs for a product on the affected list and this is one that it has, "no" when it doesn't have
        it, "unsaid" when the text names the product's CVEs and leaves this one out, and "" when it says nothing about the product."""
        if cve in self.spared[i] or self.only[i] and cve not in self.only[i]:
            return "no"
        if self.only[i] or cve in self.named[i] or self.spared[i] and not self.named[i]:
            return "yes"
        return "unsaid" if self.named[i] else ""


def _limits(advisory: dict, cves: list[str], items: Iterable[Item], names: "Names") -> Limits:
    out = Limits()
    if len(cves) < 2:
        return out
    if by_hand := BY_HAND.get(advisory["adv_id"]):
        out.only |= {i: by_hand[i.name] for i in items if i.name in by_hand}
        return out

    def note(sentence: str, about: list[Item], said: list[str]) -> bool:
        kind = out.spared if NOT.search(sentence) else out.only if ONLY.search(sentence) else out.named if NAMES_ALL.search(sentence) else None
        for i in about if kind is not None else ():
            kind[i] |= set(said)
        return kind is not None

    subject: list[Item] = []                                         # the products of the heading above
    waiting: tuple[str, list[str]] = ("", [])                        # "Affected only by CVE-2026-91373:", and the products follow
    listing: tuple[str, list[Item]] = ("", [])                       # "... is only affected by:", and the CVEs follow
    for line in _lines(advisory.get("kb_impact")):
        if not line:
            subject, waiting, listing = [], ("", []), ("", [])
            continue
        if listing[0] and line.startswith("CVE-"):
            note(listing[0], listing[1], CVE.findall(line))
            continue
        for sentence in _sentences(line):
            about, said = names.items(sentence, items), CVE.findall(sentence)
            if not said and not ONLY.search(sentence):
                if about and waiting[0]:
                    note(waiting[0], about, waiting[1])
                elif names.items(sentence, None):
                    subject = about
                continue
            who = about or subject or ([i for i in items if i.name == "FAS/AFF BIOS"] if re.search(r": none\b", sentence, re.I) else [])
            if not who and sentence.endswith(":"):
                waiting = sentence, said
            elif note(sentence, who, said):
                listing = (sentence, who) if ONLY.search(sentence) else ("", [])
                if not who:
                    out.unread.append(sentence)
    for fix in advisory.get("kb_fixes") or []:
        for sentence in _sentences(plain(fix.get("instructions"))):
            if (said := CVE.findall(sentence)) and (ONLY.search(sentence) or NOT.search(sentence)):
                note(sentence, [item(fix["product"])], said)
    return out


PLATFORM_NAME = r"(?:Microsoft )?(?:Windows|Linux|VMware vSphere)\b"
PLATFORMS = re.compile(rf"(?P<first> (?:for|on) {PLATFORM_NAME})?(?:,? (?:&|and) {PLATFORM_NAME})?")


def _covers(told: str, part: str) -> bool:
    """Whether a text that names a platform or models means this line of a list: "Linux" does "Linux 7.3 and above", and "8300/A400" does
    "8300/8700/A400/C400"."""
    said, line = re.split("[/ ]", told), re.split("[/ ]", part)
    both = min(len(said), len(line))
    return not told or not part or said[:both] == line[:both] or set(told.split("/")) <= set(part.split("/"))


class Names:
    """Finds NetApp's products in a text, by any name that the advisories have for them."""

    def __init__(self, products: Iterable[str]):
        products = {" ".join(p.split()) for p in products}
        self.now = _former_names(products)
        self.known: dict[str, Item] = {}
        for p in products:
            whole = item(p)
            for name in (p, FORMERLY.sub("", p), whole.name, *FORMERLY.findall(p)):
                self.known.setdefault(name.lower(), item(name))
        self.pattern = re.compile(r"(?<![\w-])(?:" + "|".join(re.escape(n) for n in sorted(self.known, key=len, reverse=True)) + r")(?![\w-])", re.I)

    def current(self, name: str) -> str:
        return self.now.get(name, name)

    def items(self, text: str, among: Iterable[Item] | None) -> list[Item]:
        """The lines of an advisory's lists that a text names, or, without them, the products it names."""
        text, found = FORMERLY.sub("", text) + " ".join(FORMERLY.findall(text)), []
        for m in self.pattern.finditer(text):
            i, more = self.known[m.group().lower()], PLATFORMS.match(text, m.end())
            parts = [i.part] if i.part else []                       # "... for Linux" can be a name of its own, and " & Windows" follows
            if parts or more["first"]:
                parts += [p.removeprefix("Microsoft ") for p in re.findall(PLATFORM_NAME, more[0])]
            found += [Item(i.name, p) for p in parts] or [i]
        if among is None:
            return found
        return [i for i in among if any(self.current(i.name) == self.current(f.name) and _covers(f.part, i.part) for f in found)]


# ---------------------------------------------------------------- what NetApp does about it

RELEASE = re.compile(r"v?\d+(?:\.\w+)+")
FIRMWARE = re.compile(r"(?:(?:SP|BMC)_FW_[\d-]+|[\d-]+_A0_SERVICE_IMAGE|\D\w*?)_(?P<release>\d+(?:\.\w+)+?)(?:_S)?\.zip", re.I)      # SP_FW_308-04194_10.9P2.zip
FIRST_FIXED = re.compile(r"\bfirst fixed (?:under bug \d+ )?(?:in )?(?:BIOS )?versions?\b", re.I)      # "Fixed by bug 1278284. First fixed versions include the following: 10.4, 11.5"
NO_FIX = re.compile(r"\bno (?:product |code )?(?:fix|change) (?:is )?planned\b|\bobsolete\b", re.I)
OUT = re.compile(r"\bfixed (?:as (?:of|if)\b|(?:in |under )|\d)|\bfix(?:ed)? deployed\b|\bpatch available\b|\bpushed out\b", re.I)
SETTING = re.compile(r"^(?:enable|disable|to use exclusively)\b|\b(?:options? to configure|disabled within|can enable or disable)\b", re.I)
STILL_OPEN = re.compile(r"\b(CVE-\d{4}-\d{4,}) (?:remains unfixed|is not fixed)\b", re.I)


def plain(text: str | None) -> str:
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", text or "")).split())


def release(link: str) -> str:
    """The release that a download link leads to: ".../ontap9/downloads-tab/download/62286/9.12.1P2/downloads" -> 9.12.1P2."""
    parts = [p for p in unquote(urlsplit(link).path).split("/") if p and p.lower() not in ("download", "downloads")]
    last = parts[-1] if parts else ""
    m = FIRMWARE.fullmatch(last)
    return m["release"] if m else last if RELEASE.fullmatch(last) else ""


def _in_order(releases: Iterable[str]) -> list[str]:
    return sorted(set(releases), key=lambda r: (version_numbers(r), r))


def _quoted(text: str) -> str:
    """NetApp's sentence as the detail of a row: "Fixed in SANnav 3.0.1a." -> "fixed in SANnav 3.0.1a"."""
    if FIRST_FIXED.search(text) and (listed := _in_order(re.findall(r"(?<![\w.])v?\d+(?:\.\d+)+\w*", re.sub(r"(?i)\bsp_", "", text)))):
        return f"fixed in {some(listed, 10)}"
    text = " ".join(x for x in _sentences(text) if not (CVE.search(x) and (ONLY.search(x) or NOT.search(x))))
    text = re.sub(r"\s*https?://\S+", "", text).strip().rstrip(".")
    if RELEASE.fullmatch(text):
        return f"fixed in {text}"
    return clip(text[:1].lower() + text[1:] if re.match(r"(?:First |Fix|No |Patch |Enable |Disable |Upgrade |Version )", text) else text, 110)


def answer(fix: dict, cve: str, workarounds: str) -> tuple[str, str]:
    """(status, detail) for an affected product, from its entry among the fixes. `workarounds` is that part of the advisory, with its links."""
    text = plain(fix.get("instructions"))
    links = [x["link"] for x in fix.get("fixes") or [] if not x.get("cves") or any(cve in c for c in x["cves"])]
    if cve in STILL_OPEN.findall(text):
        return "a", "NetApp says that its fix doesn't cover this CVE"
    if releases := _in_order(filter(None, map(release, links))):
        return "f", f"fixed in {some(releases, 10)}"
    if fix.get("wontfix") or NO_FIX.search(text):
        return "d", _quoted(text)
    kind = remedies.remedy("vendor_fix", text, cve) if text else ""
    if kind == "planned" or fix.get("fixes") and not links:
        return "a", _quoted(text)
    if SETTING.search(text) or links and kind != "fix" and all(x.rstrip("/") in workarounds and "patch" not in x.lower() for x in links):
        return "w", _quoted(text) or "workaround linked in the advisory"
    if links:
        return "f", _quoted(text) if re.search(r"\d\.\d|\d{8}", text) else "fix linked in the advisory"
    return "f" if OUT.search(text) or kind == "fix" else "a", _quoted(text)


# "None at this time." and advice for no product in particular
NO_WORKAROUND = re.compile(r"^(?:none\b.{0,30}|refer to .{0,60}|)$|^(?:if a product requires|updating the java|intrusion prevention|see the \w+ security advisories)\b", re.I)


def _has_workaround(i: Item, text: str, names: Names) -> bool:
    """Whether an advisory's workarounds are for this product: they name it, or give advice for all without naming any."""
    text = text.replace("OnCommand (Active IQ) Unified Manager", "Active IQ Unified Manager")
    if names.items(text, None):
        return bool(names.items(text, [i]))
    return not NO_WORKAROUND.search(text)


# ---------------------------------------------------------------- the advisories

def _where_clear(name: str, parts: list[str]) -> str:
    """What a "not affected" holds for, when NetApp's list names versions or models: it says nothing about the others."""
    if name == "NetApp Console Agent Container" or not parts:
        return ""
    if any(re.search(r"\d\.(?:\d|x)", p) for p in parts) or len(parts) == 1 and not re.search(r"\d", parts[0]):
        return some(parts, 4)
    return "in the models that the advisory lists" if any(re.search(r"\d", p) for p in parts) else ""


def statements(advisory: dict, names: Names, unread: list[str] | None = None) -> dict[str, Rows]:
    """{CVE: rows} of one advisory."""
    cves = sorted({c for told in advisory.get("kb_cve") or [] for c in CVE.findall(told)})
    listed = {item(p): status for key, status in (("kb_unaffected_list", "n"), ("kb_investigating_list", "i"), ("kb_affected_list", "a")) for p in advisory.get(key) or []}
    fixes = {item(f["product"]): f for f in advisory.get("kb_fixes") or []}
    workarounds, links = plain(advisory.get("kb_workarounds")), html.unescape(advisory.get("kb_workarounds") or "")
    limits = _limits(advisory, cves, [i for i, status in listed.items() if status == "a"], names)
    current = {i.name for i in listed}                               # a former name stands for older versions beside the new one: one product
    if unread is not None:
        unread += limits.unread

    def affected(i: Item, cve: str) -> tuple[str, str]:
        status, detail = answer(fixes[i], cve, links) if i in fixes else ("a", "")
        if status in "ad" and _has_workaround(i, workarounds, names):
            status, detail = "w" if status == "a" else "d", "; ".join(filter(None, (detail, "workaround in the advisory")))
        sorted_out = len(cves) == 1 or limits.says(i, cve) or i in fixes and cve in plain(fixes[i].get("instructions"))
        return status, "; ".join(filter(None, (detail, "" if sorted_out else f"one status for the advisory's {len(cves)} CVEs")))

    out: dict[str, Rows] = {}
    for cve in cves:
        products: dict[str, dict[tuple[str, str], list[str]]] = defaultdict(lambda: defaultdict(list))
        for i, status in listed.items():
            said = limits.says(i, cve) if status == "a" else ""
            if said != "unsaid":
                name = names.current(i.name) if names.current(i.name) in current else i.name
                products[name][affected(i, cve) if status == "a" and said != "no" else ("n" if said else status, "")].append(i.part)
        rows: Rows = defaultdict(set)
        for name, told in products.items():
            for (status, detail), parts in told.items():
                parts = sorted(filter(None, parts))
                if status == "n":
                    status, detail = ("p", "not affected: " + (some(parts, 8) or "the other versions")) if len(told) > 1 else ("n", _where_clear(name, parts))
                elif parts and (len(told) > 1 or len(parts) == 1 or re.search(r"\d", "".join(parts))):
                    detail = "; ".join(filter(None, (some(parts, 8), detail)))
                rows[status, clip(detail)].add(("NetApp", name))
        out[cve] = dict(rows)
    return out


def _advisories(feed: dict, local: Path | None) -> list[dict]:
    """Every advisory. The list comes in pages, and an advisory that NetApp adds meanwhile can push another one past the page being read:
    then the list is read once more."""
    if local:
        data = json.loads(local.read_bytes())
        return data["advisories"] if isinstance(data, dict) else data
    held: dict[str, dict] = {}
    total = 0
    for again in range(2):
        held, total, skip = {}, 1, 0
        while skip < total:
            if skip or again:
                time.sleep(float(feed.get("pause", 2)))
            page = fetch.get_json(f"{feed['base']}?limit={PAGE}&skip={skip}&sort_by=adv_id&order=asc", timeout=120)
            held |= {a["adv_id"]: a for a in page["advisories"]}
            total, skip = int(page["total_count"]), skip + PAGE
        if len(held) == total:
            return list(held.values())
    raise fetch.FetchError(f"{feed['base']}: {len(held)} of {total} advisories could be read")


def netapp(feed: dict, local: Path | None) -> Iterator[tuple[str, str, str, dict[str, Rows]]]:
    advisories = _advisories(feed, local)
    names = Names(p for a in advisories for key in ("kb_affected_list", "kb_investigating_list", "kb_unaffected_list") for p in a.get(key) or [])
    for a in advisories:
        if by_cve := statements(a, names):
            yield ADVISORY + a["adv_id"], str(a.get("updated_date") or "")[:10], plain(a.get("kb_title")), by_cve
