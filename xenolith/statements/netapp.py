"""NetApp's security advisories, from the list that its advisory site reads itself: https://security.netapp.com.

An advisory sorts NetApp's whole range, some 180 products, into three lists: affected, under investigation and not affected. For
the affected ones it links the releases that have the fix, or says that no fix is planned. Eight things need care:

- One product can stand in a list several times, by platform ("Active IQ Unified Manager for Linux"), version ("... 7.3 and above")
  or model ("FAS/AFF BIOS - A320"). It is one product here, and a row names the part it is about where the parts differ. A list that
  clears some versions, models or platforms says nothing about the others: "not affected in part".
- A line's models can be a mere label: "FAS/AFF BIOS - 8300/8700/A400", and the text beside it names eight more (ON_THESE).
- An advisory on several CVEs has one list for all of them. Only at times does its text say that a product is affected by some of
  the CVEs; without that, the row says that it speaks for all of them together.
- A link can lead to a release, to an article with a workaround, or to nothing yet, and the sentence beside it can say that the
  release does not fix this CVE, or only on one platform. Such a sentence stands in the row, or is read by hand (READ). And the release
  can be another product's: Element 12.5 for the management node, ONTAP 9.7 for System Manager. The row says whose it is (PAGES).
- The text can contradict the lists: "ONTAP 9: Affected in versions 9.14.1 and higher", for a product that the list clears. So can the
  notes on what NetApp changed: "SnapCenter added to Software Versions and Fixes", and the list clears it (MOVED).
- An advisory on a product that others build in (IBM Cognos, MySQL, Java) also has the flaws of what that product is built from.
  "Not affected" means there that a product hasn't got Cognos, and nothing about the Expat it may have from elsewhere.
- The field with an advisory's CVEs is at times empty, or holds another advisory's.
"""

from __future__ import annotations

import html
import json
import re
import time
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from datetime import date
from functools import cache
from pathlib import Path
from typing import Iterable, Iterator, NamedTuple
from urllib.parse import unquote, urlsplit

from .. import cvebase, fetch
from . import drift, remedies
from .packages import DETAIL_LIMIT, clip, some, version_numbers
from .readers import CVE, Rows, worse_of

PAGE = 100                             # advisories in one answer
ADVISORY = "https://security.netapp.com/advisory/"


class Item(NamedTuple):
    """A line of NetApp's product lists: the product, and the platform, version or model that the line is about."""
    name: str
    part: str = ""


# ---------------------------------------------------------------- products

FORMERLY = re.compile(r"\s*\(formerly ([^()]*)\)?")
FAMILY = re.compile(r"^(?:AFF|FAS|ASA)(?:/(?:AFF|FAS|ASA))*(?= )")                  # "AFF", "FAS/AFF" and "AFF/ASA/FAS" BIOS: one line of controllers
HARDWARE = r"(?:\bBIOS|\bLOADER|\bService Processor|\(BMC\)|\bFibreBridge)"
MODELS = re.compile(rf"(?P<name>.*{HARDWARE})\s*[-–]?\s+(?P<part>\S.*)")
IN_BRACKETS = re.compile(r"(?P<name>NetApp Console Agent Container|E-Series SANtricity Management Plug-ins) \((?P<part>.+)\)")
VERSIONS = re.compile(r"(?P<name>.+?)(?: for)? (?P<part>\d+\.(?:\d+|x)(?: and (?:above|below))?)")
PLATFORM = re.compile(r"(?P<name>(?:Active IQ|OnCommand) Unified Manager|OnCommand Performance Manager|SAN Host Utilities|SRA Plugin|SnapManager for Oracle"
                      r"|Storage Replication Adapter for Clustered Data ONTAP)(?: for)? (?P<part>(?:Microsoft )?Windows|(?:Unix and )?Linux|VMware vSphere|ESX)")
SPELLINGS = ((re.compile(r"^[if](?=NetApp |OnCommand )"), ""), (re.compile(r"^Host Utilities - SAN\b"), "SAN Host Utilities"),
             (re.compile(r" - \(BMC\)"), " (BMC)"), (re.compile(r"\bSolidFire, Enterprise SDS & HCI\b"), "SolidFire & HCI"),
             # brackets that say no more than the name
             (re.compile(r"^StorageGRID ?9 \(9\.x and prior\)"), "StorageGRID 9"), (re.compile(r"^StorageGRID9\b"), "StorageGRID 9"),
             (re.compile(r" \(Unified Manager Performance Pkg\)"), ""),
             (re.compile(r"\bInsights and Data (?:Secure|Security Platform) Storage Workload\b"), "Insights Storage Workload"))
RENAMED = {"Clustered Data ONTAP Antivirus Connector": "ONTAP Antivirus Connector"}      # that NetApp's lists don't call "formerly"
SHORT = {"Virtual Storage Console for VMware": "Virtual Storage Console for VMware vSphere", "System Manager": "System Manager 9.x"}           # as a text says it
WITH_VERSION = {"System Manager 9.x"}                                # a version that is part of the name: the older ones are another product, OnCommand System Manager


@cache
def item(product: str) -> Item:
    """"Active IQ Unified Manager (formerly OnCommand Unified Manager) for Windows 7.3 and above" -> (Active IQ Unified Manager, Windows 7.3 and above)."""
    name = FORMERLY.sub("", " ".join(product.split()))
    for pattern, right in SPELLINGS:
        name = pattern.sub(right, name)
    name, parts = FAMILY.sub("FAS/AFF", name), []
    if name in WITH_VERSION:
        return Item(name)
    for pattern in (IN_BRACKETS, MODELS, VERSIONS, PLATFORM):
        if m := pattern.fullmatch(name):
            name = m["name"]
            parts.insert(0, m["part"].replace("Microsoft Windows", "Windows"))
    return Item(name, " ".join(parts))


PLATFORM_NAME = r"(?:Microsoft )?(?:Windows|Linux|VMware vSphere)\b"
PLATFORMS = re.compile(rf"(?P<first> (?:for|on) {PLATFORM_NAME})?(?:,? (?:&|and) {PLATFORM_NAME})?")


def _covers(told: str, part: str) -> bool:
    """Whether a text that names a platform or models means this line of a list: "Linux" does "Linux 7.3 and above", and "8300/A400" does
    "8300/8700/A400/C400"."""
    said, line = re.split("[/ ]", told), re.split("[/ ]", part)
    both = min(len(said), len(line))
    return not told or not part or said[:both] == line[:both] or set(told.split("/")) <= set(part.split("/"))


LISTS = {"kb_unaffected_list": "n", "kb_investigating_list": "i", "kb_affected_list": "a"}
FIELDS = (*LISTS, "kb_fixes", "kb_workarounds", "kb_impact", "kb_rev_history", "kb_cve", "kb_scoring", "kb_title", "updated_date")


def _listed(advisory: dict, key: str) -> list[str]:
    return [p for p in advisory[key] or [] if p]                     # an advisory without one of the lists would clear what is still looked at


def _fixes(advisory: dict) -> list[dict]:
    return [f for f in advisory["kb_fixes"] or [] if f.get("product")]


NEAR = 30                              # days before an advisory, in which NetApp's other advisories show what its range was
LONGER = {"NetApp Console Agent Container": 365}      # of its containers, NetApp named only a few at a time for the first two years


class Names:
    """NetApp's products as its advisories name them: finds them in a text, by any name, and knows which platforms or containers of one
    NetApp listed at the time."""

    def __init__(self, products: Iterable[str], advisories: Iterable[dict] = ()):
        times = Counter(" ".join(p.split()) for p in products)
        usual = sorted(times, key=lambda p: (-times[p], p))          # "ONTAP tools" 900 times and "ONTAP Tools" 3 times: one product
        self.spelled: dict[str, str] = {}
        for p in usual:
            self.spelled.setdefault(item(p).name.lower(), item(p).name)
        self.now = {self.line(m[1]).name: self.line(p).name for p in reversed(usual) if (m := FORMERLY.search(p))} | RENAMED        # former name -> name
        self.known: dict[str, Item] = {}
        for p in usual:
            for name in (p, FORMERLY.sub("", p), item(p).name, *FORMERLY.findall(p)):
                self.known.setdefault(name.lower(), self.line(name))
        for short, name in SHORT.items():
            self.known.setdefault(short.lower(), self.line(name))
        self.pattern = re.compile(r"(?<![\w-])(?:" + "|".join(re.escape(n) for n in sorted(self.known, key=len, reverse=True)) + r")(?![\w-])", re.I)
        self.days: dict[str, list[tuple[int, frozenset[str]]]] = defaultdict(list)         # product -> [(day, the parts that an advisory lists)]
        for a in advisories:
            parts = defaultdict(set)
            for i in (self.line(p) for key in LISTS for p in _listed(a, key)):
                parts[self.current(i.name)].add(i.part)
            for name, listed in parts.items():
                if listed != {""}:
                    self.days[name].append((_day(a), frozenset(listed)))
        for days in self.days.values():
            days.sort(key=lambda d: d[0])
        self.near: dict[tuple[str, int], set[str]] = {}              # what known_parts() has found

    def line(self, product: str) -> Item:
        """A line of a list, with the product as NetApp mostly spells it."""
        i = item(product)
        return i._replace(name=self.spelled.get(i.name.lower(), i.name))

    def current(self, name: str) -> str:
        return self.now.get(name, name)

    def known_parts(self, name: str, day: int) -> set[str]:
        """The platforms or containers of a product that NetApp's advisories have listed in the weeks up to this day. What a later one adds
        changes nothing about the older ones."""
        name = self.current(name)
        if (name, day) not in self.near:
            days = self.days.get(name) or []
            near = days[bisect_left(days, day - LONGER.get(name, NEAR), key=lambda d: d[0]):bisect_right(days, day, key=lambda d: d[0])]
            self.near[name, day] = {part for _, listed in near for part in listed}
        return self.near[name, day]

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


def _day(advisory: dict) -> int:
    """The day of "ntap-20261224-0003", as a number to count with."""
    m = re.match(r"ntap-(\d{4})(\d\d)(\d\d)-", advisory["adv_id"])
    return date(*map(int, m.groups())).toordinal() if m else 0


def _cves(advisory: dict) -> list[str]:
    """The CVEs that an advisory is about. NetApp's field for them is at times empty, lacks one, or holds those of another advisory. The
    table of scores has the right ones then."""
    listed = {c for told in advisory.get("kb_cve") or [] for c in CVE.findall(told)}
    scored = {c for c in advisory.get("kb_scoring") or {} if CVE.fullmatch(c)}
    if scored and (listed <= scored or not listed & scored and not listed & set(CVE.findall(plain(advisory.get("kb_title"))))):
        return sorted(scored)
    return sorted(listed)


# ---------------------------------------------------------------- what the text says about a product

# "affected only by", "only affected by", "affected by only", "only found to be affected by", "Affected only in version 1.0.6 by"
ONLY = re.compile(r"\b(?:affected|impacted|vulnerable) (?:only (?:in versions? [\d.]+ )?(?:by|to)|(?:by|to) only)\b|\bonly (?:found to be )?(?:affected|impacted|vulnerable)\b", re.I)
NOT = re.compile(r"\bnot (?:affected|impacted|vulnerable) (?:by|to)\b|\bNo versions of .+ are affected by\b|\bCVEs except\b|\bno impact\b|\baffects: none\b|\baffected platforms: none\b", re.I)
NAMES_ALL = re.compile(r"\baffected (?:in all full support versions|only in versions [\d.]+ and higher): CVE|\baffected by CVE[-\d]+(?:(?:,? and|,| &) CVE[-\d]+)*\s*\.?$", re.I)
# "Affected only in version 1.0.6.", "Affected when configured to use RADIUS", "Versions 9.16 and 9.18 are affected."
WHERE = re.compile(r"\b(?:affect(?:s|ed)|exploitable)\b.*(?:\d\.\d|\bonly (?:in|on|when|if|while|with|versions?)\b|\b(?:when|if|while|unless|starting)\b)|\d\.\d.*\b(?:affects|affected)\b", re.I)
SPARED = re.compile(r"\bnot (?:directly )?affected\b", re.I)
CONDITION = re.compile(r"\bin its default configuration\b|\bonly starts when\b|\bwas removed in\b", re.I)           # what a "not affected" depends on
A_FEW = re.compile(r"\s*:?(?:\bonly )?(?:\bby )?(?:\bonly )?\bCVE-[-\d]+(?:(?:,? and|,? or|,| &) CVE-[-\d]+)*", re.I)
# Read by hand: a table with a CVE for each product, "Both Clustered Data ONTAP and Clustered Data ONTAP", and lists of models under each CVE.
# "only" where the text says that these are all of a product's CVEs, "named" where it leaves the others open.
# This and the other entries by advisory below (ON_THESE, BESIDES, INSTEAD) were read on READ_ON's day. When NetApp changes the advisory after it, the worse
# of two answers counts, the entry's and that of the rules without it, and the nightly run ends red: read the new version, and give its number a day here.
READ_ON = {"": "2026-12-25"}
BY_HAND: dict[str, tuple[str, dict[str, set[str]]]] = {
    "ntap-20160412-0001": ("only", {"Data ONTAP operating in 7-Mode": {"CVE-2016-3400"}, "Clustered Data ONTAP": {"CVE-2016-3997"}, "StorageGRID": {"CVE-2016-2118"},
                                    "StorageGRID 9": {"CVE-2016-2118"}, "NetApp Cloud Backup": {"CVE-2016-3998"}}),
    "ntap-20160722-0001": ("only", {"Data ONTAP operating in 7-Mode": {"CVE-2016-4954"}, "Clustered Data ONTAP": {"CVE-2016-4954"}}),
    "ntap-20201113-0001": ("named", {"FAS/AFF BIOS": {"CVE-2020-0590", "CVE-2020-0592"}}),
    "ntap-20210702-0002": ("only", {"FAS/AFF BIOS": {"CVE-2020-12360", "CVE-2020-24486"}}),
    "ntap-20210827-0010": ("only", dict.fromkeys(("ONTAP 9", "NetApp Storage Encryption", "NetApp Manageability SDK"), {"CVE-2021-3712"})),
    "ntap-20220210-0007": ("named", {"FAS/AFF BIOS": {"CVE-2021-0099", "CVE-2021-0124", "CVE-2021-0125"}, "E-Series BIOS": {"CVE-2021-0099", "CVE-2021-0124", "CVE-2021-0125"}}),
}
# The models that a text names, where the line of the list names others or none.
A800_A320_A400 = "A320/A400/A800, FAS8300/8700"
WITH_A250 = "A250/A320/A400/A800, FAS500f/8300/8700"
ON_THESE: dict[tuple[str, str], tuple[str, str]] = {
    ("ntap-20190802-0003", "CVE-2019-5500"): ("FAS/AFF Baseboard Management Controller (BMC)", "A220/C190, FAS2720/2750"),
    ("ntap-20201113-0001", "CVE-2020-0590"): ("FAS/AFF BIOS", A800_A320_A400),
    ("ntap-20201113-0001", "CVE-2020-0592"): ("FAS/AFF BIOS", "A200/A250/A300/A320/A400/A700/A700s/A800, FAS500f/2620/2650/8200/8300/8700/9000"),
    ("ntap-20210702-0002", "CVE-2020-12360"): ("FAS/AFF BIOS", "A200/A250/A300/A320/A400/A700/A700s/A800, FAS500f/2620/2650/8200/8300/8700/9000"),
    ("ntap-20210702-0002", "CVE-2020-24486"): ("FAS/AFF BIOS", "A250/A320/A400/A700/A800, FAS500f/8300/8700"),
    ("ntap-20220210-0007", "CVE-2021-0099"): ("FAS/AFF BIOS", "A200/A220/A250/A300/A320/A400/A700/A700s/A800/C190, FAS500f/2620/2650/2720/2750/8200/8300/8700/9000"),
    ("ntap-20220210-0007", "CVE-2021-0124"): ("FAS/AFF BIOS", WITH_A250), ("ntap-20220210-0007", "CVE-2021-0125"): ("FAS/AFF BIOS", WITH_A250),
    ("ntap-20220210-0008", "CVE-2021-0127"): ("FAS/AFF BIOS", A800_A320_A400),
}


def _changed_since(advisory: dict) -> str:
    """The day up to which an advisory was read by hand, when NetApp has changed it later."""
    number = advisory["adv_id"]
    read = READ_ON.get(number, READ_ON[""]) if number in {*BY_HAND, *BESIDES, *(n for n, _ in ON_THESE), *(n for n, _ in INSTEAD)} else ""
    return read if read and str(advisory.get("updated_date") or "")[:10] > read else ""


def _lines(text: str) -> list[str]:
    """The lines of an HTML text; an empty one stands between paragraphs."""
    text = re.sub(r"\s+", " ", (text or "").replace(">br>", "<br>"))
    return [" ".join(html.unescape(re.sub(r"<[^>]*>|<br\b", " ", line)).split()) for line in re.split(r"<br\s*/?>|</?p\b[^>]*>|</li>", text)]


def _sentences(line: str) -> list[str]:
    return re.split(r"(?<=\.) (?=[A-Z])", line)


OWN_CAPITAL = re.compile(r"[A-Z](?:\w*[A-Z\d]|-[A-Z])|(?:Active|Apache|Brocade|Cloud|Java|Linux|Node\.js|Python|Samba|Windows)\b")


def _lowered(text: str) -> str:
    """A sentence as a piece of a detail: "Fixed in 9.2" -> "fixed in 9.2", and "OpenSSL was removed" as it is."""
    text = re.sub(r"(?<=\S )(?:Affected|Impacted|Vulnerable)\b", lambda m: m[0].lower(), text)
    return text if OWN_CAPITAL.match(text) else text[:1].lower() + text[1:]


def _where(sentence: str, cve: str) -> str:
    """"ONTAP 9: Affected only by CVE-2026-1 and CVE-2026-2 in versions 9.8 to 9.11." -> "affected in versions 9.8 to 9.11"."""
    if m := re.search(rf"\b{cve} \((\d+\.[^()]*)\)", sentence):              # "affected only by CVE-2021-22925 (9.8-9.9.1) and CVE-2021-22924 (9.5-9.9.1)"
        return f"affected in {m[1]}"
    text = " ".join(A_FEW.sub("", sentence).split()).rstrip(".: ").replace("affected and only in", "affected only in")
    if not CONDITION.search(text) and (m := re.search(r"\b(?:only )?versions? .*\baffect|(?<![\w.])\d+\.\d.*\baffect|\b(?:only |not )*(?:affect(?:s|ed)|exploitable)\b", text, re.I)):
        text = text[m.start():]
    return _lowered(text)


class Limits:
    """What an advisory's text says about its CVEs, product by product."""

    def __init__(self) -> None:
        self.only: dict[Item, set[str]] = defaultdict(set)           # affected by these alone
        self.named: dict[Item, set[str]] = defaultdict(set)          # the text names these, and doesn't say "only"
        self.spared: dict[Item, set[str]] = defaultdict(set)         # not affected by these
        self.where: dict[Item, list[tuple[set[str], str]]] = defaultdict(list)       # (its CVEs or none, the sentence on the versions or settings)
        self.unread: list[str] = []                                  # sentences whose product isn't among the advisory's: for the tests

    def says(self, i: Item, cve: str) -> str:
        """"yes" when the text has sorted the CVEs for a product on the affected list and this is one that it has, "no" when it doesn't have
        it, "unsaid" when the text names the product's CVEs, doesn't say that these are all, and leaves this one out, and "" when it says nothing about the product."""
        if cve in self.spared[i] or self.only[i] and cve not in self.only[i]:
            return "no"
        if self.only[i] or cve in self.named[i] or self.spared[i] and not self.named[i]:
            return "yes"
        return "unsaid" if self.named[i] else ""

    def about(self, i: Item, cve: str) -> str:
        """The sentence on the versions or settings in which a product is affected, or not."""
        return next((_where(said, cve) for cves, said in self.where[i] if not cves or cve in cves), "")

    def contradicts(self, i: Item, cve: str) -> str:
        """What the text says about a product that a list clears, when it says that the product is affected."""
        for cves, said in self.where[i]:
            if (not cves or cve in cves) and not CONDITION.search(said) and WHERE.search(SPARED.sub("", said)):
                return _where(said, cve)
        return "affected" if cve in self.only[i] | self.named[i] else ""


def _limits(advisory: dict, cves: list[str], items: Iterable[Item], names: Names, number: str = "") -> Limits:
    out, items = Limits(), list(items)
    if number in BY_HAND:
        how, by_name = BY_HAND[number]
        getattr(out, how).update({i: by_name[i.name] for i in items if i.name in by_name})
        return out

    def note(sentence: str, about: list[Item], named: list[str]) -> bool:
        said = set(named) & set(cves)
        kind = out.spared if NOT.search(sentence) else out.only if ONLY.search(sentence) else out.named if NAMES_ALL.search(sentence) else None
        slip = kind is not None and named and not said               # "Affected only by CVE-2023-40258", in an advisory on CVE-2022-40258: it sorts nothing
        for i in about:
            if kind is not None and not slip:
                kind[i] |= said
            if CONDITION.search(sentence) or WHERE.search(A_FEW.sub("", sentence)):
                out.where[i].append((said, sentence))
        return kind is not None

    subject: list[Item] = []                                         # the products of the heading above, "ONTAP 9:"
    headed = False                                                   # and what follows is about these, whatever else it names later on
    waiting: tuple[str, list[str]] = ("", [])                        # "Affected only by CVE-2026-91373:", and the products follow
    listing: tuple[str, list[Item]] = ("", [])                       # "... is only affected by:", and the CVEs follow
    for line in _lines(advisory.get("kb_impact")):
        if not line:
            subject, headed, waiting, listing = [], False, ("", []), ("", [])
            continue
        if listing[0] and line.startswith("CVE-"):
            note(listing[0], listing[1], CVE.findall(line))
            continue
        for sentence in _sentences(line):
            about, said = names.items(sentence, items), CVE.findall(sentence)
            if headed and not names.pattern.match(sentence):
                about = []
            if not said and not ONLY.search(sentence):
                if about and waiting[0]:
                    note(waiting[0], about, waiting[1])
                elif names.items(sentence, None) and not (headed and not about):
                    subject, headed = about, sentence.endswith(":")
                note(sentence, about or subject, [])
                continue
            who = about or subject or ([i for i in items if i.name == "FAS/AFF BIOS"] if re.search(r": none\b", sentence, re.I) else [])
            if not who and sentence.endswith(":"):
                waiting = sentence, said
            elif note(sentence, who, said):
                listing = (sentence, who) if ONLY.search(sentence) else ("", [])
                if not who:
                    out.unread.append(sentence)
    for fix in _fixes(advisory):
        for sentence in _sentences(plain(fix.get("instructions"))):
            if (said := CVE.findall(sentence)) and (ONLY.search(sentence) or NOT.search(sentence)):
                note(sentence, [names.line(fix["product"])], said)
    return out


# ---------------------------------------------------------------- what NetApp does about it

RELEASE = re.compile(r"v?\d+(?:\.\w+)+")
FIRMWARE = re.compile(r"(?:(?:SP|BMC)_FW_[\d-]+|[\d-]+_A0_SERVICE_IMAGE|\D\w*?)_(?P<release>\d+(?:\.\w+)+?)(?:_S)?\.(?:zip?|stk)", re.I)      # SP_FW_308-04194_10.9P2.zip
PACKED = re.compile(r"\.(?:zip|tar\.gz)$", re.I)              # v7.3.0c.zip
PAGE_OF = re.compile(r"/products/all/details/([^/]+)|/NOW/(?:cgi-bin/\S+?/)?download/(?:software|tools)/([^/]+)|mysupport\.netapp\.com/products/([^/]+)")
# The product whose releases a download page has. An entry often links another product's than its own: the management node gets its fix with Element,
# and System Manager with ONTAP.
PAGES = {
    **dict.fromkeys(("ontap", "ontap9"), "ONTAP"), "otv": "ONTAP tools", **dict.fromkeys(("vsc", "vsc_win"), "Virtual Storage Console"), "vasa_cdot": "VASA Provider",
    "sra_cmode": "Storage Replication Adapter", "scv": "SnapCenter Plug-in for VMware vSphere", **dict.fromkeys(("storagegrid", "storagegrid_webscale"), "StorageGRID"),
    "storagegrid-appliance": "StorageGRID Appliance", **dict.fromkeys(("element-software", "sf_elementos", "solidfire"), "Element"), "solidfire-enterprise-sds": "Enterprise SDS",
    **dict.fromkeys(("netapp-hci", "hci"), "NetApp HCI"), "mgmtservices": "Management Services", "eseries-santricityos": "SANtricity OS",
    **dict.fromkeys(("eseries-webservices", "eseries_webservices"), "Web Services Proxy"), **dict.fromkeys(("eseries-unifiedmgr", "eseries_unifiedmgr"), "SANtricity Unified Manager"),
    **dict.fromkeys(("smo", "snapmanager_oracle_unix", "snapmanager_oracle_win"), "SnapManager for Oracle"),
    **dict.fromkeys(("smsap", "snapmanager_sap_unix", "snapmanager_sap_win"), "SnapManager for SAP"),
}
# A sentence whose version numbers are all releases with the fix: "Fixed by bug 1278284. First fixed versions include the following: 10.4, 11.5"
FIRST_FIXED = re.compile(r"\bfirst fixed (?:under bug \d+ )?(?:in )?(?P<bios>BIOS )?versions?\b|\bsecurity update (?:was )?(?:provided )?in Brocade\b|\bwas effective in Brocade\b"
                         r"|^upgrade to a version of Brocade\b", re.I)
BUNDLED = re.compile(r",? (?:and )?bundled into (?P<release>ONTAP version \d[\w.]*\w)", re.I)              # "First fixed in BIOS version 16.1 ... and bundled into ONTAP version 9.7P1."
OR_NEWER = re.compile(r"^upgrade to \D*(?P<release>\d+(?:\.\w+)+) or (?:newer|later|higher)\b[^.]*\.?$", re.I)              # "Upgrade to X version 1.1029.0 or newer to remediate this vulnerability."
FIXED_IN = re.compile(r"\bfix(?:ed)? (?:(?:by|under) \S+ )?in (?:(?!v?\d)\S+ ){0,6}?v?(?P<release>\d+(?:\.\w+)+)", re.I)      # "Fixed by CAIQUM-6190 in 9.16.", "Fixed in Astra Control Provisioner 24.06."
NO_FIX = re.compile(r"\bno (?:product |code )?(?:fix|change) (?:is )?planned\b|\bobsolete\b", re.I)
OUT = re.compile(r"\bfixed (?:as (?:of|if)\b|(?:in |under )|\d)|\bfix(?:ed)? deployed\b|\bpatch available\b|\bpushed out\b", re.I)
SETTING = re.compile(r"^(?:enable|disable|to use exclusively)\b|\b(?:options? to configure|disabled within|can enable or disable)\b", re.I)
STILL_OPEN = re.compile(r"\b(CVE-\d{4}-\d{4,}) (?:remains unfixed|is not fixed)\b", re.I)
# The user updates something that isn't NetApp's: Java where a GUI is started, the host's glibc, SUSE's packages under StorageGRID.
OWN_HANDS = re.compile(r"\b(?:update|upgrade|upgrading|patch) (?:\S+ ){0,5}(?:Java|JRE|OpenSSL|Samba|glibc|Operating System)\b|\bhost OS library\b|\bSLES\b", re.I)
OTHERS_PAGE = re.compile(r"[-_]patch[-_]java|//(?:www\.suse|support\.microsoft)\.com/", re.I)           # the same, where only a link says so
NOT_A_FIX = re.compile(r"//github\.com/.*/issues/")          # a report of the flaw
AFTERWARDS = re.compile(r"^after applying the fixes, revoke and reissue\b", re.I)            # beside Heartbleed's fixes, and where no fix is listed
REVOKE = "after it, reissue the certificates and change the passwords"
# What a reader has to know beside "fixed in 9.8": all but "Fixed under bug 1403434." and "Customers on older versions should upgrade to 4.13.0."
NOTEWORTHY = re.compile(r"\b(?:not|no|only|remain\w*|unless|after|must|when|partial|again|continues?|affected|requires?|run|refer|use|using|follow|apply|can|first version|for \w+ (?:includes|and))\b|\d\.\d.* and .*\d\.\d", re.I)
# Sentences beside a fix that make something else of it, read by hand on 25 December 2026 and known by how they begin; {} stands for the releases linked.
# One that NetApp rewords stands in the row as it is (NOTEWORTHY). A CVE has a reading of its own where the sentence sorts them.
READ: dict[str, dict[str, list[tuple[str, str]]]] = {
    "Versions 9.13 and 9.14 are not affected by this CVE - only version 9.16 is affected": {"": [("a", "only 9.16 is affected, and no fix is named")]},
    "E-Series SANtricity Storage Manager 11.53.0X00.0018 for Linux includes an upgrade to Java 8u322": {
        "": [("f", "Linux: fixed in 11.53.0X00.0018"), ("w", "Windows: 11.53.0X00.0018 still has Java 8u262; NetApp has an article on updating it")]},
    "Affected versions include 9.7 or 9.8 upgraded from 9.7": {"": [("f", "fixed in {}, unless 9.8 was upgraded from 9.7")]},
    "Affected Full Support versions include 9.8 upgraded from a previous version": {"": [("f", "fixed in {}, unless 9.8 was upgraded from an earlier version")]},
    "There are no plans to produce a fix for CVE-2021-44228 on versions 9.6 or 9.8": {"": [("f", "fixed in {}; no fix is planned for 9.6 and 9.8")]},
    "For StorageGRID Webscale 10.2.x (SLES), use this KB": {"": [("f", "fixed in {}; 10.3.x and 10.4.x remain vulnerable with no fix, and 10.2.x until NetApp's KB has one")]},
    "Partial fix available via the ESXi patches": {"": [("w", "partial fix through VMware's ESXi patches")]},
    "Fixed by bug 1185801": {"": [("w", "mitigated in 10.2, 11.3, 11.3P1, 12.0, which is \"not a 100% fix\"")]},
    "H610S: Fixed in 3.84.07 H610C: Fixed in 4.00.07": {"": [("f", "fixed in 3.84.07 (H610S), 4.00.07 (H610C), 4.68.07 (H615C)")]},
    "https://docs.netapp.com/us-en/storagegrid-117/harden/": {"": [("w", "since {}, remote IPMI access can be disabled")]},
    "While ONTAP versions 9.7 through 9.10.1 are affected by all four CVEs": {
        "": [("f", "fixed in {}")], "CVE-2022-27774": [("f", "fixed in 9.11.1P1, 9.12.1; the fix can't be safely backported to earlier releases")]},
    "ONTAP versions prior to 9.3 are affected only by CVE-2017-7679": {
        "": [("f", "fixed in {}")], "CVE-2017-7668": [("a", "9.3 and 9.4 are affected; \"addressed under bug 1094967\", with no release named")]},
    "First fixed in version 9.1 which is not available on the NetApp Support Site": {"": [("f", "fixed in {}; 9.1 had it first, and isn't on NetApp's support site")]},
    "Fixed under bug 1361020 and bundled in various ONTAP versions": {"": [("f", "fixed in 9.6P16, 9.7P15, 9.8P6, 9.9.1P1 and, for BIOS 13, 9.5P18; some models have it a patch release earlier")]},
    "Fixed under bug 1361052 and bundled in various ONTAP versions": {"": [("f", "fixed in 9.6P16, 9.7P15, 9.8P6, 9.9.1P1 and, for BIOS 13, 9.5P18; some models have it a patch release earlier")]},
    "CVE-2012-4244 was first fixed under bug 700747 in ONTAP 8.2.1": {"": [("f", "fixed in 8.2.1 and all later releases")]},
    # a step that the update alone doesn't do, cut off where the sentence is quoted
    "When upgrading existing Cloud Manager installations to 3.9.10": {"": [("f", "fixed in {}; after the upgrade, run \"yum remove squid -y\" to remove Squid")]},
    "After upgrading existing Cloud Manager installations to a fixed version": {"": [("f", "fixed in {}; after the upgrade, run \"yum remove squid -y\" to remove the web proxy")]},
    "Cloud Manager instances with the Auto-upgrade setting enabled should have updated on 20211212": {"": [("f", "fixed in 3.9.13; where auto-upgrade is off, it has to be turned on to get it")]},
    "Cloud Manager instances with the Auto-upgrade setting enabled should have updated on 20211216": {"": [("f", "fixed in 3.9.13 build3; where auto-upgrade is off, it has to be turned on to get it")]},
    "This issue is fixed and auto-remediated. Cloud Manager instances with the Auto-upgrade setting enabled should have updated on 20220102": {
        "": [("f", "fixed in 3.9.14 build4; where auto-upgrade is off, it has to be turned on to get it")]},
    "NetApp BlueXP 3.9.25 was the first version to have the new Connector architecture": {"": [("f", "fixed in {}, for a newly deployed Connector alone: an upgraded one keeps the flaw")]},
    "SCF supports TLS when communicating with Data ONTAP": {"": [("f", "fixed in {}, once SSL 3 is turned off in Java on the server and the agents, and TLS is turned on in ONTAP")]},
    "Option cifs.smbx_signing_required was added": {"": [("f", "fixed in {}, with the new option cifs.smbx_signing_required turned on")]},
    "Systems running ONTAP Select Deploy versions 9.12.1 through 9.14.1": {"": [("f", "fixed in {}; no fix is planned for 9.12.1 and 9.13.1")]},
    # what to know about a fix
    "Beginning with OnCommand Workflow Automation version 4.2": {"": [("f", "fixed in {}; from 4.2 on, its Java can also be updated on its own")]},
    "The fix for CVE-2016-9311 was applied to the NTP binary": {"": [("f", "fixed in {}; NTP's own version number stayed the same, so a scan that goes by it still reports the flaw")]},
    "Apache Log4j has been upgraded to version 2.16 in SnapCenter Plug-in for VMware vSphere 4.4P1": {"": [("f", "fixed in {}; 4.4P1 and 4.4P2 have Log4j 2.16, and 4.6 has 2.17")]},
    "There are no plans to disable the unsafe-inline and unsafe-eval": {"": [("f", "fixed in {}; its Content Security Policy goes on allowing unsafe-inline and unsafe-eval, which the help needs")]},
    # and what a user has to do without one
    "Using NetApp Manageability SDK 5.4 or higher, download openssl-1.0.2j": {"": [("w", "with 5.4 or later, build OpenSSL 1.0.2j or later into it by the steps in the SDK's help")]},
    "Users dynamically linking to C/C++ libraries of the NMSDK": {"": [("w", "update OpenSSL to 1.0.2g beside it; programs that link its C/C++ libraries statically need a patched SDK")]},
    "Customers concerned with the DROWN vulnerability": {"": [("w", "update OpenSSL on the hosts that run it, and turn SSLv2 off on the servers and in ONTAP before 9.0")]},
    "Enable SMB signing following the ONTAP 8.2 product documentation": {"": [("w", "enable SMB signing, as in the documentation of ONTAP 8.2")]},
    "Starting Brocade Fabric OS v7.4 a CLI secCryptoCfg command": {"": [("w", "from v7.4 on, the command secCryptoCfg can turn the weak ciphers off")]},
    "To use exclusively TLS, an upgrade to SRM 6.0 is required": {"": [("w", "to use TLS alone, upgrade SRM to 6.0 and turn SSL on as in KB 1012531")]},
    "SnapProtect may directly or indirectly invoke the affected functions": {"": [("w", "it uses the library of the host's operating system: the fix is an update there")]},
    "SnapDrive for Unix uses the affected gethostbyname() function": {"": [("w", "it uses the library of the host's operating system: the fix is an update there")]},
}
# The same, where only an advisory's description says it: (the products, what a fix there leaves to do).
BESIDES: dict[str, tuple[re.Pattern, str]] = {
    "ntap-20200520-0001": (re.compile(r"SolidFire & HCI"), "it takes both: Element 11.3 or later on the nodes, and 12.0 on the management node"),
    "ntap-20200626-0001": (re.compile(r"\(BMC\)$"), "change the default IPMI password, too: the update only keeps later ones from resetting it"),
    "ntap-20161017-0001": (re.compile(r""), "NetApp also urges changing all data source passwords"),
}


def plain(text: str | None) -> str:
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", text or "")).split())


def release(link: str) -> str:
    """The release that a download link leads to: ".../ontap9/downloads-tab/download/62286/9.12.1P2/downloads" -> 9.12.1P2."""
    parts = [p for p in unquote(urlsplit(link).path).split("/") if p and p.lower() not in ("download", "downloads", "download.shtml")]
    last = parts[-1] if parts else ""
    if m := FIRMWARE.fullmatch(last) or re.search(r" \((?P<release>\d+(?:\.\w+)+)\)$", last):              # ".../fcp/Brocade/ (7.4.0)"
        return m["release"]
    last = PACKED.sub("", last)
    return last if RELEASE.fullmatch(last) else ""


def _in_order(releases: Iterable[str]) -> list[str]:
    return sorted(set(releases), key=lambda r: (version_numbers(r), r))


def _of(link: str) -> str:
    """The product whose releases a link's page has, where that can be another one than the row's."""
    m = PAGE_OF.search(link)
    return PAGES.get(next(filter(None, m.groups())), "") if m else ""


def _releases(links: list[str], name: str) -> list[str]:
    """The releases that a product's links lead to, with the product they are of where it is another one: "Element 12.5", "NetApp HCI 1.10"."""
    found = {(_of(x), r) for x in links if (r := release(x))}
    whose = {product for product, _ in found if product}
    if len(whose) < 2 and all(w.lower() in name.lower() for w in whose) and not re.search(f"{HARDWARE}$", name):
        return _in_order(r for _, r in found)
    out = []
    for product in sorted({product for product, _ in found}):        # the name stands before the first of its releases
        first, *more = _in_order(r for p, r in found if p == product)
        out += [f"{product} {first}".strip(), *more]
    return out


def _quoted(text: str, limit: int = 110) -> str:
    """NetApp's sentence as the detail of a row: "Fixed in SANnav 3.0.1a." -> "fixed in SANnav 3.0.1a"."""
    bundled = BUNDLED.search(text)                                   # an ONTAP release among the BIOS's
    if (m := FIRST_FIXED.search(text)) and (listed := _in_order(re.findall(r"(?<![\w.])(?:v\.)?(v?\d+(?:\.\d+)+\w*)", BUNDLED.sub("", re.sub(r"(?i)\bsp_", "", text))))):
        return f"fixed in {'BIOS ' if m['bios'] else ''}{some(listed, 10)}" + (f", which {bundled['release'].replace(' version', '')} has" if bundled else "")
    if m := OR_NEWER.search(text):
        return f"fixed in {m['release']}"
    text = " ".join(x for x in _sentences(text) if not (CVE.search(x) and (ONLY.search(x) or NOT.search(x))))
    text = " ".join(re.sub(r"https?://\S+", "", text).split()).rstrip(".: ")
    if RELEASE.fullmatch(text):
        return f"fixed in {text}"
    return clip(_lowered(text), limit)


def _read(text: str) -> dict[str, list[tuple[str, str]]] | None:
    """What was read by hand from the words beside a fix."""
    return next((reading for begins, reading in READ.items() if text.startswith(begins)), None)


def answer(fix: dict, cve: str, workarounds: str, name: str = "") -> list[tuple[str, str]]:
    """[(status, detail)] for an affected product, from its entry among the fixes. `workarounds` is that part of the advisory, with its links."""
    text = plain(fix.get("instructions"))
    links = [x["link"] for x in fix.get("fixes") or [] if x.get("link") and (not x.get("cves") or any(cve in c for c in x["cves"]))]
    releases = _releases(links, name)
    if cve in STILL_OPEN.findall(text):
        return [("a", "NetApp says that its fix doesn't cover this CVE")]
    if reading := _read(text):
        return [(status, detail.format(some(releases, 10))) for status, detail in reading.get(cve) or reading[""]]
    if AFTERWARDS.search(text):
        return [("f", f"fixed in {some(releases, 10)}; {REVOKE}") if releases else ("f", f"fix linked in the advisory; {REVOKE}") if links else ("a", f"no release with the fix is named; {REVOKE}")]
    if releases:
        aside = " ".join(s for s in _sentences(text) if NOTEWORTHY.search(s) and not (CVE.search(s) and (ONLY.search(s) or NOT.search(s) or STILL_OPEN.search(s) or cve not in s)))
        if (said := FIXED_IN.search(text)) and said["release"].lower() not in [release(x).lower().lstrip("v") for x in links]:         # "Fixed again in 9.16", beside a link to 9.11 as well
            releases = [said["release"]]
        return [("f", "; ".join(filter(None, (f"fixed in {some(releases, 10)}", _quoted(aside, 100)))))]
    if fix.get("wontfix") or NO_FIX.search(text):
        return [("d", _quoted(text))]
    kind = remedies.remedy("vendor_fix", text, cve) if text else ""
    reports = [x for x in links if NOT_A_FIX.search(x)]
    links = [x for x in links if x not in reports]
    if kind == "planned" or fix.get("fixes") and not links:
        return [("a", _quoted(text) or ("what NetApp links as the fix is a report of the flaw" if reports else
                                        "NetApp's fix is for other CVEs of the advisory" if any(x.get("link") for x in fix["fixes"]) else ""))]
    if OWN_HANDS.search(text) and not FIXED_IN.search(text):
        return [("w", _quoted(text))]
    if SETTING.search(text) or links and kind != "fix" and all(OTHERS_PAGE.search(x) or x.rstrip("/") in workarounds and "patch" not in x.lower() for x in links):
        return [("w", _quoted(text) or "workaround linked in the advisory")]
    if links:
        return [("f", _quoted(text) if re.search(r"\d\.\d|\d{8}|\bversion v?\d", text) else "fix linked in the advisory")]
    return [("f" if OUT.search(text) or FIRST_FIXED.search(text) or kind == "fix" else "a", _quoted(text))]


# "None at this time." and advice for no product in particular, or for one that NetApp's lists don't have
NO_WORKAROUND = re.compile(r"^(?:none\b.{0,30}|refer to .{0,60}|)$|^(?:if a product requires|updating the java|intrusion prevention|see the \w+ security advisories|for active iq performance)\b", re.I)


def _has_workaround(i: Item, cve: str, text: str, names: Names) -> bool:
    """Whether an advisory's workarounds are for this product and CVE: they name it, or give advice for all without naming any."""
    text = text.replace("OnCommand (Active IQ) Unified Manager", "Active IQ Unified Manager")
    if (told := CVE.findall(text)) and cve not in told:              # "To mitigate CVE-2022-2764, upgrade to ..."
        return False
    if names.items(text, None):
        return bool(names.items(text, [i]))
    return not NO_WORKAROUND.search(text)


# ---------------------------------------------------------------- the advisories

# Products that others build in, and who gives the CVEs for their own flaws.
BUILT_IN = ((re.compile(r"\bIBM\b"), "ibm"), (re.compile(r"\bMySQL\b|\bJava (?:Platform|SE|Runtime)\b"), "oracle"), (re.compile(r"\bFreeBSD\b"), "freebsd"))
# Whose a CVE is that has no record yet. FreeBSD's come out weeks after its advisories: 25 were missing a month later. In an advisory on IBM's or Oracle's
# products it may as well be that of a library in them, and then NetApp's "not affected" says nothing about the library elsewhere.
UNRECORDED = "freebsd"


def _maker(advisory: dict) -> str:
    return next((who for pattern, who in BUILT_IN if pattern.search(plain(advisory.get("kb_title")))), "")


# What a text says of a product that is on none of the lists, or that the lists or the fixes have otherwise: these rows stand in place of the lists'.
# With "" for the CVE, for all of an advisory's.
INSTEAD: dict[tuple[str, str], tuple[str, list[tuple[str, str]]]] = {
    ("ntap-20211210-0007", "CVE-2021-44228"): ("Virtual Storage Console for VMware vSphere", [("w", "9.7.1 is affected: move to a fixed release of ONTAP tools, or use its workaround; earlier versions aren't")]),
    ("ntap-20231124-0010", "CVE-2023-4162"): ("Brocade Fabric Operating System Firmware", [("a", "affected after 9.0 and before 9.2.0a, says the text; NetApp's list says not affected")]),
    ("ntap-20250214-0001", "CVE-2024-12797"): ("Brocade Fabric Operating System Firmware", [("a", "NetApp says \"affected only in version 10.0\" and \"fixed in FOS 10.0\"")]),
    # the release named, or the page linked, is that of another product, which the same advisory clears
    ("ntap-20240415-0013", ""): ("Brocade Fabric Operating System Firmware", [("a", "NetApp names only a release of SANnav as the fix (2.4.0), a product that it lists as not affected")]),
    ("ntap-20190404-0003", ""): ("Brocade Fabric Operating System Firmware", [("a", "NetApp links only Brocade Network Advisor's page as the fix, a product that it lists as not affected")]),
    ("ntap-20140410-0001", ""): ("Clustered Data ONTAP Antivirus Connector", [("a", "NetApp's note of 24 Apr 2014: it \"does not implement OpenSSL in a vulnerable manner\"; its list still says affected")]),
    # listed for four models, and fixed "for platforms AFF-A700/FAS9000, ..."
    ("ntap-20210219-0009", ""): ("FAS/AFF Service Processor", [
        ("a", "8080/8060/8040/8020; no release with the fix is named for these; one status for the advisory's 3 CVEs"),
        ("f", "A200/A300/A700, FAS2620/2650/8200/9000; fixed in 4.10, 5.10; one status for the advisory's 3 CVEs")]),
}
ON_ITS_OWN = re.compile(r"\d\.(?:\d|x)")             # a version: what a list says about it holds for no other


def _joined(*said: str) -> str:
    """The pieces of a detail, as many of them as a row has room for."""
    out = ""
    for piece in filter(None, said):
        if out and len(out) + 2 + len(piece) > DETAIL_LIMIT:
            continue
        out = f"{out}; {piece}" if out else piece
    return clip(out)


def _named(parts: list[str], before: str = "", room: int = DETAIL_LIMIT) -> str:
    """The parts of a product by name, and how many more there are, in the room that a detail has."""
    for keep in range(len(parts), 0, -1):
        if len(told := before + some(parts, keep)) <= room:
            return told
    return clip(before + parts[0])


def _cleared(name: str, parts: list[str], known: set[str], partly: bool) -> tuple[str, str]:
    """(status, detail) for what a list clears. It is the whole product, unless the list names versions or models of it, a single platform, or not all
    the platforms or containers that NetApp's lists of the time have (`known`), or the advisory says something else about another part (`partly`)."""
    by_part = any(ON_ITS_OWN.search(p) for p in parts) or re.search(rf"{HARDWARE}$|\bPlug-ins$", name)
    unnamed = sorted(k for k in known if not any(_covers(p, k) for p in parts))
    if not partly and ("" in parts or not by_part and not unnamed and len(parts) > 1):               # one edition alone is never all of a product
        return "n", ""
    if not partly and not by_part and 0 < len(unnamed) < len(parts):
        return "p", _named(unnamed, "the advisory doesn't name ")
    return "p", _named(sorted(filter(None, parts)), "not affected: ") if any(parts) else "not affected: the other versions"


# "OnCommand Insight and SnapCenter moved to Affected Products, Brocade SAN Navigator (SANnav) added to Software Versions and Fixes", "moved from Affected
# Products to Products Not Affected", "ONTAP 9.18.1P3 and 9.19.1 removed from Software Versions and Fixes"
PART_OF_IT = r"(?:Affected Products?|Products Not Affected|Won.?t Fix|Software Versions and Fixes)\b"
MOVED = re.compile(r"(?=[,;.]| and | & | moved| added| removed| Firmware| \d)(?:(?!\b(?:moved|added|removed|updated|tracked|was|were|is|are|has|have)\b).)*?\b(?P<how>moved|added|removed)"
                   rf"(?: back)?(?: from(?: the)? (?P<source>{PART_OF_IT}))?(?:(?: to)?(?: the)? (?P<to>{PART_OF_IT}))?", re.I)
NO_FLAW = re.compile(r"\bno longer considered a vulnerability\b", re.I)      # a last note about all of the products
OTHERS_NAME = {"StorageGRID"}          # in the notes until 2019 this is the older product, which the lists of today call StorageGRID9


def _noted(advisory: dict, names: Names, fixes: Iterable[Item]) -> dict[Item, tuple[str, str]]:
    """What the last of NetApp's notes on a line says against the lists of today, with its day, and the note: a product that the list clears went to the
    affected ones, one that is still on their list was cleared, or there is a fix, or none any more, where the list of fixes has no entry. One note can name a
    product twice, "moved to Products Not Affected" and "moved to Affected Products": where one of the two is what the list says, the list has the last word."""
    notes = []
    for note in sorted(advisory.get("kb_rev_history") or [], key=lambda n: str(n.get("date"))):
        text, parts = " ".join(FORMERLY.sub("", plain(note.get("comment"))).split()), defaultdict(set)
        for i in names.items(text, None):
            parts[names.current(i.name)].add(i.part)
        notes.insert(0, (str(note.get("date")), text, parts))
    out = {}
    for status, line in [(status, line) for key, status in LISTS.items() if status in "na" for line in _listed(advisory, key)]:
        i = names.line(line)
        day, text = next(((day, text) for day, text, parts in notes if NO_FLAW.search(text) or any(_covers(p, i.part) for p in parts.get(names.current(i.name), ()))), ("", ""))
        if not re.fullmatch(r"\d{8}", day) or i.name in OTHERS_NAME:
            continue
        as_told = {" ".join(FORMERLY.sub("", line).split()), re.sub(r"^.*? \(formerly ([^()]*)\)", r"\1", " ".join(line.split()))}
        mentions = re.finditer(rf"(?:^|[,;.] |\b(?:and|review|moved) |& )(?P<name>{'|'.join(map(re.escape, as_told))})(?![\w-])", text, re.I)    # as the whole of an item
        when, said = f"note of {date(int(day[:4]), int(day[4:6]), int(day[6:])):%-d %b %Y}", []
        for m in mentions:
            if move := MOVED.match(text, m.end()):
                how, source, to = move["how"].lower(), (move["source"] or "").lower(), move["to"] or ""
                kind = "n" if "not" in to.lower() else "fix" if to.lower().startswith("software") else "a" if to else "no fix" if source.startswith("software") else ""
                said.append((kind, f"{how} to {to}", _quoted(text[m.start("name"):move.end()], 90)))
        kinds = {kind for kind, *_ in said}
        told = lambda *of: next((words, whole) for kind, words, whole in reversed(said) if kind in of)
        if status == "n" and kinds & {"a", "fix"} and "n" not in kinds:
            out[i] = f"NetApp's list says not affected, its {when} \"{told('a', 'fix')[0]}\"", text
        elif status == "a" and "n" in kinds and not kinds & {"a", "fix"}:
            out[i] = f"NetApp's {when} says \"{told('n')[0]}\", its list still says affected", text
        elif status == "a" and i not in fixes and "fix" in kinds:
            out[i] = f"NetApp's {when} says \"{told('fix')[0]}\", which has no fix for it", text
        elif status == "a" and i not in fixes and "no fix" in kinds:
            out[i] = f"NetApp's {when}: \"{told('no fix')[1]}\"", text
    return out


def _part(part: str, detail: str) -> str:
    """A part without its version when all the fixed releases are older: NetApp's lists say "9.7 and above" for a fix in 6.2, too."""
    m = re.fullmatch(r"(?P<rest>.*?) ?(?P<version>\d+\.\w+) and above", part)
    fixed = re.findall(r"\d+(?:\.\w+)+", detail.partition("fixed in ")[2].partition(";")[0]) if m else []
    return m["rest"] if fixed and all(version_numbers(r) < version_numbers(m["version"]) for r in fixed) else part


def statements(advisory: dict, names: Names, unread: list[str] | None = None, makers: dict[str, str] | None = None, *, by_hand: bool = True) -> dict[str, Rows]:
    """{CVE: rows} of one advisory. `makers` says who gave each CVE. Without `by_hand`, what the rules alone make of it."""
    cves = _cves(advisory)
    listed = {names.line(p): status for key, status in LISTS.items() for p in _listed(advisory, key)}
    fixes = {names.line(f["product"]): f for f in _fixes(advisory)}
    workarounds, links = plain(advisory.get("kb_workarounds")), html.unescape(advisory.get("kb_workarounds") or "")
    number = advisory["adv_id"] if by_hand else ""
    limits, noted = _limits(advisory, cves, listed, names, number), _noted(advisory, names, fixes)
    besides = BESIDES.get(number, (re.compile("(?!)"), ""))
    current = {i.name for i in listed}                               # a former name stands for older versions beside the new one: one product
    maker = _maker(advisory)
    if unread is not None:
        unread += limits.unread

    def affected(i: Item, cve: str) -> list[tuple[str, str]]:
        out, beside = [], plain(fixes[i].get("instructions")) if i in fixes else ""
        where = "" if _read(beside) else limits.about(i, cve)        # what was read by hand has the versions already
        says = limits.says(i, cve) if len(cves) > 1 else "yes"
        remark, note = noted.get(i, ("", ""))
        remark = "" if len(cves) > 1 and cve in note else remark     # "moved to Products Not Affected ... vulnerable only to CVE-2016-4954"
        for status, detail in answer(fixes[i], cve, links, i.name) if i in fixes else [("a", "")]:
            around = status in "ad" and _has_workaround(i, cve, workarounds, names)
            sorted_out = says or cve in beside or any(cve in told for told, _ in limits.where[i])
            out.append(("w" if around and status == "a" else status, _joined(
                detail, remark if status in "ad" else "", "the text doesn't name this CVE for it" if says == "unsaid" else "", "workaround in the advisory" if around else "",
                besides[1] if status == "f" and besides[0].search(i.name) else "", where, "" if sorted_out else f"one status for the advisory's {len(cves)} CVEs")))
        return out

    out: dict[str, Rows] = {}
    for cve in cves:
        products: dict[str, dict[tuple[str, str], list[str]]] = defaultdict(lambda: defaultdict(list))
        models = dict([ON_THESE[number, cve]]) if (number, cve) in ON_THESE else {}
        borrowed = maker and (makers or {}).get(cve, UNRECORDED) != maker                  # a flaw of what the maker builds on: NetApp's answer is about the maker's copy
        for i, status in listed.items():
            name = names.current(i.name) if names.current(i.name) in current else i.name
            if status == "a":
                for row in [("n", "")] if len(cves) > 1 and limits.says(i, cve) == "no" else affected(i, cve):
                    products[name][row].append(models.get(i.name, i.part) if row[0] != "n" else i.part)
            elif status == "n" and (told := limits.contradicts(i, cve)):
                products[name]["a", f"{told}, says the text; NetApp's list says not affected"].append(i.part)
            elif status == "n" and (told := limits.about(i, cve)):
                products[name]["p", told].append(i.part)
            elif status == "n" and i in noted:
                products[name]["p", noted[i][0]].append(i.part)
            else:
                products[name][status, ""].append(i.part)
        if instead := INSTEAD.get((number, cve)) or INSTEAD.get((number, "")):
            products[instead[0]] = {row: [""] for row in instead[1]}
        rows: Rows = defaultdict(set)
        for name, told in products.items():
            for (status, detail), parts in told.items():
                if status == "n":
                    if borrowed:
                        continue
                    status, detail = _cleared(name, parts, names.known_parts(name, _day(advisory)), len(told) > 1)
                elif (parts := sorted(filter(None, {_part(p, detail) for p in parts}))) and (len(told) > 1 or len(parts) == 1 or re.search(r"\d", "".join(parts))):
                    detail = _joined(_named(parts, room=max(40, DETAIL_LIMIT - 2 - len(detail))), detail)
                rows[status, detail].add(("NetApp", name))
        out[cve] = dict(rows)
    return out


def _advisories(feed: dict, local: Path | None) -> list[dict]:
    """Every advisory. The list comes in pages, and an advisory that is added or taken back meanwhile moves the others: each page begins with the last
    advisory of the page before, and where it doesn't, the list is read once more. After `until` no page is asked for."""
    if local:
        data = json.loads(local.read_bytes())
        return data["advisories"] if isinstance(data, dict) else data
    held: dict[str, dict] = {}
    total = 0
    for _ in range(2):
        held, total, last = {}, 1, ""
        while len(held) < total:
            if feed.get("until") and time.monotonic() > feed["until"]:
                raise fetch.NoTime(f"{feed['base']}: this run had no time left for all of its pages")
            page = fetch.get_json(f"{feed['base']}?limit={PAGE}&skip={max(0, len(held) - 1)}&sort_by=adv_id&order=asc", timeout=120)
            ids = [a["adv_id"] for a in page["advisories"]]
            total = int(page["total_count"])
            if last and ids[:1] != [last] or not set(ids) - held.keys():
                break
            held |= {a["adv_id"]: a for a in page["advisories"]}
            last = ids[-1]
        if len(held) == total:
            return list(held.values())
    raise fetch.FetchError(f"{feed['base']}: {len(held)} of {total} advisories could be read")


def _makers(advisories: Iterable[dict], data_dir: Path) -> dict[str, str]:
    """Who gave each CVE in the advisories on a product that others build in."""
    years = {int(cve[4:8]) for a in advisories if _maker(a) for cve in _cves(a)}
    return {r["cve"]: r["cna"] for year in years for r in cvebase.read_year(data_dir, year)}


def netapp(feed: dict, local: Path | None) -> Iterator[tuple[str, str, str, dict[str, Rows]]]:
    advisories = _advisories(feed, local)
    drift.filled(advisories, FIELDS)
    names = Names((p for a in advisories for key in LISTS for p in _listed(a, key)), advisories)
    makers = _makers(advisories, feed["data"]) if feed.get("data") else {}
    for a in advisories:
        by_cve = statements(a, names, makers=makers)
        if read := _changed_since(a):
            by_cve = worse_of(by_cve, statements(a, names, makers=makers, by_hand=False))
            feed.get("look", []).append(f"NetApp has changed {a['adv_id']}, which was read by hand on {read}. Until somebody reads it again, the worse of two answers counts (READ_ON in netapp.py)")
        if by_cve:
            yield ADVISORY + a["adv_id"], str(a.get("updated_date") or "")[:10], plain(a.get("kb_title")), by_cve
