"""IBM's security fixes for AIX and VIOS, from the table that IBM's own checking script, FLRTVC, downloads.

A row is about one technology level of AIX or VIOS, or about a package that has versions of its own there (OpenSSH, Java). Every row offers a fix: the level
that has it, an interim fix, or what the bulletin links. Three things need care:

- A fix level is in the table from the day it is planned, often months before it is out. Until then the interim fix is what there is.
- Some fix levels can't be right: they are among the levels that the row calls affected, or belong to another release.
- The table has two columns with CVE IDs, and now and then they disagree.
"""

from __future__ import annotations

import csv
import io
import re
from collections import defaultdict
from pathlib import Path
from typing import Iterable, Iterator, NamedTuple

from .. import fetch
from .packages import clip, some, version_numbers
from .readers import Rows

CVE_ID = re.compile(r"(?<![\w-])CVE-\d{4}-\d{4,}(?![\w-])")            # not the "CVE-2016-2016-6306" of openssl_advisory21
APAR = re.compile(r"\bI[JVYZX]\d{5}\b")
# CVE IDs that one column gets wrong. The other column has the right one, and so has the bulletin.
WRONG_IDS = {
    "ntp_advisory2.asc": {"CVE-2013-5211": "CVE-2014-9293"}, "ntp_advisory6.asc": {"CVE-2015-7972": "CVE-2015-7973"},
    "bind9_advisory6.asc": {"CVE-2014-0191": "CVE-2006-0987"}, "netstat_advisory.asc": {"CVE-2015-1799": "CVE-2015-4948"},
    "openssl_advisory38.asc": {"CVE-2023-3996": "CVE-2022-3996"},
}
PACKAGES = {"openssl": "OpenSSL", "openssh": "OpenSSH", "bind": "BIND", "python39": "Python", "java": "Java SDK", "invscout": "invscout", "smb": "smbcd"}


class Level(NamedTuple):
    """A service level: "7300-02-05" is release 7.3, technology level 2, service pack 5, and VIOS "3.1.2.40" is 3.1, 2 and 40."""
    release: str
    line: int
    pack: tuple[int, ...]


LEVEL = re.compile(r"(\d)\.?(\d)(?:00-|\.)(\d+)[-.](\d+)(?:-(\d+))?")          # and "7.2.5.03-2135", and "7200-05-03-2148" for a pack that came out twice


def level(text: str) -> Level | None:
    m = LEVEL.fullmatch(text.strip(" :"))
    return Level(f"{m[1]}.{m[2]}", int(m[3]), tuple(int(x) for x in m.groups()[3:] if x)) if m else None


def _line(product: str, at: Level) -> str:
    """How IBM writes a technology level: "7300-02", or "3.1.2" for VIOS."""
    return f"{at.release.replace('.', '')}00-{at.line:02}" if product == "aix" else f"{at.release}.{at.line}"


def _packages(row: dict[str, str]) -> list[str]:
    """The files that a row offers. IBM leaves a withdrawn one in the table with a mark."""
    return [x for x in re.split(r"[\s/]+", row["ifixes"]) if not x.startswith("DEPRECATED")]


def _in_bulletin(rows: list[dict[str, str]]) -> str:
    return "interim fix" if any(".epkg." in x for r in rows for x in _packages(r)) else "fix"


def _cves(row: dict[str, str]) -> set[str]:
    """A row's CVEs. Where each of its two columns has one that the other lacks, one of the two is wrong, and only what both say is taken."""
    right = WRONG_IDS.get(row["bulletinUrl"].rsplit("/", 1)[-1], {})
    one, other = ({right.get(c, c) for c in CVE_ID.findall(row[column])} for column in ("apars", "cvss"))
    return one & other if one - other and other - one else one | other or set(CVE_ID.findall(row["abstract"]))


def _package(row: dict[str, str]) -> str:
    """"OpenSSH 9.2.112.0-9.7.3013.1000; interim fix in the bulletin"."""
    name = ", ".join(PACKAGES.get(n.lower(), n) for n in map(str.strip, row["versions"].split("::")))
    affected = {"-".join(dict.fromkeys(v.strip(".").split("-"))) for told in row["filesets"].split() for v in told.split(":")[1:]}
    fixed = {m[1] for x in _packages(row) if (m := re.fullmatch(r"[A-Za-z.]+[-_.](\d+(?:\.\d+)+)(?:\.tar\.Z)?", x))}       # openssh-7.5.102.1100.tar.Z
    offer = f"fixed in {some(_in_order(fixed), 4)}" if fixed else f"{_in_bulletin([row])} in the bulletin"
    return f"{name} {some(_in_order(affected), 4)}; {offer}"


def _in_order(versions: Iterable[str]) -> list[str]:
    return sorted(versions, key=lambda v: (version_numbers(v), v))


def _release(product: str, rows: list[dict[str, str]], seen: set[tuple[str, Level]]) -> str:
    """What a bulletin has for one release of AIX or VIOS: "fixed in 7200-04-06, 7200-05-04 (APAR IJ37012, IJ37501)"."""
    out: dict[int, tuple[tuple[int, ...], str]] = {}                 # the fix level of each technology level, where it is out
    planned: set[str] = set()
    others: list[dict[str, str]] = []                                # rows without such a level
    for r in rows:
        affected = [a for v in r["versions"].split("::") if (a := level(v))]
        fix = level(r["fixedIn"])
        if fix and fix.release == affected[-1].release and all(fix[1:] > a[1:] for a in affected):
            if any(p == product and s.release == fix.release and s.line == fix.line and s.pack[:1] >= fix.pack[:1] for p, s in seen):
                out[fix.line] = max(out.get(fix.line, ((), "")), (fix.pack, r["fixedIn"]))      # two filesets can be fixed in different ones
                continue
            planned.add(r["fixedIn"])
        others.append(r)
    says = [f"fixed in {some([text for _, (_, text) in sorted(out.items())], 6)}"] if out else []
    if others:
        lines = {_line(product, a) for r in others for v in r["versions"].split("::") if (a := level(v))}
        says.append(f"{_in_bulletin(others)} for {some(_in_order(lines), 4)}" if out else f"{_in_bulletin(others)} in the bulletin")
    if planned:
        says.append(f"also planned for {some(_in_order(planned), 4)}")
    apars = sorted({a for r in rows for a in APAR.findall(r["apars"])})
    return "; ".join(says) + (f" (APAR {some(apars, 4)})" if apars else "")


def ibm_aix(feed: dict, local: Path | None) -> Iterator[tuple[str, str, str, dict[str, Rows]]]:
    text = local.read_text(encoding="utf-8", errors="replace") if local else fetch.get_text(feed["base"], timeout=180)
    head, _, *lines = csv.reader(io.StringIO(text))                  # the second line has the format's version and the table's date
    table = [{column: " ".join(cell.split()) for column, cell in zip(head, line)} for line in lines if len(line) == len(head)]
    seen = {(r["product"], a) for r in table for v in r["versions"].split("::") if (a := level(v))}      # levels that are out: they can lack a fix
    bulletins: dict[str, list[dict[str, str]]] = defaultdict(list)
    for r in table:
        if r["type"] == "sec" and r["bulletinUrl"].startswith("http"):
            bulletins[re.sub(r"^http://(?=aix\.software\.ibm\.com/)", "https://", r["bulletinUrl"])].append(r)
    for url, rows in bulletins.items():
        by_cve: dict[str, Rows] = defaultdict(lambda: defaultdict(set))
        releases: dict[tuple[str, str, str], list[dict[str, str]]] = defaultdict(list)
        for r in rows:
            at = level(r["versions"].split("::")[-1])
            for cve in _cves(r):
                if at:
                    releases[cve, r["product"], at.release].append(r)
                else:
                    by_cve[cve]["f", clip(_package(r))].add(("IBM", "AIX"))
        for (cve, product, release), about in releases.items():
            by_cve[cve]["f", clip(_release(product, about, seen))].add(("IBM", f"{product.upper()} {release}"))
        date = max(re.sub(r"\D", "", r[k])[:8] for r in rows for k in ("issued", "updated"))
        yield url, f"{date[:4]}-{date[4:6]}-{date[6:]}" if len(date) == 8 else "", rows[0]["abstract"], by_cve
