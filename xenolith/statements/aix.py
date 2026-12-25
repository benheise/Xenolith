"""IBM's security fixes for AIX and VIOS, from the table that IBM's own checking script, FLRTVC, downloads.

A row is about one technology level of AIX or VIOS, or about a package that has versions of its own there (OpenSSH, Java). Nearly every row offers a fix: the
level that has it, an interim fix, or what the bulletin links. Four things need care:

- A fix level is in the table from the day it is planned, often months before it is out. Until then the interim fix is what there is.
- Some fix levels can't be right: they are among the levels that the row calls affected, or belong to another release.
- The table has two columns with CVE IDs, and now and then they disagree.
- IBM corrects a bulletin more often than the table. BULLETINS below has what a bulletin says and the table doesn't.
"""

from __future__ import annotations

import csv
import io
import re
from collections import defaultdict
from pathlib import Path
from typing import Iterable, Iterator, NamedTuple
from urllib.parse import urljoin

from .. import fetch
from . import drift
from .packages import DETAIL_LIMIT, clip, some, version_numbers
from .readers import Rows, worse_of

CVE_ID = re.compile(r"(?<![\w-])CVE-\d{4}-\d{4,}(?![\w-])")            # not the "CVE-2016-2016-6306" of openssl_advisory21
APAR = re.compile(r"\bI[JVYZX]\d{5}\b")
POSTGRES = "CVE-2025-12817 CVE-2025-12818 CVE-2026-2003 CVE-2026-2004 CVE-2026-2005 CVE-2026-2006 CVE-2026-6472 CVE-2026-6473 CVE-2026-6474 CVE-2026-6475 " \
           "CVE-2026-6477 CVE-2026-6478 CVE-2026-6637".split()
NTPV4_STEPS = "NTPv4: no service pack has the fix, the bulletin links an installable version"
# Where a bulletin says something else than the table, or more. Each was read in the bulletin itself.
#   ids         CVE IDs that the table gets wrong, and the right ones; "" where IBM has taken the CVE out of the bulletin
#   more        CVE IDs that the table leaves out
#   date        the day of the bulletin, where the table has another year
#   levels      the level with the fix, by the level that the row is about; "" where IBM doesn't plan one, or none any more
#   apars       the APAR, by the level that the row is about
#   versions    affected versions of a package that the table starts or ends too early or too late
#   workaround  CVEs for which the bulletin has only a workaround, and what it is
#   needs       what the fix doesn't do alone, on these products and for these CVEs (none: on all, for all)
#   only        what a row says for a CVE that isn't in all of the versions or packages that the table has for the bulletin's CVEs together
#   files       fixes that the table leaves out
#   offer       what the fix of the bulletin's package is, where the table names the interim fix of another fileset
#   also        releases that the bulletin has fixes for and that the table leaves out, in whole or in part
#   really      the bulletin that the row is about, where the table links another one
# They were read on this day. When the table has a newer row of a bulletin, the worse of two answers counts, the entry's and that of the table without it, and
# the nightly run ends red: read the bulletin again, and give the entry the day in `read`.
READ_ON = "20261225"
BULLETINS: dict[str, dict] = {
    "5740875": {"ids": {"CVE-2012-2179": "CVE-2014-3977"}},                                       # libodm: the second flaw, which the fix for the first one left
    "aix_vios_advisory.asc": {"needs": (["VIOS 4.1"], POSTGRES, "4.1.0 and 4.1.1 also need the bulletin's steps to move to PostgreSQL 15")},
    "aix_vios_advisory2.asc": {"needs": ([], [], "the interim fixes need the packs of aix_vios_advisory.asc first")},
    "bellmail_advisory.asc": {"levels": {"7100-03": "7100-03-09", "7200-00": "7200-00-04"}},
    "bellmail_advisory2.asc": {"levels": {"6100-09": "6100-09-09"}},
    "bind9_advisory5.asc": {"also": {"AIX 5.3": "fixed in 5300-12-07 (APAR IV30368)", "AIX 6.1": "fixed in 6100-06-11, 6100-07-07, 6100-08-01 (APAR IV30247, IV30364, IV30365)",
                                     "AIX 7.1": "fixed in 7100-00-09, 7100-01-07, 7100-02-01 (APAR IV30185, IV30366, IV30367)", "VIOS 2.2": "interim fix for 2.2.1 (APAR IV30365)"}},
    "bind9_advisory6.asc": {"ids": {"CVE-2014-0191": "CVE-2006-0987"}},
    "bind_advisory11.asc": {"also": {"VIOS 2.2": "fixed in 2.2.4.20; interim fix for 2.2.3 (APAR IV81279)"}},
    "bind_advisory12.asc": {"also": {"VIOS 2.2": "fixed in 2.2.4.30; interim fix for 2.2.3 (APAR IV84456, IV84984)"}},
    "bind_advisory13.asc": {"also": {"VIOS 2.2": "fixed in 2.2.3.90, 2.2.4.40, 2.2.5.20 (APAR IV89828)"}},
    "bind_advisory16.asc": {"also": {"VIOS 2.2": "interim fix for 2.2.6 (APAR IV98826)"}},
    "bind_advisory20.asc": {"levels": {"3.1.3": "3.1.3.20"}},
    "bind_advisory25.asc": {"offer": "fixed in a newer fileset, which the bulletin links"},
    "efs_advisory.asc": {"levels": {"7200-05": "7200-05-03-2147"}},
    "freebsd_advisory.asc": {"levels": {"7100-04": "7100-04-08", "7200-01": "7200-01-06", "7200-02": "7200-02-04"}},
    "fuser_advisory.asc": {"also": {"AIX 6.1": "fixed in 6100-06-11, 6100-07-07, 6100-08-02 (APAR IV28151, IV28749, IV29289)",
                                    "AIX 7.1": "fixed in 7100-00-09, 7100-01-07, 7100-02-02 (APAR IV28754, IV28756, IV29207)", "VIOS 2.2": "interim fix for 2.2.1 (APAR IV28749)"}},
    "itds_advisory2.asc": {"versions": {"6.2.0.0-6.2.0.56": "<6.2.0.56", "6.3.0.0-6.3.0.49": "<6.3.0.49", "6.3.1.0-6.3.1.24": "<6.3.1.24", "6.4.0.0-6.4.0.16": "<6.4.0.16"}},
    "java_advisory.asc": {"versions": {"5.0.0.0-5.0.0.560": "<5.0.0.560", "6.0.0.0-6.0.0.435": "<6.0.0.435", "7.0.0.0-7.0.0.110": "<7.0.0.110"}},
    "java_apr2014_advisory.asc": {"versions": {"5.0.0.0-5.0.0.575": "<5.0.0.575", "6.0.0.0-6.0.0.455": "<6.0.0.455", "7.0.0.0-7.0.0.130": "<7.0.0.130", "7.1.0.0-7.1.0.10": "<7.1.0.10"}},
    "java_jul2014_advisory.asc": {"versions": {"5.0.0.0-5.0.0.579": "<5.0.0.579", "6.0.0.0-6.0.0.459": "<6.0.0.459", "7.0.0.0-7.0.0.134": "<7.0.0.134", "7.1.0.0-7.1.0.14": "<7.1.0.14"}},
    "java_april2016_advisory.asc": {"versions": {"<6.0.0.560": "<6.0.0.561"}},
    "java_oct2015_advisory.asc": {"workaround": {"CVE-2015-4911": "\"addressed by IBM in June 2008\", the bulletin points to a setting: the property javax.xml.stream.supportDTD"}},
    "java_oct2016_advisory.asc": {"ids": {"CVE-2016-5582": ""}},                                  # "does NOT impact AIX"
    "java_oct2017_advisory.asc": {"ids": {"CVE-2017-10165": "CVE-2016-10165"}},
    "java_jan2019_advisory.asc": {"date": "20190416"},
    "java_sep2021_advisory.asc": {"ids": {"CVE-2021-2161": ""}, "versions": {"<8.0.0.635": "<8.0.0.636"}},
    "java_jun2022_advisory.asc": {"versions": {"<7.0.0.705": "<7.0.0.710", "<7.1.0.505": "<7.1.0.510", "<8.0.0.706": "<8.0.0.710"}},
    "java_aug2023_advisory.asc": {"versions": {"<8.0.0.81": "<8.0.0.810"}},
    "javajsse_advisory.asc": {"versions": {f"<{last}": f"<={last}" for last in ("5.0.0.590", "6.0.0.470", "7.0.0.195", "7.1.0.75")}},
    "ksh_advisory.asc": {"levels": {"3.1.1": "3.1.1.50", "3.1.2": "3.1.2.30"}},
    "large_send_advisory.asc": {"also": {"AIX 7.1": "fixed in 7100-01-04; interim fix for 7100-00 (APAR IV14210, IV14211)"}},
    "libc_advisory2.asc": {"levels": {"7200-05": "7200-05-03-2135"}},
    "libxml2_advisory.asc": {"levels": {"6100-08": "6100-08-06", "7100-02": "7100-02-06"}},
    "lquerylv_advisory.asc": {"also": {"VIOS 2.2": "fixed in 2.2.3.80, 2.2.4.30 (APAR IV87981)"}},
    "lsmcode_advisory2.asc": {"also": {"VIOS 2.2": "fixed in 2.2.4.30; interim fix for 2.2.3 (APAR IV87794)"}},
    "malloc_advisory.asc": {"levels": {"6100-07": "", "7100-01": "", "2.2.1": ""}},
    "mustendd_advisory.asc": {"also": {"VIOS 2.2": "fixed in 2.2.4.20; interim fix for 2.2.3 (APAR IV80569)"}},
    "nas_advisory1.asc": {"versions": {"1.5.0.0-1.6.0.1": "1.5.0.0-1.5.0.6:1.6.0.1"},
                          "only": dict.fromkeys(("CVE-2014-4343", "CVE-2014-4344"), {"filesets": "krb5.client.rte:1.5.0.3-1.5.0.4:1.6.0.1"})},
    "nas_advisory2.asc": {"versions": {"1.5.0.7-1.6.0.2": "<1.5.0.7:<1.6.0.2"}},
    "nas_advisory3.asc": {"versions": {"1.4.0.8-1.6.0.2": "<=1.6.0.2"}},
    "netstat_advisory.asc": {"ids": {"CVE-2015-1799": "CVE-2015-4948"}},
    "nettcp_advisory.asc": {"levels": {"7100-02": "7100-02-07"}},
    "ntp_advisory.asc": {"levels": {"6100-07": "", "6100-08": "6100-08-06", "6100-09": "6100-09-04", "7100-01": "", "7100-02": "7100-02-06", "7100-03": "7100-03-04",
                                    "2.2.1": "", "2.2.3": "2.2.3.4"},
                         "apars": {"7100-01": "IV56575"}, "also": dict.fromkeys(("AIX", "VIOS"), NTPV4_STEPS)},
    "ntp_advisory2.asc": {"ids": {"CVE-2013-5211": "CVE-2014-9293"}, "also": dict.fromkeys(("AIX", "VIOS"), NTPV4_STEPS)},
    "ntp_advisory3.asc": {"levels": {"6100-09": "6100-09-06"}, "apars": {"7100-02": "IV74262"}},
    "ntp_advisory4.asc": {"apars": {"7200-00": "IV79945"}, "also": {"AIX": "NTPv4: interim fix available (APAR IV79954, IV79955)", "VIOS": "NTPv4: interim fix available (APAR IV79954)"}},
    "ntp_advisory5.asc": {"also": {"AIX 6.1": "NTPv4: fixed in 6100-09-07 (APAR IV81129)", "AIX 7.1": "NTPv4: fixed in 7100-03-07, 7100-04-02 (APAR IV81130)",
                                   "AIX 7.2": "NTPv4: fixed in 7200-00-02 (APAR IV81130)"}},
    "ntp_advisory6.asc": {"ids": {"CVE-2015-7972": "CVE-2015-7973"},
                          "workaround": dict.fromkeys(("CVE-2015-8139", "CVE-2015-8140"), "the bulletin has a workaround only: restrict mode 7 requests, don't use broadcast mode")},
    "ntp_advisory8.asc": {"also": {"VIOS 2.2": "interim fix for 2.2.4 (APAR IV91803)"}},
    "ntp_advisory9.asc": {"also": {"AIX 6.1": "fixed in 6100-09-10 (APAR IV96306, IV96311)"}},
    "ntp_tmux_advisory15.asc": {"only": dict.fromkeys(("CVE-2026-63379", "CVE-2026-63382", "CVE-2026-63383", "CVE-2026-63384", "CVE-2026-63385", "CVE-2026-63387"),
                                                      {"versions": "NTPv4", "filesets": "ntp.rte:7.4.2.8100-7.4.2.8172:73.4.2.8151-73.4.2.8172"})},
    "openssh_advisory13.asc": {"workaround": {"CVE-2019-6110": "the bulletin has a workaround only: use sftp in place of scp"}},
    "openssh_advisory14.asc": {"versions": {"4.0.0.5200-8.1.102.2104": "8.1.102.2000-8.1.102.2104"}},
    "openssh_advisory16.asc": {"versions": {"8.1.112.0-8.1.112.2200": "8.1.112.0-8.1.112.2000", "9.2.112.0-9.2.112.2200": "9.2.112.0-9.2.112.2000"},
                               "only": {"CVE-2023-51384": {"filesets": "openssh.base.client:9.2.112.0-9.2.112.2000"}}},
    **dict.fromkeys(("openssh_advisory18.asc", "openssh_advisory19.asc"), {"needs": ([], [], "versions below 9.7 are out of support")}),
    "openssl_advisory3.asc": {"more": ["CVE-2012-0050"], "files": "openssl-fips.12.9.8.1801.tar.Z"},
    "openssl_advisory4.asc": {"files": "openssl-fips-12.9.8.1802.tar.Z"},
    "openssl_advisory5.asc": {"files": "openssl-fips-12.9.8.2500.tar.Z"},
    "openssl_advisory7.doc": {"needs": ([], ["CVE-2014-0160"], "also replace the certificates and their private keys, and reset passwords")},
    **{f"openssl_advisory{n}.asc": {"versions": {f"{first}.{last}": f"<={line}.{last}" for line, first in (("0.9.8", "0.9.8.401-0.9.8"), ("12.9.8", "12.9.8.1100-12.9.8"))},       # "Even
                                    "only": dict.fromkeys(newer, {"filesets": f"openssl.base:1.0.1.500-1.0.1.{end}"})}                     # OpenSSL versions below this are impacted"
       for n, last, end, *newer in ((11, 2503, 512, "CVE-2014-3513"), (12, 2504, 513, "CVE-2014-3572", "CVE-2015-0205", "CVE-2015-0206"), (13, 2504, 0), (14, 2505, 0),
                                    (15, 2506, 515, "CVE-2015-3194", "CVE-2015-3196"), (20, 2506, 0))},
    "openssl_advisory9.asc": {"only": {"CVE-2014-0198": {"filesets": "openssl.base:1.0.1.500-1.0.1.510"}}},
    "openssl_advisory10.asc": {"only": dict.fromkeys(("CVE-2014-3509", "CVE-2014-3511", "CVE-2014-3512", "CVE-2014-5139"), {"filesets": "openssl.base:1.0.1.500-1.0.1.511"})},
    "openssl_advisory36.asc": {"only": {"CVE-2022-2097": {"filesets": "openssl.base:1.1.1.0-1.1.1.1201:1.1.2.0-1.1.2.1201"}}},
    "openssl_advisory38.asc": {"ids": {"CVE-2023-3996": "CVE-2022-3996"}},
    "openssl_advisory40.asc": {"only": dict.fromkeys(("CVE-2023-5363", "CVE-2023-6129", "CVE-2023-6237"), {"filesets": "openssl.base:3.0.0.0-3.0.10.1002"})},
    "openssl_advisory42.asc": {"only": {"CVE-2024-4603": {"filesets": "openssl.base:3.0.0.0-3.0.13.1000"}}},
    "openssl_advisory43.asc": {"versions": {"3.0.5.101-3.0.13.1000": "3.0.0.0-3.0.13.1000"}},
    "pconsole_advisory.asc": {"also": {"AIX 5.3": "interim fix for 5300-12 (APAR IV89386)", "AIX 6.1": "fixed in 6100-09-06 (APAR IV89418)", "VIOS 2.2": "fixed in 2.2.3.60, 2.2.4.0 (APAR IV89418)"}},
    "pconsole_advisory2.asc": {"also": {"AIX 7.1": "fixed in 7100-04-03; interim fix for 7100-03 (APAR IV89737, IV93624)"}},
    "pconsole_mitigation.asc": {"also": {"AIX 7.1": "fixed in 7100-03-08 (APAR IV89385)", "VIOS 2.2": "fixed in 2.2.3.60, 2.2.4.0 (APAR IV89418)"}},
    "perl_advisory7.asc": {"versions": {"5.28.0.0-5.28.1.6": "5.28.0.0-5.28.1.7"}},
    "rc4_advisory.asc": {"versions": {"<1.1.0.13": "<=1.1.0.13"}, "needs": (["AIX"], [], "for Java 7 a workaround only (disable RC4)")},
    "sendmail_advisory.asc": {"really": "sendmail_advisory2.asc"},                                # the one for CVE-2009-4565
    "sendmail_advisory2.asc": {"also": {"AIX 5.3": "interim fix for 5300-12 (APAR IV75967)", "AIX 6.1": "fixed in 6100-09-06; interim fix for 6100-08 (APAR IV75643, IV75644)",
                                        "AIX 7.1": "fixed in 7100-03-06; interim fix for 7100-02 (APAR IV75645, IV75646)"},
                               "needs": ([], [], "needs an OpenSSL version with the Logjam fix too")},
    "sendmail_advisory3.asc": {"levels": {"7200-00": ""}},
    "spectre_meltdown_advisory.asc": {"levels": {"2.2.4": "2.2.4.60", "2.2.5": "2.2.5.40", "2.2.6": "2.2.6.20"},
                                      "needs": ([], [], "works only once the Power firmware fix is in too")},
    "tcpdump_advisory.asc": {"also": {"VIOS 2.2": "interim fix for 2.2.2, 2.2.3 (APAR IV68950, IV68992)"}},
    "tcpdump_advisory2.asc": {"levels": {"6100-09": "6100-09-10", "7100-03": "", "7200-00": "7200-00-05"}},
    "tcpdump_advisory3.asc": {"also": {"VIOS 2.2": "interim fix for 2.2.5, 2.2.6 (APAR IJ00563)"}},
    "tcpdump_advisory5.asc": {"levels": {"7200-02": "7200-02-06-2016"}},
    "xorg_advisory3.asc": {"levels": {"2.2.5": "2.2.5.60", "2.2.6": "2.2.6.40", "3.1.0": "3.1.0.20"}},
}
PACKAGES = {"openssl": "OpenSSL", "openssh": "OpenSSH", "bind": "BIND", "python39": "Python", "java": "Java SDK", "invscout": "invscout", "smb": "smbcd",
            "gskit & ibm sdk for java & ibm sdk for node.js": "GSKit, Java SDK, Node.js"}
# Filesets that get no more fixes below a version, the day of the first bulletin that says so, and what IBM advises instead.
ENDED = (("python3.9.", (3, 10), "20260317", "Python 3.11"), ("openssh.", (9, 9), "20260106", "OpenSSH 9.9"))
# Filesets that IBM numbers in its own way, BIND 9.16 as 7.1.916 for AIX 7.1, and zlib by the RPM that it comes with: what stands before these numbers says so.
OWN_NUMBERS = re.compile(r"(?:bind|ios|ntp|smbc|zlibNX)\.|rpm\.rte:?")
COLUMNS = ("type", "product", "versions", "abstract", "apars", "fixedIn", "ifixes", "bulletinUrl", "filesets", "issued", "updated", "download", "cvss")
NTPV4 = "ntp.rte:"                                                     # NTP 4, which AIX offers beside the NTP 3 of the system. Its fixes are its own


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


def _affected(row: dict[str, str]) -> list[Level]:
    return [a for v in row["versions"].split("::") if (a := level(v))]


def _file(row: dict[str, str]) -> str:
    """The name of a row's bulletin."""
    return row["bulletinUrl"].rsplit("/", 1)[-1]


def _day(row: dict[str, str]) -> str:
    return max(re.sub(r"\D", "", row[k])[:8] for k in ("issued", "updated"))


def _put_right(row: dict[str, str], said: dict) -> dict[str, str]:
    """A row with the fix level, the APAR and the package versions that its bulletin has."""
    at = _affected(row)
    line, versions = _line(row["product"], at[-1]) if at else "", said.get("versions", {})
    apar = said.get("apars", {}).get(line)
    filesets = " ".join(f"{name}{colon}{versions.get(told, told)}" for name, colon, told in (x.partition(":") for x in row["filesets"].split()))
    return row | {"fixedIn": said.get("levels", {}).get(line, row["fixedIn"]), "apars": APAR.sub(apar, row["apars"]) if apar else row["apars"], "filesets": filesets,
                  "ifixes": " ".join(filter(None, (row["ifixes"], said.get("files"))))}


def _files(row: dict[str, str]) -> list[str]:
    """The files that a row offers. IBM leaves a withdrawn one in the table with a mark."""
    return [x for x in re.split(r"[\s/]+", row["ifixes"]) if x and not x.startswith("DEPRECATED")] if row["ifixes"].lower() not in ("n/a", "null") else []


def _offer(rows: list[dict[str, str]], lines: str = "") -> str:
    """"interim fix for 7200-03, 7200-04", or "fix in the bulletin"."""
    about = f" for {lines}" if lines else ""
    return f"interim fix{about or ' available'}" if any(".epkg." in x for r in rows for x in _files(r)) else f"fix{about} in the bulletin"


def _cves(row: dict[str, str], said: dict) -> set[str]:
    """A row's CVEs. Where each of its two columns has one that the other lacks, one of the two is wrong, and only what both say is taken."""
    one, other, title = ({said.get("ids", {}).get(c, c) for c in CVE_ID.findall(row[column])} - {""} for column in ("apars", "cvss", "abstract"))
    return (one & other if one - other and other - one else one | other or title) | set(said.get("more", []))


def _in_order(versions: Iterable[str]) -> list[str]:
    return sorted(versions, key=lambda v: (version_numbers(v), v))


def _instead(fileset: str, versions: str, issued: str) -> str:
    """What IBM advises for versions that get no more fixes: the last of them is below the first one with support."""
    last = tuple(version_numbers(versions.rpartition("-")[2]))
    return next((instead for start, below, since, instead in ENDED if fileset.startswith(start) and last < below and since <= issued), "")


def _package(row: dict[str, str], cves: int, room: int, offer: str = "") -> Iterator[tuple[str, str]]:
    """What a row says about a package, with its status: "OpenSSH 9.2.112.0-9.7.3013.1000; interim fix available", or what the bulletin offers. The versions are
    those of all its CVEs together, and as many of them as there is room for."""
    names = [PACKAGES.get(n.lower(), n) for n in map(str.strip, row["versions"].split("::"))]
    name = ", ".join(names) + (" filesets" if names != ["RPM"] and any(OWN_NUMBERS.match(x) and ":" in x for x in row["filesets"].split()) else "")
    affected: dict[str, set[str]] = defaultdict(set)                 # by what IBM advises instead of a fix
    for told in row["filesets"].split():
        fileset, *versions = told.split(":")
        for v in versions:
            affected[_instead(fileset, v, row["issued"])].add("-".join(dict.fromkeys(v.strip(".").split("-"))))
    fixed = {m[2]: m[1] for x in _files(row) if (m := re.fullmatch(r"([A-Za-z]+(?:[-_.][A-Za-z]+)*)[-_.](\d+(?:\.\d+)+)(?:\.tar\.Z)?", x))}   # openssh-7.5.102.1100.tar.Z
    if not offer and fixed:
        line = lambda v: version_numbers(v)[:3]                      # with a CVE that only OpenSSL 1.0.1 has, the row's fix for 0.9.8 has no part in it
        lines = [line(v.rpartition("-")[2]) for versions in affected.values() for v in versions]
        offer = f"fixed in {some(_in_order([v for v in fixed if line(v) in lines] or fixed), 4)}"
        if any(".epkg." in x for x in _files(row)):                  # "rpm.rte.4.15.1.1006", and an interim fix for zlibNX.rte
            offer += f"; interim fix for {', '.join(dict.fromkeys(x.split('.')[0] for x in row['filesets'].split() if x.split(':')[0] not in fixed.values()))}"
    for instead, versions in sorted(affected.items()) or [("", set())]:
        about = f"out of support, IBM advises {instead}" if instead else offer or _offer([row])
        says = [" ".join(filter(None, (name, some(_in_order(versions), keep), f"(for {cves} CVEs together)" if versions and cves > 1 else ""))) + f"; {about}" for keep in range(8, 0, -1)]
        yield "d" if instead else "f", next((text for text in says if len(text) <= room), says[-1])


def _outlook(row: dict[str, str]) -> str:
    """The status of a row about a release: "f" with a fix, "d" where IBM gives none any more, "a" where the table and the bulletin name none."""
    if "out of support" in (row["fixedIn"].lower(), row["download"].lower()):
        return "d"
    return "f" if level(row["fixedIn"]) or _files(row) else "a"


def _release(product: str, rows: list[dict[str, str]], seen: set[Level]) -> tuple[str, str]:
    """What a bulletin has for one release of AIX or VIOS, and what the table plans: "fixed in 7200-04-06; interim fix for 7200-05", "; IBM's table also names…"."""
    out: dict[int, tuple[tuple[int, ...], str]] = {}                 # the fix level of each technology level, where it is out
    planned: set[str] = set()
    others: list[dict[str, str]] = []                                # rows without such a level
    for r in rows:
        affected, fix = _affected(r), level(r["fixedIn"])
        if fix and fix.release == affected[-1].release and all(fix[1:] > a[1:] for a in affected):
            if any(s[:2] == fix[:2] and s.pack[:1] >= fix.pack[:1] for s in seen):
                out[fix.line] = max(out.get(fix.line, ((), "")), (fix.pack, r["fixedIn"]))      # two filesets can be fixed in different ones
                continue
            planned.add(r["fixedIn"])
        others.append(r)
    says = [f"fixed in {some([text for _, (_, text) in sorted(out.items())], 6)}"] if out else []
    if others:
        says.append(_offer(others, some(_in_order({_line(product, a) for r in others for a in _affected(r)}), 4) if out else ""))
    return "; ".join(says), f"; IBM's table also names {some(_in_order(planned), 4)}, which may not be out" if planned else ""


def _apars(rows: list[dict[str, str]]) -> str:
    """The APARs of a release. A row that names several has those of other releases and of later fixes among them, and then none is told."""
    named = [set(APAR.findall(r["apars"])) for r in rows]
    apars = sorted(set().union(*named))
    return f" (APAR {some(apars, 4)})" if apars and all(len(x) < 2 for x in named) else ""


def _statements(rows: list[dict[str, str]], said: dict, seen: set[Level]) -> dict[str, Rows]:
    """{CVE: rows} of one bulletin, from its rows in the table and what BULLETINS says about it."""
    rows = [_put_right(r, said) for r in rows]
    also, (on, for_cves, needs) = said.get("also", {}), said.get("needs", ([], [], ""))
    by_cve: dict[str, Rows] = defaultdict(lambda: defaultdict(set))

    def add(cve: str, status: str, detail: str, named: str, less: str = "") -> None:
        """A statement. What is less important comes last, where a long one is cut."""
        if status == "f" and cve in said.get("workaround", {}):
            status, detail, less = "w", said["workaround"][cve], ""
        elif needs and status == "f" and named in (on or [named]) and cve in (for_cves or [cve]):
            detail += f"; {needs}"
        by_cve[cve][status, clip(detail + less)].add(("IBM", named))

    releases: dict[tuple[str, str, str, str, bool], list[dict[str, str]]] = defaultdict(list)
    for r in rows:
        at, cves = _affected(r), _cves(r, said)
        systems = [s for s in ("AIX", "VIOS") if s in r["abstract"]] if "VIOS" in r["abstract"] else ["AIX"]      # the table files the packages of both under AIX
        for cve in cves:
            if at:
                releases[cve, _outlook(r), r["product"], at[-1].release, all(x.startswith(NTPV4) for x in r["filesets"].split()) and bool(r["filesets"])].append(r)
            else:
                own, sorted_out = said.get("only", {}).get(cve), bool(said.get("only"))            # with those, the versions of the row are the other CVEs' own
                room = DETAIL_LIMIT - (len(needs) + 2 if needs else 0)
                for status, detail in _package(r | own if own else r, 1 if sorted_out else len(cves), room, said.get("offer", "")):
                    for system in systems:
                        add(cve, status, detail, system)
    for (cve, status, system, release, ntpv4), about in releases.items():
        if (named := f"{system.upper()} {release}") in also:
            continue
        detail, later = {"f": _release(system, about, seen), "d": ("out of support, IBM has no fix for it", ""), "a": ("affected, and no fix is named", "")}[status]
        add(cve, status, f"NTPv4: {detail}" if ntpv4 else detail, named, later + _apars(about))
    for cve in set().union(*(_cves(r, said) for r in rows)):
        for named, detail in also.items():
            add(cve, "f", detail, named)
    return by_cve


def ibm_aix(feed: dict, local: Path | None) -> Iterator[tuple[str, str, str, dict[str, Rows]]]:
    text = local.read_text(encoding="utf-8", errors="replace") if local else fetch.get_text(feed["base"], timeout=180)
    head, _, *lines = csv.reader(io.StringIO(text))                  # the second line has the format's version and the table's date
    table = [{column: " ".join(cell.split()) for column, cell in zip(head, line)} for line in lines if len(line) == len(head)]
    drift.filled(table, COLUMNS)
    seen = {a for r in table for a in _affected(r)}                  # levels that are out: they can lack a fix
    bulletins: dict[str, list[dict[str, str]]] = defaultdict(list)
    for r in table:
        if r["type"] == "sec" and r["bulletinUrl"].startswith("http"):
            if really := BULLETINS.get(_file(r), {}).get("really"):
                r["bulletinUrl"] = urljoin(r["bulletinUrl"], really)
            bulletins[re.sub(r"^http://(?=aix\.software\.ibm\.com/)", "https://", r["bulletinUrl"])].append(r)
    for url, rows in bulletins.items():
        said, newest = BULLETINS.get(_file(rows[0]), {}), max(map(_day, rows))
        by_cve = _statements(rows, said, seen)
        if said and newest > (read := said.get("read", READ_ON)):
            by_cve = worse_of(by_cve, _statements(rows, {}, seen))
            feed.get("look", []).append(f"IBM has changed {_file(rows[0])}, which was read by hand on {read}. Until somebody reads it again, the worse of two answers counts (BULLETINS in aix.py)")
        date = said.get("date") or newest
        yield url, f"{date[:4]}-{date[4:6]}-{date[6:]}" if len(date) == 8 else "", rows[0]["abstract"], by_cve
