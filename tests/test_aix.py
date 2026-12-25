"""IBM's table of security fixes for AIX and VIOS. The rows here are made up, in the forms that IBM's have."""

import csv
import re

import pytest

from xenolith import identity
from xenolith.statements import aix, tables

HEAD = "type,product,versions,abstract,apars,fixedIn,ifixes,bulletinUrl,filesets,issued,updated,siblings,download,cvss,reboot".split(",")
SITE = "https://aix.software.ibm.com/aix/efixes/security/"
FIX = "IJ10001m1a.260101.epkg.Z"


def _row(versions: str, fixed: str = "See Bulletin", *, product: str = "aix", apars: str = "IJ10001 / CVE-2026-1001", ifixes: str = FIX, bulletin: str = SITE + "libc_advisory.asc",
         filesets: str = "bos.rte.libc:7.2.5.0-7.2.5.3", cvss: str = "CVE-2026-1001:7.5", kind: str = "sec", issued: str = "20260105", updated: str = " ",
         abstract: str = "A flaw in libc affects AIX", download: str = "See Bulletin") -> dict:
    return dict(zip(HEAD, (kind, product, versions, abstract, apars, fixed, ifixes, bulletin, filesets, issued, updated, "", download, cvss, "no")))


def _read(tmp_path, *rows: dict, look: list[str] | None = None) -> list:
    path = tmp_path / "table.csv"
    with path.open("w", newline="", encoding="utf-8") as f:
        out = csv.writer(f)
        out.writerows([HEAD, ["0.8.14", "2026.12.22"], *(list(r.values()) for r in rows)])
    return list(tables.READERS["ibm_aix"]({} if look is None else {"look": look}, path))


def _said(tmp_path, *rows: dict, cve: str = "CVE-2026-1001", **more) -> dict[str, tuple[str, str]]:
    """{product: (status, detail)} from the only bulletin."""
    ((_, _, _, by_cve),) = _read(tmp_path, *rows, **more)
    assert all(supplier == "IBM" for products in by_cve[cve].values() for supplier, _ in products)
    return {product: row for row, products in by_cve[cve].items() for _, product in products}


def test_a_column_that_is_empty_in_every_row_stops_the_reading(tmp_path):
    """Without the column of fix levels, "out of support" would become "fix released"."""
    full = _row("7200-05-01", "7200-05-04", updated="20260110")
    assert set(aix.COLUMNS) < set(HEAD) and all(full[c].strip() for c in aix.COLUMNS)
    for column in aix.COLUMNS:
        with pytest.raises(LookupError, match=f"none of its 1000 entries has anything in {column}$"):
            _read(tmp_path, *[full | {column: " "}] * 1000)
    _read(tmp_path, *[full | {column: " "}] * 999, full)


# ---------------------------------------------------------------- levels

@pytest.mark.parametrize("text, release, line, pack", [
    ("7300-02-05", "7.3", 2, (5,)), (" 7200-05-03-2148 ", "7.2", 5, (3, 2148)), ("7.2.5.03-2135", "7.2", 5, (3, 2135)), (": 7100-01-02", "7.1", 1, (2,)), ("3.1.2.40", "3.1", 2, (40,))])
def test_a_level_is_a_release_a_technology_level_and_a_service_pack(text, release, line, pack):
    assert aix.level(text) == (release, line, pack)


def test_what_isnt_a_level():
    assert not any(map(aix.level, ("OpenSSH", "See Bulletin", "next TL", "6100-09", "Openssl-1.0.1.503", "")))


OUT = [_row("7200-05-04 :: 7200-05-05", kind="hiper", apars="IJ1"), _row("3.1.2.40", kind="hiper", apars="IJ1", product="vios")]      # later packs than some that have a fix


def test_a_fix_level_that_is_out_is_named(tmp_path):
    said = _said(tmp_path, *OUT, _row("7200-05-01 :: 7200-05-02 :: 7200-05-03", "7200-05-04"), _row("7200-05-02", "7200-05-04", apars="IJ10002 / CVE-2026-1001"),
                 _row("3.1.2.10 :: 3.1.2.21", "3.1.2.30", product="vios"))
    assert said == {"AIX 7.2": ("f", "fixed in 7200-05-04 (APAR IJ10001, IJ10002)"), "VIOS 3.1": ("f", "fixed in 3.1.2.30 (APAR IJ10001)")}


def test_a_row_with_several_apars_has_those_of_other_releases_among_them(tmp_path):
    several = _row("7200-05-01", "7200-05-04", apars="IJ10001 / IJ10002 / CVE-2026-1001")
    assert _said(tmp_path, *OUT, several, _row("7200-05-02", "7200-05-04")) == {"AIX 7.2": ("f", "fixed in 7200-05-04")}


def test_a_planned_fix_level_is_not_a_fix(tmp_path):
    """The interim fix is what there is until the level is out."""
    said = _said(tmp_path, *OUT, _row("7200-05-04 :: 7200-05-05", "7200-05-06"), _row("7300-04-00", "7300-04-03", ifixes="See Bulletin"))
    assert said == {"AIX 7.2": ("f", "interim fix available; IBM's table also names 7200-05-06, which may not be out (APAR IJ10001)"),
                    "AIX 7.3": ("f", "fix in the bulletin; IBM's table also names 7300-04-03, which may not be out (APAR IJ10001)")}


@pytest.mark.parametrize("fixed", ["7200-05-02",      # is affected itself
                                   "7200-05-01", "7200-04-09", "7100-05-09", "7300-01-01", "3.1.2.40", "next TL", "7200-05"])
def test_a_fix_level_that_cant_be_right_is_left_out(tmp_path, fixed):
    out = _row("7200-05-09 :: 7200-04-09 :: 7100-05-09 :: 7300-01-01", kind="hiper")
    assert _said(tmp_path, out, _row("7200-05-01 :: 7200-05-02", fixed)) == {"AIX 7.2": ("f", "interim fix available (APAR IJ10001)")}


def test_technology_levels_of_one_release_share_a_row(tmp_path):
    said = _said(tmp_path, *OUT, _row("7200-04-01", "7200-04-02"), _row("7200-04-02", kind="hiper"), _row("7200-03-01 :: 7200-03-02", "next TL"),
                 _row("7200-05-01", "7200-05-02", filesets="bos.mp64:7.2.5.0"), _row("7200-05-01", "7200-05-04"))
    assert said["AIX 7.2"] == ("f", "fixed in 7200-04-02, 7200-05-04; interim fix for 7200-03 (APAR IJ10001)")      # the pack that has the fix for every fileset


@pytest.mark.parametrize("columns", [{"fixed": "Out of Support"}, {"download": "Out of Support"}])
def test_a_release_out_of_support_gets_no_fix(tmp_path, columns):
    """The files in such a row are those of the VIOS release that is built on it."""
    assert _said(tmp_path, _row("6100-09-12", **columns)) == {"AIX 6.1": ("d", "out of support, IBM has no fix for it (APAR IJ10001)")}


@pytest.mark.parametrize("ifixes", ["", " ", "n/a", "null", "DEPRECATED::IJ10001s1a.epkg.Z"])
def test_a_row_without_a_level_or_a_file_names_no_fix(tmp_path, ifixes):
    assert _said(tmp_path, _row("6100-09-12", ifixes=ifixes)) == {"AIX 6.1": ("a", "affected, and no fix is named (APAR IJ10001)")}


def test_ntp_4_has_fixes_of_its_own(tmp_path):
    """AIX offers it beside the NTP 3 of the system, which has its fix in a service pack."""
    base, four = "bos.net.tcp.client:6.1.9.0-6.1.9.30", "ntp.rte:7.4.2.8100-7.4.2.8110"
    ((_, _, _, by_cve),) = _read(tmp_path, *OUT, _row("7200-05-01", "7200-05-04", filesets=base), _row("7200-04-01 :: 7200-05-01", apars="IJ10002 / CVE-2026-1001", filesets=four))
    assert dict(by_cve["CVE-2026-1001"]) == {("f", "fixed in 7200-05-04 (APAR IJ10001)"): {("IBM", "AIX 7.2")}, ("f", "NTPv4: interim fix available (APAR IJ10002)"): {("IBM", "AIX 7.2")}}
    assert _said(tmp_path, *OUT, _row("7200-05-01", "7200-05-04", filesets=f"{base} {four}")) == {"AIX 7.2": ("f", "fixed in 7200-05-04 (APAR IJ10001)")}


def test_the_releases_share_the_page_of_their_product():
    assert identity.product_key("IBM", "AIX 7.2") == identity.product_key("IBM", "AIX") + "-7-2"
    assert identity.product_key("IBM", "VIOS 3.1") == identity.product_key("IBM", "PowerVM VIOS") + "-3-1"


# ---------------------------------------------------------------- packages with versions of their own

@pytest.mark.parametrize("package, filesets, ifixes, detail", [
    ("OpenSSH", "openssh.base.client:9.2.112.0-9.7.3013.1000 openssh.base.server:9.2.112.0-9.7.3013.1000 openssh.base.client:9.9.3015.1000-9.9.3015.1000", "61985sa.251128.epkg.Z",
     "OpenSSH 9.2.112.0-9.7.3013.1000, 9.9.3015.1000; interim fix available"),
    ("Java", "Java8:<8.0.0.815 Java7.jre:<7.0.0.705", "See Bulletin", "Java SDK <7.0.0.705, <8.0.0.815; fix in the bulletin"),
    ("Python39", "python3.9.base:3.9.0.0-3.9.24.0", "python-3.11.16.0.tar.Z", "Python 3.9.0.0-3.9.24.0; fixed in 3.11.16.0"),
    ("Openssh", "openssh.base:4.0.0.5200-6.0.0.6106", "OpenSSH_6.0.0.6107.tar.Z DEPRECATED::6201_mfix", "OpenSSH 4.0.0.5200-6.0.0.6106; fixed in 6.0.0.6107"),
    ("zlib :: zlibNX", "rpm.rte:4.9.1.3-4.15.1.1005 zlibNX.rte:7.3.0.0", "rpm.rte.4.15.1.1006 IJ41754s4a.220829.epkg.Z",
     "zlib, zlibNX filesets 4.9.1.3-4.15.1.1005, 7.3.0.0; fixed in 4.15.1.1006; interim fix for zlibNX"),
    # the number of BIND 9.18.28 for AIX 7.3, PostgreSQL's by the VIOS release that has it, and tmux 3.5 beside NTP
    ("BIND", "bind.rte:7.3.918.0-7.3.918.2800", "See Bulletin", "BIND filesets 7.3.918.0-7.3.918.2800; fix in the bulletin"),
    ("PostgreSQL", "ios.database.rte:7.3.4.0", "See Bulletin", "PostgreSQL filesets 7.3.4.0; fix in the bulletin"),
    ("NTP :: tmux", "ntp.rte:7.4.2.8100-7.4.2.8172 tmux.rte:3.5.1.0", "See Bulletin", "NTP, tmux filesets 3.5.1.0, 7.4.2.8100-7.4.2.8172; fix in the bulletin"),
    ("GSKit", "Idsldap.*:6.0:6.1", "See advisory", "GSKit 6.0, 6.1; fix in the bulletin"),
    ("openssl", "openssl.base:1.0.2.500-1.0.2.1200 openssl.base:20.13.102.1000", "openssl-1.0.2.1300.tar.Z openssl-fips-20.13.102.1300.tar.Z",
     "OpenSSL 1.0.2.500-1.0.2.1200, 20.13.102.1000; fixed in 1.0.2.1300, 20.13.102.1300"),
    ("Tivoli Directory Server", "", "", "Tivoli Directory Server; fix in the bulletin"),
])
def test_a_package_has_versions_of_its_own(tmp_path, package, filesets, ifixes, detail):
    assert _said(tmp_path, _row(package, filesets=filesets, ifixes=ifixes)) == {"AIX": ("f", detail)}


def test_the_versions_are_those_of_all_cves_of_the_row_together(tmp_path):
    """openssl_advisory12: CVE-2015-0206 is in 1.0.1.500-1.0.1.513 only, and the row has the versions of the bulletin's seven others too."""
    both = _row("openssl", filesets="openssl.base:0.9.8.401-0.9.8.2504 openssl.base:1.0.1.500-1.0.1.513", apars="CVE-2026-1001 / CVE-2026-1002", cvss="")
    assert _said(tmp_path, both) == {"AIX": ("f", "OpenSSL 0.9.8.401-0.9.8.2504, 1.0.1.500-1.0.1.513 (for 2 CVEs together); interim fix available")}


@pytest.mark.parametrize("abstract, systems", [("Python is affected", ["AIX"]), ("Multiple vulnerabilities in PostgreSQL affect PowerVM VIOS", ["VIOS"]), ("AIX/VIOS is vulnerable due to Perl", ["AIX", "VIOS"])])
def test_the_table_files_packages_of_vios_under_aix(tmp_path, abstract, systems):
    assert sorted(_said(tmp_path, _row("Perl", abstract=abstract))) == systems


def test_python_3_9_gets_no_more_fixes(tmp_path):
    """IBM's bulletins since python_advisory18 list it as affected, fix 3.11 and say so in a note."""
    ((_, _, _, by_cve),) = _read(tmp_path, _row("Python", filesets="python3.9.base:3.9.0.0-3.9.24.0 python3.11.base:3.11.0.0-3.11.16.0", ifixes="python-3.11.17.0.tar.Z", issued="20261021"))
    assert by_cve["CVE-2026-1001"].keys() == {("d", "Python 3.9.0.0-3.9.24.0; out of support, IBM advises Python 3.11"), ("f", "Python 3.11.0.0-3.11.16.0; fixed in 3.11.17.0")}


def test_openssh_below_9_9_gets_no_more_fixes(tmp_path):
    """IBM says so since openssh_advisory20. A range that ends in a version with support can have a fix."""
    def said(issued: str, *versions: str) -> set:
        row = _row("OpenSSH", filesets=" ".join(f"openssh.base.client:{v} openssh.base.server:{v}" for v in versions), issued=issued)
        ((_, _, _, by_cve),) = _read(tmp_path, row)
        return set(by_cve["CVE-2026-1001"])
    old, new = "9.2.112.0-9.7.3013.1000", "9.9.3015.1000-9.9.3015.2000"
    assert said("20260106", old, new) == {("d", f"OpenSSH {old}; out of support, IBM advises OpenSSH 9.9"), ("f", f"OpenSSH {new}; interim fix available")}
    assert said("20251001", old, new) == {("f", f"OpenSSH {old}, {new}; interim fix available")}
    assert said("20260911", "9.2.112.0-9.9.3015.2000") == {("f", "OpenSSH 9.2.112.0-9.9.3015.2000; interim fix available")}


# ---------------------------------------------------------------- CVE IDs and bulletins

@pytest.mark.parametrize("bulletin, apars, cvss, cves", [
    ("x.asc", "IJ10001 / CVE-2026-1001 / CVE-2026-1002", "CVE-2026-1001:5.0 / CVE-2026-1002:7.5", ["CVE-2026-1001", "CVE-2026-1002"]),
    ("x.asc", "IJ10001 / CVE-2026-1001", "CVE-2026-1001:5.0 / CVE-2026-1002:7.5", ["CVE-2026-1001", "CVE-2026-1002"]),                # one column forgot it
    ("x.asc", "IJ10001 / CVE-2026-1001 / CVE-2026-1009", "CVE-2026-1001:5.0 / CVE-2026-1002:7.5", ["CVE-2026-1001"]),                 # one of the two is wrong
    ("ntp_advisory2.asc", "CVE-2013-5211 / CVE-2014-9294", "CVE-2014-9293:5.0 / CVE-2014-9294:5.0", ["CVE-2014-9293", "CVE-2014-9294"]),
    ("x.asc", "CVE-2016-2177 / CVE-2016-2016-6306", "CVE-2016-2177:5.9", ["CVE-2016-2177"]),
    ("java_oct2016_advisory.asc", "CVE-2016-5582 / CVE-2016-5568", "CVE-2016-5582:9.6 / CVE-2016-5568:9.6", ["CVE-2016-5568"]),       # IBM: "does NOT impact AIX"
])
def test_the_two_columns_with_cve_ids_can_disagree(tmp_path, bulletin, apars, cvss, cves):
    ((_, _, _, by_cve),) = _read(tmp_path, _row("OpenSSL", apars=apars, cvss=cvss, bulletin=SITE + bulletin))
    assert sorted(by_cve) == cves


def test_a_bulletin_is_one_document_with_its_latest_date(tmp_path):
    http = _row("7200-05-01", bulletin="http://aix.software.ibm.com/aix/efixes/security/libc_advisory.asc", updated="20260310")
    ((url, date, title, by_cve),) = _read(tmp_path, _row("7300-01-01"), http, _row("7200-05-01", kind="hiper", bulletin="https://www.ibm.com/x"), _row("OpenSSH", bulletin="See advisory"))
    assert (url, date, title) == (SITE + "libc_advisory.asc", "2026-03-10", "A flaw in libc affects AIX")
    assert sorted(product for products in by_cve["CVE-2026-1001"].values() for _, product in products) == ["AIX 7.2", "AIX 7.3"]


# ---------------------------------------------------------------- what the bulletins say and the table doesn't

def test_the_right_levels_are_levels_of_the_line_they_stand_for():
    lines = [(line, right) for said in aix.BULLETINS.values() for line, right in said.get("levels", {}).items() if right]
    assert lines and all(aix._line("vios" if "." in line else "aix", aix.level(right)) == line for line, right in lines)
    assert {key for said in aix.BULLETINS.values() for key in said} <= {"ids", "more", "date", "levels", "apars", "versions", "workaround", "needs", "also", "really", "read", "only", "files", "offer"}
    assert all(aix.APAR.fullmatch(apar) for said in aix.BULLETINS.values() for apar in said.get("apars", {}).values())


def test_an_apar_from_the_bulletin_replaces_that_of_the_table(tmp_path):
    said = _said(tmp_path, _row("7100-02-05", "next TL", bulletin=SITE + "ntp_advisory3.asc"), _row("7200-05-01", bulletin=SITE + "ntp_advisory3.asc"))
    assert said == {"AIX 7.1": ("f", "interim fix available (APAR IV74262)"), "AIX 7.2": ("f", "interim fix available (APAR IJ10001)")}


def test_a_cve_and_a_date_that_the_table_has_wrong(tmp_path):
    ((_, date, _, by_cve),) = _read(tmp_path, _row("Openssl", apars="CVE-2011-4109", cvss="CVE-2011-4109:5.0", bulletin=SITE + "openssl_advisory3.asc"))
    assert (date, sorted(by_cve)) == ("2026-01-05", ["CVE-2011-4109", "CVE-2012-0050"])
    ((_, date, _, _),) = _read(tmp_path, _row("Java SDK", issued="20180416", bulletin=SITE + "java_jan2019_advisory.asc"))
    assert date == "2019-04-16"


def test_a_level_from_the_bulletin_replaces_that_of_the_table(tmp_path):
    out, bulletin = _row("7200-01-06 :: 7100-04-08", kind="hiper"), SITE + "freebsd_advisory.asc"
    said = _said(tmp_path, out, _row("7200-01-04", "7200-01-05", bulletin=bulletin), _row("7100-04-06", "7100-04-07", bulletin=bulletin), _row("7200-03-01", bulletin=bulletin))
    assert said == {"AIX 7.1": ("f", "fixed in 7100-04-08 (APAR IJ10001)"), "AIX 7.2": ("f", "fixed in 7200-01-06; interim fix for 7200-03 (APAR IJ10001)")}
    never = _row("7200-00-03", "7200-00-07", bulletin=SITE + "sendmail_advisory3.asc")
    assert _said(tmp_path, never) == {"AIX 7.2": ("f", "interim fix available (APAR IJ10001)")}


def test_versions_from_the_bulletin_replace_those_of_the_table(tmp_path):
    java = _row("Java SDK", filesets="Java8.jre:<8.0.0.706 Java7.sdk:<7.0.0.705 Java71.sdk:<7.1.0.1", ifixes="See advisory", bulletin=SITE + "java_jun2022_advisory.asc")
    assert _said(tmp_path, java) == {"AIX": ("f", "Java SDK <7.0.0.710, <7.1.0.1, <8.0.0.710; fix in the bulletin")}
    two = _row("Kerberos", filesets="krb5.server.rte:1.5.0.0-1.6.0.1", bulletin=SITE + "nas_advisory1.asc")
    assert _said(tmp_path, two) == {"AIX": ("f", "Kerberos 1.5.0.0-1.5.0.6, 1.6.0.1; interim fix available")}
    below = _row("openssl", filesets="openssl.base:0.9.8.401-0.9.8.2503 openssl.base:1.0.1.500-1.0.1.512 openssl.base:12.9.8.1100-12.9.8.2503", bulletin=SITE + "openssl_advisory11.asc")
    assert _said(tmp_path, below) == {"AIX": ("f", "OpenSSL <=0.9.8.2503, 1.0.1.500-1.0.1.512, <=12.9.8.2503; interim fix available")}


def test_a_long_list_of_versions_leaves_room_for_the_fix(tmp_path):
    filesets = " ".join(f"bind.rte:7.{n}.916.0-7.{n}.916.4800" for n in range(1, 8))
    ((status, detail),) = _said(tmp_path, _row("BIND", filesets=filesets)).values()
    assert status == "f" and detail.startswith("BIND filesets 7.1") and detail.endswith("7.4.916.0-7.4.916.4800 (+3 more); interim fix available") and len(detail) <= 160
    assert _said(tmp_path, _row("BIND", filesets=" ".join(f"bind.rte:7.{n}.0" for n in range(1, 8))))["AIX"][1] == "BIND filesets 7.1.0, 7.2.0, 7.3.0, 7.4.0, 7.5.0, 7.6.0, 7.7.0; interim fix available"


def test_a_cve_that_isnt_in_all_of_the_versions_gets_its_own(tmp_path):
    """The table has one list of versions for the CVEs of a bulletin, which says that this one is in OpenSSL 1.1.1 alone."""
    filesets = "openssl.base:1.0.2.500-1.0.2.2104 openssl.base:1.1.1.0-1.1.1.1201 openssl.base:1.1.2.0-1.1.2.1201"
    row = _row("OpenSSL", filesets=filesets, apars="CVE-2022-1292 / CVE-2022-2097", cvss="", bulletin=SITE + "openssl_advisory36.asc")
    assert _said(tmp_path, row, cve="CVE-2022-2097") == {"AIX": ("f", "OpenSSL 1.1.1.0-1.1.1.1201, 1.1.2.0-1.1.2.1201; interim fix available")}
    assert _said(tmp_path, row, cve="CVE-2022-1292") == {"AIX": ("f", "OpenSSL 1.0.2.500-1.0.2.2104, 1.1.1.0-1.1.1.1201, 1.1.2.0-1.1.2.1201; interim fix available")}
    # where nobody has sorted a bulletin's CVEs out, the versions are said to be those of all together
    elsewhere = _said(tmp_path, row | {"bulletinUrl": SITE + "openssl_advisory39.asc"}, cve="CVE-2022-2097")["AIX"][1]
    assert elsewhere == "OpenSSL 1.0.2.500-1.0.2.2104, 1.1.1.0-1.1.1.1201, 1.1.2.0-1.1.2.1201 (for 2 CVEs together); interim fix available"
    ntp = _row("NTPv4 :: tmux", filesets="ntp.rte:7.4.2.8100-7.4.2.8172 tmux.rte:3.5.1.0", apars="CVE-2026-63379 / CVE-2026-63381", cvss="", bulletin=SITE + "ntp_tmux_advisory15.asc")
    assert "tmux" in _said(tmp_path, ntp, cve="CVE-2026-63381")["AIX"][1] and "tmux" not in _said(tmp_path, ntp, cve="CVE-2026-63379")["AIX"][1]


def test_the_fix_of_another_line_is_none_for_a_cve_that_only_one_has(tmp_path):
    """CVE-2014-0198 is in OpenSSL 1.0.1 alone, and the bulletin has fixes for 0.9.8 too."""
    row = _row("Openssl", filesets="openssl.base:1.0.1.500-1.0.1.510 openssl.base:0.9.8.401-0.9.8.2501", ifixes="openssl-1.0.1.511.tar.Z openssl-0.9.8.2502.tar.Z",
               apars="CVE-2014-0198 / CVE-2014-0221", cvss="", bulletin=SITE + "openssl_advisory9.asc")
    assert _said(tmp_path, row, cve="CVE-2014-0198") == {"AIX": ("f", "OpenSSL 1.0.1.500-1.0.1.510; fixed in 1.0.1.511")}
    assert _said(tmp_path, row, cve="CVE-2014-0221") == {"AIX": ("f", "OpenSSL 0.9.8.401-0.9.8.2501, 1.0.1.500-1.0.1.510; fixed in 0.9.8.2502, 1.0.1.511")}


def test_the_interim_fix_of_the_system_is_none_for_the_package_beside_it(tmp_path):
    """The table names the interim fix for bos.net.tcp.bind under bind.rte too, for which the bulletin has "a new fileset that is available for download"."""
    row = _row("BIND", filesets="bind.rte:7.3.916.0-7.3.916.2600", ifixes="IJ49093s7.231109.epkg.Z")
    assert _said(tmp_path, row | {"bulletinUrl": SITE + "bind_advisory25.asc"}) == {
        "AIX": ("f", "BIND filesets 7.3.916.0-7.3.916.2600; fixed in a newer fileset, which the bulletin links")}
    assert _said(tmp_path, row | {"bulletinUrl": SITE + "bind_advisory26.asc"})["AIX"][1].endswith("; interim fix available")


def test_the_versions_of_a_cves_own_are_columns_of_the_table():
    own = [(cve, row) for said in aix.BULLETINS.values() for cve, row in said.get("only", {}).items()]
    assert len(own) >= 25 and all(aix.CVE_ID.fullmatch(cve) and set(row) <= {"versions", "filesets"} for cve, row in own)
    assert all(re.fullmatch(r"[a-z0-9.]+(:\d+(\.\d+){3}(-\d+(\.\d+){3})?)+", x) for _, row in own for x in row["filesets"].split())


def test_a_fix_that_the_table_leaves_out(tmp_path):
    """The same bulletin has a file for the FIPS edition, whose numbers begin with 12."""
    row = _row("OpenSSL", filesets="openssl.base:0.9.8.0-0.9.8.2400 openssl.base:12.9.8.0-12.9.8.2400", ifixes="openssl-0.9.8.2500.tar.Z", bulletin=SITE + "openssl_advisory5.asc")
    assert _said(tmp_path, row) == {"AIX": ("f", "OpenSSL 0.9.8.0-0.9.8.2400, 12.9.8.0-12.9.8.2400; fixed in 0.9.8.2500, 12.9.8.2500")}


def test_a_cve_with_only_a_workaround_isnt_fixed(tmp_path):
    ntp = _row("7200-05-01", "7200-05-04", apars="IJ1 / CVE-2015-8139 / CVE-2015-7973", cvss="", bulletin=SITE + "ntp_advisory6.asc")
    assert _said(tmp_path, *OUT, ntp, cve="CVE-2015-8139")["AIX 7.2"][0] == "w" and _said(tmp_path, *OUT, ntp, cve="CVE-2015-7973")["AIX 7.2"][0] == "f"


def test_a_fix_that_isnt_enough_alone_says_so(tmp_path):
    postgres = _row("4.1.1.20", "4.1.1.30", product="vios", apars="IJ10001 / CVE-2026-2003 / CVE-2026-1001", cvss="", bulletin=SITE + "aix_vios_advisory.asc")
    out = _row("4.1.1.30", kind="hiper", product="vios")
    assert _said(tmp_path, out, postgres) == {"VIOS 4.1": ("f", "fixed in 4.1.1.30 (APAR IJ10001)")}
    assert _said(tmp_path, out, postgres, cve="CVE-2026-2003") == {
        "VIOS 4.1": ("f", "fixed in 4.1.1.30; 4.1.0 and 4.1.1 also need the bulletin's steps to move to PostgreSQL 15 (APAR IJ10001)")}
    spectre = SITE + "spectre_meltdown_advisory.asc"
    said = _said(tmp_path, _row("7200-01-02", bulletin=spectre), _row("5300-12-09", ifixes="", bulletin=spectre))
    assert said == {"AIX 7.2": ("f", "interim fix available; works only once the Power firmware fix is in too (APAR IJ10001)"), "AIX 5.3": ("a", "affected, and no fix is named (APAR IJ10001)")}


def test_what_a_fix_needs_can_be_about_the_package_alone(tmp_path):
    """The bulletin on RC4 has fixes for Java 5 and 6 and for AIX itself, and only a workaround for Java 7."""
    rc4 = SITE + "rc4_advisory.asc"
    said = _said(tmp_path, _row("GSKit & IBM SDK for Java & IBM SDK for Node.js", filesets="Java7:<=7.0.0.195 Node.js:<1.1.0.13", ifixes="See advisory", bulletin=rc4),
                 _row("7200-05-01", "7200-05-04", bulletin=rc4), *OUT)
    assert said == {"AIX": ("f", "GSKit, Java SDK, Node.js <=1.1.0.13, <=7.0.0.195; fix in the bulletin; for Java 7 a workaround only (disable RC4)"),
                    "AIX 7.2": ("f", "fixed in 7200-05-04 (APAR IJ10001)")}


def test_a_release_that_the_table_leaves_out(tmp_path):
    said = _said(tmp_path, *OUT, _row("7200-05-01", "7200-05-04", bulletin=SITE + "ntp_advisory8.asc"))
    assert said == {"AIX 7.2": ("f", "fixed in 7200-05-04 (APAR IJ10001)"), "VIOS 2.2": ("f", "interim fix for 2.2.4 (APAR IV91803)")}


def test_a_release_that_the_table_tells_only_a_part_of(tmp_path):
    said = _said(tmp_path, _row("6100-07-05", "6100-07-07", bulletin=SITE + "fuser_advisory.asc"), _row("6100-07-07", kind="hiper"))
    assert said == {"AIX 6.1": ("f", "fixed in 6100-06-11, 6100-07-07, 6100-08-02 (APAR IV28151, IV28749, IV29289)"),
                    "AIX 7.1": ("f", "fixed in 7100-00-09, 7100-01-07, 7100-02-02 (APAR IV28754, IV28756, IV29207)"), "VIOS 2.2": ("f", "interim fix for 2.2.1 (APAR IV28749)")}


def test_a_bulletin_with_news_since_it_was_read_is_one_for_a_person(tmp_path, monkeypatch):
    """Until somebody has read it again, the worse of two answers counts: what was read there, and what the table says without it."""
    cve, look = "CVE-2015-8139", []
    row = lambda **more: _row("7200-05-01", "7200-05-04", apars=f"IJ10001 / {cve}", cvss="", bulletin=SITE + "ntp_advisory6.asc", **more)
    said = lambda *rows, **more: _said(tmp_path, *OUT, *rows, cve=cve, look=look, **more)["AIX 7.2"]
    assert said(row(updated="20261225"))[0] == "w" and not look                       # the bulletin has a workaround only, and the table a fix level
    assert said(row(updated="20261225"), row(updated="20261226"))[0] == "w"
    assert look == ["IBM has changed ntp_advisory6.asc, which was read by hand on 20261225. Until somebody reads it again, the worse of two answers counts (BULLETINS in aix.py)"]
    monkeypatch.setitem(aix.BULLETINS, "ntp_advisory6.asc", aix.BULLETINS["ntp_advisory6.asc"] | {"read": "20261226"})
    look.clear()
    assert said(row(updated="20261226"))[0] == "w" and not look
    # "interim fix for 2.2.6", says the entry
    ended = lambda day: _said(tmp_path, _row("2.2.6.10", product="vios", ifixes="See Bulletin", download="Out of support", updated=day, bulletin=SITE + "bind_advisory16.asc"))
    assert ended("20261225")["VIOS 2.2"][0] == "f" and ended("20261226") == {"VIOS 2.2": ("d", "out of support, IBM has no fix for it (APAR IJ10001)")}
    # A CVE that the entry corrects doesn't come back as fixed.
    ((_, _, _, by_cve),) = _read(tmp_path, *OUT, _row("7200-05-01", "7200-05-04", apars="IJ10001 / CVE-2013-5211", cvss="", bulletin=SITE + "ntp_advisory2.asc", updated="20261226"))
    assert set(by_cve) == {"CVE-2014-9293"}


def test_a_row_that_links_another_bulletin(tmp_path):
    cve = "CVE-2015-4000"
    rows = [_row("2.2.3.50", "2.2.3.60", product="vios", apars=cve, cvss="", bulletin=SITE + "sendmail_advisory.asc"), _row("7100-03-05", apars=cve, cvss="", bulletin=SITE + "sendmail_advisory2.asc")]
    ((url, _, _, by_cve),) = _read(tmp_path, *rows)
    assert url == SITE + "sendmail_advisory2.asc" and {p for products in by_cve[cve].values() for _, p in products} == {"AIX 5.3", "AIX 6.1", "AIX 7.1", "VIOS 2.2"}


def test_a_line_with_other_columns_is_left_out(tmp_path):
    assert len(_read(tmp_path, _row("7200-05-01"), {"type": "sec"}, _row("7200-05-02", bulletin=SITE + "other.asc") | {"more": ""})) == 1
