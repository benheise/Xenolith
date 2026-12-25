"""IBM's table of security fixes for AIX and VIOS. The rows here are made up, in the forms that IBM's have."""

import csv

import pytest

from xenolith import identity
from xenolith.statements import aix, tables

HEAD = "type,product,versions,abstract,apars,fixedIn,ifixes,bulletinUrl,filesets,issued,updated,siblings,download,cvss,reboot".split(",")
SITE = "https://aix.software.ibm.com/aix/efixes/security/"
FIX = "IJ10001m1a.260101.epkg.Z"


def _row(versions: str, fixed: str = "See Bulletin", *, product: str = "aix", apars: str = "IJ10001 / CVE-2026-1001", ifixes: str = FIX, bulletin: str = SITE + "libc_advisory.asc",
         filesets: str = "bos.rte.libc:7.2.5.0-7.2.5.3", cvss: str = "CVE-2026-1001:7.5", kind: str = "sec", issued: str = "20260105", updated: str = " ") -> dict:
    return dict(zip(HEAD, (kind, product, versions, "A flaw in libc affects AIX", apars, fixed, ifixes, bulletin, filesets, issued, updated, "", "See Bulletin", cvss, "no")))


def _read(tmp_path, *rows: dict) -> list:
    path = tmp_path / "table.csv"
    with path.open("w", newline="", encoding="utf-8") as f:
        out = csv.writer(f)
        out.writerows([HEAD, ["0.8.14", "2026.12.22"], *(list(r.values()) for r in rows)])
    return list(tables.READERS["ibm_aix"]({}, path))


def _said(tmp_path, *rows: dict, cve: str = "CVE-2026-1001") -> dict[str, tuple[str, str]]:
    """{product: (status, detail)} from the only bulletin."""
    ((_, _, _, by_cve),) = _read(tmp_path, *rows)
    assert all(supplier == "IBM" for products in by_cve[cve].values() for supplier, _ in products)
    return {product: row for row, products in by_cve[cve].items() for _, product in products}


# ---------------------------------------------------------------- levels

@pytest.mark.parametrize("text, release, line, pack", [
    ("7300-02-05", "7.3", 2, (5,)), (" 7200-05-03-2148 ", "7.2", 5, (3, 2148)), ("7.2.5.03-2135", "7.2", 5, (3, 2135)), (": 7100-01-02", "7.1", 1, (2,)), ("3.1.2.40", "3.1", 2, (40,))])
def test_a_level_is_a_release_a_technology_level_and_a_service_pack(text, release, line, pack):
    assert aix.level(text) == (release, line, pack)


def test_what_isnt_a_level():
    assert not any(map(aix.level, ("OpenSSH", "See Bulletin", "next TL", "6100-09", "Openssl-1.0.1.503", "")))


OUT = [_row("7200-05-04 :: 7200-05-05", kind="hiper", apars="IJ1"), _row("3.1.2.40", kind="hiper", apars="IJ1", product="vios")]      # later packs than some that have a fix


def test_a_fix_level_that_is_out_is_named(tmp_path):
    said = _said(tmp_path, *OUT, _row("7200-05-01 :: 7200-05-02 :: 7200-05-03", "7200-05-04", apars="IJ10001 / IJ10002 / CVE-2026-1001"), _row("3.1.2.10 :: 3.1.2.21", "3.1.2.30", product="vios"))
    assert said == {"AIX 7.2": ("f", "fixed in 7200-05-04 (APAR IJ10001, IJ10002)"), "VIOS 3.1": ("f", "fixed in 3.1.2.30 (APAR IJ10001)")}


def test_a_planned_fix_level_is_not_a_fix(tmp_path):
    """The interim fix is what there is until the level is out."""
    said = _said(tmp_path, *OUT, _row("7200-05-04 :: 7200-05-05", "7200-05-06"), _row("7300-04-00", "7300-04-03", ifixes="See Bulletin"))
    assert said == {"AIX 7.2": ("f", "interim fix in the bulletin; also planned for 7200-05-06 (APAR IJ10001)"), "AIX 7.3": ("f", "fix in the bulletin; also planned for 7300-04-03 (APAR IJ10001)")}


@pytest.mark.parametrize("fixed", ["7200-05-02",      # is affected itself
                                   "7200-05-01", "7200-04-09", "7100-05-09", "7300-01-01", "3.1.2.40", "next TL", "7200-05"])
def test_a_fix_level_that_cant_be_right_is_left_out(tmp_path, fixed):
    out = _row("7200-05-09 :: 7200-04-09 :: 7100-05-09 :: 7300-01-01", kind="hiper")
    assert _said(tmp_path, out, _row("7200-05-01 :: 7200-05-02", fixed)) == {"AIX 7.2": ("f", "interim fix in the bulletin (APAR IJ10001)")}


def test_technology_levels_of_one_release_share_a_row(tmp_path):
    said = _said(tmp_path, *OUT, _row("7200-04-01", "7200-04-02"), _row("7200-04-02", kind="hiper"), _row("7200-03-01 :: 7200-03-02", "next TL"),
                 _row("7200-05-01", "7200-05-02", filesets="bos.mp64:7.2.5.0"), _row("7200-05-01", "7200-05-04"))
    assert said["AIX 7.2"] == ("f", "fixed in 7200-04-02, 7200-05-04; interim fix for 7200-03 (APAR IJ10001)")      # the pack that has the fix for every fileset


def test_the_releases_share_the_page_of_their_product():
    assert identity.product_key("IBM", "AIX 7.2") == identity.product_key("IBM", "AIX") + "-7-2"
    assert identity.product_key("IBM", "VIOS 3.1") == identity.product_key("IBM", "PowerVM VIOS") + "-3-1"


# ---------------------------------------------------------------- packages with versions of their own

@pytest.mark.parametrize("package, filesets, ifixes, detail", [
    ("OpenSSH", "openssh.base.client:9.2.112.0-9.7.3013.1000 openssh.base.server:9.2.112.0-9.7.3013.1000 openssh.base.client:9.9.3015.1000-9.9.3015.1000", "61985sa.251128.epkg.Z",
     "OpenSSH 9.2.112.0-9.7.3013.1000, 9.9.3015.1000; interim fix in the bulletin"),
    ("Java", "Java8:<8.0.0.815 Java7.jre:<7.0.0.705", "See Bulletin", "Java SDK <7.0.0.705, <8.0.0.815; fix in the bulletin"),
    ("Python39", "python3.9.base:3.9.0.0-3.9.24.0", "python-3.11.16.0.tar.Z", "Python 3.9.0.0-3.9.24.0; fixed in 3.11.16.0"),
    ("Openssh", "openssh.base:4.0.0.5200-6.0.0.6106", "OpenSSH_6.0.0.6107.tar.Z DEPRECATED::6201_mfix", "OpenSSH 4.0.0.5200-6.0.0.6106; fixed in 6.0.0.6107"),
    ("zlib :: zlibNX", "rpm.rte:4.9.1.3-4.15.1.1005 zlibNX.rte:7.3.0.0", "rpm.rte.4.15.1.1006 IJ41754s4a.220829.epkg.Z", "zlib, zlibNX 4.9.1.3-4.15.1.1005, 7.3.0.0; fixed in 4.15.1.1006"),
    ("GSKit", "Idsldap.*:6.0:6.1", "See advisory", "GSKit 6.0, 6.1; fix in the bulletin"),
])
def test_a_package_has_versions_of_its_own(tmp_path, package, filesets, ifixes, detail):
    assert _said(tmp_path, _row(package, filesets=filesets, ifixes=ifixes)) == {"AIX": ("f", detail)}


# ---------------------------------------------------------------- CVE IDs and bulletins

@pytest.mark.parametrize("bulletin, apars, cvss, cves", [
    ("x.asc", "IJ10001 / CVE-2026-1001 / CVE-2026-1002", "CVE-2026-1001:5.0 / CVE-2026-1002:7.5", ["CVE-2026-1001", "CVE-2026-1002"]),
    ("x.asc", "IJ10001 / CVE-2026-1001", "CVE-2026-1001:5.0 / CVE-2026-1002:7.5", ["CVE-2026-1001", "CVE-2026-1002"]),                # one column forgot it
    ("x.asc", "IJ10001 / CVE-2026-1001 / CVE-2026-1009", "CVE-2026-1001:5.0 / CVE-2026-1002:7.5", ["CVE-2026-1001"]),                 # one of the two is wrong
    ("ntp_advisory2.asc", "CVE-2013-5211 / CVE-2014-9294", "CVE-2014-9293:5.0 / CVE-2014-9294:5.0", ["CVE-2014-9293", "CVE-2014-9294"]),
    ("x.asc", "CVE-2016-2177 / CVE-2016-2016-6306", "CVE-2016-2177:5.9", ["CVE-2016-2177"]),
])
def test_the_two_columns_with_cve_ids_can_disagree(tmp_path, bulletin, apars, cvss, cves):
    ((_, _, _, by_cve),) = _read(tmp_path, _row("OpenSSL", apars=apars, cvss=cvss, bulletin=SITE + bulletin))
    assert sorted(by_cve) == cves


def test_a_bulletin_is_one_document_with_its_latest_date(tmp_path):
    http = _row("7200-05-01", bulletin="http://aix.software.ibm.com/aix/efixes/security/libc_advisory.asc", updated="20260310")
    ((url, date, title, by_cve),) = _read(tmp_path, _row("7300-01-01"), http, _row("7200-05-01", kind="hiper", bulletin="https://www.ibm.com/x"), _row("OpenSSH", bulletin="See advisory"))
    assert (url, date, title) == (SITE + "libc_advisory.asc", "2026-03-10", "A flaw in libc affects AIX")
    assert sorted(product for products in by_cve["CVE-2026-1001"].values() for _, product in products) == ["AIX 7.2", "AIX 7.3"]
