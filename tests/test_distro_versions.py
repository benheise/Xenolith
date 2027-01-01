"""Distribution package versions skip the CVE range check (fixes are backported)."""

import json

import pytest

from xenolith import catalog
from xenolith.sources import notices
from xenolith.versions import is_distro_version


@pytest.mark.parametrize("v", ["2.36-9+deb12u13", "1.1.1n-0+deb11u5", "5.2.5-2.1~deb11u1", "1.1.1f-1ubuntu2.19",
                               "1.0.9-2build6", "1:10.0p1-7+deb13u4", "1.1.0-2+b7", "3.4.1+ds1-5+deb13u4",
                               "3.0.7-27.el9", "1.1.1k-12.el8_9", "2.0.31-1.amzn2023", "1.2.12-r3", "3.5.7_p0-r0", "1.11.1-6.ph5"])
def test_distro_versions(v):
    assert is_distro_version(v)


@pytest.mark.parametrize("v", ["2.17.1", "1.1.1w", "7.1.1-26", "2.0.0-rc1", "8.0.21", "9.5.26", "v7.5.0", "1.2.13",
                               "2.4.62", "1.26.0", "3.0.10", ""])
def test_upstream_versions(v):
    assert not is_distro_version(v)


def _bom(components):
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": components}).encode()


def test_extract_marks_os_packages_by_purl_and_property():
    body = _bom([
        {"type": "library", "name": "openssl", "version": "3.0.15-1", "purl": "pkg:deb/debian/openssl@3.0.15-1?distro=debian-12"},
        {"type": "library", "name": "zlib", "version": "1.3.1", "properties": [{"name": "aquasecurity:trivy:PkgType", "value": "alpine"}]},
        {"type": "library", "group": "org.apache.logging.log4j", "name": "log4j-core", "version": "2.14.1",
         "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
    ])
    comps, used, kind = notices.extract(body, "application/json", "https://example.com/sbom.cdx.json")
    marked = {c["name"]: c.get("pkg") for c in comps}
    assert kind == "sbom" and used == ["sbom"]
    assert marked == {"openssl": "distro", "zlib": "distro", "org.apache.logging.log4j:log4j-core": None}


def _inventory(tmp_path, components, evidence="vendor-sbom"):
    d = tmp_path / "notices" / "example"
    d.mkdir(parents=True)
    (d / "appliance--1-0.json").write_text(json.dumps({
        "supplier": "Example", "product": "Appliance", "version": "1.0", "url": "https://example.com/sbom.json",
        "evidence": evidence, "retrieved": "2026-12-10T00:00:00Z", "components": components}), encoding="utf-8")


def test_distro_only_copies_skip_the_check(tmp_path):
    _inventory(tmp_path, [{"name": "openssl", "version": "1.1.1n-0+deb11u5"}])
    out, _ = notices.assertions(catalog.load(), tmp_path, corrections=[])
    (a,) = [a for a in out if a["component"] == "openssl"]
    assert a["category"] == notices.DISTRO_SBOM
    assert a["component_version"] == "1.1.1n-0+deb11u5"


def test_mixed_copies_check_only_upstream_versions(tmp_path):
    _inventory(tmp_path, [{"name": "openssl", "version": "1.1.1n-0+deb11u5", "pkg": "distro"},
                          {"name": "openssl", "version": "1.1.1k"}])
    out, _ = notices.assertions(catalog.load(), tmp_path, corrections=[])
    (a,) = [a for a in out if a["component"] == "openssl"]
    assert a["category"] == "Vendor SBOM"
    assert a["component_version"] == "1.1.1k"
    assert "not range-checked: openssl 1.1.1n-0+deb11u5" in a["notes"]


def test_upstream_only_is_unchanged(tmp_path):
    _inventory(tmp_path, [{"name": "openssl", "version": "1.1.1k"}], evidence="notices-file")
    out, _ = notices.assertions(catalog.load(), tmp_path, corrections=[])
    (a,) = [a for a in out if a["component"] == "openssl"]
    assert a["category"] == "Third-party notices" and a["component_version"] == "1.1.1k"


def test_distribution_image_trusts_only_language_findings(tmp_path):
    deb = [{"name": f"pkg{i}", "version": "1-1", "found_by": "syft:dpkg-db-cataloger"} for i in range(25)]
    _inventory(tmp_path, deb + [
        {"name": "expat", "version": "2.2.0", "found_by": "xenolith-fingerprint"},        # the dpkg build, backports and all
        {"name": "org.apache.logging.log4j:log4j-core", "version": "2.14.1", "found_by": "syft:java-archive-cataloger"},
    ], evidence="binary-scan")
    out, _ = notices.assertions(catalog.load(), tmp_path, corrections=[])
    by = {a["component"]: a for a in out}
    assert by["expat"]["category"] == notices.DISTRO_SCAN
    assert by["log4j-core"]["category"] == "Binary scan" and by["log4j-core"]["component_version"] == "2.14.1"


def test_image_detection_needs_a_package_database():
    deb = [{"name": f"pkg{i}", "version": "1-1", "found_by": "syft:dpkg-db-cataloger"} for i in range(25)]
    assert notices.evidence_is_distro({"evidence": "binary-scan", "components": deb})
    assert not notices.evidence_is_distro({"evidence": "binary-scan", "components": deb[:5]})
    assert not notices.evidence_is_distro({"evidence": "notices-file", "components": deb})
