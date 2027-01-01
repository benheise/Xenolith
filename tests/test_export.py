"""The component lists as CycloneDX and SPDX files, for tools that read SBOMs by the folder."""

import csv
import io
import json
import re
import zipfile

import pytest

from xenolith import catalog, export, libraries
from xenolith.__main__ import main
from xenolith.sources import notices

LISTED = [
    {"name": "@babel/core", "version": "7.24.0", "purl": "pkg:npm/@babel/core"},
    {"name": "@babel/core", "version": "7.24.0", "purl": "pkg:npm/@babel/core"},
    {"name": "lodash", "version": "4.17.15"},
    {"name": "OpenSSL", "version": "3.0.1"},
    {"name": "OpenSSL", "version": "1.1.1k", "pkg": "distro", "purl": "pkg:generic/openssl"},
    {"name": "zlib", "version": "1.2.11", "confidence": 0.5, "purl": "pkg:generic/zlib"},
    {"name": "Something Proprietary", "version": ""},
]


@pytest.fixture(scope="module")
def cat():
    return catalog.load()


@pytest.fixture(scope="module")
def names(cat):
    return libraries.Names(cat, catalog.CATALOG / "library_names.yaml")


@pytest.fixture
def data(tmp_path):
    for supplier, product in (("Example", "Gateway"), ("Other", "Other Hub")):
        notices.write_inventory(tmp_path / "data" / "notices" / supplier.lower() / f"{product.split()[-1].lower()}--1-0.json",
                                {"supplier": supplier, "product": product, "version": "1.0", "url": "https://example.com/notices", "retrieved": "2026-12-24", "components": LISTED})
    return tmp_path / "data"


def _doc(names, components=LISTED, corrections=(), **more):
    return export.read({"supplier": "Example", "product": "Gateway", "version": "1.0", "url": "https://example.com/notices", "retrieved": "2026-12-24",
                        "components": components, **more}, names, list(corrections))


def test_only_what_the_census_would_compare_has_an_identifier(names):
    got = [(p["name"], p.get("purl") or p.get("cpe"), p.get("guess")) for p in _doc(names)["parts"]]
    assert got == [
        ("@babel/core", "pkg:npm/%40babel/core@7.24.0", False),        # twice on the list, once here
        ("lodash", "pkg:npm/lodash@4.17.15", True),
        ("OpenSSL", "cpe:2.3:a:openssl:openssl:3.0.1:*:*:*:*:*:*:*", True),
        ("OpenSSL", None, None), ("zlib", None, None), ("Something Proprietary", None, None)]


def test_an_entry_known_to_be_wrong_is_listed_and_says_so(names):
    rule = {"supplier": "Example", "_product": re.compile("Gateway"), "_name": re.compile("lodash"), "_version": re.compile(r"4\.17\.15"), "reason": "a stale entry"}
    bom = export.cyclonedx(_doc(names, corrections=[rule]))
    entry = next(c for c in bom["components"] if c["name"] == "lodash")
    assert "purl" not in entry and entry["properties"] == [{"name": "xenolith:set-aside", "value": "a stale entry"}]


def test_a_distribution_s_list_gets_no_cpe(names):
    """A list with a distribution's base packages that doesn't say which they are: its OpenSSL may be patched."""
    parts = _doc(names, [{"name": "rpm-libs", "version": "4.16.1"}, {"name": "OpenSSL", "version": "3.0.1"}])["parts"]
    assert not any(p.get("cpe") for p in parts)


def test_what_makes_a_reader_refuse_the_whole_file(names):
    """Seen with GUAC 1.1.0: a package URL of a type it doesn't know, a control character, a name that ends in a slash."""
    doc = _doc(names, [{"name": "nginx", "version": "1.29.1-0", "purl": "pkg:bitnami/nginx"}, {"name": "go exporters/otlp/", "version": "v1.21.0"},
                       {"name": "and the Modifications", "version": "1.3. Covered Software\x00 means"},
                       {"name": "OF SUCH DAMAGE BSD", "version": "3-clause License Packages that use this license: (css-what v5.0.1, CSSselect v4.1.3) and some more"},
                       {"name": "JBoss IIOP Client", "version": "1.0 JBoss Java Authentication SPI for Containers 1.1 API 1.0.0.Final"}])
    assert [p["name"] for p in doc["parts"]] == ["nginx", "go exporters/otlp", "JBoss IIOP Client"] and doc["left_out"] == 2
    bom = export.cyclonedx(doc)
    assert "purl" not in bom["components"][0] and bom["components"][0]["properties"] == [{"name": "xenolith:purl", "value": "pkg:bitnami/nginx@1.29.1-0"}]
    assert any(p["name"] == "xenolith:left-out" and p["value"].startswith("2 ") for p in bom["metadata"]["properties"])


@pytest.mark.parametrize("kind,path,version,expected", [
    ("npm", "@scope/name", "1.0", "pkg:npm/%40scope/name@1.0"),
    ("pypi", "Psycopg2_Binary", "2.9", "pkg:pypi/psycopg2-binary@2.9"),
    ("maven", "org.example/Java 6 Plug-in", "1.0+b1", "pkg:maven/org.example/Java%206%20Plug-in@1.0%2Bb1"),
    ("generic", "zlib", "", "pkg:generic/zlib"),
])
def test_package_urls(kind, path, version, expected):
    assert export.package_url(kind, path, version) == expected


def test_cpe_names_escape_what_cpe_reserves():
    assert export.cpe_name("apache:http_server", "2.4.1+b:2") == r"cpe:2.3:a:apache:http_server:2.4.1\+b\:2:*:*:*:*:*:*:*"


def test_cyclonedx(names):
    bom = export.cyclonedx(_doc(names, evidence="binary-scan", artifact="gateway.iso", artifact_sha256="ab" * 32))
    refs = [c["bom-ref"] for c in bom["components"]]
    assert len(refs) == len(set(refs)) == 6 and bom["dependencies"] == [{"ref": "product", "dependsOn": refs}]
    product, said = bom["metadata"]["component"], {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    assert (product["name"], product["version"], product["supplier"]["name"]) == ("Example Gateway", "1.0", "Example")
    assert product["hashes"] == [{"alg": "SHA-256", "content": "ab" * 32}]
    assert said["xenolith:evidence"] == "binary-scan" and said["xenolith:source"] == "https://example.com/notices" and "Not issued by the vendor" in said["xenolith:notice"]
    assert "version" not in bom["components"][-1] and "vulnerabilities" not in bom


def test_spdx(names):
    doc = export.spdx(_doc(names))
    ids = [p["SPDXID"] for p in doc["packages"]]
    assert len(ids) == len(set(ids)) == 7 and all(re.fullmatch(r"SPDXRef-[A-Za-z0-9.-]+", i) for i in ids)
    assert {(r["spdxElementId"], r["relationshipType"], r["relatedSpdxElement"]) for r in doc["relationships"]} == {
        ("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-Product"), *(("SPDXRef-Product", "CONTAINS", i) for i in ids[1:])}
    refs = [r["referenceType"] for p in doc["packages"] for r in p.get("externalRefs", [])]
    assert refs == ["purl", "purl", "cpe23Type"] and "DATA_LICENSE.md" in doc["comment"]


def test_the_same_data_gives_the_same_archives(data, cat, tmp_path):
    """And other data another serial number."""
    out = [tmp_path / "a", tmp_path / "b"]
    for folder in out:
        folder.mkdir()
        assert {f: n["files"] for f, n in export.write_zips(data, cat, folder).items()} == {"cyclonedx": 2, "spdx": 2}
    for name in ("xenolith-cyclonedx.zip", "xenolith-spdx.zip"):
        assert (out[0] / name).read_bytes() == (out[1] / name).read_bytes()
    with zipfile.ZipFile(out[0] / "xenolith-cyclonedx.zip") as z:
        rows = list(csv.DictReader(io.StringIO(z.read("index.csv").decode())))
        boms = [json.loads(z.read(r["file"])) for r in rows]
    assert [(r["project"], r["components"], r["identified"]) for r in rows] == [("Example Gateway", "6", "3"), ("Other Hub", "6", "3")]
    assert len({b["serialNumber"] for b in boms}) == 2


def test_two_lists_of_one_product_and_version_stay_apart(data, cat):
    """Dependency-Track replaces a project's list with the next one of that name and version."""
    twin = json.loads((data / "notices" / "example" / "gateway--1-0.json").read_text())
    notices.write_inventory(data / "notices" / "example" / "gateway--1-0--b.json", {**twin, "url": "https://example.com/other"})
    projects = [doc["project"] for _, doc in export.documents(data, cat)]
    assert len(projects) == len(set(projects)) == 3


def test_the_stored_lists_can_all_be_written(cat):
    """Every list of the census: a name that no project shares, and identifiers in a shape that other tools take."""
    purl, cpe = re.compile(r"pkg:[a-z0-9.+-]+(/[\w.%:~+-]+)+(@[\w.%:~+-]+)?", re.A), re.compile(r"cpe:2\.3:a:([\w.-]|\\.)+:([\w.-]|\\.)+:([\w.-]|\\.|\*)+(:\*){7}", re.A)
    seen = set()
    for stem, doc in export.documents(catalog.ROOT / "data", cat):
        assert (where := (doc["project"].lower(), doc["version"])) not in seen, stem
        seen.add(where)
        for p in doc["parts"]:
            assert not p.get("purl") or purl.fullmatch(p["purl"]), (stem, p)
            assert not p.get("cpe") or cpe.fullmatch(p["cpe"]), (stem, p)
    assert len(seen) > 600


def test_the_command(tmp_path, capsys):
    assert main(["export", "--out", str(tmp_path), "--format", "spdx", "--only", "sonarqube"]) == 0
    assert list(tmp_path.glob("spdx/*/*.spdx.json")) and (tmp_path / "spdx" / "index.csv").exists() and not (tmp_path / "cyclonedx").exists()
    assert main(["export", "--out", str(tmp_path), "--only", "no such product"]) == 1
