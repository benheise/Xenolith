"""The component lists as CycloneDX and SPDX files, for tools that read SBOMs by the folder."""

import base64
import csv
import http.server
import importlib.util
import io
import json
import re
import threading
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


@pytest.fixture(scope="module")
def advisories():
    return libraries.Advisories(catalog.ROOT / "data")


@pytest.fixture
def data(tmp_path):
    for supplier, product in (("Example", "Gateway"), ("Other", "Other Hub")):
        notices.write_inventory(tmp_path / "data" / "notices" / supplier.lower() / f"{product.split()[-1].lower()}--1-0.json",
                                {"supplier": supplier, "product": product, "version": "1.0", "url": "https://example.com/notices", "retrieved": "2026-12-24", "components": LISTED})
    (tmp_path / "data" / "libraries").mkdir()
    (tmp_path / "data" / "libraries" / "npm.tsv").write_text("lodash\tGHSA-35jh\tCVE-2021-23337\t<4.17.21\n")
    return tmp_path / "data"


def _doc(names, advisories, components=LISTED, corrections=(), **more):
    return export.read({"supplier": "Example", "product": "Gateway", "version": "1.0", "url": "https://example.com/notices", "retrieved": "2026-12-24",
                        "components": components, **more}, names, advisories, list(corrections))


def test_only_what_the_census_would_compare_has_an_identifier(names, advisories):
    got = [(p["name"], p.get("purl") or p.get("cpe"), bool(p["guess"])) for p in _doc(names, advisories)["parts"]]
    assert got == [
        ("@babel/core", "pkg:npm/%40babel/core@7.24.0", False),        # twice on the list, once here
        ("lodash", "pkg:npm/lodash@4.17.15", True),
        ("OpenSSL", "cpe:2.3:a:openssl:openssl:3.0.1:*:*:*:*:*:*:*", True),
        ("OpenSSL", None, False), ("zlib", None, False), ("Something Proprietary", None, False)]


def test_an_entry_known_to_be_wrong_is_listed_and_says_so(names, advisories):
    rule = {"supplier": "Example", "_product": re.compile("Gateway"), "_name": re.compile("lodash"), "_version": re.compile(r"4\.17\.15"), "reason": "a stale entry"}
    bom = export.cyclonedx(_doc(names, advisories, corrections=[rule]))
    entry = next(c for c in bom["components"] if c["name"] == "lodash")
    assert "purl" not in entry and entry["properties"] == [{"name": "xenolith:set-aside", "value": "a stale entry"}]


def test_a_distribution_s_list_gets_no_cpe(names, advisories):
    """A list with a distribution's base packages that doesn't say which they are: its OpenSSL may be patched."""
    parts = _doc(names, advisories, [{"name": "rpm-libs", "version": "4.16.1"}, {"name": "OpenSSL", "version": "3.0.1"}])["parts"]
    assert not any(p.get("cpe") for p in parts)


def test_what_makes_a_reader_refuse_the_whole_file(names, advisories):
    """Seen with GUAC 1.1.0: a package URL of a type it doesn't know, a control character, a name that ends in a slash."""
    doc = _doc(names, advisories, [{"name": "nginx", "version": "1.29.1-0", "purl": "pkg:bitnami/nginx"}, {"name": "go exporters/otlp/", "version": "v1.21.0"},
                       {"name": "and the Modifications", "version": "1.3. Covered Software\x00 means"},
                       {"name": "OF SUCH DAMAGE BSD", "version": "3-clause License Packages that use this license: (css-what v5.0.1, CSSselect v4.1.3) and some more"},
                       {"name": "are permitted provided that the following conditions are met", "version": "1"},
                       {"name": "TFC", "version": "Per the owner, we will not say which version of this component is in the product yet"},
                       {"name": "JBoss IIOP Client", "version": "1.0 JBoss Java Authentication SPI for Containers 1.1 API 1.0.0.Final"}])
    assert [p["name"] for p in doc["parts"]] == ["nginx", "go exporters/otlp", "TFC", "JBoss IIOP Client"] and doc["left_out"] == 3
    bom = export.cyclonedx(doc)
    assert "purl" not in bom["components"][0] and {"name": "xenolith:purl", "value": "pkg:bitnami/nginx@1.29.1-0"} in bom["components"][0]["properties"]
    assert any(p["name"] == "xenolith:left-out" and p["value"].startswith("3 ") for p in bom["metadata"]["properties"])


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


def test_cyclonedx(names, advisories):
    bom = export.cyclonedx(_doc(names, advisories, evidence="binary-scan", artifact="gateway.iso", artifact_sha256="ab" * 32, submission="https://example.com/pr", tool="syft"))
    refs = [c["bom-ref"] for c in bom["components"]]
    assert len(refs) == len(set(refs)) == 6 and bom["dependencies"] == [{"ref": "product", "dependsOn": refs}]
    product, said = bom["metadata"]["component"], {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    assert (product["name"], product["version"], product["supplier"]["name"]) == ("Example Gateway", "1.0", "Example")
    assert product["hashes"] == [{"alg": "SHA-256", "content": "ab" * 32}]
    assert said["xenolith:evidence"] == "binary-scan" and said["xenolith:source"] == "https://example.com/notices" and "Not issued by the vendor" in said["xenolith:notice"]
    assert said["xenolith:retrieved"] == "2026-12-24" and said["xenolith:submission"] == "https://example.com/pr" and bom["metadata"]["licenses"] == [{"license": {"id": "CC-BY-4.0"}}]
    assert "version" not in bom["components"][-1] and "vulnerabilities" not in bom


def test_spdx(names, advisories):
    doc = export.spdx(_doc(names, advisories))
    ids = [p["SPDXID"] for p in doc["packages"]]
    assert len(ids) == len(set(ids)) == 7 and all(re.fullmatch(r"SPDXRef-[A-Za-z0-9.-]+", i) for i in ids)
    assert {(r["spdxElementId"], r["relationshipType"], r["relatedSpdxElement"]) for r in doc["relationships"]} == {
        ("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-Product"), *(("SPDXRef-Product", "CONTAINS", i) for i in ids[1:])}
    refs = [r["referenceType"] for p in doc["packages"] for r in p.get("externalRefs", [])]
    assert "CC-BY-SA-4.0" in export.spdx(_doc(names, advisories, supplier="TrueNAS"))["comment"]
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
        assert b"CC BY-SA 4.0" in z.read("DATA_LICENSE.md")
        boms = [json.loads(z.read(r["file"])) for r in rows]
    assert [(r["project"], r["components"], r["identified"]) for r in rows] == [("Example Gateway", "6", "3"), ("Other Hub", "6", "3")]
    assert len({b["serialNumber"] for b in boms}) == 2


def test_two_lists_of_one_product_and_version_stay_apart(data, cat):
    """Dependency-Track replaces a project's list with the next one of that name and version."""
    twin = json.loads((data / "notices" / "example" / "gateway--1-0.json").read_text())
    notices.write_inventory(data / "notices" / "example" / "gateway--1-0--b.json", {**twin, "url": "https://example.com/other"})
    projects = [doc["project"] for _, doc in export.documents(data, cat)]
    assert len(projects) == len(set(projects)) == 3


def _findable(doc, advisories):
    """The CVEs that a tool finds from a file's identifiers, with the census's own tables."""
    found = set()
    for p in doc["parts"]:
        if (m := libraries.PURL.match(p.get("purl") or "")) and m.group(1) in libraries.PURL_TYPES:
            ecosystem = libraries.PURL_TYPES[m.group(1)]
            found.update(advisories.cves(ecosystem, libraries.package_name(ecosystem, m.group(2)), p["version"]))
        if p.get("cpe"):
            found.update(advisories.cves(libraries.NVD, ":".join(p["cpe"].split(":")[3:5]).replace("\\", ""), p["version"]))
    return found


@pytest.mark.parametrize("component,cve", [
    ({"name": "log4j", "version": "2.14.0"}, "CVE-2021-44228"),                 # the flaw is in log4j-core, and log4j:log4j is version 1
    ({"name": "Spring Framework", "version": "5.3.15"}, "CVE-2022-22965"),
    ({"name": "github.com/go-git/go-git/v5", "version": "v5.16.2", "purl": "pkg:golang/github.com/go-git/go-git"}, "CVE-2026-41506"),    # X is not X/v5
    ({"name": "openssl", "version": "3.0.5", "purl": "pkg:generic/openssl"}, "CVE-2022-3602"),      # the vendor's own says nothing to a tool
])
def test_a_name_leads_to_the_packages_that_have_the_advisories(names, advisories, component, cve):
    assert cve in _findable(_doc(names, advisories, [component]), advisories)


def test_identifiers_have_no_v_where_nobody_writes_one(names, advisories):
    zlib, git = (_doc(names, advisories, [c])["parts"][0] for c in (
        {"name": "zlib", "version": "v1.3.1"}, {"name": "github.com/go-git/go-git/v5", "version": "v5.16.2", "purl": "pkg:golang/github.com/go-git/go-git"}))
    assert ":zlib:1.3.1:" in zlib["cpe"] and git["purl"] == "pkg:golang/github.com/go-git/go-git/v5@v5.16.2"


@pytest.mark.parametrize("name,version,purl", [
    ("lodash", "v4.17.15", "pkg:npm/lodash@4.17.15"),
    ("com.google.apis:google-api-services-compute", "v1-rev20220322-1.32.1", "pkg:maven/com.google.apis/google-api-services-compute@v1-rev20220322-1.32.1")])
def test_a_worked_out_package_url_has_the_version_that_the_registry_has(names, advisories, name, version, purl):
    assert _doc(names, advisories, [{"name": name, "version": version}])["parts"][0]["purl"] == purl


def test_the_packages_of_a_name_say_where_they_come_from(names, advisories):
    doc = _doc(names, advisories, [{"name": "log4j", "version": "2.14.0"}, {"name": "log4j-api", "version": "2.14.0", "purl": "pkg:maven/org.apache.logging.log4j/log4j-api"}])
    parts = export.cyclonedx(doc)["components"]
    assert [p["name"] for p in parts][:2] == ["log4j", "log4j-api"] and len({p["purl"] for p in parts}) == len(parts)
    notes = {p["name"]: {x["name"]: x["value"] for x in p["properties"]} for p in parts[2:]}
    assert all(n["xenolith:part-of"].startswith("log4j 2.14.0:") and "purl" in n["xenolith:identifier"] for n in notes.values())


@pytest.mark.parametrize("component,purl", [
    ({"name": "Newtonsoft.Json", "version": "13.0.1"}, "pkg:nuget/Newtonsoft.Json@13.0.1"),
    ({"name": "github.com/Masterminds/semver", "version": "v1.5.0"}, "pkg:golang/github.com/Masterminds/semver@v1.5.0"),
    ({"name": "left-pad", "version": "UNKNOWN", "purl": "pkg:npm/left-pad"}, "pkg:npm/left-pad"),
    ({"name": "jss-base", "version": "[5.10.0-SNAPSHOT,)", "purl": "pkg:maven/org.dogtagpki/jss-base"}, "pkg:maven/org.dogtagpki/jss-base"),
])
def test_spelling_and_versions_that_are_none(names, advisories, component, purl):
    assert _doc(names, advisories, [component])["parts"][0]["purl"] == purl


def test_the_stored_lists_can_all_be_written(cat, names, advisories):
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


def test_the_export_hides_no_cve_that_the_site_shows(names, advisories):
    """Each CVE that the site's comparison finds on a list can be found from the exported file too."""
    corrections = notices.load_corrections(catalog.CATALOG / "notices.yaml")
    compared = 0
    for path, inv in notices.iter_inventories(catalog.ROOT / "data"):
        shown = {cve for cves in libraries.match(inv["components"], names, advisories, notices.set_aside(inv, corrections)).values() for cve in cves}
        assert not shown - _findable(export.read(inv, names, advisories, corrections), advisories), path.name
        compared += len(shown)
    assert compared > 10000


def test_the_command(tmp_path, capsys):
    assert main(["export", "--out", str(tmp_path), "--format", "spdx", "--only", "sonarqube"]) == 0
    assert list(tmp_path.glob("spdx/*/*.spdx.json")) and (tmp_path / "spdx" / "index.csv").exists() and not (tmp_path / "cyclonedx").exists()
    assert main(["export", "--out", str(tmp_path), "--format", "cyclonedx", "--only", "no such product"]) == 1
    assert main(["export", "--out", str(tmp_path), "--format", "spdx", "--only", "netapp"]) == 1 and "isn't empty" in capsys.readouterr().err


def test_the_scanner_s_confidence_is_passed_on(names, advisories):
    doc = _doc(names, advisories, [{"name": "zlib", "version": "1.2.11", "confidence": 0.5}, {"name": "zlib", "version": "1.2.11", "confidence": 0.6}])
    assert [c["evidence"]["identity"][0]["confidence"] for c in export.cyclonedx(doc)["components"]] == [0.6]
    assert "xenolith:confidence: 0.6" in export.spdx(doc)["packages"][1]["comment"]


# ---------------------------------------------------------------- tools/dependency_track.py

@pytest.fixture
def server():
    """A server that keeps what it is sent. `answers`: what it says to each request; None breaks the connection off."""
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_PUT(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self.server.got.append((self.path, self.headers["X-Api-Key"], body))
            if (code := self.server.answers.pop(0) if self.server.answers else 200) is not None:
                self.send_response(code)
                self.end_headers()

        def log_message(self, *_):
            pass
    with http.server.HTTPServer(("127.0.0.1", 0), Handler) as s:
        s.got, s.answers, s.address = [], [], f"http://127.0.0.1:{s.server_port}"
        threading.Thread(target=s.serve_forever, daemon=True).start()
        yield s
        s.shutdown()


@pytest.fixture
def sent(data, cat, tmp_path, server, monkeypatch, capsys):
    monkeypatch.setenv("DTRACK_API_KEY", "secret-key")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    export.write_folder(data, cat, tmp_path / "sboms", ["cyclonedx"])
    spec = importlib.util.spec_from_file_location("dependency_track", catalog.ROOT / "tools" / "dependency_track.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)

    def run(*answers):
        server.answers[:] = answers
        code = tool.main([server.address, str(tmp_path / "sboms" / "cyclonedx")])
        said = capsys.readouterr()
        assert "secret-key" not in said.out + said.err
        return code, said, server.got
    return run


@pytest.mark.parametrize("server,key,said", [
    ("https://x", "SECRET\tKEY", "no key has"), ("https://x", "SECRETKEY\u20ac", "no key has"), ("dtrack.example.com", "SECRETKEY", "starts with https://")])
def test_upload_never_prints_the_key(monkeypatch, tmp_path, capfd, server, key, said):
    spec = importlib.util.spec_from_file_location("dependency_track", catalog.ROOT / "tools" / "dependency_track.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    monkeypatch.setenv("DTRACK_API_KEY", key)
    with pytest.raises(SystemExit):
        tool.main([server, str(tmp_path)])
    err = capfd.readouterr().err
    assert said in err and "SECRET" not in err


def test_upload(sent):
    code, said, got = sent()
    assert code == 0 and "sent 2 of 2" in said.out
    path, key, body = got[0]
    assert (path, key, body["projectName"], body["projectVersion"], body["autoCreate"]) == ("/api/v1/bom", "secret-key", "Example Gateway", "1.0", True)
    assert json.loads(base64.b64decode(body["bom"]))["bomFormat"] == "CycloneDX"


@pytest.mark.parametrize("answers,expected,requests", [
    ((200, None), "sent 1 of 2", 2),      # a connection that breaks off
    ((400, 200), "sent 1 of 2", 2),
    ((403,), "refused the key", 1),
    ((None,), "giving up", 1),
])
def test_upload_that_fails(sent, answers, expected, requests):
    code, said, got = sent(*answers)
    assert code == 1 and expected in said.out + said.err and len(got) == requests
