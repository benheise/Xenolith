"""SBOMs that no page links: attached to container images, kept beside git tags, in package repositories, archives and workbooks."""

import base64
import email.message
import gzip
import io
import json
import re
import tarfile
import urllib.error
import zipfile
from pathlib import Path

import pytest
import yaml

from xenolith import catalog, fetch
from xenolith.sources import community_sbom, notices, sboms

ROOT = Path(__file__).resolve().parent.parent
QUIET = {"log": lambda *_: None}
SPDX = {"spdxVersion": "SPDX-2.3", "packages": [
    {"name": "openssl", "versionInfo": "3.0.15", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:generic/openssl@3.0.15"}]}]}


# ---------------------------------------------------------------- container images

def test_image_names():
    assert sboms.split_image("neo4j:5.26-enterprise") == ("registry-1.docker.io", "library/neo4j", "5.26-enterprise")
    assert sboms.split_image("atlassian/jira-software") == ("registry-1.docker.io", "atlassian/jira-software", "latest")
    assert sboms.split_image("ghcr.io/acme/tool@sha256:ab") == ("ghcr.io", "acme/tool", "sha256:ab")
    assert sboms.image_page("neo4j:5.26") == "https://hub.docker.com/_/neo4j/tags?name=5.26"


@pytest.fixture
def registry(monkeypatch):
    """A registry made of a dict: path under /v2/<repo>/ -> document. What it is asked for is in registry["asked"]."""
    held: dict = {"asked": []}

    def get(self, path, accept=""):
        held["asked"].append(path)
        if path not in held:
            raise fetch.FetchError(f"{path}: HTTP 404")
        if isinstance(held[path], Exception):
            raise held[path]
        body = held[path] if isinstance(held[path], bytes) else json.dumps(held[path]).encode()
        return body, {"docker-content-digest": "sha256:top"}
    monkeypatch.setattr(sboms.Registry, "get", get)
    return held


def _index(*extra: dict) -> dict:
    return {"manifests": [{"digest": "sha256:arm", "platform": {"os": "linux", "architecture": "arm64"}}, {"digest": "sha256:amd", "platform": {"os": "linux", "architecture": "amd64"}}, *extra]}


def _attestation(of: str, digest: str) -> dict:
    return {"digest": digest, "platform": {"os": "unknown", "architecture": "unknown"}, "annotations": {"vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": of}}


def test_buildkit_attestation_of_the_amd64_image(registry):
    registry["manifests/1.0"] = _index(_attestation("sha256:arm", "sha256:att-arm"), _attestation("sha256:amd", "sha256:att-amd"))
    registry["manifests/sha256:att-amd"] = {"layers": [
        {"digest": "sha256:prov", "mediaType": "application/vnd.in-toto+json", "annotations": {"in-toto.io/predicate-type": "https://slsa.dev/provenance/v0.2"}},
        {"digest": "sha256:sbom", "mediaType": "application/vnd.in-toto+json", "annotations": {"in-toto.io/predicate-type": "https://spdx.dev/Document"}}]}
    registry["blobs/sha256:sbom"] = {"predicateType": "https://spdx.dev/Document", "predicate": SPDX}
    body, digest = sboms.attached_sbom("acme/app:1.0")
    assert json.loads(body) == SPDX and digest == "sha256:amd"
    assert not any("arm" in p or "prov" in p for p in registry["asked"])          # nothing else is read, no image layer either


def test_cosign_signed_attestation(registry):
    registry["manifests/1.0"] = {"config": {"mediaType": "application/vnd.oci.image.config.v1+json"}, "layers": [{"digest": "sha256:layer", "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip"}]}
    registry["manifests/sha256-top.att"] = {"layers": [{"digest": "sha256:dsse", "mediaType": "application/vnd.dsse.envelope.v1+json"}]}
    statement = {"predicateType": "https://cyclonedx.org/bom", "predicate": {"Data": {"bomFormat": "CycloneDX", "components": []}}}
    registry["blobs/sha256:dsse"] = {"payloadType": "application/vnd.in-toto+json", "payload": base64.b64encode(json.dumps(statement).encode()).decode()}
    body, digest = sboms.attached_sbom("ghcr.io/acme/app:1.0")
    assert json.loads(body)["bomFormat"] == "CycloneDX" and digest == "sha256:top"
    assert "blobs/sha256:layer" not in registry["asked"]


def test_an_image_without_an_sbom_and_a_busy_registry(registry):
    registry["manifests/1.0"] = _index()
    with pytest.raises(fetch.FetchError, match="no SBOM is attached"):
        sboms.attached_sbom("acme/app:1.0")
    registry["referrers/sha256:amd"] = fetch.Busy("HTTP 429")                     # not "none attached": asked again another day
    with pytest.raises(fetch.Busy):
        sboms.attached_sbom("acme/app:1.0")


def test_anonymous_login(monkeypatch):
    asked = []

    class Answer(io.BytesIO):
        headers = {"Docker-Content-Digest": "sha256:x"}

    def urlopen(request, timeout):
        asked.append((request.full_url, request.get_header("Authorization")))
        if not request.get_header("Authorization"):
            headers = email.message.Message()
            headers["WWW-Authenticate"] = 'Bearer realm="https://auth.example/token",service="registry.example",scope="repository:acme/app:pull"'
            raise urllib.error.HTTPError(request.full_url, 401, "Unauthorized", headers, None)
        return Answer(b"{}")
    monkeypatch.setattr(fetch, "urlopen", urlopen)
    monkeypatch.setattr(fetch, "get_json", lambda url, **_: {"token": "anonymous"} if url.startswith("https://auth.example/token?service=registry.example&scope=repository") else {})
    assert sboms.Registry("registry.example", "acme/app").manifest("1.0") == ({}, "sha256:x")
    assert [a for _, a in asked] == [None, "Bearer anonymous"]


def test_newest_release_of_each_line(monkeypatch):
    monkeypatch.setattr(sboms.Registry, "tags", lambda self: ["latest", "10.2.0", "10.2.15", "10.1.9", "9.2.8", "9.2.10", "10.2.15-jdk17", "11.0.0-rc1"])
    rule = {"supplier": "Acme", "tag": r"^(?P<version>\d+\.\d+\.\d+)$", "latest": 2, "products": {"acme/app": "App", "acme/lts": {"name": "LTS", "tag": r"^(?P<version>9\.2\.\d+)$"}}}
    found = sboms.discover_container_image(rule, **QUIET)
    assert [(d["product"], d["version"], d["image"]) for d in found] == [
        ("App", "10.2.15", "acme/app:10.2.15"), ("App", "10.1.9", "acme/app:10.1.9"), ("LTS", "9.2.10", "acme/lts:9.2.10")]


# ---------------------------------------------------------------- git tags and package repositories

def test_a_tag_whose_file_is_not_out_yet_gives_the_one_before(monkeypatch):
    monkeypatch.setattr(sboms, "git_tags", lambda repo: ["v2.1.1", "v2.1.0", "v2.0.4", "v1.9.0", "nightly"])
    rule = {"supplier": "Acme", "product": "Tool", "repo": "acme/tool", "tag": r"v(?P<version>\d+\.\d+\.\d+)", "url_template": "https://example.com/{tag}/sbom-{version}.json"}
    found = sboms.discover_git_tags(rule, lambda url: "2.1.1" not in url, **QUIET)
    assert [d["url"] for d in found] == ["https://example.com/v2.1.0/sbom-2.1.0.json", "https://example.com/v2.0.4/sbom-2.0.4.json"]


def _repository(monkeypatch, files: dict[str, bytes]) -> None:
    monkeypatch.setattr(fetch, "get", lambda url, **_: files[url])
    monkeypatch.setattr(fetch, "get_text", lambda url, **_: files[url].decode())


def test_a_repository_lists_what_the_product_installs_and_not_all_it_offers(monkeypatch):
    listing = b"""\
Package: proxmox-ve
Version: 9.1.0
Depends: pve-manager, libc6 (>= 2.38), default-mta | mail-transport-agent

Package: pve-manager
Version: 9.1.2

Package: pve-manager
Version: 9.1.10
Depends: ceph-common:any (>= 19)
Pre-Depends: pve-mail

Package: ceph-common
Version: 19.2.3-pve2

Package: postfix-pve
Version: 3.10
Provides: pve-mail, default-mta

Package: ceph
Version: 19.2.3-pve2
Depends: ceph-common
"""
    _repository(monkeypatch, {"https://r/Packages.gz": gzip.compress(listing)})
    rule = {"supplier": "Proxmox", "product": "Proxmox VE", "version": "9", "format": "deb", "index": "https://r/", "packages": ["https://r/Packages.gz"], "root": "proxmox-ve"}
    (doc,) = sboms.discover_package_repo(rule, **QUIET)
    assert {c["name"]: c["version"] for c in doc["components"]} == {                       # not the ceph server: an administrator may add it
        "proxmox-ve": "9.1.0", "pve-manager": "9.1.10", "ceph-common": "19.2.3-pve2", "postfix-pve": "3.10"}
    assert all(c["pkg"] == "distro" for c in doc["components"]) and (doc["kind"], doc["evidence"]) == ("package-index", "package-index")
    with pytest.raises(fetch.FetchError, match="holds no package"):
        sboms.discover_package_repo({**rule, "root": "gone"}, **QUIET)


def test_every_repository_rule_names_the_products_own_package():
    config = yaml.safe_load((ROOT / "catalog" / "notices.yaml").read_text(encoding="utf-8"))
    rules = [r for part in config.values() if isinstance(part, list) for r in part if isinstance(r, dict) and r.get("type") == "package_repo"]
    assert rules and all(r.get("root") for r in rules)


def test_rpm_and_freebsd_repositories(monkeypatch):
    ns = 'xmlns="http://linux.duke.edu/metadata/common"'
    package = '<package type="rpm"><name>{}</name><arch>{}</arch><version epoch="0" ver="{}" rel="{}"/><time file="1" build="{}"/></package>'.format
    needs = '<package type="rpm"><name>host</name><arch>x86_64</arch><version epoch="0" ver="8.3" rel="1"/><time file="1" build="5"/><format><r:requires><r:entry name="xen"/></r:requires>' \
            '<r:provides><r:entry name="host"/></r:provides><file>/opt/host</file></format></package>'
    primary = f'<metadata {ns} xmlns:r="http://linux.duke.edu/metadata/rpm">' + needs + package("xen", "x86_64", "4.17.5", "3", 100) \
        + package("xen", "x86_64", "4.17.5", "20", 200) + package("xen", "src", "9", "9", 900) + "</metadata>"
    site = io.BytesIO()
    with tarfile.open(fileobj=site, mode="w") as t:
        lines = b'{"name":"openssl35","version":"3.5.10_1,1"}\n{"name":"suricata","version":"8.0.2","deps":{"openssl35":{"origin":"security/openssl35"}}}\n'
        info = tarfile.TarInfo("packagesite.yaml")
        info.size = len(lines)
        t.addfile(info, io.BytesIO(lines))
    _repository(monkeypatch, {"https://r/repodata/repomd.xml": b'<repomd><data type="primary"><location href="repodata/p.xml.gz"/></data></repomd>',
                              "https://r/repodata/p.xml.gz": gzip.compress(primary.encode()), "https://b/packagesite.pkg": site.getvalue()})
    assert sboms._rpm_packages(["https://r/"]) == {"host": ("8.3-1", {"xen"}, {"host", "/opt/host"}), "xen": ("4.17.5-20", set(), set())}
    found = sboms._freebsd_packages(["https://b/packagesite.pkg"])
    assert found == {"openssl35": ("3.5.10", set(), set()), "suricata": ("8.0.2", {"openssl35"}, set())}
    assert sboms._installed(found, "suricata") == {"suricata", "openssl35"} and sboms._installed(found, "openssl35") == {"openssl35"}


# ---------------------------------------------------------------- archives, workbooks and lock files

def _zip(files: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, body in files.items():
            z.writestr(name, body)
    return out.getvalue()


def _tar(files: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as t:
        for name, body in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(body)
            t.addfile(info, io.BytesIO(body))
    return out.getvalue()


def _bom(*components: tuple[str, str]) -> bytes:
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "name": n, "version": v, "purl": f"pkg:npm/{n}@{v}"} for n, v in components]}).encode()


@pytest.mark.parametrize("pack", [_zip, _tar])
def test_lists_inside_an_archive_are_united(pack):
    body = pack({"a/server.cdx.json": _bom(("lodash", "4.17.21"), ("axios", "1.7.0")), "b/web.cdx.json": _bom(("lodash", "4.17.21"), ("react", "18.2.0")),
                 "a/._server.cdx.json": b"\x00\x05", "b/other.json": _bom(("ignored", "1.0"))})
    components, _, kind, is_sbom = notices.extract_members(body, r"\.cdx\.json$")
    assert [(c["name"], c["version"], c["purl"]) for c in components] == [("axios", "1.7.0", "pkg:npm/axios"), ("lodash", "4.17.21", "pkg:npm/lodash"), ("react", "18.2.0", "pkg:npm/react")]
    assert kind == "sbom" and is_sbom


def test_an_archive_that_unpacks_to_too_much_is_refused(monkeypatch):
    monkeypatch.setattr(sboms, "MAX_UNPACKED", 1000)
    with pytest.raises(ValueError, match="more than"):
        list(sboms.members(_zip({"a.json": b"0" * 600, "b.json": b"0" * 600}), r"\.json$"))


def test_workbook():
    main = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
    cell = lambda ref, text: f'<c r="{ref}" t="inlineStr"><is><t>{text}</t></is></c>'
    sheet = (f"<worksheet {main}><sheetData><row>{cell('A1', 'Component')}{cell('C1', 'Version')}</row>"
             f'<row><c r="A2" t="s"><v>0</v></c>{cell("C2", "1.2.13")}</row><row>{cell("A3", "Expat")}<c r="C3"><v>2.6000000000000001</v></c></row>'
             f'<row>{cell("A4", "sqlite3")}<c r="C4" s="1"><v>46199</v></c></row></sheetData></worksheet>')
    styles = f'<styleSheet {main}><numFmts><numFmt numFmtId="165" formatCode="[$-409]m/d/yyyy;@"/></numFmts><cellXfs><xf numFmtId="0"/><xf numFmtId="165"/></cellXfs></styleSheet>'
    body = _zip({"xl/workbook.xml": f'<workbook {main} xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="A" r:id="rId1"/></sheets></workbook>'.encode(),
                 "xl/_rels/workbook.xml.rels": b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>',
                 "xl/sharedStrings.xml": f"<sst {main}><si><t>zlib</t></si></sst>".encode(), "xl/worksheets/sheet1.xml": sheet.encode(), "xl/styles.xml": styles.encode()})
    assert sboms.xlsx_tables(body) == [[["Component", "", "Version"], ["zlib", "", "1.2.13"], ["Expat", "", "2.6"], ["sqlite3", "", "2026-06-26"]]]        # Esri's lists: 46199 is how Excel stores that date
    components, via, kind = notices.extract(body, "", "https://example.com/list.xlsx")
    assert [(c["name"], c["version"]) for c in components] == [("Expat", "2.6"), ("sqlite3", "2026-06-26"), ("zlib", "1.2.13")] and via == ["workbook"] and kind == "workbook"


def test_composer_lock_file():
    lock = json.dumps({"_readme": ["This file locks the dependencies"], "content-hash": "ab", "packages": [{"name": "monolog/monolog", "version": "v2.9.1"}, {"name": "symfony/console", "version": "6.4.0"}], "packages-dev": [{"name": "phpunit/phpunit", "version": "9.6"}]}).encode()
    components, _, _ = notices.extract(lock, "", "https://example.com/composer.lock")
    assert [(c["name"], c["version"], c["purl"]) for c in components] == [("monolog/monolog", "2.9.1", "pkg:composer/monolog/monolog"), ("symfony/console", "6.4.0", "pkg:composer/symfony/console")]


def test_files_on_the_disk_are_not_components():
    body = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "file", "name": "/usr/share/zoneinfo/UTC"}, {"type": "library", "name": "zlib", "version": "1.3"}]}).encode()
    assert [c["name"] for c in notices.extract(body, "application/json", "https://example.com/sbom.json")[0]] == ["zlib"]


@pytest.mark.parametrize("purl,short", [
    ("pkg:npm/%40babel/traverse@7.22.0?arch=x", "pkg:npm/@babel/traverse"), ("pkg:maven/org.apache.commons/commons-text@1.9", "pkg:maven/org.apache.commons/commons-text"),
    ("pkg:pypi/pillow@13.0.0#thirdparty/raqm", ""), ("pkg:golang/github.com/docker/cli@v27.0.0#cli/command", "pkg:golang/github.com/docker/cli"),
    ("pkg:deb/debian/openssl@3.0.11-1~deb12u2", ""), ("pkg:rpm/redhat/openssl@3.0.7", ""), ("", ""), ("not a purl", ""),
    ("pkg:generic/antlr-c%23@3.5.0", ""), ("pkg:generic/%2F@1", "")])
def test_package_urls_are_kept_short(purl, short):
    assert notices.short_purl(purl) == short


@pytest.mark.parametrize("name,purl,full", [
    ("node", "pkg:npm/%40types/node@18.18.3", "@types/node"), ("@types:node", "pkg:npm/%40types/node@18.18.3", "@types/node"), ("node", "pkg:npm/node@22.1.0", "node"),
    ("cdx:npm:package:bundled:@floating-ui/core", "pkg:npm/%40floating-ui/core@1.7.3", "@floating-ui/core"), ("my-alias", "pkg:npm/lodash@4.17.21", "my-alias"),
    ("org.apache.commons/commons-text", "pkg:maven/org.apache.commons/commons-text@1.9", "org.apache.commons:commons-text"), ("PIL._webp", "pkg:pypi/pillow@13.0.0", "PIL._webp")])
def test_a_package_has_the_name_its_ecosystem_knows(name, purl, full):
    assert notices.package_name(name, purl) == full


def test_a_scoped_npm_package_is_not_the_program_named_like_it():
    """Red Hat's SBOMs write the npm package @types/node as "node", which made five products look as if they had Node.js in them."""
    package = lambda name, version, purl: {"name": name, "versionInfo": version, "externalRefs": [{"referenceType": "purl", "referenceLocator": purl}]}
    body = json.dumps({"spdxVersion": "SPDX-2.3", "packages": [package("node", "18.18.3", "pkg:npm/%40types/node@18.18.3"), package("nodejs", "22.23.5", "pkg:generic/nodejs@22.23.5")]}).encode()
    components, _, _ = notices.extract(body, "application/json", "https://example.com/sbom.json")
    assert [(c["name"], c["purl"]) for c in components] == [("@types/node", "pkg:npm/@types/node"), ("nodejs", "pkg:generic/nodejs")]
    cat = catalog.load()
    assert [cat.match_component(c["name"], c["version"], purl=c["purl"]) for c in components] == [None, "nodejs"]


def test_a_contributed_sbom_keeps_its_package_urls():
    walked = community_sbom._walk([{"group": "@babel", "name": "core", "version": "7.23.0", "purl": "pkg:npm/%40babel/core@7.23.0"}, {"name": "zlib", "version": "1.3", "purl": "pkg:deb/debian/zlib@1.3"},
                                   {"name": "log4j-core", "version": "2.17.1"}, {"name": "log4j-core", "version": "2.17.1", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1"}])
    assert walked == [{"name": "@babel/core", "version": "7.23.0", "purl": "pkg:npm/@babel/core"},
                      {"name": "log4j-core", "version": "2.17.1", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core"}, {"name": "zlib", "version": "1.3"}]


def test_stored_package_urls_and_versions():
    """No stored list carries a package URL with a version, a distribution's package URL, or a disk path as a component."""
    for path in sorted((notices.Path(__file__).resolve().parent.parent / "data" / "notices").glob("*/*.json")):
        for c in json.loads(path.read_text(encoding="utf-8"))["components"]:
            purl = c.get("purl", "")
            assert not purl or re.match(r"pkg:[a-z0-9.+-]+/[^?#]+$", purl) and not purl.startswith(("pkg:deb/", "pkg:rpm/", "pkg:apk/")), (path.name, c)
