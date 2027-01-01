"""Which stored component lists name an affected version of a library: version order, OSV's and NVD's ranges, and what a name means."""

import io
import json
import re
import time
import zipfile
from pathlib import Path

import pytest

from xenolith import build, catalog, libraries
from xenolith.libraries import NVD, Advisories, Names, affects, comparable, coordinate, match, version_key
from xenolith.sources import notices

ROOT = Path(__file__).resolve().parent.parent
LIBRARY_NAMES = ROOT / "catalog" / "library_names.yaml"


@pytest.fixture(scope="module")
def names():
    return Names(catalog.load(), LIBRARY_NAMES)


# ---------------------------------------------------------------- version order

@pytest.mark.parametrize("ecosystem,ordered", [
    ("npm", ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.10.0"]),
    ("Go", ["1.21rc2", "1.21", "1.21.3", "2.0.0"]),
    ("PyPI", ["1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.1", "1!0.5"]),
    ("Maven", ["2.0-beta9", "2.0-rc1", "2.0", "2.0.1", "2.12.1", "2.17.1"]),
    ("RubyGems", ["7.0.0.beta1", "7.0.0.rc1", "7.0.0", "7.0.8"]),
    ("Packagist", ["5.4.0-BETA1", "5.4.0-RC1", "5.4.0", "5.4.10"]),
    (NVD, ["1.0.1", "1.0.1a", "1.0.1f", "1.0.2", "1.0.2zg", "1.1.0", "3.0.0-alpha1", "3.0.0-beta2", "3.0.0", "3.0.13"]),
])
def test_versions_sort_as_their_ecosystem_does(ecosystem, ordered):
    keys = [version_key(ecosystem, v) for v in ordered]
    assert None not in keys
    assert keys == sorted(keys) and len(set(keys)) == len(keys)


@pytest.mark.parametrize("ecosystem,a,b", [
    ("Maven", "4.1.100.Final", "4.1.100"), ("Maven", "33.0-jre", "33.0"), ("Maven", "1.2.0", "1.2"), ("npm", "v2.0.0", "2.0"),
    ("Go", "go1.21.0", "1.21"), (NVD, "OTP-27.3.2", "27.3.2"), ("PyPI", "1.0+local.1", "1.0"), ("RubyGems", "1.15.4-x86_64-linux", "1.15.4")])
def test_two_spellings_of_one_version(ecosystem, a, b):
    assert version_key(ecosystem, a) == version_key(ecosystem, b)


def test_text_that_is_no_version_is_never_affected():
    for text in ("unspecified", "main", "d670460b4b4aece5915caf5c68d12f560a9fe3e4", ""):
        assert version_key(NVD, text) is None
        assert not affects(NVD, "*", text)


@pytest.mark.parametrize("affected,version,expected", [
    (">=2.0 <2.17.1", "2.0", True), (">=2.0 <2.17.1", "2.17.0", True), (">=2.0 <2.17.1", "2.17.1", False), (">=2.0 <2.17.1", "1.9", False),
    (">1.0 <=1.5", "1.0", False), (">1.0 <=1.5", "1.0.1", True), (">1.0 <=1.5", "1.5", True), (">1.0 <=1.5", "1.5.1", False),
    ("<1.2 || >=2.0 <2.3 || =3.0-beta1", "3.0-beta1", True), ("<1.2 || >=2.0 <2.3 || =3.0-beta1", "1.5", False), ("*", "0.1", True),
    (">=commit <2.0", "1.0", False),           # a bound that says nothing makes the range say nothing, not "everything below 2.0"
    (">=2.0 <unspecified", "9.0", False)])
def test_affected_ranges(affected, version, expected):
    assert affects(NVD, affected, version) is expected


def test_rebuilt_and_distribution_versions_are_not_compared():
    for whole in ("2.17.1", "1.1.1w", "v1.9.4", "4.1.100.Final", "3.0.0-beta2"):
        assert comparable(whole), whole
    for other in ("4.17.x", "3.2.2.redhat-2", "1.2.9-atlassian-1", "2.4.0-fixed", "1.9.4-talend", "1.3.1_cf", "7.76.1-26.el9_3.2", "2.36-9+deb12u13", "1.2.12-r3", ">= 2.0", "latest", ""):
        assert not comparable(other), other


def test_a_long_version_is_judged_at_once():
    """A commit ID with a branch behind it: a pattern with two ways to split a run of digits would take hours."""
    started = time.monotonic()
    commit = "7c02c08acd4e5f60718293a4b5c6d7e8f9012345"
    assert not comparable(f"{commit}@gdal-merge/build(20260601)") and not comparable("1" * 5000 + "@") and time.monotonic() - started < 1
    assert not comparable(commit) and not comparable(commit[:7]) and comparable("20240101") and comparable("2024a")


# ---------------------------------------------------------------- reading OSV and NVD

def _export(*advisories: dict) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for a in advisories:
            z.writestr(f"{a['id']}.json", json.dumps(a))
    return out.getvalue()


def _advisory(number: str, package: str, events: list[dict], ecosystem: str = "npm", **more) -> dict:
    return {"id": number, "aliases": ["CVE-2026-1001"], "affected": [
        {"package": {"ecosystem": ecosystem, "name": package}, "ranges": [{"type": "SEMVER", "events": events}]}], **more}


def test_osv_export_keeps_only_advisories_with_a_cve_for_its_own_packages():
    fixed = [{"introduced": "0"}, {"fixed": "1.2.3"}]
    rows = libraries.read_export(_export(
        _advisory("GHSA-1", "left-pad", fixed),
        _advisory("GHSA-2", "two-lines", [{"introduced": "1.0.0"}, {"fixed": "1.4.2"}, {"introduced": "2.0.0"}, {"last_affected": "2.0.5"}]),
        _advisory("GHSA-3", "never-fixed", [{"introduced": "0"}]),
        _advisory("GHSA-4", "withdrawn", fixed, withdrawn="2026-01-01T00:00:00Z"),
        _advisory("GHSA-5", "no-cve", fixed, aliases=["OSV-2026-1"]),
        _advisory("MAL-6", "malware", fixed),
        _advisory("GHSA-7", "elsewhere", fixed, ecosystem="PyPI")), "npm")
    assert rows == [("left-pad", "GHSA-1", "CVE-2026-1001", "<1.2.3"),
                    ("never-fixed", "GHSA-3", "CVE-2026-1001", "*"),
                    ("two-lines", "GHSA-2", "CVE-2026-1001", ">=1.0.0 <1.4.2 || >=2.0.0 <=2.0.5")]


def test_a_failed_or_shrunken_osv_read_keeps_what_is_stored(tmp_path):
    folder, fixed = tmp_path / "osv", [{"introduced": "0"}, {"fixed": "1.2.3"}]
    folder.mkdir()
    (folder / "npm.zip").write_bytes(_export(*(_advisory(f"GHSA-{n}", f"p{n}", fixed) for n in range(10))))
    assert libraries.refresh(tmp_path, ["npm"], folder, log=lambda *_: None) == {"npm": 10}
    stored = (tmp_path / "libraries" / "npm.tsv").read_text()
    (folder / "npm.zip").write_bytes(_export(_advisory("GHSA-1", "p1", fixed)))
    assert libraries.refresh(tmp_path, ["npm"], folder, log=lambda *_: None) == {}
    (folder / "npm.zip").write_bytes(b"<html>not a zip</html>")
    assert libraries.refresh(tmp_path, ["npm"], folder, log=lambda *_: None) == {}
    assert (tmp_path / "libraries" / "npm.tsv").read_text() == stored


def test_gos_team_writes_the_real_range_beside_every_version():
    """For a module whose tags don't follow Go's rules (Grafana's), the ranges field says "all"."""
    entry = {"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}],
             "ecosystem_specific": {"custom_ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "3.0.1"}, {"fixed": "6.7.4"}]}]}}
    assert libraries._affected_text(entry) == ">=3.0.1 <6.7.4"
    del entry["ecosystem_specific"]
    assert libraries._affected_text(entry) == "*"


@pytest.mark.parametrize("events,known,expected", [
    ([{"introduced": "0"}], "< 24.0.9", "<24.0.9"), ([{"introduced": "12.0.0"}], "< 12.2.9", ">=12.0.0 <12.2.9"), ([{"introduced": "0"}], "<= 5.7.3", "<=5.7.3"),
    ([{"introduced": "0"}], None, "*"), ([{"introduced": "0"}, {"fixed": "1.2.3"}], "<= 1.2.2", "<1.2.3")])
def test_github_names_the_affected_versions_without_the_fix(events, known, expected):
    """Keycloak's CVE-2024-9666: OSV gives no end where GitHub's advisory has no fixed release, and keeps GitHub's range beside it."""
    entry = {"ranges": [{"type": "ECOSYSTEM", "events": events}], "database_specific": {"last_known_affected_version_range": known}}
    assert libraries._affected_text(entry) == expected


def test_an_advisory_that_knows_no_end_gives_way_to_one_that_names_the_fix():
    rows = [("CVE-1", "GO-1", "*"), ("CVE-1", "GHSA-1", "<6.7.4"), ("CVE-2", "GO-2", "<1.5.1"), ("CVE-2", "GHSA-2", "<1.6.0"), ("CVE-3", "GO-3", ">=2.0.0"), ("CVE-3", "GHSA-3", "<=2.9"),
            ("CVE-4", "GHSA-4", "<4")]
    assert [r[1] for r in libraries._closer(rows, "GO-")] == ["GHSA-1", "GO-2", "GO-3", "GHSA-4"]        # "<=2.9" is the newest version at the time, not a fix


def _nvd(cve: str, *matches: dict) -> dict:
    return {"cve": {"id": cve, "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, **m} for m in matches]}]}]}}


def test_nvd_ranges():
    openssl = "cpe:2.3:a:openssl:openssl:{}:*:*:*:*:*:*:*".format
    feed = {"vulnerabilities": [
        _nvd("CVE-2026-1", {"criteria": openssl("*"), "versionStartIncluding": "3.0.0", "versionEndExcluding": "3.0.7"},
             {"criteria": openssl("*"), "versionStartExcluding": "1.0", "versionEndIncluding": "1.0.2"}),
        _nvd("CVE-2026-2", {"criteria": "cpe:2.3:a:openssl:openssl:3.2.0:beta1:*:*:*:*:*:*"}),
        _nvd("CVE-2026-3", {"criteria": openssl("*")}),                                                        # no range known
        _nvd("CVE-2026-4", {"criteria": openssl("1.1.1"), "vulnerable": False}),                               # the platform it runs on
        _nvd("CVE-2026-5", {"criteria": "cpe:2.3:a:other:thing:1.0:*:*:*:*:*:*:*"})]}
    found = libraries.nvd_ranges(feed, {"openssl:openssl"})
    assert found == {"CVE-2026-1": {"openssl:openssl": ">=3.0.0 <3.0.7 || >1.0 <=1.0.2"}, "CVE-2026-2": {"openssl:openssl": "=3.2.0beta1"},
                     "CVE-2026-3": {}, "CVE-2026-4": {}, "CVE-2026-5": {}}


def test_nvd_rows_are_replaced_cve_by_cve(tmp_path):
    projects = {"openssl:openssl", "gnu:tar"}
    assert libraries.write_nvd(tmp_path, {"CVE-2026-1": {"openssl:openssl": "<3.0.7"}, "CVE-2026-2": {"gnu:tar": "<1.35"}}, projects, whole=True) == 2
    # The next day's changes: one CVE's range is corrected, another no longer names the project.
    libraries.write_nvd(tmp_path, {"CVE-2026-1": {"openssl:openssl": "<3.0.8"}, "CVE-2026-2": {}}, projects)
    assert (tmp_path / "libraries" / "nvd.tsv").read_text() == "openssl:openssl\tCVE-2026-1\t<3.0.8\n"
    # A project that no name leads to any more goes.
    libraries.write_nvd(tmp_path, {}, {"gnu:tar"})
    assert (tmp_path / "libraries" / "nvd.tsv").read_text() == ""


def test_nvd_files_cut_short_remove_no_ranges(tmp_path):
    held = {f"CVE-2026-{n}": {"gnu:tar": "<1.35"} for n in range(20)}
    libraries.write_nvd(tmp_path, held, {"gnu:tar"}, whole=True)
    assert libraries.write_nvd(tmp_path, dict(list(held.items())[:19]), {"gnu:tar"}, whole=True) == 19         # a full read may drop a few
    assert libraries.write_nvd(tmp_path, dict(list(held.items())[:5]), {"gnu:tar"}, whole=True) == 19


# ---------------------------------------------------------------- what a component is

@pytest.mark.parametrize("component,expected", [
    ({"name": "log4j-core", "version": "2.14.1", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core"}, [("Maven", "org.apache.logging.log4j:log4j-core")]),
    ({"name": "Django", "version": "4.2", "purl": "pkg:pypi/Django"}, [("PyPI", "django")]),
    ({"name": "@babel/traverse", "version": "7.22.0"}, [("npm", "@babel/traverse")]),
    ({"name": "github.com/gin-gonic/gin", "version": "v1.9.0"}, [("Go", "github.com/gin-gonic/gin")]),
    ({"name": "org.jsoup:jsoup", "version": "1.14.2"}, [("Maven", "org.jsoup:jsoup")]),
    ({"name": "lodash", "version": "4.17.15"}, [("npm", "lodash")]),
    ({"name": "OpenSSL", "version": "1.1.1k"}, [(NVD, "openssl:openssl")]),
    ({"name": "openssl", "version": "1.1.1k-12.el8_9"}, []),                                # a distribution's build
    ({"name": "openssl", "version": "1.1.1k", "pkg": "distro"}, []),
    ({"name": "util", "version": "1.0.0"}, []),                                             # five ecosystems have one
    ({"name": "lodash", "version": ""}, []),
    ({"name": "redis", "version": "18.19.4", "purl": "pkg:helm/bitnami/redis"}, []),        # the chart's version, not Redis's
    ({"name": "redis", "version": "7.2.4", "purl": "pkg:docker/library/redis"}, []),
])
def test_what_a_component_is(names, component, expected):
    assert names.of(component) == expected


@pytest.mark.parametrize("name,version,purl,expected", [
    ("elasticsearch", "7.17.11", "", "elasticsearch"), ("elasticsearch", "9.5.1", "pkg:pypi/elasticsearch", None), ("elasticsearch", "7.17.11", "pkg:gem/elasticsearch", None),
    ("openssl", "3.2.4", "pkg:gem/openssl", None), ("openssl", "3.0.5", "pkg:generic/openssl", "openssl"), ("minio", "7.2.20", "pkg:pypi/minio", None),
    ("grafana", "10.0.0", "pkg:helm/grafana", None), ("docker.io/grafana/grafana", "12.0.3", "pkg:oci/grafana/grafana", "grafana"), ("node", "22.1.0", "pkg:npm/node", "nodejs"),
    ("bind", "9.18.1", "", "bind"), ("bind", "", "", "bind"), ("bind", "1.0.0", "", None), ("brotli", "0.1.2", "", None), ("brotli", "0.6.0", "", "brotli")])
def test_a_package_that_only_shares_a_programs_name(names, name, version, purl, expected):
    """A client library, a language's binding and a Helm chart are called what the program is called."""
    assert names.catalog.match_component(name, version, purl=purl) == expected


def test_version_tells_two_projects_of_one_name_apart(names):
    npm, gnu = names.of({"name": "tar", "version": "6.2.1"}), names.of({"name": "tar", "version": "1.34"})
    assert npm == [("npm", "tar")] and gnu == [(NVD, "gnu:tar")]


@pytest.mark.parametrize("name,version,first,among", [
    ("Apache Tomcat", "9.0.80", "org.apache.tomcat:tomcat", {"org.apache.tomcat:tomcat-catalina", "org.apache.tomcat:tomcat-coyote", "org.apache.tomcat.embed:tomcat-embed-core"}),
    ("Spring Framework", "5.3.30", "org.springframework:spring-framework-bom", {"org.springframework:spring-webmvc", "org.springframework:spring-webflux"}),
    ("Apache ActiveMQ", "5.14.5", "org.apache.activemq:apache-activemq", {"org.apache.activemq:activemq-broker", "org.apache.activemq:activemq-web-console"}),
    ("Ruby on Rails", "6.0.3.4", "rails", {"actionpack", "activestorage"}),
    ("Spring Boot", "v2.7.6", "org.springframework.boot:spring-boot", {"org.springframework.boot:spring-boot-autoconfigure"}),
    ("PyTorch", "2.7.1", "torch", set()),
])
def test_a_project_whose_advisories_are_filed_under_its_packages(names, name, version, first, among):
    whole = [package for _, package in names.of({"name": name, "version": version})]
    assert whole[0] == first and among <= set(whole)


@pytest.mark.parametrize("name,version,package", [
    ("tomcat-coyote", "9.0.80", "org.apache.tomcat:tomcat-coyote"), ("Apache Tomcat Embed Core", "9.0.80", "org.apache.tomcat.embed:tomcat-embed-core"),
    ("Spring Web", "5.3.30", "org.springframework:spring-web"), ("spring-aop", "5.3.30", "org.springframework:spring-aop"), ("activemq-client", "5.16.0", "org.apache.activemq:activemq-client"),
])
def test_a_module_s_own_name_means_that_module(names, name, version, package):
    assert names.of({"name": name, "version": version}) == [("Maven", package)]


def test_a_package_url_means_that_package_alone(names):
    assert names.of({"name": "rails", "version": "7.1.3", "purl": "pkg:gem/rails"}) == [("RubyGems", "rails")]
    assert names.of({"name": "tomcat", "version": "9.0.80", "purl": "pkg:maven/org.apache.tomcat/tomcat"}) == [("Maven", "org.apache.tomcat:tomcat")]


def test_a_package_that_came_with_a_later_version_of_the_whole(names):
    """Its advisory says "5.3.39 and earlier", which a release without the package also is."""
    webflux = ("Maven", "org.springframework:spring-webflux")
    assert webflux not in names.of({"name": "Spring Framework", "version": "4.3.30.RELEASE"}) and webflux in names.of({"name": "Spring Framework", "version": "5.0.0.RELEASE"})
    assert names.since[webflux] == "5.0" and ("Maven", "org.springframework:spring-core") not in names.since


def test_an_advisory_of_any_package_reaches_the_whole(names, tmp_path):
    (tmp_path / "libraries").mkdir()
    (tmp_path / "libraries" / "maven.tsv").write_text("org.apache.tomcat:tomcat-catalina\tGHSA-1\tCVE-2016-8735\t>=8.5.0 <8.5.7\norg.apache.tomcat:tomcat-coyote\tGHSA-2\tCVE-2026-24733\t<9.0.113\n")
    listed = [{"name": "Apache Tomcat", "version": "8.5.6"}, {"name": "Apache Tomcat", "version": "9.0.80"}, {"name": "tomcat-coyote", "version": "8.5.6"}]
    assert match(listed, names, Advisories(tmp_path)) == {0: ("CVE-2016-8735", "CVE-2026-24733"), 1: ("CVE-2026-24733",), 2: ("CVE-2026-24733",)}


@pytest.mark.parametrize("name,version,expected", [
    ("useragent", "2.3.0", ("npm", "useragent")), ("useragent", "0.16.11", None),                    # GitLab's is the Ruby gem
    ("python-jwt", "1.6.1", ("PyPI", "pyjwt")), ("python-jwt", "3.3.4", ("PyPI", "python-jwt")), ("python-jwt", "2.0.1", None),          # a release of both
    ("debug", "4.3.4", ("npm", "debug")), ("debug", "0.2.1", None), ("debug", "1.11.1", None), ("diff", "4.0.1", ("npm", "diff")), ("diff", "10.0.0", ("npm", "diff")), ("diff", "3.3", None),
    ("json5", "1.0.1", ("npm", "json5")), ("json5", "0.9.25", None), ("cbor2", "5.6.2", ("PyPI", "cbor2")), ("cbor2", "2.4.1", None), ("eventsource", "1.0.7", ("npm", "eventsource")), ("EventSource", "0.0.17", None),
    ("Gson", "2.8.6", ("Maven", "com.google.code.gson:gson")), ("gson", "0.6.1", None), ("xmlsec", "2.2.6", ("Maven", "org.apache.santuario:xmlsec")), ("xmlsec", "1.3.6", None),
    ("xalan", "2.7.2", ("Maven", "xalan:xalan")), ("xalan", "1.11", None), ("nekohtml", "1.9.13", None), ("nekohtml", "1.9.22.noko1", ("Maven", "org.nokogiri:nekohtml")),
    ("batik", "1.14", ("Maven", "org.apache.xmlgraphics:batik")), ("batik", "1.16.0-35", None),                    # JetBrains' own build
])
def test_a_version_that_another_project_of_the_name_released(names, name, version, expected):
    """Told apart by the releases that npm, PyPI, RubyGems and Maven Central list for the name."""
    assert next(iter(names.of({"name": name, "version": version})), None) == expected


def test_left_out_components(names):
    """The version numbers of these say too little: see `left_out` in catalog/library_names.yaml."""
    for name, version in (("Linux kernel", "5.10.0"), ("OpenJDK", "17.0.2"), ("curl", "4.8.0")):
        assert names.of({"name": name, "version": version}) == [], name
    assert names.of({"name": "curl", "version": "8.4.0"}) == [(NVD, "haxx:curl")]
    assert set(names.left_out) <= set(catalog.load().components), "left_out names a component that is not on the watchlist"


def test_reviewed_names_are_well_formed(names):
    for name, options in names.named.items():
        for pattern, targets in options:
            for ecosystem, package in targets:
                assert ecosystem == NVD and re.fullmatch(r"[^:\s]+:[^:\s]+", package) or ecosystem in libraries.ECOSYSTEMS, (name, ecosystem, package)
        assert [p for p, _ in options[:-1]].count(None) == 0, f"{name}: an entry without a version comes before others and hides them"
    assert set(names.modules) <= set(names.catalog.components), "modules names a component that is not on the watchlist"
    for listed in [*names.modules.values(), *(targets for options in names.named.values() for _, targets in options if len(targets) > 1)]:
        assert len(listed) == len(set(listed)), f"{listed[0]}: a package named twice"
        assert listed[0] not in names.since, f"{listed[0]} stands for the whole, so it can't have come later"
    assert all(version_key(ecosystem, since) is not None for (ecosystem, _), since in names.since.items())


@pytest.mark.parametrize("component,expected", [
    ({"name": "lodash", "version": "4.17.15", "purl": "pkg:npm/lodash"}, "npm"),
    ({"name": "abdera-core", "version": "1.1", "purl": "pkg:maven/org.apache.abdera/abdera-core"}, "maven/org.apache.abdera/abdera-core"),
    ({"name": "@babel/core", "version": "7.24.0", "purl": "pkg:npm/@babel/core"}, "npm"),
    ({"name": "lodash", "version": "4.17.15"}, "~npm"),
    ({"name": "OpenSSL", "version": "3.0.1"}, "~cpe/openssl:openssl"),
    ({"name": "Apache Tomcat", "version": "9.0.80"}, "~maven/org.apache.tomcat/tomcat"),
    ({"name": "Something Proprietary", "version": "1.0"}, ""),
])
def test_coordinate_says_what_was_worked_out(names, component, expected):
    assert coordinate(component, names) == expected


# ---------------------------------------------------------------- the comparison

@pytest.fixture
def advisories(tmp_path):
    folder = tmp_path / "libraries"
    folder.mkdir()
    (folder / "npm.tsv").write_text("lodash\tGHSA-35jh\tCVE-2021-23337\t<4.17.21\nlodash-es\tGHSA-35jh\tCVE-2021-23337\t<4.17.21\nlodash\tGHSA-p6mc\tCVE-2020-8203\t>=3.7.0 <4.17.19\n")
    (folder / "go.tsv").write_text("github.com/moby/moby\tGO-2024-2466\tCVE-2023-28840\t<20.10.24\ngolang.org/x/net\tGHSA-4374\tCVE-2023-39325\t<0.17.0\ngolang.org/x/net\tGO-2023-2102\tCVE-2023-39325\t<0.17.0\n")
    (folder / "nvd.tsv").write_text("openssl:openssl\tCVE-2022-3602\t>=3.0.0 <3.0.7\n")
    return Advisories(tmp_path)


def test_match_finds_affected_versions_by_position(names, advisories):
    found = match([{"name": "lodash", "version": "4.17.15"}, {"name": "lodash", "version": "4.17.21"}, {"name": "OpenSSL", "version": "3.0.5"},
                   {"name": "golang.org/x/net/http2", "version": "v0.15.0"}, {"name": "left-pad", "version": "1.0.0"}], names, advisories)
    assert found == {0: ("CVE-2020-8203", "CVE-2021-23337"), 2: ("CVE-2022-3602",), 3: ("CVE-2023-39325",)}


def test_entries_that_are_not_compared(names, advisories):
    """An entry a correction calls wrong, and a scanner's guess that the watchlist would not count either."""
    listed = [{"name": "lodash", "version": "4.17.15"}, {"name": "lodash", "version": "4.17.15", "confidence": 0.5}, {"name": "lodash", "version": "4.17.15", "confidence": 0.7}]
    assert set(match(listed, names, advisories)) == {0, 2} and set(match(listed, names, advisories, {0: 3})) == {2}


def test_a_corrected_entry_stays_on_the_list_and_leads_to_nothing(names, advisories, tmp_path):
    inventory = {"supplier": "Example", "product": "Gateway", "version": "1", "url": "https://example.com/list", "components": [
        {"name": "lodash", "version": "4.17.15"}, {"name": "lodash", "version": "4.17.10"}]}
    notices.write_inventory(tmp_path / "notices" / "example" / "gateway.json", inventory)
    rule = {"supplier": "Example", "_product": re.compile("Gateway"), "_name": re.compile("lodash"), "_version": re.compile(r"4\.17\.10")}
    out = build.build_inventories(tmp_path, tmp_path / "site", None, names, advisories, [rule])
    assert [i for i, *_ in out["example/gateway"]["listed"][0][1]] == [0]
    assert json.loads((tmp_path / "site" / "inventory" / "example__gateway.json").read_text())[0]["c"] == [["lodash", "4.17.15", "~npm"], ["lodash", "4.17.10"]]


def test_a_group_made_up_by_a_scanner(names, tmp_path):
    """Syft guesses the Maven group of a jar that doesn't name one. The reviewed name of the jar has the real group."""
    (tmp_path / "libraries").mkdir()
    (tmp_path / "libraries" / "maven.tsv").write_text("org.freemarker:freemarker\tGHSA-1\tCVE-2026-1001\t<2.3.35\norg.lz4:lz4-java\tGHSA-2\tCVE-2025-12183\t<1.8.1\n")
    held = Advisories(tmp_path)
    found = lambda purl, version: match([{"name": purl.rsplit("/", 1)[1], "version": version, "purl": purl}], names, held)
    assert found("pkg:maven/org.freemarker.freemarker/freemarker", "2.3.34") == {0: ("CVE-2026-1001",)} == found("pkg:maven/freemarker/freemarker", "2.3.34")
    assert found("pkg:maven/com.example.fork/freemarker", "2.3.34") == {}          # somebody's own package of the same name
    assert found("pkg:maven/org.freemarker.freemarker/freemarker", "2.3.35") == {}
    assert names.guessed({"name": "@types/lodash", "version": "4.17.15", "purl": "pkg:npm/@types/lodash"}) == []


def test_a_go_module_below_another_has_versions_of_its_own(names, advisories):
    assert match([{"name": "github.com/moby/moby", "version": "v1.13.1"}, {"name": "github.com/moby/moby/api", "version": "v1.54.1"}], names, advisories) == {0: ("CVE-2023-28840",)}
    # A package's path stands for its module only where the list doesn't hold the module itself.
    both = [{"name": "golang.org/x/net/http2", "version": "v0.15.0"}, {"name": "golang.org/x/net", "version": "v0.20.0"}]
    assert match(both, names, advisories) == {} and match(both[:1], names, advisories) == {0: ("CVE-2023-39325",)}


def test_a_distribution_that_hides_its_builds_is_not_compared_with_nvd(names, advisories):
    """Some vendors list "curl-minimal 7.76.1" with the distribution's part cut off; the base packages give it away."""
    listed = [{"name": "openssl", "version": "3.0.5"}, {"name": "lodash", "version": "4.17.15"}, {"name": "basesystem", "version": "11"}]
    assert match(listed, names, advisories) == {1: ("CVE-2020-8203", "CVE-2021-23337")}
    listed[2]["pkg"] = "distro"                          # a list that marks its distribution's packages can be trusted on the rest
    assert 0 in match(listed, names, advisories)


def test_an_ecosystem_s_own_advisory_stands_for_its_copy(advisories):
    packages = advisories.by_cve()
    assert packages["CVE-2023-39325"] == [("Go", "golang.org/x/net", "<0.17.0", "GO-2023-2102")]
    assert [p[1] for p in packages["CVE-2021-23337"]] == ["lodash", "lodash-es"]      # the project before its repackaging
    assert "CVE-2022-3602" not in packages                                            # NVD's rows are on the page already


def test_stored_tables_can_be_read():
    held = Advisories(ROOT / "data")
    assert len(held.rows) > 10000
    assert "CVE-2021-44228" in held.cves("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1")
    assert "CVE-2021-44228" not in held.cves("Maven", "org.apache.logging.log4j:log4j-core", "2.17.1")
    assert "CVE-2014-0160" in held.cves(NVD, "openssl:openssl", "1.0.1f") and "CVE-2014-0160" not in held.cves(NVD, "openssl:openssl", "1.0.1g")


@pytest.mark.parametrize("name,purl,module", [
    ("github.com/go-git/go-git/v5", "pkg:golang/github.com/go-git/go-git", "github.com/go-git/go-git/v5"),
    ("go.etcd.io/etcd/client/pkg/v3", "pkg:golang/go.etcd.io/etcd/client", "go.etcd.io/etcd/client/pkg/v3"),
    ("github.com/go-git/go-git/v5", "pkg:golang/github.com/go-git/go-git/v5", "github.com/go-git/go-git/v5"),
    ("golang.org/x/net/idna", "pkg:golang/golang.org/x/net", "golang.org/x/net"),
    ("github.com/other/thing/v5", "pkg:golang/github.com/go-git/go-git", "github.com/go-git/go-git"),
])
def test_a_go_module_from_version_2_on_keeps_its_suffix(names, name, purl, module):
    component = {"name": name, "version": "v5.16.2", "purl": purl}
    assert names.of(component) == [("Go", module)]
    assert libraries.coordinate(component, names) == ("golang" if name == module else "golang/" + module)
