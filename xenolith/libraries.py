"""CVEs of the libraries inside a product: which stored component lists name a version that is affected.

A vendor's statement about a CVE is the best answer, and most products have none for most library CVEs.
Their open source notices and SBOMs still say what they ship. This module compares those versions with
the affected ranges that the libraries' own ecosystems publish:

    data/libraries/<ecosystem>.tsv    packages, from OSV.dev (GitHub, Go, PyPA, RustSec, EEF and Drupal advisories)
                                      package <TAB> advisory <TAB> CVEs <TAB> affected versions
    data/libraries/nvd.tsv            projects that belong to no package manager (OpenSSL, zlib), from NVD
                                      vendor:product <TAB> CVE <TAB> affected versions

Affected versions read like ">=2.0 <2.17.1 || <1.2.18 || >8.0 <=8.2 || =3.0-beta1", "*" being every version.

`python -m xenolith libraries` and `spine --nvd` write the files; `build` compares, offline. A component is
compared only when the inventory says what it is: by its package URL, by a name that carries its ecosystem
(@scope/name, github.com/x/y, group:artifact), or by a reviewed name (the watchlist's own patterns and
catalog/library_names.yaml). "util 1.0" exists in five ecosystems and stays unmatched.

Packages of a Linux distribution are left out, because a distribution fixes a flaw without changing the version
(see versions.py). Some vendors list them with the distribution's part of the version cut off ("curl-minimal
7.76.1"), so in a list that names a distribution's own base packages nothing is compared with NVD's ranges.

A match means "this product lists a version that is in the affected range", not "this product is vulnerable".
"""

from __future__ import annotations

import io
import json
import re
import zipfile
from collections.abc import Container
from functools import cached_property, lru_cache
from pathlib import Path
from urllib.parse import quote, unquote

import yaml

from . import fetch
from .catalog import Catalog, Component, normalize_name
from .sources.community_sbom import STATEMENT_CONFIDENCE
from .versions import is_distro_version

EXPORT = "https://storage.googleapis.com/osv-vulnerabilities/{ecosystem}/all.zip"
PAGE = "https://osv.dev/vulnerability/{id}"
ECOSYSTEMS = ("Go", "Maven", "NuGet", "RubyGems", "PyPI", "Packagist", "crates.io", "Hex", "Pub", "npm", "SwiftURL", "GitHub Actions")
PURL_TYPES = {"golang": "Go", "maven": "Maven", "nuget": "NuGet", "gem": "RubyGems", "pypi": "PyPI", "composer": "Packagist",
              "cargo": "crates.io", "hex": "Hex", "pub": "Pub", "npm": "npm", "swift": "SwiftURL", "githubactions": "GitHub Actions"}
PURL = re.compile(r"pkg:([a-z0-9.+-]+)/((?:[^@?#]|(?<=/)@)+)")     # type and path; npm's scopes begin with an @ (pkg:npm/@babel/core)
OWN_VERSIONS = {"helm", "docker", "oci"}     # package URLs of a chart or an image, whose version is not the software's
NVD = "nvd"                                  # what `nvd.tsv` stands for beside the ecosystems

# Two databases often describe one flaw. The ecosystem's own team is the closer source: Go's names the
# module versions exactly, RustSec and the Erlang Ecosystem Foundation review their own packages.
OWN_ADVISORIES = {"Go": "GO-", "crates.io": "RUSTSEC-", "Hex": "EEF-"}

_CVE = re.compile(r"CVE-\d{4}-\d{4,}")


# ---------------------------------------------------------------- versions

_SEMVER = {"Go", "npm", "crates.io", "Hex", "Pub", "NuGet", "SwiftURL", "GitHub Actions"}
_BEFORE = {"dev": 0, "snapshot": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2, "m": 3, "milestone": 3, "pre": 4, "preview": 4,
           "rc": 5, "cr": 5, "c": 5}
_SAME = {"final", "ga", "release", "jre", "android", "stable"}           # 4.1.100.Final is 4.1.100; guava 33.0-jre is 33.0
_LEAD = re.compile(r"^(?:go|v|=|(?:otp|erlang)[-_/ ])\s*(?=\d)", re.I)               # go1.21, v2.0, OTP-27.3.2
_COMMIT = re.compile(r"(?=.*[a-f])[0-9a-f]{7,40}")
_GEM_PLATFORM = re.compile(r"-(?:java|x86|x86_64|x64|aarch64|arm64|arm|universal|mingw|mswin)\b.*$")
# Rebuilds that may carry a fix the version doesn't show: commons-collections 3.2.2.redhat-2, struts 1.2.9-atlassian-1.
_REBUILT = re.compile(r"[.\-+_](?:redhat|jbossorg|fuse|atlassian|cloudera|cdh|hdp|mapr|patched|tuxcare|wso2|odc|sap|liferay|hubspot|tanzu|amzn|databricks|talend|alfresco|esri|wls|oracle|fixed|cf$)", re.I)


@lru_cache(maxsize=None)
def version_key(ecosystem: str, version: str) -> tuple | None:
    """A key that sorts versions as the ecosystem does; None for text that holds no version."""
    v = _LEAD.sub("", version.strip().lower())
    if not re.match(r"\d", v) or re.fullmatch(r"[0-9a-f]{7,40}", v) and not v.isdigit():
        return None
    if ecosystem in _SEMVER:
        core, _, before = v.split("+")[0].partition("-")
        numbers = re.match(r"\d+(?:\.\d+)*", core).group()
        rest = core[len(numbers):].strip(".")                            # go1.21rc2, 1.2.3beta: a pre-release without the hyphen
        before = before or rest
        return _numbers(numbers), (0, *(((0, int(p), "") if p.isdigit() else (1, 0, p)) for p in before.split("."))) if before else (1,)
    if ecosystem == "RubyGems":
        v = _GEM_PLATFORM.sub("", v)
    epoch = 0
    if ecosystem == "PyPI":
        v = v.split("+")[0]
        if m := re.match(r"(\d+)!", v):
            epoch, v = int(m.group(1)), v[m.end():]
    words = re.findall(r"\d+|[a-z]+", v)
    key: list[tuple] = []
    for i, word in enumerate(words):
        if word.isdigit():
            key.append((3, int(word), ""))
        elif word in _SAME:
            continue
        elif word in _BEFORE and (len(word) > 1 or i + 1 < len(words) and words[i + 1].isdigit()) or ecosystem == "RubyGems":
            while key and key[-1] == (3, 0, ""):                         # 2.0.0-beta9 is 2.0-beta9
                key.pop()
            key.append((0, _BEFORE.get(word, 9), word))                  # 1.0a1 is an alpha, 1.0.2a a letter release
        else:
            key.append((2, 0, word))
    while key and key[-1] == (3, 0, ""):
        key.pop()
    return epoch, *key, (1, 0, "")


def _numbers(text: str) -> tuple[int, ...]:
    out = [int(n) for n in text.split(".")]
    while out and not out[-1]:
        out.pop()
    return tuple(out)


@lru_cache(maxsize=None)
def _bounds(ecosystem: str, affected: str) -> tuple:
    """The parsed form of an affected-versions text: ((lowest, lowest included, highest, highest included, exact), ...)."""
    out = []
    for part in affected.split(" || "):
        terms = [re.match(r"(>=|>|<=|<|=)(.+)$", t) for t in part.split(" ") if t != "*"]
        keys = {t.group(1): version_key(ecosystem, t.group(2)) for t in terms if t}
        if len(keys) < len(terms) or None in keys.values():
            continue                                                     # a bound that can't be compared (a date, a commit)
        out.append((keys.get(">=", keys.get(">")), ">=" in keys, keys.get("<=", keys.get("<")), "<=" in keys, keys.get("=")))
    return tuple(out)


def affects(ecosystem: str, affected: str, version: str) -> bool:
    key = version_key(ecosystem, version)
    if key is None:
        return False
    for low, from_low, high, to_high, exact in _bounds(ecosystem, affected):
        if exact is not None:
            if key == exact:
                return True
        elif (low is None or key > low or from_low and key == low) and (high is None or key < high or to_high and key == high):
            return True
    return False


def comparable(version: str) -> bool:
    """A version an upstream project released, whole: not a distribution's or a vendor's rebuild, a range, a branch
    (4.17.x) or a commit ID."""
    return len(version) <= 80 and bool(re.match(r"\d[.\d]*(?:[-_.+]?[0-9a-z])*$", _LEAD.sub("", version.strip()), re.I)) \
        and not re.search(r"\.x\b", version, re.I) and not _COMMIT.fullmatch(version.strip()) and not is_distro_version(version) and not _REBUILT.search(version)


# ---------------------------------------------------------------- OSV.dev

def _affected_text(entry: dict) -> str:
    """OSV's events and versions as one text; "" when the entry says nothing that can be compared. Two databases can say
    "every version" there and the real range beside it: Go's team, for a module whose tags don't follow Go's rules, and
    GitHub, for affected versions whose fixed release it doesn't name ("< 24.0.9")."""
    text = _ranges_text(entry.get("ranges") or [])
    custom = (entry.get("ecosystem_specific") or {}).get("custom_ranges")
    if custom and open_ended(text):
        text = _ranges_text(custom) or text
    end = re.fullmatch(r"(<=?) ?(\S+)", str((entry.get("database_specific") or {}).get("last_known_affected_version_range") or ""))
    if end and open_ended(text) and " || " not in text:
        text = ("" if text == "*" else text + " ") + end[1] + end[2]
    return text or " || ".join(dict.fromkeys("=" + re.sub(r"\s+", "", v) for v in entry.get("versions") or []))


def open_ended(affected: str) -> bool:
    """Whether a range has no end, so that every later version counts as affected."""
    return any(part[:1] in "*>" and "<" not in part for part in affected.split(" || ") if part)


def _ranges_text(ranges: list[dict]) -> str:
    parts = []
    for r in ranges:
        if r.get("type") == "GIT":
            continue
        low = None
        for event in r.get("events") or []:
            (kind, version), = list(event.items())[:1]
            version = re.sub(r"\s+", "", str(version))
            if kind == "introduced":
                if low is not None:
                    parts.append(f">={low}")
                low = version
            elif kind in ("fixed", "last_affected") and low is not None:
                parts.append((f">={low} " if low != "0" else "") + ("<" if kind == "fixed" else "<=") + version)
                low = None
        if low is not None:
            parts.append("*" if low == "0" else f">={low}")
    return " || ".join(dict.fromkeys(parts))


def read_export(body: bytes, ecosystem: str) -> list[tuple[str, str, str, str]]:
    """(package, advisory, CVEs, affected versions) of an ecosystem's export, for its own packages and advisories with a CVE.
    Reports of malicious packages (MAL-) and withdrawn advisories are left out."""
    rows: dict[tuple[str, str], list[str]] = {}
    with zipfile.ZipFile(io.BytesIO(body)) as z:
        for name in z.namelist():
            if name.startswith("MAL-"):
                continue
            d = json.loads(z.read(name))
            if d.get("withdrawn"):
                continue
            cves = sorted({x for k in ("aliases", "upstream") for x in d.get(k) or [] if _CVE.fullmatch(x)}
                          | ({d["id"]} if _CVE.fullmatch(d["id"]) else set()))
            for a in d.get("affected") or [] if cves else []:
                package = a.get("package") or {}
                if not package.get("name") or str(package.get("ecosystem")).split(":")[0] != ecosystem:
                    continue
                if text := _affected_text(a):
                    rows.setdefault((package["name"], d["id"]), [" ".join(cves)]).append(text)
    return [(package, advisory, cves, " || ".join(dict.fromkeys(p for t in texts for p in t.split(" || "))))
            for (package, advisory), (cves, *texts) in sorted(rows.items())]


def _file(data_dir: Path, ecosystem: str) -> Path:
    return data_dir / "libraries" / f"{ecosystem.lower().replace(' ', '-')}.tsv"


def refresh(data_dir: Path, ecosystems=ECOSYSTEMS, folder: Path | None = None, log=print) -> dict[str, int]:
    """Read OSV's exports and write each ecosystem's file. One that fails keeps what it had. `folder` holds exports already downloaded."""
    counts = {}
    for ecosystem in ecosystems:
        local = folder / f"{ecosystem}.zip" if folder else None
        try:
            body = local.read_bytes() if local and local.exists() else fetch.get(EXPORT.format(ecosystem=quote(ecosystem)), timeout=600)
            rows = read_export(body, ecosystem)
        except Exception as e:
            log(f"  ! OSV {ecosystem}: {e}")
            if isinstance(e, fetch.NoAnswer):
                break                                # the others come from the same server
            continue
        path = _file(data_dir, ecosystem)
        held = path.read_text(encoding="utf-8").count("\n") if path.exists() else 0
        if len(rows) < held * 0.7:
            log(f"  ! OSV {ecosystem}: {len(rows)} rows where the last read had {held}; kept the last read")
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join("\t".join(r) + "\n" for r in rows), encoding="utf-8")
        counts[ecosystem] = len(rows)
        log(f"  OSV {ecosystem}: {len(rows)} package advisories with a CVE")
    return counts


# ---------------------------------------------------------------- NVD

def nvd_ranges(feed: dict, projects: set[str]) -> dict[str, dict[str, str]]:
    """{CVE: {vendor:product: affected versions}} for every CVE of one of NVD's files; {} for one that names none of `projects`."""
    out: dict[str, dict[str, str]] = {}
    for item in feed.get("vulnerabilities") or []:
        c = item.get("cve") or {}
        found: dict[str, dict[str, None]] = {}
        for match in (m for conf in c.get("configurations") or [] for n in conf.get("nodes") or [] for m in n.get("cpeMatch") or []):
            fields = [f.replace("\\", "") for f in re.split(r"(?<!\\):", match.get("criteria") or "")]
            key = ":".join(fields[3:5])
            if not match.get("vulnerable") or key not in projects:
                continue
            bounds = [f"{sign}{match[field]}" for field, sign in (("versionStartIncluding", ">="), ("versionStartExcluding", ">"),
                                                                  ("versionEndExcluding", "<"), ("versionEndIncluding", "<=")) if match.get(field)]
            if bounds:
                text = " ".join(bounds)
            elif fields[5] in ("*", "-"):
                continue                       # "every version": NVD writes it when it knows no range
            else:
                text = "=" + fields[5] + (fields[6] if fields[6] not in ("*", "-") else "")
            found.setdefault(key, {})[re.sub(r"(?<=\S)\s+(?![<>=])", "", text)] = None
        out[str(c.get("id") or "").upper()] = {k: " || ".join(v) for k, v in found.items()}
    return out


def write_nvd(data_dir: Path, found: dict[str, dict[str, str]], projects: set[str], whole: bool = False) -> int:
    """Put this run's CVEs in nvd.tsv, in place of what they had; `whole` when every one of NVD's files was read, so
    that a range NVD has dropped goes too. A read that lost a tenth of the rows has files cut short, and drops none."""
    path = _file(data_dir, NVD)
    rows = {(key, cve, text) for cve, keys in found.items() for key, text in keys.items() if text}
    held = [r for line in path.read_text(encoding="utf-8").splitlines() if (r := tuple(line.split("\t")))[0] in projects] if path.exists() else []
    if not whole or len(rows) < 0.9 * len(held):
        rows |= {r for r in held if r[1] not in found}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join("\t".join(r) + "\n" for r in sorted(rows)), encoding="utf-8")
    return len(rows)


# ---------------------------------------------------------------- what a component is

def _component_targets(component: Component) -> list[tuple[str, str]]:
    """[(ecosystem, package)] or [(nvd, vendor:product)] of a watchlist component."""
    m = re.match(r"pkg:([a-z0-9.+-]+)/([^@?#]+)", component.purl or "")
    if m and m.group(1) in PURL_TYPES:
        return [(PURL_TYPES[m.group(1)], package_name(PURL_TYPES[m.group(1)], m.group(2)))]
    cpe = (component.cpe or "").split(":")
    return [(NVD, ":".join(cpe[3:5]))] if len(cpe) >= 5 else []


# Packages only a Linux distribution has: Debian's and Ubuntu's, Red Hat's, OpenEmbedded's.
_BASE_PACKAGES = frozenset("""adduser base-files base-passwd basesystem centos-release chkconfig coreutils-single crypto-policies
    debconf debianutils dpkg glibc-common glibc-minimal-langpack init-system-helpers initscripts lsb-base netbase opkg
    redhat-release rpm-libs shadow-utils update-rc.d usrmerge""".split())


def from_distribution(components: list[dict]) -> bool:
    """Whether a list holds a Linux distribution's packages without saying which of its entries they are."""
    return any(c["name"].strip().lower() in _BASE_PACKAGES and c.get("pkg") != "distro" for c in components)


def package_name(ecosystem: str, path: str) -> str:
    """A package URL's path as this module compares packages: lower case, Maven's group and artifact joined by a colon."""
    path = unquote(path).strip("/").lower()
    if ecosystem == "Maven":
        return path.replace("/", ":")
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", path)
    return path


def package_url_of(component: dict) -> str:
    """A component's stored package URL. In Go, X and X/v5 are different modules with advisories of their own. A scanner can write
    the second as X with a subpath, pkg:golang/X@5.1.0#v5, and the stored URL has no subpath: then the component's name is the module."""
    purl, name = component.get("purl") or "", (component.get("name") or "").strip()
    if purl.startswith("pkg:golang/") and re.search(r"/v\d+$", name) and name.lower().startswith(purl.removeprefix("pkg:golang/").lower() + "/"):
        return "pkg:golang/" + name
    return purl


class Names:
    """What a component of a stored inventory is: [(ecosystem, package)], by package URL, by a name that carries its
    ecosystem, or by a reviewed name."""

    def __init__(self, catalog: Catalog, path: Path):
        self.catalog = catalog
        self.left_out: dict[str, re.Pattern | None] = {}
        self.named: dict[str, list[tuple[re.Pattern | None, list[tuple[str, str]]]]] = {}
        self.modules: dict[str, list[tuple[str, str]]] = {}
        self.since: dict[tuple[str, str], str] = {}
        self.spelled: dict[tuple[str, str], str] = {}       # the packages as the file writes them: "xerces:xercesImpl"
        d = yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else {}
        for ecosystem, entries in (d.get("packages") or {}).items():
            if ecosystem not in ECOSYSTEMS:
                raise ValueError(f"{path.name}: {ecosystem!r} is not an ecosystem of OSV.dev this module reads")
            for name in entries.get("same_name") or []:
                self.spelled[ecosystem, package_name(ecosystem, name)] = str(name)
                self._add(name, None, [(ecosystem, package_name(ecosystem, name))])
            for name, options in (entries.get("other_names") or {}).items():
                for o in options if isinstance(options, list) else [options]:
                    self._add(name, o.get("version"), self._packages(ecosystem, o.get("package") or name))
            for component, packages in (entries.get("modules") or {}).items():
                self.modules[component] = self._packages(ecosystem, packages)
        for project in d.get("projects") or []:
            cpes = project["cpe"] if isinstance(project["cpe"], list) else [project["cpe"]]
            for name in project["names"]:
                self._add(name, project.get("version"), [(NVD, cpe) for cpe in cpes])
        for entry in d.get("left_out") or []:
            self.left_out[entry["component"]] = re.compile(entry["version"]) if entry.get("version") else None

    def _packages(self, ecosystem: str, listed) -> list[tuple[str, str]]:
        """The packages of a list in the file, or its only one. One written {package: version} came with that version of the whole."""
        out = []
        for x in listed if isinstance(listed, list) else [listed]:
            package, since = next(iter(x.items())) if isinstance(x, dict) else (x, None)
            out.append((ecosystem, package_name(ecosystem, package)))
            self.spelled.setdefault(out[-1], str(package))
            if since:
                self.since[out[-1]] = str(since)
        return out

    def _in(self, version: str, targets: list[tuple[str, str]]) -> list[tuple[str, str]]:
        """Those of a project's packages that its release `version` has."""
        key = version_key(targets[0][0], version)
        return [t for t in targets if t not in self.since or key is None or key >= version_key(t[0], self.since[t])]

    def _add(self, name: str, version: str | None, targets: list[tuple[str, str]]) -> None:
        self.named.setdefault(normalize_name(str(name)), []).append((re.compile(version) if version else None, targets))

    @cached_property
    def projects(self) -> set[str]:
        """The "vendor:product" pairs whose ranges nvd.tsv keeps: those a component can lead to."""
        targets = [t for options in self.named.values() for _, ts in options for t in ts]
        targets += [t for c in self.catalog.components.values() if self.left_out.get(c.id, 0) is not None for t in _component_targets(c)]
        return {key for ecosystem, key in targets if ecosystem == NVD}

    def of(self, component: dict) -> list[tuple[str, str]]:
        name, version = normalize_name(component["name"]), (component.get("version") or "").strip()
        if component.get("pkg") == "distro" or not comparable(version) or float(component.get("confidence") or 1) < STATEMENT_CONFIDENCE:
            return []
        m = re.match(r"pkg:([a-z0-9.+-]+)/(.+)$", package_url_of(component))
        if m and m.group(1) in OWN_VERSIONS:
            return []
        if m and m.group(1) in PURL_TYPES:
            ecosystem = PURL_TYPES[m.group(1)]
            return [(ecosystem, package_name(ecosystem, m.group(2)))]
        if re.fullmatch(r"@[\w.-]+/[\w.-]+", name):
            return [("npm", name)]
        if re.fullmatch(r"(?:[\w-]+\.)+[a-z]{2,}/\S+", name):
            return [("Go", name)]
        if re.fullmatch(r"[a-z][\w-]*(?:\.[\w-]+)*:[\w.-]+", name):
            return [("Maven", name)]
        plain = re.sub(r"^v(?=\d)", "", version, flags=re.I)
        for pattern, targets in self.named.get(name, []):
            if pattern is None or pattern.match(plain):
                return self._in(plain, targets)
        found = self.catalog.match_component(name, version, purl=component.get("purl") or "")
        if not found or found in self.left_out and (self.left_out[found] is None or self.left_out[found].match(plain)):
            return []
        if targets := self.modules.get(found):
            module = re.sub(r"[\s_]+", "-", re.sub(r"^(?:the )?apache[-_ ]", "", name))
            return [t for t in targets[1:] if module in (t[1], re.split("[:/]", t[1])[-1].replace("_", "-"))] or self._in(plain, targets)
        return _component_targets(self.catalog.components[found])

    def guessed(self, component: dict) -> list[tuple[str, str]]:
        """The package a jar's package URL means when no advisory knows its group. A scanner that finds no group in a
        jar makes one up from the manifest: it ends in the jar's name (org.mozilla.rhino:rhino) or goes on from the
        real group (io.opentelemetry.extension.trace.propagation). The jar's reviewed name has the real one."""
        m = re.match(r"pkg:maven/(.+)/([^/]+)$", (component.get("purl") or "").lower())
        if not m:
            return []
        group, artifact = m.group(1).replace("/", "."), m.group(2)
        return [t for t in self.of({**component, "name": artifact, "purl": ""}) if t[0] == "Maven"
                and (re.search(rf"(?:^|[.-]){re.escape(artifact)}$", group) or group.startswith(t[1].split(":")[0] + "."))]


def coordinate(component: dict, names: Names) -> str:
    """What a component is, as the site's component lists carry it: the package URL's type when the rest of it is the
    component's name ("npm"), else type and path ("maven/org.apache.abdera/abdera-core"). A "~" in front says the
    census worked it out from a reviewed name; "~cpe/openssl:openssl" is the vendor:product NVD uses."""
    m = PURL.match(package_url_of(component))
    if m:
        kind, path, mark = m.group(1), m.group(2), ""
    else:
        targets = names.of(component)
        if not targets:
            return ""
        (ecosystem, package), mark = targets[0], "~"
        if ecosystem == NVD:
            return f"~cpe/{package}"
        kind = next(k for k, e in PURL_TYPES.items() if e == ecosystem)
        path = package.replace(":", "/") if ecosystem == "Maven" else package
    name = component["name"].strip()
    if kind == "maven":
        name = name.replace(":", "/")
    return f"{mark}{kind}" if unquote(path) == name else f"{mark}{kind}/{path}"


# ---------------------------------------------------------------- the comparison

def _closer(rows: list[tuple[str, str, str]], own: str) -> list[tuple[str, str, str]]:
    """Of two databases' word on one CVE, the one of the ecosystem's own team (OWN_ADVISORIES). Unless that one knows
    no end to the affected versions and the other names the release with the fix."""
    ours = {cve for cve, advisory, _ in rows if advisory.startswith(own)}
    endless = {cve for cve, advisory, affected in rows if advisory.startswith(own) and open_ended(affected)}
    fixed = {cve for cve, advisory, affected in rows if not advisory.startswith(own) and not open_ended(affected) and "<=" not in affected}
    return [r for r in rows if r[0] not in ours or r[1].startswith(own) != (r[0] in endless & fixed)]


class Advisories:
    """The stored tables: {(ecosystem, package): [(CVE, advisory, affected versions)]}, packages in lower case."""

    def __init__(self, data_dir: Path):
        self.rows: dict[tuple[str, str], list[tuple[str, str, str]]] = {}
        self.spelled: dict[tuple[str, str], str] = {}
        for ecosystem in ECOSYSTEMS:
            path = _file(data_dir, ecosystem)
            for line in path.read_text(encoding="utf-8").splitlines() if path.exists() else []:
                package, advisory, cves, affected = line.split("\t")
                key = ecosystem, package_name(ecosystem, package)
                self.spelled[key] = package
                self.rows.setdefault(key, []).extend((cve, advisory, affected) for cve in cves.split())
        for (ecosystem, _), rows in self.rows.items():
            if own := OWN_ADVISORIES.get(ecosystem):
                rows[:] = _closer(rows, own)
        path = _file(data_dir, NVD)
        for line in path.read_text(encoding="utf-8").splitlines() if path.exists() else []:
            project, cve, affected = line.split("\t")
            self.rows.setdefault((NVD, project), []).append((cve, "", affected))
        self._found: dict[tuple[str, str, str], tuple[str, ...]] = {}

    def package(self, ecosystem: str, package: str) -> str:
        """The package whose advisories cover a component. A Go list may name a package of a module, as golang.org/x/net/http2
        in golang.org/x/net. Below any other module a listed path is a module too (github.com/moby/moby/api), with versions of its own."""
        if (ecosystem, package) in self.rows:
            return package
        module = go_module(package) if ecosystem == "Go" else ""
        return module if (ecosystem, module) in self.rows else ""

    def cves(self, ecosystem: str, package: str, version: str) -> tuple[str, ...]:
        """The CVEs whose affected versions include this one."""
        key = ecosystem, package, version
        if key not in self._found:
            held = self.package(ecosystem, package)
            self._found[key] = tuple(sorted({cve for cve, _, affected in self.rows.get((ecosystem, held), [])
                                             if affects(ecosystem, affected, version)})) if held else ()
        return self._found[key]

    def by_cve(self) -> dict[str, list[tuple[str, str, str, str]]]:
        """{CVE: [(ecosystem, package, affected versions, advisory)]}, for the CVE pages; NVD's rows are not repeated there.
        A CVE's packages come by how many advisories each has: the project itself before those that repackage it."""
        out: dict[str, list[tuple[str, str, str, str]]] = {}
        for (ecosystem, package), rows in self.rows.items():
            if ecosystem != NVD:
                seen: dict[tuple[str, str], str] = {}
                for cve, advisory, affected in rows:
                    if seen.setdefault((cve, affected), advisory) == advisory:
                        out.setdefault(cve, []).append((ecosystem, self.spelled[ecosystem, package], affected, advisory))
        for rows in out.values():
            rows.sort(key=lambda r: (-len(self.rows[r[0], package_name(r[0], r[1])]), r))
        return out


def go_module(package: str) -> str:
    """'golang.org/x/net/http2' -> 'golang.org/x/net'; "" for a path that isn't below one of the Go team's modules."""
    parts = package.split("/")
    return "/".join(parts[:3]) if parts[:2] == ["golang.org", "x"] and len(parts) > 3 else ""


def match(components: list[dict], names: Names, advisories: Advisories, wrong: Container[int] = ()) -> dict[int, tuple[str, ...]]:
    """{position in the list: the CVEs whose affected versions include the version listed there}. `wrong` has the
    positions of entries known to be wrong, which are compared with nothing."""
    out = {}
    system = from_distribution(components)
    known = [[] if i in wrong else names.of(c) for i, c in enumerate(components)]
    for i, c in enumerate(components):
        if known[i] and not any(target in advisories.rows for target in known[i]):
            known[i] = names.guessed(c) or known[i]
    listed = {target for targets in known for target in targets}
    for i, c in enumerate(components):
        cves = {cve for ecosystem, package in known[i] if not (system and ecosystem == NVD)
                and not (ecosystem == "Go" and (ecosystem, go_module(package)) in listed)           # its module is on the list, with its own version
                for cve in advisories.cves(ecosystem, package, c["version"].strip())}
        if cves:
            out[i] = tuple(sorted(cves))
    return out
