"""Names, versions and labels of the packages in a distribution's release.

A vendor's VEX file lists every binary, debug and source package of a fix for each architecture, under IDs such as
"openssh-0:8.7p1-38.el9_4.1.src" and "nodejs-1:22.23.1-1.module+el8.10.0+24500+8eb51621.x86_64::nodejs:22". What a
reader compares with their own system is the package and the build that has the fix. Red Hat's newer files name the
source package before a binary ("openssh/openssh-server") and the module before both ("nodejs:24/nodejs/npm").
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Iterable
from urllib.parse import unquote

DETAIL_LIMIT = 160
PACKAGE = re.compile(
    r"(?P<name>.+?)-(?:\d+:)?(?P<version>[^-:]+-[^-]+?)(?:\.(?P<arch>src|nosrc|noarch|x86_64|i[3-6]86|aarch64|armv7hl|ppc64le|ppc64|ppc|s390x|s390|ia64|riscv64))?$")
ONE_PART = re.compile(r"(?P<name>.+?)(?:-(?P<version>v?\d+(?:\.\d+)+))?-\d+:(?P<last>v?\d[^-:/]*)$")      # "quay/quay-rhel9-0:v3.17.2", an image's; "elasticsearch6-container-v6.8.1-0:120"
MOVED_EPOCH = re.compile(r"-\d+:(?P<rest>.+)$")                # "kpatch-patch-0:4_18_0-553-1-2.el8_10.src": in the middle of the name
SIDE_PACKAGES = re.compile(r"-(?:debuginfo|debugsource|debuginfo-common.*|devel|doc|docs|common|libs|javadoc|32bit|64bit|lang)(?:-32bit|-64bit)?$")
DEBUG = re.compile(r"-debug(?:info|source)(?:-common.*)?$")
ARCH = re.compile(r"-(?:x86_64|amd64|aarch64|arm64|ppc64le|s390x)$")
RELEASE = re.compile(r"\d|[a-z]+\d*[a-z]*\.\S*\d", re.I)       # 38.el9_4.1, lp154.2.1; not the "ibm" of java-1.8.0-ibm
REPOSITORY = re.compile(r"@(src|noarch|x86_64|aarch64|ppc64le|s390x)(?:@.*)?$")      # "python3-pip-0:26.2-0.1.hum1@noarch@public-hummingbird-x86_64-rpms"
IN_STREAM = re.compile(r"(?P<stream>[\w.+-]+:[\w.+-]+)(?::\d{16,}:[\w.+-]+)?/(?P<package>.+)")      # "nodejs:22", with or without the module's build and its context
SOURCE = re.compile(r"(?P<name>[^/]+?)(?:-\d+:[^/]+)?\.src$")
OF_MODULE = re.compile(r"[:-]\d{16,}\.\w+\.src$")             # "nodejs-0:22-9090020261215153255.rhel9.src" has the module's build for a version
NAMED_OTHERWISE = {"container-tools": "podman", "idm": "ipa", "virt": "qemu-kvm", "virt-devel": "qemu-kvm"}      # RHEL 8's modules, each with a dozen packages or more
PLATFORM = re.compile(r"el\d+(?:[_.]\d+)?[a-z]*")               # of 5.14.0-611.5.1.el9_7, of 22.23.1-1.module+el8.10.0+24500, of 1.11.3-1.el8eap

Packages = dict[str, tuple[str, bool]]         # name (with "::" and its module's stream) -> (version, whether it is the source package)


def clip(text: str, limit: int = DETAIL_LIMIT) -> str:
    """The text, cut after an entry of a list or a word when it is too long: half a version would be another version."""
    text = re.sub(r"\s+", " ", text or "").strip()
    if len(text) <= limit:
        return text
    end = max(text.rfind(", ", limit - 40, limit), text.rfind("; ", limit - 40, limit))
    if end < 0:
        end = text.rfind(" ", limit // 2, limit)
    return text[: end if end > 0 else limit - 1].rstrip(" ,;") + "…"


def some(items: list[str], keep: int, noun: str = "more") -> str:
    return ", ".join(items[:keep]) + (f" (+{len(items) - keep} {noun})" if len(items) > keep else "")


def in_stream(ref: str) -> str:
    """A component ID with its module's stream behind it, the way Red Hat's older files mostly write it:
    "nodejs:22/npm" -> "npm::nodejs:22". One release can have a fix in each stream."""
    m = IN_STREAM.fullmatch(ref)
    return f"{m['package']}::{m['stream']}" if m else ref


def package(ref: str) -> tuple[str, str, bool]:
    """(name, version, whether it is a source package) for a component ID or a container image's path, which goes
    without its registry: "openshift4/ose-cli" is what a release without a fix is listed under."""
    if "@sha256" in ref:
        return re.sub(r"^[\w-]+(?:\.[\w-]+)+(?::\d+)?/", "", ref.split("@")[0]), "", False
    ref, _, stream = in_stream(unquote(ref)).partition("::")
    ref, stream = REPOSITORY.sub(r".\1", ref), stream and f"::{stream}"
    if m := ONE_PART.fullmatch(ref):
        return ARCH.sub("", m["name"]) + stream, "-".join(filter(None, (m["version"], m["last"]))), False
    m = PACKAGE.match(ref)
    if m and re.match(r"v?\d", m["version"]) and RELEASE.match(m["version"].split("-")[1]):
        name = MOVED_EPOCH.sub(lambda e: "" if m["name"][:e.start()].endswith(e["rest"]) else "-" + e["rest"], m["name"])
        return ARCH.sub("", name) + stream, m["version"], m["arch"] in ("src", "nosrc")
    source = ref.endswith(".src")
    return (ref[:-4] if source else ARCH.sub("", ref)) + stream, "", source


def builds(versions: Iterable[str]) -> str:
    """The builds of one package that have a fix, in one release: the oldest for each platform. "5.14.0-570.62.1.el9_6 or
    5.14.0-611.5.1.el9_7"; "1.11.3-1.el8eap or .el9eap" when the platform is all that differs."""
    oldest: dict[str, str] = {}
    for v in sorted(versions, key=lambda v: ([int(n) for n in re.findall(r"\d+", v)], v)):
        m = PLATFORM.search(v)
        oldest.setdefault(m[0] if m else "", v)
    said: list[str] = []
    for v in oldest.values():
        head, mark, platform = v.rpartition(".el")
        said.append(mark + platform if mark and any(s.startswith(head + mark) for s in said) else v)
    return " or ".join(said)


def source_names(refs: Iterable[str]) -> frozenset[str]:
    """The source packages among one release's component IDs, so that "openssh/openssh-server" can be told from the image
    "openshift4/ose-cli" and from "tomcat9/tomcat", a package from one of Amazon's topics."""
    return frozenset(m["name"] for m in (SOURCE.match(in_stream(ref).partition("::")[0]) for ref in refs if ".src" in ref) if m)


def gather(refs: Iterable[str], sources: frozenset[str] = frozenset()) -> Packages:
    """One status's packages in one release, from their component IDs."""
    found: dict[str, dict[bool, set[str]]] = {}
    for ref in refs:
        if OF_MODULE.search(ref):
            continue                                         # the module's packages, listed next to it, have the versions
        name, version, source = package(ref)
        of, _, binary = name.partition("/")
        found.setdefault(binary if binary and of in sources else name, {}).setdefault(source, set()).add(version)
    return {n: (builds(v.get(True) or v[False]), True in v) for n, v in found.items()}


def without_debug(by_status: dict[str, Packages]) -> dict[str, Packages]:
    """A release's packages by status, without the debug packages, unless it lists nothing else: "not affected" is true of
    them, and says nothing of the package they belong to."""
    kept = {st: {n: v for n, v in held.items() if not DEBUG.search(n.partition("::")[0])} for st, held in by_status.items()}
    return {st: held for st, held in kept.items() if held or not by_status[st]} if any(kept.values()) else by_status


def leads(name: str) -> tuple:
    """Sort key that puts the package a reader knows first: the kernel before the tools built from it,
    then shorter names, since a fix's side packages extend the main one's name."""
    return (("kernel", "kernel-default", "linux").index(name) if name in ("kernel", "kernel-default", "linux") else 3,
            not name.startswith("kernel"), len(name), name)


def _newest_stream(stream: str) -> tuple:
    module, _, version = stream.partition(":")
    return module, [-int(n) for n in re.findall(r"\d+", version)], version


UPSTREAM = re.compile(r"(?:\d+:)?(?P<version>\S+?)(?:-[^-\s]+)?(?=\s|$)")       # 8.7p1 of "1:8.7p1-38.el9_4.1"
COLLECTION = re.compile(r"(?:rh-)?(?P<name>[a-z]+(?:-[a-z]+)*)\d+")                # "httpd24", "rh-php56": the package that installs a Software Collection


def _upstream(version: str) -> str:
    m = UPSTREAM.match(version)
    return m["version"] if m else ""


def _titled(title: str) -> set[str]:
    """What a title is about: {"golang"} for "golang: net/http: ...", {"podman", "buildah"} for "podman, buildah: ..."."""
    return set(re.split(r"[,/ ]+", title.partition(":")[0].lower())) if ":" in title else set()


def _main(packages: Packages, module: str, title: str = "") -> list[str]:
    """The packages that stand for the rest: the source packages when there are any (every binary of a fix is built from
    them) and the container images beside them, else the binaries, without their side packages. The one that the title
    names, or that a module is named after or known for, stands for the module. Those with a version and those without are
    told apart. A binary goes with another when its name only extends that one's and the version is the same."""
    about = {n for n in packages if n.lower() in _titled(title)} if module else set()
    if about:
        return sorted(about, key=leads)
    for name in (module, NAMED_OTHERWISE.get(module) or re.sub(r"\d$", "", module)):                 # "python27" has python2
        if name in packages:
            return [name]
    use: Packages = {}
    for with_version in (True, False):
        same = {n: v for n, v in packages.items() if bool(v[0]) == with_version}
        built = {n.rpartition("/")[0] for n, v in same.items() if v[1]}      # Amazon's "ruby3.0/ruby" stands for what else is in ruby3.0
        use.update({n: v for n, v in same.items() if not built or v[1] or n.rpartition("/")[0] not in built | {""}})
    use = {n: v for n, v in use.items() if not ((m := COLLECTION.fullmatch(n)) and f"{n}-{m['name']}" in use)}
    names: list[str] = []
    for n in sorted({n: v for n, v in use.items() if not SIDE_PACKAGES.search(n)} or use, key=lambda n: (n.lower() not in _titled(title), *leads(n))):
        with_another = any(n.startswith(k + "-") and _upstream(use[n][0]) == _upstream(use[k][0]) for k in names)
        if "/" in n or use[n][1] or not with_another:      # openssh-askpass goes with openssh; openshift4/ose-cli-artifacts is an image of its own, linux-6.12 a kernel
            names.append(n)
    return names


def labels(packages: Packages, with_version: bool, title: str = "") -> list[str]:
    """'openssh 8.7p1-38.el9_4.1' for each of the main packages, 'nodejs 22.23.1-1.module+el8.10.0+24500 (nodejs:22)' for a module's."""
    streams: dict[str, Packages] = defaultdict(dict)
    for key, held in packages.items():
        name, _, stream = key.partition("::")
        streams[stream][name] = held
    return [" ".join(x for x in (n, held[n][0] if with_version else "", stream and f"({stream})") if x)
            for stream, held in sorted(streams.items(), key=lambda kv: _newest_stream(kv[0])) for n in _main(held, stream.partition(":")[0], title)]


def package_label(packages: Packages, with_version: bool, title: str = "") -> str:
    """The labels in one line: as many as fit, up to three. A version cut in half would be a wrong one."""
    each = labels(packages, with_version, title)
    return clip(next((text for keep in (3, 2) if len(text := some(each, keep)) <= DETAIL_LIMIT), some(each, 1)))


# ---------------------------------------------------------------- Azure Linux, in Microsoft's VEX directory

AZURE_RELEASE = re.compile(r"^(?:Azure Linux|(?P<mariner>CBL[- ]?Mariner)) (?P<version>\d+(?:\.\d+)?)$", re.I)
AZURE_PACKAGE = re.compile(r"^<?(?:azl|cbl|cm)\d* (?P<name>\S+) (?:\d+:)?(?P<version>\S+)$", re.I)
AZURE_LABEL = re.compile(r"(?:^|<)(?:azl|cbl|cm)\d+ \S+ \S*\d|\.(?:azl|cbl|cm)\d+$", re.I)      # "azl3 net-snmp 0:5.9.4-1.azl3", with or without "on Azure Linux 3.0", where a product or its version should be
AZURE_FIX = re.compile(r"(?:\d+:){0,2}(?P<build>\d[^:]*[.-][^:]*):")            # not the 0 of "0:-.cbl2:Security Update:https://…", which names no build
AZURE_MARK = re.compile(r"\.(?:azl|cbl|cm)\d+$")


def version_numbers(build: str) -> list[int]:
    return [int(n) for n in re.findall(r"\d+", build)]


def azure_packages(doc: dict) -> dict[str, tuple[str, str, str]]:
    """product_id -> (release, package, build) for each package in one of the files."""
    tree, full = doc.get("product_tree") or {}, {}
    stack = list(tree.get("branches") or [])
    while stack:
        branch = stack.pop()
        leaf = branch.get("product")
        if leaf and leaf.get("product_id"):
            full[leaf["product_id"]] = str(leaf.get("name") or branch.get("name") or "")
        stack.extend(branch.get("branches") or [])
    related = {(r.get("full_product_name") or {}).get("product_id"): (r.get("product_reference") or "", r.get("relates_to_product_reference") or "")
               for r in tree.get("relationships") or []}
    listed = {pid for v in doc.get("vulnerabilities") or [] for pids in (v.get("product_status") or {}).values() for pid in pids or []}
    out = {}
    for pid in listed:
        pair = related.get(pid) or pid.partition("-")[::2]                  # "18987-16820", in either order, in older files
        for component, platform in (pair, pair[::-1]):
            package, release = AZURE_PACKAGE.match(full.get(component, "")), AZURE_RELEASE.match(full.get(platform, ""))
            if package and release:
                out[pid] = ("CBL-Mariner " if release["mariner"] else "Azure Linux ") + release["version"], package["name"], package["version"]
    return out


def azure_fixes(vuln: dict, listed: dict[str, tuple[str, str, str]]) -> dict[tuple[str, str], str]:
    """(release, package) -> the newest build with a fix, "" where the file names none.

    Under "fixed" Microsoft lists the build that was current when the CVE came out. For 97 of 100 CVEs in the kernel it is
    older than the upstream release with the fix, so it still has the flaw. The build to install is in the text of the
    remediation: "0:6.6.159.1-1.azl3:Security Update:https://...", where "fixed" has 6.6.157.1-1.azl3.

    One text can cover two releases and name the build of one: "2.0.0-26.cbl2" for Azure Linux 3.0 too. The other
    release's own build with that version is named there, or the version without the mark when the file lists none."""
    fixed = {listed[pid] for pid in (vuln.get("product_status") or {}).get("fixed") or [] if pid in listed}
    out = {(release, package): "" for release, package, _ in fixed}
    for r in vuln.get("remediations") or []:
        text = AZURE_FIX.match(str(r.get("details") or ""))
        for pid in (r.get("product_ids") or []) if r.get("category") == "vendor_fix" else ():
            if pid not in listed:
                continue
            release, package, current = listed[pid]
            build = text["build"] if text else ""
            if _azure_mark(build) and _azure_mark(current) and _azure_mark(build) != _azure_mark(current):
                bare = AZURE_MARK.sub("", build)
                build = next((b for r_, p_, b in sorted(fixed) if (r_, p_) == (release, package) and AZURE_MARK.sub("", b) == bare), bare)
            out[release, package] = max(out.get((release, package), ""), build, key=version_numbers)
    return out


def _azure_mark(build: str) -> str:
    """The release that a build was made for: "azl3", or "cbl2" for CBL-Mariner 2.0, which also writes "cm2"."""
    mark = AZURE_MARK.search(build)
    return mark[0].replace(".cm", ".cbl") if mark else ""
