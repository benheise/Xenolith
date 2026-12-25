"""One name per release for the Linux distributions' statements.

Red Hat and SUSE publish a statement per CVE and *repository*: "Red Hat Enterprise Linux AppStream
(v. 9)", "... BaseOS (v. 9)", "... CodeReady Linux Builder (v. 9)" are all Red Hat Enterprise Linux 9,
and one SUSE service pack is named by its server, SAP, desktop, HPC and module editions. A reader asks
about the release they run, so the repositories and modules of one release share one name here. Streams
and editions that get fixes on their own terms (EUS, E4S, AUS, TUS and ELS; LTSS, SAP, TERADATA and BCL)
keep a name of their own, because a fix in one says nothing about the other. Cloud and container images
repeat their release and are left out.
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

import yaml

RED_HAT_FILE = Path(__file__).resolve().parents[2] / "catalog" / "red_hat_products.yaml"
# CPE names of the distribution: its streams, and the repositories that go with a release. Red Hat also names products of
# their own "rhel_...": Satellite's client (rhel_satellite_client:6 is no RHEL 6), .NET, Software Collections, Atomic Host.
RHEL_KEYS = re.compile(r"^(?:enterprise_linux(?:_eus)?|rhel_(?:eus|e4s|e6s|aus|tus|els|mission_critical|extras(?!_oracle)|common|cluster(?!_suite)|"
                       r"productivity|virtualization|rhn_tools|sjis)(?:_\w+)?)$")
OTHERS = {"rhel_satellite_client": "Red Hat Satellite Client", "rhel_satellite_openvox": "Red Hat Satellite Client",
          "rhel_satellite_tools": "Red Hat Satellite Tools"}
# Some files name these after the platform that they go with: the self-service portal 2.2 is "Red Hat Ansible Automation Platform 2.2".
NAMED_AFTER_ANOTHER = {"ansible_portal", "jboss_enterprise_application_platform_xp"}
# Products with a subscription of their own whose packages Red Hat files as a repository of the release: enterprise_linux:8::fastdatapath.
ADD_ONS = {"fastdatapath": "Fast Datapath", "hypervisor": "Red Hat Virtualization Host", "hypervisor_power": "Red Hat Virtualization Host"}
STREAM = re.compile(r"\b(?P<longlife>EUS[ -]EXTENSION|Long.?Life)\b|\b(?P<code>EUS|E4S|E6S|AUS|TUS)\b", re.I)
STREAM_KEYS = {"enterprise_linux_eus": "EUS", "rhel_eus": "EUS", "rhel_eus_long_life": "EUS Extension", "rhel_e4s": "E4S", "rhel_e6s": "E6S",
               "rhel_aus": "AUS", "rhel_tus": "TUS", "rhel_mission_critical": "AUS"}
ELS = re.compile(r"\bELS\b|Extended Life ?cycle", re.I)
VERSION = re.compile(r"(?:\(\s*v\.?\s*|\bversion\s+|\bRHEL\s)(\d+)(?:\.(\d+))?", re.I)
RHEL_TAIL = re.compile(
    r"(?<!^NVIDIA)\s+(?:for|on)\s+(?:RHEL|Red Hat Enterprise Linux)\b.*$|\s*\(RHEL v\.?\s*\d+\)|\s+-\s+for RHEL.*$|-RHEL-?\d+$|\s+EL-?\d+$", re.I)
# A code in place of a name, in some of the older files: "RHOSSM 2.5", "8Base-MTV-2.4", "10Base-SMTV".
CODE_NAME = re.compile(r"\d+\w*-\S+|[A-Z]{3,}(?:-[A-Z]+)*[ -]\d.*")
PATCH = re.compile(r"(\b\d+\.\d+)(?:\.\d+)+(?:[.\s-]?(?:SP|P|CP|Update)\s?\d+)?(?:\.(?:GA|Final))?$", re.I)


@lru_cache(maxsize=None)
def red_hat(product: str, cpe: str) -> str | None:
    """'Red Hat Enterprise Linux AppStream (v. 9)' -> 'Red Hat Enterprise Linux 9'."""
    m = re.match(r"cpe:/[aoh]:redhat:([^:]+)(?::([^:]*))?(?:::(\w*))?", cpe or "")
    key, ver, repository = (m[1], m[2] or "", m[3] or "") if m else ("", "", "")
    if RHEL_KEYS.match(key):
        linux = f"{ADD_ONS[repository]} for RHEL" if repository in ADD_ONS else "Red Hat Enterprise Linux"
        if re.fullmatch(r"Red Hat Enterprise Linux \d+", product):
            return product
        named, coded = VERSION.search(product), re.match(r"(\d+)(?:\.(\d+))?", ver)
        major, minor = named.groups() if named else coded.groups() if coded else (None, None)
        if coded and coded[1] == major:
            minor = minor or coded[2]
        if major:
            if ELS.search(product):
                return f"{linux} {major} ELS" + (" Extension" if "EXTENSION" in product.upper() else "")
            s = STREAM.search(product)
            stream = ("EUS Extension" if s["longlife"] else s["code"].upper()) if s else STREAM_KEYS.get(key, "")
            release = f"{major}.{minor}" if stream and minor else major
            return f"{linux} {release} {stream}".strip()
    if key in OTHERS:
        return f"{OTHERS[key]} {ver}".strip()
    name = re.sub(r"^RHEL-\d+-RHEV-S?-?[\d.]+ - ", "", product)
    name = RHEL_TAIL.sub("", name).strip()
    if (key in NAMED_AFTER_ANOTHER or CODE_NAME.fullmatch(name)) and (listed := _listed(key, ver)):
        return listed
    name = PATCH.sub(r"\1", name).strip(" -")
    return name or product


def _listed(key: str, version: str, stream: str = "") -> str | None:
    """The product's name in catalog/red_hat_products.yaml."""
    versioned, unversioned = _red_hat_names()
    return unversioned.get(key) or (" ".join(x for x in (versioned[key], version, stream) if x) if key in versioned else None)


# "rhwa-24.2", "v3.14.0", "4.15.z", "3.5 GA RHOAI RELEASE": how the newer files end a name.
CODED = re.compile(r"\s+(?:[a-z][a-z-]*-)?v?(?P<version>\d+(?:\.\d+)*)(?:\.z)?(?:[ .-]?(?:GA|EA\d*)\b.*)?$")
LONG_SUPPORT = {"_eus": "EUS", "_e4s": "E4S", "_els": "ELS"}


@lru_cache(maxsize=1)
def _red_hat_names() -> tuple[dict[str, str], dict[str, str]]:
    listed = yaml.safe_load(RED_HAT_FILE.read_text(encoding="utf-8"))
    return listed["versioned"], listed["unversioned"]


@lru_cache(maxsize=None)
def red_hat_coded(product: str, cpe: str) -> str | None:
    """The same for the newer of Red Hat's two formats, whose names end in the code of a release: 'Red Hat Advanced
    Cluster Management for Kubernetes ACM 2.13.0' -> '... for Kubernetes 2.13', the name in the older files."""
    m = re.match(r"cpe:/[aoh]:redhat:([^:]+)(?::([^:]*))?", cpe or "")
    key, version = (m[1], m[2] or "") if m else ("", "")
    if RHEL_KEYS.match(key) or key in OTHERS:
        return red_hat(product, cpe)
    stream = next((label for tail, label in LONG_SUPPORT.items() if key.endswith(tail)), "")
    key = key[:-4] if stream else key
    if listed := _listed(key, version, stream):
        return listed
    name = red_hat(product, cpe) or product
    end = CODED.search(name)
    return f"{name[:end.start()]} {end['version']}" if end else name


SUSE_IMAGE = re.compile(r"^(?:Container|Image)\b|CHOST|\bImages?\b for|-(?:Azure|EC2|GCE|BYOS|HVM|CHOST)\b|\bBYOS\b", re.I)
# Editions with update channels of their own, the most particular first.
SUSE_EDITIONS = [(re.compile(pattern, re.I), edition) for pattern, edition in (
    (r"Teradata", "TERADATA"), (r"-BCL\b|Business Critical", "BCL"), (r"\bSAP\b", "for SAP"), (r"EXTREME CORE", "LTSS Extreme Core"),
    (r"Extended Security", "LTSS Extended Security"), (r"ESPOS", "ESPOS"), (r"LTSS|-LTS\b|\bLTS\b", "LTSS"), (r"Live Patching", "Live Patching"),
    (r"\bReal Time\b", "Real Time"), (r"Point of (?:Service|Sale)", "Point of Service"))]


def _edition(name: str) -> str:
    return next((f" {edition}" for pattern, edition in SUSE_EDITIONS if pattern.search(name)), "")


@lru_cache(maxsize=None)
def suse(product: str, cpe: str) -> str | None:
    """'SUSE Linux Enterprise Module for Basesystem 15 SP7' -> 'SUSE Linux Enterprise 15 SP7'; None for images."""
    name = re.sub(r"\s+", " ", product.split(":")[0]).strip()       # "release:package-version" IDs nothing defines
    if SUSE_IMAGE.search(name) or name.startswith("Container ") or "/" in name:
        return None
    m = re.search(r"\bMicro(?: for Rancher| Extras)? (\d+\.\d+)", name)
    if m:
        return f"SUSE Linux Enterprise Micro {m[1]}" if m[1].startswith("5") else f"SUSE Linux Micro {m[1]}"
    m = re.match(r"(?:SUSE Linux Enterprise|SUSE Real Time Module|SLE[SD]?\b|SLE_|SUSE Linux Enterprise Server)(.*)", name)
    if m:
        v = re.search(r"\b(1[0-9])(?:\.(\d+)| ?-?SP ?(\d))?\b", m[1])
        if v:
            release = f"{v[1]}.{v[2]}" if v[2] else f"{v[1]} SP{v[3]}" if v[3] else v[1]
            return f"SUSE Linux Enterprise {release}{_edition(name)}"
    m = re.match(r"SUSE (Manager|Multi-Linux Manager)\b.*?(\d+\.\d+)", name)
    if m:
        return f"SUSE {m[1]} {m[2]}" + (" LTS" if re.search(r"\bLTS\b", name) else "")
    m = re.match(r"(?:SUSE |HPE Helion )?OpenStack Cloud(?: Crowbar)? (\d+)", name)
    if m:
        return f"SUSE OpenStack Cloud {m[1]}{_edition(name)}"
    m = re.match(r"(?:SUSE )?openSUSE (Leap(?: Micro)?) (\d+\.\d+)", name)
    if m:
        return f"openSUSE {m[1]} {m[2]}"
    return re.sub(r"\s+NonFree$", "", name)


UBUNTU = {"trusty": "14.04 LTS", "xenial": "16.04 LTS", "bionic": "18.04 LTS", "focal": "20.04 LTS", "jammy": "22.04 LTS", "noble": "24.04 LTS",
          "oracular": "24.10", "plucky": "25.04", "questing": "25.10", "resolute": "26.04 LTS", "stonking": "26.10", "mantic": "23.10", "lunar": "23.04",
          "kinetic": "22.10", "impish": "21.10", "hirsute": "21.04", "groovy": "20.10", "eoan": "19.10", "disco": "19.04", "cosmic": "18.10",
          "artful": "17.10", "zesty": "17.04", "yakkety": "16.10", "precise": "12.04 LTS"}


PRO, LEGACY = "Ubuntu Pro", "Ubuntu Pro with the Legacy add-on"


@lru_cache(maxsize=None)
def ubuntu(distro: str) -> tuple[str, str] | None:
    """('Ubuntu 20.04 LTS', 'Ubuntu Pro') for a purl's distro ('esm-infra/focal'): the release, and the subscription that
    its packages take ("" for none).

    ESM pockets carry the same release's fixes for subscribers, so they share its name and the statement says so. Realtime
    and FIPS builds are patched or certified apart and keep their own: "fips" stays as it was certified, "fips-updates"
    gets the fixes, and "fips-preview" waits for its certificate."""
    pocket, _, code = distro.rpartition("/")
    if code == "esm":                          # "trusty/esm", the older way to write "esm-infra/trusty"
        pocket, code = code, pocket
    release = UBUNTU.get(code)
    if not release:
        return None
    if pocket.startswith("esm") or not pocket:
        return f"Ubuntu {release}", LEGACY if pocket.endswith("-legacy") else PRO if pocket else ""
    return f"Ubuntu {release} {pocket.replace('-', ' ').title().replace('Fips', 'FIPS')}", PRO


DEBIAN = {"stretch": "9", "buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14 (testing)", "duke": "15"}


def debian(codename: str) -> str:
    if codename == "sid":
        return "Debian unstable (sid)"
    return f"Debian {DEBIAN[codename]}" if codename in DEBIAN else f"Debian {codename}"


def amazon_linux(product: str, cpe: str) -> str | None:
    """Amazon Linux 1 is left out: its support ended on 31 December 2023."""
    return None if product == "Amazon Linux 1" else product
