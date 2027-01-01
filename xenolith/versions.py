"""Tolerant version comparison and affected-range checks.

Vendor notices write versions many ways: 1.1.1g, 8.0p1, 2.0-beta9,
0:2.28-225.el8, v1.2.3, 7.4.33. This module turns them into comparable keys
and checks them against the [introduced, fixed) ranges recorded in
catalog/components.yaml.

A result of "in_range" means the listed version falls in a range the CVE
record marks affected. It does NOT mean the product is vulnerable: vendors
routinely backport fixes without changing the upstream version string, and
the vulnerable code may not be built or reachable. It is a prioritization
signal for asking the vendor, nothing more.
"""

from __future__ import annotations

import re
from typing import Iterable

PRERELEASE = {"alpha", "a", "beta", "b", "rc", "pre", "preview", "dev", "m", "snapshot"}
_END = (0.5, "")

# Version strings only a Linux distribution's package manager writes. Distributions backport
# security fixes without changing the upstream version, so these say nothing about a CVE range:
# glibc 2.36-9+deb12u13 carries the Looney Tunables fix that upstream shipped in 2.39.
_DISTRO = re.compile(
    r"^\d+:\S"                                 # epoch (dpkg, rpm)
    r"|[+~](?:deb|bpo)\d"                      # Debian security and backport updates: +deb12u3, ~deb11u1, ~bpo12
    r"|ubuntu\d|\dbuild\d+$"                   # Ubuntu revisions: 1ubuntu2.19, 2build6
    r"|\+b\d+$|\+dfsg|\+ds\d*(?:[-.]|$)|\+really"  # Debian binNMU, repacked and rolled-back sources
    r"|\.el\d+|\.fc\d+|\.amzn\d|\.module\+|\.mga\d|\.azl\d|\.cm\d|\.ph\d"  # RPM distribution tags (.ph5: Photon OS)
    r"|-r\d+$",                                # Alpine package release: 3.0.10-r0
    re.I)


_HASH = re.compile(r"^[0-9a-f]{7,40}$")


def is_distro_version(v: str) -> bool:
    """True when the version string is a distribution package version (backports possible)."""
    return bool(v) and bool(_DISTRO.search(v.strip()))


def version_key(v: str) -> list[tuple] | None:
    """Comparable key, or None when the string has no version in it."""
    if not v:
        return None
    s = v.strip().lower()
    s = re.sub(r"^\d+:", "", s)          # rpm/deb epoch
    s = re.sub(r"^v(?=\d)", "", s)
    if not re.match(r"^\d", s):
        return None
    if _HASH.match(s) and not s.isdigit():
        return None                      # a commit hash (3839ecf), not a version
    key: list[tuple] = []
    for tok in re.findall(r"\d+|[a-z]+", s):
        if tok.isdigit():
            key.append((1, int(tok)))
        elif tok in PRERELEASE:
            key.append((0, tok))
        else:
            key.append((2, tok))         # post-release letters: 1.1.1g, 8.0p1
    # 1.10 and 1.10.0 are the same release: drop trailing zeros from the leading run of numbers
    # when the release ends there or a pre-release tag follows (2.0-beta9 and 2.0.0-beta9).
    # A post-release letter keeps its zeros (1.0g sorts below 1.1).
    n = 0
    while n < len(key) and key[n][0] == 1:
        n += 1
    if n == len(key) or key[n][0] == 0:
        m = n
        while m > 1 and key[m - 1] == (1, 0):
            m -= 1
        key = key[:m] + key[n:]
    key.append(_END)
    return key


def java_version(v: str) -> str:
    """Java version strings without build and packaging suffixes: 17.0.15+6, 17.0.15_p6,
    21.0.7+6~us1, 13~24 and jdk-17.0.2 all compare as the release they name. Java 8's
    1.8.0_402 and 8u402 are left alone (the underscore number is the update)."""
    s = (v or "").strip().lower()
    s = re.sub(r"^(?:jdk|jre)[-_ ]?(?=\d)", "", s)
    s = re.sub(r"\+.*$", "", s)
    s = re.sub(r"_p\d+.*$", "", s)
    s = re.sub(r"~.*$", "", s)
    s = re.sub(r"-(?:b\d+|ea|ga|lts)\b.*$", "", s)
    return s


def erlang_version(v: str) -> str:
    """Erlang/OTP release strings: OTP-27.3.2, otp_26.2.5 and erlang-27.1 compare as the release."""
    return re.sub(r"^(?:otp|erlang)[-_ /]?(?=\d)", "", (v or "").strip().lower())


STYLES = {"java": java_version, "erlang": erlang_version}


def in_range(version: str, rng: dict) -> bool | None:
    vk = version_key(version)
    if vk is None:
        return None
    lo = version_key(str(rng.get("introduced", "0")))
    if lo is not None and vk < lo:
        return False
    if rng.get("fixed") is not None:
        hi = version_key(str(rng["fixed"]))
        return hi is None or vk < hi
    if rng.get("last_affected") is not None:
        hi = version_key(str(rng["last_affected"]))
        return hi is None or vk <= hi
    return True


def check(versions: Iterable[str], affected: list[dict], style: str = "") -> dict:
    """Check component versions against a component's affected entries.

    Returns {"status": "in_range" | "outside" | "unknown", "cves": [...], "versions": [...]}
    where versions are the listed versions that fell in range.
    """
    versions = [v.strip() for v in versions if v and v.strip()]
    if style in STYLES:
        versions = [STYLES[style](v) for v in versions]
    if not versions or not affected:
        return {"status": "unknown", "cves": [], "versions": []}
    parsed = [v for v in versions if version_key(v) is not None]
    if not parsed:
        return {"status": "unknown", "cves": [], "versions": []}
    hit_cves: list[str] = []
    hit_versions: list[str] = []
    for entry in affected:
        for v in parsed:
            if any(in_range(v, r) for r in entry.get("ranges", [])):
                for c in entry.get("cves", []):
                    if c not in hit_cves:
                        hit_cves.append(c)
                if v not in hit_versions:
                    hit_versions.append(v)
    return {"status": "in_range" if hit_cves else "outside", "cves": hit_cves, "versions": hit_versions}
