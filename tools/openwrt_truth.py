"""Ground truth for OpenWrt images in the xenolith-scan evaluation corpus.

OpenWrt publishes, per release and target, the device profiles (profiles.json: the
default package set and each device's additions and removals) and signed package
indexes with every package's version and dependencies. This script resolves one
device image's package set from them and writes an inventory for `xenolith-scan eval`:

    python tools/openwrt_truth.py 23.05.5 ath79/generic tplink_archer-c7-v2 > scan/corpus/truth/x.json

--binaries maps the packages to the components the fingerprint pack identifies from
binaries alone (BusyBox, dropbear, the kernel, mbedtls ...), for corpus entries that
hide the opkg database (`hide:`), so recall measures binary identification.
"""
from __future__ import annotations

import argparse
import gzip
import io
import json
import re
import sys
import urllib.request

BASE = "https://archive.openwrt.org/releases"
FEEDS = ["base", "packages", "luci", "routing", "telephony"]

# opkg package -> pack component, for the binary-only inventories. A package that
# ships the component's binary or library; versions come from the package.
BINARY_COMPONENTS = {
    "busybox": "busybox",
    "dropbear": "dropbear",
    "dnsmasq": "dnsmasq",
    "dnsmasq-full": "dnsmasq",
    "ppp": "ppp",
    "libjson-c5": "json-c",
    "jansson4": "jansson",
    "nftables-json": "nftables",
    "nftables-nojson": "nftables",
    "libpcap1": "libpcap",
    "zlib": "zlib",
    "libopenssl3": "openssl",
    "libcurl4": "curl",
    "libpcre2": "pcre2",
    "libexpat": "expat",
    "e2fsprogs": "e2fsprogs",
    "kernel": "linux",
}
MBEDTLS = re.compile(r"^libmbedtls\d+$")


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "xenolith-corpus"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def index(url: str) -> dict[str, dict]:
    try:
        raw = gzip.decompress(fetch(url)).decode("utf-8", "replace")
    except Exception as e:  # a feed the target does not have
        print(f"skip {url}: {e}", file=sys.stderr)
        return {}
    out, cur = {}, {}
    for line in raw.splitlines() + [""]:
        if not line.strip():
            if "Package" in cur:
                out[cur["Package"]] = cur
            cur = {}
            continue
        if ":" in line and not line.startswith(" "):
            k, v = line.split(":", 1)
            cur[k] = v.strip()
    return out


def upstream(v: str) -> str:
    v = re.sub(r"-r?\d+$", "", v)
    v = re.sub(r"\.git-.*$|~.*$", "", v)  # 2.4.9.git-2021-01-04: a snapshot of 2.4.9
    return v.replace("_p", "p", 1)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("release")
    ap.add_argument("target")
    ap.add_argument("profile")
    ap.add_argument("--binaries", action="store_true", help="components identifiable from binaries only")
    args = ap.parse_args()
    tbase = f"{BASE}/{args.release}/targets/{args.target}"
    prof = json.loads(fetch(f"{tbase}/profiles.json"))
    arch = prof["arch_packages"]
    device = prof["profiles"][args.profile]
    want = list(prof["default_packages"])
    for p in device["device_packages"]:
        if p.startswith("-"):
            want = [w for w in want if w != p[1:]]
        else:
            want.append(p)
    pkgs: dict[str, dict] = {}
    for feed in FEEDS:
        pkgs.update(index(f"{BASE}/{args.release}/packages/{arch}/{feed}/Packages.gz"))
    kernel_ver = None
    # kmods live in a per-kernel directory under the target
    listing = fetch(f"{tbase}/kmods/").decode("utf-8", "replace")
    for d in re.findall(r'href="([^"/]+)/"', listing):
        pkgs.update(index(f"{tbase}/kmods/{d}/Packages.gz"))
        if re.match(r"\d+\.\d+\.\d+-", d):
            kernel_ver = d  # the kmods directory is named after the kernel build
    pkgs.update(index(f"{tbase}/packages/Packages.gz"))
    provides = {}
    for name, p in pkgs.items():
        for pv in (p.get("Provides") or "").split(","):
            pv = pv.strip().split(" ")[0]
            if pv:
                provides.setdefault(pv, name)
    seen: set[str] = set()
    todo = list(want)
    while todo:
        n = todo.pop()
        n = n if n in pkgs else provides.get(n, n)
        if n in seen or n not in pkgs:
            continue
        seen.add(n)
        for dep in (pkgs[n].get("Depends") or "").split(","):
            dep = dep.strip().split(" ")[0]
            if dep and not dep.startswith("$"):
                todo.append(dep)
    if "kernel" in pkgs:
        kernel_ver = pkgs["kernel"]["Version"]
    # the image's own manifest gives the versions it was built with; the indexes move
    # on as the release branch updates packages after the release
    built = {}
    try:
        man = fetch(f"{tbase}/openwrt-{args.release}-{args.target.replace('/', '-')}.manifest").decode("utf-8", "replace")
        for line in man.splitlines():
            if " - " in line:
                k, v = line.split(" - ", 1)
                built[k.strip()] = v.strip()
    except Exception as e:
        print(f"no manifest: {e}", file=sys.stderr)
    for n in seen:
        if n in built:
            pkgs[n] = {**pkgs[n], "Version": built[n]}
    if "kernel" in built:
        kernel_ver = built["kernel"]
    comps = []
    if args.binaries:
        for n in sorted(seen):
            c = BINARY_COMPONENTS.get(n) or ("mbedtls" if MBEDTLS.match(n) else None)
            if not c:
                continue
            comps.append({"name": c, "version": upstream(pkgs[n]["Version"])})
        if kernel_ver:
            comps.append({"name": "linux", "version": kernel_ver.split("-")[0]})
    else:
        comps = [{"name": n, "version": pkgs[n]["Version"]} for n in sorted(seen)]
    image = next((i for i in device["images"] if i["type"] == "sysupgrade"), device["images"][0])
    out = {
        "supplier": "OpenWrt",
        "product": f"OpenWrt {args.target} {args.profile}",
        "version": args.release,
        "source": (f"{tbase}/profiles.json (default_packages plus the {args.profile} device_packages) resolved with "
                   f"the release's package and kmods indexes" + (" (kernel " + kernel_ver + ")" if kernel_ver else "")
                   + ("; binary-identifiable components only (the corpus entry hides the opkg database)" if args.binaries else "")),
        "image": {"name": image["name"], "sha256": image.get("sha256", "")},
        "components": comps,
    }
    json.dump(out, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
