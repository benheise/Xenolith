"""Refresh catalog/fingerprints.yaml from benheise/xenolith-scanner, which owns the pack.

    python tools/sync_fingerprints.py                 # from the scanner's main branch
    python tools/sync_fingerprints.py --ref v0.5.0    # from a release tag
    python tools/sync_fingerprints.py --from ../xenolith-scanner   # from a local checkout

`python -m xenolith fingerprint` and the Python tests read this copy.
"""
from __future__ import annotations

import argparse
import re
import sys
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DST = ROOT / "catalog" / "fingerprints.yaml"
RAW = "https://raw.githubusercontent.com/benheise/xenolith-scanner/{ref}/catalog/fingerprints.yaml"


def fetch(ref: str, local: str | None) -> bytes:
    if local:
        return (Path(local) / "catalog" / "fingerprints.yaml").read_bytes()
    with urllib.request.urlopen(RAW.format(ref=ref), timeout=60) as r:
        return r.read()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--ref", default="main", help="branch or tag of benheise/xenolith-scanner (default main)")
    ap.add_argument("--from", dest="local", help="read from a local xenolith-scanner checkout instead")
    args = ap.parse_args()
    try:
        data = fetch(args.ref, args.local)
    except (OSError, ValueError) as e:
        print(f"error: could not read the pack: {e}")
        return 2
    pack = yaml.safe_load(data)
    if not isinstance(pack, dict) or not pack.get("components"):
        print("error: that file is not a fingerprint pack (no components)")
        return 2
    # Load it the way `python -m xenolith fingerprint` will before writing it: a pack this
    # checkout cannot read (a `watchlist:` key, a pattern that doesn't compile) is refused here,
    # not discovered by the tests afterwards.
    sys.path.insert(0, str(ROOT))
    from xenolith import fingerprint
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        probe = Path(d) / "fingerprints.yaml"
        probe.write_bytes(data)
        try:
            fingerprint.load(probe)
        except (ValueError, KeyError, re.error) as e:
            print(f"error: the pack does not load here, nothing written: {e}")
            return 2
    if DST.read_bytes() == data:
        print(f"{DST.relative_to(ROOT)} is already current ({len(pack['components'])} components)")
        return 0
    DST.write_bytes(data)
    print(f"wrote {DST.relative_to(ROOT)}: {len(pack['components'])} components")
    return 0


if __name__ == "__main__":
    sys.exit(main())
