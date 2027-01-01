"""Load the exported component lists into a Dependency-Track server, one project per product and version.

    python -m xenolith export --out sboms --format cyclonedx --only NetApp
    DTRACK_API_KEY=... python tools/dependency_track.py https://dtrack.example.com sboms/cyclonedx

The folder can also be the unpacked xenolith-cyclonedx.zip. The key's team needs BOM_UPLOAD and PROJECT_CREATION_UPLOAD.
Running it again replaces each project's list with the newer one. --dry-run shows what would be sent.
"""

from __future__ import annotations

import argparse
import base64
import csv
import http.client
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

NO_VERSION = "not stated"       # the server asks for one


def rows(folder: Path) -> list[dict]:
    with (folder / "index.csv").open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def upload(server: str, key: str, row: dict, bom: bytes) -> None:
    body = json.dumps({"projectName": row["project"], "projectVersion": row["version"] or NO_VERSION, "autoCreate": True,
                       "projectTags": [{"name": "xenolith"}, {"name": row["evidence"]}], "bom": base64.b64encode(bom).decode()}).encode()
    request = urllib.request.Request(server.rstrip("/") + "/api/v1/bom", data=body, method="PUT",
                                     headers={"X-Api-Key": key, "Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=120):
        pass


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("server", help="the API server's address, without /api")
    p.add_argument("folder", type=Path, help="the folder that holds index.csv")
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args(argv)
    key = os.environ.get("DTRACK_API_KEY", "").strip()
    if not key and not args.dry_run:
        p.error("set DTRACK_API_KEY")
    if not re.fullmatch(r"[!-~]*", key):        # an error of urllib's would print the key
        p.error("DTRACK_API_KEY has a character that no key has")
    if not re.match(r"https?://[^/]", args.server):
        p.error("the server's address starts with https:// or http://")
    sent = failed = 0
    listed = rows(args.folder)
    for row in listed:
        if args.dry_run:
            print(f"{row['project']} {row['version']}: {row['components']} components")
            continue
        try:
            upload(args.server, key, row, (args.folder / row["file"]).read_bytes())
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                print(f"the server refused the key (HTTP {e.code}): its team needs BOM_UPLOAD and PROJECT_CREATION_UPLOAD", file=sys.stderr)
                return 1
            failed += 1
            print(f"{row['file']}: HTTP {e.code} {e.read(300).decode(errors='replace')}", file=sys.stderr)
        except (OSError, http.client.HTTPException) as e:       # no connection, or one that broke off
            failed += 1
            print(f"{row['file']}: {e}", file=sys.stderr)
            if sent == 0:
                print(f"{args.server} doesn't take the first list; giving up", file=sys.stderr)
                return 1
        else:
            sent += 1
    if not args.dry_run:
        print(f"sent {sent} of {len(listed)}; the server reads them in the background")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
