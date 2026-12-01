"""One-off: seed data/history/changes.jsonl from the CVE cards published before the log existed.

Walks the git history of docs/data/cves.json, oldest first, and logs what changed between each
pair of builds, using the same wording as xenolith/history.py. Only facts those older cards held
are compared: KEV listings, CVSS changes, EPSS band changes and new exploitation reports. Score
bands, CISA assessments, deadlines and exploit entries are skipped because the older cards did
not carry them, or carried a score from an earlier method.

    python tools/backfill_history.py --until <commit>     # the last build before the log began

Refuses to run if the log already has entries.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from xenolith import history  # noqa: E402

KINDS = {"kev", "cvss", "epss", "report"}
CARDS = "docs/data/cves.json"


def git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True, check=True).stdout


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--until", required=True, help="newest commit to read (the last build before the log began)")
    args = ap.parse_args()
    path = ROOT / "data" / "history" / "changes.jsonl"
    if path.exists() and path.read_text(encoding="utf-8").strip():
        print("the log already has entries; nothing done")
        return 1
    commits = [line.split() for line in git("log", "--reverse", "--format=%H %cs", args.until, "--", CARDS).splitlines()]
    entries, seen, old = [], set(), None
    for sha, day in commits:
        try:
            new = json.loads(git("show", f"{sha}:{CARDS}"))["cves"]
        except (subprocess.CalledProcessError, ValueError, KeyError):
            continue
        if old is not None:
            for cve in sorted(new):
                if cve not in old:
                    continue
                for kind, text in history.diff(old[cve], new[cve]):
                    if kind in KINDS and (day, cve, text) not in seen:
                        seen.add((day, cve, text))
                        entries.append({"date": day, "cve": cve, "kind": kind, "text": text})
        old = new
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in entries), encoding="utf-8")
    print(f"{len(entries)} changes from {len(commits)} builds, {commits[0][1]} to {commits[-1][1]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
