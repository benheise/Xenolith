"""Fill data/history/ranks.json with the top 15 of earlier days, read from git history.

The site says what moved "since the day before" from the lists kept in ranks.json, which the build
only started writing on 18 December 2026. This reads each earlier day's last committed
docs/data/meta.json and stores its list, so the first build has a day to compare with. Days already
in the file are left alone. Run once from the repository root:

    python tools/backfill_ranks.py [--days 14]
"""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PATH = ROOT / "data" / "history" / "ranks.json"
META = "docs/data/meta.json"


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True).stdout


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--days", type=int, default=14, help="how many days back to read")
    args = ap.parse_args()
    store = json.loads(PATH.read_text(encoding="utf-8")) if PATH.exists() else {"days": {}}
    days = store.setdefault("days", {})
    added = []
    # Newest first: the first commit seen for a day is that day's last build.
    for commit in git("log", f"--since={args.days} days ago", "--format=%H", "--", META).split():
        try:
            meta = json.loads(git("show", f"{commit}:{META}"))
        except (subprocess.CalledProcessError, json.JSONDecodeError):
            continue
        day = (meta.get("built") or "")[:10]
        if not day or day in days or day in added or not meta.get("threats"):
            continue
        days[day] = [{"id": f"{t['c']}/{t['cves'][0]}", "c": t["c"], "v": (t.get("score") or {}).get("v") or t["cves"][0],
                      "t": (t.get("score") or {}).get("t", 0), "title": t.get("title", "")} for t in meta["threats"]]
        added.append(day)
    PATH.parent.mkdir(parents=True, exist_ok=True)
    PATH.write_text(json.dumps({"days": dict(sorted(days.items()))}, ensure_ascii=False, indent=0) + "\n", encoding="utf-8")
    print(f"added {len(added)} day(s): {', '.join(sorted(added)) or 'none'}")


if __name__ == "__main__":
    main()
