"""Fill data/spine/epss_daily.json back to its full 90 days from FIRST's daily score files.

The daily store began on 31 October 2026, so until late January 2027 the "new 90-day high" rule
(SCORING.md, Recency) had fewer than 90 daily scores to compare against. This fetches each
missing day once and recomputes the highs in data/spine/epss.json. Safe to run again: days
already stored are left alone.

    python tools/backfill_epss_daily.py
"""

from __future__ import annotations

import json
import sys
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from xenolith import catalog, scoring          # noqa: E402
from xenolith.sources import epss              # noqa: E402


def main() -> int:
    spine = ROOT / "data" / "spine"
    cves = catalog.load().cve_ids
    daily = json.loads((spine / "epss_daily.json").read_text(encoding="utf-8"))
    newest = date.fromisoformat(daily["dates"][-1])
    have = set(daily["dates"])
    series: dict[str, dict[str, float]] = {}
    added = 0
    for back in range(1, epss.SERIES_DAYS):
        day = (newest - timedelta(days=back)).isoformat()
        if day in have:
            continue
        got = epss._archive_on(cves, day)
        if not got:
            print(f"  {day}: no file")
            continue
        added += 1
        for cve, score in got.items():
            series.setdefault(cve, {})[day] = score
    daily = epss.merge_daily(daily, series)
    (spine / "epss_daily.json").write_text(epss.dump_daily(daily), encoding="utf-8")
    scores = json.loads((spine / "epss.json").read_text(encoding="utf-8"))
    hpath = spine / "epss_history.json"
    hist = json.loads(hpath.read_text(encoding="utf-8")) if hpath.exists() else {}
    before = scores.get("highs", {})
    scores["highs"] = epss.highs_from(daily, scoring.EPSS_JUMP, hist)
    (spine / "epss.json").write_text(json.dumps(scores, separators=(",", ":")) + "\n", encoding="utf-8")
    print(f"{added} days added; {len(daily['dates'])} days stored ({daily['dates'][0]} to {daily['dates'][-1]}); "
          f"highs {len(before)} -> {len(scores['highs'])}")
    for cve in sorted(set(before) ^ set(scores["highs"])):
        print(f"  {cve}: {before.get(cve, 'none')} -> {scores['highs'].get(cve, 'none')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
