"""Add the two scores behind each old "EPSS band" entry of the change log.

Until 18 December 2026 the log recorded EPSS by bands this project drew itself. The site now shows
such an entry only when it was a move of ten points or more, restated as "EPSS rose from X to Y".
The two scores came from the daily EPSS series, which keeps 90 days, so the restated entries would
have dropped off the site as the series rolled. This writes them into each entry as `was` and
`now`; the logged words are left as they are. Entries that already have them, and entries whose
CVE has no series, are left alone. Run once from the repository root:

    python tools/annotate_epss_entries.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from xenolith import history   # noqa: E402

LOG = ROOT / "data" / "history" / "changes.jsonl"
DAILY = ROOT / "data" / "spine" / "epss_daily.json"


def main() -> None:
    daily = json.loads(DAILY.read_text(encoding="utf-8"))
    out, added, missing = [], 0, 0
    for line in LOG.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        e = json.loads(line)
        if e.get("text", "").startswith(history.LEGACY_EPSS) and "was" not in e:
            scores = history.legacy_scores(e, daily)
            if scores:
                e["was"], e["now"] = scores
                added += 1
                line = json.dumps(e, ensure_ascii=False)
            else:
                missing += 1
        out.append(line)
    LOG.write_text("".join(line + "\n" for line in out), encoding="utf-8")
    print(f"scores added to {added} entries; {missing} left without (no series for the CVE)")


if __name__ == "__main__":
    main()
