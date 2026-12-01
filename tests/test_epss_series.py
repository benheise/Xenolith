"""The rolling daily EPSS store behind the trend chart: merge, trim, jumps, changes and model-wide days."""

import json
import unittest

from xenolith.sources import epss


class Series(unittest.TestCase):
    def test_merge_adds_days_and_keeps_what_the_fetch_missed(self):
        store = {"dates": ["2026-11-01", "2026-11-02"], "s": {"CVE-1": [0.1, 0.2], "CVE-2": [None, 0.5]}}
        got = epss.merge_daily(store, {"CVE-1": {"2026-11-02": 0.25, "2026-11-03": 0.3}, "CVE-3": {"2026-11-03": 0.9}})
        self.assertEqual(got["dates"], ["2026-11-01", "2026-11-02", "2026-11-03"])
        self.assertEqual(got["s"], {"CVE-1": [0.1, 0.25, 0.3], "CVE-2": [None, 0.5, None], "CVE-3": [None, None, 0.9]})

    def test_merge_trims_to_the_newest_days_and_drops_empty_rows(self):
        store = {"dates": ["2026-11-01"], "s": {"CVE-OLD": [0.4]}}
        got = epss.merge_daily(store, {"CVE-1": {"2026-11-02": 0.1, "2026-11-03": 0.2}}, keep=2)
        self.assertEqual(got, {"dates": ["2026-11-02", "2026-11-03"], "s": {"CVE-1": [0.1, 0.2]}})

    def test_dump_round_trips_and_writes_one_cve_per_line(self):
        store = {"dates": ["2026-11-01"], "wide": {"2026-11-01": 3}, "s": {"CVE-1": [0.1], "CVE-2": [None]}}
        text = epss.dump_daily(store)
        self.assertEqual(json.loads(text), store)
        self.assertEqual(sum(line.startswith('"CVE-') for line in text.splitlines()), 2)

    def test_jump_is_the_newest_day_with_a_rise_at_the_threshold(self):
        series = {"CVE-1": {"2026-11-01": 0.1, "2026-11-02": 0.3, "2026-11-03": 0.3, "2026-11-04": 0.45},
                  "CVE-2": {"2026-11-01": 0.9, "2026-11-02": 0.1}}
        self.assertEqual(epss.jumps_from(series, 0.10), {"CVE-1": "2026-11-04"})

    def test_changes_over_spans(self):
        dates = [f"2026-11-{d:02d}" for d in range(1, 11)]
        row = [0.10, 0.10, 0.20, None, 0.20, 0.20, 0.20, 0.20, 0.30, 0.35]
        # 1 day: 0.35 - 0.30; 7 days back is Nov 3 (0.20); nothing is kept from 30 days back.
        self.assertEqual(epss.changes(dates, row), [0.05, 0.15, None])
        # A missing day falls back to the nearest earlier score.
        self.assertEqual(epss.changes(dates, row, spans=(6,)), [0.15])
        self.assertEqual(epss.changes(dates, [None] * 10), [None, None, None])

    def test_wide_days_need_a_quarter_of_cves_to_move(self):
        store = {"dates": ["d1", "d2", "d3"], "s": {"A": [0.5, 0.1, 0.1], "B": [0.5, 0.2, 0.2], "C": [0.5, 0.5, 0.505], "D": [0.5, 0.5, 0.5]}}
        self.assertEqual(epss.wide_days(store), {"d2": 2})


if __name__ == "__main__":
    unittest.main()
