"""The threat score and LEV (xenolith/scoring.py)."""

import unittest

from xenolith import build as build_mod
from xenolith import scoring

# EPSS for CVE-2023-1730 on the first day of each 30-day window from 2023-05-02, from FIRST's
# daily files. NIST CSWP 41 gives this CVE's LEV on 2024-12-12 as 0.70.
NIST_HISTORY = {"2023-05-02": 0.00044, "2023-07-01": 0.00217, "2023-07-31": 0.04513, "2023-08-30": 0.06484, "2023-09-29": 0.06484, "2023-10-29": 0.06484, "2023-11-28": 0.09522, "2023-12-28": 0.13362, "2024-01-27": 0.16196, "2024-02-26": 0.07579, "2024-03-27": 0.05497, "2024-04-26": 0.04651, "2024-05-26": 0.04365, "2024-06-25": 0.05289, "2024-07-25": 0.04678, "2024-08-24": 0.04678, "2024-09-23": 0.04678, "2024-10-23": 0.05396, "2024-11-22": 0.08007, "2023-06-01": 0.00217}


class Lev(unittest.TestCase):
    def test_nist_worked_example(self):
        self.assertEqual(len(scoring.lev_dates("2023-05-02", "2024-12-12")), 20)
        self.assertAlmostEqual(scoring.lev(NIST_HISTORY, "2023-05-02", "2024-12-12"), 0.70213, places=5)

    def test_partial_last_window_and_gaps(self):
        self.assertAlmostEqual(scoring.lev({"2026-01-01": 0.3}, "2026-01-01", "2026-01-15"), 0.15, places=5)   # 15 of 30 days
        self.assertAlmostEqual(scoring.lev({"2026-01-01": 0.5, "2026-03-02": 0.5}, "2026-01-01", "2026-03-31"), 0.75, places=5)  # a day with no score is skipped
        self.assertIsNone(scoring.lev({}, "2026-01-01", "2026-03-01"))


class Score(unittest.TestCase):
    def test_parts_sum_to_100(self):
        self.assertEqual(sum(scoring.WEIGHTS.values()), 100)
        best = scoring.score(today="2026-11-30", kev_added="2026-11-29", ransomware=True, cvss=10.0, products=5000, unfixed=500)
        self.assertEqual((best["t"], best["basis"]), (100, "kev"))

    def test_estimate_never_beats_kev(self):
        common = dict(today="2026-11-30", published="2026-11-01", cvss=9.8, products=10, unfixed=2)
        kev = scoring.score(kev_added="2026-11-20", **common)
        guess = scoring.score(epss=0.99, lev_value=1.0, level="exploited", level_date="2026-11-20", **common)
        self.assertGreater(kev["x"], guess["x"])
        self.assertLessEqual(guess["x"], scoring.NOT_KEV_MAX)

    def test_likelihood_is_the_highest_of_report_epss_lev(self):
        s = scoring.score(today="2026-11-30", level="demonstrated_preauth", level_date="2026-11-25", epss=0.2, lev_value=0.1)
        self.assertEqual((s["basis"], s["like"]), ("statement", 0.6))
        s = scoring.score(today="2026-11-30", epss=0.2, lev_value=0.9)
        self.assertEqual((s["basis"], s["lev"]), ("lev", 0.9))
        self.assertNotIn("lev", scoring.score(today="2026-11-30", kev_added="2026-01-01", lev_value=0.9))   # LEV is not used for KEV flaws

    def test_recency_ages_off(self):
        w = scoring.WEIGHTS["recency"]
        self.assertEqual(scoring.recency_points("2026-11-16", "2026-11-30"), w)        # day 14: still full
        self.assertEqual(scoring.recency_points("2026-10-01", "2026-11-30"), 0)        # day 60: none
        self.assertAlmostEqual(scoring.recency_points("2026-10-24", "2026-11-30"), w / 2, places=1)   # day 37: halfway down
        s = scoring.score(today="2026-11-30", kev_added="2026-09-01", epss_jump="2026-11-29")
        self.assertEqual(s["dev"], "2026-09-01")                                       # an EPSS jump does not refresh a KEV flaw

    def test_rank_takes_top_15_by_score(self):
        cards = {f"CVE-2026-{i:04d}": {"n": i, "u": 0, "sc": scoring.score(today="2026-11-30", epss=i / 100, published="2026-11-29")} for i in range(1, 31)}
        items = [{"c": "x", "component": "X", "title": c, "cves": [c], "level": "attempted", "date": "2026-11-29", "products": 1, "unfixed": 0} for c in cards]
        top, earlier = build_mod.rank_threats(items, [], cards, today="2026-11-30")
        self.assertEqual((len(top), len(earlier)), (build_mod.THREATS_LIMIT, build_mod.EARLIER_LIMIT))
        self.assertEqual(top[0]["cves"], ["CVE-2026-0030"])
        self.assertGreaterEqual(min(t["score"]["t"] for t in top), max(t["score"]["t"] for t in earlier))

    def test_old_flaws_stay_off_the_top_list(self):
        old = scoring.score(today="2026-11-30", kev_added="2023-05-01", ransomware=True, cvss=10.0, products=5000, unfixed=500)
        new = scoring.score(today="2026-11-30", epss=0.02, published="2026-09-01", cvss=5.0)        # day 90: still listed
        self.assertGreater(old["t"], new["t"])
        cards = {"CVE-2021-0001": {"n": 5000, "u": 500, "sc": old}, "CVE-2026-0001": {"n": 0, "u": 0, "sc": new}}
        items = [{"c": "x", "component": "X", "title": c, "cves": [c], "level": "exploited", "date": "", "products": 1, "unfixed": 0} for c in cards]
        top, earlier = build_mod.rank_threats(items, [], cards, today="2026-11-30")
        self.assertEqual([t["cves"][0] for t in top], ["CVE-2026-0001"])
        self.assertEqual([t["cves"][0] for t in earlier], ["CVE-2021-0001"])
        self.assertFalse(scoring.listable("2026-08-31", "2026-11-30"))                              # day 91


if __name__ == "__main__":
    unittest.main()
