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
        kev = scoring.score(kev_added="2026-11-20", method="1.2", **common)
        guess = scoring.score(epss=0.99, lev_value=1.0, level="exploited", level_date="2026-11-20", method="1.2", **common)
        self.assertGreater(kev["x"], guess["x"])
        self.assertLessEqual(guess["x"], scoring.NOT_KEV_MAX)

    def test_likelihood_is_the_highest_of_report_epss_lev(self):
        s = scoring.score(today="2026-11-30", level="demonstrated_preauth", level_date="2026-11-25", epss=0.2, lev_value=0.1, method="1.2")
        self.assertEqual((s["basis"], s["like"]), ("statement", 0.6))
        s = scoring.score(today="2026-11-30", epss=0.2, lev_value=0.9, method="1.2")
        self.assertEqual((s["basis"], s["lev"]), ("lev", 0.9))
        self.assertNotIn("lev", scoring.score(today="2026-11-30", kev_added="2026-01-01", lev_value=0.9, method="1.2"))   # LEV is not used for KEV flaws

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



class Method13(unittest.TestCase):
    """The five changes of method 1.3 (6 December 2026)."""

    def test_any_confirmation_earns_the_kev_points(self):
        common = dict(today="2026-11-30", published="2026-11-01", cvss=9.8, epss=0.5)
        kev = scoring.score(kev_added="2026-11-20", method="1.3", **common)
        cert = scoring.score(level="exploited", level_date="2026-11-20", method="1.3", **common)
        cisa = scoring.score(ssvc={"e": "active", "a": "no", "i": "total", "ts": "2026-11-20"}, method="1.3", **common)
        eu = scoring.score(listed="2026-11-20", method="1.3", **common)
        self.assertEqual([r["x"] for r in (kev, cert, cisa, eu)], [35.0] * 4)
        self.assertEqual([r["basis"] for r in (kev, cert, cisa, eu)], ["kev", "statement", "ssvc", "euvd"])
        # an estimate, however strong, stays below the permanent base of a confirmation
        guess = scoring.score(level="attempted", level_date="2026-11-20", lev_recent_value=1.0, xp={"msf": [{"t": "exploit"}]},
                              cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", ssvc={"e": "poc", "a": "yes", "i": "total"},
                              method="1.3", **common)
        self.assertEqual(guess["x"], scoring.NOT_KEV_MAX)
        self.assertLess(scoring.NOT_KEV_MAX, scoring.KEV_BASE)

    def test_kev_points_fade_with_activity_not_age(self):
        quiet = scoring.score(today="2026-11-30", kev_added="2022-03-01", epss=0.01, method="1.3")
        self.assertEqual((quiet["x"], quiet["act"]), (30.5, 0.1))                    # EPSS 1% is a tenth of full activity
        log4shell = scoring.score(today="2026-11-30", kev_added="2021-12-10", ransomware=True, epss=0.99999, method="1.3")
        self.assertEqual((log4shell["x"], log4shell["actk"]), (40.0, "epss"))       # an old listing that is still active keeps everything
        fresh = scoring.score(today="2026-11-30", kev_added="2026-10-01", epss=0.0, method="1.3")
        self.assertEqual((fresh["x"], fresh["actk"]), (35.0, "kev"))                 # listed in the last 90 days
        seen = scoring.score(today="2026-11-30", kev_added="2022-03-01", epss=0.0, sight={"x30": 2}, method="1.3")
        self.assertEqual((seen["x"], seen["actk"]), (35.0, "sighting"))
        best = scoring.score(today="2026-11-30", kev_added="2026-11-29", ransomware=True, cvss=10.0, products=5000, unfixed=500, method="1.3")
        self.assertEqual(best["t"], 100)

    def test_recent_lev_falls_when_epss_falls(self):
        hist = {"2025-01-01": 0.9, "2025-01-31": 0.9, "2025-03-02": 0.9, "2026-09-01": 0.01, "2026-10-01": 0.01, "2026-10-31": 0.01}
        full = scoring.lev(hist, "2025-01-01", "2026-11-29")
        recent = scoring.lev_recent(hist, "2025-01-01", "2026-11-29")
        self.assertGreater(full, 0.99)
        self.assertIsNone(recent)                                                   # the stored window starts don't line up: no recent score
        hist = {d: v for d, v in zip(scoring.lev_dates("2025-01-01", "2026-11-29"), [0.9] * 3 + [0.01] * 20)}
        recent = scoring.lev_recent(hist, "2025-01-01", "2026-11-29")
        self.assertLess(recent, 0.04)
        s = scoring.score(today="2026-11-29", epss=0.01, lev_value=full, lev_recent_value=recent, method="1.3")
        self.assertEqual(s["basis"], "lev")
        self.assertLess(s["x"], 1.2)
        self.assertGreater(scoring.score(today="2026-11-29", epss=0.01, lev_value=full, method="1.2")["x"], 27)

    def test_epss_development_needs_a_new_high(self):
        from xenolith.sources import epss
        dates = ["2026-11-23", "2026-11-24", "2026-11-25", "2026-11-26", "2026-12-01", "2026-12-02"]
        daily = {"dates": dates, "s": {
            "CVE-A": [0.909, 0.909, 0.308, 0.308, 0.909, 0.909],     # a dip and a recovery: no development
            "CVE-B": [0.01, 0.01, 0.46, 0.46, 0.50, 0.52],           # a real rise: the big jump is the development, small gains after it are not
            "CVE-C": [0.70, 0.70, 0.08, 0.08, 0.70, 0.85],           # recovery, then above the old high
        }}
        highs = epss.highs_from(daily, scoring.EPSS_JUMP, {"CVE-C": {"h": {"2026-10-01": 0.78}}})
        self.assertEqual(highs, {"CVE-B": "2026-11-25", "CVE-C": "2026-12-02"})
        s = scoring.score(today="2026-12-02", epss=0.9, epss_jump="2026-12-01", published="2022-01-01", method="1.3")
        self.assertEqual(s["r"], 0)                                                  # the old jump rule is not used
        s = scoring.score(today="2026-12-02", epss=0.9, epss_high="2026-12-01", published="2022-01-01", method="1.3")
        self.assertEqual((s["devk"], s["r"]), ("epss", 25.0))

    def test_exploit_tiers(self):
        no_login = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"
        login = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
        auto = {"e": "poc", "a": "yes", "i": "total"}
        common = dict(today="2026-11-30", epss=0.05, method="1.3")
        s = scoring.score(xp={"nuclei": "http/cves/x.yaml"}, cvss_vector=no_login, ssvc=auto, **common)
        self.assertEqual((s["basis"], s["x"]), ("weaponized", 28.0))
        self.assertEqual(scoring.score(xp={"msf": [{"t": "auxiliary"}]}, cvss_vector=no_login, ssvc=auto, **common)["basis"], "epss")
        self.assertEqual(scoring.score(xp={"nuclei": "x"}, cvss_vector=login, ssvc=auto, **common)["basis"], "epss")
        self.assertEqual(scoring.score(xp={"nuclei": "x"}, cvss_vector=no_login, ssvc={**auto, "a": "no"}, **common)["basis"], "epss")
        sold = [{"seller": "VulnCheck", "date": "2026-11-17"}]
        s = scoring.score(sold=sold, cvss_vector=no_login, published="2026-11-01", **common)
        self.assertEqual((s["basis"], s["x"], s["devk"]), ("sold", 21.0, "exploit"))
        self.assertEqual(scoring.score(sold=sold, cvss_vector=login, **common)["basis"], "epss")
        self.assertEqual(scoring.score(sold=[{**sold[0], "login": False}], cvss_vector=login, **common)["basis"], "sold")
        self.assertEqual(scoring.score(sold=[{**sold[0], "login": True}], cvss_vector=no_login, **common)["basis"], "epss")
        # a floor, not a bonus: a higher EPSS wins, and a confirmation ignores it
        self.assertEqual(scoring.score(today="2026-11-30", epss=0.9, sold=sold, cvss_vector=no_login, method="1.3")["basis"], "epss")
        self.assertEqual(scoring.score(today="2026-11-30", kev_added="2026-11-01", sold=sold, cvss_vector=no_login, method="1.3")["basis"], "kev")


class Exploits(unittest.TestCase):
    def test_validate(self):
        from xenolith import exploits
        good = {"cve": "CVE-2026-114938", "seller": "VulnCheck", "date": "2026-11-17", "source": "https://www.vulncheck.com/blog/java4shell"}
        self.assertEqual(exploits.validate([good], {"CVE-2026-114938"}), [])
        errs = exploits.validate([{**good, "date": "17 Nov"}, {**good, "source": "http://x"}, {**good, "cve": "CVE-2026-1"},
                                  {**good, "login": "no"}, {**good, "price": 1}], {"CVE-2026-114938"})
        self.assertEqual(len(errs), 8)                                               # entries 2, 4 and 5 also repeat entry 1's seller
        self.assertTrue(any("not on the watchlist" in e for e in exploits.validate([good], set())))


if __name__ == "__main__":
    unittest.main()
