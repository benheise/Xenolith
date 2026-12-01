"""The Xenolith threat score: one 0 to 100 number per watchlist CVE.

Everything that decides a score is in this file: the weights, the cut-offs and the
arithmetic. `SCORING.md` explains the method in plain language and the site's
"How the score works" page reads the same weights from the build output, so the code,
the document and the page cannot drift apart.

A score has four parts that add up:

    exploitation  how sure we are that the flaw is being, or will be, used in attacks
    recency       how new the latest development is
    reach         how many census products carry the flaw, and how many have no fix
    severity      the CVSS base score, plus CISA's Automatable and Technical Impact answers

Run `python -m xenolith score CVE-2026-114938` to see one CVE's parts.
"""

from __future__ import annotations

import math
from datetime import date, timedelta

VERSION = "1.2"            # the method the site ranks by
SHADOW = None              # a candidate method to compute beside it for comparison ("1.3"), or None

# Points available to each part. They sum to 100.
WEIGHTS = {"exploitation": 40, "recency": 25, "reach": 20, "severity": 15}

# Exploitation.
KEV_POINTS = 35            # listed in CISA KEV: exploitation is confirmed
RANSOMWARE_POINTS = 5      # KEV marks it as used in ransomware campaigns
NOT_KEV_MAX = 28           # a flaw outside KEV earns this many points times its likelihood: an estimate
                           # never earns as much as a confirmed listing
# A sourced statement sets a floor under the likelihood of a flaw that is not in KEV.
EVIDENCE_FLOOR = {
    "exploited": 0.95,              # a vendor or responder names a product hit in attacks
    "attempted": 0.80,              # exploit attempts seen, no confirmed compromise
    "demonstrated_preauth": 0.60,   # working exploit shown, no login needed
    "demonstrated_postauth": 0.40,  # working exploit shown, login needed
}

# Recency.
FRESH_DAYS = 14            # full points for a development this recent
STALE_DAYS = 60            # no points from here on; a straight line in between
LIST_DAYS = 90             # the Threats tab lists only flaws whose newest development is this recent
EPSS_JUMP = 0.10           # a one-day EPSS rise of ten points or more counts as a development (flaws outside KEV only)

# Reach.
REACH_PRODUCT_POINTS = 12  # products with a vendor statement, on a log scale
REACH_PRODUCT_FULL = 1000  # this many products earns all of them
REACH_OPEN_POINTS = 8      # products with no fix stated, on a log scale
REACH_OPEN_FULL = 100

# Severity.
NO_CVSS_SHARE = 0.5        # share of the severity points when the CVE record has no CVSS score
# Method 1.2: when CISA has assessed the CVE (SSVC), severity is CVSS plus CISA's two BOD 26-04 answers.
SEVERITY_CVSS = 9          # CVSS base / 10 x this
SEVERITY_AUTOMATABLE = 3   # CISA: an adversary can automate exploitation
SEVERITY_TOTAL = 3         # CISA: exploitation gives total control
LISTED_FLOOR = 1.0         # method 1.2: CISA SSVC says "active", or an EU exploited-list entry, for a flaw not in KEV

LEV_WINDOW = 30            # days, as in NIST CSWP 41


def _day(s: str) -> date:
    return date.fromisoformat(s[:10])


def lev_dates(d0: str, dn: str, window: int = LEV_WINDOW) -> list[str]:
    """The window start dates LEV needs: d0, d0+30, d0+60 ... up to dn."""
    out, d, end = [], _day(d0), _day(dn)
    while d <= end:
        out.append(d.isoformat())
        d += timedelta(days=window)
    return out


def lev(history: dict[str, float], d0: str, dn: str, window: int = LEV_WINDOW) -> float | None:
    """Likely Exploited Vulnerabilities probability (NIST CSWP 41, section 4.1, the 30-day form).

    LEV = 1 - product over windows of (1 - EPSS at the window's first day x weight), where the
    weight is 1 for a full window and days/30 for the last, partial one. EPSS is the chance of
    exploitation in the next 30 days, so chaining the windows since the CVE was first scored
    estimates the chance it has been exploited at some point so far.

    `history` maps window start dates to EPSS scores. A missing date (FIRST published no score
    that day) is skipped. Returns None when there is no history at all.
    """
    end = _day(dn)
    keep = 1.0
    used = 0
    for d in lev_dates(d0, dn, window):
        if d not in history:
            continue
        span = (end - _day(d)).days + 1          # days this window covers, both ends counted
        weight = 1.0 if span >= window else span / window
        keep *= 1.0 - history[d] * weight
        used += 1
    return round(1.0 - keep, 5) if used else None


def _log_share(n: int, full: int) -> float:
    return min(1.0, math.log10(1 + max(0, n)) / math.log10(1 + full))


def recency_points(development: str | None, today: str) -> float:
    if not development:
        return 0.0
    age = max(0, (_day(today) - _day(development)).days)
    if age <= FRESH_DAYS:
        return float(WEIGHTS["recency"])
    if age >= STALE_DAYS:
        return 0.0
    return WEIGHTS["recency"] * (STALE_DAYS - age) / (STALE_DAYS - FRESH_DAYS)


def score(*, today: str, kev_added: str | None = None, ransomware: bool = False, level: str | None = None,
          level_date: str | None = None, epss: float | None = None, lev_value: float | None = None,
          epss_jump: str | None = None, published: str | None = None, cvss: float | None = None,
          products: int = 0, unfixed: int = 0, method: str = VERSION, ssvc: dict | None = None,
          listed: str | None = None) -> dict:
    """Score one CVE. Returns the total, the four parts and the facts behind them.

    {"t": total, "x": exploitation, "r": recency, "p": reach, "s": severity,
     "basis": what set the exploitation points, "like": likelihood used (not for KEV),
     "lev": LEV if computed, "dev": date of the newest development, "devk": what it was}
    """
    # Exploitation
    out: dict = {}
    if kev_added:
        x = KEV_POINTS + (RANSOMWARE_POINTS if ransomware else 0)
        basis = "kev"
    else:
        options = {"statement": EVIDENCE_FLOOR.get(level or "", 0.0), "epss": epss or 0.0, "lev": lev_value or 0.0}
        if method >= "1.2":
            # An analyst's assertion of exploitation outside KEV: CISA's own SSVC assessment,
            # or a listing on the EU exploited-vulnerabilities list (`listed` is its date).
            if (ssvc or {}).get("e") == "active":
                options["ssvc"] = LISTED_FLOOR
            if listed:
                options["euvd"] = LISTED_FLOOR
        basis = max(options, key=lambda k: options[k])
        like = options[basis]
        if like <= 0:
            basis = "none"
        x = NOT_KEV_MAX * like
        out["like"] = round(like, 4)
        if lev_value is not None:
            out["lev"] = lev_value

    # Recency: the newest dated development
    events = {"kev": kev_added, "report": level_date if level else None, "epss": None if kev_added else epss_jump, "published": published}
    if method >= "1.2" and not kev_added:
        events["euvd"] = listed
        events["ssvc"] = ssvc.get("ts") if (ssvc or {}).get("e") == "active" else None
    events = {k: v for k, v in events.items() if v and v[:10] <= today}
    devk = max(events, key=lambda k: events[k]) if events else None
    dev = events[devk][:10] if devk else None
    r = recency_points(dev, today)

    # Reach
    p = REACH_PRODUCT_POINTS * _log_share(products, REACH_PRODUCT_FULL) + REACH_OPEN_POINTS * _log_share(unfixed, REACH_OPEN_FULL)

    # Severity
    share = cvss / 10.0 if cvss is not None else NO_CVSS_SHARE
    if method >= "1.2" and ssvc:
        s = SEVERITY_CVSS * share + (SEVERITY_AUTOMATABLE if ssvc.get("a") == "yes" else 0) + (SEVERITY_TOTAL if ssvc.get("i") == "total" else 0)
        out["sev"] = "ssvc"
    else:
        s = WEIGHTS["severity"] * share

    parts = {"x": round(x, 1), "r": round(r, 1), "p": round(p, 1), "s": round(s, 1)}
    out.update({"t": round(sum(parts.values())), **parts, "basis": basis})
    if dev:
        out.update({"dev": dev, "devk": devk})
    return out


def listable(development: str | None, today: str) -> bool:
    """True when the newest development is recent enough for the Threats tab's top list."""
    return bool(development) and (_day(today) - _day(development)).days <= LIST_DAYS


def band(total: float) -> str:
    """The word shown beside a score."""
    return "Critical" if total >= 75 else "High" if total >= 55 else "Medium" if total >= 35 else "Low"


def method() -> dict:
    """The numbers the site's method page prints, so the page always matches this file."""
    return {
        "version": VERSION, "shadow": SHADOW, "weights": WEIGHTS, "severity_split": [SEVERITY_CVSS, SEVERITY_AUTOMATABLE, SEVERITY_TOTAL], "kev": KEV_POINTS, "ransomware": RANSOMWARE_POINTS,
        "not_kev_max": NOT_KEV_MAX, "floors": EVIDENCE_FLOOR, "fresh_days": FRESH_DAYS, "stale_days": STALE_DAYS, "list_days": LIST_DAYS,
        "epss_jump": EPSS_JUMP, "reach_products": [REACH_PRODUCT_POINTS, REACH_PRODUCT_FULL],
        "reach_open": [REACH_OPEN_POINTS, REACH_OPEN_FULL], "no_cvss_share": NO_CVSS_SHARE,
        "bands": [["Critical", 75], ["High", 55], ["Medium", 35], ["Low", 0]], "lev_window": LEV_WINDOW,
    }
