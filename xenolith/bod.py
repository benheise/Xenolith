"""CISA BOD 26-04 remediation timelines (Appendix A, Table 1), as a lookup.

The directive sets a deadline from four answers: is the asset publicly exposed, is the CVE in
CISA KEV, can an adversary automate exploitation, and does exploitation give total or partial
control. CISA publishes the last three per CVE (KEV, and the Automatable and Technical Impact
decision points in Vulnrichment). Exposure is a fact about the reader's own asset, so this module
never picks one deadline: it returns the pair, exposed and not exposed.

The 16 rows were checked on 1 December 2026 against CISA's "Remediation Timelines" graphic.

The directive binds U.S. federal civilian agencies; its timelines apply from 7 December 2026.
Check the directive itself before relying on a deadline:
https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk
"""

from __future__ import annotations

UPGRADE = 0     # "fix on the next system upgrade": no fixed number of days

# (publicly exposed, in KEV, automatable, total control) -> (calendar days, forensic triage required)
TABLE: dict[tuple[bool, bool, bool, bool], tuple[int, bool]] = {
    (True, True, True, True): (3, True),
    (True, True, True, False): (3, False),
    (True, True, False, True): (3, True),
    (True, True, False, False): (14, False),
    (True, False, True, True): (3, False),
    (True, False, True, False): (14, False),
    (True, False, False, True): (14, False),
    (True, False, False, False): (60, False),
    (False, True, True, True): (3, True),
    (False, True, True, False): (14, False),
    (False, True, False, True): (14, False),
    (False, True, False, False): (14, False),
    (False, False, True, True): (60, False),
    (False, False, True, False): (60, False),
    (False, False, False, True): (UPGRADE, False),
    (False, False, False, False): (UPGRADE, False),
}


def table() -> dict[str, list]:
    """The 16 rows for the site's CVE lookup: {"1011": [days, triage]}, with a digit each for exposed, KEV, automatable, total."""
    return {"".join(str(int(x)) for x in key): list(row) for key, row in TABLE.items()}


def deadlines(in_kev: bool, automatable: str | None, impact: str | None) -> dict | None:
    """{"x": [days, triage], "n": [days, triage]} for an exposed and a not-exposed asset.

    None when CISA has not published both decision points: the card then says the assessment is
    pending and no default is applied.
    """
    if automatable not in ("yes", "no") or impact not in ("total", "partial"):
        return None
    key = (in_kev, automatable == "yes", impact == "total")
    return {"x": list(TABLE[(True, *key)]), "n": list(TABLE[(False, *key)])}
