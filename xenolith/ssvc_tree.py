"""CISA's SSVC decision tree (CISA Coordinator v2.0.3), as a lookup.

The tree turns four answers into one of four decisions: Track, Track* (track closely), Attend
or Act. CISA publishes three of the answers per CVE (Exploitation, Automatable, Technical
Impact). The fourth, "Mission & Well-being", combines how much the affected component matters
to an organisation's mission with the harm to the public, and only the organisation can answer
it. So this module never returns one decision: it returns the decision for each of the three
possible answers, low, medium and high.

The 36 rows are copied from the tree CERT/CC publishes for its SSVC calculator:
https://github.com/CERTCC/SSVC/blob/main/docs/ssvc-calc/CISA-Coordinator.json
"""

from __future__ import annotations

VERSION = "2.0.3"

# (exploitation, automatable, technical impact) -> decision when Mission & Well-being is (low, medium, high)
TREE: dict[tuple[str, str, str], tuple[str, str, str]] = {
    ("none", "no", "partial"): ("Track", "Track", "Track"),
    ("none", "no", "total"): ("Track", "Track", "Track*"),
    ("none", "yes", "partial"): ("Track", "Track", "Attend"),
    ("none", "yes", "total"): ("Track", "Track", "Attend"),
    ("poc", "no", "partial"): ("Track", "Track", "Track*"),
    ("poc", "no", "total"): ("Track", "Track*", "Attend"),
    ("poc", "yes", "partial"): ("Track", "Track", "Attend"),
    ("poc", "yes", "total"): ("Track", "Track*", "Attend"),
    ("active", "no", "partial"): ("Track", "Track", "Attend"),
    ("active", "no", "total"): ("Track", "Attend", "Act"),
    ("active", "yes", "partial"): ("Attend", "Attend", "Act"),
    ("active", "yes", "total"): ("Attend", "Act", "Act"),
}


def table() -> dict[str, list[str]]:
    """The tree for the site's CVE lookup: {"poc/no/total": [decision if low, if medium, if high]}."""
    return {"/".join(key): list(row) for key, row in TREE.items()}


def outcomes(ssvc: dict | None) -> list[str] | None:
    """[decision if low, if medium, if high] for a CISA assessment {"e", "a", "i"}; None when there is none."""
    if not ssvc:
        return None
    row = TREE.get((ssvc.get("e"), ssvc.get("a"), ssvc.get("i")))
    return list(row) if row else None
