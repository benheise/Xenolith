"""Check the watchlist against its own entry rule (CONTRIBUTING.md, "What belongs on the watchlist").

A component belongs on the watchlist when it has a high or critical flaw whose CVE record rates
it reachable over the network (AV:N), or a flaw that is exploited. Nothing enforced that, so
entries added before the rule was written down, or read generously, stayed unnoticed. This
reports them; it changes nothing and fails nothing. Whether an entry stays is the maintainer's call.
"""

from __future__ import annotations

import re

from .catalog import Catalog

HIGH = 7.0


def _vector(vec: str | None) -> str | None:
    m = re.search(r"/AV:([NALP])", vec or "")
    return m.group(1) if m else None


def outside(catalog: Catalog, details: dict, kev: dict, exploited: set[str]) -> dict:
    """{"components": [{id, cves: [{cve, score, av}]}], "no_cvss": [cve, ...]}.

    `components` lists those with no flaw that is in KEV, reported exploited, or rated 7.0 or
    higher with a network attack vector in its record (or its advisory, for a flaw tracked under
    an advisory ID). `no_cvss` lists every CVE whose record has no CVSS score: the threat score
    counts those as 5.0, and the rule sends new ones to the candidates file as needs-decision.
    """
    components, no_cvss = [], []
    for comp in catalog.components.values():
        rows, qualifies = [], False
        for inc in comp.incidents:
            for cve in (c.upper() for c in inc.get("cves", [])):
                cvss = (details.get(cve) or {}).get("cvss") or {}
                adv = (inc.get("advisories") or {}).get(cve)
                if adv and not cvss:
                    cvss = adv.get("cvss") or {}
                score, av = cvss.get("score"), _vector(cvss.get("vector"))
                if score is None:
                    no_cvss.append(cve)
                if cve in kev or cve in exploited or (score is not None and score >= HIGH and av == "N"):
                    qualifies = True
                rows.append({"cve": cve, "score": score, "av": av})
        if rows and not qualifies:
            components.append({"id": comp.id, "cves": rows})
    return {"components": components, "no_cvss": sorted(set(no_cvss))}
