"""What changed for each CVE, and when.

Each build compares the CVE cards it is about to publish with the ones already published and
appends the differences that matter to a remediation team to `data/history/changes.jsonl`
(one JSON object per line: date, cve, kind, text). The log is append-only; the site shows the
newest entries on each CVE card and on the Threats tab.

Daily score drift is not logged. A score is logged when it moves to another band.
"""

from __future__ import annotations

import json
from pathlib import Path

from . import scoring

EXPLOITATION = {"none": "no known exploitation", "poc": "public proof of concept", "active": "exploited in the wild"}
EXPLOIT_SOURCES = {"msf": "Metasploit module", "nuclei": "Nuclei detection template", "edb": "Exploit-DB entry"}
PER_CVE = 12        # entries kept on a card
RECENT = 12         # entries shown on the Threats tab


def _deadline(d: list) -> str:
    return "next system upgrade" if d[0] == 0 else f"{d[0]} days" + (" and forensic triage" if d[1] else "")


def _epss_band(e: float | None) -> str | None:
    if e is None:
        return None
    return "critical" if e >= 0.5 else "high" if e >= 0.1 else "medium" if e >= 0.01 else "low"


def diff(old: dict, new: dict) -> list[tuple[str, str]]:
    """[(kind, text)] for one CVE: what differs between its published card and its new one."""
    out: list[tuple[str, str]] = []
    if new.get("k") and not old.get("k"):
        out.append(("kev", f"Added to CISA KEV ({new['k']})"))
    so, sn = old.get("ssvc"), new.get("ssvc")
    if sn and not so:
        out.append(("ssvc", f"CISA published its assessment: {EXPLOITATION[sn['e']]}; automatable: {sn['a']}; {sn['i']} control"))
    elif sn and so:
        if sn["e"] != so["e"]:
            out.append(("ssvc", f"CISA exploitation assessment: {EXPLOITATION[so['e']]} → {EXPLOITATION[sn['e']]}"))
        if sn["a"] != so["a"]:
            out.append(("ssvc", f"CISA automatable: {so['a']} → {sn['a']}"))
        if sn["i"] != so["i"]:
            out.append(("ssvc", f"CISA technical impact: {so['i']} → {sn['i']}"))
    if (new.get("kx") or {}).get("ft") and not (old.get("kx") or {}).get("ft") and old.get("kx"):
        out.append(("kev", "CISA now requires forensic triage"))
    bo, bn = old.get("bod"), new.get("bod")
    if bo and bn and bo != bn:
        out.append(("bod", f"Federal deadline (BOD 26-04): internet-facing {_deadline(bo['x'])} → {_deadline(bn['x'])}; "
                           f"internal {_deadline(bo['n'])} → {_deadline(bn['n'])}"))
    xo, xn = old.get("xp") or {}, new.get("xp") or {}
    for key, label in EXPLOIT_SOURCES.items():
        if key in xn and key not in xo:
            out.append(("exploit", f"{label} published"))
    if new.get("euvd") and not old.get("euvd"):
        out.append(("euvd", f"Listed on the EU exploited-vulnerabilities list ({new['euvd']['id']})"))
    co, cn = (old.get("cvss") or {}).get("score"), (new.get("cvss") or {}).get("score")
    if co is not None and cn is not None and co != cn:
        out.append(("cvss", f"CVSS {co:.1f} → {cn:.1f}"))
    eo, en = _epss_band(old.get("e")), _epss_band(new.get("e"))
    if eo and en and eo != en:
        out.append(("epss", f"EPSS band: {eo} → {en} ({new['e'] * 100:.1f}%)"))
    to, tn = (old.get("sc") or {}).get("t"), (new.get("sc") or {}).get("t")
    if to is not None and tn is not None and scoring.band(to) != scoring.band(tn):
        out.append(("score", f"Threat score band: {scoring.band(to)} → {scoring.band(tn)} ({tn})"))
    xo_level, xn_level = old.get("x"), new.get("x")
    if xn_level and xn_level != xo_level and xn_level in ("exploited", "attempted"):
        out.append(("report", "A vendor or responder reports attacks" if xn_level == "exploited" else "Exploit attempts reported"))
    return out


def update(path: Path, published: dict[str, dict] | None, cards: dict[str, dict], today: str, same_method: bool = True) -> list[dict]:
    """Append today's differences to the log and return the whole log, oldest first.

    The first run only creates the log: with nothing published to compare against, or with
    fields the published cards never had, every card would otherwise log a "change" that is
    really the feature arriving. `same_method` is False on the build that changes the scoring
    method, so band moves caused by the new arithmetic are not logged as events.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    first = not path.exists()
    log = [] if first else [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    fresh: list[dict] = []
    if not first and published:
        seen = {(e["date"], e["cve"], e["text"]) for e in log}
        for cve in sorted(cards):
            old = published.get(cve)
            if not old:
                continue
            for kind, text in diff(old, cards[cve]):
                if kind == "score" and not same_method:
                    continue
                if (today, cve, text) not in seen:
                    fresh.append({"date": today, "cve": cve, "kind": kind, "text": text})
    if first or fresh:
        with path.open("a", encoding="utf-8") as f:
            for e in fresh:
                f.write(json.dumps(e, ensure_ascii=False) + "\n")
    return log + fresh


def per_cve(log: list[dict]) -> dict[str, list[list[str]]]:
    out: dict[str, list[list[str]]] = {}
    for e in log:
        out.setdefault(e["cve"], []).append([e["date"], e["text"]])
    return {c: v[-PER_CVE:][::-1] for c, v in out.items()}
