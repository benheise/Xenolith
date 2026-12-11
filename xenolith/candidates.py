"""Watchlist candidates: flaws considered for the watchlist and not added yet (catalog/candidates.yaml).

The daily watch used to judge a flaw once and move on, so a flaw left out as "not exploited" or
"no CVE yet" was never looked at again when that changed. Each entry here records why the flaw
is not on the watchlist and what would change that, so every run can recheck the list.
Nothing here is shown on the site; it is a to-do list, not data.
"""

from __future__ import annotations

import re
from datetime import date
from pathlib import Path

import yaml

STATUS = {
    "waiting-for-cve": "Qualifies, but has no CVE yet; add it when one is assigned",
    "not-exploited": "Shared and named, but no exploitation reported; add it when that changes",
    "follow-up": "Qualifies under the rules; not added yet",
    "needs-decision": "A scope or judgement call for the maintainer",
    "out-of-scope": "Excluded by a stated limit; kept so it isn't researched again",
}
FIELDS = {"id", "name", "cves", "ids", "component", "status", "why", "recheck", "since", "checked", "sources"}
REQUIRED = ("id", "name", "status", "why", "recheck", "since", "checked")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def load(path: Path) -> dict:
    return (yaml.safe_load(path.read_text(encoding="utf-8")) or {}) if path.exists() else {}


def validate(cfg: dict, tracked_cves: set[str]) -> list[str]:
    """tracked_cves: CVEs already on the watchlist. A candidate that lists one is stale."""
    errors: list[str] = []
    seen: set[str] = set()
    for i, c in enumerate(cfg.get("candidates") or []):
        where = f"candidates.yaml entry {i + 1} ({c.get('id', '?')})"
        extra = sorted(str(k) for k in c if k not in FIELDS)
        if extra:
            errors.append(f"{where}: unexpected field(s) {', '.join(extra)} (quote values that contain a colon or comma)")
        for f in REQUIRED:
            if not str(c.get(f) or "").strip():
                errors.append(f"{where}: {f} is required")
        cid = str(c.get("id") or "")
        if cid and not SLUG_RE.match(cid):
            errors.append(f"{where}: id must be lowercase letters, digits and hyphens")
        if cid in seen:
            errors.append(f"{where}: duplicate id")
        seen.add(cid)
        if c.get("status") and c["status"] not in STATUS:
            errors.append(f"{where}: status must be one of {', '.join(STATUS)}")
        if c.get("component") and not SLUG_RE.match(str(c["component"])):
            errors.append(f"{where}: component must be a watchlist id (existing or proposed)")
        for f in ("since", "checked"):
            v = str(c.get(f) or "")
            if v and not _is_date(v):
                errors.append(f"{where}: {f} must be a YYYY-MM-DD date")
        if _is_date(str(c.get("since") or "")) and _is_date(str(c.get("checked") or "")) \
                and str(c["checked"]) < str(c["since"]):
            errors.append(f"{where}: checked is earlier than since")
        cves = c.get("cves") or []
        if not isinstance(cves, list):
            errors.append(f"{where}: cves must be a list")
            cves = []
        for cve in cves:
            if not CVE_RE.match(str(cve)):
                errors.append(f"{where}: '{cve}' is not a CVE ID")
            elif str(cve) in tracked_cves:
                errors.append(f"{where}: {cve} is already on the watchlist; remove or update the candidate")
        if not isinstance(c.get("ids") or [], list):
            errors.append(f"{where}: ids must be a list")
        if c.get("status") == "waiting-for-cve" and cves:
            errors.append(f"{where}: status waiting-for-cve but cves is not empty")
        if c.get("status") == "waiting-for-cve" and not c.get("ids"):
            errors.append(f"{where}: waiting-for-cve needs the advisory's own ID in ids (a GHSA, for example)")
        for s in c.get("sources") or []:
            if not str(s).startswith("https://"):
                errors.append(f"{where}: source '{s}' must be an https:// link")
    return errors


def _is_date(v: str) -> bool:
    if not DATE_RE.match(v):
        return False
    try:
        date.fromisoformat(v)
    except ValueError:
        return False
    return True


def cve_status(cfg: dict) -> dict[str, tuple[str, str]]:
    """CVE -> (candidate id, status), for marking KEV entries that are already being tracked."""
    out: dict[str, tuple[str, str]] = {}
    for c in cfg.get("candidates") or []:
        for cve in c.get("cves") or []:
            out[str(cve).upper()] = (c.get("id", ""), c.get("status", ""))
    return out


ACTIVE_DAYS = 30     # Ben's decision, 11 December 2026: search a not-exploited entry for 30 quiet days


def last_change(c: dict) -> str:
    """The later of `since` and `checked`; `checked` moves only when something about the entry changed."""
    return max(str(c.get("since") or ""), str(c.get("checked") or ""))


def triage(cfg: dict, today: date, days: int = ACTIVE_DAYS) -> dict[str, list[dict]]:
    """Which entries the daily watch searches. `active`: waiting-for-cve entries, and not-exploited
    entries whose last change is within `days`. `dormant`: older not-exploited entries, which come
    back only through KEV (the coverage report marks them), the advisory check or another lead.
    `ben`: follow-up and needs-decision. `out`: out-of-scope, rechecked only when a lead touches them."""
    cutoff = date.fromordinal(today.toordinal() - days).isoformat()
    out: dict[str, list[dict]] = {"active": [], "dormant": [], "ben": [], "out": []}
    for c in cfg.get("candidates") or []:
        status = c.get("status")
        if status == "waiting-for-cve":
            out["active"].append(c)
        elif status == "not-exploited":
            out["active" if last_change(c) >= cutoff else "dormant"].append(c)
        elif status in ("follow-up", "needs-decision"):
            out["ben"].append(c)
        else:
            out["out"].append(c)
    return out
