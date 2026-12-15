"""Validate and ingest community/assertions.csv (contributed by pull request)."""

from __future__ import annotations

import csv
import re
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from ..catalog import Catalog
from ..model import EVIDENCE, EXPLOITATION, STATUSES, make_assertion

SOURCE_ID = "community"
COLUMNS = ["component", "supplier", "product", "versions", "status", "cves",
           "evidence", "source_url", "date", "notes", "exploitation"]
LEGACY_COLUMNS = COLUMNS[:-1]   # files written before the exploitation column existed still load
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
REPO_FILE_URL = "https://github.com/benheise/Xenolith/blob/main/community/assertions.csv"


def bad_date(text: str, today: date | None = None) -> str | None:
    """Why a statement date is not usable, or None. A real calendar day, not after tomorrow
    (a source in a time zone ahead of UTC can be a day ahead)."""
    if not DATE_RE.match(text):
        return "must be YYYY-MM-DD"
    try:
        day = date.fromisoformat(text)
    except ValueError:
        return f"{text} is not a calendar day"
    if day > (today or datetime.now(timezone.utc).date()) + timedelta(days=1):
        return f"{text} is in the future"
    return None


def load(path: Path, catalog: Catalog) -> tuple[list[dict], list[str]]:
    """Return (assertions, errors). Any error should fail CI for the pull request."""
    errors: list[str] = []
    out: list[dict] = []
    if not path.exists():
        return out, errors
    with path.open(encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames not in (COLUMNS, LEGACY_COLUMNS):
            return out, [f"{path.name}: header must be exactly: {','.join(COLUMNS)}"]
        for n, row in enumerate(reader, start=2):
            row = {k: (v or "").strip() for k, v in row.items() if k}
            row.setdefault("exploitation", "")
            if not any(row.values()):
                continue
            where = f"{path.name} line {n}"
            comp = row["component"]
            if comp not in catalog.components:
                errors.append(f"{where}: unknown component {comp!r} (add it to catalog/components.yaml first)")
                continue
            if not row["supplier"] or not row["product"]:
                errors.append(f"{where}: supplier and product are required")
                continue
            status = row["status"]
            if status not in STATUSES:
                errors.append(f"{where}: status must be one of {', '.join(STATUSES)}")
                continue
            evidence = row["evidence"] or "community"
            if evidence not in EVIDENCE:
                errors.append(f"{where}: evidence must be one of {', '.join(EVIDENCE)}")
                continue
            if not row["source_url"].startswith("https://"):
                errors.append(f"{where}: source_url must be an https:// link to the evidence")
                continue
            why = bad_date(row["date"])
            if why:
                errors.append(f"{where}: date {why} (it is when the source made the statement)")
                continue
            # CVE IDs, or advisory IDs for flaws tracked before they have a CVE (catalog.ADVISORY_ID_RE)
            cves = [c.upper() for c in re.split(r"[\s,;]+", row["cves"].strip()) if c]
            wrong = [c for c in cves if c not in catalog.components[comp].cves]
            if wrong:
                errors.append(f"{where}: {', '.join(wrong)} not listed for {comp} in catalog/components.yaml")
                continue
            if row["exploitation"]:
                if row["exploitation"] not in EXPLOITATION:
                    errors.append(f"{where}: exploitation must be empty or one of {', '.join(EXPLOITATION)}")
                    continue
                if not cves:
                    errors.append(f"{where}: an exploitation level needs the CVE it applies to")
                    continue
            out.append(make_assertion(
                component=comp,
                supplier=row["supplier"],
                product=row["product"],
                version=row["versions"],
                cves={c: status for c in cves},
                status=status,
                evidence=evidence,
                source=SOURCE_ID,
                source_url=row["source_url"],
                references=[REPO_FILE_URL],
                notes=row["notes"],
                updated=row["date"],
                found_via="community",
                discovery_path=[f"{REPO_FILE_URL}#L{n}"],
                exploitation=row["exploitation"],
            ))
    # Rows with the same source, product, versions and component merge into one statement. That
    # is fine for one row per CVE, but an exploitation level would spread to the merged row's
    # other CVEs, so those rows must differ in the versions column.
    first: dict[str, dict] = {}
    for a in out:
        prev = first.setdefault(a["id"], a)
        if prev is not a and prev.get("exploitation") != a.get("exploitation"):
            line = lambda x: x["discovery_path"][0].rsplit("#L", 1)[-1]
            errors.append(f"{path.name} line {line(a)}: same source, product and versions as line {line(prev)} "
                          f"with a different exploitation level; give the rows different versions")
    return out, errors
