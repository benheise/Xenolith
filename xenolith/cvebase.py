"""One short line for every published CVE: data/cves/<year>.tsv.

The watchlist's CVEs carry full cards. Every other CVE has this line, so that any CVE can be found,
sorted by severity on a product's page, and opened with what vendors say about it (xenolith/statements).

    number <TAB> published <TAB> CNA <TAB> CVSS score <TAB> score's version and source <TAB> SSVC <TAB> CPEs from NVD

The version and source of the score are "3.1c": c the CNA's, a the one CISA adds to the record, o another
contributor's to the record (Red Hat), n NVD's.
SSVC is CISA's exploitation (n none, p public proof of concept, a active), automatable (y, n) and technical
impact (p partial, t total). The last field is filled only for a record that names no product of its own, or
only a GitHub repository: about four in ten name none, most from before 2022, and NVD's analysts say which
products those are about.
"""

from __future__ import annotations

import gzip
import json
import re
from pathlib import Path
from typing import Iterable, Iterator

from . import fetch

NVD_FEED = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{name}.json.gz"          # a year, or "modified": the last eight days' changes
NVD_FIRST = 2002                  # the first file holds everything up to 2002
FIELDS = ("published", "cna", "score", "basis", "ssvc", "cpes")
PLACEHOLDERS = {"", "n/a", "na", "none", "unknown", "-", "?", "unspecified", "not applicable", "[unknown]", "various", "multiple"}


def _cvss(containers: dict) -> tuple[str, str]:
    """(score, version and source): the CNA's newest-version score, else CISA's, else another contributor's."""
    added = [("a" if "cisa" in str((a.get("providerMetadata") or {}).get("shortName")).lower() else "o", a) for a in containers.get("adp") or []]
    for who, c in [("c", containers.get("cna") or {}), *sorted(added, key=lambda x: x[0])]:
        for key, version in (("cvssV4_0", "4.0"), ("cvssV3_1", "3.1"), ("cvssV3_0", "3.0"), ("cvssV2_0", "2.0")):
            for m in c.get("metrics") or []:
                x = m.get(key) if isinstance(m, dict) else None
                if isinstance(x, dict) and isinstance(x.get("baseScore"), (int, float)):
                    return f"{float(x['baseScore']):.1f}", version + who
    return "", ""


def _ssvc(containers: dict) -> str:
    for a in containers.get("adp") or []:
        for m in a.get("metrics") or []:
            other = m.get("other") or {}
            if other.get("type") == "ssvc":
                got = {k: str(v) for o in (other.get("content") or {}).get("options") or [] for k, v in o.items()}
                letters = [(got.get(k) or "").lower()[:1] for k in ("Exploitation", "Automatable", "Technical Impact")]
                if all(letters):
                    return "".join(letters)
    return ""


VULNCHECK_TAG = "x_known-exploited-vulnerability"
VULNCHECK_FILE = "vulncheck.tsv"          # in data/spine
SEEN = re.compile(r"[Ee]xploitation evidence was[^.]*?\b(\d{4}-\d{2}-\d{2})")


def vulncheck_row(record: dict) -> dict | None:
    """What VulnCheck says in a CVE record of its own when it counts the flaw as exploited, or None.

    VulnCheck marks such records with a tag and often adds who saw the attack and when. Its full list needs an account, so this knows only the CVEs that
    VulnCheck assigned itself. The same tag in another CNA's record is that CNA's word and doesn't count here."""
    cna = (record.get("containers") or {}).get("cna") or {}
    if (cna.get("providerMetadata") or {}).get("shortName") != "VulnCheck" or VULNCHECK_TAG not in (cna.get("tags") or []):
        return None
    meta = record.get("cveMetadata") or {}
    aff = next((a for a in cna.get("affected") or [] if named(a)), {})
    said = " ".join(str(d.get("value") or "") for d in cna.get("descriptions") or [])
    return {"cve": str(meta.get("cveId") or "").upper(), "published": str(meta.get("datePublished") or "")[:10], "score": _cvss(record.get("containers") or {})[0],
            "seen": m[1] if (m := SEEN.search(said)) else "", "vendor": " ".join(str(aff.get("vendor") or "").split()), "product": " ".join(str(aff.get("product") or "").split())}


def write_vulncheck(data_dir: Path, rows: list[dict]) -> None:
    """One line per CVE: number, published, score, first seen, vendor, product."""
    order = sorted(rows, key=lambda r: tuple(int(x) for x in r["cve"].split("-")[1:]))
    (data_dir / "spine" / VULNCHECK_FILE).write_text("".join("\t".join(r[k] for k in VULNCHECK_FIELDS) + "\n" for r in order), encoding="utf-8")


VULNCHECK_FIELDS = ("cve", "published", "score", "seen", "vendor", "product")


def read_vulncheck(data_dir: Path) -> list[dict]:
    path = data_dir / "spine" / VULNCHECK_FILE
    return [dict(zip(VULNCHECK_FIELDS, line.split("\t"))) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []


def named(affected: dict) -> bool:
    """Whether an `affected` entry names a product, not a placeholder."""
    vendor, product = (str(affected.get(k) or "").strip().lower() for k in ("vendor", "product"))
    return vendor not in PLACEHOLDERS and product not in PLACEHOLDERS


# GitHub's CNA names the repository ("nextcloud / security-advisories"), not always the product.
REPOSITORY_CNAS = {"GitHub_M"}


def row(record: dict, nvd: dict[str, tuple] | None = None, before: dict | None = None) -> dict | None:
    """The line for one CVE record, or None when it is not published.

    `nvd` holds NVD's score and CPEs for this run; without it, what NVD gave last time is kept."""
    meta = record.get("cveMetadata") or {}
    if meta.get("state") != "PUBLISHED":
        return None
    cve = str(meta.get("cveId") or "").upper()
    containers = record.get("containers") or {}
    cna = containers.get("cna") or {}
    score, basis = _cvss(containers)
    old = (before or {}).get(cve) or {}
    extra = (nvd or {}).get(cve)
    if not score:
        if extra:
            score, basis = extra[:2]                       # none, where NVD has taken its score back
        elif old.get("basis", "").endswith("n"):
            score, basis = old["score"], old["basis"]
    short = (cna.get("providerMetadata") or {}).get("shortName") or meta.get("assignerShortName") or ""
    cpes: list[str] = []
    if short in REPOSITORY_CNAS or not any(named(a) for a in cna.get("affected") or []):
        cpes = list(extra[2]) if extra else old.get("cpes", [])
    return {"cve": cve, "published": str(meta.get("datePublished") or "")[:10], "cna": short,
            "score": score, "basis": basis, "ssvc": _ssvc(containers), "cpes": cpes}


def _split(cpe: str) -> list[str]:
    return [p.replace("\\", "").replace(":", "_") for p in re.split(r"(?<!\\):", cpe)]


def nvd_entries(feed: dict) -> dict[str, tuple[str, str, list[str]]]:
    """{CVE: (score, version + "n", ["vendor:product", ...])} from one of NVD's year files.

    A CPE that only sets the scene ("running on Windows") is not `vulnerable`, and is left out."""
    out = {}
    for item in feed.get("vulnerabilities") or []:
        c = item.get("cve") or {}
        score = basis = ""
        for key, version in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
            m = next((m for m in (c.get("metrics") or {}).get(key) or [] if m.get("type") == "Primary"), None)
            if m:
                score, basis = f"{float(m['cvssData']['baseScore']):.1f}", version + "n"
                break
        cpes = {":".join(_split(m["criteria"])[3:5]) for conf in c.get("configurations") or [] for n in conf.get("nodes") or []
                for m in n.get("cpeMatch") or [] if m.get("vulnerable") and m.get("criteria")}
        out[str(c.get("id") or "").upper()] = (score, basis, sorted(cpes))
    return out


def fetch_nvd(names: Iterable[int | str], folder: Path | None = None, log=print, also=None) -> dict[str, tuple]:
    """NVD's files by name, from `folder` when they are there already. One that fails is reported and skipped:
    row() then keeps what NVD said last time. `also` is called with each file's contents, for libraries.nvd_ranges."""
    out: dict[str, tuple] = {}
    for name in names:
        local = folder / f"{name}.json.gz" if folder else None
        try:
            body = local.read_bytes() if local and local.exists() else fetch.get(NVD_FEED.format(name=name), timeout=300)
            feed = json.loads(gzip.decompress(body) if body[:2] == b"\x1f\x8b" else body)
            if not feed.get("vulnerabilities"):
                raise ValueError("holds no CVE")
            out.update(nvd_entries(feed))
            if also:
                also(feed)
        except Exception as e:
            log(f"  ! NVD {name}: {e}")
            if isinstance(e, fetch.NoAnswer):
                break                         # nor will it answer for the other twenty files, and each wait takes minutes
    return out


# ---------------------------------------------------------------- the files

def write(data_dir: Path, rows: Iterable[dict]) -> dict[int, int]:
    """Write every year's file, by CVE number; returns how many CVEs each holds."""
    years: dict[int, list[tuple[int, str]]] = {}
    for r in rows:
        _, year, number = r["cve"].split("-")
        line = "\t".join([number, r["published"], r["cna"], r["score"], r["basis"], r["ssvc"], " ".join(r["cpes"])])
        years.setdefault(int(year), []).append((int(number), line.rstrip("\t")))
    folder = data_dir / "cves"
    folder.mkdir(parents=True, exist_ok=True)
    for old in folder.glob("*.tsv"):
        if int(old.stem) not in years:
            old.unlink()
    for year, lines in years.items():
        lines.sort()
        (folder / f"{year}.tsv").write_text("".join(line + "\n" for _, line in lines), encoding="utf-8")
    return {y: len(v) for y, v in sorted(years.items())}


def years(data_dir: Path) -> list[int]:
    return sorted(int(p.stem) for p in (data_dir / "cves").glob("*.tsv"))


def read_year(data_dir: Path, year: int) -> Iterator[dict]:
    path = data_dir / "cves" / f"{year}.tsv"
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        p = (line.split("\t") + [""] * 7)[:7]
        yield {"cve": f"CVE-{year}-{p[0]}", "published": p[1], "cna": p[2], "score": p[3], "basis": p[4], "ssvc": p[5],
               "cpes": p[6].split()}


def read(data_dir: Path) -> dict[str, dict]:
    return {r["cve"]: r for y in years(data_dir) for r in read_year(data_dir, y)}


def write_rejected(data_dir: Path, ids: Iterable[str]) -> None:
    """data/cves/rejected.txt: the IDs the CVE Program has withdrawn. Vendors' files go on naming some of them."""
    (data_dir / "cves" / "rejected.txt").write_text("".join(f"{c}\n" for c in sorted(set(ids), key=lambda c: (int(c.split("-")[1]), int(c.split("-")[2])))), encoding="utf-8")


def read_rejected(data_dir: Path) -> set[str]:
    path = data_dir / "cves" / "rejected.txt"
    return set(path.read_text(encoding="utf-8").split()) if path.exists() else set()
