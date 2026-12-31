"""Build the product spine: the registry of vendor products Xenolith tracks.

Sources:
  * CVE Program cvelistV5: every vendor/product pair a CNA has named in the
    `affected` block of a published CVE record.
  * CISA KEV: vendor/product pairs with known exploited vulnerabilities.

  * NVD: the products (CPE names) of records that name none themselves. About four in
    ten published CVEs say "n/a", most from before 2022.

Package-ecosystem entries (records with packageName/collectionURL) are excluded.
Those are covered by deps.dev, OSV and similar services. GitHub's CNA names
repositories, so its CVEs count toward the product NVD names, or the repository
itself where NVD has not analysed the record.

Products are ranked by KEV count, then CVE count, which approximates "widely
deployed and actually attacked".
"""

from __future__ import annotations

from urllib.parse import urlparse

import csv
import io
import json
import re
from collections import Counter
from pathlib import Path
from typing import Iterator
from urllib.parse import unquote

from .. import cvebase, fetch
from ..identity import canonical_supplier, cpe_apart, decoded
from ..model import product_key

# CISA's own feed first: the cisagov/kev-data mirror on GitHub can trail it by a day (on 10 December
# 2026 it lacked six entries CISA had added the evening before). Both are read and the larger one
# wins, so a blocked or stale source never shrinks the catalog.
KEV_CSV_SOURCES = (
    "https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.csv",
)
KEV_CSV = KEV_CSV_SOURCES[-1]
KEV_PRODUCT = {"CVE-2022-44698": "Windows"}      # CISA says Defender; the flaw is in SmartScreen, a part of Windows
KEV_MIN_ENTRIES = 1000   # a real catalog has well over this; anything shorter is an error page or a cut-off download
# A repository that only holds a project's advisories says nothing about which product they are for.
ADVISORY_REPOS = {"security-advisories", "advisories", "security", ".github"}
PLACEHOLDERS = cvebase.PLACEHOLDERS
GENERIC_TOKENS = {"the", "for", "and", "software", "server", "firmware", "client", "edition", "enterprise",
                  "system", "systems", "suite", "app", "application", "plugin", "module", "version", "series"}


def cpe_vendor_product(cpe: str) -> str | None:
    """'cpe:2.3:o:paloaltonetworks:pan-os:10.1:*...' or CPE 2.2 'cpe:/o:paloaltonetworks:pan-os:10.1'
    -> 'paloaltonetworks:pan-os'."""
    s = (cpe or "").strip().lower().replace("\\:", "\x00").replace("\\", "")
    if s.startswith("cpe:2.3:"):
        parts = s.split(":")[3:5]
    elif s.startswith("cpe:/"):
        parts = s[5:].split(":")[1:3]
    else:
        return None
    if len(parts) < 2 or parts[0] in ("", "*", "-") or parts[1] in ("", "*", "-"):
        return None
    return f"{parts[0]}:{parts[1]}".replace("\x00", ":")


def _tokens(text: str) -> set[str]:
    return {t for t in re.split(r"[^a-z0-9]+", (text or "").lower()) if len(t) >= 2 and t not in GENERIC_TOKENS}


def name_similarity(product: str, cpe_product: str) -> float:
    a, b = _tokens(product), _tokens(cpe_product.replace("_", " "))
    if not a or not b:
        return 0.0
    if "".join(sorted(a)) == "".join(sorted(b)):
        return 1.0
    return len(a & b) / len(a | b)


def assign_adp_cpes(products: list[str], adp_cpes: list[str]) -> dict[int, list[str]]:
    """CISA's ADP container adds CPEs to many CVE records, but not per CNA entry.
    Give each ADP CPE to the one CNA product it matches best (similarity >= 0.5,
    no ties), so 'fedoraproject:fedora' never lands on a Chrome entry and
    'mozilla:firefox_esr' goes to Firefox ESR, not Firefox."""
    out: dict[int, list[str]] = {}
    for c in dict.fromkeys(adp_cpes):
        vp = cpe_vendor_product(c)
        if not vp:
            continue
        scores = [name_similarity(p, vp.split(":", 1)[1]) for p in products]
        if not scores:
            continue
        best = max(scores)
        if best >= 0.5 and scores.count(best) == 1:
            out.setdefault(scores.index(best), []).append(vp)
    return out


def _kev_csv_rows(text: str) -> list[dict]:
    rows = list(csv.DictReader(io.StringIO(text)))
    if len(rows) < KEV_MIN_ENTRIES or "cveID" not in rows[0]:
        raise ValueError(f"not a KEV catalog ({len(rows)} rows)")
    return rows


def load_kev(path: Path | None = None, *, sources: tuple[str, ...] = KEV_CSV_SOURCES, get=None) -> list[dict]:
    """CISA KEV as CSV rows: a local file (CISA's CSV or its JSON), or the largest catalog among `sources`
    (CISA's feed, then the GitHub mirror). Raises only when no source gives a plausible catalog."""
    def corrected(rows: list[dict]) -> list[dict]:
        # One row with a stray space or a placeholder for an ID must neither stop the others nor count as missing from the site for ever.
        rows = [{**r, "cveID": cve} for r in rows if re.fullmatch(r"CVE-\d{4}-\d+", cve := (r.get("cveID") or "").strip().upper())]
        return [{**r, "product": KEV_PRODUCT[r["cveID"]]} if r["cveID"] in KEV_PRODUCT else r for r in rows]

    if path:
        text = path.read_text(encoding="utf-8-sig")
        return corrected(json.loads(text)["vulnerabilities"] if text.lstrip().startswith("{") else list(csv.DictReader(io.StringIO(text))))
    get = get or (lambda url: fetch.get_text(url, timeout=120))
    best: list[dict] | None = None
    errors = []
    for url in sources:
        try:
            rows = _kev_csv_rows(get(url))
        except Exception as e:   # one source down or blocked: try the next
            errors.append(f"{urlparse(url).netloc}: {e}")
            continue
        if best is None or len(rows) > len(best):
            best = rows
    if best is None:
        raise RuntimeError("; ".join(errors))
    return corrected(best)


def watchlist_kev(kev_rows: list[dict], tracked: set[str]) -> dict[str, dict]:
    """KEV entries for the CVEs on the watchlist: the catalog's own evidence that a tracked
    vulnerability is exploited. KEV names the component here, not the products embedding it."""
    out: dict[str, dict] = {}
    for r in kev_rows:
        cve = (r.get("cveID") or "").upper()
        if cve in tracked:
            out[cve] = {"added": r.get("dateAdded", ""), "ransomware": r.get("knownRansomwareCampaignUse", "") == "Known",
                        "vendor": r.get("vendorProject", ""), "product": r.get("product", ""),
                        "name": r.get("vulnerabilityName", "")}
    return dict(sorted(out.items()))


def iter_records(cve_dir: Path) -> Iterator[dict]:
    """Every CVE record under a directory, or in the CVE Program's end-of-day archive (a zip that
    holds a zip), read without unpacking half a million files."""
    if cve_dir.is_file():
        import shutil
        import tempfile
        import zipfile
        with zipfile.ZipFile(cve_dir) as outer, tempfile.TemporaryFile() as held:
            inner = [n for n in outer.namelist() if n.endswith(".zip")]
            if inner:
                with outer.open(inner[0]) as src:
                    shutil.copyfileobj(src, held, 1 << 22)
            with zipfile.ZipFile(held) if inner else outer as z:
                for name in z.namelist():
                    if name.endswith(".json") and name.rsplit("/", 1)[-1].startswith("CVE-"):
                        try:
                            yield json.loads(z.read(name))
                        except (json.JSONDecodeError, UnicodeDecodeError):
                            continue
        return
    for path in cve_dir.rglob("CVE-*.json"):
        try:
            yield json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            continue


def cve_order(cve: str) -> tuple[int, int, str]:
    """CVE-2026-1234 sorts by year, then number (not as text: 1234 before 10000)."""
    parts = cve.split("-")
    try:
        return int(parts[1]), int(parts[2]), cve
    except (IndexError, ValueError):
        return 0, 0, cve


NO_NAME = ("", "-", "*")
SPELLED = {"big-ip": "BIG-IP", "big-iq": "BIG-IQ", "hp-ux": "HP-UX", "nx-os": "NX-OS", "sd-wan": "SD-WAN", "opc-ua": "OPC-UA", "wi-fi": "Wi-Fi", "nsx-t": "NSX-T"}


def cpe_label(name: str, what: str = "name") -> str:
    """'internet_explorer' -> 'Internet Explorer'; short names are initials ('ios' -> 'IOS'); '-' and '*' name nothing."""
    if name in NO_NAME:
        return f"Unspecified {what}"
    words = [w for w in unquote(name).replace("_", " ").split() if w]
    return " ".join(SPELLED[w] if w in SPELLED else w.upper() if len(w) <= 3 and w.isalpha() and w not in ("the", "for", "and", "of", "on", "in", "to", "web", "app", "box", "one", "pro", "red", "sun", "hat", "dot", "net", "air")
                    else w[:1].upper() + w[1:] for w in words)


def _add_from_nvd(agg: dict[str, dict], entry, waiting: list[tuple[dict, str, str]], kev_ids: set[str], stats: Counter) -> None:
    """File the CVEs whose records name no product under the products NVD names.

    A CPE that the registry already ties to one product goes there; the rest start entries of their
    own, named from the CPE with the supplier spelled the way CVE records spell it."""
    owners: dict[str, set[str]] = {}
    spelled: dict[str, Counter] = {}
    for e in agg.values():
        for vp in e["cpes"]:
            owners.setdefault(vp, set()).add(e["key"])
        for (vendor, _), n in e["names"].items():
            spelled.setdefault(canonical_supplier(vendor), Counter())[vendor] += n
    known: dict[str, dict] = {}
    for row, vendor, product in waiting:
        pairs = row["cpes"]
        if not pairs and vendor and product.lower() not in ADVISORY_REPOS:
            pairs = [None]                          # not analysed by NVD: the repository's own name
        for vp in pairs:
            if vp is None:
                e = entry(vendor, product)
            elif vp in known:
                e = known[vp]
            else:
                keys = owners.get(vp, ())
                if len(keys) == 1:
                    e = agg[next(iter(keys))]
                else:
                    v, _, p = vp.partition(":")
                    supplier = spelled.get(canonical_supplier(v.replace("_", " ")))
                    e = entry(supplier.most_common(1)[0][0] if supplier else cpe_label(v, "vendor"), cpe_label(p, "product"))
                    e["cpes"].add(vp)
                known[vp] = e
            e["cves"].add(row["cve"])
            e["cnas"][row["cna"]] += 1
            if row["cve"] in kev_ids:
                e["kev"].add(row["cve"])
            e["last"] = max(e["last"], row["published"])
        stats["named_by_nvd" if row["cpes"] else "named_by_repository" if pairs else "names_no_product"] += 1


def _said_unaffected(entry: dict) -> bool:
    """Whether a record names a product only to say that it is not affected: "default: unaffected" with no affected
    version, or the one version "All", unaffected. A plain "102: unaffected" means "fixed in 102" (Mozilla, Xen)."""
    versions = [v for v in entry.get("versions") or [] if isinstance(v, dict)]
    if any(x.get("status") == "affected" for v in versions for x in (v, *(v.get("changes") or []))):
        return False
    default = entry.get("defaultStatus")
    return default == "unaffected" or not default and bool(versions) and all(
        v.get("status") == "unaffected" and str(v.get("version")).strip().lower() in ("all", "all versions", "*") for v in versions)


LONGEST_NAME = 500          # a record can put a list of a hundred models in its product field


def write_few(data_dir: Path, few: list[tuple]) -> None:
    """data/spine/products_few.tsv: supplier <TAB> product <TAB> CVEs, without their "CVE-", of the products that one or
    two CVEs name and CISA KEV doesn't. Kept apart from the registry: they are found and shown, and take no part in
    deciding which names mean one product."""
    clean = lambda text: " ".join(str(text).split())[:LONGEST_NAME]
    lines = {f"{clean(supplier)}\t{clean(product)}\t{' '.join(c.removeprefix('CVE-') for c in cves)}\n" for supplier, product, cves in few}
    (data_dir / "spine" / "products_few.tsv").write_text("".join(sorted(lines, key=lambda line: (line.lower(), line))), encoding="utf-8")


def read_few(data_dir: Path) -> list[tuple[str, str, list[str]]]:
    path = data_dir / "spine" / "products_few.tsv"
    rows = [line.split("\t") for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []
    return [(supplier, product, [f"CVE-{c}" for c in cves.split()]) for supplier, product, cves in rows]


def build(cve_dir: Path | None, kev_rows: list[dict], *, min_cves: int = 3, nvd: dict[str, tuple] | None = None,
          before: dict[str, dict] | None = None, base: list[dict] | None = None, few: list[tuple] | None = None,
          rejected: list[str] | None = None, vulncheck: list[dict] | None = None) -> tuple[list[dict], dict]:
    """(registry entries, counts). `nvd` and `before` are passed to cvebase.row. Four lists receive more: `base` the
    row of every published CVE, `few` (supplier, product, CVEs) of each product with less than `min_cves`,
    `rejected` the IDs that the CVE Program has withdrawn, and `vulncheck` what VulnCheck's own records call exploited."""
    kev_ids = {r["cveID"].upper() for r in kev_rows}
    kev_added = {r["cveID"].upper(): r.get("dateAdded", "") for r in kev_rows}
    agg: dict[str, dict] = {}
    stats = Counter()

    def entry(vendor: str, product: str) -> dict:
        vendor, product = decoded(vendor), decoded(product)
        key = product_key(vendor, product)
        e = agg.get(key)
        if e is None:
            e = agg[key] = {"key": key, "names": Counter(), "cves": set(), "kev": set(),
                            "cpes": set(), "cnas": Counter(), "last": ""}
        e["names"][(vendor, product)] += 1
        return e

    def tie(e: dict, vp: str) -> bool:
        """Note that a source calls the product by this CPE, unless it is known to be another product's."""
        if vp in apart.get(e["key"], ()):
            return False
        e["cpes"].add(vp)
        return True

    apart = cpe_apart()
    waiting: list[tuple[dict, str, str]] = []      # records whose product NVD has to name
    if cve_dir is not None:
        for rec in iter_records(cve_dir):
            meta = rec.get("cveMetadata") or {}
            if meta.get("state") != "PUBLISHED":
                stats["not_published"] += 1
                if rejected is not None and meta.get("state") == "REJECTED":
                    rejected.append(str(meta.get("cveId", "")).upper())
                continue
            cve = str(meta.get("cveId", "")).upper()
            cna = (rec.get("containers") or {}).get("cna") or {}
            row = cvebase.row(rec, nvd, before)
            if base is not None:
                base.append(row)
            if vulncheck is not None and (said := cvebase.vulncheck_row(rec)):
                vulncheck.append(said)
            short = row["cna"]
            stats["records"] += 1
            if short in cvebase.REPOSITORY_CNAS:
                aff = next(iter(cna.get("affected") or []), {})
                waiting.append((row, str(aff.get("vendor") or "").strip(), str(aff.get("product") or "").strip()))
                continue
            published = str(meta.get("datePublished") or "")[:10]
            adp_cpes = [c for adp in (rec.get("containers") or {}).get("adp") or []
                        for a in adp.get("affected") or [] for c in a.get("cpes") or [] if isinstance(c, str)]
            usable = []
            for aff in cna.get("affected") or []:
                if aff.get("packageName") or aff.get("collectionURL"):
                    stats["excluded_package_entries"] += 1
                    continue
                vendor = str(aff.get("vendor") or "").strip()
                product = str(aff.get("product") or "").strip()
                if vendor.lower() in PLACEHOLDERS or product.lower() in PLACEHOLDERS:
                    stats["placeholder_entries"] += 1
                    continue
                usable.append((aff, vendor, product))
            if not usable and not any(cvebase.named(a) for a in cna.get("affected") or []):
                waiting.append((row, "", ""))
            adp_assigned = assign_adp_cpes([p for _, _, p in usable], adp_cpes)
            clear = [_said_unaffected(aff) for aff, _, _ in usable]
            for i, (aff, vendor, product) in enumerate(usable):
                if clear[i] and not all(clear):         # when all are, the record's author meant the fixed versions
                    stats["named_as_unaffected"] += 1
                    continue
                e = entry(vendor, product)
                e["cves"].add(cve)
                if cve in kev_ids:
                    e["kev"].add(cve)
                e["cnas"][short] += 1
                for cpe in aff.get("cpes") or []:
                    if isinstance(cpe, str) and (vp := cpe_vendor_product(cpe)):
                        tie(e, vp)
                for vp in adp_assigned.get(i, []):
                    stats["adp_cpes_attached"] += tie(e, vp)
                if published > e["last"]:
                    e["last"] = published

    _add_from_nvd(agg, entry, waiting, kev_ids, stats)
    for r in kev_rows:
        e = entry(r.get("vendorProject", ""), r.get("product", ""))
        e["cves"].add(r["cveID"].upper())
        e["kev"].add(r["cveID"].upper())
        if r.get("dateAdded", "") > e["last"]:
            e["last"] = r.get("dateAdded", "")

    out = []
    for e in agg.values():
        (vendor, product), _ = e["names"].most_common(1)[0]
        if not e["kev"] and len(e["cves"]) < min_cves:
            stats["below_threshold"] += 1
            if few is not None:
                few.append((vendor, product, sorted(e["cves"], key=cve_order)))
            continue
        cpe_prefixes = sorted(e["cpes"])[:8]   # CPE vendor:product pairs (version parts dropped)
        out.append({
            "key": e["key"],
            "supplier": vendor,
            "product": product,
            "cve_count": len(e["cves"]),
            "kev_count": len(e["kev"]),
            "last_cve": e["last"],
            "cpe": cpe_prefixes,
            "cnas": [c for c, _ in e["cnas"].most_common(3)],
            # The IDs behind the counts, so a product page can list them (oldest first, for stable diffs).
            "cves": sorted(e["cves"], key=cve_order),
            "kev_cves": {cve: kev_added.get(cve, "") for cve in sorted(e["kev"], key=cve_order)},
        })
    out.sort(key=lambda p: (-p["kev_count"], -p["cve_count"], p["key"]))
    stats["products"] = len(out)
    return out, dict(stats)
