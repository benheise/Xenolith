"""Merge stored assertions and the product spine into the static site's data files.

Inputs (committed, the open data dump):
  data/assertions/**/*.ndjson
  data/spine/products.ndjson

Outputs (served by GitHub Pages):
  docs/data/meta.json                build info, sources, components and counts
  docs/data/products.json            every product: name, per-component verdict, spine stats
  docs/data/moved.json               {old product key: current key}, for links to a product whose address changed
  docs/data/components/<id>.json     every assertion about one component
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import yaml

from .catalog import KEV_FILL_INCIDENT, KEV_NEW_INCIDENT, Catalog, normalize_name
from .model import EXPLOITATION, contains, dedupe, product_key, read_ndjson, verdict
from .sources.notices import DISTRO_CATEGORIES, iter_inventories, load_corrections, set_aside
from .sources import csaf, cvelist
from .versions import check as range_check
from . import bod
from . import crosswalk
from . import cvesite
from . import export
from . import identity
from . import kev_fill
from . import libraries
from . import moved
from . import signals as signals_mod
from . import exploits as exploits_mod
from . import history as changelog
from . import scoring
from . import ssvc_tree
from . import views
from . import wanted as wanted_mod
from .catalog import CATALOG

EVIDENCE_RANK = {
    "vendor-advisory": 0,
    "vendor-sbom": 1,
    "binary-scan": 2,
    "community": 3,
    "tracker": 4,
    "package-index": 5,  # these two prove presence and say nothing about CVE status; never the headline if anything else exists
    "notices-file": 6,
}

COMPARABLES = [
    {"name": "deps.dev (Open Source Insights)", "url": "https://deps.dev/",
     "covers": "Resolved dependency graphs and dependents for open source packages (npm, Maven, PyPI, Go, Cargo, NuGet, RubyGems)."},
    {"name": "ecosyste.ms", "url": "https://ecosyste.ms/",
     "covers": "Packages, dependent repositories and Docker image SBOMs across 100+ open source registries."},
    {"name": "OSV.dev", "url": "https://osv.dev/",
     "covers": "Open source vulnerabilities mapped to package versions."},
    {"name": "GitHub Advisory Database", "url": "https://github.com/advisories",
     "covers": "Reviewed advisories for open source packages, with Dependabot dependents."},
    {"name": "Repology", "url": "https://repology.org/",
     "covers": "Which Linux and BSD distributions package which open source project, and at what version."},
    {"name": "Census III of Free and Open Source Software", "url": "https://www.linuxfoundation.org/press/open-source-usage-trends-and-security-challenges-revealed-in-new-study",
     "covers": "Linux Foundation / Harvard ranking of the most widely used open source libraries."},
]

FRONTEND_NOTES_LIMIT = 320
# Statuses that say a product runs on, or embeds, a host component such as IIS.
HOST_VERDICTS = {"runtime_dependent", "present"}
FRONTEND_REFS_LIMIT = 4


def _collapse_csaf_duplicates(assertions: list[dict]) -> list[dict]:
    """One vendor often publishes the same statement in two documents (advisory + VEX).
    Keep the newest and list the other document as a reference."""
    keep: dict[tuple, dict] = {}
    rest: list[dict] = []
    for a in assertions:
        if a["source"] != "csaf":
            rest.append(a)
            continue
        key = (a["publisher"], a["component"], a["product_key"], a["version"], json.dumps(a["cves"], sort_keys=True))
        prev = keep.get(key)
        if prev is None:
            keep[key] = a
            continue
        newer, older = (a, prev) if a["updated"] > prev["updated"] else (prev, a)
        if older["source_url"] not in newer["references"]:
            newer["references"] = [older["source_url"]] + newer["references"]
        keep[key] = newer
    return rest + list(keep.values())


# Lists of an incident that nobody keeps up any more: CISA's stopped in 2021, NCSC-NL's in 2022.
CLOSED_TRACKERS = {"cisa-log4j", "ncsc-nl-log4shell"}


def _vendors_word(assertions: list[dict], copies: set[str]) -> list[dict]:
    """Leave out what a copy says of a product and a CVE where the vendor's own CSAF file says something else. CISA's copies of
    advisories (`copies` holds the providers that republish) and the closed trackers keep a status long after the vendor
    changed it: "workaround" for a product that has its fix by now, or "not affected" for one that turned out to be."""
    said: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    for a in assertions:
        if a["source"] == "csaf" and a.get("category") not in copies and csaf.is_issuer(a["supplier"], f"{a['publisher']} {a.get('category')}"):
            for cve, status in a["cves"].items():
                said[cve, a["component"], a["product_key"]].add(status)
    kept = []
    for a in assertions:
        if a["source"] in CLOSED_TRACKERS or a["source"] == "csaf" and a.get("category") in copies:
            left = {cve: status for cve, status in a["cves"].items() if status in said.get((cve, a["component"], a["product_key"]), (status,))}
            if len(left) < len(a["cves"]):
                if not left:
                    continue
                a["cves"], a["verdict"] = left, verdict(left.values())
                a["contains"] = contains(a["verdict"])
        kept.append(a)
    return kept


def load_assertions(data_dir: Path) -> list[dict]:
    rows: list[dict] = []
    for path in sorted((data_dir / "assertions").rglob("*.ndjson")):
        rows.extend(read_ndjson(path))
    # Re-key with the current identity rules so alias changes apply without re-ingesting.
    for a in rows:
        a["product_key"] = product_key(a["supplier"], a["product"])
        a["supplier"] = identity.supplier_label(a["supplier"])
    listed = yaml.safe_load((CATALOG / "csaf_providers.yaml").read_text(encoding="utf-8"))["providers"]
    return dedupe(_collapse_csaf_duplicates(_vendors_word(rows, {p["name"] for p in listed if p.get("republished")})))


def _combine_spine(prev: dict, sp: dict, key: str) -> dict:
    """Two registry entries for one product: the bigger one names it; CVE lists are united
    (exact counts), or, for entries written before the lists existed, the larger counts win."""
    keep = sp if sp["cve_count"] > prev["cve_count"] else prev
    other = prev if keep is sp else sp
    out = {**keep, "key": key, "cpe": sorted(set(sp.get("cpe") or []) | set(prev.get("cpe") or [])),
           "aka": sorted((set(prev.get("aka") or []) | set(sp.get("aka") or []) | {other["product"]}) - {keep["product"]})}
    if "cves" in prev and "cves" in sp:
        out["cves"] = sorted(set(prev["cves"]) | set(sp["cves"]), key=cvelist.cve_order)
        out["kev_cves"] = {**(prev.get("kev_cves") or {}), **(sp.get("kev_cves") or {})}
        out["cve_count"], out["kev_count"] = len(out["cves"]), len(out["kev_cves"])
    else:
        out.pop("cves", None), out.pop("kev_cves", None)
        out["cve_count"] = max(sp["cve_count"], prev["cve_count"])
        out["kev_count"] = max(sp["kev_count"], prev["kev_count"])
    return out


def load_spine(data_dir: Path) -> list[dict]:
    """Registry entries re-keyed and merged when several names map to one product."""
    merged: dict[str, dict] = {}
    for sp in read_ndjson(data_dir / "spine" / "products.ndjson"):
        key = product_key(sp["supplier"], sp["product"])
        sp = {**sp, "supplier": identity.supplier_label(sp["supplier"])}
        prev = merged.get(key)
        merged[key] = {**sp, "key": key} if prev is None else _combine_spine(prev, sp, key)
    return list(merged.values())


def load_few(data_dir: Path, remap: dict[str, str]) -> dict[str, dict]:
    """{key: {supplier, product, cves}} of the products that one or two CVEs name (data/spine/products_few.tsv)."""
    out: dict[str, dict] = {}
    for supplier, product, cves in cvelist.read_few(data_dir):
        key = product_key(supplier, product)
        held = out.setdefault(remap.get(key, key), {"supplier": identity.supplier_label(supplier), "product": product, "cves": []})
        held["cves"] = sorted({*held["cves"], *cves}, key=cvelist.cve_order)
    return out


def _best(assertions: list[dict]) -> dict:
    """The assertion shown as a product's headline status for one component:
    the most authoritative evidence type, newest first within that type."""
    newest_first = sorted(assertions, key=lambda a: a["updated"], reverse=True)
    return min(newest_first, key=lambda a: EVIDENCE_RANK.get(a["evidence"], 9))


# Incidents that only list KEV entries: the feed shows each of their CVEs as its own item.
BULK_INCIDENTS = ("Exploited flaws (CISA KEV)", "Earlier exploited flaws (CISA KEV)", "Exploited flaws without version data (CISA KEV)", KEV_FILL_INCIDENT, KEV_NEW_INCIDENT)
THREATS_LIMIT = 15
EARLIER_LIMIT = 10


def _aka(key: str, shown: str, sp: dict | None) -> dict:
    """Other names a product goes by, for search only: hand-written aliases (former names such
    as Bomgar) and the spellings of registry entries merged into it."""
    names = set(identity.product_aliases(key)) | set((sp or {}).get("aka") or [])
    names = sorted(n for n in names if n.lower() != shown.lower())[:8]
    return {"a": names} if names else {}


def _clip(text: str, limit: int = 300) -> str:
    """Cut a note at a sentence end near `limit` characters."""
    text = " ".join((text or "").split())
    if len(text) <= limit:
        return text
    cut = text.rfind(". ", 0, limit)
    return text[: cut + 1] if cut > limit // 2 else text[: limit - 1].rstrip() + "…"


def in_reach(rows: Iterable[dict]) -> tuple[dict[tuple[str, str], set[str]], dict[tuple[str, str], set[str]]]:
    """{(component, CVE): the products that reach counts}, and which of them have no fix: every product with a statement, and one for what CISA's
    entry names beside them, also where it names two."""
    stated, named, unfixed = defaultdict(set), defaultdict(set), defaultdict(set)
    for a in rows:
        for cve, status in a["cves"].items():
            key = a["component"], cve
            (named if a["source"] == kev_fill.SOURCE else stated)[key].add(a["product_key"])
            if status in ("affected", "workaround"):
                unfixed[key].add(a["product_key"])
    for key, products in named.items():
        if only := products - stated[key]:
            stated[key].add(min(only & unfixed[key] or only))
    return dict(stated), {key: products & unfixed[key] for key, products in stated.items()}


def build_threats(catalog: Catalog, assertions: list[dict], kev_cves: dict[str, dict], *, limit: int | None = THREATS_LIMIT,
                  all_years: bool = False) -> tuple[list[dict], list[dict]]:
    """The front-page feed: watchlist flaws with an exploitation signal, newest signal first.

    A signal is a CISA KEV listing or a statement carrying an exploitation level (exploited,
    attempted, demonstrated). An item's date is its newest signal, so a flaw from last year
    that was added to KEV yesterday is news again. Returns (threats, watching): `watching` is
    this year's incidents with no signal yet, the ones to keep an eye on.
    """
    rank = {level: i for i, level in enumerate(EXPLOITATION)}
    flagged: dict[tuple[str, str], list[dict]] = defaultdict(list)   # (component, cve) -> flagged statements
    stated, open_products = in_reach(assertions)
    for a in assertions:
        if a.get("exploitation"):
            for cve in a["cves"]:
                flagged[a["component"], cve].append(a)
    items: list[dict] = []
    watching: list[dict] = []
    this_year = datetime.now(timezone.utc).year
    now_day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for comp in catalog.components.values():
        for inc in comp.incidents:
            cves = [c.upper() for c in inc.get("cves", [])]
            bulk = inc.get("name") in BULK_INCIDENTS
            for group in ([[c] for c in cves] if bulk else [cves]):
                kev = {c: kev_cves[c] for c in group if c in kev_cves}
                rows = [a for c in group for a in flagged.get((comp.id, c), [])]
                products = {k for c in group for k in stated.get((comp.id, c), ())}
                unfixed = {k for c in group for k in open_products.get((comp.id, c), ())}
                if not kev and not rows:
                    if not bulk and (all_years or inc.get("year") == this_year):
                        watching.append({"c": comp.id, "component": comp.name, "title": inc.get("name", ""), "cves": group,
                                         "note": _clip(inc.get("note", ""), 220), "products": len(products), "unfixed": len(unfixed)})
                    continue
                level = "exploited" if kev else min((a["exploitation"] for a in rows), key=lambda l: rank[l])
                if any(a["exploitation"] == "exploited" for a in rows):
                    level = "exploited"
                # A statement that only relays KEV carries one date for several CVEs; KEV's own
                # per-CVE dates are used for those instead.
                dates = [k["added"] for k in kev.values()] + [a["updated"] for a in rows if "cisagov/kev-data" not in a["source_url"]]
                dates = dates or [a["updated"] for a in rows]
                dates = [d for d in dates if d[:10] <= now_day] or dates    # a mistyped future date is never the newest
                seen: dict[str, dict] = {}
                for a in sorted(rows, key=lambda a: (rank[a["exploitation"]], a["supplier"], a["product"])):
                    seen.setdefault(a["product_key"], {"k": a["product_key"], "s": a["supplier"], "p": a["product"], "x": a["exploitation"]})
                title = inc.get("name", "")
                if bulk:
                    k = kev.get(group[0], {})
                    title = re.sub(r"\s+Vulnerabilit(?:y|ies)$", "", k.get("name") or group[0])
                items.append({
                    "c": comp.id, "component": comp.name, "title": title, "cves": group, "level": level,
                    "date": max(dates),
                    **({"unreviewed": True} if inc.get("unreviewed") else {}),
                    **({"kev": min(k["added"] for k in kev.values()), "kev_cves": len(kev)} if kev else {}),
                    **({"ransomware": True} if any(k.get("ransomware") for k in kev.values()) else {}),
                    "note": "" if bulk else _clip(inc.get("note", "")),
                    "flagged": list(seen.values())[:6], "flagged_total": len(seen),
                    "products": len(products), "unfixed": len(unfixed),
                })
    items.sort(key=lambda t: (t["date"], -rank[t["level"]], t["flagged_total"], t["products"]), reverse=True)
    watching.sort(key=lambda w: (w["unfixed"], w["products"]), reverse=True)
    if limit is None:           # every candidate, for rank_threats to score
        return items, watching
    return items[:limit], watching[:5]


EXPORT_COLUMNS = ["cve", "component", "incident", "threat_score", "band", "cvss", "epss", "epss_percentile", "epss_change_1d", "epss_change_7d", "epss_change_30d", "lev", "kev_added",
                  "kev_due", "ransomware", "forensic_triage", "ssvc_exploitation", "ssvc_automatable", "ssvc_technical_impact",
                  "ssvc_assessed", "bod2604_exposed_days", "bod2604_exposed_forensic_triage", "bod2604_internal_days",
                  "metasploit", "nuclei", "exploit_db", "cwe", "products_with_statement", "products_no_fix_stated", "newest_development",
                  "exploitation_basis", "lev_90d", "activity", "exploit_sold", "products_in_reach", "role"]


def export_rows(cve_cards: dict[str, dict]) -> list[dict]:
    """One flat row per watchlist CVE, highest threat score first. bod2604 days of 0 mean "next system upgrade"."""
    rows = []
    for cve, r in cve_cards.items():
        sc, sv, kx, bd, xp = r.get("sc", {}), r.get("ssvc", {}), r.get("kx", {}), r.get("bod") or {}, r.get("xp", {})
        yes = lambda v: "yes" if v else "no"
        rows.append({
            "cve": cve, "component": r["c"], "incident": r.get("i", ""), "threat_score": sc.get("t", ""),
            "band": scoring.band(sc["t"]) if "t" in sc else "", "cvss": (r.get("cvss") or {}).get("score", ""),
            "epss": r.get("e", ""), "epss_percentile": r.get("pc", ""),
            **{f"epss_change_{n}d": "" if v is None else v for n, v in zip((1, 7, 30), r.get("ev") or [None] * 3)}, "lev": sc.get("lev", ""), "kev_added": r.get("k", ""),
            "kev_due": kx.get("due", ""), "ransomware": yes(r.get("rw")) if r.get("k") else "", "forensic_triage": yes(kx.get("ft")) if r.get("k") else "",
            "ssvc_exploitation": sv.get("e", ""), "ssvc_automatable": sv.get("a", ""), "ssvc_technical_impact": sv.get("i", ""),
            "ssvc_assessed": sv.get("ts", ""), "bod2604_exposed_days": bd["x"][0] if bd else "",
            "bod2604_exposed_forensic_triage": yes(bd["x"][1]) if bd else "", "bod2604_internal_days": bd["n"][0] if bd else "",
            "metasploit": yes("msf" in xp), "nuclei": yes("nuclei" in xp), "exploit_db": yes("edb" in xp),
            "cwe": " ".join(w for w, _ in r.get("cwe", [])), "products_with_statement": sum(r.get("st", {}).values()), "products_no_fix_stated": r.get("u", 0),
            "newest_development": sc.get("dev", ""),
            "exploitation_basis": sc.get("basis", ""), "lev_90d": sc.get("lev90", ""), "activity": sc.get("act", ""),
            "exploit_sold": " ".join(f"{e['by']}:{e['d']}" for e in r.get("xs") or []), "products_in_reach": r.get("n", 0),
            "role": " ".join(r.get("role") or []),
        })
    rows.sort(key=lambda x: (-(x["threat_score"] or 0), x["cve"]))
    return rows


def _write_exports(out_dir: Path, cve_cards: dict[str, dict]) -> None:
    import csv
    import io
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=EXPORT_COLUMNS, lineterminator="\n")
    w.writeheader()
    w.writerows(export_rows(cve_cards))
    (out_dir / "cves.csv").write_text(buf.getvalue(), encoding="utf-8")


# How a census verdict reads as a CycloneDX VEX analysis.
VEX_STATE = {
    "affected": {"state": "exploitable"},
    "workaround": {"state": "exploitable", "response": ["workaround_available"]},
    "fixed": {"state": "resolved", "response": ["update"]},
    "not_affected": {"state": "not_affected"},
    "absent": {"state": "not_affected", "justification": "code_not_present"},
    "under_investigation": {"state": "in_triage"},
    "runtime_dependent": {"state": "in_triage"},
}


LOOKUP_FROM = 1999     # the first year CVE IDs were issued for


def write_lookup(out_dir: Path, index: dict, today: str) -> int:
    """docs/data/lookup/<year>.json: KEV, exploit and EU-list entries for every CVE, for the CVE lookup page.

    A file is written for every year, empty or not, so that a missing file always means a failed
    load and never "no entries". With no index at all nothing is written, for the same reason.
    """
    if not index.get("cves"):
        return 0
    folder = out_dir / "lookup"
    folder.mkdir(parents=True, exist_ok=True)
    years: dict[str, dict] = {str(y): {} for y in range(LOOKUP_FROM, int(today[:4]) + 2)}
    for cve, entry in index["cves"].items():
        years.setdefault(cve.split("-")[1], {})[cve] = entry
    for year, entries in years.items():
        (folder / f"{year}.json").write_text(json.dumps({"kev": index.get("kev", ""), "cves": entries}, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    return len(index["cves"])


def write_vex(out_dir: Path, catalog: Catalog, assertions: list[dict], today: str) -> int:
    """One CycloneDX 1.6 VEX document per component: docs/data/vex/<component>.cdx.json.

    Each vulnerability entry groups the products that share a CVE, a verdict and a source, and
    links the vendor statement it was read from. These are the census's reading of vendor
    statements, not documents the vendors issued: the metadata says so.
    """
    import uuid
    vex_dir = out_dir / "vex"
    vex_dir.mkdir(parents=True, exist_ok=True)
    by_comp: dict[str, list[dict]] = defaultdict(list)
    for a in assertions:
        by_comp[a["component"]].append(a)
    written = 0
    for comp in catalog.components.values():
        rows = by_comp.get(comp.id, [])
        products: dict[str, dict] = {}
        groups: dict[tuple, dict] = {}
        for a in rows:
            for cve, verdict in a["cves"].items():
                analysis = VEX_STATE.get(verdict)
                if not analysis:
                    continue
                ref = f"product:{a['product_key']}"
                products.setdefault(ref, {"type": "application", "bom-ref": ref, "name": a["product"],
                                          **({"supplier": {"name": a["supplier"]}} if a.get("supplier") else {})})
                g = groups.setdefault((cve, verdict, a["source_url"]), {"updated": a["updated"], "refs": [], "versions": {}})
                g["updated"] = max(g["updated"], a["updated"])
                if ref not in g["refs"]:
                    g["refs"].append(ref)
                    if a.get("version"):
                        g["versions"][a["product"]] = a["version"]
        if not groups:
            continue
        vulns = []
        for (cve, verdict, url), g in sorted(groups.items()):
            detail = f"Census reading of the statement at {url} (statement dated {g['updated']}): {verdict.replace('_', ' ')}."
            if verdict == "runtime_dependent":
                detail += " Whether the product is affected depends on the runtime the customer supplies."
            if g["versions"]:
                detail += " Versions: " + "; ".join(f"{p}: {v}" for p, v in sorted(g["versions"].items())[:12]) + "."
            vulns.append({
                "id": cve, "source": {"name": "CVE", "url": f"https://www.cve.org/CVERecord?id={cve}"},
                "analysis": {**VEX_STATE[verdict], "detail": detail, "lastUpdated": f"{g['updated'][:10]}T00:00:00Z"},
                "advisories": [{"url": url}] if url.startswith("http") else [],
                "affects": [{"ref": r} for r in sorted(g["refs"])],
            })
        # Dated by its newest statement, so the file changes only when a statement does.
        newest = max(g["updated"][:10] for g in groups.values())
        doc = {
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, SITE_URL + 'vex/' + comp.id + '/' + newest + '/' + str(len(vulns)))}",
            "metadata": {
                "timestamp": f"{newest}T00:00:00Z",
                "tools": {"components": [{"type": "application", "name": "xenolith", "externalReferences": [{"type": "vcs", "url": "https://github.com/benheise/Xenolith"}]}]},
                "component": {"type": "library", "bom-ref": f"component:{comp.id}", "name": comp.name},
                "properties": [{"name": "xenolith:notice", "value": "Compiled by the Xenolith census from public vendor statements. Not issued by the vendors. Check the linked statement before acting."}],
            },
            "components": [products[k] for k in sorted(products)],
            "vulnerabilities": vulns,
        }
        (vex_dir / f"{comp.id}.cdx.json").write_text(json.dumps(doc, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        written += 1
    return written


def rank_threats(items: list[dict], watching: list[dict], cve_cards: dict[str, dict], today: str | None = None,
                 everything: list[dict] | None = None) -> tuple[list[dict], list[dict]]:
    """Score every candidate and split them: the 15 highest scores among flaws with a development
    in the last 90 days, then the ten highest of everything else.

    An item takes the score of its highest-scoring CVE (see xenolith/scoring.py). Flaws with no
    exploitation report compete on the same score, so one with a high EPSS or LEV can outrank an
    old KEV entry. Ties go to the newer development, then the wider reach.
    """
    pool = items + [{**w, "level": "none", "date": "", "flagged": [], "flagged_total": 0} for w in watching]
    for t in pool:
        scored = [(cve_cards[c]["sc"], c) for c in t["cves"] if "sc" in cve_cards.get(c, {})]
        if not scored:
            t["score"] = {"t": 0, "x": 0, "r": 0, "p": 0, "s": 0, "basis": "none"}
            continue
        sc, cve = max(scored, key=lambda p: (p[0]["t"], p[0]["x"] + p[0]["r"] + p[0]["p"] + p[0]["s"], p[0].get("dev", "")))
        dev = max((s for s, _ in scored if s.get("dev")), key=lambda s: s["dev"], default=None)
        t["score"] = {**sc, "v": cve, "n": cve_cards[cve]["n"], "u": cve_cards[cve]["u"],
                      **({"dev": dev["dev"], "devk": dev["devk"]} if dev else {})}
        t["date"] = t["date"] or t["score"].get("dev", "")
        card = cve_cards[cve]
        t["cisa"] = {**({"ssvc": {k: card["ssvc"][k] for k in ("e", "a", "i")}} if "ssvc" in card else {}),
                     **({"bod": card["bod"]} if card.get("bod") else {}),
                     **({"ft": True} if any(cve_cards[c].get("kx", {}).get("ft") for c in t["cves"] if c in cve_cards) else {}),
                     **({"xp": True} if any("xp" in cve_cards[c] for c in t["cves"] if c in cve_cards) else {})}
    # Equal scores: forensic triage first, then the shorter BOD 26-04 deadline for an exposed asset,
    # then public exploit code, then the higher EPSS, then the newer development.
    def tie(t: dict) -> tuple:
        cz = t.get("cisa", {})
        days = (cz.get("bod") or {}).get("x", [999])[0] or 999
        epss_top = max((cve_cards[c].get("e") or 0 for c in t["cves"] if c in cve_cards), default=0)
        sc = t["score"]
        return (bool(cz.get("ft")), -days, bool(cz.get("xp")), epss_top, round(sc["x"] + sc["r"] + sc["p"] + sc["s"], 1), sc.get("dev", ""))
    pool.sort(key=lambda t: (t["score"]["t"], *tie(t)), reverse=True)
    today = today or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    top = [t for t in pool if scoring.listable(t["score"].get("dev"), today)][:THREATS_LIMIT]
    rest = [t for t in pool if not any(t is x for x in top)]
    if everything is not None:      # every scored item, for the caller that needs one outside the lists
        everything.extend(pool)
    return top, rest[:EARLIER_LIMIT]


STATUS_WORST = ["affected", "workaround", "under_investigation", "runtime_dependent", "fixed", "not_affected", "absent", "present", "unknown"]
STATUS_BUCKETS = {"affected": "a", "workaround": "a", "under_investigation": "i", "runtime_dependent": "r", "fixed": "f",
                  "not_affected": "n", "absent": "n", "present": "o", "unknown": "o"}
SPARK_DAYS = 30
FEED_DAYS = 7           # days of events in the feeds: a count would cut a busy day in half
FEED_MIN = 60           # and at least this many entries when the week was quiet
CHANGES_DAYS = 30       # days shown on the site's "What changed" page
CHANGES_MAX = 400


def short_names(component: str, title: str, component_short: str = "", title_short: str = "") -> list[str]:
    """[product, flaw] for a table row: both names without their parenthetical notes.

    "Cisco Secure Firewall ASA (also inside FTD)" and "VPN web server remote code execution
    (December 2026)" are right on a component page and too long for a row. A `short:` set by
    hand on the component or the incident in catalog/components.yaml is used as written.
    """
    strip = lambda text: re.sub(r"\s{2,}", " ", re.sub(r"\s*\([^()]*\)", "", text or "")).strip(" ,;")
    return [component_short or strip(component) or component, title_short or strip(title) or title]


def kev_flaw_name(kev: dict, product: str = "") -> str:
    """A KEV entry's name as a flaw name: without "Vulnerability", and without the vendor and
    product it opens with when the row's own product name already says them ("F5 BIG-IP Incorrect
    Use of Privileged APIs Vulnerability" under "F5 BIG-IP and BIG-IQ management interface" becomes
    "Incorrect Use of Privileged APIs").

    Words are dropped only if every one of them is in `product`, so the name never loses what
    told this flaw from the component's others: under "Microsoft IIS and HTTP.sys" the entry
    "Microsoft HTTP Protocol Stack Remote Code Execution" keeps "HTTP Protocol Stack". What is
    left must start a name, not a clause ("and Java SE Embedded ..."), and still be two words.
    """
    name = re.sub(r"\s+Vulnerabilit(?:y|ies)$", "", kev.get("name") or "")
    words = lambda text: re.findall(r"[a-z0-9][a-z0-9.+#-]*", (text or "").lower())
    have = set(words(product))
    for lead in (f"{kev.get('vendor', '')} {kev.get('product', '')}".strip(), kev.get("vendor", "")):
        if not lead or not name.lower().startswith(lead.lower() + " ") or not set(words(lead)) <= have:
            continue
        rest = name[len(lead) + 1:].strip()
        if " " in rest and rest[:1].isupper() and rest.split()[0].lower() not in ("and", "for", "or", "software", "in", "of"):
            return rest
    return name


def row_details(t: dict, cve_cards: dict[str, dict], daily: dict, by_cve_status: dict, today: str, reports: dict | None = None) -> None:
    """Add what the Threats table and its detail pane print for one item, so the front page needs
    no second download: short names, the scored CVE's EPSS with 30 days of history, CISA's due
    date, the CVE's description and dates, and how many products hold each kind of statement."""
    cve = t["score"].get("v") or t["cves"][0]
    card = cve_cards.get(cve, {})
    t["head"] = card.get("hd") or short_names(t["component"], t["title"])
    if "e" in card:
        row = (daily.get("s") or {}).get(cve) or []
        days = [(d, round(v, 4)) for d, v in list(zip(daily.get("dates") or [], row))[-SPARK_DAYS:] if v is not None]
        t["ev"] = {"e": card["e"], "pc": card.get("pc"), "s": [v for _, v in days], **({"from": days[0][0]} if days else {}),
                   **({"d": card["ev"]} if card.get("ev") else {})}
    # The due date that matters is the next one still ahead; when all have passed, the newest.
    dues = sorted({cve_cards[c]["kx"]["due"] for c in t["cves"] if cve_cards.get(c, {}).get("kx", {}).get("due")})
    if dues:
        t["dues"] = dues                       # every one, so the page can pick by the reader's own date
        t["due"] = next((d for d in dues if d >= today), dues[-1])
    for src, dst in (("d", "d"), ("pub", "pub"), ("tree", "tree"), ("euvd", "euvd")):
        if card.get(src):
            t[dst] = _clip(card[src], 420) if src == "d" else card[src]
    if (card.get("cvss") or {}).get("score") is not None:
        t["cv"] = {k: card["cvss"][k] for k in ("score", "version", "vector") if card["cvss"].get(k) is not None}
    if card.get("k"):
        # The scored CVE's own KEV facts. "kev", "ransomware" and "due" describe the item, which can
        # hold other CVEs; a record about one CVE must not borrow a sibling's listing.
        t["k"] = card["k"]
        t["own"] = {**({"due": card["kx"]["due"]} if (card.get("kx") or {}).get("due") else {}), **({"rw": True} if card.get("rw") else {})}
    if card.get("ssvc"):
        t.setdefault("cisa", {}).setdefault("ssvc", {})["ts"] = card["ssvc"]["ts"]
    if card.get("sight", {}).get("x30"):
        t["sight30"] = card["sight"]["x30"]
    for k in ("hp", "role", "steps"):
        if card.get(k):
            t[k] = card[k]
    if (reports or {}).get((t["c"], cve)):
        t["rep"] = reports[(t["c"], cve)]      # newest dated exploitation report for the scored CVE
    held: dict[str, str] = {}
    for c in t["cves"]:
        for product, status in by_cve_status.get((t["c"], c), {}).items():
            if product not in held or STATUS_WORST.index(status) < STATUS_WORST.index(held[product]):
                held[product] = status
    counts = Counter(STATUS_BUCKETS[s] for s in held.values())
    if counts:
        t["st"] = {k: counts[k] for k in "airfno" if counts[k]}


def kpis(threats: list[dict], cve_cards: dict[str, dict], today: str) -> dict:
    """The four figures above the table. Each is a count the reader could redo from the data."""
    day = date.fromisoformat(today)
    back = lambda n: (day - timedelta(days=n)).isoformat()
    kev_days = [c["k"] for c in cve_cards.values() if c.get("k")]
    week = (day + timedelta(days=7)).isoformat()
    due = Counter(c["kx"]["due"] for c in cve_cards.values() if today <= (c.get("kx") or {}).get("due", "") <= week)
    near = Counter(c["kx"]["due"] for c in cve_cards.values() if back(2) <= (c.get("kx") or {}).get("due", "") <= (day + timedelta(days=21)).isoformat())
    busiest = max(due.items(), key=lambda p: (p[1], p[0]), default=None)
    return {
        "new": sum(1 for t in threats if "prev" not in t),
        "kev7": sum(1 for d in kev_days if back(7) < d <= today),
        "kev7_before": sum(1 for d in kev_days if back(8) < d <= back(1)),
        "due7": sum(due.values()),
        **({"due_peak": [busiest[0], busiest[1]]} if busiest else {}),
        # Due dates by day, so the page counts "the next 7 days" from the reader's date, not the build's.
        "dues": dict(sorted(near.items())),
        "rw": sum(1 for t in threats if t.get("ransomware")),
    }


def _csv_text(value):
    """A cell a spreadsheet will not run: text that starts like a formula gets a leading apostrophe."""
    return "'" + value if isinstance(value, str) and value[:1] and value[0] in "=+-@\t\r" else value


TOP15_COLUMNS = ["rank", "previousRank", "cveID", "otherCveIDs", "component", "product", "vulnerabilityName", "threatScore", "band",
                 "exploitationPoints", "recencyPoints", "reachPoints", "severityPoints", "evidence", "dateAdded", "dueDate",
                 "knownRansomwareCampaignUse", "epss", "epssPercentile", "cvss", "cvssVersion", "productsWithStatement",
                 "productsNoFixStated", "newestDevelopment", "url", "productsInReach", "role"]


def top15_rows(threats: list[dict]) -> list[dict]:
    """The Threats list as flat records, with CISA KEV's field names where the meaning is the same."""
    rows = []
    for i, t in enumerate(threats):
        sc = t["score"]
        cve = sc.get("v") or t["cves"][0]
        rows.append({
            "rank": i + 1, "previousRank": t["prev"][0] if t.get("prev") else None,
            "cveID": cve, "otherCveIDs": [c for c in t["cves"] if c != cve],
            "component": t["c"], "product": t.get("head", [t["component"]])[0], "vulnerabilityName": t["title"],
            "threatScore": sc["t"], "band": scoring.band(sc["t"]),
            "exploitationPoints": sc["x"], "recencyPoints": sc["r"], "reachPoints": sc["p"], "severityPoints": sc["s"],
            # KEV's fields are this CVE's own: another CVE of the same flaw being listed does not fill them in.
            "evidence": t["level"], "dateAdded": t.get("k"), "dueDate": (t.get("own") or {}).get("due"),
            # CISA records "Known" or "Unknown". A flaw outside KEV has no entry to read, so it is Unknown too.
            "knownRansomwareCampaignUse": "Known" if (t.get("own") or {}).get("rw") else "Unknown",
            "epss": (t.get("ev") or {}).get("e"), "epssPercentile": (t.get("ev") or {}).get("pc"),
            "cvss": (t.get("cv") or {}).get("score"), "cvssVersion": (t.get("cv") or {}).get("version"),
            "productsWithStatement": sum(t.get("st", {}).values()), "productsNoFixStated": t.get("unfixed", 0), "productsInReach": t.get("products", 0),
            "newestDevelopment": sc.get("dev"), "url": f"{SITE_URL}#v={cve}", "role": " ".join(t.get("role") or []),
        })
    return rows


def write_top15(out_dir: Path, threats: list[dict], today: str) -> None:
    """top15.json and top15.csv: the ranked list for a SIEM, a SOAR playbook or a spreadsheet."""
    import csv
    import io
    rows = top15_rows(threats)
    (out_dir / "top15.json").write_text(json.dumps({
        "title": "Xenolith threat list", "catalogVersion": today.replace("-", "."),
        "dateReleased": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "count": len(rows), "scoringMethod": scoring.VERSION, "home": SITE_URL,
        "notes": "A ranking aid: the 15 highest threat scores among watched flaws with a development in the last 90 days. "
                 "The score is not a probability and knows nothing about your systems. See the Method page.",
        "vulnerabilities": rows}, ensure_ascii=False, indent=1), encoding="utf-8")
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=TOP15_COLUMNS, lineterminator="\n")
    w.writeheader()
    for r in rows:
        w.writerow({k: _csv_text(v) for k, v in {**r, "otherCveIDs": " ".join(r["otherCveIDs"]), **{k: "" for k, v in r.items() if v is None}}.items()})
    (out_dir / "top15.csv").write_text(buf.getvalue(), encoding="utf-8")


NEXT_COLUMNS = ["position", "cveID", "component", "product", "vulnerabilityName", "threatScore", "exploitation", "confirmedExploited",
                "knownRansomwareCampaignUse", "productsNoFixStated", "productsInReach", "role", "url"]


def write_next(out_dir: Path, rows: list[dict]) -> None:
    """next.json and next.csv: the list under the top 15 (views.next_in_line). A position is a place in this list, not a rank among all flaws."""
    import csv
    import io
    words = {"kev": "CISA KEV", "exploited": "reported exploited", "attempted": "attempts reported", "none": "none reported"}
    flat = [{"position": i, "cveID": r["v"], "component": r["c"], "product": r["head"][0], "vulnerabilityName": r["head"][-1], "threatScore": r["t"],
             "exploitation": words[r["state"]], "confirmedExploited": r.get("since", ""), "knownRansomwareCampaignUse": "Known" if r.get("rw") else "Unknown",
             "productsNoFixStated": r["u"], "productsInReach": r["n"], "role": " ".join(r.get("role") or []), "url": f"{SITE_URL}#v={r['v']}"} for i, r in enumerate(rows, 1)]
    (out_dir / "next.json").write_text(json.dumps({
        "title": "Xenolith: next in line after the top 15", "dateReleased": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "count": len(flat), "home": SITE_URL,
        "notes": f"The {EARLIER_LIMIT} highest threat scores outside the top 15, and up to {views.UNPATCHED_LIMIT} flaws confirmed as exploited {views.UNPATCHED_FROM} to {views.UNPATCHED_TO} days ago "
                 "that are not in it either, picked by the score without its recency points. Each flaw once, by the threat score; other flaws can score between these. Old news doesn't mean patched; nobody has measured that for any of them.",
        "vulnerabilities": flat}, ensure_ascii=False, indent=1), encoding="utf-8")
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=NEXT_COLUMNS, lineterminator="\n")
    w.writeheader()
    w.writerows({k: _csv_text(v) for k, v in r.items()} for r in flat)
    (out_dir / "next.csv").write_text(buf.getvalue(), encoding="utf-8")


SITE_URL = "https://benheise.github.io/Xenolith/"
LEVEL_LABELS = {
    "exploited": "Exploited in the wild",
    "attempted": "Exploit attempts seen",
    "demonstrated_preauth": "Working exploit, no login needed",
    "demonstrated_postauth": "Working exploit, login needed",
    "none": "No exploitation report",
}


def event_record(e: dict, card: dict, rank: int | None = None) -> dict:
    """The machine-readable half of a feed entry: the flaw as it stands when the feed is built."""
    sc = card.get("sc") or {}
    return {
        "event": e["kind"], "date": e["date"], "cve": e["cve"], "component": card.get("c"), "incident": card.get("i", ""),
        **({"rank": rank} if rank else {}),
        **({"threat_score": sc["t"], "band": scoring.band(sc["t"]),
            "parts": {"exploitation": sc["x"], "recency": sc["r"], "reach": sc["p"], "severity": sc["s"]}} if sc.get("t") is not None else {}),
        "evidence": "exploited" if card.get("k") else card.get("x", "none"),
        "kev_date_added": card.get("k"), "due_date": (card.get("kx") or {}).get("due"),
        # CISA's own two values. There is no "No": a flaw outside KEV has no entry to read.
        "ransomware": "Known" if card.get("rw") else "Unknown",
        "epss": card.get("e"), "epss_percentile": card.get("pc"),
        "products": card.get("n", 0), "products_no_fix": card.get("u", 0), "products_with_statement": sum(card.get("st", {}).values()),
    }


def event_summary(e: dict, rec: dict) -> str:
    """One plain-text paragraph for a feed reader: the event, then where the flaw stands."""
    parts = [f"{e['text']}."]
    if rec.get("threat_score") is not None:
        parts.append(f"Threat score {rec['threat_score']} of 100 ({rec['band']})" + (f", rank {rec['rank']} on the threat list." if rec.get("rank") else "."))
    parts.append(LEVEL_LABELS.get(rec["evidence"], rec["evidence"]) + (f"; in CISA KEV since {rec['kev_date_added']}" if rec["kev_date_added"] else "")
                 + (f", due {rec['due_date']}" if rec["due_date"] else "") + ".")
    if rec["ransomware"] == "Known":
        parts.append("Known ransomware use.")
    if rec["epss"] is not None:
        parts.append(f"EPSS {changelog.pct(rec['epss'])}" + (f", {rec['epss_percentile'] * 100:.1f} percentile." if rec["epss_percentile"] is not None else "."))
    if stated := rec["products_with_statement"]:
        parts.append(f"{stated} product{'s have' if stated != 1 else ' has'} a vendor statement, {min(stated, rec['products_no_fix'])} with no fix stated.")
    return " ".join(parts)


def build_feeds(threats: list[dict], out_dir: Path, changes: list[dict] | None = None, cve_cards: dict[str, dict] | None = None,
                built: str | None = None) -> None:
    """Write the change log as JSON Feed 1.1 (feed.json) and Atom (feed.xml), newest first.

    One entry per logged event (a KEV listing, a deadline change, a flaw entering the top 15 ...).
    An entry's ID is fixed by its day, CVE, kind and logged words, so a reader never shows it
    twice. The ranked list itself is not in the feed; it is in top15.json and top15.csv.
    """
    from xml.sax.saxutils import escape, quoteattr
    stamp = lambda d: f"{d[:10]}T00:00:00Z"
    rank_of = {(t.get("score") or {}).get("v") or t["cves"][0]: i + 1 for i, t in enumerate(threats)}
    items = []
    for e in (changes or []):
        card = (cve_cards or {}).get(e["cve"], {})
        rec = event_record(e, card, rank_of.get(e["cve"]))
        product, flaw = e.get("head") or ["", e.get("i") or e["cve"]]
        named = f"{flaw} ({product})" if product and flaw else flaw or product or e["cve"]
        items.append({
            "id": f"tag:benheise.github.io,2026:xenolith/change/{e['date']}/{e['cve']}/{e['kind']}/{abs(hash_text(e.get('id_text', e['text']))) % 10**8}",
            "url": SITE_URL + f"#v={e['cve']}", "title": f"{named}: {e['text']}",
            "content_text": f"{e['cve']}, {named}. {event_summary(e, rec)}",
            "date_published": stamp(e["date"]), "date_modified": stamp(e["date"]),
            "tags": [e["kind"], e["cve"], *([card["c"]] if card.get("c") else [])],
            "_xenolith": rec,
        })
    # The feed's own date: the build that last changed an entry's ID or title. A rebuild with the
    # same entries keeps the date, so the file does not change for nothing; the summaries, which
    # carry the day's score and EPSS, do not count.
    newest = built or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        old = json.loads((out_dir / "feed.json").read_text(encoding="utf-8"))
        if [(i["id"], i.get("title")) for i in old.get("items", [])] == [(i["id"], i["title"]) for i in items] and old.get("_xenolith", {}).get("updated"):
            newest = old["_xenolith"]["updated"]
    except (OSError, ValueError, KeyError, TypeError):
        pass
    feed = {
        "version": "https://jsonfeed.org/version/1.1",
        "title": "Xenolith: exploited flaws in shared components",
        "home_page_url": SITE_URL, "feed_url": SITE_URL + "data/feed.json",
        "description": "What changed for flaws in widely embedded components and vendor engines: KEV listings, federal deadlines, "
                       "exploitation reports, and moves in rank, threat score and EPSS. One entry per event.",
        "_xenolith": {"about": "updated is when an entry was last added, removed or retitled; each entry's _xenolith is the flaw as it stood at that build",
                      "updated": newest},
        "items": items,
    }
    (out_dir / "feed.json").write_text(json.dumps(feed, ensure_ascii=False, indent=1), encoding="utf-8")
    entries = "".join(f"""
  <entry>
    <id>{escape(i['id'])}</id>
    <title>{escape(i['title'])}</title>
    <link rel="alternate" href={quoteattr(i['url'])}/>
    <published>{i['date_published']}</published>
    <updated>{i['date_modified']}</updated>
    {''.join(f'<category term={quoteattr(tag)}/>' for tag in i['tags'])}
    <summary>{escape(i['content_text'])}</summary>
  </entry>""" for i in items)
    (out_dir / "feed.xml").write_text(f"""<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <id>{SITE_URL}</id>
  <title>{escape(feed['title'])}</title>
  <subtitle>{escape(feed['description'])}</subtitle>
  <link rel="self" href="{SITE_URL}data/feed.xml"/>
  <link rel="alternate" href="{SITE_URL}"/>
  <updated>{newest}</updated>
  <author><name>Xenolith</name></author>{entries}
</feed>
""", encoding="utf-8")


INDEX_SHARDS = 256


def hash_text(text: str) -> int:
    """A stable number for a string (Python's own hash changes between runs)."""
    import zlib
    return zlib.crc32(text.encode("utf-8"))


def name_shard(name: str, shards: int = INDEX_SHARDS) -> int:
    """FNV-1a over the UTF-8 name; the site computes the same number to find a name's shard."""
    h = 0x811C9DC5
    for b in name.encode("utf-8"):
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h % shards


def build(catalog: Catalog, data_dir: Path, out_dir: Path, *, spine_min_cves: int = 10, epss_file: Path | None = None, before: list[dict] | None = None) -> dict:
    """Write the site's data. `epss_file` is FIRST's file of every EPSS score, for the products' CVE lists;
    without it they go without that column. `before` lists the products whose addresses must not get lost, as
    products.json does; without it they are those of the products.json that is about to be replaced."""
    # The catalog leaves out an entry of kev_rest.yaml whose flaw the watchlist has taken over. CISA's row goes on naming it until `kev --fill` runs again.
    assertions = [a for a in load_assertions(data_dir) if a["source"] != kev_fill.SOURCE or a["component"] in catalog.components]
    spine = load_spine(data_dir)

    # Link entries that share a CPE vendor:product (registry CPEs from CVE records,
    # CPEs from vendor CSAF product trees), then fold them onto one key.
    links: dict[str, set[str]] = defaultdict(set)
    weight: dict[str, float] = defaultdict(float)
    for sp in spine:
        weight[sp["key"]] += sp["cve_count"] + 10 * sp["kev_count"]
        for c in sp.get("cpe") or []:
            if (vp := crosswalk.normalize_cpe(c)):
                links[vp].add(sp["key"])
    for a in assertions:
        weight[a["product_key"]] += 1
        for c in a.get("cpes") or []:
            if (vp := crosswalk.normalize_cpe(c)):
                links[vp].add(a["product_key"])
    remap, clusters = crosswalk.build(links, weight)
    for a in assertions:
        a["product_key"] = remap.get(a["product_key"], a["product_key"])
    spine = _merge_spine(spine, remap)
    labels = identity.product_labels()
    for sp in spine:
        if (label := labels.get(sp["key"], sp["product"])) != sp["product"]:
            sp["product"], sp["aka"] = label, sorted({*(sp.get("aka") or []), sp["product"]} - {label})
    product_cpes: dict[str, set[str]] = defaultdict(set)
    for vp, keys in links.items():
        for k in keys:
            product_cpes[remap.get(k, k)].add(vp)
    (out_dir / "crosswalk.json").parent.mkdir(parents=True, exist_ok=True)
    (out_dir / "crosswalk.json").write_text(json.dumps(clusters, ensure_ascii=False, indent=0), encoding="utf-8")
    spine_by_key = {p["key"]: p for p in spine}

    by_component: dict[str, list[dict]] = defaultdict(list)
    by_product: dict[str, dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))
    name_votes: dict[str, Counter] = defaultdict(Counter)
    for a in assertions:
        by_component[a["component"]].append(a)
        by_product[a["product_key"]][a["component"]].append(a)
        name_votes[a["product_key"]][(a["supplier"], a["product"])] += 1
    # Display name: the most common spelling across sources, preferring the registry's.
    for sp in spine:
        if sp["key"] in name_votes:
            name_votes[sp["key"]][(sp["supplier"], sp["product"])] += 3
    names: dict[str, tuple[str, str]] = {k: v.most_common(1)[0][0] for k, v in name_votes.items()}
    names.update({k: (names[k][0], label) for k, label in labels.items() if k in names})

    comp_dir = out_dir / "components"
    comp_dir.mkdir(parents=True, exist_ok=True)
    for old in comp_dir.glob("*.json"):
        if old.stem not in by_component:
            old.unlink()

    # Provenance shared by most of a source's rows (a tracker's repository, say) is sent once in
    # meta.sources; a row carries found_via / discovery_path only when it differs from that.
    prov_votes: dict[str, Counter] = defaultdict(Counter)
    for a in assertions:
        prov_votes[a["source"]][(a.get("found_via", ""), tuple(a.get("discovery_path", [])))] += 1
    source_prov = {sid: c.most_common(1)[0][0] for sid, c in prov_votes.items()}

    def prov_fields(a: dict) -> dict:
        fv, dp = a.get("found_via", ""), a.get("discovery_path", [])
        out = {} if (fv, tuple(dp)) == source_prov.get(a["source"]) else {"fv": fv, "dp": dp}
        if a.get("sha256"):
            out["h"] = a["sha256"]
        return out

    # Strongest exploitation level reported for each product and component. Every statement
    # about that product carries it ("px"), so a vendor's own row shows the signal even when
    # the report came from someone else; the row that made the report also carries "x".
    exploit_rank = {level: i for i, level in enumerate(EXPLOITATION)}
    product_exploit: dict[tuple[str, str], str] = {}
    exploit_cves: dict[tuple[str, str], list[str]] = {}
    for a in assertions:
        level = a.get("exploitation")
        if level:
            pk = (a["product_key"], a["component"])
            if pk not in product_exploit or exploit_rank[level] < exploit_rank[product_exploit[pk]]:
                product_exploit[pk] = level
                exploit_cves[pk] = sorted(a["cves"])
            elif level == product_exploit[pk]:   # several reports at the same level: list every CVE
                exploit_cves[pk] = sorted(set(exploit_cves[pk]) | set(a["cves"]))

    # CISA KEV status of each watchlist CVE (written by `python -m xenolith kev`).
    kev_path = data_dir / "spine" / "kev_watchlist.json"
    kev_cves: dict[str, dict] = json.loads(kev_path.read_text(encoding="utf-8"))["cves"] if kev_path.exists() else {}

    # Products that run on a host component (IIS, say) the customer installs or the product embeds.
    # An incident with `hosts:` points at them: the flaw is reached through that server.
    # Only rows with no CVE are hosting rows (the same test as the site's "Runs on it" filter):
    # a runtime_dependent verdict on a CVE is a statement, and is counted as one.
    # Only for components an incident names as a host: everywhere else a `present` row with no CVE
    # is an ordinary composition fact from a notices file.
    host_ids = {cid for comp in catalog.components.values() for inc in comp.incidents for cid in inc.get("hosts", [])}
    host_products = {cid: {a["product_key"] for a in by_component.get(cid, []) if a["verdict"] in HOST_VERDICTS and not a["cves"]}
                     for cid in host_ids}
    stated_on: dict[tuple[str, str], set[str]] = defaultdict(set)     # (component, CVE) -> products with a statement
    for a in assertions:
        for cve in a["cves"]:
            stated_on[(a["component"], cve)].add(a["product_key"])

    def hosts_of(inc: dict, comp_id: str) -> dict:
        """{host component: [products listed as running on it, how many of those also have a
        statement on this incident's CVEs]}."""
        stated = {k for c in inc.get("cves", []) for k in stated_on.get((comp_id, c.upper()), ())}
        return {cid: [len(host_products.get(cid, ())), len(host_products.get(cid, set()) & stated)]
                for cid in inc.get("hosts", [])}

    def with_kev(incidents: list[dict], comp_id: str) -> list[dict]:
        out = []
        for inc in incidents:
            listed = {c: kev_cves[c]["added"] for c in inc.get("cves", []) if c in kev_cves}
            ransom = sorted(c for c in listed if kev_cves[c].get("ransomware"))
            hp = hosts_of(inc, comp_id)
            out.append({**{k: v for k, v in inc.items() if k != "hosts"}, **({"kev": listed} if listed else {}),
                        **({"kev_ransomware": ransom} if ransom else {}), **({"hp": hp} if hp else {})})
        return out

    roles, steps = views.load_roles(CATALOG / "roles.yaml"), views.load_steps(CATALOG / "steps.yaml")
    components_meta = []
    vulnerable_versions: dict[tuple[str, str], bool] = {}
    for comp in catalog.components.values():
        rows = sorted(by_component.get(comp.id, []), key=lambda a: _version_key(a["version"]), reverse=True)
        rows.sort(key=lambda a: (a["supplier"].lower(), a["product"].lower()))   # stable: newest version first per product
        slim = []
        in_range = 0
        for a in rows:
            rc = (range_check(a["component_version"].split(", "), comp.affected, comp.version_style)
                  if a.get("component_version") else None)
            if rc and a.get("category") in DISTRO_CATEGORIES:
                rc = {"status": "distro", "cves": [], "versions": []}   # backported fixes: versions don't map to ranges
            if rc and rc["status"] == "in_range":
                in_range += 1
                vulnerable_versions[(a["product_key"], comp.id)] = True
            slim.append({
                "k": a["product_key"], "s": a["supplier"], "p": a["product"], "v": a["version"],
                "c": a["cves"], "st": a["verdict"], "e": a["evidence"], "src": a["source"],
                "pub": a.get("publisher", ""), "u": a["source_url"],
                "r": a["references"][:FRONTEND_REFS_LIMIT],
                "n": a["notes"][:FRONTEND_NOTES_LIMIT], "cat": a.get("category"), "d": a["updated"],
                **({"cv": a["component_version"]} if a.get("component_version") else {}),
                **({"rc": rc["status"], "rcc": rc["cves"], "rcv": rc["versions"]} if rc and rc["status"] != "unknown" else {}),
                **({"x": a["exploitation"]} if a.get("exploitation") else {}),
                **({"px": product_exploit[(a["product_key"], comp.id)], "pxc": exploit_cves[(a["product_key"], comp.id)]}
                   if (a["product_key"], comp.id) in product_exploit else {}),
                **prov_fields(a),
            })
        (comp_dir / f"{comp.id}.json").write_text(json.dumps(slim, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        verdicts = Counter(a["verdict"] for a in rows)
        components_meta.append({
            "id": comp.id, "name": comp.name, "upstream": comp.upstream, "purl": comp.purl,
            **({"unreviewed": True} if comp.fill and all(inc.get("unreviewed") for inc in comp.incidents) else {}),
            **({"role": roles[comp.id]} if comp.id in roles else {}),
            "cpe": comp.cpe, "aliases": comp.aliases, "keywords": comp.keywords, "incidents": with_kev(comp.incidents, comp.id),
            "kev": sum(1 for c in comp.cves if c in kev_cves),
            "assertions": len(rows), "products": len({a["product_key"] for a in rows}),
            # products with a statement of their own, apart from those only listed as running on it
            "stated": len({a["product_key"] for a in rows if comp.id not in host_ids or a["cves"] or a["verdict"] not in HOST_VERDICTS}),
            **({"hosted": len(host_products[comp.id])} if host_products.get(comp.id) else {}),
            **({"vex": True} if any(v in VEX_STATE for a in rows for v in a["cves"].values()) else {}),
            "contains": sum(1 for a in rows if a["contains"] is True),
            "in_range": in_range,
            "verdicts": dict(verdicts),
            # products per exploitation level, strongest level per product
            "exploitation": dict(Counter(level for (_, cid), level in product_exploit.items() if cid == comp.id)),
        })

    advisories = libraries.Advisories(data_dir)
    inventories = build_inventories(data_dir, out_dir, remap, libraries.Names(catalog, CATALOG / "library_names.yaml"), advisories,
                                    load_corrections(CATALOG / "notices.yaml"))
    export.write_zips(data_dir, catalog, out_dir)
    for key, inv in inventories.items():
        names.setdefault(key, (inv["s"], inv["p"]))

    products = []
    for key in sorted(set(by_product) | set(inventories)):
        comps = by_product.get(key, {})
        supplier, product = names[key]
        sp = spine_by_key.get(key)
        products.append({
            "k": key, "s": supplier, "p": product,
            "c": {cid: _best(rows)["verdict"] for cid, rows in sorted(comps.items())},
            "n": sum(len(r) for r in comps.values()),
            **({"cv": sp["cve_count"], "kev": sp["kev_count"]} if sp else {}),
            **({"inv": inventories[key]["count"]} if key in inventories else {}),
            **({"vr": sorted(cid for (k, cid) in vulnerable_versions if k == key)}
               if any(k == key for (k, _) in vulnerable_versions) else {}),
            **({"cpe": sorted(product_cpes[key])[:4]} if product_cpes.get(key) else {}),
            **({"x": {cid: product_exploit[(key, cid)] for cid in sorted(comps) if (key, cid) in product_exploit}}
               if any((key, cid) in product_exploit for cid in comps) else {}),
            **_aka(key, product, sp),
        })
    spine_only = 0
    for sp in spine:
        if sp["key"] in by_product or sp["key"] in inventories:
            continue
        if sp["kev_count"] == 0 and sp["cve_count"] < spine_min_cves:
            continue
        products.append({"k": sp["key"], "s": sp["supplier"], "p": sp["product"], "c": {}, "n": 0,
                         "cv": sp["cve_count"], "kev": sp["kev_count"],
                         **({"cpe": sorted(product_cpes[sp["key"]])[:4]} if product_cpes.get(sp["key"]) else {}),
                         **_aka(sp["key"], sp["product"], sp)})
        spine_only += 1
    products.sort(key=lambda p: (p["s"].lower(), p["p"].lower()))
    every_cve, cve_lists, listed = cvesite.write(data_dir, out_dir, config=CATALOG / "statement_feeds.yaml", providers=CATALOG / "csaf_providers.yaml",
                                                 products=products, spine_by_key=spine_by_key, few=load_few(data_dir, remap), remap=remap,
                                                 shard_of=lambda key: name_shard(key, cvesite.SHARDS), epss_file=epss_file,
                                                 packages=advisories.by_cve(), component_lists={k: inv["listed"] for k, inv in inventories.items()},
                                                 signals=signals_mod.load(CATALOG / "signal_sources.yaml", data_dir))
    (out_dir / "signals.json").write_text(json.dumps(signals_mod.published(CATALOG / "signal_sources.yaml", data_dir), ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    for p in products:
        if p["k"] in listed:
            p["lc"] = listed[p["k"]]          # in its newest component list: components in an affected range, their CVEs, those in KEV
        if p["k"] in cve_lists:
            p.update({k: n for k, n in zip((*cvesite.COUNTS, "rl"), cve_lists[p["k"]]) if n or k in ("cv", "kev")})      # "rl" is how many releases have a list

    # Wanted list: guesses live only in wanted.json; product pages just get a flag.
    wanted = wanted_mod.build(
        wanted_mod.load(CATALOG / "wanted.yaml"),
        component_names={cid: c.name for cid, c in catalog.components.items()},
        remap=remap,
        statements={k: {cid: _best(rows)["verdict"] for cid, rows in comps.items()} for k, comps in by_product.items()},
        inventories=set(inventories),
        known_keys={p["k"] for p in products},
    )
    open_keys = {e["k"] for e in wanted["entries"] if e["status"] == "wanted"}
    for prod in products:
        if prod["k"] in open_keys:
            prod["w"] = 1
    wanted["queue"] = wanted_mod.build_queue(wanted_mod.load(CATALOG / "research_queue.yaml"),
                                             products={p["k"]: p for p in products}, remap=remap)
    (out_dir / "wanted.json").write_text(json.dumps(wanted, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    # Links to a product whose address changed keep working (see moved.py).
    products_path = out_dir / "products.json"
    previous = before if before is not None else json.loads(products_path.read_text(encoding="utf-8")) if products_path.exists() else []
    redirects, lost = moved.update(previous, {p["k"] for p in products} | set(cve_lists), remap, data_dir / "history" / "moved_products.json",
                                    moved.load_manual(CATALOG / "moved_products.yaml"))
    (out_dir / "moved.json").write_text(json.dumps(redirects, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    if lost:
        print(f"::warning::{len(lost)} product address(es) no longer lead anywhere: {', '.join(lost[:20])}{' …' if len(lost) > 20 else ''}")
    products_path.write_text(json.dumps(products, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")

    source_counts = Counter(a["source"] for a in assertions)
    source_dates: dict[str, str] = {}
    for a in assertions:
        if a["updated"] > source_dates.get(a["source"], ""):
            source_dates[a["source"]] = a["updated"]
    publishers = Counter(a.get("publisher") or a.get("category") for a in assertions if a["source"] == "csaf")
    sources_meta = []
    for sid, s in catalog.sources.items():
        entry = {**s, "assertions": source_counts.get(sid, 0), "latest": source_dates.get(sid, "")}
        if sid == "cvelist":
            entry["products"] = len(spine)
        if sid == "csaf":
            entry["publishers"] = dict(publishers.most_common())
        if sid in source_prov:
            entry["fv"], entry["dp"] = source_prov[sid][0], list(source_prov[sid][1])
        sources_meta.append(entry)

    # One record per watchlist CVE for the site's CVE card: EPSS, CVSS, KEV and the census's own signals.
    def _load(name: str) -> dict:
        path = data_dir / "spine" / name
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    enrich = _load("enrich.json")
    enriched = enrich.get("cves", {})
    cwe_names = enrich.get("cwe_names", {})
    counted = kev_fill.counted(catalog.cve_to_component, kev_cves, {c: (e.get("kev") or {}).get("action") or "" for c, e in enriched.items()}, assertions, remap)
    threats, watching = build_threats(catalog, counted, kev_cves, limit=None, all_years=True)
    epss = _load("epss.json")
    cve_details = _load("cve_details.json")
    cve_cards: dict[str, dict] = {}
    by_cve_products, by_cve_open = in_reach(counted)
    by_cve_level: dict[tuple[str, str], str] = {}
    by_cve_report: dict[tuple[str, str], str] = {}     # newest dated exploitation report
    by_cve_since: dict[tuple[str, str], str] = {}      # first dated report that calls it exploited
    by_cve_status: dict[tuple[str, str], dict[str, str]] = defaultdict(dict)   # each product's worst status for the CVE, CISA's listing apart
    history = _load("epss_history.json")
    daily = _load("epss_daily.json")
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for a in counted:
        for cve, status in a["cves"].items():
            key = (a["component"], cve)
            if a["source"] != kev_fill.SOURCE:
                held = by_cve_status[key].get(a["product_key"])
                if held is None or STATUS_WORST.index(status if status in STATUS_WORST else "unknown") < STATUS_WORST.index(held):
                    by_cve_status[key][a["product_key"]] = status if status in STATUS_WORST else "unknown"
            level = a.get("exploitation")
            if level and "cisagov/kev-data" not in a["source_url"] and a["updated"][:10] <= today:
                by_cve_report[key] = max(by_cve_report.get(key, ""), a["updated"][:10])
                if level == "exploited":
                    by_cve_since[key] = min(by_cve_since.get(key, "9999"), a["updated"][:10])
            if level and (key not in by_cve_level or exploit_rank[level] < exploit_rank[by_cve_level[key]]):
                by_cve_level[key] = level
    sold_by_cve = exploits_mod.by_cve(exploits_mod.load(CATALOG / "exploits.yaml"))
    for comp in catalog.components.values():
        for inc in comp.incidents:
            for cve in (c.upper() for c in inc.get("cves", [])):
                det = cve_details.get(cve, {})
                adv = (inc.get("advisories") or {}).get(cve)
                if adv and not det:                # tracked under an advisory ID until a CVE is assigned
                    det = _advisory_details(adv)
                score = (epss.get("scores") or {}).get(cve)
                kev = kev_cves.get(cve)
                key = (comp.id, cve)
                cve_cards[cve] = {
                    "c": comp.id, "i": inc.get("name", ""),
                    **({"e": score[0], "pc": score[1]} if score else {}),
                    **({"cvss": det["cvss"]} if det.get("cvss") else {}),
                    **({"pub": det["published"]} if det.get("published") else {}),
                    **({"d": det["description"]} if det.get("description") else {}),
                    **({"k": kev["added"], "kn": kev.get("name", "")} if kev else {}),
                    **({"rw": True} if kev and kev.get("ransomware") else {}),
                    **({"x": by_cve_level[key]} if key in by_cve_level else {}),
                    "n": len(by_cve_products.get(key, ())), "u": len(by_cve_open.get(key, ())),
                    **({"hp": hosts_of(inc, comp.id)} if inc.get("hosts") else {}),
                    **({"adv": adv["url"]} if adv else {}),
                    **({"unreviewed": True} if inc.get("unreviewed") else {}),
                    **({"role": roles[comp.id]} if comp.id in roles else {}),
                    **({"steps": how} if (how := {**{k: det[k] for k in ("wa", "sol") if det.get(k)}, **steps.get(cve, {})}) else {}),
                }
                # A CVE filed under a catch-all incident is named by its KEV entry.
                bulk = inc.get("name") in BULK_INCIDENTS
                row_product = short_names(comp.name, "", comp.short)[0]
                flaw = kev_flaw_name(kev, row_product) if bulk and kev and kev.get("name") else inc.get("name", "") or cve
                cve_cards[cve]["hd"] = short_names(comp.name, flaw, comp.short, "" if bulk else str(inc.get("short", "") or ""))
                counts = Counter(STATUS_BUCKETS[s] for s in by_cve_status.get(key, {}).values())      # what "n" has beyond these, only CISA names
                if counts:
                    cve_cards[cve]["st"] = {k: counts[k] for k in "airfno" if counts[k]}
                if by_cve_report.get(key):
                    cve_cards[cve]["rep"] = by_cve_report[key]
                if by_cve_since.get(key):
                    cve_cards[cve]["since"] = by_cve_since[key]
                # The threat score. LEV is worked out only for flaws outside KEV: a KEV listing
                # already says the flaw was exploited.
                hist = history.get(cve) if not kev else None
                lev_value = lev_recent_value = None
                if hist:
                    known = {d: v for d, v in hist["h"].items() if v is not None}
                    lev_value = scoring.lev(known, hist["d0"], today)
                    lev_recent_value = scoring.lev_recent(known, hist["d0"], today)
                en = enriched.get(cve, {})
                card = cve_cards[cve]
                sv = en.get("ssvc")
                if sv:
                    card["ssvc"] = {k: sv[k] for k in ("e", "a", "i", "ts")}
                    vr = en.get("vr") or {}
                    if not vr.get("missing") and vr and any(vr.get(k) != sv[k] for k in ("e", "a", "i")):
                        card["ssvc"]["vr"] = {k: vr[k] for k in ("e", "a", "i", "ts")}     # the repository copy differs
                    card["bod"] = bod.deadlines(bool(kev), sv["a"], sv["i"])
                    # KEV outranks a stale "none" or "poc": a listed CVE is read as actively exploited.
                    card["tree"] = ssvc_tree.outcomes({**sv, "e": "active"} if kev else sv)
                if en.get("sight"):
                    card["sight"] = {k: v for k, v in en["sight"].items() if k != "checked"}
                if en.get("kev"):
                    card["kx"] = en["kev"]
                if en.get("cwe"):
                    card["cwe"] = [[w, cwe_names.get(w, "")] for w in en["cwe"][:4]]
                for src, dst in (("x", "xp"), ("refs", "refs")):
                    if en.get(src):
                        card[dst] = en[src]
                # On the EU exploited list through an EU source, not just as a copy of CISA KEV.
                eu = en.get("euvd") or {}
                eu_own = eu.get("added") if any(s != "cisa_kev" for s in eu.get("src", [])) else None
                if eu_own:
                    card["euvd"] = {"id": eu["id"], "added": eu["added"]}
                sold = sold_by_cve.get(cve, [])
                if sold:
                    card["xs"] = [{"by": e["seller"], "d": e["date"], "u": e["source"], **({"login": e["login"]} if "login" in e else {})} for e in sold]
                common = dict(
                    today=today, kev_added=kev["added"] if kev else None, ransomware=bool(kev and kev.get("ransomware")),
                    level=by_cve_level.get(key), level_date=by_cve_report.get(key), epss=score[0] if score else None,
                    lev_value=lev_value, epss_jump=(epss.get("jumps") or {}).get(cve), published=det.get("published"),
                    cvss=det["cvss"]["score"] if det.get("cvss") else None,
                    products=len(by_cve_products.get(key, ())), unfixed=len(by_cve_open.get(key, ())),
                    ssvc=sv, listed=eu_own if not kev else None, lev_recent_value=lev_recent_value,
                    epss_high=(epss.get("highs") or {}).get(cve), sight=en.get("sight"), xp=en.get("x"), sold=sold,
                    cvss_vector=(det.get("cvss") or {}).get("vector"))
                card["sc"] = scoring.score(**common)
    # Daily EPSS scores for the trend chart on each card, and each card's change over 1, 7 and 30 days.
    from .sources import epss as epss_source
    if daily.get("dates"):
        for cve, row in daily["s"].items():
            if cve in cve_cards and "e" in cve_cards[cve]:
                ev = epss_source.changes(daily["dates"], row)
                if any(v is not None for v in ev):
                    cve_cards[cve]["ev"] = ev
        (out_dir / "epss_series.json").write_text(epss_source.dump_daily(
            {"dates": daily["dates"], "wide": epss_source.wide_days(daily), "s": {c: r for c, r in daily["s"].items() if c in cve_cards}}), encoding="utf-8")
    # The ranking comes before the log, so that a flaw entering or leaving the top 15 is logged
    # with everything else that changed today.
    pool: list[dict] = []
    threats, earlier = rank_threats(threats, watching, cve_cards, everything=pool)
    prev_day, prev_ranks = changelog.ranks_update(data_dir / "history" / "ranks.json", today, threats)
    # What changed since the published cards: appended to the log, newest shown on each card.
    old_path = out_dir / "cves.json"
    published = json.loads(old_path.read_text(encoding="utf-8")) if old_path.exists() else {}
    log_path = data_dir / "history" / "changes.jsonl"
    log = changelog.update(log_path, published.get("cves"), cve_cards, today,
                         same_method=published.get("method") == scoring.VERSION)
    log = changelog.set_ranks(log_path, log, today, changelog.rank_events(
        prev_ranks, threats, {changelog.item_id(t): t["score"]["t"] for t in pool}))
    shown = [e for e in (changelog.present(e, daily) for e in log) if e and e["cve"] in cve_cards]
    for cve, entries in changelog.per_cve(shown).items():
        cve_cards[cve]["h"] = entries
    old_path.write_text(json.dumps({"epss_date": epss.get("date", ""), "method": scoring.VERSION, "cves": cve_cards}, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    _write_exports(out_dir, cve_cards)
    write_vex(out_dir, catalog, assertions, today)
    write_lookup(out_dir, _load("lookup.json"), today)
    for t in threats + earlier:   # the feed shows the highest EPSS score among an item's CVEs
        best = max((cve_cards[c]["e"] for c in t["cves"] if "e" in cve_cards.get(c, {})), default=None)
        if best is not None:
            t["epss"] = best
        # Per-CVE scores travel with the feed item, so the front page can rank and explain a
        # group of CVEs without downloading cves.json. Worst first: KEV, then EPSS, then CVSS.
        scores = [{"v": c, **({"s": cve_cards[c]["cvss"]["score"]} if "cvss" in cve_cards.get(c, {}) else {}),
                   **({"e": cve_cards[c]["e"]} if "e" in cve_cards.get(c, {}) else {}),
                   **({"k": cve_cards[c]["k"]} if "k" in cve_cards.get(c, {}) else {}),
                   **({"t": cve_cards[c]["sc"]["t"]} if "sc" in cve_cards.get(c, {}) else {}),
                   **({"l": cve_cards[c]["sc"]["lev"]} if "lev" in cve_cards.get(c, {}).get("sc", {}) else {})} for c in t["cves"]]
        scores.sort(key=lambda r: (r.get("k", ""), r.get("e", -1), r.get("s", -1)), reverse=True)
        t["scores"] = scores
        top = max((r["s"] for r in scores if "s" in r), default=None)
        if top is not None:
            t["cvss"] = top

    was = {p["id"]: (i + 1, p["t"]) for i, p in enumerate(prev_ranks)}
    for i, t in enumerate(threats):
        row_details(t, cve_cards, daily, by_cve_status, today, by_cve_report)
        if changelog.item_id(t) in was:
            t["prev"] = list(was[changelog.item_id(t)])
    now_ids = {changelog.item_id(t) for t in threats}
    since = {"day": prev_day, "left": [{"c": p["c"], "v": p["v"], "title": p["title"],
                                        "head": cve_cards.get(p["v"], {}).get("hd") or short_names(catalog.components[p["c"]].name if p["c"] in catalog.components else p["c"], p["title"]),
                                        "rank": i + 1} for i, p in enumerate(prev_ranks) if p["id"] not in now_ids]} if prev_day else None
    recent_changes = []
    for e in shown[::-1]:
        card = cve_cards[e["cve"]]
        recent_changes.append({**e, "i": card["i"], "c": card["c"], "head": card["hd"]})
    feed_cut = (datetime.now(timezone.utc) - timedelta(days=FEED_DAYS)).strftime("%Y-%m-%d")
    in_feed = [e for e in recent_changes if e["date"] >= feed_cut]
    build_feeds(threats, out_dir, in_feed if len(in_feed) >= FEED_MIN else recent_changes[:FEED_MIN], cve_cards,
                built=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    write_top15(out_dir, threats, today)
    following = views.next_in_line(earlier, views.unpatched(pool, threats, cve_cards, today), threats, cve_cards)
    write_next(out_dir, following)
    cut = (datetime.now(timezone.utc) - timedelta(days=CHANGES_DAYS)).strftime("%Y-%m-%d")
    page_changes = [{k: v for k, v in e.items() if k != "id_text"} for e in recent_changes if e["date"] >= cut][:CHANGES_MAX]
    (out_dir / "changes.json").write_text(json.dumps({"from": cut, "changes": page_changes}, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")

    meta = {
        "built": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "threats": threats,
        "epss_date": epss.get("date", ""),
        "earlier": earlier,
        "next": {"from": views.UNPATCHED_FROM, "to": views.UNPATCHED_TO, "scores": EARLIER_LIMIT, "rows": following},
        "scoring": scoring.method(),
        "bod": bod.table(),
        "ssvc_tree": {"version": ssvc_tree.VERSION, "tree": ssvc_tree.table()},
        # The newest day's events, most telling kind first (a KEV listing before a drift in EPSS).
        "changes": sorted([e for e in page_changes if e["date"] == page_changes[0]["date"]],
                          key=lambda e: changelog.KIND_ORDER.index(e["kind"]) if e["kind"] in changelog.KIND_ORDER else 99)[:changelog.RECENT] if page_changes else [],
        "change_kinds": changelog.KIND_ORDER,
        "since": since,
        "kpi": kpis(threats, cve_cards, today),
        "enrich": {"fetched": enrich.get("fetched", ""), "kev": enrich.get("kev", {}), "sources": enrich.get("sources", {})},
        "exploitation_levels": list(EXPLOITATION),
        "counts": {
            "assertions": len(assertions),
            "products_with_data": len(set(by_product) | set(inventories)),
            "inventories": sum(i["docs"] for i in inventories.values()),
            "inventory_components": sum(i["rows"] for i in inventories.values()),
            "cpe_linked_clusters": len(clusters),
            "cpe_linked_entries": len(remap),
            "spine_products": len(spine),
            "product_cve_lists": every_cve["products"],
            "every_cve": every_cve,
            "spine_only_shown": spine_only,
            "components": len(catalog.components),
            "scored_cves": len(cve_cards),      # the one size of the watchlist that the page prints: scoredCves() in docs/index.html
            "wanted": wanted["counts"]["wanted"],
            "wanted_fulfilled": wanted["counts"]["fulfilled"],
        },
        "components": components_meta,
        "sources": sources_meta,
        "comparables": COMPARABLES,
    }
    (out_dir / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")
    return meta["counts"]


def _version_key(v: str):
    return [(0, int(t)) if t.isdigit() else (1, t) for t in re.findall(r"\d+|[a-z]+", (v or "").lower())]


def _merge_spine(spine: list[dict], remap: dict[str, str]) -> list[dict]:
    merged: dict[str, dict] = {}
    for sp in spine:
        key = remap.get(sp["key"], sp["key"])
        prev = merged.get(key)
        merged[key] = {**sp, "key": key} if prev is None else _combine_spine(prev, sp, key)
    return list(merged.values())


def build_inventories(data_dir: Path, out_dir: Path, remap: dict[str, str] | None = None,
                      library_names: libraries.Names | None = None, advisories: libraries.Advisories | None = None,
                      corrections: list[dict] | None = None) -> dict[str, dict]:
    """Write per-product component lists from notices files, plus a name index for search. A product's `listed` in
    the result holds, for each of its lists, the components whose version is in a CVE's affected range. An entry
    that `corrections` (catalog/notices.yaml) calls wrong stays on the list and is compared with nothing.

    docs/data/inventory/<product_key>.json   [{v, u, d, x, c: [[name, version, what it is?], ...], e, fv, dp, h, a?}], newest version first
                                             (e evidence, fv found_via, dp discovery_path, h sha256, a scanned artifact;
                                             what it is: libraries.coordinate)
    docs/data/inventory_names.json           {p: [product_key, ...], n: [name, ...], shards: 256}
    docs/data/inventory_idx/<shard>.json     {name: [[product idx, product version, component version], ...]}
                                             A name's shard is name_shard(name), so a search reads the name
                                             list and only the shards its hits fall in.
    """
    inv_dir = out_dir / "inventory"
    inv_dir.mkdir(parents=True, exist_ok=True)
    grouped: dict[str, dict] = {}
    for _, inv in iter_inventories(data_dir):
        key = product_key(inv["supplier"], inv["product"])
        key = (remap or {}).get(key, key)
        g = grouped.setdefault(key, {"s": identity.supplier_label(inv["supplier"]), "p": inv["product"], "docs": []})
        g["docs"].append(inv)
    written = set()
    keys = sorted(grouped)
    index: dict[str, list] = defaultdict(list)
    out: dict[str, dict] = {}
    for pi, key in enumerate(keys):
        g = grouped[key]
        g["docs"].sort(key=lambda d: _version_key(d.get("version", "")), reverse=True)
        wrong = [set_aside(d, corrections or []) for d in g["docs"]]
        payload = [{"v": d.get("version", ""), "u": d["url"], "d": d.get("retrieved", ""), "x": d.get("extractors", []),
                    "c": [_listed_component(c, None if i in skip else library_names) for i, c in enumerate(d["components"])],
                    "e": d.get("evidence", "notices-file"), "fv": d.get("found_via", ""),
                    "dp": d.get("discovery_path", []), "h": d.get("sha256", ""),
                    **({"a": d["artifact"]} if d.get("artifact") else {})}
                   for d, skip in zip(g["docs"], wrong)]
        fname = key.replace("/", "__") + ".json"
        (inv_dir / fname).write_text(json.dumps(payload, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        written.add(fname)
        unique = {normalize_name(c["name"]) for d in g["docs"] for c in d["components"]}
        rows = 0
        for d in g["docs"]:
            for c in d["components"]:
                index[normalize_name(c["name"])].append([pi, d.get("version", ""), c.get("version", "")])
                rows += 1
        listed = [(d.get("version", ""), [(i, d["components"][i]["name"], d["components"][i]["version"], cves)
                                          for i, cves in libraries.match(d["components"], library_names, advisories, skip).items()])
                  for d, skip in zip(g["docs"], wrong)] if library_names and advisories else []
        out[key] = {"s": g["s"], "p": g["p"], "count": len(unique), "docs": len(g["docs"]), "rows": rows, "listed": listed}
    for old in inv_dir.glob("*.json"):
        if old.name not in written:
            old.unlink()
    names = sorted(index)
    (out_dir / "inventory_names.json").write_text(
        json.dumps({"p": keys, "n": names, "shards": INDEX_SHARDS}, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    shards: list[dict] = [{} for _ in range(INDEX_SHARDS)]
    for name in names:
        shards[name_shard(name)][name] = index[name]
    idx_dir = out_dir / "inventory_idx"
    idx_dir.mkdir(parents=True, exist_ok=True)
    for i, shard in enumerate(shards):
        (idx_dir / f"{i:02x}.json").write_text(json.dumps(shard, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    (out_dir / "inventory_index.json").unlink(missing_ok=True)   # the single 6.7 MB file this replaced
    return out


def _listed_component(c: dict, names: libraries.Names | None) -> list[str]:
    what = libraries.coordinate(c, names) if names else ""
    return [c["name"], c.get("version", ""), *([what] if what else [])]


def _advisory_details(adv: dict) -> dict:
    """The details a CVE record would give, from an incident's `advisories` entry."""
    out: dict = {"published": str(adv["published"])}
    if adv.get("title"):
        out["description"] = adv["title"]
    cvss = adv.get("cvss")
    if cvss:
        score = float(cvss["score"])
        out["cvss"] = {"score": score, "vector": cvss["vector"], "version": cvss["vector"].split("/")[0].split(":")[1],
                       "severity": "Critical" if score >= 9 else "High" if score >= 7 else "Medium" if score >= 4 else "Low"}
    return out
