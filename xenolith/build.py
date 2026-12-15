"""Merge stored assertions and the product spine into the static site's data files.

Inputs (committed, the open data dump):
  data/assertions/**/*.ndjson
  data/spine/products.ndjson

Outputs (served by GitHub Pages):
  docs/data/meta.json                build info, sources, components and counts
  docs/data/products.json            every product: name, per-component verdict, spine stats
  docs/data/components/<id>.json     every assertion about one component
"""

from __future__ import annotations

import json
import re
import shutil
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from .catalog import Catalog, normalize_name
from .model import EXPLOITATION, dedupe, product_key, read_ndjson
from .sources.notices import iter_inventories
from .sources.notices import DISTRO_CATEGORIES
from .sources import cvelist
from .versions import check as range_check
from . import bod
from . import crosswalk
from . import identity
from . import exploits as exploits_mod
from . import history as changelog
from . import scoring
from . import ssvc_tree
from . import wanted as wanted_mod
from .catalog import CATALOG

EVIDENCE_RANK = {
    "vendor-advisory": 0,
    "vendor-sbom": 1,
    "binary-scan": 2,
    "community": 3,
    "tracker": 4,
    "notices-file": 5,   # proves presence, says nothing about CVE status; never the headline if anything else exists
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


def load_assertions(data_dir: Path) -> list[dict]:
    rows: list[dict] = []
    for path in sorted((data_dir / "assertions").rglob("*.ndjson")):
        rows.extend(read_ndjson(path))
    # Re-key with the current identity rules so alias changes apply without re-ingesting.
    for a in rows:
        a["product_key"] = product_key(a["supplier"], a["product"])
    return dedupe(_collapse_csaf_duplicates(rows))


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
        prev = merged.get(key)
        merged[key] = {**sp, "key": key} if prev is None else _combine_spine(prev, sp, key)
    return list(merged.values())


def _best(assertions: list[dict]) -> dict:
    """The assertion shown as a product's headline status for one component:
    the most authoritative evidence type, newest first within that type."""
    newest_first = sorted(assertions, key=lambda a: a["updated"], reverse=True)
    return min(newest_first, key=lambda a: EVIDENCE_RANK.get(a["evidence"], 9))


# Incidents that only list KEV entries: the feed shows each of their CVEs as its own item.
BULK_INCIDENTS = ("Exploited flaws (CISA KEV)", "Earlier exploited flaws (CISA KEV)", "Exploited flaws without version data (CISA KEV)")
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
    stated: dict[tuple[str, str], set[str]] = defaultdict(set)       # (component, cve) -> products with any statement
    open_products: dict[tuple[str, str], set[str]] = defaultdict(set)
    for a in assertions:
        for cve, status in a["cves"].items():
            key = (a["component"], cve)
            stated[key].add(a["product_key"])
            if status in ("affected", "workaround"):
                open_products[key].add(a["product_key"])
            if a.get("exploitation"):
                flagged[key].append(a)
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
                  "exploitation_basis", "lev_90d", "activity", "exploit_sold"]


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
            "cwe": " ".join(w for w, _ in r.get("cwe", [])), "products_with_statement": r.get("n", 0), "products_no_fix_stated": r.get("u", 0),
            "newest_development": sc.get("dev", ""),
            "exploitation_basis": sc.get("basis", ""), "lev_90d": sc.get("lev90", ""), "activity": sc.get("act", ""),
            "exploit_sold": " ".join(f"{e['by']}:{e['d']}" for e in r.get("xs") or []),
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


def rank_threats(items: list[dict], watching: list[dict], cve_cards: dict[str, dict], today: str | None = None) -> tuple[list[dict], list[dict]]:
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
    return top, rest[:EARLIER_LIMIT]


SITE_URL = "https://benheise.github.io/Xenolith/"
LEVEL_LABELS = {
    "exploited": "Exploited in the wild",
    "attempted": "Exploit attempts seen",
    "demonstrated_preauth": "Working exploit, no login needed",
    "demonstrated_postauth": "Working exploit, login needed",
    "none": "No exploitation report",
}


def threat_summary(t: dict) -> str:
    """One plain-text paragraph for a feed reader."""
    parts = [f"{LEVEL_LABELS.get(t['level'], t['level'])}: {', '.join(t['cves'])} in {t['component']}."]
    if t.get("score"):
        parts.insert(0, f"Threat score {t['score']['t']} of 100 ({scoring.band(t['score']['t'])}).")
    if t.get("kev"):
        parts.append(f"In CISA KEV since {t['kev']}{' and used in ransomware attacks' if t.get('ransomware') else ''}.")
    if t.get("epss") is not None:
        parts.append(f"EPSS {t['epss'] * 100:.2f}%.")
    if t.get("note"):
        parts.append(t["note"])
    if t.get("flagged"):
        names = ", ".join(f["p"] if f["p"].lower().startswith(f["s"].lower()) else f"{f['s']} {f['p']}" for f in t["flagged"])
        extra = t["flagged_total"] - len(t["flagged"])
        parts.append(f"Products named: {names}{f' and {extra} more' if extra > 0 else ''}.")
    if t.get("products"):
        parts.append(f"{t['products']} products have a vendor statement, {t.get('unfixed', 0)} with no fix stated.")
    return " ".join(parts)


def build_feeds(threats: list[dict], out_dir: Path, changes: list[dict] | None = None) -> None:
    """Write the threat list as JSON Feed 1.1 (feed.json) and Atom (feed.xml).

    An item's id is fixed by its component and first CVE, and its date is the newest
    exploitation signal, so a reader shows an old flaw again when a new signal arrives.
    """
    from xml.sax.saxutils import escape, quoteattr
    stamp = lambda d: f"{d[:10]}T00:00:00Z"
    newest = max((t["date"] for t in threats if t["date"]), default=datetime.now(timezone.utc).strftime("%Y-%m-%d"))
    items = []
    for t in threats:
        url = SITE_URL + (f"#v={t['cves'][0]}" if len(t["cves"]) == 1 else f"#c={t['c']}")
        items.append({
            "id": f"tag:benheise.github.io,2026:xenolith/{t['c']}/{t['cves'][0]}",
            "url": url, "title": f"{t['title'] or t['cves'][0]} (score {t['score']['t']})" if t.get("score") else t["title"] or t["cves"][0], "content_text": threat_summary(t),
            "date_published": stamp(t.get("kev") or t["date"] or newest), "date_modified": stamp(t["date"] or newest),
            "tags": [t["level"], t["c"], *t["cves"]],
            "_xenolith": {k: t[k] for k in ("c", "component", "cves", "level", "date", "kev", "ransomware", "epss",
                                            "flagged", "flagged_total", "products", "unfixed", "cvss", "scores", "score", "cisa") if k in t},
        })
    # One entry per logged change (a KEV listing, a new CISA assessment, a deadline change ...).
    for e in (changes or []):
        items.append({
            "id": f"tag:benheise.github.io,2026:xenolith/change/{e['date']}/{e['cve']}/{e['kind']}/{abs(hash_text(e['text'])) % 10**8}",
            "url": SITE_URL + f"#v={e['cve']}", "title": f"{e['cve']}: {e['text']}",
            "content_text": f"{e['cve']} ({e.get('i', '')}): {e['text']}.",
            "date_published": stamp(e["date"]), "date_modified": stamp(e["date"]),
            "tags": ["change", e["kind"], e["cve"]],
        })
    feed = {
        "version": "https://jsonfeed.org/version/1.1",
        "title": "Xenolith: exploited flaws in shared components",
        "home_page_url": SITE_URL, "feed_url": SITE_URL + "data/feed.json",
        "description": "Flaws in widely embedded components and vendor engines with the newest sign of exploitation.",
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
  <updated>{stamp(newest)}</updated>
  <author><name>Xenolith</name></author>{entries}
</feed>
""", encoding="utf-8")


INDEX_SHARDS = 256


def hash_text(text: str) -> int:
    """A stable number for a string (Python's own hash changes between runs)."""
    import zlib
    return zlib.crc32(text.encode("utf-8"))


def name_shard(name: str) -> int:
    """FNV-1a over the UTF-8 name; the site computes the same number to find a name's shard."""
    h = 0x811C9DC5
    for b in name.encode("utf-8"):
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h % INDEX_SHARDS


def build(catalog: Catalog, data_dir: Path, out_dir: Path, *, spine_min_cves: int = 10) -> dict:
    assertions = load_assertions(data_dir)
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

    inventories = build_inventories(data_dir, out_dir, remap)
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
    product_cve_lists = write_product_cves(out_dir, products, spine_by_key)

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
    (out_dir / "products.json").write_text(json.dumps(products, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")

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

    threats, watching = build_threats(catalog, assertions, kev_cves, limit=None, all_years=True)

    # One record per watchlist CVE for the site's CVE card: EPSS, CVSS, KEV and the census's own signals.
    def _load(name: str) -> dict:
        path = data_dir / "spine" / name
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    epss = _load("epss.json")
    cve_details = _load("cve_details.json")
    cve_cards: dict[str, dict] = {}
    by_cve_products: dict[tuple[str, str], set[str]] = defaultdict(set)
    by_cve_open: dict[tuple[str, str], set[str]] = defaultdict(set)
    by_cve_level: dict[tuple[str, str], str] = {}
    by_cve_report: dict[tuple[str, str], str] = {}     # newest dated exploitation report
    history = _load("epss_history.json")
    daily = _load("epss_daily.json")
    enrich = _load("enrich.json")
    enriched = enrich.get("cves", {})
    cwe_names = enrich.get("cwe_names", {})
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for a in assertions:
        for cve, status in a["cves"].items():
            key = (a["component"], cve)
            by_cve_products[key].add(a["product_key"])
            if status in ("affected", "workaround"):
                by_cve_open[key].add(a["product_key"])
            level = a.get("exploitation")
            if level and "cisagov/kev-data" not in a["source_url"] and a["updated"][:10] <= today:
                by_cve_report[key] = max(by_cve_report.get(key, ""), a["updated"][:10])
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
                }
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
                if scoring.SHADOW:
                    card["sc2"] = scoring.score(**common, method=scoring.SHADOW)["t"]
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
    # What changed since the published cards: appended to the log, newest shown on each card.
    old_path = out_dir / "cves.json"
    published = json.loads(old_path.read_text(encoding="utf-8")) if old_path.exists() else {}
    log = changelog.update(data_dir / "history" / "changes.jsonl", published.get("cves"), cve_cards, today,
                         same_method=published.get("method") == scoring.VERSION)
    for cve, entries in changelog.per_cve(log).items():
        if cve in cve_cards:
            cve_cards[cve]["h"] = entries
    old_path.write_text(json.dumps({"epss_date": epss.get("date", ""), "method": scoring.VERSION, "cves": cve_cards}, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    _write_exports(out_dir, cve_cards)
    write_vex(out_dir, catalog, assertions, today)
    scored_items = len(threats) + len(watching)
    threats, earlier = rank_threats(threats, watching, cve_cards)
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

    recent_changes = [{**e, "i": cve_cards[e["cve"]]["i"]} for e in log[::-1] if e["cve"] in cve_cards]
    build_feeds(threats, out_dir, recent_changes[:30])

    meta = {
        "built": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "threats": threats,
        "epss_date": epss.get("date", ""),
        "earlier": earlier,
        "scoring": scoring.method(),
        "changes": recent_changes[:changelog.RECENT],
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
            "product_cve_lists": product_cve_lists,
            "spine_only_shown": spine_only,
            "components": len(catalog.components),
            "scored_items": scored_items,
            "scored_cves": len(cve_cards),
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


def write_product_cves(out_dir: Path, products: list[dict], spine_by_key: dict[str, dict]) -> int:
    """docs/data/product_cves/<shard>.json  {product_key: {c: [CVE, ...] newest first, k: {CVE: KEV date added}}}

    A product's shard is name_shard(product key), as for the inventory index, so a product page
    reads one small file."""
    shards: dict[int, dict] = defaultdict(dict)
    for p in products:
        sp = spine_by_key.get(p["k"])
        if sp and sp.get("cves"):
            shards[name_shard(p["k"])][p["k"]] = {"c": sorted(sp["cves"], key=cvelist.cve_order, reverse=True),
                                                 "k": sp.get("kev_cves") or {}}
    target = out_dir / "product_cves"
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True)
    for shard, entries in shards.items():
        (target / f"{shard:02x}.json").write_text(json.dumps(entries, separators=(",", ":"), sort_keys=True), encoding="utf-8")
    return sum(len(e) for e in shards.values())


def build_inventories(data_dir: Path, out_dir: Path, remap: dict[str, str] | None = None) -> dict[str, dict]:
    """Write per-product component lists from notices files, plus a name index for search.

    docs/data/inventory/<product_key>.json   [{v, u, d, x, c: [[name, version], ...], e, fv, dp, h, a?}], newest version first
                                             (e evidence, fv found_via, dp discovery_path, h sha256, a scanned artifact)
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
        g = grouped.setdefault(key, {"s": inv["supplier"], "p": inv["product"], "docs": []})
        g["docs"].append(inv)
    written = set()
    keys = sorted(grouped)
    index: dict[str, list] = defaultdict(list)
    out: dict[str, dict] = {}
    for pi, key in enumerate(keys):
        g = grouped[key]
        g["docs"].sort(key=lambda d: _version_key(d.get("version", "")), reverse=True)
        payload = [{"v": d.get("version", ""), "u": d["url"], "d": d.get("retrieved", ""),
                    "x": d.get("extractors", []), "c": [[c["name"], c.get("version", "")] for c in d["components"]],
                    "e": d.get("evidence", "notices-file"), "fv": d.get("found_via", ""),
                    "dp": d.get("discovery_path", []), "h": d.get("sha256", ""),
                    **({"a": d["artifact"]} if d.get("artifact") else {})}
                   for d in g["docs"]]
        fname = key.replace("/", "__") + ".json"
        (inv_dir / fname).write_text(json.dumps(payload, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        written.add(fname)
        unique = {normalize_name(c["name"]) for d in g["docs"] for c in d["components"]}
        rows = 0
        for d in g["docs"]:
            for c in d["components"]:
                index[normalize_name(c["name"])].append([pi, d.get("version", ""), c.get("version", "")])
                rows += 1
        out[key] = {"s": g["s"], "p": g["p"], "count": len(unique), "docs": len(g["docs"]), "rows": rows}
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
