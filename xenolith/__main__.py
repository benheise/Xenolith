"""Command line entry point: python -m xenolith <command>."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

import yaml

from . import build as build_mod
from . import catalog as catalog_mod
from . import export, fetch
from . import fingerprint as fingerprint_mod
from . import prepare as prepare_mod
from . import wanted as wanted_mod
from .catalog import ROOT
from .model import dedupe, read_ndjson, stamp, write_ndjson
from .sources import cisa_log4j, community, community_sbom, csaf, cvelist, iis_inventory, ncsc_markdown, notices

DATA = ROOT / "data"
DOCS_DATA = ROOT / "docs" / "data"
LIBRARY_NAMES = ROOT / "catalog" / "library_names.yaml"
SIGNAL_SOURCES = ROOT / "catalog" / "signal_sources.yaml"
KNOWN_ANSWERS = ROOT / "catalog" / "known_answers.jsonl"

TRACKERS = [
    # (source id, repo, directory name under --src, default component)
    ("ncsc-nl-php2shell", "NCSC-NL/php2shell", "php"),
    ("ncsc-nl-log4shell", "NCSC-NL/log4shell", "log4j-core"),
    ("cisa-log4j", "cisagov/log4j-affected-db", "log4j-core"),
    # Products whose vendor docs require or support IIS (CC0). Not CVE statements: see iis_inventory.
    ("iis-inventory", "malwarejake/nemesiis-vendor-watchlist", "iis"),
]


def _git(repo: Path, fmt: str) -> str:
    try:
        return subprocess.run(["git", "-C", str(repo), "log", "-1", f"--format={fmt}"],
                              capture_output=True, text=True, check=True).stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return ""


def cmd_trackers(args) -> int:
    cat = catalog_mod.load()
    src = Path(args.src)
    for source_id, repo, default_comp in TRACKERS:
        path = src / repo.replace("/", "_")
        if not path.exists():
            store = DATA / "assertions" / "trackers" / f"{source_id}.ndjson"
            rows = list(read_ndjson(store)) if store.exists() else []
            todo = [a for a in rows if not a.get("found_via")]
            for a in todo:          # keep stored statements' provenance complete without a clone
                stamp(a, "hand-listed", [f"https://github.com/{repo}"])
            if todo:
                write_ndjson(store, rows)
            print(f"- {source_id}: {path} not found, skipped" + (f" (provenance added to {len(todo)} stored statements)" if todo else ""))
            continue
        commit = _git(path, "%H") or "main"
        as_of = _git(path, "%cs") or ""
        if source_id == "cisa-log4j":
            rows, stats = cisa_log4j.ingest(path, catalog=cat, commit=commit)
        elif source_id == "iis-inventory":
            rows, stats = iis_inventory.ingest(path, catalog=cat, commit=commit, as_of=as_of)
            store = DATA / "assertions" / "trackers" / f"{source_id}.ndjson"
            why = iis_inventory.shrunk(rows, list(read_ndjson(store)))
            if why:
                print(f"::warning::{source_id} @ {commit[:10]}: {why}; keeping the stored rows until it is reviewed")
                continue
        else:
            rows, stats = ncsc_markdown.ingest(
                path, source_id=source_id, repo_url=f"https://github.com/{repo}",
                default_component=default_comp, catalog=cat, as_of=as_of, commit=commit)
        n = write_ndjson(DATA / "assertions" / "trackers" / f"{source_id}.ndjson", dedupe(rows))
        print(f"- {source_id} @ {commit[:10]} ({as_of}): {n} assertions  {json.dumps(stats)}")
    return 0


def _tell(results: list[dict]) -> int:
    """Tell the workflow which news was read and not believed, or that a source has been silent for long (`held`): it goes on without them, and ends red so
    that somebody hears of it. And whether a source didn't answer today (`unread`), which counts for a run that reads only one vendor. What had no time
    left isn't told. Returns the command's exit code: 1 when none of the sources could be read."""
    held = [news for r in results for news in r.get("held", ())]
    unread = [r for r in results if "error" in r and not r.keys() & {"held", "waits"}]
    for news in held:
        print(f"::warning::{news}")
    if output := os.environ.get("GITHUB_OUTPUT"):
        with open(output, "a", encoding="utf-8") as f:
            f.write("held=true\n" * bool(held) + "unread=true\n" * bool(unread))
    return 1 if results and all("error" in r and "waits" not in r for r in results) else 0


def _addresses(file: str | None) -> set[str] | None:
    """The lines of a file that `audit --again` has written."""
    return set(Path(file).read_text(encoding="utf-8").split()) if file else None


def cmd_csaf(args) -> int:
    cat = catalog_mod.load()
    if args.stamp_only:
        n = csaf.stamp_existing(ROOT / "catalog" / "csaf_providers.yaml", DATA)
        print(f"csaf: provenance added to {n} stored statements")
        return 0
    if args.accept and not args.only:
        print("csaf: --accept needs --only: somebody has looked at the news of one source")
        return 2
    results = csaf.crawl(ROOT / "catalog" / "csaf_providers.yaml", catalog=cat, data_dir=DATA,
                         only=args.only, max_fetch=args.max_fetch, minutes=args.minutes, discover=not args.no_discover, full=args.full, accept=args.accept, again=_addresses(args.again))
    failed = [r for r in results if "error" in r]
    print(f"{len(results) - len(failed)} providers crawled, {len(failed)} not read")
    for r in failed:
        if "held" not in r:
            print(f"::warning::CSAF provider {r['provider']} was not read ({r['error']}); its stored statements are kept")
    return _tell(results)


def cmd_statements(args) -> int:
    """Read vendors' affected / fixed / not affected statements for every CVE into data/statements/."""
    from .statements import feeds
    config = ROOT / "catalog" / "statement_feeds.yaml"
    known = {f["id"] for f in feeds.load_config(config)}
    if args.only and set(args.only) - known:
        print(f"statements: no feed called {', '.join(sorted(set(args.only) - known))}; there are {', '.join(sorted(known))}")
        return 2
    if args.accept and not (args.only and (args.provider or "vendors" not in args.only)):
        print("statements: --accept needs --only, and for the vendors' advisories --provider: somebody has looked at the news of one source")
        return 2
    results = feeds.run(config, ROOT / "catalog" / "csaf_providers.yaml", DATA, tracked=set(catalog_mod.load().cve_ids),
                        only=args.only, vendor=args.provider, full=args.full, accept=args.accept, max_fetch=args.max_fetch, local=Path(args.file) if args.file else None, minutes=args.minutes, again=_addresses(args.again))
    failed = [r for r in results if "error" in r]
    for r in failed:
        if "held" not in r:
            print(f"::warning::statement feed {r['feed']} not read; its stored statements are kept ({r['error']})")
    print(f"statements: {len(results) - len(failed)} of {len(results)} feeds read")
    return _tell(results)


def cmd_libraries(args) -> int:
    """Read OSV.dev's advisories for the packages that component lists name into data/libraries/."""
    from . import libraries
    counts = libraries.refresh(DATA, args.only or libraries.ECOSYSTEMS, Path(args.osv_dir) if args.osv_dir else None)
    print(f"libraries: {sum(counts.values())} package advisories with a CVE, from {len(counts)} ecosystems")
    return 0 if counts else 1


def cmd_signals(args) -> int:
    """Read who uses a CVE and which detection rules name it into data/signals/."""
    from datetime import datetime, timezone
    from . import signals
    counts, kept = signals.refresh(SIGNAL_SOURCES, DATA, datetime.now(timezone.utc).strftime("%Y-%m-%d"), only=args.only)
    print(f"signals: {len(signals.load(SIGNAL_SOURCES, DATA))} CVEs in {len(signals.load_config(SIGNAL_SOURCES))} indexes, {len(counts)} read now")
    return 1 if kept and not counts else 0


def cmd_notices(args) -> int:
    cat = catalog_mod.load()
    if not args.match_only:
        stats = notices.crawl(ROOT / "catalog" / "notices.yaml", data_dir=DATA, max_fetch=args.max_fetch,
                              refresh_days=args.refresh_days, only=args.only, discover_docs=not args.no_discover)
        print(f"notices crawl: {json.dumps(stats)}")
    else:
        notices.stamp_inventories(ROOT / "catalog" / "notices.yaml", DATA)   # offline, from the catalog
    rows, stats = notices.assertions(cat, DATA, notices.load_corrections(ROOT / "catalog" / "notices.yaml"))
    n = write_ndjson(DATA / "assertions" / "notices.ndjson", dedupe(rows))
    print(f"notices: {n} assertions from {stats['inventories']} inventories ({stats['components']} components); "
          f"{stats['set_aside']} listed entries set aside by corrections"
          + (f", {stats['corrections_unused']} correction(s) matched nothing" if stats["corrections_unused"] else ""))
    return 0


def cmd_provenance(args) -> int:
    """Report how each record reached the census, and the sources missing a discovery URL."""
    from collections import Counter
    by_source: dict[str, Counter] = {}
    missing_path: Counter = Counter()
    for f in sorted((DATA / "assertions").rglob("*.ndjson")):
        for a in read_ndjson(f):
            by_source.setdefault(a["source"], Counter())[a.get("found_via") or "(none)"] += 1
            if not a.get("discovery_path"):
                missing_path[a["source"]] += 1
    for src, c in sorted(by_source.items()):
        print(f"{src:20} " + ", ".join(f"{k} {v}" for k, v in sorted(c.items()))
              + (f"  | {missing_path[src]} without a discovery path" if missing_path[src] else ""))
    reg = yaml.safe_load((ROOT / "catalog" / "notices.yaml").read_text(encoding="utf-8")) or {}
    gaps = [d for d in reg.get("documents") or [] if not d.get("found_at")]
    print(f"hand-listed notices documents without found_at: {len(gaps)}")
    for d in gaps:
        print(f"  {d['supplier']} | {d['product']} {d.get('version') or ''} | {d['url']}")
    sboms, _ = community_sbom.load_all(ROOT)
    no_src = [s for s in sboms if s["evidence"] == "binary-scan" and len(s.get("discovery_path", [])) < 2]
    print(f"community scans without a download URL: {len(no_src)}")
    for s in no_src:
        print(f"  {s['supplier']} | {s['product']} {s['version']} | {s['submission']}")
    # The scanner's corpus moved to benheise/xenolith-scanner, whose tests check its found_at.
    return 1 if args.strict and (gaps or no_src) else 0


def cmd_community(args) -> int:
    """Validate (and unless --check, ingest) community/assertions.csv and community/sboms/; validate catalog/wanted.yaml."""
    cat = catalog_mod.load()
    rows, errors = community.load(ROOT / "community" / "assertions.csv", cat)
    sboms, sbom_errors = community_sbom.load_all(ROOT)
    errors += sbom_errors
    errors += wanted_mod.validate(wanted_mod.load(ROOT / "catalog" / "wanted.yaml"), set(cat.components))
    errors += wanted_mod.validate_queue(wanted_mod.load(ROOT / "catalog" / "research_queue.yaml"))
    from . import candidates as candidates_mod
    errors += candidates_mod.validate(candidates_mod.load(ROOT / "catalog" / "candidates.yaml"), set(cat.entered))
    from . import exploits as exploits_mod
    errors += exploits_mod.validate(exploits_mod.load(ROOT / "catalog" / "exploits.yaml"), set(cat.cve_to_component))
    for e in errors:
        print(f"::error::{e}")
    if errors:
        print(f"{len(errors)} problem(s) found; see CONTRIBUTING.md for the required formats")
        return 1
    if not args.check:
        write_ndjson(DATA / "assertions" / "community.ndjson", dedupe(rows))
        community_sbom.write_inventories(sboms, DATA)
        nrows, _ = notices.assertions(cat, DATA, notices.load_corrections(ROOT / "catalog" / "notices.yaml"))
        write_ndjson(DATA / "assertions" / "notices.ndjson", dedupe(nrows))
    print(f"community: {len(rows)} valid rows, {len(sboms)} valid SBOM file(s)")
    return 0


def cmd_audit(args) -> int:
    """Compare what the census says with what somebody read in the advisories themselves (see audit.py). Exits 1 when a statement turned around."""
    import random
    import tempfile
    from datetime import date
    from . import audit
    from .statements import feeds as feeds_mod
    known, today = audit.load(KNOWN_ANSWERS), date.today().isoformat()
    if args.again:
        _, differ, _ = audit.disagreements(audit.Census(DATA), feeds_mod.load_config(ROOT / "catalog" / "statement_feeds.yaml"))
        addresses = sorted({where for d in differ if (where := d.split(" ", 1)[0]).startswith("http")})
        Path(args.again).write_text("".join(f"{a}\n" for a in addresses), encoding="utf-8")
        print(f"{len(addresses)} advisories are to be read again")
        return 0
    if args.sample and not args.site:
        exploited = set(json.loads((DATA / "spine" / "kev_watchlist.json").read_text(encoding="utf-8"))["cves"])
        sheet = audit.sample(audit.Census(DATA), known, args.sample, args.seed, exploited=exploited, today=today, hand=ROOT / audit.BY_HAND,
                             configs=feeds_mod.load_config(ROOT / "catalog" / "statement_feeds.yaml"))
        output = Path(args.output or "worksheet.jsonl")
        output.write_text("".join(json.dumps(item, ensure_ascii=False) + "\n" for item in sheet), encoding="utf-8")
        print(f"{len(sheet)} statements to read are in {output}. Fill in should_say, quote and note, then run: audit --record {output} --by \"...\"")
        return 0
    if args.record:
        sheet = [json.loads(line) for line in Path(args.record).read_text(encoding="utf-8").splitlines() if line.strip()]
        known, went = audit.record(sheet, known, by=args.by, day=today)
        if not (errors := audit.problems(known)):
            audit.save(KNOWN_ANSWERS, known)
            with (DATA / "history" / "reviews.jsonl").open("a", encoding="utf-8") as f:
                f.write(json.dumps(went) + "\n")
            print(f"{went['read']} statements read, {went['wrong']} of them wrong; at random {went['random']}, {went['random_wrong']} of them wrong")
    elif args.against:
        git = lambda *command: subprocess.run(["git", "-C", str(ROOT), *command], capture_output=True, check=True).stdout
        if not git("ls-tree", args.against, "data/statements"):
            print(f"{args.against} has no statements to compare with")
            return 0
        census, listed, errors = audit.Census(DATA), [], []
        with tempfile.TemporaryDirectory(prefix="xenolith-") as folder:
            subprocess.run(["tar", "-x", "-C", folder], input=git("archive", args.against, "data/statements", "catalog"), check=True)
            before = audit.Census(Path(folder) / "data")
            for feed in sorted(set(before.feeds) & set(census.feeds)):
                undated = audit.undated(census, feed)
                if turned := audit.turned(before.data_dir, DATA, feed):
                    print(f"{feed}: {sum(map(len, turned.values()))} statements turned around since {args.against}, "
                          + ("and the feed doesn't say whether its source changed" if undated else "of sources that did not change"))
                for (old, new), those in sorted(turned.items(), key=lambda kv: -len(kv[1])):
                    print(f"  {len(those):>6}  {old} -> {new}, e.g. {those[0]}")
                    listed += [f"{old} -> {new}\t{that}" for that in those]
                if undated:                               # `audit` takes a turned answer of such a feed for news
                    asked = [a for a in known if a.get("feed") == feed]
                    then = {(f.cve, f.product) for f in audit.compare(asked, before)[1]}
                    errors += [str(f) for f in audit.compare(asked, census)[1] if (f.cve, f.product) not in then]
            moved = audit.moved_answers(audit.load(Path(folder) / "catalog" / KNOWN_ANSWERS.name), known)
        print(f"{moved.total()} known answers are gone or say something else than at {args.against}")
        for (old, new, where), n in moved.most_common(20):
            print(f"  {n:>6}  {old} -> {new}, {where}")
        if args.output:
            Path(args.output).write_text("".join(f"{line}\n" for line in listed), encoding="utf-8")
            print(f"every statement that turned around is in {args.output}")
    elif args.site:
        if args.site.startswith("http"):
            if not audit.wait_for(args.site, json.loads((DOCS_DATA / "meta.json").read_text(encoding="utf-8"))["built"]):
                return 1
            known = random.Random(today).sample(known, min(len(known), args.sample or 40))        # each is a file or two to ask for
        live, feeds = args.site.startswith("http"), feeds_mod.load_config(ROOT / "catalog" / "statement_feeds.yaml")
        copies = {f["id"] for f in feeds if f.get("republished")}
        shown = audit.published(known, audit.Census(DATA), audit.reader(args.site), lists=not live, copies=copies)
        listed = yaml.safe_load((ROOT / "catalog" / "csaf_providers.yaml").read_text(encoding="utf-8"))["providers"]
        errors = shown.errors(copies | {p["name"] for p in listed if p.get("republished")})
        print(f"{args.site}: shows {shown.right} of the known answers; {len(shown.missing)} are not on it, {len(shown.wrong)} are not what the census has")
        if shown.lost:                                    # a file that GitHub didn't hand out is no wrong statement
            print(*(f"::warning::{name}" for name in shown.lost[:5]), sep="\n")
            errors += [f"{len(shown.lost)} of the site's files could not be read"] if not live or len(shown.lost) > 5 else []
    else:
        census, errors = audit.Census(DATA), audit.problems(known)
        right, found = audit.compare(known, census) if not errors else (0, [])
        errors += [str(f) for f in found if f.same]
        print(f"known answers: the census still gives {right} of {right + len(found)}, about {len({a.get('file') or a.get('feed') for a in known})} advisories and feeds")
        if news := [str(f) for f in found if not f.same]:
            print(f"  {len(news)} changed with their advisory and are to be read again (`audit --sample`):", *news[:20], sep="\n    ")
        agree, differ, skipped = audit.disagreements(census, feeds_mod.load_config(ROOT / "catalog" / "statement_feeds.yaml"))
        errors += differ
        print(f"two readings of the same advisory: {agree} statements agree, {len(differ)} don't; {', '.join(f'{n} {why}' for why, n in skipped.most_common())}")
        doubted = census.store("vendors").disputed
        errors += [] if doubted else ["data/statements/vendors/disputed.jsonl is empty: the second reader has never found nothing"]
        disputed = {d["where"] for d in audit.disputes(census, known)}
        print(f"second reader: doubts a \"fixed\" in {len(doubted)} advisories; {len(disputed)} of them have not been read by anybody")
        if args.follow and not errors and (moved := audit.follow(known, census)):
            audit.save(KNOWN_ANSWERS, known)
            print(f"{moved} known answers stand in a newer version of their advisory, too")
    for e in errors[:50]:
        print(f"::error::{e}")
    if errors:
        print(f"{len(errors)} statement(s) to look at; see \"Does it say what the vendor says?\" in CONTRIBUTING.md")
    return 1 if errors else 0


def cmd_bar(args) -> int:
    """Report watchlist entries outside the written entry rule. Changes nothing, fails nothing."""
    from . import bar
    spine = DATA / "spine"
    details = json.loads((spine / "cve_details.json").read_text(encoding="utf-8")) if (spine / "cve_details.json").exists() else {}
    kev = json.loads((spine / "kev_watchlist.json").read_text(encoding="utf-8"))["cves"] if (spine / "kev_watchlist.json").exists() else {}
    from .build import load_assertions
    exploited = {c for a in load_assertions(DATA) if a.get("exploitation") == "exploited" for c in a["cves"]}
    out = bar.outside(catalog_mod.load(), details, kev, exploited)
    print("Components with no flaw that is exploited, or high or critical with a network vector in its record:")
    for c in out["components"]:
        flaws = ", ".join(f"{r['cve']} ({'no CVSS' if r['score'] is None else r['score']}{', AV:' + r['av'] if r['av'] else ''})" for r in c["cves"])
        print(f"  {c['id']}: {flaws}")
    if not out["components"]:
        print("  none")
    print(f"CVEs whose record has no CVSS score (scored as 5.0): {len(out['no_cvss'])}")
    for cve in out["no_cvss"]:
        print(f"  {cve}")
    return 0


def _fill_kev(kev: list[dict]) -> tuple[int, int]:
    """Give every KEV entry the watchlist leaves out a place in catalog/kev_rest.yaml, and CISA's word on it a row."""
    from . import kev_fill
    cat = catalog_mod.load()
    own = {cid: c for cid, c in cat.components.items() if not c.fill}
    planned = kev_fill.plan(kev, cat.entered, own)
    (ROOT / "catalog" / "kev_rest.yaml").write_text(kev_fill.dump(planned), encoding="utf-8")
    cat = catalog_mod.load()
    write_ndjson(DATA / "assertions" / "trackers" / "cisa-kev.ndjson", dedupe(kev_fill.assertions(kev, cat.filled)))
    return len(cat.filled), len(planned["components"])


def _write_watchlist_kev(kev: list[dict]) -> int:
    tracked = set(catalog_mod.load().cve_ids)
    found = cvelist.watchlist_kev(kev, tracked)
    path = DATA / "spine" / "kev_watchlist.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"tracked": len(tracked), "cves": found}, indent=1) + "\n", encoding="utf-8")
    return len(found)


def kev_coverage(kev: list[dict], *, tracked: set[str] | None = None, products: dict | None = None,
                 candidates: dict[str, tuple[str, str]] | None = None, recent_days: int = 180,
                 today: str | None = None) -> dict:
    """How much of CISA KEV the census covers, three ways: the CVE is on the watchlist, the
    product is in the registry, the product has composition data (statements or a notices
    inventory). The watchlist tracks shared components, so the first number is small by design.

    Untracked entries are grouped by product identity, so KEV's own spellings of one product
    ("WordPress | Core" and "WordPress | WordPress Core") count together. The recent list ranks
    the products with untracked entries added in the last `recent_days`: an all-time ranking
    buries a server with four new exploited flaws this year under Windows and Flash."""
    from collections import Counter, defaultdict
    from datetime import date, timedelta
    from .identity import product_key
    if tracked is None:
        tracked = set(catalog_mod.load().reviewed)
    if products is None:
        products = {p["k"]: p for p in json.loads((DOCS_DATA / "products.json").read_text(encoding="utf-8"))} \
            if (DOCS_DATA / "products.json").exists() else {}
    candidates = candidates or {}
    cutoff = (date.fromisoformat(today) if today else date.today()) - timedelta(days=recent_days)
    pairs = Counter((r.get("vendorProject", ""), r.get("product", "")) for r in kev)
    in_registry = with_data = 0
    missing: list[tuple[str, str, int]] = []
    for (vendor, product), count in pairs.items():
        p = products.get(product_key(vendor, product))
        if p:
            in_registry += 1
            if p.get("n") or p.get("inv"):
                with_data += 1
        else:
            missing.append((vendor, product, count))
    groups: dict[str, dict] = defaultdict(lambda: {"labels": Counter(), "all": 0, "recent": []})
    for r in kev:
        cve = (r.get("cveID") or "").upper()
        if cve in tracked:
            continue
        vendor, product = " ".join(r.get("vendorProject", "").split()), " ".join(r.get("product", "").split())
        g = groups[product_key(vendor, product)]
        g["labels"][f"{vendor} | {product}"] += 1
        g["all"] += 1
        added = r.get("dateAdded") or ""
        if added and added >= cutoff.isoformat():
            g["recent"].append({"cve": cve, "added": added, "candidate": candidates.get(cve)})

    def label(g: dict) -> str:
        return " / ".join(lbl for lbl, _ in g["labels"].most_common())

    # KEV files some flaws under another product name than the watchlist's ("Apple | iOS" for a
    # WebKit bug, "OSGeo | JAI-EXT" for GeoServer), so product grouping never surfaces them.
    import re
    cat = catalog_mod.load()
    watched: dict[str, str] = {}
    for comp in cat.components.values():
        for n in [comp.name, *comp.aliases]:
            n = re.sub(r"\s*\(.*?\)", "", n).strip().lower()
            if len(n) >= 5:
                watched[n] = comp.id
    named = []
    for r in kev:
        cve = (r.get("cveID") or "").upper()
        if cve in tracked:
            continue
        text = f"{r.get('vendorProject', '')} {r.get('product', '')} {r.get('vulnerabilityName', '')}".lower()
        hit = next((cid for n, cid in watched.items() if re.search(rf"(?<![a-z0-9]){re.escape(n)}(?![a-z0-9])", text)), None)
        if hit:
            named.append({"component": hit, "cve": cve, "added": r.get("dateAdded", ""), "name": r.get("vulnerabilityName", ""),
                          "candidate": candidates.get(cve)})
    top = sorted(groups.values(), key=lambda g: (-g["all"], label(g)))[:40]
    recent = sorted((g for g in groups.values() if g["recent"]),
                    key=lambda g: (-len(g["recent"]), -int(max(e["added"] for e in g["recent"]).replace("-", "")), label(g)))
    return {
        "kev_cves": len(kev), "tracked_cves": sum(1 for r in kev if (r.get("cveID") or "").upper() in tracked),
        "kev_products": len(pairs), "products_in_registry": in_registry, "products_with_composition_data": with_data,
        "products_missing": sorted(missing, key=lambda m: -m[2])[:25],
        "top_untracked": [(label(g), g["all"]) for g in top],
        "recent_days": recent_days,
        "named_watched": sorted(named, key=lambda e: (e["component"], e["cve"])),
        "recent_untracked": [{"product": label(g), "entries": sorted(g["recent"], key=lambda e: e["added"], reverse=True)}
                             for g in recent],
    }


def _kev_new(args) -> int:
    """List the KEV entries that the published site lacks. It asks the site and not the checkout: a refresh whose publish failed has
    committed the entry, and nobody can read it yet."""
    from .build import SITE_URL
    try:
        kev = cvelist.load_kev(Path(args.kev) if args.kev else None)
    except (OSError, RuntimeError) as e:
        print(f"::warning::CISA KEV could not be read: {e}")
        kev = []
    try:
        cards = json.loads(Path(args.site).read_text(encoding="utf-8") if args.site else fetch.get_text(SITE_URL + "data/cves.json", timeout=120))["cves"]
        held = {cve for cve, card in cards.items() if card.get("k")}
        if len(held) < 1000:
            raise ValueError(f"only {len(held)} KEV entries in it")
    except Exception as e:      # the site is down or half there: the stored data is the next best answer
        print(f"::warning::the published site could not be read ({e}); comparing with the stored data")
        held = set(json.loads((DATA / "spine" / "kev_watchlist.json").read_text(encoding="utf-8"))["cves"])
    new = sorted((r for r in kev if r["cveID"] not in held), key=lambda r: r["dateAdded"], reverse=True) if len(kev) >= 1000 else []      # a truncated download proves nothing
    print(f"kev: {len(new)} of CISA KEV's {len(kev)} entries are not on the site yet")
    for r in new:
        print(f"  {r['cveID']} ({r['dateAdded']}) {r['vendorProject']} {r['product']}: {r['vulnerabilityName']}")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
            f.write(f"new={' '.join(r['cveID'] for r in new)}\n")
    return 0


def cmd_kev(args) -> int:
    """Check every watchlist CVE against CISA KEV (a small daily fetch, unlike the full spine)."""
    if args.new:
        return _kev_new(args)
    kev = cvelist.load_kev(Path(args.kev) if args.kev else None)
    if args.coverage:
        from . import candidates as candidates_mod
        cands = candidates_mod.cve_status(candidates_mod.load(ROOT / "catalog" / "candidates.yaml"))
        c = kev_coverage(kev, candidates=cands, recent_days=args.recent)
        pct = lambda a, b: f"{a} of {b} ({100 * a / b:.1f}%)" if b else "0"
        print(f"KEV CVEs on the watchlist:           {pct(c['tracked_cves'], c['kev_cves'])}")
        print(f"KEV products in the registry:        {pct(c['products_in_registry'], c['kev_products'])}")
        print(f"KEV products with composition data:  {pct(c['products_with_composition_data'], c['kev_products'])}")
        print("Largest KEV products not on the watchlist (entries):")
        for product, count in c["top_untracked"]:
            print(f"  {count:4d}  {product}")
        print(f"KEV products with entries added in the last {c['recent_days']} days that are not on the watchlist:")
        print("  (a product here with several entries may be a shared component or open-source server to add;")
        print("   [candidate: status] marks a CVE already in catalog/candidates.yaml)")
        mark = lambda e: f"  [candidate {e['candidate'][0]}: {e['candidate'][1]}]" if e["candidate"] else ""
        for g in c["recent_untracked"]:
            if len(g["entries"]) == 1:
                e = g["entries"][0]
                print(f"     1  {g['product']}  ({e['added']} {e['cve']}){mark(e)}")
                continue
            print(f"  {len(g['entries']):4d}  {g['product']}")
            for e in g["entries"]:
                print(f"          {e['added']}  {e['cve']}{mark(e)}")
        print("KEV entries that name a watched component and are not on the watchlist (any age):")
        for e in c["named_watched"]:
            print(f"  {e['component']}: {e['cve']} ({e['added']}) {e['name']}{mark(e)}")
        if not c["named_watched"]:
            print("  none")
        return 0
    if args.fill:
        if len(kev) < 1000:            # never empty the file on a truncated download
            print(f"kev: only {len(kev)} entries read; catalog/kev_rest.yaml kept as it is")
            return 1
        flaws, entries = _fill_kev(kev)
        print(f"kev: {flaws} flaws outside the watchlist's rules in catalog/kev_rest.yaml, {entries} entries of their own")
    n = _write_watchlist_kev(kev)
    print(f"kev: {n} of CISA KEV's {len(kev)} flaws are in the census")
    return 0


def cmd_security_pages(args) -> int:
    """The advisory pages the daily watch reads for components OSV doesn't cover, one line per page."""
    from .advisories import security_pages
    pages = security_pages(catalog_mod.load().components.values())
    for url, ids in sorted(pages.items(), key=lambda kv: kv[1][0]):
        note = "  (github.com: read with the web-fetch tool)" if url.startswith("https://github.com/") else ""
        print(f"{', '.join(ids)}: {url}{note}")
    print(f"security-pages: {len(pages)} pages for {sum(len(v) for v in pages.values())} components")
    return 0


def cmd_candidates(args) -> int:
    """Which candidates the daily watch searches today (ACTIVE_DAYS after their last change)."""
    from datetime import date
    from . import candidates as candidates_mod
    cfg = candidates_mod.load(ROOT / "catalog" / "candidates.yaml")
    groups = candidates_mod.triage(cfg, date.today(), args.days)
    labels = {"active": f"search for exploitation (waiting for a CVE, or changed in the last {args.days} days)",
              "ben": "for Ben (follow-up, needs-decision)",
              "dormant": "dormant: KEV, the advisory check and leads only",
              "out": "out of scope: only when a lead touches them"}
    for key in ("active", "ben", "dormant", "out"):
        entries = groups[key]
        print(f"{labels[key]}: {len(entries)}")
        if key in ("active", "ben") or args.all:
            for c in entries:
                n = len(c.get("cves") or [])
                print(f"  {c['id']}  [{c['status']}, {candidates_mod.last_change(c)}, "
                      f"{n} CVE{'' if n == 1 else 's'}] {c.get('component', '')}")
    return 0


def cmd_advisories(args) -> int:
    """List new flaws in watchlist components that are neither on the watchlist nor candidates: OSV
    advisories for components in package ecosystems, CVE records for the rest (cve_watch.py)."""
    from . import advisories as advisories_mod
    from . import candidates as candidates_mod
    cands = candidates_mod.cve_status(candidates_mod.load(ROOT / "catalog" / "candidates.yaml"))
    found, errors, checked = advisories_mod.run(catalog_mod.load(), cands, args.days, args.min_severity,
                                                args.all, args.unrated)
    window = f"published in the last {args.days} days" if args.days > 0 else "of any date"
    print(f"advisories: {checked} watchlist packages checked on OSV; {args.min_severity.lower()} or worse, {window}")
    for e in errors:
        print(f"  could not read {e}")
    if not found:
        print("  nothing new: every advisory found is on the watchlist" + ("" if args.all else " or in candidates.yaml"))
    for g in found:
        cves = ", ".join(g["cves"]) or "no CVE yet"
        mark = f"  [candidate {g['candidate'][0]}: {g['candidate'][1]}]" if g["candidate"] else ""
        print(f"  {g['severity']:<8} {g['published']}  {g['component']}: {g['id']} ({cves}) {g['summary']}{mark}")
    osv_failed = bool(errors and checked and len(errors) == checked)
    if args.no_cvelist:
        return 2 if osv_failed else 0
    # Components OSV can't answer for (generic or GitHub purls): the CVE list itself, by vendor and product.
    from . import cve_watch
    cfound, cerrors, ccomps, nrecords, nvector = cve_watch.run(catalog_mod.load(), cands, args.days,
                                                               args.min_severity, args.all, args.unrated,
                                                               args.any_vector)
    days = min(args.days if args.days > 0 else cve_watch.MAX_DAYS, cve_watch.MAX_DAYS)
    print(f"advisories: {ccomps} watchlist components (no package purl, or with cve_products) checked against the CVE list "
          f"({nrecords} records published in the last {days} days); {args.min_severity.lower()} or worse"
          + ("" if args.any_vector else ", network attack vector"))
    for e in cerrors:
        print(f"  {e}")
    if nvector:
        print(f"  {nvector} more with a local, adjacent or physical attack vector left out (--any-vector lists them)")
    if not cfound:
        print("  nothing new: every record found is on the watchlist" + ("" if args.all else " or in candidates.yaml"))
    for g in cfound:
        if g["score"] is not None:
            rating = f"{g['score']:.1f} AV:{g['av'] or '?'} ({g['source']})"
        elif g["source"] == "text":
            rating = "no CVSS score: the CNA's rating"
        else:
            rating = "no rating"
        mark = f"  [candidate {g['candidate'][0]}: {g['candidate'][1]}]" if g["candidate"] else ""
        print(f"  {g['severity']:<8} {g['published']}  {g['component']}: {g['id']} [{rating}] {g['summary']}{mark}")
    cvelist_failed = nrecords == 0 and any("delta log" in e for e in cerrors)
    return 2 if osv_failed or cvelist_failed else 0


def cmd_notable(args) -> int:
    """List notable new CVEs from the security news, CIRCL's most-sighted list and the CVE list's
    critical no-login records that are neither on the watchlist nor candidates. Leads only."""
    from . import candidates as candidates_mod
    from . import notable
    cands = candidates_mod.cve_status(candidates_mod.load(ROOT / "catalog" / "candidates.yaml"))
    leads, errors, n = notable.run(set(catalog_mod.load().reviewed), cands, args.days)
    print(f"notable: {n['articles']} news articles, {n['sighted']} most-sighted CVEs and {n['records']} CVE records "
          f"from the last {args.days} days; leads only, not evidence of exploitation")
    for e in errors:
        print(f"  could not read {e}")
    groups = (("in the news", [x for x in leads if x["news"]]),
              ("often sighted (CIRCL)", [x for x in leads if not x["news"] and x["sightings"]]),
              ("rated 9.0 or higher, no login or user action", [x for x in leads if not x["news"] and not x["sightings"]]))
    for title, rows in groups:
        print(f"{title}: {len(rows)}")
        for x in rows:
            score = "no score" if x["score"] is None else f"{x['score']:.1f}"
            seen = f", {x['sightings']} sightings" if x["sightings"] else ""
            print(f"  {x['id']} {x['published']} [{score}, CISA: {x['ssvc'] or 'not assessed'}{seen}] "
                  f"{x['product']}: {x['summary']}")
            for source in x["news"]:
                print(f"      {source}")
    return 0 if n["articles"] or n["sighted"] or n["records"] else 2


def cmd_tea(args) -> int:
    """Show what a vendor's Transparency Exchange API server offers (sources/tea.py). It changes nothing."""
    from .fetch import FetchError
    from .sources import tea
    try:
        tea.show(args.what)
    except FetchError as e:
        print(f"tea: {e}")
        return 1
    return 0


def cmd_sweep(args) -> int:
    """List older flaws with a public exploit that are neither on the watchlist nor candidates (sweep.py). Leads only."""
    from datetime import date, timedelta
    from . import candidates as candidates_mod
    from . import sweep
    from .build import load_assertions
    path = DATA / "spine" / "lookup.json"
    lookup = json.loads(path.read_text(encoding="utf-8"))["cves"] if path.exists() else {}
    if not lookup:
        print("sweep: data/spine/lookup.json is empty; run enrich first")
        return 2
    cands = candidates_mod.cve_status(candidates_mod.load(ROOT / "catalog" / "candidates.yaml"))
    since = args.since or (date.today() - timedelta(days=365)).isoformat()
    leads, unread, n = sweep.run(catalog_mod.load(), cands, lookup, DATA, since)
    print(f"sweep: {n} CVE records read, published since {since} with a public exploit, automatable with total impact; leads only")
    if unread:
        print(f"  could not read {len(unread)}: {' '.join(unread[:20])}")
    for title, rows in (("in a product on the watchlist", [x for x in leads if x["component"]]),
                        ("in other products", [x for x in leads if not x["component"]])):
        print(f"{title}: {len(rows)}")
        if not args.all and rows and not rows[0]["component"]:
            print("  (--all lists them)")
            continue
        for x in rows:
            where = f"{x['component']}: " if x["component"] else ""
            print(f"  {x['id']} {x['published']} [{x['score']:.1f}, {'+'.join(x['armed'])}] {where}{x['product']}: {x['summary']}")
    # VulnCheck's word counts as exploitation by itself (CONTRIBUTING.md), so these are leads whatever tools are public.
    called = sweep.called(catalog_mod.load(), cands, DATA, {c for r in load_assertions(DATA) if r.get("exploitation") == "exploited" for c in r["cves"]})
    show = called if args.all else [x for x in called if x["component"] or x["published"] >= (date.today() - timedelta(days=14)).isoformat()]
    print(f"called exploited in VulnCheck's own CVE records, rated 7.0 or higher, not in CISA KEV: {len(called)}"
          + (f"; {len(show)} in a listed product or published in the last 14 days (--all lists them)" if len(show) < len(called) else ""))
    for x in show:
        where = f"{x['component']}: " if x["component"] else ""
        print(f"  {x['cve']} {x['published']} [{x['score']}{', seen ' + x['seen'] if x['seen'] else ''}] {where}{x['vendor']} {x['product']}")
    return 2 if unread and not n else 0


def cmd_triage(args) -> int:
    """Go through the watchlist's rules for named CVEs, the newest records, or every CVE (triage.py). Answers are proposals: nothing in catalog/ changes."""
    import gzip
    from collections import Counter
    from datetime import date, datetime, timedelta, timezone
    from . import candidates as candidates_mod
    from . import cve_watch, notable, triage
    from .build import load_assertions
    now = datetime.now(timezone.utc)
    today = now.date().isoformat()
    folder, log = DATA / "triage", DATA / "history" / "triage_checks.jsonl"
    checks = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []
    if args.record:
        cve, found, why = args.record
        if not catalog_mod.is_cve(cve) or found not in ("right", "wrong") or not why.strip():
            print('triage: --record needs a CVE, "right" or "wrong", and the reason')
            return 2
        said = args.answer or ""
        if said not in triage.ANSWERS:
            print(f"triage: --record needs --answer, what the program had said: {', '.join(triage.ANSWERS)}")
            return 2
        log.parent.mkdir(parents=True, exist_ok=True)
        with open(log, "a", encoding="utf-8") as f:
            f.write(json.dumps({"day": today, "cve": cve.upper(), "answer": said, "found": found, "why": " ".join(why.split())}, ensure_ascii=False) + "\n")
        return 0
    lookup_file = DATA / "spine" / "lookup.json"
    lookup = json.loads(lookup_file.read_text(encoding="utf-8"))["cves"] if lookup_file.exists() else {}
    if not lookup:
        print("triage: data/spine/lookup.json is empty; run enrich first")
        return 2
    if args.notes:
        known, pages = triage.fetch_notes(DATA, today)
        if not pages or not known:
            print("::warning::triage: VulnCheck's weekly notes couldn't be read; going on with the stored ones")
        print(f"triage: {pages} of VulnCheck's weekly notes read; {len(known)} CVEs known from them")
    cat = catalog_mod.load()
    cands = candidates_mod.cve_status(candidates_mod.load(ROOT / "catalog" / "candidates.yaml"))
    # The hand-made statements count as evidence, except where the program is measured against the people who made them.
    stated = {} if args.check else triage.levels(load_assertions(DATA))
    judge = triage.Judge(cat, triage.Scope.load(ROOT / "catalog" / "scope.yaml"), lookup, DATA, today, stated)
    show = lambda r: print(triage.clean(f"{r['cve']} {r['published']} [{r['score'] if r['score'] is not None else 'no score'}{', threat ' + str(r['threat']) if r.get('threat') is not None else ''}] "
                           f"{r['answer']}: {r['rule']}{' (' + r['evidence'] + ')' if r['evidence'] else ''} | {r['component'] or '-'} | {r['vendor']} / {r['product']}: {r['title']}"))
    missing: list[str] = []
    if args.cves:                                          # every CVE, from the CVE Program's archive
        rows, bad = triage.every(Path(args.cves), judge)
        size = triage.inputs(judge, rows)
        before = {}
        if (folder / "summary.json").exists():
            try:
                before = json.loads((folder / "summary.json").read_text(encoding="utf-8"))["inputs"]
            except (ValueError, KeyError):
                print("::warning::triage: data/triage/summary.json can't be read, so nothing is compared with the last run")
        less = triage.shrunk(size, before)
        if old := triage.stale(rows, today):
            less.append(f"the newest record is of {old}")
        if bad:
            print(f"::warning::triage: {len(bad)} records couldn't be read: {', '.join(bad[:20])}")
        if (less or len(bad) > 100) and not args.shrunk:
            print(f"::error::triage: a source is smaller or older than it should be ({'; '.join(less) or 'unreadable records'}); data/triage stays as it was. --shrunk accepts it")
            return 2
        rows += triage.absent(judge, rows, bad)
    elif args.days:
        got, errors = cve_watch.load_records(now.date() - timedelta(days=args.days), now.date())
        for e in errors:
            print(f"  ! {e}")
        rows = [judge(f) for r in got.values() if (f := triage.facts(r))]
        if not rows:
            print("triage: no record could be read")
            return 2
    elif args.check:
        got, missing = triage.records(sorted(triage.expected(cat.entered, cands)))
        rows = [judge(f) for f in got.values()]
    elif args.cve:
        got, missing = triage.records([c.upper() for c in args.cve])
        rows = [judge(f) for f in got.values()]
    else:
        print("triage: name CVEs, or use --days, --cves or --check")
        return 2
    if missing:
        print(f"triage: no published record read for {len(missing)}: {' '.join(missing[:20])}")
    if args.draft:
        for r in rows:
            print(triage.draft(notable._record(r["cve"], fetch.get), r))
        return 0
    if args.scores:
        cards = json.loads((DOCS_DATA / "cves.json").read_text(encoding="utf-8"))["cves"]
        try:
            threat = triage.scores(DATA, lookup, cards, today)
        except fetch.FetchError as e:
            print(f"::warning::triage: {e}; the threat scores are left out")
            threat = {}
        rows = [{**r, "threat": threat.get(r["cve"])} for r in rows]
    if args.sample:
        for r in triage.sample(rows, args.sample, args.seed or f"{now:%Y-%m-%d %H}", {c["cve"] for c in checks}):
            show(r)
        return 0
    if args.check:
        got = triage.compare(rows, triage.expected(cat.entered, cands))
        for (want, said), n in sorted(got["count"].items()):
            print(f"  decided {'on the watchlist' if want == 'list' else 'left off'}, the program says {said}: {n}")
        for r in got["wrong"] if args.all else [r for r in got["wrong"] if r["decided"] == "off"]:
            show(r)
        return 0
    if args.cve:
        for r in rows:
            show(r)
        return 1 if missing else 0
    todo, older = triage.queue(rows, set(cat.reviewed), cands)
    count = Counter(r["answer"] for r in rows)
    print(f"triage: {len(rows)} CVEs judged: " + ", ".join(f"{count[a]} {a}" for a in triage.ANSWERS if count[a]))
    print(f"to look at: {len(todo)}; older flaws that nobody is known to attack: {len(older)}")
    for r in todo if args.all else todo[:40]:
        show(r)
    if len(todo) > 40 and not args.all:
        print("  (--all lists the rest)")
    if args.cves:
        from . import shared
        fields = (*triage.QUEUE[:6], "threat", *triage.QUEUE[6:])
        lists = shared.Lists(cat, DATA, ROOT / "catalog" / "library_names.yaml")
        found = shared.rank(lists, rows, set(cat.entered) | set(cands), DATA)
        print(f"components off the watchlist that two vendors or more ship, with a flaw that meets the bar: {len(found)}, from {lists.lists} lists of {lists.count} products")
        if args.out:
            triage.write(Path(args.out), rows, fields)
            with open(args.out, "rb") as f, gzip.open(args.out + ".gz", "wb") as z:
                z.write(f.read())
            Path(args.out).unlink()
        # The whole of it is worked out by now. The summary goes last: the next run measures itself by it.
        triage.write(folder / "queue.tsv", todo, fields)
        triage.write(folder / "backlog.tsv", older, fields)
        triage.write(folder / "components.tsv", found, shared.FIELDS)
        summary = {"day": today, "cves": len(rows), "answers": {a: count[a] for a in triage.ANSWERS}, "queue": len(todo), "backlog": len(older),
                   "attacked, out of scope": sum(r["answer"] == "out" and bool(set(r["evidence"].split("+")) & shared.CONFIRMED) for r in rows),
                   "inputs": size, "unreadable": bad[:100], "checked": {k: sum(1 for c in checks if c["found"] == k) for k in ("right", "wrong")}}
        (folder / "summary.json").write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8")
    if args.days and errors:
        print("triage: some of the new records weren't read, so this isn't the whole picture")
        return 2
    return 0


def cmd_shadow(args) -> int:
    """Compare the score with a second set of weights in the background (shadow.py): settle and record what is due, then print where it stands."""
    from datetime import date
    from . import shadow
    ok = True if args.show else shadow.run(DATA, date.today().isoformat())
    cards = json.loads((DOCS_DATA / "cves.json").read_text(encoding="utf-8"))["cves"]
    print("\n".join(shadow.report(shadow.load(DATA / "history" / shadow.FILE), cards, date.today().isoformat())))
    return 0 if ok else 1


def cmd_feeds(args) -> int:
    """Read the feeds of catalog/watch_feeds.yaml, the CVE list, OSV and the components' GitHub projects, and
    report what is new since the last run (feedwatch.py). Leads only; writes the memory and the report, nothing else."""
    from datetime import datetime, timezone
    from . import candidates as candidates_mod
    from . import feedwatch
    feeds = feedwatch.load(ROOT / "catalog" / "watch_feeds.yaml")
    vendors = feedwatch.load_vendors(ROOT / "catalog" / "watch_feeds.yaml")
    critical = feedwatch.load_critical(ROOT / "catalog" / "watch_feeds.yaml")
    if args.check:
        print(f"feeds: {len(feeds)} valid feeds, {len(set(vendors.values()))} vendors by the CVE list")
        return 0
    if (args.days is None) == (args.state is None):
        print("feeds: give --state FILE for a run that remembers, or --days N for a trial that doesn't")
        return 2
    cands = candidates_mod.cve_status(candidates_mod.load(ROOT / "catalog" / "candidates.yaml"))
    state = feedwatch.load_state(Path(args.state) if args.state else None)
    w = feedwatch.run(catalog_mod.load(), cands, feeds, state, datetime.now(timezone.utc), vendors=vendors, critical=critical,
                      days=args.days, token=bool(os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")))
    parts = feedwatch.report(w)
    for line in w.log:
        print(f"  {feedwatch.clean(line, 400)}")
    n = w.counts
    print(f"feeds: {n['sources']} sources asked, {n['unchanged']} unchanged, {len(w.failed)} not read; "
          f"{n['new']} new items, {n['muted']} left out, {len(w.leads)} leads")
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        for i, part in enumerate(parts, 1):
            (out / f"report-{i:02}.md").write_text(part, encoding="utf-8")
    else:
        print("\n".join(parts) or "nothing new")
    if feedwatch.broken(w):
        print("feeds: most sources could not be read; the memory stays as it was")
        return 1
    if args.state:
        path = Path(args.state)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True) + "\n", encoding="utf-8")
    return 0


def cmd_epss(args) -> int:
    """Fetch today's EPSS scores, and any missing CVE record details, for the watchlist CVEs."""
    from .sources import epss
    cves = catalog_mod.load().cve_ids        # advisory IDs have no EPSS, KEV or CVE record
    spine = DATA / "spine"
    spine.mkdir(parents=True, exist_ok=True)
    scores = epss.fetch_epss(cves)
    epath = spine / "epss.json"
    why = epss.plausible(scores, json.loads(epath.read_text(encoding="utf-8")) if epath.exists() else {})
    if why:
        print(f"epss: {why}; keeping data/spine/epss.json")
        return 1
    (spine / "epss.json").write_text(json.dumps(scores, separators=(",", ":")) + "\n", encoding="utf-8")
    path = spine / "cve_details.json"
    cache = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    det = epss.fetch_details(cves, cache)
    path.write_text(json.dumps(det, indent=0, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"epss: {len(scores['scores'])} of {len(cves)} watchlist CVEs scored ({scores['date']}); record details for {len(det)}")
    # For the threat score: the day of any recent EPSS jump, and the EPSS history LEV needs for
    # the CVEs that are not in CISA KEV. Either can fail without losing today's scores.
    from . import scoring
    from datetime import datetime, timezone
    today = scores["date"] or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    try:
        series = epss.fetch_series(cves)
        scores["jumps"] = epss.jumps_from(series, scoring.EPSS_JUMP)
        (spine / "epss.json").write_text(json.dumps(scores, separators=(",", ":")) + "\n", encoding="utf-8")
        # The same daily scores feed the trend chart on each card: a rolling store, newest days kept.
        dpath = spine / "epss_daily.json"
        daily = epss.merge_daily(json.loads(dpath.read_text(encoding="utf-8")) if dpath.exists() else {}, series)
        dpath.write_text(epss.dump_daily(daily), encoding="utf-8")
        print(f"epss: daily scores kept for {len(daily['s'])} CVEs over {len(daily['dates'])} days")
    except Exception as e:
        print(f"epss: recent-jump fetch failed ({e}); recency will use the other dates")
    kev_path = spine / "kev_watchlist.json"
    kev = json.loads(kev_path.read_text(encoding="utf-8"))["cves"] if kev_path.exists() else {}
    hpath = spine / "epss_history.json"
    hist = json.loads(hpath.read_text(encoding="utf-8")) if hpath.exists() else {}
    try:
        open_cves = [c for c in cves if c not in kev]
        fresh = epss.fetch_history(open_cves, {c: d.get("published", "") for c, d in det.items()}, hist, today)
        hist.update(fresh)
        hpath.write_text(json.dumps(dict(sorted(hist.items())), separators=(",", ":")) + "\n", encoding="utf-8")
        print(f"epss: history for LEV kept for {len(fresh)} of {len(open_cves)} CVEs outside KEV")
    except Exception as e:
        print(f"epss: history fetch failed ({e}); LEV uses the stored history")
    # Method 1.3: an EPSS jump counts as a development only when it is a new 90-day high.
    dpath = spine / "epss_daily.json"
    if dpath.exists():
        daily = json.loads(dpath.read_text(encoding="utf-8"))
        scores["highs"] = epss.highs_from(daily, scoring.EPSS_JUMP, hist)
        (spine / "epss.json").write_text(json.dumps(scores, separators=(",", ":")) + "\n", encoding="utf-8")
        print(f"epss: {len(scores['highs'])} CVEs with a jump to a new 90-day high in the stored days")
    return 0


def cmd_enrich(args) -> int:
    """Fetch CISA's SSVC assessment, KEV detail, exploit availability, the EU exploited list and CWE names."""
    from datetime import datetime, timezone
    from .sources import enrich, epss
    cves = catalog_mod.load().cve_ids        # advisory IDs have no EPSS, KEV or CVE record
    spine = DATA / "spine"
    path = spine / "enrich.json"
    previous = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    records = enrich.fetch_records(cves)
    # CIRCL sightings are looked up only for the CVEs the published Threats tab lists.
    watch: list[str] = []
    meta_path = DOCS_DATA / "meta.json"
    if meta_path.exists() and not args.no_sightings:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        watch = [t["score"]["v"] for t in meta.get("threats", []) + meta.get("earlier", []) if t.get("score", {}).get("v")]
    full: dict[str, dict] = {}
    out = enrich.run(cves, previous, today, records, watch=watch, full=full)
    path.write_text(json.dumps(out, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    # The same downloads, for every CVE rather than the watchlist's: what the site's CVE lookup reads.
    from . import cvebase
    if said := cvebase.read_vulncheck(DATA):
        full["vc"] = {r["cve"]: {"added": r["seen"] or r["published"], **({"seen": r["seen"]} if r["seen"] else {})} for r in said}
    lpath = spine / "lookup.json"
    index = enrich.lookup_index(json.loads(lpath.read_text(encoding="utf-8")) if lpath.exists() else {}, full, out["kev"].get("version", ""))
    lpath.write_text(enrich.dump_lookup(index), encoding="utf-8")
    print(f"enrich: lookup index holds {len(index['cves'])} CVEs")
    # The same records refresh the CVE details, so a changed CVSS score or description is picked up.
    dpath = spine / "cve_details.json"
    det = json.loads(dpath.read_text(encoding="utf-8")) if dpath.exists() else {}
    for c, rec in records.items():
        try:
            det[c] = epss.details(rec)
        except Exception:
            pass
    dpath.write_text(json.dumps({c: det[c] for c in sorted(det) if c in set(cves)}, indent=0, ensure_ascii=False) + "\n", encoding="utf-8")
    rows = out["cves"].values()
    print(f"enrich: {len(records)} of {len(cves)} CVE records; SSVC for {sum('ssvc' in r for r in rows)}, "
          f"exploit entries for {sum('x' in r for r in rows)}, EU exploited list {sum('euvd' in r for r in rows)}")
    for name, st in out["sources"].items():
        if st.get("failed") == today:
            print(f"enrich: {name} not reached today ({st.get('error', '')}); last good {st.get('ok', 'never')}")
    return 0


def cmd_score(args) -> int:
    """Print the threat score of one or more CVEs with its parts, or the current ranking."""
    from . import scoring
    data = json.loads((DOCS_DATA / "cves.json").read_text(encoding="utf-8"))["cves"]
    meta = json.loads((DOCS_DATA / "meta.json").read_text(encoding="utf-8"))
    if not args.cve:
        for label, rows in (("Top 15", meta["threats"]), ("Earlier and lower-scored", meta.get("earlier", []))):
            print(label)
            for i, t in enumerate(rows, 1):
                sc = t["score"]
                print(f"  {i:2d}  {sc['t']:3d}  x{sc['x']:5.1f} r{sc['r']:5.1f} p{sc['p']:5.1f} s{sc['s']:5.1f}  {sc.get('dev', '          ')}  {t['title'][:60]}")
        return 0
    for cve in (c.upper() for c in args.cve):
        r = data.get(cve)
        if not r or "sc" not in r:
            print(f"{cve}: not on the watchlist. Add it to a component's incidents in catalog/components.yaml, then run epss, kev and build.")
            continue
        sc = r["sc"]
        w = scoring.WEIGHTS
        print(f"{cve}  {r.get('i', '')}\n  Threat score {sc['t']} ({scoring.band(sc['t'])})")
        print(f"  Exploitation {sc['x']:5.1f} of {w['exploitation']}   basis: {sc['basis']}"
              + (f", likelihood {sc['like']:.2f}" if "like" in sc else "")
              + (f", activity {sc['act']:.2f} ({sc.get('actk', 'none')})" if "act" in sc else "")
              + (f", LEV {sc['lev']:.3f}" if "lev" in sc else "") + (f", LEV over 90 days {sc['lev90']:.3f}" if "lev90" in sc else ""))
        for e in r.get("xs") or []:
            print(f"               exploit sold by {e['by']} from {e['d']}: {e['u']}")
        print(f"  Recency      {sc['r']:5.1f} of {w['recency']}   newest development: {sc.get('dev', 'none')} ({sc.get('devk', '-')})")
        print(f"  Reach        {sc['p']:5.1f} of {w['reach']}   {r['n']} products with a statement"
              + (f" ({only} of them only in CISA KEV)" if (only := r["n"] - sum(r.get("st", {}).values())) else "") + f", {r['u']} with no fix stated")
        print(f"  Severity     {sc['s']:5.1f} of {w['severity']}   CVSS {r['cvss']['score'] if 'cvss' in r else 'none in the record'}")
    return 0


def cmd_spine(args) -> int:
    kev = cvelist.load_kev(Path(args.kev) if args.kev else None)
    _write_watchlist_kev(kev)
    from datetime import date
    from . import cvebase, libraries
    # NVD names the product, and gives the score, of the records that say neither. Its changes of the last
    # eight days are one small file; what it said before is kept with each CVE, and `all` reads it again.
    # The same files give the affected versions of the projects in data/libraries/nvd.tsv.
    nvd = None
    if args.nvd or args.nvd_dir:
        names = ["modified"] if args.nvd == "modified" else range(cvebase.NVD_FIRST, date.today().year + 1)
        projects, ranges, read = libraries.Names(catalog_mod.load(), LIBRARY_NAMES).projects, {}, []

        def also(feed: dict) -> None:
            ranges.update(libraries.nvd_ranges(feed, projects))
            read.append(1)
        nvd = cvebase.fetch_nvd(names, Path(args.nvd_dir) if args.nvd_dir else None, also=also)
        if read:
            n = libraries.write_nvd(DATA, ranges, projects, whole=args.nvd != "modified" and len(read) == len(names))
            print(f"libraries: affected versions of {len(projects)} projects from NVD, {n} rows")
    base, few, rejected, vulncheck = [], [], [], []
    out, stats = cvelist.build(Path(args.cves) if args.cves else None, kev, min_cves=args.min_cves, nvd=nvd,
                               before=cvebase.read(DATA), base=base, few=few, rejected=rejected, vulncheck=vulncheck)
    if base:
        held = sum(1 for y in cvebase.years(DATA) for _ in cvebase.read_year(DATA, y))
        if len(base) < 0.98 * held:
            print(f"::warning::the CVE list has {len(base)} published records, {held} last time; keeping the stored list and registry")
            return 1
        cvebase.write(DATA, base)
        cvebase.write_rejected(DATA, rejected)
        cvelist.write_few(DATA, few)
        cvebase.write_vulncheck(DATA, vulncheck)
        print(f"cves: {len(base)} published CVEs, {sum(1 for r in base if r['score'])} with a score, "
              f"{sum(1 for r in base if r['basis'].endswith('n'))} of those from NVD; {len(rejected)} withdrawn; "
              f"{len(few)} products that fewer than {args.min_cves} CVEs name")
    n = write_ndjson(DATA / "spine" / "products.ndjson", out)
    print(f"spine: {n} products  {json.dumps(stats)}")
    return 0


def cmd_build(args) -> int:
    cat = catalog_mod.load()
    counts = build_mod.build(cat, DATA, DOCS_DATA, spine_min_cves=args.spine_min_cves, epss_file=Path(args.epss) if args.epss else None,
                             before=json.loads(Path(args.before).read_text(encoding="utf-8")) if args.before else None)
    print(f"built docs/data: {json.dumps(counts)}")
    return 0


def cmd_export(args) -> int:
    formats = list(export.FORMATS) if args.format == "both" else [args.format]
    try:
        written = export.write_folder(DATA, catalog_mod.load(), Path(args.out), formats, args.only)
    except FileExistsError as e:
        print(f"export: {e}", file=sys.stderr)
        return 1
    for f, n in written.items():
        print(f"export: {n} lists as {f} in {Path(args.out) / f}")
    if not any(written.values()):
        print("export: no stored list matches", file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="xenolith", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    t = sub.add_parser("trackers", help="ingest NCSC-NL and CISA incident trackers from local clones")
    t.add_argument("--src", default="src", help="directory holding clones named Owner_repo")
    t.set_defaults(fn=cmd_trackers)

    c = sub.add_parser("bar", help="list watchlist entries outside the written entry rule (CONTRIBUTING.md); writes nothing")
    c.set_defaults(fn=cmd_bar)

    c = sub.add_parser("csaf", help="crawl CSAF providers for watchlist CVEs (incremental)")
    c.add_argument("--only", nargs="*", help="only providers whose name contains one of these strings")
    c.add_argument("--accept", action="store_true", help="with --only: take in the news of a provider that was held back, after somebody has looked at it")
    c.add_argument("--full", action="store_true", help="read the watchlist's advisories again, and take in whatever they say (with --only)")
    c.add_argument("--max-fetch", type=int, help="override per-provider fetch cap for this run")
    c.add_argument("--minutes", type=float, help="ask for no new file after this long; the rest waits for the next run")
    c.add_argument("--no-discover", action="store_true", help="skip aggregator discovery")
    c.add_argument("--again", metavar="FILE", help="read only the advisories whose addresses this file has, changed or not (`audit --again` writes it)")
    c.add_argument("--stamp-only", action="store_true", help="add provenance to stored statements without fetching")
    c.set_defaults(fn=cmd_csaf)

    st = sub.add_parser("statements", help="read vendors' statements about every CVE from catalog/statement_feeds.yaml (incremental)")
    st.add_argument("--only", action="append", metavar="ID", help="read only this feed (repeat for more)")
    st.add_argument("--provider", action="append", metavar="NAME", help="of the vendors' advisories, only those of providers with this in their name (repeat for more)")
    st.add_argument("--accept", action="store_true", help="with --only: take in the news of a feed that was held back, after somebody has looked at it")
    st.add_argument("--full", action="store_true", help="read everything again, from the vendor's archive where there is one, and take in whatever it says")
    st.add_argument("--file", help="with --only: read the feed's archive or file from this path instead of downloading it")
    st.add_argument("--max-fetch", type=int, help="cap on files fetched per feed or provider this run")
    st.add_argument("--minutes", type=float, help="ask for no new file after this long; the rest waits for the next run")
    st.add_argument("--again", metavar="FILE", help="read only the advisories whose addresses this file has, changed or not (`audit --again` writes it)")
    st.set_defaults(fn=cmd_statements)

    lb = sub.add_parser("libraries", help="read OSV.dev's advisories, to find affected library versions in stored component lists")
    lb.add_argument("--only", action="append", metavar="ECOSYSTEM", help="read only this ecosystem, such as npm or Maven (repeat for more)")
    lb.add_argument("--osv-dir", help="read the exports from this folder (<ecosystem>.zip) where it has them")
    lb.set_defaults(fn=cmd_libraries)

    sg = sub.add_parser("signals", help="read who uses a CVE and which detection rules name it, from catalog/signal_sources.yaml")
    sg.add_argument("--only", action="append", metavar="ID", help="read only this source, due or not (repeat for more)")
    sg.set_defaults(fn=cmd_signals)

    n = sub.add_parser("notices", help="parse vendor third-party notices into component inventories")
    n.add_argument("--only", nargs="*", help="only documents whose supplier/product contains one of these strings")
    n.add_argument("--max-fetch", type=int, default=80, help="documents fetched per run")
    n.add_argument("--refresh-days", type=int, default=14, help="re-fetch documents older than this")
    n.add_argument("--no-discover", action="store_true", help="skip index-page discovery")
    n.add_argument("--match-only", action="store_true", help="re-match stored inventories without fetching")
    n.set_defaults(fn=cmd_notices)

    pv = sub.add_parser("provenance", help="report found-via tags and sources missing a discovery URL")
    pv.add_argument("--strict", action="store_true", help="exit 1 when a hand-listed document or scan lacks one")
    pv.set_defaults(fn=cmd_provenance)

    m = sub.add_parser("community", help="validate and ingest community/assertions.csv")
    m.add_argument("--check", action="store_true", help="validate only, write nothing")
    m.set_defaults(fn=cmd_community)

    au = sub.add_parser("audit", help="compare the census with catalog/known_answers.jsonl, statements that somebody read in the advisory itself")
    au.add_argument("--follow", action="store_true", help="also note the new version of an advisory that still says the same")
    au.add_argument("--again", metavar="FILE", help="only write the addresses of the advisories that `csaf` and `statements` have read differently into this file, for both to read again")
    au.add_argument("--site", metavar="ADDRESS", help="compare a published site, or a folder with one, instead of the stored statements")
    au.add_argument("--against", metavar="REVISION", help="show the statements that turned around since a Git revision although their advisory is the same")
    au.add_argument("--sample", type=int, metavar="N", help="write a worksheet with N statements for somebody to compare with their sources")
    au.add_argument("--seed", type=int, default=0, help="another number draws another sample")
    au.add_argument("-o", "--output", help="where the worksheet goes (default: worksheet.jsonl); with --against, a file for the full list")
    au.add_argument("--record", metavar="FILE", help="put a filled-in worksheet into the known answers")
    au.add_argument("--by", default="", help="with --record: who compared them, and how")
    au.set_defaults(fn=cmd_audit)

    f = sub.add_parser("fingerprint", help="find watchlist components in a file, folder or archive (offline)")
    f.add_argument("target", help="extracted firmware or install folder, or an archive (zip, jar, war, tar, tgz)")
    f.add_argument("-o", "--output", help="write the findings as CycloneDX JSON (input for `prepare`)")
    f.add_argument("--min-confidence", type=float, default=0.0, help="drop findings below this confidence (0-1)")
    f.add_argument("--fingerprints", help="alternative fingerprints file (default catalog/fingerprints.yaml)")
    f.add_argument("-v", "--verbose", action="store_true", help="list items that could not be inspected")
    f.set_defaults(fn=fingerprint_mod.run)

    r = sub.add_parser("prepare", help="turn a Syft/cdxgen/cve-bin-tool SBOM into a community/sboms submission")
    r.add_argument("scan", help="CycloneDX or SPDX JSON written by the scanner")
    r.add_argument("--supplier", required=True, help="vendor of the product, e.g. \"Example Networks\"")
    r.add_argument("--product", required=True, help="product name as the vendor writes it")
    r.add_argument("--version", required=True, help="product version that was scanned")
    r.add_argument("--artifact", required=True,
                   help="the original file you scanned (its sha256 is computed), or a download URL / image digest")
    r.add_argument("--artifact-sha256", help="sha256 of the artifact, if --artifact is not a local file")
    r.add_argument("--evidence", choices=sorted(community_sbom.EVIDENCE), default="binary-scan")
    r.add_argument("--source-url", help="public https link to the vendor's SBOM (required for vendor-sbom)")
    r.add_argument("--product-type", choices=prepare_mod.PRODUCT_TYPES, default="application")
    r.add_argument("--attest", action="store_true",
                   help="confirm you are permitted to share this component list (sets xenolith:attestation=yes)")
    r.add_argument("-o", "--output", help="output path (default community/sboms/<supplier>/<product>--<version>.cdx.json)")
    r.set_defaults(fn=lambda a: prepare_mod.run(a, ROOT, catalog_mod.load()))

    k = sub.add_parser("kev", help="check watchlist CVEs against CISA KEV")
    k.add_argument("--kev", help="path to a downloaded KEV file, CSV or JSON (default: fetch it)")
    k.add_argument("--fill", action="store_true",
                   help="also write catalog/kev_rest.yaml: an entry for every KEV flaw the watchlist's rules leave out")
    k.add_argument("--new", action="store_true", help="only list the KEV entries that the published site doesn't have yet; writes nothing")
    k.add_argument("--site", help="with --new: a local data/cves.json to compare with instead of the published one")
    k.add_argument("--coverage", action="store_true", help="report how much of KEV the census covers; writes nothing")
    k.add_argument("--recent", type=int, default=180, metavar="DAYS",
                   help="with --coverage: list untracked KEV products with entries added in the last DAYS days (default 180)")
    k.set_defaults(fn=cmd_kev)
    a = sub.add_parser("advisories", help="list new OSV advisories and CVE records for watchlist components not yet on the watchlist or in candidates.yaml")
    a.add_argument("--days", type=int, default=3, help="advisories published in the last DAYS days (0: any date; default 3)")
    a.add_argument("--min-severity", choices=["CRITICAL", "HIGH"], type=str.upper, default="HIGH")
    a.add_argument("--all", action="store_true", help="also list advisories already in catalog/candidates.yaml")
    a.add_argument("--unrated", action="store_true",
                   help="also list advisories with no severity rating and no rated advisory for the same CVE")
    a.add_argument("--no-cvelist", action="store_true",
                   help="skip the CVE list check (OSV only)")
    a.add_argument("--any-vector", action="store_true",
                   help="CVE list check: also list records with a local, adjacent or physical attack vector")
    a.set_defaults(fn=cmd_advisories)
    fw = sub.add_parser("feeds", help="report what is new in the feeds of catalog/watch_feeds.yaml since the last run (the hourly watch)")
    fw.add_argument("--state", metavar="FILE", help="the memory of the last run; made on the first one, which reports nothing")
    fw.add_argument("--days", type=int, metavar="N", help="a trial: report what the last N days brought, and remember nothing")
    fw.add_argument("--out", metavar="FOLDER", help="write the report there, in parts that fit into a GitHub comment")
    fw.add_argument("--check", action="store_true", help="only check catalog/watch_feeds.yaml")
    fw.set_defaults(fn=cmd_feeds)
    n = sub.add_parser("notable", help="list notable new CVEs from security news, CIRCL and the CVE list that are not on the watchlist or in candidates.yaml")
    n.add_argument("--days", type=int, default=2, choices=range(1, 31), metavar="DAYS",
                   help="look back DAYS days (1 to 30; default 2)")
    n.set_defaults(fn=cmd_notable)
    te = sub.add_parser("tea", help="show what a vendor's Transparency Exchange API server offers")
    te.add_argument("what", help="the vendor's domain (trust.example.com), or a product's identifier (tei://...)")
    te.set_defaults(fn=cmd_tea)
    sw = sub.add_parser("sweep", help="list older flaws with a public exploit that are neither on the watchlist nor in candidates.yaml")
    sw.add_argument("--since", help="publication date to go back to (default: a year ago)")
    sw.add_argument("--all", action="store_true", help="also list those in products that are not on the watchlist")
    sw.set_defaults(fn=cmd_sweep)
    sh = sub.add_parser("shadow", help="compare the score with a second set of weights in the background; changes nothing on the site")
    sh.add_argument("--show", action="store_true", help="only print where the comparison stands")
    sh.set_defaults(fn=cmd_shadow)
    tr = sub.add_parser("triage", help="go through the watchlist's rules for named CVEs, new records or every CVE; a proposal, it changes nothing in catalog/")
    tr.add_argument("cve", nargs="*", help="CVE IDs")
    tr.add_argument("--days", type=int, choices=range(1, 31), metavar="DAYS", help="the records published in the last DAYS days (1 to 30)")
    tr.add_argument("--cves", metavar="ZIP", help="every CVE: the CVE Program's end-of-day archive; writes data/triage/")
    tr.add_argument("--shrunk", action="store_true", help="with --cves: go on although a source is smaller than last time")
    tr.add_argument("--out", metavar="FILE", help="with --cves: also write the answer and score of every CVE there, as <FILE>.gz")
    tr.add_argument("--scores", action="store_true", help="add the threat score (reads fourteen of FIRST's daily EPSS files)")
    tr.add_argument("--notes", action="store_true", help="read VulnCheck's new weekly notes first")
    tr.add_argument("--check", action="store_true", help="compare the answers with what was decided by hand for the watchlist and the candidates")
    tr.add_argument("--sample", type=int, metavar="N", help="print N answers for somebody to check")
    tr.add_argument("--seed", help="with --sample: the same seed gives the same sample (default: this hour)")
    tr.add_argument("--record", nargs=3, metavar=("CVE", "FOUND", "WHY"), help='store what a check found: right or wrong, and why (with --answer)')
    tr.add_argument("--answer", help="with --record: what the program had said")
    tr.add_argument("--draft", action="store_true", help="print a first draft of the watchlist entry for the named CVEs")
    tr.add_argument("--all", action="store_true", help="list everything")
    tr.set_defaults(fn=cmd_triage)
    sp = sub.add_parser("security-pages", help="list the advisory pages to read for watchlist components OSV does not cover")
    sp.set_defaults(fn=cmd_security_pages)
    cd = sub.add_parser("candidates", help="list the candidates the daily watch searches today, and the dormant ones")
    cd.add_argument("--days", type=int, default=30, help="days after its last change that a not-exploited entry stays active (default 30)")
    cd.add_argument("--all", action="store_true", help="also list dormant and out-of-scope entries one by one")
    cd.set_defaults(fn=cmd_candidates)
    e = sub.add_parser("epss", help="fetch EPSS scores and CVE record details for watchlist CVEs")
    e.set_defaults(fn=cmd_epss)
    en = sub.add_parser("enrich", help="fetch CISA SSVC, KEV detail, exploit availability, EU exploited list and CWE names")
    en.add_argument("--no-sightings", action="store_true", help="skip the CIRCL sightings lookup (about five minutes)")
    en.set_defaults(fn=cmd_enrich)
    sc = sub.add_parser("score", help="show the threat score of a CVE and its parts, or the current ranking")
    sc.add_argument("cve", nargs="*", help="CVE IDs; none prints the ranking")
    sc.set_defaults(fn=cmd_score)
    s = sub.add_parser("spine", help="build the product spine from cvelistV5 and CISA KEV")
    s.add_argument("--cves", help="the CVE Program's end-of-day archive (zip), or an extracted 'cves' directory (omit for KEV-only)")
    s.add_argument("--nvd", nargs="?", const="all", choices=["all", "modified"],
                   help="also read NVD, for records that name no product or score: its year files, or only its changes of the last eight days")
    s.add_argument("--nvd-dir", help="read NVD's files from this folder (<year>.json.gz) where it has them")
    s.add_argument("--kev", help="local KEV CSV (default: CISA's feed or the cisagov/kev-data mirror, whichever is larger)")
    s.add_argument("--min-cves", type=int, default=3, help="keep non-KEV products with at least this many CVEs")
    s.set_defaults(fn=cmd_spine)

    ex = sub.add_parser("export", help="write every stored component list as CycloneDX or SPDX JSON, for GUAC, Dependency-Track and the like (offline)")
    ex.add_argument("--out", required=True, metavar="FOLDER", help="where the files go: <FOLDER>/<format>/<supplier>/..., with an index.csv per format")
    ex.add_argument("--format", choices=[*export.FORMATS, "both"], default="both")
    ex.add_argument("--only", action="append", metavar="TEXT", help="only lists whose supplier and product contain this (repeat for more)")
    ex.set_defaults(fn=cmd_export)

    b = sub.add_parser("build", help="build docs/data for the GitHub Pages site")
    b.add_argument("--spine-min-cves", type=int, default=10,
                   help="list products with no composition data yet only if they have KEV entries or this many CVEs")
    b.add_argument("--epss", metavar="FILE", help="FIRST's daily file of every EPSS score (.csv or .csv.gz), for the products' CVE lists")
    b.add_argument("--before", metavar="FILE", help="the products whose addresses must not get lost, instead of those in docs/data/products.json (tools/check_moved.py writes the file)")
    b.set_defaults(fn=cmd_build)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
