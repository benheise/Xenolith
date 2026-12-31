"""The site's files about every published CVE, written by `build` and never committed.

    docs/data/cve/<year>/<number // 100>.json    what each CVE's page shows before anything else loads:
        {"p": [[supplier, product, key], ...], "d": [[provider, title, url, date], ...],
         "c": {"6387": {"b": [published, CNA, CVSS, basis, SSVC], "s": [[feed, date, [[status, products, detail, document?], ...], file?], ...],
                        "g": [[source, kind, ID, title, link], ...],
                        "o": [[ecosystem, package, affected versions, advisory], ...],
                        "l": [[product, [[component, its version, [product version, ...]], ...]], ...]}}}
        "p" and "d" are shared by the file's hundred CVEs; `products` numbers "p" as in the store ("0-5,9"). `file` is the
        address of the vendor's file, where the pattern in feeds.json doesn't lead to it.
        "g" says who uses the CVE and which detection rules name it (signals.py, names in data/signals.json),
        "o" is the open source packages the CVE is in (OSV.dev) and "l" the products whose stored component lists
        name an affected version (see libraries.py: that is not a finding about the product).

    docs/data/library_cves/<product key>.json    the same matches for one product's component lists:
        {"v": ["2026-1234", ...], "c": [CVSS, ...], "e": [EPSS in %, ...], "x": evidence letters, "k": {CVE: KEV date},
         "m": [{component's position: positions in "v" ("0-5,9")}, ...]}, "m" in the order of data/inventory/<key>.json

    docs/data/product_cves/<shard>.json          {product key: the CVEs that name it, or that its vendor has a statement on}
        {"s": supplier, "p": product, "v": ["2026-1234", ...] newest first, "c": [CVSS, ...], "e": [EPSS in %, ...],
         "x": one letter of exploitation evidence a CVE, "t": the vendor's status a CVE, "k": {CVE: KEV date}, "n": not affected,
         "r": [[release, its key, its CVEs, those with no fix stated], ...], "all": [see COUNTS], "note": what this list lacks}
        "n" lists the CVEs that every statement on the product says do not affect it; "v" and the columns beside it
        hold the rest. A CVE that a release of the product had to be fixed for, or that the CVE record names the product
        for, stays in "v" as "not affected in part", whatever the product's own statement says.
        "r" is there when the vendor answers for single releases ("AIX 7.3", "SUSE Linux Enterprise 15 SP7"), which have lists of
        their own, and "all" counts the product and its releases together. A CVE that only they have is on their lists alone. For
        one that is on the product's list too the worst answer stands: a release's, where it is open, where nobody says that it has
        the fix which others have, or where there is no statement on the product itself.
        The shard is build.name_shard(key, SHARDS), in three hex digits. A product with more than BIG CVEs has
        a file of its own, product_cves/big/<name>.json, and the shard says which: {"big": name, "cv": count, "r": ...}.

    docs/data/products_more.json                 every product with a CVE or a statement that products.json leaves
        out, for the search box: {supplier: [supplier key, [[product, CVEs, in KEV, product key?], ...]]}

    docs/data/feeds.json                         the statement feeds: what each covers, its terms, when it was read

The same product often comes twice, from its vendor and from an agency that republishes the vendor's
advisory. The vendor's own word wins: what the copy says of a product that the vendor names itself is left out.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import re
import shutil
from array import array
from bisect import bisect_left
from collections import Counter, defaultdict
from collections.abc import Iterable
from pathlib import Path

from . import cvebase, identity
from .sources.csaf import is_issuer
from .statements import feeds as feeds_mod
from .statements.readers import WORST as STATUSES
from .statements.store import Store, cve_key, pack, unpack

BLOCK = 100
SHARDS = 1024
BIG = 2500
PACKAGES, RANGES = 40, 12                     # the most packages shown for a CVE, and the most ranges for a package
CLEAR = "nx"                                  # the vendor says the product is not affected
PART = STATUSES.index("p")                    # not affected in part; the statuses before it say that some release is or was affected
FIXED = STATUSES.index("f")                   # the statuses before it leave the product open
OPEN = STATUSES[:FIXED]
LISTED = STATUSES.index("l")                  # affected versions are listed, and nobody says whether there is a fix
NO_FIX = OPEN + "l"                           # what counts as "no fix stated"
MIXED = "m"                                   # only in a product's list: some of its packages or releases have a fix, others are open
COUNTS = ("cv", "kev", "vs", "op", "mx")      # of a product's CVEs: all, those in KEV, with a statement, with no fix stated, fixed in part
NO_STATEMENT = len(STATUSES)
CODE = 16                                     # a product's CVE and status in one number: position * CODE + status
# Evidence of exploitation, strongest first: in CISA KEV; CISA's assessment says active, or an EU source lists it;
# a public Metasploit or Nuclei module; CISA's assessment says a proof of concept is public.
EVIDENCE = "kampn"


def load_epss(path: Path | None) -> tuple[str, dict[str, float]]:
    """(day, {CVE: score}) from FIRST's daily file of every score; empty when there is none."""
    if not path or not path.exists():
        return "", {}
    body = path.read_bytes()
    text = (gzip.decompress(body) if body[:2] == b"\x1f\x8b" else body).decode("utf-8")
    head, _, rest = text.partition("\n")
    day = re.search(r"score_date:(\d{4}-\d{2}-\d{2})", head)
    if not day:
        return "", {}
    return day.group(1), {r["cve"]: float(r["epss"]) for r in csv.DictReader(io.StringIO(rest))}


def slug(name: str) -> str:
    """The page computes the same from a product's name, and a key is stored only where this differs from it."""
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


class _Feed:
    """One stored feed, with each of its products tied to a census product."""

    def __init__(self, config: dict, store: Store, remap: dict[str, str], republishers: set[str]):
        self.id, self.config, self.store = config["id"], config, store
        keys = [identity.product_key(s, p) for s, p in store.products.rows]
        self.keys = [remap.get(k, k) for k in keys]
        self.vendor = [k.split("/", 1)[0] for k in self.keys]
        self.supplier = [s for s, _ in store.products.rows]          # as the site shows them, once write() has seen every source
        self.makers: dict[tuple[str, str, str], bool] = {}
        self.said: dict[int, frozenset[str]] = {}
        self.copied = bool(config.get("republished"))
        self.copied_documents = {i for i, d in enumerate(store.documents.rows) if d[4] in republishers}
        self.of_many = config.get("kind") == "advisories"            # each document has a provider of its own
        self.partial = bool(config.get("partial"))

    def is_copy(self, group: list) -> bool:
        return self.copied or (len(group) > 3 and group[3] in self.copied_documents)

    def its_own(self, group: list) -> list[int]:
        """The products of a group whose maker is the one speaking. A vendor's advisory can name another's product: Festo's
        one on the CODESYS runtime of its controllers says nothing of CODESYS's own releases."""
        if self.is_copy(group):
            return []
        return [i for i in group[1] if self._makes(self.store.documents.rows[group[3]][4], i)] if self.of_many and len(group) > 3 else group[1]

    def _makes(self, provider: str, number: int) -> bool:
        key = provider, self.vendor[number], self.store.products.rows[number][0]
        if key not in self.makers:
            self.makers[key] = is_issuer(key[2], provider) or identity.product_key(provider, "").split("/", 1)[0] == key[1]
        return self.makers[key]

    def words(self, number: int) -> frozenset[str]:
        """What tells a product apart from its maker's others: the words and numbers of its name."""
        if number not in self.said:
            self.said[number] = identity.name_words(self.vendor[number], self.store.products.rows[number][1])
        return self.said[number]


def _supplier_labels(products: list[dict], spine_by_key: dict[str, dict], feeds: list[_Feed]) -> dict[str, str]:
    """{supplier key: the one name to show for it}: sources write IBM as "ibm", "IBM" and "IBM Corporation".
    The spelling most products use wins, the ones already on the site counting most; a name in capitals beats one without."""
    seen: dict[str, Counter] = defaultdict(Counter)
    for p in products:
        seen[p["k"].split("/", 1)[0]][p["s"]] += 100
    for key, sp in spine_by_key.items():
        seen[key.split("/", 1)[0]][identity.supplier_label(sp["supplier"])] += 1
    for feed in feeds:
        for vendor, supplier in zip(feed.vendor, feed.supplier):
            seen[vendor][identity.supplier_label(supplier)] += 1
    return {vendor: max(names, key=lambda n: (n != n.lower(), names[n], n)) for vendor, names in seen.items()}


def _own_rows(entries: list[tuple]) -> list[tuple]:
    """A CVE's entries (feed, date, groups, and its file's address) without the republished rows on what their vendor
    speaks of itself. Each group's products come back as a list of numbers."""
    own: dict[str, dict[str, frozenset[str]]] = defaultdict(dict)          # vendor -> {product key: words}
    whole: set[str] = set()                                                # vendors whose word is about all they have, not only on AIX
    out = []
    for feed, date, groups, *file in entries:
        rows = [[g[0], unpack(g[1]), *g[2:]] for g in groups]
        for g in rows:
            for i in feed.its_own(g):
                own[feed.vendor[i]][feed.keys[i]] = feed.words(i)
                if not feed.partial:
                    whole.add(feed.vendor[i])
        out.append((feed, date, rows, *file))
    kept = []
    for feed, date, rows, *file in out:
        rows = [[g[0], [i for i in g[1] if not _spoken_of(feed, i, own.get(feed.vendor[i]), feed.vendor[i] in whole)] if feed.is_copy(g) else g[1], *g[2:]] for g in rows]
        rows = [g for g in rows if g[1]]
        if rows:
            kept.append((feed, date, rows, *file))
    return kept


def _spoken_of(feed: _Feed, number: int, own: dict[str, frozenset[str]] | None, whole: bool) -> bool:
    """Whether a CVE's vendor covers one of a copy's products itself. A feed that is a copy as a whole (NCSC-NL's) has product
    lists of its own making, which add nothing to the vendor's. A copy of one of the vendor's advisories can be of one that its
    feed lacks, and a feed can be about some of the vendor's products only (`partial`: IBM's on AIX and VIOS): there the vendor has
    to name the product, or one whose name adds to it ("Control Expert", "EcoStruxure Control Expert")."""
    if not own or feed.copied and whole:
        return bool(own)
    words = feed.words(number)
    return feed.keys[number] in own or bool(words) and any(theirs and (theirs <= words or words <= theirs) for theirs in own.values())


class _Block:
    """One output file: a hundred neighbouring CVEs and the products and documents they share."""

    def __init__(self):
        self.products: dict[tuple[str, str, str], int] = {}
        self.documents: dict[str, int] = {}
        self.rows: list[list] = []
        self.cves: dict[str, dict] = {}

    def add(self, number: str, base: dict | None, entries: list[tuple], packages: list[tuple] = (),
            listed: dict[str, dict[tuple[str, str], list[str]]] | None = None, names: dict[str, tuple[str, str]] | None = None,
            signals: list[list[str]] = ()) -> None:
        said = []
        for feed, date, groups, *file in entries:
            out = []
            for status, ids, detail, *document in groups:
                local = []
                for i in ids:
                    product = (feed.supplier[i], feed.store.products.rows[i][1], feed.keys[i])
                    local.append(self.products.setdefault(product, len(self.products)))
                group = [status, pack(local), detail]
                if document:
                    url, _, day, title, provider, page, _ = feed.store.documents.rows[document[0]]
                    if url not in self.documents:
                        self.documents[url] = len(self.documents)
                        self.rows.append([provider, title, url, day] + ([page] if page else []))
                    group.append(self.documents[url])
                out.append(group)
            said.append([feed.id, date, out, *filter(None, file)])
        entry: dict = {}
        if base:
            entry["b"] = [base["published"], base["cna"], float(base["score"]) if base["score"] else None, base["basis"], base["ssvc"]]
        if said:
            entry["s"] = said
        if signals:
            entry["g"] = signals
        if packages:
            entry["o"] = [[ecosystem, package, _ranges(affected), advisory] for ecosystem, package, affected, advisory in packages[:PACKAGES]]
        if listed:
            entry["l"] = [[self.products.setdefault((*names[key], key), len(self.products)), [[*c, versions] for c, versions in sorted(components.items())]]
                          for key, components in sorted(listed.items())]
        self.cves[number] = entry

    def dump(self) -> str:
        return json.dumps({"p": [list(k) for k in self.products], "d": self.rows, "c": self.cves}, ensure_ascii=False, separators=(",", ":"))


def _ranges(affected: str) -> str:
    parts = affected.split(" || ")
    return affected if len(parts) <= RANGES else " || ".join(parts[:RANGES]) + f" || +{len(parts) - RANGES}"


def _evidence(cve: str, base: dict | None, known: dict) -> str:
    x = known.get(cve) or {}
    if x.get("k"):
        return "k"
    if (base or {}).get("ssvc", "").startswith("a") or x.get("eu") or x.get("vc"):
        return "a"
    if x.get("m") or x.get("u"):
        return "m"
    return "p" if (base or {}).get("ssvc", "").startswith("p") else "n"


def write(data_dir: Path, out_dir: Path, *, config: Path, providers: Path, products: list[dict], spine_by_key: dict[str, dict],
          remap: dict[str, str], shard_of, few: dict[str, dict] | None = None, epss_file: Path | None = None, packages: dict[str, list[tuple]] | None = None,
          component_lists: dict[str, list] | None = None, signals: dict[str, list[list[str]]] | None = None, log=print) -> tuple[dict, dict[str, tuple[int, ...]], dict[str, list[int]]]:
    """Write every file above. Returns the counts for meta.json; for each product with a CVE list what _write_products
    counts on it; and for each product whose newest component list names an affected version [those components, their
    CVEs, those in KEV].

    `few` holds the products that only one or two CVEs name (build.load_few): they get a list and can be found.
    `packages` is libraries.Advisories.by_cve(); `component_lists` is {product key: [(product version, [(position, component,
    its version, CVEs), ...]), ...]}, each product's lists in the order of its inventory file; `signals` is signals.load()."""
    import yaml
    listed = yaml.safe_load(providers.read_text(encoding="utf-8")) if providers.exists() else {}
    republishers = {p["name"] for p in (listed or {}).get("providers") or [] if p.get("republished")}
    configs = [c for c in (feeds_mod.load_config(config) if config.exists() else []) if (data_dir / "statements" / c["id"] / "products.tsv").exists()]
    feeds = [_Feed(c, Store(data_dir / "statements" / c["id"]), remap, republishers) for c in configs]
    few = few or {}
    labels = {**_supplier_labels([], few, []), **_supplier_labels(products, spine_by_key, feeds)}
    for feed in feeds:
        feed.supplier = [labels[v] for v in feed.vendor]
    lookup_path = data_dir / "spine" / "lookup.json"
    known = json.loads(lookup_path.read_text(encoding="utf-8")).get("cves", {}) if lookup_path.exists() else {}
    epss_day, epss = load_epss(epss_file)
    names: dict[str, tuple[str, str]] = {}
    for feed in feeds:
        for supplier, (_, product), key in zip(feed.supplier, feed.store.products.rows, feed.keys):
            names.setdefault(key, (supplier, product))
    for key, sp in few.items():
        names.setdefault(key, (labels[key.split("/", 1)[0]], sp["product"]))
    names.update({k: (labels[k.split("/", 1)[0]], sp["product"]) for k, sp in spine_by_key.items()})
    names.update({p["k"]: (p["s"], p["p"]) for p in products})
    names.update({k: (names[k][0], label) for k, label in identity.product_labels().items() if k in names})
    named_by = {**few, **{k: {**sp, "cves": sorted({*(sp.get("cves") or ()), *few[k]["cves"]}, key=cve_key)} if k in few else sp for k, sp in spine_by_key.items()}}
    withdrawn = cvebase.read_rejected(data_dir)
    in_lists: dict[str, dict[str, dict[tuple[str, str], list[str]]]] = {}      # CVE -> product -> (component, version) -> product versions
    for key, lists in (component_lists or {}).items():
        for product_version, rows in lists:
            for _, component, version, cves in rows:
                for cve in cves:
                    versions = in_lists.setdefault(cve, {}).setdefault(key, {}).setdefault((component, version), [])
                    if product_version not in versions:
                        versions.append(product_version)

    cve_dir = out_dir / "cve"
    if cve_dir.exists():
        shutil.rmtree(cve_dir)
    ids: list[str] = []                       # every CVE, oldest first; a product's list holds positions in it
    scores: list[str] = []
    evidence: list[str] = []
    position: dict[str, int] = {}
    by_product: dict[str, array] = defaultdict(lambda: array("L"))      # key -> position * CODE + status
    counts: Counter = Counter()
    years = sorted(set(cvebase.years(data_dir)) | {y for f in feeds for y in f.store.year_files()})
    for year in years:
        base = {r["cve"]: r for r in cvebase.read_year(data_dir, year)}
        entries: dict[str, list] = defaultdict(list)
        for feed in feeds:
            for cve, date, groups in feed.store.entries(year):
                entries[cve].append((feed, date, groups, feed.store.file(cve)))
            feed.store.years.pop(year, None)          # read once; the stores together would not fit comfortably
        blocks: dict[int, _Block] = defaultdict(_Block)
        for cve in sorted(set(base) | set(entries), key=cve_key):
            number = cve.split("-")[2]
            said = _own_rows(entries[cve]) if cve in entries else []
            blocks[int(number) // BLOCK].add(number, base.get(cve), said, (packages or {}).get(cve, ()), in_lists.get(cve), names,
                                              (signals or {}).get(cve, ()))
            if cve in withdrawn:
                continue              # its page keeps what vendors said, for who follows their link; no list and no count has it
            at = position[cve] = len(ids)
            ids.append(cve)
            scores.append((base.get(cve) or {}).get("score", ""))
            evidence.append(_evidence(cve, base.get(cve), known))
            counts["cves"] += cve in base
            counts["scored"] += bool((base.get(cve) or {}).get("score"))
            counts["kev"] += bool((known.get(cve) or {}).get("k"))
            counts["packages"] += cve in (packages or {})
            counts["listed"] += cve in in_lists
            for kinds, what in ((("actor", "ransomware"), "named"), (("network", "log", "file", "waf"), "rules")):
                counts[what] += any(g[1] in kinds for g in (signals or {}).get(cve, ()))
            if said:
                counts["stated"] += 1
            for feed, _, groups, *_ in said:
                for status, numbers, *_ in groups:
                    code = at * CODE + STATUSES.index(status)
                    counts["statements"] += len(numbers)
                    counts[status] += len(numbers)
                    for i in numbers:
                        by_product[feed.keys[i]].append(code)
        folder = cve_dir / str(year)
        folder.mkdir(parents=True)
        for block, b in blocks.items():
            (folder / f"{block}.json").write_text(b.dump(), encoding="utf-8")

    on_page = {p["k"] for p in products}
    sizes = _write_products(out_dir, names, by_product, named_by, ids, position, scores, evidence, epss, known, shard_of, on_page,
                            {remap.get(k, k): text for c in configs for k, text in (c.get("lacks") or {}).items()})
    counts["products"] = len(by_product.keys() | {k for k, sp in named_by.items() if sp.get("cves")})
    newest = _write_library_cves(out_dir, component_lists or {}, ids, position, scores, evidence, epss, known)
    counts["listing"] = sum(1 for lists in (component_lists or {}).values() if any(rows for _, rows in lists))
    _write_more(out_dir, names, sizes, on_page)
    counts["feeds"], read = _write_feeds(data_dir, out_dir, configs)
    if epss_day:
        counts["epss"] = len(epss)
    log(f"every-CVE pages: {counts['cves']} CVEs, {counts['stated']} with vendor statements ({counts['statements']} products named); "
        f"{counts['products']} products with a CVE list; {counts['listing']} products list an affected version of a library, for {counts['listed']} CVEs")
    totals = {k: v for k, v in counts.items() if k not in STATUSES}
    return {**totals, "by_status": {s: counts[s] for s in STATUSES if counts[s]}, "read": read, **({"epss_day": epss_day} if epss_day else {})}, sizes, newest


def _worst(*said: Iterable[int]) -> tuple[dict[int, int], set[int]]:
    """For each CVE the worst of these answers, and the CVEs that one of them has a fix for."""
    worst: dict[int, int] = {}
    fixed: set[int] = set()
    for codes in said:
        for code in codes:
            at, status = divmod(code, CODE)
            worst[at] = min(worst.get(at, NO_STATEMENT), status)
            if status == FIXED:
                fixed.add(at)
    return worst, fixed


def _letter(at: int, worst: dict[int, int], fixed: set[int]) -> str:
    status = worst.get(at, NO_STATEMENT)
    return "-" if status == NO_STATEMENT else MIXED if (status < FIXED or status == LISTED) and at in fixed else STATUSES[status]


def _together(answers: list[tuple[dict[int, int], set[int]]]) -> tuple[dict[int, int], set[int]]:
    """The same for a product and its releases, from what _worst has of each. On one product "fix released" says more than a list of
    affected versions does. Between two it doesn't: that one release has a fix is no word on another."""
    worst, fixed = _worst(*([at * CODE + status for at, status in each.items()] for each, _ in answers))
    fixed = fixed.union(*(mended for _, mended in answers))
    worst.update((at, LISTED) for each, _ in answers for at, status in each.items() if status == LISTED and worst[at] == FIXED)
    return worst, fixed


def _write_products(out_dir: Path, names: dict, by_product: dict[str, array], named_by: dict[str, dict], ids: list[str], position: dict[str, int],
                    scores: list[str], evidence: list[str], epss: dict[str, float], known: dict, shard_of, shown: set[str] = frozenset(),
                    notes: dict[str, str] | None = None) -> dict[str, tuple[int, ...]]:
    """Each product's CVE list; returns {key: (*COUNTS, releases with a list of their own)}, with the releases' CVEs counted in. A product in
    `shown` that no CVE and no statement names gets a list for its releases. `notes` says what the lists of a product and its releases lack."""
    target = out_dir / "product_cves"
    if target.exists():
        shutil.rmtree(target)
    (target / "big").mkdir(parents=True)
    shards: dict[int, dict] = defaultdict(dict)
    sizes: dict[str, tuple[int, ...]] = {}
    stated = sorted(by_product)
    lacks = {key: text for product, text in (notes or {}).items() for key in (product, *releases_of(product, stated))}
    by_release: list[tuple[dict, str, list[str]]] = []       # a product's entry in its shard, its key and its releases
    for key in sorted(set(by_product) | {k for k, sp in named_by.items() if sp.get("cves")} | {k for k in shown if releases_of(k, stated)}):
        worst, fixed = _worst(by_product.get(key, ()))
        sp = named_by.get(key) or {}
        named = {position[c] for c in sp.get("cves") or () if c in position}
        releases = releases_of(key, stated)
        whole, mended = _together([(worst, fixed), *(_worst(by_product[r]) for r in releases)]) if releases else (worst, fixed)
        for at in (named | worst.keys()) & whole.keys() if releases else ():
            if at not in worst or whole[at] < FIXED or whole[at] == LISTED and worst[at] <= LISTED:
                worst[at] = whole[at]
                fixed |= {at} & mended
        clear = {at for at, status in worst.items() if STATUSES[status] in CLEAR}
        doubted = {at for at in clear if at in named or whole[at] < PART}
        worst.update(dict.fromkeys(doubted, PART))
        clear -= doubted
        own_kev = sp.get("kev_cves") or {}
        extra = []                                       # a CVE in the registry with no record of its own yet
        for cve in sp.get("cves") or []:
            if cve in position:
                worst.setdefault(position[cve], NO_STATEMENT)      # the CVE record names the product; its vendor has no statement here
            else:
                extra.append(cve)
        order = sorted((at for at in worst if at not in clear), reverse=True)
        cleared = sorted(clear, reverse=True)
        cves = [ids[at] for at in order]
        cleared_ids = {ids[at] for at in cleared}
        kev = {c: known[c]["k"]["a"] for c in cves if (known.get(c) or {}).get("k")} | {c: d for c, d in own_kev.items() if c not in cleared_ids}
        entry = {"s": names[key][0], "p": names[key][1], "v": [c[4:] for c in extra[::-1] + cves],
                 "c": [None] * len(extra) + [float(scores[at]) if scores[at] else None for at in order],
                 "x": "n" * len(extra) + "".join(evidence[at] for at in order),
                 "t": "-" * len(extra) + "".join(_letter(at, worst, fixed) for at in order)}
        if epss:
            entry["e"] = [None] * len(extra) + [_percent(epss.get(c)) for c in cves]
        if kev:
            entry["k"] = kev
        if cleared:
            entry["n"] = [ids[at][4:] for at in cleared]
        if key in lacks:
            entry["note"] = lacks[key]
        counts = [len(entry["v"]), len(kev), len(entry["t"]) - entry["t"].count("-") + len(cleared), sum(t in NO_FIX for t in entry["t"]), entry["t"].count(MIXED)]
        if releases:
            everyone = [sp, *(named_by.get(r) or {} for r in releases)]
            on = {ids[at] for at, status in whole.items() if STATUSES[status] not in CLEAR}.union(*(s.get("cves") or () for s in everyone))
            letters = Counter(_letter(at, *((worst, fixed) if at in worst else (whole, mended))) for at in whole)
            counts = [len(on), len({c for c in on if (known.get(c) or {}).get("k")}.union(*(s.get("kev_cves") or () for s in everyone))), len(whole),
                      sum(letters[t] for t in NO_FIX), letters[MIXED]]
        sizes[key] = (*counts, len(releases))
        body = entry
        if len(entry["v"]) + len(cleared) > BIG:
            name = key.replace("/", "__")
            (target / "big" / f"{name}.json").write_text(json.dumps(entry, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
            body = {"s": entry["s"], "p": entry["p"], "big": name, "cv": len(entry["v"]), "kev": len(kev), "nn": len(cleared)}
        shards[shard_of(key)][key] = body
        if releases:
            body["all"] = counts
            by_release.append((body, key, releases))
    for body, key, releases in by_release:
        newest = sorted(releases, key=lambda r: (_numbers(r[len(key):]), names[r][1]), reverse=True)
        body["r"] = [[names[r][1], r, sizes[r][0], sizes[r][3]] for r in newest]
    for shard, entries in shards.items():
        (target / f"{shard:03x}.json").write_text(json.dumps(entries, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    return sizes


# Microsoft answers for "Windows 10 Version 22H2 for x64-based Systems" where the CVE record names the version alone.
RELEASE = re.compile(r"-(?!3d(?:-|$))(?:(?:(?:versions?|ver|v|rel(?:ease)?|service-pack|sp|update(?:-rollup)?|cumulative-update|cu|patch)-?)?\d"
                     r"|(?:click-to-run-)?for-(?:(?:32|64)-bit-(?:systems|editions)|(?:x64|arm64|itanium)-based-systems)|server-core-installation|installed-on-)")
# After a model number (three digits or more, and no year) a short number or a "v2" names another model: D2-250-1, Xeon E3-1220 v2, Festo's CPX-CEC-C1-V3.
# And V8 is Chromium's engine, and "ROS V4.0" another product than Siemens' ROS#.
MODEL = re.compile(r"^(?:intel|festo)/|^(?:google/chromium|siemens/ros)$|\D(?!(?:19|20)\d\d$)\d{3,}$")
OTHER_MODEL = re.compile(r"-(?:v-?\d|\d\d?(?:$|-(?!x\b|slot|\d+(?:-|$))))")


def releases_of(key: str, keys: list[str]) -> list[str]:
    """The keys, out of the sorted `keys`, of a product's releases: "red-hat/openshift-4" and "...-4-21" for "red-hat/openshift", "...-sp7" for
    "suse/linux-enterprise-15", "...-version-22h2-for-x64-based-systems" for "microsoft/windows-10", and "...-v17" for "siemens/simatic-wincc". The
    page has the same rule."""
    out, model = [], MODEL.search(key)
    for i in range(bisect_left(keys, key + "-"), len(keys)):
        if not keys[i].startswith(key + "-"):
            break
        if RELEASE.match(keys[i], len(key)) and not (model and OTHER_MODEL.match(keys[i], len(key))):
            out.append(keys[i])
    return out


def _numbers(release: str) -> list[int]:
    """What puts a product's releases in order. Windows 10 went from 1909 and 2004 to 20H2 and 21H1, for October 2020 and May 2021."""
    return [int(n) for n in re.findall(r"\d+", re.sub(r"(?<!\d)(\d\d)h([12])(?!\d)", lambda m: m[1] + {"1": "05", "2": "10"}[m[2]], release))]


def _write_library_cves(out_dir: Path, component_lists: dict[str, list], ids: list[str], position: dict[str, int], scores: list[str],
                        evidence: list[str], epss: dict[str, float], known: dict) -> dict[str, list[int]]:
    """Each product's library_cves file; returns {key: [components, CVEs, in KEV]} for its newest list."""
    target = out_dir / "library_cves"
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True)
    newest: dict[str, list[int]] = {}
    for key, lists in component_lists.items():
        found = [{i: [position[c] for c in cves if c in position] for i, _, _, cves in rows} for _, rows in lists]      # a CVE that isn't published is left out
        order = sorted({at for rows in found for cves in rows.values() for at in cves})
        if not order:
            continue
        local = {at: n for n, at in enumerate(order)}
        cves = [ids[at] for at in order]
        kev = {c: known[c]["k"]["a"] for c in cves if (known.get(c) or {}).get("k")}
        entry = {"v": [c[4:] for c in cves], "c": [float(scores[at]) if scores[at] else None for at in order], "x": "".join(evidence[at] for at in order),
                 **({"e": [_percent(epss.get(c)) for c in cves]} if epss else {}), **({"k": kev} if kev else {}),
                 "m": [{str(i): pack(sorted(local[at] for at in ats)) for i, ats in rows.items() if ats} for rows in found]}
        (target / f"{key.replace('/', '__')}.json").write_text(json.dumps(entry, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        in_newest = {at for ats in found[0].values() for at in ats}
        parts = {(name, version) for i, name, version, _ in lists[0][1] if found[0][i]}
        newest[key] = [len(parts), len(in_newest), sum(1 for at in in_newest if ids[at] in kev)]
    return newest


def _percent(score: float | None) -> float | None:
    """0.94321 -> 94.3; small scores keep two digits, so that 0.04% is not shown as zero."""
    return None if score is None else round(score * 100, 1 if score >= 0.1 else 2)


def _write_more(out_dir: Path, names: dict, sizes: dict[str, tuple[int, ...]], shown: set[str]) -> None:
    more: dict[str, list] = {}
    for key in sorted(sizes, key=lambda k: (names[k][0].lower(), names[k][1].lower())):
        if key in shown:
            continue
        supplier, product = names[key]
        vendor, _, rest = key.partition("/")
        group = more.setdefault(f"{vendor}|{supplier}", [])
        group.append([product, *sizes[key][:2], *([] if slug(product) == rest else [rest])])
    (out_dir / "products_more.json").write_text(json.dumps(more, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")


def read_more(data: Path) -> list[dict]:
    """The products of a built site's products_more.json, as products.json has them: key, supplier and product. tools/check_moved.py
    reads a file with it that main's code wrote."""
    found = []
    for head, rows in json.loads((data / "products_more.json").read_text(encoding="utf-8")).items():
        vendor, _, supplier = head.partition("|")
        found += ({"k": f"{vendor}/{rest[0] if rest else slug(product)}", "s": supplier, "p": product} for product, _, _, *rest in rows)
    return found


def _write_feeds(data_dir: Path, out_dir: Path, configs: list[dict]) -> tuple[int, dict[str, str]]:
    """The feeds' file. Returns how many there are, and the day each was last read: also that of a vendor whose
    advisories stopped coming while the others in the same feed are read every day."""
    state = feeds_mod.load_state(data_dir)
    out, read = [], {}
    for c in configs:
        st = state.get(c["id"]) or {}
        day = read[c["name"]] = str(st.get("read") or "")[:10]
        providers = st.get("providers") or {}
        read.update({n: p.get("read", "") for n, p in providers.items() if p.get("read", "") < day})
        out.append({"id": c["id"], "name": c["name"], "covers": c.get("covers", ""), "terms": c.get("terms", ""), "terms_url": c.get("terms_url", ""),
                    **{k: c[k] for k in ("page", "file", "attribution", "note") if c.get(k)}, **({"copy": True} if c.get("republished") else {}),
                    "read": day, **({"left": st["left"]} if st.get("left") else {}), **(st.get("counts") or {}), **({"providers": {n: p.get("documents", 0) for n, p in providers.items()}} if providers else {})})
    (out_dir / "feeds.json").write_text(json.dumps(out, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    return len(out), read
