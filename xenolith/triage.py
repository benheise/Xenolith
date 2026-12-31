"""The watchlist's rules as a program: what belongs on the list, for one CVE or for every CVE there is.

The threat score was always worked out by code. What took hours was the step before it: reading a flaw's record and going
through CONTRIBUTING.md ("What belongs on the watchlist") by hand. Most of those rules are arithmetic on published facts (the
CVSS score and vector, CISA KEV, CISA's assessment, public exploits), and this file is that arithmetic. It gives each CVE one of
seven answers and the rule that decided:

    list    meets a rule: it belongs on the watchlist
    read    a page or list that isn't enough by itself says it is attacked; somebody has to read it
    scope   bad enough, but nobody has said yet whether its product is in scope (catalog/scope.yaml)
    score   in a listed product, and its record has no CVSS score
    wait    in a listed product, and doesn't meet the bar today
    out     in a product that was judged out of scope
    below   nothing here applies

Two things it never does. It doesn't guess whether a product matters to an enterprise: that is asked once per product, and the
answer is kept in catalog/scope.yaml. And it doesn't write to the catalog: an answer is a proposal, and the queue
(data/triage/queue.tsv) is what a person still has to look at.
"""

from __future__ import annotations

import csv
import io
import json
import random
import re
import zipfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from datetime import date, timedelta
from functools import partial
from pathlib import Path

import yaml

from . import cve_watch, cvebase, fetch, notable, sweep
from .identity import product_key
from .model import EXPLOITATION

ANSWERS = ("list", "read", "scope", "score", "wait", "out", "below")
ASK = ("list", "read", "scope", "score")            # what somebody has to look at
KINDS = ("shared", "engine", "server", "product")
SINCE = "2026-12-16"                                # the watchlist's rules for flaws nobody attacks yet look forward from here; older ones are a backlog
NOTES = "https://docs.vulncheck.com/initial-access/{day}"
NOTES_FILE = "vulncheck_notes.tsv"                  # in data/spine
RECENT = 90                                         # days: an unscored record older than this isn't asked about
WORKERS = 12
QUEUE = ("cve", "published", "answer", "rule", "component", "score", "evidence", "vendor", "product", "title")


# ---------------------------------------------------------------- what a record says

def facts(record: dict) -> dict | None:
    """The part of a CVE record that the rules read, or None for one that isn't published."""
    meta = record.get("cveMetadata") or {}
    if meta.get("state") != "PUBLISHED":
        return None
    containers = record.get("containers") or {}
    cna = containers.get("cna") or {}
    ids, title = cve_watch.identities(record)
    sev = cve_watch.severity(record)
    refs = [r for c in (cna, *(containers.get("adp") or [])) for r in c.get("references") or []]
    named = next((i for i in ids if i["product"]), {"vendor": "", "product": ""})
    text = next((d.get("value") or "" for d in cna.get("descriptions") or [] if str(d.get("lang", "en")).startswith("en")), "")
    return {"cve": str(meta.get("cveId") or "").upper(), "published": str(meta.get("datePublished") or "")[:10],
            "score": sev["score"], "vector": sev["vector"], "ssvc": cvebase._ssvc(containers), "ids": ids, "title": title, "text": text[:300],
            "vendor": " ".join(named["vendor"].split()), "product": " ".join(named["product"].split()),
            "exploit_ref": any("exploit" in (r.get("tags") or []) for r in refs), "vulncheck": bool(cvebase.vulncheck_row(record))}


# ---------------------------------------------------------------- VulnCheck's weekly notes

def notes_cves(page: str) -> set[str]:
    """The CVEs in a paragraph of a weekly note that speaks of VulnCheck's list or its decoys. A lead and no more: the same paragraph may say
    that nobody attacks the flaw, or speak of another one."""
    page = re.sub(r"<(script|style)\b.*?</\1>", "", page, flags=re.S)
    said = (re.sub(r"<[^>]+>", "", body) for _, body in re.findall(r"<(p|li)\b[^>]*>(.*?)</\1>", page, flags=re.S))
    return {c.upper() for text in said if re.search(r"VulnCheck KEV|\bcanar(?:y|ies)\b", text, re.I) for c in notable.CVE.findall(text)}


def read_notes(data_dir: Path) -> dict[str, str]:
    """{CVE: the day of the first note that has it}"""
    path = data_dir / "spine" / NOTES_FILE
    return dict(line.split("\t") for line in path.read_text(encoding="utf-8").splitlines()) if path.exists() else {}


def fetch_notes(data_dir: Path, today: str, get=fetch.get_text, first: str = "2026-01-02") -> tuple[dict[str, str], int]:
    """Read the weekly notes (Fridays) that aren't stored yet and the last three again; (all known, pages read). Only the CVE's number and the date are kept."""
    have = read_notes(data_dir)
    day, end, pages = date.fromisoformat(first), date.fromisoformat(today), 0
    newest = date.fromisoformat(max(have.values())) if have else day
    day = max(day, newest - timedelta(days=21))
    day += timedelta(days=(4 - day.weekday()) % 7)
    while day <= end:
        try:
            for cve in notes_cves(get(NOTES.format(day=day.isoformat()), retries=1)):
                have[cve] = min(have.get(cve, "9"), day.isoformat())
            pages += 1
        except fetch.FetchError:
            pass                                    # no note that week, or not yet
        day += timedelta(days=7)
    (data_dir / "spine" / NOTES_FILE).write_text("".join(f"{c}\t{d}\n" for c, d in sorted(have.items(), key=lambda x: _order(x[0]))), encoding="utf-8")
    return have, pages


# ---------------------------------------------------------------- which product, and what kind

class Scope:
    """catalog/scope.yaml: the kind of every component on the watchlist, and the products that were judged and left off."""

    def __init__(self, cfg: dict):
        self.kind = {cid: kind for kind in KINDS for cid in (cfg.get("components") or {}).get(kind) or []}
        self.products: dict[str, dict] = {}
        for e in cfg.get("products") or []:
            for name in e["names"]:
                vendor, _, product = name.partition(" / ")
                self.products[product_key(vendor, product)] = e

    @classmethod
    def load(cls, path: Path) -> "Scope":
        return cls(yaml.safe_load(path.read_text(encoding="utf-8")) or {})

    def of(self, f: dict) -> dict | None:
        return next((e for i in f["ids"] if i["product"] and (e := self.products.get(product_key(i["vendor"], i["product"])))), None)


def validate(cfg: dict, components: set[str]) -> list[str]:
    errors, seen = [], {}
    for kind, ids in (cfg.get("components") or {}).items():
        if kind not in KINDS:
            errors.append(f"scope.yaml: unknown kind {kind}")
        for cid in ids or []:
            if cid in seen:
                errors.append(f"scope.yaml: {cid} is under {seen[cid]} and {kind}")
            if cid not in components:
                errors.append(f"scope.yaml: {cid} is not in components.yaml")
            seen[cid] = kind
    errors += [f"scope.yaml: {cid} has no kind" for cid in sorted(components - set(seen))]
    names: set[str] = set()
    for i, e in enumerate(cfg.get("products") or [], 1):
        where = f"scope.yaml, product entry {i}"
        if e.get("is") not in ("server", "minor", "out"):
            errors.append(f"{where}: `is` must be server, minor or out")
        if not str(e.get("why") or "").strip() or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(e.get("decided") or "")):
            errors.append(f"{where}: needs `why` and `decided` (YYYY-MM-DD)")
        for n in e.get("names") or [None]:
            if not isinstance(n, str) or " / " not in n:
                errors.append(f"{where}: {n!r} must read 'vendor / product', as the CVE record names them")
            elif cve_watch.norm(n.split(" / ", 1)[1]) in cve_watch.PLACEHOLDER_NAMES:
                errors.append(f"{where}: {n} names no product")
            elif (key := product_key(*n.split(" / ", 1))) in names:
                errors.append(f"{where}: {n} is there twice")
            else:
                names.add(key)
    return errors


class Finder(sweep.Products):
    """sweep.Products, which finds the component a record is about, made fast enough for half a million records."""

    def __init__(self, components, data_dir: Path):
        super().__init__(components, data_dir)
        self.exact: dict[tuple[str, str], list] = {}
        self.slow = []                                   # patterns that end in * or look at the title
        for m in self.matchers:
            for want in m.entries:
                key = next((k for k in ("product", "package", "cpe") if k in want), None)
                names = want.get(key) or []
                if key is None or "title" in want or any(n.endswith("*") for n in names):
                    self.slow.append((m, want))
                else:
                    for n in names:
                        self.exact.setdefault((key, n.lower() if key == "cpe" else cve_watch.norm(n)), []).append((m, want))
        common = Counter(w for _, telling in self.names.values() for w in telling)
        self.by_word: dict[str, list[str]] = {}
        for cid, (_, telling) in self.names.items():
            self.by_word.setdefault(min(sorted(telling), key=lambda w: common[w]), []).append(cid)
        self.said = {cid: f" {' '.join(sweep._words(self.full[cid]))} " for cid in self.names}

    def find(self, f: dict) -> str | None:
        ids, title = f["ids"], f["title"]
        hits = [x for i in ids for key in (("product", cve_watch.norm(i["product"])), ("package", cve_watch.norm(i["package"])), *(("cpe", c.lower()) for c in i["cpes"]))
                for x in self.exact.get(key, ())]
        # WPScan files every plugin under the vendor "Unknown", which would fit any vendor's "A2*".
        sure = [i for i in ids if not i["product"] or cve_watch.norm(i["vendor"]) not in cve_watch.PLACEHOLDER_NAMES]
        for m, want, those in [(m, w, ids) for m, w in hits] + [(m, w, sure) for m, w in self.slow]:
            if m._entry_matches(want, those, title):
                return m.id
        for i in ids:
            if i["product"] and (cid := self.filed.get(product_key(i["vendor"], i["product"]))):
                return cid
        # The same rule as in sweep.Products.of, asked only of the components whose rarest telling word is there.
        named = set(sweep._words(" ".join([title, *(f"{i['vendor']} {i['product']}" for i in ids)])))
        text = sweep._words(f["text"])
        said, found = f" {' '.join(text)} ", []
        for word in named | set(text):
            for cid in self.by_word.get(word, ()):
                whole, telling = self.names[cid]
                if (len(telling) > 1 and self.said[cid] in said) or \
                        (telling <= named and (len(telling) > 1 or whole == telling and any(whole in (set(sweep._words(i["product"])), set(sweep._words(i["vendor"]))) for i in ids))):
                    found.append((len(whole), cid))
        return max(found)[1] if found else None


# ---------------------------------------------------------------- the rules

def levels(assertions) -> dict[str, str]:
    """{CVE: the strongest exploitation level in the census's statements}"""
    out: dict[str, str] = {}
    for a in assertions:
        if level := a.get("exploitation"):
            for cve in a["cves"]:
                if cve not in out or EXPLOITATION.index(level) < EXPLOITATION.index(out[cve]):
                    out[cve] = level
    return out


def evidence(f: dict, entry: dict, stated: dict[str, str] | None = None, noted: bool = False) -> tuple[list[str], list[str], list[str]]:
    """(who confirms attacks, who reports them without being enough, what exploit code is public).
    `stated`: {CVE: the strongest exploitation level that the census's own statements give it}."""
    said = (stated or {}).get(f["cve"], "")
    confirmed = [n for n, yes in (("kev", "k" in entry), ("vulncheck", f["vulncheck"] or "vc" in entry), ("cisa", f["ssvc"][:1] == "a"),
                                  ("statement", said == "exploited")) if yes]
    reported = [n for n, yes in (("eu", "eu" in entry), ("vulncheck-note", noted)) if yes]
    code = sweep.armed(entry) + [n for n, yes in (("cisa-poc", f["ssvc"][:1] == "p"), ("reference", f["exploit_ref"]),
                                       ("shown", said.startswith("demonstrated"))) if yes]
    return confirmed, reported, code


def decide(f: dict, kind: str | None, scope: dict | None, confirmed: list[str], reported: list[str], code: list[str], today: str, quiet: bool = False) -> tuple[str, str]:
    """(answer, the rule that gave it). CONTRIBUTING.md, "What belongs on the watchlist", in its order.
    `quiet`: a component with `cve_watch: false` in components.yaml whose flaws come by the dozen (browsers, the Linux kernel): only attacks count."""
    judged = (scope or {}).get("is")
    if judged == "out":
        return "out", "product out of scope"
    if kind is None and judged == "server":
        kind = "server"
    if f["score"] is None:
        if kind and not quiet and (confirmed or f["published"] >= (date.fromisoformat(today) - timedelta(days=RECENT)).isoformat()):
            return "score", "no CVSS score"
        return "below", "no CVSS score"
    if f["score"] < 7:
        return "below", "below 7.0"
    network = "AV:N" in f["vector"].split("/")
    open_critical = f["score"] >= 9 and notable.no_login(f["vector"])
    tools = [c for c in code if c in ("metasploit", "nuclei")]
    if confirmed:
        if kind:
            return "list", "exploited, 7.0 or higher"
        return "scope", "exploited, in a product nobody has judged" if not judged else "exploited, in a product judged minor"
    if reported and judged not in ("minor", "out"):
        return ("read", "said to be exploited: " + " and ".join(reported)) if kind else ("scope", "said to be exploited, in a product nobody has judged")
    if quiet:
        return "wait", "not exploited"
    if kind == "shared" and network and code:
        return "list", "shared component with public exploit code"
    if kind == "engine" and open_critical:
        return "list", "critical and open in a vendor engine"
    if kind == "engine" and network and code:
        return "list", "vendor engine with public exploit code"
    if kind == "product" and open_critical and code:
        return "list", "critical and open, with public exploit code"
    if kind:
        return "wait", "not exploited" if kind == "server" else "no exploitation or exploit code known"
    if judged:
        return "out", "minor product, not exploited"
    if open_critical and tools:
        return "scope", "critical and open with a public tool, in a product nobody has judged"
    return "below", "product not listed, no confirmed attack"


class Judge:
    """Everything the rules need besides the record itself."""

    def __init__(self, cat, scope: Scope, lookup: dict[str, dict], data_dir: Path, today: str, stated: dict[str, str] | None = None, finder: Finder | None = None):
        self.scope, self.lookup, self.today, self.stated = scope, lookup, today, stated
        self.noted = read_notes(data_dir)
        self.quiet = {c.id for c in cat.components.values() if not c.cve_watch and (scope.kind.get(c.id) == "shared" or c.id == "linux-kernel")}
        self.home = {cve: c.id for c in cat.components.values() if not c.fill for cve in c.cves}
        self.finder = finder or Finder([c for c in cat.components.values() if not c.fill], data_dir)

    def __call__(self, f: dict) -> dict:
        cid = self.home.get(f["cve"]) or (self.finder.find(f) if f["score"] is None or f["score"] >= 7 else None)
        confirmed, reported, code = evidence(f, self.lookup.get(f["cve"]) or {}, self.stated, f["cve"] in self.noted)
        answer, rule = decide(f, self.scope.kind.get(cid) if cid else None, self.scope.of(f), confirmed, reported, code, self.today, cid in self.quiet)
        return {"cve": f["cve"], "published": f["published"], "answer": answer, "rule": rule, "component": cid or "", "score": f["score"],
                "evidence": "+".join(confirmed + reported + code), "vendor": f["vendor"], "product": f["product"], "title": " ".join((f["title"] or f["text"]).split())[:110]}


# ---------------------------------------------------------------- every CVE

_judge: Judge | None = None


def _start(judge: Judge) -> None:
    global _judge
    _judge = judge


def _part(archive: Path, i: int, n: int) -> list[dict]:
    with zipfile.ZipFile(archive) as z:
        names = sorted(x for x in z.namelist() if x.endswith(".json") and x.rsplit("/", 1)[-1].startswith("CVE-"))
        out = []
        for name in names[i::n]:
            try:
                f = facts(json.loads(z.read(name)))
            except (ValueError, zipfile.BadZipFile):
                f = None
            if f:
                out.append(_judge(f))
        return out


def every(archive: Path, judge: Judge, workers: int = 4) -> list[dict]:
    """Every published CVE of the CVE Program's daily archive, judged. The outer zip holds a zip, which is unpacked beside it."""
    with zipfile.ZipFile(archive) as outer:
        inner = next((n for n in outer.namelist() if n.endswith(".zip")), None)
        if inner:
            archive = Path(outer.extract(inner, archive.parent / "triage-cves"))
    parts = workers * 4
    with ProcessPoolExecutor(workers, initializer=_start, initargs=(judge,)) as pool:
        rows = [r for part in pool.map(partial(_part, archive), range(parts), [parts] * parts) for r in part]
    return sorted(rows, key=lambda r: _order(r["cve"]))


def _order(cve: str) -> tuple[int, int]:
    _, year, number = cve.split("-")
    return int(year), int(number)


def records(cves: list[str], get=fetch.get) -> tuple[dict[str, dict], list[str]]:
    """({CVE: its facts}, those that couldn't be read or aren't published), read one by one from the CVE list."""
    out, missing = {}, []
    with ThreadPoolExecutor(WORKERS) as pool:
        for cve, record in zip(cves, pool.map(lambda c: notable._record(c, get), cves)):
            f = facts(record) if record else None
            if f:
                out[cve] = f
            else:
                missing.append(cve)
    return out, missing


def attacked(row: dict) -> bool:
    return "exploited" in row["rule"] and row["answer"] in ASK


def queue(rows: list[dict], listed: set[str], candidates: dict[str, tuple[str, str]]) -> tuple[list[dict], list[dict]]:
    """(what somebody has to look at, the backlog), newest first. The queue holds the flaws without a decision that are attacked or said to be, and
    those published since the rules began to look forward; the backlog, the older ones that nobody is known to attack. A candidate that was
    judged comes back only when an attack is confirmed."""
    now, older = [], []
    for r in rows:
        if r["answer"] not in ASK or r["cve"] in listed:
            continue
        if held := candidates.get(r["cve"]):
            if held[1] in ("out-of-scope", "needs-decision") or not (r["answer"] == "list" and attacked(r)):
                continue
        (now if attacked(r) or r["published"] >= SINCE else older).append(r)
    newest = lambda r: (r["published"], _order(r["cve"]))
    return sorted(now, key=newest, reverse=True), sorted(older, key=newest, reverse=True)


def _cell(value) -> str:
    return " ".join(str("" if value is None else value).split())


def write(path: Path, rows: list[dict], fields=QUEUE) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\t".join(fields) + "\n" + "".join("\t".join(_cell(r.get(k)) for k in fields) + "\n" for r in rows), encoding="utf-8")


# ---------------------------------------------------------------- does it agree with what was decided by hand?

def expected(listed: dict[str, str], candidates: dict[str, tuple[str, str]]) -> dict[str, str]:
    """{CVE: the answer a person gave}. `wait` stands for every candidate that was left off for now."""
    out = {c: "list" for c in listed}
    for cve, (_, status) in candidates.items():
        if status in ("not-exploited", "out-of-scope"):
            out[cve] = "off"
    return out


def compare(rows: list[dict], truth: dict[str, str]) -> dict:
    """How the program's answers stand to the decisions made by hand. A question (read, scope, score) is neither right nor wrong."""
    count: Counter = Counter()
    wrong = []
    for r in rows:
        want = truth.get(r["cve"])
        if not want:
            continue
        got = "list" if r["answer"] == "list" else "asks" if r["answer"] in ASK else "off"
        count[want, got] += 1
        if got not in ("asks", want):
            wrong.append({**r, "decided": want})
    return {"count": count, "wrong": wrong}


# ---------------------------------------------------------------- a sample for somebody to check

def sample(rows: list[dict], n: int, seed: str, done: set[str] = frozenset()) -> list[dict]:
    """n answers to check, the same for the same seed: from each kind of answer in turn, so the rare ones that matter are looked at as often
    as the many that don't, and none that was checked before."""
    rng = random.Random(seed)
    by: dict[str, list[dict]] = {}
    for r in rows:
        if r["cve"] not in done:
            by.setdefault(r["answer"], []).append(r)
    order = [a for a in ANSWERS if by.get(a)]
    rng.shuffle(order)
    for a in order:
        rng.shuffle(by[a])
    out: list[dict] = []
    while len(out) < n and any(by[a] for a in order):
        out += [by[a].pop() for a in order if by[a]][:n - len(out)]
    return out


# ---------------------------------------------------------------- the threat score of every CVE

def scores(data_dir: Path, lookup: dict[str, dict], cards: dict[str, dict], today: str, get=fetch.get) -> dict[str, int]:
    """{CVE: threat score}: the census's own for the flaws it carries, and for all others the score that the site's lookup gives (SCORING.md, "Looking up any CVE":
    reach is left out, so such a score can be up to 20 points too low). Raises FetchError when FIRST's EPSS files can't be read."""
    from . import shadow
    days = [shadow.plus(today, -7 * w) for w in range(shadow.WEEKS, -1, -1)]
    with ThreadPoolExecutor(4) as pool:
        weeks = list(zip(days, pool.map(lambda d: shadow.epss_on(d, get), days)))
    if not weeks[-1][1] or sum(1 for _, v in weeks if v) < shadow.WEEKS:
        raise fetch.FetchError("FIRST's daily EPSS files couldn't be read")
    out = {}
    for year in cvebase.years(data_dir):
        for row in cvebase.read_year(data_dir, year):
            cve = row["cve"]
            if (card := cards.get(cve)) and card.get("sc"):
                out[cve] = card["sc"]["t"]
            elif row["published"] and row["published"] <= today:
                out[cve] = shadow.score_one(row, lookup.get(cve) or {}, [(d, v.get(cve)) for d, v in weeks], today)["t"]
    return out


# ---------------------------------------------------------------- the first draft of an entry

def draft(record: dict, verdict: dict) -> str:
    """An incident for components.yaml and a row for community/assertions.csv, filled in from the CVE record. The versions are the CNA's own words and often
    incomplete, so it says CHECK wherever a person has to read the vendor's advisory."""
    f = facts(record)
    cna = record["containers"]["cna"]
    ranges, fixes = [], []
    for entry in cna.get("affected") or []:
        for v in entry.get("versions") or []:
            end = next((k for k in ("lessThan", "lessThanOrEqual") if v.get(k) and v[k] != "*"), None)
            if v.get("status") != "affected" or not end:
                continue
            first = str(v.get("version") or "0")
            one = {"introduced": "0" if first in ("0", "*", "n/a", "unspecified") else first, "fixed" if end == "lessThan" else "last_affected": str(v[end])}
            if one not in ranges:
                ranges.append(one)
                fixes += [one["fixed"]] if "fixed" in one else []
    word = "Critical" if (f["score"] or 0) >= 9 else "High"
    login = "no login" if "PR:N" in f["vector"].split("/") else "needs a login"
    said = f"{word} ({f['score']}), {login}: CHECK what an attacker can do. " + (f"Fixed in {', '.join(fixes)}. " if fixes else "CHECK the fixed versions. ")
    said += "In CISA KEV." if "kev" in verdict["evidence"].split("+") else "Not in CISA KEV."
    incident = {"name": f["title"] or "CHECK: a short name", "year": int(f["published"][:4]), "cves": [f["cve"]], "note": said}
    if ranges:
        incident["affected"] = [{"cves": [f["cve"]], "ranges": ranges}]
    incident["trackers"] = []
    refs = [r["url"] for r in cna.get("references") or [] if str(r.get("url", "")).startswith("https://")]
    advisory = next((r["url"] for r in cna.get("references") or [] if "vendor-advisory" in (r.get("tags") or [])), refs[0] if refs else "CHECK")
    level = "exploited" if verdict["answer"] == "list" and attacked(verdict) else ""
    row = [verdict["component"] or "CHECK", f["vendor"], f["product"], "CHECK", "fixed" if fixes else "affected", f["cve"], "community",
           f"https://www.cve.org/CVERecord?id={f['cve']}", f["published"], f"CHECK against {advisory}", level]
    text = io.StringIO()
    csv.writer(text, lineterminator="\n").writerow(row)
    return (f"# {f['cve']}: {verdict['rule']} ({verdict['evidence'] or 'no evidence of attacks'}); component {verdict['component'] or 'to be made'}\n"
            + yaml.safe_dump([incident], sort_keys=False, allow_unicode=True, width=100) + "# community/assertions.csv\n" + text.getvalue())
