"""A second set of weights, compared with the score in the background (Ben's request, 31 December 2026).

The backtest (SCORING.md) found divisions of the points that place more of CISA's coming listings in the top 1,000 than the score's
own does, but it chose the best of 38 on 250 listings. This is the fair test: one division, written down beforehand (`scoring.SHADOW`),
against flaws that nobody knows about yet. It changes no score, no list and no page.

Every 30 days it takes all published CVEs that CISA KEV doesn't list and ranks them in four orders: by the score, by the second
weights, by EPSS, and by EPSS among the flaws of the last 90 days. It keeps the first 1,000 of each in data/history/second_weights.json.
Thirty days later it looks up what CISA listed in the meantime, notes each listing's place in each order and forgets the lists.
Nothing can leak back, because an order is on file before the listing it is measured by.

Both scores here leave reach out: which products the census covers is often decided by an attack. Two inputs are simpler than the site's: "no login
needed", which a public exploit has to meet for its floor, is read from CISA's "automatable", and the EPSS history is one file for each of
the last thirteen weeks. An exploited flaw outside KEV counts as confirmed as it does in the CVE lookup: by CISA's assessment, the EU's list or a
CVE record of VulnCheck's. The date of the assessment isn't on file, so it gives no recency.
"""

from __future__ import annotations

import gzip
import json
import random
import zlib
from array import array
from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta
from pathlib import Path

from . import cvebase, fetch, scoring
from .sources.epss import EPSS_ARCHIVE
from .sweep import armed

FILE = "second_weights.json"
DAYS = 30                   # an order is measured by the listings of the 30 days after it, and a new one starts then
KEEP = 1000
TOPS = (15, 100, 1000)
WEEKS = 13
YOUNG = 90
ORDERS = ("score", "second", "epss", "new_by_epss")
ENOUGH = 200                # listings that were on file, before the comparison says anything; it is judged once, on the snapshots that first reach this
RULES = 1                   # raise it when this file ranks differently: snapshots of other rules stop counting
SSVC = {"e": {"n": "none", "p": "poc", "a": "active"}, "a": {"y": "yes", "n": "no"}, "i": {"p": "partial", "t": "total"}}


def plus(day: str, n: int) -> str:
    return (date.fromisoformat(day) + timedelta(days=n)).isoformat()


def second(parts: dict) -> float:
    """The total of one flaw's parts (x, r, p, s) under the second weights."""
    return sum(parts.get(k, 0.0) * scoring.SHADOW[name] / scoring.WEIGHTS[name]
               for k, name in (("x", "exploitation"), ("r", "recency"), ("p", "reach"), ("s", "severity")))


def epss_on(day: str, get=fetch.get) -> dict[str, float]:
    """FIRST's scores of that day, or of the nearest of the three days before it."""
    for back in range(4):
        try:
            text = gzip.decompress(get(EPSS_ARCHIVE.format(date=plus(day, -back)), timeout=120)).decode("utf-8")
        except fetch.FetchError as e:
            if e.code is None:          # no answer at all: three more tries for each of fourteen files could take an hour
                return {}
            continue
        except (OSError, EOFError, zlib.error):
            continue
        out = {}
        for line in text.splitlines():
            if line.startswith("CVE-"):
                cve, value = line.split(",")[:2]
                out[cve] = float(value)
        if out:
            return out
    return {}


def score_one(row: dict, entry: dict, weeks: list[tuple[str, float | None]], day: str) -> dict:
    """The score's parts for a flaw outside KEV. `weeks`: (day, EPSS) of the last weeks, oldest first, today's last."""
    letters = row["ssvc"]
    ssvc = {k: SSVC[k].get(letters[i], "") for i, k in enumerate("eai")} if len(letters) == 3 else None
    known = [(d, v) for d, v in weeks if v is not None]
    now = known[-1][1] if known and known[-1][0] == day else None
    high = None
    for i in range(1, len(known)):
        if round(known[i][1] - known[i - 1][1], 5) >= scoring.EPSS_JUMP and known[i][1] > max(v for _, v in known[:i]):
            high = known[i][0]
    # LEV's windows start every 30 days from the publication on; only those of the last 90 days count, so the count starts at the first of them.
    first = date.fromisoformat(row["published"])
    behind = (date.fromisoformat(day) - first).days - scoring.LEV_RECENT_DAYS
    start = (first + timedelta(days=scoring.LEV_WINDOW * (behind // scoring.LEV_WINDOW + 1 if behind >= 0 else 0))).isoformat()
    history = {}
    for d in scoring.lev_dates(start, day):
        before = [v for w, v in known if w <= d]
        if before:
            history[d] = before[-1]
    tools, said = armed(entry), (entry.get("vc") or {}).get("added")
    return scoring.score(
        today=day, epss=now, lev_recent_value=scoring.lev_recent(history, start, day) if history else None, epss_high=high,
        published=row["published"], cvss=float(row["score"]) if row["score"] else None, ssvc=ssvc,
        listed=(entry.get("eu") or {}).get("added"), level="exploited" if said else None, level_date=said,
        xp={"msf": [{"t": "exploit"}] if "metasploit" in tools else [], "nuclei": "nuclei" in tools} if tools else None,
        cvss_vector="/PR:N" if ssvc and ssvc["a"] == "yes" else None)


def orders(rows, lookup: dict[str, dict], kev: set[str], history: list[tuple[str, dict[str, float]]], day: str) -> tuple[dict[str, list[str]], int]:
    """({order: its first 1,000 CVEs}, flaws ranked)."""
    today = history[-1][1]
    past = []
    for d, scores in history:
        column = array("f", [-1.0]) * len(today)
        for i, cve in enumerate(today):
            if (v := scores.get(cve)) is not None:
                column[i] = v
        past.append((d, column))
    at = {cve: i for i, cve in enumerate(today)}
    recent = plus(day, -YOUNG)
    pool = []
    for row in rows:
        cve = row["cve"]
        if cve not in at or cve in kev or not row["published"] or row["published"] > day:
            continue
        i = at[cve]
        sc = score_one(row, lookup.get(cve) or {}, [(d, round(c[i], 5) if c[i] >= 0 else None) for d, c in past], day)
        epss = today[cve]
        pool.append((cve, {"score": sc["x"] + sc["r"] + sc["s"], "second": second({**sc, "p": 0.0}), "epss": epss,
                           "new_by_epss": epss + 2 * (row["published"] >= recent)}, epss))
    # Ties go to the higher EPSS, then to a fixed shuffle, the same in every order.
    return {name: [cve for cve, *_ in sorted(pool, key=lambda x: (-round(x[1][name], 4), -x[2], zlib.crc32(x[0].encode())))[:KEEP]] for name in ORDERS}, len(pool)


def settle(snapshot: dict, kev: dict[str, str], published: dict[str, str]) -> dict:
    """What CISA listed in the 30 days after the snapshot, and where each listing stood in each order (None: below 1,000)."""
    end = plus(snapshot["day"], DAYS)
    listed = sorted(c for c, d in kev.items() if snapshot["day"] < d <= end)
    old = [c for c in listed if published.get(c, "9") <= snapshot["day"]]
    place = {name: {c: i for i, c in enumerate(ids, 1)} for name, ids in snapshot["orders"].items()}
    return {"day": snapshot["day"], "until": end, **{k: snapshot[k] for k in STAMP}, "flaws": snapshot["flaws"],
            "listed": len(listed), "not_published_yet": len(listed) - len(old),
            "places": {c: [place[name].get(c) for name in ORDERS] for c in old}}


STAMP = ("method", "weights", "against", "rules")


def stamp() -> dict:
    """What a snapshot was made with. One made with anything else doesn't count."""
    return {"method": scoring.VERSION, "weights": scoring.SHADOW, "against": scoring.WEIGHTS, "rules": RULES}


def summary(done: list[dict]) -> dict:
    """How many of the listings each order had in its top 15, 100 and 1,000. Only snapshots of the present weights and
    rules count, and none after the one that reaches ENOUGH listings, so the result can't change with another look."""
    now, places = [], []
    for d in done:
        if all(d.get(k) == v for k, v in stamp().items()) and len(places) < ENOUGH:
            now.append(d)
            places += d["places"].values()
    return {"snapshots": len(now), "listings": len(places),
            "lead": lead(places) if len(places) >= ENOUGH else None,
            "found": {name: {n: sum(1 for p in places if p[i] and p[i] <= n) for n in TOPS} for i, name in enumerate(ORDERS)}}


def lead(places: list[list]) -> tuple[float, float]:
    """95% interval of how many more of the listings, as a share, the second weights have in their top 1,000 than the score: listings drawn again 10,000 times."""
    gain = [bool(p[1]) - bool(p[0]) for p in places]
    rng = random.Random(1)
    drawn = sorted(sum(rng.choices(gain, k=len(gain))) / len(gain) for _ in range(10000))
    return drawn[250], drawn[-251]


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"open": [], "done": []}


def run(data_dir: Path, today: str, get=fetch.get, log=print) -> bool:
    """Settle what is due and take a new snapshot when the last one is 30 days old. False when a snapshot was due and EPSS couldn't be read."""
    path = data_dir / "history" / FILE
    store = load(path)
    # Settled for good, so only once CISA's file has been read after the window's last day.
    read = json.loads((data_dir / "spine" / "enrich.json").read_text(encoding="utf-8"))["sources"].get("kev", {}).get("ok", "")
    due = [s for s in store["open"] if plus(s["day"], DAYS) < min(read, today)]
    fresh = all(plus(s["day"], DAYS) <= today for s in store["open"])
    if not due and not fresh:
        return True
    lookup = json.loads((data_dir / "spine" / "lookup.json").read_text(encoding="utf-8"))["cves"]
    kev = {c: v["k"]["a"] for c, v in lookup.items() if "k" in v}
    rows = [r for y in cvebase.years(data_dir) for r in cvebase.read_year(data_dir, y)]
    if due:
        published = {r["cve"]: r["published"] for r in rows if r["cve"] in kev}
        store["done"] += [settle(s, kev, published) for s in due]
        store["open"] = [s for s in store["open"] if s not in due]
    ok = True
    if fresh:
        days = [plus(today, -7 * w) for w in range(WEEKS, -1, -1)]
        with ThreadPoolExecutor(4) as pool:
            history = list(zip(days, pool.map(lambda d: epss_on(d, get), days)))
        if not history[-1][1] or sum(1 for _, v in history if v) < WEEKS:
            log("shadow: FIRST's daily EPSS files couldn't be read; trying again tomorrow")
            ok = False
        else:
            got, flaws = orders(rows, lookup, set(kev), history, today)
            store["open"].append({"day": today, **stamp(), "flaws": flaws, "orders": got})
    lines = ",\n".join(json.dumps(s, separators=(",", ":")) for s in store["open"]), ",\n".join(json.dumps(s, separators=(",", ":")) for s in store["done"])
    path.write_text('{"open":[\n%s\n],"done":[\n%s\n]}\n' % lines, encoding="utf-8")
    return ok


def report(store: dict, cards: dict[str, dict], today: str) -> list[str]:
    """What `python -m xenolith shadow` prints. `cards`: the site's scored flaws (docs/data/cves.json)."""
    w = lambda x: "/".join(str(x[k]) for k in ("exploitation", "recency", "reach", "severity"))
    s = summary(store["done"])
    out = [f"Exploitation/recency/reach/severity: the score {w(scoring.WEIGHTS)}, the second weights {w(scoring.SHADOW)}"]
    for o in store["open"]:
        both = len(set(o["orders"]["score"]) & set(o["orders"]["second"]))
        out.append(f"Waiting: {o['flaws']} flaws ranked on {o['day']}, measured after {plus(o['day'], DAYS)}; the two top 1,000s share {both}")
    out.append(f"Measured: {s['listings']} KEV listings after {s['snapshots']} snapshots" + (f" (nothing is concluded before {ENOUGH}; the counts below aren't a verdict)" if s["listings"] < ENOUGH else ""))
    if s["listings"]:
        out.append("  order".ljust(16) + "".join(f"top {n}".rjust(10) for n in TOPS))
        out += [f"  {name}".ljust(16) + "".join(str(s["found"][name][n]).rjust(10) for n in TOPS) for name in ORDERS]
    if s["lead"]:
        out.append("The second weights' lead in the top 1,000: {:+.1%} to {:+.1%} of the listings (95%). SCORING.md says what that means.".format(*s["lead"]))
    pool = [(c, k) for c, k in cards.items() if k.get("sc") and scoring.listable(k["sc"].get("dev"), today)]
    top = lambda f: [c for c, k in sorted(pool, key=lambda x: (f(x[1]["sc"]), x[1].get("e") or 0, x[0]), reverse=True)[:15]]
    a, b = top(lambda sc: sum(sc[k] for k in "xrps")), top(second)
    out.append(f"Among the site's {len(pool)} flaws with news in the last 90 days, the two top 15s share {len(set(a) & set(b))}")
    name = lambda c: f"{c} {', '.join(cards[c].get('hd') or [])}"
    out += [f"  only by the score:  {name(c)}" for c in a if c not in b] + [f"  only by the second: {name(c)}" for c in b if c not in a]
    return out
