"""Replay the threat score over past dates and see how early it ranks what CISA later lists as exploited.

    python tools/backtest.py --epss DIR --cves FILE --msf FILE --nuclei FILE [--ssvc FILE] [--out report.json]

Needs numpy, which the census itself does not. What the files hold and where they come from: SCORING.md, "The backtest".
Every input is taken as it stood on the day being replayed, except where a line of the report says otherwise.

The question: of the flaws that are not in CISA KEV on a day, which reach it in the next 30 (or 90) days, and how high did each
way of ranking place them that day? This tests the score on flaws nobody had confirmed yet. It can't test how well the
score orders flaws that are already confirmed, because no public source says which of those were attacked most afterwards.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import itertools
import json
import re
import sys
from concurrent.futures import ProcessPoolExecutor
from datetime import date, timedelta
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from xenolith import scoring  # noqa: E402

TOPS = (15, 50, 100, 250, 1000)
YOUNG = 90                 # flaws this new are scored in full
EPSS_MIN = 0.03            # so are older ones that had this EPSS in the last 90 days, or a public exploit; the rest get a short form (`brief`)
D = date.fromisoformat
G: dict = {}


def plus(day: str, n: int) -> str:
    return (D(day) + timedelta(days=n)).isoformat()


def first_adds(path: Path) -> dict[str, str]:
    """{path in the repository: the day it was first added} from `git log --format=@%cI --name-status --diff-filter=A`, newest first."""
    day, out = "", {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("@"):
            day = line[1:11]
        elif line.strip():
            out[line.split("\t")[-1]] = day
    return out


def load(a) -> dict:
    cves = {}
    for line in open(a.cves, encoding="utf-8"):
        f = line.rstrip("\n").split("\t")
        if len(f) == 10 and f[1]:
            cves[f[0]] = {"pub": f[1], "cvss": float(f[3]) if f[3] else None, "vec": f[5], "by": f[4],
                          "ssvc": {"e": f[6], "a": f[7], "i": f[8], "ts": f[9]} if f[9] else None}
    kev = {c: v["added"] for c, v in json.loads((ROOT / "data/spine/kev_watchlist.json").read_text(encoding="utf-8"))["cves"].items()}
    lookup = json.loads((ROOT / "data/spine/lookup.json").read_text(encoding="utf-8"))["cves"]
    msf, nuclei = first_adds(a.msf), {}
    for path, day in first_adds(a.nuclei).items():
        if (m := re.search(r"CVE-\d{4}-\d+", path, re.I)):
            nuclei[m[0].upper()] = min(day, nuclei.get(m[0].upper(), day))
    module = {}
    for c, e in lookup.items():
        days = [msf[m["p"]] for m in e.get("m") or [] if m.get("t") == "exploit" and m["p"] in msf]
        if days:
            module[c] = min(days)
    weeks, names, scores = [], {}, []
    for path in sorted(Path(a.epss).glob("*.csv.gz")):
        with gzip.open(path, "rt", encoding="utf-8") as f:
            next(f)
            rows = [(r[0], float(r[1])) for r in csv.reader(f) if r[0].startswith("CVE-")]
        weeks.append(path.name[:10])
        scores.append((np.array([names.setdefault(c, len(names)) for c, _ in rows]), np.array([v for _, v in rows], dtype=np.float32)))
    table = np.full((len(weeks), len(names)), np.nan, dtype=np.float32)
    for w, (at, v) in enumerate(scores):
        table[w, at] = v
    early = json.loads(Path(a.ssvc).read_text(encoding="utf-8")) if a.ssvc else {}
    return {"cves": cves, "kev": kev, "module": module, "nuclei": nuclei, "weeks": weeks, "names": list(names), "epss": table, "early": early}


def ssvc_on(cve: str, day: str) -> dict | None:
    """CISA's answers as they stood that day.

    The date inside an answer can't be trusted for a flaw that reached KEV: CISA turns "none" into "active" at the listing and often
    leaves the older date as it was, so the record of today would tell the past what comes. Before its listing such a flaw therefore gets
    only what CISA's repository held by that day (`early`: commit day and answers), and nothing when that isn't on file."""
    now = G["cves"][cve]["ssvc"]
    if G["kev"].get(cve, "0") <= day:          # never listed, or listed already
        return now if now and now["ts"] <= day else None
    old = [v for v in G["early"].get(cve, []) if v[0] <= day]
    return {"e": old[-1][1], "a": old[-1][2], "i": old[-1][3], "ts": old[-1][4]} if old else None


def cvss_on(cve: str, day: str, ssvc: str = "dated") -> tuple[float | None, str]:
    """The CVSS score and vector that day. CISA adds a score where the vendor gave none, together with its assessment and so often on the
    day of the KEV listing: such a score counts from the assessment on. A score of the vendor's own is taken as if it had always been there."""
    rec = G["cves"][cve]
    late = rec["by"] == "a" and ssvc != "trusted" and not ssvc_on(cve, day)
    return (None, "") if late else (rec["cvss"], rec["vec"])


def ssvc_as(how: str, cve: str, day: str) -> dict | None:
    now = G["cves"][cve]["ssvc"]
    return {"none": None, "dated": ssvc_on(cve, day), "trusted": now if now and now["ts"] <= day else None}[how]


def exploit_on(cve: str, day: str) -> bool:
    return min(G["module"].get(cve, "9"), G["nuclei"].get(cve, "9")) <= day


def brief(cve: str, epss: float, day: str) -> list[float]:
    """The parts of an old flaw with a low EPSS and no exploit: no recent development, so no recency. Its 90-day likelihood is at most
    three times its EPSS, which is under three points here."""
    parts = []
    for how in PART:
        parts += [scoring.NOT_KEV_MAX * min(1.0, 3 * epss), 0.0, scoring._severity(cvss_on(cve, day, how)[0], ssvc_as(how, cve, day), {})]
    return parts


def inputs(cve: str, i: int, w: int, ssvc: str) -> dict:
    """What `scoring.score` is told about one flaw in week w. Reach is left at 0: which products the census lists was decided later."""
    rec, day, col = G["cves"][cve], G["weeks"][w], G["epss"][:, i]
    now = float(col[w]) if col[w] == col[w] else None
    high = None
    for v in range(max(1, w - 8), w + 1):               # a rise of ten points in a week, to a new 90-day high (the site looks at one day)
        before = col[max(0, v - 13):v]
        before = before[~np.isnan(before)]
        if len(before) and col[v] - before[-1] >= scoring.EPSS_JUMP and col[v] > before.max():
            high = G["weeks"][v]
    first = int(np.argmax(~np.isnan(col)))
    history = {}
    if now is not None and np.nanmax(col[max(0, w - 13):w + 1]) > 0.001:
        # The windows start every 30 days from the first score; EPSS is on file weekly, so each takes the Monday before.
        for d in scoring.lev_dates(G["weeks"][first], day):
            v = first + (D(d) - D(G["weeks"][first])).days // 7
            if v <= w and col[v] == col[v]:
                history[d] = float(col[v])
    s = ssvc_as(ssvc, cve, day)
    cvss, vector = cvss_on(cve, day, ssvc)
    xp = {}
    if G["module"].get(cve, "9") <= day:
        xp["msf"] = [{"t": "exploit"}]
    if G["nuclei"].get(cve, "9") <= day:
        xp["nuclei"] = ["yes"]
    return {"today": day, "epss": now, "lev_recent_value": scoring.lev_recent(history, G["weeks"][first], day) if history else None, "epss_high": high,
            "published": rec["pub"], "cvss": cvss, "cvss_vector": vector, "xp": xp or None, "ssvc": s}


def snapshot(w: int) -> dict:
    """One day: the flaws not in KEV, their parts under each reading of SSVC, and when CISA listed them."""
    day, ids, rows = G["weeks"][w], [], []
    col, peak = G["epss"][w], np.fmax.reduce(G["epss"][max(0, w - 13):w + 1])
    for i, cve in enumerate(G["names"]):
        rec = G["cves"].get(cve)
        if not rec or col[i] != col[i] or rec["pub"] > day or G["kev"].get(cve, "9") <= day:
            continue
        new = rec["pub"] >= plus(day, -YOUNG)
        if not (new or peak[i] >= EPSS_MIN or exploit_on(cve, day)):
            parts = brief(cve, float(col[i]), day)
        else:
            parts = []
            for how in PART:
                r = scoring.score(**inputs(cve, i, w, how))
                parts += [r["x"], r["r"], r["s"]]
        ids.append(cve)
        v = ssvc_on(cve, day)
        rows.append([float(col[i]), cvss_on(cve, day)[0] or 0.0, bool(v and v["a"] == "yes" and v["i"] == "total"), exploit_on(cve, day),
                     (D(day) - D(rec["pub"])).days, (D(G["kev"][cve]) - D(day)).days if cve in G["kev"] else 99999, *parts])
    return {"day": day, "ids": ids, "m": np.array(rows, dtype=np.float32)}


EPSS, CVSS, AT, ARMED, AGE, UNTIL = range(6)
PART = {"none": 6, "dated": 9, "trusted": 12}      # which column each reading of CISA's assessments starts at


def total(m, how="dated", w=(1.0, 1.0, 1.0)):
    p = PART[how]
    return w[0] * m[:, p] + w[1] * m[:, p + 1] + w[2] * m[:, p + 2]


WRONG = "Score, believing the dates in today's records (wrong: it leaks)"
RANKS = {
    "Score": lambda m: total(m),
    "Score without CISA's assessments": lambda m: total(m, "none"),
    "Score without recency": lambda m: total(m, "dated", (1, 0, 1)),
    WRONG: lambda m: total(m, "trusted"),
    "EPSS": lambda m: m[:, EPSS],
    "CVSS": lambda m: m[:, CVSS],
    "Newest first": lambda m: -m[:, AGE],
    "Published in the last 90 days, by EPSS": lambda m: (m[:, AGE] <= YOUNG) * 2 + m[:, EPSS],
    "Published in the last 90 days, by CVSS": lambda m: (m[:, AGE] <= YOUNG) * 20 + m[:, CVSS],
    "Public exploit, then EPSS": lambda m: m[:, ARMED] * 2 + m[:, EPSS],
    "SSVC automatable and total, then EPSS": lambda m: m[:, AT] * 2 + m[:, EPSS],
}


def places(value, m) -> np.ndarray:
    """Places from 1, best first. Ties go to the higher EPSS, then to a fixed shuffle, so no tie is broken by luck of the file's order."""
    noise = np.random.default_rng(7).random(len(value))
    order = np.lexsort((noise, -m[:, EPSS], -value))
    out = np.empty(len(value), dtype=int)
    out[order] = np.arange(1, len(value) + 1)
    return out


def measure(place, hit) -> list[float]:
    """Hits in each of TOPS, then the mean precision at the hits (average precision)."""
    at = np.sort(place[hit])
    return [float((at <= n).sum()) for n in TOPS] + [float(np.mean(np.arange(1, len(at) + 1) / at)) if len(at) else 0.0]


def interval(rows, base=None, seed=3) -> list[float]:
    """95% interval of the pooled recall (or of its lead over `base`), drawing whole months again 2,000 times."""
    rows, rng = np.array(rows, dtype=float), np.random.default_rng(seed)
    pick = rng.integers(0, len(rows), (2000, len(rows)))
    share = rows[pick, 0].sum(1) / np.maximum(1, rows[pick, 1].sum(1))
    if base is not None:
        base = np.array(base, dtype=float)
        share = share - base[pick, 0].sum(1) / np.maximum(1, base[pick, 1].sum(1))
    return [round(float(x), 4) for x in np.percentile(share, (2.5, 97.5))]


FULL = (40, 25, 15)        # exploitation, recency, severity; reach is 0 here, so these share 80 points
GRID = [FULL] + [g for g in itertools.product(range(10, 71, 10), range(0, 41, 5), range(0, 41, 5)) if sum(g) == 80 and g != FULL]


def day_result(w: int) -> dict:
    """Everything the report needs from one day: for each way of ranking and each window, the hits in each of TOPS, average precision, listings."""
    s = snapshot(w)
    m = s["m"]
    out = {"day": s["day"], "flaws": len(s["ids"]), "ranks": {}, "weights": {}}
    added = [c for c, d in G["kev"].items() if s["day"] < d <= plus(s["day"], 30)]
    out["window"] = [len(added), sum(c in G["cves"] and G["cves"][c]["pub"] > s["day"] for c in added)]
    anywhere = np.zeros(len(m), dtype=bool)
    for name, value in [*((n, f(m)) for n, f in RANKS.items()), *((g, total(m, "dated", np.array(g) / FULL)) for g in GRID)]:
        place = places(value, m)
        got = {days: [*measure(place, hit := m[:, UNTIL] <= days), int(hit.sum())] for days in (30, 90)}
        out["ranks" if isinstance(name, str) else "weights"][name] = got
        if isinstance(name, str) and name != WRONG:
            anywhere |= place <= 100
    out["any_top_100"] = int((anywhere & (m[:, UNTIL] <= 30)).sum())
    out["days"] = {c: int(u) for c, u in zip(s["ids"], m[:, UNTIL]) if u <= 90}
    return out


def pooled(got) -> list[float]:
    """Recall in the top 100 and top 1,000 over all days together, and mean average precision."""
    got = np.array(got)
    return [round(float(got[:, 2].sum() / got[:, -1].sum()), 4), round(float(got[:, 4].sum() / got[:, -1].sum()), 4), round(float(got[:, len(TOPS)].mean()), 4)]


def rankings(results, days: int) -> dict:
    raw = {n: np.array([r["ranks"][n][days] for r in results]) for n in RANKS}
    out = {}
    for name, got in raw.items():
        base = raw["EPSS"]
        young = raw["Published in the last 90 days, by EPSS"]
        out[name] = {"recall": {n: round(float(got[:, k].sum() / got[:, -1].sum()), 4) for k, n in enumerate(TOPS)},
                     "found": {n: int(got[:, k].sum()) for k, n in enumerate(TOPS)}, "average_precision": round(float(got[:, len(TOPS)].mean()), 4),
                     "interval_100": interval(got[:, [2, -1]]), "lead_over_epss_100": interval(got[:, [2, -1]], base[:, [2, -1]]),
                     "lead_over_epss_1000": interval(got[:, [4, -1]], base[:, [4, -1]]), "lead_over_new_by_epss_100": interval(got[:, [2, -1]], young[:, [2, -1]]), "lead_over_new_by_epss_1000": interval(got[:, [4, -1]], young[:, [4, -1]])}
    if days > 31:           # the windows overlap, so months are not independent and an interval over them would be too narrow
        for row in out.values():
            for k in [k for k in row if k.startswith(("interval", "lead"))]:
                del row[k]
    return {"listed": int(raw["EPSS"][:, -1].sum()), "different_flaws": len({c for r in results for c, u in r["days"].items() if u <= days}), "flaws_per_day": int(np.mean([r["flaws"] for r in results])), "ranks": out}


def weights(results, days=30) -> dict:
    """Other shares for the parts, chosen on 2025 and tried on 2026."""
    res = {"/".join(map(str, g)): {y: pooled([r["weights"][g][days] for r in results if r["day"][:4] == y]) for y in ("2025", "2026")} for g in GRID}
    now = "/".join(map(str, FULL))
    lead = {}
    for g in GRID[1:]:
        a, b = (np.array([r["weights"][x][days] for r in results]) for x in (g, FULL))
        lead["/".join(map(str, g))] = {"found_1000": int(a[:, 4].sum()), "found_15": int(a[:, 0].sum()), "lead_1000": interval(a[:, [4, -1]], b[:, [4, -1]])}
    best = max((k for k in res if k != now), key=lambda k: (res[k]["2025"][1], res[k]["2025"][0]))
    return {"columns": ["recall in the top 100", "recall in the top 1,000", "average precision"], "now": {now: res[now]}, "best_of_2025": {best: res[best]},
            "better_than_now_in_both": {c: sum(all(res[k][y][i] > res[now][y][i] for y in ("2025", "2026")) for k in res) for i, c in ((0, "top 100"), (1, "top 1,000"))},
            "tried": len(GRID) - 1, "leads": lead, "all": res}


def shaken() -> dict:
    """How much of today's top 15 stays when one part's weight goes up or down by a quarter (the site's own cards, reach included)."""
    cards = json.loads((ROOT / "docs/data/cves.json").read_text(encoding="utf-8"))["cves"]
    today = max(c["sc"]["dev"] for c in cards.values() if c.get("sc", {}).get("dev"))
    rows = [(cve, [c["sc"][k] for k in "xrps"]) for cve, c in cards.items() if c.get("sc") and scoring.listable(c["sc"].get("dev"), today)]
    m = np.array([v for _, v in rows])
    top = lambda w: {rows[i][0] for i in np.argsort(-(m @ np.array(w)), kind="stable")[:15]}
    base = top((1, 1, 1, 1))
    return {f"{part} {sign}25%": len(base & top([1 + (k == i) * (0.25 if sign == "+" else -0.25) for k in range(4)]))
            for i, part in enumerate(("exploitation", "recency", "reach", "severity")) for sign in "+-"}


def weekly(w: int) -> list[tuple[str, int]]:
    """The top 15 as the site would have built it that week from every CVE, KEV entries included, reach at 0."""
    day, col, out = G["weeks"][w], G["epss"][w], []
    for i, cve in enumerate(G["names"]):
        rec, added = G["cves"].get(cve), G["kev"].get(cve, "9")
        if not rec or rec["pub"] > day:
            continue
        listed = added <= day
        if not (listed and added >= plus(day, -120)) and not (col[i] == col[i] and (rec["pub"] >= plus(day, -YOUNG) or col[i] >= EPSS_MIN or exploit_on(cve, day))):
            continue
        r = scoring.score(**inputs(cve, i, w, "dated"), kev_added=added if listed else None)
        if scoring.listable(r.get("dev"), day):
            out.append((-r["t"], -float(col[i]) if col[i] == col[i] else 0.0, cve))
    return [c for *_, c in sorted(out)[:60]]


def lists(tops: list[list[str]]) -> dict:
    """What the weekly top 15 showed: of each KEV listing, whether it came up, for how long, and what is still young when it leaves."""
    weeks, kev = G["weeks"], G["kev"]
    out = {}
    for n in (15, 50):
        shown: dict[str, list[str]] = {}
        for day, top in zip(weeks, tops):
            for c in top[:n]:
                shown.setdefault(c, []).append(day)
        added = [c for c, d in kev.items() if weeks[0] <= d <= plus(weeks[-1], -28) and c in G["cves"]]
        after = {c: [d for d in shown.get(c, []) if d >= kev[c]] for c in added}
        before = [c for c in added if any(d < kev[c] for d in shown.get(c, []))]
        last = [(D(max(v)) - D(kev[c])).days for c, v in after.items() if v]
        slots = [kev.get(c, "9") <= day for day, top in zip(weeks, tops) for c in top[:n]]
        out[n] = {"listed_by_cisa": len(added), "shown_after_listing": sum(map(bool, after.values())), "shown_before_listing": len(before),
                  "median_days_ahead": float(np.median([(D(kev[c]) - D(min(shown[c]))).days for c in before])) if before else None,
                  "median_age_when_last_shown": float(np.median(last)) if last else None, "share_of_places_already_in_kev": round(float(np.mean(slots)), 3),
                  "changed_each_week": round(float(np.mean([len(set(b[:n]) - set(a[:n])) for a, b in zip(tops, tops[1:])])), 2)}
    return out


def unpatched_gap(tops) -> dict:
    """How many flaws listed 15 to 90 days before each week the top 15 no longer showed: what the second list is for."""
    left, total_ = [], []
    for day, top in zip(G["weeks"], tops):
        old = [c for c, d in G["kev"].items() if plus(day, -90) <= d <= plus(day, -15)]
        total_.append(len(old))
        left.append(len(set(old) - set(top[:15])))
    return {"listed_15_to_90_days_before": round(float(np.mean(total_)), 1), "of_them_not_in_the_top_15": round(float(np.mean(left)), 1)}


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name in ("epss", "cves", "msf", "nuclei"):
        p.add_argument(f"--{name}", required=True, type=Path)
    p.add_argument("--ssvc", type=Path)
    p.add_argument("--out", type=Path)
    a = p.parse_args()
    G.update(load(a))
    last = max(G["kev"].values())
    weeks = G["weeks"]
    months = [w for w, d in enumerate(weeks) if w >= 13 and (w == 0 or weeks[w - 1][:7] != d[:7])]     # the first Monday of each month
    with ProcessPoolExecutor(4) as pool:
        later = pool.map(weekly, range(len(weeks)), chunksize=4)
        results = list(pool.map(day_result, months))
        tops = list(later)
    report = {"kev_through": last, "days": [r["day"] for r in results]}
    for days in (30, 90):
        whole = [r for r in results if plus(r["day"], days) <= last]
        for label, some in (("", whole), ("_2025", [r for r in whole if r["day"] < "2026"]), ("_2026", [r for r in whole if r["day"] >= "2026"])):
            report[f"kev_within_{days}{label}"] = rankings(some, days)
    done = [r for r in results if plus(r["day"], 30) <= last]
    report["windows_30"] = {"listed_by_cisa": sum(r["window"][0] for r in done), "published_after_the_day": sum(r["window"][1] for r in done),
                            "in_any_method's_top_100": sum(r["any_top_100"] for r in done)}
    report["weights"] = weights([r for r in results if plus(r["day"], 30) <= last])
    report["top_15_when_a_weight_moves"] = shaken()
    report["weekly_lists"] = lists(tops)
    report["second_list"] = unpatched_gap(tops)
    text = json.dumps(report, indent=1)
    if a.out:
        a.out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
