"""What changed for each CVE, and when.

Each build compares the CVE cards it is about to publish with the ones already published and
appends the differences that matter to a remediation team to `data/history/changes.jsonl`
(one JSON object per line: date, cve, kind, text). The log is append-only; the site shows the
newest entries on each CVE card and on the Threats tab.

Daily score drift is not logged. A threat score is logged when it moves to another band, and an
EPSS score when it moves by `scoring.EPSS_JUMP` (ten points) or more between two builds: the same
size of move the scoring method counts as a development. Entries written before 18 December 2026
logged EPSS by invented "bands" (under 1%, 1 to 10%, 10 to 50%, over 50%); the log keeps them, and
`present()` restates the ones that were a ten-point move and leaves the rest out of what is shown.

The top 15 is logged too (`rank_events`): a flaw entering or leaving it, or moving three or more
places since the newest earlier day's list, which is kept in `data/history/ranks.json`. The log is
append-only with one exception: a day's rank lines follow that day's last build (`set_ranks`).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from . import scoring

EXPLOITATION = {"none": "no known exploitation", "poc": "public proof of concept", "active": "exploited in the wild"}
EXPLOIT_SOURCES = {"msf": "Metasploit module", "nuclei": "Nuclei detection template", "edb": "Exploit-DB entry"}
PER_CVE = 12        # entries kept on a card
RECENT = 8          # of the newest day, sent to the Threats tab (it shows five)


def _deadline(d: list) -> str:
    return "next system upgrade" if d[0] == 0 else f"{d[0]} days" + (" and forensic triage" if d[1] else "")


def pct(e: float) -> str:
    """An EPSS probability as the site prints it: 25.2%, 0.41%. Never rounded up to 100%."""
    p = min(e * 100, 99.9)
    return f"{p:.1f}%" if p >= 10 else f"{p:.2f}%"


def epss_move(old: float | None, new: float | None) -> str | None:
    """The log text for an EPSS move of ten points or more, or None for a smaller one."""
    if old is None or new is None or round(abs(new - old), 5) < scoring.EPSS_JUMP:
        return None
    return f"EPSS {'rose' if new > old else 'fell'} from {pct(old)} to {pct(new)}"


def diff(old: dict, new: dict) -> list[tuple[str, str]]:
    """[(kind, text)] for one CVE: what differs between its published card and its new one."""
    out: list[tuple[str, str]] = []
    if new.get("k") and not old.get("k"):
        out.append(("kev", f"Added to CISA KEV ({new['k']})"))
    so, sn = old.get("ssvc"), new.get("ssvc")
    if sn and not so:
        out.append(("ssvc", f"CISA published its assessment: {EXPLOITATION[sn['e']]}; automatable: {sn['a']}; {sn['i']} control"))
    elif sn and so:
        if sn["e"] != so["e"]:
            out.append(("ssvc", f"CISA exploitation assessment: {EXPLOITATION[so['e']]} → {EXPLOITATION[sn['e']]}"))
        if sn["a"] != so["a"]:
            out.append(("ssvc", f"CISA automatable: {so['a']} → {sn['a']}"))
        if sn["i"] != so["i"]:
            out.append(("ssvc", f"CISA technical impact: {so['i']} → {sn['i']}"))
    if (new.get("kx") or {}).get("ft") and not (old.get("kx") or {}).get("ft") and old.get("kx"):
        out.append(("kev", "CISA now requires forensic triage"))
    bo, bn = old.get("bod"), new.get("bod")
    if bo and bn and bo != bn:
        out.append(("bod", f"Federal deadline (BOD 26-04): internet-facing {_deadline(bo['x'])} → {_deadline(bn['x'])}; "
                           f"internal {_deadline(bo['n'])} → {_deadline(bn['n'])}"))
    xo, xn = old.get("xp") or {}, new.get("xp") or {}
    for key, label in EXPLOIT_SOURCES.items():
        if key in xn and key not in xo:
            out.append(("exploit", f"{label} published"))
    if new.get("euvd") and not old.get("euvd"):
        out.append(("euvd", f"Listed on the EU exploited-vulnerabilities list ({new['euvd']['id']})"))
    co, cn = (old.get("cvss") or {}).get("score"), (new.get("cvss") or {}).get("score")
    if co is not None and cn is not None and co != cn:
        out.append(("cvss", f"CVSS {co:.1f} → {cn:.1f}"))
    moved = epss_move(old.get("e"), new.get("e"))
    if moved:
        out.append(("epss", moved))
    to, tn = (old.get("sc") or {}).get("t"), (new.get("sc") or {}).get("t")
    if to is not None and tn is not None and scoring.band(to) != scoring.band(tn):
        out.append(("score", f"Threat score band: {scoring.band(to)} → {scoring.band(tn)} ({tn})"))
    xo_level, xn_level = old.get("x"), new.get("x")
    if xn_level and xn_level != xo_level and xn_level in ("exploited", "attempted"):
        out.append(("report", "A vendor or responder reports attacks" if xn_level == "exploited" else "Exploit attempts reported"))
    return out


def update(path: Path, published: dict[str, dict] | None, cards: dict[str, dict], today: str, same_method: bool = True) -> list[dict]:
    """Append today's differences to the log and return the whole log, oldest first.

    The first run only creates the log: with nothing published to compare against, or with
    fields the published cards never had, every card would otherwise log a "change" that is
    really the feature arriving. `same_method` is False on the build that changes the scoring
    method, so band moves caused by the new arithmetic are not logged as events.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    first = not path.exists()
    log = [] if first else [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    fresh: list[dict] = []
    if not first and published:
        seen = {(e["date"], e["cve"], e["text"]) for e in log}
        for cve in sorted(cards):
            old = published.get(cve)
            if not old:
                continue
            for kind, text in diff(old, cards[cve]):
                if kind == "score" and not same_method:
                    continue
                if (today, cve, text) not in seen:
                    fresh.append({"date": today, "cve": cve, "kind": kind, "text": text})
    if first or fresh:
        with path.open("a", encoding="utf-8") as f:
            for e in fresh:
                f.write(json.dumps(e, ensure_ascii=False) + "\n")
    return log + fresh


def per_cve(log: list[dict]) -> dict[str, list[list[str]]]:
    """{cve: its newest entries, newest first}. Pass the entries as shown (see `present`)."""
    out: dict[str, list[list[str]]] = {}
    for e in log:
        out.setdefault(e["cve"], []).append([e["date"], e["text"]])
    return {c: v[-PER_CVE:][::-1] for c, v in out.items()}


# ---------------------------------------------------------------- what the site and the feeds show

LEGACY_EPSS = "EPSS band: "
LEGACY_BANDS = {"low": (0.0, 0.01), "medium": (0.01, 0.1), "high": (0.1, 0.5), "critical": (0.5, 2.0)}   # the lines the old entries were drawn by


def legacy_scores(entry: dict, daily: dict | None) -> tuple[float, float] | None:
    """(score before, score after) for an old "EPSS band" entry, read from the daily EPSS series.

    The entry names the score it saw. That score is often still there a day or two later, so of
    the last days that hold it, the one where the score arrived (the largest move from the day
    before) is the day the entry is about.
    """
    dates = (daily or {}).get("dates") or []
    row = ((daily or {}).get("s") or {}).get(entry["cve"])
    if not row:
        return None
    have = [(d, v) for d, v in zip(dates, row) if v is not None and d <= entry["date"]]
    if len(have) < 2:
        return None
    try:
        seen = float(entry["text"].rsplit("(", 1)[1].rstrip("%)"))
    except (IndexError, ValueError):
        seen = None
    near = [i for i in range(max(len(have) - 4, 1), len(have)) if seen is not None and round(have[i][1] * 100, 1) == seen]
    at = max(near, key=lambda i: (abs(have[i][1] - have[i - 1][1]), i)) if near else len(have) - 1
    # The build compared with the card then published, which could be days old (a CVE new to the
    # watchlist, a missed refresh). The entry names the band that card was in, so the score
    # before is the nearest earlier one inside that band; failing that, the day before.
    named = re.match(r"EPSS band: (\w+) → ", entry["text"])
    lo, hi = LEGACY_BANDS.get(named.group(1), (0.0, 2.0)) if named else (0.0, 2.0)
    before = next((have[j][1] for j in range(at - 1, max(at - 15, -1), -1) if lo <= have[j][1] < hi), have[at - 1][1])
    return before, have[at][1]


def present(entry: dict, daily: dict | None = None) -> dict | None:
    """The entry as the site and feeds show it, or None when it is not shown.

    Only the old "EPSS band" entries differ from what the log holds. One that was a move of ten
    points or more is restated as that move; the others were crossings of a line this project
    drew itself, and are left out. The two scores are read from the entry's own `was` and `now`
    (added to each old entry on 18 December 2026 by tools/annotate_epss_entries.py, so the
    restating does not depend on how far back the daily series reaches) and, for an entry
    without them, from the series. `id_text` keeps the logged words, so a feed entry's ID does
    not change when its wording does; a rank event's ID is its first word, so the entry for a
    flaw entering the list stays one entry if a later build the same day changes its rank.
    """
    text = entry["text"]
    if entry["kind"] == "rank":
        return {**entry, "id_text": text.split(" ", 1)[0]}
    if not text.startswith(LEGACY_EPSS):
        return {**entry, "id_text": text}
    scores = (entry["was"], entry["now"]) if "was" in entry and "now" in entry else legacy_scores(entry, daily)
    moved = epss_move(*scores) if scores else None
    return {**{k: v for k, v in entry.items() if k not in ("was", "now")}, "text": moved, "id_text": text} if moved else None


# What leads when a day's events are cut to a few lines: government action and attacks first,
# drift in a forecast last.
KIND_ORDER = ["kev", "report", "rank", "bod", "exploit", "euvd", "ssvc", "score", "epss", "cvss"]


RANK_MOVE = 3           # a move of this many places or more inside the top 15 is logged
RANK_DAYS = 35          # days of top-15 lists kept


def item_id(t: dict) -> str:
    """What a top-15 item is called from one day to the next: its component and first CVE."""
    return f"{t['c']}/{t['cves'][0]}"


def ranks_update(path: Path, today: str, threats: list[dict]) -> tuple[str | None, list[dict]]:
    """Store today's top 15 and return (day, list) for the newest earlier day, or (None, []).

    A day keeps the list of its last build. The file is committed by the daily refresh, so the
    site can say what moved since the day before without reading git history.
    """
    store = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"days": {}}
    days = store.setdefault("days", {})
    days[today] = [{"id": item_id(t), "c": t["c"], "v": t["score"].get("v") or t["cves"][0], "t": t["score"]["t"], "title": t.get("title", "")}
                   for t in threats]
    for old in sorted(days)[:-RANK_DAYS]:
        del days[old]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"days": dict(sorted(days.items()))}, ensure_ascii=False, indent=0) + "\n", encoding="utf-8")
    earlier = [d for d in days if d < today]
    if not earlier:
        return None, []
    return max(earlier), days[max(earlier)]


def rank_events(prev: list[dict], threats: list[dict], scores: dict[str, int] | None = None) -> list[tuple[str, str]]:
    """[(cve, text)] for what moved between the earlier day's top 15 and today's.

    `scores` gives today's score for an item that left the list ({item id: score}).
    """
    if not prev:
        return []
    was = {p["id"]: (i + 1, p) for i, p in enumerate(prev)}
    now = {item_id(t): (i + 1, t) for i, t in enumerate(threats)}
    out: list[tuple[str, str]] = []
    for key, (rank, t) in now.items():
        cve, score = t["score"].get("v") or t["cves"][0], t["score"]["t"]
        if key not in was:
            out.append((cve, f"Entered the top {len(threats)} at rank {rank} (score {score})"))
            continue
        old_rank, p = was[key]
        if abs(old_rank - rank) >= RANK_MOVE:
            places = abs(old_rank - rank)
            change = f"score {p['t']} to {score}" if p["t"] != score else f"score {score}"
            out.append((cve, f"{'Rose' if rank < old_rank else 'Fell'} {places} places to rank {rank} ({change})"))
    for key, (old_rank, p) in was.items():
        if key not in now:
            today_score = (scores or {}).get(key)
            out.append((p["v"], f"Left the top {len(prev)} (was rank {old_rank}" + (f"; score {p['t']} to {today_score})" if today_score is not None and today_score != p["t"] else ")")))
    return out


def set_ranks(path: Path, log: list[dict], today: str, events: list[tuple[str, str]]) -> list[dict]:
    """Make today's rank events in the log match today's list, and return the whole log.

    A day's list is that of its last build (`ranks_update`), so its events are too: a later
    build on the same day replaces the day's rank lines instead of adding to them. Otherwise an
    early build would leave "entered at rank 15" in the log for a flaw the day's final list no
    longer holds. Only today's rank lines are ever rewritten; every other line stays as it is.
    """
    fresh = [{"date": today, "cve": cve, "kind": "rank", "text": text} for cve, text in events]
    held = [e for e in log if e["date"] == today and e["kind"] == "rank"]
    if held == fresh:
        return log
    keep = []
    for line in path.read_text(encoding="utf-8").splitlines() if path.exists() else []:
        if not line.strip():
            continue
        e = json.loads(line)
        if not (e.get("date") == today and e.get("kind") == "rank"):
            keep.append(line)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(line + "\n" for line in keep + [json.dumps(e, ensure_ascii=False) for e in fresh]), encoding="utf-8")
    return [e for e in log if not (e["date"] == today and e["kind"] == "rank")] + fresh
