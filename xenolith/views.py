"""What the site shows beside the score, without changing it (Ben, 31 December 2026).

- Roles: where a product usually sits (edge, server, endpoint, library, device), from catalog/roles.yaml.
- "Next in line", the one list under the top 15: the highest scores outside it, and flaws confirmed as exploited 15 to 90 days ago
  that are not in it either. The score's recency falls away after two weeks because news does; installations are not patched that fast. So
  the second kind is picked by the score without its recency points. Every flaw is there once, and the order is the score's (Ben, 31 December 2026).
- Steps: what to do before a patch is in and after it, from the vendor's words in the CVE record or, where somebody has
  read the advisory, from catalog/steps.yaml.
"""

from __future__ import annotations

import re
from datetime import date
from pathlib import Path

import yaml

ROLES = ["edge", "server", "endpoint", "library", "device"]
UNPATCHED_FROM, UNPATCHED_TO = 15, 90     # days since the flaw was confirmed as exploited
UNPATCHED_LIMIT = 15
VENDOR_TEXT = 480
# Words that only say there is no workaround, or point elsewhere. A text that goes on to give advice is kept whole.
SAYS_NOTHING = re.compile(
    r"(none( (available|known|identified))?|n/?a|not (applicable|available)|unknown|(check|see|refer to) the (github security|vendor'?s?|security) advisory\b.*"
    r"|(there (are|is) )?(currently )?no (official |known |available |other |feasible |practical )*(workarounds?|mitigations?)\b(?:(?!\bbut\b|\bhowever\b|\bother than\b)[^.;:])*"
    r"|(a )?(workarounds?|mitigations?) (for this (issue|vulnerability) )?(is|are) (either )?not available\b(?:(?!\bbut\b|\bhowever\b)[^.;:])*)[.\s]*", re.I)
INTERIM = re.compile(r"until|unable|not able|can ?not|can't|workaround|mitigat|restrict|disabl|turn(ing)? off|remov|avoid|block|do(es)? not|don't|limit|instead|or (set|use|configure)", re.I)
UPGRADE = re.compile(r"(\S+( \S+){0,3} has been released containing a fix|(please |users (are|should) |it is |we )?(recommend(ed|s)? |advised )?(to |that (you|users) )?(upgrade|update)\b)", re.I)


def load_roles(path: Path) -> dict[str, list[str]]:
    """{component id: its roles, in the order of ROLES}"""
    held = yaml.safe_load(path.read_text(encoding="utf-8"))
    if (unknown := set(held) - set(ROLES)):
        raise ValueError(f"{path.name}: unknown roles {sorted(unknown)}")
    out: dict[str, list[str]] = {}
    for role in ROLES:
        for cid in held.get(role) or []:
            if role in out.setdefault(cid, []):
                raise ValueError(f"{path.name}: {cid} is twice under {role}")
            out[cid].append(role)
    return out


def load_steps(path: Path) -> dict[str, dict]:
    """{CVE: {before, patch, after, src: [urls], on}} from catalog/steps.yaml. Every entry names the pages it was read from."""
    out = {}
    for cve, e in ((yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("steps") or {}).items():
        extra = set(e) - {"before", "patch", "after", "also", "sources", "checked"}
        if extra or not (e.get("before") or e.get("patch") or e.get("after")) or not e.get("sources") or not e.get("checked") \
                or any(not str(u).startswith("https://") for u in e["sources"]):
            raise ValueError(f"{path.name}: {cve} needs before, patch or after, https sources and a checked date" + (f"; unknown {sorted(extra)}" if extra else ""))
        held = {**{k: " ".join(e[k].split()) for k in ("before", "patch", "after") if e.get(k)}, "src": list(e["sources"]), "on": str(e["checked"])}
        for one in (str(cve).upper(), *(str(c).upper() for c in e.get("also") or [])):
            if one in out:
                raise ValueError(f"{path.name}: {one} is there twice")
            out[one] = held
    return out


def vendor_text(record: dict) -> dict[str, str]:
    """The workarounds and solutions that whoever filed the CVE wrote into its record: {"wa": ..., "sol": ...}."""
    cna = (record.get("containers") or {}).get("cna") or {}
    out: dict[str, str] = {}
    for field, key in (("workarounds", "wa"), ("solutions", "sol")):
        said = [" ".join((d.get("value") or "").replace("\\n", " ").split()) for d in cna.get(field) or [] if (d.get("lang") or "en").lower().startswith("en")]
        text = " ".join(dict.fromkeys(t for t in said if t and not SAYS_NOTHING.fullmatch(t)))
        text = re.sub(r"\[([^\]]+)\]\(\s*https?://[^)\s]+\s*\)", r"\1", text).replace("```", "").replace("`", "").replace("**", "")
        if len(text) > VENDOR_TEXT:             # whole sentences where there is one to stop at: half a command is worse than none
            cut = text[:VENDOR_TEXT - 1]
            end = max(cut.rfind(". "), cut.rfind("! "))
            text = (cut[:end + 1] if end > VENDOR_TEXT // 3 else cut.rsplit(" ", 1)[0]) + " …"
        if text:
            out[key] = text
    if "wa" in out and UPGRADE.match(out["wa"]) and not INTERIM.search(out["wa"]):      # "Upgrade to 3.3" is the fix, not a way round it
        out = {"sol": out.get("sol") or out["wa"]}
    return out


def confirmed(card: dict) -> str | None:
    """The day a flaw was confirmed as exploited: CISA's KEV listing, or outside KEV the first dated report that says so (`since`)."""
    return card.get("k") or (card.get("since") if card.get("x") == "exploited" else None)


def unpatched(pool: list[dict], top: list[dict], cards: dict[str, dict], today: str) -> list[dict]:
    """The items outside the top list with a flaw confirmed 15 to 90 days ago, by that flaw's score without recency."""
    shown = {c for t in top for c in t["cves"]}
    day, out = date.fromisoformat(today), []
    for t in pool:
        held = []
        for cve in t["cves"]:
            card = cards.get(cve) or {}
            since = confirmed(card)
            if cve in shown or not since or "sc" not in card or not UNPATCHED_FROM <= (day - date.fromisoformat(since)).days <= UNPATCHED_TO:
                continue
            sc = card["sc"]
            held.append((round(sc["x"] + sc["p"] + sc["s"], 1), since, cve))
        if held:
            points, since, cve = max(held)
            card = cards[cve]
            out.append({"c": t["c"], "v": cve, "more": len(held) - 1, "head": card.get("hd") or [t["component"], t["title"]], "since": since,
                        "kev": bool(card.get("k")), "points": points, "t": card["sc"]["t"], "u": card.get("u", 0), "n": card.get("n", 0), "cves": [c for *_, c in held],
                        **({"rw": True} if card.get("rw") else {}), **({"role": card["role"]} if card.get("role") else {})})
    out.sort(key=lambda r: (-r["points"], r["since"], r["v"]))
    return out[:UNPATCHED_LIMIT]


def next_in_line(earlier: list[dict], still: list[dict], top: list[dict], cards: dict[str, dict]) -> list[dict]:
    """`earlier` (the highest scores outside the top list) and `still` (from `unpatched`) as one list by the threat score, each flaw once."""
    shown, out = {c for t in top for c in t["cves"]}, []
    picks = [(t["c"], t["score"]["v"], t["cves"], [t["component"], t["title"]]) for t in earlier if t["score"].get("v")]
    for c, v, cves, head in picks + [(r["c"], r["v"], r["cves"], r["head"]) for r in still]:
        left = [x for x in cves if x not in shown and "sc" in cards.get(x, {})]
        if not left:
            continue
        v = v if v in left else max(left, key=lambda x: cards[x]["sc"]["t"])
        shown |= set(left)
        card = cards[v]
        since, sc = confirmed(card), card["sc"]
        out.append({"c": c, "v": v, "more": len(left) - 1, "head": card.get("hd") or head, "t": sc["t"],
                    "state": "kev" if card.get("k") else "exploited" if since or "act" in sc else "attempted" if card.get("x") == "attempted" else "none",
                    **({"since": since} if since else {}), "u": card.get("u", 0), "n": card.get("n", 0),
                    **({"rw": True} if card.get("rw") else {}), **({"role": card["role"]} if card.get("role") else {})})
    out.sort(key=lambda r: (-r["t"], -round(sum(cards[r["v"]]["sc"][k] for k in "xrps"), 1), r["v"]))
    return out
