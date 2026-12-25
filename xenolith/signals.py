"""Who uses a CVE, and what can catch it: data/signals/<source>.tsv, from the indexes in catalog/signal_sources.yaml.

    CVE <TAB> kind <TAB> ID <TAB> title <TAB> link

Kinds: `actor` a group, campaign or malware that a public report ties to the CVE; `ransomware` the same for a
ransomware group; `technique` the ATT&CK technique that exploits it and `impact` what that gives an attacker;
`network`, `log`, `file` and `waf` a detection rule by where it looks, a `waf` one also blocking.

A rule for a CVE says that somebody wrote one, not that it catches every attempt. No row says a flaw is
exploited: the census takes that only from the sources named in SCORING.md.
"""

from __future__ import annotations

import io
import json
import re
import tarfile
import tempfile
from datetime import date
from pathlib import Path
from typing import Iterable
from urllib.parse import quote

import yaml

from . import fetch

KINDS = ("actor", "ransomware", "technique", "impact", "network", "log", "file", "waf")
ATTACK = "https://attack.mitre.org/"
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")
_CVE_IN_NAME = re.compile(r"cve[-_ .]?(\d{4})[-_](\d{4,})", re.I)

Row = tuple[str, str, str, str, str]


def _clean(text) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip()


# ---------------------------------------------------------------- readers: what was fetched -> rows

def attack(body: bytes, source: dict) -> Iterable[Row]:
    """ATT&CK's "uses" relationships whose text names a CVE: who, and the technique it was used for."""
    objects = {o["id"]: o for o in json.loads(body)["objects"]}
    folders = {"intrusion-set": ("groups", "group"), "campaign": ("campaigns", "campaign"), "malware": ("software", "malware"), "tool": ("software", "tool")}

    def gone(o: dict) -> bool:
        return bool(o.get("revoked") or o.get("x_mitre_deprecated"))

    for r in objects.values():
        if r["type"] != "relationship" or r.get("relationship_type") != "uses" or gone(r):
            continue
        who, what = objects.get(r["source_ref"]) or {}, objects.get(r["target_ref"]) or {}
        if who.get("type") not in folders or gone(who) or gone(what):
            continue
        folder, word = folders[who["type"]]
        number = next((x["external_id"] for x in who.get("external_references") or [] if x.get("source_name") == "mitre-attack"), "")
        report = next((x["url"] for x in r.get("external_references") or [] if x.get("url")), f"{ATTACK}{folder}/{number}/")
        for cve in set(_CVE.findall(r.get("description") or "")):
            yield cve, "actor", number, f"{_clean(who['name'])} ({word})", report


def kev_attack(body: bytes, source: dict) -> Iterable[Row]:
    for m in json.loads(body)["mapping_objects"]:
        number = m.get("attack_object_id")
        if number and _CVE.fullmatch(str(m.get("capability_id"))):
            kind = "technique" if m.get("mapping_type") == "exploitation_technique" else "impact"
            yield m["capability_id"], kind, number, _clean(m.get("attack_object_name")), f"{ATTACK}techniques/{number.replace('.', '/')}/"


# One group under two names (CISA AA25-050A and AA23-353A), or in two spellings.
SAME_GROUP = {"Ghost": "Ghost (Cring)", "Cring": "Ghost (Cring)", "BlackCat": "BlackCat (ALPHV)", "ALPHV": "BlackCat (ALPHV)", "Bianlian": "BianLian"}


def ransomware(folder: Path, source: dict) -> Iterable[Row]:
    """Tables of | product | CVE | groups | reports |. "Scattered Spider*" is an affiliate of ransomware groups,
    "*Prophet Spider" sells access to them, "DarkBit+" is a suspected state actor. A row with several groups and
    several reports doesn't say which report is about whom, so there the link is the table itself."""
    for path in sorted((folder / "Vulnerabilities").glob("*.md")):
        for line in path.read_text(encoding="utf-8").splitlines():
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) < 4:
                continue
            reports = re.findall(r"\((https?://[^)\s]+)\)", cells[3]) or re.findall(r"https?://[^)\s>]+", cells[3])
            link = reports[0] if len(reports) == 1 else _file_url(source, path.relative_to(folder).as_posix())
            groups = re.sub(r"\*\*(.+?)\*\*|\[([^\]]+)\]\([^)]*\)", lambda m: m[1] or m[2], cells[2])      # without bold and links
            for cve in _CVE.findall(cells[1]):
                for group in (g.strip(" `") for g in re.split(r"[,/&]|<br\s*/?>", groups)):
                    role = "access broker" if group[:1] == "*" else {"*": "ransomware affiliate", "+": "suspected state actor"}.get(group[-1:], "")
                    if name := _clean(group.strip(" +*")):
                        name = SAME_GROUP.get(name, name)
                        yield cve, "ransomware", "", f"{name} ({role})" if role else name, link


def suricata(body: bytes, source: dict) -> Iterable[Row]:
    """One row a CVE: how many rules name it, how many of them are on, and their numbers. Commented rules are off.
    The archive also carries Snort's old rules, under the GPL: they are not read. Emerging Threats numbers them
    from 2100000 (their Snort number plus 2100000)."""
    rules: dict[str, dict[int, bool]] = {}
    with tarfile.open(fileobj=io.BytesIO(body)) as archive:
        for member in archive:
            if not member.name.endswith(".rules"):
                continue
            for line in archive.extractfile(member).read().decode("utf-8", "replace").splitlines():
                number = re.search(r"\bsid:\s*(\d+)", line)
                if not number or not re.match(r"#?\s*(?:alert|drop|reject|pass)\b", line) or not 2000000 <= int(number.group(1)) < 2800000 or 2100000 <= int(number.group(1)) < 2104000:
                    continue
                for year, rest in set(re.findall(r"cve[,:_ -]*(?:CVE-)?(\d{4})[-_](\d{4,})", line, flags=re.I)):
                    rules.setdefault(f"CVE-{year}-{rest}", {})[int(number.group(1))] = not line.startswith("#")
    for cve, numbers in rules.items():
        newest = sorted(numbers, key=lambda n: (numbers[n], n), reverse=True)
        on, many = sum(numbers.values()), len(numbers)
        state = "off by default" if not on else "on by default" if on == many else f"{on} on by default"
        title = f"{many} rule{'' if many == 1 else 's'}, {state}"
        yield cve, "network", " ".join(str(n) for n in newest[:5]) + (f" +{len(newest) - 5}" if len(newest) > 5 else ""), title, source.get("page", "")


def _rule_files(folder: Path) -> Iterable[tuple[str, str]]:
    for path in sorted(folder.rglob("*.yml")):
        text = path.read_text(encoding="utf-8", errors="replace")
        if re.search(r"cve[-_. ]?\d{4}", text, re.I):
            yield path.relative_to(folder).as_posix(), text


def sigma(folder: Path, source: dict) -> Iterable[Row]:
    for path, text in _rule_files(folder):
        try:
            rule = yaml.load(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
        except yaml.YAMLError:
            continue
        for tag in (rule or {}).get("tags") or [] if isinstance(rule, dict) else []:
            if m := re.fullmatch(r"cve\.(\d{4})[-.](\d{4,})", str(tag).lower()):
                yield f"CVE-{m.group(1)}-{m.group(2)}", "log", str(rule.get("id") or ""), _clean(rule.get("title") or path), _file_url(source, path)


def splunk(folder: Path, source: dict) -> Iterable[Row]:
    for path, text in _rule_files(folder):
        try:
            rule = yaml.load(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
        except yaml.YAMLError:
            continue
        if not isinstance(rule, dict) or rule.get("status") == "deprecated":
            continue
        for cve in {str(c).upper() for c in rule.get("cve") or (rule.get("tags") or {}).get("cve") or []}:
            if _CVE.fullmatch(cve):
                where = _clean("; ".join(map(str, rule.get("data_source") or [])))
                yield cve, "log", str(rule.get("id") or ""), _clean(rule.get("name") or path) + (f" ({where})" if where and len(where) < 90 else ""), _file_url(source, path)


def crowdsec(body: bytes, source: dict) -> Iterable[Row]:
    index = json.loads(body)
    for part in ("appsec-rules", "scenarios"):
        for name, item in (index.get(part) or {}).items():
            tags = [str(t).lower() for t in (item.get("labels") or {}).get("classification") or []]
            cves = {t[4:].upper() for t in tags if t.startswith("cve.")} | {f"CVE-{y}-{n}" for y, n in _CVE_IN_NAME.findall(name)}
            for cve in cves:
                if _CVE.fullmatch(cve):
                    yield cve, "waf" if part == "appsec-rules" else "log", name.split("/")[-1], _clean(item.get("description") or name), f"https://hub.crowdsec.net/author/{name.split('/')[0]}/{part}/{name.split('/')[-1]}"


def rule_names(names: list[str], source: dict) -> Iterable[Row]:
    """Rules whose file name carries the CVE ID; the files themselves are not fetched."""
    for path in names:
        file = path.rsplit("/", 1)[-1]
        if re.search(r"\.(?:md|png|jpe?g|svg|gif|csv|txt|zip)$", file, re.I) or re.search(r"(?:^|/)(?:workbooks|sample data|playbooks|_deprecated)/", path, re.I):
            continue
        for year, number in set(_CVE_IN_NAME.findall(file)):
            yield f"CVE-{year}-{number}", source["kind"], "", file, _file_url(source, path)


READERS = {f.__name__: f for f in (attack, kev_attack, ransomware, suricata, sigma, splunk, crowdsec, rule_names)}


def _file_url(source: dict, path: str) -> str:
    return f"https://github.com/{source['repo']}/blob/HEAD/{quote(path)}"


# ---------------------------------------------------------------- fetching and storing

def _fetched(source: dict, folder: Path):
    """What the reader wants: a file's bytes, a checked-out folder, or a repository's file names."""
    if source.get("url"):
        return fetch.get(source["url"], timeout=300)
    target = fetch.checkout(source["repo"], folder / source["id"], None if source.get("names") else source["paths"])
    return fetch.git("ls-tree", "-r", "--name-only", "HEAD", cwd=target).splitlines() if source.get("names") else target


def load_config(path: Path) -> list[dict]:
    sources = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("sources") or []
    for s in sources:
        missing = [k for k in ("id", "name", "reader", "days", "terms", "terms_url", "covers") if not s.get(k)]
        if missing or bool(s.get("url")) == bool(s.get("repo")) or s["reader"] not in READERS:
            raise ValueError(f"{path.name}: {s.get('id')}: needs {', '.join(missing) or 'a url or a repo, and a known reader'}")
    return sources


def load_state(data_dir: Path) -> dict:
    path = data_dir / "state" / "signals.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def refresh(config: Path, data_dir: Path, today: str, *, only: list[str] | None = None, log=print) -> tuple[dict[str, int], list[str]]:
    """Read every source that is due. One that fails, or comes back with much less than it had, keeps its stored rows.
    Returns {source: its rows} for those read, and the sources that kept theirs."""
    state, counts, kept = load_state(data_dir), {}, []
    with tempfile.TemporaryDirectory(prefix="signals-") as folder:
        for source in load_config(config):
            held = state.get(source["id"]) or {}
            if only and source["id"] not in only:
                continue
            if not only and held.get("read") and (date.fromisoformat(today) - date.fromisoformat(held["read"])).days < source["days"]:
                continue
            try:
                rows = sorted({tuple(map(_clean, r)) for r in READERS[source["reader"]](_fetched(source, Path(folder)), source)})
            except Exception as e:  # noqa: BLE001 - whatever one source answers, the others are read
                log(f"::warning::{source['name']} not read; its stored rows are kept ({type(e).__name__}: {str(e)[:160]})")
                kept.append(source["id"])
                continue
            if len(rows) < 0.7 * held.get("rows", 0):
                log(f"::warning::{source['name']}: {len(rows)} rows where the last read had {held['rows']}; its stored rows are kept")
                kept.append(source["id"])
                continue
            path = data_dir / "signals" / f"{source['id']}.tsv"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("".join("\t".join(r) + "\n" for r in rows), encoding="utf-8")
            state[source["id"]] = {"read": today, "rows": len(rows), "cves": len({r[0] for r in rows})}
            counts[source["id"]] = len(rows)
            path = data_dir / "state" / "signals.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n", encoding="utf-8")
            log(f"  {source['name']}: {len(rows)} rows for {state[source['id']]['cves']} CVEs")
    return counts, kept


def load(config: Path, data_dir: Path) -> dict[str, list[list[str]]]:
    """{CVE: [[source, kind, ID, title, link], ...]}, by kind and then by source as the catalog lists them."""
    out: dict[str, list[list[str]]] = {}
    for source in load_config(config):
        path = data_dir / "signals" / f"{source['id']}.tsv"
        for line in path.read_text(encoding="utf-8").splitlines() if path.exists() else []:
            cve, *rest = line.split("\t")
            out.setdefault(cve, []).append([source["id"], *rest])
    for rows in out.values():
        rows.sort(key=lambda r: KINDS.index(r[1]))
    return out


def published(config: Path, data_dir: Path) -> list[dict]:
    """The sources as docs/data/signals.json lists them: what each covers, its terms, when it was read."""
    state = load_state(data_dir)
    return [{**{k: s[k] for k in ("id", "name", "covers", "terms", "terms_url", "attribution") if s.get(k)}, **(state.get(s["id"]) or {})}
            for s in load_config(config)]
