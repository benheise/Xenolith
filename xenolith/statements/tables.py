"""Statement feeds that come as one table or list, each with a reader of its own.

A reader yields (url, date, title, {CVE: rows}) per document. An empty url means the feed says one thing
per CVE and its page follows from the CVE number (Debian). Only what the source states is taken: a list
that describes affected versions in prose gives a row where the fixed versions are listed, and nothing where
the reader would have to guess.
"""

from __future__ import annotations

import csv
import html
import io
import json
import re
import tempfile
import time
from collections import defaultdict
from pathlib import Path
from typing import Iterator
from urllib.parse import unquote

import yaml

from .. import fetch
from ..sources import enrich
from . import aix, names, netapp, readers, remedies
from .packages import clip, leads, some, version_numbers
from .readers import CVE, Rows

Document = tuple[str, str, str, dict[str, Rows]]


def _json(url: str, local: Path | None):
    return json.loads(local.read_bytes()) if local else fetch.get_json(url, timeout=300)


def debian(feed: dict, local: Path | None) -> Iterator[Document]:
    yield "", "", "", readers.debian_tracker(_json(feed["base"], local), names.debian)


def apple(feed: dict, local: Path | None) -> Iterator[Document]:
    """SOFA (Mac Admins): each macOS, iOS and iPadOS release with the CVEs Apple says it fixes."""
    for part, product in (("macos", "macOS"), ("ios", "iOS and iPadOS")):
        data = _json(feed["base"].format(part=part), local / f"{part}.json" if local else None)
        for version in data.get("OSVersions") or []:
            for r in version.get("SecurityReleases") or []:
                cves = [c for c in r.get("CVEs") or {} if CVE.fullmatch(c)]
                page = str(r.get("SecurityInfo") or "")
                if not cves or not page.startswith("https://"):
                    continue
                name = str(r.get("UpdateName") or r.get("ProductVersion") or "").strip()
                rows = {("f", clip(f"fixed in {name}" + (f" ({r['Build']})" if r.get("Build") else ""))): {("Apple", product)}}
                yield page, str(r.get("ReleaseDate") or "")[:10], f"About the security content of {name}", {c: rows for c in cves}


def _section(text: str, heading: str) -> list[str]:
    """The lines under a heading of a Markdown text, without links, markup and bullet points."""
    m = re.search(r"(?:^|\n)[#*\s]*(?:" + heading + r")[^\n]*\n(.*?)(?=\n[#*]{2,}|\n#+ |\Z)", text, re.S | re.I)
    lines = [re.sub(r"[*`\\]", "", re.sub(r"\[([^]]*)\]\([^)]*\)|https?://\S+", r"\1", x)).strip(" -\t") for x in m.group(1).splitlines()] if m else []
    return [x for x in lines if x]


K8S_VERSION = re.compile(r"(?<![\w.#@-])v?\d+\.\d+(?:\.\d+)?(?:-[a-z]+\.\d+)?(?![\w-]|\.\d)", re.I)
# The project's own parts all ship with Kubernetes. The rest are products with versions of their own, named in the title or the version list.
K8S_PARTS = re.compile(r"\b(?:kube-?(?:apiserver|let|ctl|proxy|adm)|kube-controller-manager|kube-scheduler|kubernetes (?=v?\d))", re.I)
K8S_PROJECTS = [(re.compile(pattern, re.I), name) for pattern, name in (
    (r"\bingress[- ]nginx\b|\bnginx\.ingress\b", "ingress-nginx"), (r"\bImage Builder\b", "Kubernetes Image Builder"),
    (r"\bKubernetes C# client\b", "Kubernetes C# client"), (r"\bCSI Driver for (?:SMB|NFS)\b", ""), (r"\bHeadlamp\b", "Headlamp"),
    (r"@kubernetes/client-node\b", "Kubernetes JavaScript client"), (r"\b[a-z0-9]+(?:-[a-z0-9]+)*-(?:csi-driver|csi-proxy|controller|provider-[a-z]+)\b(?!-)", ""))]


# Entries from before the feed had headings: "Versions prior to 1.15.0, 1.14.4, 1.13.8, and 1.12.10 are affected."
K8S_PROSE = re.compile(r"\b(?P<all>all kubernetes versions) are affected|\b(?:(?P<name>[a-z][\w-]+) )?versions (?:prior to|before|older than) (?P<below>v?\d+\.\d[\d.]*\d(?:(?:, and|,| and) v?\d+\.\d[\d.]*\d)*)", re.I)


def _kubernetes_versions(text: str) -> list[str]:
    affected = _section(text, r"(?:Affected|Vulnerable) Versions?|What versions are affected")
    if not affected and (m := K8S_PROSE.search(text)):
        affected = [m["all"] or f"{m['name'] or 'Kubernetes'} < {m['below']}"]
    return affected


def _kubernetes_product(title: str, affected: list[str]) -> str:
    text = " ".join(affected)
    if not K8S_PARTS.search(text):
        for pattern, name in K8S_PROJECTS:
            m = pattern.search(text) or pattern.search(title)
            if m:
                return name or m.group()
    return "Kubernetes"


def kubernetes(feed: dict, local: Path | None) -> Iterator[Document]:
    """The Kubernetes project's CVE feed. Entries that list the affected versions; one advisory can hold several CVEs."""
    documents: dict[str, tuple[str, str, dict[str, Rows]]] = {}
    for item in _json(feed["base"], local).get("items") or []:
        cve, title = str(item.get("id") or ""), str(item.get("summary") or "")
        text = str(item.get("content_text") or "").replace("\r", "")
        affected, fixed = _kubernetes_versions(text), _section(text, r"Fixed Versions?")
        if not CVE.fullmatch(cve) or not affected:
            continue
        named = re.compile(r"^\W*(?:kubernetes )?(?:[a-z@][\w./@-]*?(?:-[a-z]\w*)+|kubelet|kubectl|kubernetes)(?: controller)?:?\s+(?=[<>=v\d]|all\b)", re.I)
        fixes = [m.group() for line in fixed if (m := K8S_VERSION.search(line))]
        fixes += [m for line in affected for m in re.findall(r"\b(?:fixed|resolved) in (v?\d+\.\d+[\w.-]*\w)", line)]
        if not fixes:                                        # "Upgrade ingress-nginx to v1.11.5, v1.12.1, or any later version."
            fixes = [v for told in re.findall(r"\bupgrad\w* [\w -]{0,40}?to ((?:(?:, |,? (?:or|and) )?v?\d+\.\d+\.\d+)+)", text, re.I) for v in K8S_VERSION.findall(told)]
        ranges = [re.sub(r"\s*[(,]?\s*\b(?:fixed|resolved) in\b.*$", "", named.sub("", line)) for line in affected if len(line) < 120]
        ranges = [re.sub(r"^All (.*?)(?: are affected\.?)?$", r"all \1", r) for r in ranges]
        what = "affected " + ", ".join(ranges or ["versions in the advisory"])
        # "Versions allowing mitigation: v1.9.0" is no fix: that release brings the setting that somebody still has to turn on.
        allowing = [v for line in _section(text, r"Versions allowing mitigation") for v in K8S_VERSION.findall(line)]
        mitigated = "w" if _section(text, r"Mitigations?|How do I mitigate this vulnerability") else "a"
        if allowing and not fixed:
            row = ("w", f"{what}; {', '.join(dict.fromkeys(allowing))} and later only allow the mitigation")
        elif fixes:
            row = ("f", f"fixed in {', '.join(dict.fromkeys(fixes))}; {what}")
        elif re.search(r"\bno fix\b|^none\b", " ".join(fixed), re.I):
            row = (mitigated, what)
        elif re.search(r"\bthere is no (?:patch|fix)\b", text, re.I):
            row = ("w" if re.search(r"\bmitigat", text, re.I) else "a", what)
        elif all(re.match(r"<\s*v?\d", r) for r in ranges):
            row = ("f", f"{what}; later versions are not")
        else:
            row = ("l", what)
        url = str(item.get("url") or item.get("external_url"))
        _, _, by_cve = documents.setdefault(url, (str(item.get("date_published") or "")[:10], title or cve, {}))
        by_cve[cve] = {(row[0], clip(row[1])): {("Kubernetes", _kubernetes_product(title, affected))}}
    for url, (date, title, by_cve) in documents.items():
        yield url, date, title, by_cve


GKE_VERSION = re.compile(r"\b\d\.\d+\.\d+-gke\.\d+")
GKE_PRODUCTS = {"gke": "Google Kubernetes Engine (GKE)", "gdc (vmware)": "Google Distributed Cloud (VMware)", "gke on vmware": "Google Distributed Cloud (VMware)",
                "gdc (bare metal)": "Google Distributed Cloud (bare metal)", "gke on bare metal": "Google Distributed Cloud (bare metal)",
                "gke on aws": "GKE on AWS", "gke on azure": "GKE on Azure"}
GKE_NODES = re.compile(r"\bUbuntu\b|\bContainer-Optimized OS\b")
GKE_SAFE = re.compile(r"\bunaffected\b|(?:\bnot|n['’]t)(?: be)? (?:affected|impacted|vulnerable)\b", re.I)      # "clusters using Ubuntu images are unaffected"
GKE_CLEAR = re.compile(r"\bno action (?:is )?required\.? (?P<why>[^.]*?\b(?:isn['’]t|is not|aren['’]t|are not) (?:affected|impacted)\b[^.]*)", re.I)


GKE_ADD_ON, IN_ADD_ON = "Istio on GKE", re.compile(r"\bIstio[- ]on[- ]GKE \d", re.I)      # with versions of its own: 1.6.14-gke.8


def _gke_fixed(text: str) -> dict[tuple[str, str], list[str]]:
    """{(add-on, node system): the first fixed version of each minor release} from one product's section, both "" when it
    names none. Ubuntu and Container-Optimized OS nodes get a fix in different versions. An update or correction stands
    above the text it changes, so the first list wins."""
    found: dict[tuple[str, str], dict[str, str]] = {}
    before = 0
    for run in re.finditer(r"(?:\d\.\d+\.\d+-gke\.\d+(?:\s*(?:,|;|and|or(?: later)?)?\s*))+", text):
        lead = re.split(r"(?<=[.:]) ", text[before: run.start()].strip())
        before = run.end()
        told = [s for s in lead[-3:] if GKE_NODES.search(s) and not GKE_SAFE.search(s)]
        add_on = GKE_ADD_ON if IN_ADD_ON.search(" ".join(lead[-2:])) else ""
        for nodes in set(GKE_NODES.findall(told[-1])) if told else {""}:
            for v in sorted(GKE_VERSION.findall(run.group()), key=lambda v: [int(x) for x in re.findall(r"\d+", v)]):
                found.setdefault((add_on, nodes), {}).setdefault(v.split("-")[0] if add_on else ".".join(v.split(".")[:2]), v)
    return {who: sorted(by.values(), key=readers._version_order) for who, by in found.items()}


def gke(feed: dict, local: Path | None) -> Iterator[Document]:
    """Google's GKE security bulletins: the versions with the fix, and the products a bulletin calls not affected."""
    page = local.read_text(encoding="utf-8", errors="replace") if local else fetch.get_text(feed["base"], timeout=180)
    plain = lambda s: " ".join(html.unescape(re.sub(r"<[^>]+>", " ", s)).split())
    for part in re.split(r'(?=<h2[^>]*id="gcp-\d{4}-\d+)', page)[1:]:
        number = re.search(r'id="(gcp-\d{4}-\d+)', part).group(1)
        date = re.search(r"Published:?\s*(?:</strong>)?\s*:?\s*(\d{4}-\d\d-\d\d)", part)
        by_cve: dict[str, Rows] = {}
        for section in re.split(r"(?=<h3)", part):
            heading = re.search(r"<h3[^>]*>(.*?)</h3>", section, re.S)
            if not heading and "<h3" in part:
                continue                                      # the text before a bulletin's per-product sections
            product = GKE_PRODUCTS.get(plain(heading.group(1)).lower() if heading else "gke")
            if not product:
                continue
            text = plain(section)
            fixed, clear = _gke_fixed(text), GKE_CLEAR.search(text)
            rows = {("f", clip((f"{nodes} nodes: " if nodes else "") + "fixed in " + ", ".join(versions))): {("Google", add_on or product)}
                    for (add_on, nodes), versions in fixed.items()}
            if not rows and clear:
                rows = {("n", clip(clear["why"])): {("Google", product)}}
            for cve in set(CVE.findall(section)):
                held = by_cve.setdefault(cve, {}) if rows else {}
                for k, products in rows.items():
                    held[k] = held.get(k, set()) | products
        if by_cve:
            yield f"{feed['base']}#{number}", date.group(1) if date else "", f"{number.upper()} security bulletin", by_cve


INTEL_FIX = {"mcu": "microcode", "mcu_bios": "microcode", "software": "software", "bios": "BIOS", "hardware": "hardware"}


INTEL_LIST = "https://github.com/intel/Intel-affected-processor-list"


def _intel_advisories(title: str) -> Iterator[tuple[str, str]]:
    """(CVE, advisory number) pairs in a column's title: each CVE goes with the advisory named after it, and two CVEs
    before two advisories pair up in order ("CVE-2022-21233 CVE-2022-38090 - INTEL-SA-00657 - INTEL-SA-00767"). The
    number is "" when the title has none ("SWAPGS - CVE-2019-1125")."""
    cves: list[str] = []
    numbers: list[str] = []
    for m in [*re.finditer(r"(?P<cve>CVE-\d{4}-\d{4,})|INTEL[- ]SA-(?P<number>\d+)", title, re.I), None]:
        if m is None or m["cve"] and numbers:
            yield from ((c, numbers[i] if len(numbers) == len(cves) else "".join(numbers[:1])) for i, c in enumerate(cves))
            cves, numbers = [], []
        if m:
            (cves if m["cve"] else numbers).append(m["cve"] or m["number"])


def intel(feed: dict, local: Path | None) -> Iterator[Document]:
    """Intel's list of processors against each hardware flaw, including the ones that are not affected."""
    text = local.read_text(encoding="utf-8-sig") if local else fetch.get_text(feed["base"], timeout=120)
    table = csv.reader(io.StringIO(text))
    head = next(table)
    documents: dict[str, tuple[str, dict[str, Rows]]] = {}
    tidy = lambda s: re.sub(r"\s+-\s+(?=\S)", ", ", re.sub(r"\b\d\.\s+", "", " ".join(s.split())))     # "1. Amber Lake-Y - 2. Kaby Lake U"
    for r in table:
        if len(r) < 8 or not r[3].strip():
            continue
        processor = tidy(r[3]) + (f" ({tidy(r[4])})" if r[4].strip() else "")
        for title, value in zip(head[7:], r[7:]):
            value, title = " ".join(value.lower().split()), " ".join(title.split())
            if not value:
                continue
            means = dict.fromkeys(INTEL_FIX[x.strip()] for x in value.split("+") if x.strip() in INTEL_FIX)
            if value.startswith("not affected"):
                row = ("n", "")
            elif value.startswith("no planned"):
                row = ("d", "")
            elif means:
                row = ("f", "mitigated by " + " and ".join(means))
            else:
                continue
            for cve, number in _intel_advisories(title):
                url = f"https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-{number}.html" if number else INTEL_LIST
                name = re.split(r" - CVE", title)[0]
                _, by_cve = documents.setdefault(url, (f"INTEL-SA-{number}: {name}" if number else name, {}))
                by_cve.setdefault(cve, defaultdict(set))[row].add(("Intel", processor))
    for url, (title, by_cve) in documents.items():
        yield url, "", title, by_cve


def _checked_out(feed: dict, local: Path | None, temporary: str) -> Path:
    """The files of a feed that is a GitHub repository: `paths` are folders, or patterns when one has a "*"."""
    return local or fetch.checkout(feed["repo"], Path(temporary) / "repo", feed["paths"], patterns=any("*" in p for p in feed["paths"]))


GHES_CLEAR = re.compile(r"GitHub Enterprise Server\b[^.]*\b(?:was|is) not (?:vulnerable|affected)\b[^.]*", re.I)
GHES_PARTLY = re.compile(r"\bpartially (?:address|fix|mitigat)", re.I)
GHES_LATER = re.compile(r"\bfixed [\w ]{1,30}will be included in a future release", re.I)
GHES_REDONE = re.compile(r"\binitial fix\b[^.]*\bincomplete\b|\bnot been fully (?:resolved|fixed)\b", re.I)


def _ghes_rows(text: str, release: str) -> dict[str, tuple[str, str]]:
    """{CVE: (status, detail)} from one item of a release's security fixes."""
    clear = GHES_CLEAR.search(text)
    out = {}
    for sentence in re.split(r"(?<=\.)\s+(?=[A-Z])", text):
        for cve in CVE.findall(sentence):
            if clear:
                row = ("n", clear.group())
            elif GHES_PARTLY.search(sentence):
                row = ("a", f"partly fixed in {release}, with more updates to follow")
            elif GHES_LATER.search(text):
                row = ("w", f"mitigated in {release}; the fix is to follow in a later release")
            else:
                row = ("f", ("mitigated" if re.search(r"\bmitigated\b", text, re.I) else "fixed") + f" in {release}")
            out[cve] = (row[0], clip(row[1]))
    return out


def _cve_records(cves: list[str], local: Path | None) -> dict[str, dict]:
    """The CVE list's records of these CVEs. A CVE that has none yet is left out."""
    if local:
        return {c: json.loads(f.read_bytes()) for c in cves if (f := local / "records" / f"{c}.json").exists()}
    why: list[str] = []
    out = {}
    for url, record, error in fetch.many([enrich._url(enrich.CVE_RAW, c) for c in cves], why):
        if record:
            out[url.rsplit("/", 1)[1][:-5]] = record
        elif getattr(error, "code", None) != 404:
            raise error
    if why:
        raise fetch.FetchError(f"the CVE list on raw.githubusercontent.com {why[0]}")
    return out


def _still_affected(record: dict, product: str, release: str) -> str:
    """The first release with the fix, by a CVE record that counts `release` among the affected ones; else ""."""
    for listed in ((record.get("containers") or {}).get("cna") or {}).get("affected") or []:
        for v in (listed.get("versions") or []) if listed.get("product") == product else []:
            fix = next((c["at"] for c in v.get("changes") or [] if c.get("status") == "unaffected"), v.get("lessThan"))
            if v.get("status") == "affected" and fix and version_numbers(v["version"]) <= version_numbers(release) < version_numbers(fix):
                return fix
    return ""


def github_enterprise(feed: dict, local: Path | None) -> Iterator[Document]:
    """GitHub Enterprise Server's release notes, one YAML file per patch release: the CVEs it closes, those in bundled
    components among them. GitHub deletes a release's notes when its support ends, so the feed keeps what it has.
    A few notes name a CVE one release too early. GitHub's own CVE record says so, and gives the release with the fix."""
    with tempfile.TemporaryDirectory(prefix="github-") as temporary:
        folder = _checked_out(feed, local, temporary) / feed["paths"][0]
        releases, redone, closed = [], {}, {}                 # (release line, CVE) -> the patch that says an earlier fix fell short; the last with a fix
        named: set[tuple[str, str]] = set()                   # (CVE, release that says it has the fix)
        for path in folder.glob("*/*.yml"):
            line, patch = path.parent.name.replace("-", "."), path.stem
            if not re.fullmatch(r"\d+\.\d+", line) or not patch.isdigit():
                continue                                      # a release candidate's fixes ship in the release
            notes = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            rows: dict[str, tuple[str, str]] = {}
            for item in (notes.get("sections") or {}).get("security_fixes") or []:
                for text in (item.get("notes") or []) if isinstance(item, dict) else [item]:
                    found = _ghes_rows(str(text), f"{line}.{patch}")
                    rows.update(found)
                    closed.update({(line, cve): max(int(patch), closed.get((line, cve), 0)) for cve, row in found.items() if row[0] == "f"})
                    if GHES_REDONE.search(str(text)):
                        redone.update({(line, cve): max(int(patch), redone.get((line, cve), 0)) for cve in found})
            named |= {(cve, f"{line}.{patch}") for cve, row in rows.items() if row[0] == "f"}
            releases.append(([int(n) for n in line.split(".")], int(patch), str(notes.get("date") or "")[:10], rows))
        records = _cve_records(sorted({cve for cve, _ in named}), local)
        for number, patch, date, rows in sorted(releases, key=lambda r: r[:2]):
            line = ".".join(str(n) for n in number)
            by_cve = {}
            for cve, row in rows.items():
                fix = _still_affected(records.get(cve, {}), "Enterprise Server", f"{line}.{patch}") if row[0] == "f" else ""
                if patch < (redone if row[0] == "f" else closed).get((line, cve), 0) or (cve, fix) in named:
                    continue
                by_cve[cve] = {("f", f"fixed in {fix}; {line}.{patch}, whose notes name it, is still affected") if fix else row: {("GitHub", "GitHub Enterprise Server")}}
            if by_cve:
                yield (f"https://docs.github.com/en/enterprise-server@{line}/admin/release-notes#{line}.{patch}", date,
                       f"GitHub Enterprise Server {line}.{patch} release notes", by_cve)


ISTIO_ENTRY = re.compile(r"^[-*] __\[(CVE-\d{4}-\d{4,})\]", re.M)


def _istio_cves(listed: list, text: str) -> list[str]:
    """The CVEs that a bulletin is about: those in its front matter and the entries of its text. When the two share none,
    the front matter is still that of the bulletin before it."""
    listed, entries = [c for c in listed if CVE.fullmatch(str(c))], ISTIO_ENTRY.findall(text)
    return list(dict.fromkeys([*(listed if not entries or set(entries) & set(listed) else []), *entries]))


def istio(feed: dict, local: Path | None) -> Iterator[Document]:
    """Istio's security bulletins: the CVEs, those in the bundled Envoy among them, and the releases affected. The fixed
    releases are in the bulletin's text or in the announcement of the release that names it. One bulletin counts them as
    affected ("1.30.1 to 1.30.2"); an announcement that names the CVE itself knows better. A bulletin that "completes the
    fix" of an earlier one's CVE has the releases to go to."""
    documents: list[Document] = []
    with tempfile.TemporaryDirectory(prefix="istio-") as temporary:
        folder = _checked_out(feed, local, temporary)
        security, releases = (folder / p for p in feed["paths"])
        named: dict[str, dict[str, str]] = defaultdict(dict)          # bulletin -> the releases whose announcement names it, and that
        for path in releases.glob("*/announcing-*/index.md"):
            told = path.read_text(encoding="utf-8")
            for bulletin in re.findall(r"istio-security-\d{4}-\d+", told.lower()):
                named[bulletin][path.parent.name.removeprefix("announcing-")] = told
        for path in sorted(security.glob("istio-security-*/index.md")):
            _, head, text = path.read_text(encoding="utf-8").split("---", 2)
            meta, name = yaml.safe_load(head) or {}, path.parent.name
            completed = [c for line in text.splitlines() if "completes the fix" in line for c in CVE.findall(line)]
            cves = list(dict.fromkeys([*_istio_cves(meta.get("cves") or [], text), *completed]))
            affected = [str(r).replace("`", "") for r in meta.get("releases") or []]
            if not cves or not affected:
                continue
            last = {m[1]: int(m[2] or 0) for r in affected if (m := re.search(r"(?:^|\bto )(\d+\.\d+)(?:\.(\d+))?$", r)) and not r.startswith("All")}
            told = re.search(r"^#+ *(?:[\w ]*mitigation|what should i do).*?$(.*?)(?=^#|\Z)", text, re.S | re.M | re.I)
            upgrade = [x for x in (told[1] if told else "").splitlines() if re.search(r"\b(?:upgrad|updat|if using)|\bor (?:later|up)\b", x, re.I)]
            doubted = re.search(r"(?:not believed that Istio is vulnerable to these CVEs|Istio was not vulnerable to attack).*?(?=^#+ |\Z)", text, re.S | re.M)      # some of Envoy's

            def answer(cve: str) -> tuple[str, str]:
                fixed: dict[str, int] = {}                     # release line -> its first release with the fix
                for line, patch in re.findall(r"\b(\d+\.\d+)\.(\d+)\b", " ".join([*upgrade, *named[name]])):
                    if int(patch) > last.get(line, -1) or cve in named[name].get(f"{line}.{patch}", ""):
                        fixed[line] = min(int(patch), fixed.get(line, 999))
                first = [f"{k}.{fixed[k]}" for k in sorted(fixed, key=lambda k: [-int(n) for n in k.split(".")])]
                if doubted and cve in doubted.group():
                    return "n", "not believed to be vulnerable to this Envoy flaw" + (f"; Envoy's fix is in {', '.join(first)}" if first and cve in (meta.get("cves") or []) else "")
                before = [re.sub(r"(?<!prior )to (\S+)$", lambda m: f"to before {m[1]}" if m[1] in first else m[0], r) for r in affected]
                return ("f", f"fixed in {', '.join(first)}; affected {', '.join(before)}") if first else ("a", f"affected {', '.join(affected)}")
            rows = {c: answer(c) for c in cves}
            for _, _, _, earlier in documents:
                for c in completed:
                    earlier.pop(c, None)
            documents.append((f"https://istio.io/latest/news/security/{name}/", str(meta.get("publishdate") or "")[:10], str(meta.get("title") or name.upper()),
                              {c: {(status, clip(detail)): {("Istio", "Istio")}} for c, (status, detail) in rows.items()}))
    yield from (d for d in documents if d[3])


def _purl_name(purl: str) -> str:
    """'pkg:deb/debian/libxml2@2.12.7?arch=amd64' -> 'libxml2'; text that is no package URL stays as it is."""
    if not purl.startswith("pkg:"):
        return purl
    return unquote(re.sub(r"/v\d+$", "", re.sub(r"[@?].*", "", purl)).rsplit("/", 1)[-1])      # a Go module's "/v3" is no name


def solr(feed: dict, local: Path | None) -> Iterator[Document]:
    """The Solr project's OpenVEX file: which CVEs in its bundled libraries reach Solr, and why the others don't."""
    by_cve: dict[str, Rows] = {}
    newest = ""
    for s in _json(feed["base"], local).get("statements") or []:
        cve = str((s.get("vulnerability") or {}).get("name") or "")
        if not CVE.fullmatch(cve):
            continue
        library = some(list(dict.fromkeys(_purl_name(p["@id"]) for p in s.get("products") or [])), 2)
        versions = re.sub(r"^Affected Apache Solr versions:\s*|\.$", "", s.get("status_notes") or "")
        if s.get("status") == "affected":
            told = " ".join(str(s.get("action_statement") or "").replace("*", "").split())
            fixed = dict.fromkeys(a or b for a, b in SOLR_FIXED.findall(told))
            row = ("f", f"fixed in {', '.join(fixed)}; affected {versions}") if fixed else ("a", f"affected {versions}")
        elif s.get("status") == "not_affected":
            row = ("n", f"{library}: {s.get('impact_statement') or 'not reachable in Solr'}")
        else:
            continue
        by_cve.setdefault(cve, defaultdict(set))[(row[0], clip(row[1]))].add(("Apache", "Apache Solr"))
        newest = max(newest, str(s.get("timestamp") or "")[:10])
    yield "https://solr.apache.org/security.html", newest, "Apache Solr's statements about CVEs in Solr and its libraries", by_cve


SOLR_FIXED = re.compile(r"\bupgrade to (?:Apache )?Solr (\d+(?:\.\d+)+)|\bSolr (\d+(?:\.\d+)+) (?:ships a fix|is fixed|mitigates|upgrades to)")


NO_REASON = re.compile(r"\bno-dsa\b|^accepted risk\b|^awaiting complete cvss data\b", re.I)


def docker_hardened(feed: dict, local: Path | None) -> Iterator[Document]:
    """Docker's OpenVEX files for its hardened images, one per image.

    Half of their "not affected" statements only say that Debian marked the CVE no-dsa, meaning that it plans no
    advisory, and a few "accepted risk" or "Awaiting complete CVSS data". That is no reason to think the image is safe,
    and Debian's own feed says the first better, so those are left out, and what the same file says about the image's
    other variants counts for those variants only."""
    by_cve: dict[str, Rows] = {}
    waved: dict[tuple[str, tuple[str, str]], set[str]] = defaultdict(set)      # (CVE, image) -> package versions with only a left-out statement
    told_of: dict[tuple[str, tuple[str, str]], set[str]] = defaultdict(set)    # and those with another
    letters = {"not_affected": "n", "under_investigation": "i", "affected": "a", "fixed": "f"}
    with tempfile.TemporaryDirectory(prefix="docker-") as temporary:
        folder = _checked_out(feed, local, temporary)
        for path in sorted(folder.glob("pkg/oci/dhi.io/**/*.vex.json")):
            product = ("Docker", f"Docker Hardened Image: {path.parent.name}")
            for s in json.loads(path.read_text(encoding="utf-8")).get("statements") or []:
                cve, status = str((s.get("vulnerability") or {}).get("name") or ""), letters.get(str(s.get("status")))
                note = str(s.get("status_notes") or s.get("impact_statement") or s.get("action_statement") or "")
                if not CVE.fullmatch(cve) or not status:
                    continue
                parts = {re.sub(r"\?.*", "", c["@id"]) for p in s.get("products") or [] for c in p.get("subcomponents") or []}
                if status == "n" and NO_REASON.search(note.strip()):
                    waved[(cve, product)] |= parts
                    continue
                told_of[(cve, product)] |= parts
                if status == "n" and s.get("justification") == "component_not_present":
                    status = "x"
                packages = {_purl_name(p) for p in parts}
                told = re.sub(r"\s*(?:\((?:see )?https?://[^\s)]+\)|(?:\b(?:see(?: also)?|from|at|in):? )?https?://\S+)", "", note, flags=re.I).strip(" ;,.")
                detail = ": ".join(x for x in (min(packages, key=leads, default=""), told) if x)
                by_cve.setdefault(cve, defaultdict(set))[(status, clip(detail))].add(product)
    for (cve, product), parts in waved.items():
        rows = (by_cve.get(cve) or {}) if parts - told_of[(cve, product)] else {}
        for status, detail in [k for k in rows if k[0] in "nx" and product in rows[k]]:
            rows[(status, detail)].discard(product)
            rows[("p", detail)].add(product)
    yield "", "", "", {cve: {k: v for k, v in rows.items() if v} for cve, rows in by_cve.items()}


def connext(feed: dict, local: Path | None) -> Iterator[Document]:
    """RTI's CycloneDX VEX files for the third-party software inside Connext. Its site asks for ten seconds between requests."""
    page = feed["base"].rsplit("/_static/", 1)[0] + "/index.html"
    for i, (part, product) in enumerate(feed["parts"].items()):
        if i and not local:
            time.sleep(10)
        data = _json(feed["base"].format(part=part), local / f"{part}.json" if local else None)
        by_cve: dict[str, Rows] = {}
        for v in data.get("vulnerabilities") or []:
            told = v.get("analysis") or {}
            status = {"not_affected": "n", "exploitable": "a", "in_triage": "i", "resolved": "f"}.get(str(told.get("state")))
            if status == "a" and v.get("recommendation"):      # "Update to a Connext Professional release that does not include the vulnerable version": which one, it doesn't say
                status = "l" if remedies.remedy("vendor_fix", v["recommendation"]) == "fix" else "w"
            if CVE.fullmatch(str(v.get("id"))) and status:
                reason = told.get("detail") or str(told.get("justification") or "").replace("_", " ")
                by_cve.setdefault(v["id"], defaultdict(set))[(status, clip(reason))].add(("RTI", product))
        updated = next((p["value"] for p in (data.get("metadata") or {}).get("properties") or [] if p.get("name") == "last_updated"), "")
        yield f"{page}#{part.lower()}", updated[:10], f"RTI {product}: third-party vulnerabilities", by_cve


READERS = {"debian": debian, "apple": apple, "kubernetes": kubernetes, "gke": gke, "intel": intel, "github_enterprise": github_enterprise,
           "istio": istio, "solr": solr, "docker_hardened": docker_hardened, "connext": connext, "netapp": netapp.netapp, "ibm_aix": aix.ibm_aix}
