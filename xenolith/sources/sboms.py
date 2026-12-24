"""SBOMs that vendors publish where no link on a page leads to them.

Three discovery rules of catalog/notices.yaml, and what a fetched document can be wrapped in:

    container_image   the SBOM attached to a vendor's public container image: a BuildKit attestation in the
                      image's index, an OCI referrer, or a cosign tag. Only manifests and the SBOM itself are
                      read, with an anonymous pull token; never an image layer.
    git_tags          a file that goes with each tag of a git repository: attached to its GitHub release, or
                      kept in the repository at that tag. `git ls-remote` lists the tags, so no API is needed.
    package_repo      the package repository a Linux or BSD appliance is installed and updated from: the packages
                      that installing the product takes from it, not the optional ones offered beside them.

    members()         a zip or tar archive with one list per part of the product
    xlsx_tables()     the rows of an .xlsx workbook, as the tables they are
"""

from __future__ import annotations

import base64
import gzip
import io
import json
import re
import subprocess
import tarfile
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from datetime import date, timedelta
from typing import Iterator, NamedTuple

from .. import fetch
from ..versions import version_key

DOCKER_HUB = "registry-1.docker.io"
MANIFEST_TYPES = ", ".join((
    "application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"))
SBOM_KIND = re.compile(r"spdx|cyclonedx", re.I)
ENVELOPE = re.compile(r"in-toto|dsse|sigstore|cosign", re.I)       # may hold an SBOM, or a signature: opened to see
MAX_SBOM = 200 * 1024 * 1024
MAX_UNPACKED = 300 * 1024 * 1024


# ---------------------------------------------------------------- container images

def split_image(image: str) -> tuple[str, str, str]:
    """'atlassian/confluence:10.2.15' -> (registry host, repository, tag or digest)."""
    host, _, rest = image.partition("/")
    if not rest or ("." not in host and ":" not in host):
        host, rest = "docker.io", image
    name, _, digest = rest.partition("@")
    repo, colon, tag = name.rpartition(":")
    repo, tag = (repo, tag) if colon else (name, "latest")
    if host == "docker.io":
        host, repo = DOCKER_HUB, repo if "/" in repo else f"library/{repo}"
    return host, repo, digest or tag


def image_page(image: str) -> str:
    """A page a person can open: Docker Hub's list of the image's tags, or the registry's own address."""
    host, repo, tag = split_image(image)
    if host != DOCKER_HUB:
        return f"https://{host}/{repo}:{tag}"
    path = f"_/{repo.removeprefix('library/')}" if repo.startswith("library/") else f"r/{repo}"
    return f"https://hub.docker.com/{path}/tags?name={urllib.parse.quote(tag)}"


class Registry:
    """One repository of a container registry, read as an anonymous puller."""

    def __init__(self, host: str, repo: str):
        self.host, self.repo, self.token = host, repo, ""

    def _login(self, challenge: str) -> None:
        kv = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
        if not kv.get("realm", "").startswith("https://"):
            raise fetch.FetchError(f"{self.host}/{self.repo}: no anonymous access")
        query = urllib.parse.urlencode({"service": kv.get("service", ""), "scope": kv.get("scope") or f"repository:{self.repo}:pull"})
        answer = fetch.get_json(f"{kv['realm']}?{query}")
        self.token = answer.get("token") or answer.get("access_token") or ""

    def get(self, path: str, accept: str = MANIFEST_TYPES) -> tuple[bytes, dict]:
        """(body, headers with lower-case names) of /v2/<repo>/<path>."""
        url = path if path.startswith("https://") else f"https://{self.host}/v2/{self.repo}/{path}"
        for attempt in range(2):
            headers = {"User-Agent": fetch.USER_AGENT, "Accept": accept, **({"Authorization": f"Bearer {self.token}"} if self.token else {})}
            try:
                with fetch.urlopen(urllib.request.Request(url, headers=headers), 120) as r:
                    return r.read(MAX_SBOM), {k.lower(): v for k, v in r.headers.items()}
            except urllib.error.HTTPError as e:
                challenge = e.headers.get("WWW-Authenticate") or ""
                if e.code == 401 and not attempt and challenge.lower().startswith("bearer"):
                    self._login(challenge)
                    continue
                if e.code == 429:
                    raise fetch.Busy(f"{url}: HTTP 429, too many requests for now") from e
                raise fetch.FetchError(f"{url}: HTTP {e.code}") from e
            except fetch.BROKEN as e:
                raise fetch.FetchError(f"{url}: {e}") from e
        raise fetch.FetchError(f"{url}: no anonymous access")

    def manifest(self, ref: str) -> tuple[dict, str]:
        body, headers = self.get(f"manifests/{ref}")
        return json.loads(body), headers.get("docker-content-digest") or (ref if ref.startswith("sha256:") else "")

    def tags(self) -> list[str]:
        out: list[str] = []
        path = "tags/list?n=1000"
        for _ in range(60):                                   # some repositories hold more than ten thousand
            body, headers = self.get(path, "application/json")
            out += json.loads(body).get("tags") or []
            more = re.search(r'<([^>]+)>;\s*rel="?next', headers.get("link", ""))
            if not more:
                break
            path = urllib.parse.urljoin(f"https://{self.host}/", more.group(1))
        return out


def _sbom_in(body: bytes) -> dict | None:
    """The SBOM in a blob: bare, or in an in-toto statement, a DSSE envelope or a Sigstore bundle around one."""
    try:
        doc = json.loads(body)
        doc = doc.get("dsseEnvelope") or doc
        if "payload" in doc:
            doc = json.loads(base64.b64decode(doc["payload"]))
        if "predicate" in doc:
            doc = doc["predicate"]
            doc = doc.get("Data", doc) if isinstance(doc, dict) else doc      # older cosign wraps the predicate once more
            doc = json.loads(doc) if isinstance(doc, str) else doc
    except (ValueError, TypeError, AttributeError):
        return None
    return doc if isinstance(doc, dict) and ("spdxVersion" in doc or doc.get("bomFormat") == "CycloneDX") else None


def _from_manifest(reg: Registry, manifest: dict) -> dict | None:
    whole = str(manifest.get("artifactType") or (manifest.get("config") or {}).get("mediaType") or "")
    layers = [(layer, " ".join([whole, str(layer.get("mediaType")), *map(str, (layer.get("annotations") or {}).values())]))
              for layer in manifest.get("layers") or []]
    named = [layer for layer, text in layers if SBOM_KIND.search(text)]
    for layer in named or [layer for layer, text in layers if ENVELOPE.search(text)]:
        doc = _sbom_in(reg.get(f"blobs/{layer['digest']}", "*/*")[0])
        if doc:
            return doc
    return None


def attached_sbom(image: str) -> tuple[bytes, str]:
    """(the SBOM a publisher attached to an image, the digest of the linux/amd64 image it describes)."""
    host, repo, ref = split_image(image)
    reg = Registry(host, repo)
    top, digest = reg.manifest(ref)
    listed = top.get("manifests") or []
    notes = {m["digest"]: m.get("annotations") or {} for m in listed}
    attested = [d for d, a in notes.items() if a.get("vnd.docker.reference.type") == "attestation-manifest"]
    images = [m for m in listed if m["digest"] not in attested]
    amd64 = [m for m in images if (m.get("platform") or {}).get("architecture") == "amd64" and (m.get("platform") or {}).get("os") == "linux"]
    child = (amd64 or images or [{"digest": digest}])[0]["digest"]
    for d in [a for a in attested if notes[a].get("vnd.docker.reference.digest") == child]:       # BuildKit
        if doc := _from_manifest(reg, reg.manifest(d)[0]):
            return json.dumps(doc).encode(), child
    for d in dict.fromkeys(x for x in (child, digest) if x):
        tag = d.replace(":", "-")
        for path in (f"referrers/{d}", f"manifests/{tag}", f"manifests/{tag}.sbom", f"manifests/{tag}.att"):
            try:
                found = json.loads(reg.get(path)[0])
            except fetch.Busy:
                raise
            except (fetch.FetchError, ValueError):
                continue                                     # nothing attached this way
            todo = [found] if found.get("layers") else []
            for m in found.get("manifests") or []:
                if SBOM_KIND.search(json.dumps(m)) or ENVELOPE.search(json.dumps(m)):
                    todo.append(reg.manifest(m["digest"])[0])
            for manifest in todo:
                if doc := _from_manifest(reg, manifest):
                    return json.dumps(doc).encode(), child
    raise fetch.FetchError(f"{image}: no SBOM is attached to this image")


def _specs(rule: dict) -> Iterator[tuple[str, dict]]:
    for key, spec in (rule.get("products") or {}).items():
        yield key, spec if isinstance(spec, dict) else {"name": spec}


def lines(versions: dict[str, str], numbers: int) -> list[list[str]]:
    """Release lines, newest first, each with its versions newest first. A line is what shares the first
    `numbers` numbers of its version; 0 makes every version a line of its own."""
    out: dict[tuple, list[str]] = {}
    for v in sorted((v for v in versions if version_key(v) is not None), key=version_key, reverse=True):
        out.setdefault(tuple(re.findall(r"\d+", v)[:numbers]) if numbers else (v,), []).append(v)
    return list(out.values())


def discover_container_image(rule: dict, log=print) -> list[dict]:
    """The newest release tags of a vendor's images.

    rule: {type: container_image, supplier, index (a page that lists the images), tag (regex on tags, group
           version), latest (release lines kept, default 1), line (how many leading numbers of a version name
           its release line, default 2), products: {image without a tag: product name, or {name, tag, latest, line}}}
    """
    docs = []
    for image, spec in _specs(rule):
        host, repo, _ = split_image(image)
        tag_re = re.compile(spec.get("tag") or rule["tag"])
        try:
            versions = {m.group("version"): t for t in Registry(host, repo).tags() if (m := tag_re.search(t))}
        except fetch.FetchError as e:
            log(f"  ! {rule['supplier']} {spec['name']}: {e}")
            continue
        found = [line[0] for line in lines(versions, spec.get("line", rule.get("line", 2)))][: int(spec.get("latest") or rule.get("latest", 1))]
        for v in found:
            full = f"{image}:{versions[v]}"
            docs.append({"supplier": rule["supplier"], "product": spec["name"], "version": v, "url": image_page(full), "image": full,
                         "discovered_by": image_page(full).split("?")[0]})
        log(f"  {rule['supplier']} {spec['name']}: {', '.join(found) or 'no release tag found'}")
    return docs


# ---------------------------------------------------------------- tags of a git repository

def git_tags(repo: str) -> list[str]:
    try:
        out = subprocess.run(["git", "ls-remote", "--tags", "--refs", f"https://github.com/{repo}"], capture_output=True, text=True,
                             check=True, timeout=120).stdout
    except (subprocess.SubprocessError, OSError) as e:
        raise fetch.FetchError(f"https://github.com/{repo}: tags not listed ({type(e).__name__})") from e
    return re.findall(r"refs/tags/(\S+)$", out, re.M)


def discover_git_tags(rule: dict, exists, log=print) -> list[dict]:
    """A document per release tag of a GitHub repository.

    rule: {type: git_tags, supplier, product, repo (owner/name), tag (regex, group version), url_template
           ({tag} and {version} are filled in), latest (release lines kept, default 2), line (how many leading
           numbers of a version name its release line, default 2), member (see notices.py)}
    """
    tag_re = re.compile(rule["tag"])
    versions = {m.group("version"): t for t in git_tags(rule["repo"]) if (m := tag_re.fullmatch(t))}
    docs = []
    for line in lines(versions, rule.get("line", 2)):
        if len(docs) >= int(rule.get("latest", 2)):
            break
        for v in line[:3]:                                    # the newest patch can be out before its files are
            url = rule["url_template"].format(tag=urllib.parse.quote(versions[v], safe=""), version=urllib.parse.quote(v, safe=""))
            if exists(url):
                docs.append({"supplier": rule["supplier"], "product": rule["product"], "version": v, "url": url,
                             "discovered_by": f"https://github.com/{rule['repo']}/tags"})
                break
    log(f"  {rule['supplier']} {rule['product']}: {', '.join(d['version'] for d in docs) or 'no document found'}")
    return docs


# ---------------------------------------------------------------- package repositories

def _unpacked(url: str) -> bytes:
    body = fetch.get(url, timeout=180)
    if body[:2] == b"\x1f\x8b":
        return gzip.decompress(body)
    if body[:4] == b"\x28\xb5\x2f\xfd":              # not in Python 3.12's standard library: the zstd program, which runners have
        try:
            return subprocess.run(["zstd", "-dc"], input=body, capture_output=True, check=True, timeout=120).stdout
        except (subprocess.SubprocessError, OSError) as e:
            raise fetch.FetchError(f"{url}: could not be unpacked ({type(e).__name__})") from e
    return body


class Package(NamedTuple):
    version: str
    needs: set[str]              # names of packages, or of what packages provide
    provides: set[str]


def _deb_names(field: str) -> set[str]:
    """"libc6 (>= 2.38), perl:any, default-mta | mail-transport-agent": of alternatives, the one the packager prefers."""
    return {name for need in field.split(",") if (name := re.split(r"[\s:(|\[]", need.strip())[0])}


def _deb_packages(urls: list[str]) -> dict[str, Package]:
    """A Debian repository's Packages files: each package at its highest version."""
    out: dict[str, Package] = {}
    for url in urls:
        for paragraph in _unpacked(url).decode("utf-8", "replace").split("\n\n"):
            field = dict(re.findall(r"^(Package|Version|Depends|Pre-Depends|Provides): (.+)$", paragraph, re.M))
            name, version = field.get("Package", "").strip(), field.get("Version", "").strip()
            if name and (name not in out or (version_key(version) or []) > (version_key(out[name].version) or [])):
                out[name] = Package(version, _deb_names(f"{field.get('Depends', '')},{field.get('Pre-Depends', '')}"), _deb_names(field.get("Provides", "")))
    return out


def _rpm_packages(urls: list[str]) -> dict[str, Package]:
    """RPM repositories, given their folders: each package at its newest build."""
    tag, rpm = "{http://linux.duke.edu/metadata/common}", "{http://linux.duke.edu/metadata/rpm}"
    newest: dict[str, tuple[int, Package]] = {}
    for url in urls:
        base = url.rstrip("/") + "/"
        primary = re.search(r'<data type="primary">.*?<location href="([^"]+)"', fetch.get_text(f"{base}repodata/repomd.xml"), re.S)
        if not primary:
            raise fetch.FetchError(f"{base}repodata/repomd.xml: names no package list")
        for p in ET.fromstring(_unpacked(urllib.parse.urljoin(base, primary.group(1)))).iter(tag + "package"):
            v, built = p.find(tag + "version"), p.find(tag + "time")
            if v is None or p.findtext(tag + "arch") == "src":
                continue
            name, when = p.findtext(tag + "name") or "", int(built.get("build") or 0) if built is not None else 0
            if name and (name not in newest or when >= newest[name][0]):
                entries = {what: {e.get("name", "") for group in p.iter(rpm + what) for e in group} for what in ("requires", "provides")}
                newest[name] = (when, Package(f"{v.get('ver')}-{v.get('rel')}", entries["requires"],
                                              entries["provides"] | {f.text or "" for f in p.iter(tag + "file")}))
    return {n: package for n, (_, package) in newest.items()}


def _freebsd_packages(urls: list[str]) -> dict[str, Package]:
    """A FreeBSD package repository's packagesite archive: each package's version is without the port's own revision."""
    out = {}
    for url in urls:
        with tarfile.open(fileobj=io.BytesIO(_unpacked(url)), mode="r:*") as t:
            listing = next((t.extractfile(m).read() for m in t if m.name == "packagesite.yaml"), b"")
        for line in listing.decode("utf-8", "replace").splitlines():
            if line.startswith("{"):
                p = json.loads(line)
                version = re.sub(r"(?:_\d+)?(?:,\d+)?$", "", p["version"])                # 3.5.10_1,1: port revision 1, epoch 1
                out[p["name"]] = Package(version, set(p.get("deps") or {}), set())
    return out


def _installed(packages: dict[str, Package], root: str) -> set[str]:
    """What installing `root` takes from the repository. A need that nothing in it meets is met by the system
    underneath, which the repository doesn't list."""
    offers: dict[str, list[str]] = {}
    for name in sorted(packages, key=lambda n: (len(n), n)):          # of several that offer one thing, the plainest name
        for offered in packages[name].provides:
            offers.setdefault(offered, []).append(name)
    found: set[str] = set()
    todo = [root]
    while todo:
        name = todo.pop()
        if name in found:
            continue
        found.add(name)
        for need in sorted(packages[name].needs):
            able = [need] if need in packages else offers.get(need, [])
            if able and not found.intersection(able):
                todo.append(able[0])
    return found


PACKAGE_READERS = {"deb": _deb_packages, "rpm": _rpm_packages, "freebsd": _freebsd_packages}


def discover_package_repo(rule: dict, log=print) -> list[dict]:
    """One inventory from the package index of the repository a product is updated from.

    rule: {type: package_repo, supplier, product, version, format (deb, rpm or freebsd), index (a page a person
           can open), packages (addresses: Packages files, RPM repository folders or packagesite archives),
           root (the package that is the product: only it and what it needs are listed)}

    Debian and RPM versions are a distribution's: fixes are backported, so they are not checked against a CVE's
    range. FreeBSD ports follow upstream's versions."""
    found = PACKAGE_READERS[rule["format"]](rule["packages"])
    if rule["root"] not in found:
        raise fetch.FetchError(f"{rule['index']}: holds no package {rule['root']}")
    installed = _installed(found, rule["root"])
    mark = {} if rule["format"] == "freebsd" else {"pkg": "distro"}
    log(f"  {rule['supplier']} {rule['product']} {rule['version']}: {len(installed)} of {len(found)} packages")
    return [{"supplier": rule["supplier"], "product": rule["product"], "version": str(rule["version"]), "url": rule["index"],
             "discovered_by": rule["index"], "components": [{"name": n, "version": found[n].version, **mark} for n in sorted(installed)],
             "kind": "package-index", "evidence": "package-index", "via": ["package_repo"]}]


# ---------------------------------------------------------------- archives and workbooks

def members(body: bytes, pattern: str) -> Iterator[tuple[str, bytes]]:
    """(name, contents) of the files in a zip or tar archive whose path matches `pattern`."""
    want, total = re.compile(pattern), 0

    def take(name: str, size: int) -> bool:
        nonlocal total
        if name.rsplit("/", 1)[-1].startswith("._") or not want.search(name):       # "._x": what a Mac adds beside x
            return False
        total += size
        if total > MAX_UNPACKED:
            raise ValueError(f"the archive holds more than {MAX_UNPACKED // 2**20} MB of matching files")
        return True

    if body[:4] == b"PK\x03\x04":
        with zipfile.ZipFile(io.BytesIO(body)) as z:
            for info in z.infolist():
                if not info.is_dir() and take(info.filename, info.file_size):
                    yield info.filename, z.read(info)
    else:
        with tarfile.open(fileobj=io.BytesIO(body), mode="r:*") as t:
            for m in t:
                if m.isfile() and take(m.name, m.size):
                    yield m.name, t.extractfile(m).read()


_MAIN = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
_REL = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"


def is_xlsx(body: bytes) -> bool:
    return body[:4] == b"PK\x03\x04" and b"xl/workbook.xml" in body


def _column(ref: str) -> int:
    n = 0
    for ch in re.match(r"[A-Z]*", ref).group():
        n = n * 26 + ord(ch) - 64
    return n - 1


def _date_styles(styles: ET.Element) -> set[str]:
    """The cell styles that show a number as a date: 46199 is "2026-06-26" to a reader."""
    own = {f.get("numFmtId") for f in styles.iter(_MAIN + "numFmt") if re.search("[dy]", re.sub(r'"[^"]*"|\[[^\]]*\]|\\.', "", f.get("formatCode") or ""), re.I)}
    return {str(i) for i, xf in enumerate(styles.findall(f"{_MAIN}cellXfs/{_MAIN}xf")) if xf.get("numFmtId") in own | {"14", "15", "16", "17", "22"}}


def xlsx_tables(body: bytes) -> list[list[list[str]]]:
    """Every sheet of a workbook as rows of cell text."""
    with zipfile.ZipFile(io.BytesIO(body)) as z:
        if sum(i.file_size for i in z.infolist()) > MAX_UNPACKED:
            raise ValueError("the workbook is too large")
        names = set(z.namelist())
        shared = ["".join(t.text or "" for t in si.iter(_MAIN + "t")) for si in ET.fromstring(z.read("xl/sharedStrings.xml")).iter(_MAIN + "si")] \
            if "xl/sharedStrings.xml" in names else []
        targets = {r.get("Id"): r.get("Target", "").lstrip("/") for r in ET.fromstring(z.read("xl/_rels/workbook.xml.rels"))}
        dates = _date_styles(ET.fromstring(z.read("xl/styles.xml"))) if "xl/styles.xml" in names else set()
        tables = []
        for sheet in ET.fromstring(z.read("xl/workbook.xml")).iter(_MAIN + "sheet"):
            target = targets.get(sheet.get(_REL), "")
            path = target if target.startswith("xl/") else f"xl/{target}"
            if path not in names:
                continue
            rows = []
            for row in ET.fromstring(z.read(path)).iter(_MAIN + "row"):
                cells: dict[int, str] = {}
                for i, c in enumerate(row.iter(_MAIN + "c")):
                    value = c.findtext(_MAIN + "v") or ""
                    if c.get("t") == "s" and value.isdigit():
                        value = shared[int(value)]
                    elif c.get("t") == "inlineStr":
                        value = "".join(t.text or "" for t in c.iter(_MAIN + "t"))
                    elif c.get("t", "n") == "n" and value and c.get("s") in dates:
                        value = (date(1899, 12, 30) + timedelta(days=int(float(value)))).isoformat()
                    elif c.get("t", "n") == "n" and "." in value:
                        value = format(float(value), ".15g")          # a version typed as 9.2 is stored as 9.1999999999999993
                    cells[_column(c.get("r") or "") if c.get("r") else i] = value.strip().lstrip("'")    # 'text: a leading apostrophe marks text
                if cells:
                    rows.append([cells.get(i, "") for i in range(max(cells) + 1)])
            tables.append(rows)
    return tables
