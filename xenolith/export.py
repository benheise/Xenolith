"""Every stored component list as CycloneDX 1.6 or SPDX 2.3 JSON, for a tool that reads SBOMs by the folder.

    python -m xenolith export --out sboms                   # one file per list, both formats, and index.csv
    python -m xenolith export --out sboms --format spdx --only NetApp

`build` writes the same files as docs/data/xenolith-cyclonedx.zip and xenolith-spdx.zip for the published site.

One file is one list: a product in one version, from one document. The files say what the census was told and
where; they aren't SBOMs that the vendors issued, except where `xenolith:evidence` says "vendor-sbom". They
carry no CVEs: a tool that reads SBOMs compares the versions itself.

A package URL or CPE is what such a tool acts on. The source's own are passed on, and the census adds one where it
knows the name (libraries.Names), with a note that says so. An entry known to be wrong, a scanner's unsure finding
and a distribution's package are listed by name alone, as the census compares none of them with an advisory.

The same data gives the same bytes: dates are those of the lists and the IDs are made from the contents.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import uuid
import zipfile
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import quote, unquote

from . import identity, libraries
from .catalog import CATALOG, ROOT, Catalog
from .model import product_key
from .sources.community_sbom import STATEMENT_CONFIDENCE
from .sources.notices import iter_inventories, load_corrections, set_aside

SITE = "https://benheise.github.io/Xenolith/"
REPO = "https://github.com/benheise/Xenolith"
FORMATS = {"cyclonedx": ".cdx.json", "spdx": ".spdx.json"}
INDEX = "index.csv"
TERMS_FILE = ROOT / "DATA_LICENSE.md"
INDEX_COLUMNS = ["file", "project", "version", "supplier", "product", "product_key", "components", "identified", "evidence", "retrieved", "source"]
EVIDENCE = {
    "vendor-sbom": "Read from an SBOM that the vendor published, and edited by the census",
    "package-index": "Read from the vendor's package repository: the packages that installing the product takes from it",
    "binary-scan": "Found by a scan of the product's files",
    "notices-file": "Read from what the vendor publishes about the product's components: notices, a listing or a release page",
}
NOTICE = "Compiled by the Xenolith census. Not issued by the vendor. A version that the vendor has patched without renaming it looks unpatched here."
LICENSES = {"TrueNAS": "CC-BY-SA-4.0"}      # lists whose publisher names a license for them (DATA_LICENSE.md)
COMMUNITY = "CC-BY-4.0"                      # what community/ is contributed under
LEFT_OUT = "{} entries of the stored list that are sentences, most of them from a license, not components"
TERMS = f"Each source's terms apply to what was read from it: {REPO}/blob/main/DATA_LICENSE.md"
# GUAC (1.1.0) refuses a whole file over one package URL of a type it doesn't know, such as helm, bitnami or pear. Those go into a note.
TYPES = {*libraries.PURL_TYPES, "bitbucket", "cocoapods", "conan", "conda", "cran", "docker", "generic", "github", "hackage", "oci"}
# What sources write where they know no version, and a range of them.
NO_VERSION = re.compile(r"unknown|latest|none|null|n/?a|unspecified|all|\(devel\)|@.*@|\$\{.*\}|[\[(].*[\])]", re.I)
LICENSE_TEXT = re.compile(r"\b(?:provided that|are permitted|following conditions|such damage|hereby|herein|liability|warrant(?:y|ies)|"
                          r"this license|public license as|contributor version|patent claims?|copyright (?:notice|holders?))\b", re.I)
PROSE = 12                       # a "version" of more words is a sentence of a license that the notices parser took for a component
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_WHEN = (1980, 1, 1, 0, 0, 0)


# ---------------------------------------------------------------- what a component is

def package_url(kind: str, path: str, version: str) -> str:
    """A package URL in the spelling that the specification calls canonical."""
    path = unquote(path).strip("/")
    if kind in ("github", "bitbucket", "pypi", "composer"):
        path = path.lower()
    if kind == "pypi":
        path = path.replace("_", "-")
    return f"pkg:{kind}/" + "/".join(quote(part, safe=":") for part in path.split("/")) + (f"@{quote(version, safe=':')}" if version else "")


def cpe_name(vendor_product: str, version: str) -> str:
    def escaped(text: str) -> str:
        return re.sub(r"([^\w.-])", r"\\\1", text, flags=re.A)
    vendor, product = vendor_product.split(":", 1)
    version = re.sub(r"^v(?=\d)", "", version, flags=re.I)      # NVD writes no "v"
    return f"cpe:2.3:a:{escaped(vendor)}:{escaped(product)}:{escaped(version) or '*'}:*:*:*:*:*:*:*"


def identify(component: dict, names: libraries.Names, advisories: libraries.Advisories, system: bool) -> list[dict]:
    """What a component is to a tool that looks packages up: [{"purl": ..., "cpe": ..., "guess": which of them the census
    worked out}], the component itself first. A name can stand for several packages, each with advisories of its own ("Spring
    Framework", and "log4j 2.14.0" for log4j-core too); those that follow have a "name" of their own. {"other": ...} is a
    package URL of a type that readers refuse. `system`: the list holds a distribution's packages and doesn't say which they are."""
    version = (component.get("version") or "").strip()
    main: dict = {"guess": []}
    out = [main]
    if component.get("pkg") == "distro" or float(component.get("confidence") or 1) < STATEMENT_CONFIDENCE:
        return out
    known = "" if NO_VERSION.fullmatch(version) else version
    targets = names.of(component)
    own = None
    if m := libraries.PURL.match(libraries.package_url_of(component)):
        kind, path = m.groups()
        main["purl" if kind in TYPES else "other"] = package_url(kind, path, known)
        if kind in libraries.PURL_TYPES:
            own = libraries.PURL_TYPES[kind], libraries.package_name(libraries.PURL_TYPES[kind], path)
    if targets and not any(t in advisories.rows for t in targets):
        targets = names.guessed(component) or targets
    looked_up = [t for t in targets if t in advisories.rows or t[0] == "Go" and advisories.package(*t)]
    for target in looked_up or ([] if "purl" in main else targets[:1]):
        ecosystem, package = target
        if target == own or ecosystem == libraries.NVD and system:
            continue
        if ecosystem == libraries.NVD:
            key, value = "cpe", cpe_name(package, known)
        else:
            kind = next(k for k, e in libraries.PURL_TYPES.items() if e == ecosystem)
            name = component["name"].strip()
            package = advisories.spelled.get(target) or names.spelled.get(target) or (name if libraries.package_name(ecosystem, name) == package else package)
            key, value = "purl", package_url(kind, package.replace(":", "/") if kind == "maven" else package,
                                             known if kind == "golang" else re.sub(r"^v(?=\d+(?:\.\d|$))", "", known, flags=re.I))      # not Google's "v1-rev20220322-1.32.1"
        if key in main:
            out.append({key: value, "guess": [key], "name": package})
        else:
            main[key] = value
            main["guess"].append(key)
    return out


def read(inv: dict, names: libraries.Names, advisories: libraries.Advisories, corrections: list[dict]) -> dict:
    """One stored list, as both formats write it. What it has twice is listed once."""
    wrong = set_aside(inv, corrections)
    system = libraries.from_distribution(inv["components"])
    parts: dict[tuple, dict] = {}
    others: list[dict] = []
    prose = 0
    for i, c in enumerate(inv["components"]):
        # GUAC takes what follows the last slash of a name for the name itself, and refuses the file when nothing does.
        name, version = c["name"].strip().rstrip("/"), (c.get("version") or "").strip()
        if len(version.split()) > PROSE and not version[0].isdigit():
            version = ""        # a remark in the version column
        if not name or _CONTROL.search(name + version) or len(version.split()) > PROSE or LICENSE_TEXT.search(name):
            prose += 1
            continue
        itself, *more = [{"guess": []}] if i in wrong else identify({**c, "version": version}, names, advisories, system)
        said = {"wrong": corrections[wrong[i]]["reason"] if i in wrong else "", "confidence": c.get("confidence"), "distro": c.get("pkg") == "distro"}
        part = {"name": name, "version": version, **itself, **said, "part_of": ""}
        old = parts.setdefault((name, version, part.get("purl"), part.get("cpe"), part["wrong"], part["distro"]), part)
        if (part["confidence"] or 0) > (old["confidence"] or 0):
            old["confidence"] = part["confidence"]
        others += [{"version": version, **what, **said, "part_of": f"{name} {version}".strip()} for what in more]
    # The packages that a name stands for, unless the list has them in their own right.
    have = {p.get(k) for p in parts.values() for k in ("purl", "cpe")}
    for part in others:
        if (what := part.get("purl") or part.get("cpe")) not in have:
            have.add(what)
            parts[what,] = part
    supplier = identity.supplier_label(inv["supplier"])
    product = inv["product"]
    return {
        "supplier": supplier, "product": product, "version": inv.get("version") or "", "key": product_key(inv["supplier"], product),
        # With the supplier in front: GUAC keeps the name alone, and there is more than one "Hub".
        "project": product if product.lower().startswith(supplier.lower()) else f"{supplier} {product}",
        "url": inv["url"], "retrieved": inv.get("retrieved") or "", "evidence": inv.get("evidence") or "notices-file",
        "submission": inv.get("submission") or "", "tool": inv.get("tool") or "", "license": LICENSES.get(supplier) or (COMMUNITY if inv.get("submission") else ""),
        "artifact": inv.get("artifact") or "", "artifact_sha256": inv.get("artifact_sha256") or "", "parts": list(parts.values()), "left_out": prose,
    }


def page(key: str) -> str:
    return f"{SITE}#p={quote(key, safe='')}"


def _notes(part: dict) -> list[tuple[str, str]]:
    notes = []
    if part.get("guess"):
        notes.append(("xenolith:identifier", f"{' and '.join(part['guess'])} worked out by the census from the name"))
    if part["part_of"]:
        notes.append(("xenolith:part-of", f"{part['part_of']}: the source lists that, and advisories name this package of it"))
    if part.get("other"):
        notes.append(("xenolith:purl", part["other"]))
    if part["wrong"]:
        notes.append(("xenolith:set-aside", part["wrong"]))
    if part["distro"]:
        notes.append(("xenolith:package", "a Linux distribution's package, whose version doesn't show which fixes it has"))
    return notes


# ---------------------------------------------------------------- the two formats

def cyclonedx(doc: dict) -> dict:
    components = []
    for i, p in enumerate(doc["parts"]):
        notes = _notes(p)
        components.append({
            "type": "library", "bom-ref": f"c{i}", "name": p["name"], **({"version": p["version"]} if p["version"] else {}),
            **{k: p[k] for k in ("cpe", "purl") if p.get(k)},
            **({"evidence": {"identity": [{"field": "name", "confidence": p["confidence"]}]}} if p["confidence"] is not None else {}),
            **({"properties": [{"name": k, "value": v} for k, v in notes]} if notes else {}),
        })
    out = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {
            **({"timestamp": f"{doc['retrieved']}T00:00:00Z"} if doc["retrieved"] else {}),
            "tools": {"components": [{"type": "application", "name": "xenolith", "externalReferences": [{"type": "vcs", "url": REPO}]}]},
            "component": {"type": "application", "bom-ref": "product", "supplier": {"name": doc["supplier"]}, "name": doc["project"],
                          **({"version": doc["version"]} if doc["version"] else {}),
                          **({"hashes": [{"alg": "SHA-256", "content": doc["artifact_sha256"]}]} if doc["artifact_sha256"] else {}),
                          "externalReferences": [{"type": "website", "url": page(doc["key"])}]},
            **({"licenses": [{"license": {"id": doc["license"]}}]} if doc["license"] else {}),
            "properties": [{"name": k, "value": v} for k, v in (
                ("xenolith:notice", NOTICE), ("xenolith:evidence", doc["evidence"]), ("xenolith:evidence-note", EVIDENCE.get(doc["evidence"], "")),
                ("xenolith:source", doc["url"]), ("xenolith:retrieved", doc["retrieved"]), ("xenolith:artifact", doc["artifact"]),
                ("xenolith:scanned-with", doc["tool"]), ("xenolith:submission", doc["submission"]), ("xenolith:left-out", LEFT_OUT.format(doc["left_out"]) if doc["left_out"] else ""), ("xenolith:terms", TERMS)) if v],
        },
        "components": components,
        # Only that the product contains them: the sources don't say what needs what.
        "dependencies": [{"ref": "product", "dependsOn": [c["bom-ref"] for c in components]}],
    }
    return {"bomFormat": out["bomFormat"], "specVersion": out["specVersion"], "serialNumber": f"urn:uuid:{_uuid(out)}", **out}


def spdx(doc: dict) -> dict:
    product = {
        "SPDXID": "SPDXRef-Product", "name": doc["project"], **({"versionInfo": doc["version"]} if doc["version"] else {}),
        "supplier": f"Organization: {doc['supplier']}", "downloadLocation": "NOASSERTION", "filesAnalyzed": False, "primaryPackagePurpose": "APPLICATION",
        "homepage": page(doc["key"]),
        **({"checksums": [{"algorithm": "SHA256", "checksumValue": doc["artifact_sha256"]}]} if doc["artifact_sha256"] else {}),
    }
    packages, relationships = [product], [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-Product"}]
    for i, p in enumerate(doc["parts"]):
        refs = [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": p["purl"]}] if p.get("purl") else []
        refs += [{"referenceCategory": "SECURITY", "referenceType": "cpe23Type", "referenceLocator": p["cpe"]}] if p.get("cpe") else []
        notes = [f"{k}: {v}" for k, v in _notes(p)] + ([f"xenolith:confidence: {p['confidence']}"] if p["confidence"] is not None else [])
        packages.append({
            "SPDXID": f"SPDXRef-c{i}", "name": p["name"], **({"versionInfo": p["version"]} if p["version"] else {}),
            "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
            **({"externalRefs": refs} if refs else {}), **({"comment": "\n".join(notes)} if notes else {}),
        })
        relationships.append({"spdxElementId": "SPDXRef-Product", "relationshipType": "CONTAINS", "relatedSpdxElement": f"SPDXRef-c{i}"})
    out = {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": " ".join(x for x in (doc["project"], doc["version"]) if x),
        "creationInfo": {"created": f"{doc['retrieved'] or '1970-01-01'}T00:00:00Z", "creators": ["Tool: xenolith"]},
        "comment": "\n".join([NOTICE, f"{EVIDENCE.get(doc['evidence'], 'Evidence')} ({doc['evidence']}): {doc['url']}", *([f"Scanned: {doc['artifact']}"] if doc["artifact"] else []),
                              *([f"Scanned with {doc['tool']}: {doc['submission']}"] if doc["submission"] else []),
                              *([f"Left out: {LEFT_OUT.format(doc['left_out'])}"] if doc["left_out"] else []),
                              f"SPDX asks for CC0-1.0 on a document's own data, and that covers only what the census added. "
                              + (f"The list itself is {doc['license']}. " if doc["license"] else "") + TERMS]),
        "packages": packages, "relationships": relationships,
    }
    return {**out, "documentNamespace": f"{SITE}spdx/{_uuid(out)}"}


def _uuid(content: dict) -> uuid.UUID:
    return uuid.uuid5(uuid.NAMESPACE_URL, SITE + hashlib.sha256(_text(content).encode()).hexdigest())


def _text(content: dict) -> str:
    return json.dumps(content, ensure_ascii=False, separators=(",", ":"))


WRITERS = {"cyclonedx": cyclonedx, "spdx": spdx}


# ---------------------------------------------------------------- all of them

def documents(data_dir: Path, catalog: Catalog, only: list[str] | None = None) -> Iterator[tuple[str, dict]]:
    """(file name without its ending, list) for every stored list, or for those whose supplier and product contain one of `only`."""
    names = libraries.Names(catalog, CATALOG / "library_names.yaml")
    advisories = libraries.Advisories(data_dir)
    corrections = load_corrections(CATALOG / "notices.yaml")
    taken: set[tuple[str, str]] = set()
    for path, inv in iter_inventories(data_dir):
        if only and not any(o.lower() in f"{inv['supplier']} {inv['product']}".lower() for o in only):
            continue
        doc = read(inv, names, advisories, corrections)
        # Dependency-Track keeps one list per project and version: a second one would replace the first.
        where = (doc["project"].lower(), doc["version"])
        if where in taken:
            doc["project"] += f" ({path.stem})"
        taken.add(where)
        yield f"{path.parent.name}/{path.stem}", doc


def index_row(name: str, doc: dict) -> dict:
    return {"file": name, **{k: doc[k] for k in ("project", "version", "supplier", "product", "evidence", "retrieved")}, "product_key": doc["key"],
            "components": len(doc["parts"]), "identified": sum(1 for p in doc["parts"] if p.get("purl") or p.get("cpe")), "source": doc["url"]}


def index_text(rows: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=INDEX_COLUMNS, lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue()


def write_folder(data_dir: Path, catalog: Catalog, out: Path, formats: list[str], only: list[str] | None = None) -> dict[str, int]:
    """<out>/<format>/<supplier>/<product and version>, and an index.csv beside them. Returns {format: files}."""
    for f in formats:
        if (out / f).exists() and any((out / f).iterdir()):
            raise FileExistsError(f"{out / f} isn't empty; a reader would take the old files for current ones")
    rows: dict[str, list[dict]] = {f: [] for f in formats}
    for stem, doc in documents(data_dir, catalog, only):
        for f in formats:
            path = out / f / (stem + FORMATS[f])
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(_text(WRITERS[f](doc)), encoding="utf-8")
            rows[f].append(index_row(stem + FORMATS[f], doc))
    for f in formats:
        if rows[f]:
            (out / f / INDEX).write_text(index_text(rows[f]), encoding="utf-8")
            (out / f / TERMS_FILE.name).write_text(TERMS_FILE.read_text(encoding="utf-8"), encoding="utf-8")
    return {f: len(rows[f]) for f in formats}


def write_zips(data_dir: Path, catalog: Catalog, out: Path) -> dict[str, dict[str, int]]:
    """<out>/xenolith-<format>.zip for each format. Returns {format: {"files": how many, "bytes": the archive's size}}."""
    paths = {f: out / f"xenolith-{f}.zip" for f in FORMATS}
    archives = {f: zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) for f, p in paths.items()}
    rows: dict[str, list[dict]] = {f: [] for f in FORMATS}
    try:
        for stem, doc in documents(data_dir, catalog):
            for f, archive in archives.items():
                archive.writestr(_entry(stem + FORMATS[f]), _text(WRITERS[f](doc)))
                rows[f].append(index_row(stem + FORMATS[f], doc))
        for f, archive in archives.items():
            archive.writestr(_entry(INDEX), index_text(rows[f]))
            archive.writestr(_entry(TERMS_FILE.name), TERMS_FILE.read_text(encoding="utf-8"))
    finally:
        for archive in archives.values():
            archive.close()
    return {f: {"files": len(rows[f]), "bytes": paths[f].stat().st_size} for f in FORMATS}


def _entry(name: str) -> zipfile.ZipInfo:
    """A file in an archive, without the time it was written."""
    info = zipfile.ZipInfo(name, _WHEN)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o644 << 16
    return info
