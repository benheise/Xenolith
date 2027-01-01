"""SBOMs from vendors' Transparency Exchange API (TEA) servers.

TEA is the interface for handing out SBOMs and the like that OWASP CycloneDX and Ecma TC54 are standardising
(https://github.com/CycloneDX/transparency-exchange-api). A vendor's domain says where its server is
(https://<domain>/.well-known/tea), the server lists products and their releases, and a release has a collection of
artifacts. Of these the census reads the BOMs. Only the consumer side is used, without signing in: what a server wants
credentials for stays out. Every address comes from somebody else's answer, so only https on a public host name is followed.

    discover    the `type: tea` rule of catalog/notices.yaml
    boms        a release's BOMs, each checked against the checksums that the server names for it
    resolve     a Transparency Exchange Identifier (tei://<domain>/<type>/<identifier>) to the releases it stands for
"""

from __future__ import annotations

import functools
import hashlib
import ipaddress
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from typing import Callable, Iterator, NamedTuple

from .. import USER_AGENT, fetch
from ..versions import version_key
from .sboms import MAX_SBOM, lines

VERSIONS = ("1.0.0",)              # of the API, best first
MAX_JSON = 8 * 1024 * 1024        # of one answer, and of all the pages of a list together
MAX_PAGES = 50
MAX_SECONDS = 600                  # for one rule, or for one release's BOMs
MAX_TRIES = 5                      # addresses tried for one lookup, over both stages
MAX_FOUND = 20                     # releases that one TEI may stand for
MAX_PARTS = 200                    # BOMs, or components to look through for them, in one release
CYCLONEDX, SPDX = "application/vnd.cyclonedx+json", "application/spdx+json"
HASHES = {"SHA-1": "sha1", "SHA-256": "sha256", "SHA-384": "sha384", "SHA-512": "sha512", "SHA3-256": "sha3_256", "SHA3-384": "sha3_384",
          "SHA3-512": "sha3_512", "BLAKE2b-256": ("blake2b", 32), "BLAKE2b-384": ("blake2b", 48), "BLAKE2b-512": ("blake2b", 64)}
UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
TEI = re.compile(r"tei://(?P<domain>[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)/(?P<type>[a-z][a-z0-9]*)/(?P<id>(?:(?!%2[Ff])[^/?#\s])+)")
VERSION = re.compile(r"[A-Za-z0-9][\w .+()~:-]{0,63}", re.A)            # it becomes a file name and a line of the log
# Unfinished by its name: the word ends it, with or without a number ("2.0-rc.1", "2.0b2", "2.0.0-M1"). "2.0 Edge" is a name like any other.
NOT_YET = re.compile(r"(?i)(?:^|[\s._+~-]|(?<=\d))(?:dev|nightly|snapshot|canary|alpha|beta|rc|cr|preview|pre|milestone|unstable|insiders?|experimental|"
                     r"next|ea|ctp|[abm](?=[\s._-]?\d))(?:[\s._+-]*\d+)*$")
_until: float | None = None        # on time.monotonic()'s clock, while a rule or a release is being read


class Settled(fetch.FetchError):
    """The server answered, and another one is not to be asked instead: it doesn't know the thing, or wants credentials."""


class Bom(NamedTuple):
    name: str
    url: str
    body: bytes


def _in_time(what):
    """Everything that one call asks for has MAX_SECONDS together."""
    @functools.wraps(what)
    def timed(*args, **kw):
        global _until
        if _until is not None:
            return what(*args, **kw)
        _until = time.monotonic() + MAX_SECONDS
        try:
            return what(*args, **kw)
        finally:
            _until = None
    return timed


def public(url: str) -> str:
    """The address, if it is https on a host name that the whole internet can mean."""
    try:
        parts = urllib.parse.urlsplit(url)
        host, _ = (parts.hostname or "").removesuffix("."), parts.port
    except (ValueError, AttributeError, TypeError) as e:
        raise fetch.FetchError(f"{url!r} is not an address") from e
    try:
        ipaddress.ip_address(host)
        named = False
    except ValueError:
        named = re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", host) and not re.search(r"\.(?:local|localhost|internal|lan|home|corp|test|example|invalid|arpa|\d+|0x[0-9a-f]+)$", host)
    if parts.scheme != "https" or not named or parts.username is not None or parts.password is not None or not re.fullmatch(r"[!-~]+", url):
        raise fetch.FetchError(f"{url!r:.300}: not an https address on a public host name")
    return url


class _Redirects(fetch._Redirects):
    def http_error_302(self, req, fp, code, msg, headers):
        fp.close()                  # urllib would read the body first, however long
        return super().http_error_302(req, fp, code, msg, headers)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return super().redirect_request(req, fp, code, msg, headers, public(newurl))


_OPENER = urllib.request.build_opener(urllib.request.HTTPSHandler(context=fetch.SSL_CONTEXT), _Redirects())


def _get(url: str, accept: str = "application/json", limit: int = MAX_JSON) -> bytes:
    """One answer, or an error when the time is up, whatever the server is sending by then: headers, a redirect, an error page."""
    until = _until or time.monotonic() + MAX_SECONDS
    got: list = []

    def ask():
        try:
            got.append(_ask(url, accept, limit, until))
        except fetch.FetchError as e:
            got.append(e)
        except Exception as e:  # noqa: BLE001 - an odd answer is that server's problem
            got.append(fetch.FetchError(f"{url!r:.300}: {type(e).__name__}"))
    asking = threading.Thread(target=ask, daemon=True)
    asking.start()
    asking.join(max(0.0, until - time.monotonic()) + 1)
    if not got:
        raise fetch.NoAnswer(f"{url}: {MAX_SECONDS} seconds are up")
    if isinstance(got[0], Exception):
        raise got[0]
    return got[0]


def _ask(url: str, accept: str, limit: int, until: float) -> bytes:
    """A 404 or 410 with TEA's own error in it, a 401 and a 403 are Settled."""
    req = urllib.request.Request(public(url), headers={"User-Agent": USER_AGENT, "Accept": accept, "Accept-Encoding": "identity"})
    for attempt in range(2):
        left = until - time.monotonic()
        if left <= 0:
            raise fetch.NoAnswer(f"{url}: {MAX_SECONDS} seconds are up")
        fetch._wait_for_turn(url)
        try:
            with _OPENER.open(req, timeout=min(60, left)) as resp:
                parts, size = [], 0
                while part := resp.read1(1 << 16):
                    parts.append(part)
                    size += len(part)
                    if size > limit:
                        raise fetch.FetchError(f"{url}: larger than {limit // 2**20} MB")
                    if time.monotonic() > until:
                        raise fetch.NoAnswer(f"{url}: the answer took too long")
                if resp.length:
                    raise fetch.FetchError(f"{url}: the answer stopped halfway")
                body = b"".join(parts)
                if resp.headers.get("Content-Encoding") == "gzip":          # not asked for
                    unpack = zlib.decompressobj(31)
                    body = unpack.decompress(body, limit + 1)
                    if len(body) > limit or not unpack.eof:
                        raise fetch.FetchError(f"{url}: a gzip answer that is broken or larger than {limit // 2**20} MB")
                return body
        except urllib.error.HTTPError as e:
            if e.code == 429:
                raise fetch.Busy(f"{url}: {e}") from e
            if e.code in (401, 403):
                raise Settled(f"{url}: the server wants credentials ({e.code}), and the census has none") from e
            if e.code in (404, 410) and (said := _tea_error(e)):
                raise Settled(f"{url}: {e.code} {said}") from e
            if e.code < 500 or attempt:
                raise fetch.FetchError(f"{url}: {e}") from e
        except fetch.FetchError:
            raise
        except fetch.BROKEN as e:
            if attempt:
                raise fetch.FetchError(f"{url}: {e}") from e
        time.sleep(2)
    raise AssertionError


def _tea_error(e: urllib.error.HTTPError) -> str:
    """What a TEA server said in an error answer; "" when it isn't one of TEA's (a web server without such a path, say)."""
    if (e.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
        return ""
    try:
        doc = json.loads(e.read(1 << 16))
    except (*fetch.BROKEN, ValueError):
        return ""
    error = doc.get("error") if isinstance(doc, dict) else None
    return re.sub(r"[^\w .,:;-]", "?", f"{error} {doc.get('message') or ''}".strip())[:200] if isinstance(error, str) else ""


def _json(url: str, kind: type):
    return _parsed(url, _get(url), kind)


def _parsed(url: str, body: bytes, kind: type):
    try:
        doc = json.loads(body.decode("utf-8-sig"))
    except (ValueError, RecursionError) as e:
        raise fetch.FetchError(f"{url}: not JSON") from e
    if not isinstance(doc, kind):
        raise fetch.FetchError(f"{url}: not what the API returns there")
    return doc


def _bases(servers: object, key: str) -> list[str]:
    """API base addresses of a list of servers, the best first: the newest version that both know, then the server's priority."""
    found = []
    for s in servers if isinstance(servers, list) else []:
        if not isinstance(s, dict) or not isinstance(s.get(key), str):
            continue
        versions = s.get("versions")
        offered = [v for v in (versions if isinstance(versions, list) else []) if isinstance(v, str) and v.split("+")[0] in VERSIONS]
        rank = s.get("priority", 1)
        for v in sorted(offered, key=lambda v: VERSIONS.index(v.split("+")[0]))[:1]:
            found.append((VERSIONS.index(v.split("+")[0]), -rank if isinstance(rank, (int, float)) else 0, f"{s[key].rstrip('/')}/v{v}"))
    return list(dict.fromkeys(base for _, _, base in sorted(found, key=lambda f: f[:2])))


def well_known(domain: str) -> list[str]:
    url = f"https://{domain}/.well-known/tea"
    bases = _bases(_json(url, dict).get("endpoints"), "url")
    if not bases:
        raise fetch.FetchError(f"{url}: names no server that speaks version {' or '.join(VERSIONS)}")
    return bases


def _first(bases: list[str], ask: Callable[[str], object]):
    """(the base that answered, its answer), trying the next one when a server is down or isn't one."""
    last: fetch.FetchError | None = None
    for base in bases[:MAX_TRIES - 1]:
        try:
            return base, ask(base)
        except (Settled, fetch.Busy):
            raise
        except fetch.FetchError as e:
            last = e
    raise last or fetch.FetchError("no server to ask")


def _pages(url: str) -> Iterator[dict]:
    token, seen, room = "", set(), MAX_JSON
    for _ in range(MAX_PAGES):
        page = url + (("&" if "?" in url else "?") + "pageToken=" + urllib.parse.quote(token, safe="") if token else "")
        body = _get(page, limit=room)
        room -= len(body)
        doc = _parsed(page, body, dict)
        if not isinstance(doc.get("results"), list):
            raise fetch.FetchError(f"{url}: not what the API returns there")
        yield from (r for r in doc["results"] if isinstance(r, dict))
        if not doc.get("hasNext"):
            return
        token = doc.get("nextPageToken")
        if not isinstance(token, str) or not token or token in seen:
            raise fetch.FetchError(f"{url}: says there are more pages and doesn't say how to get them")
        seen.add(token)
    raise fetch.FetchError(f"{url}: more than {MAX_PAGES} pages")


def _id(thing: dict, key: str = "uuid") -> str:
    value = thing.get(key)
    if not isinstance(value, str) or not UUID.fullmatch(value):
        raise fetch.FetchError(f"the server names a {key} that isn't one: {str(value)[:60]!r}")
    return value


def products(base: str) -> list[dict]:
    return list(_pages(f"{base}/products?pageSize=100"))


def plain(version: str) -> str:
    """"v26.12.1" and "Release v0.25" without what stands before the number."""
    return re.sub(r"^(?i:release|version|rel)?[\s_-]*[vV]?(?=\d)", "", version.strip())


def releases(base: str, product: str, log=print) -> dict[str, str]:
    """{version: id} of a product's releases, without those that the server or their name calls unfinished."""
    out: dict[str, tuple[str, str]] = {}
    odd, early = [], []
    for r in _pages(f"{base}/product/{product}/releases?pageSize=100"):
        version = plain(r["version"]) if isinstance(r.get("version"), str) else ""
        if r.get("preRelease") or NOT_YET.search(version):
            early.append(version[:60])
            continue
        if not VERSION.fullmatch(version) or version_key(version) is None:
            odd.append(str(r.get("version"))[:60])
        else:                       # of two with one version ("v1.0" and "1.0"), the one that was entered last
            out[version] = max(out.get(version, ("", "")), (str(r.get("createdDate") or ""), _id(r)))
    if early:
        log(f"    left out, {len(early)} unfinished releases: {', '.join(map(repr, early[:5]))}")
    if odd:
        log(f"    left out, {len(odd)} releases whose version can't be compared: {', '.join(map(repr, odd[:5]))}")
    return {version: uuid for version, (_, uuid) in out.items()}


@_in_time
def resolve(tei: str) -> list[str]:
    """The releases that a TEI stands for, as addresses on the server that has them, in the order the vendor gives them."""
    m = TEI.fullmatch(tei)
    if not m:
        raise fetch.FetchError(f"{tei}: not a TEI (tei://<domain>/<type>/<identifier>)")

    def ask(base: str) -> list[dict]:
        found = _json(f"{base}/discovery?tei={urllib.parse.quote(tei, safe='')}", list)
        if not found or len(found) > MAX_FOUND or not all(isinstance(f, dict) for f in found):
            raise fetch.FetchError(f"{base}: {len(found)} releases for {tei}")
        return found
    _, found = _first(well_known(m["domain"]), ask)
    out = []
    for f in found:
        bases = _bases(f.get("servers"), "rootUrl")
        if not bases:
            raise fetch.FetchError(f"{tei}: no server with it speaks version {' or '.join(VERSIONS)}")
        release = _id(f, "productReleaseUuid")
        out.append(_first(bases, lambda base: _release(f"{base}/productRelease/{release}"))[0] + f"/productRelease/{release}")
    return list(dict.fromkeys(out))


def _release(url: str) -> dict:
    """A release's own answer, if it is the one that was asked for."""
    doc = _json(url, dict)
    release = doc.get("release") if isinstance(doc.get("release"), dict) else doc
    if str(release.get("uuid")).lower() != url.rsplit("/", 1)[1].lower():
        raise fetch.FetchError(f"{url}: the answer is about another release")
    return doc


def artifacts(release_url: str) -> list[dict]:
    """The artifacts in the newest collection of a release: of a product, or of a component."""
    doc = _release(release_url)
    held = doc.get("latestCollection") or _json(f"{release_url}/collection/latest", dict)
    found = held.get("artifacts") if isinstance(held, dict) else None
    if not isinstance(found, list):
        raise fetch.FetchError(f"{release_url}: a collection without artifacts")
    return [a for a in found if isinstance(a, dict)]


def _format(artifact: dict) -> dict | None:
    """The format of a BOM that the census reads, CycloneDX before SPDX."""
    by_type = {}
    for f in artifact.get("formats") or []:
        if isinstance(f, dict) and isinstance(f.get("mediaType"), str):
            by_type.setdefault(f["mediaType"].split(";")[0].strip().lower(), f)
    return by_type.get(CYCLONEDX) or by_type.get(SPDX) or by_type.get("application/json")


def _chosen(found: list[dict], names: str, log) -> list[tuple[dict, dict]]:
    """(artifact, format) of the BOMs to read. Some servers file the SPDX edition of a BOM as an artifact of its own, with the same name:
    it is taken for one when it is the only one, and for the same distributions."""
    boms = [(a, _format(a)) for a in found if a.get("type") == "BOM" and re.search(names, str(a.get("name") or ""))]
    out = []
    for name in dict.fromkeys(str(a.get("name") or "") for a, _ in boms):
        same = [(a, f) for a, f in boms if str(a.get("name") or "") == name]
        kinds = [f["mediaType"].split(";")[0].strip().lower() if f else "" for _, f in same]
        if name and len(same) > 1 and len(set(kinds)) == len(kinds) and any(kinds) and len({_distributions(a) for a, _ in same}) == 1:
            same = [same[kinds.index(next(k for k in (CYCLONEDX, SPDX, *kinds) if k and k in kinds))]]
            log(f"    {name[:60]!r} is there in {len(kinds)} formats, and read from one")
        if not all(f for _, f in same):
            raise fetch.FetchError(f"the BOM {name[:60]!r} isn't there in CycloneDX or SPDX JSON")
        out += same
    if len({_distributions(a) for a, _ in out}) > 1:
        raise fetch.FetchError("BOMs for different distributions; `boms` has to say which to read")
    return out


def _distributions(artifact: dict) -> tuple[str, ...]:
    ids = artifact.get("distributionIds")
    return tuple(sorted(map(str, ids))) if isinstance(ids, list) else ()


def _verify(body: bytes, checksums: object, url: str) -> bool:
    """Whether a checksum was there to compare. One that differs is an error."""
    checked = False
    for c in checksums if isinstance(checksums, list) else []:
        how = HASHES.get(c.get("algType")) if isinstance(c, dict) else None
        if how:
            digest = hashlib.new(how, body, usedforsecurity=False) if isinstance(how, str) else hashlib.blake2b(body, digest_size=how[1])
            if digest.hexdigest() != str(c.get("algValue")).lower():
                raise fetch.FetchError(f"{url}: not the file that the server describes ({c['algType']} differs)")
            checked = True
    return checked


@_in_time
def boms(release_url: str, names: str = "", log=print) -> list[Bom]:
    """The BOMs of a product release, all of them or none: half a list would look like a whole one. A release that has none of its
    own is the sum of its components' releases, if the server says which those are and has a BOM for each."""
    base = release_url.rsplit("/productRelease/", 1)[0]
    todo = [(base, a, f) for a, f in _chosen(artifacts(release_url), names, log)]
    if not todo:
        parts = [c for c in _release(release_url).get("components") or [] if isinstance(c, dict)]
        if len(parts) > MAX_PARTS:
            raise fetch.FetchError(f"{release_url}: more than {MAX_PARTS} components")
        for c in parts:
            had = _chosen(artifacts(f"{base}/componentRelease/{_id(c, 'release')}"), names, log) if c.get("release") else []
            if not had:
                raise fetch.FetchError(f"{release_url}: has no BOM, and neither has each of its {len(parts)} components")
            todo += [(base, a, f) for a, f in had]
        if todo:
            log(f"    {release_url}: no BOM of its own, read from its {len(parts)} components")
    if not todo:
        raise fetch.FetchError(f"{release_url}: has no BOM in CycloneDX or SPDX JSON")
    todo = list({(_id(a), a.get("version")): (b, a, f) for b, a, f in todo}.values())
    if len(todo) > MAX_PARTS:
        raise fetch.FetchError(f"{release_url}: more than {MAX_PARTS} BOMs")
    out, room = [], MAX_SBOM
    for b, a, f in todo:
        version = a.get("version")
        if not isinstance(version, int):
            raise fetch.FetchError(f"{release_url}: a BOM without a version")
        url = f.get("url") or f"{b}/artifact/{_id(a)}/{version}/download?mediaType={urllib.parse.quote(f['mediaType'], safe='')}"
        body = _get(url, f"{f['mediaType']}, */*;q=0.1", room)
        room -= len(body)
        if body.removeprefix(b"\xef\xbb\xbf").lstrip()[:1] != b"{":       # a web page, or something packed
            raise fetch.FetchError(f"{url}: not JSON")
        if not _verify(body, f.get("checksums"), url):
            if f.get("url"):
                raise fetch.FetchError(f"{url}: the server names no checksum to compare a file elsewhere with")
            log(f"    {url}: the server names no checksum that can be compared")
        out.append(Bom(str(a.get("name") or ""), url, body))
    return out


def _doc(rule: dict, domain: str, url: str, product: str, version: str, boms: str, page: str) -> dict:
    """`key` names the release wherever it is served from: the API's address changes with its version, and with the server that answers."""
    return {"supplier": rule["supplier"], "product": product, "version": version, "url": url, "key": f"tea:{domain}/{url.rsplit('/', 1)[1].lower()}",
            "tea": boms, "discovered_by": page}


@_in_time
def discover(rule: dict, log=print) -> list[dict]:
    """The newest releases of products on a vendor's TEA server.

    rule: {type: tea, supplier, domain, latest (release lines kept, default 1), line (how many leading numbers of a version name its
           release line, default 2), products: {the server's name of a product: the census's, or {name, boms (a regex on the names of
           the BOMs to read), latest, line}}}, or with `tei` and `product` instead of `domain` and `products`: what the vendor says
           the identifier stands for now.
    """
    supplier = rule["supplier"]
    if rule.get("tei"):
        docs = []
        for url in resolve(rule["tei"]):
            version = _release(url).get("version")
            version = plain(version) if isinstance(version, str) else ""
            if not VERSION.fullmatch(version):
                raise fetch.FetchError(f"{url}: a release without a usable version")
            docs.append(_doc(rule, rule["tei"].split("/")[2], url, rule["product"], version, rule.get("boms", ""), url))
        log(f"  {supplier} {rule['product']}: {', '.join(d['version'] for d in docs)}")
        return docs
    base, listed = _first(well_known(rule["domain"]), products)
    by_name: dict[str, list[dict]] = {}
    for p in listed:
        by_name.setdefault(str(p.get("name")), []).append(p)
    docs = []
    for name, spec in rule["products"].items():
        spec = spec if isinstance(spec, dict) else {"name": spec}
        if len(by_name.get(name, [])) != 1:
            log(f"  ! {supplier} {name}: {'several products have' if name in by_name else 'no product has'} this name on {base}")
            continue
        product = _id(by_name[name][0])
        try:
            have = releases(base, product, log)
        except fetch.Busy:
            raise
        except fetch.FetchError as e:
            log(f"  ! {supplier} {name}: {e}")
            continue
        found = [line[0] for line in lines(have, spec.get("line", rule.get("line", 2)))][: int(spec.get("latest") or rule.get("latest", 1))]
        docs += [_doc(rule, rule["domain"], f"{base}/productRelease/{have[v]}", spec["name"], v, spec.get("boms", ""), f"{base}/product/{product}/releases") for v in found]
        log(f"  {supplier} {spec['name']}: {', '.join(found) or 'no release'}")
    return docs


def _clean(text: object) -> str:
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]", "?", str(text))[:200]


@_in_time
def show(what: str, log=print) -> None:
    """What a domain's server offers, or what a TEI stands for: to see whether a rule is worth writing."""
    if what.startswith("tei:"):
        for url in resolve(what):
            doc = _release(url)
            log(f"{_clean(doc.get('productName') or '')} {_clean(doc.get('version'))}  {url}")
            for a in artifacts(url):
                log(f"    {_clean(a.get('type'))}  {_clean(a.get('name') or '')}  {_clean(', '.join(str(f.get('mediaType')) for f in a.get('formats') or [] if isinstance(f, dict)))}")
        return
    base, listed = _first(well_known(what), products)
    log(f"{base}: {len(listed)} products")
    for p in listed[:30]:
        have = releases(base, _id(p), log)
        newest = [line[0] for line in lines(have, 0)][:3]
        log(f"  {_clean(p.get('name'))}: {len(have)} releases{', newest ' + ', '.join(newest) if newest else ''}")
    if len(listed) > 30:
        log(f"  and {len(listed) - 30} more: {_clean(', '.join(str(p.get('name')) for p in listed[30:]))}")
