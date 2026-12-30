"""Small HTTP helper (standard library only) with retries and a polite User-Agent."""

from __future__ import annotations

import gzip
import http.client
import json
import os
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from concurrent.futures import ThreadPoolExecutor
from itertools import chain, islice
from pathlib import Path
from typing import Iterable, Iterator

from . import USER_AGENT

INTERMEDIATES = Path(__file__).resolve().parent.parent / "catalog" / "intermediates.pem"


def _context() -> ssl.SSLContext:
    """System trust store plus catalog/intermediates.pem (for vendor sites with incomplete chains)."""
    ctx = ssl.create_default_context()
    if INTERMEDIATES.exists():
        ctx.load_verify_locations(cafile=str(INTERMEDIATES))
    return ctx


SSL_CONTEXT = _context()


class _Redirects(urllib.request.HTTPRedirectHandler):
    """urllib carries every header over a redirect. The GitHub token must not follow one to
    another host (GitHub's API redirects file downloads to other domains)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urllib.parse.urlsplit(newurl).hostname != urllib.parse.urlsplit(req.full_url).hostname:
            for store in (new.headers, new.unredirected_hdrs):
                for k in [k for k in store if k.lower() == "authorization"]:
                    del store[k]
        _wait_for_turn(newurl)
        return new


_OPENER = urllib.request.build_opener(urllib.request.HTTPSHandler(context=SSL_CONTEXT), _Redirects())


# What a request can end in: no answer or none in time (OSError, urllib's own errors included), one that stops
# halfway, or a body that isn't the gzip it claims to be.
BROKEN = (OSError, http.client.HTTPException, zlib.error, EOFError)


def urlopen(req, timeout: float):
    return _OPENER.open(req, timeout=timeout)


class FetchError(RuntimeError):
    code: int | None = None        # the HTTP status, when the server gave one


class Busy(FetchError):
    """The server asked for fewer requests (HTTP 429, or 503 with a long wait): try again another day, nothing is
    wrong with the address."""


class NoAnswer(FetchError):
    """The server said nothing in time."""


class NoTime(FetchError):
    """The run's own time was up before anything was read. Nothing is wrong with the site, and the next run asks it."""


LATER = "has more to read than this run has time for"        # what `many` says when its time is up


class _Trickles(TimeoutError):
    """An answer that keeps coming and doesn't end. Asking again would cost as much."""


LONGEST_WAIT = 30        # seconds: a server that asks for a longer wait gets it, by being left alone for this run
WHOLE_ANSWER = 5         # an answer may take this many times the wait for its first byte; one that trickles in is given up
# Seconds from one request to the next on a site that is read slowly. They hold for every request: lists of files, second tries and redirects too.
SLOWLY = {
    "msrc.microsoft.com": 30,      # what its robots.txt asks for: a run of its own reads it (.github/workflows/microsoft.yml)
    "www.sick.com": 4,             # what its robots.txt asks for
    "security.netapp.com": 2,      # asks for nothing, and its list comes in 52 pages
}
_next_turn: dict[str, float] = {}  # when each of them may be asked again, on time.monotonic()'s clock
_one_at_a_time = threading.Lock()


def site(url: str) -> str:
    """Whose server an address is on: "certvde.com" for wago.csaf-tp.certvde.com, "example.co.jp" for psirt.example.co.jp."""
    labels = (urllib.parse.urlsplit(url).hostname or "").split(".")
    return ".".join(labels[-3 if len(labels) > 2 and len(labels[-2]) <= 3 and len(labels[-1]) == 2 else -2:])


def _slowly(url: str) -> float:
    return SLOWLY.get(urllib.parse.urlsplit(url).hostname or "", 0)


def _wait_for_turn(url: str) -> None:
    """Wait until a site that is read slowly may be asked again. The first request waits as well: the program that ran before this one may have
    asked a moment ago."""
    if seconds := _slowly(url):
        host = urllib.parse.urlsplit(url).hostname
        with _one_at_a_time:
            time.sleep(max(0.0, _next_turn.get(host, time.monotonic() + seconds) - time.monotonic()))
            _next_turn[host] = time.monotonic() + seconds


def _github_auth(url: str) -> dict:
    """The workflow's token for GitHub's REST API only (higher rate limit); never sent elsewhere."""
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    return {"Authorization": f"Bearer {token}"} if token and url.startswith("https://api.github.com/") else {}


def _whole(resp, until: float) -> bytes:
    """An answer's body. `timeout` only bounds the wait for the next byte, so the whole answer has an end of its own."""
    parts = []
    while part := resp.read1(1 << 16):
        parts.append(part)
        if time.monotonic() > until:
            raise _Trickles("the answer took too long")
    if resp.length:
        raise http.client.IncompleteRead(b"", resp.length)
    return b"".join(parts)


def get(url: str, *, timeout: float = 45, retries: int = 2, accept: str = "*/*") -> bytes:
    last: Exception | None = None
    silent, busy = 0, False
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, headers={
            "User-Agent": USER_AGENT,
            "Accept": accept,
            "Accept-Encoding": "gzip",
            **_github_auth(url),
        })
        _wait_for_turn(url)
        try:
            with urlopen(req, timeout) as resp:
                body = _whole(resp, time.monotonic() + WHOLE_ANSWER * timeout)
                if resp.headers.get("Content-Encoding") == "gzip":
                    body = gzip.decompress(body)
                return body
        except urllib.error.HTTPError as e:
            last = e
            if e.code in (400, 401, 403, 404, 410):
                break
            asked = str(e.headers.get("Retry-After") or "") if e.headers else ""
            if e.code in (429, 503) and asked.isdigit():
                if int(asked) > LONGEST_WAIT:
                    busy = True
                    break
                time.sleep(int(asked))
                continue
        except BROKEN as e:
            last = e
            silent += _timed_out(e)
            if silent == 2 or isinstance(e, _Trickles):          # each costs the whole timeout, or several
                break
        time.sleep(1.5 * (attempt + 1))
    code = getattr(last, "code", None)
    error = (Busy if busy or code == 429 else NoAnswer if _timed_out(last) else FetchError)(f"{url}: {last}")
    error.code = code
    raise error


def _timed_out(e: BaseException | None) -> bool:
    return isinstance(e, TimeoutError) or isinstance(getattr(e, "reason", None), TimeoutError)


def many(urls: Iterable[str], why: list[str], *, workers: int = 8, timeout: float = 60,
         until: float | None = None) -> Iterator[tuple[str, dict | None, Exception | None]]:
    """(url, JSON document, error) for each URL, in the order given, a few at a time so that the answers never pile up
    in memory. From a site that is read slowly (SLOWLY) they come one by one.

    It ends early, and says in `why` what the site did, when that asks for fewer requests, when a whole round of
    requests in a row fails (three, one by one), or at `until` on time.monotonic()'s clock. A file that is not there
    (404, 410) fails nobody else. The rest of the URLs can wait for the next run; without this, one site that is down
    takes the time of all the others. Files that failed before belong at the end of `urls`, or they stop every run."""
    urls = iter(urls)
    first = list(islice(urls, 1))                        # a list of files is on one site
    slowly = any(map(_slowly, first))
    urls = chain(first, urls)
    failed, limit = 0, 3 if slowly else workers

    def one(url: str):
        nonlocal failed
        if not why and until is not None and time.monotonic() > until:
            why.append(LATER)
        if why:
            return None
        try:
            doc = get_json(url, timeout=timeout)
        except Busy:
            why.append("asked for fewer requests")
            return None
        except Exception as e:  # noqa: BLE001 - an address in a vendor's list may not even be one; it costs only itself
            failed = 0 if getattr(e, "code", None) in (404, 410) else failed + 1
            if failed >= limit and not why:
                why.append("stopped answering" if isinstance(e, NoAnswer) else "answers with errors")
            return url, None, e
        failed = 0
        return url, doc, None

    if slowly:
        while (url := next(urls, None)) and (got := one(url)):
            yield got
        return
    with ThreadPoolExecutor(max_workers=workers) as pool:
        while batch := list(islice(urls, workers * 8)):
            for got in pool.map(one, batch):
                if got is None:
                    return
                yield got


def post_json(url: str, payload: dict, *, timeout: float = 45, retries: int = 2) -> dict:
    """POST a JSON body and parse the JSON reply (OSV's query API)."""
    data = json.dumps(payload).encode("utf-8")
    last: Exception | None = None
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=data, method="POST", headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
            "Content-Type": "application/json",
        })
        try:
            with urlopen(req, timeout) as resp:
                return json.loads(resp.read().decode("utf-8-sig"))
        except urllib.error.HTTPError as e:
            last = e
            if e.code in (400, 401, 403, 404, 410):
                break
        except (*BROKEN, ValueError) as e:             # ValueError: a reply that isn't JSON, or isn't text
            last = e
        time.sleep(1.5 * (attempt + 1))
    raise FetchError(f"{url}: {last}")


def get_if_new(url: str, marks: dict, *, limit: int, data: bytes | None = None, timeout: float = 30, retries: int = 1) -> tuple[bytes | None, dict]:
    """(body, validators) of an address that is asked every hour, or (None, `marks`) when the server says that nothing has
    changed since the answer `marks` came with. An answer of more than `limit` bytes, unpacked, is refused."""
    last: Exception | None = None
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=data, headers={
            "User-Agent": USER_AGENT, "Accept": "*/*", "Accept-Encoding": "gzip", **_github_auth(url),
            **({"Content-Type": "application/json"} if data else {}),
            **({"If-None-Match": marks["etag"]} if marks.get("etag") else {}),
            **({"If-Modified-Since": marks["modified"]} if marks.get("modified") else {})})
        _wait_for_turn(url)
        try:
            with urlopen(req, timeout) as resp:
                until, unpack = time.monotonic() + WHOLE_ANSWER * timeout, None
                if resp.headers.get("Content-Encoding") == "gzip":
                    unpack = zlib.decompressobj(31)
                parts, size = [], 0
                while part := resp.read1(1 << 16):
                    if unpack:                     # an answer may be several gzip members, one after the other
                        packed, part = part, b""
                        while packed and len(part) <= limit:
                            if unpack.eof:
                                if not packed.strip(b"\0"):          # padding
                                    break
                                unpack = zlib.decompressobj(31)
                            part += unpack.decompress(packed, limit + 1)
                            packed = unpack.unused_data
                    parts.append(part)
                    size += len(part)
                    if size > limit:
                        raise FetchError(f"{url}: more than {limit} bytes")
                    if time.monotonic() > until:
                        raise _Trickles("the answer took too long")
                if resp.length or (unpack and not unpack.eof):
                    raise http.client.IncompleteRead(b"", resp.length)
                tags = {"etag": resp.headers.get("ETag"), "modified": resp.headers.get("Last-Modified")}
                return b"".join(parts), {k: v for k, v in tags.items() if v}
        except urllib.error.HTTPError as e:
            if e.code == 304:
                return None, marks
            last = e
            if e.code < 500:            # refused, gone or asked too often: the next hour is soon enough
                break
        except BROKEN as e:
            last = e
            if isinstance(e, _Trickles):
                break
        if attempt < retries:
            time.sleep(3)
    error = FetchError(f"{url}: {last}")
    error.code = getattr(last, "code", None)
    raise error


def get_json(url: str, **kw) -> dict:
    body = get(url, accept="application/json", **kw)
    try:
        return json.loads(body.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise FetchError(f"{url}: not JSON ({e})") from e


def get_text(url: str, **kw) -> str:
    return get(url, **kw).decode("utf-8-sig", errors="replace")


def git(*args: str, cwd: Path | None = None) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True, timeout=300).stdout


def checkout(repo: str, folder: Path, paths: list[str] | None = None, *, patterns: bool = False) -> Path:
    """A shallow copy of a public GitHub repository in `folder`, holding only the folders in `paths` (or the
    files that match them, with `patterns`). Without paths nothing is checked out: only the file names are known."""
    try:
        git("clone", "-q", "--depth", "1", "--filter=blob:none", "--no-checkout" if patterns or not paths else "--sparse", f"https://github.com/{repo}.git", str(folder))
        if patterns:
            git("sparse-checkout", "set", "--no-cone", *paths, cwd=folder)
            git("checkout", "-q", cwd=folder)
        elif paths:
            git("sparse-checkout", "set", *paths, cwd=folder)
    except (subprocess.SubprocessError, OSError) as e:
        raise FetchError(f"github.com/{repo}: {type(e).__name__}: {(getattr(e, 'stderr', '') or str(e)).strip()[:200]}") from e
    return folder
