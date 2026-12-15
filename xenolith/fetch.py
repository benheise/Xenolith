"""Small HTTP helper (standard library only) with retries and a polite User-Agent."""

from __future__ import annotations

import gzip
import json
import os
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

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
        return new


_OPENER = urllib.request.build_opener(urllib.request.HTTPSHandler(context=SSL_CONTEXT), _Redirects())


def urlopen(req, timeout: float):
    return _OPENER.open(req, timeout=timeout)


class FetchError(RuntimeError):
    pass


def _github_auth(url: str) -> dict:
    """The workflow's token for GitHub's REST API only (higher rate limit); never sent elsewhere."""
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    return {"Authorization": f"Bearer {token}"} if token and url.startswith("https://api.github.com/") else {}


def get(url: str, *, timeout: float = 45, retries: int = 2, accept: str = "*/*") -> bytes:
    last: Exception | None = None
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, headers={
            "User-Agent": USER_AGENT,
            "Accept": accept,
            "Accept-Encoding": "gzip",
            **_github_auth(url),
        })
        try:
            with urlopen(req, timeout) as resp:
                body = resp.read()
                if resp.headers.get("Content-Encoding") == "gzip":
                    body = gzip.decompress(body)
                return body
        except urllib.error.HTTPError as e:
            last = e
            if e.code in (400, 401, 403, 404, 410):
                break
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as e:
            last = e
        time.sleep(1.5 * (attempt + 1))
    raise FetchError(f"{url}: {last}")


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
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError, json.JSONDecodeError) as e:
            last = e
        time.sleep(1.5 * (attempt + 1))
    raise FetchError(f"{url}: {last}")


def get_json(url: str, **kw) -> dict:
    body = get(url, accept="application/json", **kw)
    try:
        return json.loads(body.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise FetchError(f"{url}: not JSON ({e})") from e


def get_text(url: str, **kw) -> str:
    return get(url, **kw).decode("utf-8-sig", errors="replace")
