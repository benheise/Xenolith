"""Read the statement feeds of catalog/statement_feeds.yaml into data/statements/<feed>/.

What the watchlist crawl (sources/csaf.py) does for the watchlist's CVEs, this does for every CVE a
vendor has a file about. Four kinds of feed:

    per-cve      one CSAF or VEX file per CVE and a changes.csv that dates them. The first read takes the
                 vendor's archive where there is one; later reads take only the files changed since.
    advisories   the CSAF providers of catalog/csaf_providers.yaml, and the few vendors below that publish
                 CSAF without a provider file. An advisory covers several CVEs and is read again when it changes.
    snapshot     one download that holds everything. It is read whole and replaces what was stored.
    tracked      a per-cve feed with a file for every CVE, read only for the CVEs on the watchlist.

Each feed's place is kept in data/state/statements/<feed>.json: when it was last read, the newest change taken in,
the files to try again, and since when its news is held back. A feed that can't be reached, that answers with
something else than its files, or that suddenly holds far less than before keeps its stored statements, and the
date it was last read. A site that asks for fewer requests (HTTP 429) is left alone until the next run, which
goes on where this one stopped.
"""

from __future__ import annotations

import copy
import csv
import io
import json
import re
import tarfile
import tempfile
import time
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timedelta, timezone
from itertools import islice
from pathlib import Path
from typing import Callable
from urllib.parse import quote, urljoin, urlsplit

import yaml

from .. import fetch
from ..sources import csaf
from . import drift, names, readers, second, tables
from .store import Store

OVERLAP = timedelta(days=2)       # a changes list is read again this far back, in case a file was listed late
SHRINK = 0.8                      # a snapshot with less than this share of the stored statements is not believed
GONE = 0.02                       # nor a day on which more than this share of a feed's CVEs lose every statement
LOOK = "the stored ones are kept until somebody has looked (`statements --accept --only <feed>` takes the news in, for vendors' advisories with `--provider <name>`)"
READER = str(csaf.PARSER_VERSION)      # an advisory that an older version of our code read is read again
EARLIEST = datetime(1999, 1, 1, tzinfo=timezone.utc)      # before any vendor's first file
TRIPPED = (LookupError, TypeError, AttributeError)        # what a reader stumbles over when a source is written in another way: it won't be better tomorrow


def _red_hat(doc: dict) -> list[dict]:
    """Red Hat's older files come from its "SDEngine", the newer ones from its "CSAF Generator"."""
    written_by = str((((doc.get("document") or {}).get("tracking") or {}).get("generator") or {}).get("engine") or "")
    return readers.distro_csaf(doc, "Red Hat", names.red_hat_coded if "CSAF Generator" in written_by else names.red_hat)


DOC_READERS: dict[str, Callable[[dict], list[dict]]] = {
    "red_hat": _red_hat,
    "suse": lambda d: readers.distro_csaf(d, "SUSE", names.suse),
    "amazon_linux": lambda d: readers.distro_csaf(d, "Amazon Web Services", names.amazon_linux),
    "microsoft": readers.microsoft,
    "azure_linux": readers.azure_linux,
    "ncsc_nl": readers.ncsc_nl,
    "ubuntu": lambda d: readers.ubuntu_vex(d, names.ubuntu),
}

# For the `advisories` feed: a provider names one of these as its `reader` when its files need their own.
ADVISORY_READERS = {"": readers.vendor_csaf, "cisco": readers.cisco, "nvidia": readers.nvidia, "fortinet": readers.fortinet}


def load_config(path: Path) -> list[dict]:
    return (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("feeds") or []


def _time(stamp: str) -> datetime:
    """A changes list's timestamp; EARLIEST for one that can't be read."""
    try:
        t = datetime.fromisoformat(stamp.strip().replace("Z", "+00:00"))
    except ValueError:
        return EARLIEST
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _silent(last: str) -> bool:
    """Whether a source was read before, and the last time is so long ago that somebody has to find out why."""
    return bool(last) and (datetime.now(timezone.utc).date() - _time(last).date()).days > drift.SILENT


def _changes(url: str, *, may_be_empty: bool = False) -> list[tuple[str, str]]:
    """(file, time) rows of a changes.csv or deletions.csv, one for each file: a list that adds a line for every
    change names some files twice, and the newest line counts."""
    out: dict[str, str] = {}
    for r in csv.reader(io.StringIO(fetch.get_text(url, timeout=180))):
        if len(r) >= 2 and (name := r[0].strip()).endswith(".json") and (name not in out or _time(r[1]) > _time(out[name])):
            out[name] = r[1].strip()
    if not out and not may_be_empty:
        raise fetch.FetchError(f"{url}: lists no files")           # an error page that came as an ordinary answer
    odd = [t for t in out.values() if _time(t) == EARLIEST]
    if len(odd) > len(out) / 2:                                    # else every change from now on would look old
        raise fetch.FetchError(f"{url}: dates that can't be read, such as {odd[0]!r}")
    return list(out.items())


def _file_cve(name: str) -> str:
    m = csaf.FILENAME_CVE.search(name.rsplit("/", 1)[-1])
    return f"CVE-{m.group(1)}-{m.group(2)}" if m else ""


def _rest_waits(url: str, why: list[str], n: int) -> str:
    return f"{urlsplit(url).hostname} {why[0]}: {n} files wait for the next run"


# ---------------------------------------------------------------- one file per CVE

def _put(feed: dict, store: Store, name: str, records: list[dict]) -> bool:
    """Store one file's statements. True when it had some and has none any more."""
    for r in records:
        store.put(r["cve"], r["date"], r["rows"], file_address(feed, name, r["cve"]))
    cve = _file_cve(name)
    return bool(cve) and not any(r["cve"] == cve for r in records) and store.drop(cve)


def file_address(feed: dict, name: str, cve: str) -> str:
    """Where a CVE's file lies, when the feed's `file` pattern doesn't lead to it: vendors that keep a folder for each
    year put some files in the one of the year after the CVE's."""
    address, pattern = urljoin(feed["base"], name), feed.get("file") or ""
    usual = pattern.replace("{year}", cve[4:8]).replace("{cve_lower}", cve.lower()).replace("{cve}", cve)
    return address if pattern and address != usual else ""


def _newest(listed: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """One file for each CVE. Microsoft keeps two for a tenth of the CVEs in Azure Linux, one in the folder of the CVE's
    year and one in a later year. The newer one has every release that the older one has; at the same time, the one in the
    later folder does."""
    out: dict[str, tuple[str, str]] = {}
    for name, stamp in listed:
        cve = _file_cve(name) or name
        if cve not in out or (_time(stamp), name) > (_time(out[cve][1]), out[cve][0]):
            out[cve] = name, stamp
    return list(out.values())


def _files(feed: dict, log=print) -> tuple[list[tuple[str, str]], bool]:
    """(file, time) of each CVE in a feed, and whether that is all of them. A vendor with a second folder (`also`) has files there on CVEs that
    the first one lacks; those go by their whole address. When only that folder's list can't be read, the others are read all the same."""
    listed = _newest(_changes(urljoin(feed["base"], "changes.csv")))
    if not feed.get("also"):
        return listed, True
    try:
        more = _newest(_changes(urljoin(feed["also"], "changes.csv")))
    except fetch.FetchError as e:
        log(f"  ! {e}; its files wait for the next run")
        return listed, False
    have = {_file_cve(name) for name, _ in listed}
    return listed + [(urljoin(feed["also"], name), stamp) for name, stamp in more if _file_cve(name) not in have], True


def read_per_cve(feed: dict, store: Store, state: dict, *, wanted: set[str] | None = None, max_fetch: int | None = None,
                 until: float | None = None, accept: bool = False, again: set[str] | None = None, log=print) -> dict:
    """Take in the files changed since the last read, oldest change first; those that failed before come last. With `again`, take in the files at
    these addresses instead, changed or not."""
    read = DOC_READERS[feed["reader"]]
    base = feed["base"]
    through = _time(state.get("through") or "")
    recent, retry = state.get("recent") or {}, state.setdefault("retry", {})
    listed, whole = _files(feed, log)
    if wanted is not None:
        listed = [(f, t) for f, t in listed if _file_cve(f) in wanted]
        seen = set(state.get("tracked") or ())      # a CVE new on the watchlist: its file may not have changed for years
    todo = []
    for name, stamp in listed:
        t = _time(stamp)
        new = _file_cve(name) not in seen if wanted is not None else "://" in name and not store.holds(_file_cve(name))
        if new or name in retry or (t > through - OVERLAP and recent.get(name) != stamp):
            todo.append((t, name, stamp))
    if again is not None:
        todo = [(_time(stamp), name, stamp) for name, stamp in listed if urljoin(base, name) in again]
    failed_before = set(retry)                                     # asked for as long as the vendor lists them: what their new version says is not stored
    todo.sort(key=lambda f: (f[1] in failed_before, f))
    cap = max_fetch or int(feed.get("max_fetch", 12000))
    batch, left = todo[:cap], todo[cap:]
    stamps = {urljoin(base, name): (name, t, stamp) for t, name, stamp in batch}
    now = datetime.now(timezone.utc)
    today = _iso(now)[:10]
    done = failed = emptied = refused = 0
    why: list[str] = []
    for url, doc, error in fetch.many(stamps, why, until=until):
        done += 1
        name, t, stamp = stamps[url]
        refused += doc is None and getattr(error, "code", None) not in (404, 410) and name not in failed_before
        if doc is not None:
            try:
                # SUSE keeps a file, with no statement in it, for CVEs that none of its products were ever checked for.
                if not csaf.is_advisory(doc) or not doc.get("vulnerabilities") and store.holds(_file_cve(name)):
                    raise ValueError("no statement in it")
                emptied += _put(feed, store, name, read(doc))
                recent[name] = stamp
                retry.pop(name, None)
                continue
            except Exception as e:  # noqa: BLE001 - one odd file must not stop the feed
                error = f"{url}: {type(e).__name__}: {e}"
        failed += 1
        if failed <= 3:
            log(f"  ! {error}")
        retry.setdefault(name, today)
    if done == failed and (done < len(batch) or refused):                      # nothing was read
        if done == len(batch):                                                 # the site's doing: only what fails beside others that are read is a broken file
            state["retry"] = {name: retry[name] for name in failed_before}
        raise (fetch.FetchError if failed or why != [fetch.LATER] else fetch.NoTime)(_rest_waits(base, why or ["answers with errors"], len(batch)))
    if done < len(batch):
        log(f"  ! {_rest_waits(base, why, len(batch) - done)}")
        batch, left = batch[:done], batch[done:] + left
    fresh = [name for _, name, _ in batch if name not in failed_before]
    if (broken := sum(name in retry for name in fresh)) > max(5, len(fresh) / 2):
        raise fetch.FetchError(f"{broken} of {len(fresh)} files could not be read")
    if emptied > len(batch) / 2 and emptied > 20 and not accept:
        raise drift.Held(f"{emptied} of {len(batch)} files name no product any more")
    if whole and again is None and (new := [t for t, name, _ in batch if name not in failed_before]):       # else a change in the other folder would be passed over
        through = max(through, min(new[-1], now))                  # a date in the future would hide every change until then
    current = {n: t for n, t in listed}
    held = _drop_withdrawn(feed, store, {_file_cve(n) for n in current}, accept, log) if whole and wanted is None else []
    state["through"] = _iso(through)
    state["recent"] = {n: s for n, s in sorted(recent.items()) if _time(s) > through - OVERLAP and current.get(n) == s}
    state["retry"] = {n: d for n, d in sorted(retry.items()) if n in current or not whole and "://" in n}
    if whole:
        state.pop("short", None)
    elif _silent(since := state.setdefault("short", today)):
        held.append(f"{feed['id']}: the list of its second folder, {feed['also']}, could not be read since {since}; what is stored of it is kept")
    if wanted is not None:
        fetched = {_file_cve(n) for _, n, _ in batch} - {_file_cve(n) for n in retry}
        state["tracked"] = sorted((seen | fetched) & wanted)
        for cve in store.cves():
            if cve not in wanted:
                store.drop(cve)
    return {"changed": len(batch) - failed, "failed": failed, "left": len(left), **({"held": held} if held else {})}


def _drop_withdrawn(feed: dict, store: Store, listed: set[str], accept: bool = False, log=print) -> list[str]:
    """Drop the CVEs whose file the vendor took away: those its list of deletions names or, where it has none, those
    that its complete list of files no longer has. When they are too many to be believed, they stay, and the news is returned."""
    if feed.get("deletions"):
        folders = [feed["base"]] + ([feed["also"]] if feed.get("also") else [])
        gone = {_file_cve(name) for folder in folders for name, _ in _changes(urljoin(folder, feed["deletions"]), may_be_empty=True)} - listed - {""}
    else:
        held = store.cves()
        gone = {cve for cve in held if cve not in listed}
        if len(gone) > max(3, len(held) * GONE) and not accept:
            news = f"{len(gone)} of {len(held)} CVEs are no longer in the list of files; {LOOK}"
            log(f"  ! {news}")
            return [f"{feed['id']}: {news}"]
    for cve in gone:
        store.drop(cve)
    return []


def read_archive(feed: dict, store: Store, state: dict, *, local: Path | None = None, log=print) -> dict:
    """The first read of a per-CVE feed: the vendor's archive of every file, then what changed since it was made."""
    url = feed["archive"]
    if url.endswith(".txt"):                              # names the newest archive
        url = urljoin(url, fetch.get_text(url).strip())
    made = re.search(r"(20\d\d-\d\d-\d\d)", url)
    made_at = _time(made.group(1)) if made else datetime.now(timezone.utc)
    with tempfile.TemporaryDirectory(prefix="statements-") as folder:
        n = _load_tar(local or _download(url, Path(folder), log), feed["reader"], store, log=log)
    state.update(through=_iso(made_at - timedelta(days=1)), recent={}, retry={})
    return {"changed": n, "failed": 0, "left": 0}


# ---------------------------------------------------------------- archives

def _download(url: str, folder: Path, log=print) -> Path:
    import shutil
    import urllib.request
    target = folder / url.rsplit("/", 1)[-1]
    log(f"  downloading {url}")
    req = urllib.request.Request(url, headers={"User-Agent": fetch.USER_AGENT})
    try:
        with fetch.urlopen(req, 600) as resp, target.open("wb") as out:
            shutil.copyfileobj(resp, out, 1 << 20)
    except OSError as e:
        raise fetch.FetchError(f"{url}: {e}") from e
    return target


def _open_tar(path: Path) -> tarfile.TarFile:
    if path.suffix == ".zst":            # not in Python 3.12's standard library: the zstd program, which runners have
        import subprocess
        out = subprocess.Popen(["zstd", "-dc", "--long=31", str(path)], stdout=subprocess.PIPE).stdout
        return tarfile.open(fileobj=out, mode="r|")
    return tarfile.open(path, mode="r|*")


def _parse(job: tuple[str, str, bytes]) -> tuple[str, list[dict], str]:
    reader, name, body = job
    try:
        return name, DOC_READERS[reader](json.loads(body)), ""
    except Exception as e:  # noqa: BLE001 - counted, and too many of them stop the read
        return name, [], f"{name}: {type(e).__name__}: {e}"


def _load_tar(path: Path, reader: str, store: Store, *, only: str = "", log=print) -> int:
    n = errors = 0
    with _open_tar(path) as tar, ProcessPoolExecutor() as pool:
        jobs = ((reader, m.name, tar.extractfile(m).read()) for m in tar if m.isfile() and m.name.endswith(".json") and only in m.name)
        while batch := list(islice(jobs, 600)):          # bounded: the archives unpack to tens of gigabytes
            for name, records, error in pool.map(_parse, batch, chunksize=10):
                n += 1
                if error:
                    errors += 1
                    if errors <= 3:
                        log(f"  ! {error}")
                for r in records:
                    store.put(r["cve"], r["date"], r["rows"])
    if not n or errors > n / 10:
        raise fetch.FetchError(f"{path.name}: {errors} of {n} files could not be read")
    return n


def read_snapshot(feed: dict, store: Store, state: dict, *, local: Path | None = None, accept: bool = False, log=print) -> dict:
    """Read a feed that comes as one download, and replace what is stored with it. A feed marked `keep` drops old
    entries from its source when they are only old, so its stored documents stay and are updated one by one."""
    before, look = sum(store.counts()["pairs"].values()), []       # and what the reader wants a person to look at
    if not feed.get("keep"):
        store.clear()
    if feed["reader"] == "ubuntu":
        with tempfile.TemporaryDirectory(prefix="statements-") as folder:
            n = _load_tar(local or _download(feed["archive"], Path(folder), log), "ubuntu", store, only="/cve/", log=log)
    else:
        n = 0
        for url, date, title, by_cve in tables.READERS[feed["reader"]]({**feed, "look": look}, local):
            n += 1
            if url:
                store.put_document(url, date, date, title, feed["name"], "", list(by_cve.items()))
            else:
                for cve, rows in by_cve.items():
                    store.put(cve, date, rows)
    after = sum(store.counts()["pairs"].values())
    if after < before * SHRINK and not accept:
        raise drift.Held(f"holds {after} statements where {before} are stored")
    return {"changed": n, "failed": 0, "left": 0, **({"held": [f"{feed['id']}: {news}" for news in look]} if look else {})}


# ---------------------------------------------------------------- advisories

def _nvidia_documents(feed: dict) -> list[tuple[str, str]]:
    """NVIDIA's bulletins in its GitHub repository. The yearly index has no dates, so a bulletin's rows stand in."""
    import hashlib
    out = []
    for year in range(int(feed.get("since", 2025)), datetime.now(timezone.utc).year + 1):
        try:
            text = fetch.get_text(f"{feed['base']}{year}/CVE_index.csv")
        except fetch.FetchError:
            continue                                      # no bulletin yet in a new year
        rows: dict[str, list[str]] = {}
        for r in csv.DictReader(io.StringIO(text), delimiter=";"):
            number = re.search(r"\d{4,}", r.get("Bulletin") or "")
            if number:
                rows.setdefault(number.group(), []).append("|".join(str(v) for v in r.values()))
        out += [(f"{feed['base']}{year}/{n}/{n}.json", hashlib.sha256("\n".join(v).encode()).hexdigest()[:12]) for n, v in rows.items()]
    return out


def _rss_documents(feed: dict) -> list[tuple[str, str]]:
    """Fortinet's RSS feed: its newest advisories, each with a link to a CSAF file. The full list is off limits to robots."""
    import html
    out = []
    for item in re.findall(r"<item>.*?</item>", fetch.get_text(feed["base"]), re.S):
        link = re.search(r"<csaf:link[^>]*>(.*?)</csaf:link>", item, re.S)
        date = re.search(r"<pubDate>(.*?)</pubDate>", item, re.S)
        if link:
            out.append((quote(html.unescape(link.group(1)).strip(), safe=":/?&=%"), date.group(1).strip() if date else ""))
    return out


def _directory_documents(feed: dict) -> list[tuple[str, str]]:
    return [(urljoin(feed["base"], quote(f)), t) for f, t in _changes(urljoin(feed["base"], "changes.csv"))]


LISTINGS = {"nvidia": _nvidia_documents, "rss": _rss_documents, "directory": _directory_documents}
PARTIAL_LISTINGS = {"nvidia", "rss"}           # the newest advisories only, or a yearly index that may fail to load


def _withdrawn(store: Store, provider: str, listed: set[str], waiting: list[str], accept: bool = False, log=print) -> int:
    """Drop the stored advisories that a provider's complete list no longer has. Returns how many. When they are too many to be believed,
    they stay, and `waiting` gets the news."""
    held = [r[0] for r in store.documents.rows if r[4] == provider and r[1]]
    gone = [u for u in held if u not in listed]
    if len(gone) > max(3, len(held) * GONE) and not accept:
        waiting.append(f"{provider}: {len(gone)} of {len(held)} stored advisories are no longer in its list; {LOOK}")
        log(f"  ! {waiting[-1]}")
        return 0
    for u in gone:
        store.withdraw_document(u)
    if gone:
        log(f"  {provider}: {len(gone)} withdrawn, e.g. {gone[0]}")
    return len(gone)


def read_advisories(config: Path, extra: list[dict], store: Store, state: dict, *, max_fetch: int | None = None,
                    only: list[str] | None = None, discover: bool = True, until: float | None = None, full: bool = False, accept: bool = False,
                    again: set[str] | None = None, log=print) -> dict:
    """Every CSAF provider's advisories that are new or changed since the last read, newest first, and then those that an
    older version of our code has read. With `full` all of them; with `accept`, however much they change; with `again` only those at these addresses.
    A vendor whose news is held back is left alone unless `accept` comes with its name in `only`."""
    total, answered = {"changed": 0, "failed": 0, "left": 0, "held": []}, 0
    held = {r[0]: r[1] for r in store.documents.rows}
    same_reader = {r[0] for r in store.documents.rows if r[6] == READER}
    theirs = {r[4] for r in store.documents.rows if again and r[0] in again}
    providers, failing = state.setdefault("providers", {}), state.setdefault("failing", {})
    silent: set[str] = set()                              # sites that did not answer: 35 of the providers share certvde.com
    listed_by: dict[str, str] = {}
    waiting = {} if accept and only else _held_vendors(state, only)
    if waiting and again is None:
        total["held"] += waiting.values()
        log("\n".join(f"  ! {news}" for news in total["held"]))
    answered += len(waiting)
    todo_all = [p for p in csaf.load_providers(config, discover=discover) if not p.get("own_feed")] + extra
    todo_all.sort(key=lambda p: (providers.get(p["name"]) or {}).get("read") or "")         # when time runs out, not always the same ones wait
    for p in todo_all:
        if only and not any(o.lower() in p["name"].lower() for o in only):
            continue
        if p["name"] in waiting or again is not None and p["name"] not in theirs:
            continue
        if until is not None and time.monotonic() > until:
            log(f"  ! no time left for {p['name']} and those after it")
            break
        if (where := fetch.site(p.get("metadata") or p["base"])) in silent:
            log(f"  ! {p['name']}: {where} did not answer")
            continue
        unread: list[str] = []
        try:
            if p.get("listing"):
                docs = LISTINGS[p["listing"]](p)
            else:
                docs = csaf.list_documents(fetch.get_json(p["metadata"]), unread, log=log)
        except Exception as e:  # noqa: BLE001 - one vendor's odd list must not stop the others
            log(f"  ! {p['name']}: {e if isinstance(e, fetch.FetchError) else f'{type(e).__name__}: {e}'}")
            silent |= {where} if isinstance(e, fetch.NoAnswer) else set()
            continue
        if not docs:
            log(f"  ! {p['name']}: lists no advisories")
            continue
        docs = [(u, csaf.corrected_release(u, r)) for u, r in docs]
        listed_by |= {u: p["name"] for u, _ in docs}
        if not unread and p.get("listing") not in PARTIAL_LISTINGS:
            total["changed"] += _withdrawn(store, p["name"], {u for u, _ in docs}, total["held"], accept, log)
        skip = re.compile(p["skip_documents"]) if p.get("skip_documents") else None
        bad = set(failing.pop(p["name"], ()))
        failed_before = frozenset(bad)
        wanted = [(u, r) for u, r in docs if not (skip and skip.search(u))]
        changed = {u for u, r in wanted if held.get(u) != r}
        if again is not None:
            wanted, changed = [(u, r) for u, r in wanted if u in again], changed & again
        todo = [(u, r) for u, r in wanted if full or again or u in changed or u not in same_reader]
        todo.sort(key=lambda d: d[1], reverse=True)
        todo.sort(key=lambda d: (d[0] in bad, d[0] not in changed))        # what failed before comes last
        cap = max_fetch or (len(todo) if full else int(p.get("max_fetch", 1500)))
        release = dict(todo[:cap])
        done = failed = refused = 0
        why: list[str] = []
        read: list[tuple] = []
        for url, doc, error in fetch.many(release, why, until=until):
            done += 1
            changed.discard(url)
            try:
                if doc is None:
                    raise error
                read.append(read_advisory(p, url, release[url], doc))
                bad.discard(url)
            except Exception as e:  # noqa: BLE001 - its stored rows stay, and the next run asks for it again
                failed += 1
                bad.add(url)
                refused += getattr(e, "code", None) not in (404, 410) and url not in failed_before
                if failed <= 2:
                    log(f"  ! {e if isinstance(e, fetch.FetchError) else f'{url}: {type(e).__name__}: {e}'}")
        silent |= {where} if "stopped answering" in why else set()
        if bad := sorted(bad.intersection(u for u, _ in docs)):
            failing[p["name"]] = bad
        of_theirs = {u for u, _ in docs}                   # a vendor that has just been renamed has them under its old name
        stored = sum((r[4] == p["name"] or r[0] in of_theirs) and bool(r[1]) for r in store.documents.rows)
        emptied = sum(not records and store.speaks(url) for url, *_, records, _ in read if url in same_reader)
        odd = f"{emptied} advisories have no statement any more" if emptied > max(3, stored * GONE) else ""
        # A change of ours may turn any number of answers: the pull request that makes it shows them (`audit --against`).
        odd = odd or drift.too_many(Counter(store.change(url, records) for url, *_, records, _ in read if url in same_reader and store.speaks(url)), stored, "advisories")
        if odd and not accept:
            providers.setdefault(p["name"], {})["held"] = drift.mark(_iso(datetime.now(timezone.utc))[:10], odd)
            total["held"].append(f"{p['name']}: {odd}; {LOOK}")
            log(f"  ! {total['held'][-1]}")
            answered += 1
            continue
        for advisory in read:
            store.put_document(*advisory, reader=READER)
        if disputed := sum(bool(advisory[-1]) for advisory in read):
            log(f"  {p['name']}: the second reader disputes a \"fixed\" in {disputed} of the advisories read (`audit --sample` lists them first)")
        total["changed"] += done - failed
        total["failed"] += failed
        total["left"] += len(changed)
        answered += 1
        if done < len(release):
            log(f"  ! {p['name']}: {_rest_waits(next(iter(release)), why, len(release) - done)}")
        if done > refused or not release:                 # else nothing of theirs was read today
            providers[p["name"]] = {"read": _iso(datetime.now(timezone.utc))[:10], "documents": len(docs)}
        if done:
            log(f"  {p['name']}: {done - failed} of {len(docs)} advisories read")
    if not answered:
        raise fetch.FetchError("no vendor's list could be read")
    if not only and again is None:                        # those that no list names any more are among them
        silent_for_long = lambda name: _silent(providers[name].get("read") or "")
        for name in filter(silent_for_long, list(providers)):
            if _goes_by_another_name(store, name, {p["name"] for p in todo_all}, listed_by, log):
                del providers[name]
        total["held"] += [f"{name}: not read since {providers[name]['read']}; its stored advisories are kept" for name in filter(silent_for_long, sorted(providers)) if name not in waiting]
    return total


def _held_vendors(state: dict, only: list[str] | None) -> dict[str, str]:
    """{vendor: what to say of it} for those whose news is held back, among the ones in `only`."""
    return {name: f"{name}: {drift.told(p['held'])}; {LOOK}" for name, p in sorted((state.get("providers") or {}).items())
            if p.get("held") and (not only or any(o.lower() in name.lower() for o in only))}


def _goes_by_another_name(store: Store, name: str, names: set[str], listed_by: dict[str, str], log=print) -> bool:
    """Whether a vendor that hasn't been read for long is only called something else now: no list has its name, and most of its stored advisories are in
    another vendor's list. They become that one's. One without any stored advisory isn't waited for either."""
    if name in names:
        return False
    theirs = [r for r in store.documents.rows if r[4] == name and r[1]]
    heir, n = next(iter(Counter(listed_by.get(r[0], "") for r in theirs).most_common(1)), ("", 0))
    if not heir or n <= len(theirs) / 2:
        return not theirs
    for r in theirs:
        r[4] = heir
    log(f"  {name} is called {heir} now")
    return True


def _doubts(doc: dict, url: str) -> Callable[[str, str], str]:
    """What the second reader holds against "an update is out", for a CVE and a product ID. A file that it can't read is one for a person."""
    try:
        doubts = {(csaf.corrected_cve(url, cve), pid): words for (cve, pid), words in second.doubts(doc).items()}
    except Exception as e:  # noqa: BLE001 - an odd file must not keep the first reader from reading it
        unreadable = f"(the second reader could not read this file: {type(e).__name__}: {e})"
        return lambda cve, pid: unreadable
    return lambda cve, pid: doubts.get((cve, pid), "")


def _disputed(doubts: Callable[[str, str], str], records: list[dict]) -> list[list]:
    """[[CVEs, supplier, product, sentence], ...] for the products that the first reader calls fixed and the second one doubts."""
    found: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    for r in records:
        for product in {p for (status, _), products in r["rows"].items() if status == "f" for p in products}:
            if words := next(filter(None, (doubts(r["cve"], pid) for pid in sorted(r["ids"].get(product, ())))), ""):
                found[*product, words].add(r["cve"])
    return [[sorted(cves), *key] for key, cves in sorted(found.items())]


def read_advisory(provider: dict, url: str, release: str, doc: dict) -> tuple:
    """What Store.put_document takes for one advisory. A document without a CVE or a product status is kept as read,
    with nothing in it."""
    if not csaf.is_advisory(doc):
        raise fetch.FetchError(f"{url}: not a CSAF file")
    doubts = _doubts(doc, url)                           # before anything is put right in it: the second reader takes the file as it was published
    csaf.correct(doc, url)
    records = ADVISORY_READERS[provider.get("reader", "")](doc, publisher=provider["name"], supplier=provider.get("supplier", ""), skip=provider.get("skip_products") or (),
                                                           product_ids=provider.get("product_ids", ""), loose_categories=bool(provider.get("loose_categories")))
    document = doc["document"]
    page = next((r.get("url", "") for r in document.get("references") or [] if r.get("category") == "self" and not str(r.get("url", "")).endswith(".json")), "")
    tracking = document.get("tracking") or {}
    date = str(tracking.get("current_release_date") or "")[:10]
    if provider.get("regenerated"):            # the file's own history says when it last changed
        date = csaf.last_revision(tracking)[:10] or date
    by_cve: dict[str, dict] = {}
    for r in records:                                    # a CVE can have several entries in one document
        rows = by_cve.setdefault(r["cve"], {})
        for k, products in r["rows"].items():
            rows[k] = rows.get(k, set()) | products
    return url, release, date, document.get("title") or url.rsplit("/", 1)[-1], provider["name"], page, list(by_cve.items()), _disputed(doubts, records)


# ---------------------------------------------------------------- the run

def load_state(data_dir: Path) -> dict[str, dict]:
    """{feed: where its last read ended}"""
    return {path.stem: json.loads(path.read_text(encoding="utf-8")) for path in sorted((data_dir / "state" / "statements").glob("*.json"))}


def _save_state(data_dir: Path, feed_id: str, entry: dict) -> None:
    """A file for each feed: the run that reads Microsoft's feeds and the nightly refresh each write their own."""
    path = data_dir / "state" / "statements" / f"{feed_id}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(entry, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def _has_one(feed: dict, store: Store, addresses: set[str]) -> bool:
    """Whether a feed has read a file of its own at one of these addresses."""
    if feed["kind"] == "advisories":
        return any(r[0] in addresses for r in store.documents.rows)
    return feed["kind"] != "snapshot" and any(a.startswith((feed["base"], feed.get("also") or feed["base"])) for a in addresses)


def run(config: Path, providers: Path, data_dir: Path, *, tracked: set[str], only: list[str] | None = None, vendor: list[str] | None = None,
        full: bool = False, accept: bool = False, max_fetch: int | None = None, local: Path | None = None, minutes: float | None = None,
        again: set[str] | None = None, log=print) -> list[dict]:
    """Read every feed, or those in `only`: one that is read `apart` has to be named. Each one's statements and place are saved as it finishes.
    After `minutes` no new file is asked for: what is read by then is saved, and the rest waits for the next run, which starts with
    the feed whose turn was longest ago, whether that went well or not. With `again`, only the files at these addresses are read, changed or not.
    With `accept` the news is taken in however much it turns around; with `full` as well, and everything is read again. A feed whose news is held
    back is left alone unless it is in `only`.
    A result with an `error` is a feed that was not read. It has `waits` when only the time was up, and `held` when somebody has to look."""
    accept = accept or full
    until = time.monotonic() + 60 * minutes if minutes is not None else None
    state = load_state(data_dir)
    results = []
    turn = lambda feed: max((state.get(feed["id"]) or {}).get(k) or "" for k in ("read", "tried"))
    for feed in sorted(load_config(config), key=turn):
        if feed["id"] not in only if only else feed.get("apart"):
            continue
        stored = state.get(feed["id"]) or {}
        if stored.get("held") and not (accept and only):         # whether there is time left for the others or not
            if again is None:
                what = f"{drift.told(stored['held'])}; {LOOK}"
                log(f"- {feed['name']} ({feed['kind']})\n  ! {what}")
                results.append({"feed": feed["id"], "error": what, "held": [f"{feed['id']}: {what}"]})
            continue
        store = Store(data_dir / "statements" / feed["id"])
        if again is not None and not _has_one(feed, store, again):
            continue
        log(f"- {feed['name']} ({feed['kind']})")
        st = copy.deepcopy(stored)                               # of a night that isn't believed nothing may stay behind, or the next one wouldn't ask for its files
        known = frozenset() if feed["kind"] in ("tracked", "advisories") else frozenset(store.cves())
        late = until is not None and time.monotonic() > until
        try:
            if late:
                raise fetch.NoTime("this run had no time left for it")
            if feed["kind"] == "advisories":
                res = read_advisories(providers, feed.get("more") or [], store, st, max_fetch=max_fetch, only=vendor, until=until, full=full, accept=accept, again=again, log=log)
            elif feed["kind"] == "snapshot":
                res = read_snapshot({**feed, "data": data_dir, "until": until}, store, st, local=local, accept=accept, log=log)
            elif feed.get("archive") and (full or not st.get("through")):
                res = read_archive(feed, store, st, local=local, log=log)
                more = read_per_cve(feed, store, st, max_fetch=max_fetch, until=until, accept=True, log=log)
                res = {k: res[k] + more[k] for k in res}
            else:
                res = read_per_cve(feed, store, st, wanted=tracked if feed["kind"] == "tracked" else None, max_fetch=max_fetch, until=until, accept=accept, again=again, log=log)
            if known and not accept:
                before, after = (st.get("counts") or {}).get("pairs") or {}, store.counts()["pairs"]
                if (lost := len(known.difference(store.cves()))) > max(20, len(known) * GONE):         # not the difference of the two numbers: new CVEs come every day
                    raise drift.Held(f"statements on {lost} of {len(known)} CVEs would go")
                if unsaid := [f"\"{readers.STATUS[s]}\" ({n} did, and {after.get(s, 0)} do now)" for s, n in before.items() if n >= drift.SOME and after.get(s, 0) < n * drift.LEFT]:
                    raise drift.Held(f"hardly a statement says {' or '.join(unsaid)}")
            if feed["kind"] != "advisories" and not accept and (odd := drift.too_many(*store.changes(settling=bool(feed.get("settles"))))):
                raise drift.Held(odd)
        except Exception as e:  # noqa: BLE001 - whatever a feed answers, the others are read
            what = str(e) if isinstance(e, fetch.FetchError) else f"{type(e).__name__}: {e}{': has its format changed?' if isinstance(e, TRIPPED) else ''}"
            held, silent, mark = isinstance(e, drift.Held), _silent(stored.get("read") or ""), {}
            if held:
                mark = {"held": drift.mark(_iso(datetime.now(timezone.utc))[:10], what)} if feed["kind"] != "snapshot" else {}
                what += f"; {LOOK}"
            elif silent:
                what = f"not read since {stored['read'][:10]}: {what}"
            log(f"  ! keeping the stored statements: {what}")
            news = [f"{feed['id']}: {what}"] if held or silent or isinstance(e, TRIPPED) else []
            news += _held_vendors(stored, vendor).values() if again is None else []                 # told every night, also when there was no time for the feed
            results.append({"feed": feed["id"], "error": what, **({"held": news} if news else {}),
                            **({"waits": True} if isinstance(e, fetch.NoTime) else {})})
            if not late:                                         # it had its turn, and what failed comes last in the next one
                retry = {**(st.get("retry") or {}), **(stored.get("retry") or {})}       # with those that were read tonight: their news isn't stored
                _save_state(data_dir, feed["id"], {**stored, **mark, **({"retry": retry} if retry else {}), "tried": _iso(datetime.now(timezone.utc))})
            continue
        st["counts"] = store.save()
        st["read"] = _iso(datetime.now(timezone.utc))
        st.pop("tried", None)
        st.pop("held", None)
        if again is None:
            st["left"] = res["left"]                         # changed files that wait for the next run: the site says so
        _save_state(data_dir, feed["id"], st)
        log(f"  {res['changed']} read, {res['failed']} failed, {res['left']} left for the next run; "
            f"{st['counts']['cves']} CVEs, {st['counts']['products']} products")
        results.append({"feed": feed["id"], **res})
    return results
