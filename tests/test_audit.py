"""The checks that keep the statements right: known answers, two readings, the second reader's doubts, and a hold on sources that change too much at once."""

import functools
import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

import pytest
import yaml

from test_statements import FEED, QUIET, ROOT, _csaf, _product, _providers, _red_hat, _run, _status, _vendor, web  # noqa: F401 - web is a fixture
from xenolith import audit, catalog, cvebase, libraries
from xenolith.__main__ import main
from xenolith.model import slug, write_ndjson
from xenolith.sources import csaf
from xenolith.statements import drift, feeds, remedies
from xenolith.statements.store import Store
from xenolith.statements.subjects import Products

FILE, OTHER, CVE = "https://acme.example/csaf/a-1.json", "https://acme.example/csaf/a-2.json", "CVE-2026-1001"
GATEWAY = ("Acme", "Gateway")


def _census(folder: Path, letter: str = "f", release: str = "r1", detail: str = "fixed in 2.0", disputed=(), reader: str = feeds.READER) -> audit.Census:
    """A census with one advisory that says `letter` of Acme's Gateway, and an operating system's feed with a file per CVE."""
    vendors, linux = Store(folder / "statements/vendors"), Store(folder / "statements/linux")
    if letter:
        vendors.put_document(FILE, release, "2026-12-20", "A-1", "Acme", "https://acme.example/a-1", [(CVE, {(letter, detail): {GATEWAY}})], disputed, reader)
    linux.put(CVE, "2026-12-21", {("n", ""): {("Lin", "Linux 9")}})
    linux.put("CVE-2025-1", "2025-01-02", {("f", "a 1.2"): {("Lin", "Linux 9")}})
    vendors.save(), linux.save()
    return audit.Census(folder)


def _answer(says: str = "fixed", **more) -> dict:
    return {"file": FILE, "release": "r1", "cves": [CVE], "products": {"Acme": ["Gateway"]}, "says": says, "quote": "Update to 2.0", "read": "2026-12-20", "by": "a reviewer", **more}


# ---------------------------------------------------------------- known answers

def test_a_change_of_ours_that_turns_a_known_answer_around_is_an_error(tmp_path):
    assert audit.compare([_answer()], _census(tmp_path / "a")) == (1, [])
    for letter in ("a", ""):                                                          # another answer, or none at all
        right, (found,) = audit.compare([_answer()], _census(tmp_path / (letter or "none"), letter))
        assert right == 0 and found.same == bool(letter) and f'"{audit.words(letter)}"' in str(found)
    (news,) = audit.compare([_answer()], _census(tmp_path / "b", "a", "r2"))[1]
    assert not news.same                                                              # the vendor's new version says so: somebody reads it again
    assert audit.compare([_linux()], _census(tmp_path / "c")) == (1, [])


def test_a_release_that_a_person_corrected_is_the_same_release(tmp_path):
    assert audit.compare([_answer()], _census(tmp_path, release="r1 corrected: 1f3a"))[0] == 1
    assert audit.compare([_answer("affected")], _census(tmp_path, release="r1 corrected: 1f3a"))[1][0].same


def test_an_answer_follows_its_advisory_while_it_says_the_same(tmp_path):
    known, census = [_answer(), _answer("affected", products={"Acme": ["Router"]})], _census(tmp_path, release="r2")
    assert (audit.follow(known, census), audit.follow(known, census)) == (1, 0)
    assert [(a["release"], a.get("seen")) for a in known] == [("r1", "r2"), ("r1", None)]      # which version somebody has read stays on record
    (ours,), (theirs,) = (audit.compare(known[:1], _census(tmp_path / r, "a", r))[1] for r in ("r2", "r3"))
    assert ours.same and not theirs.same


def test_the_list_says_what_is_wrong_with_it():
    assert audit.problems([_answer(), _answer("affected, not affected in part", products={"Acme": ["Router"]}, was="fixed")]) == []
    for bad, why in ((_answer("repaired"), "'repaired'"), (_answer(quote="x" * 300), "longer"), (_answer(quote=""), "needs"), (_answer(proof="y"), "needs"),
                     (_answer(cves=["CVE-2026-9", CVE]), "line 1 too")):
        assert why in audit.problems([_answer(), {**bad, "cves": bad["cves"]} if "too" in why else {**bad, "cves": ["CVE-2026-9"]}])[0]
    assert audit.problems([]) == ["there are no known answers to compare with"]      # a list that got lost must not read as "all is well"


def test_the_repositorys_own_list_is_in_order(tmp_path):
    path = ROOT / "catalog/known_answers.jsonl"
    known = audit.load(path)
    assert len(known) > 1000 and audit.problems(known) == []
    audit.save(tmp_path / "again.jsonl", known)
    assert (tmp_path / "again.jsonl").read_text() == path.read_text()


def test_the_rules_do_not_take_the_words_of_a_known_no_for_a_fix():
    """The sentence that made somebody say "there is no fix" stands in one advisory today, and the next vendor may copy it. Left out are files that
    were corrected by hand, because no rule reads them right, these, where the file says elsewhere what the sentence leaves out, and NetApp's and
    IBM's advisories, whose readers go by lists and tables and never by these rules."""
    elsewhere = {"icsa-23-334-03.json", "icsa-26-260-02.json", "2nga003256.json"}
    lists = ("https://security.netapp.com/", "https://aix.software.ibm.com/")
    wrong, asked = [], 0
    for a in audit.load(ROOT / "catalog/known_answers.jsonl"):
        if not (name := a.get("file", "").rsplit("/", 1)[-1]) or "fixed" in a["says"] or name in csaf._corrections() or name in elsewhere or audit._where(a).startswith(lists):
            continue
        ids = {str(n): product for n, product in enumerate(audit._products(a))}
        fix = {"category": "vendor_fix", "details": a["quote"], "product_ids": list(ids)}
        offered = remedies.offers({"cve": a["cves"][0], "product_status": {"known_affected": list(ids)}, "remediations": [fix]}, {}, Products(ids))
        asked += 1
        wrong += [f"{name}: {a['quote']}"] if any("fix" in what for what in offered.values()) else []
    assert asked > 200 and wrong == []


# ---------------------------------------------------------------- two readings

def _watchlist(folder: Path, provider: str, row: dict, release: str = "r1", reader: str = feeds.READER) -> tuple[int, list[str], dict]:
    """How a row of the watchlist's crawl compares with the feeds that are in the folder."""
    write_ndjson(folder / f"assertions/csaf/{provider}.ndjson", [{"component": "x", "product_key": "k", **row}])
    (folder / "state/csaf").mkdir(parents=True, exist_ok=True)
    (folder / f"state/csaf/{provider}.json").write_text(json.dumps({row["source_url"]: {"r": release, "pv": int(reader)}}))
    agree, differ, skipped = audit.disagreements(audit.Census(folder))
    return agree, differ, dict(skipped)


def test_two_readings_of_one_version_have_to_agree(tmp_path):
    _census(tmp_path)
    read = lambda status, product="Gateway", **version: _watchlist(tmp_path, "acme", {"source_url": FILE, "supplier": "Acme", "product": product, "cves": {CVE: status}}, **version)
    assert read("fixed") == read("fixed", "Acme Gateway") == (1, [], {})
    assert 'watchlist says "affected"' in read("affected")[1][0]
    assert 'feed says "nothing"' in read("fixed", "Router")[1][0]
    other = (0, [], {"were read in different versions or files": 1})
    assert read("affected", release="r2") == read("affected", reader="1") == other      # of the advisory, or of our reader
    _watchlist(tmp_path, "acme", {"source_url": FILE, "supplier": "Acme", "product": "Gateway", "cves": {"ACME-2026-7": "affected", CVE: "fixed"}})
    assert audit.disagreements(audit.Census(tmp_path)) == (1, [], {"are about a flaw without a CVE ID": 1})
    (tmp_path / "state/csaf/acme.json").unlink()
    assert "acme.json is missing" in audit.disagreements(audit.Census(tmp_path))[1][0]


def test_a_source_whose_news_is_held_back_is_not_compared(tmp_path):
    """Its last reading is behind the other one's. Taken for a contradiction, that would throw away every night what all the others have said."""
    _census(tmp_path)
    place, row = {"held": {"since": "2026-12-25", "why": "12 of 12"}}, {"source_url": FILE, "supplier": "Acme", "product": "Gateway", "cves": {CVE: "affected"}}
    states = {name: tmp_path / f"state/{name}.json" for name in ("statements/vendors", "statements/redhat", "csaf/acme", "csaf/red-hat")}

    def read(provider: str, held: str, state: dict) -> dict:
        assert _watchlist(tmp_path, provider, row)[1]
        states[held].parent.mkdir(exist_ok=True)
        states[held].write_text(json.dumps({**(json.loads(states[held].read_text()) if states[held].exists() else {}), **state}))
        agree, differ, skipped = audit.disagreements(audit.Census(tmp_path))
        states[held].unlink()
        return differ or skipped
    behind = {"are of a source whose news is held back": 1}
    assert read("acme", "statements/vendors", {"providers": {"Acme": place}}) == read("acme", "csaf/acme", place) == behind
    assert "the watchlist says" in read("acme", "statements/vendors", {"providers": {"Acme": {"read": "2026-12-25"}, "Acme Labs": place}})[0]
    for name in ("assertions/csaf/acme.ndjson", "state/csaf/acme.json"):
        (tmp_path / name).unlink(missing_ok=True)
    row |= {"source_url": (url := "https://red.example/2026/cve-2026-1001.json"), "supplier": "Red Hat", "product": "Red Hat Enterprise Linux 6", "updated": "2026-12-20"}
    store = Store(tmp_path / "statements/redhat")
    store.put(CVE, "2026-12-20", {("f", "openssl 1"): {("Red Hat", "Red Hat Enterprise Linux 6")}}, url)
    store.save()
    assert read("red-hat", "statements/redhat", place) == read("red-hat", "csaf/red-hat", place) == behind


def test_the_catalog_and_the_audit_know_the_same_feeds_of_a_vendors_own():
    own = {slug(p["name"]): p["own_feed"] for p in yaml.safe_load((ROOT / "catalog/csaf_providers.yaml").read_text())["providers"] if p.get("own_feed")}
    assert own == audit.OWN_FEED and set(own.values()) <= {f["id"] for f in feeds.load_config(ROOT / "catalog/statement_feeds.yaml")}


def test_the_watchlists_rows_of_an_operating_system_are_compared_with_its_own_feed(tmp_path):
    _census(tmp_path)
    url, linux = "https://red.example/2026/cve-2026-1001.json", ("Red Hat", "Red Hat Enterprise Linux 6")
    store = Store(tmp_path / "statements/redhat")
    store.put(CVE, "2026-12-20", {("f", "openssl 1"): {linux}, ("n", "openssl098e"): {linux}}, url)
    store.save()
    read = lambda status, product=linux[1], day="2026-12-20": _watchlist(tmp_path, "red-hat", {"source_url": url, "supplier": "Red Hat", "product": product, "cves": {CVE: status}, "updated": day})
    assert read("fixed") == (1, [], {})
    assert 'watchlist says "not_affected", and the feed says "fixed, not affected"' in read("not_affected")[1][0]
    assert read("not_affected", day="2026-12-19")[2] == {"were read in different versions or files": 1}
    assert read("not_affected", "Red Hat Enterprise Linux Server (v. 6)")[2] == {"have no product of this name in the vendor's own feed": 1}


@pytest.mark.parametrize("letters, statuses", [("f", {"fixed"}), ("af", {"fixed"}), ("a", {"affected"}), ("w", {"workaround"}), ("d", {"affected", "workaround"}),
                                                ("l", {"affected", "workaround"}), ("ap", {"affected"}), ("i", {"under_investigation"}), ("n", {"not_affected", "absent"}), ("x", {"absent"})])
def test_what_the_watchlist_may_say(letters, statuses):
    assert audit.watchlist_status(letters) == statuses


# ---------------------------------------------------------------- the second reader

def _doc(text: str) -> dict:
    fix = {"category": "vendor_fix", "details": "Update to version 2.0.", "product_ids": ["g"]}
    return _csaf(_vendor("Acme", _product("Gateway", ("<2.0", "g"), ("2.0", "h"))), [{**_status(known_affected=["g"], fixed=["h"]), "remediations": [fix], "notes": [{"category": "general", "text": text}]}])


def test_the_second_readers_doubts_are_kept_with_the_advisory(tmp_path, web, monkeypatch):  # noqa: F811
    doubt = "The update of the Gateway to version 2.0 does not fix this vulnerability."
    feed = _providers(tmp_path, monkeypatch, {"Acme": [(FILE, "r1")]})
    web[FILE] = _doc(doubt)
    _run(tmp_path, [feed])
    held = lambda: Store(tmp_path / "statements/vendors").disputed
    assert held() == {FILE: [[[CVE], "Acme", "Gateway", doubt]]}
    census = audit.Census(tmp_path)
    assert audit.words(census.says(FILE, CVE)[GATEWAY]) == "fixed"                    # nothing is changed: somebody has to read it
    assert [d["where"] for d in audit.disputes(census, [])] == [FILE]
    settled = lambda *sentences: not audit.disputes(census, [_answer(release="r0", settles=[audit.digest(s) for s in sentences])])
    assert settled("Another doubt.", doubt) and not settled("Another doubt.") and not settled()      # whoever read it before had other words to judge
    web[FILE] = _doc("Version 2.0 is out.")
    _run(tmp_path, [_providers(tmp_path, monkeypatch, {"Acme": [(FILE, "r2")]})])
    assert held() == {} and not (tmp_path / "statements/vendors/disputed.jsonl").exists()


def test_a_file_that_the_second_reader_cannot_read_is_one_for_a_person(monkeypatch):
    monkeypatch.setattr(feeds.second, "doubts", lambda doc: 1 / 0)
    *_, records, disputed = feeds.read_advisory({"name": "Acme"}, FILE, "r1", _doc(""))
    assert records and "could not read this file: ZeroDivisionError" in disputed[0][3]


# ---------------------------------------------------------------- too much news at once

def test_what_counts_as_another_answer():
    assert drift.change({1: "a"}, {1: "n"}) == drift.change({1: "a"}, {1: "af"}) == drift.change({1: "f"}, {1: "n"}) == "other"
    assert drift.change({1: "a", 2: "f"}, {1: "wlp", 3: "n"}) == ""                   # still open, one gone, one new
    assert drift.change({1: "f"}, {1: "a"}) == drift.change({1: "a", 2: "n"}, {1: "f", 2: "an"}) == "back"
    assert drift.change({1: {"fixed"}}, {1: {"workaround"}}) == "back" and drift.change({1: {"affected"}}, {1: {"workaround"}}) == ""
    # A vendor that calls every product something else now: what it says of all of them together counts.
    assert drift.change({1: "a", 2: "n"}, {3: "f", 4: "n"}) == "other" and drift.change({1: "f"}, {2: "a"}) == "back" and drift.change({1: "i"}, {2: "f"}, settling=True) == "settled"
    assert drift.change({1: "a", 2: "f"}, {3: "af"}) == drift.change({1: "a"}, {}) == drift.change({}, {1: "a"}) == ""
    held = lambda stored, **changes: drift.too_many(Counter(changes), stored, "CVEs")
    assert not held(100, other=5, back=5) and held(100, other=6, back=5) == "11 of 100 CVEs have another answer at once than before"
    assert not held(1000, other=50) and held(1000, other=51)
    # Of a feed with 80,000 files a usual night reads some hundred, and 5 % of what is stored would be more than all of them.
    assert not held(80000, other=551, back=22, same=554)                              # SUSE's on 24 December 2026
    assert not held(80000, back=50) and not held(80000, back=100, same=900)
    assert held(80000, back=101, same=899) == "101 of the 1000 CVEs that were read again bring back a flaw that was settled"
    # NetApp settled 385 of its 5,106 advisories on 13 November 2026.
    assert not held(5106, settled=765) and held(5106, settled=766) == "766 of 5106 CVEs that were under investigation have an answer at once"


def test_a_vendor_that_turns_many_answers_around_waits_for_someone_to_look(tmp_path, web, monkeypatch):  # noqa: F811
    tree = _vendor("Acme", _product("Gateway", ("<2.0", "g"), ("2.0", "h")))
    urls = {v: [f"https://{v}/{n}.json" for n in range(12)] for v in "ab"}

    def read(release: str, fixed: dict[str, int], held: str = "", **more) -> dict[str, int]:
        web.update({u: _csaf(tree, [_status(known_affected=["g"], fixed=["h"] if n < fixed[v] else [])]) for v in "ab" for n, u in enumerate(urls[v])})
        (result,) = _run(tmp_path, [_providers(tmp_path, monkeypatch, {v: [(u, release) for u in urls[v]] for v in "ab"})], **more)
        assert "error" not in result and [re.sub(r"\d{4}-\d\d-\d\d", "today", h).startswith(held) for h in result["held"]] == [True] * bool(held)
        census = audit.Census(tmp_path)
        return {v: sum(census.says(u, CVE)[GATEWAY] == {"f"} for u in urls[v]) for v in "ab"}
    assert read("r1", {"a": 0, "b": 0}) == {"a": 0, "b": 0}
    assert read("r2", {"a": 11, "b": 10}, held="a: 11 of 12 advisories have another answer") == {"a": 0, "b": 10}
    assert read("r2", {"a": 11, "b": 10}, held="a: held back since today: 11 of 12 advisories have") == {"a": 0, "b": 10}
    assert read("r2", {"a": 11, "b": 10}, held="a: held back since today: 11 of 12 advisories have", full=True) == {"a": 0, "b": 10}
    assert read("r2", {"a": 11, "b": 10}, full=True, vendor=["a"]) == {"a": 11, "b": 10}


def test_a_feed_that_turns_many_cves_around_waits_too(tmp_path, web):  # noqa: F811
    feed = {"id": "debian", "name": "Debian", "kind": "snapshot", "reader": "debian", "base": "https://example.com/json"}
    entry = lambda fixed: {"openssl": {f"CVE-2026-{1000 + n}": {"releases": {"bookworm": {"status": "resolved", "fixed_version": "3.1"} if n < fixed else {"status": "open"}}} for n in range(40)}}
    for fixed, error, more in ((0, False, {}), (10, False, {}), (30, True, {}), (30, False, {"full": True})):
        web[feed["base"]] = entry(fixed)
        (result,) = _run(tmp_path, [feed], **more)
        assert ("another answer" in result.get("error", "")) == error


def test_a_night_that_brings_many_settled_flaws_back_waits_although_little_of_the_feed_is_read(tmp_path, web):  # noqa: F811
    """Red Hat has a file for each of 80,000 CVEs, and a night reads some hundred of them: 5 % of what is stored would never be reached."""
    feed = {**FEED, "id": "redhat"}
    web.update({f"{FEED['base']}2026/cve-2026-{1000 + n}.json": json.loads(json.dumps(_red_hat()).replace("CVE-2026-1001", f"CVE-2026-{1000 + n}")) for n in range(60)})
    web[FEED["base"] + "deletions.csv"] = ""

    def night(files: int) -> tuple[dict, bool]:
        folder = tmp_path / str(files)
        store = Store(folder / "statements/redhat")
        for n in range(1200):                                                         # the files say "affected" of version 7
            store.put(f"CVE-2026-{1000 + n}", "2026-12-01", {("f", "openssh"): {("Red Hat", "Red Hat Enterprise Linux 7")}})
        store.save()
        feeds._save_state(folder, "redhat", {"through": "2026-12-05T00:00:00Z"})
        web[FEED["base"] + "changes.csv"] = "".join(f'"2026/cve-2026-{1000 + n}.json","2026-12-10T00:00:00Z"\n' for n in range(files))
        (result,) = _run(folder, [feed])
        return result, Store(folder / "statements/redhat").answers("CVE-2026-1000")["Red Hat", "Red Hat Enterprise Linux 7"] == {"a"}
    result, believed = night(51)
    assert "redhat: 51 of the 51 CVEs that were read again bring back a flaw that was settled" in result["held"][0] and not believed
    result, believed = night(50)
    assert "error" not in result and "held" not in result and believed


@pytest.mark.parametrize("command, crawl", [("csaf", "xenolith.sources.csaf.crawl"), ("statements", "xenolith.statements.feeds.run")])
def test_news_that_is_not_believed_ends_the_nightly_run_red(command, crawl, tmp_path, monkeypatch, capsys):
    output, read = tmp_path / "output", {"provider": "B", "feed": "b", "changed": 1}
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))

    def night(*results: dict) -> tuple[int, str]:
        monkeypatch.setattr(crawl, lambda *_, **__: [{**read, "provider": "A", "feed": "a", **news} for news in results])
        output.write_text("")
        return main([command]), output.read_text()
    assert night({"held": []}, {}) == (0, "")
    assert night({"error": "HTTP 503"}, {}) == (0, "unread=true\n")                    # a site that was down is read tomorrow, and only a run that reads no other minds
    assert night({"error": "no time left", "waits": True}, {}) == night({"error": "no time left", "waits": True}) == (0, "")
    assert night({"error": "HTTP 503"}, {"error": "no time left", "waits": True}) == (0, "unread=true\n") and night({"error": "HTTP 503"}, {"error": "HTTP 503"}) == (1, "unread=true\n")
    capsys.readouterr()
    for news in ({"error": "12 turned", "held": ["A: 12 turned"]}, {"held": ["A: 12 turned"]}):
        assert night(news, {}) == (0, "held=true\n")
        assert [line for line in capsys.readouterr().out.splitlines() if "12 turned" in line] == ["::warning::A: 12 turned"]
    monkeypatch.delenv("GITHUB_OUTPUT")
    assert main([command]) == 0                                                       # by hand


def test_the_watchlists_crawl_waits_too_unless_the_parser_is_new(tmp_path, monkeypatch):
    """`crawl_provider` reads what it is told to read; `crawl` leaves a provider alone whose news it does not believe."""
    urls, web_ = [f"https://acme.example/csaf/{n}.json" for n in range(12)], {}
    doc = lambda fixed: {**_csaf(_vendor("Acme", _product("Gateway", ("<2.0", "g"), ("2.0", "h"))), []), "vulnerabilities": [
        {"cve": "CVE-2026-111497", "product_status": {"known_affected": ["g"], "fixed": ["h"] if fixed else []}}]}
    monkeypatch.setattr(csaf.fetch, "get_json", lambda url, **_: web_.get(url, {}))

    def crawl(release: str, fixed: bool, **more) -> dict:
        web_.update({u: doc(fixed) for u in urls})
        monkeypatch.setattr(csaf, "list_documents", lambda meta, unread=None, log=None: [(u, release) for u in urls])
        csaf.crawl_provider({"name": "Acme", "metadata": "https://acme.example/meta.json"}, catalog=catalog.load(), data_dir=tmp_path, log=lambda *_: None, **more)
        return {s for line in (tmp_path / "assertions/csaf/acme.ndjson").read_text().splitlines() for s in json.loads(line)["cves"].values()}
    assert crawl("1", False) == {"affected"}
    with pytest.raises(csaf.fetch.FetchError, match="12 of 12 advisories"):
        crawl("2", True)
    monkeypatch.setattr(csaf, "PARSER_VERSION", csaf.PARSER_VERSION + 1)
    assert crawl("2", True) == {"fixed"}
    assert crawl("2", False) == crawl("2", False, accept=True) == {"fixed"}           # nothing is new; `csaf --full` reads it all the same
    assert crawl("2", False, full=True, accept=True) == {"affected"}
    assert crawl("3", True, accept=True) == {"fixed"}


def test_what_an_older_version_of_our_code_has_read_is_read_again_after_the_news(tmp_path, web, monkeypatch):  # noqa: F811
    tree, urls = _vendor("Acme", _product("Gateway", ("<2.0", "g"), ("2.0", "h"))), [f"https://acme/{n:02}.json" for n in range(20)]
    says = lambda fixed: {u: _csaf(tree, [_status(known_affected=["g"], fixed=["h"] if fixed else [])]) for u in urls}
    listed = {u: "2026-12-01" for u in urls}

    def read(**more) -> tuple[dict, dict[str, str]]:
        (result,) = _run(tmp_path, [_providers(tmp_path, monkeypatch, {"Acme": list(listed.items())})], **more)
        return result, {row[0]: row[6] for row in Store(tmp_path / "statements/vendors").documents.rows}
    web.update(says(False))
    assert set(read()[1].values()) == {feeds.READER} and read()[0]["changed"] == 0
    old = feeds.READER
    monkeypatch.setattr(feeds, "READER", "99")                                        # our change turns every answer around
    web.update(says(True))
    listed[urls[3]] = "2026-12-02"
    result, readers = read(max_fetch=5)
    assert (readers[urls[3]], sorted(readers.values())) == ("99", sorted([old] * 15 + ["99"] * 5))
    assert (result["left"], result["held"]) == (0, [])                                # no news of the vendor's is waiting, and none is held back
    assert set(read()[1].values()) == {"99"}


def test_one_vendors_advisories_can_be_read_on_their_own(tmp_path, web, monkeypatch):  # noqa: F811
    """What somebody does who has corrected a file by hand."""
    docs = {"Acme": [("https://a/1.json", "r1")], "Other": [("https://o/1.json", "r1")]}
    web.update({u: _doc("") for listed in docs.values() for u, _ in listed})
    _run(tmp_path, [_providers(tmp_path, monkeypatch, docs)], vendor=["acm"])
    assert [row[0] for row in Store(tmp_path / "statements/vendors").documents.rows] == ["https://a/1.json"]


def test_a_site_that_does_not_answer_is_not_asked_for_its_other_files(tmp_path, monkeypatch):
    """Each wait takes minutes, and NVD's twenty would use up the time that the whole refresh has."""
    asked = []

    def silent(url, **_):
        asked.append(url)
        raise cvebase.fetch.NoAnswer(f"{url}: no answer")
    monkeypatch.setattr(cvebase.fetch, "get", silent)
    assert cvebase.fetch_nvd([2024, 2025, 2026], **QUIET) == {} and len(asked) == 1
    assert libraries.refresh(tmp_path, ["PyPI", "npm"], **QUIET) == {} and len(asked) == 2


# ---------------------------------------------------------------- what somebody reads next

def _hand(folder: Path) -> Path:
    path = folder / "assertions.csv"
    path.write_text("component,supplier,product,versions,status,cves,evidence,source_url,date,notes,exploitation\n"
                    + "".join(f"x,Acme,Box {n},before {n}.0,fixed,CVE-2026-2{n:03},vendor-advisory,https://acme.example/{n},2026-12-01,,\n" for n in range(1, 9)))
    return path


def test_a_worksheet_has_what_the_checks_point_to_news_and_a_random_rest(tmp_path):
    census = _census(tmp_path, disputed=[[[CVE], *GATEWAY, "No fix is planned."]])
    draw = lambda seed: audit.sample(census, [_answer(release="r0")], 24, seed, exploited={CVE}, configs=[{"id": "linux", "file": "https://lin.example/{year}/{cve_lower}.json"}],
                                     hand=_hand(tmp_path), today="2026-12-25")
    sheet = draw(1)
    assert sheet == draw(1) and sheet != draw(2) and len(sheet) == 24
    why = defaultdict(list)
    for item in sheet:
        why[item["why"].split(":")[0]].append(item)
    assert {k: len(v) for k, v in why.items()} == {"disputed": 1, "new, and the flaw is exploited": 1, "random, entered by hand": 3, "random": 19}
    (first,) = why["disputed"]
    assert (first["file"], first["page"], first["release"], first["we_say"], first["detail"]) == (FILE, "https://acme.example/a-1", "r1", "fixed", "fixed in 2.0")
    assert {i["source"] for i in why["random"]} == {FILE, "https://lin.example/2026/cve-2026-1001.json", "https://lin.example/2025/cve-2025-1.json"}
    assert why["random, entered by hand"][0]["row"].startswith("community/assertions.csv, line ")


def test_an_announcement_is_looked_at_again_after_half_a_year(tmp_path):
    census = _census(tmp_path, "a", detail="<2.0; a fix is announced")
    known = [_answer("affected")]
    assert audit.overdue(census, known, "2026-12-31") == [] and audit.overdue(census, known, "2027-07-01")[0]["where"] == FILE
    assert audit.overdue(_census(tmp_path / "b", "a", detail="<2.0"), known, "2027-07-01") == []


def test_what_a_reviewer_found_becomes_a_known_answer():
    known = [_answer(cves=["CVE-2026-1", "CVE-2026-2"], products={"Acme": ["Gateway", "Router"]})]
    item = {"id": 1, "why": "random", "file": FILE, "release": "r2", "cves": ["CVE-2026-2"], "products": {"Acme": ["Router"]}, "we_say": "fixed", "should_say": "affected", "quote": "No fix", "note": ""}
    sheet = [item, {**item, "id": 2, "why": "disputed: x", "cves": ["CVE-2026-3"], "should_say": "fixed"}, {**item, "id": 3, "should_say": ""},
             {**item, "id": 4, "why": "random, entered by hand", "row": "community/assertions.csv, line 9", "we_say": "not_affected", "should_say": "not_affected"}]
    after, went = audit.record(sheet, known, by="me", day="2026-12-25")
    assert went == {"day": "2026-12-25", "by": "me", "read": 3, "wrong": 1, "random": 2, "random_wrong": 1}
    assert audit.problems(after) == []
    assert {key: (a["says"], a.get("was"), a["by"]) for a in after for key in audit._keys(a)} == {
        (FILE, "CVE-2026-1", "Acme", "Gateway"): ("fixed", None, "a reviewer"), (FILE, "CVE-2026-1", "Acme", "Router"): ("fixed", None, "a reviewer"),
        (FILE, "CVE-2026-2", "Acme", "Gateway"): ("fixed", None, "a reviewer"), (FILE, "CVE-2026-2", "Acme", "Router"): ("affected", "fixed", "me"),
        (FILE, "CVE-2026-3", "Acme", "Router"): ("fixed", None, "me")}
    settles = lambda known: [a.get("settles") for a in known if a["cves"] == ["CVE-2026-3"]]
    assert settles(after) == [[audit.digest("x")]] and not any(a.get("settles") for a in after if a["cves"] != ["CVE-2026-3"])
    again, _ = audit.record([{**item, "why": "disputed: y", "cves": ["CVE-2026-3"]}], after, by="you", day="2027-01-01")
    assert settles(again) == [sorted(map(audit.digest, "xy"))]                        # a doubt stays settled when the next one is read


# ---------------------------------------------------------------- the published site

def _site(folder: Path, letter: str, status: str = "", listed: dict | None = None, built: str = "2026-12-25T01:00:00Z", linux: str = "n") -> str:
    listed = {"v": ["2026-1001"], "t": letter} if listed is None else listed
    pages = {"meta.json": {"built": built, "components": [{"id": "x", "incidents": [{"cves": [CVE] if status else []}]}]},
             "cve/2026/10.json": {"p": [["Acme", "Gateway", "acme/gateway"], ["Lin", "Linux 9", "lin/linux-9"]], "d": [["Acme", "A-1", FILE, 0]],
                                  "c": {"1001": {"s": [*([["vendors", "", [[letter, "0", "", 0]]]] if letter else []), *([["linux", "2026-12-21", [[linux, "1", ""]]]] if linux else [])]}}},
             "components/x.json": [{"u": FILE, "k": "acme/gateway", "c": {CVE: status}}],
             f"product_cves/{audit.name_shard('acme/gateway', audit.SHARDS):03x}.json": {"acme/gateway": listed} if listed else {},
             f"product_cves/{audit.name_shard('lin/linux-9', audit.SHARDS):03x}.json": {"lin/linux-9": {"v": [], "t": "", "n": ["2026-1001"]}}}
    for name, body in pages.items():
        (folder / "data" / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / "data" / name).write_text(json.dumps(body))
    return str(folder)


def test_a_page_that_says_something_else_is_found(tmp_path):
    _census(tmp_path)
    _watchlist(tmp_path, "acme", {"source_url": FILE, "supplier": "Acme", "product": "Gateway", "cves": {CVE: "fixed"}})
    census, sites = audit.Census(tmp_path), iter(range(99))
    shows = lambda *page, known=(_answer(),), census=census, **more: audit.published(list(known), census, audit.reader(_site(tmp_path / f"site{next(sites)}", *page)), **more)
    for shown in (shows("f"), shows("f", "fixed")):
        assert (shown.right, shown.errors(), shown.missing, shown.sources, shown.lost) == (1, [], [], {"Acme": {"shown": 1}}, [])
    assert "its page says \"affected\"" in shows("a", "fixed").wrong[0]
    assert "the watchlist shows \"workaround\"" in shows("f", "workaround").wrong[0]
    for listed in ({"v": ["2026-1001"], "t": "a"}, {"v": ["2026-1"], "t": "f"}, {"v": [], "t": "", "n": ["2026-1001"]}):      # the product's own list
        (found,) = shows("f", "fixed", listed).wrong
        assert "the product's own list says" in found and not shows("f", "fixed", listed, lists=False).wrong
    assert "the product has no list" in shows("f", "fixed", {}).wrong[0]
    # The vendor has news, and nobody has read it yet: the page has to show what the store says now, and publishing goes on.
    news = _census(tmp_path / "news", "w", "r2", "")
    assert shows("w", census=news)[:3] == (1, [], []) and "\"workaround\"" in shows("f", census=news).wrong[0]


def test_an_open_release_shows_on_the_products_own_list(tmp_path):
    """The vendor has fixed Gateway, and gives its release 4 none: the product's list has to say so."""
    site = Path(_site(tmp_path / "site", "f"))
    page, own = site / "data/cve/2026/10.json", site / f"data/product_cves/{audit.name_shard('acme/gateway', audit.SHARDS):03x}.json"
    page.write_text(page.read_text().replace('["Lin", "Linux 9", "lin/linux-9"]', '["Acme", "Gateway 4", "acme/gateway-4"]').replace('[["n", "1", ""]]', '[["d", "1", ""]]'))
    census = _census(tmp_path)
    assert "own list says \"fixed\"" in audit.published([_answer()], census, audit.reader(str(site))).wrong[0]
    page.write_text(page.read_text().replace('[["d", "1", ""]]', '[["l", "1", ""]]'))                       # and here nobody says whether there is one
    assert "own list says \"fixed\"" in audit.published([_answer()], census, audit.reader(str(site))).wrong[0]
    own.write_text(own.read_text().replace('"t": "f"', '"t": "m"'))
    assert audit.published([_answer()], census, audit.reader(str(site))).wrong == []
    page.write_text(page.read_text().replace('[["l", "1", ""]]', '[["d", "1", ""]]'))
    assert audit.published([_answer()], census, audit.reader(str(site))).wrong == []
    page.write_text(page.read_text().replace('[["d", "1", ""]]', '[["f", "1", ""]]'))                       # both have it
    assert "own list says \"m\"" in audit.published([_answer()], census, audit.reader(str(site))).wrong[0]


def _linux(says: str = "not affected") -> dict:
    """An answer of a feed with a file per CVE: it names the feed, and no advisory."""
    return {k: v for k, v in _answer(says, release="2026-12-21", products={"Lin": ["Linux 9"]}, feed="linux").items() if k != "file"}


def test_the_pages_answers_from_a_feed_with_a_file_per_cve_are_compared_too(tmp_path):
    census, sites = _census(tmp_path), iter(range(9))
    shows = lambda letter: audit.published([_linux()], census, audit.reader(_site(tmp_path / f"site{next(sites)}", "f", linux=letter)))
    assert (shows("n").right, shows("n").errors(), dict(shows("n").sources)) == (1, [], {"linux": {"shown": 1}})
    assert "its page says \"affected\", and linux \"not affected\"" in shows("a").wrong[0]
    assert (len(shows("").missing), dict(shows("").sources)) == (1, {"linux": {"missing": 1}})


def test_a_supplier_that_the_site_writes_in_another_way_is_the_same_one(tmp_path):
    site = Path(_site(tmp_path / "site", "a"))
    page = site / "data/cve/2026/10.json"
    page.write_text(page.read_text().replace('"Acme", "Gateway"', '"Acme Holding", "Gateway"'))
    assert "its page says \"affected\"" in audit.published([_answer()], _census(tmp_path), audit.reader(str(site))).wrong[0]


def test_a_site_that_lacks_a_vendor_is_not_published(tmp_path):
    left_out = audit.published([_answer(), _linux()], _census(tmp_path), audit.reader(_site(tmp_path / "site", "")))
    assert (left_out.right, left_out.wrong, dict(left_out.sources)) == (1, [], {"Acme": {"missing": 1}, "linux": {"shown": 1}})

    def errors(shown: int, missing: int, copies=()) -> list[str]:
        others = {"linux": Counter(shown=5000)}                                       # however much there is from the others
        return audit.Shown(5000 + shown, [], ["x"] * missing, {**others, "Acme": Counter(shown=shown, missing=missing)}, []).errors(copies)
    assert errors(18, 2) == errors(3, 1) == errors(0, 1) == [] and "only 17 of 20 known answers from Acme" in errors(17, 3)[0] and errors(0, 2)
    # Of what somebody republishes the site shows only what the vendor hasn't said himself.
    assert errors(3, 7, {"Acme"}) == errors(0, 9, {"Acme"}) == [] and errors(2, 8, {"Acme"}) and errors(3, 7, {"Other"})
    gone = audit.published([_answer(cves=["CVE-2020-1"])], _census(tmp_path / "b"), audit.reader(str(tmp_path / "site")))
    assert gone.errors() == ["none of the known answers is on the site"]              # a block of the site is gone


def test_a_file_that_a_live_site_does_not_hand_out_is_no_wrong_statement(tmp_path):
    get, census = audit.reader(_site(tmp_path / "site", "f")), _census(tmp_path)

    def broken(name: str):
        if name.startswith("product_cves/"):
            raise audit.fetch.FetchError("HTTP Error 503")
        return get(name)
    shown = audit.published([_answer()], census, broken)
    assert (shown.right, shown.wrong, len(shown.lost)) == (1, [], 1)


def test_the_site_is_asked_until_it_shows_the_new_build(monkeypatch):
    answers, waited = iter(["2026-12-24", "2026-12-24", "2026-12-25"]), []
    monkeypatch.setattr(audit.fetch, "get_json", lambda url, **_: {"built": next(answers)})
    monkeypatch.setattr(audit.time, "sleep", waited.append)
    assert audit.wait_for("https://x.example/", "2026-12-25") and waited == [15, 15]
    monkeypatch.setattr(audit.fetch, "get_json", lambda url, **_: {"built": "2026-12-24"})
    assert not audit.wait_for("https://x.example/", "2026-12-25", minutes=0, **QUIET)


def test_what_a_change_turned_around_is_listed(tmp_path):
    _census(tmp_path / "a"), _census(tmp_path / "b", "w", "r1 corrected: 1f3a", ""), _census(tmp_path / "c", "w", "r2")
    turned = lambda folder, feed="vendors": audit.turned(tmp_path / "a", tmp_path / folder, feed)
    assert turned("b") == {("fixed", "workaround"): [f"{FILE} {CVE} Acme Gateway"]}
    assert turned("c") == {}                                                          # the vendor's news, not ours
    for folder, day in (("b", "2025-01-02"), ("c", "2026-12-01")):                    # a feed with a file per CVE says the day only
        linux = Store(tmp_path / folder / "statements/linux")
        linux.put("CVE-2025-1", day, {("a", ""): {("Lin", "Linux 9")}})
        linux.save()
    assert turned("b", "linux") == {("fixed", "affected"): ["linux CVE-2025-1 Lin Linux 9"]} and turned("c", "linux") == {}


def test_a_feed_that_does_not_date_its_answers_is_compared_as_it_is(tmp_path):
    for folder, letter in (("a", "f"), ("b", "a")):
        debian = Store(tmp_path / folder / "statements/debian")
        debian.put(CVE, "", {(letter, "openssl 3"): {("Debian", "Debian 12")}})
        debian.save()
        _census(tmp_path / folder)
    assert audit.turned(tmp_path / "a", tmp_path / "b", "debian") == {("fixed", "affected"): [f"debian {CVE} Debian Debian 12"]}
    assert [audit.undated(audit.Census(tmp_path / "a"), feed) for feed in ("debian", "linux", "vendors")] == [True, False, False]


def test_a_known_answer_that_a_change_moves_is_listed():
    before = [_answer(products={"Acme": ["Gateway", "Router"]}), _answer("affected, fixed", cves=["CVE-2026-2"])]
    after = [_answer("workaround"), _answer("fixed, affected", cves=["CVE-2026-2"]), _answer(cves=["CVE-2026-3"])]
    assert audit.moved_answers(before, after) == {("fixed", "workaround", FILE): 1, ("fixed", "gone", FILE): 1}
    assert not audit.moved_answers(before, before)


# ---------------------------------------------------------------- the command, whose exit code stops a merge, a refresh or a publication

@pytest.fixture
def project(tmp_path, monkeypatch):
    """A project folder of its own with a small census, for the command to run on. Calling it writes the census anew."""
    for name, at in (("ROOT", ""), ("DATA", "data"), ("DOCS_DATA", "docs/data"), ("KNOWN_ANSWERS", "catalog/known_answers.jsonl")):
        monkeypatch.setattr(f"xenolith.__main__.{name}", tmp_path / at)
    (tmp_path / "catalog").mkdir()
    (tmp_path / "catalog/statement_feeds.yaml").write_text(yaml.safe_dump({"feeds": [{"id": "vendors", "kind": "advisories"}, {"id": "linux", "kind": "per-cve"}, {"id": "debian", "kind": "snapshot"}]}))
    (tmp_path / "catalog/csaf_providers.yaml").write_text(yaml.safe_dump({"providers": [{"name": "Acme"}]}))

    def write(known=(), debian: str = "f", **census) -> Path:
        shutil.rmtree(tmp_path / "data", ignore_errors=True)
        _census(tmp_path / "data", **{"disputed": [[[CVE], *GATEWAY, "No fix is planned."]], **census})
        undated = Store(tmp_path / "data/statements/debian")
        undated.put(CVE, "", {(debian, "openssl 3"): {("Debian", "Debian 12")}})
        undated.save()
        audit.save(tmp_path / "catalog/known_answers.jsonl", list(known or [_answer(), _linux(), DEBIAN]))
        return tmp_path
    return write


DEBIAN = {k: v for k, v in _answer(products={"Debian": ["Debian 12"]}, release="", feed="debian").items() if k != "file"}


def test_the_audit_fails_when_an_answer_turned_around(project, capsys):
    folder = project()
    assert main(["audit"]) == 0 and "still gives 3 of 3" in capsys.readouterr().out
    project(letter="a")
    assert main(["audit"]) == 1 and f"::error::{FILE} {CVE} Acme Gateway" in capsys.readouterr().out
    project(letter="a", release="r2")                                                 # the vendor's news is no mistake of ours
    assert main(["audit"]) == 0 and "1 changed with their advisory" in capsys.readouterr().out
    project()
    _watchlist(folder / "data", "acme", {"source_url": FILE, "supplier": "Acme", "product": "Gateway", "cves": {CVE: "affected"}})
    assert main(["audit"]) == 1 and "1 don't" in capsys.readouterr().out
    project(disputed=[])                                                              # the second reader's doubts got lost
    assert main(["audit"]) == 1
    project([_answer("repaired")])
    assert main(["audit"]) == 1


def test_what_was_read_differently_is_noted_for_both_to_read_again(project, tmp_path):
    folder, note = project(), tmp_path / "again"
    row = lambda status: {"source_url": FILE, "supplier": "Acme", "product": "Gateway", "cves": {CVE: status}}
    for status, addresses in (("affected", f"{FILE}\n"), ("fixed", "")):
        _watchlist(folder / "data", "acme", row(status))
        assert main(["audit", "--again", str(note)]) == 0 and note.read_text() == addresses
    (folder / "data/state/csaf/acme.json").unlink()                                   # an error without an address
    assert main(["audit", "--again", str(note)]) == 0 and note.read_text() == ""


@pytest.mark.parametrize("command, crawl", [("csaf", "xenolith.sources.csaf.crawl"), ("statements", "xenolith.statements.feeds.run")])
def test_only_the_noted_addresses_are_read_again(command, crawl, tmp_path, monkeypatch):
    (tmp_path / "again").write_text(f"{FILE}\n{OTHER}\n")
    asked = []
    monkeypatch.setattr(crawl, lambda *_, again, **__: asked.append(again) or [])
    assert main([command, "--again", str(tmp_path / "again")]) == main([command]) == 0 and asked == [{FILE, OTHER}, None]


def test_known_answers_follow_their_advisories_only_when_all_is_well(project, capsys):
    folder = project(release="r2")
    listed = lambda: [a.get("seen") for a in audit.load(folder / "catalog/known_answers.jsonl")]
    assert main(["audit"]) == 0 and listed() == [None] * 3
    known = audit.load(folder / "catalog/known_answers.jsonl")
    project([*known, _linux() | {"cves": ["CVE-2025-1"], "release": "2025-01-02"}], release="r2")       # the store says "fixed" there
    assert main(["audit", "--follow"]) == 1 and listed() == [None] * 4
    project(known, release="r2")
    assert main(["audit", "--follow"]) == 0 and sorted(map(str, listed())) == ["None", "None", "r2"]


def test_a_site_is_published_only_when_it_shows_what_is_stored(project, monkeypatch, capsys):
    folder = project([_answer(), _linux()])
    site = lambda letter: _site(folder / f"site-{letter}", letter)
    assert main(["audit", "--site", site("f")]) == 0 and main(["audit", "--site", site("a")]) == 1
    (Path(site("f")) / "data/components/x.json").unlink()                             # of the watchlist, which has this CVE only with a status
    assert main(["audit", "--site", str(folder / "site-f")]) == 0
    broken = Path(_site(folder / "site-broken", "f", "fixed"))
    _watchlist(folder / "data", "acme", {"source_url": FILE, "supplier": "Acme", "product": "Gateway", "cves": {CVE: "fixed"}})
    (broken / "data/components/x.json").unlink()
    assert main(["audit", "--site", str(broken)]) == 1 and "could not be read" in capsys.readouterr().out
    # A live site may not hand out a file now and then, and has to show the new build.
    (folder / "docs/data").mkdir(parents=True)
    (folder / "docs/data/meta.json").write_text(json.dumps({"built": "2026-12-25T01:00:00Z"}))
    files = audit.reader(str(broken))
    monkeypatch.setattr(audit, "reader", lambda _: files)
    for there, code in ((True, 0), (False, 1)):
        monkeypatch.setattr(audit, "wait_for", lambda *_: there)
        assert main(["audit", "--site", "https://x.example/"]) == code
    assert "::warning::components/x.json" in capsys.readouterr().out


def test_a_change_is_compared_with_what_it_replaces(project, capsys):
    folder = project()
    git = lambda *command: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *command], cwd=folder, check=True, capture_output=True)
    git("init", "-q"), git("add", "catalog"), git("commit", "-qm", "before there were statements")
    git("add", "."), git("commit", "-qm", "before")
    against = lambda revision="HEAD": (main(["audit", "--against", revision, "-o", str(folder / "turned.txt")]), capsys.readouterr().out)
    assert against() == (0, f"0 known answers are gone or say something else than at HEAD\nevery statement that turned around is in {folder / 'turned.txt'}\n")
    code, said = against("HEAD~1")
    assert code == 0 and "has no statements to compare with" in said
    project([_answer("workaround"), _linux(), DEBIAN], letter="w")                    # the change and its known answer: whoever looks at it sees both
    code, said = against()
    assert code == 0 and "vendors: 1 statements turned around since HEAD, of sources that did not change" in said and "1 known answers are gone" in said
    assert (folder / "turned.txt").read_text() == f"fixed -> workaround\t{FILE} {CVE} Acme Gateway\n"
    project(debian="a")                                                               # `audit` can't tell that from Debian's news
    assert main(["audit"]) == 0
    code, said = against()
    assert code == 1 and "the feed doesn't say whether its source changed" in said and f"::error::debian {CVE} Debian Debian 12" in said
    git("add", "."), git("commit", "-qm", "it was right")
    assert against()[0] == 0                                                          # wrong before and after: nothing that this change did


# ---------------------------------------------------------------- where the checks run

jobs = lambda file: yaml.safe_load((ROOT / ".github/workflows" / file).read_text())["jobs"]


def test_nothing_is_merged_kept_or_published_before_the_checks():
    steps = lambda file, job: [str(s.get("run") or s.get("uses")) for s in jobs(file)[job]["steps"]]
    at = lambda found, text: next(n for n, s in enumerate(found) if text in s)
    assert any("xenolith audit\n" in s + "\n" for s in steps("validate.yml", "validate")) and at(steps("validate.yml", "validate"), "audit --site docs")
    assert any("xenolith audit\n" in s + "\n" for s in steps("refresh.yml", "test"))
    refresh, publish = steps("refresh.yml", "refresh"), steps("refresh.yml", "publish")
    assert at(refresh, "xenolith statements") < at(refresh, "audit --follow") < at(refresh, "xenolith build") < at(refresh, "git commit")
    assert at(publish, "xenolith build") < at(publish, "audit --site docs") < at(publish, "upload-pages-artifact") < at(publish, "deploy-pages") < at(publish, "page_url")


def test_the_pages_are_tested_in_a_browser_and_a_missing_one_is_an_error(tmp_path):
    steps = jobs("validate.yml")["validate"]["steps"]
    built, tested = (next(n for n, s in enumerate(steps) if text in str(s.get("run"))) for text in ("tools/check_moved.py", "tests/test_census_browser.py"))
    assert built < tested and steps[tested]["env"]["XENOLITH_CHROMIUM"] and not {"if", "continue-on-error"} & (steps[tested].keys() | jobs("validate.yml")["validate"].keys())
    assert steps[tested]["run"].splitlines()[-1] == "python -m pytest -v -rs tests/test_census_browser.py"      # all of them, and what they say is what the step says
    fake = tmp_path / "playwright"                                                    # it finds no browser, and this test needs neither Playwright nor one
    fake.mkdir(), (fake / "__init__.py").touch()
    (fake / "sync_api.py").write_text("""import contextlib, types
def launch(executable_path=None, **_): raise Exception(f"no browser at {executable_path}")
@contextlib.contextmanager
def sync_playwright(): yield types.SimpleNamespace(chromium=types.SimpleNamespace(launch=launch))
""")
    for named, ends, said, never in ("/no/browser", 1, "no browser at /no/browser", "skipped"), ("", 0, "1 skipped", "error"):      # 1: a test failed
        run = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests/test_census_browser.py", "-k", "hidden_button"], cwd=ROOT,
                             env={**os.environ, "PYTHONPATH": str(tmp_path), "XENOLITH_CHROMIUM": named}, capture_output=True, text=True)
        assert run.returncode == ends and said in run.stdout and never not in run.stdout, run.stdout


def test_a_deploy_that_misses_its_upload_is_tried_once_more(tmp_path, monkeypatch):
    publish = jobs("refresh.yml")["publish"]
    steps = publish["steps"]
    deploys = [n for n, s in enumerate(steps) if "deploy-pages" in str(s.get("uses"))]
    first, second = (steps[n] for n in deploys)
    assert deploys[1] == deploys[0] + 2 and (first["uses"], first["with"]) == (second["uses"], second["with"]) and first["continue-on-error"] is True
    failed = f"steps.{first['id']}.outcome == 'failure'"                              # its "conclusion" would be a success
    assert "if" not in first and "continue-on-error" not in second and [s["if"] for s in steps[deploys[0] + 1:deploys[1] + 1]] == [failed] * 2
    url = f"steps.{first['id']}.outputs.page_url || steps.{second['id']}.outputs.page_url"
    assert publish["environment"]["url"] == f"${{{{ {url} }}}}" and url in steps[deploys[1] + 1]["run"] and "if" not in steps[deploys[1] + 1]
    wait, upload = steps[deploys[0] + 1], steps[deploys[0] - 1]
    assert wait["env"] == {"GH_TOKEN": "${{ github.token }}", "UPLOAD": first["with"]["artifact_name"]} and upload["with"]["name"] == first["with"]["artifact_name"]
    assert publish["permissions"]["actions"] == "read"
    # What the wait does with GitHub's answers: an error, not listed yet, listed; and never listed.
    for name, value in {"GITHUB_REPOSITORY": "acme/census", "GITHUB_RUN_ID": "7", "UPLOAD": "pages-2"}.items():
        monkeypatch.setenv(name, value)
    for ends, tries, slept, answers in (0, 3, 4, "1) exit 1;; 2) echo 0;; *) echo 1;;"), (1, 20, 20, "*) echo 0;;"):
        runner = _Runner(tmp_path / str(ends), {"README": "x\n"})
        asked, sleeps = runner.folder / "asked", runner.folder / "sleeps"
        runner.write(runner.folder, {"bin/gh": f'#!/bin/bash\necho "$@" >> {asked}\ncase "$(wc -l < {asked})" in {answers} esac\n'}), (runner.folder / "bin" / "gh").chmod(0o755)
        said = runner.run("refresh.yml", "publish", "actions/runs/$GITHUB_RUN_ID/artifacts", ends=ends, sleep=f"echo $1 >> {sleeps}")
        assert asked.read_text() == "api repos/acme/census/actions/runs/7/artifacts?name=pages-2 --jq .total_count\n" * tries
        assert sleeps.read_text() == "15\n" * slept and ("::error::" in said) == bool(ends)


def test_a_refresh_that_kept_yesterdays_statements_ends_red_after_publishing(tmp_path):
    refresh = jobs("refresh.yml")
    last = refresh["somebody-has-to-look"]
    assert "publish" in last["needs"] and "always()" in last["if"] and "needs.refresh.outputs.held == 'true'" in last["if"] and "exit 1" in last["steps"][-1]["run"]
    steps = {s["id"]: s["run"] for s in refresh["refresh"]["steps"] if s.get("id")}
    assert refresh["refresh"]["outputs"]["held"] == "${{ " + " || ".join(f"steps.{name}.outputs.held" for name in ("csaf", "statements", "again", "known")) + " }}"
    assert "xenolith csaf" in steps["csaf"] and "xenolith statements" in steps["statements"] and 'echo "held=true" >> "$GITHUB_OUTPUT"' in steps["known"]
    runner = _Runner(tmp_path, {"README": "x\n"})
    for name in ("csaf", "statements"):                                               # what a command says of itself reaches the last job, however it ends
        runner.run("refresh.yml", "refresh", f"xenolith {name} --minutes", **{name: f'echo "held={name}" >> "$GITHUB_OUTPUT"; exit 1'})
    assert (tmp_path / "output").read_text() == "held=csaf\nheld=statements\n"


class _Runner:
    """A bare repository in place of GitHub's, with the runner's clone of it (`ours`) and somebody else's (`theirs`), who pushes to main too."""

    def __init__(self, folder: Path, files: dict[str, str]):
        self.folder, self.ours, self.theirs = folder, folder / "ours", folder / "theirs"
        self.write(folder / "first", files)
        self.git(folder / "first", "init", "-q", "-b", "main"), self.commit(folder / "first")
        self.git(folder, "clone", "-q", "--bare", "first", "main.git")
        for clone in (self.ours, self.theirs):
            self.git(folder, "clone", "-q", str(folder / "main.git"), str(clone))

    @staticmethod
    def git(folder: Path, *command: str) -> str:
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *command], cwd=folder, check=True, capture_output=True, text=True).stdout

    @staticmethod
    def write(folder: Path, files: dict[str, str | None]) -> None:
        """Files by name; None takes one away."""
        for name, text in files.items():
            (folder / name).parent.mkdir(parents=True, exist_ok=True)
            (folder / name).unlink() if text is None else (folder / name).write_text(text)

    def commit(self, folder: Path, files: dict[str, str | None] | None = None) -> None:
        self.write(folder, files or {})
        self.git(folder, "add", "-A"), self.git(folder, "commit", "-qm", "a change")

    def push(self, files: dict[str, str | None]) -> None:
        """Somebody else's change."""
        self.git(self.theirs, "pull", "-q"), self.commit(self.theirs, files), self.git(self.theirs, "push", "-q")

    def run(self, file: str, job: str, text: str, ends: int = 0, sleep: str = ":", **does: str) -> str:
        """Run the workflow's step that has `text`, the way GitHub does. The census commands only note that they were called, and do what `does` has
        under their names (`audit="exit 1"`); nobody sleeps, but something can happen meanwhile."""
        census = "".join(f"{command}) {what};;\n" for command, what in does.items())
        self.write(self.folder, {"bin/python": f'#!/bin/bash\necho "$@" >> {self.folder}/called\ncase "$3" in\n{census}esac\n', "bin/sleep": f"#!/bin/bash\n{sleep}\n"})
        for name in ("python", "sleep"):
            (self.folder / "bin" / name).chmod(0o755)
        (step,) = (s["run"] for s in jobs(file)[job]["steps"] if text in str(s.get("run")))
        env = {**os.environ, "PATH": f"{self.folder}/bin:{os.environ['PATH']}", "GITHUB_OUTPUT": str(self.folder / "output"), "TMPDIR": str(self.folder)}
        done = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", step.replace("/tmp/", f"{self.folder}/")], cwd=self.ours, capture_output=True, text=True, env=env)
        assert done.returncode == ends, done.stdout + done.stderr
        self.git(self.theirs, "pull", "-q")
        return done.stdout

    def main(self, *folders: str) -> dict[str, str]:
        """The files on main, without those that nobody has touched since the start."""
        files = self.git(self.theirs, "ls-files", *folders).split()
        first = lambda name: (self.folder / "first" / name).read_text() if (self.folder / "first" / name).exists() else None
        return {name: text for name in files if (text := (self.theirs / name).read_text()) != first(name)}


STATE, LEDGER = "data/state/statements", "data/history/moved_products.json"


def test_a_pull_request_is_compared_with_the_main_that_it_was_merged_into(tmp_path):
    """GitHub checks out its own merge of the two, without the history. What the event says of main can be older."""
    runner = _Runner(tmp_path, {"README": "x\n"})
    theirs, ours = (functools.partial(runner.git, folder) for folder in (runner.theirs, runner.ours))
    runner.push({"README": "y\n"})
    main = theirs("rev-parse", "HEAD")
    theirs("checkout", "-q", "-b", "change", "HEAD~1"), runner.commit(runner.theirs, {"change": "1\n"})
    theirs("checkout", "-q", "--detach", "main"), theirs("merge", "-q", "--no-ff", "-m", "parent of nothing", "change")
    theirs("push", "-q", "origin", "HEAD:refs/pull/1/merge"), theirs("checkout", "-q", "main")
    shutil.rmtree(runner.ours), runner.ours.mkdir()
    ours("init", "-q"), ours("fetch", "-q", "--depth", "1", f"file://{tmp_path}/main.git", "refs/pull/1/merge"), ours("checkout", "-q", "FETCH_HEAD")
    ours("remote", "add", "origin", f"file://{tmp_path}/main.git")
    runner.run("validate.yml", "validate", "check_moved.py", **{'""': 'git cat-file -e "$2:README"'})            # its files are there
    assert (tmp_path / "called").read_text() == f"tools/check_moved.py {main}"
    runner.run("validate.yml", "validate", "check_moved.py", ends=1, **{'""': "exit 1"})


def test_a_refresh_that_main_has_overtaken_keeps_every_store_whole(tmp_path):
    """The refresh's last step. Somebody has pushed another version of a store in the meantime: its files point at each other by line number, so
    half of one and half of the other would give Acme's statement to Beta. And the run that reads Microsoft's files has pushed those."""
    vendors, microsoft, debian, crawl = "data/statements/vendors", "data/statements/microsoft", "data/statements/debian", "data/assertions/csaf"
    runner = _Runner(tmp_path, {
        **{f"{store}/{name}": text for store in (vendors, microsoft, debian) for name, text in {"products.tsv": "Acme\n", "2025.ndjson": "0\n"}.items()},
        **{f"{STATE}/{feed}.json": "{}\n" for feed in ("vendors", "microsoft", "debian")},
        **{f"{crawl}/{p}.ndjson": "old\n" for p in ("acme", "microsoft")}, **{f"data/state/csaf/{p}.json": "{}\n" for p in ("acme", "microsoft")},
        "catalog/known_answers.jsonl": "1\n", "catalog/kev_rest.yaml": "a\n", "docs/data/products.json": "[]\n", "docs/data/a.json": "1\n", "docs/data/b.json": "1\n", LEDGER: "a\nz\n"})
    theirs = {f"{vendors}/products.tsv": "Beta\nAcme\n", f"{vendors}/2026.ndjson": "1\n", f"{microsoft}/2026.ndjson": "1\n", f"{STATE}/microsoft.json": "{1}\n",
              f"{crawl}/microsoft.ndjson": "new\n", "data/state/csaf/microsoft.json": "{1}\n", "catalog/known_answers.jsonl": "2\n", "README": "x\n",
              LEDGER: "a\nmain's own\nz\n", "docs/data/products.json": "[1]\n"}      # a merge that prefers the refresh's lines would lose main's own
    runner.push({**theirs, f"{vendors}/2025.ndjson": None, "docs/data/a.json": None, "docs/data/b.json": "2\n"})
    ours = {"docs/data/a.json": "3\n", f"{debian}/products.tsv": "Acme\nGamma\n", f"{debian}/2024.ndjson": "1\n", f"{STATE}/debian.json": "{2}\n", f"{crawl}/acme.ndjson": "new\n", "data/state/csaf/acme.json": "{2}\n"}
    runner.write(runner.ours, {**ours, f"{vendors}/products.tsv": "Acme\nGamma\n", f"{vendors}/2024.ndjson": "1\n", f"{STATE}/vendors.json": "{2}\n", "catalog/known_answers.jsonl": "3\n",
                               LEDGER: "a\nthe refresh's\nz\n", "docs/data/products.json": "[2]\n", "docs/data/b.json": None})                             # what one side deletes and the other changes, git leaves to a person
    said = runner.run("refresh.yml", "refresh", "git rebase", build=f"cp docs/data/products.json {tmp_path}/replaced")
    assert (tmp_path / "replaced").read_text() == "[1]\n"                             # the build finds the addresses that main's list has and its own doesn't
    assert runner.main() == {**theirs, **ours}                                        # theirs as it was, and of ours what nobody else has touched
    assert runner.git(runner.theirs, "ls-files", vendors, "docs").split() == [f"{vendors}/2026.ndjson", f"{vendors}/products.tsv", "docs/data/a.json", "docs/data/products.json"]
    assert said.count("keeping that one") == 5                                        # both of Microsoft's, vendors, the known answers and the moved addresses
    assert (tmp_path / "called").read_text().split("\n") == ["-m xenolith audit", "-m xenolith community", "-m xenolith build", ""]


def test_a_refresh_puts_yesterdays_statements_back_when_they_contradict_the_known_answers(tmp_path):
    """All but the marks of the sources that the same night held back: the next one would forget why."""
    stored = {"data/statements/vendors/products.tsv": "Acme\n", "data/statements/vendors/2025.ndjson": "0\n", f"{STATE}/vendors.json": "{}\n", "data/assertions/csaf/acme.ndjson": "0\n",
              "data/state/csaf/acme.json": "{}\n", "data/cves/2026.tsv": "0\n"}
    read = {**dict.fromkeys(stored, "1\n"), "data/statements/vendors/2025.ndjson": None, "data/statements/vendors/2026.ndjson": "1\n", f"{STATE}/beta.json": "{}\n",
            "data/assertions/csaf/beta.ndjson": "1\n", "data/state/csaf/beta.json": "{}\n"}
    mark = {"held": {"since": "2026-12-25", "why": "12 of 12"}}
    held = {f"{STATE}/gamma.json": json.dumps(mark, indent=1), "data/state/csaf/gamma.json": json.dumps(mark, separators=(",", ":"))}
    stored, read = {**stored, **dict.fromkeys(held, "{}\n")}, {**read, **held}
    runner = _Runner(tmp_path, stored)
    runner.write(runner.ours, read)
    changes = lambda: runner.git(runner.ours, "status", "--porcelain", "-uall").splitlines()
    runner.run("refresh.yml", "refresh", "audit --follow")
    assert len(changes()) == len(read) and not (tmp_path / "output").exists()
    assert "somebody had checked" in runner.run("refresh.yml", "refresh", "audit --follow", audit="exit 1")
    assert changes() == [" M data/cves/2026.tsv", *(f" M {name}" for name in sorted(held))] and (tmp_path / "output").read_text() == "held=true\n"
    assert {name: (runner.ours / name).read_text() for name in held} == held


@pytest.mark.parametrize("file, job, only", [("refresh.yml", "refresh", ["", ""]), ("microsoft.yml", "read", ["--only Microsoft --no-discover ", "--only microsoft "])])
def test_both_nightly_runs_read_again_what_their_steps_have_read_differently(file, job, only, tmp_path):
    """Before the audit, which would hold back what is read every night from then on: the file has the date it had, so neither step asks for it."""
    names = [str(s.get("run")) for s in jobs(file)[job]["steps"]]
    at = lambda text: next(n for n, run in enumerate(names) if text in run)
    assert at("xenolith statements") < at("xenolith csaf") < at("audit --again") < at("audit --follow")        # what the first doesn't believe, the second leaves alone
    runner, note = _Runner(tmp_path, {"README": "x\n"}), tmp_path / "again"
    called = lambda: [line.removeprefix("-m xenolith ") for line in (tmp_path / "called").read_text().splitlines()]
    runner.run(file, job, "audit --again", audit=f"touch {note}")
    runner.run(file, job, "audit --again", audit="exit 1")                            # the audit after it says so
    assert called() == [f"audit --again {note}"] * 2
    runner.run(file, job, "audit --again", audit=f"echo {FILE} > {note}", csaf="exit 1", statements="exit 1")
    minutes = {"refresh.yml": 5, "microsoft.yml": 7}[file]
    assert called()[3:] == [f"{command} {one}--again {note} --minutes {minutes}" for command, one in zip(("csaf", "statements"), only)]


APART = {f"data/{part}": "0\n" for part in ("assertions/csaf/microsoft.ndjson", "statements/microsoft/2025.ndjson", "statements/azurelinux/2025.ndjson")}
APART |= {f"data/state/{part}.json": "{}\n" for part in ("csaf/microsoft", "statements/microsoft", "statements/azurelinux")}
READ = {"data/assertions/csaf/microsoft.ndjson": "1\n", "data/state/csaf/microsoft.json": "{1}\n", f"{STATE}/microsoft.json": "{1}\n", "data/statements/microsoft/2026.ndjson": "1\n",
        "data/statements/azurelinux/2026.ndjson": "1\n", f"{STATE}/azurelinux.json": "{1}\n"}


@pytest.fixture
def microsoft(tmp_path):
    """The run that reads Microsoft's files, at its step that saves them: one file of a store is gone and others are new."""
    runner = _Runner(tmp_path, {**APART, "data/statements/vendors/2025.ndjson": "0\n", "catalog/known_answers.jsonl": "1\n"})
    runner.write(runner.ours, {**READ, "data/statements/microsoft/2025.ndjson": None})
    runner.save = lambda **more: runner.run("microsoft.yml", "read", "git push", **more)
    return runner


def test_microsofts_files_are_laid_over_main_as_it_is_by_then(microsoft):
    others = {"data/statements/vendors/2025.ndjson": "1\n", "README": "x\n"}
    microsoft.push(others)
    microsoft.save(audit="echo 2 > catalog/known_answers.jsonl")
    assert microsoft.main() == {**READ, **others, "catalog/known_answers.jsonl": "2\n"}                     # and what the audit noted
    assert microsoft.git(microsoft.theirs, "ls-files", "data/statements/microsoft").split() == ["data/statements/microsoft/2026.ndjson"]
    assert (microsoft.folder / "called").read_text() == "-m xenolith audit --follow\n" and not (microsoft.folder / "output").exists()
    assert "No data changes" in microsoft.save()


def test_a_store_of_microsofts_that_somebody_else_changed_stays_theirs(microsoft):
    theirs = {"data/statements/azurelinux/2024.ndjson": "2\n", f"{STATE}/azurelinux.json": "{2}\n"}
    microsoft.push(theirs)
    assert "main has another version of data/statements/azurelinux" in microsoft.save()
    assert microsoft.main() == {**{name: text for name, text in READ.items() if "azurelinux" not in name}, **theirs}


def test_microsofts_files_are_not_saved_while_they_contradict_the_known_answers(microsoft):
    assert "somebody had checked" in microsoft.save(audit="exit 1")
    assert not microsoft.main() and (microsoft.folder / "output").read_text() == "held=true\n"
    held = dict.fromkeys((f"{STATE}/azurelinux.json", f"{STATE}/microsoft.json", "data/state/csaf/microsoft.json"), '{"held": {"since": "2026-12-25", "why": "60 of 99"}}\n')
    microsoft.write(microsoft.ours, {**READ, **held})                                 # but for the marks of news that wasn't believed
    assert "somebody had checked" in microsoft.save(audit="exit 1") and microsoft.main() == held


MICROSOFT = ["watchlist", "microsoft", "azurelinux"]                                  # whose news somebody can take in, as the run's form calls them


def test_somebody_who_has_looked_at_one_of_microsofts_sources_lets_its_news_in(tmp_path, monkeypatch):
    """And not that of the other two, which would come in unseen."""
    job, runner = jobs("microsoft.yml")["read"], _Runner(tmp_path, {"README": "x\n"})
    form = yaml.safe_load((ROOT / ".github/workflows/microsoft.yml").read_text())[True]["workflow_dispatch"]["inputs"]["accept"]
    assert job["env"]["ACCEPT"] == "${{ inputs.accept }}" and form["type"] == "choice" and form["options"] == [form["default"], *MICROSOFT]
    both, crawl = "statements --only microsoft --only azurelinux --minutes 240", "csaf --only Microsoft --no-discover --minutes 55"
    alone = lambda feed: [f"statements --only {feed} --minutes 240 --accept", crawl]
    for chosen, called in (("", [both, crawl]), ("nothing", [both, crawl]), ("watchlist", [both, f"{crawl} --accept"]), *((feed, alone(feed)) for feed in MICROSOFT[1:])):
        (tmp_path / "called").unlink(missing_ok=True)
        monkeypatch.setenv("ACCEPT", chosen)                                          # empty when nobody has started it
        runner.run("microsoft.yml", "read", "--minutes 240"), runner.run("microsoft.yml", "read", "--minutes 55")
        assert [line.removeprefix("-m xenolith ") for line in (tmp_path / "called").read_text().splitlines()] == called
    for minutes, command in (("240", "statements"), ("55", "csaf")):                  # one that could not be read ends the step, and the run, red
        runner.run("microsoft.yml", "read", f"--minutes {minutes}", ends=1, **{command: "exit 1"})


def test_news_is_taken_in_for_the_source_that_somebody_has_looked_at(monkeypatch, capsys):
    asked = []
    for command, crawl in (("csaf", "xenolith.sources.csaf.crawl"), ("statements", "xenolith.statements.feeds.run")):
        monkeypatch.setattr(crawl, lambda *_, **more: asked.append((more["full"], more["accept"])) or [])
        for more in ([], ["--only", "vendors"][:2 * (command == "statements")]):
            assert main([command, "--accept", *more]) == 2 and "--accept needs --only" in capsys.readouterr().out and not asked
        for more, passed in (([], (False, False)), (["--full"], (True, False)), (["--accept"], (False, True))):
            main([command, "--only", "redhat", *more])
            assert asked.pop() == passed


def test_microsofts_files_are_saved_although_main_moves_in_that_moment(microsoft):
    push = f"cd {microsoft.theirs} && [ ! -e README ] && echo x > README && git add README && git -c user.name=t -c user.email=t@example.com commit -qm x && git push -q || true"
    assert "main moved meanwhile (attempt 1)" in microsoft.save(audit=push)
    assert microsoft.main() == {**READ, "README": "x\n"}


def test_microsofts_files_are_saved_although_github_does_not_answer_at_once(microsoft):
    (main_, away) = (microsoft.folder / name for name in ("main.git", "away.git"))
    main_.rename(away)
    assert "GitHub did not answer (attempt 1)" in microsoft.save(sleep=f"mv {away} {main_}")
    assert microsoft.main() == READ


def test_a_night_of_microsofts_that_cannot_be_saved_ends_red(microsoft):
    push = f"cd {microsoft.theirs} && echo x >> README && git add README && git -c user.name=t -c user.email=t@example.com commit -qm x && git push -q"
    assert "could not be saved" in microsoft.save(audit=push, ends=1)
    assert microsoft.main() == {"README": "x\n" * 3}


def test_microsofts_files_are_saved_on_main_whatever_branch_the_run_was_started_on(microsoft):
    microsoft.git(microsoft.ours, "checkout", "-q", "-b", "other")
    microsoft.save()
    assert microsoft.main() == READ and jobs("microsoft.yml")["read"]["steps"][0]["with"] == {"ref": "main"}


@pytest.mark.parametrize("file, job, group", [("refresh.yml", "refresh", "census"), ("microsoft.yml", "read", "microsoft")])
def test_a_nightly_run_starts_by_itself_may_push_and_is_never_cut_short_by_the_next(file, job, group):
    workflow = yaml.safe_load((ROOT / ".github/workflows" / file).read_text())
    ((when, runs),) = [(k, v) for k, v in workflow.items() if k is True]              # YAML 1.1 reads `on` as true
    assert len(runs["schedule"]) == 1 and re.fullmatch(r"\d+ \d+ \* \* \*", runs["schedule"][0]["cron"]) and "workflow_dispatch" in runs
    assert workflow["concurrency"] == {"group": group, "cancel-in-progress": False}
    assert workflow["permissions"] == {"contents": "read"} and workflow["jobs"][job]["permissions"] == {"contents": "write"}


def test_what_is_read_apart_has_a_run_that_reads_and_saves_all_of_it():
    named = lambda file, entry: [e for e in yaml.safe_load((ROOT / "catalog" / file).read_text())[entry] if e.get("apart")]
    job = jobs("microsoft.yml")["read"]
    steps = {s["id"]: s["run"] for s in job["steps"] if s.get("id")}
    feeds_, providers = [f["id"] for f in named("statement_feeds.yaml", "feeds")], [p["name"] for p in named("csaf_providers.yaml", "providers")]
    assert re.findall(r"--only (\w+)", steps["statements"]) == feeds_ == MICROSOFT[1:] and re.findall(r"--only (\S+)", steps["csaf"]) == providers
    for store in [f"data/statements/{f} {STATE}/{f}.json" for f in feeds_] + [f"data/assertions/csaf/{slug(p)}.ndjson data/state/csaf/{slug(p)}.json" for p in providers]:
        assert f'"{store}"' in steps["commit"]
    # What one step has read has to be saved whatever becomes of the others, and before GitHub ends the job.
    limits = {s["id"]: s["timeout-minutes"] for s in job["steps"] if s.get("continue-on-error")}
    assert [*limits] == ["statements", "csaf", "again"] and sum(limits.values()) + 15 <= job["timeout-minutes"] < 360
    minutes = {name: [int(m) for m in re.findall(r"--minutes (\d+)", steps[name])] for name in limits}
    assert minutes["statements"] == [240, 240] and minutes["statements"].pop()        # one of the two: for a source that somebody has looked at, or for both
    assert all(limit - 10 <= sum(minutes[name]) <= limit - 5 for name, limit in limits.items())
    held, unread = job["steps"][-2:]
    assert held["if"] == " || ".join(f"steps.{name}.outputs.held" for name in steps)
    assert set(unread["if"].split(" || ")) == {f"steps.{name}{said}" for name in ("csaf", "statements") for said in (".outputs.unread", ".outcome == 'failure'")}
    assert all(step["run"].rstrip().endswith("exit 1") for step in (held, unread))
