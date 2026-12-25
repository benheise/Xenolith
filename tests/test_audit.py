"""The checks that keep the statements right: known answers, two readings, the second reader's doubts, and a hold on sources that change too much at once."""

import json
from collections import defaultdict
from pathlib import Path

import pytest
import yaml

from test_statements import QUIET, ROOT, _csaf, _product, _providers, _run, _status, _vendor, web  # noqa: F401 - web is a fixture
from xenolith import audit, catalog
from xenolith.model import write_ndjson
from xenolith.sources import csaf
from xenolith.statements import drift, feeds
from xenolith.statements.store import Store

FILE, OTHER, CVE = "https://acme.example/csaf/a-1.json", "https://acme.example/csaf/a-2.json", "CVE-2026-1001"
GATEWAY = ("Acme", "Gateway")


def _census(folder: Path, letter: str = "f", release: str = "r1", detail: str = "fixed in 2.0", disputed=()) -> audit.Census:
    """A census with one advisory that says `letter` of Acme's Gateway, and an operating system's feed with a file per CVE."""
    vendors, linux = Store(folder / "statements/vendors"), Store(folder / "statements/linux")
    if letter:
        vendors.put_document(FILE, release, "2026-12-20", "A-1", "Acme", "https://acme.example/a-1", [(CVE, {(letter, detail): {GATEWAY}})], disputed)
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
    linux = {**_answer("not affected"), "feed": "linux", "release": "2026-12-21", "products": {"Lin": ["Linux 9"]}}
    del linux["file"]
    assert audit.compare([linux], _census(tmp_path / "c")) == (1, [])


def test_a_release_that_a_person_corrected_is_the_same_release(tmp_path):
    assert audit.compare([_answer()], _census(tmp_path, release="r1 corrected: 1f3a"))[0] == 1
    assert audit.compare([_answer("affected")], _census(tmp_path, release="r1 corrected: 1f3a"))[1][0].same


def test_an_answer_follows_its_advisory_while_it_says_the_same(tmp_path):
    known = [_answer(), _answer("affected", products={"Acme": ["Router"]})]
    assert audit.follow(known, _census(tmp_path, release="r2")) == 1
    assert [a["release"] for a in known] == ["r2", "r1"]


def test_the_list_says_what_is_wrong_with_it():
    assert audit.problems([_answer(), _answer("affected, not affected in part", products={"Acme": ["Router"]}, was="fixed")]) == []
    for bad, why in ((_answer("repaired"), "'repaired'"), (_answer(quote="x" * 300), "longer"), (_answer(quote=""), "needs"), (_answer(proof="y"), "needs"),
                     (_answer(cves=["CVE-2026-9", CVE]), "line 1 too")):
        assert why in audit.problems([_answer(), {**bad, "cves": bad["cves"]} if "too" in why else {**bad, "cves": ["CVE-2026-9"]}])[0]


def test_the_repositorys_own_list_is_in_order(tmp_path):
    path = ROOT / "catalog/known_answers.jsonl"
    known = audit.load(path)
    assert len(known) > 1000 and audit.problems(known) == []
    audit.save(tmp_path / "again.jsonl", known)
    assert (tmp_path / "again.jsonl").read_text() == path.read_text()


# ---------------------------------------------------------------- two readings

def test_two_readings_of_one_version_have_to_agree(tmp_path):
    census = _census(tmp_path)

    def differ(status: str, release: str = "r1", product: str = "Gateway") -> list[str]:
        write_ndjson(tmp_path / "assertions/csaf/acme.ndjson", [{"source_url": FILE, "supplier": "Acme", "product": product, "cves": {CVE: status}, "component": "x", "product_key": "k"}])
        (tmp_path / "state/csaf").mkdir(parents=True, exist_ok=True)
        (tmp_path / "state/csaf/acme.json").write_text(json.dumps({FILE: {"r": release}}))
        return audit.disagreements(census)[1]
    assert differ("fixed") == [] and differ("fixed", product="Acme Gateway") == []
    assert 'watchlist says "affected"' in differ("affected")[0]
    assert 'feed says "nothing"' in differ("fixed", product="Router")[0]
    assert differ("affected", "r2") == []                                             # one of the two has read a newer version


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
    assert audit.disputes(census, [_answer()]) == [] and audit.disputes(census, [_answer(release="r0")])     # an older version doesn't settle it
    web[FILE] = _doc("Version 2.0 is out.")
    _run(tmp_path, [_providers(tmp_path, monkeypatch, {"Acme": [(FILE, "r2")]})])
    assert held() == {} and not (tmp_path / "statements/vendors/disputed.jsonl").exists()


def test_a_file_that_the_second_reader_cannot_read_is_one_for_a_person(monkeypatch):
    monkeypatch.setattr(feeds.second, "doubts", lambda doc: 1 / 0)
    *_, records, disputed = feeds.read_advisory({"name": "Acme"}, FILE, "r1", _doc(""))
    assert records and "could not read this file: ZeroDivisionError" in disputed[0][3]


# ---------------------------------------------------------------- too much news at once

def test_what_counts_as_another_answer():
    assert drift.turned({1: "f"}, {1: "a"}) and drift.turned({1: "a"}, {1: "n"}) and drift.turned({1: "a"}, {1: "af"})
    assert not drift.turned({1: "a", 2: "f"}, {1: "wlp", 3: "n"})                     # still open, one gone, one new
    assert drift.turned({1: {"fixed"}}, {1: {"workaround"}}) and not drift.turned({1: {"affected"}}, {1: {"workaround"}})
    assert [drift.too_many(n, 100) for n in (10, 11)] == [False, True] and [drift.too_many(n, 1000) for n in (50, 51)] == [False, True]


def test_a_vendor_that_turns_many_answers_around_waits_for_someone_to_look(tmp_path, web, monkeypatch):  # noqa: F811
    tree = _vendor("Acme", _product("Gateway", ("<2.0", "g"), ("2.0", "h")))
    urls = {v: [f"https://{v}/{n}.json" for n in range(12)] for v in "ab"}

    def read(release: str, fixed: dict[str, int], **more) -> dict[str, int]:
        web.update({u: _csaf(tree, [_status(known_affected=["g"], fixed=["h"] if n < fixed[v] else [])]) for v in "ab" for n, u in enumerate(urls[v])})
        (result,) = _run(tmp_path, [_providers(tmp_path, monkeypatch, {v: [(u, release) for u in urls[v]] for v in "ab"})], **more)
        assert "error" not in result
        census = audit.Census(tmp_path)
        return {v: sum(census.says(u, CVE)[GATEWAY] == {"f"} for u in urls[v]) for v in "ab"}
    assert read("r1", {"a": 0, "b": 0}) == {"a": 0, "b": 0}
    assert read("r2", {"a": 11, "b": 10}) == {"a": 0, "b": 10}                        # 11 of 12 are too many
    assert read("r2", {"a": 11, "b": 10}) == {"a": 0, "b": 10}                        # and stay so on the next day
    assert read("r2", {"a": 11, "b": 10}, full=True) == {"a": 11, "b": 10}


def test_a_feed_that_turns_many_cves_around_waits_too(tmp_path, web):  # noqa: F811
    feed = {"id": "debian", "name": "Debian", "kind": "snapshot", "reader": "debian", "base": "https://example.com/json"}
    entry = lambda fixed: {"openssl": {f"CVE-2026-{1000 + n}": {"releases": {"bookworm": {"status": "resolved", "fixed_version": "3.1"} if n < fixed else {"status": "open"}}} for n in range(40)}}
    for fixed, error, more in ((0, False, {}), (10, False, {}), (30, True, {}), (30, False, {"full": True})):
        web[feed["base"]] = entry(fixed)
        (result,) = _run(tmp_path, [feed], **more)
        assert ("another answer" in result.get("error", "")) == error


def test_the_watchlists_crawl_waits_too_unless_the_parser_is_new(tmp_path, monkeypatch):
    urls, web_ = [f"https://acme.example/csaf/{n}.json" for n in range(12)], {}
    doc = lambda fixed: {**_csaf(_vendor("Acme", _product("Gateway", ("<2.0", "g"), ("2.0", "h"))), []), "vulnerabilities": [
        {"cve": "CVE-2026-111497", "product_status": {"known_affected": ["g"], "fixed": ["h"] if fixed else []}}]}
    monkeypatch.setattr(csaf.fetch, "get_json", lambda url, **_: web_.get(url, {}))

    def crawl(release: str, fixed: bool) -> dict:
        web_.update({u: doc(fixed) for u in urls})
        monkeypatch.setattr(csaf, "list_documents", lambda meta, unread=None, log=None: [(u, release) for u in urls])
        csaf.crawl_provider({"name": "Acme", "metadata": "https://acme.example/meta.json"}, catalog=catalog.load(), data_dir=tmp_path, log=lambda *_: None)
        return {s for line in (tmp_path / "assertions/csaf/acme.ndjson").read_text().splitlines() for s in json.loads(line)["cves"].values()}
    assert crawl("1", False) == {"affected"}
    with pytest.raises(csaf.fetch.FetchError, match="12 of 12 advisories"):
        crawl("2", True)
    monkeypatch.setattr(csaf, "PARSER_VERSION", csaf.PARSER_VERSION + 1)
    assert crawl("2", True) == {"fixed"}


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


# ---------------------------------------------------------------- the published site

def _site(folder: Path, letter: str, status: str = "", built: str = "2026-12-25T01:00:00Z") -> str:
    pages = {"meta.json": {"built": built, "components": [{"id": "x", "incidents": [{"cves": [CVE] if status else []}]}]},
             "cve/2026/10.json": {"p": [["Acme", "Gateway", "acme/gateway"]], "d": [["Acme", "A-1", FILE, 0]], "c": {"1001": {"s": [[0, "", [[letter, "0", "", 0]]]] if letter else []}}},
             "components/x.json": [{"u": FILE, "k": "acme/gateway", "c": {CVE: status}}]}
    for name, body in pages.items():
        (folder / "data" / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / "data" / name).write_text(json.dumps(body))
    return str(folder)


def test_a_page_that_says_something_else_is_found(tmp_path):
    shows = lambda *page: audit.published([_answer()], audit.reader(_site(tmp_path / "-".join(page), *page)))
    assert shows("f") == (1, []) and shows("f", "fixed") == (1, [])
    assert "its page says \"affected\"" in shows("a", "fixed")[1][0]
    assert "the watchlist shows \"workaround\"" in shows("f", "workaround")[1][0]
    assert shows("") == (0, [])                                                       # left out for the vendor's own word: no contradiction


def test_the_site_is_asked_until_it_shows_the_new_build(monkeypatch):
    answers, waited = iter(["2026-12-24", "2026-12-24", "2026-12-25"]), []
    monkeypatch.setattr(audit.fetch, "get_json", lambda url, **_: {"built": next(answers)})
    monkeypatch.setattr(audit.time, "sleep", waited.append)
    assert audit.wait_for("https://x.example/", "2026-12-25") and waited == [15, 15]
    monkeypatch.setattr(audit.fetch, "get_json", lambda url, **_: {"built": "2026-12-24"})
    assert not audit.wait_for("https://x.example/", "2026-12-25", minutes=0, **QUIET)


def test_what_a_change_turned_around_is_listed(tmp_path):
    before, now = _census(tmp_path / "a"), _census(tmp_path / "b", "w", detail="")
    assert audit.turned(before, now) == {("fixed", "workaround"): [f"{FILE} {CVE} Acme Gateway"]}
    assert audit.turned(before, _census(tmp_path / "c", "w", "r2")) == {}             # the vendor's news, not ours


# ---------------------------------------------------------------- where the checks run

def test_nothing_is_merged_kept_or_published_before_the_checks():
    steps = lambda file, job: [str(s.get("run") or s.get("uses")) for s in yaml.safe_load((ROOT / ".github/workflows" / file).read_text())["jobs"][job]["steps"]]
    at = lambda found, text: next(n for n, s in enumerate(found) if text in s)
    assert any("xenolith audit\n" in s + "\n" for s in steps("validate.yml", "validate")) and at(steps("validate.yml", "validate"), "audit --site docs")
    assert any("xenolith audit\n" in s + "\n" for s in steps("refresh.yml", "test"))
    refresh, publish = steps("refresh.yml", "refresh"), steps("refresh.yml", "publish")
    assert at(refresh, "xenolith statements") < at(refresh, "audit --follow") < at(refresh, "xenolith build") < at(refresh, "git commit")
    assert at(publish, "xenolith build") < at(publish, "audit --site docs") < at(publish, "upload-pages-artifact") < at(publish, "deploy-pages") < at(publish, "page_url")
