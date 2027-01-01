"""The Transparency Exchange API client (xenolith/sources/tea.py), against made-up servers."""

import gzip
import hashlib
import http.server
import json
import sys
import threading
import urllib.parse
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from xenolith import fetch  # noqa: E402
from xenolith.sources import notices, tea  # noqa: E402

CDX, SPDX = tea.CYCLONEDX, tea.SPDX
BASE = "https://api.acme.com/tea/v1.0.0"


def uid(n: int) -> str:
    return f"00000000-0000-4000-8000-{n:012d}"


def bom(*components) -> bytes:
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "name": n, "version": v, "purl": f"pkg:npm/{n}@{v}"} for n, v in components]}).encode()


def artifact(n: int, body: bytes, name="sbom", media=CDX, kind="BOM", url=None, **checksum) -> dict:
    sums = checksum.get("checksums", [{"algType": "SHA-256", "algValue": hashlib.sha256(body).hexdigest()}])
    return {"uuid": uid(n), "version": 1, "name": name, "type": kind, "createdDate": "2026-01-01T00:00:00Z",
            "formats": [{"mediaType": media, "checksums": sums, **({"url": url} if url else {})}]}


def download(n: int, media=CDX) -> str:
    return f"{BASE}/artifact/{uid(n)}/1/download?mediaType={urllib.parse.quote(media, safe='')}"


@pytest.fixture
def net(monkeypatch):
    """Addresses and what they answer; an exception is raised. `asked` lists what was asked."""
    class Net(dict):
        asked: list = []
    pages = Net({"https://acme.com/.well-known/tea": {"schemaVersion": 1, "endpoints": [{"url": "https://api.acme.com/tea", "versions": ["1.0.0"]}]}})
    pages.asked = []

    def get(url, accept="", limit=0):
        tea.public(url)
        pages.asked.append(url)
        answer = pages.get(url, fetch.FetchError(f"{url}: 404"))
        if isinstance(answer, Exception):
            raise answer
        return answer if isinstance(answer, bytes) else json.dumps(answer).encode()
    monkeypatch.setattr(tea, "_get", get)
    return pages


def release(n: int, version: str, **more) -> dict:
    return {"uuid": uid(n), "version": version, "product": uid(1), "createdDate": "2026-01-01T00:00:00Z", "components": [], **more}


def quiet(line):
    pass


def test_the_server_with_the_newest_version_and_the_highest_priority_comes_first():
    servers = [{"url": "https://a.com", "versions": ["0.4.0"], "priority": 1}, {"url": "https://b.com", "versions": ["1.0.0"], "priority": 0.5},
               {"url": "https://c.com/", "versions": ["0.4.0", "1.0.0+build.5"]}, {"url": "https://d.com", "versions": ["2.0.0", "1.0.0-beta.1"]}, "odd"]
    assert tea._bases(servers, "url") == ["https://c.com/v1.0.0+build.5", "https://b.com/v1.0.0"]
    assert tea._bases(None, "url") == []


@pytest.mark.parametrize("url", ["http://acme.com/a", "https://127.0.0.1/a", "https://[::1]/a", "https://localhost/a", "https://db.internal/a",
                                 "https://u:p@acme.com/a", "https://2130706433/a", "https://10.0.0.0x1/a", "https://127.0.0.%31/a", "https://acme.com%2e/a", "https://acme.com\n::error::x/a", "file:///etc/passwd", "https://acme.com/a\nb", "", None])
def test_only_https_on_a_public_host_name_is_followed(url):
    with pytest.raises(fetch.FetchError):
        tea.public(url)


def test_discovery_of_the_newest_release_lines(net):
    net[f"{BASE}/products?pageSize=100"] = {"hasNext": True, "nextPageToken": "a+b", "results": [{"uuid": uid(1), "name": "Gate"}]}
    net[f"{BASE}/products?pageSize=100&pageToken=a%2Bb"] = {"hasNext": False, "results": [{"uuid": uid(2), "name": "Other"}, {"uuid": uid(3), "name": "Twin"}, {"uuid": uid(4), "name": "Twin"}]}
    net[f"{BASE}/product/{uid(1)}/releases?pageSize=100"] = {"hasNext": False, "results": [
        release(11, "v1.9.1"), release(12, "v2.0.1"), release(13, "v1.9.10"), release(14, "v2.1.0-rc1", preRelease=True), release(15, "v2.0.0"),
        release(16, "v2.2.0-nightly"), release(17, "2.3.0-SNAPSHOT"), release(18, "main"), release(19, "2.4\n::error::x"), release(20, "9" * 99), release(21, "Release v0.9"),
        {**release(22, "2.0.1"), "createdDate": "2025-01-01T00:00:00Z"}]}
    said = []
    docs = tea.discover({"type": "tea", "supplier": "Acme", "domain": "acme.com", "latest": 2, "products": {"Gate": "Acme Gate", "Gone": "Gone", "Twin": "Twin"}}, log=said.append)
    assert [(d["product"], d["version"], d["url"]) for d in docs] == [("Acme Gate", "2.0.1", f"{BASE}/productRelease/{uid(12)}"), ("Acme Gate", "1.9.10", f"{BASE}/productRelease/{uid(13)}")]
    assert any("3 releases whose version can't be compared" in s for s in said) and not any("\n" in s for s in said)
    assert any("no product has" in s and "Gone" in s for s in said) and any("several products have" in s for s in said)


def test_pages_that_go_round_in_a_circle_end(net):
    net[f"{BASE}/products?pageSize=100"] = net[f"{BASE}/products?pageSize=100&pageToken=x"] = {"hasNext": True, "nextPageToken": "x", "results": []}
    with pytest.raises(fetch.FetchError, match="more pages"):
        tea.products(BASE)


def test_a_tei_is_looked_up_at_the_next_server_when_one_is_down(net):
    tei = f"tei://acme.com/uuid/{uid(12)}"
    asks = f"/discovery?tei={urllib.parse.quote(tei, safe='')}"
    net["https://acme.com/.well-known/tea"]["endpoints"].insert(0, {"url": "https://down.acme.com", "versions": ["1.0.0"], "priority": 1})
    net[BASE + asks] = [{"productReleaseUuid": uid(12), "servers": [{"rootUrl": "https://data.acme.com", "versions": ["1.0.0"]}]}]
    net[f"https://data.acme.com/v1.0.0/productRelease/{uid(12)}"] = release(12, "2.0")
    assert tea.resolve(tei) == [f"https://data.acme.com/v1.0.0/productRelease/{uid(12)}"]
    net["https://down.acme.com/v1.0.0" + asks] = tea.Settled("unknown")           # it answered: nobody else is asked
    net.asked.clear()
    with pytest.raises(tea.Settled):
        tea.resolve(tei)
    assert BASE + asks not in net.asked
    for bad in ("tei://acme.com/uuid", "tei:acme.com:uuid:1", "https://acme.com/uuid/1", "tei://acme.com:8443/uuid/1"):
        with pytest.raises(fetch.FetchError, match="not a TEI"):
            tea.resolve(bad)


def test_boms_of_a_release(net):
    one, two, other = bom(("lodash", "4.17.15")), bom(("axios", "1.0.0")), b"{}"
    net[download(21)], net["https://files.acme.com/two.json"] = one, two
    net[f"{BASE}/productRelease/{uid(12)}"] = release(12, "2.0", latestCollection={"artifacts": [
        artifact(21, one, "server"), artifact(22, two, "web", url="https://files.acme.com/two.json"), artifact(23, other, "server", SPDX),
        artifact(24, other, "vex", kind="VULNERABILITIES"), artifact(25, other, "server", "application/vnd.cyclonedx+xml")]})
    url = f"{BASE}/productRelease/{uid(12)}"
    assert [(b.name, b.body) for b in tea.boms(url, log=quiet)] == [("server", one), ("web", two)]       # the SPDX edition of "server" isn't read as well
    assert [b.name for b in tea.boms(url, "^web$", log=quiet)] == ["web"]
    with pytest.raises(fetch.FetchError, match="has no BOM"):
        tea.boms(url, "^none$", log=quiet)
    with pytest.raises(fetch.FetchError, match="another release"):
        net[f"{BASE}/productRelease/{uid(13)}"] = net[url]
        tea.boms(f"{BASE}/productRelease/{uid(13)}", log=quiet)
    net[download(21)] = one + b" "
    with pytest.raises(fetch.FetchError, match="SHA-256 differs"):
        tea.boms(url, log=quiet)


def test_checksums():
    body = b"x"
    for name, how in tea.HASHES.items():
        digest = hashlib.new(how, body) if isinstance(how, str) else hashlib.blake2b(body, digest_size=how[1])
        assert tea._verify(body, [{"algType": name, "algValue": digest.hexdigest()}], "u")
    assert not tea._verify(body, [{"algType": "BLAKE3", "algValue": "00"}], "u") and not tea._verify(body, None, "u")


def test_a_list_with_a_hole_in_it_is_not_read(net):
    one, two = bom(("lodash", "4.17.15")), bom(("axios", "1.0.0"))
    net[download(21)], net[download(22)], net["https://files.acme.com/two.json"] = one, two, two
    url = f"{BASE}/productRelease/{uid(12)}"
    for odd, why in ((artifact(22, two, "web", "application/vnd.cyclonedx+xml"), "isn't there in"),
                     (artifact(22, two, "web", url="https://files.acme.com/two.json", checksums=[{"algType": "BLAKE3", "algValue": "00"}]), "no checksum"),
                     ({**artifact(22, two, "web"), "distributionIds": [uid(51)]}, "different distributions")):
        here = {"distributionIds": [uid(50)]} if "distributionIds" in odd else {}
        net[url] = release(12, "2.0", latestCollection={"artifacts": [{**artifact(21, one, "server"), **here}, odd]})
        with pytest.raises(fetch.FetchError, match=why):
            tea.boms(url, log=quiet)
        assert [b.name for b in tea.boms(url, "server", log=quiet)] == ["server"]
    for twins in ([artifact(21, one), artifact(22, two)], [artifact(21, one), {**artifact(22, two, media=SPDX), "distributionIds": [uid(50)]}],
                  [artifact(21, one), artifact(22, two), artifact(23, two, media="application/vnd.cyclonedx+xml")]):
        net[url] = release(12, "2.0", latestCollection={"artifacts": twins})            # one name isn't always one BOM
        try:
            assert [b.body for b in tea.boms(url, log=quiet)] == [one, two]
        except fetch.FetchError:
            pass
    both = artifact(21, one, "server")
    both["formats"].insert(0, {"mediaType": SPDX, "checksums": []})
    net[url] = release(12, "2.0", latestCollection={"artifacts": [both]})
    assert tea.boms(url, log=quiet)[0].url == download(21)              # CycloneDX before SPDX


def test_one_answer_cant_make_the_client_ask_without_end(net, monkeypatch):
    tei = f"tei://acme.com/uuid/{uid(12)}"
    net[f"{BASE}/discovery?tei={urllib.parse.quote(tei, safe='')}"] = [{"productReleaseUuid": uid(n), "servers": []} for n in range(500)]
    with pytest.raises(fetch.FetchError):
        tea.resolve(tei)
    assert len(net.asked) == 2
    net["https://acme.com/.well-known/tea"]["endpoints"] = [{"url": f"https://s{n}.acme.com", "versions": ["1.0.0"]} for n in range(50)]
    net.asked.clear()
    with pytest.raises(fetch.FetchError):
        tea.resolve(tei)
    assert len(net.asked) == tea.MAX_TRIES
    net["https://s0.acme.com/v1.0.0/products?pageSize=100"] = fetch.Busy("429")
    net.asked.clear()
    with pytest.raises(fetch.Busy):
        tea.discover({"supplier": "Acme", "domain": "acme.com", "products": {"Gate": "Gate"}}, log=quiet)
    assert len(net.asked) == 2
    net[f"{BASE}/product/{uid(1)}/releases?pageSize=100"] = {"hasNext": False, "results": [{}] * 100}
    monkeypatch.setattr(tea, "MAX_PARTS", 1)
    net[f"{BASE}/productRelease/{uid(12)}"] = release(12, "2", latestCollection={"artifacts": [artifact(n, b"{}", f"b{n}") for n in (21, 22)]})
    with pytest.raises(fetch.FetchError, match="more than 1 BOMs"):
        tea.boms(f"{BASE}/productRelease/{uid(12)}", log=quiet)


def test_oddly_typed_answers_are_fetch_errors(net):
    for odd in ({"endpoints": [{"url": "https://a.com", "versions": 5}]}, {"endpoints": 1}, [], "x", b"[" * 100000, b"\xff"):
        net["https://acme.com/.well-known/tea"] = odd
        with pytest.raises(fetch.FetchError):
            tea.well_known("acme.com")


def test_a_release_without_a_bom_is_the_sum_of_its_components(net):
    a, b = bom(("lodash", "4.17.15")), bom(("axios", "1.0.0"))
    net[download(21)], net[download(22)] = a, b
    net[f"{BASE}/productRelease/{uid(12)}"] = release(12, "2.0", latestCollection={"artifacts": []}, components=[
        {"uuid": uid(31), "release": uid(41)}, {"uuid": uid(32), "release": uid(42)}])
    net[f"{BASE}/componentRelease/{uid(41)}"] = {"release": {"uuid": uid(41)}, "latestCollection": {"artifacts": [artifact(21, a)]}}
    net[f"{BASE}/componentRelease/{uid(42)}"] = {"release": {"uuid": uid(42)}, "latestCollection": {"artifacts": [artifact(22, b), artifact(21, a)]}}
    assert [x.body for x in tea.boms(f"{BASE}/productRelease/{uid(12)}", log=quiet)] == [a, b]
    net[download(22)] = fetch.FetchError("gone")
    with pytest.raises(fetch.FetchError):               # not half of it
        tea.boms(f"{BASE}/productRelease/{uid(12)}", log=quiet)
    for hole in ({"uuid": uid(33)}, {"uuid": uid(33), "release": uid(43)}):       # one that isn't pinned, and one that has none
        net[f"{BASE}/componentRelease/{uid(43)}"] = {"release": {"uuid": uid(43)}, "latestCollection": {"artifacts": []}}
        net[f"{BASE}/productRelease/{uid(12)}"] = release(12, "2.0", latestCollection={"artifacts": []}, components=[{"uuid": uid(31), "release": uid(41)}, hole])
        with pytest.raises(fetch.FetchError, match="neither has each"):
            tea.boms(f"{BASE}/productRelease/{uid(12)}", log=quiet)


def test_ids_from_a_server_dont_become_paths(net):
    net[f"{BASE}/productRelease/{uid(12)}"] = release(12, "2.0", latestCollection={"artifacts": [{**artifact(21, b"{}"), "uuid": "../../token?x="}]})
    with pytest.raises(fetch.FetchError, match="isn't one"):
        tea.boms(f"{BASE}/productRelease/{uid(12)}", log=quiet)


def test_the_crawl_stores_the_list_and_where_each_part_came_from(net, tmp_path, monkeypatch):
    one, two = bom(("lodash", "4.17.15"), ("axios", "1.0.0")), bom(("axios", "1.0.0"), ("ws", "8.0.0"))
    net[download(21)], net[download(22)] = one, two
    net[f"{BASE}/products?pageSize=100"] = {"hasNext": False, "results": [{"uuid": uid(1), "name": "Gate"}]}
    net[f"{BASE}/product/{uid(1)}/releases?pageSize=100"] = {"hasNext": False, "results": [release(12, "v2.0")]}
    net[f"{BASE}/productRelease/{uid(12)}"] = release(12, "v2.0", latestCollection={"artifacts": [artifact(21, one, "server"), artifact(22, two, "")]})
    reg = tmp_path / "notices.yaml"
    reg.write_text("discover:\n  - {type: tea, supplier: Acme, domain: acme.com, products: {Gate: Acme Gate}}\n")
    stats = notices.crawl(reg, data_dir=tmp_path, log=quiet)
    assert stats["parsed"] == 1 and stats["errors"] == 0
    inv = json.loads(next((tmp_path / "notices" / "acme").glob("acme-gate--2-0--*.json")).read_text())
    assert {(c["name"], c["version"]) for c in inv["components"]} == {("lodash", "4.17.15"), ("axios", "1.0.0"), ("ws", "8.0.0")}
    assert inv["evidence"] == "vendor-sbom" and inv["discovery_path"][0] == "https://acme.com/.well-known/tea"
    assert [p["sha256"] for p in inv["parts"]] == [hashlib.sha256(b).hexdigest() for b in (one, two)]

    def again():            # the next day
        path = tmp_path / "state" / "notices.json"
        state = json.loads(path.read_text())
        path.write_text(json.dumps({k: {**v, "fetched": "2020-01-01" if k.startswith("http") else "2026-12-31"} for k, v in state.items()}))
        stats = notices.crawl(reg, data_dir=tmp_path, log=quiet)
        files = sorted((tmp_path / "notices" / "acme").glob("acme-gate--*.json"))
        return stats, [(f.name.split("--")[1], {c["name"] for c in json.loads(f.read_text())["components"]}) for f in files]
    stats, held = again()
    assert stats["unchanged"] == 1 and len(held) == 1
    three = bom(("ws", "8.0.0"))                                     # a changed BOM, and a release that got another name
    net[download(22)] = three
    net[f"{BASE}/productRelease/{uid(12)}"] = release(12, "v2.0.1", latestCollection={"artifacts": [artifact(22, three)]})
    net[f"{BASE}/product/{uid(1)}/releases?pageSize=100"]["results"][0]["version"] = "v2.0.1"
    assert again()[1] == [("2-0-1", {"ws"})]
    other = "https://two.acme.com/tea/v1.0.0"                        # the same release from the vendor's second server
    net["https://acme.com/.well-known/tea"]["endpoints"][0]["url"] = "https://two.acme.com/tea"
    for url in [u for u in net if u.startswith(BASE)]:
        net[url.replace(BASE, other)] = net[url]
    assert again()[1] == [("2-0-1", {"ws"})]
    net[f"{other}/productRelease/{uid(12)}"] = fetch.FetchError("gone")
    stats, held = again()                                            # withdrawn: an error, and the list stays
    assert stats["errors"] == 1 and held == [("2-0-1", {"ws"})]
    for n, odd in enumerate((b"<html>", json.dumps({"bomFormat": "CycloneDX", "components": []}).encode(), bom(("a\ud800b", "1.0.0")))):
        net[f"{other}/artifact/{uid(22)}/1/download?mediaType={urllib.parse.quote(CDX, safe='')}"] = odd
        net[f"{other}/productRelease/{uid(12)}"] = release(12, "v2.0.1", latestCollection={"artifacts": [artifact(22, odd)]})
        stats, held = again()
        assert stats["errors"] == 1 and held == [("2-0-1", {"ws"})], n


def test_which_names_mean_unfinished():
    for early in ("2.0.0-M1", "2.0.0b2", "2.0a1", "2.0.0-next.3", "2.0-ea", "2.0-unstable", "2.0-insiders", "2.0 CTP2", "2.0-milestone.1", "2.0-rc", "2.0.0rc1",
                  "3.0-SNAPSHOT", "1.0-nightly.20270101", "2.0-beta 2", "2.0-experimental"):
        assert tea.NOT_YET.search(early), early
    for done in ("2.0", "2.0 Edge", "2.0_edge-gateway", "2.0-pre-auth-fix", "2.0 (test certificate renewed)", "1.1.1m", "8.0p1", "2.0-arm64", "2.0.1-20270101", "9.4.v20240208"):
        assert not tea.NOT_YET.search(done), done


def test_a_products_own_settings(net):
    net[f"{BASE}/products?pageSize=100"] = {"hasNext": False, "results": [{"uuid": uid(1), "name": "Gate"}, {"uuid": uid(2), "name": "Wall"}]}
    net[f"{BASE}/product/{uid(1)}/releases?pageSize=100"] = {"hasNext": False, "results": [release(n, f"1.{n}") for n in range(11, 15)]}
    net[f"{BASE}/product/{uid(2)}/releases?pageSize=100"] = fetch.FetchError("down")
    rule = {"supplier": "Acme", "domain": "acme.com", "products": {"Wall": "Wall", "Gate": {"name": "G", "latest": 3, "line": 2, "boms": "^x$"}}}
    assert [(d["version"], d["tea"]) for d in tea.discover(rule, log=quiet)] == [("1.14", "^x$"), ("1.13", "^x$"), ("1.12", "^x$")]
    rule["products"]["Gate"]["line"] = 1
    assert [d["version"] for d in tea.discover(rule, log=quiet)] == ["1.14"]
    net[f"{BASE}/product/{uid(2)}/releases?pageSize=100"] = fetch.Busy("429")
    with pytest.raises(fetch.Busy):
        tea.discover(rule, log=quiet)


def test_other_sources_keep_their_pace_their_files_and_their_state(tmp_path, monkeypatch):
    reg = tmp_path / "notices.yaml"
    reg.write_text("documents:\n" + "".join(f"  - {{supplier: Acme, product: Box, version: '{v}', url: 'https://acme.com/{v}'}}\n" for v in (1, 2, 3)))
    page = bom(("lodash", "4.17.15"))
    monkeypatch.setattr(notices, "_get", lambda url: (page, "application/json"))
    assert notices.crawl(reg, data_dir=tmp_path, log=quiet)["parsed"] == 3
    files = sorted((tmp_path / "notices").rglob("*.json"))
    path = tmp_path / "state" / "notices.json"

    def age(day):
        path.write_text(json.dumps({k: {**v, "fetched": day} for k, v in json.loads(path.read_text()).items()}))
    age((notices.date.today() - notices.timedelta(days=2)).isoformat())
    assert notices.crawl(reg, data_dir=tmp_path, log=quiet)["due"] == 0
    assert len(files) == 3 and sorted((tmp_path / "notices").rglob("*.json")) == files
    # a full disk: the old lists stay whole, and the crawl goes on
    age("2020-01-01")
    page = bom(("lodash", "4.17.21"))
    before = [f.read_bytes() for f in files]
    real = Path.write_bytes

    def full(self, data):
        if "notices" in self.parts and "state" not in self.parts:
            real(self, data[:20])
            raise OSError(28, "No space left on device")
        return real(self, data)
    with monkeypatch.context() as m:
        m.setattr(Path, "write_bytes", full)
        assert notices.crawl(reg, data_dir=tmp_path, log=quiet)["errors"] == 3
    assert [f.read_bytes() for f in files] == before
    # an error isn't forgotten because the page is the same the next day
    age("2020-01-01")
    assert notices.crawl(reg, data_dir=tmp_path, log=quiet)["parsed"] == 3
    # a run that is stopped keeps what it has read
    age("2020-01-01")

    def stop(url):
        if url.endswith("/3"):
            raise KeyboardInterrupt
        return page, "application/json"
    monkeypatch.setattr(notices, "_get", stop)
    with pytest.raises(KeyboardInterrupt):
        notices.crawl(reg, data_dir=tmp_path, log=quiet)
    assert sorted(v["fetched"] > "2020-01-01" for v in json.loads(path.read_text()).values()) == [False, True, True]


def test_nothing_from_a_server_reaches_the_log_as_a_command():
    said = []
    notices.one_line(said.append)("a\r::error::b\n::warning::c ##[error]d\u2028e")
    assert said == ["a?::error::b?::warning::c ##(error]d?e"]


def test_components_with_distributions_of_their_own_and_boms_that_are_empty(net, tmp_path):
    a, b, none = bom(("lodash", "4.17.15")), bom(("axios", "1.0.0")), bom()
    for n, body in ((21, a), (22, b), (23, none)):
        net[download(n)] = body
        net[f"{BASE}/componentRelease/{uid(n + 20)}"] = {"release": {"uuid": uid(n + 20)}, "latestCollection": {"artifacts": [
            {**artifact(n, body, "what ships?"), "distributionIds": [uid(n + 50)]}]}}
    net[f"{BASE}/productRelease/{uid(12)}"] = release(12, "2.0", latestCollection={"artifacts": []}, components=[{"uuid": uid(n), "release": uid(n + 20)} for n in (21, 22, 23)])
    net[f"{BASE}/products?pageSize=100"] = {"hasNext": False, "results": [{"uuid": uid(1), "name": "Gate"}]}
    net[f"{BASE}/product/{uid(1)}/releases?pageSize=100"] = {"hasNext": False, "results": [release(12, "2.0")]}
    reg = tmp_path / "notices.yaml"
    reg.write_text("discover:\n  - {type: tea, supplier: Acme, domain: acme.com, products: {Gate: Gate}}\n  - {type: tea, supplier: Acme, domain: acme.com, products: {Gate: Door}}\n")
    said = []
    assert notices.crawl(reg, data_dir=tmp_path, log=said.append)["parsed"] == 1 and any("another rule" in s for s in said)
    inv = json.loads(next((tmp_path / "notices").rglob("gate--*.json")).read_text())
    assert {c["name"] for c in inv["components"]} == {"lodash", "axios"} and len(inv["parts"]) == 3


def test_a_server_that_drips_is_left_when_the_time_is_up(monkeypatch):
    """Its status line, a redirect's body, an error page or a chunk's size: each would go on for 20 seconds."""
    import socket
    import time
    starts = {"head": b"HTTP/1.1 200 OK\r\nX: ", "redirect": b"HTTP/1.1 302 Found\r\nLocation: /ok\r\nContent-Length: 999\r\n\r\n",
              "error": b"HTTP/1.1 404 No\r\nContent-Type: application/json\r\nContent-Length: 999\r\n\r\n",
              "chunk": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"}
    stop = threading.Event()

    def serve(conn):
        with conn:
            what = conn.recv(4096).split()[1].decode().strip("/")
            conn.sendall(starts.get(what, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"))
            for _ in range(200 if what in starts else 0):
                if stop.wait(0.1):
                    return
                try:
                    conn.sendall(b"0")
                except OSError:
                    return
    with socket.create_server(("127.0.0.1", 0)) as server:
        def accept():
            while True:
                try:
                    threading.Thread(target=serve, args=(server.accept()[0],), daemon=True).start()
                except OSError:
                    return
        threading.Thread(target=accept, daemon=True).start()
        monkeypatch.setattr(tea, "public", lambda url: url)
        monkeypatch.setattr(tea, "MAX_SECONDS", 0.5)
        monkeypatch.setenv("no_proxy", "127.0.0.1")
        try:
            for what in starts:
                began = time.monotonic()
                if what == "redirect":
                    assert tea._get(f"http://127.0.0.1:{server.getsockname()[1]}/{what}") == b"{}"       # its body isn't read at all
                else:
                    with pytest.raises(fetch.FetchError):
                        tea._get(f"http://127.0.0.1:{server.getsockname()[1]}/{what}")
                assert time.monotonic() - began < 5, what
        finally:
            stop.set()


def test_a_tei_rule(net):
    tei = f"tei://acme.com/uuid/{uid(12)}"
    net[f"{BASE}/discovery?tei={urllib.parse.quote(tei, safe='')}"] = [{"productReleaseUuid": uid(12), "servers": [{"rootUrl": "https://api.acme.com/tea", "versions": ["1.0.0"]}]}]
    net[f"{BASE}/productRelease/{uid(12)}"] = release(12, "v3.1")
    docs = tea.discover({"supplier": "Acme", "product": "Box", "tei": tei}, log=quiet)
    assert tea._until is None
    assert [(d["product"], d["version"], d["key"]) for d in docs] == [("Box", "3.1", f"tea:acme.com/{uid(12)}")]
    assert notices.rule_start({"type": "tea", "tei": tei}) == "https://acme.com/.well-known/tea"
    assert notices.rule_start({"type": "tea", "tei": "urn:tei:x"})


def test_answers_of_a_real_server(monkeypatch):
    """Over HTTP: TEA's own 404 settles the matter, another 404 doesn't, and a redirect to an address inside isn't followed."""
    hits = []
    monkeypatch.setattr(tea.time, "sleep", lambda seconds: None)

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            code, kind, body, more = {
                "/ok": (200, "application/json", b'{"a": 1}', {}), "/unknown": (404, "application/json; charset=utf-8", b'{"error": "OBJECT_UNKNOWN"}', {}),
                "/plain": (404, "application/json", b'{"message": "Not Found"}', {}), "/login": (401, "text/plain", b"", {}), "/busy": (429, "text/plain", b"", {}),
                "/away": (302, "text/plain", b"", {"Location": "https://169.254.169.254/latest"}), "/plainhttp": (302, "text/plain", b"", {"Location": "http://acme.com/"}),
                "/zip": (200, "application/json", gzip.compress(b'{"a": 1}'), {"Content-Encoding": "gzip"}), "/bomb": (200, "application/json", gzip.compress(b" " * 10**6), {"Content-Encoding": "gzip"}),
                "/short": (200, "application/json", b"{}", {"Content-Length": "9"}), "/down": (503, "text/plain", b"", {}), "/big": (200, "application/json", b" " * 2000, {})}[self.path]
            hits.append(self.path)
            self.send_response(code)
            for k, v in {"Content-Type": kind, "Content-Length": str(len(body)), **more}.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    at = f"http://127.0.0.1:{server.server_port}"
    real = tea.public
    monkeypatch.setattr(tea, "public", lambda url: url if url.startswith(at) else real(url))
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    try:
        assert tea._get(f"{at}/ok") == tea._get(f"{at}/zip") == b'{"a": 1}'
        for path, error, text in (("unknown", tea.Settled, "OBJECT_UNKNOWN"), ("login", tea.Settled, "credentials"), ("busy", fetch.Busy, "429"),
                                  ("plain", fetch.FetchError, "404"), ("away", fetch.FetchError, "not an https address"), ("plainhttp", fetch.FetchError, "not an https address"),
                                  ("short", fetch.FetchError, "."), ("down", fetch.FetchError, "503")):
            with pytest.raises(error, match=text) as e:
                tea._get(f"{at}/{path}")
            assert isinstance(e.value, tea.Settled) == (error is tea.Settled)
        with pytest.raises(fetch.FetchError, match="larger than"):
            tea._get(f"{at}/big", limit=1000)
        with pytest.raises(fetch.FetchError, match="larger than"):
            tea._get(f"{at}/bomb", limit=100000)
        assert hits.count("/down") == 2 and hits.count("/busy") == 1
        with pytest.raises(fetch.FetchError, match="public host name"):
            tea._get("https://127.0.0.1/ok")
        monkeypatch.setattr(tea, "_until", 1.0)
        with pytest.raises(fetch.NoAnswer):
            tea._get(f"{at}/ok")
    finally:
        server.shutdown()
        server.server_close()
