"""NetApp's advisories: three lists of products, links to releases, and sentences that say which CVEs a product has. The advisories here are made up, in the
forms that NetApp's have."""

import json
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from xenolith import fetch, identity
from xenolith.statements import drift, feeds, netapp, tables
from xenolith.statements.store import Store

ROOT = Path(__file__).resolve().parent.parent
A, B, C = "CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"
SITE = "https://mysupport.netapp.com/site/products/all/details"
# Names that the advisories below use without listing them: NetApp's whole range is known from all advisories together.
RANGE = ["ONTAP 9 (formerly Clustered Data ONTAP)", "Active IQ Unified Manager (formerly OnCommand Unified Manager) for Linux 7.3 and above", "StorageGRID (formerly StorageGRID Webscale)",
         "OnCommand Insight", "SnapCenter", "ONTAP Antivirus Connector", "E-Series SANtricity OS Controller Software 11.x", "FAS/AFF BIOS - 8300/8700/A400"]


def _fix(product: str, *links: str, text: str = "", cves=(), none_planned: bool = False) -> dict:
    return {"product": product, "fixes": [{"link": x, "cves": list(cves)} for x in links], "instructions": text or None, "wontfix": none_planned, "eos_link": None}


def _advisory(cves, affected=(), clear=(), looking=(), impact: str = "", workarounds: str = "None at this time.", fixes=(), number: str = "ntap-20261201-0001") -> dict:
    return {"adv_id": number, "kb_title": "A flaw in NetApp products", "updated_date": "2026-12-02T00:00:00.000Z", "kb_cve": list(cves), "kb_affected_list": list(affected),
            "kb_unaffected_list": list(clear), "kb_investigating_list": list(looking), "kb_impact": impact, "kb_workarounds": workarounds, "kb_fixes": list(fixes)}


def _said(advisory: dict, *, unread: list | None = None) -> dict[str, dict[str, set[tuple[str, str]]]]:
    """{CVE: {product: {(status, detail)}}}"""
    names = netapp.Names([*RANGE, *(p for key in ("kb_affected_list", "kb_unaffected_list", "kb_investigating_list") for p in advisory[key])])
    out: dict = {}
    for cve, rows in netapp.statements(advisory, names, unread).items():
        for row, products in rows.items():
            for supplier, product in products:
                assert supplier == "NetApp"
                out.setdefault(cve, {}).setdefault(product, set()).add(row)
    return out


# ---------------------------------------------------------------- products

@pytest.mark.parametrize("listed, name, part", [
    ("SnapCenter", "SnapCenter", ""),
    ("ONTAP 9 (formerly Clustered Data ONTAP)", "ONTAP 9", ""),
    ("Active IQ Unified Manager (formerly OnCommand Unified Manager) for Linux 7.3 and above", "Active IQ Unified Manager", "Linux 7.3 and above"),
    ("Active IQ Unified Manager for Microsoft Windows", "Active IQ Unified Manager", "Windows"),
    ("OnCommand Unified Manager for VMware vSphere for 7.1 and below", "OnCommand Unified Manager", "VMware vSphere 7.1 and below"),
    ("E-Series SANtricity OS Controller Software 11.x", "E-Series SANtricity OS Controller Software", "11.x"),
    ("FAS/AFF BIOS - 8300/8700/A400/C400", "FAS/AFF BIOS", "8300/8700/A400/C400"),
    ("AFF/ASA/FAS Baseboard Management Controller (BMC) - A250/C250/500f", "FAS/AFF Baseboard Management Controller (BMC)", "A250/C250/500f"),
    ("AFF Baseboard Management Controller (BMC) - A700s", "FAS/AFF Baseboard Management Controller (BMC)", "A700s"),
    ("NetApp HCI Baseboard Management Controller - (BMC) H410C", "NetApp HCI Baseboard Management Controller (BMC)", "H410C"),
    ("StorageGRID9 (9.x and prior)", "StorageGRID 9", "9.x and prior"),
    ("NetApp Console Agent Container (audit)", "NetApp Console Agent Container", "audit"),
    ("ONTAP tools for VMware vSphere 10", "ONTAP tools for VMware vSphere 10", ""),
])
def test_a_line_of_the_lists_is_a_product_and_the_part_it_is_about(listed, name, part):
    assert netapp.item(listed) == (name, part)


def test_a_product_that_got_another_name_keeps_one_page():
    page = lambda name: identity.product_key("NetApp", name)
    assert page("Clustered Data ONTAP") == page("ONTAP 9") == page("ONTAP") == "netapp/ontap"      # its component lists are of releases 9.x
    assert page("OnCommand Unified Manager") == page("Active IQ Unified Manager")
    assert page("NetApp SolidFire & HCI Storage Node (Element Software)") == page("Solidfire & HCI Storage Node") != page("Element Software")
    assert page("FAS/AFF Baseboard Management Controller (BMC)") == page("AFF Baseboard Management Controller Firmware")


def test_a_product_can_stand_in_more_than_one_list():
    said = _said(_advisory([A], ["Active IQ Unified Manager for VMware vSphere", "FAS/AFF BIOS - A320"], ["Active IQ Unified Manager for Linux", "FAS/AFF BIOS - C190/A220", "SnapCenter"],
                           ["Active IQ Unified Manager for Microsoft Windows"]))
    assert said[A]["Active IQ Unified Manager"] == {("a", "VMware vSphere"), ("i", "Windows"), ("p", "not affected: Linux")}
    assert said[A]["FAS/AFF BIOS"] == {("a", "A320"), ("p", "not affected: C190/A220")}
    assert said[A]["SnapCenter"] == {("n", "")}


def test_a_former_name_beside_the_new_one_is_the_same_product():
    both = _said(_advisory([A], ["OnCommand Unified Manager for VMware vSphere for 7.1 and below"], ["Active IQ Unified Manager (formerly OnCommand Unified Manager) for Linux 7.3 and above"]))
    assert both[A] == {"Active IQ Unified Manager": {("a", "VMware vSphere 7.1 and below"), ("p", "not affected: Linux 7.3 and above")}}
    alone = _said(_advisory([A], ["Clustered Data ONTAP"]))
    assert list(alone[A]) == ["Clustered Data ONTAP"]                                       # as the advisory says it


def test_not_affected_says_what_it_holds_for():
    said = _said(_advisory([A], clear=["Active IQ Unified Manager for Linux", "E-Series SANtricity OS Controller Software 11.x", "FAS/AFF BIOS - A320", "FAS/AFF BIOS - C190", "SAN Host Utilities for Windows",
                                       "SAN Host Utilities for Linux"]))
    assert {p: rows for p, rows in said[A].items()} == {
        "Active IQ Unified Manager": {("n", "Linux")}, "E-Series SANtricity OS Controller Software": {("n", "11.x")}, "FAS/AFF BIOS": {("n", "in the models that the advisory lists")},
        "SAN Host Utilities": {("n", "")}}                                                  # on both of its platforms


# ---------------------------------------------------------------- fixes

@pytest.mark.parametrize("fix, row", [
    (_fix("X", f"{SITE}/ontap9/downloads-tab/download/62286/9.10.1P2/downloads", f"{SITE}/ontap9/downloads-tab/download/62286/9.9.1P18"), ("f", "fixed in 9.9.1P18, 9.10.1P2")),
    (_fix("X", "https://mysupport.netapp.com/NOW/download/software/snapcenter/4.1/"), ("f", "fixed in 4.1")),
    (_fix("X", "https://mysupport.netapp.com/site/downloads/firmware/system-firmware-diagnostics/download/SYSTEM/30804160_ontap/BMC_FW_308-04160_13.10P1.zip"), ("f", "fixed in 13.10P1")),
    (_fix("X", "https://mysupport.netapp.com/site/downloads/firmware/system-firmware-diagnostics", text="First fixed under bug 1406281 in BIOS versions: 11.13, 10.12"), ("f", "fixed in 10.12, 11.13")),
    (_fix("X", "https://mysupport.netapp.com/site/downloads/firmware/system-firmware-diagnostics"), ("f", "fix linked in the advisory")),
    (_fix("X", text="Fixed in Brocade SANnav v2.3.1."), ("f", "fixed in Brocade SANnav v2.3.1")),
    (_fix("X", text="Fixed as of 20230601"), ("f", "fixed as of 20230601")),
    (_fix("X", none_planned=True), ("d", "")),
    (_fix("X", text="No fix is planned. Upgrade to the next product."), ("d", "no fix is planned. Upgrade to the next product")),
    (_fix("X", f"{SITE}/x/downloads-tab/download/1/9.0P1", cves=[B]), ("a", "")),                                           # the release is for another flaw
    (_fix("X", f"{SITE}/x/downloads-tab/download/1/8.3.2", cves=[A]), ("f", "fixed in 8.3.2")),
    (_fix("X", f"{SITE}/x/downloads-tab/download/1/2.0", text=f"{A} remains unfixed in this release."), ("a", "NetApp says that its fix doesn't cover this CVE")),
    (_fix("X", text="Disable the REST API."), ("w", "disable the REST API")),
    (_fix("X", "https://kb.netapp.com/how_to_turn_it_off"), ("w", "workaround linked in the advisory")),
    ({"product": "X"}, ("a", "")),
])
def test_what_netapp_does_about_an_affected_product(fix, row):
    assert netapp.answer(fix, A, 'See <a href="https://kb.netapp.com/how_to_turn_it_off">this article</a>') == row


@pytest.mark.parametrize("workarounds, status", [
    ("None at this time.", "a"), ("<p>None.</p>", "a"), ("", "a"),
    ("Block port 8443 at the firewall.", "w"),                                              # for every product
    ("SnapCenter: Turn off the plug-in.", "w"),
    ("OnCommand Insight: Turn off the plug-in.", "a"),                                      # another product's
    ("If a product requires JRE but does not include it, please update JRE to a fixed version.", "a"),
])
def test_a_workaround_counts_for_the_products_it_names(workarounds, status):
    assert {s for s, _ in _said(_advisory([A], ["SnapCenter"], workarounds=workarounds))[A]["SnapCenter"]} == {status}


def test_a_workaround_for_one_platform():
    said = _said(_advisory([A], ["Active IQ Unified Manager for Linux", "Active IQ Unified Manager for VMware vSphere"], workarounds="Active IQ Unified Manager for Linux & Windows: Stop the service."))
    assert said[A]["Active IQ Unified Manager"] == {("w", "Linux; workaround in the advisory"), ("a", "VMware vSphere")}


def test_no_fix_planned_stays_that_when_there_is_a_workaround():
    said = _said(_advisory([A], ["SnapCenter"], workarounds="SnapCenter: Turn off the plug-in.", fixes=[_fix("SnapCenter", none_planned=True)]))
    assert said[A]["SnapCenter"] == {("d", "workaround in the advisory")}


# ---------------------------------------------------------------- an advisory on several CVEs

ERIES = "E-Series SANtricity OS Controller Software"


@pytest.mark.parametrize("affected, impact, letters", [
    # the product and its CVEs in one sentence
    (["OnCommand Insight", "SnapCenter"], f"It may lead to data loss.<br><br>SnapCenter was only found to be affected by {A} and {B}.", {"SnapCenter": "a a n", "OnCommand Insight": "a a a"}),
    # the product as a heading, by its new name with the former one
    (["ONTAP 9", "OnCommand Insight"], f"<br><br>ONTAP 9 (formerly Clustered Data ONTAP):<br>Affected by only {B}. <br><br>OnCommand Insight:<br>Affected only by {A} and {C}.",
     {"ONTAP 9": "n a n", "OnCommand Insight": "a n a"}),
    # the CVEs as a heading over the products
    (["OnCommand Insight", "SnapCenter", "StorageGRID"], f"Affected only by {C}:<br>SnapCenter, StorageGRID", {"SnapCenter": "n n a", "StorageGRID": "n n a", "OnCommand Insight": "a a a"}),
    (["FAS/AFF BIOS - 8300/8700/A400/C400", "FAS/AFF BIOS - A320"], f"Affected only by {A}:<br>FAS/AFF BIOS - 8300/8700/A400", {"FAS/AFF BIOS": "a ap ap"}),
    # a line for each CVE
    ([ERIES + " 11.x"], f"<br><br>{ERIES} 11.x is only affected by: <br>{A} on all versions<br>{C} on 11.60.x", {ERIES: "a n a"}),
    (["ONTAP 9"], f"ONTAP 9:<br>{A} affects only 9.12.1 and higher. <br>{B} no impact.<br>{C} affects all full support versions.", {"ONTAP 9": "a n a"}),
    # what it doesn't have
    (["OnCommand Insight", "SnapCenter"], f"OnCommand Insight:<br>Affected by all covered CVEs except {A}.", {"OnCommand Insight": "n a a", "SnapCenter": "a a a"}),
    (["OnCommand Insight", "SnapCenter"], f"Products not affected by {B}: <br>OnCommand Insight, SnapCenter", {"OnCommand Insight": "a n a", "SnapCenter": "a n a"}),
    # the CVEs named without "only": nothing is known about the others
    (["StorageGRID", "SnapCenter"], f"StorageGRID (formerly StorageGRID Webscale):<br>Affected in all Full Support versions: {A}", {"StorageGRID": "a - -", "SnapCenter": "a a a"}),
    # about no product
    (["SnapCenter"], f"{A} is only exploitable on Windows.", {"SnapCenter": "a a a"}),
])
def test_text_that_says_which_cves_a_product_has(affected, impact, letters):
    unread: list[str] = []
    got = _said(_advisory([A, B, C], affected, impact=impact), unread=unread)
    assert {p: " ".join("".join(sorted({status for status, _ in got[cve].get(p, {("-", "")})})) for cve in (A, B, C)) for p in letters} == letters
    assert not unread


def test_a_fix_can_say_which_cves_it_is_about():
    said = _said(_advisory([A, B], ["SnapCenter", "StorageGRID"], fixes=[
        _fix("SnapCenter", f"{SITE}/x/downloads-tab/download/1/4.1", text=f"Only affected by {A}. To resolve, update Java."), _fix("StorageGRID", f"{SITE}/x/downloads-tab/download/1/11.0")]))
    assert said[A]["SnapCenter"] == {("f", "fixed in 4.1")} and said[B]["SnapCenter"] == {("n", "")}
    assert said[A]["StorageGRID"] == said[B]["StorageGRID"] == {("f", "fixed in 11.0; one status for the advisory's 2 CVEs")}


def test_a_text_that_limits_an_unlisted_product_is_reported():
    unread: list[str] = []
    _said(_advisory([A, B], ["SnapCenter"], impact=f"FlashThing is only affected by {A}."), unread=unread)
    assert unread == [f"FlashThing is only affected by {A}."]


# ---------------------------------------------------------------- the list, read in pages

class _Site:
    """NetApp's list: `answers` are the lists that it holds at each request, one after the other; the last one stays."""

    def __init__(self, monkeypatch, *answers: list[int]):
        self.answers, self.asked = list(answers), []
        monkeypatch.setattr(netapp, "PAGE", 2)
        monkeypatch.setattr(fetch, "get_json", self.get)

    def get(self, url: str, **_) -> dict:
        numbers = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        skip = int(url.split("skip=")[1].split("&")[0])
        self.asked.append(skip)
        return {"total_count": len(numbers), "advisories": [_advisory([A], ["SnapCenter"], number=f"ntap-{n}") for n in numbers[skip:skip + 2]]}


def _read() -> list[str]:
    return [url for url, *_ in tables.READERS["netapp"]({"base": "https://security.example/"}, None)]


def test_the_whole_list_is_read_page_by_page(monkeypatch):
    site = _Site(monkeypatch, [1, 2, 3, 4, 5])
    assert _read() == [f"https://security.netapp.com/advisory/ntap-{n}" for n in range(1, 6)]
    assert site.asked == [0, 2, 4]
    (feed,) = (f for f in feeds.load_config(ROOT / "catalog/statement_feeds.yaml") if f["id"] == "netapp")
    assert fetch.SLOWLY[urlsplit(feed["base"]).hostname] == 2 and feed["settles"]


def test_an_advisory_that_moved_while_the_list_was_read_is_found_the_second_time(monkeypatch):
    site = _Site(monkeypatch, [2, 3, 4], [1, 2, 3, 4])                                      # 1 came in after the first page: 3 is on both
    assert _read() == [f"https://security.netapp.com/advisory/ntap-{n}" for n in range(1, 5)]
    assert site.asked == [0, 2, 0, 2]


def test_a_list_that_stays_incomplete_is_an_error(monkeypatch):
    site = _Site(monkeypatch, [1, 1, 2])
    with pytest.raises(fetch.FetchError, match="2 of 3 advisories"):
        _read()
    assert len(site.asked) == 4


# ---------------------------------------------------------------- what may change in a night

def test_a_publisher_that_settles_hundreds_at_once_isnt_held_back(tmp_path, monkeypatch):
    """What was "under investigation" gets its answer. A flaw that comes back still counts."""
    assert drift.change({1: "i"}, {1: "n"}) == "other" and drift.change({1: "i"}, {1: "n"}, settling=True) == drift.change({1: "ip"}, {1: "f"}, settling=True) == ""
    assert drift.change({1: "i", 2: "n"}, {1: "n", 2: "a"}, settling=True) == "back" and drift.change({1: "a"}, {1: "n"}, settling=True) == "other"

    cves, config = [f"CVE-2026-{n}" for n in range(1001, 1101)], tmp_path / "feeds.yaml"
    local, data = tmp_path / "list.json", tmp_path / "data"

    def night(settles: bool, **lists) -> dict:
        config.write_text(json.dumps({"feeds": [{"id": "netapp", "name": "NetApp", "kind": "snapshot", "reader": "netapp", "settles": settles}]}))
        local.write_text(json.dumps([_advisory([c], number=f"ntap-{c}", **lists) for c in cves]))
        (result,) = feeds.run(config, tmp_path / "none.yaml", data, tracked=set(), local=local, log=lambda *_: None)
        return result

    assert "error" not in night(False, looking=["SnapCenter"], clear=["StorageGRID"])
    assert "another answer" in night(False, clear=["SnapCenter", "StorageGRID"])["held"][0]
    assert "error" not in night(True, clear=["SnapCenter", "StorageGRID"])
    assert "held" in night(True, affected=["StorageGRID"], clear=["SnapCenter"])
    ((_, _, groups), *_) = Store(data / "statements" / "netapp").entries(2026)
    assert [g[0] for g in groups] == ["n"]
