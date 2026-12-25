"""NetApp's advisories: three lists of products, links to releases, and sentences that say which CVEs a product has. The advisories here are made up, in the
forms that NetApp's have."""

import json
import time
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from xenolith import cvebase, fetch, identity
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


def _advisory(cves, affected=(), clear=(), looking=(), impact: str = "", workarounds: str = "None at this time.", fixes=(), number: str = "ntap-20261201-0001",
              title: str = "A flaw in NetApp products", scored=(), notes=()) -> dict:
    return {"adv_id": number, "kb_title": title, "updated_date": "2026-12-02T00:00:00.000Z", "kb_cve": list(cves), "kb_affected_list": list(affected),
            "kb_unaffected_list": list(clear), "kb_investigating_list": list(looking), "kb_impact": impact, "kb_workarounds": workarounds, "kb_fixes": list(fixes),
            "kb_scoring": {c: {} for c in scored}, "kb_rev_history": [{"date": day, "comment": comment} for day, comment in notes]}


def _said(advisory: dict, *, unread: list | None = None, others: list[dict] = (), makers: dict | None = None) -> dict[str, dict[str, set[tuple[str, str]]]]:
    """{CVE: {product: {(status, detail)}}}. `others` are NetApp's other advisories."""
    names = netapp.Names([*RANGE, *(p for a in [advisory, *others] for key in netapp.LISTS for p in netapp._listed(a, key))], [advisory, *others])
    out: dict = {}
    for cve, rows in netapp.statements(advisory, names, unread, makers).items():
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
    ("StorageGRID9 (9.x and prior)", "StorageGRID 9", ""),                                  # a version that says no more than the name
    ("System Manager 9.x", "System Manager 9.x", ""), ("OnCommand System Manager 3.x ", "OnCommand System Manager", "3.x"),               # one that is part of it
    ("OnCommand Performance Manager (Unified Manager Performance Pkg)", "OnCommand Performance Manager", ""),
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


UM = "Active IQ Unified Manager for {}"
UMS = [UM.format(p) for p in ("Linux", "Microsoft Windows", "VMware vSphere")]


def _console(*containers: str) -> list[str]:
    return [f"NetApp Console Agent Container ({c})" for c in containers]


def test_a_list_that_clears_a_version_or_model_says_nothing_about_the_others():
    said = _said(_advisory([A], clear=["E-Series SANtricity OS Controller Software 11.x", "FAS/AFF BIOS - A320", "FAS/AFF BIOS - C190", "Virtual Storage Console for VMware vSphere 7.2 and above",
                                       "E-Series SANtricity Management Plug-ins (VMware vCenter)", "ATTO FibreBridge - 7600N", "SnapCenter", "ONTAP tools for VMware vSphere 9"]))
    assert said[A] == {
        "E-Series SANtricity OS Controller Software": {("p", "not affected: 11.x")}, "FAS/AFF BIOS": {("p", "not affected: A320, C190")},
        "Virtual Storage Console for VMware vSphere": {("p", "not affected: 7.2 and above")}, "E-Series SANtricity Management Plug-ins": {("p", "not affected: VMware vCenter")},
        "ATTO FibreBridge": {("p", "not affected: 7600N")}, "SnapCenter": {("n", "")}, "ONTAP tools for VMware vSphere 9": {("n", "")}}


@pytest.mark.parametrize("clear, others, row", [
    # NetApp lists three platforms at the time, and the advisory clears one of them, or all
    ([UMS[0]], UMS, ("p", "not affected: Linux")), (UMS, UMS, ("n", "")),
    (UMS, [f"{p} 7.3 and above" for p in UMS], ("n", "")), ([f"{p} 7.3 and above" for p in UMS], UMS, ("p", "not affected: Linux 7.3 and above, VMware vSphere 7.3 and above, Windows 7.3 and above")),
    (UMS[:2], UMS, ("p", "the advisory doesn't name VMware vSphere")),
    # and before there was a third one
    (UMS[:2], UMS[:2], ("n", "")),
    # the containers of the console's agent: one is missing that a single advisory of these weeks lists. One that comes later isn't
    (_console("adc", "cbs", "tiering"), _console("adc", "cbs"), ("n", "")), (_console("adc", "cbs"), _console("adc", "cbs"), ("p", "the advisory doesn't name tiering")),
    (_console("adc"), _console("adc", "cbs"), ("p", "not affected: adc")),
    # one platform, or one container, is never all of a product, though no list of the time has another
    (UMS[:1], UMS[:1], ("p", "not affected: Linux")), (["SnapManager for Oracle Windows"], ["SnapCenter"], ("p", "not affected: Windows")),
    # and of the containers the lists of a whole year count: at first NetApp named a few at a time
    (_console("credentials", "mysql"), ["SnapCenter"], ("p", "not affected: credentials, mysql")),
])
def test_a_product_is_cleared_when_all_that_netapp_lists_of_it_is(clear, others, row):
    range_then = [_advisory([B], clear=[*others, *extra], number=f"ntap-202611{day}-0001") for day, extra in ((10, ()), (15, ()), (20, _console("tiering")))]
    long_ago = [_advisory([B], clear=[UM.format("ESX")], number=f"ntap-2024110{n}-0001") for n in range(1, 9)]
    in_spring = [_advisory([B], clear=_console("vmcontrol", "audit", "traefik"), number="ntap-20260401-0001")] if clear == _console("credentials", "mysql") else []
    later = [_advisory([B], clear=[UM.format("ESX"), *_console("vector")], number="ntap-20261202-0001")]
    ((rows,),) = [_said(_advisory([A], clear=clear), others=range_then + long_ago + in_spring + later)[A].values()]
    assert rows == {row}


def test_a_product_with_a_part_that_is_open_isnt_cleared():
    said = _said(_advisory([A, B], ["SAN Host Utilities for Windows"], ["SAN Host Utilities for Linux"], impact=f"SAN Host Utilities for Windows: Affected in all Full Support versions: {A}"))
    assert said[A]["SAN Host Utilities"] == {("a", "Windows"), ("p", "not affected: Linux")}
    assert said[B]["SAN Host Utilities"] == {("a", "Windows; the text doesn't name this CVE for it"), ("p", "not affected: Linux")}


@pytest.mark.parametrize("notes, row", [
    ([("20261005", "SnapCenter moved to Affected Products")], ("p", "NetApp's list says not affected, its note of 5 Oct 2026 \"moved to Affected Products\"")),
    ([("20261005", "OnCommand Insight and SnapCenter moved to Affected Products and added to Software Versions and Fixes")],
     ("p", "NetApp's list says not affected, its note of 5 Oct 2026 \"moved to Affected Products\"")),
    ([("20261005", "SnapCenter moved to Affected Products"), ("20261012", "StorageGRID moved to Products Not Affected, SnapCenter added to Software Versions and Fixes, Final status")],
     ("p", "NetApp's list says not affected, its note of 12 Oct 2026 \"added to Software Versions and Fixes\"")),
    ([("20261005", "StorageGRID and SnapCenter moved to Won't Fix status")], ("p", "NetApp's list says not affected, its note of 5 Oct 2026 \"moved to Won't Fix\"")),
    # taken back, on another day or the same
    ([("20261005", "SnapCenter moved to Affected Products"), ("20261012", "SnapCenter moved to Products Not Affected")], ("n", "")),
    ([("20261005", "SnapCenter moved to Affected Products"), ("20261005", "SnapCenter moved to Products Not Affected after additional review")], ("n", "")),
    ([("20261005", "SnapCenter added to Software Versions and Fixes"), ("20261012", "SnapCenter moved from Software Versions and Fixes to Workarounds as it is tracked as Not Affected")], ("n", "")),
    # both in one note, in whatever order: the list has the last word
    ([("20261005", "After additional review SnapCenter moved to Products Not Affected, SnapCenter moved to Affected Products, Final status")], ("n", "")),
    ([("20261005", "SnapCenter moved to Affected Products, SnapCenter moved to Products Not Affected")], ("n", "")),
    # still looked at then, about something else, or about another product
    ([("20261005", "SnapCenter moved to Products Under Investigation")], ("n", "")),
    ([("20261005", "SnapCenter added to Workarounds, StorageGRID added to Software Versions and Fixes")], ("n", "")),
    ([("20261005", "SnapCenter Plug-in for VMware vSphere moved to Affected Products")], ("n", "")),
    ([(None, "SnapCenter moved to Affected Products"), ("20261012", None)], ("n", "")),
])
def test_a_note_that_contradicts_the_list_is_told(notes, row):
    assert _said(_advisory([A], ["OnCommand Insight"], ["SnapCenter", "SnapCenter Plug-in for VMware vSphere"], ["StorageGRID"], notes=notes))[A]["SnapCenter"] == {row}


def test_a_note_on_a_product_with_a_former_name_or_with_models():
    said = lambda notes, clear, affected=(): _said(_advisory([A], affected, clear, notes=[("20261005", notes)]))[A]
    told = lambda to: f'NetApp\'s list says not affected, its note of 5 Oct 2026 "{to}"'
    assert said("Clustered Data ONTAP moved to Affected Products", ["ONTAP 9 (formerly Clustered Data ONTAP)"]) == {"ONTAP 9": {("p", told("moved to Affected Products"))}}
    # "StorageGRID" was the older product then, today's StorageGRID9
    assert said("StorageGRID added to Software Versions and Fixes", ["StorageGRID (formerly StorageGRID Webscale)"], ["StorageGRID9 (9.x and prior)"])["StorageGRID"] == {("n", "")}
    # the BIOS in general is that of the models on the other list
    bios = said("FAS/AFF BIOS moved to Affected Products", ["FAS/AFF BIOS - A320"], ["FAS/AFF BIOS - A900"])["FAS/AFF BIOS"]
    assert bios == {("a", "A900"), ("p", "not affected: A320")}
    one = said("FAS/AFF BIOS - A320 moved to Affected Products", ["FAS/AFF BIOS - A320", "FAS/AFF BIOS - C190"])["FAS/AFF BIOS"]
    assert one == {("p", f'A320; {told("moved to Affected Products")}'), ("p", "not affected: C190")}


@pytest.mark.parametrize("note, detail", [
    ("SnapCenter moved to Products Not Affected", 'NetApp\'s note of 5 Oct 2026 says "moved to Products Not Affected", its list still says affected'),
    ("StorageGRID and SnapCenter moved from Affected Products to Products Not Affected", 'NetApp\'s note of 5 Oct 2026 says "moved to Products Not Affected", its list still says affected'),
    ("SnapCenter added to Software Versions and Fixes, Final status", 'NetApp\'s note of 5 Oct 2026 says "added to Software Versions and Fixes", which has no fix for it'),
    ("SnapCenter 6.1P1 and 6.2 removed from Software Versions and Fixes", 'NetApp\'s note of 5 Oct 2026: "SnapCenter 6.1P1 and 6.2 removed from Software Versions and Fixes"'),
    ("SnapCenter moved to Affected Products", ""), ("SnapCenter moved from Products Under Investigation", ""), ("SnapCenter removed from Workarounds", ""),
    ("SnapCenter Plug-in for VMware vSphere moved to Products Not Affected", ""),
    # more than one thing about it: what isn't on the lists of today is told, and of two that contradict each other nothing
    ("SnapCenter moved to Affected Products, SnapCenter added to Software Versions and Fixes",
     'NetApp\'s note of 5 Oct 2026 says "added to Software Versions and Fixes", which has no fix for it'),
    ("SnapCenter moved to Affected Products, SnapCenter moved to Products Not Affected", ""), ("SnapCenter moved to Products Not Affected, SnapCenter moved to Affected Products", ""),
    ("SnapCenter 6.1 added to Software Versions and Fixes, SnapCenter 6.0 removed from Software Versions and Fixes",
     'NetApp\'s note of 5 Oct 2026 says "added to Software Versions and Fixes", which has no fix for it'),
])
def test_a_note_that_contradicts_the_list_of_affected_products_is_told(note, detail):
    """The list counts, but who reads "affected" with no word on a fix wants to know that NetApp has said something else."""
    affected = _advisory([A], ["SnapCenter", "SnapCenter Plug-in for VMware vSphere"], clear=["StorageGRID"], notes=[("20261005", note)])
    assert _said(affected)[A]["SnapCenter"] == {("a", detail)}
    fixed = affected | {"kb_fixes": [_fix("SnapCenter", f"{SITE}/x/downloads-tab/download/1/6.3")]}
    assert _said(fixed)[A]["SnapCenter"] == {("f", "fixed in 6.3")}


def test_a_note_that_names_the_cve_is_not_about_the_others_alone():
    """ntap-20160722-0001 moved ONTAP to the products not affected, "vulnerable only to CVE-2016-4954", and has it as one affected by that CVE."""
    note = ("20261005", f"SnapCenter moved to Products Not Affected after additional review. It was found to be vulnerable only to {B}.")
    said = _said(_advisory([A, B], ["SnapCenter"], notes=[note], impact=f"SnapCenter: Affected in all Full Support versions: {B}"))
    told = 'NetApp\'s note of 5 Oct 2026 says "moved to Products Not Affected", its list still says affected'
    assert said[B]["SnapCenter"] == {("a", "")} and said[A]["SnapCenter"] == {("a", f"{told}; the text doesn't name this CVE for it")}
    assert _said(_advisory([B], ["SnapCenter"], notes=[note]))[B]["SnapCenter"] == {("a", told)}


def test_what_netapp_no_longer_calls_a_flaw_is_not_in_part_affected():
    """Every product was on the list of affected ones until the note that ends the matter, which names none."""
    end = "This is no longer considered a vulnerability. All products moved to Products Not Affected"
    said = _said(_advisory([A], clear=["SnapCenter"], notes=[("20261005", "SnapCenter moved to Affected Products"), ("20261012", end)]))
    assert said[A]["SnapCenter"] == {("n", "")}


def test_a_product_on_two_lists_is_affected():
    assert _said(_advisory([A], ["SnapCenter"], ["SnapCenter"], ["SnapCenter"]))[A] == {"SnapCenter": {("a", "")}}


def test_two_spellings_of_a_name_are_one_product():
    others = [_advisory([B], clear=["ONTAP tools for VMware vSphere"], number=f"ntap-2026110{n}-0001") for n in range(1, 4)]
    odd = _advisory([A], ["ONTAP Tools for VMware vSphere"], fixes=[_fix("ONTAP TOOLS for VMware vSphere", f"{SITE}/x/downloads-tab/download/1/9.8P2")],
                    impact="ONTAP tools for VMware vSphere is affected only when VASA Provider is on.")
    assert _said(odd, others=others)[A] == {"ONTAP tools for VMware vSphere": {("f", "fixed in 9.8P2; affected only when VASA Provider is on")}}


def test_a_long_list_of_parts_ends_in_how_many_more_there_are():
    names = [f"container-{n}" for n in range(10, 40)]
    ((_, detail),) = _said(_advisory([A], clear=_console(*names), looking=_console("adc")))[A]["NetApp Console Agent Container"] - {("i", "adc")}
    assert detail.startswith("not affected: container-10, container-11") and detail.endswith("more)") and len(detail) <= 160
    assert detail.count("container-") + int(detail.split("(+")[1].split()[0]) == 30


def test_a_line_without_a_name_does_no_harm():
    odd = _advisory([A], ["SnapCenter", None, ""], [None], fixes=[{"fixes": [{"link": f"{SITE}/x/downloads-tab/download/1/4.1"}]}, {"product": None}, {"product": "SnapCenter", "fixes": [{"cves": None}]}])
    assert _said(odd) == {A: {"SnapCenter": {("a", "")}}}


# ---------------------------------------------------------------- which CVEs an advisory is about

@pytest.mark.parametrize("field, scored, title, cves", [
    ([A], [A], "", {A}), ([A, B], [A], "", {A, B}), ([A], [], "", {A}),
    ([], [A, B], "", {A, B}),                                                               # the field was left empty
    ([A], [A, B], "", {A, B}),                                                              # it lacks one
    ([C], [A, B], "", {A, B}),                                                              # it holds another advisory's
    ([C], [A, B], f"{C} OpenSSL Vulnerability in NetApp Products", {C}),                    # the scores are another advisory's
    ([f"{A}, {B}"], [], "", {A, B}),
])
def test_the_cves_come_from_the_field_or_from_the_scores(field, scored, title, cves):
    assert set(_said(_advisory(field, ["SnapCenter"], scored=scored, title=title))) == cves


def test_an_advisory_on_a_product_that_others_build_in_clears_nothing_of_what_that_is_built_from():
    """"Not affected" by the Expat in IBM Cognos says nothing about the Expat that a product has from elsewhere."""
    a = _advisory([A, B, C], ["OnCommand Insight"], ["SnapCenter"], ["StorageGRID"], title="November 2026 IBM Cognos Analytics Vulnerabilities in NetApp Products")
    said = _said(a, makers={A: "ibm", B: "redhat"})
    assert said[A]["SnapCenter"] == {("n", "")}
    assert set(said[B]) == set(said[C]) == {"OnCommand Insight", "StorageGRID"}       # nobody knows yet whose C is: it has no record
    freebsd = _said(a | {"kb_title": "November 2026 FreeBSD Vulnerabilities in NetApp Products"}, makers={A: "freebsd", B: "openssl"})
    assert ["SnapCenter" in freebsd[c] for c in (A, B, C)] == [True, False, True]     # FreeBSD's records come weeks after its advisories
    assert _said(a | {"kb_title": "November 2026 Expat Vulnerabilities in NetApp Products"}, makers={A: "ibm", B: "redhat"})[B]["SnapCenter"] == {("n", "")}


# ---------------------------------------------------------------- fixes

DOWNLOAD = f"{SITE}/x/downloads-tab/download/1"
JAVA = "https://kb.netapp.com/on-prem/E-Series/SANtricity-KBs/How_to_patch_Java"
HEARTBLEED = "After applying the fixes, revoke and reissue the applications certificates for the affected services and change passwords for all accounts."
FIRMWARE_PAGE = "https://mysupport.netapp.com/site/downloads/firmware/system-firmware-diagnostics"


@pytest.mark.parametrize("fix, row", [
    (_fix("X", f"{SITE}/ontap9/downloads-tab/download/62286/9.10.1P2/downloads", f"{SITE}/ontap9/downloads-tab/download/62286/9.9.1P18"), ("f", "fixed in 9.9.1P18, 9.10.1P2")),
    (_fix("X", "https://mysupport.netapp.com/NOW/download/software/snapcenter/4.1/"), ("f", "fixed in 4.1")),
    (_fix("X", "https://mysupport.netapp.com/site/downloads/firmware/system-firmware-diagnostics/download/SYSTEM/30804160_ontap/BMC_FW_308-04160_13.10P1.zip"), ("f", "fixed in 13.10P1")),
    (_fix("X", "https://mysupport.netapp.com/site/downloads/firmware/system-firmware-diagnostics", text="First fixed under bug 1406281 in BIOS versions: 11.13, 10.12"), ("f", "fixed in BIOS 10.12, 11.13")),
    (_fix("X", FIRMWARE_PAGE), ("f", "fix linked in the advisory")),
    # the ONTAP release that brings a BIOS along isn't one of the BIOS's
    (_fix("X", FIRMWARE_PAGE, text="First fixed in BIOS versions 9.7, 10.5, and 13.3 under bug 1189483 and bundled into ONTAP version 9.6."), ("f", "fixed in BIOS 9.7, 10.5, 13.3, which ONTAP 9.6 has")),
    # releases that a sentence lists in other words
    (_fix("X", text="Security update provided in Brocade Fabric OS versions v9.1.1, v9.0.1e, v8.2.0_cbn5 and v9.1.0b."), ("f", "fixed in v8.2.0_cbn5, v9.0.1e, v9.1.0b, v9.1.1")),
    (_fix("X", text="Brocade has provided Security update in Brocade Fabric OS versions Brocade Fabric OS v9.0.0, v8.0.1b. Brocade recommends upgrading to these versions or later."),
     ("f", "fixed in v8.0.1b, v9.0.0")),
    (_fix("X", text="The enforcement of mandatory password change was effective in Brocade Fabric OS versions Brocade Fabric OS v.9.0.0, v8.2.1c, and higher versions."), ("f", "fixed in v8.2.1c, 9.0.0")),
    (_fix("X", text="Upgrade to a version of Brocade Fabric OS with the EZServer module removed: v9.1.1_01, v7.4.2j1"), ("f", "fixed in v7.4.2j1, v9.1.1_01")),
    (_fix("X", text="Upgrade to Data Infrastructure Insights Acquisition Unit version 1.1029.0 or newer to remediate this vulnerability."), ("f", "fixed in 1.1029.0")),
    (_fix("X", "https://console.netapp.com/automationHub", text="Fixed in version v16."), ("f", "fixed in version v16")),
    # links of an older or odd kind
    (_fix("X", "http://mysupport.netapp.com/NOW/download/software/sanswitch/fcp/Brocade/v7.3.0c.zip", "http://mysupport.netapp.com/NOW/download/software/sanswitch/fcp/Brocade/v7.3.0c.tar.gz"),
     ("f", "fixed in v7.3.0c")),
    (_fix("X", "https://mysupport.netapp.com/NOW/download/software/sanswitch/fcp/Brocade/ (7.4.0)", "https://www.brocadeassist.com/public/NetAppRelease (6.0.1)"), ("f", "fixed in 6.0.1, 7.4.0")),
    (_fix("X", "https://mysupport.netapp.com/NOW/download/software/x/11.2/download.shtml"), ("f", "fixed in 11.2")),
    (_fix("X", "http://mysupport.netapp.com/NOW/download/software/x/bin/NetApp_CN1610_1.1.0.8.stk"), ("f", "fixed in 1.1.0.8")),
    (_fix("X", text="Fixed in Brocade SANnav v2.3.1."), ("f", "fixed in Brocade SANnav v2.3.1")),
    (_fix("X", text="Fixed as of 20230601"), ("f", "fixed as of 20230601")),
    (_fix("X", text="Node.js version 24.22.2 was pushed out 20261103"), ("f", "Node.js version 24.22.2 was pushed out 20261103")),
    (_fix("X", none_planned=True), ("d", "")),
    (_fix("X", text="No fix is planned. Upgrade to the next product."), ("d", "no fix is planned. Upgrade to the next product")),
    (_fix("X", f"{DOWNLOAD}/9.0P1", cves=[B]), ("a", "NetApp's fix is for other CVEs of the advisory")),
    (_fix("X", f"{DOWNLOAD}/8.3.2", cves=[A]), ("f", "fixed in 8.3.2")),
    (_fix("X", f"{DOWNLOAD}/2.0", text=f"{A} remains unfixed in this release."), ("a", "NetApp says that its fix doesn't cover this CVE")),
    (_fix("X", f"{DOWNLOAD}/2.0", text=f"{B} remains unfixed in this release."), ("f", "fixed in 2.0")),
    ({"product": "X"}, ("a", "")),
    # what stands beside a release
    (_fix("X", f"{DOWNLOAD}/9.11", f"{DOWNLOAD}/9.16", text="Fixed again in 9.16 by CAIQUM-6257."), ("f", "fixed in 9.11, 9.16; fixed again in 9.16 by CAIQUM-6257")),
    (_fix("X", f"{DOWNLOAD}/9.14", text="Fixed by CAIQUM-6190 in 9.16."), ("f", "fixed in 9.16")),
    (_fix("X", f"{DOWNLOAD}/4.1", text="Fixed under bug 1403434. After upgrading run the command \"yum remove squid\"."), ("f", 'fixed in 4.1; after upgrading run the command "yum remove squid"')),
    # not out yet, or no fix at all
    (_fix("X", text="A fix is planned for version 9.2."), ("a", "a fix is planned for version 9.2")),
    (_fix("X", "https://github.com/kubernetes/kubernetes/issues/71411"), ("a", "what NetApp links as the fix is a report of the flaw")),
    (_fix("X", text=HEARTBLEED), ("a", "no release with the fix is named; after it, reissue the certificates and change the passwords")),
    (_fix("X", f"{DOWNLOAD}/3.2", text=HEARTBLEED), ("f", "fixed in 3.2; after it, reissue the certificates and change the passwords")),
    (_fix("X", "https://mysupport.netapp.com/NOW/apbu/smi-s/", text=HEARTBLEED), ("f", "fix linked in the advisory; after it, reissue the certificates and change the passwords")),
    # the user's own hands
    (_fix("X", text="Disable the REST API."), ("w", "disable the REST API")),
    (_fix("X", "https://kb.netapp.com/how_to_turn_it_off"), ("w", "workaround linked in the advisory")),
    (_fix("X", JAVA, text="To resolve, update Java to a fixed version where the GUI is launched."), ("w", "to resolve, update Java to a fixed version where the GUI is launched")),
    (_fix("X", JAVA), ("w", "workaround linked in the advisory")),
    (_fix("X", "https://kb.netapp.com/samba", text="Follow the linked instructions to upgrade Samba."), ("w", "follow the linked instructions to upgrade Samba")),
    (_fix("X", text="Apply Novell SLES security patches."), ("w", "apply Novell SLES security patches")),
])
def test_what_netapp_does_about_an_affected_product(fix, row):
    assert netapp.answer(fix, A, 'See <a href="https://kb.netapp.com/how_to_turn_it_off">this article</a>', "ONTAP 9") == [row]


@pytest.mark.parametrize("product, pages, detail", [
    ("NetApp SolidFire & HCI Management Node", {"netapp-hci": ["1.10"], "element-software": ["12.5"]}, "fixed in Element 12.5, NetApp HCI 1.10"),
    ("NetApp SolidFire & HCI Storage Node (Element Software)", {"element-software": ["12.8"]}, "fixed in 12.8"),
    ("System Manager 9.x", {"ontap9": ["9.8P7", "9.7P16"]}, "fixed in ONTAP 9.7P16, 9.8P7"),
    ("ONTAP 9", {"ontap9": ["9.8P7"], "ontap": ["9.1P20"]}, "fixed in 9.1P20, 9.8P7"),
    ("E-Series BIOS", {"eseries-santricityos": ["11.70.3"]}, "fixed in SANtricity OS 11.70.3"),
    ("E-Series SANtricity OS Controller Software", {"eseries-santricityos": ["11.70.3"]}, "fixed in 11.70.3"),
    ("StorageGRID BMC (BMC)", {"storagegrid": ["12.1"]}, "fixed in StorageGRID 12.1"),              # firmware has versions of its own
    ("SnapCenter", {"scv": ["4.7P1"]}, "fixed in SnapCenter Plug-in for VMware vSphere 4.7P1"),
    ("SnapCenter Plug-in for VMware vSphere", {"scv": ["4.7P1"]}, "fixed in 4.7P1"),
    ("OnCommand Workflow Automation", {"ocwfa": ["5.1"], "ocwfa_linux": ["5.1"]}, "fixed in 5.1"),              # pages of its own
])
def test_a_release_of_another_product_is_told_with_its_name(product, pages, detail):
    fix = _fix(product, *(f"{SITE}/{page}/downloads-tab/download/62654/{r}" for page, releases in pages.items() for r in releases))
    assert netapp.answer(fix, A, "", product) == [("f", detail)]
    old = _fix(product, *(f"https://mysupport.netapp.com/NOW/download/software/{page}/{r}/" for page, releases in pages.items() for r in releases))
    assert netapp.answer(old, A, "", product) == [("f", detail)]


def test_what_was_read_by_hand():
    release = "9.99P1"
    said = lambda text, cve: netapp.answer(_fix("X", f"{DOWNLOAD}/{release}", text=text + " and so on."), cve, "", "X")
    for text, readings in netapp.READ.items():
        for cve in (A, *filter(None, readings)):
            rows = said(text, cve)
            assert rows == [(status, detail.replace("{}", release)) for status, detail in readings.get(cve, readings[""])] and all(d and "{" not in d for _, d in rows), text
    # the ones where a link to a release alone would say "fixed"
    first = {text[:24]: [status for status, _ in said(text, A)] for text in netapp.READ}
    assert first["Versions 9.13 and 9.14 a"] == ["a"] and first["E-Series SANtricity Stor"] == ["f", "w"]
    assert first["Partial fix available vi"] == first["Fixed by bug 1185801"] == first["https://docs.netapp.com/"] == ["w"]
    assert said("There are no plans to produce a fix for CVE-2021-44228 on versions 9.6 or 9.8", "CVE-2021-44228") == [("f", "fixed in 9.99P1; no fix is planned for 9.6 and 9.8")]
    for (advisory, cve), (product, rows) in netapp.INSTEAD.items():
        got = _said(_advisory([cve or A], clear=[product, "SnapCenter"], number=advisory))[cve or A]
        assert got == {product: set(rows), "SnapCenter": {("n", "")}} and all(len(detail) <= 160 for _, detail in rows)
    for (advisory, cve), (product, models) in netapp.ON_THESE.items():
        bios = _fix(f"{product} - 8300/8700/A400", FIRMWARE_PAGE, text="First fixed under bug 1456634 in BIOS versions: 10.14, 11.15, 12.12, 13.13, 14.8, 16.7, 17.7")
        got = _said(_advisory([cve], [bios["product"]], number=advisory, fixes=[bios]))[cve][product]
        assert got == {("f", f"{models}; fixed in BIOS 10.14, 11.15, 12.12, 13.13, 14.8, 16.7, 17.7")}
    for advisory, (products, step) in netapp.BESIDES.items():
        nodes = ["NetApp SolidFire & HCI Management Node", "NetApp HCI Baseboard Management Controller (BMC) - H610C", "Element HealthTools"]
        got = _said(_advisory([A], nodes, number=advisory, fixes=[_fix(p, f"{DOWNLOAD}/1.8P1") for p in nodes[1:]] + [_fix(nodes[0], none_planned=True)]))[A]
        assert [step in detail for rows in got.values() for _, detail in rows] == [False, bool(products.search("(BMC)")), bool(products.search("Element HealthTools"))]
    for advisory, (how, by_name) in netapp.BY_HAND.items():
        for product, cves in by_name.items():
            got = _said(_advisory([*cves, A], [product], number=advisory))
            assert all({s for s, _ in got[c][product]} == {"a"} for c in cves)
            assert got[A][product] == {("n", "")} if how == "only" else all(s == "a" and "doesn't name this CVE" in d for s, d in got[A][product]), advisory


def test_an_advisory_that_netapp_changes_after_it_was_read_by_hand_is_one_for_a_person(tmp_path, monkeypatch):
    """Until somebody has read it again, the worse of two answers counts: what was read there, and what the rules make of the new version."""
    product, look, path = "Brocade Fabric Operating System Firmware", [], tmp_path / "list.json"

    def said(day: str | None, number: str = "ntap-20231124-0010", cve: str = "CVE-2023-4162", of: str = product, **lists) -> set[str]:
        look.clear()
        path.write_text(json.dumps([_advisory([cve, A], number=number, **lists or {"clear": [product, "SnapCenter"]}) | {"updated_date": day}]))
        ((_, _, _, by_cve),) = tables.READERS["netapp"]({"base": "https://security.example/", "look": look}, path)
        return {status for (status, _), products in by_cve[cve].items() if ("NetApp", of) in products}
    assert said("2026-12-25T09:00:00Z") == said(None) == {"a"} and not look
    assert said("2026-12-26T09:00:00Z") == {"a"}                                             # the list has cleared it all along
    assert look == ["NetApp has changed ntap-20231124-0010, which was read by hand on 2026-12-25. Until somebody reads it again, the worse of two answers counts (READ_ON in netapp.py)"]
    monkeypatch.setitem(netapp.READ_ON, "ntap-20231124-0010", "2026-12-26")
    assert said("2026-12-26T09:00:00Z") == {"a"} and not look and netapp.READ_ON[""] == "2026-12-25"
    # "affected by CVE-2020-12360 and CVE-2020-24486" alone, says the entry
    bios = {"number": "ntap-20210702-0002", "cve": "CVE-2020-24487", "of": "FAS/AFF BIOS", "affected": ["FAS/AFF BIOS"]}
    assert said("2026-12-25", **bios) != said("2026-12-26", **bios) == {"a"}
    for table, number in ((netapp.BESIDES, "ntap-20161017-0001"), (netapp.ON_THESE, "ntap-20190802-0003"), (netapp.INSTEAD, "ntap-20190404-0003")):
        assert any(number in key for key in table) and said("2026-12-26", number, clear=["SnapCenter"]) is not None and len(look) == 1
    said("2026-12-26", "ntap-20261201-0001")
    assert not look


def test_who_gave_a_cve_is_looked_up_for_the_products_of_others(tmp_path):
    """In "IBM Java" advisories, NetApp's "not affected" is about IBM's copy of a library that is somebody else's."""
    cvebase.write(tmp_path, [{"cve": c, "cna": who, "published": "2026-12-01", "score": "", "basis": "", "ssvc": "", "cpes": []} for c, who in ((A, "ibm"), (B, "redhat"))])
    path = tmp_path / "list.json"
    path.write_text(json.dumps([_advisory([A, B], clear=["SnapCenter"], title="IBM Java Vulnerabilities in NetApp Products")]))
    read = lambda **feed: {cve for _, _, _, by_cve in tables.READERS["netapp"]({"base": "https://security.example/", **feed}, path) for cve, rows in by_cve.items() if rows}
    assert read(data=tmp_path) == {A} and read() == set()


def test_a_version_that_is_newer_than_the_fix_isnt_the_part_that_got_it():
    """NetApp's list says "7.2 and above" for a fix in 7.0, too."""
    vsc = "Virtual Storage Console for VMware vSphere 7.2 and above"
    row = lambda release: _said(_advisory([A], [vsc], fixes=[_fix(vsc, f"{DOWNLOAD}/{release}")]))[A]["Virtual Storage Console for VMware vSphere"]
    assert row("7.0") == {("f", "fixed in 7.0")} and row("7.2.1") == {("f", "7.2 and above; fixed in 7.2.1")}


@pytest.mark.parametrize("workarounds, status", [
    ("None at this time.", "a"), ("<p>None.</p>", "a"), ("", "a"),
    ("Block port 8443 at the firewall.", "w"),                                              # for every product
    ("SnapCenter: Turn off the plug-in.", "w"),
    ("OnCommand Insight: Turn off the plug-in.", "a"),                                      # another product's
    ("If a product requires JRE but does not include it, please update JRE to a fixed version.", "a"),
])
def test_a_workaround_counts_for_the_products_it_names(workarounds, status):
    assert {s for s, _ in _said(_advisory([A], ["SnapCenter"], workarounds=workarounds))[A]["SnapCenter"]} == {status}


def test_a_workaround_against_another_flaw():
    said = _said(_advisory([A, B], ["SnapCenter"], workarounds=f"SnapCenter: To mitigate {A}, turn off the plug-in."))
    assert {c: {s for s, _ in rows["SnapCenter"]} for c, rows in said.items()} == {A: {"w"}, B: {"a"}}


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
    ([ERIES + " 11.x"], f"<br><br>{ERIES} 11.x is only affected by: <br>{A} on all versions<br>{C} on 11.60.x", {ERIES: "a p a"}),
    (["ONTAP 9"], f"ONTAP 9:<br>{A} affects only 9.12.1 and higher. <br>{B} no impact.<br>{C} affects all full support versions.", {"ONTAP 9": "a n a"}),
    # what it doesn't have
    (["OnCommand Insight", "SnapCenter"], f"OnCommand Insight:<br>Affected by all covered CVEs except {A}.", {"OnCommand Insight": "n a a", "SnapCenter": "a a a"}),
    (["OnCommand Insight", "SnapCenter"], f"Products not affected by {B}: <br>OnCommand Insight, SnapCenter", {"OnCommand Insight": "a n a", "SnapCenter": "a n a"}),
    # the CVEs named without "only": the list still has the product for all of them
    (["StorageGRID", "SnapCenter"], f"StorageGRID (formerly StorageGRID Webscale):<br>Affected in all Full Support versions: {A}", {"StorageGRID": "a a a", "SnapCenter": "a a a"}),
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


def test_a_flaw_that_the_advisory_isnt_about_sorts_nothing():
    """"Affected only by CVE-2023-40258", in an advisory on CVE-2022-40258: NetApp mistyped it, and the product isn't cleared by that."""
    said = _said(_advisory([A, B], ["SnapCenter"], impact="SnapCenter is only affected by CVE-2025-1001."))
    assert said[A]["SnapCenter"] == said[B]["SnapCenter"] == {("a", "one status for the advisory's 2 CVEs")}


@pytest.mark.parametrize("impact, listed, row", [
    ("SnapCenter: Affected only in version 4.1.", "a", ("a", "affected only in version 4.1")),
    ("SnapCenter:<br>Versions 4.1 through 4.6 are Affected.", "a", ("a", "versions 4.1 through 4.6 are affected")),
    ("SnapCenter is affected only when configured to use RADIUS.", "a", ("a", "affected only when configured to use RADIUS")),
    ("SnapCenter is affected.", "a", ("a", "")),
    ("SnapCenter: Not affected in versions 4.1 and higher.", "a", ("a", "not affected in versions 4.1 and higher")),
    # the list clears it, and the text doesn't
    ("SnapCenter: Affected in versions 4.1 and higher.", "n", ("a", "affected in versions 4.1 and higher, says the text; NetApp's list says not affected")),
    (f"SnapCenter: Affected only by {A}.", "n", ("a", "affected, says the text; NetApp's list says not affected")),
    ("SnapCenter: Versions 4.1 and above are not affected.", "n", ("p", "versions 4.1 and above are not affected")),
    # "not affected" on a condition
    ("SnapCenter is not affected in its default configuration with remote login disabled.", "n", ("p", "SnapCenter is not affected in its default configuration with remote login disabled")),
    ("SnapCenter: OpenSSL was removed in 9.8P8.", "n", ("p", "SnapCenter: OpenSSL was removed in 9.8P8")),
    ("SnapCenter is not affected.", "n", ("n", "")),
    # a product's name in the middle of what is said under another one's heading
    ("StorageGRID:<br>Affected only in 9.20.1 resulting in limited duration SnapCenter Denial of Service.", "n", ("n", "")),
])
def test_what_the_text_says_about_versions_and_settings(impact, listed, row):
    said = _said(_advisory([A], ["StorageGRID", *["SnapCenter"] * (listed == "a")], ["SnapCenter"] * (listed == "n"), impact=f"It may lead to data loss.<br><br>{impact}"))
    assert said[A]["SnapCenter"] == {row}


def test_each_cve_has_its_own_versions():
    said = _said(_advisory([A, B, C], ["ONTAP 9"], impact=f"ONTAP 9 affected only by {A} (9.8-9.9.1) and {B} (9.5-9.9.1)."))
    assert {c: rows["ONTAP 9"] for c, rows in said.items()} == {A: {("a", "affected in 9.8-9.9.1")}, B: {("a", "affected in 9.5-9.9.1")}, C: {("n", "")}}
    said = _said(_advisory([A, B], ["ONTAP 9"], impact=f"ONTAP 9:<br>{A} affects only 9.12.1 and higher.<br>{B} affects all full support versions."))
    assert said[A]["ONTAP 9"] == {("a", "affects only 9.12.1 and higher")}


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
    assert site.asked == [0, 1, 2, 3]                                                       # each page begins with the last advisory of the one before
    (feed,) = (f for f in feeds.load_config(ROOT / "catalog/statement_feeds.yaml") if f["id"] == "netapp")
    assert fetch.SLOWLY[urlsplit(feed["base"]).hostname] == 2 and feed["settles"]


def test_an_advisory_that_moved_while_the_list_was_read_is_found_the_second_time(monkeypatch):
    site = _Site(monkeypatch, [2, 3, 4], [1, 2, 3, 4])                                      # 1 came in after the first page
    assert _read() == [f"https://security.netapp.com/advisory/ntap-{n}" for n in range(1, 5)]
    assert site.asked == [0, 1, 0, 1, 2]
    site = _Site(monkeypatch, [1, 2, 3, 4], [2, 3, 4])                                      # 1 was taken back after the first page, and 3 moved up to it
    assert _read() == [f"https://security.netapp.com/advisory/ntap-{n}" for n in range(2, 5)]
    assert site.asked == [0, 1, 0, 1]
    site = _Site(monkeypatch, [1, 2, 3, 4], [2, 3, 4, 5])                                   # 1 was taken back and 5 came in: there are as many as before
    assert _read() == [f"https://security.netapp.com/advisory/ntap-{n}" for n in range(2, 6)]
    assert site.asked == [0, 1, 0, 1, 2]


def test_a_list_that_stays_incomplete_is_an_error(monkeypatch):
    site = _Site(monkeypatch, [1, 1, 2])
    with pytest.raises(fetch.FetchError, match="1 of 3 advisories"):
        _read()
    assert len(site.asked) == 4


def test_no_page_is_asked_for_when_the_time_is_up(monkeypatch):
    site = _Site(monkeypatch, [1, 2, 3])
    with pytest.raises(fetch.FetchError, match="no time left"):
        list(tables.READERS["netapp"]({"base": "https://security.example/", "until": time.monotonic() - 1}, None))
    assert not site.asked


# ---------------------------------------------------------------- what may change in a night

def test_a_publisher_that_settles_hundreds_at_once_isnt_held_back(tmp_path, monkeypatch):
    """What was "under investigation" gets its answer. A flaw that comes back still counts, and so does an answer for very many of its CVEs at once."""
    then = lambda before, after: drift.change(before, after, settling=True)
    assert drift.change({1: "i"}, {1: "n"}) == "other" and then({1: "i"}, {1: "n"}) == then({1: "ip"}, {1: "f"}) == "settled" and then({1: "i"}, {1: "a"}) == ""
    assert then({1: "i", 2: "n"}, {1: "n", 2: "a"}) == "back" and then({1: "a"}, {1: "n"}) == then({1: "i", 2: "a"}, {1: "n", 2: "n"}) == then({1: "in"}, {1: "n"}) == "other"

    cves, config = [f"CVE-2026-{n}" for n in range(1001, 1101)], tmp_path / "feeds.yaml"
    local, data = tmp_path / "list.json", tmp_path / "data"

    def night(settles: bool, settled: int, **lists) -> dict:
        config.write_text(json.dumps({"feeds": [{"id": "netapp", "name": "NetApp", "kind": "snapshot", "reader": "netapp", "settles": settles}]}))
        local.write_text(json.dumps([_advisory([c], number=f"ntap-{c}", **(lists if n < settled else {"looking": ["SnapCenter"], "clear": ["StorageGRID"]})) for n, c in enumerate(cves)]))
        (result,) = feeds.run(config, tmp_path / "none.yaml", data, tracked=set(), local=local, log=lambda *_: None)
        return result

    both = {"clear": ["SnapCenter", "StorageGRID"]}
    assert "error" not in night(False, 0)
    assert "another answer" in night(False, 15, **both)["held"][0]
    assert "error" not in night(True, 15, **both)
    assert "75 of 100 advisories that were under investigation have an answer at once" in night(True, 90, **both)["held"][0]
    assert 'hardly a statement says "under investigation" (85 did, and 1 do now)' in night(True, 99, **both)["held"][0]
    assert "held" in night(True, 99, affected=["StorageGRID"], clear=["SnapCenter"])
    by_cve = {cve: {g[0] for g in groups} for cve, _, groups, *_ in Store(data / "statements" / "netapp").entries(2026)}
    assert [by_cve[c] for c in (cves[0], cves[-1])] == [{"n"}, {"i", "n"}]


def test_a_list_that_is_empty_in_every_advisory_stops_the_reading(tmp_path):
    """NetApp keeps what stood there somewhere else then. 5,085 answers "under investigation" would be gone."""
    full = _advisory([A], ["SnapCenter"], ["StorageGRID"], ["ONTAP 9"], fixes=[_fix("SnapCenter", f"{SITE}/x/downloads-tab/download/1/6.0")], workarounds="None", impact="It may.")
    full |= {"kb_rev_history": [{"date": 20261224, "comment": "Initial Public Release"}], "kb_scoring": {A: {}}, "updated_date": "2026-12-24"}
    path = tmp_path / "list.json"
    read = lambda advisories: path.write_text(json.dumps(advisories)) and len(list(tables.READERS["netapp"]({"base": "https://security.example/"}, path)))
    assert set(netapp.FIELDS) <= full.keys() and all(full[k] for k in netapp.FIELDS)
    for key in netapp.FIELDS:
        empty = [full | {key: type(full[key])()}] * 1000
        with pytest.raises(LookupError, match=f"none of its 1000 entries has anything in {key}$"):
            read(empty)
    assert read(empty[1:] + [full]) == 1000


def test_an_advisory_without_one_of_its_lists_stops_the_reading(tmp_path):
    """What is still under investigation would lose its answer, or look cleared, if a list that NetApp has renamed counted as empty."""
    for key in (*netapp.LISTS, "kb_fixes"):
        advisory = _advisory([A], ["SnapCenter"])
        del advisory[key]
        (tmp_path / "list.json").write_text(json.dumps([advisory]))
        with pytest.raises(KeyError):
            list(tables.READERS["netapp"]({"base": "https://security.example/"}, tmp_path / "list.json"))
