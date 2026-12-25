"""What a remediation really offers. The category a publisher files it under is not enough: the text decides."""

import pytest

from xenolith.sources import csaf
from xenolith.sources.csaf import index_product_tree, parse_advisory
from xenolith.statements import cisco, readers, remedies
from xenolith.statements.remedies import UNCLEAR, kept, left_out, offers, postponed, remedy, republished
from xenolith.statements.subjects import Products


def _doc(texts: dict[str, str] | None = None, products: dict[str, str] | None = None, remediations: list[dict] | None = None, publisher: str = "Acme",
         category: str = "vendor", **vulnerability) -> dict:
    """An advisory about CVE-2026-1001. `texts` are its notes (title -> text), `products` maps IDs to names; all are affected."""
    products = products or {"1": "Gateway"}
    return {"document": {"title": "An advisory", "publisher": {"name": publisher, "category": category}, "tracking": {"id": "A-1", "current_release_date": "2026-12-01T00:00:00Z"},
                         "notes": [{"title": k, "category": "general", "text": v} for k, v in (texts or {}).items()]},
            "product_tree": {"branches": [{"category": "vendor", "name": "Acme", "branches": [
                {"category": "product_name", "name": name, "product": {"product_id": pid, "name": name}} for pid, name in products.items()]}]},
            "vulnerabilities": [{"cve": "CVE-2026-1001", "product_status": {"known_affected": list(products)},
                                 "remediations": [{"product_ids": list(products), **r} for r in remediations or []], **vulnerability}]}


def _status(records: list[dict]) -> dict[str, str]:
    return {name: status for r in records for (status, _), products in r["rows"].items() for _, name in products}


# ---------------------------------------------------------------- one text

@pytest.mark.parametrize("category,text,offer", [
    ("vendor_fix", "Update to V3.1.5 or later version", "fix"),
    ("vendor_fix", "", "fix"),                                                                      # a vendor's own category, with nothing said against it
    ("vendor_fix", "For all products except CECC-D: Update planned end of Q3 2024.", "planned"),    # only announced
    ("vendor_fix", "Currently no fix is planned", "never"),
    ("vendor_fix", "The product reached its end of life. No update will be released.", "never"),
    ("vendor_fix", "Update to V17 or later version. Note: some versions are not available as a separate download.", "fix"),
    ("vendor_fix", "The update to version 2.0 will be available from October 2026 on.", "planned"),
    ("vendor_fix", "Update to version 5.2 (pending).", "planned"),
    ("vendor_fix", "Install the patch once released.", "planned"),
    ("vendor_fix", "Version 3.1 fixes most of the vulnerabilities listed above.", "unclear"),            # and this one?
    ("vendor_fix", "Uninstall the add-in from the control panel.", "advice"),
    ("vendor_fix", "Uninstall the old driver, then install version 4.2 or later.", "fix"),
    ("no_fix_planned", "", "never"),
    ("none_available", "", "none"),
    ("none_available", "A fix is planned for version 4.2.", "planned"),
    ("workaround", "Disable the web server until the update is installed.", "advice"),
    ("workaround", "There are no workarounds other than restricting access to the management interface.", "advice"),
    # Red Hat files both sentences under "workaround".
    ("workaround", "Red Hat has investigated whether a possible mitigation exists for this issue, and has not been able to identify a practical example.", ""),
    ("workaround", "Mitigation for this issue is either not available or the currently available options do not meet the Red Hat Product Security criteria.", ""),
    # A pointer to a workaround is one. A pointer to anything else says nothing.
    ("workaround", "See the security bulletin for a detailed mitigation procedure.", "advice"),
    ("workaround", "Please refer to the Red Hat knowledgebase article: https://access.redhat.com/solutions/4851251", "advice"),
    ("workaround", "https://access.redhat.com/solutions/7148487", "advice"),
    ("workaround", "See https://github.com/netty/netty/security/advisories/GHSA-ghg5-c4jg-8q5j for fixed versions and remediation guidance.", ""),
    ("workaround", "To mitigate this issue, prevent the nouveau module from being loaded and use an alternative driver if available. See https://example.com/41278 for instructions.", "advice")])
def test_a_vendors_remediation(category, text, offer):
    assert remedy(category, text) == offer


@pytest.mark.parametrize("text,offer", [
    # A vendor's own category is not enough either: these are filed as a fix, and offer none.
    ("Contact customer support", "unclear"),
    ("Contact customer support to receive patch and update information", "unclear"),
    ("https://support.example.com/cs/ww/en/view/109805562/", "unclear"),
    ("Remove the JndiLookup class from the classpath. Detailed instructions are available at https://support.example.com/cs/ww/en/view/109805562/", "advice"),
    ("Validate the integrity of the update package by verifying the hash of the file before starting FW update.", "advice"),
    ("Use the web interface to change the default usernames and passwords. Contact customer support for further assistance", "advice"),
    ("This product is not affected by any vulnerability listed in this advisory", "clear"),
    ("Die Geräte sind nicht updatefähig.", "never"),
    ("The provided fix closes the web server. Exploitation via the bridge remains possible and must be mitigated using the documented workarounds.", "none"),
    ("no remedy available as of 7/31/2024", "none"),
    # And these are fixes in few words, which would not do for a publisher that files every kind of advice there.
    ("Install Citrix NetScaler ADC 14.1-73.49 and later releases.", "fix"), ("Oracle customers with valid support contracts", "fix"),        # the vendors' words in NCSC-NL's files
    ("Click to Run", "fix"), ("Release Notes", "fix"), ("For more information visit https://access.redhat.com/errata/RHSA-2026:94460", "fix"),
    ("Upgrade Virtual NGFW V11.1.2-h3. Contact customer support to receive patch and update information", "fix"),
    ("Update SINUMERIK Integrate Client", "fix"), ("FixTool_Aug2025", "fix"), ("SP1 CP B14081", "fix"), ("Fixed on vendorside", "fix"), ("Firmware auf 1.22.2 aktualisieren", "fix"),
    ("https://support.example.com/downloads/firmware_2.1.zip", "fix"),
    ("V10.4.4 or later version does not contain ptmcast.exe", "fix"),
    ("Operation 2020 Cumulative Update 1 (CU1) or newer, if available, includes a fix for this vulnerability and is available for download here: https://community.example.com/", "fix")])
def test_what_a_vendor_files_as_a_fix_has_to_offer_one(text, offer):
    assert remedy("vendor_fix", text) == offer


def test_a_product_that_its_vendor_clears_is_not_affected_in_any_version():
    doc = _doc(products={"1": "Runtime Professional"}, remediations=[{"category": "vendor_fix", "details": "This product is not affected by any vulnerability listed in this advisory"}])
    doc["product_tree"]["branches"][0]["branches"][0]["branches"] = [{"category": "product_version_range", "name": "All versions < V16", "product": doc["product_tree"]["branches"][0]["branches"][0].pop("product")}]
    assert readers.vendor_csaf(doc)[0]["rows"] == {("n", ""): {("Acme", "Runtime Professional")}}
    rows, _ = parse_advisory(doc, "https://example.com/a.json", {"CVE-2026-1001": "a-component"}, "Acme")
    assert [(a["product"], a["cves"]["CVE-2026-1001"]) for a in rows] == [("Runtime Professional", "not_affected")]


def test_a_part_of_a_vendors_text_is_read_like_the_whole():
    text = ("| Product | Measure |\n|---|---|\n| Module for PSS 4000 | update the firmware to 1.22.2 * |\n| Base B1 | see mitigation |\n"
            "* A fix that closes CVE-2026-1002 only is part of 1.20.")
    assert _read(text, ["Module for PSS 4000", "Base B1"]) == {"Module for PSS 4000": "f", "Base B1": "w"}
    partly = "The provided fix closes the web server only. Exploitation via the bridge remains possible. Customers of Analytics Tire and Analytics Baggage may replace the runtime with version 24.1."
    assert _read(partly, ["Analytics Tire", "Analytics Baggage"]) == {"Analytics Tire": "a", "Analytics Baggage": "a"}


@pytest.mark.parametrize("category,text,offer", [
    ("mitigation", "InHand Networks recommends users upgrade to version InRouter6XX-S-V2.3.0.r5484 or later.", "fix"),
    ("mitigation", "COGE5 Version r1h07_12.esw (and newer)", "fix"),                                # an item of a list of updates
    ("mitigation", "FATEK Automation has not responded to requests to work with ICS-CERT to mitigate these vulnerabilities.", "none"),
    ("mitigation", "The affected product has been discontinued.", "never"),
    ("mitigation", "ABB has issued a customer notification as well as a patch to correct this vulnerability.", "fix"),
    # Where to read on is neither a fix nor a workaround, unless the text says that one is there.
    ("mitigation", "ZDI has published the PM Designer vulnerability. It is available at: (http://www.zerodayinitiative.com/advisories/ZDI-16-525/)", ""),
    ("mitigation", "Rockwell Automation has released a security advisory with mitigation steps that can be found at:", "advice"),
    ("mitigation", "Users of affected versions of PolyEco FM Transmitter are invited to contact Sielco customer support for additional information.", ""),
    ("mitigation", "Users should contact INVT for more information.", ""),
    ("mitigation", "Users are encouraged to contact Acme Co., Ltd. for assistance.", ""),
    ("mitigation", "Users should contact Acme to obtain the update.", "fix"),
    ("mitigation", "Users of the affected products should contact Acme and disconnect the device from the internet.", "advice"),
    ("mitigation", "Users should contact Acme; until then, block port 80.", "advice"),
    ("mitigation", "The vendor plans to release an update in the first quarter of 2027.", "planned"),
    ("vendor_fix", "Locate control system networks and remote devices behind firewalls and isolate them from business networks.", "advice"),
    ("mitigation", "If using v17 or later, utilize the Controller Log feature.", "advice"),         # for those who have v17, not a call to get it
    ("mitigation", "Users of version 10 and higher can disable the email object, if not needed.", "advice"),
    ("mitigation", "Details about the products, affected revisions and mitigations are available in report 18-0008.", "advice"),
    ("mitigation", "Acme recommends the following mitigations until patches can be applied: restrict access to port 443.", "advice"),
    ("mitigation", "Use the latest browser when accessing the application.", "advice"),
    ("mitigation", "Use SNMP v3 instead of SNMP v1, and enable TLS 1.2.", "advice"),
    ("mitigation", "Many operators have deployed cyber security solutions in accordance with the standard.", "advice"),
    ("mitigation", "The D250 is obsolete and cannot be upgraded. Acme recommends upgrading to a newer controller.", "never"),
    ("mitigation", "The product is nearing its end of life, and no further updates will be issued.", "never"),
    ("mitigation", "Acme will not be developing mitigations for this vulnerability.", "never"),
    ("mitigation", "Acme has released fixed versions as shown above, but the products cannot be updated.", "none"),
    ("mitigation", "Acme produced version 1.8.69 to fix the reported flaws; however, exploits are still successful against it.", "none"),
    ("mitigation", "Although this workaround does not correct the underlying vulnerability, it reduces the risk.", "advice"),
    ("mitigation", "Acme will update its notification when the remediation is available.", "planned"),
    ("mitigation", "All other products will receive a bugfix at the next revision.", "planned"),
    ("mitigation", "Control Suite: V36.00, 35.01, 34.02 (CVE-2026-1001)", "fix"),                 # releases, in a list of what to upgrade to
    ("mitigation", "Users who are not able to upgrade to one of the corrected versions should follow the best practices.", "unclear"),     # which are never named
    ("mitigation", "| 750-8202 | available |", "fix"),
    ("mitigation", "| 750-8203 | End of Q3 2027 |", "planned"),
    ("mitigation", "| 1068857 | Coupler TPS | FW >1.30, HW 01 | [Download](#) |", "fix"),
    ("mitigation", "VPNs may have vulnerabilities and should be updated to the most current version available.", ""),
    ("mitigation", "For more information, see the vendor's advisory.", ""),
    # An update without a version, or a release without a verb. What is updated has to be the product.
    ("mitigation", "Acme fixed the reported issues.", "fix"),
    ("mitigation", "Acme has developed updates to address this vulnerability.", "fix"),
    ("mitigation", "Acme recommends users update the affected products' firmware.", "fix"),
    ("mitigation", "Acme recommends that users update passwords regularly.", "advice"),
    ("mitigation", "Acme recommends users update their antivirus signatures.", "advice"),
    ("mitigation", "Acme recommends users upgrade to DeviceOn.", "advice"),
    ("mitigation", "Acme recommends users upgrade legacy systems.", "advice"),
    ("mitigation", "Version 2.11 available at:", "fix"),
    ("mitigation", "v1.8.4 Service Pack 01 (released November 2022)", "fix"),
    ("mitigation", "Upgrade to Vision 2019.", "fix"),
    ("mitigation", "The updated DTM versions are as follows: Bullet DTM 1.00.1, Vector DTM 1.00.1", "fix"),
    ("mitigation", "Acme has released the following mitigations/fixes:", "fix"),
    # A fix on the maker's own servers.
    ("mitigation", "The vulnerability was closed in the portal on December 19, 2024. No further action is required.", "fix"),
    ("mitigation", "Acme has confirmed that the update has been deployed for all affected chargers.", "fix"),
    ("mitigation", "Until the issue has been resolved, block port 80.", "advice"),
    ("mitigation", "Acme does not intend for this product to be connected to the internet.", "advice"),
    ("mitigation", "Acme plans an update in the fourth quarter.", "planned"),
    ("mitigation", "When the supplier releases its update, Acme will test it.", "planned"),
    ("mitigation", "Older modules are not capable of accepting the update.", "none"),
    ("mitigation", "Acme has released the fixed version, but updating the product to the fixed version is not available.", "none"),
    ("vendor_fix", "Update to V8.3. Notice that in order to update, a new hardware version is required.", "none"),
    ("vendor_fix", "Update to V8.3. Notice that in order to update, a new hardware version if required.", "none"),
    ("vendor_fix", "Update to V8.3. Notice that in order to update", "none"),
    ("vendor_fix", "Update to V8.3. In order to update the device, use the web interface.", "fix")])
def test_a_coordinators_remediation_has_to_name_the_update(category, text, offer):
    assert remedy(category, text, trusted=False) == offer


def test_a_pointer_to_another_cves_mitigation():
    text = 'Please refer to the "Mitigation" section of CVE-2018-16509 : https://access.redhat.com/security/cve/cve-2018-16509'
    assert remedy("workaround", text, "CVE-2018-10194") == "advice"
    assert remedy("workaround", "CVE-2018-16509: see the mitigations in section 4.", "CVE-2018-10194") == ""


def test_a_text_about_several_cves_answers_for_each():
    text = "CVE-2026-1001 is fixed in 1.7.3. For CVE-2026-1002 no fix is planned."
    assert remedy("vendor_fix", text, "CVE-2026-1001") == "fix" and remedy("vendor_fix", text, "CVE-2026-1002") == "never"
    for text in ("Version 7.2.5 fixes all vulnerabilities above except CVE-2026-1002.", "CVE-2026-1002 does not have a fix in place. CVE-2026-1001 is fixed in 2.1."):
        assert [remedy("mitigation", text, cve, trusted=False) for cve in ("CVE-2026-1001", "CVE-2026-1002")] == ["fix", "none"]


# ---------------------------------------------------------------- one advisory

def _read(text: str | list[str], names: list[str], *, category: str = "vendor_fix", loose: bool = False, supplier: str = "", **vulnerability) -> dict[str, str]:
    """Product name -> status, for an advisory with one text (or a list of texts) filed under all of its products."""
    texts = [text] if isinstance(text, str) else text
    doc = _doc(products={str(n): name for n, name in enumerate(names)}, remediations=[{"category": category, "details": t} for t in texts],
               publisher="CISA" if loose else "Acme", category="coordinator" if loose else "vendor", **vulnerability)
    if supplier:
        doc["product_tree"]["branches"][0]["name"] = supplier
    return _status(readers.vendor_csaf(doc, loose_categories=loose))


@pytest.mark.parametrize("loose", [False, True])
@pytest.mark.parametrize("text,statuses", [
    ("Update Gate 200/250 to version 7.3.0 or later. Gate 300 is EOL and will not receive any further updates.", {"Gate 200/250": "f", "Gate 300": "d"}),
    ("The problem is corrected in the following versions:\n- Panel 4100: 1.09\n- Panel 910: No patch will be released", {"Panel 4100": "f", "Panel 910": "d"}),
    ("For the following products we recommend upgrading: Counter 6x to version 3.84. For the other products there will be no updates available.",
     {"Counter 6x": "f", "Thermograph": "d", "Air Quality": "d"}),
    ("### Fixed firmware\n\n| Article | Status |\n|---|---|\n| 750-8202 | available |\n| 750-8203 | End of Q3 2027 |", {"750-8202": "f", "750-8203": "a"}),
    ("Patches are available for the F10 platform and will be available in May for the F20 platform.", {"F10 platform": "f", "F20 platform": "a"}),
    ("Update Suite One to version 3.1 or higher and update Portal Two to version 3.2 or higher.", {"Suite One": "f", "Portal Two": "f"}),
    ("Update the following products to version 4.24.0.0. The release of this version is planned for February 2099.", {"Suite One": "a", "Portal Two": "a"}),
    ("Update to version 4.24.0.0. This version is scheduled for February 2099.", {"Suite One": "a", "Portal Two": "a"}),
    ("Update to version 4.24.0.0. The update is available on our website.", {"Suite One": "f", "Portal Two": "f"}),
    ("Migrate from the Relay 300 to the Relay 500. Update the Relay 500 to version 2.0.", {"Relay 300": "w", "Relay 500": "f"})])
def test_one_text_for_several_products_is_read_product_by_product(text, statuses, loose):
    assert _read(text, list(statuses), loose=loose) == statuses


@pytest.mark.parametrize("texts,statuses", [
    ("Safety CPU R08/16SFCPU: update to version 27 or later.", {"Safety CPU R08SFCPU": "f", "Safety CPU R16SFCPU": "f", "Process CPU R08PSFCPU": "l"}),      # two models in one word
    ("Update the EM 2400 to version 16.", {"Pump EM2400": "f", "Pump EM1200": "l"}),
    ("For the models listed in this advisory, install version 5.1.", {"Alpha 10": "f", "Beta 20": "f"}),
    ("If Suite One is installed on the same PC, update Portal Two to version 3.2.", {"Suite One": "l", "Portal Two": "f"}),
    # Another product is no update of this one, whatever version of it is named.
    ("The Controller 1100 is phased out. Users of the Controller 1100 should migrate to the CTX1400 and apply version 21.006.", {"Controller 1100": "w", "Gateway 22": "a"}),
    (["Migrate to the CTX1400 and apply version 21.006.", "Block port 80 at the firewall."], {"Controller 1100": "w"}),
    (["Upgrade to version 4.1 on the Module 2558, which is the successor to the Module 2556.", "Disable the web server."], {"Module 2556": "w"}),
    (["Version 7.2 fixes all vulnerabilities above except CVE-2026-1001.", "Restrict access to port 80."], {"Panel 9": "w"})])
def test_whom_a_coordinators_sentence_is_about(texts, statuses):
    assert _read(texts, list(statuses), loose=True, category="mitigation") == statuses


def test_a_coordinators_text_leaves_open_what_it_does_not_say():
    names = ["Stratix 5410", "Stratix 5700"]
    named = "Update the Stratix 5410 to version 15.2(9)E or later."
    assert _read(named, names, loose=True) == {"Stratix 5410": "f", "Stratix 5700": "l"}                              # named beside it, with nothing said about an update
    assert _read(["Update to the latest firmware.", "Restrict access to port 80."], names, loose=True) == dict.fromkeys(names, "f")      # one supplier, one text for all
    several = _read("Patches have been released by the major vendors.", ["Alpha Router", "Beta Clock"], loose=True, supplier="Alpha; Beta")
    assert several == {"Alpha Router": "l", "Beta Clock": "l"}                                                      # "the vendors": which of these two?
    detail = readers.vendor_csaf(_doc(products={"1": "Stratix 5410", "2": "Stratix 5700"}, remediations=[{"category": "mitigation", "details": named}], publisher="CISA",
                                      category="coordinator"), loose_categories=True)[0]["rows"]
    assert {status: text for status, text in detail}["l"] == UNCLEAR


def test_a_watchlist_row_says_that_the_advisory_is_unclear_about_a_fix():
    remediations = [{"category": "mitigation", "details": "Update the Stratix 5410 to version 15.2(9)E or later."}, {"category": "mitigation", "details": "Block port 80 at the firewall."}]
    doc = _doc(products={"1": "Stratix 5410", "2": "Stratix 5700"}, remediations=remediations, publisher="CISA", category="coordinator")
    rows, _ = parse_advisory(doc, "https://example.com/a.json", {"CVE-2026-1001": "a-component"}, "CISA", loose_categories=True)
    said = {a["product"]: (a["cves"]["CVE-2026-1001"], a["version"]) for a in rows}
    assert said["Stratix 5410"][0] == "fixed" and UNCLEAR not in said["Stratix 5410"][1]
    assert said["Stratix 5700"] == ("workaround", UNCLEAR)


def test_a_model_that_the_advisory_does_not_list_is_not_one_of_its_products():
    text = "As the MX8000 Dual has been out of support since 2017, Acme recommends a replacement."
    assert _read(text, ["Scanner 64", "Scanner Big Bore"], loose=True, category="mitigation") == {"Scanner 64": "a", "Scanner Big Bore": "a"}


def test_a_vendors_text_for_one_product_is_about_that_product():
    products = {"1": "Scanner 111", "2": "Counter 800"}
    texts = [{"category": "vendor_fix", "details": "Update to version V1.04. It holds the same fix as the Counter 800. No update is planned for the web server.", "product_ids": ["1"]},
             {"category": "workaround", "details": "Block port 30718.", "product_ids": ["2"]}]
    assert _status(readers.vendor_csaf(_doc(products=products, remediations=texts))) == {"Scanner 111": "f", "Counter 800": "w"}


def test_a_fixed_release_in_the_file_counts_before_a_general_refusal():
    text = "Fixed versions are available for the items listed as fixed. A fix for discontinued products is not planned."
    doc = _doc(products={"1": "Coupler PN", "2": "Coupler ETH"}, remediations=[{"category": "vendor_fix", "details": text}])
    doc["product_tree"]["branches"][0]["branches"][0]["product"]["name"] = "Coupler PN"
    doc["product_tree"]["branches"][0]["branches"].append({"category": "product_name", "name": "Coupler PN", "product": {"product_id": "3", "name": "Coupler PN 1.31"}})
    doc["vulnerabilities"][0]["product_status"]["fixed"] = ["3"]
    assert _status(readers.vendor_csaf(doc)) == {"Coupler PN": "f", "Coupler ETH": "d"}


@pytest.mark.parametrize("text,named", [
    ("Update Stratix 5410 to 15.2.", {"Stratix 5410"}), ("Use SNMP v3.", set()), ("Update D2-250-1 to 4.91.", {"D2-250-1"}), ("D2-240/250 is obsolete.", {"D2-240", "D2-250", "D2-250-1"}),
    ("Acme Automation recommends updating.", set()),                                # the supplier's own name, which one of its products carries
    ("Apply V7.01 HF01 or Update 5.", set()), ("Stratix switches", {"Stratix 5410", "Stratix 5700"})])
def test_which_products_a_sentence_names(text, named):
    names = ["Stratix 5410", "Stratix 5700", "D2-240", "D2-250", "D2-250-1", "Acme Automation Wizard", "Update 5 Tool"]
    assert Products({str(n): ("Acme Automation", name) for n, name in enumerate(names)}).named(text)[0] == named


@pytest.mark.parametrize("text,named", [
    ("Update the 5232 Series.", {"AWK-5232 Series"}), ("No updates are planned for the AWK-5222 Series.", {"AWK-5222 Series"}),                     # "series" is no part of a name that tells them apart
    ("New firmware is out for Series B.", {"1766 Series B"}), ("Update the C-series to 2.9.", {"PTP C-series"}), ("A series of updates follows.", set()), ("Windows analytics", set())])
def test_series_is_a_word_that_every_name_has(text, named):
    names = ["AWK-5232 Series", "AWK-5222 Series", "1766 Series A", "1766 Series B", "PTP C-series", "Windows Analytics Sensor"]
    assert Products({str(n): ("Acme", name) for n, name in enumerate(names)}).named(text)[0] == named


def test_a_supplier_that_lists_several_companies_and_a_name_that_is_none():
    def read(supplier: str, *names: str, title: str = "") -> list[tuple[str, str, str]]:
        tree = {"branches": [{"category": "vendor", "name": supplier, "branches": [{"category": "product_name", "name": name, "branches": [
            {"category": "product_version", "name": "1.2", "product": {"product_id": name, "name": name}}]} for name in names]}]}
        return [(info["vendor"], info["product"], info["version"]) for info in index_product_tree(tree, title, title)[0].values()]
    assert read("ABB ; Cisco ; Red Lion; Siemens", "Red Lion RAM 9000", "Siemens ROX 1", "Clock") == \
        [("Red Lion", "Red Lion RAM 9000", "1.2"), ("Siemens", "Siemens ROX 1", "1.2"), ("ABB ; Cisco ; Red Lion; Siemens", "Clock", "1.2")]
    assert read("Johnson Controls, Inc.", "Johnson Controls Metasys")[0][0] == "Johnson Controls, Inc."                 # one company
    assert read("Rockwell Automation", "Series B", title="Rockwell Automation 1734-AENTR Series B and Series C (Update A)") == [("Rockwell Automation", "1734-AENTR Series B and Series C", "Series B 1.2")]
    assert read("Spacelabs", "Windows XP", title="Spacelabs Telemetry Receiver") == [("Spacelabs", "Telemetry Receiver", "Windows XP 1.2")]
    assert read("Microsoft", "Windows 10", title="Microsoft Security Update Guide")[0][1] == "Windows 10"


def test_a_flaw_that_cannot_be_patched_has_no_fix():
    vuln = _doc(remediations=[{"category": "mitigation", "details": "Rockwell Automation has determined this vulnerability cannot be mitigated with a patch."},
                              {"category": "mitigation", "details": "Update to firmware version 20.011 or later to use Logix Designer Change Detection."}])["vulnerabilities"][0]
    assert "fix" not in offers(vuln, {}, Products({"1": ("Acme", "Gateway")}), loose=True)["1"]


def test_cisa_republishes_some_vendors_files_with_the_vendors_categories():
    advice = [{"category": "vendor_fix", "details": "Update Gateway"}]
    notes = {"Advisory Conversion Disclaimer": "This ICSA is a verbatim republication of Acme A-1 from a direct conversion of the vendor's CSAF advisory."}
    own, theirs = _doc({"Summary": "CISA wrote this."}, remediations=advice, publisher="CISA", category="coordinator"), _doc(notes, remediations=advice, publisher="CISA", category="other")
    assert not republished(own) and republished(theirs)
    assert _status(readers.vendor_csaf(own, loose_categories=True)) == {"Gateway": "a"} and _status(readers.vendor_csaf(theirs, loose_categories=True)) == {"Gateway": "f"}


# ---------------------------------------------------------------- a release in the "fixed" list that is still to come

def _announced(*texts: str) -> dict:
    """An advisory in the way HPE writes them: two branches of one product with the release that closes each, and a second product."""
    release = lambda pid, version: {"category": "product_version", "name": version, "product": {"product_id": pid, "name": version}}
    doc = _doc(remediations=[{"category": "vendor_fix", "details": text, "product_ids": ["a", "b"]} for text in texts])
    doc["product_tree"]["branches"][0]["branches"] = [
        {"category": "product_name", "name": "Edge", "branches": [release("a", "5.1.0 and below"), release("a1", "5.1.1"), release("a2", "5.2.1")]},
        {"category": "product_name", "name": "Core", "branches": [release("b", "2.5.8.13 and below"), release("b1", "2.5.8.14")]}]
    doc["vulnerabilities"][0]["product_status"] = {"known_affected": ["a", "b"], "fixed": ["a1", "a2", "b1"]}
    return doc


def test_a_fixed_release_that_the_text_only_announces():
    doc = _announced("Upgrade Edge to 5.1.1 and above, or 5.2.1 and above (ETA: Q2 2099).", "Upgrade Core to 2.5.8.14 and above (ETA: First half of January 2099).")
    (record,) = readers.vendor_csaf(doc)
    assert record["rows"] == {("f", "fixed in 5.2.1 (announced, Q2 2099), 5.1.1; affected 5.1.0 and below"): {("Acme", "Edge")},
                              ("a", "2.5.8.13 and below; a fix is announced"): {("Acme", "Core")}}
    rows, _ = parse_advisory(doc, "https://example.com/a.json", {"CVE-2026-1001": "a-component"}, "Acme")
    assert {a["product"]: a["cves"]["CVE-2026-1001"] for a in rows} == {"Edge": "fixed", "Core": "affected"}


@pytest.mark.parametrize("said,today,announced", [
    ("(ETA: Q2 2027)", "2027-06-30", True), ("(ETA: Q2 2027)", "2027-07-01", True), ("(ETA: Q2 2027)", "2028-01-01", False),      # long past, it counts as kept
    ("(ETA: TBD)", "2027-12-01", True), ("(ETA: TBD)", "2028-07-01", False),                                                      # and "to be decided" holds for a year
    ("is planned for May 2027", "2027-05-31", True), ("(released in May 2027)", "2026-12-24", False)])
def test_how_long_an_announcement_holds(said, today, announced):
    doc = _announced(f"Upgrade Core to 2.5.8.14 {said}.")
    names, _ = index_product_tree(doc["product_tree"], "Acme")
    read, labels = postponed(doc, names, today)
    status = read["vulnerabilities"][0]["product_status"]
    assert ("b1" not in status["fixed"]) == announced == ("announced" in labels["b1"]["version"])
    assert {"a1", "a2"} <= set(status["fixed"])


@pytest.mark.parametrize("today,state,status", [("2027-06-30", "planned", "a"), ("2027-07-01", "unclear", "l"), ("2027-12-31", "unclear", "l"), ("2028-01-01", "fix", "f")])
def test_an_announced_day_that_has_just_passed_proves_nothing(monkeypatch, today, state, status):
    """A file that was not revised since says neither that the update is out nor that it is late."""
    class Clock:
        @staticmethod
        def today():
            return type("Day", (), {"isoformat": staticmethod(lambda: today)})
    assert kept("2027-06-31", today) == state
    monkeypatch.setattr(remedies, "date", Clock)
    (record,) = readers.vendor_csaf(_announced("Upgrade Core to 2.5.8.14 (ETA: Q2 2027)."))
    assert _status([record])["Core"] == status


# ---------------------------------------------------------------- an update that leaves a flaw out, and a release that is no fix

@pytest.mark.parametrize("text,says", [
    ("Version 2.1.6 fixes the reported vulnerabilities, except for CVE-2026-1001.", "none"),
    ("Update to V3.2. This does not include countermeasures for CVE-2026-1000 and CVE-2026-1001.", "none"),
    ("Version 10 partially remediates CVE-2026-1001.", "none"),
    ("For CVE-2026-1000, CVE-2026-1001, UNEM R16A has partial remediation, full remediation is planned.", "none"),
    ("CVE-2026-1000: Update to 2.12. CVE-2026-1001: None", "none"),
    ("CVE-2026-1001 wird in diesem Update nicht behoben.", "none"),
    ("CVE-2026-1001 cannot be resolved, users should isolate the device.", "never"),
    # and texts that leave another one out, or none
    ("Version 2.1.6 fixes the reported vulnerabilities, except for CVE-2026-1000.", ""),
    ("Version 2.1.6 fixes CVE-2026-1000 and CVE-2026-1001.", ""),
    ("CVE-2026-1001 is fixed in 3.0. CVE-2026-1000 cannot be fixed.", ""),
    ("Versions before 2.0 do not have the fix for this. Update to 2.0, which fixes CVE-2026-1001.", "")])
def test_a_text_that_leaves_a_flaw_out(text, says):
    assert left_out(text, "CVE-2026-1001") == says
    assert remedy("vendor_fix", text, "CVE-2026-1001") == (says or "fix")


def test_a_later_full_fix_beats_a_text_about_a_partial_one():
    """Siemens' ssa-455843: one entry says "partially remediates", and another one names the version with the whole fix."""
    partial = {"category": "vendor_fix", "details": "Version 10 partially remediates CVE-2026-1001."}
    for more, status in (([], "a"), ([{"category": "vendor_fix", "details": "Update to V11 or later version"}], "f")):
        assert _status(readers.vendor_csaf(_doc(remediations=[partial, *more]))) == {"Gateway": status}


def _releases(status: dict[str, list[str]], remediations: list[dict]) -> dict:
    """One product, "Gateway", with an ID for each of its releases, which is also the label."""
    doc = _doc(remediations=[{"product_ids": [], **r} for r in remediations])
    labels = sorted({pid for pids in status.values() for pid in pids})
    doc["product_tree"]["branches"][0]["branches"] = [{"category": "product_name", "name": "Gateway", "branches": [
        {"category": "product_version_range" if set(v) & set("<>") else "product_version", "name": v.rstrip("*"), "product": {"product_id": v, "name": v}} for v in labels]}]
    doc["vulnerabilities"][0]["product_status"] = status
    return doc


def test_a_fixed_release_that_the_vendor_files_as_not_available():
    """CODESYS lists 4.24.0.0 as fixed, and files "is planned for December 2026" under none_available, for that release alone."""
    planned = {"category": "none_available", "details": "The release of this version is planned for December 2099.", "product_ids": ["4.24"]}
    doc = _releases({"known_affected": ["<4.24"], "fixed": ["4.24"]}, [planned])
    (record,) = readers.vendor_csaf(doc)
    assert record["rows"] == {("a", "<4.24; a fix is announced"): {("Acme", "Gateway")}}
    assert _rows_of(doc)["Gateway"][0] == "affected"
    doc["vulnerabilities"][0]["remediations"].append({"category": "vendor_fix", "details": "Update to 4.24", "product_ids": ["<4.24"]})
    assert _status(readers.vendor_csaf(doc)) == {"Gateway": "f"}


def test_a_recommended_release_that_is_affected_too():
    """Mettler-Toledo recommends LabX 21.4.25, and lists the same release as affected."""
    fix = {"category": "mitigation", "details": "Keep the system behind a firewall.", "product_ids": ["<=4.5", "4.5"]}
    assert _status(readers.vendor_csaf(_releases({"known_affected": ["<=4.5", "4.5"], "recommended": ["4.5"]}, [fix]))) == {"Gateway": "w"}
    assert _status(readers.vendor_csaf(_releases({"known_affected": ["<=4.5"], "recommended": ["4.6"]}, [fix]))) == {"Gateway": "f"}


def test_an_update_to_a_version_with_the_same_flaw():
    """Siemens: "<V1.5: Update to V1.5 or later version", and next to it ">=V1.5: Currently no fix is planned"."""
    update = {"category": "vendor_fix", "details": "Update to V1.5 or later version", "product_ids": ["<V1.5"]}
    refused = {"category": "no_fix_planned", "details": "Currently no fix is planned", "product_ids": [">=V1.5"]}
    assert _status(readers.vendor_csaf(_releases({"known_affected": ["<V1.5", ">=V1.5"]}, [update, refused]))) == {"Gateway": "d"}
    assert _status(readers.vendor_csaf(_releases({"known_affected": ["<V1.5"]}, [update]))) == {"Gateway": "f"}
    chain = [{**update, "product_ids": ["<V1.5"]}, {**update, "details": "Update to V2.0", "product_ids": [">=V1.5<V2.0"]}, {**refused, "product_ids": [">=V2.0"]}]
    assert _status(readers.vendor_csaf(_releases({"known_affected": ["<V1.5", ">=V1.5<V2.0", ">=V2.0"]}, chain))) == {"Gateway": "d"}


# ---------------------------------------------------------------- Cisco says "has released software updates" in every file

BOILERPLATE = [{"category": "vendor_fix", "details": "Cisco has released software updates that address this vulnerability."}]


@pytest.mark.parametrize("text,status", [
    ("Cisco has released free software updates that address the vulnerability described in this advisory.", "f"),
    ("Cisco has not released and will not release software updates to address the vulnerabilities described in this advisory.", "d"),
    ("Cisco has not released software updates that address this vulnerability.", "a")])
def test_ciscos_own_text_decides(text, status):
    assert _status(readers.cisco(_doc({"Fixed Software": text}, remediations=BOILERPLATE))) == {"Gateway": status}


def test_cisco_refuses_some_models_of_a_file():
    text = "Cisco has released software updates for the RV340 routers.\nCisco has not released and will not release software updates for the Cisco RV042 Routers."
    listed = _doc({"Fixed Software": text}, {"1": "Cisco RV340 Router", "2": "Cisco RV042 Router"}, BOILERPLATE)
    assert _status(readers.cisco(listed)) == {"Cisco RV340 Router": "f", "Cisco RV042 Router": "d"}
    family = readers.cisco(_doc({"Fixed Software": text}, {"1": "Cisco Small Business RV Series Router Firmware"}, BOILERPLATE))     # the file has the family only
    assert {(status, detail) for r in family for status, detail in r["rows"]} == {("f", ""), ("d", "no fix for RV042")}


def test_cisco_refuses_a_product_by_its_name():
    """CVE-2022-20655: the file says "fixed" of all nine products, its text names the one that will never get an update."""
    listed = _doc({"Fixed Software": "Cisco has released free software updates that address the vulnerability. Cisco has not released and will not release software updates for Cisco Carrier Packet Transport."},
                  {"1": "Cisco Carrier Packet Transport", "2": "Cisco IOS XR Software", "3": "Cisco Carrier Packet Transport Manager"}, BOILERPLATE)
    assert _status(readers.cisco(listed)) == {"Cisco Carrier Packet Transport": "d", "Cisco IOS XR Software": "f", "Cisco Carrier Packet Transport Manager": "f"}


def _table(*rows: tuple[str, ...], columns: tuple[str, ...] = ("Cisco Bug ID", "Fixed Release Availability"), after: str = "") -> str:
    """A table in the way Cisco's files write one: two spaces between columns, eight between rows."""
    return "The following table lists Cisco products that are affected." + " " * 8 + (" " * 8).join("  ".join(r) for r in (("Product", *columns), *rows)) + " " * 8 + after


def _cisco(notes: dict[str, str], *names: str, **vulnerability) -> dict[str, str]:
    return _status(readers.cisco(_doc(notes, {str(n): name for n, name in enumerate(names)}, BOILERPLATE, publisher="Cisco", **vulnerability)))


@pytest.mark.parametrize("cell,offer", [
    ("12.2.3", "fix"), ("Remediated in Cisco's cloud", "fix"), ("No fix planned.", "never"), ("Not affected", "clear"), ("3.2.4 (TBD)", "planned"), ("3.2.4 (Dec 2026)", "planned"),
    ("3.2.4 (Nov 2026)", "unclear"),                    # the day has passed, and the file was not revised since
    ("3.2.4 (Apr 2026)", "fix"), ("Shield available", "advice"), ("See the bug ID", "")])
def test_what_a_cell_of_ciscos_tables_says(cell, offer):
    text = _table(("Cisco Router", "CSCab12345", cell))
    doc = _doc({"Vulnerable Products": text})
    doc["document"]["tracking"]["current_release_date"] = "2026-10-20T00:00:00Z"
    ((name, says, _),) = cisco.tables(doc, "2026-12-24") or [("Cisco Router", frozenset(), False)]
    assert name == "Cisco Router" and says == ({offer} if offer else set())


def test_a_cell_with_a_line_for_each_branch():
    assert cisco._cell_says(["17.9.6", "17.12 (TBD)"], "2026-12-01", "2026-12-24") == {"fix"}                      # out for one of them
    assert cisco._cell_says(["17.9.6", "No fix planned"], "2026-12-01", "2026-12-24") == {"unclear"}               # for which of them?
    assert cisco._cell_says(["17.12 (TBD)", "Shield available"], "2026-12-01", "2026-12-24") == {"planned", "advice"}


def test_ciscos_tables_beat_the_sentence_in_every_file():
    """CVE-2026-111497 and its like: "Cisco has released software updates" stands beside products whose release is still to come."""
    text = _table(("Cisco Gateway Controller", "CSCaa00001", "4.2 (TBD)"), ("Cisco Edge Manager", "CSCaa00002", "7.1.3"), ("Cisco Old Platform", "CSCaa00003", "No fix planned."),
                  ("Cisco Cleared Server", "Not affected", "-"))
    said = _cisco({"Vulnerable Products": text}, "Cisco Gateway Controller", "Cisco Edge Manager", "Cisco Old Platform", "Cisco Cleared Server", "Cisco Unlisted Thing")
    assert said == {"Cisco Gateway Controller": "a", "Cisco Edge Manager": "f", "Cisco Old Platform": "d", "Cisco Cleared Server": "n", "Cisco Unlisted Thing": "l"}


def test_a_product_that_ciscos_table_calls_by_another_name():
    text = _table(("Nexus Series Switches", "CSCaa00001", "10.4 (TBD)"), ("Cisco Secure Firewall Adaptive Security Virtual Appliance", "CSCaa00002", "No fix planned."),
                  ("Network Services Orchestrator (NSO), formerly Tail-f NCS", "CSCaa00003", "6.5 (TBD)"), ("Cisco Edge Manager", "CSCaa00004", "7.1.3"))
    said = _cisco({"Vulnerable Products": text}, "Cisco NX-OS Software", "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software", "Cisco Network Services Orchestrator", "Cisco Edge Manager")
    assert said == {"Cisco NX-OS Software": "a", "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software": "d", "Cisco Network Services Orchestrator": "a", "Cisco Edge Manager": "f"}


def test_a_product_that_cisco_lists_as_not_vulnerable():
    cleared = ("Only products listed in the Vulnerable Products section are known to be affected.\nCisco has confirmed that this vulnerability does not affect the following Cisco products:\n"
               "    Webex Room Phone    IP Phone 8800 Series with Multiplatform Firmware    ASR 5000 Series")
    notes = {"Vulnerable Products": "This vulnerability affects Cisco IP Phones.", "Products Confirmed Not Vulnerable": cleared}
    said = _cisco(notes, "Cisco IP Phones", "Cisco Webex Room Phone", "Cisco IP Phones with Multiplatform Firmware", "Cisco ASR 5000 Series Software")
    assert said == {"Cisco IP Phones": "f", "Cisco Webex Room Phone": "n", "Cisco IP Phones with Multiplatform Firmware": "n", "Cisco ASR 5000 Series Software": "f"}


def test_cisco_refuses_a_product_that_the_file_calls_by_its_new_name():
    """CVE-2021-1383: the text refuses "Cisco IOS XE SD-WAN Software", the file lists "Cisco IOS XE Catalyst SD-WAN"."""
    text = "Cisco has released software updates for Cisco IOS XE Software. Cisco has not released and will not release software updates for Cisco IOS XE SD-WAN Software."
    assert _cisco({"Fixed Software": text}, "Cisco IOS XE Catalyst SD-WAN", "Cisco IOS XE Software") == {"Cisco IOS XE Catalyst SD-WAN": "d", "Cisco IOS XE Software": "f"}


def test_models_that_a_text_and_a_table_refuse_are_told_once():
    rows = _table(("Small Business Router RV340", "CSCaa00001", "1.0.03"), ("Small Business Router RV042", "CSCaa00002", "No fix planned."))
    text = "Cisco has released software updates.\nCisco has not released and will not release software updates for the Cisco RV042 Routers."

    def inside(**notes: str) -> list[tuple[str, str]]:
        family = {"1": "Cisco Small Business Router Firmware"}
        return cisco.corrected(_doc(notes, family, BOILERPLATE), family)[1]
    assert inside(rows=rows) == [("never", "Small Business Router RV042")]
    assert inside(rows=rows, text=text) == [("never", "Cisco RV042 Routers")]


def test_ciscos_word_that_none_of_its_products_is_affected():
    text = "Cisco has reviewed CVE-2026-1001 and has determined that no Cisco products or cloud offerings are impacted by this vulnerability."
    assert _cisco({"Summary": text}, "Cisco Edge Manager") == {"Cisco Edge Manager": "n"}
    other = "Cisco has reviewed CVE-2026-1002 and has determined that no Cisco products are impacted by this vulnerability."
    assert _cisco({"Summary": other}, "Cisco Edge Manager") == {"Cisco Edge Manager": "f"}


def test_ciscos_legal_text_is_no_answer():
    assert cisco.refusals(_doc({"Legal Disclaimer": "Cisco has not released software updates."})) == ("", [])


# ---------------------------------------------------------------- what a row of the watchlist says of its versions

def _rows_of(doc: dict, provider: str = "Acme", **settings) -> dict[str, tuple[str, str]]:
    rows, _ = parse_advisory(doc, settings.pop("url", "https://example.com/a.json"), {"CVE-2026-1001": "a-component"}, provider, **settings)
    return {a["product"]: (a["cves"]["CVE-2026-1001"], a["version"]) for a in rows}


def _ranges(**versions: str) -> dict:
    """An advisory about one product, with the versions under each status: `_ranges(known_affected="<3.0", fixed="3.0")`."""
    doc = _doc()
    doc["product_tree"]["branches"][0]["branches"][0] = {"category": "product_name", "name": "Gateway", "branches": [
        {"category": "product_version", "name": v, "product": {"product_id": v, "name": f"Gateway {v}"}} for v in dict.fromkeys(versions.values())]}
    doc["vulnerabilities"][0]["product_status"] = {status: [v] for status, v in versions.items()}
    return doc


def test_a_row_never_calls_the_affected_versions_the_fixed_ones():
    doc = _ranges(known_affected="<3.0", fixed="3.0")
    doc["vulnerabilities"][0]["remediations"] = [{"category": "vendor_fix", "details": "Update to 3.0 or later version", "product_ids": ["<3.0"]}]
    assert _rows_of(doc) == {"Gateway": ("fixed", "affected, update out: <3.0; fixed: 3.0")}
    del doc["vulnerabilities"][0]["product_status"]["fixed"]
    assert _rows_of(doc) == {"Gateway": ("fixed", "affected, update out: <3.0")}


def test_a_row_says_that_no_fix_is_planned():
    doc = _ranges(known_affected="all versions")
    doc["vulnerabilities"][0]["remediations"] = [{"category": "no_fix_planned", "details": "Currently no fix is planned", "product_ids": ["all versions"]}]
    assert _rows_of(doc) == {"Gateway": ("affected", "affected, no fix planned: all versions")}
    doc["vulnerabilities"][0]["remediations"].append({"category": "workaround", "details": "Block port 80 at the firewall.", "product_ids": ["all versions"]})
    assert _rows_of(doc) == {"Gateway": ("workaround", "workaround, no fix planned: all versions")}
    assert _rows_of(_doc(remediations=[{"category": "no_fix_planned"}])) == {"Gateway": ("affected", "no fix is planned")}


def test_a_product_without_versions_under_affected_and_fixed_has_a_fix():
    """Palo Alto Networks' older files count a product's releases ("PANW-PAN-OS-435") and define none of them."""
    pattern = r"^PANW-(?P<product>.+)-\d+$"
    doc = _doc()
    doc["vulnerabilities"][0]["product_status"] = {"known_affected": ["PANW-PAN-OS-1"], "fixed": ["PANW-PAN-OS-2"], "known_not_affected": ["PANW-PAN-OS-3", "PANW-Cortex-XDR-Agent-4", "17"]}
    assert _rows_of(doc, product_ids=pattern) == {"PAN-OS": ("fixed", ""), "Cortex XDR Agent": ("not_affected", "")}
    (record,) = readers.vendor_csaf(doc, product_ids=pattern)
    assert {(status, detail, name) for (status, detail), products in record["rows"].items() for _, name in products} == {
        ("f", "", "PAN-OS"), ("p", "some versions or platforms, which the file doesn't name", "PAN-OS"), ("n", "", "Cortex XDR Agent")}


def test_not_affected_in_every_version_however_it_is_written():
    for label in ("vers:all/*", "vers:all:/*"):
        (record,) = readers.vendor_csaf(_ranges(known_not_affected=label))
        assert list(record["rows"]) == [("n", "all versions")]


# ---------------------------------------------------------------- texts that a person read

def _by_hand(monkeypatch, *entries: dict) -> None:
    monkeypatch.setattr(csaf, "_corrections", lambda: {"a.json": {"cves": {}, "makers": {}, "offers": list(entries)}})


def _both(doc: dict, **settings) -> tuple[dict, dict]:
    """The watchlist's reading of a file and the every-CVE reading, after the corrections."""
    watched = {name: status for name, (status, _) in _rows_of(doc, **settings).items()}
    csaf.correct(doc, "https://example.com/a.json")
    return watched, _status(readers.vendor_csaf(doc, product_ids=settings.get("product_ids", "")))


def test_a_passage_can_stand_anywhere_in_the_file(monkeypatch):
    _by_hand(monkeypatch, {"offers": ["fix"], "text": "Version 3.0 closes the hole."})
    vague = [{"category": "vendor_fix", "details": "Contact customer support"}]
    in_history = _doc(remediations=vague)
    in_history["document"]["tracking"]["revision_history"] = [{"summary": "Version 3.0 closes the hole."}]
    for doc in (_doc({"Remediation": "Version 3.0  closes\nthe hole."}, remediations=vague), _doc(remediations=vague, notes=[{"text": "Version 3.0 closes the hole."}]), in_history):
        assert _both(doc) == ({"Gateway": "fixed"}, {"Gateway": "f"})
    assert _both(_doc({"Remediation": "Version 3.0 is on its way."}, remediations=vague)) == ({"Gateway": "affected"}, {"Gateway": "l"})        # the text changed: read it anew


def test_a_product_that_the_file_never_defines_can_be_read_by_hand(monkeypatch):
    _by_hand(monkeypatch, {"offers": ["fix"], "products": "PAN-OS", "text": "This issue affects PAN-OS 7.1.7 and earlier"})
    doc = _doc(notes=[{"text": "This issue affects PAN-OS 7.1.7 and earlier"}])
    doc["vulnerabilities"][0]["product_status"] = {"known_affected": ["PANW-PAN-OS-435"]}
    assert _both(doc, product_ids=r"^PANW-(?P<product>.+)-\d+$") == ({"PAN-OS": "fixed"}, {"PAN-OS": "f"})


def test_a_release_that_a_file_lists_as_fixed_too_early(monkeypatch):
    """vde-2024-063: the file lists 1.15.0.0 as fixed, and its text says that it will be made available shortly."""
    says = {"offers": ["planned", "advice"], "text": "The update will be made available shortly."}
    doc = lambda: {**_ranges(known_affected="<1.15", fixed="1.15"), "document": _doc({"Remediation": "The update will be made available shortly."})["document"]}
    _by_hand(monkeypatch, says)
    assert _both(doc()) == ({"Gateway": "fixed"}, {"Gateway": "f"})
    _by_hand(monkeypatch, {**says, "listed_early": True})
    assert _both(doc()) == ({"Gateway": "workaround"}, {"Gateway": "w"})
    # Schneider's sevd-2022-067-02 "recommends" the versions that repair the flaw in part
    recommended = lambda: {**_ranges(known_affected="<1.15", recommended="1.15"), "document": doc()["document"]}
    assert _both(recommended()) == ({"Gateway": "workaround"}, {"Gateway": "w"})
    _by_hand(monkeypatch, says)
    assert _both(recommended()) == ({"Gateway": "fixed"}, {"Gateway": "f"})


def test_the_fixed_releases_that_a_file_only_calls_not_affected(monkeypatch):
    """Palo Alto Networks' cve-2015-0235: the one product ID stands under "known_not_affected", and means PAN-OS from 7.0.1."""
    doc = lambda: {**_doc(), "vulnerabilities": [{"cve": "CVE-2026-1001", "notes": [{"text": "This issue affects TS agent 6.0."}],
                                                  "product_status": {"known_not_affected": ["PANW-PAN-OS-478", "PANW-Cortex-XDR-Agent-1"]}}]}
    settings = {"product_ids": r"^PANW-(?P<product>.+)-\d+$"}
    says = {"offers": ["fix"], "products": "PAN-OS|PANW-PAN-OS-.*", "text": "This issue affects TS agent 6.0."}
    _by_hand(monkeypatch, says)
    assert _both(doc(), **settings) == ({"PAN-OS": "not_affected", "Cortex XDR Agent": "not_affected"}, {"PAN-OS": "n", "Cortex XDR Agent": "n"})
    _by_hand(monkeypatch, {**says, "listed_as_safe": True})
    assert _both(doc(), **settings) == ({"PAN-OS": "fixed", "Cortex XDR Agent": "not_affected"}, {"PAN-OS": "f", "Cortex XDR Agent": "n"})


def test_an_update_for_flaws_that_the_text_names_by_their_kind():
    """Philips' icsma-21-187-01: "Philips released Vue PACS 12.2.1.5 ... remediated CWE-693", filed under every CVE of the advisory."""
    remediations = [{"category": "mitigation", "details": "Acme released version 12.2, which remediated CWE-20 and CWE-79."}, {"category": "mitigation", "details": "Acme will release version 15 to remediate CWE-319."}]
    doc = _doc(remediations=remediations, publisher="CISA", category="coordinator", cwe={"id": "CWE-79"})
    doc["vulnerabilities"].append({**doc["vulnerabilities"][0], "cve": "CVE-2026-1002", "cwe": {"id": "CWE-319"}})
    records = readers.vendor_csaf(doc, loose_categories=True)
    assert {r["cve"]: _status([r])["Gateway"] for r in records} == {"CVE-2026-1001": "f", "CVE-2026-1002": "a"}
