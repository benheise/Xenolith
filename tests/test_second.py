"""Tests for the second reader. Every wording is a real one from the corpus, shortened; the name behind it is the file that it comes from."""
import pytest

from xenolith.statements.second import doubts

CVE = "CVE-2024-0001"


def advisory(*remedies, products=("Thing",), notes=(), date="2024-06-15", cves=(CVE,), vendor="Maker", **tree):
    """A small CSAF file. A remedy is (category, details), and as you like (…, product IDs, CVEs). A product is a name, which is its ID, too, or
    (name, versions) with the IDs "name version"."""
    branches, ids = [], []
    for product in products:
        name, versions = (product, None) if isinstance(product, str) else product
        ids += [f"{name} {v}" for v in versions or ()] or [name]
        branches.append({"category": "product_name", "name": name, "product": {"product_id": name, "name": name}} if not versions else {
            "category": "product_name", "name": name, "branches": [
                {"category": "product_version_range", "name": v, "product": {"product_id": f"{name} {v}", "name": f"{name} {v}"}} for v in versions]})
    entries = [(category, details, *rest, *(ids, cves)[len(rest):]) for category, details, *rest in remedies]
    return {
        "document": {"notes": [{"category": "general", "text": text} for text in notes], "tracking": {"current_release_date": date + "T00:00:00Z"}},
        "product_tree": {"branches": [{"category": "vendor", "name": vendor, "branches": branches}], **tree},
        "vulnerabilities": [{"cve": cve, "product_status": {"known_affected": ids}, "remediations": [
            {"category": category, "details": details, "product_ids": list(pids)} for category, details, pids, own in entries if cve in own]} for cve in cves]}


def about(doc, cve=CVE):
    """The products that the file's doubts are about."""
    return {i for c, i in doubts(doc) if c == cve}


@pytest.mark.parametrize("date, words", [
    # a refusal
    ("2025-05-06", "Currently no fix is planned"),                                                              # icsa-15-335-03
    ("2025-12-10", "No remediation is available as of now."),                                                   # hbsa-2025-0002
    ("2025-06-18", "These models have entered the end-of-life process and will not receive a fix for this vulnerability."),     # cisco-sa-meraki-mx-vpn-dos
    ("2020-06-03", "800 Series ISRs Not fixed;"),                                                               # cisco-sa-caf-file-mvnpqkw9
    ("2026-11-04", "Node.js 20 is not covered by a fixed release."),                                            # 4jno000550-1189
    ("2025-05-22", "AXC F 3152 (1069208) Not yet released"),                                                    # vde-2022-010
    ("2025-06-05", "Mitsubishi Electric has no plans to release fixed versions for the following products:"),   # icsa-21-049-02
    # the fix comes with new units only
    ("2023-05-18", "WS0-GETH00200: Serial numbers 2311xxxx and later"),                                         # icsa-23-138-02
    ("2021-11-30", "MELSEC Q Series Q03UDECPU The first 5 digits of serial No.: 23122 or later"),               # icsa-21-334-02
    ("2022-10-13", "Note that in order to update, a new hardware version is required"),           # icsa-22-286-01
    ("2020-05-05", "SAE IT-systems recommends replacing the CPU card with a new one."),                         # icsa-20-126-02
    ("2021-09-20", "External countermeasures are needed for the remaining products."),                          # vde-2021-041
    ("2022-07-21", "Upgrading the Orchestrator application does not resolve these vulnerabilities."),           # hpe_aruba_networking_-_2022-009
    ("2018-07-12", "Medtronic has not developed a product update to address the vulnerabilities"),              # icsma-18-137-01
    ("2024-05-30", "Customers using the MELSEC L Series will be unable to update to the respective fixed versions."),           # icsa-22-172-01
    ("2025-07-24", "The hot patches did not address CVE-2024-0001 and have been deferred from CCO."),           # cisco-sa-ise-unauth-rce-zad2gnj6
    ("2023-10-26", "Calculation Services, version 1.1.1 - partially remediates CVE-2024-0001"),                 # icsma-23-194-01
    ("2024-09-05", "MELSEC Q Q03 UDECPU: Not updatable in any version"),                                        # icsa-20-303-01
    ("2025-06-06", "Because of limitations in the platform, none of the firmware updates will be able to fix this issue"),      # icsa-13-011-03
    ("2026-08-25", "production of this product ended in October 2020, and software updates will no longer be provided."),       # icsa-26-237-07
    ("2026-10-15", "it is currently not possible to update existing installations of My Control System 26.5"),  # 7paa025438
    ("2018-06-05", "Note that this update does not pertain to the listed GEH device."),                         # icsma-18-128-01
    ("2023-01-24", "Xinje has not responded to requests to provide mitigations for these vulnerabilities."),    # icsa-23-024-01
    ("2025-05-14", "A release date is not yet defined."),                                                       # vde-2022-013
    ("2026-02-05", "Ilevia has declined to service this vulnerability, and recommends that customers not expose port 8080"),       # icsa-26-036-04
    ("2025-06-06", "The firmware update does not remove the hard-coded credentials."),                          # icsa-15-020-02
    ("2025-06-06", "Patches for versions of CIMPLICITY prior to Version 8.0 will not be created."),             # icsa-12-341-01
    ("2025-09-23", "updating the product to the fixed version is currently unavailable."),                      # icsa-25-266-02
    ("2025-05-14", "CVE-2024-0001 wird in diesem Update nicht behoben"),                                        # vde-2021-009
    ("2017-07-25", "Because this is a hardware vulnerability, there are no software workarounds available."),   # icsa-17-152-02
    ("2025-06-06", "CareFusion is not addressing the hard-coded password for the database in Version 1.0.16"),  # icsa-14-288-01
    ("2025-12-18", "LabVIEW 2021: Not in Mainstream Support"),                                                  # icsa-25-352-03
    ("2022-05-12", "This does not include countermeasures for CVE-2024-0001"),                                  # icsa-22-102-04
    ("2025-06-19", "The researcher has found that this new version still contains insufficient access controls"), # icsa-12-258-01
    ("2020-06-09", "OSIsoft reports not all products have been rebundled to include the affected update."),     # icsa-20-133-02
    ("2026-11-11", "This update corrects only the trust store of the egOS host system."),                       # vde-2026-138
    # a promise, with a date after that of the file or with none
    ("2025-09-09", "Update to CMU Firmware version 12.7.8 when available"),                                     # icsa-25-093-01
    ("2023-12-05", "A patch for the WAGO Smart Designer will be available with version 2.34."),                 # vde-2023-045
    ("2026-11-30", "The release of this version is planned for December 2026."),                                # advisory2026-16_vde-2026-116
    ("2026-06-04", "Schneider Electric is establishing a remediation plan for all future versions of the product"),             # icsa-25-238-03
    ("2026-12-10", "FortiOS 8.0: Upgrade to upcoming 8.0.4 or above"),                                          # fg-ir-26-291
    ("2022-07-21", "8.3.0.1 and above (Release ETA - Mid June 2023)"),                                          # hpe_aruba_networking_-_2022-009
    ("2025-09-09", "EG4 has acknowledged the vulnerabilities and is actively working on a fix"),                # icsa-25-219-07
    ("2026-12-09", "Connected Mobile Experiences (CMX) 11.2 (TBD)"),                                            # cisco-sa-oct2026-node-js-jj3sq19u
    ("2023-04-11", "Fixed version: End of Q3 2023"),                                                            # vde-2023-004
    ("2024-05-21", "Status: planned"),                                                                          # vde-2023-068
    ("2022-04-07", "PIN80: Update to Version B_0 or later (planned Q2 2022)"),                                  # icsa-22-097-02
    ("2026-11-09", "PVI 6.9.0 (pending)"),                                                                      # sa26p003
    ("2025-12-04", "The fixed version for this vulnerability is currently under development by Mitsubishi Electric."),          # icsa-25-338-01
    ("2022-08-17", "The affected products of the CC100 family will receive a patched Version approximately in 09/22."),         # vde-2022-035
    ("2018-11-16", "Cisco is in the process of releasing free software updates that address the vulnerability"),                # cisco-sa-20181031-asaftd-sip-dos
    ("2017-12-19", "ecom instruments is actively working on these vulnerabilities."),                           # icsa-17-353-02
    ("2020-06-17", "The team is investigating potential solutions to address this issue."),                     # cisco-sa-famp-zepdxy
    ("2025-06-06", "This security notification will be updated soon to include new firmware updates."),         # icsa-14-353-01c
    # the end of support, or another product instead
    ("2022-01-19", "Cisco Carrier Packet Transport has reached end of life."),                                  # cisco-sa-cli-cmdinj-4mttwzpb
    ("2025-10-23", "NIHON KOHDEN recommends users migrate to successor products."),                             # icsma-25-296-01
    ("2025-06-17", "LS electric recommends users to use the XGT series as a replacement."),                     # icsa-25-168-02
    ("2023-01-12", "Sanyo Electric Camera Systems are no longer in production"),                                # icsa-23-012-04
])
def test_doubt(date, words):
    assert doubts(advisory(("vendor_fix", words), date=date)) == {(CVE, "Thing"): words}


@pytest.mark.parametrize("date, words", [
    # advice until or instead of the update
    ("2024-05-14", "Siemens recommends countermeasures for products where fixes are not, or not yet available."),               # icsa-15-335-03
    ("2020-12-08", "If customers choose not to apply the remediation, see Mitigation section below"),           # sevd-2020-343-06
    ("2026-12-16", "If immediate update is not planned, follow the mitigation instructions."),                  # 2nga002995
    ("2025-10-10", "Users of the affected software unable to upgrade to one of the corrected versions should use security best practices."),    # icsa-25-252-08
    ("2020-08-07", "Should Microsoft's remediation not be possible, we recommend following the workaround suggested by Microsoft"),             # sca-2020-0003
    ("2020-01-22", "customers who cannot immediately apply a software fix may disable LDAP until a software fix can be applied."),              # cisco-sa-20200122-fmc-auth
    ("2025-12-08", "Festo recommends that customers install product updates as soon as they become available"),  # fsa-202302
    ("2026-10-22", "Siemens is actively preparing updates and recommends applicable mitigations for products where patches are currently unavailable."),  # icsa-26-295-06
    ("2025-08-12", "If you are already running GPU Operator version 25.3.1 and are not able to upgrade to 25.3.2, you need to deploy MIG Manager 0.12.2"),   # 5659
    # workarounds
    ("2021-01-20", "There are no workarounds that address this issue."),                                        # cisco-sa-20190206-tms-soap
    ("2026-10-15", "Although these workarounds will not correct the underlying vulnerability, they can help block known attack vectors."),      # 3adr011377
    # boilerplate
    ("2023-10-19", "Aruba does not evaluate or patch product versions that have reached their End of Development milestone."),  # hpe_aruba_networking_-_2023-005
    ("2025-01-22", "Product versions that are End of Support (EoS) are affected by this vulnerability unless otherwise indicated."),            # hpesbnw04662
    ("2018-07-18", "In most cases this will be a maintenance upgrade to software that was previously purchased."),              # cisco-20180718-nexus-9000-dos
    ("2022-01-19", "Customers are advised to refer to the end-of-life notice for the product."),                # cisco-sa-cli-cmdinj-4mttwzpb
    ("2020-08-26", "The enable secret command will be removed in future releases."),                            # cisco-sa-n3n9k-priv-escal-3qhxjbc
    # nothing to do, or it comes by itself
    ("2026-11-13", "Affected devices running firmware versions prior to 4.1.0 may crash and become unavailable"),               # hbsa-2025-0003
    ("2026-07-14", "Version 6.1.1-2 does not contain this vulnerability and therefore no update is required."),                 # 7paa020047
    ("2025-02-11", "These updates will be automatically applied to all Cityworks Online (CWOL) deployments."),                  # icsa-25-037-04
    ("2019-03-06", "This vulnerability is not fixed in 7.0(3)F3(4) but is fixed in 7.0(3)F3(5)."),              # cisco-sa-20190306-nxos-pe
    ("2024-03-12", "Easergy T200 has reached its end of life. There is a fix for this vulnerability and is available by contacting the Customer Care Center."),    # sevd-2024-072-01
    ("2021-02-03", "Cisco has not released Software Maintenance Upgrades (SMUs) that address this vulnerability."),             # cisco-sa-ios-infodisc-4mtm9gyt
    # a promise whose day had come when the file was last released
    ("2025-05-14", "The fix will be available until end of Q3 2021."),                                          # vde-2021-024
])
def test_no_doubt(date, words):
    assert doubts(advisory(("vendor_fix", words), date=date)) == {}


@pytest.mark.parametrize("products, text, meant", [
    # the sentence names its product
    (("MES4", "FactoryViews"), "The xampp versions installed with older deployments of MES4 are end of life and no patches have been made available.",
     {"MES4"}),                                                                                                 # fsa-202603
    # a list, its heading, or what stands before it in the paragraph names them
    (("CODESYS Control for PLCnext SL", "CODESYS Control RTE (SL)"),
     "For the following product no fix is available.\n * CODESYS Control for PLCnext SL", {"CODESYS Control for PLCnext SL"}),  # vde-2025-049
    (("CODESYS Gateway", "CODESYS Control Win (SL)", "CODESYS HMI (SL)"),
     "Update CODESYS Gateway to version 3.5.22.50.\n\nUpdate the following products to version 4.24.0.0. The release of this version is planned for "
     "July 2024.\n* CODESYS Control Win (SL)\n* CODESYS HMI (SL)", {"CODESYS Control Win (SL)", "CODESYS HMI (SL)"}),           # advisory2026-16
    (("750-829", "750-831", "750-363"), "Update the 750-363 to FW10.\n\nFor PLCs:\n- 750-829\n- 750-831\n\nThe listed PLCs are based on Nucleus V1 RTOS. "
     "At the moment there are no updates for this version available.", {"750-829", "750-831"}),                 # vde-2021-050
    (("AirWave Management Platform", "Analytics and Location Engine"),
     "- AirWave Management Platform\n    - 8.3.0.1 and above (Release ETA - Mid July 2024)\n\n- Aruba Analytics and Location Engine\n"
     "    - 2.2.0.4 and above", {"AirWave Management Platform"}),                                               # hpe_aruba_networking_-_2023-001
    # a row of a table
    (("AXC F 1152", "AXC F 3152"), "| Product | Fixed version |\n|---|---|\n| AXC F 1152 | 2022.0.4 LTS |\n| AXC F 3152 | not yet released |",
     {"AXC F 3152"}),                                                                                           # vde-2022-010
    (("Cisco Smart PHY", "Cisco Ultra Cloud Core"), "Cisco Product  Cisco Bug ID  Fixed Release Available\n\nSmart PHY  CSCwo83751  25.2 (Sep 2024)\n\n"
     "Ultra Cloud Core  CSCwo83775  2024.1", {"Cisco Smart PHY"}),                                              # cisco-sa-erlang-otp-ssh-xyzzy
    # all others than those named so far
    (("Web-Count 6x", "Web-Alarm 6x6"), "We recommend: Web-Count 6x upgrade to 3.84. For the other products there will be no updates available.",
     {"Web-Alarm 6x6"}),                                                                                        # vde-2025-032
    # nobody is named: all that the entry is filed under
    (("TropOS 1410", "TropOS 2410"), "ABB is working on remedial actions for all affected products.", {"TropOS 1410", "TropOS 2410"}),          # icsa-17-318-02a
])
def test_whom_it_is_about(products, text, meant):
    assert about(advisory(("vendor_fix", text), products=products)) == meant
    assert about(advisory(notes=[text], products=products)) == meant


def test_the_vendor_is_named():                                                                                 # icsa-21-315-02
    doc = advisory(("mitigation", "Gurum Networks did not respond to CISA's request for coordination."), products=("GurumDDS", "OpenDDS"))
    doc["product_tree"]["branches"] = [{"category": "vendor", "name": vendor, "branches": [branch]} for vendor, branch in zip(
        ("GurumNetworks", "Object Computing, Inc. (OCI)"), doc["product_tree"]["branches"][0]["branches"])]
    assert about(doc) == {"GurumDDS"}


def test_several_vendors_filed_as_one():                                                                        # icsa-25-162-10
    doc = advisory(("vendor_fix", "PTZOptics has provided a fix to the affected versions."),
                   ("mitigation", "ValueHD, multiCAM Systems, and SMTAV did not respond to requests for coordination."),
                   products=("PTZOptics PT12X-ZCAM", "SMTAV Pan-Tilt-Zoom Cameras"), vendor="ValueHD, PTZOptics, multiCAM Systems, SMTAV")
    assert about(doc) == {"SMTAV Pan-Tilt-Zoom Cameras"}


def test_only_the_products_of_the_entry():
    doc = advisory(("vendor_fix", "Update to version 1.4", "A"), ("mitigation", "ABB is working on remedial actions for all affected products.", "B"), products="AB")
    assert about(doc) == {"B"}


def test_a_promise_that_has_been_kept_since():                                                                  # sevd-2022-221-01, icsma-21-187-01
    plan = "Schneider Electric is establishing a remediation plan for all future versions of M580 CPU Safety that will include a fix for this vulnerability."
    assert doubts(advisory(("vendor_fix", "Firmware SV4.21 includes a fix for this vulnerability."), ("mitigation", plan), products=["M580 CPU Safety"])) == {}
    release, promise = "Philips released Version 12.2.8.100 in Q1 / 2022 for PACS.", "Philips will release a fix for PACS that remediates CWE-522 in Q3 2023."
    assert set(doubts(advisory(("vendor_fix", release), ("vendor_fix", promise), date="2022-04-05")).values()) == {promise}


def test_an_article_number_that_stands_outside_the_name():                                                      # vde-2023-005
    table = "| Article Number | Fixed in Firmware Version |\n|---|---|\n| 750-332 | FW11 after BACnet certification |\n| 750-862 | FW11 |"
    doc = advisory(("vendor_fix", table), products=["BACnet/IP Fieldbus Coupler (4th Gen)", "Modbus TCP Controller (4th Gen)"])
    for branch, number in zip(doc["product_tree"]["branches"][0]["branches"], ("750-332", "750-862")):
        branch["product"]["product_identification_helper"] = {"model_numbers": [number]}
    assert about(doc) == {"BACnet/IP Fieldbus Coupler (4th Gen)"}


def test_the_letters_of_a_type_number():                                                                        # cisco-sa-nso-auth-bypass-qnteesp
    words = "Cisco has not released and will not release software updates to address the vulnerability for Cisco RV340 Dual WAN Gigabit VPN Routers."
    names = ["Cisco ConfD", "Cisco Small Business RV Series Router Firmware"]
    assert about(advisory(("vendor_fix", "Cisco has released software updates."), notes=[words], products=names, vendor="Cisco")) == {names[1]}


def test_remedies_filed_under_the_name_of_a_product():                                                          # fg-ir-26-246
    text = "FortiAnalyzer 7.4: Upgrade to 7.4.12 or above\nFortiAnalyzer 7.2: Upgrade to upcoming  7.2.14 or above"
    doc = advisory(("vendor_fix", text, ["FortiAnalyzer"]), products=[("FortiAnalyzer", [">=7.4.0|<=7.4.11", ">=7.2.0|<=7.2.13"]), "FortiManager"])
    assert doubts(doc) == {(CVE, f"FortiAnalyzer {v}"): "FortiAnalyzer 7.2: Upgrade to upcoming 7.2.14 or above" for v in (">=7.4.0|<=7.4.11", ">=7.2.0|<=7.2.13")}


def test_only_the_cves_named():                                                                                 # fsa-202202
    cves = ("CVE-2019-5105", "CVE-2020-7052")
    doc = advisory(notes=["For CVE-2019-5105: No fix planned. This issue will be handled with next hardware generation release."], cves=cves)
    assert {cve for cve, i in doubts(doc)} == {"CVE-2019-5105"}


def test_a_refusal_for_one_cve_leaves_the_update_to_the_others():                                               # vde-2021-054
    doc = advisory(("vendor_fix", "Installation of Firmware Version 03.08.00\n\nThis update does not resolve the vulnerability CVE-2021-34595 in the CODESYS V2 "
                    "runtime system.\n\nThe V2 runtime system is still included for compatibility reasons but is no longer supported by Pilz."),
                   cves=("CVE-2021-34595", "CVE-2021-36764"))
    assert {cve for cve, i in doubts(doc)} == {"CVE-2021-34595"}


def test_an_update_for_all_cves_but_two():                                                                      # hpesbnw04987
    cves = ("CVE-2025-37177", "CVE-2025-37178", "CVE-2025-37179")
    doc = advisory(("vendor_fix", "To address the vulnerabilities, it is recommended to upgrade to:\n - AOS-10.7.x.x: 10.7.2.2 and above\n\n(*)NOTE: AOS-10.x versions "
                    "10.4.1.10 and 10.7.2.2 include fixes \n        for every vulnerability except CVE-2025-37178 and \n        CVE-2025-37179. For more "
                    "details, please refer to the table."), cves=cves, products=("ArubaOS (AOS)",))
    assert {cve for cve, i in doubts(doc)} == {"CVE-2025-37178", "CVE-2025-37179"}


def test_note_against_remedy():                                                                                 # vde-2023-006
    doc = advisory(("vendor_fix", "Update to the latest firmware version."), products=("750-889", "750-363"), date="2023-02-01",
                   notes=["| Order No. | Firmware Version |\n|---|---|\n| 750-889 | FW 17 (after BACnet certification) |\n| 750-363 | FW 11 |"])
    assert doubts(doc) == {(CVE, "750-889"): "Order No.: 750-889; Firmware Version: FW 17 (after BACnet certification)"}


@pytest.mark.parametrize("category", ["no_fix_planned", "none_available"])
def test_the_category_refuses(category):                                                                        # vde-2026-111
    words = "Restrict network access to the affected product."
    assert doubts(advisory((category, words))) == {(CVE, "Thing"): words}


def test_a_table_of_versions():                                                                                 # cisco-sa-ise-csrf-y4zuz5rj
    table = "Cisco ISE Release  First Fixed Release\n\n3.1  3.1P9\n\n3.2  3.2P7 (Sep 2024)\n\n3.3 (Aug 2024)  Not vulnerable."
    name = "Cisco Identity Services Engine Software"
    doc = advisory(("vendor_fix", "Cisco has released software updates."), notes=[table], products=[name], vendor="Cisco")
    assert doubts(doc) == {(CVE, name): "Cisco ISE Release: 3.2; First Fixed Release: 3.2P7 (Sep 2024)"}


def test_the_next_cell_holds_another_day():                                                                     # cisco-sa-roomos-file-write-rhkwegkf
    table = ("RoomOS Release  First Fixed Release in On-Premises Operation  First Fixed Release in Cloud-Aware Operation\n\n"
             "10  10.19.5.6  RoomOS March 2023\n\n11  Future release.  RoomOS March 2023")
    doc = advisory(("vendor_fix", "Cisco has released software updates."), notes=[table], products=["Cisco RoomOS Software"], date="2023-04-19", vendor="Cisco")
    (words,) = doubts(doc).values()
    assert words.startswith("RoomOS Release: 11; First Fixed Release in On-Premises Operation: Future release.")


def test_a_table_with_a_column_for_each_cve():                                                                   # cisco-sa-ise-priv-esc-kjlp2aw
    table = ("Cisco ISE Release  First Fixed Release for CVE-2023-20193  First Fixed Release for CVE-2023-20194\n\n2.7 and earlier  None planned.  2.7P10\n\n"
             "3.0  None planned.  3.0P8")
    doc = advisory(("vendor_fix", "Cisco has released software updates."), notes=[table], cves=("CVE-2023-20193", "CVE-2023-20194"))
    assert {cve for cve, i in doubts(doc)} == {"CVE-2023-20193"}


def test_a_branch_that_the_product_can_tell_apart():                                                            # icsa-22-174-02
    text = "Versions R4.01.00 through R4.03.00: No software patch will be made available as these products are end-of-life. Update to R3.80.00."
    assert about(advisory(("vendor_fix", text), products=[("Exaopc", ["R3", "R4"])])) == set()
    assert about(advisory(("vendor_fix", text), products=["Exaopc"])) == {"Exaopc"}


def test_a_refusal_for_all_later_versions():                                                                    # ssa-232418
    family = "SIMATIC S7-1200 CPU family"
    doc = advisory(("vendor_fix", "Update to V4.4.0 or later version", [f"{family} < V4.4.0"]),
                   ("no_fix_planned", "Currently no fix is planned", [f"{family} >= V4.4.0"]), products=[(family, ["< V4.4.0", ">= V4.4.0"])])
    assert doubts(doc) == {(CVE, f"{family} >= V4.4.0"): "Currently no fix is planned"}


def test_a_refusal_for_an_old_branch():                                                                         # icsa-25-063-04
    doc = advisory(("vendor_fix", "Update to XMC20 R16B Revision D, version (cent2_r16b04_07, co5ne_r16b04_07)", ["XMC20 R16B_Revision_C"]),
                   ("no_fix_planned", "EOL versions - no remediation will be available. Recommended to update to XMC20 R16B Revision D", ["XMC20 <=R15A"]),
                   products=[("XMC20", ["<=R15A", "R16B_Revision_C"])])
    assert doubts(doc) == {}


def test_the_end_of_support_of_a_product_with_an_update():                                                      # vde-2026-172
    doc = advisory(("vendor_fix", "Update to version 4.3.7"), ("mitigation", "The SevenExcellence pH meter line is being phased-out."))
    assert doubts(doc) == {}


def test_revision_history_when_there_are_no_remedies():                                                         # cve-2026-0297
    doc = advisory()
    doc["document"]["tracking"]["revision_history"] = [
        {"date": "2024-06-15", "number": "2", "summary": "Update ETA for Thing 6.0.15"}, {"date": "2024-06-01", "number": "1", "summary": "Initial publication"}]
    assert about(doc) == {"Thing"}


def test_groups_and_firmware_on_hardware():
    relation = {"category": "installed_on", "product_reference": "FW", "relates_to_product_reference": "Box", "full_product_name": {"product_id": "FW on Box"}}
    doc = advisory(products=("FW", "Box"), relationships=[relation], product_groups=[{"group_id": "G", "product_ids": ["FW on Box"]}])
    doc["vulnerabilities"][0] |= {"product_status": {"known_affected": ["FW on Box"]},
                                  "remediations": [{"category": "vendor_fix", "details": "Patch is pending.", "group_ids": ["G"]}]}
    assert about(doc) == {"FW on Box"}


def test_a_text_about_the_firmware_is_about_its_devices():                                                      # vde-2026-138
    pairs = [{"category": "installed_on", "product_reference": "egOS", "relates_to_product_reference": box, "full_product_name": {"product_id": f"egOS on {box}"}}
             for box in ("EG500 Mk2", "EG600")]
    doc = advisory(products=("egOS", "EG500 Mk2", "EG600", "Router"), relationships=pairs)
    doc["vulnerabilities"][0] |= {"product_status": {"known_affected": ["egOS on EG500 Mk2", "egOS on EG600", "Router"]},
                                  "remediations": [{"category": "vendor_fix", "details": "This update corrects only the trust store of the egOS host system."}]}
    assert about(doc) == {"egOS on EG500 Mk2", "egOS on EG600"}


def test_the_name_of_the_fixed_version_says_that_it_is_to_come():                                               # 7paa020125, 5655
    products = {"CI850": (["A_4.001", "A_3.005"], ["Firmware C_0 planned Q2 2026"]), "PM 877": (["3.52"], ["3.53 (planned Q1 2026)"]),
                "AC 800M": (["<=6.1.1202.0", "<=6.1.1004.0"], ["6.1.1-3 planned for Q2 2027"]), "CI868": (["<=6.2.0006.0"], ["6.1.1-3 planned for Q2 2027", "7.0"]),
                "ConnectX-4": (["before 12.28.2704", "before 12.28.2701"], ["12.28.4704 to be published by end of September"])}
    doc = advisory(("vendor_fix", "Update to C_0, 3.53, 6.1.1-3 or 12.28.4704."), products=[(name, old + new) for name, (old, new) in products.items()], date="2026-04-13")
    old, new = ({f"{name} {v}" for name, versions in products.items() for v in versions[k]} for k in (0, 1))
    doc["vulnerabilities"][0]["product_status"] = {"known_affected": sorted(old), "fixed": sorted(new)}
    doc["vulnerabilities"][0]["remediations"][0]["product_ids"] = sorted(old)
    assert {i for i in about(doc) if i in old} == {i for i in old if i.startswith(("CI850", "AC 800M", "ConnectX-4"))}        # 7.0 is out, and so is 3.53


def test_the_decisive_words_survive_the_cut():
    long = "This product line " + "with its many parts and options " * 9 + "will not receive a fix."
    (words,) = doubts(advisory(("vendor_fix", long.replace(" with", "\n  with")))).values()
    assert len(words) <= 240 and "will not receive a fix" in words and "\n" not in words


@pytest.mark.parametrize("doc", [{}, {"document": {}}, {"vulnerabilities": [{"cve": CVE}]}, {"vulnerabilities": [{"title": "no CVE"}], "product_tree": {}}])
def test_files_with_little_in_them(doc):
    assert doubts(doc) == {}
