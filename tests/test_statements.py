"""What vendors say about every CVE: the readers that turn their files into nine statuses, the store, and the feeds that keep it current."""

import io
import json
import re
import tarfile
import threading
import urllib.error
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from xenolith import fetch
from xenolith.sources import csaf
from xenolith.statements import drift, feeds, names, packages, readers, tables
from xenolith.statements.store import Store, pack, unpack

ROOT = Path(__file__).resolve().parent.parent
QUIET = {"log": lambda *_: None}


def _status(**categories) -> dict:
    return {"cve": "CVE-2026-1001", "product_status": categories}


def _csaf(branches: list, vulnerabilities: list, **tree) -> dict:
    return {"document": {"title": "An advisory", "publisher": {"name": "Acme"}, "tracking": {"id": "A-1", "current_release_date": "2026-12-01T10:00:00Z"}},
            "product_tree": {"branches": branches, **tree}, "vulnerabilities": vulnerabilities}


def _product(name: str, *versions: tuple[str, str]) -> dict:
    return {"category": "product_name", "name": name, "branches": [
        {"category": "product_version_range" if v[0] in "<>v" else "product_version", "name": v, "product": {"product_id": pid, "name": f"{name} {v}"}} for v, pid in versions]}


def _vendor(name: str, *products: dict) -> list:
    return [{"category": "vendor", "name": name, "branches": list(products)}]


def _rows(records: list[dict], cve: str = "CVE-2026-1001") -> dict:
    """{product: (status, detail)} of one CVE."""
    (record,) = [r for r in records if r["cve"] == cve]
    return {p[1]: (status, detail) for (status, detail), products in record["rows"].items() for p in products}


# ---------------------------------------------------------------- distributions

def _red_hat() -> dict:
    platform = lambda name, pid, cpe: {"category": "product_name", "name": name, "product": {"product_id": pid, "name": name, "product_identification_helper": {"cpe": cpe}}}
    related = [("8Base:openssh", "openssh-0:8.0p1-25.el8.src", "8Base"), ("8Base:openssh-clients", "openssh-clients-0:8.0p1-25.el8.x86_64", "8Base"), ("8App:openssh", "openssh-0:8.0p1-25.el8.src", "8App"),
               ("7:openssh", "openssh", "7"), ("6:openssh", "openssh", "6"), ("cont:openssh", "openssh", "cont"), ("ocp:openssh", "openssh", "ocp")]
    return _csaf(
        _vendor("Red Hat", platform("Red Hat Enterprise Linux BaseOS (v. 8)", "8Base", "cpe:/o:redhat:enterprise_linux:8::baseos"),
                platform("Red Hat Enterprise Linux AppStream (v. 8)", "8App", "cpe:/a:redhat:enterprise_linux:8::appstream"),
                platform("Red Hat Enterprise Linux 7", "7", "cpe:/o:redhat:enterprise_linux:7"), platform("Red Hat Enterprise Linux 6", "6", "cpe:/o:redhat:enterprise_linux:6"),
                platform("Red Hat Ceph Storage 7", "cont", "cpe:/a:redhat:ceph_storage:7"), platform("Red Hat OpenShift Container Platform 4", "ocp", "cpe:/a:redhat:openshift:4")),
        [{"cve": "CVE-2026-1001", "product_status": {"fixed": ["8Base:openssh", "8Base:openssh-clients", "8App:openssh"], "known_affected": ["7:openssh", "6:openssh"],
                                                     "known_not_affected": ["cont:openssh"], "under_investigation": ["ocp:openssh"]},
          "remediations": [{"category": "no_fix_planned", "details": "Out of support scope", "product_ids": ["6:openssh"]}, {"category": "none_available", "product_ids": ["7:openssh"]}],
          "flags": [{"label": "component_not_present", "product_ids": ["cont:openssh"]}]}],
        relationships=[{"category": "default_component_of", "full_product_name": {"product_id": pid, "name": pid}, "product_reference": ref, "relates_to_product_reference": to} for pid, ref, to in related])


def test_red_hat_releases_and_statuses():
    assert _rows(feeds.DOC_READERS["red_hat"](_red_hat())) == {
        "Red Hat Enterprise Linux 8": ("f", "openssh 8.0p1-25.el8"),              # two repositories of one release, the source package only
        "Red Hat Enterprise Linux 7": ("a", "openssh"),
        "Red Hat Enterprise Linux 6": ("d", "openssh"),                           # "Out of support scope" is not just "affected"
        "Red Hat Ceph Storage 7": ("x", "openssh"),
        "Red Hat OpenShift Container Platform 4": ("i", "openssh")}


def test_a_release_takes_in_the_fixes_of_its_repositories():
    """Red Hat's file on Heartbleed: the fixed openssl stands under "Server (v. 6)", and RHEL 6 itself has only openssl098e, which isn't affected.
    In CVE-2022-25235 it is mingw-expat, which stays open. A release that has nothing else keeps its answer, and so does another product's row."""
    platform = lambda name, pid, cpe: {"category": "product_name", "name": name, "product": {"product_id": pid, "name": name, "product_identification_helper": {"cpe": cpe}}}
    related = [("srv:openssl", "openssl-0:1.0.1e-16.el6_5.7.src", "srv"), ("6:openssl098e", "openssl098e", "6"), ("5:openssl", "openssl", "5"), ("eap:openssl", "openssl", "eap")]
    doc = lambda other: _csaf(
        _vendor("Red Hat", platform("Red Hat Enterprise Linux Server (v. 6)", "srv", "cpe:/o:redhat:enterprise_linux:6::server"),
                platform("Red Hat Enterprise Linux 6", "6", "cpe:/o:redhat:enterprise_linux:6"), platform("Red Hat Enterprise Linux 5", "5", "cpe:/o:redhat:enterprise_linux:5"),
                platform("Red Hat JBoss Enterprise Application Platform 6", "eap", "cpe:/a:redhat:jboss_enterprise_application_platform:6"),
                *({"category": "product_version", "name": ref, "product": {"product_id": ref, "name": ref}} for ref in ("openssl", "openssl098e", "openssl-0:1.0.1e-16.el6_5.7.src"))),
        [{"cve": "CVE-2026-1001", "product_status": {"fixed": ["srv:openssl"], "known_not_affected": ["5:openssl", "eap:openssl", *(["6:openssl098e"] if not other else [])],
                                                     **({other: ["6:openssl098e"]} if other else {})},
          "remediations": [{"category": "vendor_fix", "details": "Apply advisory RHSA-2014:0376", "product_ids": ["srv:openssl"]}]}],
        relationships=[{"category": "default_component_of", "full_product_name": {"product_id": pid, "name": pid}, "product_reference": ref, "relates_to_product_reference": to} for pid, ref, to in related])
    read = lambda provider, other: {r["product"]: (r["cves"]["CVE-2026-1001"], r["version"]) for r in csaf.parse_advisory(
        doc(other), "https://example.com/a.json", {"CVE-2026-1001": "openssl"}, provider, rpm_labels=True)[0]}
    assert read("Red Hat", "under_investigation") == {
        "Red Hat Enterprise Linux Server (v. 6)": ("fixed", "fixed: openssl 1.0.1e-16.el6_5.7"),
        "Red Hat Enterprise Linux 6": ("fixed", "fixed: openssl 1.0.1e-16.el6_5.7; under investigation: openssl098e"),
        "Red Hat Enterprise Linux 5": ("not_affected", "not affected: openssl"),
        "Red Hat JBoss Enterprise Application Platform 6": ("not_affected", "not affected: openssl")}
    assert read("Red Hat", "")["Red Hat Enterprise Linux 6"] == ("fixed", "fixed: openssl 1.0.1e-16.el6_5.7; not affected: openssl098e")
    assert read("Another", "")["Red Hat Enterprise Linux 6"] == ("not_affected", "not affected: openssl098e")       # only Red Hat's names say which repository belongs where


def test_a_package_listed_by_name_alone_keeps_its_erratum():
    """Red Hat's older files: "kernel-rt" is fixed by an erratum under one ID and "affected" under another, both without a build."""
    platform = lambda name, pid: {"category": "product_name", "name": name, "product": {"product_id": pid, "name": name}}
    package = lambda pid, name: {"category": "product_version", "name": name, "product": {"product_id": pid, "name": name}}
    tree = _vendor("Red Hat", platform("Red Hat Enterprise MRG 2.5", "mrg-2"), platform("Red Hat Enterprise MRG 2.5", "mrg-2.5.z"), package("a", "kernel-rt"), package("b", "kernel-rt"), package("c", "kernel-0:3.10.0-1.el7.src"))
    related = [("mrg-2:kernel-rt-1", "a", "mrg-2"), ("mrg-2.5.z:kernel-rt", "b", "mrg-2.5.z")]
    doc = lambda affected, *more: _csaf(tree, [{"cve": "CVE-2026-1001", "product_status": {"fixed": ["mrg-2:kernel-rt-1"], "known_affected": affected}}], relationships=[
        {"category": "default_component_of", "full_product_name": {"product_id": pid, "name": pid}, "product_reference": ref, "relates_to_product_reference": to} for pid, ref, to in [*related, *more]])
    read = lambda doc: [(r["cves"]["CVE-2026-1001"], r["version"]) for r in csaf.parse_advisory(doc, "https://example.com/a.json", {"CVE-2026-1001": "linux-kernel"}, "Red Hat", rpm_labels=True)[0]]
    assert read(doc(["mrg-2.5.z:kernel-rt"])) == [("fixed", "fixed: kernel-rt")]
    assert read(doc(["mrg-2.5.z:kernel"], ("mrg-2.5.z:kernel", "c", "mrg-2.5.z"))) == [("fixed", "affected: kernel 3.10.0-1.el7; fixed: kernel-rt")]


@pytest.mark.parametrize("product,cpe,expected", [
    ("Red Hat Enterprise Linux CodeReady Linux Builder (v. 9)", "cpe:/a:redhat:enterprise_linux:9::crb", "Red Hat Enterprise Linux 9"),
    ("Red Hat Enterprise Linux BaseOS EUS (v.9.2)", "cpe:/o:redhat:rhel_eus:9.2::baseos", "Red Hat Enterprise Linux 9.2 EUS"),
    ("Red Hat Enterprise Linux AppStream E4S (v.9.2)", "cpe:/a:redhat:rhel_e4s:9.2::appstream", "Red Hat Enterprise Linux 9.2 E4S"),      # each stream gets fixes on its own terms
    ("Red Hat Enterprise Linux AppStream AUS (v.8.6)", "cpe:/a:redhat:rhel_aus:8.6::appstream", "Red Hat Enterprise Linux 8.6 AUS"),
    ("Red Hat Enterprise Linux Server (v. 7 ELS)", "cpe:/o:redhat:rhel_els:7", "Red Hat Enterprise Linux 7 ELS"),
    ("Red Hat JBoss Enterprise Application Platform 7.4 for RHEL 8", "cpe:/a:redhat:jboss_enterprise_application_platform:7.4::el8", "Red Hat JBoss Enterprise Application Platform 7.4"),
    ("Satellite Client 6 for RHEL 8", "cpe:/a:redhat:rhel_satellite_client:6::el8", "Red Hat Satellite Client 6"),       # not Red Hat Enterprise Linux 6
    ("Satellite Tools 6.10 (v. 8.6.AUS Server)", "cpe:/a:redhat:rhel_satellite_tools:6.10::el8", "Red Hat Satellite Tools 6.10"),
    ("Red Hat Enterprise Linux command line assistant", "cpe:/a:redhat:rhel_cla:1", "Red Hat Enterprise Linux command line assistant"),
    ("Fast Datapath for Red Hat Enterprise Linux 8", "cpe:/o:redhat:enterprise_linux:8::fastdatapath", "Fast Datapath for RHEL 8"),
    ("RHEV Hypervisor for RHEL-6 ELS", "cpe:/o:redhat:enterprise_linux:6::hypervisor", "Red Hat Virtualization Host for RHEL 6 ELS"),
    ("RHOSSM 2.5 for RHEL 8", "cpe:/a:redhat:service_mesh:2.5::el8", "Red Hat OpenShift Service Mesh 2.5"),               # a code in place of a name
    ("8Base-MTV-2.4", "cpe:/a:redhat:migration_toolkit_virtualization:2.4::el8", "Migration Toolkit for Virtualization 2.4"),
    ("Red Hat Ansible Automation Platform 2.2", "cpe:/a:redhat:ansible_portal:2.2::el9", "Self-service automation portal 2.2"),        # named after the platform that it goes with
    ("Red Hat JBoss Enterprise Application Platform 8.1", "cpe:/a:redhat:jboss_enterprise_application_platform_xp:6.0", "Red Hat JBoss EAP XP 6.0"),
    ("Red Hat OpenShift sandboxed containers 1.10", "cpe:/a:redhat:confidential_compute_attestation:1.10::el9", "Red Hat OpenShift sandboxed containers 1.10"),      # its images are theirs: here the CPE is the odd one
    ("Red Hat Enterprise Linux for ARM and IBM Power LE (POWER9) Server (v. 7)", "cpe:/o:redhat:rhel_eus:7.6::server", "Red Hat Enterprise Linux 7.6 EUS"),
    ("Red Hat Virtualization 4.2 Hypervisor for RHEL 7.6 EUS", "cpe:/o:redhat:enterprise_linux:7::hypervisor", "Red Hat Virtualization Host for RHEL 7.6 EUS"),
    ("NVIDIA for RHEL 10", "cpe:/a:redhat:enterprise_linux_nvidia:10::el10", "NVIDIA for RHEL 10")])
def test_red_hat_names(product, cpe, expected):
    assert names.red_hat(product, cpe) == expected


@pytest.mark.parametrize("product,cpe,expected", [
    ("Red Hat Enterprise Linux 9.6 Extended Update Support", "cpe:/o:redhat:rhel_eus:9.6", "Red Hat Enterprise Linux 9.6 EUS"), ("Red Hat Enterprise Linux 9.5.z", "cpe:/a:redhat:enterprise_linux:9::appstream", "Red Hat Enterprise Linux 9"),
    ("Red Hat AMQ AMQ 7.13.0.GA", "cpe:/a:redhat:amq_broker:7.13", "Red Hat AMQ Broker 7.13"), ("Red Hat AMQ 3.2.0.GA", "cpe:/a:redhat:amq_streams:3.2", "Streams for Apache Kafka 3.2"),      # one family name, two products
    ("Red Hat Satellite client", "cpe:/a:redhat:rhel_satellite_client:6::el8", "Red Hat Satellite Client 6"),
    ("Red Hat Directory Server dirsrv-12.8 Extended Update Support", "cpe:/a:redhat:directory_server_eus:12.8", "Red Hat Directory Server 12.8 EUS"),
    ("Node Healthcheck Operator rhwa-25.7", "cpe:/a:redhat:workload_availability_nhc:0.9::el9", "Node HealthCheck Operator"), ("NVIDIA Driver 590.48", "cpe:/a:redhat:not_listed:590", "NVIDIA Driver 590.48"),
    ("Something New snew-1.2.0.GA", "cpe:/a:redhat:something_new:1.2", "Something New 1.2")])
def test_red_hat_names_in_the_newer_files(product, cpe, expected):
    """Two formats, one page for each product: the CPE says which."""
    assert names.red_hat_coded(product, cpe) == expected


@pytest.mark.parametrize("product,expected", [
    ("SUSE Linux Enterprise Module for Basesystem 15 SP7", "SUSE Linux Enterprise 15 SP7"), ("SUSE Linux Enterprise Server for SAP Applications 15 SP7", "SUSE Linux Enterprise 15 SP7 for SAP"),
    ("SUSE Linux Enterprise Server 12 SP5-LTSS Extended Security", "SUSE Linux Enterprise 12 SP5 LTSS Extended Security"), ("SUSE Manager Server LTS 4.3", "SUSE Manager 4.3 LTS"),
    ("SUSE Linux Enterprise Server 12 SP5-LTSS", "SUSE Linux Enterprise 12 SP5 LTSS"), ("SUSE Linux Enterprise Micro 5.5", "SUSE Linux Enterprise Micro 5.5"),
    ("SUSE Linux Enterprise Real Time 15 SP7", "SUSE Linux Enterprise 15 SP7 Real Time"), ("SUSE Real Time Module 15 SP7", "SUSE Linux Enterprise 15 SP7 Real Time"),
    ("SUSE Linux Micro 6.1", "SUSE Linux Micro 6.1"), ("openSUSE Leap 15.6", "openSUSE Leap 15.6"), ("Image SLES15-SP7-Azure-BYOS", None), ("Container suse/sle15:15.7", None)])
def test_suse_names(product, expected):
    assert names.suse(product, "") == expected


def test_ubuntu_vex():
    purl = "pkg:deb/ubuntu/{}@1.0?arch=source&distro={}".format
    doc = {"timestamp": "2026-12-02T00:00:00Z", "statements": [
        {"vulnerability": {"name": "CVE-2026-1001"}, "status": "fixed", "products": [{"@id": purl("openssl", "jammy")}, {"@id": purl("openssl", "esm-infra/focal")}, {"@id": "pkg:deb/ubuntu/openssl@1.0?arch=amd64&distro=jammy"}]},
        {"vulnerability": {"name": "CVE-2026-1001"}, "status": "affected", "products": [{"@id": purl("openssl", "focal")}, {"@id": purl("openssl", "noble")}]},
        {"vulnerability": {"name": "CVE-2026-1001"}, "status": "affected", "action_statement": "The team decided to not fix this", "products": [{"@id": purl("openssl", "trusty")}]},
        {"vulnerability": {"name": "CVE-2026-1001"}, "status": "not_affected", "justification": "component_not_present", "products": [{"@id": purl("openssl", "questing")}]}]}
    assert _rows(feeds.DOC_READERS["ubuntu"](doc)) == {
        "Ubuntu 22.04 LTS": ("f", "openssl"), "Ubuntu 20.04 LTS": ("f", "only with Ubuntu Pro: openssl"),      # open for the public, fixed for subscribers
        "Ubuntu 24.04 LTS": ("a", "openssl"), "Ubuntu 14.04 LTS": ("d", "openssl"), "Ubuntu 25.10": ("x", "openssl")}


def test_ubuntu_says_which_half_of_a_fix_needs_a_subscription():
    purl = "pkg:deb/ubuntu/{}@1.0?arch=source&distro={}".format
    said = lambda status, *products, **more: {"vulnerability": {"name": "CVE-2026-1001"}, "status": status, "products": [{"@id": p} for p in products], **more}
    got = _rows(feeds.DOC_READERS["ubuntu"]({"timestamp": "2026-12-02T00:00:00Z", "statements": [
        said("fixed", purl("webkit2gtk", "jammy"), purl("webkit2gtk", "esm-apps/jammy"), purl("qtwebkit", "esm-apps/jammy"), purl("webkit2gtk", "trusty/esm")),
        said("not_affected", purl("linux", "focal"), justification="vulnerable_code_not_present"),
        said("affected", purl("linux-hwe-5.8", "focal"), action_statement="The team decided to not fix this")]}))
    assert got == {"Ubuntu 22.04 LTS": ("f", "webkit2gtk; only with Ubuntu Pro: qtwebkit"),      # in the public archive too, so no subscription needed for it
                   "Ubuntu 14.04 LTS": ("f", "only with Ubuntu Pro: webkit2gtk"),
                   "Ubuntu 20.04 LTS": ("p", "linux; retired kernel packages are affected and get no fix")}


def test_ubuntu_says_one_thing_about_a_package_whose_support_ended():
    """CVE-2021-42013 on 16.04: the public archive calls every package that lost its support affected, and the one for
    subscribers says that this apache2 never had the flaw. FIPS builds come as certified or with updates."""
    purl = "pkg:deb/ubuntu/{}@1.0?arch=source&distro={}".format
    ended, refused = "This package (for the given release) is no longer supported. Please upgrade your system.", "The Ubuntu Security Team decided to not fix it."
    said = lambda status, *products, note="": {"vulnerability": {"name": "CVE-2021-42013"}, "status": status, "products": [{"@id": p} for p in products], "action_statement": note}
    got = (feeds.DOC_READERS["ubuntu"]({"timestamp": "2026-12-02T00:00:00Z", "statements": [
        said("affected", purl("apache2", "xenial"), purl("cobbler", "bionic"), purl("activemq", "trusty"), note=ended), said("not_affected", purl("apache2", "esm-infra-legacy/xenial")),
        said("affected", purl("cobbler", "esm-apps/bionic"), note=refused), said("fixed", purl("cobbler", "esm-apps-legacy/bionic")),
        said("affected", purl("linux", "focal"), note=refused), said("under_investigation", purl("linux", "esm-infra/focal")),
        said("not_affected", purl("linux-azure", "noble")), said("affected", purl("linux-azure", "esm-infra/noble")),
        said("affected", purl("linux-fips", "fips/focal")), said("fixed", purl("linux-fips", "fips-updates/focal"))]}))[0]["rows"]
    assert {(product, *row) for row, products in got.items() for _, product in products} == {
        ("Ubuntu 16.04 LTS", "n", "apache2"), ("Ubuntu 18.04 LTS", "f", "only with Ubuntu Pro with the Legacy add-on: cobbler"), ("Ubuntu 14.04 LTS", "d", "activemq"),
        ("Ubuntu 20.04 LTS", "i", "linux"), ("Ubuntu 24.04 LTS", "n", "linux-azure"), ("Ubuntu 24.04 LTS", "a", "with Ubuntu Pro: linux-azure"),
        ("Ubuntu 20.04 LTS FIPS", "a", "linux-fips"), ("Ubuntu 20.04 LTS FIPS Updates", "f", "only with Ubuntu Pro: linux-fips")}


def _azure(fix: str = "", **status) -> dict:
    """A file of Microsoft's VEX directory: {category: ["<azl3 kernel 0:6.6.157.1-1.azl3", ...]}, and what its remediation names."""
    builds = sorted({b for of_status in status.values() for b in of_status})
    leaf = lambda pid, name: {"category": "product_version", "name": name, "product": {"product_id": pid, "name": name}}
    release = lambda build: "Azure Linux 4.0" if "azl4" in build else "Azure Linux 3.0"
    pid = lambda build: f"{builds.index(build)}-{release(build)}"
    remediations = [{"category": "vendor_fix", "product_ids": [pid(b) for b in builds if b[0] == "<"],
                     "details": f"{fix}Security Update:https://learn.microsoft.com/en-us/azure/azure-linux/tutorial-azure-linux-upgrade"}]
    return _csaf(_vendor("Microsoft", {"category": "product_name", "name": "Azure Linux", "branches": [
                    {**leaf(r, r), "name": r[-3:]} for r in ("Azure Linux 3.0", "Azure Linux 4.0")] + [leaf(str(i), b) for i, b in enumerate(builds)]}),
                 [{**_status(**{st: [pid(b) for b in of_status] for st, of_status in status.items()}), "remediations": remediations}],
                 relationships=[{"category": "default_component_of", "full_product_name": {"product_id": pid(b), "name": pid(b)},
                                 "product_reference": str(i), "relates_to_product_reference": release(b)} for i, b in enumerate(builds)])


@pytest.mark.parametrize("fix,build", [("0:6.6.159.1-1.azl3:", " 6.6.159.1-1.azl3"), ("6.6.159.1-1:", " 6.6.159.1-1"), ("0:6.6.159.azl3:", " 6.6.159.azl3"),
                                       ("-:", ""), ("", ""), ("0:-.azl3:", ""), ("0:", "")])
def test_azure_linux_names_the_build_to_install(fix, build):
    """CVE-2026-98432: "fixed" has the build of the day the CVE came out, which has the flaw, and the text names the one with the fix.
    A build in between is still being looked at. Where the text names none, neither do we."""
    doc = _azure(fix, fixed=["azl3 kernel 0:6.6.157.1-1.azl3"], known_affected=["<azl3 kernel 0:6.6.157.1-1.azl3"], under_investigation=["azl3 kernel 0:6.6.158.1-1.azl3"])
    assert _rows(feeds.DOC_READERS["azure_linux"](doc)) == {"Azure Linux 3.0": ("f", f"kernel{build}")}
    (row,), _ = csaf.parse_advisory(doc, "https://x/1.json", {"CVE-2026-1001": "linux-kernel"}, "Microsoft")
    assert (row["product"], row["verdict"], row["version"]) == ("Azure Linux", "fixed", f"fixed: 3.0 kernel{build}")


@pytest.mark.parametrize("own,build", [("8.0.43-1.azl3", "8.0.43-1.azl3"), ("8.0.42-1.azl3", "8.0.43-1")])
def test_azure_linux_text_about_two_releases_names_the_build_of_one(own, build):
    """CVE-2024-21198 and CVE-2025-50084: the text says "8.0.43-1.cbl2" for MySQL in 3.0 as well, whose packages end in .azl3."""
    doc = _azure("0:8.0.43-1.azl4:", fixed=[f"azl3 mysql 0:{own}", "azl4 mysql 0:8.0.43-1.azl4"], known_affected=[f"<azl3 mysql 0:{own}", "<azl4 mysql 0:8.0.43-1.azl4"])
    assert _rows(feeds.DOC_READERS["azure_linux"](doc)) == {"Azure Linux 3.0": ("f", f"mysql {build}"), "Azure Linux 4.0": ("f", "mysql 8.0.43-1.azl4")}


def test_azure_linux_package_with_a_build_that_is_affected_and_one_that_is_not():
    doc = _azure(known_affected=["azl4 firefox 0:148.0-6.azl4", "azl4 firefox 0:149.0-7.azl4"], known_not_affected=["azl4 firefox 0:161.0-17.azl4", "azl4 grafana 0:10.2.6-25.azl4"])
    (record,) = feeds.DOC_READERS["azure_linux"](doc)
    assert set(record["rows"]) == {("a", "firefox 149.0-7.azl4"), ("n", "firefox 161.0-17.azl4, grafana")}


def _suse(status: dict[str, list[str]], remediations=()) -> dict:
    """A SUSE file: {category: ["release|component", ...]}."""
    pairs = sorted({p for pids in status.values() for p in pids})
    releases, components = sorted({p.split("|")[0] for p in pairs}), sorted({p.split("|")[1] for p in pairs})
    leaf = lambda category, name: {"category": category, "name": name, "product": {"product_id": name, "name": name}}
    return _csaf(_vendor("SUSE", *[leaf("product_name", r) for r in releases], *[leaf("product_version", c) for c in components]),
                 [{**_status(**status), "remediations": list(remediations)}],
                 relationships=[{"category": "default_component_of", "full_product_name": {"product_id": p, "name": p},
                                 "product_reference": p.split("|")[1], "relates_to_product_reference": p.split("|")[0]} for p in pairs])


def test_a_package_with_an_update_is_not_shown_as_open_too():
    """SUSE leaves a package under known_affected, at times with "no fix planned", once its update is out."""
    server, sap, desktop = "SUSE Linux Enterprise Server 15 SP3-LTSS", "SUSE Linux Enterprise Server for SAP Applications 12 SP5", "SUSE Linux Enterprise Desktop 15 SP2"
    doc = _suse({"known_affected": [f"{server}|apache2", f"{server}|kernel-source", f"{server}|kernel-source-azure", f"{sap}|apache2", f"{desktop}|apache2"],
                 "recommended": [f"{server}|apache2-2.4.51-150200.3.70.1", f"{server}|kernel-default-5.3.18-150300.59.164.1", f"{sap}|apache2-2.4.51-35.51.1"]},
                [{"category": "no_fix_planned", "product_ids": [f"{sap}|apache2"]}])
    [record] = feeds.DOC_READERS["suse"](doc)
    held = {(product, status): detail for (status, detail), products in record["rows"].items() for _, product in products}
    assert held == {("SUSE Linux Enterprise 15 SP3 LTSS", "f"): "kernel-default 5.3.18-150300.59.164.1, apache2 2.4.51-150200.3.70.1",
                    ("SUSE Linux Enterprise 15 SP3 LTSS", "a"): "kernel-source-azure",                      # another kernel, still without an update
                    ("SUSE Linux Enterprise 12 SP5 for SAP", "f"): "apache2 2.4.51-35.51.1", ("SUSE Linux Enterprise 15 SP2", "a"): "apache2"}


@pytest.mark.parametrize("ref,expected", [
    ("openssh-0:8.7p1-38.el9_4.1.src", ("openssh", "8.7p1-38.el9_4.1", True)), ("ocfs2-tools-1.8.7-lp154.2.1", ("ocfs2-tools", "1.8.7-lp154.2.1", False)),
    ("java-1.8.0-ibm-1:1.8.0.8.25-1jpp.1.el8_10.x86_64", ("java-1.8.0-ibm", "1.8.0.8.25-1jpp.1.el8_10", False)), ("java-1_8_0-openj9", ("java-1_8_0-openj9", "", False)),
    ("java-11-openjdk.src", ("java-11-openjdk", "", True)), ("openshift-gitops-1/argocd-rhel8", ("openshift-gitops-1/argocd-rhel8", "", False)),
    ("kernel-livepatch-5_3_18-24_64-default", ("kernel-livepatch-5_3_18-24_64-default", "", False)),
    ("npm-1:10.9.8-1.22.23.1.module+el8.10.0+24500+8eb51621.aarch64::nodejs:22", ("npm::nodejs:22", "10.9.8-1.22.23.1.module+el8.10.0+24500+8eb51621", False)),
    ("nodejs.src::nodejs:14", ("nodejs::nodejs:14", "", True)), ("redhat-ds:11/389-ds-base", ("389-ds-base::redhat-ds:11", "", False)),
    ("python3-pip-0:26.2-0.1.hum1@noarch@public-hummingbird-x86_64-rpms", ("python3-pip", "26.2-0.1.hum1", False)), ("kiali-0:v1.12.7.redhat1-1.el7", ("kiali", "v1.12.7.redhat1-1.el7", False)),
    ("registry.redhat.io/openshift4/ose-cli-rhel9@sha256:5607f3de_amd64", ("openshift4/ose-cli-rhel9", "", False)), ("openshift4/ose-cli@sha256:5431d1a3_amd64", ("openshift4/ose-cli", "", False)),
    # The newer files name the module's build before the package, an image's version with an epoch, and a patch for one kernel twice.
    ("nodejs:26:9090020261214131027:rhel9/nodejs/npm-0:11.6.2-1.module%2Bel9.9.0%2B24923%2Bac50c00f", ("nodejs/npm::nodejs:26", "11.6.2-1.module+el9.9.0+24923+ac50c00f", False)),
    ("nodejs:24/nodejs.src", ("nodejs::nodejs:24", "", True)), ("quay/quay-rhel9-0:v3.17.2", ("quay/quay-rhel9", "v3.17.2", False)), ("helm-cli-0:4.3.3", ("helm-cli", "4.3.3", False)),
    ("odh-dashboard-container-v2.13.1-0:2", ("odh-dashboard-container", "v2.13.1-2", False)), ("kpatch-patch-0:4_18_0-553-1-2.el8_10.src", ("kpatch-patch-4_18_0-553", "1-2.el8_10", True)),
    ("kpatch-patch-4_18_0-553_16_1-0:4_18_0-553_16_1-1-10.el8_10", ("kpatch-patch-4_18_0-553_16_1", "1-10.el8_10", False))])
def test_package_names_keep_a_number_that_belongs_to_them(ref, expected):
    assert packages.package(ref) == expected


@pytest.mark.parametrize("versions,said", [
    (["5.14.0-611.5.1.el9_7", "5.14.0-570.62.1.el9_6"], "5.14.0-570.62.1.el9_6 or 5.14.0-611.5.1.el9_7"),                   # one for each minor release
    (["1.13.1-10.el8_10", "1.13.1-2.el8_9.10"], "1.13.1-2.el8_9.10 or 1.13.1-10.el8_10"), (["8.7p1-38.el9_4.1"], "8.7p1-38.el9_4.1"), ([""], ""),
    (["2.2.22-1.SP3.el7eap", "2.2.23-1.SP2.el7eap", "2.2.22-1.SP3.el8eap", "2.2.23-1.SP2.el8eap"], "2.2.22-1.SP3.el7eap or .el8eap"),       # the later one repeats the fix
    (["1.8.7-lp154.3.1", "1.8.7-lp154.2.1"], "1.8.7-lp154.2.1")])
def test_a_fix_can_have_a_build_for_each_platform(versions, said):
    assert packages.builds(versions) == said


def test_what_a_status_says_of_its_packages():
    said = lambda refs, versions=True: packages.package_label(packages.gather(refs), versions)
    streams = [f"{name}-1:{v}-1.module+el8.10.0+{b}+8eb51621.src::nodejs:{v[:2]}" for v, b in (("20.20.1", 24400), ("22.23.1", 24500)) for name in ("nodejs", "nodejs-nodemon")]
    assert said(streams) == "nodejs 22.23.1-1.module+el8.10.0+24500+8eb51621 (nodejs:22), nodejs 20.20.1-1.module+el8.10.0+24400+8eb51621 (nodejs:20)"
    assert said(["npm::nodejs:14", "nodejs::nodejs:14", "nodejs.src::nodejs:14", "python3-virtualenv::python36:3.6"], False) == "nodejs (nodejs:14), python3-virtualenv (python36:3.6)"
    assert said(["babel.src::python27:2.7", "python2.src::python27:2.7", "pytz.src::python27:2.7", "SLOF.src::virt:rhel", "qemu-kvm.src::virt:rhel"], False) == "python2 (python27:2.7), qemu-kvm (virt:rhel)"
    assert said(["runc-4:1.1.12-1.rhaos4.13.el8.src", "runc-4:1.1.12-1.rhaos4.13.el9.src", "runc-4:1.1.12-1.rhaos4.13.el9.x86_64", "openshift4/ose-cli@sha256:5431_amd64", "openshift4/ose-cli-artifacts@sha256:85c3_amd64"]) \
        == "runc 1.1.12-1.rhaos4.13.el8 or .el9, openshift4/ose-cli, openshift4/ose-cli-artifacts"                      # an image is no part of another
    long = [f"package-{c * 20}-0:1.{c}0.{'1' * 40}-1.el9.src" for c in "abc"]
    assert said(long).startswith("package-") and said(long).endswith("-1.el9 (+2 more)")                                 # no version is cut in half


@pytest.mark.parametrize("listed,label", [
    ({"httpd24": "1.1-18.el7", "httpd24-httpd": "2.4.27-8.el7"}, "httpd24-httpd 2.4.27-8.el7"),                          # CVE-2017-9798: the collection's name only installs the rest
    ({"linux": "6.1.170-1", "linux-6.12": "6.12.74-2~deb12u1"}, "linux 6.1.170-1, linux-6.12 6.12.74-2~deb12u1"),        # two kernels in one release
    ({"pdns": "4.9.4-1", "pdns-recursor": "5.2.0-1"}, "pdns 4.9.4-1, pdns-recursor 5.2.0-1"),
    ({"openssh": "8.7p1-38.el9", "openssh-askpass": "8.7p1-38.el9", "openssh-ldap": "8.7p1-38.el9"}, "openssh 8.7p1-38.el9")])
def test_a_package_with_a_version_of_its_own_is_named(listed, label):
    assert packages.package_label({name: (version, False) for name, version in listed.items()}, True) == label


def test_a_modules_label_has_the_package_with_the_flaw():
    """CVE-2024-21626 is runc's, and the module it comes in is known for podman."""
    module = packages.gather([f"{name}.module+el8.10.0+21196+3f0abbca.src::container-tools:rhel8" for name in ("podman-4:4.9.4-1", "runc-1:1.1.12-1", "buildah-2:1.33.6-2")])
    said = lambda title: packages.package_label(module, True, title)
    assert said("runc: file descriptor leak") == "runc 1.1.12-1.module+el8.10.0+21196+3f0abbca (container-tools:rhel8)"
    assert said("golang: net/http: a crash") == said("") == "podman 4.9.4-1.module+el8.10.0+21196+3f0abbca (container-tools:rhel8)"


def test_a_long_text_is_cut_between_versions():
    fixed = "fixed in " + ", ".join(f"1.{minor}.15-gke.1000000" for minor in range(40, 28, -1))
    assert packages.clip(fixed) == "fixed in " + ", ".join(f"1.{minor}.15-gke.1000000" for minor in range(40, 33, -1)) + "…"
    assert packages.clip("word " * 40) == ("word " * 32).strip() + "…" and packages.clip("x" * 200) == "x" * 159 + "…"


def _red_hat_coded() -> dict:
    """The newer format: the source package before each binary, the module and its build before both, debug packages apart."""
    platform = lambda name, pid, cpe: {"category": "product_version", "name": name, "product": {"product_id": pid, "name": name, "product_identification_helper": {"cpe": cpe}}}
    build = "nodejs:24:9080020261201120000:rhel9"
    related = {"9:src": ("nodejs:24/nodejs.src", "9"), "9:bin": ("nodejs:24/nodejs/nodejs-libs", "9"), "9:dbg": ("nodejs:24/nodejs/nodejs-debuginfo", "9"),
               "98:mod": (f"{build}/nodejs-0:9080020261201120000.rhel9.src", "98"), "98:src": (f"{build}/nodejs-1:24.12.0-1.module%2Bel9.8.0%2B24700%2Bab12cd34.src", "98"),
               "98:bin": (f"{build}/nodejs/npm-1:11.6.2-1.module%2Bel9.8.0%2B24700%2Bab12cd34", "98"), "ai:img": ("rhoai/odh-dashboard-rhel9", "ai"), "ai:ui": ("rhoai/odh-ui-rhel9-0:v3.4.5", "ai")}
    doc = _csaf(_vendor("Red Hat", platform("Red Hat Enterprise Linux 9.9", "9", "cpe:/o:redhat:enterprise_linux:9.9"), platform("Red Hat Enterprise Linux 9.8 Extended Update Support", "98", "cpe:/a:redhat:rhel_eus:9.8"),
                        platform("Red Hat OpenShift AI (RHOAI) rhoai-3.4", "ai", "cpe:/a:redhat:openshift_ai:3.4::el9")),
                [{"cve": "CVE-2026-1001", "product_status": {"known_affected": ["9:src", "9:bin", "ai:img"], "known_not_affected": ["9:dbg"], "fixed": ["98:mod", "98:src", "98:bin", "ai:ui"]}}],
                relationships=[{"category": "default_component_of", "full_product_name": {"product_id": pid, "name": pid}, "product_reference": ref, "relates_to_product_reference": to} for pid, (ref, to) in related.items()])
    doc["document"]["tracking"]["generator"] = {"engine": {"name": "Red Hat CSAF Generator", "version": "2"}}
    return doc


def test_red_hats_newer_files():
    [record] = feeds.DOC_READERS["red_hat"](_red_hat_coded())
    held = {(product, status): detail for (status, detail), products in record["rows"].items() for _, product in products}
    assert held == {("Red Hat Enterprise Linux 9", "a"): "nodejs (nodejs:24)", ("Red Hat OpenShift AI 3.4", "a"): "rhoai/odh-dashboard-rhel9",
                    ("Red Hat Enterprise Linux 9.8 EUS", "f"): "nodejs 24.12.0-1.module+el9.8.0+24700+ab12cd34 (nodejs:24)", ("Red Hat OpenShift AI 3.4", "f"): "rhoai/odh-ui-rhel9 v3.4.5"}


def test_debian_tracker():
    got = readers.debian_tracker({"openssl": {"TEMP-1": {}, "CVE-2026-1001": {"releases": {
        "bookworm": {"status": "resolved", "fixed_version": "1:3.0.17-1~deb12u3"}, "bullseye": {"status": "open", "urgency": "end-of-life"},
        "trixie": {"status": "resolved", "fixed_version": "0"}, "sid": {"status": "open", "nodsa": "Minor issue", "nodsa_reason": ""}, "forky": {"status": "undetermined"}}}}}, names.debian)
    assert list(got) == ["CVE-2026-1001"]
    assert _rows([{"cve": "CVE-2026-1001", "rows": got["CVE-2026-1001"]}]) == {
        "Debian 12": ("f", "openssl 1:3.0.17-1~deb12u3"), "Debian 11": ("d", "openssl"), "Debian 13": ("n", "openssl"),
        "Debian unstable (sid)": ("a", "openssl (minor, no advisory planned)"), "Debian 14 (testing)": ("i", "openssl")}


# ---------------------------------------------------------------- vendors' own products

def test_vendor_csaf_one_row_a_product():
    tree = _vendor("Acme", _product("Gateway", ("vers:semver/>=4.0|<4.7.6", "g-open"), ("4.7.6", "g-fixed")), _product("Console", ("all versions", "c")),
                   _product("Sensor", ("<2.0", "s")), _product("Agent", ("1.0", "ag")), _product("Cloud", ("-", "cl")))
    vuln = {**_status(known_affected=["g-open", "c", "s"], fixed=["g-fixed"], known_not_affected=["ag"], under_investigation=["cl"]),
            "remediations": [{"category": "vendor_fix", "product_ids": ["g-open"]}, {"category": "no_fix_planned", "product_ids": ["c"]},
                             {"category": "mitigation", "details": "Restrict network access to the sensor.", "product_ids": ["s"]}]}
    record = readers.vendor_csaf(_csaf(tree, [vuln, {"cve": "not-a-cve", "product_status": {"known_affected": ["c"]}}]))
    assert len(record) == 1 and record[0]["date"] == "2026-12-01"
    assert _rows(record) == {"Gateway": ("f", "fixed in 4.7.6; affected >=4.0 <4.7.6"), "Console": ("d", "all versions"), "Sensor": ("w", "<2.0"),
                             "Agent": ("p", "1.0"), "Cloud": ("i", "")}                  # not affected in 1.0 says nothing about the other versions


def test_a_product_the_document_only_lists_gets_no_row():
    """Silence is not "not affected"."""
    tree = _vendor("Acme", _product("Gateway", ("1.0", "g")), _product("Unmentioned", ("1.0", "u")))
    assert set(_rows(readers.vendor_csaf(_csaf(tree, [_status(known_affected=["g"])])))) == {"Gateway"}


@pytest.mark.parametrize("versions,status", [
    (["all versions"], "n"), ([], "n"), (["10.2 all versions"], "p"), (["11.1.5"], "p"), (["Firmware all versions"], "n"), (["<2.0"], "p")])
def test_not_affected_covers_a_product_only_when_it_names_no_version(versions, status):
    tree = _vendor("Acme", _product("Gateway", *[(v, f"g{i}") for i, v in enumerate(versions)])) if versions else \
        _vendor("Acme", {"category": "product_name", "name": "Gateway", "product": {"product_id": "g0", "name": "Gateway"}})
    pids = [f"g{i}" for i in range(max(1, len(versions)))]
    assert _rows(readers.vendor_csaf(_csaf(tree, [_status(known_not_affected=pids)])))["Gateway"][0] == status


def test_an_update_that_is_only_announced_is_no_fix():
    tree = _vendor("Acme", _product("Gateway", ("<2.0", "g")), _product("LTS", ("No LTS update version will be available", "l"), ("1.0", "l1")))
    vuln = {**_status(known_affected=["g", "l1"], fixed=["l"]), "remediations": [{"category": "vendor_fix", "details": "Update planned end of Q3 2027.", "product_ids": ["g"]}]}
    got = _rows(readers.vendor_csaf(_csaf(tree, [vuln])))
    assert got["Gateway"] == ("a", "<2.0; a fix is announced")
    assert {s for (s, _), products in readers.vendor_csaf(_csaf(tree, [vuln]))[0]["rows"].items() if ("Acme", "LTS") in products} == {"a", "d"}     # "fixed" that says there is no fix


def test_names_that_name_nothing_are_left_out():
    tree = [*_vendor("Acme", _product("Firmware", ("1.0", "f")), _product("AL1590", ("1.0", "al")), _product("CVE Reference Score", ("9.8", "s"))),
            *_vendor("Generic Vendor", _product("Reader", ("1.0", "r")))]
    doc = _csaf(tree, [_status(known_affected=["f", "al", "s", "r"])])
    assert {p for r in readers.vendor_csaf(doc) for products in r["rows"].values() for p in products} == {("Acme", "AL1590"), ("Acme", "Reader")}
    alone = readers.vendor_csaf(_csaf(tree, [_status(known_affected=["f"])]))                      # nothing better to call it by
    assert set(_rows(alone)) == {"Firmware"}


def test_a_coordinator_is_not_the_vendor():
    doc = _csaf([*_vendor("multiple", _product("CycloneTCP", ("<1.9.6", "c"))), _product("TCAS II", ("<=7.1", "t"))], [_status(known_affected=["c", "t"])])
    doc["document"]["publisher"] = {"name": "CISA", "category": "coordinator"}
    assert {p for r in readers.vendor_csaf(doc) for products in r["rows"].values() for p in products} == {("Several vendors", "CycloneTCP"), ("Several vendors", "TCAS II")}


def test_nvidias_layout_has_the_version_in_the_product_name():
    entry = lambda pid, name, version: {"category": "product_version", "name": name, "product": {"product_id": pid, "name": version}}
    tree = _vendor("NVIDIA", {"category": "architecture", "name": "Linux(R570)", "branches": [
        entry("a", "GeForce", "All driver versions prior to 570.172.08"), entry("b", "GeForce", "570.172.08")]})
    got = _rows(readers.nvidia(_csaf(tree, [_status(known_affected=["a"], fixed=["b"])])))
    assert got == {"GeForce (Linux)": ("f", "fixed in 570.172.08; affected before 570.172.08")}


def test_microsoft_names_the_update():
    tree = _vendor("Microsoft", _product("Windows Server 2022", ("<10.0.20348.4529", "w1"), ("10.0.20348.4529", "w2")))
    vuln = {**_status(known_affected=["w1"], fixed=["w2"]), "remediations": [
        {"category": "vendor_fix", "details": "10.0.20348.4529:Security Update:https://support.microsoft.com/help/5071547", "url": "https://support.microsoft.com/help/5071547", "product_ids": ["w1"]}]}
    assert _rows(feeds.DOC_READERS["microsoft"](_csaf(tree, [vuln]))) == {"Windows Server 2022": ("f", "KB5071547, build 10.0.20348.4529")}
    office = _csaf(_vendor("Microsoft", _product("Microsoft 365 Apps", ("<https://aka.ms/OfficeSecurityReleases", "o"))), [_status(known_affected=["o"])])
    assert _rows(feeds.DOC_READERS["microsoft"](office)) == {"Microsoft 365 Apps": ("a", "")}             # an address is no version


def test_a_package_of_azure_linux_is_no_microsoft_product():
    """The names in the files for CVE-2026-62840, CVE-2026-105734 and CVE-2024-26464. The Azure Linux reader has these."""
    tree = _vendor("Microsoft", _product("kernel", ("azl3 kernel 0:6.6.163.2-1.azl3", "k")), _product("Local", ("<Azure 0:Local.azl3", "l")),
                   {"category": "product_name", "name": "azl3 net-snmp 0:5.9.4-1.azl3", "product": {"product_id": "s", "name": "azl3 net-snmp 0:5.9.4-1.azl3"}},
                   _product("Linux 3P (Third Party) Distros", ("<7.3", "d")))
    assert _rows(feeds.DOC_READERS["microsoft"](_csaf(tree, [_status(known_affected=["k", "l", "s", "d"])]))) == {"Linux 3P (Third Party) Distros": ("a", "<7.3")}


def test_microsofts_numbers_get_a_name_and_its_own_words_beat_fixed():
    def read(cve: str, number: str, *remediations: dict) -> dict:
        records = feeds.DOC_READERS["microsoft"]({"document": {"title": "x"}, "vulnerabilities": [
            {"cve": cve, "product_status": {"fixed": [number], "known_affected": ["1"]}, "remediations": list(remediations)}]})
        return records and _rows(records, cve)
    assert read("CVE-2099-0001", "10378") == {"Windows Server 2012": ("f", "")}               # "1" is counted anew in every file, and means nothing
    assert read("CVE-2026-122187", "99999") == {"msquic.openssl": ("f", "")}                  # the only product of the CVE's own record
    assert read("CVE-2099-0001", "99999") == []
    # "The check is off until you turn it on", "the deprecated app gets no fix": files that say "fixed" all the same
    update = {"category": "vendor_fix", "details": "3.3.791:Security Update:https://example.com", "product_ids": ["10378"]}
    assert read("CVE-2013-3900", "10378", update) == {"Windows Server 2012": ("w", "")}
    assert read("CVE-2023-23378", "10378", update) == {"Windows Server 2012": ("d", "")}


def _microsoft(cve: str, action: str, *updated: str, note: str = "") -> dict:
    """One of Microsoft's files: Server SE and Server 2019 (two editions) are listed as fixed, `updated` are the ones it names an update for."""
    products = {"1": "Exchange Server SE", "2": "Exchange Server 2019 x64", "3": "Exchange Server 2019 x86"}
    tree = _vendor("Microsoft", *({"category": "product_name", "name": name.rsplit(" x", 1)[0], "product": {"product_id": pid, "name": name}} for pid, name in products.items()))
    doc = _csaf(tree, [{**_status(fixed=list(products)), "cve": cve, "remediations": [
        {"category": "vendor_fix", "details": "15.2:Security Update:https://support.microsoft.com/help/5071547", "url": "https://support.microsoft.com/help/5071547", "product_ids": [pid]} for pid in updated]}])
    doc["document"]["notes"] = [{"title": "Customer Action", "text": action}, {"title": "FAQ", "text": note}]
    return doc


def _read_microsoft(doc: dict, cve: str) -> dict[str, str]:
    """product -> status in the every-CVE feed, checked against the watchlist's."""
    rows, _ = csaf.parse_advisory(json.loads(json.dumps(doc)), "https://example.com/a.json", {cve: "exchange"}, "Microsoft", supplier="Microsoft")
    said = {name: status for name, (status, _) in _rows(feeds.DOC_READERS["microsoft"](doc), cve).items()}
    assert {a["product"]: {"fixed": "f", "affected": "l", "workaround": "w"}[a["cves"][cve]] for a in rows} == said
    return said


def test_microsofts_fixed_needs_an_update():
    """Exchange CVE-2026-145693: "fixed" and "Customer Action: Required", no update, and Microsoft's blog says that the fix is still to come."""
    cve, required = "CVE-2099-0001", "Required. The vulnerability documented by this CVE requires customer action to resolve."
    assert _read_microsoft(_microsoft(cve, required), cve) == {"Exchange Server SE": "l", "Exchange Server 2019": "l"}
    assert _read_microsoft(_microsoft(cve, required, "2"), cve) == {"Exchange Server SE": "l", "Exchange Server 2019": "f"}               # one edition's update speaks for the other
    assert _read_microsoft(_microsoft(cve, "Not required. Microsoft has fixed its service."), cve) == {"Exchange Server SE": "f", "Exchange Server 2019": "f"}
    numbered = _microsoft(cve, required)
    numbered["product_tree"]["branches"][0]["branches"][0] = _product("Exchange Server SE", ("15.02.2562.035", "1"))
    assert _read_microsoft(numbered, cve) == {"Exchange Server SE": "f", "Exchange Server 2019": "l"}                                     # the fixed build says enough


def test_microsofts_words_on_how_the_update_comes(monkeypatch):
    cve, required = "CVE-2099-0001", "Required."
    known = csaf._microsoft_products()
    monkeypatch.setattr(csaf, "_microsoft_products", lambda: {**known, "fixed_by_text": {cve: {"text": "The app updates itself from the store."}}})
    assert set(_read_microsoft(_microsoft(cve, required, note="<p>The app updates&nbsp;itself **from the store**.</p>"), cve).values()) == {"f"}
    assert set(_read_microsoft(_microsoft(cve, required, note="The update will come later."), cve).values()) == {"l"}                    # the passage has to be there still
    monkeypatch.setattr(csaf, "_microsoft_products", lambda: {**known, "fixed_by_text": {}, "not_fixed": {cve: {"category": "workaround", "products": ["Exchange Server SE"], "text": "x"}}})
    assert _read_microsoft(_microsoft(cve, required, "2", "3"), cve) == {"Exchange Server SE": "w", "Exchange Server 2019": "f"}


def test_the_list_of_microsofts_numbers_is_whole():
    known = csaf._microsoft_products()
    assert all(re.fullmatch(r"\d{4,}", number) and name.strip() for number, name in known["products"].items())
    assert all(re.fullmatch(r"CVE-\d{4}-\d{4,}", cve) for cve in [*known["files"], *known["not_fixed"], *known["fixed_by_text"]])
    assert all(says["category"] in ("workaround", "no_fix_planned") and says["text"] for says in known["not_fixed"].values())
    assert all(len(says["text"]) > 25 and says.get("source", "https://").startswith("https://") for says in [*known["fixed_by_text"].values(), *known["not_fixed"].values()])


def test_fortinet_fixed_releases_are_not_listed_as_unaffected():
    tree = _vendor("Fortinet", _product("FortiOS", ("7.4", "FortiOS-7.4"), ("7.4.9", "FortiOS-7.4.9"), ("6.4", "FortiOS-6.4")))
    vuln = {**_status(known_affected=["FortiOS-7.4"], known_not_affected=["FortiOS-7.4.9"]), "remediations": [
        {"category": "vendor_fix", "details": "FortiOS 7.4: Upgrade to 7.4.9 or above", "product_ids": ["FortiOS-7.4"]}]}
    status, detail = _rows(readers.fortinet(_csaf(tree, [vuln])))["FortiOS"]
    assert status == "f" and "fixed in 7.4.9" in detail
    planned = {**_status(known_affected=["FortiOS-7.4"]), "remediations": [{"category": "vendor_fix", "details": "FortiOS 7.4: Upgrade to upcoming 7.4.10 or above", "product_ids": ["FortiOS-7.4"]}]}
    assert _rows(readers.fortinet(_csaf(tree, [planned])))["FortiOS"][0] == "a"          # a release still to come is no fix


def test_ncsc_nl_copy_drops_nvd_names_and_reads_open_ranges_as_fixed():
    tree = [*_vendor("Ivanti", _product("Connect Secure", ("vers:unknown/<22.7R2.5", "a")), _product("connect_secure", ("vers:unknown/*", "b")), _product("Policy Secure", ("vers:unknown/22.7R1", "c")))]
    got = _rows(readers.ncsc_nl(_csaf(tree, [_status(known_affected=["a", "b", "c"])])))
    assert got["Connect Secure"][0] == "f" and "later versions are not" in got["Connect Secure"][1]
    assert got["Policy Secure"] == ("l", "22.7R1") and "connect_secure" not in got       # this source never says whether there is a fix


def test_ncsc_nl_judges_every_range_and_finds_the_vendor_a_record_left_out():
    more = [(f"vers:unknown/{n}.0", f"x{n}") for n in range(11, 17)]                                  # a list the detail text has to shorten
    tree = [*_vendor("F5", _product("BIG-IP", *more, ("vers:unknown/<17.1", "last")), _product("BIG-IQ", ("vers:unknown/<8.4", "q"))),
            *_vendor("n/a", _product("F5 BIG-IP Edge", ("vers:unknown/7.2", "e")), _product("Kernel", ("vers:unknown/5.10", "k")))]
    doc = _csaf(tree, [_status(known_affected=[*(p for _, p in more), "last", "q", "e", "k"])])
    doc["document"]["publisher"] = {"name": "NCSC-NL", "category": "coordinator"}
    rows = {p: status for (status, _), products in readers.ncsc_nl(doc)[0]["rows"].items() for p in products}
    assert rows == {("F5", "BIG-IP"): "l", ("F5", "BIG-IQ"): "f", ("F5", "F5 BIG-IP Edge"): "l"}


def test_ncsc_nl_gives_the_windows_update_by_its_number():
    """CVE-2025-59287: the file calls 10.0.17763.7919 affected, the build of the update that fell short of a fix, next to
    the KB number of the one that has it. For most other CVEs that build is the one with the fix."""
    tree = _vendor("Microsoft", _product("Windows Server 2019", ("vers:microsoft/10.0.17763.7919", "a")), _product("Windows RT 8.1", ("vers:microsoft/6.3.9600.20069", "b")),
                   _product(".NET 6.0", ("vers:microsoft/6.0.0", "c")), _product("Windows Server", ("vers:unknown/10.0.17763.0|<10.0.17763.7922", "d")))
    fix = {"category": "vendor_fix", "details": "5070883", "url": "https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5070883", "product_ids": ["a"]}
    assert _rows(readers.ncsc_nl(_csaf(tree, [{**_status(known_affected=["a", "b", "c", "d"]), "remediations": [fix]}]))) == {
        "Windows Server 2019": ("f", "KB5070883"), "Windows RT 8.1": ("l", ""), ".NET 6.0": ("l", "6.0.0"),
        "Windows Server": ("f", "affected 10.0.17763.0 <10.0.17763.7922; later versions are not")}


def test_ncsc_nl_takes_a_librarys_release_for_the_librarys_fix_alone():
    """CVE-2021-44228 and CVE-2024-38474: X-Force's one text stands on every IBM product with Log4j or Apache's server in it."""
    tree = _vendor("IBM", _product("Apache Log4j", ("vers:unknown/2.14", "log4j")), _product("Watson Knowledge Catalog InstaScan", ("vers:unknown/1.1.6", "watson")),
                   _product("HTTP Server", ("vers:unknown/9.0", "ihs")), _product("Apache HTTP Server", ("vers:unknown/2.4.59", "httpd")), _product("MQ", ("vers:unknown/9.3", "mq")))
    remedy = lambda details, *pids: {"category": "vendor_fix", "details": details, "product_ids": list(pids)}
    rows = _rows(readers.ncsc_nl(_csaf(tree, [{**_status(known_affected=["log4j", "watson", "ihs", "httpd", "mq"]), "remediations": [
        remedy("upgrade to the latest version of log4j (2.15.0 or later) available from the apache web site see references.", "log4j", "watson"),
        remedy("upgrade to the latest version of apache http server (2.4.60 or later) available from the apache web site see references.", "ihs", "httpd"),
        remedy("Upgrade to IBM MQ 9.3.0.21", "mq")]}])))
    assert {product: status for product, (status, _) in rows.items()} == {
        "Apache Log4j": "f", "Apache HTTP Server": "f", "MQ": "f", "Watson Knowledge Catalog InstaScan": "l", "HTTP Server": "l"}


def test_ncsc_nl_lists_a_version_once():
    """CVE-2025-20333: 206 releases of ASA as "vers:cisco" with Cisco's update and again as "vers:unknown" without one. CVE-2020-1147: the same with a range that names no version."""
    tree = _vendor("Cisco", _product("ASA Software", ("vers:cisco/9.22.1.2", "a"), ("vers:cisco/9.20.3", "b"), ("vers:unknown/9.22.1.2", "c")),
                   _product("FTD Software", ("vers:cisco/7.6.0", "d"), ("vers:unknown/7.7.0", "e")), _product("IOS", ("vers:unknown/10.0.0|<publication", "f"), ("vers:unknown/unspecified", "g")))
    fix = {"category": "vendor_fix", "details": "Cisco has released software updates that address this vulnerability.", "product_ids": ["a", "b", "d", "f"]}
    (record,) = readers.ncsc_nl(_csaf(tree, [{**_status(known_affected=list("abcdefg")), "remediations": [fix]}]))
    assert {(p[1], status, detail) for (status, detail), products in record["rows"].items() for p in products} == {
        ("ASA Software", "f", "affected 9.22.1.2, 9.20.3; an update is out"),
        ("FTD Software", "f", "affected 7.6.0; an update is out"), ("FTD Software", "l", "7.7.0"),                # one that has no fix of its own stays
        ("IOS", "f", "affected 10.0.0 <publication; an update is out")}


# ---------------------------------------------------------------- feeds that are one table

def test_intel_table(tmp_path):
    path = tmp_path / "intel.csv"
    path.write_text("a,b,c,Processor,Code name,f,g,Redundant Prefix Issue (Reptar) - CVE-2023-23583 - INTEL-SA-00950,Next - CVE-2024-1111 CVE-2024-2222 - INTEL-SA-01000 -Intel-SA-01001,SWAPGS - CVE-2019-1125\n"
                    "x,x,x,Core i7,Ice Lake,x,x,MCU,No planned fix,MCU\nx,x,x,Xeon,Skylake,x,x,Not affected,Software,\nx,x,x,Atom,Elkhart,x,x,To be decided,,\n")
    got = {title: by for _, _, title, by in tables.intel({"base": ""}, path)}
    (first,) = [v for k, v in got.items() if "00950" in k]
    assert first["CVE-2023-23583"] == {("f", "mitigated by microcode"): {("Intel", "Core i7 (Ice Lake)")}, ("n", ""): {("Intel", "Xeon (Skylake)")}}       # "To be decided" says nothing
    (second,) = [v for k, v in got.items() if "01000" in k]
    assert second == {"CVE-2024-1111": {("d", ""): {("Intel", "Core i7 (Ice Lake)")}, ("f", "mitigated by software"): {("Intel", "Xeon (Skylake)")}}}
    (third,) = [v for k, v in got.items() if "01001" in k]
    assert set(third) == {"CVE-2024-2222"}                                                # two CVEs and two advisories pair up
    assert got["SWAPGS"] == {"CVE-2019-1125": {("f", "mitigated by microcode"): {("Intel", "Core i7 (Ice Lake)")}}} and len(got) == 4       # no advisory to link: the list itself


def test_kubernetes_feed_names_the_product_and_whether_there_is_a_fix(tmp_path):
    def item(cve, title, affected, fixed):
        return {"id": cve, "url": f"https://github.com/kubernetes/kubernetes/issues/{cve[-4:]}", "date_published": "2025-03-24T00:00:00Z", "summary": title,
                "content_text": f"Text\n\n#### Affected Versions\n\n{affected}\n\n#### Fixed Versions\n\n{fixed}\n"}
    path = tmp_path / "k8s.json"
    path.write_text(json.dumps({"items": [
        item("CVE-2025-1974", "ingress-nginx admission controller RCE escalation", "- ingress-nginx < v1.11.5", "- v1.11.5\n- v1.12.1"),
        item("CVE-2020-8562", "Bypass of Kubernetes API Server proxy TOCTOU", "- kube-apiserver v1.21.0\n- kube-apiserver <= v1.20.6", "There is no fix for this issue at this time."),
        item("CVE-2024-9486", "VM images built with Image Builder and Proxmox provider use default credentials", "- Kubernetes Image Builder versions <= v0.1.37", "- Kubernetes Image Builder v0.1.38"),
        item("CVE-2024-1001", "Something in kubelet", "- kubelet v1.29.0 - v1.29.3", ""),
        {"id": "CVE-2019-11248", "url": "https://example.com/1", "content_text": "It is exposed. Versions prior to 1.15.0, 1.14.4, and 1.12.10 are affected.\n\nUpgrade."},
        {"id": "CVE-2019-11247", "url": "https://example.com/2", "content_text": "**Vulnerable versions:**\nKubernetes 1.14.0-1.14.4\n\n**Fixed versions:**\nFixed in v1.14.5 by #80851\n"},
        {"id": "CVE-2020-8554", "url": "https://example.com/3", "content_text": "All Kubernetes versions are affected. There is no patch for this issue, and it can currently only be mitigated by restricting access."},
        {"id": "CVE-2023-5043", "url": "https://example.com/4", "summary": "Ingress nginx annotation injection", "content_text":
            "#### Affected Versions\n\n- <v1.9.0\n\n#### Versions allowing mitigation\n\n- v1.9.0\n\n### Mitigation\nSet the --enable-annotation-validation flag."},
        {"id": "CVE-2024-7598", "url": "https://example.com/5", "content_text":
            "#### Affected Versions\n\nkube-apiserver >= v1.3\n\n### How do I mitigate this vulnerability?\n\nDelete pods first.\n\n#### Fixed Versions\n\n- None. A fix is proposed."},
        {"id": "CVE-2025-1975", "url": "https://example.com", "content_text": "Affected versions are described in prose."}]}))
    got = {cve: (*next(iter(rows)), next(iter(rows.values()))) for _, _, _, by_cve in tables.kubernetes({"base": ""}, path) for cve, rows in by_cve.items()}
    assert got == {
        "CVE-2025-1974": ("f", "fixed in v1.11.5, v1.12.1; affected < v1.11.5", {("Kubernetes", "ingress-nginx")}),
        "CVE-2020-8562": ("a", "affected v1.21.0, <= v1.20.6", {("Kubernetes", "Kubernetes")}),                     # "no fix" is not a fixed version
        "CVE-2024-9486": ("f", "fixed in v0.1.38; affected Kubernetes Image Builder versions <= v0.1.37", {("Kubernetes", "Kubernetes Image Builder")}),
        "CVE-2024-1001": ("l", "affected v1.29.0 - v1.29.3", {("Kubernetes", "Kubernetes")}),                       # and silence is not "no fix"
        "CVE-2019-11248": ("f", "affected < 1.15.0, 1.14.4, and 1.12.10; later versions are not", {("Kubernetes", "Kubernetes")}),       # older entries say it in prose
        "CVE-2019-11247": ("f", "fixed in v1.14.5; affected 1.14.0-1.14.4", {("Kubernetes", "Kubernetes")}),
        "CVE-2023-5043": ("w", "affected <v1.9.0; v1.9.0 and later only allow the mitigation", {("Kubernetes", "ingress-nginx")}),      # a flag to set, no fix
        "CVE-2024-7598": ("w", "affected >= v1.3", {("Kubernetes", "Kubernetes")}),
        "CVE-2020-8554": ("w", "affected all Kubernetes versions", {("Kubernetes", "Kubernetes")})}


def test_gke_keeps_the_two_kinds_of_nodes_apart(tmp_path):
    path = tmp_path / "gke.html"
    path.write_text("""<h2 id="gcp-2025-038">GCP-2025-038</h2><p><strong>Published:</strong> 2025-07-16</p>
      <h3>GKE</h3><p>CVE-2025-38083. The following versions of GKE are updated with code to fix this vulnerability in Container-Optimized OS.
      1.32.6-gke.1013000 1.33.2-gke.1111000 The following versions of GKE are updated with code to fix this vulnerability in Ubuntu. 1.32.6-gke.1025000</p>
      <h3>GDC (VMware)</h3><p>CVE-2025-38083. No action is required. GDC software for VMware isn't affected.</p>
      <h3>GDC (bare metal)</h3><p>CVE-2025-38083. Pending.</p>""")
    ((url, date, title, by_cve),) = tables.gke({"base": "https://x/bulletins"}, path)
    assert (url, date) == ("https://x/bulletins#gcp-2025-038", "2025-07-16")
    assert by_cve == {"CVE-2025-38083": {
        ("f", "Container-Optimized OS nodes: fixed in 1.33.2-gke.1111000, 1.32.6-gke.1013000"): {("Google", "Google Kubernetes Engine (GKE)")},
        ("f", "Ubuntu nodes: fixed in 1.32.6-gke.1025000"): {("Google", "Google Kubernetes Engine (GKE)")},
        ("n", "GDC software for VMware isn't affected"): {("Google", "Google Distributed Cloud (VMware)")}}}


def test_gke_does_not_put_a_fix_on_nodes_that_never_had_the_flaw(tmp_path):
    """GCP-2023-003, whose versions are for Container-Optimized OS."""
    path = tmp_path / "gke.html"
    path.write_text("""<h2 id="gcp-2023-003">GCP-2023-003</h2><h3>GKE</h3><p>CVE-2023-23586. GKE clusters with COS using Linux Kernel version 5.10 until 5.10.162 are affected.
      GKE clusters using Ubuntu images or using GKE Sandbox are unaffected. The following versions of GKE have been updated with code to fix these vulnerabilities: 1.22.17-gke.4000</p>""")
    ((_, _, _, by_cve),) = tables.gke({"base": "https://x/bulletins"}, path)
    assert by_cve == {"CVE-2023-23586": {("f", "fixed in 1.22.17-gke.4000"): {("Google", "Google Kubernetes Engine (GKE)")}}}


def test_gke_add_on_has_versions_of_its_own(tmp_path):
    """GCP-2022-008: nobody runs GKE 1.6.14."""
    path = tmp_path / "gke.html"
    path.write_text("""<h2 id="gcp-2022-008">GCP-2022-008</h2><h3>GKE</h3><p>CVE-2021-43824. GKE clusters running Istio-on-GKE should upgrade.
      If you're using Istio-on-GKE 1.6, upgrade to v1.6.14-gke.8. If you're using Istio-on-GKE 1.4.11, upgrade to v1.4.11-gke.4. If you're using
      Istio-on-GKE 1.4.10, upgrade to v1.4.10-gke.23. The control plane is fixed in the following versions: 1.22.8-gke.200</p>""")
    ((_, _, _, by_cve),) = tables.gke({"base": "https://x/bulletins"}, path)
    assert by_cve == {"CVE-2021-43824": {("f", "fixed in 1.6.14-gke.8, 1.4.11-gke.4, 1.4.10-gke.23"): {("Google", "Istio on GKE")},
                                         ("f", "fixed in 1.22.8-gke.200"): {("Google", "Google Kubernetes Engine (GKE)")}}}


# ---------------------------------------------------------------- the store

def test_product_numbers_pack():
    assert pack([9, 1, 2, 3, 2]) == "1-3,9" and unpack("1-3,9") == [1, 2, 3, 9] and pack([]) == "" and unpack("") == []


def test_store_keeps_numbers_and_replaces_a_document(tmp_path):
    store = Store(tmp_path / "f")
    store.put_document("https://a/1", "r1", "2026-01-01", "One", "Acme", "", [("CVE-2026-1", {("a", ""): {("Acme", "X"), ("Acme", "Y")}}), ("CVE-2025-9", {("a", ""): {("Acme", "X")}})])
    store.put_document("https://a/2", "r1", "2026-02-01", "Two", "Acme", "", [("CVE-2026-1", {("n", ""): {("Acme", "Z")}})])
    store.save()
    before = (tmp_path / "f" / "products.tsv").read_text()
    again = Store(tmp_path / "f")
    again.put_document("https://a/1", "r2", "2026-03-01", "One, revised", "Acme", "", [("CVE-2026-1", {("f", "fixed in 2"): {("Acme", "X")}}), ("CVE-2026-7", {})])
    assert not again.holds("CVE-2026-7")                                             # a CVE that the advisory names without a word on a product
    again.save()
    last = Store(tmp_path / "f")
    assert (tmp_path / "f" / "products.tsv").read_text() == before
    assert [r[1] for r in last.documents.rows] == ["r2", "r1"]
    (_, date, groups), = last.entries(2026)
    x, z = last.products.index["Acme", "X"], last.products.index["Acme", "Z"]
    assert date == "2026-03-01" and groups == [["f", str(x), "fixed in 2", 0], ["n", str(z), "", 1]]
    assert last.year_files() == [2026]                       # the revised advisory no longer names CVE-2025-9


def test_text_from_a_feed_cannot_break_the_tables(tmp_path):
    store = Store(tmp_path / "f")
    store.put("CVE-2026-1", "2026-01-01", {("a", "x"): {("Ac\tme", "Pro\nduct")}})
    store.save()
    assert Store(tmp_path / "f").products.rows == [["Ac me", "Pro duct"]]


# ---------------------------------------------------------------- keeping the feeds current

FEED = {"id": "t", "name": "T", "kind": "per-cve", "reader": "red_hat", "base": "https://example.com/vex/", "deletions": "deletions.csv"}


@pytest.fixture
def web(monkeypatch):
    """A web server made of a dict; a missing page is an error."""
    pages: dict[str, object] = {}
    asked: list[str] = []

    def get(url, *_, **__):
        asked.append(url)
        if url not in pages:
            raise fetch.FetchError(f"{url}: HTTP 404")
        if isinstance(pages[url], Exception):
            raise pages[url]
        return pages[url]
    monkeypatch.setattr(fetch, "get_text", get)
    monkeypatch.setattr(fetch, "get_json", get)
    monkeypatch.setattr(fetch, "get", lambda url, *_, **__: json.dumps(get(url)).encode())
    pages["asked"] = asked
    return pages


def test_per_cve_feed_reads_only_what_changed(tmp_path, web):
    store, state = Store(tmp_path / "t"), {"through": "2026-12-01T00:00:00Z"}
    base = FEED["base"]
    web[base + "changes.csv"] = '"2026/cve-2026-1001.json","2026-12-10T00:00:00Z"\n"2026/cve-2026-1002.json","2026-12-09T00:00:00Z"\n"2020/cve-2020-1.json","2020-01-01T00:00:00Z"\n'
    web[base + "deletions.csv"] = ""
    web[base + "2026/cve-2026-1001.json"] = _red_hat()
    got = feeds.read_per_cve(FEED, store, state, **QUIET)
    assert got == {"changed": 1, "failed": 1, "left": 0}
    assert list(state["retry"]) == ["2026/cve-2026-1002.json"]                       # tried again, although its date has passed
    web["asked"].clear()
    for odd in ({}, {"error": "busy"}):                                              # an answer, but no advisory: asked for again
        web[base + "2026/cve-2026-1002.json"] = odd
        assert feeds.read_per_cve(FEED, store, state, **QUIET) == {"changed": 0, "failed": 1, "left": 0} and state["retry"]
    web[base + "2026/cve-2026-1002.json"] = {**_red_hat(), "vulnerabilities": [{"cve": "CVE-2026-1002"}]}
    assert feeds.read_per_cve(FEED, store, state, **QUIET)["changed"] == 1
    assert not any("1001" in u for u in web["asked"]) and not state["retry"]
    # A file that has lost its statements is asked for again; one that never had any is in order.
    web[base + "changes.csv"] = web[base + "changes.csv"].replace("-10T", "-11T").replace("-09T", "-11T")
    for name in ("1001", "1002"):
        web[base + f"2026/cve-2026-{name}.json"] = {"document": _red_hat()["document"]}
    assert feeds.read_per_cve(FEED, store, state, **QUIET) == {"changed": 1, "failed": 1, "left": 0}
    assert list(state["retry"]) == ["2026/cve-2026-1001.json"] and store.holds("CVE-2026-1001")
    # Red Hat withdraws the file: its statement goes.
    web[base + "changes.csv"] = web[base + "changes.csv"].split("\n", 1)[1]
    web[base + "deletions.csv"] = '"2026/cve-2026-1001.json","2026-12-11T00:00:00Z"\n'
    assert [c for c, _, _ in store.entries(2026)] == ["CVE-2026-1001"]
    feeds.read_per_cve(FEED, store, state, **QUIET)
    assert not list(store.entries(2026))


def test_files_that_were_read_differently_are_read_again_and_no_others(tmp_path, web, monkeypatch):
    """The vendor has corrected one without dating it anew, and another one has news that waits for its turn."""
    base, name = FEED["base"], "2026/cve-2026-{}.json".format
    says = lambda n: Store(tmp_path / "statements/redhat").answers(f"CVE-2026-{n}")["Red Hat", "Red Hat Enterprise Linux 7"]

    def file(n: int, status: str) -> dict:
        doc = _red_hat()
        doc["vulnerabilities"][0] |= {"cve": f"CVE-2026-{n}", "product_status": {status: ["7:openssh"]}}
        return doc
    listing = lambda **days: "".join(f'"{name(n[1:])}","2026-12-{day}T00:00:00Z"\n' for n, day in days.items())
    web[base + "deletions.csv"], web[base + "changes.csv"] = "", listing(_1001=10, _1002=10, _1003=10)
    web.update({base + name(n): file(n, "known_affected") for n in (1001, 1002, 1003)})
    vendor = _providers(tmp_path, monkeypatch, {v: [(f"https://{v}/{n}.json", "r1") for n in (1, 2)] for v in "ab"})
    web.update({f"https://{v}/{n}.json": _csaf(_vendor("Acme", _product("Gateway", ("<2.0", "g"))), [_status(known_affected=["g"])]) for v in "ab" for n in (1, 2)})
    config = [{**FEED, "id": "redhat"}, vendor, {"id": "debian", "name": "Debian", "kind": "snapshot", "reader": "debian", "base": "https://example.com/vex/json"}]
    _run(tmp_path, config[:2])
    before = feeds.load_state(tmp_path)
    web[base + "changes.csv"] = listing(_1001=10, _1002=12, _1003=12)
    web.update({base + name(n): file(n, "known_not_affected") for n in (1001, 1002, 1003)})
    web["asked"].clear()
    assert _run(tmp_path, config, again={base + name(1001), base + name(1003)}) == [{"feed": "redhat", "changed": 2, "failed": 0, "left": 0}]
    assert web["asked"] == [base + "changes.csv", base + name(1001), base + name(1003), base + "deletions.csv"]
    after = feeds.load_state(tmp_path)
    assert [says(n) for n in (1001, 1002, 1003)] == [{"n"}, {"a"}, {"n"}]
    assert after["vendors"] == before["vendors"] and [after["redhat"][k] for k in ("through", "left")] == [before["redhat"][k] for k in ("through", "left")]
    web["asked"].clear()
    _run(tmp_path, config, again={"https://b/2.json"})
    assert web["asked"] == ["https://b/2.json"]
    web["asked"].clear()
    _run(tmp_path, config[:1])
    assert says(1002) == {"n"} and base + name(1003) not in web["asked"]           # what waited has its turn, and nothing is read twice


@pytest.fixture
def on(monkeypatch):
    """on(day): the run takes place on that day of December 2026."""
    clock = [datetime(2026, 12, 1, 7, tzinfo=timezone.utc)]

    class _Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return clock[0]
    monkeypatch.setattr(feeds, "datetime", _Clock)
    return lambda day: clock.__setitem__(0, datetime(2026, 12, day, 7, tzinfo=timezone.utc))


def _run(tmp_path: Path, config: list[dict], tracked: frozenset[str] = frozenset(), **more) -> list[dict]:
    path = tmp_path / "feeds.yaml"
    path.write_text(yaml.safe_dump({"feeds": config}))
    return feeds.run(path, tmp_path / "none.yaml", tmp_path, tracked=set(tracked), **QUIET, **more)


def test_a_feed_with_a_run_of_its_own_is_read_when_it_is_named(tmp_path, web):
    apart, other = ({"id": i, "name": i, "kind": "snapshot", "reader": "debian", "base": f"https://example.com/{i}", **more} for i, more in (("slow", {"apart": True}), ("quick", {})))
    web.update({f["base"]: {"openssl": {"CVE-2026-1001": {"releases": {"bookworm": {"status": "open"}}}}} for f in (apart, other)})
    assert [r["feed"] for r in _run(tmp_path, [apart, other])] == ["quick"] and set(feeds.load_state(tmp_path)) == {"quick"}
    assert [r["feed"] for r in _run(tmp_path, [apart, other], only=["slow"])] == ["slow"] and set(feeds.load_state(tmp_path)) == {"quick", "slow"}


def test_a_snapshot_that_shrinks_is_not_believed(tmp_path, web):
    feed = {"id": "debian", "name": "Debian", "kind": "snapshot", "reader": "debian", "base": "https://example.com/json"}
    full = {"openssl": {f"CVE-2026-{1000 + n}": {"releases": {"bookworm": {"status": "open"}}} for n in range(10)}}
    web[feed["base"]] = full
    assert _run(tmp_path, [feed]) == [{"feed": "debian", "changed": 1, "failed": 0, "left": 0}]
    state = lambda: json.loads((tmp_path / "state/statements/debian.json").read_text())
    stored, held = (tmp_path / "statements/debian/2026.ndjson").read_text(), state()
    web[feed["base"]] = {"openssl": dict(list(full["openssl"].items())[:3])}
    (result,) = _run(tmp_path, [feed])
    assert "error" in result
    del web[feed["base"]]
    assert "error" in _run(tmp_path, [feed])[0]
    assert (tmp_path / "statements/debian/2026.ndjson").read_text() == stored
    assert "tried" not in held and {k: v for k, v in state().items() if k != "tried"} == held and state()["tried"]


def test_files_that_all_lose_their_products_are_not_believed(tmp_path, web):
    """A changed format reads as "no products" in every file; that must not empty the store."""
    names_ = [f"2026/cve-2026-{n}.json" for n in range(1000, 1030)]
    vuln = lambda name: {**_red_hat()["vulnerabilities"][0], "cve": name[5:-5].upper()}
    listing = lambda day: "".join(f'"{n}","2026-12-{day}T00:00:00Z"\n' for n in names_)
    web[FEED["base"] + "deletions.csv"] = ""
    web[FEED["base"] + "changes.csv"] = listing(10)
    web.update({FEED["base"] + n: {**_red_hat(), "vulnerabilities": [vuln(n)]} for n in names_})
    feed = {**FEED, "id": "redhat"}
    assert _run(tmp_path, [feed]) == [{"feed": "redhat", "changed": 30, "failed": 0, "left": 0}]
    stored = (tmp_path / "statements/redhat/2026.ndjson").read_text()
    web[FEED["base"] + "changes.csv"] = ""                                            # an empty list is no list
    assert "lists no files" in _run(tmp_path, [feed])[0]["error"]
    web[FEED["base"] + "changes.csv"] = listing(12)
    web.update({FEED["base"] + n: {**_red_hat(), "vulnerabilities": [{"cve": vuln(n)["cve"], "products": []}]} for n in names_})
    assert "30 of 30 files name no product any more" in _run(tmp_path, [feed])[0]["held"][0]
    assert (tmp_path / "statements/redhat/2026.ndjson").read_text() == stored
    assert _run(tmp_path, [feed], only=["redhat"], accept=True) == [{"feed": "redhat", "changed": 30, "failed": 0, "left": 0}] and not Store(tmp_path / "statements/redhat").cves()


def test_a_day_on_which_many_cves_lose_every_statement_waits_for_someone_to_look(tmp_path, web):
    feed = {"id": "debian", "name": "Debian", "kind": "snapshot", "reader": "debian", "base": "https://example.com/json"}
    entry = lambda n: {f"CVE-2026-{1000 + i}": {"releases": {"bookworm": {"status": "open"}, "trixie": {"status": "open"}}} for i in range(n)}
    web[feed["base"]] = {"openssl": entry(100)}
    _run(tmp_path, [feed])
    web[feed["base"]] = {"openssl": entry(79), "curl": {f"CVE-2026-{1000 + i}": {"releases": {"sid": {"status": "open"}}} for i in range(30)}}
    (result,) = _run(tmp_path, [feed])
    assert "21 of 100 CVEs would go" in result["error"]                               # more statements than before, on fewer CVEs
    assert "error" not in _run(tmp_path, [feed], full=True)[0]


def test_one_feeds_odd_answer_does_not_stop_the_next(tmp_path, web, monkeypatch):
    odd = {"id": "odd", "name": "Odd", "kind": "snapshot", "reader": "debian", "base": "https://example.com/odd"}
    good = {"id": "debian", "name": "Debian", "kind": "snapshot", "reader": "debian", "base": "https://example.com/json"}
    web[odd["base"]] = ["not", "a", "tracker"]
    web[good["base"]] = {"openssl": {"CVE-2026-1001": {"releases": {"bookworm": {"status": "open"}}}}}
    first, second = _run(tmp_path, [odd, good])
    assert "AttributeError" in first["error"] and second["changed"] == 1
    assert first["held"] == [f"odd: {first['error']}"] and "has its format changed?" in first["error"]      # it will be as odd tomorrow: somebody has to look
    for down in (fetch.FetchError("HTTP 503"), ValueError("half a file")):
        web[odd["base"]] = down
        assert "held" not in _run(tmp_path, [odd, good])[0]
    state = feeds.load_state(tmp_path)
    assert set(state["odd"]) == {"tried"} and state["debian"]["read"]                # what was read is saved, and "odd" is not said to be


def _providers(tmp_path: Path, monkeypatch, documents: dict[str, list | Exception]) -> dict:
    """An `advisories` feed whose vendors list these (url, release) pairs, or fail."""
    def listed(p):
        found = documents[p["name"]]
        if isinstance(found, Exception):
            raise found
        return found
    monkeypatch.setitem(feeds.LISTINGS, "test", listed)
    (tmp_path / "none.yaml").write_text("providers: []\n")
    return {"id": "vendors", "name": "Vendors", "kind": "advisories", "more": [{"name": n, "listing": "test", "base": f"https://{n.lower()}.example/"} for n in documents]}


def test_a_vendor_whose_files_all_lose_their_statements_does_not_stop_the_others(tmp_path, web, monkeypatch):
    tree = _vendor("Acme", _product("Gateway", ("<2.0", "g")))
    good, empty = _csaf(tree, [_status(known_affected=["g"])]), _csaf(tree, [_status(known_affected_v3=["g"])])
    listed = lambda release: {v: [(f"https://{v}/{n}.json", release) for n in range(6)] for v in "ab"}

    def stored(**more):
        (result,) = _run(tmp_path, [_providers(tmp_path, monkeypatch, listed(release))], **more)
        assert "error" not in result
        store = Store(tmp_path / "statements/vendors")
        return Counter(store.documents.rows[g[3]][4] for _, _, groups in store.entries(2026) for g in groups)
    release = "r1"
    web.update({u: good for docs in listed("").values() for u, _ in docs})
    assert stored() == {"a": 6, "b": 6}
    release = "r2"
    web.update({u: empty for u, _ in listed("")["a"]} | {u: _csaf(tree, [_status(known_affected=["g"], fixed=["g"])]) for u, _ in listed("")["b"][:1]})
    assert stored() == {"a": 6, "b": 6}
    providers = feeds.load_state(tmp_path)["vendors"]
    assert Store(tmp_path / "statements/vendors").document("https://a/0.json")[1] == "r1" and Store(tmp_path / "statements/vendors").document("https://b/0.json")[1] == "r2"
    assert set(providers["providers"]) == {"a", "b"} and stored(full=True) == {"a": 6, "b": 6} and stored(full=True, vendor=["a"]) == {"b": 6}


def test_the_other_vendors_on_a_site_that_does_not_answer_are_not_asked(tmp_path, web, monkeypatch):
    doc = _csaf(_vendor("Acme", _product("Gateway", ("<2.0", "g"))), [_status(known_affected=["g"])])
    names_ = {"A": "https://a.certvde.example/meta.json", "B": "https://b.certvde.example/meta.json", "C": "https://c.example/meta.json"}
    (tmp_path / "none.yaml").write_text(yaml.safe_dump({"providers": [{"name": n, "metadata": u} for n, u in names_.items()]}))
    web.update({names_["A"]: fetch.NoAnswer("timed out"), names_["C"]: {"distributions": [{"directory_url": "https://c.example/csaf"}]},
                "https://c.example/csaf/changes.csv": '"1.json","2026-12-10T00:00:00Z"\n', "https://c.example/csaf/1.json": doc})
    (result,) = _run(tmp_path, [{"id": "vendors", "name": "Vendors", "kind": "advisories"}])
    assert result["changed"] == 1 and names_["B"] not in web["asked"]


def test_whose_site_an_address_is_on():
    assert [fetch.site(u) for u in ("https://wago.csaf-tp.certvde.com/x", "https://www.se.com/", "https://psirt.example.co.jp/a", "https://sap.de/")] == ["certvde.com", "se.com", "example.co.jp", "sap.de"]


def test_one_vendors_odd_list_or_file_costs_only_that(tmp_path, web, monkeypatch):
    tree = _vendor("Acme", _product("Gateway", ("<2.0", "g")))
    web["https://b/1.json"], web["https://b/2.json"] = _csaf(tree, [_status(known_affected=["g"])]), {"error": "try later"}
    feed = _providers(tmp_path, monkeypatch, {"A": ValueError("a list in a new format"), "B": [("https://b/1.json", "r1"), ("https://b/2.json", "r1")], "C": []})
    assert _run(tmp_path, [feed]) == [{"feed": "vendors", "changed": 1, "failed": 1, "left": 0, "held": []}]
    state = feeds.load_state(tmp_path)["vendors"]["providers"]
    assert set(state) == {"B"} and state["B"]["documents"] == 2                       # the site says which vendors' lists were read, and when
    web["asked"].clear()
    _run(tmp_path, [feed])
    assert web["asked"] == ["https://b/2.json"]                                       # the file that failed is asked for again
    nobody = _providers(tmp_path, monkeypatch, {"A": fetch.FetchError("HTTP 503")})
    assert "no vendor's list" in _run(tmp_path, [nobody])[0]["error"]


def one_by_one(monkeypatch):
    """Threads ask for one file after the other, so that it is certain which ones came before a refusal."""
    monkeypatch.setattr(fetch, "ThreadPoolExecutor", lambda max_workers: ThreadPoolExecutor(1))


def test_what_waits_for_the_next_run_is_recorded(tmp_path, web, monkeypatch):
    one_by_one(monkeypatch)
    doc = _csaf(_vendor("Acme", _product("Gateway", ("<2.0", "g"))), [_status(known_affected=["g"])])
    web.update({"https://b/1.json": doc, "https://b/2.json": fetch.Busy("HTTP 429"), "https://b/3.json": doc, "https://c/1.json": fetch.Busy("HTTP 429")})
    feed = _providers(tmp_path, monkeypatch, {"B": [(f"https://b/{n}.json", f"r{9 - n}") for n in (1, 2, 3)], "C": [("https://c/1.json", "r1")]})
    assert _run(tmp_path, [feed]) == [{"feed": "vendors", "changed": 1, "failed": 0, "left": 3, "held": []}]
    state = feeds.load_state(tmp_path)["vendors"]
    assert state["left"] == 3 and set(state["providers"]) == {"B"}                    # nothing of C's was read today
    web.update({"https://b/2.json": doc, "https://c/1.json": doc})
    assert _run(tmp_path, [feed])[0] == {"feed": "vendors", "changed": 3, "failed": 0, "left": 0, "held": []}
    assert feeds.load_state(tmp_path)["vendors"]["left"] == 0


def test_a_vendor_whose_files_are_all_refused_was_not_read_today(tmp_path, web, monkeypatch):
    def refused(code):
        error = fetch.FetchError(f"HTTP {code}")
        error.code = code
        return error
    web.update({"https://b/1.json": refused(403), "https://b/2.json": TypeError("odd"), "https://c/1.json": refused(404)})
    feed = _providers(tmp_path, monkeypatch, {"B": [("https://b/1.json", "r1"), ("https://b/2.json", "r1")], "C": [("https://c/1.json", "r1")]})
    assert _run(tmp_path, [feed])[0]["failed"] == 3
    assert set(feeds.load_state(tmp_path)["vendors"]["providers"]) == {"C"}      # its list still names a file it took down


def test_an_advisory_that_its_vendor_withdraws_goes(tmp_path, web, monkeypatch):
    doc = _csaf(_vendor("Acme", _product("Gateway", ("<2.0", "g"))), [_status(known_affected=["g"])])
    urls = [f"https://b/{n}.json" for n in range(6)]
    web.update({u: doc for u in urls})

    def stored(listed, **more):
        (result,) = _run(tmp_path, [_providers(tmp_path, monkeypatch, {"B": [(u, "r1") for u in listed]})], **more)
        assert ["B: 4 of 6 stored advisories are no longer in its list" in news for news in result["held"]] == [True] * (len(listed) == 2 and not more)
        store = Store(tmp_path / "statements/vendors")
        return [store.documents.rows[g[3]][0] for _, _, groups in store.entries(2026) for g in groups]
    assert stored(urls) == urls
    assert stored(urls[1:]) == urls[1:]
    assert stored(urls) == urls                                                      # it is back in the list
    assert stored(urls[4:]) == urls                                                  # four at once: more likely a list cut short
    assert stored(urls[4:], full=True) == urls[4:]
    monkeypatch.setattr(feeds, "PARTIAL_LISTINGS", {"test"})
    assert stored(urls[5:]) == urls[4:]                                              # a list of the newest only says nothing about the others


def test_a_list_with_an_unreadable_part_withdraws_nothing(tmp_path, web):
    (tmp_path / "none.yaml").write_text("providers:\n  - {name: B, metadata: 'https://b/meta.json'}\n")
    web["https://b/meta.json"] = {"distributions": [{"directory_url": "https://b/new"}, {"directory_url": "https://b/old"}]}
    for part in ("new", "old"):
        web.update({f"https://b/{part}/changes.csv": '"1.json","2026-12-10T00:00:00Z"\n',
                    f"https://b/{part}/1.json": _csaf(_vendor("Acme", _product("Gateway", ("<2.0", "g"))), [_status(known_affected=["g"])])})
    feed = {"id": "vendors", "name": "Vendors", "kind": "advisories"}
    held = lambda: [r[0] for r in Store(tmp_path / "statements/vendors").documents.rows if r[1]]
    _run(tmp_path, [feed])
    assert held() == ["https://b/new/1.json", "https://b/old/1.json"]
    old = web.pop("https://b/old/changes.csv")
    _run(tmp_path, [feed])
    assert held() == ["https://b/new/1.json", "https://b/old/1.json"]
    web["https://b/old/changes.csv"] = old.replace("1.json", "2.json")
    _run(tmp_path, [feed])
    assert held() == ["https://b/new/1.json"]


def test_a_cve_id_that_a_file_gets_wrong_is_put_right(tmp_path, web, monkeypatch):
    monkeypatch.setattr(csaf, "_corrections", lambda: {})
    web["https://b/1.json"] = _csaf(_vendor("Acme", _product("Gateway", ("<2.0", "g"))), [_status(known_affected=["g"])])
    feed = _providers(tmp_path, monkeypatch, {"B": [("https://b/1.json", "r1")]})
    held = lambda: [c for c, _, _ in Store(tmp_path / "statements/vendors").entries(2026)]
    _run(tmp_path, [feed])
    assert held() == ["CVE-2026-1001"]
    monkeypatch.setattr(csaf, "_corrections", lambda: {"1.json": {"cves": {"CVE-2026-1001": "CVE-2026-1010"}, "makers": {}, "offers": []}})
    for asked in (["https://b/1.json"], []):                                         # a new correction makes the file be read again, once
        web["asked"].clear()
        _run(tmp_path, [feed])
        assert held() == ["CVE-2026-1010"] and web["asked"] == asked
    rows, cves = csaf.parse_advisory(json.loads(json.dumps(web["https://b/1.json"]).replace("-1010", "-1001")), "https://b/1.json", {"CVE-2026-1010": "acme"}, "B")
    assert cves == ["CVE-2026-1010"] and rows[0]["component"] == "acme"


def test_what_was_read_by_hand_holds_while_the_file_says_the_same(tmp_path, web, monkeypatch):
    monkeypatch.setattr(csaf, "_corrections", lambda: {})
    text = "The update fixes vulnerabilities 1 and 3. No patch is yet available for vulnerability 2."
    tree = _vendor("Acme", _product("Gateway", ("<2.0", "g")), _product("Console", ("<3.0", "c")))
    both = {**_status(known_affected=["g", "c"]), "remediations": [{"category": c, "details": t, "product_ids": ["g", "c"]} for c, t in (("vendor_fix", "Update to 2.0."), ("mitigation", text))]}
    web["https://b/1.json"] = _csaf(tree, [both, {**both, "cve": "CVE-2026-1002"}])
    published = json.dumps(web["https://b/1.json"])
    feed = _providers(tmp_path, monkeypatch, {"B": [("https://b/1.json", "r1")]})

    def held() -> dict[tuple[str, str], str]:
        store = Store(tmp_path / "statements/vendors")
        return {(cve, store.products.rows[n][1]): status for cve, _, rows in store.entries(2026) for status, products, *_ in rows for n in unpack(products)}
    _run(tmp_path, [feed])
    assert set(held().values()) == {"f"} and len(held()) == 4
    entry = {"file": "1.json", "products": "Gate.*", "cves": ["CVE-2026-1002"], "offers": ["none", "advice"], "text": "No patch is yet available for vulnerability 2.", "why": "CVE-2026-1002 is the second"}
    monkeypatch.setattr(csaf, "_corrections", lambda: {"1.json": {"cves": {}, "makers": {}, "offers": [entry]}})
    for asked in (["https://b/1.json"], []):                                         # a new entry makes the file be read again, once
        web["asked"].clear()
        _run(tmp_path, [feed])
        assert held()["CVE-2026-1002", "Gateway"] == "w" and list(held().values()).count("f") == 3 and web["asked"] == asked
    read = lambda text: {a["product"]: a["cves"]["CVE-2026-1002"] for a in csaf.parse_advisory(json.loads(text), "https://b/1.json", {"CVE-2026-1002": "acme"}, "B")[0]}
    assert read(published) == {"Gateway": "workaround", "Console": "fixed"}
    later = published.replace("No patch is yet available for", "Version 2.0 also fixes")
    assert read(later) == {"Gateway": "fixed", "Console": "fixed"}                   # the vendor went on, and the entry doesn't apply any more


def test_corrections_name_two_cve_ids_and_the_evidence():
    entries = yaml.safe_load(csaf.CORRECTIONS.read_text())["corrections"]
    for c in entries:
        assert c["file"].endswith(".json") and c["why"] and c["says"] != c["means"], c
        assert all(re.fullmatch(r"CVE-\d{4}-\d{4,}", c[k]) for k in ("says", "means")), c
    assert len({(c["file"], c["says"]) for c in entries}) == len(entries) == sum(len(known["cves"]) for known in csaf._corrections().values())


def test_a_file_that_names_another_company_as_the_maker(tmp_path, web, monkeypatch):
    published = json.dumps(_csaf(_vendor("Umbrella", _product("Gateway", ("<2.0", "g"))), [_status(known_affected=["g"])]))
    web["https://b/1.json"] = json.loads(published)
    monkeypatch.setattr(csaf, "_corrections", lambda: {})
    feed = _providers(tmp_path, monkeypatch, {"B": [("https://b/1.json", "r1")]})

    def held() -> list[str]:
        store = Store(tmp_path / "statements/vendors")
        return [store.products.rows[n][0] for _, _, rows in store.entries(2026) for _, products, *_ in rows for n in unpack(products)]
    _run(tmp_path, [feed])
    assert held() == ["Umbrella"]
    monkeypatch.setattr(csaf, "_corrections", lambda: {"1.json": {"cves": {}, "makers": {"Umbrella": "Acme"}, "offers": []}})
    for asked in (["https://b/1.json"], []):
        web["asked"].clear()
        _run(tmp_path, [feed])
        assert held() == ["Acme"] and web["asked"] == asked
    rows, _ = csaf.parse_advisory(json.loads(published), "https://b/1.json", {"CVE-2026-1001": "acme"}, "B")
    assert rows[0]["supplier"] == "Acme"
    entries = yaml.safe_load(csaf.CORRECTIONS.read_text())["makers"]
    assert len({(c["file"], c["says"]) for c in entries}) == len(entries) and all(c["file"].endswith(".json") and c["why"] and c["says"] != c["means"] for c in entries)


def test_remedies_read_by_hand_name_the_passage_and_the_reason():
    entries = yaml.safe_load(csaf.CORRECTIONS.read_text())["remedies"]
    for c in entries:
        assert set(c) <= {"file", "products", "cves", "offers", "listed_early", "listed_as_safe", "text", "why"} and c["file"].endswith(".json") and c["why"], c
        assert c["offers"] and set(c["offers"]) <= {"fix", "planned", "none", "never", "advice", "unclear", "clear"} and {c.get(k, True) for k in ("listed_early", "listed_as_safe")} == {True}, c
        assert not c.get("listed_as_safe") or c["offers"] == ["fix"], c
        assert len(c["text"]) > 25 and c["text"] == " ".join(c["text"].split()) and re.compile(c.get("products", "")), c
        assert all(re.fullmatch(r"CVE-\d{4}-\d{4,}", cve) for cve in c.get("cves", [])) and c.get("cves", ["any"]), c
    assert len(entries) == len({(c["file"], c.get("products"), *c.get("cves", [])) for c in entries}) == sum(len(known["offers"]) for known in csaf._corrections().values())


def test_a_vendor_that_writes_all_files_anew_is_dated_by_the_files_own_history(tmp_path):
    store = Store(tmp_path)

    def dated(history, **provider):
        doc = _csaf(_vendor("Acme", _product("Gateway", ("<2.0", "g"))), [_status(known_affected=["g"])])
        doc["document"]["tracking"] |= {"initial_release_date": "2012-04-27T07:00:00.000Z", "generator": {"date": "2026-12-08T19:08:57.205Z"},
                                        "revision_history": [{"date": d} for d in history]}
        store.put_document(*feeds.read_advisory({"name": "Acme", **provider}, "https://a/1.json", "2026-12-24", doc))
        return store.document("https://a/1.json")[1:3]
    assert dated(["2026-03-01T00:00:00Z", "2026-05-02T00:00:00Z"], regenerated=True) == ["2026-12-24", "2026-05-02"]
    assert dated(["2026-12-08T11:08:57.000Z"], regenerated=True) == ["2026-12-24", "2012-04-27"]      # the moment the file was written, on another clock
    assert dated(["2026-05-02T00:00:00Z"]) == ["2026-12-24", "2026-12-01"]


def test_every_request_to_a_site_that_is_read_slowly_waits_for_its_turn(monkeypatch):
    """The first one too, and a list of files or a second try as much as a file."""
    clock, asked = [100.0], []

    def urlopen(req, timeout):
        clock[0] += 2                                                                # an answer takes two seconds
        asked.append((req.full_url, clock[0] - 2))
        if len(asked) == 2:
            raise urllib.error.HTTPError(req.full_url, 500, "", {}, None)
        return _Answer([b'{"n": 1}'], [0])
    monkeypatch.setattr(fetch, "urlopen", urlopen)
    monkeypatch.setattr(fetch.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(fetch.time, "sleep", lambda seconds: clock.__setitem__(0, clock[0] + seconds))
    monkeypatch.setattr(fetch, "SLOWLY", {"slow.example": 30})
    monkeypatch.setattr(fetch, "_next_turn", {})
    assert fetch.get_text("https://slow.example/changes.csv") == '{"n": 1}'
    files = ["https://slow.example/1", "https://slow.example/2"]
    assert [(u, d) for u, d, _ in fetch.many(iter(files), [])] == [(u, {"n": 1}) for u in files]
    assert asked == [("https://slow.example/changes.csv", 130), (files[0], 160), (files[0], 190), (files[1], 220)]
    fetch.get("https://quick.example/")
    assert asked[-1] == ("https://quick.example/", 222)                                                      # nobody else waits
    fetch._Redirects().redirect_request(urllib.request.Request("https://slow.example/old"), None, 301, "Moved", {}, "https://slow.example/new")
    assert clock == [250]


def test_two_threads_dont_share_a_turn(monkeypatch):
    waiting, at_once = [], []

    def sleep(_):
        waiting.append(1), at_once.append(len(waiting)), threading.Event().wait(0.01), waiting.pop()
    monkeypatch.setattr(fetch, "SLOWLY", {"slow.example": 30})
    monkeypatch.setattr(fetch, "_next_turn", {})
    monkeypatch.setattr(fetch.time, "sleep", sleep)
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(fetch._wait_for_turn, ["https://slow.example/"] * 4))
    assert at_once == [1] * 4


def test_the_sites_that_ask_for_it_are_read_slowly():
    assert fetch.SLOWLY["msrc.microsoft.com"] == 30 and fetch.SLOWLY["www.sick.com"] == 4                    # what their robots.txt says
    feed = {f["id"]: f for f in feeds.load_config(ROOT / "catalog/statement_feeds.yaml")}
    provider = {p["name"]: p for p in csaf.load_providers(ROOT / "catalog/csaf_providers.yaml", discover=False)}
    slow = [feed["microsoft"], feed["azurelinux"], provider["Microsoft"]]
    assert all(x["apart"] for x in slow) and {f["id"] for f in feed.values() if f.get("apart")} == {"microsoft", "azurelinux"}
    assert all("//msrc.microsoft.com/" in x.get("base", x.get("metadata")) for x in slow)


def _error(code: int) -> fetch.FetchError:
    error = fetch.FetchError(f"HTTP {code}")
    error.code = code
    return error


@pytest.mark.parametrize("more,asked", [({}, 5), ({"workers": 4}, 6)], ids=["slowly", "four at a time"])
@pytest.mark.parametrize("failure,said", [(fetch.NoAnswer("timed out"), "stopped answering"), (_error(502), "answers with errors"), (_error(403), "answers with errors")])
def test_a_site_that_stops_answering_is_left_alone(web, more, asked, failure, said, monkeypatch):
    """Each file it says nothing about costs two minutes, and each server error nine seconds."""
    one_by_one(monkeypatch)
    monkeypatch.setattr(fetch, "SLOWLY", {} if more else {"a": 30})
    urls = [f"https://a/{n}" for n in range(99)]
    web.update({u: failure for u in urls})
    web[urls[1]] = {"n": 1}                                                          # one bad file among good ones is only that
    why: list[str] = []
    got = [bool(e) for _, _, e in fetch.many(urls, why, **more)]
    assert got == [True, False] + [True] * (asked - 2) and why == [said] and len(web["asked"]) == asked
    web.update({u: _error(404) for u in urls})                                       # files that are gone say nothing about the others
    why.clear()
    assert len(list(fetch.many(urls, why, **more))) == 99 and not why


def test_files_that_keep_failing_do_not_stop_the_feed_every_day(tmp_path, web, monkeypatch):
    """They come last, and the date up to which the feed was read goes on without them."""
    one_by_one(monkeypatch)
    monkeypatch.setattr(fetch, "SLOWLY", {"example.com": 30})
    store, state, feed = Store(tmp_path / "t"), {"through": "2026-12-01T00:00:00Z"}, FEED
    files = {n: f"2026/cve-2026-{1000 + n}.json" for n in range(1, 8)}
    web[FEED["base"] + "deletions.csv"] = ""
    web[FEED["base"] + "changes.csv"] = "".join(f'"{f}","2026-12-1{n}T00:00:00Z"\n' for n, f in files.items())
    web.update({FEED["base"] + f: json.loads(json.dumps(_red_hat()).replace("CVE-2026-1001", f[5:-5].upper())) if n not in (2, 3, 4) else _error(500) for n, f in files.items()})
    assert feeds.read_per_cve(feed, store, state, **QUIET) == {"changed": 1, "failed": 3, "left": 3}
    assert state["through"] == "2026-12-14T00:00:00Z" and set(state["retry"]) == {files[2], files[3], files[4]}
    assert feeds.read_per_cve(feed, store, state, **QUIET) == {"changed": 3, "failed": 3, "left": 0}
    assert state["through"] == "2026-12-17T00:00:00Z" and len(list(store.entries(2026))) == 4


def test_a_feed_that_failed_waits_for_its_turn_like_the_others(tmp_path, web, monkeypatch):
    clock = ["2026-12-20"]
    monkeypatch.setattr(feeds, "_iso", lambda t: f"{clock[0]}T00:00:00Z")
    a, b, c = ({"id": i, "name": i, "kind": "snapshot", "reader": "debian", "base": f"https://{i}/json"} for i in "abc")
    web.update({f"https://{i}/json": {"openssl": {"CVE-2026-1001": {"releases": {"bookworm": {"status": "open"}}}}} for i in "bc"})
    assert [r["feed"] for r in _run(tmp_path, [a, b])] == ["a", "b"]
    clock[0] = "2026-12-21"
    assert [r["feed"] for r in _run(tmp_path, [b, a], only=["b"])] == ["b"]
    clock[0] = "2026-12-22"
    assert [r["feed"] for r in _run(tmp_path, [b, a, c])] == ["c", "a", "b"]
    clock[0] = "2026-12-23"
    assert [r["feed"] for r in _run(tmp_path, [a], only=["a"])] == ["a"]             # it fails again
    assert [r["feed"] for r in _run(tmp_path, [a, b, c])] == ["b", "c", "a"]


def test_files_that_fail_in_front_of_the_others_come_last_the_next_day_although_nothing_was_read(tmp_path, web, monkeypatch):
    """A site that is read slowly is left alone after three failures in a row. The same three would stop it every day."""
    one_by_one(monkeypatch)
    monkeypatch.setattr(fetch, "SLOWLY", {"example.com": 30})
    files, feed = {n: f"2026/cve-2026-{1000 + n}.json" for n in range(1, 6)}, {**FEED, "id": "redhat"}
    web[FEED["base"] + "deletions.csv"] = ""
    web[FEED["base"] + "changes.csv"] = "".join(f'"{f}","2026-12-1{n}T00:00:00Z"\n' for n, f in files.items())
    web.update({FEED["base"] + f: _error(500) if n < 4 else json.loads(json.dumps(_red_hat()).replace("CVE-2026-1001", f[5:-5].upper())) for n, f in files.items()})
    feeds._save_state(tmp_path, "redhat", {"through": "2026-12-05T00:00:00Z"})
    (result,) = _run(tmp_path, [feed])
    assert "answers with errors" in result["error"] and "waits" not in result
    (result,) = _run(tmp_path, [feed])
    assert (result["changed"], result["failed"]) == (2, 3)


# ---------------------------------------------------------------- what has to be looked at

SNAPSHOT = {"id": "debian", "name": "Debian", "kind": "snapshot", "reader": "debian", "base": "https://example.com/json"}


def _tracker(statuses: dict[str, str]) -> dict:
    """Debian's list, with a status or a fixed version for each CVE."""
    return {"openssl": {cve: {"releases": {"bookworm": {"status": "resolved", "fixed_version": s} if s[0].isdigit() else {"status": s}}} for cve, s in statuses.items()}}


def test_an_advisory_is_one_piece_of_news_however_many_cves_it_names(tmp_path):
    """One of NetApp's names 129, and more than 50 flaws that come back would hold a night's news back."""
    says = lambda status: [(f"CVE-2026-{1000 + n}", {(status, ""): {("Acme", "Gateway")}}) for n in range(129)]
    store = Store(tmp_path / "f")
    for n in range(400):
        store.put_document(f"https://a/{n}", "r1", "2026-12-01", "One", "Acme", "", says("f") if n < 1 else [(f"CVE-2025-{1000 + n}", {("i", ""): {("Acme", "Gateway")}})])
    store.save()

    def night(first: str, settled: int) -> tuple:
        again = Store(tmp_path / "f")
        again.clear()                                                                 # a snapshot is read whole
        for n in range(399):                                                          # the last one is gone
            again.put_document(f"https://a/{n}", "r2", "2026-12-02", "One", "Acme", "", says(first) if n < 1 else [(f"CVE-2025-{1000 + n}", {("n" if n <= settled else "i", ""): {("Acme", "Gateway")}})])
        return again.changes(settling=True)
    assert night("a", 7) == ({"back": 1, "settled": 7, "": 391}, 400, "advisories")
    assert night("f", 0) == ({"": 399}, 400, "advisories")
    # in part: what is worst counts
    again = Store(tmp_path / "f")
    again.put_document("https://a/0", "r2", "2026-12-02", "One", "Acme", "", says("f")[:100] + says("w")[100:110] + says("n")[110:])
    assert again.changes() == ({"back": 1}, 400, "advisories")


def test_everything_in_a_snapshot_was_read_again_whether_it_changed_or_not(tmp_path, web):
    """What comes back is held against all of that: 55 of 1,200 CVEs are few, and 55 of 55 would be too many."""
    night = lambda back: _tracker({f"CVE-2026-{1000 + n}": "open" if n < back else "3.1" for n in range(1200)})
    web[SNAPSHOT["base"]] = night(0)
    _run(tmp_path, [SNAPSHOT])
    web[SNAPSHOT["base"]] = night(55)
    assert "error" not in _run(tmp_path, [SNAPSHOT])[0]
    store = Store(tmp_path / "statements/debian")
    store.put("CVE-2026-1000", "", {("a", ""): {("Debian", "Debian 12")}}), store.put("CVE-2026-9999", "", {("a", ""): {("Debian", "Debian 12")}})
    assert store.changes()[0].total() == 1                                            # a new one was not there to be read again


def test_a_list_that_never_gives_one_of_its_answers_any_more_is_not_believed(tmp_path, web):
    """Its maker calls it something else now, and the reader passes it over."""
    said = {f"CVE-2026-{1000 + n}": "undetermined" if n < 60 else "3.1" for n in range(2000)}
    web[SNAPSHOT["base"]] = _tracker(said)
    _run(tmp_path, [SNAPSHOT])
    before = Store(tmp_path / "statements/debian").counts()["pairs"]
    assert before == {"i": 60, "f": 1940}
    settled = lambda left: _tracker({cve: "3.1" if s == "undetermined" and int(cve[-4:]) >= 1000 + left else s for cve, s in said.items()})
    for left in (0, 5):                                                               # nor when a few new ones do
        web[SNAPSHOT["base"]] = settled(left)
        (result,) = _run(tmp_path, [SNAPSHOT])
        assert result["held"] == [f"debian: {result['error']}"] and f'hardly a statement says "under investigation" (60 did, and {left} do now)' in result["error"]
        assert Store(tmp_path / "statements/debian").counts()["pairs"] == before
    web[SNAPSHOT["base"]] = settled(6)
    assert "error" not in _run(tmp_path, [SNAPSHOT])[0] and Store(tmp_path / "statements/debian").counts()["pairs"] == {"i": 6, "f": 1994}


def _file_a_cve(web, statuses: dict[int, str], day: int) -> None:
    """Red Hat's folder with a file for each CVE: {number: "fixed"}, all of that day."""
    base = FEED["base"]
    web[base + "deletions.csv"] = ""
    web[base + "changes.csv"] = "".join(f'"2026/cve-2026-{n}.json","2026-12-{day:02}T00:00:00Z"\n' for n in statuses)
    for n, status in statuses.items():
        doc = web[f"{base}2026/cve-2026-{n}.json"] = _red_hat()
        doc["vulnerabilities"][0] |= {"cve": f"CVE-2026-{n}", "product_status": {status: ["7:openssh"]}}


def test_a_source_whose_news_is_not_believed_is_not_read_until_somebody_has_looked(tmp_path, web, on):
    """Among enough other news it would pass the next night. Neither one of the files nor what failed before is forgotten on the way."""
    feed, files, stored = {**FEED, "id": "redhat"}, range(1000, 1100), lambda: Store(tmp_path / "statements/redhat").counts()["pairs"]
    feeds._save_state(tmp_path, "redhat", {"through": "2026-12-01T00:00:00Z"})
    _file_a_cve(web, dict.fromkeys(files, "fixed"), 10)
    web[f"{FEED['base']}2026/cve-2026-1099.json"] = _error(500)
    assert (first := _run(tmp_path, [feed])[0])["failed"] == 1 and "held" not in first
    before = feeds.load_state(tmp_path)["redhat"]
    assert list(before["retry"]) == ["2026/cve-2026-1099.json"] and stored() == {"f": 99}
    odd = dict.fromkeys(files, "fixed") | dict.fromkeys(files[:60], "known_affected")
    _file_a_cve(web, odd, 12)
    on(12)
    why = "60 of 99 CVEs have another answer at once than before"
    assert _run(tmp_path, [feed])[0]["held"] == [f"redhat: {why}; {feeds.LOOK}"] and sum("/2026/" in url for url in web["asked"]) == 200
    place = {**before, "held": {"since": "2026-12-12", "why": why}, "tried": "2026-12-12T07:00:00Z"}
    _file_a_cve(web, odd | dict.fromkeys(range(2000, 4000), "fixed"), 13)             # 60 of 2,100 are few
    web["asked"].clear()
    for day, more in ((13, {}), (22, {"minutes": 0}), (23, {"max_fetch": 5})):
        on(day)
        assert _run(tmp_path, [feed], **more) == [{"feed": "redhat", "error": (what := f"held back since 2026-12-12: {why}; {feeds.LOOK}"), "held": [f"redhat: {what}"]}]
        assert stored() == {"f": 99} and feeds.load_state(tmp_path)["redhat"] == place and not web["asked"]
    assert _run(tmp_path, [feed], again={f"{FEED['base']}2026/cve-2026-1001.json"}) == [] and not web["asked"]
    for more in ({"accept": True}, {"full": True}):                                   # somebody means other sources
        assert "held back since" in _run(tmp_path, [feed], **more)[0]["error"] and not web["asked"]
    named = {"only": ["redhat"], "accept": True}
    web[FEED["base"] + "changes.csv"], listed = _error(503), web[FEED["base"] + "changes.csv"]
    assert "HTTP 503" in _run(tmp_path, [feed], **named)[0]["error"] and feeds.load_state(tmp_path)["redhat"] == {**place, "tried": "2026-12-23T07:00:00Z"}
    web[FEED["base"] + "changes.csv"] = listed
    assert _run(tmp_path, [feed], **named)[0]["changed"] == 2100 and stored() == {"a": 60, "f": 2040}
    assert not {"held", "tried"} & feeds.load_state(tmp_path)["redhat"].keys() and not feeds.load_state(tmp_path)["redhat"]["retry"]
    assert _run(tmp_path, [feed]) == [{"feed": "redhat", "changed": 0, "failed": 0, "left": 0}]


def test_a_feed_of_the_watchlists_cves_alone_waits_as_well(tmp_path, web, on):
    """SUSE's for example, which is read file by file too."""
    feed, files = {**FEED, "id": "suse", "kind": "tracked"}, range(1000, 1020)
    night = lambda day, status: (on(day), _file_a_cve(web, dict.fromkeys(files, status), day), _run(tmp_path, [feed], tracked={f"CVE-2026-{n}" for n in files}))[-1][0]
    assert night(10, "fixed")["changed"] == 20 and "20 of 20 CVEs have another answer" in night(12, "known_affected")["held"][0]
    assert night(13, "fixed")["error"].startswith("held back since 2026-12-12: 20 of 20 ")


def test_one_download_is_held_against_all_that_is_stored_and_needs_no_mark(tmp_path, web):
    """Its next version is believed or not as it is, whatever the last one was like."""
    said = {f"CVE-2026-{n}": "3.1" for n in range(1000, 2000)}
    stored = lambda: len(Store(tmp_path / "statements/debian").cves())
    night = lambda statuses: web.__setitem__(SNAPSHOT["base"], _tracker(statuses)) or _run(tmp_path, [SNAPSHOT])[0]
    without = lambda n: dict(list(said.items())[n:])
    night(said)
    for new in (0, 500):                                                              # new CVEs don't make up for those that are gone
        assert "statements on 21 of 1000 CVEs would go" in night(without(21) | {f"CVE-2026-{n}": "3.1" for n in range(5000, 5000 + new)})["held"][0] and stored() == 1000
    assert "held" not in feeds.load_state(tmp_path)["debian"] and "error" not in night(without(20) | {"CVE-2026-5000": "3.1"}) and stored() == 981


def test_a_vendor_whose_news_is_not_believed_is_not_read_until_somebody_has_looked(tmp_path, web, monkeypatch, on):
    """The other vendors are. A run that stops in the middle, or has a lot of other news, would let the odd advisories in one after the other."""
    tree, listed = _vendor("Acme", _product("Gateway", ("<2.0", "g"))), {v: {f"https://{v}/{n:03}.json": "r1" for n in range(200)} for v in "ab"}
    fixed, affected = (_csaf(tree, [_status(**{s: ["g"]})]) for s in ("fixed", "known_affected"))
    web.update({u: affected for v in listed for u in listed[v]})
    asked = lambda: Counter(u[8] for u in web["asked"])
    letters = lambda: {v: Counter(s for u in listed[v] for said in Store(tmp_path / "statements/vendors").answers("CVE-2026-1001", _number(tmp_path, u)).values() for s in said) for v in listed}

    def night(day: int, **more) -> dict:
        on(day)
        web["asked"].clear()
        return _run(tmp_path, [_providers(tmp_path, monkeypatch, {v: list(docs.items()) for v, docs in listed.items()})], **more)[0]
    assert night(1)["held"] == [] and letters() == {"a": {"a": 200}, "b": {"a": 200}}
    for u in list(listed["a"])[:60]:
        listed["a"][u], web[u] = "r2", fixed
    why = "60 of 200 advisories have another answer at once than before"
    assert night(2)["held"] == [f"a: {why}; {feeds.LOOK}"] and asked() == {"a": 60}
    listed["b"]["https://b/200.json"] = "r1"
    listed["a"] |= {f"https://a/{n}.json": "r1" for n in range(200, 900)}
    web.update({u: affected for v in listed for u in listed[v] if u not in web})
    for day, more in ((3, {}), (4, {"minutes": 0}), (15, {"max_fetch": 9})):
        result = night(day, **more)
        assert result["held"] == [f"a: held back since 2026-12-02: {why}; {feeds.LOOK}"] and asked() == ({"b": 1} if day == 3 else {})
        assert result.get("error") == (None if day != 4 else "this run had no time left for it")
    assert night(16, vendor=["b"])["held"] == [] and night(16, again={"https://a/001.json"})["held"] == [] and not asked()
    assert "error" not in night(16, vendor=["a"]) and night(16, accept=True)["held"] and night(16, full=True)["held"] and letters() == {"a": {"a": 200}, "b": {"a": 201}}
    assert night(17, vendor=["a"], accept=True)["changed"] == 760 and letters() == {"a": {"f": 60, "a": 840}, "b": {"a": 201}}
    assert night(18)["held"] == [] and not asked()
    listed["a"] |= dict.fromkeys(list(listed["a"])[:60], "r3")
    web.update({u: affected for u in listed["a"]})
    assert night(19, vendor=["a"])["held"][0].startswith("a: 60 of 900 ") and night(20, vendor=["a"])["held"][0].startswith("a: held back since 2026-12-19: ")
    assert night(21, vendor=["a"], full=True)["changed"] == 900 and letters()["a"] == {"a": 900} and night(22)["held"] == []       # every file, and not only the news


def test_a_vendor_is_held_back_by_its_whole_name(tmp_path, web, monkeypatch):
    """"Acme Labs" is another one. And what is asked for again under its old date is news like any other."""
    tree, docs = _vendor("Acme", _product("Gateway", ("<2.0", "g"))), {v: [(f"https://{v[-4:].lower()}/{n}.json", "r1") for n in range(12)] for v in ("Acme", "Acme Labs")}
    feed = _providers(tmp_path, monkeypatch, docs)
    say = lambda status: web.update({u: _csaf(tree, [_status(**{status: ["g"]})]) for listed in docs.values() for u, _ in listed})
    say("known_affected"), _run(tmp_path, [feed]), say("fixed")
    first = lambda vendor: {u for u, _ in docs[vendor]}
    odd = "Acme: 12 of 12 advisories have another answer at once than before"
    assert [h.split(";")[0] for h in _run(tmp_path, [feed], again=first("Acme"))[0]["held"]] == [odd]
    docs["Acme Labs"] = [(u, "r2") for u, _ in docs["Acme Labs"][:5]] + docs["Acme Labs"][5:]
    web["asked"].clear()
    assert [h.split(": ")[0] for h in _run(tmp_path, [feed])[0]["held"]] == ["Acme"] and {u for u in web["asked"] if u.endswith(".json")} == {u for u, _ in docs["Acme Labs"][:5]}


def test_a_vendor_that_is_held_back_and_then_renamed_is_judged_under_its_new_name(tmp_path, web, monkeypatch, on):
    """Against what is stored under the old one, whose mark goes when it has nothing left and hasn't been read for a week."""
    tree = _vendor("Acme", _product("Gateway", ("<2.0", "g")))
    docs = [(f"https://a/{n}.json", "r1") for n in range(12)]

    def night(day: int, name: str, status: str, release: str, **more) -> list[str]:
        on(day)
        web.update({u: _csaf(tree, [_status(**{status: ["g"]})]) for u, _ in docs})
        return [h.split(";")[0] for h in _run(tmp_path, [_providers(tmp_path, monkeypatch, {name: [(u, release) for u, _ in docs]})], **more)[0]["held"]]
    odd = "12 of 12 advisories have another answer at once than before"
    assert night(1, "Old", "known_affected", "r1") == [] and night(2, "Old", "fixed", "r2") == [f"Old: {odd}"]
    assert night(3, "New", "fixed", "r2") == [f"Old: held back since 2026-12-02: {odd}", f"New: {odd}"]
    assert night(4, "New", "fixed", "r2", vendor=["New"], accept=True) == [] and {r[4] for r in Store(tmp_path / "statements/vendors").documents.rows} == {"New"}
    assert night(9, "New", "fixed", "r2") == [f"Old: held back since 2026-12-02: {odd}"] and night(10, "New", "fixed", "r2") == []


def _number(tmp_path: Path, url: str) -> int:
    return Store(tmp_path / "statements/vendors").documents.index.get((url,), -1)


def test_a_file_that_does_not_load_is_asked_for_as_long_as_the_vendor_lists_it(tmp_path, web, on):
    """Its new version says something else than the stored one, whenever that is."""
    feed, address = {**FEED, "id": "redhat"}, FEED["base"] + "2026/cve-2026-1001.json"
    feeds._save_state(tmp_path, "redhat", {"through": "2026-12-01T00:00:00Z"})
    _file_a_cve(web, {1001: "known_not_affected", 1002: "fixed"}, 2)
    _run(tmp_path, [feed])
    _file_a_cve(web, {1001: "known_affected", 1002: "fixed"}, 3)
    affected, web[address] = web[address], _error(500)
    for day in range(3, 25):
        on(day)
        assert _run(tmp_path, [feed])[0]["failed"] == 1
    assert feeds.load_state(tmp_path)["redhat"]["retry"] == {"2026/cve-2026-1001.json": "2026-12-03"}         # since when
    web[address] = affected
    assert _run(tmp_path, [feed])[0]["changed"] == 1 and Store(tmp_path / "statements/redhat").counts()["pairs"] == {"a": 1, "f": 1}
    web[address] = _error(500)
    _file_a_cve(web, {1001: "known_affected", 1002: "fixed"}, 25)
    web[address] = _error(500)
    on(25)
    _run(tmp_path, [feed])
    _file_a_cve(web, {1002: "fixed"}, 25)
    assert _run(tmp_path, [feed])[0]["failed"] == 0 and not feeds.load_state(tmp_path)["redhat"]["retry"]


def test_files_that_are_gone_for_good_do_not_spoil_a_quiet_night(tmp_path, web):
    feed = {**FEED, "id": "redhat"}
    feeds._save_state(tmp_path, "redhat", {"through": "2026-12-01T00:00:00Z"})
    _file_a_cve(web, dict.fromkeys(range(1000, 1020), "fixed"), 2)
    web.update({f"{FEED['base']}2026/cve-2026-{n}.json": _error(404) for n in range(1000, 1008)})
    assert _run(tmp_path, [feed])[0]["failed"] == 8
    web[FEED["base"] + "changes.csv"] += '"2026/cve-2026-1020.json","2026-12-03T00:00:00Z"\n'
    web[FEED["base"] + "2026/cve-2026-1020.json"] = json.loads(json.dumps(_red_hat()).replace("CVE-2026-1001", "CVE-2026-1020"))
    assert _run(tmp_path, [feed])[0] == {"feed": "redhat", "changed": 1, "failed": 8, "left": 0}
    web[FEED["base"] + "changes.csv"] += "".join(f'"2026/cve-2026-{n}.json","2026-12-04T00:00:00Z"\n' for n in range(2000, 2006))
    web.update({f"{FEED['base']}2026/cve-2026-{n}.json": _error(404) for n in range(2000, 2006)})
    assert "6 of 6 files could not be read" in _run(tmp_path, [feed])[0]["error"]     # new ones are another matter


def test_a_vendors_one_file_that_is_refused_for_good_is_not_the_vendors_silence(tmp_path, web, monkeypatch, on):
    """HPE Aruba lists one that nobody has ever been able to load."""
    feed = _providers(tmp_path, monkeypatch, {"a": [("https://a/1.json", "r1"), ("https://a/2.json", "r1")]})
    web.update({"https://a/1.json": _csaf(_vendor("Acme", _product("Gateway", ("<2.0", "g"))), [_status(known_affected=["g"])]), "https://a/2.json": _error(403)})
    for day in range(1, 20):
        on(day)
        assert _run(tmp_path, [feed])[0]["held"] == []
    assert feeds.load_state(tmp_path)["vendors"]["providers"]["a"]["read"] == "2026-12-19"


def test_what_a_snapshots_reader_wants_a_person_to_look_at_is_told(tmp_path, web, monkeypatch):
    def reader(feed, local):
        feed["look"].append("somebody has to read ntap-1 again")
        yield "", "", "", {"CVE-2026-1001": {("a", ""): {("Debian", "Debian 12")}}}
    monkeypatch.setitem(tables.READERS, "debian", reader)
    assert _run(tmp_path, [SNAPSHOT]) == [{"feed": "debian", "changed": 1, "failed": 0, "left": 0, "held": ["debian: somebody has to read ntap-1 again"]}]
    assert Store(tmp_path / "statements/debian").cves() == ["CVE-2026-1001"]          # which stops nothing


def test_a_night_that_ends_in_an_error_forgets_none_of_its_files(tmp_path, web):
    feed, stored = {**FEED, "id": "redhat"}, lambda: Store(tmp_path / "statements/redhat").counts()["pairs"]
    feeds._save_state(tmp_path, "redhat", {"through": "2026-12-01T00:00:00Z"})
    _file_a_cve(web, dict.fromkeys(range(1000, 1200), "fixed"), 10)
    _run(tmp_path, [feed])
    _file_a_cve(web, dict.fromkeys(range(1000, 1200), "fixed") | dict.fromkeys(range(1000, 1005), "known_affected"), 12)
    web[FEED["base"] + "deletions.csv"] = _error(503)                                 # asked for last, when all files are read
    assert "HTTP 503" in _run(tmp_path, [feed])[0]["error"] and stored() == {"f": 200}
    web[FEED["base"] + "deletions.csv"] = ""
    assert "error" not in _run(tmp_path, [feed])[0] and stored() == {"a": 5, "f": 195}


@pytest.mark.parametrize("feed", [{**FEED, "id": "redhat"}, SNAPSHOT], ids=["a file for each CVE", "one download"])
def test_no_feed_is_believed_that_never_gives_one_of_its_answers_any_more(tmp_path, web, feed):
    """A night of a feed with a file for each CVE brings that when most of them are read again."""
    def night(day: int, first: str) -> dict:
        _file_a_cve(web, dict.fromkeys(range(1000, 1060), first) | dict.fromkeys(range(1060, 2600), "fixed"), day)
        web[SNAPSHOT["base"]] = _tracker({f"CVE-2026-{n}": "undetermined" if n < 1060 and first != "fixed" else "3.1" for n in range(1000, 2600)})
        return _run(tmp_path, [feed])[0]
    feeds._save_state(tmp_path, "redhat", {"through": "2026-12-01T00:00:00Z"})
    assert "error" not in night(10, "under_investigation")
    assert 'hardly a statement says "under investigation" (60 did, and 0 do now)' in night(12, "fixed")["held"][0]


def test_a_quiet_night_on_which_the_site_gives_nothing_is_a_night_without_it(tmp_path, web):
    """Two files are due and both are refused. When others come through beside it, a file that fails is a broken one, and the feed is read without it."""
    feed, base = {**FEED, "id": "redhat"}, FEED["base"] + "2026/cve-2026-{}.json"
    feeds._save_state(tmp_path, "redhat", {"through": "2026-12-01T00:00:00Z"})
    _file_a_cve(web, {1001: "fixed", 1002: "fixed"}, 10)
    web.update({base.format(n): _error(403) for n in (1001, 1002)})
    for _ in range(2):
        assert _run(tmp_path, [feed]) == [{"feed": "redhat", "error": "example.com answers with errors: 2 files wait for the next run"}]
        assert not feeds.load_state(tmp_path)["redhat"].get("retry")
    _file_a_cve(web, {1001: "fixed", 1002: "fixed"}, 10)
    web[base.format(1002)] = _error(500)
    assert (_run(tmp_path, [feed])[0]["changed"], _run(tmp_path, [feed])[0]) == (1, {"feed": "redhat", "changed": 0, "failed": 1, "left": 0})
    _file_a_cve(web, {1001: "fixed", 1002: "fixed", 1003: "fixed"}, 11)
    web.update({base.format(n): _error(404) for n in (1001, 1002, 1003)})              # listed and not there: the site has answered
    assert _run(tmp_path, [feed]) == [{"feed": "redhat", "changed": 0, "failed": 3, "left": 0}]


def test_a_long_list_with_nothing_in_a_field_we_go_by_stops_the_read():
    rows = [{"cve": "x", "fixed": "", "note": None}] * (drift.LONG - 1)
    drift.filled(rows, ["cve", "fixed"])                                              # a short one can be like that
    drift.filled([*rows, {"cve": "x", "fixed": "3.1"}], ["cve", "fixed"])
    with pytest.raises(LookupError, match=f"none of its {drift.LONG} entries has anything in fixed or note"):
        drift.filled([*rows, {"cve": "y"}], ["cve", "fixed", "note"])
    assert issubclass(LookupError, feeds.TRIPPED)                                     # one for a person, not for the next night


def test_a_snapshots_reader_is_given_the_data_folder_and_the_time_it_has(tmp_path, web, monkeypatch):
    given = []
    monkeypatch.setitem(tables.READERS, "debian", lambda feed, local: given.append(feed) or iter([("", "", "", {"CVE-2026-1001": {("a", ""): {("Debian", "Debian 12")}}})]))
    before = feeds.time.monotonic()
    _run(tmp_path, [SNAPSHOT], minutes=10)
    _run(tmp_path, [SNAPSHOT])
    assert [f["data"] for f in given] == [tmp_path] * 2 and 0 <= given[0]["until"] - before - 600 < 60 and given[1]["until"] is None


def test_files_that_are_read_again_leave_the_count_of_those_that_wait_as_it_was(tmp_path, web):
    base, feed = FEED["base"], {**FEED, "id": "redhat"}
    web.update({base + "deletions.csv": "", base + "2026/cve-2026-1001.json": _red_hat(), base + "2026/cve-2026-1002.json": json.loads(json.dumps(_red_hat()).replace("CVE-2026-1001", "CVE-2026-1002")),
                base + "changes.csv": '"2026/cve-2026-1001.json","2026-12-10T00:00:00Z"\n"2026/cve-2026-1002.json","2026-12-11T00:00:00Z"\n'})
    feeds._save_state(tmp_path, "redhat", {"through": "2026-12-05T00:00:00Z"})
    left = lambda: feeds.load_state(tmp_path)["redhat"]["left"]
    assert _run(tmp_path, [feed], max_fetch=1)[0]["left"] == left() == 1
    assert _run(tmp_path, [feed], again={base + "2026/cve-2026-1001.json"})[0]["left"] == 0 and left() == 1


def test_a_source_that_has_not_answered_for_a_week_is_one_for_a_person(tmp_path, web, monkeypatch, on):
    web.update({SNAPSHOT["base"]: _tracker({"CVE-2026-1001": "open"}), "https://a/1.json": (doc := _csaf(_vendor("Acme", _product("Gateway", ("<2.0", "g"))), [_status(known_affected=["g"])])), "https://b/1.json": doc})

    def night(day: int, *vendors: str, debian: bool = True, **more) -> dict[str, dict]:
        on(day)
        config = [_providers(tmp_path, monkeypatch, {v: [(f"https://{v}/1.json", "r1")] for v in vendors}), {**SNAPSHOT, "base": SNAPSHOT["base"] if debian else "https://gone.example/"}]
        return {r["feed"]: r for r in _run(tmp_path, config, **more)}
    night(1, "a", "b")
    quiet = night(8, "a", debian=False)
    assert "error" in quiet["debian"] and "held" not in quiet["debian"] and quiet["vendors"]["held"] == []
    late = night(9, "a", debian=False)
    assert late["debian"]["held"] == ["debian: not read since 2026-12-01: https://gone.example/: HTTP 404"]
    assert late["vendors"]["held"] == ["b: not read since 2026-12-01; its stored advisories are kept"]        # no list names it any more
    assert night(9, "a", vendor=["a"])["vendors"]["held"] == []                       # who asks for one vendor hears of that one
    again = night(10, "a", "b")
    assert again["vendors"]["held"] == [] and "error" not in again["debian"]
    assert "held" not in night(17, "a", "b", debian=False)["debian"]


def test_a_vendor_that_the_lists_call_something_else_now_is_not_waited_for(tmp_path, web, monkeypatch, on):
    advisory = _csaf(_vendor("Acme", _product("Gateway", ("<2.0", "g"))), [_status(known_affected=["g"])])
    web.update({f"https://{v}/{n}.json": advisory for v in "abc" for n in range(3)})

    def night(day: int, **vendors: str) -> list[str]:
        """`vendors` says whose advisories each name in the lists has."""
        on(day)
        return _run(tmp_path, [_providers(tmp_path, monkeypatch, {name: [(f"https://{v}/{n}.json", "r1") for n in range(3 if v else 0)] for name, v in vendors.items()})])[0].get("held", [])
    stored = lambda: Counter(r[4] for r in Store(tmp_path / "statements/vendors").documents.rows)
    night(1, a="a", b="b", c="c")
    assert night(8, a="a", New="b") == [] and stored() == {"a": 3, "b": 3, "c": 3}
    assert night(9, a="a", New="b") == ["c: not read since 2026-12-01; its stored advisories are kept"]
    assert stored() == {"a": 3, "New": 3, "c": 3} and set(feeds.load_state(tmp_path)["vendors"]["providers"]) == {"a", "New", "c"}
    assert night(10, a="a", New="b", c="c") == []


def test_a_vendor_is_renamed_only_when_its_own_name_is_gone_and_most_of_its_advisories_have_moved(tmp_path):
    store = Store(tmp_path / "v")
    urls = [f"https://a/{n}.json" for n in range(4)]
    for u in urls:
        store.put_document(u, "r1", "2026-12-01", "One", "Old", "", [])
    renamed = lambda names, moved: feeds._goes_by_another_name(store, "Old", names, dict.fromkeys(urls[:moved], "New"), log=lambda *_: None)
    assert not renamed({"Old", "New"}, 4) and not renamed({"New"}, 2) and {r[4] for r in store.documents.rows} == {"Old"}
    assert renamed({"New"}, 3) and {r[4] for r in store.documents.rows} == {"New"}


def test_a_feed_that_had_no_time_left_waits_and_nobody_has_to_look(tmp_path, web, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(feeds.time, "monotonic", lambda: clock[0])
    base, slow = FEED["base"], {**SNAPSHOT, "id": "slow", "base": "https://slow.example/"}
    web.update({base + "changes.csv": '"2026/cve-2026-1001.json","2026-12-10T00:00:00Z"\n', slow["base"]: _tracker({"CVE-2026-1001": "open"})})
    read = feeds._files
    monkeypatch.setattr(feeds, "_files", lambda *args: clock.__setitem__(0, clock[0] + 600) or read(*args))       # the list alone takes ten minutes
    feeds._save_state(tmp_path, "redhat", {"through": "2026-12-05T00:00:00Z"})
    first, second = _run(tmp_path, [{**FEED, "id": "redhat"}, slow], minutes=5)
    assert first["waits"] and "more to read than this run has time for: 1 files wait" in first["error"]
    assert second == {"feed": "slow", "error": "this run had no time left for it", "waits": True}
    state = feeds.load_state(tmp_path)
    assert "tried" in state["redhat"] and "slow" not in state                         # the one had its turn, and the other goes first tomorrow


def test_a_list_of_changes_can_name_a_file_twice(web):
    web["https://a/changes.csv"] = '"1.json","2026-12-10T00:00:00Z"\n"2.json","2026-12-12T00:00:00Z"\n"1.json","2026-12-11T00:00:00Z"\n"2.json","2026-12-09T00:00:00Z"\n'
    assert feeds._changes("https://a/changes.csv") == [("1.json", "2026-12-11T00:00:00Z"), ("2.json", "2026-12-12T00:00:00Z")]


def test_a_list_of_changes_with_dates_nobody_can_read_is_an_error(web):
    """Read as old dates, they would hide every change from then on."""
    web["https://a/changes.csv"] = '"1.json","Thu, 24 Dec 2026 09:00:00 GMT"\n"2.json","Thu, 24 Dec 2026 09:00:00 GMT"\n"3.json","2026-12-09T00:00:00Z"\n'
    with pytest.raises(fetch.FetchError, match="dates that can't be read, such as 'Thu, 24 Dec"):
        feeds._changes("https://a/changes.csv")


@pytest.mark.parametrize("day", ["10", "12"])
def test_the_newer_of_two_files_about_a_cve_is_read(tmp_path, web, day):
    """Microsoft keeps Azure Linux files in the folder of the CVE's year and, for a tenth of the CVEs, another in a later
    one, which is newer or just as old."""
    store, state = Store(tmp_path / "t"), {"through": "2026-01-01T00:00:00Z"}
    old, new = "2025/msrc_cve-2026-1001.json", "2026/msrc_cve-2026-1001.json"
    web[FEED["base"] + "changes.csv"] = f'"{new}","2026-12-12T00:00:00Z"\n"{old}","2026-12-{day}T00:00:00Z"\n'
    web[FEED["base"] + new] = _red_hat()
    feed = {k: v for k, v in FEED.items() if k != "deletions"}
    assert feeds.read_per_cve(feed, store, state, **QUIET) == {"changed": 1, "failed": 0, "left": 0}
    assert web["asked"] == [FEED["base"] + "changes.csv", FEED["base"] + new]


def test_a_second_folder_fills_in_for_the_first(tmp_path, web):
    """Red Hat has files in a newer format on CVEs that the older one lacks."""
    old, new = FEED["base"], "https://example.com/vex-feed/"
    feed = {**FEED, "also": new, "file": old + "{year}/{cve_lower}.json"}
    store, state = Store(tmp_path / "t"), {"through": "2026-12-20T00:00:00Z"}
    line = lambda number, day: f'"2026/cve-2026-{number}.json","2026-12-{day}T00:00:00Z"\n'
    doc = lambda make, number: json.loads(json.dumps(make()).replace("CVE-2026-1001", f"CVE-2026-{number}"))
    web.update({old + "changes.csv": line(1001, 22), new + "changes.csv": line(1001, 22) + line(1002, "01"), old + "deletions.csv": "", new + "deletions.csv": "",
                old + "2026/cve-2026-1001.json": _red_hat(), new + "2026/cve-2026-1002.json": doc(_red_hat_coded, 1002)})
    held = lambda: {c: Store(tmp_path / "t").file(c) for c, _, _ in Store(tmp_path / "t").entries(2026)}

    def read(changed, **more):
        web["asked"].clear()
        assert feeds.read_per_cve(feed, store, state, **{**QUIET, **more}) == {"changed": changed, "failed": 0, "left": 0}
        store.save()
        return [u for u in web["asked"] if u.endswith(".json")]
    assert read(2) == [new + "2026/cve-2026-1002.json", old + "2026/cve-2026-1001.json"]                    # an old file, but the first about its CVE
    assert held() == {"CVE-2026-1001": "", "CVE-2026-1002": new + "2026/cve-2026-1002.json"}                # the site's link follows
    assert read(0) == []
    said, there = [], web.pop(new + "changes.csv")                                                         # the second folder is out of reach: the first is read all the same
    assert read(0, log=said.append) == [] and "vex-feed/changes.csv: HTTP 404; its files wait" in said[0] and len(held()) == 2
    web.update({new + "changes.csv": there, old + "changes.csv": line(1001, 22) + line(1002, 23), old + "2026/cve-2026-1002.json": doc(_red_hat, 1002)})
    assert read(1) == [old + "2026/cve-2026-1002.json"] and held()["CVE-2026-1002"] == ""                  # the older format caught up
    web.update({old + "changes.csv": line(1001, 22), new + "changes.csv": line(1001, 22), new + "deletions.csv": line(1001, 21) + line(1002, 24)})
    assert read(0) == [] and list(held()) == ["CVE-2026-1001"]                                              # withdrawn there, and nowhere listed


def test_nothing_is_forgotten_while_the_second_folders_list_does_not_load(tmp_path, web, on):
    """What changes there meanwhile is older than the first folder's news by the time the list is back. And a file is neither withdrawn nor
    read well because nobody can see that it is listed."""
    old, new = FEED["base"], "https://example.com/vex-feed/"
    feed, stored = {**FEED, "id": "redhat", "also": new}, lambda: feeds.load_state(tmp_path)["redhat"]
    line = lambda number, day: f'"2026/cve-2026-{number}.json","2026-12-{day:02}T00:00:00Z"\n'
    doc = lambda number, text="": json.loads(json.dumps(_red_hat_coded()).replace("CVE-2026-1001", f"CVE-2026-{number}").replace("Red Hat Enterprise Linux 9", text or "Red Hat Enterprise Linux 9"))
    lists = lambda first, second, gone="": web.update({old + "changes.csv": first, new + "changes.csv": second, old + "deletions.csv": "", new + "deletions.csv": gone})
    web.update({f"{folder}2026/cve-2026-{n}.json": doc(n) for folder in (old, new) for n in range(1001, 1005)})
    web[new + "2026/cve-2026-1003.json"] = _error(500)
    feeds._save_state(tmp_path, "redhat", {"through": "2026-12-01T00:00:00Z"})
    lists(line(1001, 2), line(1002, 2) + line(1003, 2))
    on(2)
    assert _run(tmp_path, [feed])[0] == {"feed": "redhat", "changed": 2, "failed": 1, "left": 0} and stored()["through"][:10] == "2026-12-02"
    lists(line(1001, 2) + line(1004, 20), _error(503), gone=line(1002, 2))
    on(20)
    assert _run(tmp_path, [feed]) == [{"feed": "redhat", "changed": 1, "failed": 0, "left": 0}] and set(Store(tmp_path / "statements/redhat").cves()) == {f"CVE-2026-{n}" for n in (1001, 1002, 1004)}
    assert (stored()["through"][:10], list(stored()["retry"]), stored()["short"]) == ("2026-12-02", [new + "2026/cve-2026-1003.json"], "2026-12-20")
    on(28)
    web["asked"].clear()
    (result,) = _run(tmp_path, [feed])
    assert result["changed"] == 0 and not [u for u in web["asked"] if u.endswith(".json")]                  # what was read isn't asked for again
    assert result["held"] == [f"redhat: the list of its second folder, {new}, could not be read since 2026-12-20; what is stored of it is kept"]
    web.update({new + "2026/cve-2026-1002.json": doc(1002), new + "2026/cve-2026-1003.json": doc(1003)})
    lists(line(1001, 2) + line(1004, 20), line(1002, 12) + line(1003, 2), gone=line(1002, 2))
    assert _run(tmp_path, [feed]) == [{"feed": "redhat", "changed": 2, "failed": 0, "left": 0}] and (stored()["through"][:10], stored()["retry"], "short" in stored()) == ("2026-12-12", {}, False)


def test_a_file_in_the_folder_of_another_year_keeps_its_address(tmp_path, web):
    feed = {**{k: v for k, v in FEED.items() if k != "deletions"}, "file": FEED["base"] + "{year}/{cve_lower}.json"}
    assert feeds.file_address(feed, "2025/cve-2025-1.json", "CVE-2025-1") == ""
    assert feeds.file_address(feed, "2026/cve-2025-1.json", "CVE-2025-1") == FEED["base"] + "2026/cve-2025-1.json"
    assert feeds.file_address(FEED, "2026/cve-2025-1.json", "CVE-2025-1") == ""                             # no pattern, no link: the site is closed to robots
    for f in feeds.load_config(ROOT / "catalog/statement_feeds.yaml"):
        if f["kind"] == "per-cve" and f.get("file"):
            name = f["file"].removeprefix(f["base"]).replace("{year}", "2025").replace("{cve_lower}", "cve-2025-1234")
            assert feeds.file_address(f, name, "CVE-2025-1234") == ""


def test_a_file_that_leaves_a_list_without_deletions_takes_its_statement_along(tmp_path, web):
    feed = {k: v for k, v in FEED.items() if k != "deletions"}
    store, state = Store(tmp_path / "t"), {"through": "2026-01-01T00:00:00Z"}
    row = lambda n: f'"2026/cve-2026-{n}.json","2026-12-10T00:00:00Z"\n'
    web.update({f"{FEED['base']}2026/cve-2026-{n}.json": json.loads(json.dumps(_red_hat()).replace("CVE-2026-1001", f"CVE-2026-{n}")) for n in range(1001, 1010)})

    def held(numbers, **more):
        web[FEED["base"] + "changes.csv"] = "".join(map(row, numbers))
        result = feeds.read_per_cve(feed, store, state, **QUIET, **more)
        assert ["4 of 8 CVEs are no longer in the list" in news for news in result.get("held", ())] == [True] * (len(numbers) == 4 and not more)
        return [int(c[9:]) for c, _, _ in store.entries(2026)]
    assert held(range(1001, 1010)) == [*range(1001, 1010)]
    assert held(range(1002, 1010)) == [*range(1002, 1010)]
    assert held(range(1006, 1010)) == [*range(1002, 1010)]                           # four at once: more likely a list cut short
    assert held(range(1006, 1010), accept=True) == [*range(1006, 1010)]


def test_no_file_is_asked_for_when_the_time_is_up(tmp_path, web, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(feeds.time, "monotonic", lambda: clock[0])
    tracker = lambda n: {"openssl": {f"CVE-2026-{n}": {"releases": {"bookworm": {"status": "open"}}}}}
    a, b, c = ({"id": i, "name": i, "kind": "snapshot", "reader": "debian", "base": f"https://{i}/json"} for i in "abc")
    web.update({"https://a/json": tracker(1001), "https://b/json": tracker(1002), "https://c/json": tracker(1003)})
    read = tables.READERS["debian"]

    def slow(*args):
        clock[0] += 60 * 25
        yield from read(*args)
    monkeypatch.setitem(tables.READERS, "debian", slow)
    results = _run(tmp_path, [a, b, c], minutes=45)
    assert ["error" in r for r in results] == [False, False, True] and "no time left" in results[2]["error"]
    assert [r["feed"] for r in _run(tmp_path, [a, b, c], minutes=45) if "error" not in r] == ["c", "a"]                # what waited goes first
    why: list[str] = []
    assert not list(fetch.many(["https://a/json"], why, until=clock[0] - 1)) and "more to read than this run has time for" in why[0]


@pytest.mark.parametrize("slowly", [{"example.com": 30}, {}])
def test_a_site_that_wants_fewer_requests_is_left_alone(tmp_path, web, slowly, monkeypatch):
    one_by_one(monkeypatch)
    monkeypatch.setattr(fetch, "SLOWLY", slowly)
    store, state, feed = Store(tmp_path / "t"), {"through": "2026-12-01T00:00:00Z"}, FEED
    files = {n: f"{FEED['base']}2026/cve-2026-100{n}.json" for n in range(1, 6)}
    web[FEED["base"] + "deletions.csv"] = ""
    web[FEED["base"] + "changes.csv"] = "".join(f'"2026/cve-2026-100{n}.json","2026-12-1{n}T00:00:00Z"\n' for n in files)
    docs = {url: json.loads(json.dumps(_red_hat()).replace("CVE-2026-1001", f"CVE-2026-100{n}")) for n, url in files.items()}
    web.update({**docs, files[3]: fetch.Busy("HTTP 429")})
    assert feeds.read_per_cve(feed, store, state, **QUIET) == {"changed": 2, "failed": 0, "left": 3}
    assert state["through"] == "2026-12-12T00:00:00Z" and not state["retry"]             # nothing after the refusal counts as read
    with pytest.raises(fetch.FetchError, match="example.com asked for fewer requests: 3 files wait"):      # nothing read: the feed keeps its old date
        feeds.read_per_cve(feed, store, state, **QUIET)
    web["asked"].clear()
    web.update(docs)
    assert feeds.read_per_cve(feed, store, state, **QUIET) == {"changed": 3, "failed": 0, "left": 0}
    assert not {files[1], files[2]} & set(web["asked"]) and len(list(store.entries(2026))) == 5


def test_a_refusal_ends_the_tries(monkeypatch):
    waits, answers = [], []

    def urlopen(req, timeout):
        answers.append(1)
        raise urllib.error.HTTPError(req.full_url, code, "Too Many Requests", {"Retry-After": after} if after else {}, None)
    monkeypatch.setattr(fetch, "urlopen", urlopen)
    monkeypatch.setattr(fetch.time, "sleep", waits.append)
    for code, after, tries, slept in ((429, "", 3, [1.5, 3.0, 4.5]), (429, "7", 3, [7, 7, 7]), (429, "3600", 1, []), (503, "3600", 1, [])):
        waits.clear(), answers.clear()
        with pytest.raises(fetch.Busy):
            fetch.get("https://a/1")
        assert len(answers) == tries and waits == slept
    code, after = 503, ""
    with pytest.raises(fetch.FetchError) as e:                                       # out of order, and nothing said about how often to ask
        fetch.get("https://a/1")
    assert not isinstance(e.value, fetch.Busy)


class _Answer:
    """An answer that comes in pieces, one a second on `clock`."""
    headers: dict = {}

    def __init__(self, pieces, clock, missing=0):
        self.pieces, self.clock, self.length = iter(pieces), clock, missing

    def read1(self, _):
        self.clock[0] += 1
        return next(self.pieces, b"")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass


def test_an_answer_that_trickles_in_is_given_up(monkeypatch):
    """A timeout bounds the wait for the next byte, not for the last one."""
    clock, asked = [0.0], []
    monkeypatch.setattr(fetch.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(fetch.time, "sleep", lambda _: None)
    monkeypatch.setattr(fetch, "urlopen", lambda req, timeout: asked.append(1) or next(answers))
    answers = iter([_Answer([b"ab", b"c"], clock)])
    assert fetch.get("https://a/1") == b"abc"
    answers = iter([_Answer(iter(lambda: b"x", None), clock)])
    with pytest.raises(fetch.NoAnswer, match="took too long"):
        fetch.get("https://a/1", timeout=10)
    assert len(asked) == 2 and clock[0] < 60
    answers = iter([_Answer([b"ab"], clock, missing=7), _Answer([b"abc"], clock)])   # cut off, then whole
    assert fetch.get("https://a/1") == b"abc"


@pytest.mark.parametrize("silence", [TimeoutError("timed out"), urllib.error.URLError(TimeoutError("timed out"))])
def test_a_server_that_says_nothing_is_asked_twice(monkeypatch, silence):
    asked = []

    def urlopen(req, timeout):
        asked.append(timeout)
        raise silence
    monkeypatch.setattr(fetch, "urlopen", urlopen)
    monkeypatch.setattr(fetch.time, "sleep", lambda _: None)
    with pytest.raises(fetch.NoAnswer):
        fetch.get("https://a/1", timeout=60, retries=5)
    assert asked == [60, 60]


def test_archives_are_read_whole(tmp_path):
    body = io.BytesIO()
    with tarfile.open(fileobj=body, mode="w:bz2") as t:
        for name, doc in (("2026/cve-2026-1001.json", _red_hat()), ("2026/readme.txt", "x")):
            data = json.dumps(doc).encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    path = tmp_path / "all.tar.bz2"
    path.write_bytes(body.getvalue())
    store = Store(tmp_path / "t")
    assert feeds._load_tar(path, "red_hat", store, **QUIET) == 1
    assert [c for c, _, _ in store.entries(2026)] == ["CVE-2026-1001"]


def test_feed_catalog():
    for feed in feeds.load_config(ROOT / "catalog" / "statement_feeds.yaml"):
        assert feed["kind"] in ("per-cve", "advisories", "snapshot", "tracked"), feed["id"]
        assert feed.get("terms") and feed["terms_url"].startswith("https://") and feed.get("covers"), feed["id"]
        if feed["kind"] != "advisories":
            assert feed["reader"] in {**feeds.DOC_READERS, **tables.READERS}, feed["id"]


def test_stored_statements_can_be_read():
    """The newest year of every stored feed: known statuses, products and documents that exist."""
    for folder in sorted((ROOT / "data" / "statements").iterdir()):
        store = Store(folder)
        year = store.year_files()[-1]
        for cve, _, groups in store.entries(year):
            assert cve.startswith(f"CVE-{year}-") and groups, (folder.name, cve)
            for status, products, _, *document in groups:
                assert status in readers.WORST and unpack(products)[-1] < len(store.products.rows), (folder.name, cve)
                assert bool(document) == bool(store.documents.rows) and (not document or document[0] < len(store.documents.rows)), (folder.name, cve)


def test_a_product_name_loses_cpe_escapes_and_a_supplier_said_twice():
    assert readers.plain_name(r"notepad\+\+") == "notepad++" and readers.plain_name(r"mistralai\/mistralai-gcp", "mistral") == "mistralai/mistralai-gcp"
    assert readers.plain_name("Axis Axis OS", "Axis") == "Axis OS" and readers.plain_name("cPanel cPanel/WHM", "cPanel") == "cPanel/WHM"
    assert readers.plain_name("Axis OS", "Axis") == "Axis OS" and readers.plain_name("SAP SAPUI5", "SAP") == "SAP SAPUI5"


def test_a_range_that_starts_and_ends_at_one_release_is_that_release():
    assert readers._versions(["vers:unknown/22.6r2|<=22.6r2", "vers:unknown/>=9.1|<=9.1"]) == "22.6r2, 9.1"
    assert readers._versions(["vers:unknown/>=7.5.0|<=7.5.0 up16 if03"]) == ">=7.5.0 <=7.5.0 up16 if03"      # a later update of the same release


# ---------------------------------------------------------------- feeds kept in a GitHub repository, and single files

def _write(path: Path, text) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text if isinstance(text, str) else json.dumps(text), encoding="utf-8")


def test_github_enterprise_release_notes_give_the_release_with_the_fix(tmp_path):
    notes = tmp_path / "data/release-notes/enterprise-server/3-22"
    _write(notes / "8.yml", yaml.safe_dump({"date": "2026-12-05", "sections": {"security_fixes": [
        "**HIGH**: the CodeQL CLI was updated ([CVE-2026-1001](https://x)).", "GitHub has mitigated CVE-2026-1002.",
        {"heading": "Dependencies", "notes": ["Handlebars CVE-2026-1003"]}], "known_issues": ["CVE-2026-1009 is still open"]}}))
    _write(notes / "0-rc1.yml", yaml.safe_dump({"sections": {"security_fixes": ["CVE-2026-1004"]}}))
    ((url, date, _, by_cve),) = tables.github_enterprise({"paths": ["data/release-notes/enterprise-server"]}, tmp_path)
    assert url.endswith("enterprise-server@3.22/admin/release-notes#3.22.8") and date == "2026-12-05"
    assert {c: next(iter(rows)) for c, rows in by_cve.items()} == {
        "CVE-2026-1001": ("f", "fixed in 3.22.8"), "CVE-2026-1002": ("f", "mitigated in 3.22.8"), "CVE-2026-1003": ("f", "fixed in 3.22.8")}


def test_github_enterprise_release_notes_can_say_something_else_than_fixed(tmp_path):
    notes = tmp_path / "data/release-notes/enterprise-server/3-22"
    release = lambda *items: yaml.safe_dump({"date": "2026-12-05", "sections": {"security_fixes": list(items)}})
    _write(notes / "4.yml", release("An attacker could do this. CVE-2026-1001 is fixed.", "To partially address CVE-2026-1002, the limit was lowered.",
                                    "The library was removed. GitHub Enterprise Server is not vulnerable to CVE-2026-1003."))
    _write(notes / "6.yml", release("The initial fix for CVE-2026-1001 was incomplete. This release fixes it.", "CVE-2026-1002 is fixed."))
    got = {url.rsplit("#", 1)[1]: {c: next(iter(rows)) for c, rows in by_cve.items()} for url, _, _, by_cve in
           tables.github_enterprise({"paths": ["data/release-notes/enterprise-server"]}, tmp_path)}
    assert got["3.22.6"] == {"CVE-2026-1001": ("f", "fixed in 3.22.6"), "CVE-2026-1002": ("f", "fixed in 3.22.6")}
    assert set(got["3.22.4"]) == {"CVE-2026-1003"} and got["3.22.4"]["CVE-2026-1003"][0] == "n"          # the fix that fell short, and the half fix, give way to the later release


def test_github_enterprise_release_that_githubs_cve_record_calls_affected_has_no_fix(tmp_path):
    """The notes of 3.19.7 name CVE-2026-9312, and the record has 3.19.0 to 3.19.7 affected and the fix in 3.19.8. For
    CVE-2026-3854 the notes of 3.19.3 were early, and those of 3.19.4 say it again. CVE-2026-1003 is in a library."""
    notes = tmp_path / "data/release-notes/enterprise-server/3-19"
    fixes = {"3": ["CVE-2026-3854"], "4": ["CVE-2026-3854"], "7": ["CVE-2026-9312", "CVE-2026-1003", "CVE-2026-1004"]}
    for patch, cves in fixes.items():
        _write(notes / f"{patch}.yml", yaml.safe_dump({"sections": {"security_fixes": [f"**HIGH**: a flaw ({c})." for c in cves]}}))
    ranges = lambda product, *vs: {"containers": {"cna": {"affected": [{"product": product, "versions": [{"status": "affected", "versionType": "semver", **v} for v in vs]}]}}}
    up_to = lambda line, last, fix: {"version": f"{line}.0", "lessThanOrEqual": f"{line}.{last}", "changes": [{"at": f"{line}.{fix}", "status": "unaffected"}]}
    for cve, record in {"CVE-2026-9312": ranges("Enterprise Server", up_to("3.18", 10, 11), up_to("3.19", 7, 8)), "CVE-2026-3854": ranges("Enterprise Server", up_to("3.19", 3, 4)),
                        "CVE-2026-1003": ranges("handlebars", {"version": "0", "lessThan": "4.7.9"})}.items():
        _write(tmp_path / f"records/{cve}.json", record)
    got = {url.rsplit("#", 1)[1]: {c: next(iter(rows)) for c, rows in by_cve.items()} for url, _, _, by_cve in
           tables.github_enterprise({"paths": ["data/release-notes/enterprise-server"]}, tmp_path)}
    assert got == {"3.19.4": {"CVE-2026-3854": ("f", "fixed in 3.19.4")},
                   "3.19.7": {"CVE-2026-9312": ("f", "fixed in 3.19.8; 3.19.7, whose notes name it, is still affected"), "CVE-2026-1003": ("f", "fixed in 3.19.7"),
                              "CVE-2026-1004": ("f", "fixed in 3.19.7")}}


def test_github_enterprise_without_the_cve_list_keeps_what_it_had(tmp_path, monkeypatch):
    def answers(code):
        def get_json(url, **k):
            error = fetch.FetchError(url)
            error.code = code
            raise error
        return get_json
    monkeypatch.setattr(fetch, "get_json", answers(404))
    assert tables._cve_records(["CVE-2026-1001"], None) == {}          # no record yet
    monkeypatch.setattr(fetch, "get_json", answers(500))
    with pytest.raises(fetch.FetchError):
        tables._cve_records(["CVE-2026-1001"], None)


def test_istio_takes_the_fixed_releases_from_the_text_or_the_announcements(tmp_path):
    head = "---\ntitle: {0}\ncves: [CVE-2026-1001]\nreleases: [\"All releases prior to 1.29.0\", \"1.30.0 to 1.30.3\", \"1.29.0 to 1.29.6\"]\npublishdate: 2026-08-27\n---\n"
    folders = ["security", "releases"]
    _write(tmp_path / "security/istio-security-2026-001/index.md", head.format("A") + "\n## Mitigation\n\n- For 1.30 users: upgrade to **1.30.4** or later.\n- For 1.29 users: upgrade to 1.29.7.\n\n## Credit\nupgrade to 9.9.9\n")
    _write(tmp_path / "security/istio-security-2026-002/index.md", head.format("B") + "\n## CVE\n")
    _write(tmp_path / "security/istio-security-2026-003/index.md", head.format("C"))
    for release in ("1.30.4", "1.30.5", "1.29.6"):                                  # 1.29.6 is listed as affected
        _write(tmp_path / f"releases/{release[:4]}.x/announcing-{release}/index.md", "See [ISTIO-SECURITY-2026-002](/news/security/istio-security-2026-002).")
    got = {title: next(iter(by_cve["CVE-2026-1001"])) for _, _, title, by_cve in tables.istio({"paths": folders}, tmp_path)}
    affected = "affected All releases prior to 1.29.0, 1.30.0 to 1.30.3, 1.29.0 to 1.29.6"
    assert got == {"A": ("f", f"fixed in 1.30.4, 1.29.7; {affected}"), "B": ("f", f"fixed in 1.30.4; {affected}"), "C": ("a", affected)}


def test_istio_release_that_names_the_cve_as_fixed_is_not_affected(tmp_path):
    """ISTIO-SECURITY-2026-005 gives the affected releases as "1.30.1 to 1.30.2", and 1.30.2 is the one with the fixes."""
    _write(tmp_path / "security/istio-security-2026-005/index.md",
           "---\ntitle: A\ncves: [CVE-2026-1001, CVE-2026-1002]\nreleases: [\"1.30.1 to 1.30.2\", \"1.29.4 to 1.29.5\", \"All releases prior to 1.29.0\"]\npublishdate: 2026-06-24\n---\n\n## CVE\n")
    for release, cves in (("1.30.2", ("1001", "1002")), ("1.29.5", ("1001",))):
        _write(tmp_path / f"releases/{release[:4]}.x/announcing-{release}/index.md", "See [ISTIO-SECURITY-2026-005](/x/istio-security-2026-005).\n" + "\n".join(f"- CVE-2026-{c}: Fixed a crash." for c in cves))
    ((_, _, _, by_cve),) = tables.istio({"paths": ["security", "releases"]}, tmp_path)
    assert [next(iter(rows)) for rows in by_cve.values()] == [
        ("f", "fixed in 1.30.2, 1.29.5; affected 1.30.1 to before 1.30.2, 1.29.4 to before 1.29.5, All releases prior to 1.29.0"),
        ("f", "fixed in 1.30.2; affected 1.30.1 to before 1.30.2, 1.29.4 to 1.29.5, All releases prior to 1.29.0")]


def test_istio_bulletin_whose_front_matter_is_not_its_own(tmp_path):
    """ISTIO-SECURITY-2025-002 still has the CVEs of -001 there. 2026-011 lists none and completes the fix of a CVE in -010."""
    bulletin = "---\ntitle: {}\ncves: [{}]\nreleases: [\"1.30.0 to 1.30.{}\"]\npublishdate: 2026-08-27\n---\n\n{}\n\n## Mitigation\n\n- Upgrade to 1.30.{}.\n"
    for n, (listed, text) in enumerate((("CVE-2026-1001", "- __[CVE-2026-1001](https://x)__: a crash"), ("CVE-2026-1001", "- __[CVE-2026-1002](https://x)__: a leak\n- __[CVE-2026-1003](https://x)__: a bypass"),
                                        ("CVE-2026-1004", "Envoy has the same flaw, CVE-2026-1005."), ("", "- A gap in CVE-2026-1003: this release completes the fix.\n- It is not like CVE-2026-1006."))):
        _write(tmp_path / f"security/istio-security-2026-00{n}/index.md", bulletin.format("ABCD"[n], listed, n, text, n + 1))
    (tmp_path / "releases").mkdir()
    got = {title: {cve[-4:]: next(iter(rows))[1].partition(";")[0] for cve, rows in by_cve.items()} for _, _, title, by_cve in tables.istio({"paths": ["security", "releases"]}, tmp_path)}
    assert got == {"A": {"1001": "fixed in 1.30.1"}, "B": {"1002": "fixed in 1.30.2"}, "C": {"1004": "fixed in 1.30.3"}, "D": {"1003": "fixed in 1.30.4"}}


def test_istio_doubts_that_some_of_envoys_flaws_reach_it(tmp_path):
    _write(tmp_path / "security/istio-security-2022-003/index.md",
           "---\ntitle: A\ncves: [CVE-2026-1001, CVE-2026-1002]\nreleases: [\"1.29.0 to 1.29.6\"]\npublishdate: 2026-08-27\n---\n\n## CVE\n\nCVE-2026-1001 is ours.\n\n"
           "It is not believed that Istio is vulnerable to these CVEs in Envoy:\n\n- CVE-2026-1002\n\n## Am I impacted?\n\n## Mitigation\n\n- Upgrade to 1.29.7.\n")
    (tmp_path / "releases").mkdir()
    ((_, _, _, by_cve),) = tables.istio({"paths": ["security", "releases"]}, tmp_path)
    assert {c: next(iter(rows))[0] for c, rows in by_cve.items()} == {"CVE-2026-1001": "f", "CVE-2026-1002": "n"}


def test_solr_openvex_keeps_the_reason_and_names_a_fix_only_when_the_file_does(tmp_path):
    purl = {"@id": "pkg:maven/xerces/xercesImpl@2.12.0"}
    _write(tmp_path / "solr.json", {"statements": [
        {"vulnerability": {"name": "CVE-2026-1001"}, "products": [purl], "status": "not_affected", "impact_statement": "Only used in tests."},
        {"vulnerability": {"name": "CVE-2026-1002"}, "products": [purl], "status": "affected", "status_notes": "Affected Apache Solr versions: 7.3.0-9.10.1,10.0.0.",
         "action_statement": "Solr **9.11** upgrades to the patched library and Solr **10.1** upgrades to 2.5.9."},
        {"vulnerability": {"name": "CVE-2026-1003"}, "products": [purl], "status": "affected", "status_notes": "Affected Apache Solr versions: 6.5-8.11.2.", "action_statement": "A bad flaw."}]})
    ((_, _, _, by_cve),) = tables.solr({"base": ""}, tmp_path / "solr.json")
    assert [next(iter(by_cve[f"CVE-2026-100{n}"])) for n in (1, 2, 3)] == [
        ("n", "xercesImpl: Only used in tests."), ("f", "fixed in 9.11, 10.1; affected 7.3.0-9.10.1,10.0.0"), ("a", "affected 6.5-8.11.2")]


def test_docker_leaves_out_what_only_repeats_debians_triage(tmp_path):
    def said(cve, status, note="", justification=""):
        return {"vulnerability": {"name": cve}, "status": status, "status_notes": note, "justification": justification,
                "products": [{"@id": "pkg:docker/dhi/redis", "subcomponents": [{"@id": "pkg:deb/debian/libssl3@3.5.4?arch=amd64"}, {"@id": "pkg:deb/debian/openssl@3.5.4"}]}]}
    _write(tmp_path / "pkg/oci/dhi.io/redis/dhi-redis.vex.json", {"statements": [
        said("CVE-2026-1001", "not_affected", "Marked no-dsa by Debian Security Team; see https://security-tracker.debian.org/tracker/CVE-2026-1001", "vulnerable_code_cannot_be_controlled_by_adversary"),
        said("CVE-2026-1002", "not_affected", "Upstream fix backported from https://github.com/x/y/commit/1 onto Debian openssl", "inline_mitigations_already_exist"),
        said("CVE-2026-1003", "not_affected", "", "component_not_present"), said("CVE-2026-1004", "under_investigation", "Waiting for upstream fix")]})
    ((url, _, _, by_cve),) = tables.docker_hardened({"paths": ["x"]}, tmp_path)
    assert not url and {c: next(iter(r)) for c, r in by_cve.items()} == {
        "CVE-2026-1002": ("n", "libssl3: Upstream fix backported onto Debian openssl"), "CVE-2026-1003": ("x", "libssl3"), "CVE-2026-1004": ("i", "libssl3: Waiting for upstream fix")}
    assert by_cve["CVE-2026-1002"][("n", "libssl3: Upstream fix backported onto Debian openssl")] == {("Docker", "Docker Hardened Image: redis")}
    assert tables._purl_name("pkg:golang/github.com/go-jose/go-jose/v3@v3.0.5") == "go-jose"


def test_docker_variants_with_only_a_waved_off_flaw_make_the_answer_partial(tmp_path):
    def said(package, note):
        return {"vulnerability": {"name": "CVE-2026-1001"}, "status": "not_affected", "status_notes": note, "products": [{"@id": "pkg:docker/dhi/redis", "subcomponents": [{"@id": package}]}]}
    waved = "Marked no-dsa by Debian Security Team"
    for image, statements in {"redis": [said("pkg:deb/debian/zlib1g@1.3", "The code is not reachable."), said("pkg:deb/debian/zlib1g@1.2", waved)],
                              "nginx": [said("pkg:deb/debian/zlib1g@1.3", "The code is not reachable."), said("pkg:deb/debian/zlib1g@1.3", waved)]}.items():
        _write(tmp_path / f"pkg/oci/dhi.io/{image}/x.vex.json", {"statements": statements})
    _write(tmp_path / "pkg/oci/dhi.io/python/x.vex.json", {"statements": [{**said("pkg:dhi/python@3.9.23", note), "vulnerability": {"name": cve}} for cve, note in
                                                                          (("CVE-2025-4517", "accepted risk"), ("CVE-2025-49714", "Awaiting complete CVSS data for vulnerability."))]})
    ((_, _, _, by_cve),) = tables.docker_hardened({"paths": ["x"]}, tmp_path)
    detail = "zlib1g: The code is not reachable"
    assert set(by_cve) == {"CVE-2026-1001"}
    assert by_cve["CVE-2026-1001"] == {("p", detail): {("Docker", "Docker Hardened Image: redis")}, ("n", detail): {("Docker", "Docker Hardened Image: nginx")}}


def test_connext_vex_files_name_the_product_of_each_file(tmp_path):
    _write(tmp_path / "Pro.json", {"metadata": {"properties": [{"name": "last_updated", "value": "2026-12-11T12:39:26Z"}]}, "vulnerabilities": [
        {"id": "CVE-2026-1001", "analysis": {"state": "not_affected", "justification": "code_not_reachable"}},
        {"id": "CVE-2026-1002", "analysis": {"state": "exploitable", "detail": "Admin Console is affected."}}, {"id": "GHSA-x", "analysis": {"state": "exploitable"}},
        {"id": "CVE-2026-1003", "analysis": {"state": "exploitable"}, "recommendation": "Update to a Connext Professional release that does not include the vulnerable version of this third-party software."},
        {"id": "CVE-2026-1004", "analysis": {"state": "exploitable"}, "recommendation": "Enforce least-privilege principles on systems running Connext."}]})
    ((url, date, _, by_cve),) = tables.connext({"base": "https://x/vulnerabilities/_static/{part}.vex.json", "parts": {"Pro": "Connext Professional"}}, tmp_path)
    assert (url, date) == ("https://x/vulnerabilities/index.html#pro", "2026-12-11")
    assert {cve: list(rows) for cve, rows in by_cve.items()} == {
        "CVE-2026-1001": [("n", "code not reachable")], "CVE-2026-1002": [("a", "Admin Console is affected.")],
        "CVE-2026-1003": [("l", "")],                                                      # an update, but it doesn't say which
        "CVE-2026-1004": [("w", "")]}
    assert {p for rows in by_cve.values() for products in rows.values() for p in products} == {("RTI", "Connext Professional")}


def test_a_feed_that_drops_old_entries_keeps_its_stored_documents(tmp_path, monkeypatch):
    docs = [[("https://x/#1", "2026-01-01", "3.21.1", {"CVE-2026-1001": {("f", "fixed in 3.21.1"): {("GitHub", "Server")}}})],
            [("https://x/#2", "2026-12-01", "3.22.1", {"CVE-2026-1001": {("f", "fixed in 3.22.1"): {("GitHub", "Server")}}})]]
    monkeypatch.setitem(tables.READERS, "github_enterprise", lambda feed, local: iter(docs.pop(0)))
    store, feed = Store(tmp_path), {"id": "github", "name": "GitHub", "reader": "github_enterprise", "keep": True}
    for _ in range(2):
        feeds.read_snapshot(feed, store, {}, **QUIET)
    ((_, date, groups),) = store.entries(2026)
    assert date == "2026-12-01" and [g[2] for g in groups] == ["fixed in 3.21.1", "fixed in 3.22.1"]
