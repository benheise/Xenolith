"""Who uses a CVE and which rules name it: the readers of catalog/signal_sources.yaml's indexes, and what a failed read leaves."""

import io
import json
import re
import tarfile
from pathlib import Path

import pytest

from xenolith import fetch, signals

ROOT = Path(__file__).resolve().parent.parent
SOURCES = ROOT / "catalog" / "signal_sources.yaml"


def test_attack_ties_groups_to_cves_with_the_report():
    def item(kind, number, name, **more):
        return {"id": f"{kind}--{number}", "type": kind, "name": name, "external_references": [{"source_name": "mitre-attack", "external_id": number}], **more}

    def uses(n, who, text, url="https://example.com/report", **more):
        return {"id": f"relationship--{n}", "type": "relationship", "relationship_type": "uses", "source_ref": who, "target_ref": "attack-pattern--T1190",
                "description": text, "external_references": [{"source_name": "r", "url": url}] if url else [], **more}
    body = json.dumps({"objects": [
        item("intrusion-set", "G0096", "APT41"), item("campaign", "C0017", "C0017"), item("intrusion-set", "G9999", "Merged", revoked=True),
        item("attack-pattern", "T1190", "Exploit Public-Facing Application"),
        uses(1, "intrusion-set--G0096", "APT41 exploited CVE-2021-44228 and CVE-2021-44207."), uses(2, "campaign--C0017", "Used CVE-2021-44207.", url=""),
        uses(3, "intrusion-set--G9999", "Used CVE-2020-0001."), uses(4, "intrusion-set--G0096", "Used CVE-2020-0002.", revoked=True)]}).encode()
    assert sorted(signals.attack(body, {})) == [
        ("CVE-2021-44207", "actor", "C0017", "C0017 (campaign)", "https://attack.mitre.org/campaigns/C0017/"),
        ("CVE-2021-44207", "actor", "G0096", "APT41 (group)", "https://example.com/report"),
        ("CVE-2021-44228", "actor", "G0096", "APT41 (group)", "https://example.com/report")]


def test_kev_attack_mappings():
    body = json.dumps({"mapping_objects": [
        {"capability_id": "CVE-2024-3400", "mapping_type": "exploitation_technique", "attack_object_id": "T1190", "attack_object_name": "Exploit Public-Facing Application"},
        {"capability_id": "CVE-2024-3400", "mapping_type": "primary_impact", "attack_object_id": "T1059.004", "attack_object_name": "Unix Shell"},
        {"capability_id": "CVE-2020-1", "mapping_type": "uncategorized", "attack_object_id": None}]}).encode()
    assert list(signals.kev_attack(body, {})) == [
        ("CVE-2024-3400", "technique", "T1190", "Exploit Public-Facing Application", "https://attack.mitre.org/techniques/T1190/"),
        ("CVE-2024-3400", "impact", "T1059.004", "Unix Shell", "https://attack.mitre.org/techniques/T1059/004/")]


def test_ransomware_tables(tmp_path):
    (tmp_path / "Vulnerabilities").mkdir()
    (tmp_path / "Vulnerabilities" / "Edge.md").write_text(
        "| Product | CVE | Groups | Reports |\n| --- | --- | --- | --- |\n"
        "| FortiOS | CVE-2024-55591 | **Mora_001**, [SuperBlack](https://example.com/s) | [Forescout](https://example.com/f) |\n"
        "| No report | CVE-2020-1001 | Someone | javascript:alert(1) |\nNot a table CVE-2020-2\n"
        "| VPN | CVE-2021-1001 | Scattered Spider*, *Prophet Spider, DarkBit+ | [A](https://example.com/a), [B](https://example.com/b) |\n")
    table = "https://github.com/a/b/blob/HEAD/Vulnerabilities/Edge.md"
    assert list(signals.ransomware(tmp_path, {"repo": "a/b"})) == [
        ("CVE-2024-55591", "ransomware", "", "Mora_001", "https://example.com/f"), ("CVE-2024-55591", "ransomware", "", "SuperBlack", "https://example.com/f"),
        ("CVE-2020-1001", "ransomware", "", "Someone", table),
        # Two reports for three names: the table doesn't say which report is about whom. The marks say who is no ransomware group.
        ("CVE-2021-1001", "ransomware", "", "Scattered Spider (ransomware affiliate)", table), ("CVE-2021-1001", "ransomware", "", "Prophet Spider (access broker)", table),
        ("CVE-2021-1001", "ransomware", "", "DarkBit (suspected state actor)", table)]
    (tmp_path / "Vulnerabilities" / "Edge.md").write_text("| ColdFusion | CVE-2009-3960 | Ghost, Cring | [CISA](https://example.com/aa25-050a) |\n")
    assert set(signals.ransomware(tmp_path, {"repo": "a/b"})) == {("CVE-2009-3960", "ransomware", "", "Ghost (Cring)", "https://example.com/aa25-050a")}      # one group


def test_suricata_counts_rules_and_leaves_the_gpl_ones_out():
    rules = "\n".join([
        'alert http any any -> any any (msg:"ET EXPLOIT A (CVE-2024-3400)"; reference:cve,2024-3400; sid:2052042; rev:1;)',
        '#alert http any any -> any any (msg:"ET EXPLOIT B"; reference:cve,2024-3400; sid:2052043; rev:1;)',
        'alert tcp any any -> any any (msg:"GPL old one"; reference:cve,2001-0010; sid:2100314; rev:1;)',
        'alert tcp any any -> any any (msg:"from Snort"; reference:cve,1999-0001; sid:314; rev:1;)',
        "# a comment about CVE-2020-9999 with sid:2000001"])
    body = io.BytesIO()
    with tarfile.open(fileobj=body, mode="w:gz") as t:
        info = tarfile.TarInfo("rules/emerging-exploit.rules")
        info.size = len(rules)
        t.addfile(info, io.BytesIO(rules.encode()))
    rows = {r[0]: r for r in signals.suricata(body.getvalue(), {"page": "https://rules.example/"})}
    assert rows["CVE-2024-3400"] == ("CVE-2024-3400", "network", "2052042 2052043", "2 rules, 1 on by default", "https://rules.example/")
    assert set(rows) == {"CVE-2024-3400"}                          # sid 2100314 is Snort's rule 314, renumbered


def test_sigma_and_splunk_rules(tmp_path):
    (tmp_path / "a.yml").write_text("title: Spring4Shell\nid: 1-2\ntags: [attack.t1190, cve.2022-22965]\ndetection: {selection: secret}\n")
    (tmp_path / "b.yml").write_text("title: Old tag\nid: 3-4\ntags: [cve.2020.0688]\n")
    (tmp_path / "broken.yml").write_text("title: [cve-2020-1\n")
    (tmp_path / "c_cve_2021_1.yml").write_text("id: 5-6\ntags: [cve.2021.0001]\n")
    sigma = list(signals.sigma(tmp_path, {"repo": "SigmaHQ/sigma"}))
    assert sigma == [("CVE-2022-22965", "log", "1-2", "Spring4Shell", "https://github.com/SigmaHQ/sigma/blob/HEAD/a.yml"),
                     ("CVE-2020-0688", "log", "3-4", "Old tag", "https://github.com/SigmaHQ/sigma/blob/HEAD/b.yml"),
                     ("CVE-2021-0001", "log", "5-6", "c_cve_2021_1.yml", "https://github.com/SigmaHQ/sigma/blob/HEAD/c_cve_2021_1.yml")]        # it has no title
    assert "secret" not in json.dumps(sigma)                       # no rule's text is kept
    for f in tmp_path.glob("*.yml"):
        f.unlink()
    (tmp_path / "s.yml").write_text("name: Log4Shell in web logs\nid: 9\nstatus: production\ndata_source: [Nginx Access]\nsearch: '`nginx` secret'\ntags: {cve: [CVE-2021-44228]}\n")
    (tmp_path / "gone.yml").write_text("name: Gone\nid: 8\nstatus: deprecated\ntags: {cve: [CVE-2021-44228]}\n")
    splunk = list(signals.splunk(tmp_path, {"repo": "splunk/security_content"}))
    assert splunk == [("CVE-2021-44228", "log", "9", "Log4Shell in web logs (Nginx Access)", "https://github.com/splunk/security_content/blob/HEAD/s.yml")]


def test_crowdsec_and_file_names():
    body = json.dumps({"appsec-rules": {"crowdsecurity/vpatch-CVE-2024-3400": {"description": "PAN-OS (CVE-2024-3400)", "labels": {"classification": ["cve.CVE-2024-3400"]}}},
                       "scenarios": {"crowdsecurity/ssh-bf": {"description": "ssh bruteforce", "labels": {}}}}).encode()
    assert list(signals.crowdsec(body, {})) == [("CVE-2024-3400", "waf", "vpatch-CVE-2024-3400", "PAN-OS (CVE-2024-3400)",
                                                "https://hub.crowdsec.net/author/crowdsecurity/appsec-rules/vpatch-CVE-2024-3400")]
    listed = ["yara/expl_cve_2021_44228.yar", "README_cve_2020_1.md", "a/Workbooks/CVE-2020-2.json", "x/none.yar"]
    assert list(signals.rule_names(listed, {"kind": "file", "repo": "a/b"})) == [
        ("CVE-2021-44228", "file", "", "expl_cve_2021_44228.yar", "https://github.com/a/b/blob/HEAD/yara/expl_cve_2021_44228.yar")]


def _config(tmp_path: Path) -> Path:
    path = tmp_path / "sources.yaml"
    path.write_text("sources:\n" + "".join(
        f"  - {{id: {n}, name: {n}, reader: kev_attack, url: https://example.com/{n}, days: 7, terms: T, terms_url: https://example.com/t, covers: c}}\n" for n in ("one", "two")))
    return path


def _mappings(count: int) -> bytes:
    return json.dumps({"mapping_objects": [{"capability_id": f"CVE-2024-{1000 + n}", "mapping_type": "primary_impact", "attack_object_id": "T1", "attack_object_name": "tab\tand\nline"}
                                           for n in range(count)]}).encode()


def test_a_source_that_fails_or_shrinks_keeps_its_rows(tmp_path, monkeypatch):
    config, bodies = _config(tmp_path), {"one": _mappings(10), "two": _mappings(4)}

    def get(url, **_):
        body = bodies[url.rsplit("/", 1)[1]]
        if isinstance(body, Exception):
            raise body
        return body
    monkeypatch.setattr(fetch, "get", get)
    log: list[str] = []
    assert signals.refresh(config, tmp_path, "2026-12-01", log=log.append) == ({"one": 10, "two": 4}, [])
    assert len(signals.load(config, tmp_path)) == 10
    assert signals.load(config, tmp_path)["CVE-2024-1000"][0][3] == "tab and line"
    assert signals.refresh(config, tmp_path, "2026-12-05", log=log.append) == ({}, [])               # not due yet
    bodies.update(one=_mappings(2), two=fetch.FetchError("two: HTTP 503"))
    assert signals.refresh(config, tmp_path, "2026-12-09", log=log.append) == ({}, ["one", "two"])
    assert len(signals.load(config, tmp_path)) == 10 and sum("kept" in line for line in log) == 2
    assert signals.load_state(tmp_path)["one"]["read"] == "2026-12-01"                              # tried again tomorrow


def test_a_source_that_makes_no_sense_stops_only_itself(tmp_path, monkeypatch):
    config = _config(tmp_path)
    monkeypatch.setattr(fetch, "get", lambda url, **_: b'{"mapping_objects": [null]}' if url.endswith("one") else _mappings(4))
    log: list[str] = []
    assert signals.refresh(config, tmp_path, "2026-12-01", log=log.append) == ({"two": 4}, ["one"])
    assert set(signals.load_state(tmp_path)) == {"two"} and "one not read" in log[0]


def test_a_source_without_terms_is_refused(tmp_path):
    path = _config(tmp_path)
    path.write_text(path.read_text().replace("terms: T, ", "", 1))
    with pytest.raises(ValueError, match="terms"):
        signals.load_config(path)


def test_stored_signals_match_their_catalog():
    sources = {s["id"] for s in signals.load_config(SOURCES)}
    assert {p.stem for p in (ROOT / "data" / "signals").glob("*.tsv")} <= sources
    held = signals.load(SOURCES, ROOT / "data")
    assert any(r[1] == "ransomware" for r in held["CVE-2021-44228"])
    for cve, rows in held.items():
        assert re.fullmatch(r"CVE-\d{4}-\d{4,}", cve)
        for _, kind, _, title, url in rows:
            assert kind in signals.KINDS and title and (not url or url.startswith(("https://", "http://"))), (cve, title, url)
    (attack,) = [s for s in signals.published(SOURCES, ROOT / "data") if s["id"] == "attack"]
    assert "The MITRE Corporation" in attack["attribution"]        # ATT&CK's terms ask for this line


def test_the_command_fails_when_no_source_could_be_read(tmp_path, monkeypatch, capsys):
    from xenolith import __main__ as cli
    monkeypatch.setattr(cli, "SIGNAL_SOURCES", _config(tmp_path))
    monkeypatch.setattr(cli, "DATA", tmp_path)
    answers = {"one": fetch.FetchError("HTTP 503"), "two": fetch.FetchError("HTTP 503")}

    def get(url, **_):
        body = answers[url.rsplit("/", 1)[1]]
        if isinstance(body, Exception):
            raise body
        return body
    monkeypatch.setattr(fetch, "get", get)
    assert cli.main(["signals"]) == 1
    answers["two"] = _mappings(4)
    assert cli.main(["signals"]) == 0 and "1 read now" in capsys.readouterr().out
    assert cli.main(["signals"]) == 1                                                               # "one" is still due and still fails
