"""The watchlist's rules as a program (xenolith/triage.py)."""

from __future__ import annotations

import csv
import io
import json
import zipfile
from pathlib import Path

import pytest
import yaml

from xenolith import catalog, fetch, triage

ROOT = Path(__file__).resolve().parents[1]
TODAY = "2026-12-31"
OPEN = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
LOGIN = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
LOCAL = "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def record(cve="CVE-2026-1001", vendor="Acme", product="Gate", score=9.8, vector=OPEN, published="2026-12-20", ssvc="", tags=(), title="", text="", versions=()):
    cna = {"providerMetadata": {"shortName": "acme"}, "title": title, "descriptions": [{"lang": "en", "value": text}],
           "affected": [{"vendor": vendor, "product": product, "versions": list(versions) or [{"version": "1", "status": "affected"}]}],
           "references": [{"url": "https://acme.example/a", "tags": list(tags)}]}
    if score is not None:
        cna["metrics"] = [{"cvssV3_1": {"baseScore": score, "vectorString": vector, "baseSeverity": "HIGH"}}]
    words = dict(zip(("Exploitation", "Automatable", "Technical Impact"), ({"n": "none", "p": "poc", "a": "active"}.get(ssvc[:1]), "yes", "total")))
    adp = [{"providerMetadata": {"shortName": "CISA-ADP"}, "metrics": [{"other": {"type": "ssvc", "content": {"options": [{k: v} for k, v in words.items()]}}}]}] if ssvc else []
    return {"cveMetadata": {"cveId": cve, "state": "PUBLISHED", "datePublished": published + "T00:00:00Z", "assignerShortName": "acme"},
            "containers": {"cna": cna, "adp": adp}}


def answer(kind=None, scope=None, entry=None, stated=None, noted=False, quiet=False, **kw):
    f = triage.facts(record(**kw))
    return triage.decide(f, kind, scope, *triage.evidence(f, entry or {}, stated, noted), TODAY, quiet)[0]


@pytest.mark.parametrize("want, how", [
    # An attack that CISA, VulnCheck or a statement confirms: 7.0 is enough, whatever the vector.
    ("list", dict(kind="product", score=7.8, vector=LOCAL, entry={"k": {}})),
    ("list", dict(kind="server", score=8.8, vector=LOGIN, entry={"vc": {}})),
    ("list", dict(kind="shared", score=7.0, vector=LOGIN, ssvc="a")),
    ("list", dict(kind="server", stated={"CVE-2026-1001": "exploited"})),
    ("below", dict(kind="product", score=6.9, entry={"k": {}})),
    ("scope", dict(entry={"k": {}})),
    # The EU's list alone, or a note of VulnCheck's, is a reason to read and no more.
    ("read", dict(kind="server", entry={"eu": {}})),
    ("read", dict(kind="product", score=7.5, vector=LOGIN, noted=True)),
    ("scope", dict(noted=True)),
    ("list", dict(kind="engine", score=9.8, noted=True)),                   # a lead takes nothing away from a rule that is met
    ("list", dict(kind="shared", score=7.5, ssvc="p", entry={"eu": {}})),
    ("read", dict(kind="product", score=9.8, text="Allows calling protected methods, as exploited in the wild in May 2025.")),
    ("wait", dict(kind="product", score=9.8, text="There is no evidence that it was exploited in the wild.")),
    # Exploit code: enough for a shared component or an engine that is reached over the network, not for a server.
    ("list", dict(kind="shared", score=7.5, tags=["exploit"])),
    ("wait", dict(kind="shared", score=7.8, vector=LOCAL, tags=["exploit"])),
    ("wait", dict(kind="shared")),
    ("list", dict(kind="engine", score=7.5, vector=LOGIN, ssvc="p")),
    ("wait", dict(kind="server", ssvc="p", entry={"u": "x"})),
    # Critical, no login, no user action: an engine at once, a product with exploit code.
    ("list", dict(kind="engine", score=9.0)),
    ("wait", dict(kind="engine", score=9.9, vector=LOGIN)),
    ("wait", dict(kind="engine", score=9.6, vector=OPEN.replace("UI:N", "UI:R"))),
    ("wait", dict(kind="product")),
    ("list", dict(kind="product", entry={"u": "x"})),
    ("wait", dict(kind="product", score=8.8, entry={"u": "x"})),
    # Products off the watchlist.
    ("below", dict()),
    ("scope", dict(entry={"u": "x"})),
    ("below", dict(score=8.8, ssvc="p")),
    ("scope", dict(ssvc="p")),                                              # critical and open with code: asked, in the backlog
    ("below", dict(ssvc="p", published="2026-10-01")),
    ("scope", dict(scope="minor", entry={"vc": {}})),
    ("out", dict(scope="minor", entry={"eu": {}})),
    ("wait", dict(scope="server", entry={"u": "x"})),
    ("list", dict(scope="server", entry={"vc": {}})),
    ("out", dict(scope="minor", entry={"u": "x"})),
    ("scope", dict(scope="minor", entry={"k": {}})),
    ("out", dict(scope="out", entry={"k": {}})),
    # An attack is never lost for want of a score.
    ("score", dict(score=None, entry={"k": {}})),
    ("score", dict(score=None, noted=True)),
    ("score", dict(kind="shared", score=None, quiet=True, entry={"k": {}}, published="2020-01-01")),
    # The vendor's own exploit-maturity mark is exploit code.
    ("list", dict(kind="engine", score=7.5, vector=LOGIN + "/E:P/RL:O/RC:C")),
    ("wait", dict(kind="engine", score=7.5, vector=LOGIN + "/E:U/RL:O/RC:C")),
    ("wait", dict(kind="engine", score=7.5, vector=LOGIN + "/E:X")),
    # No score, and the components whose flaws come by the dozen.
    ("score", dict(kind="shared", score=None)),
    ("below", dict(kind="shared", score=None, published="2025-01-01")),
    ("below", dict(score=None)),
    ("below", dict(kind="product", score=None, quiet=True)),
    ("wait", dict(kind="shared", tags=["exploit"], quiet=True)),
    ("list", dict(kind="shared", entry={"k": {}}, quiet=True)),
])
def test_the_rules(want, how):
    assert answer(**how) == want


def test_every_component_has_a_kind_and_every_judged_product_a_reason():
    comps = {c["id"] for c in yaml.safe_load((ROOT / "catalog" / "components.yaml").read_text(encoding="utf-8"))["components"]}
    cfg = yaml.safe_load((ROOT / "catalog" / "scope.yaml").read_text(encoding="utf-8"))
    assert triage.validate(cfg, comps) == []


def test_a_bad_scope_file_is_told_apart():
    cfg = {"names": {"gone2": ["A / B"], "a": ["AB"]}, "components": {"shared": ["a", "gone"], "server": ["a"], "odd": []},
           "products": [{"is": "maybe", "names": ["Acme Gate"]}, {"is": "out", "why": "x", "decided": "2026-12-31", "names": ["n/a / n/a", "Acme / Gate", "ACME / gate"]}]}
    said = " ".join(triage.validate(cfg, {"a", "b"}))
    for part in ("unknown kind odd", "a is under shared and server", "gone is not in", "b has no kind", "must be server, minor or out", "needs `why`", "must read", "names: gone2 has no kind", "names: 'AB' must read", "names no product", "is there twice"):
        assert part in said


@pytest.fixture(scope="module")
def finder():
    return triage.Finder([c for c in catalog.load().components.values() if not c.fill], ROOT / "data",
                         triage.Scope.load(ROOT / "catalog" / "scope.yaml").names)


@pytest.mark.parametrize("want, kw", [
    ("fortimail", dict(vendor="Fortinet", product="FortiMail")),
    ("nginx-ui", dict(vendor="0xJacky", product="nginx-ui")),
    ("f5-tmm", dict(vendor="F5", product="BIG-IP")),
    (None, dict(vendor="Unknown", product="A2Reviews", title="A2Reviews < 1.3.0 - Unauthenticated Access")),            # not Fanvil's "A2*"
    ("struts2", dict(vendor="Apache Software Foundation", product="Apache Struts")),
    ("tomcat", dict(vendor="Apache Software Foundation", product="Apache Tomcat")),
    ("vite", dict(vendor="vitejs", product="vite")),
    ("jackson-databind", dict(vendor="FasterXML", product="jackson-databind")),
    ("freepbx", dict(vendor="FreePBX", product="framework", title="FreePBX Endpoint Manager Allows Unauthenticated Logins to Administrator Control Panel")),
    (None, dict(vendor="Algo Solutions", product="Algo 8028", title="Algo 8028 Control Panel - Remote Code Execution (RCE) (Authenticated)")),
    (None, dict(vendor="smub", product="Easy WP SMTP – WordPress SMTP and Email Logs: Gmail, Office 365, Outlook, Custom SMTP, and more")),
    (None, dict(vendor="Arista Networks", product="EOS")),                                                             # not gnu-bash, by way of Shellshock
    (None, dict(vendor="pheditor", product="pheditor", text="Pheditor is a single-file editor and file manager written in PHP.")),
])
def test_which_component(finder, want, kw):
    assert finder.find(triage.facts(record(**kw))) == want


def test_a_record_that_lists_only_the_fixed_releases_keeps_its_product(finder):
    """As Mozilla writes them (CVE-2026-113867): without the product an attacked Firefox flaw would be asked about as one that nobody has judged."""
    fixed = [{"version": "153.5.1", "lessThanOrEqual": "153.*", "status": "unaffected"}, {"version": "158.0.1", "lessThanOrEqual": "*", "status": "unaffected"}]
    for product in ("Firefox", "Thunderbird"):
        f = triage.facts(record(vendor="Mozilla", product=product, versions=fixed))
        assert (f["vendor"], f["product"], finder.find(f)) == ("Mozilla", product, "gecko")


def test_the_fast_finder_agrees_with_the_careful_one(finder):
    """For the products of the watchlist's own entries, as sweep.Products finds them."""
    for c in catalog.load().components.values():
        for want in c.cve_products:
            for name in want.get("product") or []:
                rec = record(vendor=(want.get("vendor") or ["Acme"])[0], product=name.rstrip("*"))
                if "title" not in want and finder.of(rec):
                    # A whole name goes before a prefix: "BIG-IP Configuration Utility" is f5-control-plane's, though f5-tmm has "BIG-IP*".
                    assert finder.find(triage.facts(rec)) in (finder.of(rec), c.id), (c.id, name)


def test_the_queue_leaves_out_what_was_decided():
    row = lambda cve, answer, rule, published="2026-12-20": {"cve": cve, "answer": answer, "rule": rule, "published": published}
    hit, code = "exploited, 7.0 or higher", "shared component with public exploit code"
    rows = [row("CVE-2026-1", "list", hit), row("CVE-2026-2", "list", hit), row("CVE-2026-3", "list", code), row("CVE-2026-4", "list", hit), row("CVE-2026-5", "wait", "not exploited"),
            row("CVE-2026-6", "list", code, "2026-10-01"), row("CVE-2020-7", "scope", "exploited, in a product nobody has judged", "2020-01-01"), row("CVE-2026-8", "score", "no CVSS score")]
    now, older = triage.queue(rows, {"CVE-2026-1"}, {"CVE-2026-2": ("a", "not-exploited"), "CVE-2026-3": ("b", "not-exploited"), "CVE-2026-4": ("c", "out-of-scope")})
    assert {r["cve"] for r in now} == {"CVE-2026-2", "CVE-2026-8", "CVE-2020-7"}         # 2: a candidate that is attacked now
    assert [r["cve"] for r in older] == ["CVE-2026-6"]


def test_a_weekly_note_is_read_by_the_paragraph(tmp_path):
    page = ("<p>We wrote an exploit for CVE-2026-1111.</p><p>CVE-2026-2222 was added to <b>VulnCheck KEV</b>.</p><li>Our Canaries saw CVE-2026-3333</li>"
            "<script>var a='VulnCheck KEV CVE-2026-4444'</script>")
    assert triage.notes_cves(page) == {"CVE-2026-2222", "CVE-2026-3333"}
    (tmp_path / "spine").mkdir()
    asked = []

    def get(url, retries=0):
        asked.append(url[-10:])
        if url.endswith("2026-12-25"):
            raise fetch.FetchError("404")
        return page
    known, pages = triage.fetch_notes(tmp_path, "2026-12-31", get, first="2026-12-04")
    assert asked == ["2026-12-04", "2026-12-11", "2026-12-18", "2026-12-25"] and pages == 3
    assert known == {"CVE-2026-2222": "2026-12-04", "CVE-2026-3333": "2026-12-04"} == triage.read_notes(tmp_path)


class NoCatalog:
    components: dict = {}


def test_every_record_of_an_archive_is_judged(tmp_path):
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as z:
        for n in range(1001, 1040):
            z.writestr(f"cves/2026/1xxx/CVE-2026-{n}.json", json.dumps(record(cve=f"CVE-2026-{n}")))
        z.writestr("cves/2026/1xxx/CVE-2026-1050.json", json.dumps({"cveMetadata": {"cveId": "CVE-2026-1050", "state": "REJECTED"}}))
        z.writestr("cves/2026/1xxx/CVE-2026-1051.json", "{broken")
    outer = tmp_path / "all.zip.zip"
    with zipfile.ZipFile(outer, "w") as z:
        z.writestr("cves.zip", inner.getvalue())
    (tmp_path / "data" / "spine").mkdir(parents=True)
    (tmp_path / "data" / "spine" / "products.ndjson").write_text("")
    judge = triage.Judge(NoCatalog, triage.Scope({}), {"CVE-2026-1007": {"k": {}}, "CVE-2026-1099": {"k": {}}}, tmp_path / "data", TODAY)
    rows, bad = triage.every(outer, judge, workers=2)
    assert bad == ["CVE-2026-1051 (JSONDecodeError)"]
    assert [r["cve"] for r in triage.absent(judge, rows)] == ["CVE-2026-1099"]
    assert [r["cve"] for r in rows] == [f"CVE-2026-{n}" for n in range(1001, 1040)]
    assert [r["cve"] for r in rows if r["answer"] == "scope"] == ["CVE-2026-1007"]


def test_a_sample_is_the_same_for_a_seed_and_takes_the_rare_answers_too():
    rows = [{"cve": f"CVE-2026-{n}", "answer": "below"} for n in range(500)] + [{"cve": "CVE-2026-900", "answer": "list"}, {"cve": "CVE-2026-901", "answer": "scope"}]
    a, b = triage.sample(rows, 6, "x"), triage.sample([dict(r) for r in rows], 6, "x")
    assert a == b and len(a) == 6 and {"list", "scope"} <= {r["answer"] for r in a}
    assert "CVE-2026-900" not in {r["cve"] for r in triage.sample(rows, 6, "x", {"CVE-2026-900"})}


def test_what_the_program_says_beside_what_was_decided():
    truth = triage.expected({"A": "x", "B": "x"}, {"C": ("c", "not-exploited"), "D": ("d", "needs-decision"), "E": ("e", "out-of-scope")})
    got = triage.compare([{"cve": "A", "answer": "list"}, {"cve": "B", "answer": "wait"}, {"cve": "C", "answer": "read"}, {"cve": "D", "answer": "list"}, {"cve": "E", "answer": "list"}], truth)
    assert dict(got["count"]) == {("list", "list"): 1, ("list", "off"): 1, ("off", "asks"): 1, ("off", "list"): 1}
    assert [r["cve"] for r in got["wrong"]] == ["B", "E"]


def test_a_flaw_without_a_cve_does_not_stop_the_comparison():
    """The watchlist has flaws under their advisory's number (Cacti, Apereo CAS): `triage --check` ended in an error on them."""
    body = json.dumps(record("CVE-2026-1001")).encode()
    got, missing = triage.records(["APEREO-CAS-2026-09-08", "CVE-2026-1001", "GHSA-5X85-G4VC-GQ53"], get=lambda url, **kw: body)
    assert list(got) == ["CVE-2026-1001"] and missing == ["APEREO-CAS-2026-09-08", "GHSA-5X85-G4VC-GQ53"]


def test_a_draft_says_what_has_to_be_checked():
    rec = record(title="Way in: \"quoted\"", tags=["vendor-advisory"], versions=[{"version": "2.0", "lessThan": "2.4.1", "status": "affected"}, {"version": "3", "status": "unaffected"}])
    text = triage.draft(rec, {"answer": "list", "rule": "exploited, 7.0 or higher", "evidence": "vulncheck", "component": "gate"})
    head, table = text.split("# community/assertions.csv\n")
    incident = yaml.safe_load(head)[0]
    assert incident["affected"] == [{"cves": ["CVE-2026-1001"], "ranges": [{"introduced": "2.0", "fixed": "2.4.1"}]}]
    assert "CHECK" in incident["note"] and "Not in CISA KEV" in incident["note"]
    row = next(csv.reader([table]))
    assert len(row) == len((ROOT / "community" / "assertions.csv").read_text(encoding="utf-8").splitlines()[0].split(","))
    assert row[0] == "gate" and row[-1] == "exploited"


def test_a_product_out_of_scope_does_not_hide_the_others():
    scope = triage.Scope({"products": [{"is": "out", "names": ["Acme / Phone"]}, {"is": "minor", "names": ["Acme / Toy"]}]})
    ids = lambda *names: {"ids": [{"vendor": "Acme", "product": n} for n in names]}
    assert [scope.of(ids(*n)) for n in (["Phone"], ["Phone", "Toy"], ["Phone", "Gate"], ["Gate"], [])] == ["out", "minor", None, None, None]
    # A component on the watchlist goes before a judged product that the same record names.
    assert answer(kind="shared", scope="out", entry={"k": {}}) == "list"


def test_an_unreviewed_kev_entry_and_an_attacked_candidate_are_queued():
    row = lambda cve, answer, rule: {"cve": cve, "answer": answer, "rule": rule, "published": "2020-01-01"}
    unjudged = "exploited, in a product nobody has judged"
    rows = [row("CVE-2020-1", "scope", unjudged), row("CVE-2020-2", "score", "exploited, and no CVSS score"), row("CVE-2020-3", "read", "said to be exploited: eu"),
            row("CVE-2020-4", "scope", "exploited, in a product judged minor"), row("CVE-2020-5", "scope", unjudged)]
    cands = {f"CVE-2020-{n}": ("x", "out-of-scope" if n in (4, 5) else "not-exploited") for n in range(1, 6)}
    now, _ = triage.queue(rows, set(), cands)
    assert {r["cve"] for r in now} == {"CVE-2020-1", "CVE-2020-2", "CVE-2020-4"}           # 3 is only said to be; 5 was decided as attacked


def test_a_source_that_shrank_is_noticed():
    assert triage.shrunk({"kev": 10, "notes": 99}, {"kev": 1500, "notes": 100}) == ["kev: 10, was 1500"]
    assert triage.shrunk({}, {}) == []


def test_what_a_record_says_reaches_the_table_as_one_plain_line():
    assert triage.clean("a\x1b[31m\tb\n\u202ec\u200b") == "a [31m b c"
    assert triage.clean(None) == "" and triage.clean(7) == "7"


@pytest.mark.parametrize("want, text", [
    (True, "CrushFTP before 11.3.4 mishandles validation, as exploited in the wild in July 2025."),
    (True, "Allows remote attackers without a login to run code. This was actively exploited."),
    (False, "There is no evidence that this was exploited in the wild."),
    (False, "We are not aware of any exploitation in the wild."),
    (False, "The issue could be actively exploited by a local user."),
    (False, "It is unknown whether it is exploited in the wild."),
    (False, ""),
])
def test_a_record_that_says_its_flaw_is_attacked(want, text):
    assert triage.says_attacked(text) is want


def test_a_new_attacked_flaw_in_a_product_out_of_scope_is_asked_about(tmp_path):
    (tmp_path / "spine").mkdir()
    (tmp_path / "spine" / "products.ndjson").write_text("")
    scope = triage.Scope({"products": [{"is": "out", "decided": "2026-12-31", "names": ["Acme / Gate"]}]})
    judge = triage.Judge(NoCatalog, scope, {c: {"vc": {}} for c in ("CVE-2026-1001", "CVE-2027-1001")}, tmp_path, "2027-01-05")
    assert judge(triage.facts(record()))["answer"] == "out"
    new = judge(triage.facts(record(cve="CVE-2027-1001", published="2027-01-04")))
    assert new["answer"] == "scope" and triage.confirmed_now(new)


def test_what_an_unreadable_record_and_a_stale_archive_leave_behind(tmp_path):
    with pytest.raises(ValueError):
        triage.facts(record(cve="CVE-2026-1001A"))
    judge = type("J", (), {"lookup": {"CVE-2026-2001": {"vc": {}}, "CVE-2026-2002": {"eu": {}}}, "noted": {}, "home": {}})
    got = triage.absent(judge, [], ["CVE-2026-2001 (TypeError)", "CVE-2026-2002 (TypeError)", "CVE-2026-2003 (TypeError)"])
    assert [(r["cve"], triage.confirmed_now(r), triage.attacked(r)) for r in got] == [("CVE-2026-2001", True, True), ("CVE-2026-2002", False, True)]
    assert triage.shrunk({"cves": 415859}, {"cves": 436858}) and not triage.shrunk({"cves": 436800}, {"cves": 436858})
    assert triage.stale([{"published": "2026-11-29"}], TODAY) == "2026-11-29" and not triage.stale([{"published": "2026-12-30"}], TODAY)
    (tmp_path / "spine").mkdir()
    (tmp_path / "spine" / triage.NOTES_FILE).write_text("CVE-2026-1111\t2026-01-02\n\nbroken\n")
    assert triage.read_notes(tmp_path) == {"CVE-2026-1111": "2026-01-02"}
