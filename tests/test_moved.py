"""Product addresses that change keep leading somewhere (xenolith/moved.py)."""

import json

from xenolith import build, catalog, moved
from xenolith.__main__ import ROOT
from xenolith.model import make_assertion, write_ndjson


def _entry(k, s, p, **more):
    return {"k": k, "s": s, "p": p, "n": 1, **more}


def test_find_uses_todays_rules():
    live = {"amazon/corretto", "amazon/glue"}
    assert moved.find(_entry("amazon-web-services/amazon-corretto", "Amazon Web Services", "Amazon Corretto"), live, {}) == "amazon/corretto"
    assert moved.find(_entry("amazon/aws-glue", "Amazon Web Services (AWS)", "AWS Glue"), live, {}) == "amazon/glue"   # the shown name
    assert moved.find(_entry("aws/glue", "Somebody", "Else"), live, {}) == "amazon/glue"      # its names moved on, its address still says
    assert moved.find(_entry("amazon/quantum", "Amazon", "Quantum"), live, {}) is None        # removed, not renamed


def test_find_follows_cpe_links():
    assert moved.find(_entry("old/thing", "Acme", "Thing"), {"acme/thing-server"}, {"acme/thing": "acme/thing-server"}) == "acme/thing-server"


def test_resolve():
    ledger = {"a": "b", "b": "c", "x": "y", "y": "x", "gone": "nowhere", "back": "c"}
    assert moved.resolve(ledger, {"c", "back"}) == {"a": "c", "b": "c"}


def test_update_adds_and_never_forgets(tmp_path):
    path = tmp_path / "history" / "moved_products.json"
    redirects, lost = moved.update([_entry("aws/glue", "AWS", "Glue"), _entry("acme/x", "Acme", "X"), _entry("acme/y", "Acme", "Y", n=0)],
                                   {"amazon/glue"}, {}, path)
    assert redirects == {"aws/glue": "amazon/glue"}
    assert lost == ["acme/x"]          # the registry-only entry isn't reported
    stamp = path.read_text()
    assert moved.update([], {"amazon/glue"}, {}, path) == (redirects, [])
    assert path.read_text() == stamp


def test_two_builds_across_a_rename(tmp_path, monkeypatch):
    def write(product):
        write_ndjson(tmp_path / "data" / "assertions" / "a.ndjson", [make_assertion(
            component="openjdk", supplier="Acme", product=product, cves={}, status="present", evidence="tracker",
            source="x", source_url="https://example.com/", updated="2026-01-01")])
    out = tmp_path / "out"
    real = moved.product_key
    write("Gateway")
    build.build(catalog.load(), tmp_path / "data", out)
    assert json.loads((out / "moved.json").read_text()) == {}
    # What an alias in identity.yaml does: the old name now leads to the new product
    monkeypatch.setattr(moved, "product_key", lambda s, p: real(s, "Gateway OS" if p == "Gateway" else p))
    write("Gateway OS")
    build.build(catalog.load(), tmp_path / "data", out)
    assert json.loads((out / "moved.json").read_text()) == {"acme/gateway": "acme/gateway-os"}
    assert json.loads((tmp_path / "data" / "history" / "moved_products.json").read_text()) == {"acme/gateway": "acme/gateway-os"}


def test_stored_ledger():
    ledger = moved.load(ROOT / "data" / "history" / "moved_products.json")
    assert ledger["amazon-web-services/amazon-corretto"] == "amazon/corretto"
    assert ledger["amazon/aws-lambda"] == "amazon/lambda"
    assert all(old != new for old, new in ledger.items())
