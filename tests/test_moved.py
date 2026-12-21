"""Product addresses that change keep leading somewhere (xenolith/moved.py)."""

import json

import pytest

from xenolith import build, catalog, moved
from xenolith.__main__ import ROOT
from xenolith.model import make_assertion, write_ndjson


def _entry(k, s, p, **more):
    return {"k": k, "s": s, "p": p, "n": 1, **more}


def test_find_uses_todays_rules():
    live = {"amazon/corretto", "amazon/glue"}
    assert moved.find("amazon-web-services/amazon-corretto", "Amazon Web Services", "Amazon Corretto", live, {}) == "amazon/corretto"
    assert moved.find("amazon/x", "Amazon Web Services (AWS)", "AWS Glue", live, {}) == "amazon/glue"   # the name the site shows
    assert moved.find("aws/glue", "Somebody", "Else", live, {}) == "amazon/glue"      # the address still says
    assert moved.find("amazon/quantum", "Amazon", "Quantum", live, {}) is None        # removed, not renamed


def test_find_follows_cpe_links():
    assert moved.find("old/thing", "Acme", "Thing", {"acme/server"}, {"acme/thing": "acme/server"}) == "acme/server"


def test_resolve():
    pairs = {"a": "b", "b": "c", "x": "y", "y": "x", "gone": "nowhere", "back": "c"}
    assert moved.resolve(pairs, {"c", "back"}) == {"a": "c", "b": "c"}


def test_update_records_and_never_forgets(tmp_path):
    path = tmp_path / "history" / "moved_products.json"
    old = [_entry("aws/glue", "AWS", "Glue"), _entry("acme/x", "Acme", "X"), _entry("acme/y", "Acme", "Y", n=0),
           _entry("acme/z", "Acme", "Z", n=0, inv=3)]
    redirects, lost = moved.update(old, {"amazon/glue"}, {}, path)
    assert redirects == {"aws/glue": "amazon/glue"}
    assert lost == ["acme/x", "acme/z"]          # a registry-only entry isn't reported
    assert moved.load(path) == {"acme/x": [None, "Acme", "X"], "acme/z": [None, "Acme", "Z"], "aws/glue": ["amazon/glue", "AWS", "Glue"]}
    stamp = path.read_text()
    assert moved.update([], {"amazon/glue"}, {}, path) == (redirects, [])
    assert path.read_text() == stamp
    # A pair added by hand serves where the rules can't
    assert moved.update([], {"amazon/glue", "acme/new"}, {}, path, {"acme/x": "acme/new"})[0]["acme/x"] == "acme/new"


@pytest.fixture
def site(tmp_path, monkeypatch):
    """Build with one product under the given name; `alias` maps old names to it, as identity.yaml would."""
    real, aliases = moved.product_key, {}
    monkeypatch.setattr(moved, "product_key", lambda s, p: real(s, aliases.get(p.lower(), p)))

    def run(*products, alias=None):
        aliases.clear()
        aliases.update(alias or {})
        write_ndjson(tmp_path / "data" / "assertions" / "a.ndjson", [make_assertion(
            component="openjdk", supplier="Acme", product=p, cves={}, status="present", evidence="tracker", source="x",
            source_url="https://example.com/", updated="2026-01-01") for p in products])
        build.build(catalog.load(), tmp_path / "data", tmp_path / "out")
        return json.loads((tmp_path / "out" / "moved.json").read_text())
    return run


def test_builds_across_renames(site):
    assert site("One") == {}
    assert site("Two", alias={"one": "Two"}) == {"acme/one": "acme/two"}
    assert site("Three", alias={"one": "Two", "two": "Three"}) == {"acme/one": "acme/three", "acme/two": "acme/three"}
    assert site("One") == {}                                           # reversed: the address is in use again
    assert site("Four", alias={"one": "Four"})["acme/one"] == "acme/four"


def test_a_corrected_merge_is_followed(site):
    site("Polly", "Corretto")
    assert site("Corretto", alias={"polly": "Corretto"}) == {"acme/polly": "acme/corretto"}                       # a mistake
    assert site("Corretto", "Polly Speech", alias={"polly": "Polly Speech"}) == {"acme/polly": "acme/polly-speech"}   # put right


def test_lost_address_is_reported(site, capsys):
    site("Gone", "Kept")
    capsys.readouterr()
    assert site("Kept") == {}
    assert "::warning::1 product address(es) no longer lead anywhere: acme/gone" in capsys.readouterr().out


def test_stored_lists():
    ledger = moved.load(ROOT / "data" / "history" / "moved_products.json")
    assert ledger["amazon-web-services/amazon-corretto"][0] == "amazon/corretto"
    assert ledger["amazon/aws-lambda"][0] == "amazon/lambda"
    assert all(len(v) == 3 and v[0] != k for k, v in ledger.items())
    manual = moved.load_manual(ROOT / "catalog" / "moved_products.yaml")
    assert manual and all("/" in k and "/" in v and k != v for k, v in manual.items())
