"""Search keywords: names people search with that are not names of the component itself."""

import pytest
import yaml

from xenolith import catalog


def test_real_catalog_keywords_load():
    cat = catalog.load()
    assert "Next.js" in cat.components["react-server-components"].keywords
    for comp in cat.components.values():
        assert all(isinstance(k, str) and k.strip() for k in comp.keywords)


def test_keywords_are_not_aliases():
    # A keyword finds a component but doesn't claim to be its name, so it never doubles as an alias.
    cat = catalog.load()
    for comp in cat.components.values():
        names = {a.lower() for a in comp.aliases} | {comp.name.lower(), comp.id}
        assert not names & {k.lower() for k in comp.keywords}, comp.id


@pytest.mark.parametrize("value", ["Next.js", [""], [3], {"a": 1}])
def test_bad_keywords_rejected(tmp_path, value):
    (tmp_path / "components.yaml").write_text(yaml.safe_dump({"components": [
        {"id": "demo", "name": "Demo", "keywords": value}]}), encoding="utf-8")
    (tmp_path / "sources.yaml").write_text("sources: []\n", encoding="utf-8")
    with pytest.raises(ValueError, match="keywords"):
        catalog.load(tmp_path)
