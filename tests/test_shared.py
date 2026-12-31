"""Components that vendors ship and the watchlist lacks (xenolith/shared.py)."""

from __future__ import annotations

from collections import defaultdict
from types import SimpleNamespace

import pytest

from xenolith import shared


def row(cve, score="9.8", reach="open", evidence="cisa-poc", component="", answer="below"):
    return {"cve": cve, "score": score, "reach": reach, "evidence": evidence, "component": component, "answer": answer, "published": "2026-01-01", "title": cve}


@pytest.mark.parametrize("want, how", [
    (True, {}), (True, {"score": 7.0, "reach": "network"}), (True, {"evidence": "eu+nuclei"}), (True, {"evidence": "kev"}),
    (False, {"score": "6.9"}), (False, {"score": None}), (False, {"reach": ""}), (False, {"evidence": ""}), (False, {"evidence": "eu+vulncheck-note"}),
])
def test_the_bar_for_a_shared_component(want, how):
    assert shared.meets(row("CVE-2026-1", **how)) is want


def test_a_module_counts_for_its_project():
    assert shared.family(("Maven", "io.netty:netty-codec-http")) == ("Maven", "io.netty")
    assert shared.family(("Maven", "org.eclipse.jetty.http2:jetty-http2-server")) == ("Maven", "org.eclipse.jetty")
    assert shared.family(("Maven", "io.netty.incubator:netty-incubator-codec-ohttp"))[1].startswith("io.netty.incubator")
    assert shared.family(("Maven", "io.nettyx:a")) == ("Maven", "io.nettyx:a")
    assert shared.family(("npm", "lodash-es")) == ("npm", "lodash")


def test_the_ranking(tmp_path, monkeypatch):
    lists = shared.Lists.__new__(shared.Lists)
    lists.names = SimpleNamespace(named={})
    lists.products = {("npm", "wide"): {"a/x", "a/y", "b/z"}, ("npm", "one"): {"a/x", "a/y"}, ("npm", "safe"): {"a/x", "b/z", "c/q"}, ("distro", "libfoo"): {"a/x", "b/z"}}
    lists.exposed = defaultdict(lambda: defaultdict(set), {("npm", "wide"): defaultdict(set, {"CVE-2026-1": {"b/z"}})})
    lists.advisories = SimpleNamespace(rows={("npm", "wide"): [("CVE-2026-1", "", ""), ("CVE-2026-2", "", ""), ("CVE-2026-9", "", "")], ("npm", "one"): [("CVE-2026-1", "", "")],
                                             ("npm", "safe"): [("CVE-2026-1", "", "")]})
    monkeypatch.setattr(shared, "debian", lambda d: {"CVE-2026-3": {"libfoo"}})
    monkeypatch.setattr(shared, "named_by", lambda d, cves: {"CVE-2026-1": {"v", "w"}})
    rows = [row("CVE-2026-1", evidence="kev"), row("CVE-2026-2", score="7.5"), row("CVE-2026-3"), row("CVE-2026-9")]
    got = shared.rank(lists, rows, {"CVE-2026-9"}, tmp_path)
    # "one" has a single vendor, no list holds an affected version of "safe", and CVE-2026-9 was decided.
    assert [(r["component"], r["products"], r["vendors"], r["exposed"], r["flaws"], r["attacked"], r["named_by"]) for r in got] == \
        [("wide (npm)", 3, 2, 1, 2, 1, 2), ("libfoo", 2, 2, 0, 1, 0, 0)]
    assert got[0]["cves"] == "CVE-2026-1 CVE-2026-2"
