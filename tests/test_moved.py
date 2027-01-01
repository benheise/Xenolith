"""Product addresses that change keep leading somewhere (xenolith/moved.py)."""

import importlib.util
import json
import shutil
import subprocess
import sys
import time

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


def test_an_entry_from_before_says_nothing_about_a_product_that_has_had_the_address_since(tmp_path):
    path, live, remap = tmp_path / "moved_products.json", {"acme/one", "acme/two", "acme/three", "acme/target"}, {"acme/three": "acme/target"}
    before = {"acme/one": [None, "Acme", "One"], "acme/two": ["acme/target", "Acme", "Two"], "acme/three": ["acme/target", "Acme", "Three"]}
    moved.save(path, before)
    assert moved.update([], live, remap, path) == ({}, [])
    assert moved.load(path) == {"acme/three": before["acme/three"]}                                               # all three are in use; today's rules send Three on
    assert moved.update([], {"acme/target"}, remap, path) == ({"acme/three": "acme/target"}, [])
    moved.save(path, before)
    now = [_entry("acme/one", "Acme", "One"), _entry("acme/two", "Acme", "Two II"), _entry("acme/three", "Acme", "Three")]
    redirects, lost = moved.update(now, {"acme/target"}, remap, path)
    assert redirects == {"acme/three": "acme/target"} and lost == ["acme/one", "acme/two"]
    assert moved.load(path) == {"acme/one": [None, "Acme", "One"], "acme/two": [None, "Acme", "Two II"], "acme/three": ["acme/target", "Acme", "Three"]}


@pytest.fixture
def site(tmp_path, monkeypatch):
    """Build with one product under the given name; `alias` maps old names to it, as identity.yaml would."""
    real, aliases = moved.product_key, {}
    monkeypatch.setattr(moved, "product_key", lambda s, p: real(s, aliases.get(p.lower(), p)))

    def run(*products, alias=None, before=None):
        aliases.clear()
        aliases.update(alias or {})
        write_ndjson(tmp_path / "data" / "assertions" / "a.ndjson", [make_assertion(
            component="openjdk", supplier="Acme", product=p, cves={}, status="present", evidence="tracker", source="x",
            source_url="https://example.com/", updated="2026-01-01") for p in products])
        build.build(catalog.load(), tmp_path / "data", tmp_path / "out", before=before)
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


def test_a_build_looks_for_the_products_that_it_is_given(site, tmp_path, capsys):
    """Without them it compares with the products.json that it replaces. The longer list isn't in git, and a copy left in the folder can be of any age."""
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / "products.json").write_text(json.dumps([_entry("acme/old", "Acme", "Old")]))
    (tmp_path / "out" / "products_more.json").write_text(json.dumps({"acme|Acme": [["One", 3, 0]]}))
    alias = {"one": "Two", "old": "Two"}
    assert site("Two", alias=alias) == {"acme/old": "acme/two"}
    assert site("Two", alias=alias, before=[_entry("acme/one", "Acme", "One"), _entry("acme/gone", "Acme", "Gone")]) == {"acme/old": "acme/two", "acme/one": "acme/two"}
    assert moved.load(tmp_path / "data" / "history" / "moved_products.json")["acme/gone"] == [None, "Acme", "Gone"]
    assert "1 product address(es) no longer lead anywhere: acme/gone" in capsys.readouterr().out


class Census:
    """A small census in a repository of its own, and tools/check_moved.py to compare its commits. Acme Shown has a statement; only CVE records
    know the products that a commit names, and they are in products_more.json. `listed` is what the committed products.json has."""
    HAND, NAMES, LIST = "catalog/moved_products.yaml", "catalog/identity.yaml", "docs/data/products.json"

    def __init__(self, path, monkeypatch, capfd):
        self.path, self.capfd = path, capfd
        spec = importlib.util.spec_from_file_location("check_moved", ROOT / "tools" / "check_moved.py")
        self.tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.tool)
        monkeypatch.setattr(self.tool, "ROOT", path)
        for folder in ("xenolith", "catalog"):
            shutil.copytree(ROOT / folder, path / folder, ignore=shutil.ignore_patterns("__pycache__"))
        for name in (".gitignore", "DATA_LICENSE.md"):
            shutil.copy(ROOT / name, path)
        write_ndjson(path / "data" / "assertions" / "a.ndjson", [make_assertion(
            component="openjdk", supplier="Acme", product="Shown", cves={}, status="present", evidence="tracker", source="x",
            source_url="https://example.com/", updated="2026-01-01")])
        self.write(self.tool.LEDGER, "{}\n")
        self.write(self.tool.FORWARDS, "{}")
        self.git("init", "-q", "-b", "main")

    def git(self, *command):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *command], cwd=self.path, check=True, capture_output=True, text=True).stdout

    def read(self, name):
        return (self.path / name).read_text(encoding="utf-8")

    def write(self, name, text):
        (self.path / name).parent.mkdir(parents=True, exist_ok=True)
        (self.path / name).write_text(text, encoding="utf-8")

    def commit(self, *products, listed=None):
        self.write("data/spine/products_few.tsv", "".join(f"Acme\t{p}\t2020-0001\n" for p in products))
        if listed:
            self.write(self.LIST, json.dumps([_entry("acme/" + p.lower(), "Acme", p, n=0) for p in listed]))
        self.git("add", "-A")
        self.git("commit", "-qm", "a change")

    def check(self, commit, keep=False, good="Every product address that changed is recorded."):
        """What the tool says about the working tree against `commit`. The pages that it built are put back unless they are to `keep`, the ledger stays as it left it."""
        self.capfd.readouterr()
        recorded = self.tool.main(commit) == 0
        if not keep:
            self.git("checkout", "--", "docs")
        said = self.capfd.readouterr().out
        assert recorded == (good in said) and self.git("worktree", "list").count("\n") == 1
        return recorded, said


@pytest.fixture
def census(tmp_path, monkeypatch, capfd):
    return Census(tmp_path, monkeypatch, capfd)


def test_a_change_has_to_record_every_address_that_it_moves(census):
    hand = census.read(census.HAND)
    census.write(census.HAND, hand + "old/x: acme/shown\nold/y: acme/kept\nold/z: acme/dropped\n")
    census.commit("Two", "Dropped", "Kept", listed=["Shown"])
    census.git("checkout", "-q", "-b", "change")
    census.write(census.HAND, hand)
    census.write(census.NAMES, census.read(census.NAMES) + "  acme:\n    three: [two]\n")
    census.commit("Two", "Kept")
    recorded, said = census.check("main")
    assert not recorded and "moves or drops 2 product addresses" in said
    assert '"acme/two": ["acme/three", "Acme", "Two"]' in said and '"acme/dropped": [null, "Acme", "Dropped"]' in said
    assert "2 old addresses led to a product that is still there, and lead nowhere now: old/x, old/y." in said
    assert "1 older addresses lead nowhere now, because the product that they led to is gone: old/z (to acme/dropped)" in said
    census.commit("Two", "Kept")                                    # with the ledger that the check wrote
    recorded, said = census.check("main")
    assert not recorded and "moves or drops" not in said and "lead nowhere now: old/x, old/y." in said
    census.write(census.HAND, hand + "old/x: acme/shown\nold/y: acme/kept\n")
    census.commit("Two", "Kept")
    assert census.check("main")[0]


def test_an_attempt_that_was_taken_back_leaves_nothing_to_record(census):
    names, ledger = census.read(census.NAMES), '{\n"acme/three": [null, "Acme", "Three"]\n}\n'
    census.write(census.tool.LEDGER, ledger)
    census.commit("Two", "Kept", listed=["Shown"])
    census.write(census.NAMES, names + "  acme:\n    three: [two]\n")
    recorded, said = census.check("main")
    assert not recorded and census.read(census.tool.LEDGER) == '{\n"acme/two": ["acme/three", "Acme", "Two"]\n}\n' and "with itself" not in said
    census.write(census.NAMES, names)
    recorded, said = census.check("main")
    assert recorded and census.read(census.tool.LEDGER) == ledger and "this compares it with itself" in said      # as for somebody who has committed on main
    census.write(census.tool.LEDGER, ledger.replace("\n}", ',\n"acme/two-b": ["acme/two", "Acme", "Two B"]\n}'))      # a line that somebody has added stays, and has to be committed
    assert not census.check("main")[0] and '"acme/two-b": ["acme/two", "Acme", "Two B"]' in census.read(census.tool.LEDGER)
    with pytest.raises(SystemExit, match="There is no commit mian here"):
        census.tool.main("mian")


def test_a_pair_that_leads_elsewhere_now_is_shown(census):
    hand = census.read(census.HAND)
    census.write(census.HAND, hand + "old/x: acme/shown\n")
    census.commit("Kept", listed=["Shown"])
    census.write(census.HAND, hand + "old/x: acme/kept\n")
    recorded, said = census.check("main")
    assert recorded and "1 older addresses lead to another product now: old/x (acme/shown before, acme/kept now)\n" in said


def test_a_new_pair_has_to_lead_somewhere(census):
    hand = census.read(census.HAND)
    census.write(census.HAND, hand + "old/x: acme/typo\n")                  # what was there before is not this change's doing
    census.commit("Two", "Kept", listed=["Shown"])
    census.write(census.HAND, hand + "old/x: acme/typo\nacme/two: acme/kpet\nacme/shown: acme/kept\nacme/tow: acme/kept\n")
    census.commit("Kept")
    recorded, said = census.check("main~1")
    assert not recorded and "2 new pairs in catalog/moved_products.yaml do nothing: acme/shown: acme/kept (acme/shown is in use itself), acme/two: acme/kpet (acme/kpet is no address of a product)" in said
    assert "Neither the base nor the ledger knows these old addresses of new pairs in catalog/moved_products.yaml. Are they spelled right? acme/tow\n" in said
    census.commit("Kept")                                           # with the ledger, in which Two has no successor
    recorded, said = census.check("main~2")
    assert not recorded and "moves or drops" not in said and "2 new pairs in" in said
    census.write(census.HAND, hand + "old/x: acme/typo\nacme/two: acme/kept\n")
    census.commit("Kept")
    recorded, said = census.check("main~3")
    assert recorded and "spelled right" not in said and '"acme/two": ["acme/kept"' not in said


def test_mains_own_news_is_mains_unless_the_change_replaces_its_list(census):
    census.write(census.tool.LEDGER, '{"acme/first": [null, "Acme", "Second"]}\n')
    census.commit("Kept", listed=["Shown", "Withdrawn"])
    census.commit("Kept", "Second")                                 # new data on main, whose next build finds that Withdrawn is gone and Second is back
    census.git("checkout", "-q", "-b", "change")
    census.write("README.md", "A change of something else")
    census.commit("Kept", "Second")
    for _ in range(2):                                              # the second time with the pages and the ledger that the first has built
        recorded, said = census.check("main", keep=True)
        assert recorded and "no longer lead anywhere: acme/withdrawn" in said and '"acme/withdrawn": [null, "Acme", "Withdrawn"]' in said
        assert "The base's data has moved or dropped these, not this change." in said
    census.git("checkout", "--", "data", "docs")
    census.commit("Kept", "Second", listed=["Shown"])               # the next build finds nothing any more
    recorded, said = census.check("main")
    assert not recorded and '"acme/withdrawn": [null, "Acme", "Withdrawn"]' in said and '"acme/first": ["acme/second", "Acme", "Second"]' in said


def test_what_main_has_gained_since_a_branch_left_it_is_not_missing(census):
    census.commit("Kept", listed=["Shown"])
    census.git("checkout", "-q", "-b", "change")
    census.write("README.md", "A change of something else")
    census.commit("Kept")
    census.git("checkout", "-q", "main")
    census.commit("Kept", "New")
    census.git("checkout", "-q", "change")
    assert census.check("main")[0]
    # GitHub merges the change into main and checks that out without its history, but the merge still names its parents.
    census.git("checkout", "-q", "--detach", "main")
    census.git("merge", "-q", "--no-ff", "-m", "Merge\n\nparent of nothing", "change")
    census.write(".git/shallow", census.git("rev-parse", "HEAD"))
    assert census.git("rev-list", "HEAD").count("\n") == 1 and census.check("main")[0]
    # A clone of a branch without its history knows nothing of main, and what main has gained would look lost.
    census.git("checkout", "-q", "change")
    census.write(".git/shallow", census.git("rev-parse", "HEAD"))
    with pytest.raises(SystemExit, match="Get the history first"):
        census.tool.main("main")


def test_a_base_that_cannot_be_built_is_compared_by_its_committed_list(census):
    code = census.read("xenolith/build.py")
    census.write("xenolith/build.py", "raise SystemExit('broken')")
    census.commit("Unknown", listed=["Shown", "Two"])
    census.write("xenolith/build.py", code)
    census.write(census.HAND, census.read(census.HAND) + "acme/unknown: acme/kept\n")
    census.commit("Kept")
    recorded, said = census.check("main~1")
    assert not recorded and "can't be built" in said and '"acme/two": [null, "Acme", "Two"]' in said and '"acme/unknown"' not in said and "spelled right" not in said
    census.commit("Kept")
    recorded, said = census.check("main~2", good="Of the products in the base's docs/data/products.json, every address that changed is recorded.")
    assert recorded


def test_a_check_that_is_stopped_takes_its_worktree_away(census):
    (census.path / "tools").mkdir()
    shutil.copy(ROOT / "tools" / "check_moved.py", census.path / "tools")
    census.commit("Kept", listed=["Shown"])
    run = subprocess.Popen([sys.executable, "tools/check_moved.py", "main"], cwd=census.path, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    assert any("Building" in line for line in run.stdout)
    while census.git("worktree", "list").count("\n") == 1 and run.poll() is None:
        time.sleep(0.01)
    run.terminate()
    run.communicate()
    assert run.returncode == 1 and census.git("worktree", "list").count("\n") == 1


def test_stored_lists():
    ledger = moved.load(ROOT / "data" / "history" / "moved_products.json")
    assert ledger["amazon-web-services/amazon-corretto"][0] == "amazon/corretto"
    assert ledger["amazon/aws-lambda"][0] == "amazon/lambda"
    assert all(len(v) == 3 and v[0] != k for k, v in ledger.items())
    manual = moved.load_manual(ROOT / "catalog" / "moved_products.yaml")
    assert manual and all("/" in k and "/" in v and k != v for k, v in manual.items())
