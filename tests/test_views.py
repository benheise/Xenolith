"""Roles, the "Next in line" list and the before/after steps (xenolith/views.py), and the sweep for missed flaws."""

import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from datetime import date, timedelta
from pathlib import Path
from unittest import mock

import yaml

from xenolith import catalog, sweep, views
from xenolith.__main__ import main

ROOT = Path(__file__).resolve().parent.parent
TODAY = "2026-12-31"


def ago(days):
    return (date.fromisoformat(TODAY) - timedelta(days=days)).isoformat()


def item(cve, product="p"):
    return {"c": product, "component": product, "title": "t", "cves": [cve]}


def card(x=35.0, r=0.0, p=10.0, s=12.0, **more):
    return {"sc": {"x": x, "r": r, "p": p, "s": s, "t": round(x + r + p + s)}, **more}


def written(text):
    path = Path(tempfile.mkdtemp()) / "f.yaml"
    path.write_text(text, encoding="utf-8")
    return path


class Roles(unittest.TestCase):
    def test_every_component_has_a_role(self):
        roles = views.load_roles(ROOT / "catalog" / "roles.yaml")
        held = catalog.load().components
        # `kev --fill` adds and drops the kev-… entries by itself every night: one that lacks a label shows none until somebody adds it.
        self.assertEqual(sorted(c.id for c in held.values() if not c.fill and c.id not in roles), [], "add these to catalog/roles.yaml")
        self.assertEqual(sorted(i for i in roles if i not in held and not i.startswith("kev-")), [], "catalog/roles.yaml names components that don't exist")

    def test_a_mistyped_role_or_a_repeat_stops_the_build(self):
        with self.assertRaises(ValueError):
            views.load_roles(written("egde: [a]"))
        with self.assertRaises(ValueError):
            views.load_roles(written("edge: [a, a]"))
        self.assertEqual(views.load_roles(written("server: [a]\nedge: [a]")), {"a": ["edge", "server"]})


class Steps(unittest.TestCase):
    def test_the_catalog_loads_and_names_only_watchlist_flaws(self):
        steps = views.load_steps(ROOT / "catalog" / "steps.yaml")
        self.assertTrue(steps)
        self.assertEqual([c for c in steps if c not in catalog.load().reviewed], [])

    def test_an_entry_without_a_source_or_a_date_is_refused(self):
        for bad in ("{before: x, checked: 2026-12-31}", "{before: x, sources: ['https://a']}", "{sources: ['https://a'], checked: 2026-12-31}",
                    "{before: x, sources: ['http://a'], checked: 2026-12-31}", "{befor: x, after: y, sources: ['https://a'], checked: 2026-12-31}"):
            with self.subTest(bad), self.assertRaises(ValueError):
                views.load_steps(written(f"steps:\n  CVE-2026-1: {bad}"))

    def test_one_entry_can_hold_for_several_flaws(self):
        held = views.load_steps(written("steps:\n  CVE-2026-1: {also: [CVE-2026-2], patch: x, sources: ['https://a'], checked: 2026-12-31}"))
        self.assertEqual(held["CVE-2026-1"], held["CVE-2026-2"])
        with self.assertRaises(ValueError):
            views.load_steps(written("steps:\n  CVE-2026-1: {also: [CVE-2026-1], after: x, sources: ['https://a'], checked: 2026-12-31}"))

    def test_text_of_the_record(self):
        def of(**cna):
            return views.vendor_text({"containers": {"cna": cna}})
        self.assertEqual(of(workarounds=[{"lang": "en", "value": "Turn  it\noff."}, {"lang": "es", "value": "Apague."}]), {"wa": "Turn it off."})
        for nothing in ("None", "none.", "N/A", "Check the GitHub Security Advisory for mitigation strategies.", "There are no workarounds.", "None known.",
                        "No available workarounds exist for this issue.", "There is no known workaround for this vulnerability.",
                        "Mitigation for this issue is either not available or the currently available options do not meet the criteria."):
            self.assertEqual(of(workarounds=[{"value": nothing}]), {}, nothing)
        self.assertEqual(of(workarounds=[{"value": "None of the listeners may be public."}]), {"wa": "None of the listeners may be public."})
        for kept in ("There are no workarounds for this issue. Disable the service.", "No workaround is available, but you can disable X."):
            self.assertEqual(of(workarounds=[{"value": kept}]), {"wa": kept})
        self.assertEqual(of(workarounds=[{"value": "Upgrade to version 3.3."}]), {"sol": "Upgrade to version 3.3."}, "the fix isn't a way round it")
        both = "Upgrade to 4.59.0 or later. As a workaround, restrict which users can run Docker commands."
        self.assertEqual(of(workarounds=[{"value": both}], solutions=[{"value": "Upgrade to 4.59.0"}]), {"wa": both, "sol": "Upgrade to 4.59.0"})
        self.assertEqual(of(workarounds=[{"value": "WordPress 7.1.2 has been released containing a fix."}]), {"sol": "WordPress 7.1.2 has been released containing a fix."})
        self.assertEqual(of(workarounds=[{"value": "Set `x = 1`, see [the manual](https://a.example/b)."}]), {"wa": "Set x = 1, see the manual."})
        self.assertTrue(of(workarounds=[{"value": "Do this first. " * 20 + "firewall-cmd --add " * 30}])["wa"].endswith("Do this first. …"), "stops at a sentence")
        long = of(solutions=[{"value": "word " * 300}])["sol"]
        self.assertTrue(len(long) <= views.VENDOR_TEXT and long.endswith("word …"))


class Unpatched(unittest.TestCase):
    def run_it(self, cards, top=()):
        return [r["v"] for r in views.unpatched([item(c) for c in cards], [item(c) for c in top], cards, TODAY)]

    def test_the_window(self):
        cards = {f"CVE-2026-{d}": card(k=ago(d)) for d in (14, 15, 90, 91)}
        self.assertEqual(sorted(self.run_it(cards)), ["CVE-2026-15", "CVE-2026-90"])

    def test_recency_does_not_count_and_the_top_list_is_left_out(self):
        cards = {"CVE-1": card(x=30, r=20, k=ago(20)), "CVE-2": card(x=35, r=0, k=ago(60)), "CVE-3": card(x=40, k=ago(30))}
        self.assertEqual(self.run_it(cards, top=["CVE-3"]), ["CVE-2", "CVE-1"])

    def test_only_confirmed_exploitation(self):
        cards = {"CVE-1": card(since=ago(20))} | {c: {**card(since=ago(20), rep=ago(1)), "x": level} for c, level in (("CVE-2", "attempted"), ("CVE-3", "exploited"))}
        self.assertEqual(self.run_it(cards), ["CVE-3"])

    def test_one_list_holds_each_flaw_once_by_the_score(self):
        cards = {f"CVE-{i}": {**card(k=ago(d)), "x": "exploited"} for i, d in ((1, 40), (2, 50), (3, 20), (4, 60))} | {"CVE-5": card()}
        for (cve, c), t in zip(cards.items(), (50, 70, 60, 40, 65)):
            c["sc"] = {**c["sc"], "t": t}
        item_of = lambda v, *cves: {**item(v), "cves": [v, *cves], "score": {"v": v}}       # noqa: E731
        still = views.unpatched([item(c) for c in cards], [], cards, TODAY)
        self.assertEqual(len(still), 4)
        rows = views.next_in_line([item_of("CVE-2", "CVE-1"), item_of("CVE-5"), item_of("CVE-3")], still, [item("CVE-3")], cards)
        shared = views.next_in_line([item_of("CVE-2", "CVE-3", "CVE-1"), item_of("CVE-1", "CVE-4")], [], [item("CVE-3")], cards)
        self.assertEqual([(r["v"], r["more"]) for r in shared], [("CVE-2", 1), ("CVE-4", 0)], "a CVE that two groups share counts once")
        self.assertEqual([(r["v"], r["more"], r["state"]) for r in rows], [("CVE-2", 1, "kev"), ("CVE-5", 0, "none"), ("CVE-4", 0, "kev")])

    def test_the_published_list_matches_its_rules(self):
        held = json.loads((ROOT / "docs" / "data" / "next.json").read_text(encoding="utf-8"))
        meta = json.loads((ROOT / "docs" / "data" / "meta.json").read_text(encoding="utf-8"))
        ids, top = [r["cveID"] for r in held["vulnerabilities"]], [t["score"]["v"] for t in meta["threats"]]
        self.assertTrue(0 < len(ids) <= views.UNPATCHED_LIMIT + meta["next"]["scores"])
        self.assertEqual(len(set(ids + top)), len(ids) + len(top))
        self.assertTrue({t["score"]["v"] for t in meta["earlier"]} <= set(ids + top))
        points = [r["threatScore"] for r in held["vulnerabilities"]]
        self.assertEqual(points, sorted(points, reverse=True))


class Sweep(unittest.TestCase):
    ROW = {"published": "2026-05-01", "ssvc": "nyt"}

    def test_pick(self):
        armed = {"m": [{"t": "exploit"}]}
        lookup = {"CVE-2026-1": armed, "CVE-2026-2": {"m": [{"t": "auxiliary"}]}, "CVE-2026-3": {"u": ["x"]}, "CVE-2026-4": {**armed, "k": "2026-06-01"},
                  "CVE-2026-5": armed, "CVE-2026-6": armed, "CVE-2026-7": armed}
        rows = {c: self.ROW for c in lookup} | {"CVE-2026-5": {**self.ROW, "ssvc": "nnt"}, "CVE-2026-6": {**self.ROW, "published": "2025-12-31"}}
        self.assertEqual(sweep.pick(lookup, rows, {"CVE-2026-7"}, "2026-01-01"), ["CVE-2026-1", "CVE-2026-3"])

    def test_product_names(self):
        products = sweep.Products([c for c in catalog.load().components.values() if not c.fill], ROOT / "data")

        def rec(vendor, product, title="", text=""):
            return {"containers": {"cna": {"title": title, "affected": [{"vendor": vendor, "product": product}], "descriptions": [{"lang": "en", "value": text}]}}}
        self.assertEqual(products.of(rec("Ivanti", "Virtual Traffic Manager")), "ivanti-vtm")
        self.assertIsNone(products.of(rec("wp-manager", "wp-file-manager", "File Manager for WordPress")))


class RunSweep(unittest.TestCase):
    def test_a_lead_names_its_product_and_what_is_public(self):
        record = {"cveMetadata": {"cveId": "CVE-2026-1", "datePublished": "2026-05-01T00:00:00Z"}, "containers": {"cna": {
            "affected": [{"vendor": "Ivanti", "product": "Virtual Traffic Manager"}], "descriptions": [{"lang": "en", "value": "A bypass."}],
            "metrics": [{"cvssV3_1": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseSeverity": "CRITICAL"}}]}}}
        with mock.patch.object(sweep.cvebase, "read_year", lambda d, y: [{"cve": "CVE-2026-1", "published": "2026-05-01", "ssvc": "nyt"}] if y == 2026 else []), \
                mock.patch.object(sweep.notable, "_record", lambda cve, get: record):
            leads, unread, n = sweep.run(catalog.load(), {}, {"CVE-2026-1": {"u": ["x"]}}, ROOT / "data", "2026-01-01")
        self.assertEqual([(x["component"], x["armed"]) for x in leads], [("ivanti-vtm", ["nuclei"])])
        self.assertEqual((unread, n), ([], 1))


class NewInKev(unittest.TestCase):
    """`kev --new` is what starts a publish, so it must neither miss an entry nor keep naming one that can't arrive."""

    def new(self, ids, site):
        at = Path(tempfile.mkdtemp())
        head = "cveID,vendorProject,product,vulnerabilityName,dateAdded,shortDescription,requiredAction,dueDate,knownRansomwareCampaignUse,notes,cwes"
        (at / "kev.csv").write_text("\n".join([head, *(f"{i},V,P,N,2026-12-31,,,,Unknown,," for i in ids)]), encoding="utf-8")
        (at / "site.json").write_text(json.dumps({"cves": {c: {"k": "2026-01-01"} for c in site}}), encoding="utf-8")
        with mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(at / "out")}):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["kev", "--new", "--kev", str(at / "kev.csv"), "--site", str(at / "site.json")]), 0)
        return (at / "out").read_text(encoding="utf-8").strip()

    MANY = [f"CVE-2020-{n}" for n in range(10000, 11200)]

    def test_what_is_new(self):
        self.assertEqual(self.new([*self.MANY, "CVE-2026-160777"], self.MANY), "new=CVE-2026-160777")
        self.assertEqual(self.new([*self.MANY[:-1], self.MANY[-1] + " ", "CVE-2026-TBD"], self.MANY), "new=", "a stray space or a placeholder is no new entry")
        self.assertEqual(self.new(["CVE-2026-160777"], self.MANY), "new=", "a truncated download proves nothing")


class QuickRefresh(unittest.TestCase):
    """The run that a new KEV entry starts leaves out only the slow readings, and only it does."""

    def setUp(self):
        at = ROOT / ".github" / "workflows"
        self.refresh, self.feeds = ((yaml.safe_load((at / f).read_text(encoding="utf-8"))) for f in ("refresh.yml", "feeds.yml"))

    def test_what_a_quick_run_still_does(self):
        steps = [s for job in self.refresh["jobs"].values() for s in job.get("steps", [])]
        self.assertEqual({s["if"] for s in steps if "inputs.quick" in str(s.get("if", ""))}, {"${{ !inputs.quick }}"}, "the slow steps belong to the full run")
        kept = "\n".join(s.get("run", "") for s in steps if "inputs.quick" not in str(s.get("if", "")))
        skipped = "\n".join(s.get("run", "") for s in steps if "inputs.quick" in str(s.get("if", "")))
        self.assertTrue(skipped)
        for needed in ("xenolith build", "xenolith audit", "xenolith kev", "xenolith epss", "xenolith enrich", "xenolith community"):
            self.assertIn(needed, kept)
            self.assertIsNone(re.search(needed + r"(?! --)\b", skipped), needed)

    def test_the_job_that_starts_it_reads_nothing(self):
        job = self.feeds["jobs"]["publish"]
        self.assertEqual(job["permissions"], {"actions": "write"})
        self.assertFalse([s for s in job["steps"] if "uses" in s])
        self.assertEqual(self.feeds["jobs"]["kev"]["permissions"], {"contents": "read"})

    def started(self, new, runs):
        """What the job's script asks GitHub to start, with a `gh` that answers from `runs` and writes down what it is asked to post."""
        at = Path(tempfile.mkdtemp())
        (at / "runs.json").write_text(json.dumps({"workflow_runs": runs}), encoding="utf-8")
        gh = at / "gh"
        gh.write_text(f'#!/bin/bash\nif [[ "$*" == *POST* ]]; then echo "$*" >> {at}/posted; else cat {at}/runs.json; fi\n', encoding="utf-8")
        gh.chmod(0o755)
        script = self.feeds["jobs"]["publish"]["steps"][0]["run"]
        run = subprocess.run(["bash", "-eo", "pipefail", "-c", script], capture_output=True, text=True,
                             env={"PATH": f"{at}:{os.environ['PATH']}", "GH_REPO": "o/r", "NEW": new})
        self.assertEqual(run.returncode, 0, run.stderr)
        return (at / "posted").read_text(encoding="utf-8") if (at / "posted").exists() else ""

    @unittest.skipUnless(shutil.which("jq"), "needs jq")
    def test_when_a_refresh_is_started(self):
        def run(title="x", status="completed", event="workflow_dispatch"):
            return {"display_title": title, "status": status, "event": event}
        self.assertIn("inputs[for]=CVE-2026-1111 CVE-2026-2222", self.started("CVE-2026-1111 CVE-2026-2222", []))
        self.assertIn("CVE-2026-1111", self.started("CVE-2026-1111", [run(status="in_progress", event="push")]), "a push run refreshes nothing")
        self.assertEqual(self.started("CVE-2026-1111", [run(status="queued", event="schedule")]), "")
        tried = [run("Quick refresh for CVE-2026-1111")] * 3
        self.assertEqual(self.started("CVE-2026-1111", tried), "", "three starts are all an entry gets")
        self.assertIn("inputs[for]=CVE-2026-11111", self.started("CVE-2026-1111 CVE-2026-11111", tried), "another entry has its own three")
        self.assertEqual(self.started("$(touch /tmp/x) CVE-2026-1;id", []), "")


class Docs(unittest.TestCase):
    def test_no_placeholder_is_left(self):
        for name in ("README.md", "SCORING.md", "CONTRIBUTING.md", "CHANGELOG.md"):
            self.assertNotIn("@@", (ROOT / name).read_text(encoding="utf-8"), name)


if __name__ == "__main__":
    unittest.main()
