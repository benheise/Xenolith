import unittest

from xenolith.sources import cvelist, enrich

HEADER = "cveID,vendorProject,product,vulnerabilityName,dateAdded\n"


def csv_text(n: int) -> str:
    return HEADER + "".join(f"CVE-2026-{i},V,P,N,2026-12-0{1 + i % 9}\n" for i in range(n))


def json_doc(n: int) -> dict:
    return {"catalogVersion": f"v{n}", "count": n,
            "vulnerabilities": [{"cveID": f"CVE-2026-{i}", "dueDate": "2026-12-12", "requiredAction": "Patch."}
                                for i in range(n)]}


class LoadKevCsv(unittest.TestCase):
    sources = ("https://cisa.example/kev.csv", "https://mirror.example/kev.csv")

    def test_larger_catalog_wins(self):
        pages = {self.sources[0]: csv_text(1821), self.sources[1]: csv_text(1815)}
        self.assertEqual(len(cvelist.load_kev(sources=self.sources, get=pages.__getitem__)), 1821)
        pages = {self.sources[0]: csv_text(1810), self.sources[1]: csv_text(1815)}   # a stale CISA copy
        self.assertEqual(len(cvelist.load_kev(sources=self.sources, get=pages.__getitem__)), 1815)

    def test_blocked_or_broken_source_falls_back(self):
        def get(url):
            if "cisa" in url:
                raise OSError("HTTP 403")
            return csv_text(1815)
        self.assertEqual(len(cvelist.load_kev(sources=self.sources, get=get)), 1815)
        pages = {self.sources[0]: "<html>Access denied</html>", self.sources[1]: csv_text(1815)}
        self.assertEqual(len(cvelist.load_kev(sources=self.sources, get=pages.__getitem__)), 1815)

    def test_no_source_raises(self):
        pages = {self.sources[0]: csv_text(20), self.sources[1]: "garbage"}
        with self.assertRaises(RuntimeError):
            cvelist.load_kev(sources=self.sources, get=pages.__getitem__)


class KevJson(unittest.TestCase):
    sources = ("https://cisa.example/kev.json", "https://mirror.example/kev.json")

    def test_larger_catalog_wins_and_fields_read(self):
        pages = {self.sources[0]: json_doc(1821), self.sources[1]: json_doc(1815)}
        data = enrich.kev_catalog(self.sources, get=pages.__getitem__)
        self.assertEqual(data["count"], 1821)
        got, meta = enrich.kev_fields({"CVE-2026-1820"}, data=data)
        self.assertEqual(got["CVE-2026-1820"]["due"], "2026-12-12")
        self.assertEqual(meta["count"], 1821)

    def test_fallback_and_failure(self):
        def get(url):
            if "cisa" in url:
                raise OSError("timeout")
            return json_doc(1815)
        self.assertEqual(enrich.kev_catalog(self.sources, get=get)["count"], 1815)
        with self.assertRaises(RuntimeError):
            enrich.kev_catalog(self.sources, get=lambda url: {"vulnerabilities": []})


if __name__ == "__main__":
    unittest.main()
