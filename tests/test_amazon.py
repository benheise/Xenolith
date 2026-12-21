"""Amazon: one supplier for its several names, and the Amazon Linux CSAF feed's settings."""

import csv
import json

import yaml

from xenolith import build, identity
from xenolith.__main__ import ROOT
from xenolith.model import make_assertion, write_ndjson
from xenolith.sources import csaf

FEED = next(p for p in yaml.safe_load((ROOT / "catalog" / "csaf_providers.yaml").read_text())["providers"]
            if p["name"] == "Amazon Linux")


def test_supplier_names_meet_on_one_page():
    key = identity.product_key
    assert key("Amazon", "Corretto") == key("Amazon Web Services", "Amazon Corretto") == "amazon/corretto"
    assert key("Amazon", "AWS Lambda") == key("Amazon Web Services", "AWS Lambda") == key("AWS", "Lambda")
    assert key("Amazon", "Linux 2 (AL2)") == key("Amazon Web Services", "Amazon Linux 2") == "amazon/linux-2"
    assert key("Amazon", "RDS Aurora") == key("Amazon Web Services", "Amazon Aurora")
    for short, name in (("ELB", "Elastic Load Balancing"), ("AWS SNS", "Simple Notification Service (SNS)"),
                        ("AWS SQS", "Simple Queue Service (SQS)"), ("AWS Kinesis Data Stream", "Kinesis Data Streams"),
                        ("AWS AWS Service Catalog", "Service Catalog"), ("AWS AWS Certificate Manager", "Certificate Manager"),
                        ("AWS AWS Certificate Manager Private CA", "Certificate Manager Private CA")):
        assert key("Amazon", short) == key("Amazon", name)
    # The tracker's OpenSearch is the managed service; the CVE records' is the open source engine
    assert key("Amazon", "OpenSearch") == key("Amazon Web Services", "Amazon OpenSearch Service") == key("AWS", "Amazon OpenSearch Service")
    assert key("AWS", "Opensearch") == "amazon/opensearch-engine"
    assert key("Amazon", "RDS") != key("Amazon", "RDS for Oracle")


def test_releases_of_amazon_linux_stay_apart():
    keys = {identity.product_key("Amazon Web Services", f"Amazon Linux {v}") for v in ("1", "2", "2023", "2027 Preview")}
    assert len(keys) == 4


def test_supplier_label():
    assert {identity.supplier_label(n) for n in ("Amazon", "AWS", "Amazon Web Services, Inc.")} == {"Amazon Web Services (AWS)"}
    assert identity.supplier_label("Cisco Systems, Inc.") == "Cisco Systems, Inc."   # no entry: the source's own spelling


def test_build_shows_one_supplier_name(tmp_path):
    rows = [make_assertion(component="openjdk", supplier=s, product=p, cves={}, status="present", evidence="tracker",
                           source="x", source_url="https://example.com/" + s, updated="2026-01-01")
            for s, p in (("Amazon", "Corretto"), ("Amazon Web Services", "Amazon Corretto"))]
    write_ndjson(tmp_path / "assertions" / "a.ndjson", rows)
    loaded = build.load_assertions(tmp_path)
    assert {(a["supplier"], a["product_key"]) for a in loaded} == {("Amazon Web Services (AWS)", "amazon/corretto")}


def test_registry_shows_the_label(tmp_path):
    write_ndjson(tmp_path / "spine" / "products.ndjson", [
        {"supplier": "AWS", "product": "loom", "cve_count": 1, "kev_count": 0, "cves": ["CVE-2026-1"], "kev_cves": {}, "cpe": []}])
    (sp,) = build.load_spine(tmp_path)
    assert (sp["supplier"], sp["key"]) == ("Amazon Web Services (AWS)", "amazon/loom")


def _doc():
    """The shape of an Amazon Linux VEX file: packages related to releases, "Amazon Linux" as the vendor."""
    rels = {
        "amzn1": ("Amazon Linux 1", ["httpd24-0:2.4.39-1.87.amzn1.src"]),
        "amzn2": ("Amazon Linux 2", ["java-17-amazon-corretto-1:17.0.21.1.2-1.amzn2.1.src",
                                     "java-17-amazon-corretto-1:17.0.21.1.2-1.amzn2.1.x86_64",
                                     "java-17-amazon-corretto-devel-1:17.0.21.1.2-1.amzn2.1.aarch64",
                                     "corretto8/java-1.8.0-amazon-corretto"]),
    }
    branches, relationships = [], []
    for rid, (name, pkgs) in rels.items():
        branches.append({"category": "product_name", "name": name, "product": {"name": name, "product_id": rid}})
        for p in pkgs:
            branches.append({"category": "product_version", "name": p.rsplit("/", 1)[-1], "product": {"name": p, "product_id": p}})
            relationships.append({"category": "default_component_of", "product_reference": p, "relates_to_product_reference": rid,
                                  "full_product_name": {"name": p, "product_id": f"{rid}:{p}"}})
    ids = [r["full_product_name"]["product_id"] for r in relationships]
    return {"document": {"publisher": {"name": "Amazon Linux"}, "title": "CVE-2026-114938",
                         "tracking": {"current_release_date": "2026-12-04T00:00:00Z"}},
            "product_tree": {"branches": [{"category": "vendor", "name": "Amazon Linux", "branches": branches}], "relationships": relationships},
            "vulnerabilities": [{"cve": "CVE-2026-114938",
                                 "product_status": {"fixed": ids[:-1], "known_not_affected": ids[-1:]}}]}


def test_feed_settings():
    (row,), cves = csaf.parse_advisory(_doc(), "https://example.com/a.json", {"CVE-2026-114938": "openjdk"}, FEED["name"],
                                       supplier=FEED["supplier"], skip_products=FEED["skip_products"], rpm_labels=FEED["rpm_labels"])
    assert cves == ["CVE-2026-114938"]
    assert (row["supplier"], row["product_key"], row["publisher"]) == ("Amazon Web Services", "amazon/linux-2", "Amazon Linux")
    assert row["version"] == ("fixed: java-17-amazon-corretto 17.0.21.1.2-1.amzn2.1; "
                              "not affected: corretto8/java-1.8.0-amazon-corretto")


def test_without_settings_the_parser_is_unchanged():
    rows, _ = csaf.parse_advisory(_doc(), "https://example.com/a.json", {"CVE-2026-114938": "openjdk"}, "Amazon Linux")
    assert {r["product"] for r in rows} == {"Amazon Linux 1", "Amazon Linux 2"}
    assert all(r["supplier"] == "Amazon Linux" and ".x86_64" in r["version"] or r["product"] == "Amazon Linux 1" for r in rows)


def test_package_labels_without_a_source_package():
    names = {"nginx1/nginx-1:1.30.7-1.amzn2.0.1.x86_64 nginx1/nginx-1:1.30.7-1.amzn2.0.1.x86_64",
             "nginx1/nginx-1:1.30.7-1.amzn2.0.1.aarch64 nginx1/nginx-1:1.30.7-1.amzn2.0.1.aarch64"}
    assert csaf._package_labels(names) == {"nginx1/nginx 1.30.7-1.amzn2.0.1"}


def test_crawl_passes_the_settings(tmp_path, monkeypatch):
    base = "https://example.com/vex/"
    monkeypatch.setattr(csaf.fetch, "get_text", lambda url, **k: '"2026/cve-2026-114938.json","2026-12-04T00:00:00Z"\n')
    monkeypatch.setattr(csaf.fetch, "get_json", lambda url, **k: {"distributions": [{"directory_url": base}]}
                        if url == FEED["metadata"] else _doc())
    from xenolith import catalog
    csaf.crawl_provider({**FEED, "found_via": "hand-listed"}, catalog=catalog.load(), data_dir=tmp_path)
    (row,) = [json.loads(line) for line in (tmp_path / "assertions" / "csaf" / "amazon-linux.ndjson").open()]
    assert row["product_key"] == "amazon/linux-2" and row["supplier"] == "Amazon Web Services"
    assert ".x86_64" not in row["version"]


def test_stored_feed_rows():
    rows = [json.loads(line) for line in (ROOT / "data" / "assertions" / "csaf" / "amazon-linux.ndjson").open()]
    assert rows
    for r in rows:
        assert r["product_key"] == identity.product_key(r["supplier"], r["product"])
        assert r["product_key"].startswith("amazon/linux-") and r["product"] != "Amazon Linux 1"


def test_bulletin_rows():
    url = "https://aws.amazon.com/security/security-bulletins/2026-189-aws/"
    with (ROOT / "community" / "assertions.csv").open(newline="") as fh:
        rows = {r["product"]: r["status"] for r in csv.DictReader(fh) if r["source_url"] == url}
    expected = {
        "fixed": ["AWS Lambda", "Amazon Athena", "Amazon Bedrock AgentCore"],
        "workaround": ["Amazon OpenSearch Service"],
        "not_affected": ["Amazon Redshift", "Amazon Athena Federated Query connectors"],
        "runtime_dependent": ["Amazon EC2", "Amazon ECS", "AWS Fargate", "AWS Batch", "Amazon Lightsail", "Amazon Athena JDBC driver"],
    }
    # Services AWS is still updating move from affected to fixed, so only their presence is checked
    updating = {"Amazon Aurora", "Amazon RDS", "Amazon Bedrock", "Amazon EMR Serverless", "AWS Glue", "AWS Lake Formation", "Amazon DocumentDB",
                "Amazon ElastiCache", "Amazon DynamoDB", "AWS Database Migration Service (DMS)", "Amazon Neptune"}
    assert {p: rows.get(p) for ps in expected.values() for p in ps} == {p: s for s, ps in expected.items() for p in ps}
    assert updating <= set(rows)
