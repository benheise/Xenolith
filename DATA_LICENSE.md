# Data licensing

Xenolith's code is licensed under Apache-2.0 (see `LICENSE`). The data is not one work under one license. Every statement under `data/assertions/` and `docs/data/` names its source (`source` field), and each source's terms continue to apply to the records taken from it. The files under `data/spine/` (EPSS scores, KEV listings, CISA assessments, exploit indexes) carry no `source` field; their origins and terms are listed in [SCORING.md](SCORING.md#enrichment-sources-and-their-terms).

What is stored are facts and links: which product, which component, which version, which status, on which date, and where it says so. No advisory text, no rule text and no source document is redistributed.

## Statements about products (`data/assertions/`, `data/notices/`, `community/`)

| Source id | Origin | Terms |
|---|---|---|
| `ncsc-nl-php2shell` | [NCSC-NL/php2shell](https://github.com/NCSC-NL/php2shell) | EUPL-1.2 |
| `ncsc-nl-log4shell` | [NCSC-NL/log4shell](https://github.com/NCSC-NL/log4shell) | MIT |
| `cisa-log4j` | [cisagov/log4j-affected-db](https://github.com/cisagov/log4j-affected-db) | CC0-1.0 |
| `cisa-kev` | [cisagov/kev-data](https://github.com/cisagov/kev-data) | CC0-1.0 |
| `iis-inventory` | [malwarejake/nemesiis-vendor-watchlist](https://github.com/malwarejake/nemesiis-vendor-watchlist) | CC0-1.0 |
| `csaf` | Vendors' public (TLP:CLEAR) CSAF advisories | Each vendor's terms of use. Only factual statements (product, version, status, date, link) are extracted; advisory documents are not redistributed |
| `notices` | Vendors' public open source notices, OSS listings and SBOMs (see `catalog/notices.yaml`) | Each vendor's terms of use. Only component names and versions are extracted, as facts; license texts and documents are not redistributed. SPDX documents attached to container images and published by Kubernetes and Talos are CC0-1.0; TrueNAS publishes its SBOM page under CC BY-SA 4.0. Oracle's [website terms are stricter](#where-a-vendors-website-terms-are-stricter-than-its-files) |
| `community` | `community/assertions.csv` in this repository | CC-BY-4.0 |
| `cvelist` (product registry) | [CVE Program cvelistV5](https://github.com/CVEProject/cvelistV5) and [CISA KEV](https://github.com/cisagov/kev-data) | [CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse); KEV is CC0-1.0 |

The archives `xenolith-cyclonedx.zip` and `xenolith-spdx.zip` on the site, and what `python -m xenolith export` writes, are these lists in another format. Each file names its source, and its license where the publisher gives one for the list. SPDX files carry `CC0-1.0` as `dataLicense`, which the format requires; that covers only what this project added and not the list.

## Every CVE (`data/cves/`)

One line per published CVE, and the IDs that the CVE Program withdrew (`rejected.txt`). Dates, CNAs, scores and CISA's assessments are from the CVE Program's records ([CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse)); so are the products named by only one or two CVEs (`data/spine/products_few.tsv`), and what VulnCheck's own CVE records call exploited (`data/spine/vulncheck.tsv`: the mark and the date in the public record, not a copy of the VulnCheck KEV list, which has terms of its own). `data/spine/vulncheck_notes.tsv` has the CVE IDs that VulnCheck's [public weekly notes](https://docs.vulncheck.com/) name beside its list or its decoys, with the note's date and none of its text; `data/triage/` marks them as a lead. The titles in `data/triage/`, or the first words of the description where a record has no title, are the CVE Program's; its `threat` column is our score, which uses EPSS from FIRST. Scores marked `n` and the CPE names are from NVD. This product uses data from the NVD API but is not endorsed or certified by the NVD.

## What vendors say about every CVE (`data/statements/<feed>/`)

The folder name is the feed's `id` in [`catalog/statement_feeds.yaml`](catalog/statement_feeds.yaml), which also links each publisher's terms.

| Folder | Origin | Terms |
|---|---|---|
| `redhat` | Red Hat security data (CSAF VEX) | [CC BY 4.0](https://access.redhat.com/security/data): © Red Hat. Statuses are mapped to this project's letters and version wording is shortened |
| `suse` | SUSE CSAF VEX | [CC BY 4.0](https://www.suse.com/support/security/csaf/): © SUSE. Changed the same way; service packs listed once per module are folded |
| `ubuntu` | Ubuntu Vulnerability Data (OpenVEX) | [CC BY-SA 4.0](https://github.com/canonical/ubuntu-security-notices/blob/main/LICENSE): © Canonical. Changed the same way. **The files in `data/statements/ubuntu/` are offered under CC BY-SA 4.0**, so anything adapted from them must be shared alike |
| `kubernetes` | Kubernetes official CVE feed | CC BY 4.0 |
| `gke` | Google Kubernetes Engine security bulletins | CC BY 4.0 |
| `apple` | [SOFA](https://github.com/macadmins/sofa) by Mac Admins Open Source, from Apple's release notes | Apache-2.0 |
| `intel` | Intel's table of affected processors | 0BSD |
| `github` | [GitHub Enterprise Server release notes](https://github.com/github/docs) | CC BY 4.0: © GitHub. Only the release, its date and the CVEs are taken |
| `istio`, `solr`, `docker` | Istio's security bulletins, Apache Solr's OpenVEX file, Docker Hardened Images' OpenVEX files | Apache-2.0. Wording is shortened, and Docker's statements that rest only on an accepted risk, or on Debian planning no advisory, are left out |
| `debian`, `rti` | Debian security tracker, RTI Connext VEX | The publishers offer these files to machines, and we found no terms for reusing them. Only facts are taken, with a link |
| `amazon`, `microsoft`, `azurelinux` | Amazon Linux VEX, Microsoft's CSAF and VEX files | Facts only, with a link; [the companies' website terms are stricter](#where-a-vendors-website-terms-are-stricter-than-its-files) |
| `netapp`, `aix` | NetApp's advisory list, IBM's table of security fixes for AIX and VIOS | Facts only, with a link; [the companies' website terms are stricter](#where-a-vendors-website-terms-are-stricter-than-its-files) |
| `ncsc-nl` | NCSC-NL CSAF | Facts only, with a link; see the feed's `terms_url` |
| `vendors` | The CSAF advisories of about 60 vendors and coordinators | Each vendor's terms; facts only, with a link to the advisory. Palo Alto Networks' [website terms are stricter](#where-a-vendors-website-terms-are-stricter-than-its-files) |

### Where a vendor's website terms are stricter than its files

Amazon, Microsoft and Palo Alto Networks publish CSAF or VEX files for machines to read, announce them in a `provider-metadata.json` and mark them TLP:WHITE or TLP:CLEAR: disclosure is not limited, subject to copyright. Their general website terms, read on 24 December 2026, say something else:

- [AWS Site Terms](https://aws.amazon.com/terms/): the licence is for "personal use" and excludes "any use of data mining, robots, or similar data gathering and extraction tools"; the site "may not be reproduced, duplicated, copied" without consent, unless "otherwise specified by AWS in a separate license".
- [Microsoft Terms of Use](https://www.microsoft.com/en-us/legal/terms-of-use): "Unless otherwise specified, the Services are for your personal and non-commercial use", and information from them may not be copied, published or used for derivative works.
- [Palo Alto Networks Terms of Use](https://www.paloaltonetworks.com/legal-notices/terms-of-use): "personal and non-commercial internal use, except as otherwise may be indicated on this Site"; no part of the site may be reproduced or published without permission.

None of the three says which of the two applies to the files. Xenolith reads them because publishing CSAF is how a vendor asks tools to read its advisories, and it keeps facts only: product, version, status, date and link.

Two more lists are read without such an announcement:

- [NetApp Terms of Use](https://www.netapp.com/company/legal/terms-of-use/), read on 24 December 2026: the licence is "solely for your non-commercial internal use", and among what users may not do is "Use any robot, spider, scraper or other automated means to access the Site". The list is the one that NetApp's advisory site loads for its readers. The robots.txt there closes nothing.
- [IBM Terms of Use](https://www.ibm.com/legal/terms), read on 25 December 2026: "You may only use a crawler to crawl this Web site as permitted by this Web site's robots.txt protocol", "You may not mirror any of the content from this site on another Web site or in any other media", and the use allowed is "non-commercial in nature". The table is the file that IBM's own checking script for AIX and VIOS, FLRTVC, downloads. Its host, esupport.ibm.com, has no robots.txt.

That all five are read is the maintainer's decision of 25 December 2026.

One source of `notices` is read under the same conditions:

- [Oracle Terms of Use](https://www.oracle.com/legal/terms.html), read on 1 January 2027, for "the Oracle Web sites": "You agree not to use any robot, spider, scraper or other automated means to access the Site […] without Oracle's express written permission", and its materials "may be used solely for your personal, informational, noncommercial purposes" and "may not be redistributed". The component lists come from Oracle's licensing manuals on docs.oracle.com, whose robots.txt leaves those pages open. Only component names and versions are kept. That they are read is the maintainer's decision of 1 January 2027.

Anyone who reuses these statements has to weigh the terms for their own case.

## Open source advisories (`data/libraries/`)

| File | Origin | Terms |
|---|---|---|
| `nvd.tsv` | NVD's affected version ranges for projects outside package managers | U.S. government work; the NVD notice above applies |
| the others | [OSV.dev](https://osv.dev/)'s exports. The advisory's ID says who wrote it: `GHSA-` [GitHub Advisory Database](https://github.com/advisories), `PYSEC-` [Python Packaging Advisory Database](https://github.com/pypa/advisory-database), `GO-` [Go Vulnerability Database](https://vuln.go.dev/), `EEF-` Erlang Ecosystem Foundation: CC BY 4.0. `RUSTSEC-` [RustSec](https://rustsec.org/): CC0-1.0. `DRUPAL-` Drupal: MIT. `GRADLE-` Gradle: Apache-2.0 | Package name, advisory ID, CVE IDs and affected versions only; advisories without a CVE are left out |

[`catalog/library_names.yaml`](catalog/library_names.yaml) is this project's own work: names seen in the stored component lists, each matched to the package or project it stands for.

## Who uses a CVE, and detection rules (`data/signals/`)

Each file is an index: CVE, kind, ID, title and link. No rule's text is stored.

| File | Origin | Terms |
|---|---|---|
| `attack.tsv` | [MITRE ATT&CK](https://github.com/mitre-attack/attack-stix-data) | [ATT&CK terms of use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/). © The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. |
| `kev-attack.tsv` | [KEV to ATT&CK mappings](https://github.com/center-for-threat-informed-defense/mappings-explorer) | [Apache License 2.0](https://github.com/center-for-threat-informed-defense/mappings-explorer/blob/main/LICENSE.txt) |
| `ransomware.tsv` | [Ransomware Vulnerability Matrix](https://github.com/BushidoUK/Ransomware-Vulnerability-Matrix) | [CC BY 4.0](https://github.com/BushidoUK/Ransomware-Vulnerability-Matrix/blob/main/LICENSE). Will Thomas (BushidoUK) |
| `et-open.tsv` | [Emerging Threats Open](https://rules.emergingthreats.net/open/) | [BSD](https://rules.emergingthreats.net/open/suricata-7.0.3/LICENSE). The older rules in the same file that Snort published under the GPL (numbers 2100000 to 2103999) are left out of the index |
| `sigma.tsv` | [Sigma](https://github.com/SigmaHQ/sigma) | [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License) |
| `splunk.tsv` | [Splunk Security Content](https://github.com/splunk/security_content) | [Apache License 2.0](https://github.com/splunk/security_content/blob/develop/LICENSE) |
| `crowdsec.tsv` | [CrowdSec Hub](https://github.com/crowdsecurity/hub) | [MIT](https://github.com/crowdsecurity/hub/blob/master/LICENSE) |
| `signature-base.tsv` | [signature-base (YARA)](https://github.com/Neo23x0/signature-base) | [Detection Rule License 1.1](https://github.com/Neo23x0/signature-base/blob/master/LICENSE) |
| `sentinel.tsv` | [Microsoft Sentinel content](https://github.com/Azure/Azure-Sentinel) | [MIT](https://github.com/Azure/Azure-Sentinel/blob/master/LICENSE) |
| `elastic-rules.tsv` | [Elastic detection rules](https://github.com/elastic/detection-rules) | [Facts only, with a link](https://github.com/elastic/detection-rules/blob/main/LICENSE.txt) |
| `elastic-protections.tsv` | [Elastic Defend artifacts](https://github.com/elastic/protections-artifacts) | [Facts only, with a link](https://github.com/elastic/protections-artifacts/blob/main/LICENSE.txt) |
| `secops.tsv` | [Google SecOps rules](https://github.com/chronicle/detection-rules) | [Apache License 2.0](https://github.com/chronicle/detection-rules/blob/main/LICENSE) |

If you republish a subset of the data, filter by `source` and follow that source's terms. By contributing to `community/assertions.csv` you agree to license your contribution under CC-BY-4.0.

This summary is not legal advice.
