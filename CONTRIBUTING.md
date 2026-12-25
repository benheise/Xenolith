# Contributing to Xenolith

Xenolith answers one question: **which commercial products embed which third-party components?** Its value depends entirely on evidence, so every contribution must point to something others can check.

There are three ways to contribute data, from quickest to most thorough. All three go through a pull request, and every pull request is validated automatically.

- [1. Add a vendor notices document](#1-add-a-vendor-notices-document) (`catalog/notices.yaml`)
- [2. Add a sourced statement](#2-add-a-sourced-statement) (`community/assertions.csv`)
- [3. Submit an SBOM](#3-submit-an-sbom) (`community/sboms/*.cdx.json`)
- [Other changes](#other-changes): watchlist components, product aliases, CSAF providers, corrections, code
- [Before you open the pull request](#before-you-open-the-pull-request)

## Ground rules

- **Link to evidence.** Every row, document and SBOM needs a public source or a reproducible artifact. "I know this" isn't enough.
- **Only share what you may share.** Don't submit confidential documents, internal SBOMs, customer data, or scans of software whose license or your employer's policy forbids it. If in doubt, ask your legal or open source office first.
- **Products, not packages.** Open source libraries and their dependents are covered by deps.dev, OSV and ecosyste.ms.
- **Your words for notes.** Don't paste advisory text; summarize it.
- Contributions under `community/` are licensed **CC-BY-4.0**.

---

## 1. Add a vendor notices document

**Use this when** a vendor publishes a list of the open source components in a product: an "Open Source Used In …" document, an OSS listing, third-party notices, attributions, acknowledgments, or a published SBOM.

**File:** [`catalog/notices.yaml`](catalog/notices.yaml), under `documents:`.

```yaml
  - supplier: Example Networks          # the vendor, as it names itself
    product: Example Gateway OS         # the product, without the vendor's name
    version: "7.2"                      # product version the document covers (quote it)
    url: https://example.com/legal/gateway-os-7.2-open-source.pdf
    found_at: https://example.com/support/gateway-os-7.2   # the page that links the document
```

| Field | Required | Notes |
|---|---|---|
| `supplier` | yes | Vendor name |
| `product` | yes | Product name |
| `version` | yes | Product version or release line; use `"all"` if the document isn't versioned |
| `url` | yes | Direct, public, stable link. PDF, HTML, plain text, CycloneDX, SPDX, an Excel workbook or a Composer lock file |
| `member` | no | For a zip or tar.gz: a regex on the paths inside it. The files it matches are read as one list |
| `found_at` | strongly recommended | The vendor page that links the document (release notes, a documentation index, a legal page). It is the record's discovery path: it lets anyone retrace where the file came from, and find the next version when this one moves. When the link sits two clicks deep, give a list, outermost page first |

Every record in the census says how its source reached it (`found_via`): **hand-listed** (added to a catalog file like this one), **auto-discovered** (found by a `discover:` rule, a CSAF aggregator or a feed) or **community** (contributed under `community/`). Its `discovery_path` lists the pages that led to the document, and `sha256` is the hash of the bytes it was read from. Product pages on the site show all three. `python -m xenolith provenance` lists the hand-listed documents still missing `found_at` (the scanner's corpus is checked in benheise/xenolith-scanner).

If the vendor has an **index page** linking a document per product or version, add a `discover:` rule instead (see the Palo Alto Networks rule in the same file) so new versions are picked up automatically.

Check it locally:

```bash
python -m xenolith notices --only "Example Networks"
```

The output says how many components were extracted and by which parser. If it says `0 components`, open an issue with the URL; the parser may need a new format.

## 2. Add a sourced statement

**Use this when** you have a public vendor statement about one product and one component: a security advisory, KB article, release note, support forum answer from the vendor, or a VEX document.

**File:** [`community/assertions.csv`](community/assertions.csv). One row per product and component. The header must stay exactly:

```
component,supplier,product,versions,status,cves,evidence,source_url,date,notes,exploitation
```

| Column | Required | Allowed values / format |
|---|---|---|
| `component` | yes | An `id` from [`catalog/components.yaml`](catalog/components.yaml), e.g. `brotli`, `php`, `log4j-core` |
| `supplier` | yes | Vendor name |
| `product` | yes | Product name |
| `versions` | no | Product versions the statement covers, free text: `7.2.0 to 7.2.9; fixed in 7.2.10` |
| `status` | yes | `affected`, `workaround`, `fixed`, `under_investigation`, `runtime_dependent`, `not_affected`, `present`, `absent`, `unknown` |
| `cves` | no | Space-separated CVE IDs from that component's watchlist entry. Leave empty for composition-only facts |
| `evidence` | no | `vendor-advisory`, `vendor-sbom`, `notices-file`, `binary-scan` or `community` (default) |
| `source_url` | yes | `https://` link to the evidence |
| `date` | yes | `YYYY-MM-DD`, the date the source made the statement |
| `notes` | no | Short context in your own words |
| `exploitation` | no | Empty, or `exploited`, `attempted`, `demonstrated_preauth`, `demonstrated_postauth`. See below |

What the statuses mean:

| Status | Use when the source says |
|---|---|
| `affected` | The product is vulnerable and no fix is available yet |
| `workaround` | Vulnerable; only a mitigation is available |
| `fixed` | The product contained the component and a fixed version is available |
| `under_investigation` | The vendor is still checking |
| `runtime_dependent` | The product runs on a copy the customer installs (patch the host). With no CVE, it records only that the product runs on the component, such as IIS from the vendor's install requirements |
| `not_affected` | Not affected (component may or may not be present) |
| `present` | The component is in the product; no CVE is assessed |
| `absent` | The component is not in the product |

**Exploitation** is a separate signal from the status, because a product can have a fix out and still be the one attackers are breaking into. It is the strongest reason to patch a product now, so the bar is a named source that says it about this product, not about the vulnerability in general.

| Level | Use when a named source says | Not enough |
|---|---|---|
| `exploited` | This product was compromised in the wild through this CVE (the vendor, a national CERT, CISA KEV naming the product, or an incident responder). For a self-hosted open-source server, a named flaw's exploit fired at a researcher's decoy of that product also counts (see the watchlist rules) | The CVE is in KEV but the report names another product |
| `attempted` | Exploit attempts aimed at this product were observed, with no confirmed compromise | Internet-wide scanning or honeypot hits that are not tied to a product |
| `demonstrated_preauth` | A researcher has a working exploit for this product that needs no login, even if it is private | A crash-only proof of concept |
| `demonstrated_postauth` | The same, but the exploit needs a login | |

Put the level on a row whose `source_url` is the report itself (usually a `community` evidence row beside the vendor's own row), with the CVE in `cves`. The site shows the strongest level on every statement for that product and lists those products first. Raise a level when a better source appears; never lower `exploited` because attacks went quiet. Do correct a row whose source turns out not to say the product was compromised, and say so in its note.

Examples:

```csv
brotli,Example Networks,Example Gateway OS,7.2.0 to 7.2.9,fixed,CVE-2026-111497,vendor-advisory,https://example.com/psirt/EX-2026-014,2026-10-29,Fixed in 7.2.10
php,Example Networks,Example Console,,absent,,vendor-advisory,https://example.com/kb/123,2026-10-24,Console is Java; no PHP runtime
openssl,Example Networks,Example Gateway OS,7.2,present,,notices-file,https://example.com/legal/oss-7.2.pdf,2026-06-01,Bundles OpenSSL 3.0.13
```

## 3. Submit an SBOM

**Use this when** you have a **CycloneDX** SBOM of a product: one the vendor published, or one you produced by scanning software you're permitted to analyze **and** to share the results of (a public download, a container image, your own company's product with approval).

**File:** `community/sboms/<supplier>/<product>--<version>.cdx.json` (the `prepare` command below picks this path for you). A complete, valid example: [`community/examples/example-binary-scan.cdx.json`](community/examples/example-binary-scan.cdx.json).

Required content:

| Where | Field | Rule |
|---|---|---|
| top level | `bomFormat`, `specVersion` | `"CycloneDX"`, 1.4 to 1.7 |
| `metadata` | `timestamp` | When the SBOM was produced (ISO 8601) |
| `metadata` | `tools` | The tool(s) that produced it, e.g. `syft`, `cdxgen`, `xenolith-scan` |
| `metadata.component` | `name`, `version` | The **product** and its version |
| `metadata.supplier` (or `metadata.component.supplier`) | `name` | The **vendor** |
| `components[]` | `name`, `version` | The embedded components. Versions strongly recommended |
| `metadata.properties` | `xenolith:evidence` | `binary-scan` (you scanned it) or `vendor-sbom` (the vendor published it) |
| `metadata.properties` | `xenolith:artifact` | What was analyzed: file name, download URL or image digest |
| `metadata.properties` | `xenolith:artifact_sha256` | Required for `binary-scan`: SHA-256 of the analyzed file, so others can reproduce it |
| `metadata.properties` | `xenolith:source_url` | Public `https://` link: the vendor's SBOM (required for `vendor-sbom`) or the download page (recommended for `binary-scan`) |
| `metadata.properties` | `xenolith:attestation` | Must be `"yes"`: you confirm you're permitted to share this component list |

Limits: 8 MB per file, 25,000 components. Submissions are CycloneDX; `prepare` below converts SPDX JSON for you.

What happens next: the SBOM becomes an inventory just like a notices document. Its full component list becomes searchable on the site, and watchlist components in it appear on the product's page as statements with evidence type `binary-scan` or `vendor-sbom`, flagged when a listed version falls in a CVE's affected range.

**Producing one.** The quickest way is [`xenolith-scan`](https://github.com/benheise/xenolith-scanner): `xenolith-scan scan <artifact>` unpacks the installer, firmware image, archive or disk image, detects components (Syft, the fingerprint pack, notices files inside the product), asks you to confirm the product identity and writes `xenolith-out/submission.cdx.json` ready for this section, plus a local `report.html` and `not-inspected.txt`. `xenolith-scan review xenolith-out` lets you keep or drop findings below the 0.7 confidence line (Xenolith makes statements only from findings at or above it; the rest stay searchable in the inventory), and `xenolith-scan submit xenolith-out --attest` opens the pull request with `gh` or prints the upload path. Signed builds for Linux, macOS and Windows are on the scanner's [releases page](https://github.com/benheise/xenolith-scanner/releases), or install it with `go install github.com/benheise/xenolith-scanner/cmd/xenolith-scan@latest` (Go 1.26).

The Python pieces still work and take other scanners' output. Two commands, both offline. `fingerprint` looks through a firmware image's extracted files, an installation folder or an archive (zip, jar, war, tar, tgz, nested to any depth) for the watchlist components, including statically linked and shaded copies, and writes CycloneDX. `prepare` turns that, or the output of any other scanner, into a submission: it fills in the product and the `xenolith:` properties, computes the artifact's SHA-256, keeps only component name, version, purl and CPE (so paths, user names and build directories from your machine never reach the pull request), validates the file and lists the watchlist components it found.

```bash
# 1. Unpack if needed, then scan
unblob -e ./extracted acme-fw-7.2.9.bin                       # firmware image (optional helper)
python -m xenolith fingerprint ./extracted -o scan.cdx.json    # watchlist components, with evidence
# or a broad inventory from another scanner:
# syft scan dir:./extracted -o cyclonedx-json=scan.cdx.json
# cve-bin-tool ./extracted --sbom-type cyclonedx --sbom-output scan.cdx.json
# blint sbom -i ./extracted -o scan.cdx.json

# 2. Turn it into a submission
python -m xenolith prepare scan.cdx.json \
  --supplier "Acme Networks" --product "Acme Gateway OS" --version 7.2.9 \
  --artifact acme-fw-7.2.9.bin --product-type firmware --attest
# -> community/sboms/acme-networks/acme-gateway-os--7-2-9.cdx.json
```

`fingerprint` prints each finding with its confidence and where it was found, so you can check it before submitting. Findings without a version (a shaded class, Brotli's built-in dictionary in a stripped binary) are reported as present with the version unknown. Leave out `--attest` until you've confirmed you may share the list; the file is written but marked not ready. For a vendor-published SBOM, pass `--evidence vendor-sbom --source-url https://...` instead. [The scanner's design doc](https://github.com/benheise/xenolith-scanner/blob/main/docs/design.md) describes `xenolith-scan`, which does both steps in one.

---

## The wanted list

[`catalog/wanted.yaml`](catalog/wanted.yaml) lists widely deployed products whose component lists we tried to collect and couldn't, shown on the site's [Wanted page](https://benheise.github.io/Xenolith/#w=all). Each entry says what's blocking it (login, in-product only, blocked downloads, no public list), where the list usually lives for someone with access, and our best guesses at what it contains.

**Helping with an entry.** If you can see inside one of these products, the entry's "where" line says where to look. Contribute what you find the usual way: a notices URL (section 1), a sourced statement (section 2) or an SBOM (section 3). When a component list arrives for the product, the build moves the entry to "Now verified" automatically; a sourced statement about one component shows on the entry as already verified and replaces the guess about it.

**Guesses are not data.** They appear only on the Wanted page, never on product or component pages, and never count as evidence. Each guess needs a `confidence` and a `basis`:

| `confidence` | Use when |
|---|---|
| `named` | The vendor named the component publicly (an advisory, KB article, old notices, a support page), but there's no complete, current list. Give the `source` link |
| `likely` | Strong inference: the platform or runtime makes it near-certain (a Photon OS appliance has glibc and OpenSSL; an Electron app has Chromium's libwebp) |
| `possible` | Weaker inference worth checking |

**The research queue.** [`catalog/research_queue.yaml`](catalog/research_queue.yaml) lists widely deployed, customer-run products nobody has researched yet, picked from analyst and review-site rankings (Gartner Magic Quadrants and Peer Insights, G2) and from products with CISA KEV entries but no component data. If you know where one of them publishes its notices, add the notices to `catalog/notices.yaml` and remove the queue entry; if it turns out to be blocked, move it to `wanted.yaml` with guesses. Quote any value that contains a comma.

**Adding an entry.** Add the product under its vendor with `product`, `key` (the product key from the site's URL, `#p=<key>`, so the entry links to the existing page), and at least one guess. Use `component:` for watchlist ids and `name:` for anything else. If a vendor statement already settles a component, add it to `community/assertions.csv` instead of guessing. `python -m xenolith community --check` validates the file.

---

## Other changes

**What belongs on the watchlist.** The census stores every component a vendor lists; the watchlist is the subset that gets version-range checks and vendor statements. A component belongs on it when it is shared (see below; notable flaws in single products have their own rule) and it has a critical or high-severity bug reachable over the network that meets at least one of these:

- it is exploited in the wild (CISA KEV or another credible report);
- it has a name or exploit code: public exploit or proof-of-concept code, exploit code the vendor says exists (in its advisory or its CVSS exploit-maturity metric, as Fortinet marks it), or a commercial exploit module (Core Impact's for HTTP.sys CVE-2026-47291) all count (Ben's decision, 11 December 2026);
- it has set off a wave of vendor advisories, with several unrelated vendors publishing statements about it.

"Reachable over the network" is read from the CVE record: the CVSS attack vector must be Network (`AV:N`). The CNA's score decides, or CISA's ADP score when the CNA gives none, and the newest CVSS version in the record when it has more than one. How a product that embeds the component exposes it doesn't change the answer: a library bug the record rates local because a user has to open a file stays out even where a server parses such files for anyone (librsvg CVE-2026-96889 behind Next.js's image optimizer). A record with no CVSS score at all waits in the candidates file as `needs-decision`.

**Critical flaws in vendor engines go on at publication** (Ben's decision, 11 December 2026). A vendor engine's flaw rated 9.0 or higher, with a network attack vector, no privileges required and no user interaction (`AV:N`, `PR:N`, `UI:N` in the record's CVSS), joins the watchlist when it is published, without waiting for exploitation, a name or exploit code: edge appliances are attacked within days. NetScaler's three December 2026 criticals and FortiManager CVE-2026-126260 went on this way. A flaw that needs a user to act (`UI:R`, or `UI:P`/`UI:A` in CVSS 4.0), such as a cross-site request forgery, stays an ordinary candidate until exploitation or exploit code is reported (Ben's decision, 12 December 2026). Open-source servers keep their own bar, below.

Three more readings of the bar (Ben's decisions, 10 December 2026):

- **Denial of service counts.** A high-severity flaw that lets anyone take an internet-facing server down belongs on the same terms as code execution; an outage is a serious impact in itself (the React Server Components flaws that followed React2Shell).
- **Application-dependent framework bugs count.** A framework flaw that is only reachable when the application uses a particular feature (Django4shell needs a GeoDjango RasterField in the admin) still belongs; the incident `note` says which feature has to be exposed, so a flagged product can be checked quickly.
- **A reported chain is tracked whole.** When some steps of a chain are on the watchlist, its remaining critical and high steps go with them even if no source names them as exploited (GeoServer's WFS stored query chain). Steps below high severity stay out.

"Shared" means one of three things:

- **A third-party component** that products from different vendors commonly bundle (Log4j, OpenSSL, nginx). "Commonly" is measured, not guessed: the component is listed in at least two of the stored vendor inventories. An exploited library vendors rarely list is the exception (Ben's decision, 23 December 2026): a library, framework or SDK that products build in, with a flaw rated 7.0 or higher in CISA KEV, counts as shared even when no stored inventory lists it (Next.js, ADOdb, PrimeFaces, GoAhead, the Realtek router SDKs). It matches products only when a vendor names it. An OT runtime that device makers build into their own controllers, panels and gateways (the CODESYS Control runtime) counts as shared without that measure, because the stored inventories come from IT and appliance vendors and never list it.
- **A vendor's own engine** that the vendor ships across several of its product lines and reports on product by product: the F5 Traffic Management Microkernel in BIG-IP modules and BIG-IP Next, FortiOS code in FortiProxy and FortiSwitchManager, the VPN engine behind Ivanti Connect Secure, Policy Secure and ZTA gateways. One bug there puts several products on the list at once, and the vendor's advisory is the only place that says which. Separate product lines built on one codebase count as such an engine, even when CISA KEV files them under a single product name (FortiManager and FortiAnalyzer; Ben's decision, 10 December 2026). A flaw in a single product with no shared engine doesn't qualify here; it has its own, higher bar, below.
- **A widely deployed open-source server** that organisations run themselves and that hosting panels, container catalogs and NAS app stores repackage (WordPress, Drupal, Roundcube, Cacti), even when no stored inventory lists it. The stored inventories come from appliance and enterprise vendors, so they rarely list these, yet attackers go after them in bulk and threat feeds report their named flaws ("wp2shell") alongside the library ones. The bar is higher than for the other two: the flaw must be exploited in the wild, shown by CISA KEV or by a vendor, national CERT or incident responder that names the software; a name or a public exploit alone isn't enough. A compromise captured on a real instance counts, including decoy instances a researcher runs (VulnCheck's OpenEMR canaries, with web shells planted); so does a working exploit for a named flaw fired at a decoy of that product, when the researcher names the flaw and shows the attack (LiteLLM CVE-2026-145672, Ben, 23 December 2026). Say in the note that it was a decoy and whether anything was taken. Probing alone doesn't count (GeoServer's jsonArrayContains). A server that one company develops and sells a commercial edition or hosting of still counts when organisations self-host the open-source code at scale (GitLab CE, Zimbra, Magento Open Source, Langflow, LiteLLM, Zammad). Group the comment above these entries in `components.yaml`. A commercial product built on one (cPanel's WP Squared) is still a single product.

**Notable critical flaws in single products belong too** (Ben's decision, 23 December 2026, after MongoDB Ops Manager's password-reset flaw, CVE-2026-155101, was missed). A product with no shared component goes on the watchlist under its own name when all of these hold:

- **It could broadly affect enterprises, and the customer can run it on-premises or on its own equipment** (scope set by Ben, 23 December 2026). That includes servers and appliances, software with an on-premises edition (SharePoint Server, Exchange Server), desktop operating systems, browsers, VoIP phones, and widely used plugins and extensions. It leaves out services that exist only in the vendor's cloud (Microsoft 365, other SaaS), editions and devices an enterprise shouldn't be running (Windows Home, home routers), iOS and Android, and small projects.
- **The flaw is critical and needs no login or user action:** 9.0 or higher with `AV:N`, `PR:N` and `UI:N` in the record's CVSS. An exploited flaw has a lower bar, below.
- **It is notable:** it is exploited (CISA KEV, the vendor, a national CERT or an incident responder), or exploit code for it is public, or a security news outlet or a national CERT has covered that flaw itself, not only in a roundup. Coverage puts a flaw on the watchlist; it never sets an exploitation level.

**A confirmed exploited flaw needs only 7.0** (Ben's decision, 23 December 2026). In a product within that scope, a flaw rated 7.0 or higher goes on when it is exploited (CISA KEV, the vendor, a national CERT or an incident responder), even if it needs a click, a login, local access or a nearby network: a Windows privilege escalation, a malicious Office document, a Cisco Unified CM flaw rated 8.2. A public exploit or news coverage alone isn't enough for these. The same goes for shared components; open-source servers keep the bar above, except that an exploited flaw may need a click or a login.

The rule covers flaws published, listed in KEV or first covered from 16 December 2026 on, plus the KEV backfill below. Once a product is listed, all its KEV flaws rated 7.0 or higher go on too. Its other flaws don't, and don't need a candidate entry. Such an entry has `notices_names: []` and no `affected:` ranges, like a vendor engine, and sits under the "Single products" heading in `components.yaml`. When coverage is the only thing making a flaw notable, say so in the incident `note`.

**The KEV backfill** (Ben's request, 23 December 2026) applied the watchlist's rules to every CISA KEV entry, however old, in two passes: first the flaws reachable over the network with no click, then, by Ben's decision the same day, the rest rated 7.0 or higher and the exploited libraries. The score and vector are those in the CVE record, or NVD's when the record has none. A KEV entry filed under several Apple products went on under `macos` only when the record or KEV names macOS. Left out: flaws rated below 7.0, retired products (Flash Player, Internet Explorer, Silverlight), niche products, home and phone products, cloud-only services, compromised software releases, and flaws in a protocol rather than a product (HTTP/2 Rapid Reset, SLP). One exception by Ben's decision: Zerologon (CVE-2020-1472) is on, as `netlogon` (Samba shares the flaw), although Microsoft's score in its record is 5.5 with a local vector. These entries carry `cve_watch: false`, which keeps them out of the daily CVE list check, and no `security_page`, which keeps their page off the daily reading list; new flaws in them arrive through KEV and `notable`. Each has a CISA relay row for exploitation and a row for each flaw with the affected versions and the vendor's advisory. A row is `vendor-advisory` only when that page was opened and names the CVE; otherwise its source is the CVE record and the note links the vendor's page.

**The rest of KEV.** Ben asked on 24 December 2026 for every KEV entry to be in the census. The flaws that the rules above leave out go into [`catalog/kev_rest.yaml`](catalog/kev_rest.yaml), which `python -m xenolith kev --fill` writes in the daily refresh; don't edit it by hand. A flaw in a product the watchlist already has joins that entry, and the others get one entry per product, named as CISA names it (`kev-<vendor>-<product>`). They have a page, a card, a score and a CISA relay row. Nobody has reviewed them, so they give no version ranges, they don't compete for the Threats top 15, and `candidates`, `advisories`, `notable` and `kev --coverage` still treat them as open. Add a flaw to `components.yaml` to give it a full entry: the next run drops it from this file. The limits below don't apply to it.

A first-party engine never shows up in a notices file, so its entry has no `notices_names` and needs no `affected:` ranges (there is nothing to range-check; the versions go in each statement), and its statements all come from the vendor's advisories. Name the entry after the engine or the product family (`f5-tmm`, `fortios`), and say in a comment which product lines share it.

CISA KEV is one signal among these, never the filter: Java4Shell, NGINX2Root and Squidbleed were added before any KEV listing. Look for candidates in oss-security, critical GitHub advisories, vendor advisory waves, named-vulnerability coverage (the "2Shell" family) and KEV, and rank them by how many products in the stored inventories list the component. `python -m xenolith kev --coverage` lists the products with KEV entries from the last 180 days that the watchlist doesn't cover, with KEV's spellings of one product counted together. New flaws in components already on the watchlist need their own check, because a critical advisory with no exploitation is in neither KEV nor the news: `python -m xenolith advisories` asks OSV for critical and high advisories published in the last few days (`--days`, default 3) for every watchlist component with an npm, Maven, PyPI, RubyGems, Go, NuGet or Packagist purl, and lists those whose CVEs are neither on the watchlist nor in the candidates file. Projects often file advisories under more than one package (GeoServer under gs-main, gs-wfs-core, gs-restconfig, gs-sec-jdbc and more), so it also asks about the purls in a component's optional `osv_packages` list and about sibling packages its own advisories name (the same Maven group or a group below it, the same npm scope). Add a package to `osv_packages` when a project's advisories land somewhere else. Each one it lists is added to its component or recorded as a candidate. Components with a generic or GitHub purl (Apache httpd, OpenSSL, nginx, the vendor engines) aren't in OSV, so the same command also reads the CVE list itself, for them and for any package component that lists `cve_products` (OSV gets some projects' flaws late or never: Grafana, Langflow, LiteLLM): every record published in the window (from cvelistV5's end-of-day archives and, for today, its delta log) whose `affected` block names one of the component's products as listed in its `cve_products`, rated high or critical by the CNA's CVSS score or CISA's when the CNA gives none, with a network attack vector (`--any-vector` lists the rest, `--no-cvelist` skips this part). Apache httpd's CVE-2026-119618 went a month unseen before this existed. `cve_products` entries name the component the way CNAs write it: `{vendor: Apache Software Foundation, product: Apache HTTP Server}` (a list is a set of alternatives, a trailing `*` matches by prefix), `{package: httpd}` for records that list distribution packages (Red Hat's), `{cpe: vendor:product}`, or `{vendor: Microsoft, title: HTTP.sys}` for records whose products are Windows builds; the keys in one entry must all match, and the component's own `cpe` always counts. A placeholder vendor ("n/a") matches any vendor. The browsers carry `cve_watch: false`: CISA scores nearly every browser bug 9.6, and their exploited flaws arrive through KEV. The daily watch also reads these projects' own security pages, since a record can lag the advisory by days and some flaws are exploited before they have a CVE: `python -m xenolith security-pages` lists them, one line per page (a component's `security_page`, or its `upstream` when that is already the advisory page). A component without a package purl needs one of the two pointing at its advisories. A component with a package purl is listed too when its `security_page` is not a GitHub advisory page, because OSV only carries advisories that reach the GitHub Advisory Database or a CVE record: Apereo CAS posts its disclosures on its blog with neither, and its 4 December 2026 disclosure went unseen for nine days.

**Candidates.** A flaw that is considered and not added goes in [`catalog/candidates.yaml`](catalog/candidates.yaml) with the reason and what would change it: no CVE yet, no exploitation yet, a follow-up, a judgement call, or a stated limit. Every daily watch rechecks the file, so a flaw left out one day as "not exploited" comes back when that changes. A flaw exploited before it has a CVE goes onto the watchlist under its advisory ID (see "Add a component to the watchlist"); `waiting-for-cve` is left for flaws with no public advisory yet. When a candidate is added to the watchlist, delete its entry (or its CVE, from an entry several flaws share) in the same change; `community --check` rejects a candidate whose CVE is already on the watchlist. Related flaws from one vendor bulletin or release can share an entry. A `not-exploited` entry is searched for exploitation for 30 days after its last change (the later of `since` and `checked`); after that it is dormant and comes back only through KEV (the coverage report marks candidates), the advisory check or another lead, so the daily search stays proportionate (Ben's decision, 11 December 2026). `python -m xenolith candidates` lists the active entries and counts the rest.

Four limits apply however serious the bug is:

- **A version check has to mean something.** If fixes mostly ship as backports or depend on how the product was built (the Linux kernel, polkit, the musl-only OpenSSH bug), a version range would flag nearly every product, so never give it one, and leave the flaw out unless it is exploited or meets the rule for notable critical flaws. A Linux kernel flaw that does goes under `linux-kernel`, which has no ranges and no notices names, and products are listed only from their vendors' own statements. `gnu-bash` (Shellshock) is tracked the same way, and `polkit` (PwnKit) is too, with `unranged: true`. The OpenSSH bug stays out (it depends on the C library), and so does ProFTPD (Ben, 10 December 2026).
- **One CVE, one component.** A protocol bug shared by many implementations (HTTP/2 Rapid Reset) doesn't fit.
- **The name has to match cleanly.** If another package shares the name and its version numbers overlap (Axis 1 and Axis2, the MongoDB server and its drivers), match only unambiguous names or leave it out.
- **The bug has to matter to someone who runs the product.** Bugs that need the embedding application to misuse the library in an unusual way (most prototype-pollution findings) are low priority; say so in the incident `note` when a condition applies. A framework bug reached through an ordinary feature the application may expose (Django's RasterField, its range and in lookups) is not misuse and does belong, with the condition in the note.

**Every other CVE** has a page too, with a line of its own instead of a watchlist entry. Four stores feed it, none of them written by hand:

| Store | Holds | Written by | Configured in |
|---|---|---|---|
| `data/cves/<year>.tsv` | Every published CVE: date, CNA, CVSS score and who gave it, CISA's SSVC answers | `spine --cves <archive> --nvd modified` | |
| `data/cves/rejected.txt` | The IDs the CVE Program withdrew. A vendor's old statement on one keeps its page, which says so, and counts in no list | the same | |
| `data/spine/products_few.tsv` | The products that only one or two CVEs name, so a search finds them. The registry (`products.ndjson`) holds those with three or more, or one in KEV | the same | |
| `data/statements/<feed>/` | What vendors say about each CVE, product by product | `statements` | [`catalog/statement_feeds.yaml`](catalog/statement_feeds.yaml), and [`catalog/csaf_providers.yaml`](catalog/csaf_providers.yaml) for its `vendors` feed |
| `data/libraries/` | The affected versions of open source packages, to compare with stored component lists | `libraries`, and `spine --nvd` | [`catalog/library_names.yaml`](catalog/library_names.yaml) |
| `data/signals/` | Who uses a CVE, and which detection rules name it | `signals` | [`catalog/signal_sources.yaml`](catalog/signal_sources.yaml) |

The site's files for them (`docs/data/cve/`, `product_cves/`, `library_cves/` and the others in `.gitignore`) are made when the site is published and are not committed. Run `build` to see them locally.

**Add a statement feed.** A feed belongs here when the publisher is the vendor, or relays vendors with the vendor named, and says product by product whether a CVE affects it. Read the terms first and put them in `terms` and `terms_url`: a source whose terms forbid automated reading or reuse stays out, however good it is, and a source that is only blocked follows the rule for sources that refuse automated clients, below. One case is open. A vendor's general website terms can forbid robots or copying while the vendor publishes CSAF or VEX files for machines to read (Amazon, Microsoft, Palo Alto Networks). Those files are read, for facts only, and `DATA_LICENSE.md` [quotes both sides](DATA_LICENSE.md#where-a-vendors-website-terms-are-stricter-than-its-files); point `terms_url` at the website terms, not at the file, and leave a new case of this kind to the maintainer. Then add an entry with its `kind` (a file per CVE with a list of changes, advisories that cover several CVEs, or one file that holds everything) and a reader in `xenolith/statements/readers.py` or `tables.py`, with a test. A reader turns the publisher's words into one of nine statuses: affected with no fix named, no fix planned, workaround only, investigating, fixed, affected with the fix not stated (the source lists affected versions and never says whether a fix exists, as NCSC-NL does), not affected in part, not affected, or component not present. Four rules matter most. Never read silence as "not affected": a product the document doesn't name gets no row. Never let a statement on one version, package or edition clear a whole product: that is "not affected in part". Check what the vendor's own words mean before mapping them: Palo Alto Networks writes "None" for "no version is affected", Toradex files flaws it won't fix under not affected, and half of Docker's "not affected" only repeats that Debian plans no advisory (those are left out). And never go by a remediation's category alone: Cisco files "will not release software updates" as a vendor fix, CISA files updates as mitigations, and two thirds of Red Hat's workarounds only say that there is none. `xenolith/statements/remedies.py` reads the text as well, and `subjects.py` which product a sentence is about: a file often lists one product's fix beside another product's flaw. "Fixed" needs a sentence that offers the fix to that product; anything less clear is "affected, fix not stated". A vendor that publishes CSAF needs only an entry in `csaf_providers.yaml`.

**When a feed is read.** The daily refresh reads what changed since the last run for 45 minutes at most (`statements --minutes`); what is left waits for the next day. A feed with a file per CVE reads the oldest change first, the `vendors` feed the newest advisories first. The feed, and the vendor in it, that has waited longest has its turn first, and a file that couldn't be read goes to the end of the line. A host that doesn't answer, or says it wants fewer requests, ends that feed's run and no other's.

An advisory the vendor withdraws, or one that no longer names a CVE, takes its statements with it. An empty or unreadable answer never does: the stored statements stay. Where a vendor keeps two files for one CVE (Azure Linux), the newer one counts. Red Hat has two sets of files in two formats: the older set is read, and the newer one only for the CVEs that the older lacks. When more than 2% of a feed's CVEs, or of one vendor's advisories, would lose every statement in one run, the stored ones are kept and the log says so: a changed file format does that far more often than a vendor that changes its mind. After a look, `statements --full --only <feed>` accepts it. Microsoft's two feeds read at most 400 files a day each, so they can run behind: 1,306 of its advisories changed on Patch Tuesday, 8 December 2026, which is four days of reading, and its Azure Linux files change by about 300 a day. The About page says how many files each feed has still to read.

**Does it say what the vendor says?** On 24 and 25 December 2026 independent reviewers found about 2,000 statements that said "Fix released" where the vendor had only announced an update, had refused one, or had one for other models. `python -m xenolith audit` is there so that this doesn't come back. It runs on every pull request, before and after each refresh, and on the site's pages before they are published and after, and it stops with an error when a statement is wrong. On the pages it looks at each CVE's page, each product's own list and the watchlist, and it also stops when fewer than 90% of the known answers are there at all (70% once the site is live, where it asks for some of them only). It compares:

- *Known answers.* [`catalog/known_answers.jsonl`](catalog/known_answers.jsonl) holds statements that somebody has compared with the advisory itself: the file or the feed, its version, the CVEs and products, what it says about them, the vendor's words that decide, and who read it when. As long as the advisory is the same version, the census has to give the same answer. If your change turns one around, read the advisory. If the known answer is wrong, correct it with the words that prove it; otherwise your change is wrong. An answer whose advisory has a new version that says something else is no error. It is listed, and somebody reads it again. When a new version says the same, the refresh notes it under `seen`, and from then on that version counts. `settles` names the sentences of the second reader that a person has looked at and found right as they are.
- *Two readings.* The watchlist's crawl and the `vendors` feed read the same advisories apart from each other, and of the same version they have to say the same.
- *A second reader.* `xenolith/statements/second.py` shares no code and no word lists with the first one and only looks for words that speak against "an update is out". What it finds is kept in `data/statements/vendors/disputed.jsonl` and changes nothing on the site; somebody has to read the advisory. About three in four disputes turn out to be right as they are, so never let it decide by itself. Don't bring the two readers closer together either: it is their independence that finds mistakes.

**A change to how advisories are read** comes with the statements it makes. Raise `PARSER_VERSION` in `xenolith/sources/csaf.py` for anything that reads a vendor's advisory, in `xenolith/statements/` as well: each stored advisory keeps the number of the reader that read it, and an older one is read again. Do that before you open the pull request, not in the refresh after it: `csaf --full` for the watchlist (`--only <name>` for one vendor), `statements --full --only vendors` for the advisories (`--provider <name>` for one vendor), and `statements --full --only <feed>` for a feed with a file per CVE. `audit --against origin/main` then lists, for every feed, the statements that your branch turns around although the advisory is the same, and the known answers that you changed or took out. Go through both lists. The pull request check prints them as well.

When one read of a source gives another answer (fixed, open or not affected) for more than 5% of its advisories or CVEs, and more than ten, the stored statements stay and the log says so: vendors don't change their mind that often, but their file formats do change. In the first three weeks of the watchlist's crawl no vendor did so for more than two advisories a day. `statements --full --only <feed>` accepts it after a look, for one vendor's advisories with `--only vendors --provider <name>`, and `csaf --full --only <name>` does for the watchlist. Each one held back is a warning in the log of the run.

The refresh also keeps yesterday's statements when a known answer has turned around and the vendor's list gives the same version of the file. The site is then published with them, and the run ends red (`somebody-has-to-look`), because a failed run is the one message that GitHub mails. The step "Compare what was read with the known answers" lists them. Read those advisories. If the vendor changed one without a new date, correct the known answer, run `csaf` or `statements` for that vendor, and push both; if our reading is wrong, correct that. It stays red every day until somebody has.

When `main` changes during a refresh, the refresh takes over each store whole or not at all, because the rows of a store point at its products and documents by line number and git would mix two versions. The later refresh reads the news again.

**Compare statements with their sources.** `python -m xenolith audit --sample 60 --seed 1` writes `worksheet.jsonl`: what the second reader disputes, what changed since somebody read it, announcements that are half a year old, news on exploited flaws, rows that were entered by hand, and a random rest. For each item open `source` or `page`, not the census, and read the site's robots.txt before the first request to it. Fill in `should_say` with one or more of the statuses that `we_say` uses (what each one means is in the README, "Reading a statement"), `quote` with the vendor's words (240 characters at most) and a `note` if one is needed. Leave out what you couldn't read or aren't sure of, and say so in your report. `audit --record worksheet.jsonl --by "..."` puts the answers into the list and counts them in `data/history/reviews.jsonl`, where the random ones are the census's error rate. Then correct what is wrong: with a rule if a wording can be read right everywhere, else in `csaf_corrections.yaml`, below. A row entered by hand is corrected in `community/assertions.csv`. Whoever reviews should not have written the reader, and shouldn't see its reasoning first. A review of 60 statements by fresh reviewers runs every week.

**A vendor's file names the wrong CVE.** Add it to [`catalog/csaf_corrections.yaml`](catalog/csaf_corrections.yaml), with the file, the ID it says, the ID it means and the evidence, when the CVE records themselves settle it: the ID in the file is about something else, and the right CVE's record cites the same advisory or has the same text. The next run reads the file again and moves the statements. This works for vendors in `csaf_providers.yaml`, on the watchlist and in the `vendors` feed. The feeds with a file per CVE go by the file's name and need none. A file that names another company as the maker of its products goes under `makers:` in the same way.

**What a file offers against a flaw, read by hand.** Some advisories only make sense to a person: "the update fixes vulnerabilities 1 and 3", with the numbers in another section. When `remedies.py` reads such a file wrongly, first see whether a rule would read this wording right everywhere. If none does, add the file to the `remedies:` section of the same `csaf_corrections.yaml`, with the products and CVEs it is about, what the text offers for them, the passage that says so, word for word, and the reason. The entry applies only while the file still has that passage: when the vendor rewrites the advisory, the reader decides again.

**Microsoft's product numbers.** Some of Microsoft's files list products by a number and never say what it stands for, and a few say "fixed" where the text says that no update protects anyone. [`catalog/microsoft_products.yaml`](catalog/microsoft_products.yaml) names those numbers and those files. When `statements` or `csaf` leaves out a new one, add it there, from Microsoft's other files or its CVE record.

**The build with the fix on Azure Linux.** Microsoft's Azure Linux files list a build under `fixed` that is the one of the day the CVE came out. In 5,763 of the 5,945 kernel files that could be checked against the upstream release with the fix, it is an older one, so it has the flaw. The build to install is in the text of the `vendor_fix` remediation ("0:6.6.159.1-1.azl3:Security Update:…"), and only that one is shown. For 344 of 5,933 kernel CVEs on Azure Linux 3.0 it is still older than the upstream release with the fix. Microsoft may have taken the change over early, and nothing in the file says otherwise, so the statement stays as Microsoft makes it. A package without a build in that text reads "fixed", with no build. One text can cover two releases and name the build of one of them ("8.0.43-1.cbl2" for Azure Linux 3.0 as well): the other release gets its own build with that version, or the version without the mark when the file lists none.

**Sources whose words mean something else.** What a reader does on purpose, so that nobody simplifies it away:

- *Ubuntu* answers per release and per archive: the public one, Ubuntu Pro's, its Legacy add-on's, and the FIPS streams. When a release's public support has ended, the public archive says "no longer supported" about every flaw, so the subscribers' archive decides where it has an answer. The FIPS streams are products of their own, because `fips` stays as certified while `fips-updates` gets the fixes.
- *GitHub Enterprise Server's* release notes sometimes name a CVE one release too early. GitHub's own CVE record says which release has the fix, so the reader looks there as well.
- *NCSC-NL* lists the build of a Windows update under `known_affected`, and it is usually the first build with the fix. The KB number beside it is right, so the row shows that number and no build.
- *Istio's* bulletin 2025-002 still carries the CVE list of the bulletin before it, and others leave CVEs out of theirs. The entries in the text count as well, and alone where the two share no CVE. When a bulletin "completes the fix" of an earlier one's flaw, its releases replace the earlier ones.
- *Google Kubernetes Engine's* bulletins also give versions of the Istio add-on. They are listed as "Istio on GKE", not as versions of GKE.
- *Docker* files flaws under "not affected" when it has accepted the risk, waits for data, or follows Debian's decision to publish no advisory. None of these says that the image is safe, so they are left out.

**Red Hat's product names.** Red Hat's newer files call a product by its family and a release code ("Red Hat AMQ AMQ 7.13.0.GA") where the older ones say "Red Hat AMQ Broker 7.13". Both give the same CPE, and [`catalog/red_hat_products.yaml`](catalog/red_hat_products.yaml) says which name goes with it, so that a product keeps one page. Add a product there when the site shows it under both names. If Red Hat retires the older files, make the `also:` folder of its feed the `base:`, take its `archive_latest.txt` as the `archive:`, and read it once with `statements --full --only redhat`.

**Libraries inside products.** The build compares the components in stored notices and SBOMs with the affected versions that OSV.dev and NVD publish. A match says that a product lists a version in the affected range. It is shown as a lead beside whatever the vendor says about the CVE, never as a statement, and it changes no score or verdict. A component takes part only when the list says what it is: by package URL, by a name that carries its ecosystem (`@babel/traverse`, `github.com/x/y`, `org.jsoup:jsoup`), or by a name reviewed in `catalog/library_names.yaml`. Add a name there when it means one project to anyone who reads such lists, with a `version` pattern when another project shares it. A watchlist component whose advisories are filed under its modules (Tomcat's, Rails') goes under `modules:`. A scanner's guess doesn't count as a name: a finding it is unsure of, or a Maven group it made up from the file name, is compared with nothing. Neither is an entry under `corrections:` in `notices.yaml`, below. Distribution packages are never compared, and `left_out` lists the components whose version numbers say too little, each with the reason.

**Who uses a CVE, and detection rules.** `catalog/signal_sources.yaml` lists the indexes behind that panel. Only the index is stored: which CVE, which group, technique or rule, and a link. Rule text is never stored, never shown and never used to write a fingerprint. A named group or a rule doesn't raise an exploitation level; the sources for that are in `SCORING.md`.

**Add a component to the watchlist.** Add an entry to [`catalog/components.yaml`](catalog/components.yaml) with `id`, `name`, the incident's CVEs, the `affected:` ranges copied from the CVE record (`last_affected` for a line with no fix), and `notices_names` patterns for how the component appears in notices. Maven and Go coordinates need their own patterns, and an ambiguous name can be tied to a version pattern (`{pattern, version}`), as for Struts 2 versus Struts 1. When a client library or a wrapper has the component's plain name in another ecosystem (`elasticsearch` on npm and PyPI, `minio` on PyPI), list its package URLs under `not_packages`: a listed entry with one of them is never this component. A short `note` on an incident is shown on the component's page. An optional `short:` on a component or on an incident is the name the Threats table and the feeds use when the full one runs long (`short: F5 BIG-IP TMM`); without it the name is used minus its parenthetical notes. A short name must still cover everything the component does. A CVE filed under a catch-all KEV incident takes its KEV name, without the vendor and product it opens with when the component's name already says them; an incident's own `short:` is not used for those. `aliases` are other names for the component itself (`log4j2`, `libssl`); `keywords` are the words people search with that aren't its name: frameworks and products that ship it (Next.js for React Server Components, Chrome for Chromium) and nicknames of its flaws (SpookySSL, CitrixBleed). Both only feed the site's search, which also ignores spacing and punctuation, so `nextjs` and `Next JS` find `Next.js`; a keyword shows as "Found by" on the result and never counts as an exact match. Add one when a search a person would plausibly type finds nothing. A component without a package-ecosystem purl also needs `cve_products` (see the paragraph on `advisories` above): open two or three of its CVE records and copy the vendor and product names their CNAs use. A flaw exploited before a CVE is assigned goes in under its advisory ID, a GitHub advisory (`GHSA-…`) or the vendor's own ID, or, when the advisory has none, one made from the vendor, product and disclosure date (`APEREO-CAS-2026-09-08`); IDs are written in capitals. The incident then needs an `advisories:` entry for it with the advisory's `url`, its `published` date (quoted), its `cvss` (`{score, vector}`, when the advisory gives one) and a short `title`, since there is no CVE record to read; the site links the advisory and says no EPSS, KEV or CISA assessment exists yet. When a CVE is assigned, replace the ID with it in the incident, its `affected` entry and the statements, and drop the `advisories` entry (Ben's decision, 11 December 2026). If the CVE record has no usable version data (old records often say only "n/a"), set `unranged: true` on the incident instead of guessing: the CVE is still findable and carries its KEV status, but no product is flagged by version until someone adds real ranges. A CVE can belong to one component only, so a protocol bug shared by many implementations (HTTP/2 Rapid Reset) doesn't fit. When a flaw is reached through the server a product runs on rather than through the product (NemesIIS, in .NET Framework on IIS servers), list that server component under `hosts:` on the incident (`hosts: [iis, aspnet-framework]`): the CVE card and the component page then link to the products recorded as running on it, without counting them as statements on the CVE. `aspnet-framework` (ASP.NET on .NET Framework) is such a host list with no incidents of its own; its `notices_names` are packages that only run on System.Web, so a product whose notices list one is added automatically. Every stored notices document and SBOM is re-matched on the next build, and the CSAF crawl picks up the new CVEs from advisories it has already read.

**Add or improve a fingerprint.** The fingerprint pack and the fingerprint factory live in [benheise/xenolith-scanner](https://github.com/benheise/xenolith-scanner) (`catalog/fingerprints.yaml`, `catalog/factory.yaml`); its [CONTRIBUTING.md](https://github.com/benheise/xenolith-scanner/blob/main/CONTRIBUTING.md) explains how to write and check a fingerprint. `catalog/fingerprints.yaml` here is a copy that `python -m xenolith fingerprint` and the Python tests read; after a pack change is merged there, refresh it with `python tools/sync_fingerprints.py`. **The census leads and the scanner follows** (Ben's decision, 18 December 2026): which components are on the watchlist is decided here, in `catalog/components.yaml`, never in the pack, which has no `watchlist:` key (both loaders refuse one). Fingerprint findings, here and in the scanner, are linked to a component when its `notices_names` match the name the finding reports (by name alone when the finding has no version). The scanner reads a snapshot of `components.yaml` that its *Sync from Xenolith* workflow commits each day the scanner's tests pass with it, so a watchlist change here needs nothing in the scanner first; if the census ever links a name a fingerprint reports to a different id, that sync fails, opens an issue in the scanner repository, and the pack is changed to follow. On ingest the census re-matches every submitted component by name and version and ignores the `xenolith:component` property, so an unversioned finding of a component with a version rule (zlib, samba) stays an unlinked component here even though the scanner links it.

**Merge a product that shows up twice.** Add an alias to [`catalog/identity.yaml`](catalog/identity.yaml). Many duplicates are already linked automatically through shared CPE identifiers; `docs/data/crosswalk.json` lists those links. When a supplier's sources spell its name several ways, `supplier_names` in the same file sets the one the site shows, and `supplier_spelling` lists suppliers that some sources write as one word (`phoenixcontact`). Merging changes the product's address on the site. The build notices, records the change in `data/history/moved_products.json` and forwards the old address. Commit that file with the change: `python tools/check_moved.py origin/main` writes it, and the pull request check fails without it. An entry that says `null` leads nowhere, because the product was removed or because its source renamed it; for a rename, add the pair to `catalog/moved_products.yaml`.

**Add a vendor's notices.** Single documents go under `documents:` in [`catalog/notices.yaml`](catalog/notices.yaml). For vendors with many products or releases, a `discover:` rule finds them: an index page of links, a table of product | version | link (`type: table`), a directory listing laid out as product/version/notice (`type: autoindex`), a JSON list of versions (`type: versions_json`), a product picker whose options are embedded in the page (`type: embedded_json`), JetBrains' release API (`type: jetbrains`), a plain-text index of document paths (`type: file_index`, Red Hat's SBOM index), SBOMs a vendor keeps in a GitHub repository (`type: github_tree`: `repo`, `branch`, and a `link` regex on file paths with product and version groups; NI, Greenbone, OpenVox, MongoDB; the workflow's token is sent to GitHub's API only), a table of the component versions each release bundles (`type: version_table`, JFrog), the SBOM attached to a vendor's public container image (`type: container_image`: repositories under `products`, a `tag` regex with a version group; only manifests and the SBOM are read, never an image layer, and Docker Hub counts each manifest read against 100 in six hours), a file that goes with each tag of a git repository (`type: git_tags`: `repo`, `tag` and `url_template`; MongoDB, Argo CD, Magento), or the package repository an appliance is installed from (`type: package_repo`: `format` deb, rpm or freebsd, and `root`, the package that is the product, because the repository also holds optional packages and only what the product needs is listed; Proxmox, XCP-ng, OPNsense). `versions_json` also takes a list of tags (`field` plus `version_regex`), a page that names the versions (`versions_in_page`) and a `{minor}` placeholder; link rules can take the product and version from the document URL (`product_from_url`, `version_from_url`) and fix a product name as the vendor spells it (`rename`). Apple's release list has its own source (`type: apple_releases`, `xenolith/sources/apple.py`) because it must map Apple project tags to upstream versions. Examples of each are in the file. Documents are parsed by whichever extractors apply (bzip2-compressed ones are unpacked first): HTML and pipe tables, SBOMs (CycloneDX, SPDX, Omnibus license manifests), tables of contents, NetApp and Black Duck notice reports (`Components:` sections), Black Duck URL lines, license groups and `Embedded Software Components` tables, `Name Version License` tables flattened from PDFs, DLL lists in Common Criteria Security Targets, versioned jar names, and, when nothing structured is found, plain `name version` lines in a document that talks about third-party software. If a vendor's format isn't recognised, `python tools/probe.py <url>` shows what each extractor finds; add an extractor in `xenolith/sources/notices.py` with a test. A site that blocks automated clients may have a mirror (BMC's docs.helixops.ai) or an incomplete TLS chain (`catalog/intermediates.pem`).

**A vendor's list is wrong.** If an entry is demonstrably wrong (a stale version the vendor has since replaced, a component credited under the wrong name), add it under `corrections:` at the end of `catalog/notices.yaml` with a reason and evidence links. The entry stays in the inventory as published but makes no statement and is compared with no advisory, and the statement for the rest of the list says what wasn't counted. Don't use it to hide entries that are merely inconvenient.

**Pages drawn in the browser.** When a page's HTML is an empty shell that a script fills, look first for the data the script loads (the browser's network panel usually shows a JSON request; JetBrains and Microsoft both turned out to have one) and point a rule at it. If there is none, `render: true` on a document or `discover:` rule loads it in headless Chromium (`pip install playwright && python -m playwright install chromium`; `XENOLITH_CHROMIUM` can point at an installed Chrome). The plain fetch always comes first: a page it can already read is used as is, and an HTTP error, a login form or a bot challenge stays an error. Rendering is for pages that are empty without a browser, never for getting past a site that refuses automated clients. A rendered document's `sha256` is the hash of its visible text, and its inventory says `rendered: true`. If you add the first such entry, also add the Playwright install to `.github/workflows/refresh.yml`.

**Robots.txt.** Read it before adding a source. A path it closes to crawlers stays closed, even when the file there is exactly what the census needs: Kong's and Raspberry Pi's SBOMs are left out for that reason, and a copy someone downloads by hand can come in through `community/sboms/`. Five sources are read although their robots.txt says otherwise, because the publisher offers that very file for download elsewhere on its site, or to programs:

- SUSE closes ftp.suse.com to crawlers, and [its CSAF page](https://www.suse.com/support/security/csaf/) offers the `csaf-vex` folder there for download under CC BY 4.0. Only that folder is read.
- Emerging Threats closes rules.emergingthreats.net, and its own tool, `suricata-update`, fetches the open rule file from there on a schedule. Only that file is read, once a day.
- Microsoft asks for 30 seconds between requests to msrc.microsoft.com. Its CSAF files are read one at a time, 1.5 seconds apart, at most 400 a day per feed, and the run stops at the first answer that asks for fewer. At 30 seconds a file, a day's changes would take hours. This too is a decision for the maintainer, open since 24 December 2026.
- Zimbra closes most of files.zimbra.com, and its [download page](https://www.zimbra.com/downloads/zimbra-collaboration/) links the licence list of each release there. Only those lists are read.
- GitLab closes `/api/v*` on gitlab.com to crawlers, and [documents that interface](https://docs.gitlab.com/api/rest/) for programs. One request a day asks for the tags of its own packaging project. This one and Zimbra's were read before this rule was written, so they are open for the maintainer as well.

A new exception needs the same reason, in a comment beside its catalog entry and here.

**Sources that refuse automated clients.** When a source answers with a 403, a bot challenge or a rate limit, don't try to get past it. Use the publisher's own alternate channel, or a copy you have checked against the original, and say in the run's report which one you used. These were checked on 21 December 2026:

- CISA: the HTML pages on www.cisa.gov refuse automated clients, but the KEV feed at `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` works. It matched `cisagov/kev-data` on GitHub entry for entry: 1,861 entries, no field differences, catalog 2026.12.18. CISA's SSVC entries are in `cisagov/vulnrichment` on raw.githubusercontent.com, and NVD's API repeats KEV dates (`cisaExploitAdd`).
- glibc: the gitweb page on sourceware.org gives a bot challenge, but `git clone --depth 1 --filter=blob:none --sparse https://sourceware.org/git/glibc.git` followed by `git sparse-checkout set advisories` reads the same advisories from glibc's own repository. Don't use the GitHub mirror bminor/glibc: when checked, it was missing the two newest advisories and its README differed from sourceware's.
- WSO2 (now Choreo Labs): the docs site is behind a Cloudflare challenge (security.docs.choreolabs.com, which security.docs.wso2.com now leads to). Its source is the `wso2/docs-security` repository, whose mkdocs.yml names that site as `site_url`. A sparse clone of `en/docs/security-announcements/security-advisories` gives every advisory as Markdown.
- CODESYS: www.codesys.com answers 429. CERT@VDE coordinates CODESYS's advisories and lists them at `https://certvde.com/en/advisories/vendor/codesys/` under the same VDE IDs that the census already cites.
- GNU inetutils: www.gnu.org and savannah may not connect. Releases are on `https://ftp.gnu.org/gnu/inetutils/`. Check a tarball against its `.sig` with `gnu-keyring.gpg` from the same server: 2.8 has a good signature from the maintainer's key. Bug reports are at `https://lists.gnu.org/archive/html/bug-inetutils/`.
- Sophos: advisory pages can return 502. The feed at `https://www.sophos.com/en-us/security-advisories/feed` gives each advisory's version and its updated date.
- Citrix: support.citrix.com articles render in Playwright if you wait for the text to load (about 20 seconds). That counts as a page drawn in the browser, not a block.
- No alternate found: Cleo (support.cleo.com, 403; the CVE-list part of `advisories` still covers Cleo's own CVE records) and Esri's ArcGIS blog (403). The Wayback Machine has Esri snapshots, but web.archive.org refuses connections from the workspace.

**Check for notable flaws elsewhere.** `python -m xenolith notable --days 2` reads outside lists for new CVEs that are neither on the watchlist nor in `candidates.yaml`: four security news feeds, CIRCL's most-sighted list, and the CVE list's records rated 9.0 or higher with a network vector, no privileges and no user action. Records from CNAs that mostly file plugins and small web projects are left out of the last part. Each line is a lead: check it against the watchlist criteria, and never set an exploitation level from an article or a sighting count. Most are small projects or single products that miss the bar for "Notable critical flaws in single products". The feeds are in `NEWS_FEEDS` in [`xenolith/notable.py`](xenolith/notable.py).

**Add a CSAF provider.** Add its `provider-metadata.json` URL to [`catalog/csaf_providers.yaml`](catalog/csaf_providers.yaml). Providers on BSI's aggregator are picked up automatically. Three optional settings, described at the top of that file, cover feeds shaped like Amazon Linux's: `supplier`, `skip_products` and `rpm_labels`. Changing one doesn't re-read stored advisories; delete the provider's file in `data/state/csaf/` and in `data/assertions/csaf/` and crawl again.

**AWS services.** The Amazon Linux feed covers only the operating system. AWS publishes the status of its services in [security bulletins](https://aws.amazon.com/security/security-bulletins/) ([RSS](https://aws.amazon.com/security/security-bulletins/rss/feed/)), in prose, so those statements go in `community/assertions.csv` by hand, one row per service. Bulletins are edited in place: reread one while it still says updates are in progress.

**Report a wrong statement.** Open an issue with the product, the statement, and a link to the vendor's current advisory.

**Code.** The pipeline is Python with two dependencies (PyYAML and pypdf; standard library otherwise). The tests need pytest (`pip install -r requirements-dev.txt`, then `python -m pytest -q`). Add a test for any parser or rule you change.

## Before you open the pull request

```bash
pip install -r requirements-dev.txt
python -m xenolith community --check     # validates assertions.csv and every file in community/sboms/
python -m xenolith kev --coverage         # how much of CISA KEV the census covers, and KEV entries that name a watched component (prints only)
python -m xenolith bar                    # watchlist components with no flaw that meets the entry rule (prints only)
python -m pytest -q
python tools/csp_hash.py --write          # only after editing docs/index.html: its script must match the page's policy hash
```

The same checks run on the pull request. The pull request template has a short checklist.
