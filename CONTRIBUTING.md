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
| `url` | yes | Direct, public, stable link. PDF, HTML, plain text, CycloneDX or SPDX |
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

A first-party engine never shows up in a notices file, so its entry has no `notices_names` and needs no `affected:` ranges (there is nothing to range-check; the versions go in each statement), and its statements all come from the vendor's advisories. Name the entry after the engine or the product family (`f5-tmm`, `fortios`), and say in a comment which product lines share it.

CISA KEV is one signal among these, never the filter: Java4Shell, NGINX2Root and Squidbleed were added before any KEV listing. Look for candidates in oss-security, critical GitHub advisories, vendor advisory waves, named-vulnerability coverage (the "2Shell" family) and KEV, and rank them by how many products in the stored inventories list the component. `python -m xenolith kev --coverage` lists the products with KEV entries from the last 180 days that the watchlist doesn't cover, with KEV's spellings of one product counted together. New flaws in components already on the watchlist need their own check, because a critical advisory with no exploitation is in neither KEV nor the news: `python -m xenolith advisories` asks OSV for critical and high advisories published in the last few days (`--days`, default 3) for every watchlist component with an npm, Maven, PyPI, RubyGems, Go, NuGet or Packagist purl, and lists those whose CVEs are neither on the watchlist nor in the candidates file. Projects often file advisories under more than one package (GeoServer under gs-main, gs-wfs-core, gs-restconfig, gs-sec-jdbc and more), so it also asks about the purls in a component's optional `osv_packages` list and about sibling packages its own advisories name (the same Maven group or a group below it, the same npm scope). Add a package to `osv_packages` when a project's advisories land somewhere else. Each one it lists is added to its component or recorded as a candidate. Components with a generic or GitHub purl (Apache httpd, OpenSSL, nginx, the vendor engines) aren't in OSV, so the same command also reads the CVE list itself, for them and for any package component that lists `cve_products` (OSV gets some projects' flaws late or never: Grafana, Langflow, LiteLLM): every record published in the window (from cvelistV5's end-of-day archives and, for today, its delta log) whose `affected` block names one of the component's products as listed in its `cve_products`, rated high or critical by the CNA's CVSS score or CISA's when the CNA gives none, with a network attack vector (`--any-vector` lists the rest, `--no-cvelist` skips this part). Apache httpd's CVE-2026-119618 went a month unseen before this existed. `cve_products` entries name the component the way CNAs write it: `{vendor: Apache Software Foundation, product: Apache HTTP Server}` (a list is a set of alternatives, a trailing `*` matches by prefix), `{package: httpd}` for records that list distribution packages (Red Hat's), `{cpe: vendor:product}`, or `{vendor: Microsoft, title: HTTP.sys}` for records whose products are Windows builds; the keys in one entry must all match, and the component's own `cpe` always counts. A placeholder vendor ("n/a") matches any vendor. The browsers carry `cve_watch: false`: CISA scores nearly every browser bug 9.6, and their exploited flaws arrive through KEV. The daily watch also reads these projects' own security pages, since a record can lag the advisory by days and some flaws are exploited before they have a CVE: `python -m xenolith security-pages` lists them, one line per page (a component's `security_page`, or its `upstream` when that is already the advisory page). A component without a package purl needs one of the two pointing at its advisories. A component with a package purl is listed too when its `security_page` is not a GitHub advisory page, because OSV only carries advisories that reach the GitHub Advisory Database or a CVE record: Apereo CAS posts its disclosures on its blog with neither, and its 4 December 2026 disclosure went unseen for nine days.

**Candidates.** A flaw that is considered and not added goes in [`catalog/candidates.yaml`](catalog/candidates.yaml) with the reason and what would change it: no CVE yet, no exploitation yet, a follow-up, a judgement call, or a stated limit. Every daily watch rechecks the file, so a flaw left out one day as "not exploited" comes back when that changes. A flaw exploited before it has a CVE goes onto the watchlist under its advisory ID (see "Add a component to the watchlist"); `waiting-for-cve` is left for flaws with no public advisory yet. When a candidate is added to the watchlist, delete its entry (or its CVE, from an entry several flaws share) in the same change; `community --check` rejects a candidate whose CVE is already on the watchlist. Related flaws from one vendor bulletin or release can share an entry. A `not-exploited` entry is searched for exploitation for 30 days after its last change (the later of `since` and `checked`); after that it is dormant and comes back only through KEV (the coverage report marks candidates), the advisory check or another lead, so the daily search stays proportionate (Ben's decision, 11 December 2026). `python -m xenolith candidates` lists the active entries and counts the rest.

Four limits apply however serious the bug is:

- **A version check has to mean something.** If fixes mostly ship as backports or depend on how the product was built (the Linux kernel, polkit, the musl-only OpenSSH bug), a version range would flag nearly every product, so never give it one, and leave the flaw out unless it is exploited or meets the rule for notable critical flaws. A Linux kernel flaw that does goes under `linux-kernel`, which has no ranges and no notices names, and products are listed only from their vendors' own statements. `gnu-bash` (Shellshock) is tracked the same way, and `polkit` (PwnKit) is too, with `unranged: true`. The OpenSSH bug stays out (it depends on the C library), and so does ProFTPD (Ben, 10 December 2026).
- **One CVE, one component.** A protocol bug shared by many implementations (HTTP/2 Rapid Reset) doesn't fit.
- **The name has to match cleanly.** If another package shares the name and its version numbers overlap (Axis 1 and Axis2, the MongoDB server and its drivers), match only unambiguous names or leave it out.
- **The bug has to matter to someone who runs the product.** Bugs that need the embedding application to misuse the library in an unusual way (most prototype-pollution findings) are low priority; say so in the incident `note` when a condition applies. A framework bug reached through an ordinary feature the application may expose (Django's RasterField, its range and in lookups) is not misuse and does belong, with the condition in the note.

The census doesn't check every stored component against every CVE. That would bury vendor statements under scanner noise; use a scanner for that.

**Add a component to the watchlist.** Add an entry to [`catalog/components.yaml`](catalog/components.yaml) with `id`, `name`, the incident's CVEs, the `affected:` ranges copied from the CVE record (`last_affected` for a line with no fix), and `notices_names` patterns for how the component appears in notices. Maven and Go coordinates need their own patterns, and an ambiguous name can be tied to a version pattern (`{pattern, version}`), as for Struts 2 versus Struts 1. A short `note` on an incident is shown on the component's page. An optional `short:` on a component or on an incident is the name the Threats table and the feeds use when the full one runs long (`short: F5 BIG-IP TMM`); without it the name is used minus its parenthetical notes. A short name must still cover everything the component does. A CVE filed under a catch-all KEV incident takes its KEV name, without the vendor and product it opens with when the component's name already says them; an incident's own `short:` is not used for those. `aliases` are other names for the component itself (`log4j2`, `libssl`); `keywords` are the words people search with that aren't its name: frameworks and products that ship it (Next.js for React Server Components, Chrome for Chromium) and nicknames of its flaws (SpookySSL, CitrixBleed). Both only feed the site's search, which also ignores spacing and punctuation, so `nextjs` and `Next JS` find `Next.js`; a keyword shows as "Found by" on the result and never counts as an exact match. Add one when a search a person would plausibly type finds nothing. A component without a package-ecosystem purl also needs `cve_products` (see the paragraph on `advisories` above): open two or three of its CVE records and copy the vendor and product names their CNAs use. A flaw exploited before a CVE is assigned goes in under its advisory ID, a GitHub advisory (`GHSA-…`) or the vendor's own ID, or, when the advisory has none, one made from the vendor, product and disclosure date (`APEREO-CAS-2026-09-08`); IDs are written in capitals. The incident then needs an `advisories:` entry for it with the advisory's `url`, its `published` date (quoted), its `cvss` (`{score, vector}`, when the advisory gives one) and a short `title`, since there is no CVE record to read; the site links the advisory and says no EPSS, KEV or CISA assessment exists yet. When a CVE is assigned, replace the ID with it in the incident, its `affected` entry and the statements, and drop the `advisories` entry (Ben's decision, 11 December 2026). If the CVE record has no usable version data (old records often say only "n/a"), set `unranged: true` on the incident instead of guessing: the CVE is still findable and carries its KEV status, but no product is flagged by version until someone adds real ranges. A CVE can belong to one component only, so a protocol bug shared by many implementations (HTTP/2 Rapid Reset) doesn't fit. When a flaw is reached through the server a product runs on rather than through the product (NemesIIS, in .NET Framework on IIS servers), list that server component under `hosts:` on the incident (`hosts: [iis, aspnet-framework]`): the CVE card and the component page then link to the products recorded as running on it, without counting them as statements on the CVE. `aspnet-framework` (ASP.NET on .NET Framework) is such a host list with no incidents of its own; its `notices_names` are packages that only run on System.Web, so a product whose notices list one is added automatically. Every stored notices document and SBOM is re-matched on the next build, and the CSAF crawl picks up the new CVEs from advisories it has already read.

**Add or improve a fingerprint.** The fingerprint pack and the fingerprint factory live in [benheise/xenolith-scanner](https://github.com/benheise/xenolith-scanner) (`catalog/fingerprints.yaml`, `catalog/factory.yaml`); its [CONTRIBUTING.md](https://github.com/benheise/xenolith-scanner/blob/main/CONTRIBUTING.md) explains how to write and check a fingerprint. `catalog/fingerprints.yaml` here is a copy that `python -m xenolith fingerprint` and the Python tests read; after a pack change is merged there, refresh it with `python tools/sync_fingerprints.py`. **The census leads and the scanner follows** (Ben's decision, 18 December 2026): which components are on the watchlist is decided here, in `catalog/components.yaml`, never in the pack, which has no `watchlist:` key (both loaders refuse one). Fingerprint findings, here and in the scanner, are linked to a component when its `notices_names` match the name the finding reports (by name alone when the finding has no version). The scanner reads a snapshot of `components.yaml` that its *Sync from Xenolith* workflow commits each day the scanner's tests pass with it, so a watchlist change here needs nothing in the scanner first; if the census ever links a name a fingerprint reports to a different id, that sync fails, opens an issue in the scanner repository, and the pack is changed to follow. On ingest the census re-matches every submitted component by name and version and ignores the `xenolith:component` property, so an unversioned finding of a component with a version rule (zlib, samba) stays an unlinked component here even though the scanner links it.

**Merge a product that shows up twice.** Add an alias to [`catalog/identity.yaml`](catalog/identity.yaml). Many duplicates are already linked automatically through shared CPE identifiers; `docs/data/crosswalk.json` lists those links. When a supplier's sources spell its name several ways, `supplier_names` in the same file sets the one the site shows. Merging changes the product's address on the site. The build notices, records the change in `data/history/moved_products.json` and forwards the old address. Commit that file with the change: `python tools/check_moved.py origin/main` writes it, and the pull request check fails without it. An entry that says `null` leads nowhere, because the product was removed or because its source renamed it; for a rename, add the pair to `catalog/moved_products.yaml`.

**Add a vendor's notices.** Single documents go under `documents:` in [`catalog/notices.yaml`](catalog/notices.yaml). For vendors with many products or releases, a `discover:` rule finds them: an index page of links, a table of product | version | link (`type: table`), a directory listing laid out as product/version/notice (`type: autoindex`), a JSON list of versions (`type: versions_json`), a product picker whose options are embedded in the page (`type: embedded_json`), JetBrains' release API (`type: jetbrains`), a plain-text index of document paths (`type: file_index`, Red Hat's SBOM index), SBOMs a vendor keeps in a GitHub repository (`type: github_tree`: `repo`, `branch`, and a `link` regex on file paths with product and version groups; NI, Greenbone, OpenVox, MongoDB; the workflow's token is sent to GitHub's API only), or a table of the component versions each release bundles (`type: version_table`, JFrog); `versions_json` also takes a list of tags (`field` plus `version_regex`) and a `{minor}` placeholder; link rules can take the product and version from the document URL (`product_from_url`, `version_from_url`) and fix a product name as the vendor spells it (`rename`). Apple's release list has its own source (`type: apple_releases`, `xenolith/sources/apple.py`) because it must map Apple project tags to upstream versions. Examples of each are in the file. Documents are parsed by whichever extractors apply (bzip2-compressed ones are unpacked first): HTML and pipe tables, SBOMs (CycloneDX, SPDX, Omnibus license manifests), tables of contents, NetApp and Black Duck notice reports (`Components:` sections), Black Duck URL lines, license groups and `Embedded Software Components` tables, `Name Version License` tables flattened from PDFs, DLL lists in Common Criteria Security Targets, versioned jar names, and, when nothing structured is found, plain `name version` lines in a document that talks about third-party software. If a vendor's format isn't recognised, `python tools/probe.py <url>` shows what each extractor finds; add an extractor in `xenolith/sources/notices.py` with a test. A site that blocks automated clients may have a mirror (BMC's docs.helixops.ai) or an incomplete TLS chain (`catalog/intermediates.pem`).

**A vendor's list is wrong.** If an entry is demonstrably wrong (a stale version the vendor has since replaced, a component credited under the wrong name), add it under `corrections:` at the end of `catalog/notices.yaml` with a reason and evidence links. The entry stays in the inventory as published but makes no statement, and the statement for the rest of the list says what wasn't counted. Don't use it to hide entries that are merely inconvenient.

**Pages drawn in the browser.** When a page's HTML is an empty shell that a script fills, look first for the data the script loads (the browser's network panel usually shows a JSON request; JetBrains and Microsoft both turned out to have one) and point a rule at it. If there is none, `render: true` on a document or `discover:` rule loads it in headless Chromium (`pip install playwright && python -m playwright install chromium`; `XENOLITH_CHROMIUM` can point at an installed Chrome). The plain fetch always comes first: a page it can already read is used as is, and an HTTP error, a login form or a bot challenge stays an error. Rendering is for pages that are empty without a browser, never for getting past a site that refuses automated clients. A rendered document's `sha256` is the hash of its visible text, and its inventory says `rendered: true`. If you add the first such entry, also add the Playwright install to `.github/workflows/refresh.yml`.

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
