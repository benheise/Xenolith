# Changelog

Notable changes to the census: new watchlist components, incident passes, new sources and
site features. Daily data refreshes aren't listed; `git log` has the full history.

## 2027-01-01: Daily watch

- **Exploited, new on the watchlist:** Rocket.Chat CVE-2026-162163 (9.8, no login; Rocket.Chat's own advisory says it has seen
  attacks) and PaperCut CVE-2026-160621 (Lupovis recorded an attack on its sensor).
- **For its name:** escape2shell (CVE-2026-128988) under PHP, with Red Hat, Ubuntu, Debian, Amazon Linux and F5. A botnet tests sites
  for it, which doesn't count as an attack.
- **For public exploit code:** six node-forge flaws (fixed in 1.4.5 and 1.4.6) and node-tar CVE-2026-162048 (fixed in 8.1.5). node-tar 8
  in vendors' lists is now recognised.
- **Candidates:** seven more node-forge flaws, a second one in node-tar and in MikoPBX, Icinga 2 and Apache TomEE (only the EU's list
  calls them exploited), and six critical flaws in Dolibarr, LibreChat, ILIAS, Semaphore UI and Kroki. Tomcat CVE-2026-136824 and the ten
  Artemis flaws have scores now, so they no longer wait for a decision.
- **Decided by Ben:** NetScaler SVM CVE-2026-141110 goes on as exploited, on the word of Defused Cyber, whose decoy was attacked. curl
  CVE-2026-111483 and CVE-2026-111484 stay out unless they are attacked.

## 2027-01-01: Full Disclosure in the hourly watch

- **Full Disclosure**, the mailing list on seclists.org, has a section of its own in the daily "Feed watch" issue: one line per subject,
  with or without a CVE, and none for replies. Anyone can post there, so nothing in it counts as confirmed or as exploited, and a vendor's advisory on the
  same flaw still gets its own line.

## 2027-01-01: Mozilla's records keep their product when the rules are applied

- **Mozilla's CVE records say only which releases are safe** ("158.0.1 and later: unaffected"). The program that applies the watchlist's rules
  read that as "not affected" and lost the product: 1,085 Firefox and Thunderbird flaws counted as flaws in a product nobody tracks. They now belong to
  the Gecko entry, Thunderbird included. None of them joins the watchlist by this. Found by the daily check of ten flaws (CVE-2026-113867). `notable`,
  `sweep` and the hourly feed watch read records the same way and get the fix too.
- `triage --check` works again: it stopped at the two watchlist flaws that have no CVE number.

## 2027-01-01: SBOMs from Transparency Exchange API servers

- **A client for the Transparency Exchange API** (OWASP CycloneDX and Ecma TC54; the draft that calls itself 1.0.0, which three public servers speak), the interface through which vendors are
  to hand out their SBOMs: a `type: tea` rule in `catalog/notices.yaml` finds a product's newest releases and reads their BOMs,
  each checked against the checksum the server names. It doesn't sign in anywhere and doesn't check signatures yet.
- **sbomify 26.12.1** is the first product read this way: the 665 components of its container. That list
  doesn't name the JavaScript built into its web pages. `python -m xenolith tea <domain>` shows what
  a server offers.

## 2027-01-01: Oracle Enterprise Manager and GoldenGate

- **Component lists for Enterprise Manager Cloud Control 13.5 and 24.1 and GoldenGate 19c, 21c, 23.3 and 26ai,** from Oracle's licensing manuals: 186
  entries, all but two with versions, among them Log4j, Jackson, Jetty and OpenSSL. The manuals for APEX, Essbase, Analytics Server and the database
  name components without versions and aren't read. Oracle's website terms forbid automated reading; `DATA_LICENSE.md` says so, and why they are read.
- The scanner's daily sync works again: it failed on a pattern of Brotli's that Go can't run.
- A document in `catalog/notices.yaml` can take one release's rows from a table that lists several (`release`), or end where
  another product's tables begin (`until`). A corrected setting is applied although the page is the same.
- A version cell such as "2.10.0, 2.11.2" is read as two versions. Lists already stored get this when their document changes.

## 2027-01-01: Microsoft's critical flaws get their own lines in the hourly watch

- **Each new Microsoft flaw rated 9.0 or higher** in a product that customers run themselves, such as Exchange Server, SharePoint Server
  or Windows, stands in the main part of the daily "Feed watch" issue. They were in the folded list, and those that need a login or a
  click weren't shown at all. Flaws that Microsoft tags as a service only it runs are
  treated as before.

## 2027-01-01: Every component list as an SBOM

- **All component lists in one download** (630 today), as CycloneDX 1.6 or SPDX 2.3: `data/xenolith-cyclonedx.zip` and `data/xenolith-spdx.zip` on the site,
  linked on the What changed page, and `python -m xenolith export` for a part of them. Every file was checked against the formats' own schemas and
  loaded into a local GUAC 1.1.0; Dependency-Track 4.14.8 was tried too. README says how.
- `tools/dependency_track.py` loads a folder of them into a Dependency-Track server.
- **The component lists' "worked out from the name" mark was wrong for npm packages with a scope** (`@babel/core`): the vendor's own package URL was taken for
  our guess. About 25,000 entries; no CVE match changes.
- **Go modules from version 2 on were compared as another module** when a scanner had written `go-git/v5` as `go-git` with a subpath: 274
  entries in seven lists (TrueNAS 25.04.2, Coder, Streams for Apache Kafka, Ansible Automation Platform, Satellite). Their CVE matches on the
  site change: TrueNAS gains 16 CVEs and loses 2 wrong ones, each Coder list loses 60 wrong ones, and Ansible Automation Platform loses one.
- Most of the license text that the parser had taken for components (274 entries, nearly all in Extreme Networks' lists) is left out of the export. It's still
  in the stored lists.

## 2027-01-01: the component list of the Nu Html Checker

- **A binary scan of its container image, release 27.1.1:** 159 entries. 40 are Java archives, the checker itself among them; the rest are
  Debian packages and the Java runtime, a few listed twice. The checker is in CISA KEV for CVE-2026-161211. This release is newer than the
  fix (26.12.22), and the list says nothing about older ones.
- **One product instead of two:** the CVE record's "The Nu Html Checker" and CISA's "Nu.Validator" now share a page, and so does this list.

## 2027-01-01: 170 flaws of 2026 in products already listed

The fifth and last group of the list that Ben approved. Not reported as exploited; on the watchlist for how bad they are and where they sit.
258 statements and the version ranges of 33 flaws in shared components say what is affected. An independent reader checked every entry against the advisories that could be opened.

- **FortiManager and FortiAnalyzer, FortiMail, FortiOS, FortiSandbox** (72 flaws between them, most from Fortinet's November 2026 advisories),
  **Junos OS**, **Cisco** hardening releases, **Oracle Database**, **SAP NetWeaver**, **NetScaler**, **Check Point**, **WSO2**, **ManageEngine** and others.
- **Fortinet's own exploit mark.** Most of the Fortinet flaws are here because Fortinet's score says that exploit code exists. Nobody searched for public
  code, and the notes say so.
- **Products that can't be opened from here** (Juniper, Citrix, Check Point, SAP, ServiceNow): versions come from the CVE records the vendors filed.

## 2027-01-01: 23 shared components that vendors ship

Group 4 of the same list, approved by Ben: libraries that vendors' own lists name and that have serious flaws with public exploit code. None is
known to be attacked. An independent reader checked all 64 flaws against the records, the projects' release notes and their source.

- **23 new entries** with 64 flaws: libxml2, SQLite, jackson-core, Netty, libpng, form-data, Jetty, Handlebars, Python, node-tar, axios, PyJWT,
  libarchive, LibTIFF, libevent, node-forge, fast-xml-parser, Apache MINA SSHD, Pillow, libssh2, RabbitMQ, Tornado and cJSON.
- **Where a CVE record is wrong about versions, the project's own word counts**, and the entry says so: LibTIFF CVE-2023-52356 (fixed in 4.7.0, not
  4.6.0), libpng CVE-2011-3045, libxml2 and libarchive.
- **SQLite CVE-2021-31239 was left out**: SQLite says that it isn't a flaw in the library, only in its command line tool.
- A version with Photon OS's tag (`1.11.1-6.ph5`) counts as a distribution's package, like `.el9`: its number doesn't say whether the fix is in.

## 2026-12-31: Daily watch

- **Exploited, new on the watchlist:** MikoPBX CVE-2026-160790 (VulnCheck's list), Systancia CyberElements CVE-2026-145722 and
  CVE-2026-145723 (Orange Cyberdefense), UBIKA WAAP Gateway CVE-2026-149359 (its CVE record), and the Safari flaw CVE-2026-132519
  under WebKit (iVerify: the d0wnp0ur kit, used against iPhones).
- **For its news coverage:** ConfusedTCP (CVE-2026-157840) under the Linux kernel, with Red Hat, Ubuntu, Debian and Amazon Linux.
  No attack is reported.
- **HaloPSA** (CVE-2026-160777) is in CISA KEV since 31 December.
- **Candidates:** Craft CMS GraphQL (two), MikoPBX CVE-2026-162911, Budibase, OAuth2 Proxy, Mojolicious 9.56 and Ruby's debug gem, with no
  attacks known. Out of scope: RootRelic (local), Chef Infra Server and the Joomla 3 version of the Regular Labs library (both
  retired), and MongoDB's second number for Java4Shell.
- **Open:** whether GeoServer CVE-2026-120706 is on VulnCheck's list; only posts say so.

## 2026-12-31: 34 exploited flaws the watchlist lacked

Found by going through the rules by program, and approved by Ben as groups 1 to 3 of one list. Versions were checked against the vendors'
advisories where these could be opened, and an independent reader checked every entry.

- **13 flaws in products already listed**: vBulletin, N-central, Cisco ISE, ESXi's OpenSLP, the Linux kernel's DirtyFrag, ThinkPHP and Kaseya VSA, and the
  second steps of chains in Cisco ISE, ShareFile, Ghost and SharePoint. Those second steps carry no exploitation level.
- **Ten new entries**: Fastjson, Apache bRPC, Ollama, Grav, Rocket.Chat, ArangoDB, Lucee, Matrix Synapse, Chamilo and H3C iMC.
- **Nine WordPress plugins**: Elementor Pro, LiteSpeed Cache, Blocksy Companion Pro, AI Engine, GutenKit, User Registration & Membership, InstaWP
  Connect, Modular DS and Avada Builder.
- **One more that the list had as "not known to be attacked"**: FortiManager's JSON API flaw CVE-2026-126170. Fortinet's advisory of 10 November
  marks it as exploited and carries indicators of break-ins.
- An exploited library that no vendor's list names now also counts when it is on VulnCheck's list, not only in CISA KEV (Fastjson, bRPC).

## 2026-12-31: The watchlist's rules as a program

- **`python -m xenolith triage`** goes through the watchlist's rules for every published CVE in about two minutes, at Ben's request, instead of a
  reader taking them one by one. The nightly refresh runs it and keeps what needs a look in `data/triage/`. It proposes and adds nothing.
- **`catalog/scope.yaml`** says once for each product what kind it is, so the rules don't need a judgement per flaw.
- **Components the watchlist lacks**, ranked by how many vendors' lists hold them (`data/triage/components.tsv`): 235 with a flaw that meets the bar.
- Checked blind by independent readers on two samples of 60 flaws: 51 and 52 agreed. CONTRIBUTING.md says what it can't see.

## 2026-12-31: Older flaws swept, steps before and after the patch, a second list, and a backtest

Five improvements after CyberScoop's article on patch priorities, at Ben's request, and a test of the score.

- **24 flaws of 2025 and 2026 added** that a public exploit or scanner template exists for and that no daily check had brought up,
  because their products came with the KEV backfill (Ivanti Virtual Traffic Manager, Splunk, Oracle E-Business Suite, Webmin and
  others). `python -m xenolith sweep` finds such flaws from now on. Thirteen more are in `candidates.yaml`.
- **"More to check"**, a second list under the top 15: flaws confirmed as exploited 15 to 90 days ago, by the score without
  its recency points. The score is unchanged.
- **What to do**, on each flaw's page: the vendor's workaround before the patch, and what is left to do after it.
- **Labels** for edge, server, endpoint, library and device products, with filters. They give no points.
- **A new CISA KEV entry is published within hours**: the hourly watch starts a short refresh when it sees one.
- **A backtest** over 2025 and 2026 (`tools/backtest.py`). As a forecast of CISA's next listings the score beats EPSS and CVSS alone, and
  doesn't beat the simple rule "new flaws, by EPSS". The weights stay. Results and limits: SCORING.md, "The backtest".

## 2026-12-31: One list under the top 15

- **"Next in line" and "More to check" are one list**, at Ben's request: each flaw is there once, by the threat score. Its files are
  `data/next.json` and `data/next.csv`; `data/unpatched.json` and `.csv`, a few hours old, are gone.

## 2026-12-31: VulnCheck's word counts, the swept flaws sorted, and a second set of weights in the background

Three decisions of Ben's after the sweep and the backtest.

- **VulnCheck's list makes a flaw "exploited" by itself.** Langflow CVE-2026-55450, CVE-2026-21445, CVE-2026-33497 and CVE-2024-37014,
  SugarCRM CVE-2025-25034 and WinRAR CVE-2014-125119 are marked so. The CVE pages of the 226 flaws that VulnCheck's own CVE records call
  exploited say it too, and `sweep` lists those that nobody has sorted.
- **From VulnCheck's public weekly notes**, five more in listed products: ActiveMQ CVE-2026-40466, Gogs CVE-2026-52806, Jenkins
  CVE-2026-53435, N-central CVE-2025-11700 and a second Gotenberg flaw. FortiSIEM, Flowise and five others wait in `candidates.yaml`.
- **The sweep's 161 flaws in products that weren't listed are sorted.** Twenty-two go on. Attacked: Ghost, Nginx UI, SPIP, Proxmox VE, Issabel,
  Conductor, Gotenberg and Amasty Order Attributes for Magento; attempts seen: Budibase (a second flaw of its was used). Kestra's has the
  same cause as one in CISA KEV. With a public exploit and no confirmed attack: Chef Automate, SIMATIC IoT2050, HP Poly and Grandstream
  phones, UniFi Network Application, Advantech IoTSuite, rclone (three) and Rails. The other 139 are in `candidates.yaml`, each group with
  its reason.
- **A second set of weights** (20/25/20/35) is compared with the score on CISA's coming listings, every 30 days. It changes nothing on
  the site. SCORING.md, "The second weights", says beforehand what a result would mean.

## 2026-12-30: Daily watch, evening

- **New on the watchlist, exploited:** SOGo CVE-2026-160795 (a file read with no login, also in mailcow; Alinto and mailcow
  report attacks) and Apache Syncope CVE-2026-149407 (used against the Apache Software Foundation's own demo server).
- **For its news coverage:** UniFi OS CVE-2026-162357 (9.0, no login), under Ubiquiti UniFi OS. No attacks are reported.
- **Now in CISA KEV:** the vCenter, Trellix HX and PaperCut flaws that were marked exploited this afternoon on CISA's
  assessment. Their notes and statements cite KEV now.
- **Candidates:** new are DirtyWrap in the Linux kernel (CVE-2026-145930, which only the EU's list calls
  exploited), QEMU CVE-2026-137688 (local) and two SOGo flaws with no attacks known (CVE-2026-160955,
  CVE-2026-162589).
- **Rule (Ben's decision):** the EU's exploited list alone doesn't make a flaw count as exploited.

## 2026-12-30: GitHub tests the pages in a browser

- **26 tests that open the site's pages in a browser** were skipped on GitHub, because nothing had set one up for them. The check of a
  pull request runs them now, in Chrome, on the site that it has just built. A browser that is missing or doesn't start fails the check.

## 2026-12-30: Replacements for the sites that programs may not read

- **Vendors by the CVE list:** about 40 sites refuse programs or close their pages in robots.txt. Twenty-two vendors, most of
  them on that list (Adobe, Dell, HPE, SAP, Progress, ManageEngine and others), file their own CVE records, so the hourly
  watch now tells their new ones rated 7.0 or higher, in products outside the watchlist too, as a few lines per vendor.
- **Six more feeds**, 120 in all: CISA's advisories from its own repository (control systems and others), CERT-FR's
  advisories, RubySec, and the Bluesky accounts of SecurityOnline and HackRead.
- **Pages for the nightly watch:** glibc, the Linux kernel and SAP point to addresses that may be read, and so does
  Check Point, whose address had been a list of attack signatures instead of its own flaws.

## 2026-12-30: Nine more feeds for the hourly watch

- **The hourly watch reads 114 feeds instead of 105.** New: Cyber Security News, GBHackers, CyberScoop, StepSecurity,
  Truesec, FortiGuard's outbreak alerts, NHS England's cyber alerts, Sansec and Rescana. They were picked from about
  2,300 feeds in public collections and aggregators, by what they had on three days' news that the watch lacked.
- **"How is it exploited?"** in a write-up no longer counts as a report of exploitation.

## 2026-12-30: Old product links keep working, and a publish tries again

- **Old links:** a change that renames or drops a product has to record it now, whichever of the site's 158,000 product
  addresses it had. The check only knew the 22,000 in `products.json`: the change of 25 December took 103 away and recorded
  34. With six that the night's data had dropped before it, 75 led nowhere. 34 of those lead on now (NetApp's ONTAP 9, Active
  IQ Unified Manager and its baseboard management controllers, for example); the other 41 have no successor, most of them
  other makers' software that had been listed under NetApp.
- **An address that no product has** says so at once and lists the closest names, the supplier's own before those of others.
  A link that got capitals or a full stop on its way finds its product, and one that was cut off lists the addresses that
  begin like it.
- **Slow pages:** a page whose data came late could draw itself over the one opened after it. It no longer does.
- **Publishing:** eight times in December GitHub's deploy step missed the files that it had just been given, and the site stayed
  as it was. It waits now and tries once more.
- **Names:** a card calls an entry from CISA's list by its name ("Red Hat JBoss", not "kev-red-hat-jboss"). GLPI's pages no
  longer show the entry that the watchlist took over the same day.

## 2026-12-30: One count of the scored CVEs

- **The Threats tab named two totals:** "top 15 of 1,630 scored flaws" above the table and "All 2,029 scored CVEs" under it. Both were
  right: 65 watchlist entries cover several CVEs each, so 2,029 CVEs make 1,630 entries. Nothing on the page said so.
- **It counts CVEs everywhere now,** from one figure: `counts.scored_cves` in `docs/data/meta.json`, printed by `scoredCves()`
  in `docs/index.html`. `counts.scored_items` and `kpi.watched` are gone from `meta.json`.

## 2026-12-30: The feeds are read every hour

- **A new hourly watch on GitHub's runners** (`python -m xenolith feeds`, `feeds.yml`): 105 feeds, the CVE list, OSV and the
  components' GitHub projects. It remembers what it has seen, and writes only news into a daily issue labelled
  `feed-watch`. It uses fixed rules, gives leads only, and changes nothing in the census.
- **New places to look:** ENISA's list as a source of new flaws (it was only used to annotate known ones), the exploited lists
  that CIRCL collects, Metasploit, Nuclei, seven national CERTs, 28 vendors' feeds and pages, and the feeds of the projects whose
  security pages the nightly watch opens one by one.
- **Fixed in `notable`:** it found no CVE in The Hacker News' articles, because their pages have other articles' cards marked
  as `<article>` and the text itself not.

## 2026-12-30: ingress-nginx: an upgrade that only allows the mitigation is no fix

The first weekly review compared 57 statements with their sources; two were wrong, both from the Kubernetes feed.
- **ingress-nginx:** CVE-2023-5043, CVE-2023-5044 and CVE-2022-4886 read "Fix released". Kubernetes lists v1.9.0 and v1.8.0
  under "Versions allowing mitigation": somebody still has to turn the validation on. They read "Workaround only" now, and
  so does CVE-2021-25742, which "cannot be fixed solely by upgrading".
- **Kubernetes:** CVE-2020-8561, CVE-2020-8562 and CVE-2024-7598 have no fix but a mitigation, and say so now.
- **CloverDX Server Bundle:** 7.7.0 of 15 December has the fixed Java for Java4Shell.
- **Links:** 21 rows on macOS led to Apple's page for iOS, watchOS or Safari. They lead to the one for macOS now.

## 2026-12-30: Daily watch

Covers 25 to 30 December: the runs of those days didn't take place.
- **Exploited, new on the watchlist:** Halo2Shell in HaloPSA (CVE-2026-160777; Halo confirms attacks on self-hosted
  servers), three PaperCut NG and MF flaws (CVE-2026-160619, CVE-2026-160616 and CVE-2026-94182), vCenter's sendmail command
  injection (CVE-2026-149566, a candidate until now), and two GLPI flaws (CVE-2020-15175, and CVE-2026-52728 in the
  GenericObject plugin).
- **Raised to exploited:** SonicWall SMA 1000 CVE-2026-152654 and Movable Type CVE-2026-139968 (both in CISA KEV since 28
  December), and the three Trellix HX flaws, by CISA's assessment of 30 December.
- **Added for its news coverage:** PaperCut CVE-2026-160620 (9.2), published with the fixes for the attacks.
- **Statements:** AWS Glue is fixed for Java4Shell, and PaperCut's 25.x branch has its Java fix (25.0.14).
- **Linux kernel:** Google Project Zero reached CVE-2026-98432 without Multipath TCP.
- **Candidates:** ten ActiveMQ flaws (the notable one is CVE-2026-149118, code execution through WebSocket connectors),
  Keycloak, OpenSSH 10.7, XWiki, authentik, glibc CVE-2026-136270, ByteDance's UI-TARS, five more in Vite+, and Bunkerbuster in
  the Linux kernel, which needs Ben's decision because its record has no score.
- **CISA KEV entries that stay outside the watchlist's rules**, now reviewed: Rocket Terminal Emulator, CAREL boss and the
  Nu Html Checker.

## 2026-12-25: All of KEV is ranked, NetApp and IBM AIX are in, and Microsoft gets its 30 seconds

Ben decided the questions that the change of 24 December had left open.
- **KEV:** the 430 exploited flaws that the watchlist's rules leave out compete for the Threats list on the same terms as
  every other flaw. Ben has reviewed them, and their cards no longer say that nobody has (`catalog/kev_reviewed.yaml`). One
  that CISA adds later competes too, and says so until somebody has looked at it. In scoring method 1.4 the product that
  CISA names counts in reach for every flaw in KEV: 370 of the 430 and 166 others gain one to three points, and five whose
  entry had counted as two or three products lose one. The top 15 and the ten after it keep their entries. The highest of the
  430 is Argo CD's CVE-2024-37152 with 73 points; 15th place has 77.
- **NetApp:** what its 5,144 advisories say about 206 products and 9,146 CVEs, most of it "Not affected": NetApp lists
  every product that it has checked.
- **IBM AIX and VIOS:** the fixes of 356 security bulletins since 2012, for 1,634 CVEs, with the level to install where it
  is out. IBM's table names packages such as OpenSSH and Java for AIX alone, also where the bulletin says that VIOS has
  them; the site says so beside these statements and on VIOS's page.
- **Product pages** count the CVEs on the product, how many of them have no fix stated and how many are fixed in part. The
  count of open statements covered the watchlist alone before. A product whose vendor answers release by release (Red Hat
  Enterprise Linux, Ubuntu, AIX, SUSE's service packs) links those releases and counts their CVEs with its own, and no CVE
  reads "fixed" on it while one of its releases has no fix. 325 more products do: "SIMATIC WinCC V17" is a release of
  SIMATIC WinCC now, a cumulative update one of Exchange Server 2019, and "Windows 11 Version 24H2 for x64-based Systems"
  one of Windows 11 Version 24H2, whose page had no statement on any of its CVEs. 22 products lose what were other models
  (Xeon E3-1220 v2). A score's explanation says how many of the products it counts have a vendor statement, and whether one
  more counts because CISA names it.
- **Terms:** NetApp's and IBM's website terms restrict automated reading. `DATA_LICENSE.md` quotes them. The CSAF files of
  Amazon, Microsoft and Palo Alto Networks stay in, and so do Ubuntu's statements, under CC BY-SA 4.0 in a folder of their
  own, and the component lists of Zimbra and GitLab.
- **Microsoft:** its robots.txt asks for 30 seconds between two requests. The refresh had read its files 1.5 seconds apart,
  400 a day for each feed. Now a nightly run of its own keeps to the 30 seconds and reads up to 590 files. The rule holds
  for every request, and SICK's site gets the four seconds that it asks for in the same way.
- **Nightly checks:** news that a run held back until somebody had looked was forgotten the next night, which ended green.
  Such a source is left alone now until somebody has looked, on the watchlist too, and every night until then ends red and
  names it. The other sources are read as always. A run that could read nothing of Microsoft's ends red, and so does the
  refresh when a source has not answered for a week. News is not believed when a source never gives one of its answers any
  more, when a column that we go by is empty from top to bottom, or when many advisories lose every statement. A source's
  news is counted by advisory, not by CVE. A file that doesn't load is asked for again for as long as the vendor lists it.
  When NetApp or IBM changes an advisory that somebody had to read by hand, the worse of two answers counts until somebody
  has read it again.
- **Ubuntu:** the nightly check held back what the kernel updates of 23 December changed, 5,724 of 81,090 CVEs. They are
  genuine (USN-9894-1 to USN-9922-1) and are in.
- **Reviewed:** sixteen independent reviewers, AI agents that had not seen the work, read it in five rounds before it was
  published. Of the statements by NetApp and IBM that they compared with the source, 7 of 234 had a wrong status in the first
  round, 2 of 153 in the second, 1 of 90 in the third, and none in the last two, which read the 160 rows that had changed
  since. Those are corrected, with others of their kind.

## 2026-12-25: "Fix released" only where the vendor says so

Ben asked for the statements on the live site that wrongly said "Fix released" to be fixed, and for more reviewers and
checks so that it stays that way. We had put them at 164. They were 321: the vendor had only announced the update, had
refused one, had it for other models or only in new hardware, or said that the product isn't affected (53). 144 came from
Cisco's advisories, 74 from ABB's, 50 from Siemens', 43 from CISA's, 6 from Schneider Electric's and 4 from SICK's. 207
other statements were wrong the other way round and now say that a fix is out.
- **Read again:** 22 independent reviewers, AI agents that had not seen the work before, compared the census with the
  advisories. A second program, written apart from the first one, looked for words that speak against "an update is out" in
  all 10,000 vendor advisories and disputed 507 of them; the reviewers read every one, and 122 had a wrong "Fix released"
  for some product or CVE. General rules put right what a rule can read, and `catalog/csaf_corrections.yaml` holds the
  rest: 299 entries, each with the vendor's words.
- **How often it was still wrong:** of 120 random watchlist statements none was, of 120 random ones from vendors' advisories
  8 were, and of 68 random ones from all sources 3. After those were corrected, with others of their kind, a new sample of
  120 from vendors' advisories still had 7: one "Fix released" of 90, and six that were too pessimistic or named a
  workaround where the advisory only says whom to ask. They are corrected as well.
- **Known answers:** 8,043 of the statements that they read are in `catalog/known_answers.jsonl`, with the words that
  decide. `python -m xenolith audit` compares the census with them, and the two separate readings of each vendor's
  advisories with each other. It runs on every pull request, before and after each refresh, and on the site's pages:
  pages that contradict a known answer aren't published.
- **Hold:** when one read of a source turns more than 5% of its answers around, or brings many settled flaws back, the
  stored statements stay until somebody has looked. So they do when a statement turns around that somebody had checked.
  The site is published with the statements from before, and the run ends red so that somebody hears of it.
- **Every week** fresh reviewers compare a sample of statements with their sources. `data/history/reviews.jsonl` keeps the
  count.
- **Smaller corrections:** the X-Force notes in the Dutch NCSC's files, which tell the user of an IBM product to take a
  newer Log4j or Spring, no longer count as IBM's fix (about 1,000 statements). A Red Hat release takes in what Red Hat
  says of its repositories: RHEL 6 read "Not affected" for Heartbleed, which has a fix there. Hitachi Vantara's Java4Shell
  alert has a fix for VSP 360 and clears seven servers since 3 December; we still had its November text.

## 2026-12-24: Every published CVE, the rest of KEV, and what vendors say about each

Ben asked for every CVE and KEV entry in the census, with the vendors' "affected / not affected" statements and SBOMs
that go with them, and for a panel of independent reviewers to find sources we don't use. The rules and commands are in
`CONTRIBUTING.md` and `README.md`, and every source's terms are in `DATA_LICENSE.md` and on the About tab.
- **Every CVE has a page:** all 433,932 published CVEs, 427,046 of them with a severity score. A CVE without a score in
  its record takes NVD's, and the page says whose it is. An ID that the CVE Program withdrew keeps its page when a vendor
  still names it; the page says so, and the ID counts in no list.
- **The rest of KEV:** the 430 exploited flaws that the watchlist's rules leave out are in too, so all 1,867 are. They
  have a card and a score, say that nobody has reviewed them, and don't compete for the Threats top 15.
- **What vendors say:** 4.57 million statements, each about one product and one CVE, for 137,259 CVEs. They come from Red
  Hat, SUSE, Ubuntu, Debian, Amazon Linux, Microsoft, Azure Linux, Apple, Kubernetes, Google Kubernetes Engine, Intel,
  GitHub Enterprise Server, Istio, Solr, Docker Hardened Images, RTI Connext, the Dutch NCSC and the CSAF advisories of
  59 vendors. Each leads to the vendor's own machine-readable file. Four statuses are new: "No fix planned", "Affected,
  fix not stated" (the source doesn't say clearly whether there is a fix), "Not affected in part" (it clears some versions
  or packages only) and, on a product's page, "Fixed in part" (some of its packages or releases have a fix and others are
  open).
- **Products:** 150,280 have a list of their CVEs, up from 5,776. The registry reads every CVE record now, not only recent
  ones, and grew from 17,453 to 39,179 products; a search also finds the 135,156 others, most of which only one or two
  CVEs name.
- **Corrected watchlist statements:** the vendor's own words now decide what a remedy is and which product it is for, not
  only the category it was filed under: see the entry above. 221 rows from Red Hat had said "Workaround only" where Red Hat
  writes that it has none, and 135 rows that said so, most of them CISA's, have an update.
- **The build with the fix on Azure Linux:** Microsoft's files list as fixed the build that was current when the CVE came
  out, which as a rule still has the flaw. 27 of the 65 "Fix released" rows named a build older than the one Microsoft's
  own text says to install: Apache 2.4.71 for CVE-2026-137827, which is fixed in 2.4.72. They name that one now. For about
  one kernel CVE in 17 it is still older than the upstream release with the fix (6.6.162.1 for CVE-2026-99484, fixed in
  6.6.163). Microsoft may have taken the change over early, so the page shows what its file says.
- **Mistakes in vendors' files:** `catalog/csaf_corrections.yaml` lists what a person had to read, with the evidence for
  each: ten wrong CVE IDs in eight files, files that name a product under another maker, and the remedies whose words no
  rule can tell apart.
- **Watchlist statements:** three more CSAF sources: Palo Alto Networks, Trend Micro, and CERT@VDE, which publishes for
  German industrial vendors such as Phoenix Contact, WAGO and CODESYS.
- **SBOMs and component lists:** 74 more, 616 in all: Atlassian Data Center, SonarQube, Neo4j, Rancher, TrueNAS, MongoDB,
  ArcGIS Enterprise, Magento, ColdFusion, AXIS OS, Proxmox, OPNsense and others. New rule types read the SBOM attached to
  a vendor's container image, a file that goes with each git tag, and the packages an appliance installs from its
  vendor's repository.
- **Libraries inside products:** the versions in every stored list are compared with the ranges that OSV.dev and NVD
  publish. 221 products list an affected version for at least one of 17,263 CVEs. A match is shown as a lead beside what
  the vendor says, never as a statement. A package that only shares a program's name (`elasticsearch` on npm, `minio` on
  PyPI) no longer counts as that program.
- **Who uses a CVE, and detection rules:** the groups, campaigns and ransomware that public reports name (285 CVEs), and the
  Suricata, Sigma, Splunk, YARA, CrowdSec, Sentinel, Elastic and Google SecOps rules that name a CVE (3,133 CVEs). Only
  an index with links is stored.
- **Daily refresh:** new steps for the CVE list, KEV, the vendor feeds, library advisories and detection rules. The site's
  files for every CVE are made when the site is published and aren't committed. A site that asks for fewer requests is
  left alone until the next run, and the site says how many files are still to be read: Microsoft's can run days behind
  after a Patch Tuesday.
- **Supplier names:** suppliers that sources spell several ways are merged (Huawei, TP-Link, Barracuda, TIBCO, and cPanel
  under WebPros, among others). Old product links forward.
- **Left out because of their terms:** Oracle's CSAF files, NetApp's advisory API, IBM's AIX advisories, and the pages of
  Splunk, Elastic, MongoDB, Grafana, Nutanix, SAP, Synology and others, whose terms forbid or restrict automated reading
  or reuse; and Chainguard's feed, which allows no derived works. The SBOMs of Kong and Raspberry Pi OS lie on hosts that
  close them to crawlers. Dell, Lenovo, Juniper, F5, Citrix and others refuse automated clients.
- **An open question about terms:** the website terms of Amazon, Microsoft and Palo Alto Networks are stricter than the
  CSAF files those companies publish for machines to read. The files are read, for facts only; `DATA_LICENSE.md` quotes
  both sides.

## 2026-12-24: Daily watch

- **Forgejo:** added for CVE-2026-159194 (9.9, needs an account), which its CVE record says was exploited in December.
- **Evidian WAM CVE-2026-146670:** now marked exploited. France's CERT-FR confirms it, dated 5 December.
- **MongoDB Ops Manager:** a second account takeover, CVE-2026-159120 (9.4, no login), is on for its news coverage.
  CVE-2026-155101 is fixed in 8.0.29 and 9.0.3 after a correction by MongoDB, and exploit code is reported public.
  CVE-2026-155099 is recorded as Ops Manager's Java4Shell statement, as Ben decided, and its candidate entry is gone.
- **Candidates, new (both not exploited):** Argo CD CVE-2026-159562 and Open WebUI CVE-2026-154786.

## 2026-12-23: Daily watch (second run)

A hand-started run at 04:46 UTC on 24 December (23 December in the schedule's time zone), about four
hours after the first. This workspace's network policy again refused OSV, api.first.org, the news
feeds, CIRCL, benheise.github.io and most vendor pages; the CVE list (raw.githubusercontent.com),
CISA KEV on GitHub and web search worked.

- **Added to the watchlist:** `evidian-wam`, Evidian Web Access Manager CVE-2026-146670 (9.8, no
  login): the WebAuthn/FIDO2 API lets anyone register an authenticator on another account and sign
  in as that user (on-premises 9.0.7.5 to 9.0.9.10, SaaS up to 14 December). It goes on under the
  rule for notable single products for SecurityOnline's coverage of the flaw. That article says
  CERT-FR reports exploitation since 5 December; the CERT-FR advisory could not be found or read,
  CISA's assessment is no exploitation and it is not in KEV, so no level is set. One statement
  (fixed, from the CVE record; Evidian's page was not opened). Its EPSS could not be fetched; the
  publish run fills it in.
- **KEV:** six entries since 22 December (Apple iOS, ServiceNow AI Platform, Six Apart Movable Type
  two, Quantum CatDV two). The coverage report shows only iOS uncovered, which the rule leaves out.
- **CVE list (19 to 23 December, all 159 components):** five MongoDB Ops Manager records of 22 and
  23 December. Ops Manager is listed as a single product, so its other flaws go on only when
  notable: CVE-2026-159120 (9.2, no login, password-reset token leak) has no coverage or exploit
  report and stays out, and CVE-2026-159031, -159088 and -159121 are below 9.0 or need a login.
- **Candidates, new (both needs-decision):**
  - `mongodb-ops-manager-java-runtime-cve-2026-155099`: MongoDB rates it 9.5 with exploit maturity
    Attacked (E:A), but the record says it is in the bundled Java runtime (it reads as Java4Shell),
    that no effect on Ops Manager is shown and that no release is confirmed to ship it.
  - `camunda-8-cve-2026-77229`: Zeebe cluster-port deserialization (9.2 in CVSS 4.0, no login), CISA
    assessment proof of concept; notable only if the exploit or coverage is confirmed, and whether
    Camunda counts as broadly enterprise is Ben's call.
- **Exploitation search:** Trellix HX, Ivanti vTM and Apple iOS leads were already handled; nothing
  else new from a named source. Named-flaw search: nothing new.

The top 15 is unchanged; NemesIIS stays first (91).

- **Not read:** OSV, EPSS, the news feeds and CIRCL (`notable` ran on the CVE list alone), CERT-FR,
  Evidian's and MongoDB's pages, and the vendor security pages; no statement was rechecked.

## 2026-12-23: Daily watch

- **Mitel MiCollab:** four command injections that need no login (9.8 to 10.0) are on. Mitel fixed them in June and July;
  their CVE records came out on 23 December. No exploitation is reported.
- **Linux kernel CVE-2026-98432:** 23 statements for AWS services, from AWS bulletin 2026-160-AWS.
- **Candidate:** ten Apache Artemis flaws fixed in 2.58.0, whose records have no scores yet.

## 2026-12-23: Zerologon added as an exception

- **Zerologon** (CVE-2020-1472) is on, by Ben's decision, as `netlogon`: Windows Server and Samba domain controllers
  share the flaw. CISA lists it as exploited, but Microsoft's score in the CVE
  record is 5.5 with a local vector, below the bar; NVD rates it 10.0 over the network.

## 2026-12-23: Exploited flaws that need a click, a login or local access, and exploited libraries

Two decisions by Ben. An exploited flaw now needs only a 7.0 rating, even when it needs a click, a login or local
access. An exploited library counts as shared even when no stored inventory lists it. Applied to the whole KEV list:
- **Added:** 435 flaws; 64 new entries and 18 that were already here. Windows gained the most, then Office, macOS, the
  Linux kernel and Acrobat. New products include Cisco Unified CM, Backup Exec, Qlik Sense, Nagios XI and WinRAR.
- **Libraries:** Next.js (with its two 2026 critical flaws, which aren't in KEV), ADOdb, Laravel, Ignition, Livewire, PrimeFaces, RichFaces,
  JAI-EXT, Yii, GoAhead, Realtek's router SDKs, ThinkPHP, ZK, Archive_Tar, the React Native CLI, AjaxPro,
  Spreadsheet::ParseExcel, systeminformation, polkit and Adminer. AjaxPro had been left out on 10 December under the old rule.
- **Statements:** 542, 330 of them resting on a vendor page that was opened and names the CVE. The vendors' advisory feeds
  were read again for the new flaws.
- **Correction:** five statements from the first pass took another product's version numbers from NVD: WebSphere
  CVE-2015-7450, WebLogic CVE-2015-4852, MOVEit Transfer CVE-2023-34362, Sitecore CVE-2019-9874 and Apex One CVE-2020-8468.
- **Left out:** see "The KEV backfill" in `CONTRIBUTING.md`.

## 2026-12-23: Langflow and LiteLLM flaws attacked on VulnCheck's decoys

- **Langflow** CVE-2026-128867 and **LiteLLM** CVE-2026-145672 are on the watchlist and marked exploited. VulnCheck
  recorded attackers using both on its decoys in December. Neither is in CISA KEV and no real victim is named.
- **Rule change** (Ben's decision): for a self-hosted open-source server, a named flaw's exploit fired at a
  researcher's decoy of that product now counts as exploitation. Probing alone still doesn't.

## 2026-12-23: Older CISA KEV entries reviewed and added

Ben asked for a review of the whole KEV list. Of its 1,867 entries, 1,325 were not on the watchlist. The rules
used are in `CONTRIBUTING.md` ("The KEV backfill").
- **Added:** 461 exploited flaws in 184 products and components: 171 new entries, among them Windows, Exchange
  Server, SharePoint Server, macOS, Atlassian Data Center, WebLogic, E-Business Suite, Cisco ISE, SonicOS, Sophos Firewall, Ivanti
  EPMM, MOVEit Transfer, TeamCity, ColdFusion, Bash, MongoDB Server and ASP.NET Core; and earlier flaws in 13
  entries that were already here.
- **Statements:** 709, with affected versions and vendor advisories. 263 of them rest on a vendor page that was opened
  and names the CVE; the rest cite CISA KEV or the CVE record.
- **Related products:** read again from the vendors' advisory feeds (Red Hat, Cisco, Microsoft, Siemens, Schneider, ABB,
  SICK, Amazon Linux and CISA's industrial advisories). Shellshock and the kernel flaws gained the most.
- **Candidates closed:** ONLYOFFICE, Liferay Portal, ManageEngine ServiceDesk Plus and Citrix SD-WAN, which the
  review adds.
- **Left out:** see the rules. Zerologon (CVE-2020-1472) is out because Microsoft's own score in the CVE record is
  5.5 with a local vector.
- **Code:** `security-pages` skips a component with `cve_watch: false` and no `security_page`.

## 2026-12-23: Single-product rule widened to anything that broadly affects enterprises

Ben corrected the scope set earlier the same day. Anything an enterprise can run on-premises or on its own
equipment counts, including desktop operating systems, browsers, VoIP phones and widely used plugins. Services
that exist only in the vendor's cloud, Windows Home, home routers, iOS and Android, and small projects stay out.
- **Added as exploited:** Movable Type CVE-2026-125615 and CVE-2026-144980, and Quantum CatDV Server
  CVE-2026-156441 and CVE-2026-156442. All four joined CISA KEV on 23 December.
- **Added, no exploitation reported:** Movable Type CVE-2026-139968 (9.8, covered by JPCERT/CC); Fanvil V64 and
  i16S VoIP devices CVE-2026-151105 and CVE-2026-151104 (10.0, public exploit code, no known fix; published two
  days before the rule's start date); and the Linux kernel's TCP flaw CVE-2026-98432 (9.8).
- **Linux kernel:** tracked under `linux-kernel` for flaws that meet this rule only, from vendor statements, with
  no version matching.
- **Statements:** thirteen, from Six Apart, Alfasado, Quantum, Fanvil, Veeam and Sophos.
- **Left out:** Azure API Management CVE-2026-139934 (cloud only) and Chrome CVE-2026-155242 (needs a click).

## 2026-12-23: A daily check of outside vulnerability feeds

`python -m xenolith notable` lists new CVEs that are neither on the watchlist nor in `candidates.yaml`, from four
security news feeds (The Hacker News, BleepingComputer, SecurityWeek, Security Affairs), CIRCL's most-sighted
list, and the CVE list's records rated 9.0 or higher that need no login or user action. Its lines are leads, not
evidence of exploitation. MongoDB Ops Manager CVE-2026-155101 was in none of the checks before this.

## 2026-12-23: The advisory check reads the CVE list for more components

`python -m xenolith advisories` now also reads the CVE list for a component with a package purl when it lists
`cve_products`. Seventeen components got one, among them Grafana, Langflow, LiteLLM, GeoServer, TYPO3 and
pgjdbc, whose flaws the OSV half had missed.

## 2026-12-23: Notable critical flaws in single products join the watchlist

Ben decided that a widely deployed single product belongs on the watchlist when a flaw in it is rated 9.0 or
higher, needs no login or user action, and is exploited, has public exploit code or has been covered on its own
by a security news outlet or a national CERT. The full rule is in `CONTRIBUTING.md`. It covers flaws published,
listed in KEV or first covered from 16 December 2026 on.
- **Added for coverage:** MongoDB Ops Manager CVE-2026-155101 (9.8). No exploitation is reported.
- **Added as exploited:** ServiceNow AI Platform CVE-2026-138442, PingAM CVE-2026-133146, Barracuda Email Security
  Gateway CVE-2026-151754, FortiWeb CVE-2026-142383, Mitel MiCollab (nine flaws of MISA-2026-0015, six of them
  exploited), Veeam Service Provider Console CVE-2026-58073 and Claris FileMaker Server CVE-2026-86934.
- **Added with attempts or an unclear report:** SonicWall SMA 1000 CVE-2026-152654 (SonicWall suspects attempts)
  and three Trellix HX flaws (one is exploited; Trellix does not say which).
- **Statements:** twelve, on eleven products.
- **Candidates:** the MiCollab Client Service entry is closed, since MiCollab now qualifies on its own.
- **Not read:** Ping Identity's and ServiceNow's advisory pages, which are empty without a browser. Their rows
  use CISA KEV and the CVE record.

## 2026-12-23: Second pass for missed flaws

Sorted the records of the last 30 days that the daily check had not covered.
- **Added:** PostgreSQL JDBC driver CVE-2026-134841, CVE-2026-134842 and CVE-2026-134844 (up to 8.1), fixed in
  42.7.15. The advisories include working examples; no exploitation is reported.
- **Candidates:** the other records, grouped by component, plus MIT Kerberos CVE-2026-155441, Apache Traffic Server
  and BIND CVE-2026-11721. None is reported as exploited. Two curl flaws need a decision.
- **MongoDB Ops Manager CVE-2026-155101** (9.8) was first recorded as out of scope, as a single product. It is now on the
  watchlist (above).

## 2026-12-23: Daily watch

Added to the watchlist:
- **Grafana CVE-2026-88965** (7.4): where self-signup is on, someone with no login can take over a pending
  organization invitation. Exploit code is public; no exploitation is reported. One statement added (Grafana).

New candidates: Langflow CVE-2026-128867 and LiteLLM CVE-2026-145672 (needs-decision: VulnCheck reports
exploitation on its canaries), four more Grafana flaws including CVE-2026-142621 (9.2), MinIO
CVE-2026-156782, and XStream CVE-2026-154293 (out-of-scope: no released version is affected).

All of these had been missed. `advisories` asks only OSV about components with a package-ecosystem purl, and
OSV did not return them. The other high-rated
records of the last 30 days that the same gap hid were sorted in the second pass, above.

## 2026-12-23: CVE lookup

A new tab looks up any published CVE: whether it is being exploited, CISA's Vulnrichment (SSVC) assessment
and BOD 26-04 deadlines, KEV, EPSS with its trend, CVSS, public exploit code, affected versions and a threat
score. A watchlist CVE opens its census page. Any other is read live in the visitor's browser and scored by
method 1.3 with reach left out, because the census has no statements on it. Metasploit and Exploit-DB are
checked as evidence of a public exploit; Exploit-DB one CVE at a time, with no copy of its GPL-2.0 index. The daily `enrich` step now
also writes `data/spine/lookup.json`, the KEV, Metasploit, Nuclei and EU-list entries for every CVE. The page's
Content-Security-Policy allows three more hosts for this: raw.githubusercontent.com, api.first.org and
vulnerability.circl.lu.

## 2026-12-22: Oracle Database on the watchlist

Ben's decision: Oracle Database Server counts as a vendor engine, so Oracle24Shell (CVE-2026-127507, 9.8,
no login) moves from the candidates to a new `oracle-database` entry. Two statements: Oracle's own, and
Datadog's working exploit on Oracle Database Free (demonstrated, no login). Previdian's honeypot
attempts are in the note but set no level, because its page doesn't show what the requests did. The
patch update's other two database flaws (CVE-2026-127506 and CVE-2026-127508) need a login and are a new
candidate, `oracle-database-december-2026`.

## 2026-12-22: Daily watch

Nothing was added to the watchlist, and no vendor statement changed.

- **KEV:** 1,863 entries; two new on 22 December, both single products and left out: ServiceNow AI
  Platform (CVE-2026-138442) and Apple iOS and iPadOS (CVE-2026-145459).
- **Advisories:** OSV (118 packages), nothing new. The CVE list (68 components, 2,165 records) gave one:
  Kibana CVE-2026-156814 (7.1, login needed), a new candidate, `kibana-fleet-cve-2026-156814`,
  not-exploited. OpenSSL's three flaws of 22 December are low.
- **Oracle24Shell (CVE-2026-127507, still needs-decision):** Previdian reports six exploitation attempts
  on its honeypots on 21 and 22 December, none shown to have succeeded. Not in CISA KEV.
- **GeoServer CVE-2026-120706:** a Nuclei template is public since 21 December. No exploitation is
  reported, so it stays a candidate.
- **Statements:** Sophos's Node.js advisory reached version 3 with the same conclusion. AWS bulletin
  2026-189-AWS hasn't changed since 18 December.
- **Kubernetes:** two control-plane flaws of 8 December (CVE-2026-126533 and CVE-2026-124275) are a new
  candidate, `kubernetes-control-plane-december-2026`, not-exploited. Kubernetes isn't on the watchlist,
  so the advisory check had not covered it; Broadcom's updated VMSA-2026-0013 brought it up.
- **Not read:** Esri and Cleo (403) and Juniper's portal. CODESYS was checked through CERT@VDE and
  inetutils through ftp.gnu.org.

Top 15: the same entries as on 21 December, with NemesIIS first (91).

## 2026-12-21: NGINX2Root marked as attempted

Ben's decision: CVE-2026-123007 is now recorded as attempted on NGINX Plus and NGINX Open Source, the
two products Singapore's CSA names in alert AL-2026-168 (26 November). The alert is headlined "Active
Exploitation" but its details say "reportedly" and name no source; F5 found no evidence to confirm the
reports. It moves to exploited if CISA, F5 or a named responder confirms.
The score stays 77: attempted sets a likelihood floor of 80%, and its EPSS is already 91%.

## 2026-12-21: Daily watch, second run

Run at about 02:20 UTC on 22 December (21 December in the schedule's time zone) from a workspace with
full network access. The scheduled run at 00:23 UTC could not reach OSV, the site or the vendors' pages
and reported a quiet day with an unchanged top 15; the top 15 had in fact changed (below).

- **Added: Samba CVE-2026-126983** (7.4, network, no login), a candidate since 11 December. Samba's
  preferred SMB signing algorithm reuses nonces, so someone on the network path can forge signed
  requests. It meets the bar through exploit code the vendor says exists: Samba's advisory credits a
  proof of concept, and its bug 16314, now public, holds reports of forged file writes accepted by stock
  Samba and Windows Server 2025. No exploitation reported; not in the top 15.
- **NGINX2Root exploitation claim, missed until now (no level set; Ben's call):** Singapore's CSA alert
  AL-2026-168 (26 November) says CVE-2026-123007 is reportedly being exploited, naming no source. F5's
  K000163926 (updated 2 December) says it knows of such reports but found no evidence that would confirm
  them. Not in CISA KEV or on the EU's exploited list; CISA's assessment says none. The incident note
  now says so.
- **Advisories:** OSV (118 packages) and the CVE list (68 components, 1,288 records), 3 days: nothing new.
  **KEV:** 1,861 entries, nothing after 18 December.
- **Apple, 21 December:** CVE-2026-145459, which Apple says may have been exploited against targeted
  people, is in iOS's backup service. It mentions SQLite, but Apple fixed its own service and CISA rates
  it local, so it is a single-product flaw and stays out. CVE-2026-114015 (certificate validation in
  Apple's BoringSSL, 8.1) is a new candidate, `boringssl-apple-cve-2026-114015`, not-exploited.
- **Statements (12 changed, 9 new):**
  - Barracuda (advisory updated 8 December): ten products go to not_affected for NGINX2Root, eight from
    under_investigation, and Email Security Gateway and Message Archiver from workaround.
  - Synology: DSM Enterprise 1.0 goes from workaround to fixed (11 December); DSM 6.2 has a fix.
  - F5 Distributed Cloud Bot Defense: new, affected by CVE-2026-123007.
  - Node.js CVE-2026-143945: Google Cloud's bulletin GCP-2026-101 (six rows) and Sophos (one).
  - Samba's own row for CVE-2026-126983.
- **Candidates:** Oracle24Shell's entry now records public exploit code and scanning (Datadog, 17
  December); still needs-decision. ESXi CVE-2026-123910 and NetScaler CVE-2026-141110: nothing new.
- **Advisory IDs:** Cacti's GHSA-5X85-G4VC-GQ53 and APEREO-CAS-2026-09-08 still have no CVE.
- **Not read:** Esri and Delinea (403), Cleo's advisories, and Juniper's portal (redirect loop). The kernel mailing
  list post behind Samba's proof of concept also refused access, so that code itself was not seen.

Top 15 since the 20 December run: NGINX2Root and the Node.js JSON.parse flaw entered; the Cisco AsyncOS
anti-spam flaw and F5's CVE-2026-41225 left. NemesIIS stays first (91).

## 2026-12-21: Amazon

- **One supplier:** "Amazon", "Amazon Web Services" and "AWS" are now one supplier, shown as Amazon Web
  Services (AWS). Corretto had one page for Log4j and another for Java4Shell; services listed twice by
  the Log4j tracker ("AWS Lambda", "RDS" and "AWS RDS") are joined too.
- **Old product links keep working:** a product's address changes when its name or supplier does. Every
  build now records such changes in `data/history/moved_products.json`, and the site forwards the old
  address to the current page. The list starts with every change since the census began that could be
  traced: 3,454 addresses, 42 of them from the Amazon merge. Another 126 lead nowhere and still say the
  product is unknown: mostly unnamed Microsoft product numbers, Siemens registry entries and old Red Hat
  release names. A pull request that moves an address without recording it now fails its check.
- **Amazon Linux feed:** Amazon Linux's CSAF VEX files are now crawled daily. The first crawl gave 188
  statements on 40 components for Amazon Linux 2, 2023 and the 2027 preview. Amazon Linux 1 is left
  out (support ended 31 December 2023). Three provider settings were added for it: `supplier`,
  `skip_products` and `rpm_labels`.
- **AWS services and Java4Shell:** 23 statements from AWS bulletin 2026-189-AWS (updated 18 December).
  Three are fixed (Lambda, Athena, Bedrock AgentCore), one has a workaround (OpenSearch Service), eleven
  are still being updated by AWS and stand as affected (among them RDS, Aurora, Glue, EMR Serverless and
  Bedrock), two are not affected (Redshift, Athena's own connectors), and six run on the customer's JDK
  (EC2, ECS, Fargate, Batch, Lightsail, the Athena JDBC driver). AWS says it has no evidence the flaw has
  been used.

## 2026-12-21: Daily watch follow-up

A rerun at about 02:40 UTC on 21 December (20 December in the schedule's time zone) from a workspace
with full network access, to cover what the 20 December run could not reach. Quiet: nothing added.

- **Site:** the live meta.json was built at 00:40 UTC on 21 December by the publish run for f6776c4,
  so the 20 December change is live.
- **OSV:** ran for all 118 watchlist packages over the last 5 days (back to 16 December, to cover the
  missed day): nothing new rated high or critical, GHSA-only advisories included. The CVE-list part
  (68 components, 3,128 records) also found nothing new.
- **KEV:** still 1,861 entries, nothing added after 18 December.
- **ESXi CVE-2026-123910 (no level set; Ben's call):** no new primary evidence. Broadcom's VMSA-2026-0011
  (last updated 2 December) and its Q&A (updated 17 December to point to VMSA-2026-0012) say nothing
  about exploitation. NVD still shows "Awaiting Analysis" with no KEV date; CISA's Vulnrichment SSVC
  says exploitation none (1 December); EPSS is 1.4% (20 December). The EUVD entry keeps
  "exploitedSince" 24 November with no source given, and the Cyber Centre's AV26-1203 is still at
  update 2 (16 December).
- **Security pages:** 55 read; nothing new in a watchlist component since 20 December. Not readable:
  WSO2 and Cleo (403), CODESYS (429), the glibc advisories tree (bot challenge), exiftool and GNU
  inetutils (no connection), F5's article list (needs a browser; the K-articles themselves were read),
  and the github.com pages, which were not re-read.
- **Statements (3 changed):** Delinea's trust-center post on NemesIIS is dated 9 December, and an
  18 December update adds KB steps for after patching, including rotating the ASP.NET machine key. Its
  three on-premises rows (Secret Server, Privilege Manager, Hyper-Scalable Privileged Access Service)
  keep runtime_dependent with a new date and note. F5's K000163963 (updated 17 December) only revised
  its indicators of compromise. Other top-15 vendor pages showed no change; Esri (403), Sophos (502)
  and Citrix CTX697427 (empty without a login) could not be read.
- **Advisory IDs:** Cacti's GHSA-5X85-G4VC-GQ53 is not in OSV, and neither it nor APEREO-CAS-2026-09-08
  has a CVE yet.

The top 15 is unchanged; NemesIIS stays first (91).

## 2026-12-20: Daily watch

This run fired at 00:23 UTC on 21 December, which is still 20 December in the schedule's time zone.

A quiet day, and a partial run: this run's workspace could reach raw.githubusercontent.com, the
GitHub REST API for this repository and the web-search tools, but its network policy refused
api.osv.dev, the CVE list's release downloads, benheise.github.io and almost every vendor security
page (HTTP 403 from the workspace proxy). What could be checked:

- **KEV:** the catalog (1,861 entries) has nothing added after 18 December. The coverage report
  shows no new untracked product.
- **Advisories:** the OSV part could not run. The CVE-list part ran from the delta log on
  raw.githubusercontent.com (1,241 records published 18 to 20 December), and was run over all 120
  watched components, the package components included, as a stand-in for OSV: nothing new rated
  high or critical with a network vector. Advisories with no CVE (GHSA-only) in package components
  were not covered.
- **Leads:** the Canadian Centre for Cyber Security's AV26-1203 (update 2, 16 December) says
  open-source reporting indicates ESXi CVE-2026-123910 is exploited. With the EU list's listing that
  is two secondary relays; Broadcom and CISA report none, and no primary report was found. The
  `vmware-esx` incident note now says so; no product level is set, and it goes to Ben.
- **Exploitation search:** nothing new from a named source for watchlist components or the active
  candidates (grouped searches by vendor); the named-flaw search found nothing new.
- **Advisory IDs:** Cacti's GHSA-5X85-G4VC-GQ53 and APEREO-CAS-2026-09-08 still have no CVE (from
  search results; OSV could not be read).

123 components, 646 tracked CVEs and 2 advisory IDs, 1,288 statements (all unchanged); the
candidates file is unchanged. The top 15 is unchanged; NemesIIS stays first (91).

- **Not read:** OSV, every vendor security page except Ruby's and Node.js's (nothing new on
  either), and the vendor pages behind the statements, so no statement was rechecked.

## 2026-12-19: Daily watch

This run fired at 00:24 UTC on 20 December, which is still 19 December in the schedule's time zone.

A quiet day for the watchlist: CISA added nothing after 18 December (catalog 2026.12.18), and the
advisory check found nothing new in watchlist components for 17 to 19 December. The named-flaw
search turned up one flaw no run had considered: **Oracle24Shell** (Oracle Database Server
CVE-2026-127507, 9.8, no login), which waits for Ben because Oracle Database is not clearly a
shared component or vendor engine.

123 components, 646 tracked CVEs and 2 advisory IDs (unchanged), 1,288 statements; the candidates
file has 70 entries (255 CVEs). The top 15 is unchanged; NemesIIS stays first (91). PHP2Shell
slips from 79 to 78 as its last development ages.

- **Statements (2 changed):** Trend Micro's NemesIIS advisory (KA-0025508, updated 18 December)
  says its investigation is complete and no TrendAI product is affected: both of its rows,
  CVE-2026-142748 (`dotnet-framework`) and CVE-2026-105519 (`iis`), go from under_investigation to
  not_affected, dated 15 December, the status date it gives.
- **Candidates:**
  - New, needs-decision: `oracle-database-oracle24shell`. Xint's Oracle24Shell lets anyone who
    can reach XML DB over HTTP(S), which the Oracle Net listener on 1521 can route to, take over
    the database (Oracle Database Server 19.3 to 19.32, 21.3 to 21.24, 23.4.0 to 23.26.3; fixed in
    the December 2026 Critical Security Patch Update). Not in KEV and CISA says no exploitation;
    Singapore's CSA says a proof of concept is public, Tenable that an unverified repository claims
    one. The stored inventories list only Oracle's JDBC driver, and no source names another
    product line or appliance that ships the database, so whether it counts as a vendor engine
    (which would put it on at publication) is Ben's call.
  - New, out-of-scope by attack vector: `systeminformation-cve-2021-21315`. The KEV coverage report
    listed this 2022 KEV flaw under `nodejs` because KEV calls the npm package systeminformation
    "System Information Library for Node.JS". The package is in five suppliers' inventories, but
    the record rates the flaw local (AV:L).
- **Checked, unchanged:**
  - Fortinet marked FortiWeb CVE-2026-142383 (FG-IR-26-280) exploited on 18 December. FortiWeb is a
    single product (decided 12 December), so it stays out.
  - The advisory IDs: Cacti's GHSA-5X85-G4VC-GQ53 still has no CVE (OSV has no record);
    APEREO-CAS-2026-09-08 has none, and Apereo has posted nothing since 17 December.
  - Exploitation searches for the 47 active not-exploited candidates, grouped by vendor: nothing
    new from a named source.
  - No tracked CVE outside KEV has a new EPSS jump or an "active" CISA assessment; the change log
    for 18 and 19 December has only rank and score-band moves, a Nuclei template for
    CVE-2017-16651, IIS2Bleed's EU listing and CISA's assessment of CVE-2026-127227.
  - Security pages: nothing new in watchlist components since 18 December. F5's 17 and 18 December
    articles (PHP, OpenSSH, Node.js) cover candidate or untracked CVEs, or already have a statement.
    MSRC's 19 December revisions are Azure Linux package entries and Chrome records. Palo Alto's
    19 December updates are Chromium and CyberArk Idira PAM.
  - Red Hat's CVE-2026-140097 page and Sitecore's two pages match the stored rows.
- **Not read:** Cleo and WSO2 (HTTP 403), CODESYS (HTTP 429), inetutils and ExifTool (the
  connection dropped, twice), glibc (sourceware's bot challenge), Juniper (redirect loop), Broadcom
  (rendered empty), Delinea's trust center (bot check), Sophos's NemesIIS advisory (no response),
  and the 13 GitHub pages (the fetch waited for an approval no one was there to give; expat's
  Changes file was read from raw.githubusercontent.com instead and shows nothing new).

## 2026-12-18: Daily watch (second run)

This run fired at 00:24 UTC on 19 December, which is still 18 December in the schedule's time zone.

CISA's ten KEV additions of 18 December are single products (Mitel MiCollab, eight; Acronis
Backup, two), and the advisory check found nothing new for 16 to 18 December. The named-flaw check
did turn up a gap: **KindaRails2Shell** (Rails CVE-2026-66066, July 2026) was named and had public
exploit code from August but had never been considered, because Rails files its advisories under
the activestorage and actionpack gems and the advisories check only asked OSV about the rails gem.

123 components, 646 tracked CVEs and 2 advisory IDs, 1,288 statements; the candidates file has 68
entries (253 CVEs). The top 15 is unchanged; NemesIIS stays first (91). KindaRails2Shell scores 45.

- **Added to the watchlist:** `rails`: KindaRails2Shell, CVE-2026-66066 (9.5 in CVSS 4.0, no
  login). Active Storage lets an uploaded image invoke libvips operations marked unsafe for
  untrusted input, which reads files (secret_key_base included) and leads to code execution.
  Only applications using libvips as the variant processor and accepting untrusted uploads are
  exposed. Fixed in 7.2.3.2, 8.0.5.1 and 8.1.3.1; the record's lower bound of 0 is narrowed to
  5.2.0, where Active Storage arrived. Rapid7 published a Metasploit module (the enrichment data
  lists it); CISA's assessment is proof of concept, automatable, total impact. Not in KEV:
  VulnCheck's August report of exploitation is known here only through SecurityWeek, so no level
  is set for it. The incident flags Elastic Stack 8.19.24 to 8.19.26 (Rails 6.1.7.10), GitLab EE
  19.2 to 19.5 (Rails 7.2.3.1), NetApp ONTAP tools for VMware vSphere 9.8 (6.0.3.4) and Red Hat
  Satellite 6.20 (7.0.10) by version; no GitLab, Elastic or NetApp statement was found.
- **Catalog:** `rails` gets `osv_packages` for its twelve gems, and keywords KindaRails2Shell and
  Active Storage.
- **Statements (4 new):** the Rails advisory (fixed); Rapid7's working exploit
  (`demonstrated_preauth`); Red Hat Satellite 6 and 3scale API Management 2, not affected (Active
  Storage disabled in Satellite; no libvips in 3scale).
- **Candidates:**
  - New, needs-decision: `mitel-micollab-client-service` (CVE-2026-146868). KEV files it under
    "MiCollab and MiVoice", and Mitel's MISA-2026-0015 rev 3.0 puts it in a component shipped in
    both MiCollab and MiVB SVI. Earlier runs ruled MiCollab a single product, and MiVB SVI looks
    like a bundle that carries MiCollab, so it is Ben's call.
  - New, not-exploited: `rails-november-2026-release` (CVE-2026-122006, 9.8 with no login, and
    four more from Rails 8.0.5.2 and 8.1.4.1), found once `osv_packages` was in place;
    `wordpress-named-flaws-2026` (XSS2Shell, Comment2Shell, Upload2Shell's WordPress half and
    Click2Shell, none exploited; Imperva saw only attempts on XSS2Shell); and
    `erlang-otp-snmp-cve-2026-116225` (a November SNMP CPU exhaustion never recorded).
  - New, out-of-scope by attack vector: `vite-plus-cli-november-2026` (two local Vite+ CLI flaws)
    and `ghostscript-cve-2026-125396` (Upload2Shell's Ghostscript half).
  - `struts2-november-2026` gains CVE-2026-133638, -133640 and -133641 from the same 30 November
    batch, missed by earlier runs; `vite-dev-server-other-flaws` gains CVE-2026-53571 (a Windows
    fs.deny bypass with CISA's "poc" label but no public exploit found).
- **Checked, unchanged:**
  - Acronis Backup and Mitel MiCollab's MiCollab-only flaws: single products.
  - The advisory IDs: Cacti's GHSA-5X85-G4VC-GQ53 still has no CVE (OSV has no record);
    APEREO-CAS-2026-09-08 has none, and Apereo has posted nothing since 17 December.
  - Exploitation searches for the active not-exploited candidates, grouped by vendor: nothing
    new. Keycloak's CVE-2026-127227 and PHP's CVE-2026-151113 and -150630 are reported not
    exploited (SOC Prime and Phoenix Security, 18 December).
  - No tracked CVE outside KEV has a new EPSS jump or an "active" CISA assessment.
  - The security pages show nothing published since 18 December; MSRC's 18 December revisions are
    Azure Linux package entries.
- **Not read:** Cleo and WSO2 (HTTP 403), CODESYS (HTTP 429), inetutils (no response), glibc
  (sourceware's bot challenge), Juniper (redirect loop), F5 and Broadcom (rendering timed out),
  Citrix (rendered empty), Ivanti and ManageEngine (lists didn't load), and the 13 GitHub advisory
  pages (the fetch waited for an approval no one was there to give). VulnCheck's own exploitation
  note for CVE-2026-66066 was not read.

## 2026-12-18: Node.js on the watchlist; the census leads the scanner

**Node.js** joins the watchlist for CVE-2026-143945 (Ben's decision on yesterday's candidate):
memory corruption in JSON.parse() on malformed, deeply nested input, 9.8 with no login, in
Node.js 26.0.0 to 26.15.0 (fixed in 26.15.1) and the 27 alpha line (fixed in
27.0.0-alpha.0.4.0). The Node.js project reproduced code execution against an official 26.15.0
binary with a reported exploit; it is not in CISA KEV, and CISA's assessment is no exploitation,
automatable, total impact. 123 components.
- Component `nodejs` as the candidate described it (purl, CPE, `cve_products`, security page,
  `notices_names` `node`, `nodejs`, `node.js`, `node-js`, `node js`). Its stored listings: 62
  statements from 13 suppliers; NI SystemLink Enterprise 2026-10 and 2026-11 list node 26.10.0
  and 26.13.0, in range.
- Statements: the Node.js project's own (fixed, `demonstrated_preauth`) and F5's (no F5 product
  affected, K000164659). Score 59; not in the top 15.
- Known false matches: 33 stored entries are named just `node`, 24 of them in five Red Hat
  SBOMs, which list npm packages with their scope dropped. Those Red Hat versions (13.13.52,
  20.11.24, 25.0.8 and others) are mostly `@types/node`'s, and 0.16.6 and 0.16.7 match no
  Node.js release at all, so five Red Hat products read as containing Node.js. None is in range
  today; a scoped package at 26.x would be. The fix is to keep the npm scope when reading SBOMs,
  which re-reads every stored SBOM, so it is left for its own change.
- Electron apps (1Password, Signal Desktop, Postman) carry a Node.js version too. For a V8 flaw
  it says little: Electron's V8 is its Chromium release's, and 1Password 8.12.46 (Electron
  43.8.4, Chromium 150) and Signal Desktop 8.36.0 (Electron 45.4.1, Chromium 156) both carry
  Node.js 24.22.x. They are matched and range-checked as leads, like any listed version, and
  the incident note says to check the Chromium version; none is in range.

**The census decides what is tracked; the scanner follows** (Ben's decision, 18 December 2026).
Node.js waited a day because benheise/xenolith-scanner's fingerprint pack marked it
`watchlist: false`, and a test here failed when the census added a component the pack marked
that way. That direction is reversed:
- The pack has no `watchlist:` key any more; the Python and Go loaders refuse one. The synced
  copy here (`catalog/fingerprints.yaml`) comes from the scanner commit that removed it.
- `python -m xenolith fingerprint` links a finding to the component `catalog/components.yaml`
  matches for the name it reports (`fingerprint.census_link`): with a version, exactly as a
  submitted component is matched; without one, by name alone, since a fingerprint's evidence is
  the component's own code (`Catalog.match_component(..., by_name_only=True)`).
- The test that failed for Node.js is gone, and the census-side fingerprint tests read what is
  tracked from the catalog instead of listing it. The scanner keeps a naming check on its own
  side, which fails its daily *Sync from Xenolith* run when the census links a fingerprint's name
  to a different id, so the pack is changed to follow.
- That sync had never delivered: the scanner repository does not let GitHub Actions open pull
  requests, so its embedded watchlist stayed at 5 December (104 components). It now commits the
  new snapshot when the scanner's tests pass and opens an issue when they fail.
- `tools/sync_fingerprints.py` loads a pack before writing it and refuses one this checkout can't
  read, such as a pack that still carries `watchlist:`.

## 2026-12-18: Daily watch

A quiet day for the watchlist: CISA added nothing on 18 December, and the advisory check found
nothing new in watchlist components. The one serious new flaw is in a component that isn't on the
watchlist: Node.js 26's JSON.parse memory corruption (CVE-2026-143945, 9.8, no login), for which
the Node.js project confirms a working code-execution exploit. It meets the bar, but adding Node.js
needs a change in xenolith-scanner first, so it waits for Ben as needs-decision.

122 components, 644 tracked CVEs and 2 advisory IDs (unchanged), 1,282 statements; the candidates
file has 63 entries (237 CVEs). The top 15 is unchanged; NemesIIS stays first (91).

- **Statements (3 new), from Zimbra's own pages:** Zimbra Collaboration 10.1.23 (17 December)
  fixes Java4Shell (bundled OpenJDK updated to 17.0.21.1) and PHP2Shell (bundled zimbra-php
  updated to 8.3.37), and 10.1.22 (2 December) fixed CVE-2026-123007, -123633 and -113425 of
  NGINX2Root by backporting the patches into its nginx proxy, so the proxy's version number does
  not show the fix.
- **Candidates:**
  - New, needs-decision: `nodejs-cve-2026-143945`. Node.js is listed in nine suppliers' stored
    inventories, and NI SystemLink Enterprise 2026-10 and 2026-11 bundle node 26.10.0 and 26.13.0.
    The scanner's fingerprint pack marks `nodejs` as detect-only (`watchlist: false`), so the
    pipeline test fails until that flag flips there; the entry says what to add afterwards. F5
    says no F5 product is affected (K000164659).
  - New, needs-decision: `netscaler-svm-cve-2026-141110`, split out of the adjacent-vector entry.
    Defused Cyber reported on 15 December that an actor used the public proof of concept against
    one of its NetScaler SVM decoys. The record still rates it adjacent (AV:A), and neither Citrix
    nor CISA has confirmed exploitation.
  - `zimbra-december-2026`: Zimbra's 10.1.23 fixes most of Rapid7's 3 December flaws. Five more
    Rapid7 records are added: four stored XSS flaws that need a mailbox account (8.7) and the
    GrantPermissionRequest delegation bypass (8.1). Four flaws in 10.1.23 have no CVE yet. Nothing
    is reported exploited.
  - `struts2-november-2026`: adds CVE-2026-133637 (S2-081, an OGNL injection through the Bean
    Validation plugin; CISA scores it 8.8 and it needs a login). It is not exploited.
- **Catalog:** `apache-httpd` gets the keyword H2oodwink, the name striga.ai gave CVE-2026-137827.
- **Checked, unchanged:**
  - The advisory IDs: Cacti's GHSA-5X85-G4VC-GQ53 has no CVE (OSV has no record). APEREO-CAS-2026-09-08
    has none from Apereo; a scanner vendor maps its check to Thymeleaf's CVE-2026-41901, which is
    not an assignment for the CAS flaw.
  - Exploitation searches for the active not-exploited candidates. The OpenEMR, Vite, GeoServer,
    vCenter, SAP and ASA reports found are about flaws already on the watchlist. PHP's 17 December
    flaws are confirmed unexploited (Phoenix Security, 18 December). H2oodwink names only
    CVE-2026-137827, so CVE-2026-130807 stays a candidate.
  - Mitel MiCollab CVE-2026-146868, reported exploited, is a single product.
- **Not read:** Cleo and WSO2 (HTTP 403), CODESYS and WordPress (HTTP 429), glibc (sourceware's bot
  challenge), inetutils and ExifTool (no response), Juniper (redirect loop), Broadcom's advisory
  list (it didn't render), ManageEngine and Ivanti (lists didn't load), and the 13 GitHub
  advisory pages (the fetch waited for an approval no one was there to give).

## 2026-12-18: Component and product pages as tables, one status palette

The census pages were the last card lists on the site. They are built from the sketch on the
design canvas.

- **A component page is its flaws, then one table.** Four figures (products with a statement;
  affected with no fix; named in exploitation reports; and one of "listed as running on it",
  "list a vulnerable version" or "confirmed to contain it", whichever the component has). Then
  each watched flaw as a block with its score, parts bar, CVEs, the evidence line the Threats
  table uses and the note. Then a bar of the statements by status with its key, and a table:
  product, status, version or fix, reports on this flaw, source, updated. Selecting a row shows
  the whole statement beside the table at 1440 pixels and wider, and under the row below that.
  Every field of the old statement card is in that detail.
- **A product page is one table.** Component, flaw, status, version or fix, source, updated,
  with the rows that want attention first: no fix, anything still under investigation, a
  component version in a vulnerable range, then the rest. Status filters work in place. The
  notices list opens at its first 30 rows.
- **One palette for a status.** The colour question is settled as the sketch recommended: the
  five hues of the statement bar (Okabe-Ito: vermillion affected, amber host runtime, blue fixed,
  sky blue not affected, grey investigating), with every status written as a word in ink beside
  a small square. Workaround-only is the affected hue hatched, investigating is hatched grey,
  "contains" is an outline. The seven badge colours they replace came within 0.6 of each other
  for a reader with deuteranopia (OKLab distance times 100; under 6 cannot be told apart); the
  bar's five stay at 12.5 or more for deuteranopia, protanopia and tritanopia. Fixed is blue
  everywhere now; no status is green. Each square has an edge in the text colour, because amber
  and sky blue alone are under 3:1 against white.
- Status words: "Affected" is "Affected, no fix" and "Contains (not assessed)" is "Contains, not
  assessed". The component page's filter chips keep their own names ("Contains it", "Affected"):
  they are groups of statuses, not statuses.
- Component and product pages use the full page width, as Threats does.
- The old status colours remain on the Why page's prose, the wanted-list note on a product page
  and the provenance and confidence chips, none of which is a statement's status.

Behaviour that changed on purpose:

- **A row's status no longer hides its CVEs'.** A row can be "Fix released" while one of its
  CVEs is still under investigation (four rows today, all Log4j). The row says so under its
  status, and the product page's order, counts and filters, and the component page's
  "Investigating" filter, take the row for any status one of its CVEs has.
- **The version column says whose version it is.** A notices row has the product's version and
  the component's; the vulnerable one is the component's. It reads "component 7.0.69, product
  version 11.1, in a vulnerable range".
- **An exploitation mark is on the row the report is about.** A row gets the mark when it makes
  the report itself or the product's report names one of its CVEs, and "for another flaw" when
  the product is named for a different one. The old cards marked every row of a named product,
  including "Not affected" rows about other CVEs. A row in CISA KEV shows both marks when both
  apply.

An independent review of these pages before they went out found six medium things and
twenty smaller ones, none high; the three points above are its findings M3, M1 and M2/L7/L8.
Also from it: the "Runs on it" filter had spread from the two host components to 75 others and
is back to two; from the keyboard, opening a row moves focus to the pane, which has a way back
to the row; a hidden "Show all" button was still drawn; product pages scrolled sideways between
761 and about 870 pixels; a long source address ran out of the detail; the pane hid three
columns between 1200 and 1366 pixels, so it now needs 1440; the notices count said "266 shown"
over 30 rows. The first tests for these pages only looked for strings in the page, and five
deliberate breakages passed them. They now run the page's own functions under Node, and three
more run in a browser where Playwright is installed (not in CI).

Found on the way and older than this change: a script error if the reader left a product page
while its notices list was loading.

## 2026-12-18: One page for a flaw, sorting, short names and a short footer

A second pass on the redesign, after it shipped.

- **A flaw reads the same wherever it is opened.** The CVE page is now drawn by the renderer
  that draws the detail pane beside the Threats table: score with its parts, evidence, timeline,
  likelihood and severity, CISA's answers and deadline, vendor statements. The old card with its
  four tiles and key-value list is gone, and with it the typed circle glyphs some fonts lack.
  The page adds what the pane has no room for: the full EPSS chart, why the deadline is what it
  is, the exploit indexes and references, and the change history. Its heading is the product and
  flaw; the browser title leads with the CVE ID.
- **The table can be re-sorted.** By federal due date, unfixed products, products or EPSS, from
  the column headings or a "Sort by" list, with the choice kept in the address (`#ts=due`). Rank
  stays printed on each row, and pressing a heading again gives the ranking back.
- **Phone rows are shorter.** A name, a score line and two or three lines of facts (three or
  four at 320 pixels). The evidence basis and the EPSS sparkline are not on a phone row; they are
  on the flaw's page. The Threats page at 390 pixels wide went from about 7,100 pixels tall to
  about 4,600, and about half of that drop is the footer.
- **Row names can be set by hand.** An optional `short:` on a component or an incident in
  `catalog/components.yaml`. Set for three components (SAP NetWeaver and SAP kernel, F5 BIG-IP
  TMM, Zyxel ZLD firewalls) and one incident (Apache's mod_rewrite pair). A CVE filed under a
  catch-all KEV incident takes its KEV name without the vendor and product it opens with, but
  only when the component's name already says every word dropped: "F5 BIG-IP Incorrect Use of
  Privileged APIs" under "F5 BIG-IP and BIG-IQ management interface" reads "Incorrect Use of
  Privileged APIs", while "Microsoft HTTP Protocol Stack Remote Code Execution" under "Microsoft
  IIS and HTTP.sys" keeps "HTTP Protocol Stack". Every CVE card carries its row names (`hd`);
  cards with statements carry their counts (`st`), and cards with a dated report its date (`rep`).
- **Published names changed.** The feeds, `top15.json` and `top15.csv` use the same names, so
  entries already published were retitled (69 of 128 feed entries on the day; four `product`
  values in the top 15, such as "F5 Traffic Management Microkernel" to "F5 BIG-IP TMM"). Entry
  IDs did not change. The feed's own `updated` now moves when a title does, not only when an
  entry is added or removed; each entry's own `updated` stays the date of its event.
- **The Method page draws the score.** After the points table: what the bar is, and today's
  highest score worked through with the same bar and the reason for each part.
- **The footer is three lines.** Scope, the services that cover packages, the sources with
  their licences and the CSAF publishers moved to a page of their own (`#about`), linked from
  every page.
- Headings: a page title is 28 pixels again (the first pass had left prose pages with a title
  the size of their section headings). A flaw's page is the exception on a phone, at 20.
- The detail pane gained one line on five rows: the note that EPSS can lag a flaw this new.

An independent review of this pass found eighteen things, none of them high. Fixed before it
went out:

- A flaw the score counts as confirmed by the EU exploited list or CISA's assessment read "None
  known" on the evidence line beside "Exploitation 35 of 40". The evidence line now follows the
  score's own basis.
- "Open full page" on a row with several CVEs gave different product counts, and lost the
  products named in reports. The CVE that leads a row is now drawn from the row. Another CVE of
  the same flaw says which one CISA lists and reads "None reported for this CVE".
- Ten pages had lost their published date (a timeline with one event was not drawn).
- KEV names could be cut to a clause ("and Java SE Embedded Remote Code Execution") or lose the
  word that named the flaw (the first rule above). The F5 short name that dropped BIG-IQ is gone.
- On a phone "Sort by" was off the right edge of a row that scrolls without saying so, and four
  hidden column headings took the Tab key. It has its own line, the headings are skipped there,
  and the filter row fades at its edge. Between 761 and about 840 pixels the table now scrolls in
  its own box, not the page.
- A list that arrives sorted opens on its first row. Going back to rank order is announced.
- The host-list sentence said none of the listed products had a statement; some do, and it now
  says how many. The Method example's line about rounding was false for one sum in two hundred
  and is gone; tenths are added as tenths.
- Section headings on a flaw's page are level two (they skipped a level). Values that reach the
  page from CISA's assessment and the statement counts are escaped or made numbers.

One of the review's notes was wrong and was acted on without a check: it called the
`.sources li` style rule unused, and removing it let the Why page's source addresses run off the
side of a phone for one build. The rule is back, with a test, and the wanted list's ranking
sources use it too (their links were under the 24-pixel target size).

Left as they are: Chromium names still open "Google Chromium V8" (the rule drops a word only if
the component's name has it), and twenty of those cards share one name.

## 2026-12-18: Threats table, What changed page and event feeds

A reader said the Threats tab "made their eyes bleed". Fourteen of its fifteen cards carried a
filled red chip, a red badge and red figures, so red no longer said anything. The site is
redrawn from a research pass and a design sketch.

- **Threats is one table.** Fifteen rows in place of fifteen cards: rank and movement since
  the day before, product and flaw, threat score, evidence, EPSS, products and the federal due
  date. On a wide screen the selected flaw opens beside the table; on a narrow one each flaw is
  a block and its link opens the CVE page.
- **Grey by default.** Numbers are in ink. The one colour in a row is the word that names the
  band. Deadlines and a flaw new to the list are stressed by weight, and evidence by a drawn
  mark and a word (exploited, attempts seen, working or public exploit, none known). "Today"
  and "tomorrow" beside a due date are the reader's own calendar day, not the build's.
- **A score shows its parts.** A bar of four outlined slots sized 40, 25, 20 and 15, filled to
  the points earned, replaces the four-row table.
- **EPSS is a probability, then a percentile, then 30 days of history.** The Low, Medium, High
  and Critical EPSS labels are gone from the site: FIRST publishes no such bands, and they were
  easy to mistake for the threat score's. Every row's history is drawn on the same 0 to 100%
  axis, so half a point of drift is flat and a real jump shows. A probability is never printed
  as 100%, and a percentile is rounded down.
- **Above the table:** a sentence on what the list is about today, four figures (new in the
  list, KEV additions in seven days, federal deadlines in the next seven days, known ransomware
  use) and the day's changes.
- **What changed** is its own page: every logged event of the last 30 days by day and kind,
  with a mark for what is new since the reader last marked the page as seen (kept in the
  browser, never sent anywhere).
- **Feeds carry events.** `data/feed.xml` and `data/feed.json` keep their addresses and now
  hold one entry per event, for the last seven days, with an ID that does not change. For
  anyone already reading them: the ranked list has left the feeds for `data/top15.json` and
  `data/top15.csv`; an entry's title now starts with the flaw's name, not its CVE ID; the
  `change` tag is gone and the component is a tag; and the keys under `_xenolith` are new
  (`event`, `threat_score`, `parts`, `evidence`, `kev_date_added`, `due_date`, `ransomware`,
  `epss`, `products`). The IDs of entries already published did not change. The top 15 files
  use CISA KEV's field names where the meaning is the same, and fill them from the scored CVE's
  own KEV entry. In the feeds and the top 15 files ransomware use is "Known" or "Unknown",
  never "No" (`data/cves.csv` keeps its yes and no).
- **The log changed with it.** An EPSS event is a move of ten points or more, the size the
  score already counts as a development. A flaw entering or leaving the top 15, or moving three
  or more places, is logged; a day's rank lines follow that day's last build. The top 15 of
  each day is kept in `data/history/ranks.json`, filled back to 4 December from git history.
  The 298 old "EPSS band" entries keep their words and gain the two scores behind them
  (`tools/annotate_epss_entries.py`); the site restates the 229 that were ten-point moves and
  leaves out the other 69. SCORING.md has the rules.
- **Type and layout.** Five sizes of text (13, 15, 20, 28 and 36 pixels; axis labels inside the
  EPSS chart stay smaller). The system font for prose and figures, and Atkinson Hyperlegible
  Mono for identifiers only. The two data pages use up to 1440 pixels; prose pages keep a
  reading width. Light and dark themes, a print stylesheet, and search in the header.

Not changed: the scoring method (1.3) and the status colours on vendor statements. The census,
CVE, Method and Why it matters pages keep their structure and content but take the new type,
header and spacing; on them the score chip and the "exploited" badge are now ink, not red.

An independent review of this change found 21 points before it shipped, and they are fixed in
it: among them old EPSS entries matched to the day after their move, rank events frozen by the
first build of a day, and due-date wording that used the UTC day. One part is left as it was:
after going back from a CVE page on a phone, focus lands on the page heading and not on the row.

The Atkinson Hyperlegible Next font file, unused since prose moved to the system font, is
removed (34 KB). `docs/fonts/OFL.txt` now carries the copyright line of the font that remains,
Atkinson Hyperlegible Mono, taken from the font file's own name record; until now it carried
only the Next project's line.

## 2026-12-17: Daily watch

CISA added three flaws to KEV on 17 December. Drupal's JSON:API access bypass goes on the
watchlist; Barracuda's Email Security Gateway and Ping Identity's PingAM are single products and
stay out. Samba's 17 December release adds two entries: anonymous theft of password hashes, and
a KDC chain to root. In both, Samba's advisory says the reporters showed a working attack. The
PHP, Tomcat and VMware releases of 15 to 17 December go to the candidates file. Tomcat's 17
flaws of 15 December had been missed: OSV had nothing on them, and Tomcat had no security page
in the list.

122 components, 644 tracked CVEs (526 in CISA KEV) and 2 advisory IDs, 1,279 statements; the
candidates file has 61 entries (230 CVEs).

**Top 15.** No new entry from this run: Drupal's JSON:API flaw scores 69 and Samba's svcctl
flaw 51. With the build date moving to 18 December (UTC), F5's iControl REST CVE-2026-41225
(73) comes in at 15th and Drupal's November group (72) drops out. NemesIIS stays first (91).

- **Added to the watchlist:**
  - `drupal`: CVE-2026-154269 (SA-CORE-2026-020, 16 December). The core JSON:API module leaks
    restricted data. Drupal says it is exploited in the wild, and it has been in KEV since 17
    December. The CNA gave no score; CISA's is 5.3. Fixed in 10.6.24, 11.4.15, 11.5.1 and 12.0.1.
    The record's lower bound of 0.0.0 is narrowed to 8.7.0, the release that brought JSON:API
    into core.
  - `samba`, for exploit code the vendor confirms:
    - CVE-2026-125632 (9.8, no login): the svcctl QueryServiceStatusEx call returns up to 8 KiB
      of server memory. Samba says the reporters used it to steal NT hashes, a domain
      controller's machine password and SMB session keys.
    - CVE-2026-142147 (8.8) and CVE-2026-154254 (7.1): a Heimdal KDC heap overflow and a memory
      oracle that Samba says the reporter chained into root code execution.

    All three are fixed in 4.23.15, 4.24.11 and 4.25.4. The CVE records weren't published yet,
    so the ranges come from Samba's advisories.
- **Statements:** a new `exploited` row for Drupal core, and three Samba rows: two marked
  `demonstrated_preauth` and `demonstrated_postauth`, and one with no exploitation level.
- **Candidates (7 new):**
  - `php-december-2026-release`: eight PHP flaws, five of them 9.2 to 9.3, each needing a
    condition.
  - `samba-december-17-2026`: the other nine Samba flaws, including CVE-2026-135113, a 9.8 pre-auth
    LDAP heap overflow.
  - `tomcat-december-2026-disclosures`: 17 Tomcat flaws, which CISA scored 7.5 to 9.8, including
    CVE-2026-133325 of 19 November.
  - `tomcat-cve-2026-136824`: needs-decision, because its record has no CVSS score.
  - `vcenter-vmsa-2026-0012`: three vCenter flaws, all below 9.0.
  - `vmware-esx-cve-2026-149556`: out-of-scope. It is a 9.3 guest escape, but its attack vector is
    local.
  - `apereo-cas-2026-12-17`: Apereo's new disclosure, with no CVE or details yet.
- **Catalog fixes:**
  - `tomcat` gets a security page (the 11.0 page), so the daily watch reads it.
  - `vcenter` gets "VMware vCenter" in `cve_products`, the name VMSA-2026-0012's records use.
  - The test's Samba probe moves, because 4.19.8 is now in range.
- **Checked, unchanged:**
  - CISA's assessments for the active candidates (none says active).
  - Cisco's ASA SSL VPN advisory v1.1, which only clarifies SAML and DefaultRAGroup.
  - F5 K000163963: only its indicators of compromise were updated, on 17 December.
  - Microsoft's three IIS and .NET CVEs.
  - The advisory IDs: Cacti's GHSA-5X85-G4VC-GQ53 and APEREO-CAS-2026-09-08 still have no CVE.
- **Not read:**
  - Cleo and WSO2 (HTTP 403), CODESYS (HTTP 429), inetutils and ExifTool (no response), and
    Juniper (redirect loop).
  - The GitHub advisory pages: only cached copies dated before 16 December came back.

## 2026-12-17: Keycloak joins the watchlist

- **New component `keycloak` (the Keycloak server).** CVE-2026-127227 (Red Hat, 9.6, network,
  published 15 December): in a realm that brokers logins to an external identity provider, anyone
  with an account there can log in as any local user, realm administrators included, with only the
  victim's username. It meets the ordinary bar for a shared third-party component: the server is in
  three stored vendor inventories (Greenbone Lookout and OPENVAS Security Intelligence, NetApp
  Astra Control Center), and public proof-of-concept code from 16 December reproduces the takeover
  against 26.8.2 and fails against 26.8.3. Not in CISA KEV, and no exploitation is reported.
- Fixed in Keycloak 26.8.3, Red Hat build of Keycloak 26.4.19 and 26.6.10, and RH-SSO 7.6.15.
  The CVE record lists only Red Hat's builds, so the range (before 26.8.3) comes from Keycloak's
  release notes. Red Hat's VEX file adds 15 fixed statements.
- Matching takes only the server (`keycloak-services`, `keycloak-quarkus-server`, the distribution
  and its image). Client adapters, SPI and SAML libraries and `keycloak-js` are left out, and so
  are Red Hat's `.redhat-` builds, whose fixes carry Red Hat's own version numbers. Seven product
  versions are flagged in range: Lookout 1.1.10 and 1.1.11 (Keycloak 26.6.3, 26.7.2), OPENVAS
  Security Intelligence 1.6.1 and 1.7.0 (26.8.2) and Astra Control Center 23.04, 23.04.2 and
  24.02 (20.0.2, 21.1.2). Only realms with identity brokering are exposed.
- **Candidate:** the two other login flaws fixed in 26.8.3, CVE-2026-114461 (WebAuthn passwordless,
  8.1) and CVE-2026-133222 (link-only provider bypass through token exchange, 7.4), wait for
  exploit code or an exploitation report.

122 components, 640 tracked CVEs (525 in CISA KEV) and 2 advisory IDs, 1,275 statements; the
candidates file has 54 entries.

## 2026-12-16: Daily watch (second run)

A short run a few hours after the first. KEV has added nothing since 16 December, and the
advisory check found nothing new in OSV or the CVE list. The only change is Cisco's Java4Shell
advisory, revised to version 1.7 on 16 December.

121 components, 639 tracked CVEs (524 in CISA KEV) and 2 advisory IDs, 1,275 statements; the
candidates file has 53 entries (189 CVEs). None of these changed.

**Top 15.** In the local build, Cacti's 4HTTP2ROOT drops from 74 to 73 and leaves the list.
OpenEMR's decoy-exploitation group (73) takes 15th place. Neither change comes from this run's
edits: the build date moved to 17 December, so the recency points of older entries fell.

- **Statements changed (Cisco, Java4Shell CVE-2026-114938, advisory v1.7):** all four stay
  `affected`.
  - Smart Software Manager On-Prem: the 10-202701 fix is now dated February 2027.
  - Optical Networking Controller: a fix is planned in 26.4.1, and the bug ID is now CSCwx86823.
  - Unified Contact Center Express: a fix is planned in 15.0(1)SU2.
  - Private 5G: the planned fix moves from 11.95.0 to 11.86.0.

  Cisco also says some products have workarounds and lists them in each product's bug.
- **Checked, unchanged:**
  - Vendor sources: Red Hat's Vite page, Microsoft's three IIS and ASP.NET CVEs, F5 K000163963
    (updated 15 December) and K000160916, FG-IR-26-290, Citrix CTX697427, Broadcom's advisory
    list, and Cisco's ASA and AsyncOS advisories.
  - Candidates: grouped searches for the active `not-exploited` entries found no new
    exploitation or exploit code.
  - IIS2Bleed: Armis's update and GovInfoSecurity's article both say it has no confirmed
    exploitation.
- **Advisory IDs:** Cacti's GHSA-5X85-G4VC-GQ53 and APEREO-CAS-2026-09-08 still have no CVE.
- **Not read:**
  - The GitHub advisory pages: the fetch was refused.
  - Cleo and WSO2 (HTTP 403), CODESYS (HTTP 429), and inetutils (no response).
  - F5's advisory list page (timed out), though its two articles were read, and Juniper's portal
    (redirect loop).

## 2026-12-16: Daily watch

CISA added 21 flaws to KEV on 16 December and the vCenter vmdir bypass on 15 December. The
largest new item is a Cisco ASA and FTD VPN web server flaw (CVE-2026-131524, 10.0, no login),
which Cisco published today and says has been attacked since November. Of the 16 December
entries, seven fall in watchlist components and are added. SAP's was already tracked. Seven
KEV entries are now candidates: ONLYOFFICE's of 15 December, three for Liferay, and one each
for ADOdb, Argo CD and Next.js. All but Argo CD's are for Ben to decide. Two are Apple OS flaws
and five are single products, all left out.
Separately, a fix to 25 Chromium ranges that had matched nothing flags two Electron apps.

121 components, 639 tracked CVEs (524 in CISA KEV) and 2 advisory IDs, 1,275 statements; the
candidates file has 53 entries (189 CVEs).

**Top 15.** NemesIIS stays first (90) and Vite second (85). Six entries come in: Zyxel's
CVE-2022-0342 (78, newly in KEV), Cisco ASA and FTD's VPN web server flaw (77), SAP's November
patch-day group (76, its SAML2 bypass is newly in KEV), IIS2Bleed (76, CISA's assessment now
says exploited), and F5's iControl REST CVE-2026-41225 (73). The vCenter vmdir bypass rises from
72 to 78 after its KEV listing. Five drop out: OpenEMR, Java4Shell, Check Point Gaia, GeoServer
and Axis 1.x.

- **Added to the watchlist:**
  - From KEV (16 December):
    - `cisco-asa`: new incident for CVE-2026-131524. Crafted HTTP requests to the VPN web
      server run code as root. It is exposed where the SSL VPN or IKEv2 remote access with
      client services is on, and there is no workaround. Firewall Management Center isn't
      affected.
    - `f5-control-plane`: CVE-2026-41225. A Manager-role user can make iControl REST objects
      that run commands; F5's K000160916 was last updated 20 November.
    - `zyxel-zld`: CVE-2022-0342, the 2022 web authentication bypass.
    - `apache-httpd`: CVE-2024-38474, a mod_rewrite encoded question mark flaw. It joins its
      sibling CVE-2024-38475.
    - `tomcat`: CVE-2023-45648, trailer header request smuggling. It is rated medium. The record
      says "through 9.0.81", so the ranges use Tomcat's own per-branch fixes.
    - `grafana`: CVE-2025-4123, an open redirect to cross-site scripting that needs a click. The
      ranges end at the next plain release after each +security-01 build.
    - `chromium`: CVE-2024-3157.
  - `webkit`: CVE-2024-27834, a Pointer Authentication bypass that KEV has listed under "Apple
    Multiple Products" since 4 November. Apple's notes file it under WebKit, so it had been
    missed.
  - The other two Apple KEV entries of 16 December are OS components and stay out: GPU Drivers
    (CVE-2022-32793) and IOSurfaceAccelerator (CVE-2022-26771). So does CoreGraphics
    (CVE-2026-86950, from September).
- **Chromium ranges fixed.** Google's records give "version X, lessThan X", and 25 ranges for the
  2023 to 2026 KEV entries had been copied as introduced X, fixed X. Those ranges matched no
  version. They now start at 0. Two contributed binary scans are flagged as a result:
  - 1Password 8.12.46 (Chromium 150.0.7871.250): CVE-2026-85046, CVE-2026-87491 and
    CVE-2026-125350.
  - Signal Desktop 8.36.0 (Chromium 156.0.8078.100): CVE-2026-125350.

  Electron can backport fixes without changing the Chromium version, so these flags are a
  prompt to check, not proof.
- **CVE list matching:** `exiftool` gains `{package: Image-ExifTool}`. CPANSec's record for
  CVE-2026-151084 names only the CPAN distribution, so the check had missed it.
- **New candidates:**
  - For Ben (needs-decision):
    - `onlyoffice`: Workspace CVE-2026-142119, 9.8, in KEV since 15 December; Docs
      CVE-2021-3199, in KEV since October.
    - `liferay-portal`: three medium KEV flaws of 16 December, plus the 2020 critical
      CVE-2020-7961. Liferay is in two stored inventories.
    - `adodb-pg-insert-id-sqli`: CVE-2025-46337, 10.0, in KEV. It is a PHP library that no
      stored inventory lists.
  - Out of scope: `argo-cd-cve-2024-37152` (KEV, but medium).
  - Not exploited:
    - `cisco-asa-ssl-vpn-december-2026`: CVE-2026-131525, 7.4.
    - `exiftool-cve-2026-151084`: Perl eval from JSON metadata, 9.8 by CISA. GitLab shipped a
      critical patch release for it on 15 December. No exploitation or public code.
    - `expat-cve-2026-154165`: 8.2/8.8.
    - `check-point-cve-2026-146477`: 8.7.
    - `samba-cve-2026-58221`: 8.8, needs a domain login. Samba fixed it in July; the record came
      out on 15 December.
- **Candidates changed:**
  - `nextjs-framework-flaws` goes from out-of-scope to needs-decision. CVE-2025-29927 entered
    KEV, the case the entry was waiting for. The decision is the same as for ADOdb.
  - `net-snmp-5-10-prerelease`: CISA's assessment of CVE-2026-151973 changed to "proof of
    concept", but no public code was found. It stays not-exploited.
- **Statements:**
  - New:
    - Cisco ASA and FTD for CVE-2026-131524 (`fixed`, `exploited`), and FMC `not_affected`.
    - F5 BIG-IP for CVE-2026-41225 (`fixed`, with a KEV row marked `exploited`), and BIG-IQ
      `not_affected`.
    - KEV rows marked `exploited`: vCenter Server for CVE-2026-123903, and SAP NetWeaver AS ABAP
      (SAML2) for CVE-2026-120017.
    - Apple: five WebKit rows for CVE-2024-27834.
    - Zyxel: five firewall series for CVE-2022-0342.
    - Sitecore: patched XP, XM and XC container images for CVE-2026-105519 (15 December).
  - Changed:
    - Red Hat Ansible Automation Platform (Vite) stays `affected`. The 2.6 and 2.7 gateway
      images were fixed on 16 December, but the platform UI is still affected.
    - FortiManager, FortiAnalyzer and their cloud editions for CVE-2026-149134 go from
      `affected` to `workaround`. On 15 December Fortinet added a prefork web server mode for
      branches without a fix.
    - Sitecore's NemesIIS container images now include 10.4.0, which Sitecore's 11 December
      update lists.
  - Unchanged: Microsoft (both CVEs), Broadcom VMSA-2026-0011, F5 K000163963 (updated 15
    December, with the same fixes), FG-IR-26-290, Cisco AsyncOS, Citrix CTX697427, Trend Micro
    (still investigating as of 15 December) and Optimizely.
- **Leads:**
  - IIS2Bleed (CVE-2026-145705): CISA's assessment changed to "exploited in the wild" late on 16
    December, but it is not in KEV. The only report found is Previdian's honeypot probing,
    through The Hacker News, 11 December. Orca and Armis report none. No product level is set.
  - ESXi CVE-2026-123910: the EU list marks it exploited since 24 November. CISA says no known
    exploitation, Broadcom's advisory says nothing about it, and no report was found.
- **Advisory IDs:** Cacti's GHSA-5X85-G4VC-GQ53 and APEREO-CAS-2026-09-08 still have no CVE.
- **Not read:**
  - The GitHub advisory pages. Only cached copies came back, some weeks old.
  - exiftool.org (connection reset), Cleo and WSO2 (HTTP 403), CODESYS (HTTP 429), Sophos (the
    request failed), and inetutils and rarlab (no response).

## 2026-12-15: Independent review, and its fixes

A reviewer with no part in building the census audited the repository and the live site. The
full findings are in the project note `xenolith-independent-review-2026-12-15`. What changed:

- **Site security.** A crafted `#all=` link could run script on the site: the filter names from
  the address bar were written into the page unescaped. They are now checked against the known
  filters and escaped, and the page carries a Content-Security-Policy that allows only its own
  script (`tools/csp_hash.py` keeps the hash in step; the publish job runs it).
- **Version checks.** `1.10` and `1.10.0` now compare as the same release. Before, commons-text
  1.10 (the fixed release) was flagged as vulnerable to Text4Shell for BMC Helix Innovation Suite,
  and five Extreme Networks rows with Axis 1.4.0 were marked outside the range of the exploited
  CVE-2026-90436. A commit hash is no longer read as a version.
- **CSAF product names.** "A installed on B" named B as the product whoever made it, so a
  Schneider Electric advisory about its appliance on Hyper-V, ESXi and a ProLiant server became
  statements about Microsoft, Broadcom and HPE products, and ABB products showed as "AlmaLinux"
  and "CentOS". The statement now goes to the advisory vendor's own product. Microsoft's older
  Azure Linux files, whose product IDs had no names, produced 27 rows called things like
  "16820-1"; they resolve to Azure Linux now. Every matched advisory was fetched again.
- **Scores.** Totals round halves up (Python rounded 74.5 down to 74 and 71.5 up to 72); Cacti's
  4HTTP2SHELL moves from 74 to 75. The daily EPSS store is filled back to its full 90 days, which
  removes five "new highs" of 1 December that were only recoveries from FIRST's November dip
  (commons-configuration CVE-2022-33980 falls from 61 to 36) and finds older ones. An exact
  10-point rise now counts (a floating-point comparison missed it). Reach falls a point or two
  for eleven CVEs whose Azure Linux rows had been counted as several products. 43 scores moved,
  30 of them by one point from rounding. In the top 15, rsync (70) leaves and Axis 1.x (71) returns.
- **Bad input.** A statement date must be a real day and not in the future (one mistyped year
  lowered PHP2Shell from 81 to 72 in a test). An empty answer from FIRST no longer replaces the
  stored EPSS scores. The IIS inventory, read from one person's repository, is refused when it
  loses more than a quarter of its products, and malformed entries are skipped.
- **Host lists.** The count of products that run on IIS now matches the list it links to (59),
  the line no longer says none of them has a vendor statement (8 do), the ASP.NET page no longer
  claims 57 "products with statements", and the VEX link is shown only where a file exists.
- **Wording.** A threat card lists each flagged product under what its report says: named in
  attacks, attack attempts seen, or working exploit shown. Windows Server Essentials is corrected
  from exploited to attempted for NemesIIS: Field Effect saw a probe aimed at it and does not say
  it was compromised. Reach is described as products with a statement, including "not affected".
  Advisories from CISA are labelled as CISA's. The Threats tab says when its feeds were last read
  and warns when one is more than a few days old.
- **Watchlist.** Three KEV entries were missing because KEV files them under another product
  name: Pulse Connect Secure CVE-2020-8218, and WebKit CVE-2016-4657 and CVE-2022-22620.
  `python -m xenolith kev --coverage` now lists such entries. Three more went to the candidates
  file (GeoServer's JAI-EXT flaw and ServiceDesk Plus for a decision; NetScaler SD-WAN out of
  scope). `python -m xenolith bar` lists components with no flaw that meets the written entry
  rule: Squid, Tika, and ten whose CVE records carry no CVSS score.
- **Pipeline.** The workflow runs the tests (all of them: the old command skipped 47) and the
  statement checks before any refresh or publish. Jobs hold only the permissions they need,
  actions are pinned to commits, a refresh that loses a push race rebases and rebuilds instead
  of failing, a re-run deploy no longer trips over the first attempt's artifact, and failed feeds
  raise warnings. The GitHub token is no longer carried across a redirect to another host.
- **Housekeeping.** The statement schema includes `exploitation` and advisory IDs and is tested
  against every stored row; the licence table lists the IIS inventory; README and CONTRIBUTING
  no longer describe a missing directory or a third dependency.

121 components, 631 tracked CVEs (514 in CISA KEV) and 2 advisory IDs, 1,256 statements; the
candidates file has 44 entries (176 CVEs). 271 tests.

## 2026-12-14: Daily watch

A quiet Monday. CISA has added nothing to KEV since Vite (11 December), and no named source
reports new exploitation in a watchlist component. The CVE list check found four new records:
two Net-SNMP flaws that affect only 5.10 pre-releases, and two ImageMagick denial-of-service flaws.
All four are now candidates. Optimizely's revised NemesIIS advisory gives per-product status, and
Palo Alto has released every CVE-2026-0342 hotfix. 121 components, 628 tracked CVEs (511 in
CISA KEV) and 2 advisory IDs, 1,256 statements; the candidates file has 41 entries (172 CVEs). In
the top 15, rsync's CVE-2024-12084 (72) comes in and Axis 1.x (71) drops out; NemesIIS stays
first (90) and Vite second (84).

- **New candidates:**
  - `net-snmp-5-10-prerelease` (not-exploited): CVE-2026-151973 (9.8, no login) and
    CVE-2026-151974 (8.8, needs a writable community), from VulnCheck's records. snmpd 5.10.pre1 to
    5.10.rc1 can let SNMP SET requests create NET-SNMP-EXTEND-MIB rows that run commands; fixed in
    5.10.rc2. Released 5.9.x builds are not affected. No exploitation or exploit code is reported.
  - `imagemagick-december-2026-dos` (not-exploited): CVE-2026-151153 (FITS decoder infinite
    loop) and CVE-2026-151767 (MVG pattern resource exhaustion). Both are high and rated network
    with no login; fixed in 7.1.2-38 and 6.9.13-63. CISA's assessment of the first says no known
    exploitation.
  - `openssh-musl-cve-2026-123158` (out-of-scope): the musl-only sshd password bypass, left out in
    November under the version-check limit. It is now recorded because Fortinet published
    FG-IR-26-297 about it on 14 December (no affected Fortinet product named).
- **Statements changed:**
  - Optimizely's NemesIIS advisory (updated 14 December) now gives per-product status. Hosted
    infrastructure goes from `workaround` to `fixed` for NemesIIS: DXP is patched with a final
    check under way, and Configured Commerce production was patched on 12 December. It also goes
    to `fixed` for CVE-2026-105519 (Configured Commerce isn't affected). A new `not_affected` row
    covers IIS2Bleed (HTTP/1.1 only to the origin). There are two new `runtime_dependent` rows for
    self-hosted CMS and Commerce Connect. The source link is now the article's stable ID.
  - PAN-OS CVE-2026-0342: Palo Alto removed the last hotfix ETAs on 14 December. Every
    maintenance release now has a fixed build.
- **Unchanged:** Microsoft (CVE-2026-105519 went to revision 2.2 on 14 December with no stated
  change, and the affected products and fixed builds are the same; CVE-2026-142748 has had no
  revision since 9 December). Also unchanged: Trend Micro KA-0025508 (it added IIS2Bleed
  protections on 13 December, and products are still under investigation), Citrix CTX697427
  (10 December), F5 K000163963, FG-IR-26-290, Cisco's AsyncOS advisory (1.0), Sitecore
  (11 December), Hyland, and Red Hat's Vite page (the same 13 products).
- **Advisory check (12 to 14 December):** OSV had nothing new. The CVE list gave the four records
  above.
- **Security pages:**
  - Fortinet: FG-IR-26-280 (FortiWeb, a single product) was revised. FG-IR-26-297 is above.
  - F5: K000164598 says no F5 product is affected by httpd CVE-2026-141404 (a candidate), so it
    has no statement.
  - Check Point's 13 and 14 December entries are IPS protections for tracked flaws.
  - Cisco updated its nginx advisory (tracked CVEs).
  - Apple's 14 December releases mark no WebKit flaw as exploited.
  - nginx's page lists seven CVEs from November and December that the census doesn't track.
    All seven are medium or low (5.3 to 6.5, and one local), so they are below the bar.
  - The rest had nothing new.
- **Leads checked:** IIS2Bleed (CVE-2026-145705, EPSS 74%). Blumira's post title says "active
  exploitation of IIS servers", but its own 10 December update says it hasn't seen IIS2Bleed
  exploited. Armis, Orca and BleepingComputer report none either. "PitScaler" is Tenable's name
  for the September NetScaler zero-days (CVE-2026-88771 and CVE-2026-88772), which are already
  tracked. The December Apereo CAS coverage is CrowdStrike's report on the tracked September flaw.
- **Advisory IDs:** Cacti's GHSA-5X85-G4VC-GQ53 and APEREO-CAS-2026-09-08 still have no CVE. OSV
  has no record of the GHSA, and Debian tracks it under a TEMP ID.
- **Candidates:** the 31 active entries had no KEV listing, no named exploitation report and no
  new public exploit code. CISA's assessments of the candidate CVEs match what the entries say.
- **Change log, 13 to 15 December:** no new KEV listings or CISA assessments. IIS2Bleed's EPSS
  crossed 50% (74.0%) and its score rose to high (63). CVE-2023-28434 crossed 10% (32.6%).
  Java4Shell, Drupal's CVE-2026-136716 and Cacti's chain fell from the critical score band to high
  as their developments age.
- **Not read:**
  - The GitHub advisory pages: fetches of github.com were refused.
  - Esri and WSO2 (HTTP 403), Cleo (HTTP 403), CODESYS (HTTP 429).
  - Delinea's trust page: a bot check.
  - Sophos: the request failed.
  - Broadcom: did not render. Juniper: no list without a browser session. glibc: bot check.

## 2026-12-13: NemesIIS products named in exploitation reports

On Ben's request, I went through the NemesIIS exploitation and victim reports for products the census
didn't track. "ARTEX" is Microsoft's name for an agentic attack framework, not a tracker. No
public victim list exists: Infrawatch and SOCRadar publish only counts from the operator's logs
and keep the names in their paid platforms. The only public product list, malwarejake's vendor
watchlist, is already ingested. Ten new statements; NemesIIS now flags six products instead of
one, and its score is unchanged (90).

- **Exploited:**
  - Exchange Server: Microsoft's 11 December analysis shows an artifact from an Exchange Server
    attack, with code injected through the EWS path exporting the Exchange Server Auth
    Certificate.
  - Remote Desktop Web Access: Acronis TRU saw exploitation against RD Web Access gateways.
  - Windows Server Essentials: Field Effect saw the attackers' follow-up probe pointed at
    Essentials' web application folder.
- **Shown exploitable with no login (researchers, as reported by Field Effect):** WSUS, and Citrix
  StoreFront ("an apparent StoreFront deployment"). No compromise of either is reported.
- **Added to the host lists:**
  - Windows Server Essentials on the IIS list (Microsoft's Essentials Best Practices Analyzer
    rules).
  - Laserfiche WebLink on the IIS and ASP.NET lists (Laserfiche's IIS docs). SOCRadar's reading of
    the operator's logs names Laserfiche document portals on affected servers.
  - WSUS on the ASP.NET list (Microsoft's WSUS planning guide: .NET Framework 4.0 and the
    Temporary ASP.NET Files folder).
- **New statement:** SharePoint Server Subscription Edition (`runtime_dependent`, no CVE).
  Microsoft's KB5002953 says Windows and .NET Framework flaws affect SharePoint Server and asks
  for those updates on every server in the farm, without naming the CVE.
- **Left out:**
  - SharePoint exploitation: Huntress and Cynet describe SharePoint compromises in their NemesIIS
    reporting, but researchers needed an account with edit rights.
  - Office Online Server: Microsoft saw an attempt to plant a web shell under an Office Web Apps
    folder on a server that was already compromised.
  - Symantec IT Management Suite: Field Effect names it as exposed, but Broadcom's knowledge
    base can't be read without a browser session; on hold until a vendor page is read.
  - Attacker tools and post-compromise targets (Azure Arc, HashiCorp Vault, Redis, SentinelOne),
    which don't host the vulnerable code.

## 2026-12-13: Daily watch

Another quiet day. CISA added nothing to KEV after Vite (11 December), the advisory check found
nothing new, and no named source reports new exploitation in a watchlist component. An Apereo CAS
disclosure from 4 December was missed because the security pages list skipped Apereo's blog; the
list is fixed and the disclosure is now a candidate. 121 components, 628 tracked CVEs (511 in CISA
KEV) and 2 advisory IDs, 1,243 statements; the candidates file has 38 entries (167 CVEs). In the
top 15, GeoServer's November WFS flaws (72) come back in and Idunno.AntiCsrf (71) drops out;
NemesIIS stays first (90) and Vite second (84).

- **Fixed:** `python -m xenolith security-pages` skipped every component with a package purl,
  so Apereo's blog, the only place CAS posts its disclosures, was never read; OSV never sees those
  posts, because they have no GHSA or CVE. A component with a package purl is now listed when its
  `security_page` isn't a GitHub advisory page (only `apereo-cas` today). A test and a sentence in
  CONTRIBUTING.md cover the change.
- **New candidates:**
  - `apereo-cas-2026-12-04` (not-exploited, under APEREO-CAS-2026-12-04): Apereo's 4 December
    disclosure covers several flaws in CAS 7.3.x and 8.0.x servers acting as a SAML2 identity
    provider or an OAuth/OpenID Connect provider, fixed in 7.3.9 and 8.0.5. It has no CVE, no
    severity and no details yet, and no exploitation is reported.
  - `apereo-cas-cve-2026-59099` (not-exploited): VulnCheck's record for Apereo's 18 June flaw
    (webflow state encrypted with a fixed AES-GCM IV, 9.1, no login). CISA marks a proof of
    concept, and CAS needs named exploitation. It wasn't recorded when `apereo-cas` joined.
- **Changed:** IIS2Bleed's note (`iis`, CVE-2026-145705, EPSS now 74%). The note now covers
  Previdian's decoys, which logged 74 exploitation attempts from eight addresses on 10 and
  11 December; Previdian says these show neither a vulnerable target nor success. It also
  covers the researchers' unpublished lab chain to code execution. Microsoft still marks it not
  exploited and it isn't in KEV, so no level is set.
- **Unchanged:** Microsoft (CVE-2026-142748 and CVE-2026-105519: no revision since the
  12 December FAQ change), Trend Micro KA-0025508 (still under investigation, 11 December),
  Citrix CTX697427 (10 December), F5 K000163963, FG-IR-26-290, Cisco's AsyncOS advisory (1.0
  Final), Optimizely and Sitecore (11 December), Hyland, Red Hat's Vite page (the same 13
  products), and VulnCheck's OpenEMR report. Later OpenEMR write-ups (Corgea, BleepingComputer,
  CyberScoop) name only the eight tracked CVEs.
- **Advisory check (11 to 13 December):** nothing new from OSV or the CVE list.
- **Security pages:** nothing published since the last run. Microsoft's 12 and 13 December
  revisions are Azure Linux records for third-party packages. Check Point's 13 December entries
  are IPS protections, one of them for Vite. Fortinet, Cisco, Palo Alto, F5 and Citrix have
  nothing new; Cisco has announced advisories for 16 December. The GitHub advisory pages could
  only be read as stored copies (git's from 13 December and rsync's from 12 December are current;
  the rest are older), and none showed anything newer.
- **Advisory IDs:** Cacti's GHSA-5X85-G4VC-GQ53 and APEREO-CAS-2026-09-08 still have no CVE (OSV
  has no record of the GHSA). VulnCheck's only new-looking CAS CVE, CVE-2026-59099, is the June
  flaw above.
- **Candidates:** the 29 active entries had no KEV listing, no named exploitation and no new
  public exploit code. A check of their CVE records found no new CISA exploitation marks.
- **Change log, 13 to 14 December:** no new KEV listings or CISA assessments. IIS2Bleed's EPSS
  crossed 50% (74.0%) and CVE-2023-28434 crossed 10% (32.6%). Java4Shell and Drupal's
  CVE-2026-136716 fell from the critical band to high (74) as their developments age.
- **Not read:** Esri, Delinea, WSO2 and Cleo (HTTP 403), CODESYS (HTTP 429), Sophos (the request
  failed), Broadcom (did not render), Juniper (no advisory list without a browser session), glibc
  (bot check), GNU inetutils (connection failed), CISA's news and advisory feeds (HTTP 403), and
  the live GitHub advisory pages (only stored copies; Brotli's page didn't come up in a search).

## 2026-12-12: Daily watch, second run

A quiet Saturday. CISA added nothing to KEV after Vite (11 December), the advisory check found
nothing new, and the exploitation searches turned up nothing new in watchlist components. Six new
Red Hat statements for Vite and one fixed security page. 121 components, 628 tracked CVEs (511 in
CISA KEV) and 2 advisory IDs, 1,243 statements; the candidates file is unchanged at 36 entries
(166 CVEs). The top 15 has the same members; NemesIIS stays first (90) and Vite second (84).

- **Statements:** Red Hat's CVE page for CVE-2026-140097 now lists six more products. Ansible
  Automation Orchestrator 2026 (its UI image) and OpenShift Serverless 1 (the Logic operator) are
  affected with no fix yet. Hardened Images, the JBoss EAP Expansion Pack, OpenShift AI and
  OpenShift Dev Spaces 3 are not affected. Red Hat's seven earlier statements are unchanged.
- **Fixed:** `zammad`'s security page now points at its GitHub advisories. Zammad's own page says
  ZAA-2026-07 (8 April 2026) was its last advisory on the website.
- **Unchanged:** Microsoft (CVE-2026-142748 and CVE-2026-105519; the last revision is the 12
  December FAQ change), Trend Micro KA-0025508 (still under investigation, 11 December), Citrix
  CTX697427, F5 K000163963, FG-IR-26-290, Cisco's AsyncOS advisory (1.0 Final), Optimizely and
  Sitecore (both 11 December), Hyland, and VulnCheck's OpenEMR report. Fortra's NemesIIS page records a Core Impact module (11
  December) and makes no product statements.
- **Advisory check (10 to 12 December):** nothing new from OSV or the CVE list.
- **Security pages:** nothing published since the last run. Fortinet's feed holds only the
  9 and 10 December bulletins, which are all decided. Cisco's newest item is an update to an older,
  medium-rated SNMPv3 advisory. Citrix's newest bulletins (CTX697390, CTX697402) are decided.
  F5's list has no new security advisory after K000164585. Palo Alto's newest changes are the 11
  December updates to CVE-2026-0342 and CVE-2026-0343.
- **Advisory IDs:** Cacti's GHSA-5X85-G4VC-GQ53 and APEREO-CAS-2026-09-08 still have no CVE (OSV
  has no record of the GHSA; Apereo's 8 September post names none).
- **Candidates:** the 29 active entries had no KEV listing, no named exploitation and no new
  public exploit code.
- **Change log, 12 to 13 December:** no new KEV listings or CISA assessments. CVE-2026-105519's
  EPSS crossed 50% (55.5%; it is already in KEV) and vCenter's CVE-2026-123890 crossed 10%
  (13.8%). Java4Shell's score fell from the critical band to high (74) as its last development
  ages.
- **Not read:** Sophos (the request failed), Esri, Delinea, Cleo and WSO2 (HTTP 403), CODESYS (HTTP 429),
  Broadcom (did not render), Juniper (redirect loop), glibc (bot check), libvpx (HTTP 503), GNU
  inetutils (connection dropped), and Cacti's GitHub advisory page (only a copy from 28 November
  could be read).

## 2026-12-12: Daily watch

CISA's one new KEV entry since the last run, Vite's dev-server flaw CVE-2026-140097 (11 December),
brings a new shared component, `vite`, and goes straight to third on the Threats tab (81). A
FortiMail-family denial of service with vendor-confirmed exploit code joins `fortimail`. 121
components, 628 tracked CVEs (511 in CISA KEV) and 2 advisory IDs, 1,237 statements; the candidates
file has 36 entries (166 CVEs). In the top 15, Vite enters at third and GeoServer's November WFS
flaws (72) drop out; NemesIIS stays first (90).

- **New component `vite`** (the JavaScript build tool and dev server). Seven vendors list it in
  their notices: Atlassian, Extreme Networks, GitLab, JetBrains, NetApp, Postman and Red Hat. Its
  flaws are in the development server, which products rarely run; they ship the built files, so
  the incident notes give that condition. PHPUnit is the precedent.
  - CVE-2026-140097 (GHSA-p4f5-76q4-ffq7, 30 November, CVSS 4.0 9.1, no login): module names taken
    from the request are written unescaped into generated code, so anyone can read files and run
    code on an exposed dev server. In CISA KEV since 11 December, with forensic triage. Ranges from
    the CVE record; 8.2.5 was never published, so 8.2.6 is the first fixed 8.2 release.
  - CVE-2026-39364 (April, 8.2) and CVE-2025-31125 (KEV since 22 January 2026, rated medium), the
    `server.fs.deny` bypasses. Singapore's CSA called CVE-2026-39364 actively exploited
    (AL-2026-124). F5 Labs saw a credential-harvesting campaign use it in August, on its honeypots
    only. It scores 9, because no product statement records the exploitation.
  - Seven Red Hat statements from its CVE page: EAP 8 and Podman Desktop not affected, Trusted
    Artifact Signer 1.5 fixed, and Keycloak, AMQ Broker 7, streams for Apache Kafka 3 and Ansible
    Automation Platform 2 affected. Red Hat says built files are not affected.
- **Added to `fortimail`: CVE-2026-142385** (FG-IR-26-282, 9 December, 7.3, no login). Crafted
  HTTP requests exhaust the web interface. Fortinet's score marks functional exploit code (E:F).
  Fixed in the same releases as FG-IR-26-281. Four statements. It scores 38.
- **New candidates (`not-exploited`):**
  - `openemr-december-2026-records`: CVE-2026-150666 (token replay, 8.3) and CVE-2026-150680
    (telehealth settings, 8.7, needs a login), both published 12 December.
  - `vite-dev-server-other-flaws`: CVE-2026-39363 (WebSocket file read, 8.2; CISA marks a proof of
    concept, but none is public), and CVE-2026-39365 and CVE-2025-30208, both medium.
- **Statements:**
  - Microsoft's FAQ for CVE-2026-105519 (12 December) now says Forms authentication *or* URL-based
    authorization exposes an application; the IIS incident note says so.
  - Optimizely's Ruby2Shell advisory (10 December): its hosted infrastructure is not affected, and
    the Feature Experimentation Ruby SDK runs on the customer's Ruby.
  - Trend Micro (KA-0025508), Optimizely (NemesIIS and IIS), FG-IR-26-290, F5 K000163963 and Cisco's
    AsyncOS advisory are unchanged.
- **Fixed:** `gitlab` now points the daily watch at GitLab's patch-release feed, because the
  releases page redirects to the docs and lists no posts without a browser.
- **Advisory check (10 to 12 December):** OSV had nothing new. The CVE list gave three lines:
  OpenEMR's two records (now candidates) and CVE-2026-142385 (added).
- **Security pages:** nothing published on 11 or 12 December, apart from Microsoft's FAQ change.
  Fortinet's 9 December bulletins are all decided. FortiWeb CVE-2026-142383 (FG-IR-26-280, 9.8) is
  a single product. F5's only new item is K000164585: no F5 product is affected by Apache httpd
  CVE-2026-137827. It names no products, so it has no statement.
- **Change log, 11 to 12 December:**
  - CISA published assessments for the SAP kernel flaws added on 12 December (no exploitation).
  - Metasploit modules for PHP2Shell (both CVEs).
  - The F5 control-plane KEV flaws CVE-2023-46747 and CVE-2023-46748 got their KEV and CISA data
    once they joined `f5-control-plane`.
  - No EPSS change crossed 10% or 50%.
- **Exploitation search (last 48 hours):** nothing new in watchlist components beyond Vite. The 27
  active candidates had no KEV listing, named exploitation or public exploit code.
  vBulletin2Shell is still a single product. Cacti's GHSA-5X85-G4VC-GQ53 and
  APEREO-CAS-2026-09-08 still have no CVE (Apereo's CVE-2026-59099 is a different, July flaw).
- **Not read:**
  - GitHub's advisory pages: the fetch tool refused them, so Cacti's advisory couldn't be checked
    for a CVE.
  - Broadcom, Juniper, glibc (bot check), Cleo and WSO2 (HTTP 403), CODESYS (HTTP 429), exiftool
    and GNU inetutils (timed out), Sophos (timed out).

## 2026-12-12: Ben's calls on the three needs-decision candidates

- **`sap-netweaver` now covers the SAP kernel, including Web Dispatcher**, NetWeaver's
  internet-facing front. Added: OVERPASS (CVE-2026-44756, 10.0, September) beside S4GET, the
  Web Dispatcher half of ICM2SHELL (CVE-2026-89126, 10.0, November) beside its ICM half, and the
  Web Dispatcher EPP flaw (CVE-2026-120161, 9.0, December). Three statements from SAP's patch-day
  pages and CVE record. `cve_products` gains "SAP Web Dispatcher*" and "SAP Extended Passport*",
  so the CVE list check catches the kernel's records.
- **The at-publication rule for vendor engines now also needs no user interaction** (`UI:N`).
  Click-dependent flaws such as the SAP CSRF CVE-2026-89119 stay ordinary candidates. None of
  the flaws already added under the rule needs user interaction.
- **New vendor engine `f5-control-plane`**: BIG-IP and BIG-IQ's management interface (iControl
  REST, the Configuration utility), apart from the data-plane `f5-tmm`. Its KEV history is now
  findable: CVE-2020-5902, CVE-2021-22986, CVE-2022-1388, CVE-2023-46747 and CVE-2023-46748. The
  iControl REST token flaw CVE-2026-120718 waits there as an ordinary candidate. Both F5 entries
  now point the daily watch at MyF5's security advisory list.
- No needs-decision candidates remain.

## 2026-12-11: Daily watch, second run: named SAP flaws, NetScaler's November criticals, a 30-day backfill

A second run of the daily watch (started by hand, alongside the scheduled one below) found that
named SAP flaws had never been considered, through Field Effect's write-up of SAP's November patch
day. It then checked SAP's patch-day pages back to September and ran the CVE list check over 30
days, critical only. Components without a package purl had no advisory check before 11 December.
Thirteen flaws went onto the watchlist, and the rest is in the candidates file. 119 components, 616
tracked CVEs (504 in CISA KEV) and 2 advisory IDs, 1,221 statements; the candidates file has 35
entries (164 CVEs). The top 15 has the same members: NemesIIS stays first (90), and the IIS
path-equivalence flaw rises to third (79) with the new IIS statements.

- **Added to `sap-netweaver` (4 CVEs, none exploited; they score 16 to 32):**
  - ICM2SHELL's AS ABAP half (CVE-2026-76964, the ICM's WebSocket handling) and PROXYGATE
    (CVE-2026-89103, the Gateway's default access list), both named by Onapsis, 10.0, no login (10
    November). Onapsis gave SAP a working ICM2SHELL exploit, which is not public.
  - The AS ABAP SAML2 assertion bypass (CVE-2026-120017, 10.0, no login), by the vendor-engine
    rule.
  - S4GET (CVE-2026-58240, Message Server rogue registration, 9.8, 8 September).
  - `cve_products` now also matches "SAP Gateway".
  - Four statements from SAP's public patch-day pages, by product and kernel or SAP_BASIS version.
    The notes themselves need a login.
- **Added to `netscaler`: CTX697305's nine criticals** (12 November; 9.3 to 9.5, no login), by the
  vendor-engine rule.
  - CVE-2026-120868 affects the default configuration; the other eight need a listed feature.
  - Citrix describes denial of service. No exploitation is reported.
  - Statements for NetScaler ADC and Gateway (fixed in 14.1-73.57 and 13.1-64.39). Scores about
    33.
- **The EPP decision now covers three flaws.**
  - `sap-epp-web-dispatcher` gains CVE-2026-89126, ICM2SHELL's Web Dispatcher half. It waits on
    the same question as the EPP flaws: do the kernel's other products count?
  - The entry also records that CVE-2026-44756 is OVERPASS, a named flaw.
  - Web Dispatcher and EPP names stay out of `cve_products` until Ben decides.
- **Two more need Ben's decision.**
  - SAP's Web Dispatcher and ICM CSRF, CVE-2026-89119 (9.6, AV:N/PR:N but UI:R). It meets the
    letter of the vendor-engine rule, but not the attack the rule was set for.
  - F5 iControl REST, CVE-2026-120718 (9.2 in CVSS 4.0, BIG-IP and BIG-IQ). It matched `f5-tmm`,
    but it is control plane, and the entry holds data-plane flaws only.
- **New `not-exploited` candidates from the backfill:**
  - CTX697305's fourteen highs; its adjacent BGP flaw joins the NetScaler adjacent entry.
  - Seventeen SAP NetWeaver flaws from September to November: criticals that need a login, and
    high-severity denials of service.
  - PHP's six other 19 November criticals.
  - Struts S2-079, S2-086 and S2-088.
  - OpenSSL CVE-2026-120665 (ECH).
  - Zimbra's six 3 December records (open-source server, no exploitation).
  - Erlang/OTP CVE-2026-124286.
  - OpenEMR CVE-2026-126473.
  - CODESYS CVE-2026-127071.
- **Statements:**
  - New:
    - Sitecore's CVE-2026-105519 post: SitecoreAI workaround, base image 1.14.6 fixed, Content
      Hub not affected, XP/XM/XC runtime-dependent.
    - Sitecore's patched XP container images for NemesIIS (10.0.3 to 10.5.0).
    - Optimizely: workaround for CVE-2026-105519 and IIS2Bleed.
  - Updated to 11 December, status unchanged: Sitecore XP, Trend Micro and Optimizely for
    NemesIIS.
- **Not read beyond the run below:** Esri and Delinea's trust portal (HTTP 403), libwebp (HTTP
  503), Broadcom (did not load).
- **Gap:** high-severity records from the last 30 days in components without a package purl, and
  anything older than 30 days outside SAP, have still had no pass.

## 2026-12-11: Daily watch

No new KEV entries since 10 December. A new vendor-engine entry, `fortimail`, goes on for a
FortiMail-family flaw that Fortinet marks as having exploit code. Samba's release and a second
sudo_logsrvd crash are recorded as candidates; SAP's EPP memory corruption waits for Ben. 119
components, 603 tracked CVEs (504 in CISA KEV) and 2 advisory IDs, 1,207 statements; the
candidates file has 24 entries (109 CVEs). The top 15 is unchanged; NemesIIS stays first (90).

- **New component `fortimail`** (FortiMail, FortiVoice, FortiRecorder and FortiNDR, one codebase,
  under Ben's rule of 10 December that product lines on one codebase count as a vendor engine).
  - CVE-2026-142384 (FG-IR-26-281, 10 December, 7.7, no login): an out-of-bounds write in the web
    interface can run code. Fortinet's score marks exploit code (E:P), which counts under the
    rule of 11 December. Not exploited. Scores 38.
  - Its two KEV flaws, so they can be found by CVE: CVE-2026-104286 (FortiMail path traversal, in
    KEV since 1 October 2026) and CVE-2025-32756 (the 2025 hash-cookie stack overflow across the
    family, exploited on FortiVoice). They score 51 and 52.
  - Seven statements: FG-IR-26-281 per product, and KEV rows for FortiMail, FortiVoice and FortiNDR.
- **New candidates.**
  - `samba-december-2026` (`not-exploited`): CVE-2026-110538 (AD domain takeover by a low-privileged
    user, 8.8), CVE-2026-120972 (NTLM or Kerberos relay into SMB reauthentication, 8.3) and
    CVE-2026-126983 (AES-GMAC nonce reuse on multichannel, 7.4). CISA's assessment marks a proof of
    concept for the last, but no public code was found. CVE-2026-120378 is medium and not recorded.
  - sudo CVE-2026-150135 (another unauthenticated sudo_logsrvd crash, 8.7) joins the existing
    sudo_logsrvd entry.
  - `sap-epp-web-dispatcher` (`needs-decision`): CVE-2026-120161 (8 December, 9.0, no login, SAP
    Web Dispatcher, HANA, XS Advanced, Content Server) and its September twin CVE-2026-44756 (10.0,
    NetWeaver kernel). Whether the kernel's EPP library and the products built on it fall under
    `sap-netweaver` is Ben's call; if so, the 9.0 flaw qualifies at publication and `cve_products`
    needs SAP's other product names (it missed both records).
- **Statements.**
  - Citrix CTX697427 (10 December, NemesIIS): Virtual Apps and Desktops (Delivery Controller,
    Director, Web Studio), StoreFront, Session Recording, Session Remote Start and Cloud Connector
    rely on the host's .NET Framework (patch and restart); fourteen products not affected.
  - Microsoft added Visual Studio 2017 to 2026 to CVE-2026-105519 (IIS bypass) on 11 December, fixed
    in 15.9.87, 16.11.65, 17.14.47, 18.11.6 and 18.13.1.
  - Trend Micro KA-0025508 now covers CVE-2026-105519 too: under investigation.
  - PAN-OS CVE-2026-0342: some older hotfix builds are still due on 16 December (date moved to 11
    December).
- **Fixed:** the VMware components' `upstream` (vCenter, ESX, Workspace ONE) now opens Broadcom's
  VMware Cloud Foundation advisory list; without `?segment=VC` the page shows mainframe advisories.
- **Advisory check (9 to 11 December):** OSV had nothing new. The CVE list gave four lines (sudo
  and three Samba flaws), all recorded above.
- **Security pages:** Fortinet's FG-IR-26-281 led to `fortimail`. Cisco gave advance notice of ASA
  and FTD advisories on 16 December. Check Point added an IPS protection for CODESYS PLC2Shell
  (CVE-2026-127148, already tracked). Nothing new on the others that could be read.
- **Change log, 10 to 12 December:**
  - Metasploit module published for vCenter CVE-2026-123890; Exploit-DB entry for PHP2Shell
    CVE-2026-109619.
  - BIG-IP APM CVE-2026-145717 moved into the high EPSS band (12.5%); FortiManager CVE-2026-147577
    and PAN-OS CVE-2026-0342 into medium.
  - The 12 December EPSS file moved several older flaws just below 50% (critical to high), among
    them sudo CVE-2025-32463, Zimbra CVE-2025-68645 and vCenter CVE-2024-38812.
- **Exploitation search (last 48 hours):** nothing new in watchlist components beyond the KEV
  additions of 9 and 10 December. vBulletin2Shell (CVE-2026-137330) is a commercial single product
  with a public proof of concept and no reported exploitation.
- **Candidates rechecked:** the 15 active entries had no exploitation, KEV listing or public
  exploit code. Cacti's GHSA-5X85-G4VC-GQ53 and APEREO-CAS-2026-09-08 still have no CVE.
- **Not read:** the GitHub advisory pages (the fetch tool returned only copies from October and
  November), CODESYS (HTTP 429), Cleo and WSO2 (HTTP 403), GNU inetutils (timed out), Juniper (too
  many redirects), Sophos's NemesIIS advisory (HTTP 502), watchTowr's Cacti FAQ (empty when
  rendered). `f5-tmm`'s `upstream` (K44525501) is an article about the data plane, not an advisory
  list.

## 2026-12-11: Candidates worked through with Ben: four rules, twelve flaws onto the watchlist

Ben went through the candidates file and set four rules, now in CONTRIBUTING.md ("What belongs on
the watchlist", "Candidates"). 118 components, 600 tracked CVEs and 2 advisory IDs, 1,179
statements; the candidates file has 22 entries (103 CVEs).

- **Flaws with no CVE are tracked under their advisory ID.**
  - An incident can list a GitHub advisory ID or a vendor's own ID. Its `advisories:` entry gives
    the link, date, CVSS and title that a CVE record would.
  - The build, the statement parser and the site handle these IDs. The site's card links the
    advisory and says EPSS, KEV and CISA cover CVEs only. The EPSS, KEV and enrichment fetchers
    skip them.
  - When a CVE is assigned, it replaces the ID.
- **Exploit code counts when the vendor confirms it or a company sells it,** not only when it is
  public. This covers shared components and vendor engines; open-source servers still need
  exploitation.
- **Critical (9.0+) no-login network flaws in vendor engines go on at publication.**
- **Candidates age out of daily searches after 30 quiet days.** KEV and the advisory check still
  bring them back. `python -m xenolith candidates` lists the active ones.
- **Added.**
  - `cacti`: 4HTTP2ROOT / 4HTTP2SHELL, under GHSA-5X85-G4VC-GQ53 (8.8). watchTowr captured
    exploitation on its decoy network from 27 November, which Ben counted. The fix is due in
    1.2.32; turn guest access off. It enters the Threats tab at 7th (76).
  - New component `apereo-cas`: the theme header expression injection, under
    APEREO-CAS-2026-09-08 (Apereo's disclosure has no ID or CVSS). CrowdStrike reports three
    compromises. Fixed in 7.3.8.3. Scores 69.
  - `netscaler`: CVE-2026-141111 to 141113 (9.3, no login, CTX697390), by the vendor-engine rule.
  - `fortimanager`, all four December flaws:
    - CVE-2026-149137: path traversal to code execution, 9.8;
    - CVE-2026-126260: OFTP SSRF, 9.0;
    - CVE-2026-149134 and -149135: denials of service. Fortinet marks exploit code for three of
      the four.
  - `fortios`: CVE-2026-149133 (IKE-over-TLS memory leak, Fortinet marks exploit code).
  - `iis`: HTTP.sys CVE-2026-47291 (9.8, Core Security's commercial exploit module).
  - `apache-httpd`: CVE-2026-137827 (mod_http2 with host lookups, 9.8). Ben counted Red Hat's
    statement that the reporter ran code in a lab.
  - Twenty-two statements from CTX697390, FG-IR-26-295, -274, -292, -293 and -291, Microsoft,
    the Cacti and Apereo advisories, and the watchTowr and CrowdStrike reports.
  - Tests updated: httpd 2.4.71 is now flagged and 2.4.72 is clean, and the shipped candidates
    file no longer needs a waiting-for-cve entry.
- **Candidates changed.**
  - Cacti, Apereo CAS and the FortiOS leak entries are deleted.
  - NetScaler keeps seven high flaws, FortiManager one (CVE-2026-149136), IIS one
    (CVE-2026-119961) and Apache 2.4.72 three.
  - Every not-exploited entry is still active; none is 30 days old.
- **Fixed on the way:** the first EPSS refresh in this change dropped the 90-day highs table
  partway; a rerun restored it before anything was committed.

## 2026-12-11: `advisories` reads the CVE list for components OSV doesn't cover

Ben asked for both fixes to the gap that hid Apache httpd's flaws: the check now reads the CVE list
by vendor and product, and the daily watch reads these projects' own security pages each run.

- **CVE list check.** `python -m xenolith advisories` still asks OSV about the 49 components with
  a package-ecosystem purl. For the 68 without one (Apache httpd, OpenSSL, nginx, the vendor engines
  and the rest), it now reads every CVE record published in the window from cvelistV5. Past days
  come from the project's end-of-day archives, and today (or a day whose archive isn't out yet)
  from its delta log. It lists records that name a component, are rated high or critical, and
  have a network attack vector.
  - Severity is the CNA's CVSS, or CISA's when the CNA gives none, newest CVSS version first.
    Records with no score fall back to the CNA's own rating words and are marked unscored.
  - Records with a local, adjacent or physical vector are counted, not listed (`--any-vector`
    lists them). `--no-cvelist` skips this part.
  - A 3-day run takes under a minute (about 4,700 records). Code in `xenolith/cve_watch.py`, with
    tests.
- **Security pages.** New `security_page` field (46 components whose `upstream` is a home page) and
  `python -m xenolith security-pages`, which lists the 59 advisory pages the daily watch now reads
  for the 68 components, with shared pages (Cisco's RSS, Microsoft's CVRF updates, Fortinet's RSS,
  Broadcom) listed once. GitHub's advisory pages refuse the workspace's shell; the daily watch reads
  those through its web-fetch tool.
- **New component fields.**
  - `cve_products` gives each of the 68 components the vendor and product names its CNAs use.
    Entries can also match the package name (Red Hat's records list RHEL), a CPE (CISA adds these
    to MITRE's "n/a" records), or title words (Microsoft's records list Windows builds, so IIS
    matches "HTTP.sys" and "Internet Information Services").
  - `cve_watch: false` takes Chromium, WebKit and Gecko out. CISA scores nearly every browser bug
    9.6: one release gave about 100 lines in three days. Their exploited flaws arrive through KEV.
  - CONTRIBUTING.md documents both fields.
- **First run (8 to 10 December): 84 records, all recorded as `not-exploited` candidates.** No
  named source reports exploitation or a public proof of concept for any of them.
  - FortiManager and FortiAnalyzer: five flaws, including a 9.8 path traversal with no login.
    Fortinet's score marks it as having a proof of concept, but none is public.
  - Seven IIS and HTTP.sys flaws from Patch Tuesday, among them three IIS code execution flaws
    at 8.1. Microsoft rates all seven not exploited and not disclosed.
  - dnsmasq CVE-2026-149676 (DNSSEC cache poisoning to code execution, 9.2).
  - Five Erlang/OTP flaws, including a 9.1 certificate name-constraints bypass.
  - sudo_logsrvd denial of service, FortiOS 8.0 memory leak, seven SAP NetWeaver flaws and two
    GitLab authorization flaws.
  - OpenEMR 8.6.0's 52 fixes. The December reports of OpenEMR exploitation name only the eight
    CVEs already tracked.

## 2026-12-11: Apache HTTP Server flaws the daily watch missed

Ben asked about CVE-2026-137827. It had never been considered: `apache-httpd` has a generic purl,
so `advisories` doesn't query its flaws, and none is in KEV. Checking Apache's own page turned up
two months of misses. 116 components, 590 tracked CVEs, 1,137 statements.

- **Added: CVE-2026-119618 under `apache-httpd`** (mod_http2 assign_headers heap corruption, 8.1,
  no login, fixed in 2.4.71 on 11 November). A public proof of concept on GitHub shows the heap
  corruption and crashes. No exploitation is reported, so it scores 40 (medium), and no stored
  inventory lists an affected build yet. Range 2.4.55 to 2.4.70 from the record. The
  watchlist-additions test expected 2.4.60 to be clean and now expects it flagged, with 2.4.71
  clean.
- **New candidate (`not-exploited`): Apache 2.4.72** (9 December). CVE-2026-137827 (mod_http2
  heap corruption where the server does reverse DNS lookups, 9.8), CVE-2026-130807 (mod_ssl
  use-after-free on HTTP/2, 9.8), and two HTTP/2 crashes (CVE-2026-138782, CVE-2026-141404, 7.5).
  None has a proof of concept, a name or reported exploitation. Red Hat says CVE-2026-137827's
  reporter ran code only in a lab with ASLR off.
- **Gap:** watchlist components with generic purls (Apache httpd, OpenSSL, nginx and the vendor
  engines) get no advisory check unless a flaw reaches KEV or the news.

## 2026-12-10: FortiManager and FortiAnalyzer join the watchlist (Ben's decision)

Ben decided that product lines built on one codebase count as a vendor engine, even when CISA KEV
files them under one product name. The rule is now in CONTRIBUTING.md ("What belongs on the
watchlist"). 116 components, 589 tracked CVEs (502 in CISA KEV), 1,137 statements.

- **New component `fortimanager`** (FortiManager, FortiAnalyzer and their cloud editions; no
  notices names, no ranges). The FortiCloud SSO login flaws stay under `fortios`. It holds:
  - CVE-2026-147577 (administrative GUI authentication bypass, 9.6, no login, FG-IR-26-290). It
    was a needs-decision candidate this evening, and that entry is deleted. **Fourth on the
    Threats tab (77).**
  - FortiJump, CVE-2024-47575 (fgfmd missing authentication, 9.8, in KEV since October 2024).
- **Statements (9).**
  - CVE-2026-147577: FortiManager fixed and exploited (Fortinet's indicators come from it);
    FortiManager Cloud, FortiAnalyzer and FortiAnalyzer Cloud fixed.
  - FortiJump: FortiManager fixed and exploited; FortiManager Cloud fixed. Older FortiAnalyzer
    models with the FortiManager feature on are affected, since the advisory names no FortiAnalyzer
    fix.
  - Two KEV rows: FortiManager for both CVEs, and FortiAnalyzer for CVE-2026-147577, because KEV
    names both products.
- **Top 15:** the FortiManager flaw enters fourth. The vCenter vmdir flaw (VMSA-2026-0011, 71)
  leaves.

## 2026-12-10: Daily watch (evening)

CISA added four flaws to KEV on 10 December. Two are in watchlist components and go in: an IIS
flaw Microsoft fixed out of band, and a PAN-OS SAML flaw. FortiManager and FortiAnalyzer wait for
Ben's decision. Citrix's new NetScaler bulletin is recorded as candidates. 115 components, 587
tracked CVEs (500 in CISA KEV), 1,128 statements. NemesIIS stays first (89).

- **Added: CVE-2026-105519 under `iis`** (path-equivalence access bypass, 8.1, no login). Apps
  using ASP.NET Forms authentication with configuration-based access rules can be reached past
  those rules, up to code execution. Microsoft shipped an out-of-band update on 10 December, says
  it is being exploited, and advises rotating ASP.NET machine keys on servers that may have been
  reached. In KEV with forensic triage (due 13 December). Unranged like the rest of `iis`. It enters
  the Threats tab at twelfth (72). Statement: Microsoft IIS fixed, exploited. watchTowr's FAQ
  (10 December) still says no exploitation is reported; Microsoft's own statement and KEV meet the
  bar.
- **Added: CVE-2026-0342 under `pan-os`** (SAML signature check, 8.3, no login): denial of service
  or requests to internal services, where a SAML profile is in use. Palo Alto Networks reports
  exploit attempts. Statements: PAN-OS fixed and attempted (exploited through the KEV row),
  Panorama fixed, Prisma Access fixed (mitigated by default signatures), Cloud NGFW not affected.
  Scores 70, below the top 15.
- **New candidate, needs Ben's decision: FortiManager and FortiAnalyzer** (CVE-2026-147577,
  FG-IR-26-290, 9.6, no login, exploited on FortiManager, in KEV). Not FortiOS code, so not
  `fortios`. Whether the two product lines count as one vendor engine is a judgement call: KEV
  names them as one product, and FortiJump (CVE-2024-47575) was never added. Listed with both CVEs.
- **New candidates: NetScaler bulletin CTX697390** (10 December). Ten network flaws in ADC and
  Gateway wait as `not-exploited`: three critical memory bugs that may lead to code execution
  (CVE-2026-141111 to 141113), six high denial-of-service flaws and a management-plane privilege
  escalation. Citrix and CISA report no exploitation, and there is no public proof of concept yet.
  The SVM bypass (141110) and the routing-daemon bugs (141114) are adjacent-network in their
  records and go to `out-of-scope`. NetScaler Console's two (141122, 141123) are adjacent and in a
  separate product, so they are not recorded.
- **Left out:** JetBrains TeamCity CVE-2026-136858 (single product, now in KEV).
- **Statements.** Splunk SVD-2026-1102 (10 December): AppDynamics On-Premises Events Service fix
  corrected from 26.7.4 to 26.7.2.
- **OSV advisories (3 days):** nothing new in watchlist packages.
- **Change log, 9 to 11 December:**
  - NemesIIS moved into the critical EPSS band (99.1%) and onto the EU exploited list.
  - IIS2Bleed (CVE-2026-145705) moved into the high EPSS band (10.9%). CISA's assessment says no
    known exploitation, automatable, partial control.
  - BIG-IP APM CVE-2026-145717 went onto the EU exploited list.
  - CISA assessed GeoServer chain steps 4 and 5: no known exploitation, total control.
  - Ageing band moves: vCenter CVE-2026-123890 and Check Point CVE-2026-16232 from critical to
    high (74), nginx CVE-2026-123633 from high to medium (54).
- **Top 15:** the IIS flaw enters twelfth. The rsync daemon overflow (71) leaves.
- **Exploitation search (last 48 hours):** in watchlist components, only the KEV additions above.
  The rubygems.org upload flaw (GHSA-7h7w-m82c-x2xg) is in the hosted registry, not a shipped
  component. Ruby2Shell, GeoServer's candidates, HTTP.sys CVE-2026-47291 and IIS
  CVE-2026-119961: no exploitation reported.
- **Candidates rechecked:** Cacti 4HTTP2SHELL and Apereo CAS still have no CVE. The librsvg record
  still rates CVE-2026-96889 local.
- **No change:** Fortinet FG-IR-26-278 (8 December), Cisco's Java4Shell advisory (final, 2
  December) and AsyncOS advisory (1.0), F5 K000163963 (9 December), Citrix CTX697367 (9 December),
  Trend Micro KA-0025110 (as of 20 November) and KA-0025508 (as of 9 December), Palo Alto Networks'
  Java4Shell page (1 December), MSRC for NemesIIS and IIS2Bleed, DigiCert (20 November), Hitachi
  Vantara (3 December).
- **Not read:** Sophos (no reply), Esri (HTTP 403), Arista (HTTP 406), Broadcom's VMSA-2026-0011
  page (did not load). drupal.org, Delinea's and Sitecore's trust portals were not retried.

## 2026-12-11: AD FS and Windows Admin Center checked for NemesIIS

- **AD FS 2.0 (and AD FS in Windows Server 2012) added** to both host lists: its sign-in pages
  are an ASP.NET application in IIS (/adfs/ls). From Windows Server 2012 R2, AD FS is built on
  HTTP.sys with no IIS and no ASP.NET pages (web themes and onload.js instead), so it isn't listed.
- **Windows Admin Center not listed.** Up to 2311 its gateway is a Katana (OWIN) self-hosted
  service on .NET Framework, which doesn't run on System.Web; from 2410 it is ASP.NET Core on
  Kestrel and .NET 8, outside NemesIIS's scope.
- Neither product has a Microsoft statement on NemesIIS yet. Host lists: IIS 57, ASP.NET 55.

## 2026-12-11: Products that serve ASP.NET without IIS, linked from NemesIIS

Ben's point: NemesIIS needs an ASP.NET (System.Web) app on .NET Framework that takes requests,
not IIS. Microsoft's advisory says the same (any application using the ASP.NET runtime compilation
pipeline). The IIS list stays; a second host list covers ASP.NET itself.

- **New host component `aspnet-framework`** (ASP.NET on .NET Framework, System.Web), with no
  incidents: NemesIIS stays under `dotnet-framework` and now has `hosts: [iis, aspnet-framework]`.
  The CVE card shows "Serves ASP.NET" beside "Runs on IIS"; both open a "Runs on it" filter.
- **54 products** serve ASP.NET:
  - 32 from the IIS vendor inventory, where the docs require ASP.NET, the installer turns it on,
    or the product is an ASP.NET application.
  - 10 from vendors' own notices that list System.Web-only packages (ASP.NET MVC 5, Web Pages,
    the Web API web host, the OWIN and SignalR System.Web hosts): CyberArk PAS (PVWA), NetApp
    SnapCenter and its vSphere plug-in, Palo Alto Networks Traps ESM, and Veeam Backup &
    Replication, ONE, Recovery Orchestrator, Service Provider Console and Backup for Microsoft 365.
    New notices pick these packages up on their own.
  - 12 from vendor docs, including the ones that host ASP.NET without IIS: SQL Server Reporting
    Services and Power BI Report Server (their own service on HTTP.sys), ConnectWise ScreenConnect
    (its own Web Server service), Lansweeper Classic (IIS Express by default), IIS Express,
    UltiDev Web Server Pro and Abyss Web Server; plus Microsoft's .NET Framework ASP.NET container
    images, which need rebuilding rather than Windows Update (also added to the IIS list, 56).
- ASP.NET Core, OWIN and Web API self-hosting, and WCF self-hosting don't run on System.Web and
  are not matched. Mono's own System.Web isn't covered by Microsoft's fix and isn't listed.
- No change to statement counts, VEX or the NemesIIS threat score (89).

## 2026-12-11: Products that run on IIS, linked from NemesIIS

Ben asked for every product that runs on IIS to be listed for NemesIIS, not only those known to
use ASP.NET.

- **New source: the IIS vendor inventory** (malwarejake/nemesiis-vendor-watchlist, CC0-1.0),
  cloned and ingested with the other trackers on each refresh. 50 of its 57 products rest on vendor
  install or requirements docs and are recorded against the `iis` component as "Uses host runtime",
  with no CVE: the product runs on the customer's IIS. The note says why IIS is needed, whether the
  docs require ASP.NET on .NET Framework, and the catalog's NemesIIS priority. The 7 resting only
  on forum, partner or third-party reports are left out.
- **5 more from vendor docs** (community rows): Microsoft Remote Desktop Web Access, CyberArk
  Trust Protection Foundation, Veritas Enterprise Vault, Optimizely CMS 11 and earlier, and
  Netwrix Password Manager. 55 products in all.
- **NemesIIS links to them.** `hosts: [iis]` on the incident adds a "Runs on IIS" row to the CVE
  card and a line under the incident on the .NET Framework page, both opening the IIS list. They
  are not counted as statements on the CVE and don't change its threat score (89). The note adds:
  any product that serves ASP.NET pages from .NET Framework is reachable through its server, so
  patch the server.
- **Identity.** Inventory spellings join existing pages (Exchange Server, Configuration Manager,
  TeamCity, Sitecore Experience Platform, Telerik Report Server and others); "Progress Software"
  is now the same supplier as "Progress"; Citrix "StoreFront Server" is StoreFront.

## 2026-12-11: Product pages list their CVEs; former names find products

- **Product pages list the CVEs behind their counts.** The two figures ("CVEs naming this product",
  "in CISA KEV") are now buttons that jump to the list, KEV entries first with the date CISA added
  them. A CVE on the watchlist opens its census card; any other opens its CVE record. The
  registry (`data/spine/products.ndjson`) keeps each product's CVE IDs and KEV dates, entries
  merged under one product are united (exact counts instead of the larger one), and the build
  writes them to `docs/data/product_cves/<shard>.json` (256 files, same hash as the inventory
  index). Lists appear after the next full registry rebuild; until then a page links to a CVE
  list search.
- **Former and other names find products.** A product's aliases in `catalog/identity.yaml` and
  the spellings merged into it are search terms; a card found that way says "Also known as".
  BeyondTrust: Bomgar Remote Support and Bomgar Privileged Remote Access are now aliases of
  Remote Support and Privileged Remote Access, and the three ways CISA KEV and CVE records name
  the RS and PRA pair are one product.

## 2026-12-10: Distribution packages skip the range check; vendor SBOMs from GitHub

From a GitHub code search for CycloneDX files (2,935 evaluated; most are open-source projects,
libraries and tool fixtures, outside the census).

- **Range checks are distribution-aware per component.** A Linux distribution's packages get fixes
  backported without a version change, so they are no longer range-checked: SBOM entries whose
  purl type is `deb`, `apk` or `rpm` (or whose Syft or Trivy package type says so), and versions
  only a package manager writes (`+debNuN`, `ubuntuN`, `.elN`, Alpine `-rN`, epochs, `+really`).
  A statement checks only the component's upstream-versioned copies and its notes name the copies
  left out; when every copy is a distribution package it is marked as such. Scans of images built
  from a package database still treat binary detections as the distribution's builds. On existing
  data, 19 flags on Red Hat and NetApp rows went (NetApp's xz `5.6.1+really5.4.5` among them):
  1,325 to 1,310 before the new sources.
- **New discovery type `github_tree`** reads a vendor repository's file tree (GitHub's API, with
  the workflow token) and picks SBOM files by path. Rules for **NI SystemLink Enterprise** (the
  Helm chart SBOMs published with each monthly release, three charts), **Greenbone** OPENVAS
  Security Intelligence, Enterprise Container and Lookout (production merged SBOMs), **OpenVox**
  Agent, Server, OpenVoxDB and OpenBolt, and **MongoDB** Atlas Kubernetes Operator.
- **Hand-listed SBOMs**: LDAP Account Manager 9.8, Elastisys Compliant Kubernetes Apps and
  Kubespray, ADLINK SEMA (Linux) and SEMA BMC, three Soteria OpenRMF Professional images, and the
  base image of NVIDIA Dynamo's containers.
- 27 new inventories, 227 new statements; 112 are distribution packages and skip the check, 13
  list a vulnerable upstream version (NI's bundled OpenJDK builds, Brotli 1.2.0 and Django in
  Greenbone's releases).
- `python -m xenolith provenance` no longer reads the scanner corpus, which moved to
  benheise/xenolith-scanner.
- Known gap: LDAP Account Manager's PHPMailer (`phpmailer:phpmailer`) and `name-<version>.jar`
  names aren't matched yet; matching CycloneDX components by purl would fix both.

## 2026-12-10: More NemesIIS vendor statements

Checked against malwarejake/nemesiis-vendor-watchlist, a catalog of 56 products that run on IIS.
Its sources are install and system-requirements pages, not vendor statements on the CVE, so none
of its entries was imported; its vendors were searched for statements of their own instead.
16 new statements for CVE-2026-142748 (1,123 in all):

- **Microsoft Exchange Server Subscription Edition**, runtime dependent: the Exchange team says the
  December .NET update belongs on every Exchange server. Exchange was left out on 10 December
  because only CERT-EU had said so; Microsoft now says it.
- **Delinea** (12 products): Secret Server, Privilege Manager and Hyper-Scalable Privileged Access
  Service on-premises need the host patched; Fastpath Assure and Cloud Suite are still being
  patched by Delinea; seven hosted offerings and Server Suite need no customer action.
- **Hyland**: Alfresco products not affected. **Optimizely**: hosted infrastructure mitigated
  with a WAF rule. **Sophos**: all products under investigation.
- Still without a statement: SharePoint (Microsoft's December KB could not be opened), and the
  other vendors in the IIS catalog (Citrix, Veeam, Ivanti, Progress, SolarWinds, ConnectWise,
  Kaseya and the rest); the daily watch keeps checking.

## 2026-12-10: NemesIIS vendor statements, and IIS and HTTP.sys on the watchlist

Ben asked for the products NemesIIS reaches and for the IIS flaws around it. 115 components, 585
tracked CVEs (498 in CISA KEV), 1,107 statements. NemesIIS moves to second on the Threats tab
(81), since products now carry it.

- **NemesIIS statements (16).** Microsoft's advisory says any application using the ASP.NET runtime
  compilation pipeline can be affected, third-party ones included, and .NET 5 and later and .NET
  Core are not. The UK's NCSC reports active exploitation.
  - Esri: ArcGIS Online, ArcGIS Pro, AllSource, Drone2Map, Reality Studio, the .NET Extension
    Support and the Java Web Adaptor are not affected. The IIS Web Adaptor runs on ASP.NET Core,
    but its IIS host needs Microsoft's update.
  - Sitecore: SitecoreAI is being patched by Sitecore, and base image 1.14.4 carries the fix.
    XP, XM and XC rely on the customer's .NET Framework (runtime-dependent).
  - Trend Micro: all products are under investigation.
  - Not recorded: Bitdefender and UKG published nothing per product. Microsoft names no products
    beyond the framework; CERT-EU's line that Exchange and SharePoint are covered by the .NET
    update isn't a vendor statement, so it isn't recorded.
- **New component `iis`** (IIS and the HTTP.sys driver), added on Ben's request because so much runs
  on IIS. Unranged, like `dotnet-framework`, since fixes are Windows builds. It holds:
  - IIS2Bleed (CVE-2026-145705, HTTP.sys memory leak over HTTP/2 and HTTP/3 range requests,
    fixed 8 December with NemesIIS);
  - CVE-2022-21907 (wormable HTTP.sys RCE, public proofs of concept);
  - the KEV flaws CVE-2021-31166, CVE-2015-1635 (MS15-034) and CVE-2017-7269 (IIS 6.0 WebDAV).
- **Candidates.** HTTP.sys CVE-2026-47291 (a write-up and a commercial module, no public code) and
  IIS CVE-2026-119961 (race condition, no proof of concept) wait as `not-exploited`.

## 2026-12-10: Ben's watchlist decisions, KEV from CISA's own feed, wider advisory checks

Ben settled the candidates that waited on him. Ten components join the watchlist, three
components gain flaws, and four rules are written into CONTRIBUTING.md ("What belongs on the
watchlist"). 114 components, 580 tracked CVEs (495 in CISA KEV), 1,091 statements.

- **New rules.**
  - Open-source servers that one company develops and sells count when organisations self-host the
    open-source code.
  - For open-source servers, a compromise captured on a real instance meets the exploitation bar,
    decoys included; probing alone doesn't.
  - OT runtimes that device makers embed count as shared without stored inventories.
  - Framework bugs that depend on an ordinary application feature belong, with the condition in
    the note; denial of service belongs like any other high-severity network flaw; a reported
    chain is tracked whole (its critical and high steps).
- **New components.**
  - **`dotnet-framework`**: NemesIIS (CVE-2026-142748, in KEV since 9 December, now sixth on the
    Threats tab at 75) and four earlier KEV flaws. All unranged, because inventories list "4.8",
    not the build that carries a fix.
  - **Six vendor-led open-source servers**, each with its CISA KEV flaws: `gitlab` (5), `zimbra`
    (19; 17 unranged, since their records say "n/a" and the 8.8.15 and 9.0 fixes are patch
    levels), `magento` (6; the three 2026 flaws unranged because Adobe's dated security packages
    don't compare as versions), `langflow` (6), `litellm` (4) and `zammad` (2).
  - **`openemr`**: the eight CVEs VulnCheck saw exploited against its decoy instances, with web
    shells planted, from 9 to 27 November (eleventh, 73).
  - **`codesys-control`**: PLC2Shell (CVE-2026-127148).
  - **`django`**: Django4shell and the range/in lookup SQL injection, with their conditions in the
    note.
- **More flaws in tracked components.**
  - GeoServer's chain steps 4 and 5 (CVE-2026-129245 remember-me forgery, CVE-2026-129242 JDBC
    deserialization) join the WFS chain incident.
  - React Server Components gains its six denial-of-service flaws (CVE-2025-55184 to
    CVE-2026-44907).
- **Candidates.** Eleven entries are deleted now that their flaws are on the watchlist.
  - Apereo CAS theme SpEL is approved but has no CVE, so it waits as `waiting-for-cve`.
  - ProFTPD CVE-2015-3306 (backported fixes) and AjaxPro CVE-2021-23758 (in no inventory) are left
    out as `out-of-scope`.
  - GeoServer's jsonArrayContains (probing only) stays out as `not-exploited`.
  - GeoServer step 1 (CVE-2026-129244, moderate) stays out of scope.
  - The two GeoServer administrator flaws (CVE-2026-120704, CVE-2024-35233) and the WPS inline VRT
    SSRF (CVE-2026-120706, newly found) wait as `not-exploited`.
- **KEV from CISA's own feed.** `kev` and `enrich` now read cisa.gov and the cisagov/kev-data
  mirror and keep the larger catalog; a blocked or short response falls back to the other. The
  mirror trailed CISA by six entries this morning.
- **Advisory checks across a project's packages.** `advisories` also asks OSV about a component's
  new `osv_packages` list and about sibling packages its own advisories name (same Maven group or
  below, same npm scope). It now checks 96 packages instead of 45. GeoServer, Magento, Langflow and
  React Server Components list their other packages; the first run found GeoServer
  CVE-2026-120706, filed under gs-wps-core.
- **Top 15:** NemesIIS (75) and the OpenEMR decoy flaws (73) enter; Ruby's regexp flaw and Struts
  S2-066/067 (both 68) leave.

## 2026-12-10: Daily watch

CISA added six flaws to KEV on 9 December. Two are in watchlist vendor engines and go in, and
NemesIIS, a candidate waiting on Ben, is now one of them. Five new GeoServer advisories are recorded
as candidates. 104 components, 514 tracked CVEs, 1,090 statements. PHP2Shell stays first (83); the
BIG-IP APM flaw enters second (77).

- **Added: CVE-2026-145717 under `f5-tmm`** (BIG-IP APM VDI code injection, 9.8, no login): with a
  VDI profile configured, a request makes TMM run the attacker's code. F5's K000163963 (9 December)
  says it has been exploited and gives indicators of compromise; Mandiant reported it. Fixed only in
  engineering hotfixes. Statements: BIG-IP APM fixed and exploited; the other BIG-IP modules,
  BIG-IP Next for Kubernetes and CNF not affected.
- **Added: CVE-2026-131530 under `cisco-asyncos`** (Anti-Spam engine email-header code injection):
  a crafted email runs commands as root on Secure Email Gateway, no login. The record scores it 6.5;
  Cisco rates it critical because it chains several medium weaknesses. Cisco says it was exploited
  in December. Fixed by Anti-Spam engine 3.13.3-118, which installs itself unless automatic updates
  are off. Statements: Secure Email Gateway fixed and exploited, Secure Email Cloud Gateway fixed by
  Cisco, Secure Email and Web Manager and Secure Web Appliance not affected.
- **KEV:** CISA's catalog has 1,821 entries, but the GitHub mirror (cisagov/kev-data), which the
  coverage check and the refresh workflow read, still had 1,815 at this run. The scores here came
  from CISA's own CSV; the KEV flag on the two new CVEs may only show once the mirror catches up.
  The other four 9 December additions stay out: WhatsApp and F5 AI Guardrails (single products), a
  Linux kernel bug, and .NET Framework (NemesIIS, below).
- **Candidate updated (needs-decision, now pressing).** `dotnet-framework-nemesiis`: watchTowr
  captured exploitation of CVE-2026-142748 on 9 December, CISA listed it in KEV the same day (due
  12 December), and VulnCheck published a proof of concept on 8 December. The open question is
  unchanged: whether a version check means anything for a runtime Windows ships and patches.
- **New candidates (GeoServer, published 8 December).** `advisories` listed CVE-2026-129245, step 4
  of the unauthenticated chain whose steps 2 and 3 are in KEV (a forged remember-me cookie, since
  the signing key ships as "geoserver"). Querying OSV for GeoServer's other Maven modules found three
  more that the command doesn't see: CVE-2026-129242 (step 5), CVE-2026-120704 and CVE-2024-35233
  (both need an administrator). All four are critical or high and network-reachable, and a public
  proof of concept runs the whole chain. But GeoServer is an open-source server, where each flaw
  needs exploitation reported by a named source, and none names these, so they wait as
  `not-exploited`. Step 1, CVE-2026-129244, is moderate and goes to `out-of-scope`, although The
  Hacker News quotes watchTowr seeing it used.
- **Statements.** Citrix CTX697367 (updated 9 December): UniconOS Management (Scout) goes from
  affected to not affected.
- **Change log, 8 to 10 December:** only score-band moves from ageing: Axis CVE-2026-90436 from
  critical to high (74); BIG-IP APM CVE-2026-94127 and phpAfterShell CVE-2026-126714 from high to
  medium (54). No tracked CVE newly in KEV, no CISA assessment change, no new exploit entry and no
  EPSS band crossing since the last run.
- **Top 15:** the BIG-IP APM VDI flaw (77, second) and the AsyncOS Anti-Spam flaw (75, sixth)
  enter; Check Point CVE-2026-123039 and Chromium CVE-2026-125350 (both 66) leave.
- **Exploitation search (last 48 hours):** in watchlist components, only the two KEV additions.
  vBulletin2Shell (CVE-2026-137330, public proof of concept, only on VulnCheck's own KEV list) is a
  single commercial product and stays out. Skipped as secondary-only: SecurityOnline's headline
  calling CVE-2026-129245 "actively exploited" (its own table says not exploited).
- **Candidates rechecked:** Cacti 4HTTP2SHELL still has no CVE (its advisory isn't on OSV); the
  librsvg record still rates CVE-2026-96889 local; no exploitation of the Ruby regexp trio.
- **No change:** Fortinet FG-IR-26-278 (8 December), Cisco's Java4Shell advisory (final, 2
  December), Splunk SVD-2026-1102 (30 November), Trend Micro KA-0025110 (as of 20 November),
  DigiCert (20 November), Hitachi Vantara (3 December), Atlassian (26 November) and VMSA-2026-0011
  (initial advisory only).
- **Not read:** drupal.org (bot challenge), Arista (HTTP 406) and Sophos (no reply).
- **Gap:** `advisories` asks OSV only about each component's own purl package (`gs-main` for
  GeoServer), so flaws filed under other modules of the same project are missed; three of today's
  five GeoServer advisories were.

## 2026-12-09: Search finds components by the names people use

- **New `keywords` field** on watchlist components: the words people search with that aren't the
  component's own name. Eleven components have them, among them React Server Components (Next.js,
  React Router, Waku, RedwoodSDK, the Vite and Parcel RSC plugins), Chromium (Chrome, Microsoft
  Edge, Electron), Starlette (FastAPI), Brotli (Node.js), NetScaler (CitrixBleed), OpenSSL
  (SpookySSL), InetUtils (telnetd) and SAP NetWeaver (Visual Composer). A keyword hit shows
  "Found by" on the result card.
- **Search ignores spacing and punctuation**: `next.js`, `nextjs` and `Next JS` match alike, as do
  `big-ip` and `bigip`, in components, products and notices names. A query of several words also
  matches when each word appears somewhere in a component's names (`struts apache`).

## 2026-12-09: "Reachable over the network" follows the CVE record

- The watchlist test for a network-reachable bug now reads the CVE record: the CVSS attack vector
  must be Network, from the CNA's score or CISA's ADP score when the CNA gives none. How an
  embedding product exposes the component doesn't count. A record with no score waits as
  `needs-decision`. (CONTRIBUTING.md, "What belongs on the watchlist".)
- **librsvg CVE-2026-96889 moves to out of scope**: the record (Red Hat) rates it local, although
  Next.js's image optimizer exposes it over the network. It comes back if the record changes or
  exploitation is reported.
- Entries already on the watchlist are unchanged by this rule.

## 2026-12-09: React Server Components typed-array RCE, and a check for new advisories

- **CVE-2026-126187 added under `react-server-components`** (React Server Components typed-array
  RCE, "zero-wire"; critical, published 10 November 2026; fixed in 19.0.9, 19.1.10, 19.2.9 and
  19.3.1). It reaches Next.js apps that return typed arrays from `use cache` functions (Next.js
  GHSA-673q-mjm6-r5xr, no CVE). Not in KEV; no exploitation reported. It was missed for a month
  because nothing checked watchlist packages for new advisories that are neither exploited nor in
  the news.
- **`python -m xenolith advisories`** closes that gap: for each watchlist component with an npm,
  Maven, PyPI, RubyGems, Go, NuGet or Packagist purl (45 of 104), it asks OSV for critical and high
  advisories published in the last few days and lists those whose CVEs are neither on the
  watchlist nor in `catalog/candidates.yaml`. Over the last 60 days it finds only this one. The
  daily watch now runs it.
- **Three candidates recorded** after a check of Next.js coverage: the six React Server Components
  denial-of-service follow-ups to React2Shell (follow-up); Next.js's own critical flaws
  CVE-2025-29927, CVE-2026-75604 and CVE-2026-94545 (out of scope: Next.js is in no stored
  inventory and is a framework, not a self-hosted server); and librsvg CVE-2026-96889, the bug
  behind Next.js's SVG image RCE (needs a decision: librsvg is in two inventories, but the CVE
  record rates the attack vector local).

## 2026-12-09: Daily watch

No new exploitation in a watchlist component; CISA KEV's only addition is Microsoft Exchange, a
single product. Fortinet and Citrix closed out most of their open Java4Shell investigations, and
three judgement calls went into `catalog/candidates.yaml`. 104 components, 511 tracked CVEs, 1,082
statements. PHP2Shell stays first (84).

- **Statements (Java4Shell).** Fortinet's FG-IR-26-278, updated 8 December, moves 37 products from
  under investigation to confirmed not impacted (FortiMail, FortiSandbox, FortiAuthenticator, the
  FortiSASE family, FortiSwitch, FortiAP, FortiADC and the cloud services among them) and FortiSOAR
  and FortiSOAR SaaS to "exploit not practically feasible" (stored as not affected, like the
  FortiAnalyzer VM64). FortiEndpoint is new on the under-investigation list; FortiEDR, FortiSIEM,
  FortiSIEM Cloud, FortiAnalyzer-BigData, FortiCNAPP and FortiCASB stay there. Citrix's CTX697367,
  updated 7 December, lists Citrix Secure Access as not impacted (it was under investigation).
- **New candidates (needs-decision).** `dotnet-framework-nemesiis`: watchTowr's NemesIIS
  (CVE-2026-142748, .NET Framework code injection reached through IIS and ASP.NET, 9.8, fixed 8
  December, not exploited); .NET Framework is in four vendors' inventories, but Windows ships and
  patches it, so a version check would say little. `django-december-2026`: Django4shell
  (CVE-2026-124827, needs a staff login and a GeoDjango RasterField) and the range/in lookup SQL
  injection CVE-2026-132092, both depending on how the application uses Django; not exploited.
  `openemr`: VulnCheck (4 December) reports its OpenEMR canaries compromised through eight CVEs;
  earlier runs left OpenEMR out as a single product before the open-source server category existed.
- **Candidate updated.** `codesys-control-cve-2026-127148`: Limes Security calls its CODESYS
  research PLC2Shell, so the flaw now has a name; still no exploitation (CERT@VDE, CISA).
- **KEV:** 1,815 entries; the one addition is Exchange CVE-2026-145693 (7 December, left out
  last run).
- **Change log, 7 and 8 December:** Drupal CVE-2026-136716 moved into the critical EPSS band
  (54.7%); GeoServer CVE-2024-36401 is on the EU exploited-vulnerabilities list; Nuclei templates
  for Drupal CVE-2026-136716 and NetScaler CVE-2026-88771; GeoServer CVE-2026-129243 fell from
  critical to high EPSS (38.5%). No KEV listing of a tracked CVE and no CISA assessment change.
- **Top 15:** the same 15 as the site's last build. Drupal's November flaws move up to second (76).
- **Exploitation search (last 48 hours):** nothing new in a watchlist component. Single products,
  left out: Exchange CVE-2026-145693 and TeamViewer CVE-2026-125690 (no exploitation reported).
  No exploitation is reported for Java4Shell, Ruby2Shell, the Ruby regexp candidates or PLC2Shell.
- **Candidates rechecked:** Cacti 4HTTP2SHELL still has no CVE (not in NVD or OSV); GitHub and
  cacti.net return HTTP 403. Apereo CAS still has no CVE.
- **No change:** Splunk SVD-2026-1102 (30 November), Atlassian (still "11.1.0 coming December 1"),
  Trend Micro KA-0025110 (still "as of Nov. 20"), Palo Alto (1 December), both Hitachi Vantara
  alerts (3 December), VMSA-2026-0011 (initial advisory only), GeoServer's 23 November update,
  Google's bulletin GCP-2026-082, Keycloak, Elastic, JetBrains, DigiCert, OvalEdge, CloverDX,
  KNIME, SonarSource, Quarkus, Kafka, Exalate and Tenable.
- **Not read:** Sophos (no reply), Arista (HTTP 406), Mimecast (HTTP 403), drupal.org (bot
  challenge) and Broadcom's EEM article (script-only page).

## 2026-12-08: Daily watch

Nothing new in CISA KEV and no new exploitation in a watchlist component. One candidate added:
Apereo CAS, after CrowdStrike reported three compromises through a CAS flaw that has no CVE. No
statement changed. 104 components, 511 tracked CVEs, 1,081 statements. PHP2Shell stays first (84).

- **Publish failure, 7 December 20:11 UTC:** the scheduled refresh committed its data, but GitHub's
  `deploy-pages` step could not fetch the Pages artifact ("Fetching artifact metadata failed"), so
  the site stayed on the 7 December 00:35 build. Nothing in the repository caused it; this push
  republishes.
- **New candidate.** `apereo-cas-theme-spel` (needs-decision): Apereo's 8 September disclosure
  covers unauthenticated command execution in CAS 7.3.x through a crafted theme header (fixed in
  7.3.8.3, no CVE). CrowdStrike (7 December) reports one LLM-assisted actor compromising CAS
  servers at three companies on 4 to 9 October, very likely through it, and has asked Apereo to
  request a CVE. Whether CAS is deployed widely enough for the open-source server category is
  Ben's call; it cannot be added before a CVE exists either way.
- **Left out (single products):** Microsoft Exchange Server CVE-2026-145693 (exploited per
  Microsoft, 7 December, no patch yet) and vBulletin2Shell CVE-2026-137330 (commercial forum
  software; the report could not be read).
- **KEV:** still 1,814 entries; nothing added since 4 December.
- **Change log, 6 and 7 December:** GeoServer CVE-2026-129243 fell from critical to high EPSS
  (38.5%); Nuclei templates were published for Drupal CVE-2026-136716 and NetScaler CVE-2026-88771;
  the rest are threat-score band moves. No KEV listing or CISA assessment change.
- **Top 15:** the same 15 as the site's last build; Drupal and Axis swapped places, and Struts
  moved up to 13th.
- **Candidates rechecked:** Cacti 4HTTP2SHELL still has no CVE (OSV has none for
  GHSA-5x85-g4vc-gq53; SecurityWeek still says none) and 1.2.32 is not out; GitHub returns HTTP
  403. No exploitation is reported for the three Ruby regexp CVEs. CrowdStrike's Java4Shell post
  (19 November) describes detection coverage, not exploitation.
- **No change:** Fortinet FG-IR-26-278 (2 December), Cisco (2 December), both Hitachi Vantara
  alerts (3 December), Splunk SVD-2026-1102 (30 November), Palo Alto (1 December), Trend Micro
  KA-0025110 (20 November), Atlassian (still "11.1.0 coming December 1"), DigiCert, OvalEdge,
  JetBrains, Elastic, Keycloak, Tenable TNS-2026-42, VMSA-2026-0011 (initial advisory only) and
  GeoServer's 23 November update.
- **Not read:** Sophos (no reply), Arista (HTTP 406), Mimecast (HTTP 403) and drupal.org (bot
  challenge).

## 2026-12-07: Daily watch

A quiet day: nothing new in CISA KEV and no new exploitation in a watchlist component. Drupal
core and GeoServer, both in the top 15, get their first statements, and two flaws went into
`catalog/candidates.yaml`. 104 components, 511 tracked CVEs (446 in KEV), 1,081 statements.
PHP2Shell stays first (85).

- **New statements.** Drupal core: SA-CORE-2026-019 (CVE-2026-136716, fixed in 10.6.23, 11.3.23
  and 11.4.14), where Drupal says the installer flaw is exploited in the wild, and the KEV relay
  for CVE-2026-132165 (SA-CORE-2026-017; drupal.org served a bot challenge for that advisory, so
  it was not read). GeoServer: the project's 23 November security update for CVE-2026-129243 and
  CVE-2026-120705 (fixed in 2.27.7, 2.28.6 and 3.0.2), and the KEV relay for both. The relay rows
  cover only the November CVEs, each dated to its KEV listing, so older listings don't read as new
  reports.
- **New candidates.** `magento` (needs-decision): Magento Open Source and Adobe Commerce have six
  KEV entries, three added in 2026, and Sansec reproduced StyleSmuggler (CVE-2026-75650) on
  Magento Open Source. It was missing from the 6 December read of the coverage report and raises
  the same vendor-led open-source question as GitLab CE and Zimbra. `openmage-media-api-file-write`
  (out-of-scope): OpenMage LTS says its media API file write (GHSA-qjwx-wccq-qmj5, no CVE) was used
  once to plant a web shell, but it is rated medium and needs an API role.
- **KEV:** still 1,814 entries; nothing added since 4 December.
- **Change log, 5 and 6 December:** threat-score band moves only (Brotli's Node2Shell to high;
  Ruby2Shell, phpAfterShell, Apache XML-RPC CVE-2016-5002 and ESXi CVE-2025-22225 up a band). No
  KEV listing, CISA assessment change, new exploit entry or EPSS band crossing.
- **Top 15:** against the site's last build, Ruby's CVE-2026-97229 came in (69) and SAP
  NetWeaver's CVE-2025-42884 dropped to 16th (67).
- **Exploitation search (last 48 hours):** nothing new in a watchlist component. Movable Type
  CVE-2026-125615 (exploited, JPCERT) is a single commercial product and was already left out on 3
  December. No exploitation is reported for Java4Shell, Ruby2Shell, phpAfterShell or the three
  Ruby regexp candidates.
- **Cacti 4HTTP2SHELL** still has no CVE (not in NVD or OSV) and 1.2.32 is not out. GitHub returns
  HTTP 403 to this run.
- **No change:** Fortinet FG-IR-26-278 (2 December), Cisco v1.6 (final), Splunk SVD-2026-1102,
  Palo Alto, Atlassian (still "11.1.0 coming December 1"), Trend Micro KA-0025110 (still "as of
  Nov. 20"), both Hitachi Vantara alerts (3 December), OvalEdge, JetBrains, DigiCert, Elastic,
  Keycloak, SonarSource, CloverDX, KNIME, Exalate, Quarkus, Kafka, Google's bulletins, Tenable,
  VMSA-2026-0011 (initial advisory only) and Check Point sk185169 and sk1000362 (rendered).
- **Not read:** Sophos (no reply), Arista (HTTP 406), Mimecast (HTTP 403), Broadcom's EEM article
  (login), drupal.org SA-CORE-2026-017 (bot challenge) and Adobe's Magento bulletins (HTTP 403).

## 2026-12-06: Frozen scanner copy removed after xenolith-scan 0.5.0

xenolith-scan 0.5.0 is released from [benheise/xenolith-scanner](https://github.com/benheise/xenolith-scanner/releases/tag/v0.5.0),
so the frozen copy here is gone: `scan/`, the scanner, release and fingerprint-factory
workflows, `catalog/factory.yaml` and the factory results, `tools/export_watchlist.py`,
`tools/export_registry.py`, `tools/openwrt_truth.py` (moved to the scanner repository),
`design/xenolith-scan.md` (now the scanner's `docs/design.md`), the test that compared
the frozen watchlist snapshot and the corpus `found_at` test (now a Go test there). `catalog/fingerprints.yaml` matches the scanner's v0.5.0 pack;
`python tools/sync_fingerprints.py` refreshes it and no longer writes a second copy. Links in
the README, CONTRIBUTING, the site's sources and the presentations README point to the new
repository.

## 2026-12-06: xenolith-scan moves to its own repository

- **xenolith-scan now lives in [benheise/xenolith-scanner](https://github.com/benheise/xenolith-scanner)**,
  with its history. The fingerprint pack (`catalog/fingerprints.yaml`) and the fingerprint
  factory (`catalog/factory.yaml` and its results) moved with it and are edited there.
  Releases continue there as `v0.5.0` and later; `scan/v0.1.0` to `scan/v0.4.0` stay here.
- **`catalog/fingerprints.yaml` here is now a copy** for `python -m xenolith fingerprint` and
  the Python tests. `python tools/sync_fingerprints.py` refreshes it from the scanner (a branch,
  a tag, or a local checkout with `--from`).
- **The scanner reads the census from a checkout:** its `make snapshots` exports the watchlist
  and product-registry snapshots from this repository, and a weekly workflow there opens a pull
  request when they change.
- **`scan/`, its three workflows and `design/xenolith-scan.md` are frozen** and carry a notice.
  They will be removed once v0.5.0 is released from the new repository, along with
  `catalog/factory.yaml`, the factory results, the snapshot exporters and the snapshot test.

## 2026-12-06: Threat score method 1.3

**Score** (details in `SCORING.md`, *Why 1.3, and what was tested*)
- **LEV over the last 90 days.** The score uses LEV over the windows that start in the last 90
  days, which falls when EPSS falls. LEV since first scoring, which only rises, is still on the
  card.
- **EPSS developments need a new 90-day high.** A one-day rise of 10 points counts only when it
  takes the score above every value in the 90 days before, so FIRST's 25–26 November dip and
  1 December recovery no longer reads as a jump for about 110 CVEs. `epss.json` gains `highs`.
- **KEV points are 30 for good plus up to 5 for current activity:** EPSS of 10% or more today (a
  share below that), a confirmation or report in the last 90 days, or an exploitation sighting in
  the last 30. Ransomware still adds 5. 81 of 446 listings lost 1 to 5 points.
- **Any authoritative confirmation earns the KEV points:** a named vendor, CERT or responder
  reporting attacks, CISA's assessment of active exploitation, or the EU exploited list, as well
  as CISA KEV.
- **Exploit availability sets a floor** for unconfirmed flaws that need no login: 1.0 for a public
  Metasploit exploit module or Nuclei template that CISA says can be automated, 0.75 for an
  exploit sold commercially. Sold exploits are recorded in the new `catalog/exploits.yaml`
  (first entry: VulnCheck's Java4Shell exploit) and checked by `python -m xenolith community`.
- Six entries left the top 15 (all there on EPSS recovery and full LEV) and six came in. 1.2 is
  still computable with `scoring.score(method="1.2")`.

**Site**
- Cards say which confirmation or estimate set the exploitation points and how many came from
  activity, show LEV both ways, and list commercially sold exploits. The method page describes
  1.3, and the "Public exploit code" filter also matches sold exploits.

## 2026-12-06: xenolith-scan 0.5: fixes from a 500-app test

**Scanner** (also in release `scan/v0.5.0`; details in `design/xenolith-scan.md`, *A test on
500 commercial apps*)
- A test on 500 commercial apps outside the census (348 Windows installers, 152 macOS builds)
  found three unpacker defects, now fixed:
  - **DMGs compressed with bzip2** begin with their first chunk ("BZh") and were opened as
    bzip2 files. The UDIF trailer is now read first, whatever the file is called.
  - **macOS package payloads** are "odc" cpio archives, which the cpio library doesn't
    read, so every payload came back empty. An odc reader is now built in.
  - **Other Windows installers** (anything but NSIS, Inno Setup and InstallShield) were
    never opened. 7-Zip is now asked whether a program of 1 MB or more holds an archive:
    Squirrel packages, Chromium-style 7z payloads and WiX Burn cabinets open this way, and
    83 of the 500 apps did.
- **Helper versions.** `xenolith-scan helpers` shows the version of 7-Zip and innoextract and
  warns when one is too old: 7-Zip before 24.01 can't decompress XZ-compressed DMGs or
  Zstandard in ZIP, SquashFS and RPM, and innoextract 1.9 reads Inno Setup only up to 6.0.5
  (1.10, built from upstream source, reads up to 6.3.3). Scans log the same warning.

## 2026-12-06: Daily watch

Two exploited flaws added under existing watchlist components: Ruby's regexp overflow that CISA
lists as exploited in GitLab, and a Roundcube SQL injection that two national CERTs report
exploited. Ten judgement calls went into `catalog/candidates.yaml`, most from the first read of
the KEV coverage report since open-source servers became a watchlist category. 104 components, 511
tracked CVEs (446 in KEV), 1,077 statements. The top 15 keeps the same members; PHP2Shell stays
first (86).

- **Ruby, CVE-2026-97229 (in CISA KEV since 29 October).** GitLab assigned it to code execution
  through a crafted regular expression in a CI/CD configuration. KEV's note says other products can
  be affected through the same Ruby/Onigmo integer overflow. Ruby's maintainers fixed it in 3.3.13,
  3.4.12 and 4.0.8 and said on 20 November that GitLab's CVE IDs are the IDs for the Ruby bugs. New
  incident under `ruby`, with ranges from Ruby's news post because the CVE record lists only
  GitLab. A Metasploit module and a Nuclei template exist, and CISA requires forensic triage. Two
  GitLab rows: GitLab's 19.4.2 patch release (fixed) and the KEV relay (exploited). It scores 63
  and is not in the top 15, because its last development was in October. The three related CVEs
  that are not in KEV are a `not-exploited` candidate.
- **Roundcube, CVE-2026-48842.** Pre-authentication SQL injection in the bundled virtuser_query
  plugin, fixed in 1.6.16 and 1.7.1 in May. It is not in CISA KEV. The Canadian Centre for Cyber
  Security (AV26-503, updated 21 September) and Singapore's CSA (AL-2026-131, 3 October) say it
  is exploited in the wild. New incident under `roundcube`, plus two rows for Roundcube Webmail:
  Roundcube's release (fixed) and the Cyber Centre's report (exploited). It scores 38; the
  report is older than the recency window.
- **Fix: `enrich --no-sightings` dropped the stored CIRCL sighting counts** (25 CVEs) instead of
  carrying them over. It now keeps counts under a week old, the same rule the lookup uses, and a
  test covers it. EPSS, KEV and the enrichment were fetched once for the two new CVEs.
- **New candidates, all `needs-decision`:** GeoServer's August zero-day in GeoTools'
  jsonArrayContains filter (CVE-2026-76904). watchTowr saw probing only, the CVE is not in KEV, and
  the record lists GeoTools versions, not GeoServer ones. CODESYS Control CVE-2026-127148 is shared
  across PLC makers, but no stored inventory lists CODESYS and nothing is exploited. AjaxPro
  (one KEV entry, a library no inventory lists) and ProFTPD (one KEV entry, a 2015 flaw) are the
  other two. Five open-source servers that one company develops each pile up KEV entries: GitLab
  CE (5 of its own), Zimbra (19), Langflow (6), LiteLLM (4 in 2026) and Zammad (2). Whether
  vendor-led open-source servers count under the new category is the question for all five.
- **KEV:** the cisagov/kev-data CSV still has 1,814 entries. Nothing was added since the last run.
- **Change log, 4 and 5 December:** Cisco Catalyst SD-WAN Manager CVE-2026-76504 (in KEV) moved
  into the critical EPSS band (64%). CISA published its assessment of vCenter's vmdir flaw
  CVE-2026-123903: no known exploitation, automatable, total impact. Ivanti Connect Secure
  CVE-2026-104935 fell to a medium score (54). Four band moves on 5 December came from the CVEs
  added that day. Brotli's Node2Shell falls from critical to high (74) as its October listing ages.
- **Exploitation search (last 48 hours):** nothing new in a watchlist component. Left out as
  single products: JetBrains TeamCity CVE-2026-136858, Veeam Service Provider Console
  CVE-2026-58072 and CVE-2026-58073, OpenEMR, Acronis Backup's plugins CVE-2026-87887, and
  vBulletin2Shell CVE-2026-137330 (a commercial forum package; public exploit, no exploitation
  confirmed). The N-able N-central reports of Axis 1.x CVE-2026-90436 match the stored row (fixed
  in 2026.4 HF3, exploited). No exploitation is reported for Ruby2Shell, phpAfterShell or
  Java4Shell.
- **Cacti 4HTTP2SHELL** still has no CVE and no 1.2.32 release. GitHub's advisory page can't be
  reached from this run (HTTP 403), so the check went through OSV (not listed) and news searches.
- **No change:** Trend Micro KA-0025110 (still "as of 20 November"; the Deep Discovery Inspector
  patch promised for 4 December isn't posted), Citrix CTX697367, Fortinet FG-IR-26-278, both
  Hitachi Vantara alerts, Cisco v1.6, Atlassian, Splunk, Palo Alto, OvalEdge (its promised update
  hasn't appeared), JetBrains, DigiCert, CloverDX, SonarSource, Keycloak, Quarkus (now "closed";
  rows unchanged), Elastic, Google GCP-2026-082, KNIME, Exalate and Check Point sk185169.
- **Not read:** Sophos (HTTP 502 or an empty reply), Arista (HTTP 406) and Broadcom's EEM article
  (now behind a login).

## 2026-12-05: xenolith-scan 0.5: factory and corpus misses closed, Node.js SEA, blint deep mode

**Scanner** (release `scan/v0.5.0`; details in `design/xenolith-scan.md`, *Closing the gaps*)
- **Factory: no misses left.** All 21 misses of the 0.4.0 run are closed and OpenWrt 21.02
  joined the sources: 113 components on 875 builds, 803 found at the upstream version, 72 where
  the binary carries no version, none wrong, none missed. New evidence types read a version
  wherever the linker put it: data-pointer rules (wget's `version_string` beside its compile
  line, OpenLDAP's API feature table), pointer probes through exported pointers (libxml2's
  `xmlParserVersion`), version functions that write into the caller's buffer or return an info
  struct, and vcpkg's `buildtrees\<port>\src\<version>-….clean` paths.
- **14 more components, 153 in all:** OpenLDAP, libxcb, GIFLIB, IJG libjpeg, bcg729, libilbc,
  libmaxminddb, minizip-ng, nghttp3, opencore-amr, sbc, snappy, spandsp and speexdsp.
- **Corpus: 593 of 600 listed components found** (565 for 0.4.0), 568 of 574 at the maker's
  version, 100 % precision on adjudicated findings. Wireshark's nghttp3 and speexdsp DLLs
  disagree with its build script, as c-ares already did; the seven misses are components the
  artifacts don't carry.
- **Node.js single executable applications:** the SEA blob is found in ELF notes, Mach-O
  sections and PE resources; the main script and assets are scanned like other files.
- **`--blint`** runs OWASP blint 4.x (when installed, without its symbol database) in the
  helper sandbox and merges what it reads from build metadata. On an Android APK it adds
  about 100 libraries the other layers miss.
- **Fixes.** With bubblewrap installed, 0.2.0 to 0.4.0 could not run any helper (the sandbox
  hid its own working directory); fixed and tested against a real bubblewrap. `javax.inject`
  inside Spring Boot's `BOOT-INF/lib` now counts at 0.7, which corrects the 0.4.0 figure of
  567 found to 565.

## 2026-12-05: xenolith-scan 0.2–0.4: 139 fingerprints checked on real builds, firmware formats, SPDX 3

**Scanner** (releases `scan/v0.2.0`, `scan/v0.3.0`, `scan/v0.4.0`; details in
`design/xenolith-scan.md`, *Phases 5 to 10*)
- **Fingerprint pack v2, 50 → 139 components.** About 90 detect-only libraries were added
  (BusyBox, dropbear, dnsmasq, mbedTLS, wolfSSL, json-c, jansson, systemd, U-Boot, GRUB,
  OpenBLAS, libxml2, libxslt, Cyrus SASL, front-end JavaScript libraries and more). Each
  rule names the upstream source it reads and carries samples that must and must not match.
  All literals are found in one pass per file. The Exim and Ruby fingerprints link to the
  watchlist entries added today.
- **Fingerprint factory.** `xenolith-factory validate` checks every rule against Debian,
  Alpine, OpenWrt and npm builds of many versions and architectures: 751 of 788 builds found at
  their upstream version, 16 presence-only, none wrong, 21 missed
  (`catalog/fingerprint_checks.json`). A negative corpus of 154 packages yields nothing. A
  manual GitHub workflow refreshes both files through a pull request.
- **More architectures.** Version probes now decode ARM and Thumb-2, MIPS (including
  MIPS16e), PowerPC and RISC-V, plus Mach-O binaries and OpenWrt's stripped executables.
  OpenWrt images with the package database removed give 47 of 47 components at the right
  version.
- **Firmware and application formats opened without helpers:** Linux kernel images, uImage
  and FIT, Android sparse/boot/super/payload.bin, UEFI firmware volumes, Intel HEX and
  S-records, xar/pkg with pbzx, makeself/.run, PyInstaller one-file executables and .NET
  single-file bundles. Helpers run in a bubblewrap sandbox when it is installed.
- **Standards.** CycloneDX 1.7 by flag (1.6 stays the default), SPDX 3.0.1 JSON-LD next to
  every submission, official-schema validation and an sbomqs floor in CI, and Sigstore
  attestation in the GitHub Action.
- **Local report.** A cryptography-library section, which programs load each component and
  which services start them, and program hardening. These stay out of submissions.
- **Corpus:** 32 artifacts, 567 of 600 listed components found, 560 of 562 at the maker's
  version, 100 % precision on adjudicated findings.

## 2026-12-05: Watchlist candidates added

At Ben's request, every flaw in `catalog/candidates.yaml` went onto the watchlist, except USB2Shell
(a Linux kernel bug), which was dropped. Twelve new entries and two new incidents add 57 CVEs:
104 components, 509 tracked CVEs, 445 of them in CISA KEV. Version ranges come from the CVE
records, or from their descriptions where an older record has no structured version data.

- **Open-source servers** (all with KEV-listed flaws): `drupal` (7 CVEs, including
  SA-CORE-2026-017 and -019 from November and Drupalgeddon 2), `roundcube` (11), `geoserver` (4,
  two added to KEV on 27 November), `exim` (5), `typo3` (CVE-2026-125160) and `cacti`
  (CVE-2022-46169).
- **Shared components:** `ruby` (Ruby2Shell, CVE-2026-132825; in Apple, GitLab, Red Hat, Extreme
  Networks, NetApp and Palo Alto inventories; gem names such as ruby-saml and JRuby aren't
  matched), `apache-xmlrpc` (3.x only: CVE-2019-17570, CVE-2016-5003 and CVE-2016-5002, no fix;
  Roller's KEV flaw stays with Roller), `edk2` (CVE-2026-97631, `unranged` because vendors ship the
  fix in their own firmware builds) and `idunno-anticsrf` (CVE-2026-131914, in KEV; kept although
  no inventory lists it yet).
- **Vendor engines:** `vmware-esx` (VMSA-2026-0011's CVE-2026-123910 and CVE-2026-123911, plus
  seven KEV entries) and `sap-netweaver` (eleven KEV entries; SAP's notes need a login).
- **New incidents:** phpAfterShell (CVE-2026-126714) under `php`, and NGINX Rift (CVE-2026-42945)
  under `nginx`. A PHP range test now expects 8.3.36 to be flagged for phpAfterShell only.
- **Still a candidate:** Cacti's 4HTTP2SHELL (GHSA-5x85-g4vc-gq53, Horizon3's H3-2026-0093) has no
  CVE yet; it goes in under `cacti` once it does.
- **Scores:** EPSS, KEV and the CISA assessments were fetched once for the new CVEs. Drupal's
  November flaws enter the top 15 at 8th (75) and Idunno.AntiCsrf at 10th (74), both with no reach
  points; the XZ Utils backdoor and OpenSSL's punycode overflows drop out. GeoServer's November WFS
  flaws (71) and SAP NetWeaver's newest KEV flaw (68) are next in line. PHP2Shell stays first (86).

## 2026-12-05: Exploited open-source servers, WordPress core, and a candidates list

Wiz and other threat feeds report exploited "2Shell" flaws the census didn't track. Of the family,
React2Shell, PHP2Shell, Node2Shell (Brotli), Java4Shell and NGINX2Root were already on the
watchlist. Two exploited ones were missing: wp2shell (WordPress core CVE-2026-63030 and
CVE-2026-60137, in CISA KEV since 21 July) and Cacti's 4HTTP2SHELL (GHSA-5x85-g4vc-gq53, exploited
since 27 November according to watchTowr, no CVE yet). Ruby2Shell and phpAfterShell still have no
reported exploitation, and USB2Shell is a Linux kernel bug.

Why they were missed:

- **The watchlist rule.** "Shared" meant listed in two stored vendor inventories, or a vendor's
  own engine. The 463 inventories come from appliance and enterprise vendors, and none lists
  WordPress or Cacti, so CONTRIBUTING.md kept them off on purpose, along with Drupal, Roundcube
  and Exim.
- **The KEV coverage report** ranked untracked products by all-time KEV entries and split KEV's
  spellings of one product ("WordPress | Core", "WordPress | WordPress Core"), so WordPress's
  four 2026 entries never reached the list Windows and Flash fill.
- **No memory between daily runs.** A run judged each flaw once. Cacti was set aside on 28
  November as "no CVE, not exploited"; watchTowr reported exploitation the next day, and nothing
  brought it back.
- **CVE-only keys.** KEV, EPSS, the score and the exploitation levels are all keyed on CVE IDs,
  so a flaw exploited before it has a CVE can't be recorded.

What changed:

- **A third kind of watchlist entry: widely deployed open-source servers** (CONTRIBUTING.md). It
  covers software organisations run themselves and that hosting panels, container catalogs and
  NAS app stores repackage, even when no stored inventory lists it. The bar is exploitation in
  the wild (KEV, or a vendor, national CERT or incident responder naming the software); a name or
  a public exploit alone isn't enough.
- **WordPress core added** (`wordpress`), with its four KEV flaws: wp2shell (CVE-2026-63030 and
  CVE-2026-60137), the page-template file inclusion CVE-2026-87902 (ranges from WordPress's 7.1.2
  release page, since the CVE record only says "before 7.1.2" and the fix was backported to every
  branch from 4.7) and the core-upgrade staging race CVE-2026-119977. 397 of 452 tracked CVEs are
  now in KEV. EPSS, KEV and the CISA assessments were fetched once for the new CVEs.
- **`catalog/candidates.yaml`**: 15 flaws considered and not added, each with its reason and what
  would change it. Cacti's 4HTTP2SHELL waits there for a CVE (status `waiting-for-cve`). Also
  listed: Ruby2Shell and phpAfterShell (not exploited); Drupal, Roundcube, GeoServer, Exim and
  TYPO3 (follow-ups under the new category); and the judgement calls carried over from the daily
  watches (Idunno.AntiCsrf, Apache XML-RPC, SAP NetWeaver, NGINX Rift, EDK II, VMSA-2026-0011's
  ESX flaws). USB2Shell is recorded as out of scope. `community --check` validates the file and
  rejects a candidate whose CVE is already on the watchlist.
- **`kev --coverage`** now counts KEV's spellings of one product together. A new section lists
  the products with untracked KEV entries from the last 180 days (`--recent DAYS`) and marks CVEs
  that are already candidates.
- Tests for the candidates file, the coverage grouping and the WordPress ranges and names.

Still open:

- **The score's reach points count census products that carry a flaw.** No stored inventory
  lists WordPress, so its flaws get 0 of 20 there: CVE-2026-119977 scores 60 (KEV since 3
  November) and wp2shell 50 (its last development, in July, is outside the 90-day window). None
  reaches the Threats tab. Whether open-source servers should get reach points some other way is
  a scoring decision.
- Cacti, once a CVE is assigned; the five follow-ups, most recent first.

## 2026-12-05: Daily watch

No newly exploited flaw in a watchlist component and no tracked CVE entered KEV. Citrix moved
the Linux VDA out of the Java4Shell affected list, and one OpenSSL statement was added (1,073
statements in all). The top 15 keeps the same members; PHP2Shell stays first (86).

- **Java4Shell, Citrix CTX697367 (updated 3 December).** The Virtual Apps and Desktops Linux VDA
  moves from affected to runtime_dependent. Citrix now lists it as not impacted: it runs on the
  distribution's OpenJDK, so customers install the patched OpenJDK package from RHEL, Ubuntu,
  Debian or SUSE and restart ctxjproxy, and no VDA update is needed. It is recorded as
  runtime_dependent rather than not_affected because the fix is still the host's Java. The note on
  the row for the other Virtual Apps and Desktops components was brought up to date. Analytics,
  Endpoint Management, App Layering and UniconOS Management stay affected with no fixed build
  named; Secure Access stays under investigation.
- **OpenSSL CVE-2025-15467, Trend Micro (new row).** While looking for Trend's Java4Shell patch
  for Deep Discovery Inspector, the readme for DDI 6.8 Critical Patch 1139 (17 March 2026) turned
  up: it says DDI 6.8 was affected by this flaw and the patch fixes it. Added as fixed. Trend's
  Java4Shell advisory KA-0025110 still reads "as of 20 November" with the DDI patch due 4
  December; no patch is published there yet, so both DDI and Deep Discovery Analyzer stay affected.
- **KEV:** the cisagov/kev-data CSV now has 1,814 entries. New since the last run: Microsoft Azure
  API Management CVE-2026-139934 (a cloud service) and Ping Identity PingIDM CVE-2026-80325 and
  CVE-2026-80326 (a single product), all added 4 December; none is a shared component or vendor
  engine, so none was added. 393 of 448 tracked CVEs are in KEV.
- **Change log, 3 and 4 December:** Cisco Catalyst SD-WAN Manager CVE-2026-76504 (already in KEV)
  got a Metasploit module on 3 December and moved into the critical EPSS band (64%) on 4 December.
  CISA published its assessment of the vCenter vmdir flaw CVE-2026-123903: no known exploitation,
  automatable, total technical impact. Ivanti Connect Secure CVE-2026-104935 fell from a high to a
  medium threat score (54). NetScaler CVE-2026-19490 (critical EPSS) and PAN-OS CVE-2026-0322
  were reported last run. No KEV listing, CISA exploitation change or deadline change.
- **Exploitation search (last 48 hours):** nothing new in a watchlist component. Single products,
  left out: JetBrains TeamCity CVE-2026-136858 (watchTowr and Help Net Security now report
  exploitation against honeypots), OpenEMR (eight flaws, web shells and credential theft),
  OpenMage/Magento (web shells), a second Acronis Backup plugin flaw, and Mitel MiCollab and MiVoice
  Business. Java4Shell: CrowdSec's report (30 November) saw a handful of matching requests, no
  mass exploitation and no product named, so no level changes. Singapore CSA's PHP2Shell alert
  AL-2026-157 (dated 3 November) names only PAN-OS as exploited, which is already marked.
- **Still open, for a decision (carried over):** whether a day on which EPSS rescores the whole
  feed should count as a development in the score; VMSA-2026-0011's ESX flaws CVE-2026-123910 and
  CVE-2026-123911, Ruby2Shell, EDK II CVE-2026-97631, phpAfterShell, Idunno.AntiCsrf, Apache
  XML-RPC as a component, SAP NetWeaver as a vendor engine, which PHP2Shell vendors to reopen, and
  NGINX Rift CVE-2026-42945.
- **No change:** Fortinet FG-IR-26-278 (2 December), Cisco v1.6 (final), Hitachi Vantara (both
  alerts, 3 December), Tenable (2 December), Atlassian's advisory (still dates Confluence 11.1.0 to
  1 December), Palo Alto (1 December), Splunk SVD-2026-1102 (30 November), Google GCP-2026-082 (23
  November) and the Apigee bulletin, Trend Micro KA-0025110, JetBrains, OvalEdge (still promises an
  update on 25 November), Check Point sk185169 (rendered), Keycloak, Quarkus, CloverDX,
  SonarSource, KNIME, Exalate, DigiCert, Elastic, Kafka, PaperCut, Dynatrace, Appian, Barracuda,
  Graylog, Paessler, Okta, Red Hat RHSB-2026-018, ManageEngine and Broadcom's EEM article.
- **Not read:** Sophos (empty reply from the server), Arista (HTTP 406), Mimecast (HTTP 403) and
  Esri (HTTP 403, new); Broadcom's Brocade SANnav advisory (HTTP 403 last run) was not retried.

## 2026-12-04: Daily watch

No newly exploited flaw in a watchlist component and no tracked CVE entered KEV. Java4Shell
statements from Tenable, Hitachi Vantara and Fortinet changed: ten rows updated and four added
(1,072 statements in all). The top 15 keeps the same members; PHP2Shell stays first (87).

- **Java4Shell, Tenable (FAQ updated 2 December).** Tenable says it has patched every affected
  product. Tenable Enclave Security moves from affected to fixed: TNS-2026-42 (1.10) and
  TNS-2026-41 (stand-alone patches for 1.7.1, 1.8.2 and 1.9.2) were revised on 2 December to bundle
  OpenJDK 17.0.21.1. Tenable OT, now called Tenable One OT Exposure, moves from affected to fixed
  with no version named. New rows, all fixed: Tenable One and Tenable One Vulnerability Management
  (Tenable-hosted), Tenable Patch Management and Tenable Core (latest release).
- **Java4Shell, Hitachi Vantara (both alerts updated 3 December).** The VSP E and VSP G/F series
  move from under investigation to affected, narrowly: arrays on the Vantara-supplied management
  PC are not affected, but a customer-provided PC with one of the listed Intel Core CPUs on the
  named microcode may be, and a microcode fix is due by the end of December. Both VSP 5000 rows and
  VSP One Block 85 and 20 move to not affected. Ops Center Protector stays not affected and now
  cites the Ops Center alert, which says it does not use Java. The alert also lists Brocade SANnav
  as affected and points to Broadcom's advisory, which returned HTTP 403; no row was added.
- **Java4Shell, Fortinet FG-IR-26-278 (updated 2 December).** FortiAnalyzer 3750G leaves the
  under-investigation list and, like the VM64, is listed only as a product on which exploitation is
  not practically feasible: moved to not affected. The other 45 products under investigation are
  unchanged.
- **KEV:** the cisagov/kev-data CSV still has 1,810 entries; CISA's own feed (3 December) has
  1,811. The new one, Acronis Backup CVE-2026-87887 (an information leak in the Acronis Backup
  plugins for cPanel & WHM and Plesk), is a single product and was left out. 393 of 448 tracked
  CVEs are in KEV.
- **Change log, 2 and 3 December:** NetScaler CVE-2026-19490 moved into the critical EPSS band
  (74%), a Metasploit module appeared for CVE-2026-76504 (already in KEV), and PAN-OS
  CVE-2026-0322 fell from a high to a medium threat score. No KEV listing, CISA assessment change
  or deadline change.
- **Exploitation search (last 48 hours):** nothing new in a watchlist component. Mitel says
  MiCollab and MiVoice Business SVI flaws are exploited (MISA-2026-0015, relayed by the Canadian
  Cyber Centre on 3 December): single products, left out. Skipped: WP Rocket CVE-2026-125812
  (WordPress plugin, considered last run), JetBrains TeamCity CVE-2026-136858 (single product, no
  exploitation reported) and GreyNoise's Java4Shell dashboard (attempts from 10 IPs, no product
  named, no successful exploitation; unchanged since the last review).
- **Still open, for a decision (carried over):** whether a day on which EPSS rescores the whole
  feed should count as a development in the score; VMSA-2026-0011's ESX flaws CVE-2026-123910 and
  CVE-2026-123911, Ruby2Shell, EDK II CVE-2026-97631, phpAfterShell, Idunno.AntiCsrf, Apache
  XML-RPC as a component, SAP NetWeaver as a vendor engine, which PHP2Shell vendors to reopen, and
  NGINX Rift CVE-2026-42945.
- **No change:** Atlassian's advisory (still dates Confluence 11.1.0 to 1 December), Cisco v1.6
  (final), Palo Alto (1 December), Splunk SVD-2026-1102 (30 November), Citrix CTX697367 (20
  November, rendered), Google GCP-2026-082 (23 November), Trend Micro KA-0025110 (Deep Discovery
  Inspector's patch still due 4 December), Keycloak, Quarkus, CloverDX, SonarSource, KNIME,
  Exalate, OvalEdge, DigiCert, Elastic, Kafka, JetBrains, Broadcom's EEM article, Broadcom
  VMSA-2026-0009.1 and VMSA-2026-0011 (rendered) and Check Point sk185169 (rendered).
- **Not read:** Sophos (empty reply from the server), Arista (HTTP 406), Mimecast (HTTP 403),
  Broadcom's Brocade SANnav advisories (HTTP 403).

## 2026-12-03: Daily watch

No newly exploited flaw in a watchlist component and no tracked CVE entered KEV. Cisco's Java4Shell
advisory is now final: five rows updated and two added (1,068 statements in all). The 1 December
EPSS release pushed nine older flaws into the top 15; that is left for a decision.

- **Java4Shell, Cisco advisory v1.6 (2 December, final).** Cisco says its investigation is complete
  and that any product the advisory does not list was found not affected.
  - Splunk AppDynamics On-Premises Virtual Appliance (26.7.2 or later) and Enterprise Console
    (26.7.4) move from affected to fixed, as Splunk's SVD-2026-1102 already said.
  - HyperFlex HX Data Platform gets bug CSCwx86796 and a patch planned for January 2027. Cisco IQ
    Virtual Appliance's 1.3.2 fix is now dated December 2026 (v1.5 printed December 2027). Both
    stay affected.
  - NextFusion Platform moves from unknown to not affected: it has been missing from the list since
    v1.3, and v1.6 says products it does not list were found not affected.
  - New rows: Private 5G (affected, fix planned in 11.95.0 with no date) and Splunk AppDynamics
    Agents (fixed; SVD-2026-1102 gives the release for each agent).
- **KEV:** unchanged. The cisagov/kev-data CSV and CISA's own feed (released 30 November) both have
  1,810 entries. 393 of 448 tracked CVEs are in KEV.
- **Scores, the 1 December EPSS release.** The model is the same (v2026.06.15), but 3,239 CVEs
  across the whole feed rose by 10 points or more that day, and the number at 50% or above went
  from 3,430 to 4,482. The 2 December scores are steady. On the watchlist, 128 of 448 CVEs rose by
  10 points or more and none fell; the site's trend charts flag the day as a rescoring. The score
  counts such a rise as a new development for flaws outside KEV, so nine flaws from 2022 to 2025
  entered the top 15 with full recency points: OpenSSL CVE-2025-15467 (second, 85), Expat
  CVE-2022-25236, SnakeYAML, Net-SNMP, regreSSHion, curl's SOCKS5 overflow, rsync, the XZ Utils
  backdoor and OpenSSL's punycode overflows. They displaced Check Point CVE-2026-123039, Chromium
  CVE-2026-125350, ASA and FTD, NGINX2Root, Ivanti Connect Secure, the vCenter vmdir flaw, BIG-IP
  APM, Cisco Secure Email Gateway and ISC BIND, and keep full recency until 15 December unless the
  method changes. PHP2Shell stays first (87); Java4Shell is twelfth (74).
- **Change log, 2 December:** 118 EPSS band changes, 45 of them into the critical band (50% or
  more), such as NetScaler CVE-2026-88771 (83%) and CVE-2026-88772 (77%), Axis 1.x CVE-2026-90436
  (60%) and Chromium CVE-2026-85046 (60%). Outside KEV, eight CVEs crossed 50% (among them OpenSSL
  CVE-2025-15467, XZ Utils, Struts CVE-2024-53677 and Tika CVE-2025-66516) and six crossed 10%,
  including the vCenter vmdir flaw CVE-2026-123903 (21%). New exploit entries: a Metasploit module
  for Struts CVE-2024-53677 and a Nuclei template for NetScaler CVE-2026-19490. No KEV listing,
  CISA assessment change or deadline change.
- **Exploitation search (last 48 hours):** nothing new in a watchlist component. Singapore's CSA
  (2 December) reports Drupal core CVE-2026-132165 and CVE-2026-136716 exploited; Drupal is still
  in no stored inventory. Skipped as secondary or unnamed: Feedly's "exploited in the wild" tag on
  OpenSSL CVE-2025-15467 (an aggregator with no named source), news of CloudSEK's React2Keys
  campaign through React2Shell CVE-2025-55182 (already in KEV; it names Next.js hosts, not a
  product), and WhatsApp's iOS warning (no CVE; news ties it to the older Coruna and DarkSword
  kits). No exploitation report was found for CVE-2026-123903.
- **Still open, for a decision:** whether a day on which EPSS rescores the whole feed should count
  as a development in the score (new). Carried over: VMSA-2026-0011's ESX flaws CVE-2026-123910 and
  CVE-2026-123911, Ruby2Shell, EDK II CVE-2026-97631, phpAfterShell, Idunno.AntiCsrf, Apache
  XML-RPC as a component, SAP NetWeaver as a vendor engine, which PHP2Shell vendors to reopen, and
  NGINX Rift CVE-2026-42945.
- **No change:** Fortinet FG-IR-26-278 (30 November) and FG-IR-26-279 (26 November), Hitachi
  Vantara (23 November), Splunk (30 November), Atlassian's advisory (still lists Confluence 11.1.0
  as coming 1 December), Citrix CTX697367 (20 November, rendered), Google GCP-2026-082 (23
  November), Synology SA-26:20 (26 November; DSM Enterprise 1.0 still in progress), Barracuda's
  NGINX page (30 November), Broadcom VMSA-2026-0009.1 and VMSA-2026-0011, Check Point sk185169,
  Trend Micro (20 November; Deep Discovery Inspector's patch is due 4 December), JetBrains, KNIME,
  Keycloak, Quarkus, SonarSource, CloverDX, DigiCert, Elastic, OvalEdge, Tenable, Exalate, Kafka
  and Broadcom's EEM article. The nine older flaws that entered the top 15 were not reopened: their
  newest development is the EPSS shift, not vendor news.
- **Not read:** Sophos (empty reply from the server), Mimecast (HTTP 403), Arista (HTTP 406) and F5
  K000163926 (renders empty).

## 2026-12-02: Daily watch

No newly exploited flaw in a watchlist component and no tracked CVE entered KEV. Nine rows
updated and four added from the vendors' own pages (1,066 statements in all).

- **Java4Shell, Atlassian's advisory is out (1 December).** The Bamboo, Bitbucket, Confluence,
  Jira and Jira Service Management Data Center rows now cite Atlassian's Critical Security
  Advisory instead of its community post, with the bundled-JDK releases it lists as affected
  beside the fixed ones. All stay fixed; Confluence 11.x still waits for 11.1.0, which the
  advisory dates 1 December. Crowd is not in the advisory, so its row stays on the post.
- **Java4Shell, Palo Alto Networks (updated 1 December):** its review is complete. On-premises
  products not listed are unaffected and the SaaS fixes are rolled out. The four Idira rows stay
  fixed; notes and dates updated.
- **Java4Shell, Sophos advisory v6 (27 November), new row:** Sophos Firewall v23.0 GA runs an
  affected Java in its web admin console. A hotfix of 25 November disables the affected code and
  installs itself by default; the Java update comes in v23.0 MR1 (workaround). v22.0 and earlier
  carry no affected Java.
- **NGINX2Root, Sophos advisory v5 (23 November), new rows:** Sophos Central and Sophos DNS
  Protection fixed (Sophos-hosted), Taegis Agent Backend absent.
- **KEV:** unchanged since the last run. The cisagov/kev-data CSV and CISA's own feed (released 30
  November) both have 1,810 entries; TYPO3 CMS and Rejetto HFS, the newest, were reviewed last run.
  393 of 448 tracked CVEs are in KEV.
- **Scores:** the site's change log for 30 November and 1 December shows only Chromium
  CVE-2026-11645 moving from low to medium EPSS (1.1%); no CVE crossed 10% or 50%. The top 15 keeps
  the same members; PHP2Shell stays first (88), and Check Point's SmartConsole flaw moves above
  Brotli as Brotli's last development ages.
- **Still open, for a decision (carried over):** VMSA-2026-0011's ESX flaws CVE-2026-123910 and
  CVE-2026-123911, Ruby2Shell, EDK II CVE-2026-97631, phpAfterShell, Idunno.AntiCsrf, Apache
  XML-RPC as a component, SAP NetWeaver as a vendor engine, and which PHP2Shell vendors to reopen.
  Also NGINX Rift CVE-2026-42945 (May 2026): the 19 November entry left it out because it is not in
  KEV, but news reports from May describe it as exploited. This run did not trace those reports to
  a primary source; its last development is older than 90 days, so it would not reach the top 15.
- **No change:** Cisco (v1.5, 30 November), Fortinet FG-IR-26-278 (30 November) and FG-IR-26-279
  (26 November), Splunk (30 November), Barracuda's NGINX (30 November) and Java (18 November) pages,
  Synology SA-26:20 (26 November), Debian, Citrix (20 November), Google GCP-2026-082 (23 November),
  both Hitachi Vantara alerts (23 November), SonarSource, Quarkus and CloverDX (25 November),
  PaperCut and Dynatrace (24 November), OvalEdge, Trend Micro, DigiCert, Okta, Elastic, KNIME,
  Keycloak, JetBrains, Exalate, Kafka, Broadcom's EEM article and ManageEngine's UEMS post. Citrix,
  Broadcom and ManageEngine pages were rendered in the browser. Ping Identity and JFrog still have
  no product statement on Java4Shell.
- **Not read:** Arista (HTTP 406), F5 K000163926 (renders empty). Mimecast and Esri were not
  retried. Axis 1.x, vCenter and Check Point rows are all fixed and were not reopened.
- **Considered and left out:** WP Rocket CVE-2026-125812 (a WordPress plugin, exploited, but a
  single product in no stored inventory), Movable Type CVE-2026-125615 (single product) and N-able
  N-central CVE-2026-125958 (single product; Rapid7's disclosure reports no exploitation).

## 2026-12-01: EPSS trend on every CVE card

- **Trend chart.** Each CVE card now charts its daily EPSS score, with a second panel for the
  change from the day before. Three figures above the chart give the change over 1, 7 and 30
  days, in percentage points and as a relative change. Hover, tap or use the arrow keys to read
  any day; a table lists every value.
- **Stored history.** `python -m xenolith epss` keeps the daily scores in
  `data/spine/epss_daily.json`: 30 days to start, growing to a rolling 90. The build publishes
  them as `docs/data/epss_series.json`.
- **Rescoring days are flagged.** When a quarter or more of the watchlist CVEs move by a point
  or more on one day, the card says so: such a change reflects EPSS as a whole, not one CVE.
- **Export.** `cves.csv` gains `epss_change_1d`, `epss_change_7d` and `epss_change_30d`.

## 2026-12-01: Daily watch

No newly exploited flaw in a watchlist component and no tracked CVE entered KEV. 25 rows updated
from the vendors' own pages (1,062 statements in all); no rows added.

- **Status changes, NGINX2Root:**
  - Barracuda (updated 30 November): Evo Security and MSP Maestro move from under investigation
    to not affected, and SecureEdge from mitigation available to not affected. CloudGen Access
    moves from under investigation to mitigation available (workaround). Incident Response and
    Impersonation Protection, "Remediated" on 25 November, are now listed as not affected.
  - Synology SA-26:20 (revisions of 24 to 26 November, missed by earlier runs): DSM 7.1 to 7.4,
    BeeStation OS 1.5 and APM 1.0 to 2.0 move from workaround to fixed. DSM Enterprise 1.0 is
    still in progress.
  - Debian 12 (bookworm) moves to fixed in 1.22.1-9+deb12u11 (DLA-4918-1).
- **Status changes, Java4Shell:**
  - Fortinet FG-IR-26-278 (updated 30 November): FortiClient EMS moves from under investigation to
    not impacted; 46 products are still under investigation.
  - Splunk SVD-2026-1102 (updated 30 November): AppDynamics On-Premises EUM Server (26.7.3) and
    AppDynamics Private Synthetic Agent (26.11.0, pre-built Docker images) are now fixed. Splunk
    Cloud Platform stays unaffected; Splunk says its Java update there is done.
  - Cisco's advisory v1.5 (30 November) adds planned fix releases: Smart PHY 27.1 (March 2027),
    Secure Workload 4.1 (February 2027), Crosswork Workflow Manager 3.0 (December 2026), Ultra
    Cloud Core SMI 2027.01.1 (January 2027), Intersight Virtual Appliance 1.1.9 (new bug
    CSCwx94266) and Optical Network Planner 27.2.1. It dates Cisco IQ 1.3.2 to December 2027 as
    printed, and Finesse, UCCE Cloud Connect and Unified Intelligence Center 15.0(1)SU3 to January
    2027. Optical Networking Controller's bug ID is corrected to CSCwx86810. All stay affected.
- **KEV:** the cisagov/kev-data CSV is unchanged (1,808 entries, newest added 27 November).
  CISA's own feed (1,810, released 30 November) adds TYPO3 CMS CVE-2026-125160 and Rejetto HFS
  CVE-2026-61500. TYPO3 CMS appears in one stored inventory (Extreme Networks ExtremeGuest 6.0.0),
  one short of the two the watchlist needs, and no inventory lists Rejetto HFS; neither is added.
  393 of 448 tracked CVEs are in KEV.
- **Scores:** EPSS stays at 30 November (fetched by the refresh workflow that evening); FIRST.org
  had not published 1 December scores when the run started (00:24 UTC). Since the last daily
  watch's 29 November scores, Chromium CVE-2026-11645 moves from low to medium (0.97% to 1.08%);
  the largest rise is Axis 1.x CVE-2026-90436, 2.7% to 6.6%. No CVE crossed 10% or 50%.
- **Still open, for a decision (carried over):** VMSA-2026-0011's ESX flaws CVE-2026-123910 and
  CVE-2026-123911, Ruby2Shell, EDK II CVE-2026-97631, phpAfterShell, Idunno.AntiCsrf, Apache
  XML-RPC as a component, SAP NetWeaver as a vendor engine, and which PHP2Shell vendors to reopen.
- **No change:** Atlassian's Data Center post (25 November update; the advisory is due by end of
  day Pacific on 1 December, after this run), FG-IR-26-279 (26 November), JetBrains, Trend Micro
  (20 November), Hitachi Vantara's main alert (23 November), Quarkus (25 November, builder images
  still on the workaround), DigiCert, Elastic, Keycloak, KNIME, SonarSource, CloverDX and
  OvalEdge.
- **Not read:** Arista (HTTP 406), and Citrix and F5 K000163926, which need a browser this run did
  not have. Axis 1.x, vCenter and Check Point rows are all fixed and were not reopened.
- **Considered and left out:** Apache Tomcat CVE-2026-133325 (cluster TLS-PSK over TLS 1.3 in
  three releases; no exploit or name), Chrome CVE-2026-134401 (critical, in Chrome's Variations
  code, not reported exploited), and Juniper Session Smart Conductor CVE-2026-103406 (one product;
  only an aggregator calls it exploited, so that claim was skipped as secondary).

## 2026-12-01: Practitioner edition of the deck, and a two-audience "Why it matters" tab

- **New deck:** "Are We Affected? Answer on Day One" (`docs/presentations/xenolith-practitioner.*`,
  14 slides) for the people who answer the question: the three-day deadline, day one by lookup
  versus by ticket, what one lookup shows, limits, objections heard at work, three steps for this
  week, and a slide to take to a manager.
- **Tab:** opens with a choice of two starting points, and adds a practitioner's guide ahead of
  the case for transparency. Both decks are linked.

## 2026-12-01: "Why it matters" tab and conference deck, version 2.0

A red-team review of the argument, and of how practitioners and vendors receive it, narrowed the
claims. The tab, the deck (`docs/presentations/`, now 22 slides) and its PDF carry the same changes.

- **Claim narrowed:** transparency shortens the response. It does not prevent a supply-chain
  compromise (SolarWinds, xz), and it only works when the record is accurate and used. "Three
  failures, one root cause" and "transparency is a competitive edge" are gone.
- **Objections answered:** attacker roadmap, SBOM quality, SolarWinds, IP, low use, and presence
  versus exposure, each with what is true in it.
- **Current rules:** CISA's 2026 minimum elements (final, 29 July 2026), the EU CRA reporting duty
  in force since 11 September 2026, and BOD 26-04.
- **Fresh evidence:** two weeks of Java4Shell statements from the census (565 products, 59
  suppliers, 78 still under investigation on day 14).
- **Limits stated:** the scanner's test corpus was chosen where makers publish ground truth, and a
  documentation mismatch is not a vulnerability.
- **The ask:** start with affected / not affected statements, then SBOMs.

## 2026-12-01: SSVC decision, sightings, VEX export, change feed, backtest

- **SSVC decision:** each assessed CVE shows CISA's tree outcome (Track, Track*, Attend, Act) for
  low, medium and high mission and well-being impact.
- **Sightings:** counts from CIRCL's Vulnerability-Lookup for the CVEs on the Threats tab, with the
  number marked as exploitation and how many in the last 30 days. Counts only, linked to CIRCL.
- **VEX export:** every component's vendor statements as a CycloneDX 1.6 VEX file under
  `docs/data/vex/`, linked from the component page. Compiled by the census, not issued by vendors.
- **Feeds:** each logged change (KEV listing, new CISA assessment, deadline change, new exploit
  entry) is now a feed entry.
- **Backtest of score 1.2:** before a KEV listing, CISA's Exploitation answer was "none" for 54 of
  63 watchlist CVEs, and the new severity mix predicted a listing no better than CVSS alone.
  Details in SCORING.md.
- **BOD 26-04 table:** checked against CISA's own "Remediation Timelines" graphic; all 16 rows match.

## 2026-12-01: CISA assessment, federal deadlines, exploit flags, change history

- **CISA assessment on every card:** the three SSVC answers CISA publishes through Vulnrichment
  (exploitation, automatable, technical impact) with the date assessed, read from the CVE record
  and compared weekly with CISA's Vulnrichment repository. 439 of 448 watchlist CVEs have one.
- **Federal deadline (BOD 26-04):** each assessed CVE shows the directive's deadline for an
  internet-facing asset and for an internal one, with forensic triage where required.
- **KEV detail:** due date, required action and the forensic-triage flag, from the KEV JSON.
- **Public exploit code:** Metasploit modules, Nuclei templates and Exploit-DB entries, as flags.
- **EU exploited list:** ENISA's list, shown when an EU source lists a CVE that CISA KEV does not.
- **Weakness and links:** CWE names, and patch, advisory and exploit links tagged in the CVE record.
- **Threat score 1.2:** severity is now CVSS (9) plus CISA's automatable (3) and total-control (3)
  answers; a CISA or EU assertion of exploitation outside KEV earns the full non-KEV points; ties
  go to forensic triage, then the shorter deadline, then public exploit code. See SCORING.md.
- **What changed:** each build logs changes per CVE to `data/history/changes.jsonl`; cards and the
  Threats tab show the newest.
- **All scored CVEs:** a filterable list (KEV, forensic triage, 3-day deadline, automatable, total
  control, public exploit code, no fix) and `docs/data/cves.csv`.
- **Command:** `python -m xenolith enrich`, run daily after `kev`.

## 2026-11-30: Threat score

The Threats tab is now ranked by one score from 0 to 100, and every CVE on the watchlist carries it.

- **Score:** exploitation (40), recency (25), reach (20) and severity (15). The method is
  `xenolith/scoring.py`, described in [SCORING.md](SCORING.md) and on the site's "How the score
  works" page, which replaces the old "How this list is built" note.
- **LEV:** flaws not in CISA KEV get a LEV value (NIST CSWP 41) from their EPSS history, kept in
  `data/spine/epss_history.json` by `python -m xenolith epss`. LEV, EPSS or a sourced report,
  whichever is highest, sets their exploitation points, capped below a KEV listing.
- **Top 15:** the list is the 15 highest scores, with no "show more". Flaws lose recency points
  from day 14 to day 60 and move down to "Next in line" (was "Not exploited yet, worth watching"),
  which shows the next 10 scores.
- **Where the score shows:** beside each rank on the Threats tab, as a tile on each CVE card with
  its breakdown, in every CVE table, and beside each incident on a component page. The feeds carry
  it too.
- **Command:** `python -m xenolith score [CVE ...]` prints the ranking or one CVE's parts.
- **90-day limit (method 1.1):** a flaw whose newest development is more than 90 days old leaves
  the top 15 whatever its score and shows under "Next in line", so the tab holds this quarter's
  flaws only.

## 2026-11-30: Daily watch

No newly exploited flaw in a watchlist component, and CISA added nothing to KEV over the weekend.
One CVE added to vCenter, with six rows (1,062 statements in all); no existing row changed.

- **Added, vCenter:** CVE-2026-123903 from VMSA-2026-0011, the second authentication bypass in the
  VMware Directory Service, reached over LDAP (CVSS 9.8, no workaround). It is its own incident
  beside the exploited flaws. Earlier runs held it back because only one report claimed a proof
  of concept; Rapid7's post of 25 November says Rapid7 confirmed that the public proof of concept
  bypasses authentication, so vCenter Server carries demonstrated_preauth from that post. Rapid7
  reports no attacks. Five vendor rows from the advisory (vCenter Server, Cloud Foundation,
  vSphere Foundation, Telco Cloud Platform, Telco Cloud Infrastructure, all fixed; vCenter 8.0 U3m
  from VMSA-2026-0009 already fixes it) and the Rapid7 row. EPSS 9.2%.
- **KEV:** the cisagov/kev-data CSV has caught up with CISA's own feed (1,808 entries, newest
  added 27 November). No tracked CVE entered KEV (393 of 448).
- **Scores:** EPSS stays at 29 November; FIRST.org had not published 30 November scores when the
  run started (00:24 UTC). Since the last daily watch's 27 November scores, no tracked CVE changed
  band; the largest rise is SnakeYAML CVE-2022-1471, 54% to 62%.
- **Still open, for a decision:**
  - VMSA-2026-0011's ESX flaws CVE-2026-123910 and CVE-2026-123911 (code execution over the
    network on ESX). ESX is not on the watchlist and no exploit is reported.
  - Carried over: Ruby2Shell, EDK II CVE-2026-97631, phpAfterShell, Idunno.AntiCsrf, Apache
    XML-RPC as a component, SAP NetWeaver as a vendor engine, and which PHP2Shell vendors to
    reopen.
- **No change:** Java4Shell: Atlassian's Data Center post (25 November update; the advisory is
  still due 1 December), Fortinet's FG-IR-26-278 (27 November), Cisco (v1.4 of 23 November),
  Citrix (20 November), Arista (rev 1.0), Splunk (25 November), both Hitachi Vantara alerts
  (23 November), Trend Micro (20 November), Tenable, DigiCert, Elastic, Keycloak, KNIME, OvalEdge,
  JetBrains, SonarSource and the other vendor pages behind Java4Shell rows. Check Point's sk185169
  (24 September), Broadcom's VMSA-2026-0009.1, CONFSERVER-104610 and Rapid7's Axis report. Cisco,
  Citrix, Arista, Check Point and Broadcom pages were rendered in the browser.
- **Not read:** Esri, Mimecast and TuxCare (HTTP 403); Sophos (the server closed the connection).
- **Skipped as secondary or out of scope:** the Linux nfsd flaw CVE-2026-99362 ("NFS2ROOT"), which
  one aggregator lists as exploited with no primary source, and the kernel stays off the
  watchlist; the Erlang/OTP TLS client flaw CVE-2026-124286 (skipped certificate checks, not
  exploited).

## 2026-11-28: Daily watch

No newly exploited flaw in a watchlist component. 33 rows updated and 2 added (1,056 statements in
all), each read on the vendor's own page; most are NGINX2Root rows, rechecked as carried over
from earlier runs.

- **Status changes, NGINX2Root:**
  - Fortinet's FG-IR-26-279 (updated 26 November) moves 20 products from under investigation to
    not impacted, among them FortiADC, FortiAnalyzer, FortiManager, FortiSandbox, FortiSIEM,
    FortiNDR and FortiWeb, plus FortiSwitchAX (now listed as FortiSwitchAX-Fixed and -Chassis).
    FortiEdge Cloud and the newly named FortiVoice Cloud are fixed on Fortinet's side. 29
    products are still under investigation.
  - Barracuda (updated 25 November): BarracudaONE, Cloud-to-Cloud Backup, CloudGen Firewall, RMM,
    Managed Security Awareness Training and Sonian move from under investigation to not
    affected. Incident Response and Impersonation Protection move from workaround to fixed, since
    Barracuda says it has fixed the hosted service.
  - Palo Alto Networks (updated 24 November): all PAN-OS and Panorama fixed builds are out, PAN-OS
    11.1 and 10.2 are named not affected, and the advisory says the other three NGINX2Root CVEs
    hit the same versions, so the two rows now carry all five CVEs.
- **Java4Shell:** Fortinet's FG-IR-26-278 (updated 27 November) adds a list of products on which
  it says exploitation is "not practically feasible": FortiAnalyzer VM64, added as not affected
  with that wording in the note, and FortiAnalyzer 3750G, which the same page still lists as
  under investigation and so keeps that status. The other 46 products under investigation are
  unchanged.
- **KEV:** the cisagov/kev-data CSV still ends at 25 November (1,805 entries), but CISA's own
  JSON feed (1,808, released 27 November) adds GeoServer CVE-2026-120705 and CVE-2026-129243
  and Drupal core CVE-2026-136716. Neither product is in a stored inventory, so neither is
  added; the KEV file stays on the CSV until the mirror catches up.
- **Scores:** EPSS stays at 27 November; FIRST.org had not published 28 November scores when the
  run started (00:24 UTC). Since the last daily watch's 26 November scores, Brotli
  CVE-2026-111497 (Node2Shell) rose from 33% to 99.99% and Check Point CVE-2026-93616 from 21% to
  91.6%; both were already in KEV. Java4Shell rose from 59% to 73% with no exploitation report
  that names a product. Chromium CVE-2026-11645 fell from medium to low. No tracked CVE entered
  KEV (393 of 447).
- **Still open, for a decision:**
  - Ruby2Shell (CVE-2026-132825, Ruby before 3.3.14, 3.4.13 and 4.0.10): named, and Ruby is in
    eight stored inventories, but the CVE record scores it 7.4 as a local flaw, it needs text in
    a legacy encoding, and no attacks are reported. The name "ruby" also needs care, since many
    gems start with it.
  - EDK II network boot flaw CVE-2026-97631 (CVSS 4.0 9.5): several firmware vendors have
    advisories, and EDK II is in two stored inventories (NetApp ONTAP, Extreme ONE OS), but the
    CVE record has no version data and fixes ship as each vendor's BIOS builds, so a version
    check would mean little. Not exploited.
  - Carried over: VMSA-2026-0011's vCenter CVE-2026-123903 (public proof of concept claimed in
    one report, no exploitation; Google's GCP-2026-091 relays it), phpAfterShell,
    Idunno.AntiCsrf, Apache XML-RPC as a component, SAP NetWeaver as a vendor engine, and which
    PHP2Shell vendors to reopen.
- **No change:** Atlassian's Data Center post (26 November), Cisco (v1.4 of 23 November), Palo
  Alto Networks' Java4Shell page (20 November), PAN-SA-2026-0015 and the PHP2Shell advisory,
  Splunk (25 November), Keycloak, PaperCut (24 November), OvalEdge (still 20 November), Trend
  Micro, Arista (rev 1.0), Citrix (20 November), both Hitachi Vantara alerts (23 November),
  Elastic, DigiCert, KNIME, Google GCP-2026-082 (23 November), Oracle's CSPU (rev 1), Barracuda's
  Java page; Broadcom's VMSA-2026-0009.1 (the page shows 26 November, the advisory text is
  unchanged), Check Point's sk185169, CONFSERVER-104610, Rapid7's Axis report and GreyNoise's GT13
  post. Atlassian, Cisco, Citrix, Check Point, Broadcom and Fortinet pages were rendered in the
  browser.
- **Not read:** F5's K000163926 (renders empty). Esri and Mimecast were not retried.
- **Skipped as secondary or out of scope:** Java4Shell probes (GreyNoise and a weekly digest
  report attack-shaped requests and honeypot hits, tied to no product, and a vendor's claim of
  active exploitation that cites no incident); the Mongoose embedded library flaws (the name
  collides with the Node.js Mongoose package in the stored inventories, and nothing is
  exploited); the unpatched Cacti guest-access zero day (no CVE, not exploited, not in a stored
  inventory).

## 2026-11-27: Daily watch

No newly exploited flaw in a watchlist component. Three Java4Shell rows and one PHP2Shell note
updated (1,054 statements in all), each read on the vendor's own page. Java4Shell
(CVE-2026-114938) is part of this watch now that its separate daily recheck has ended.

- **Status changes, Java4Shell:** Atlassian's Data Center post (updated 26 November) now lists
  Bamboo 10.2.27 and 12.1.14 beside 13.0.2, so every Bamboo line has a fix, and Confluence
  10.2.22 beside 9.2.30, with 11.1.0 due next week. It gives the Bitbucket 9.x fix as 9.4.28 (the
  row said 9.2.28). The security advisory is still planned for 1 December.
- **PHP2Shell on PAN-OS:** Palo Alto Networks' bulletin PAN-SA-2026-0015 (25 November) says
  attackers chained PHP2Shell with the Linux kernel flaw Fragnesia (CVE-2026-46300) to get root
  on firewalls with an internet-facing management interface; a PAN-OS fixed for PHP2Shell is
  protected. The PAN-OS row (already exploited) now says so. CVE-2026-46300 itself is not added:
  it is a kernel CVE, and the kernel stays off the watchlist.
- **KEV entries of 25 November left off the watchlist** (none were added on 26 November; 1,805
  in all): Juniper Session Smart Conductor and Router CVE-2026-103406 (a flaw in Juniper's own
  provisioning code; Session Smart is not Junos), Vates Xen Orchestra CVE-2026-133469, Danfoss
  AK-SM 800A (three) and Mitel MiCollab (five), all one product each.
- **Scores:** EPSS stays at 26 November; FIRST.org had not published 27 November scores when the
  run started (00:24 UTC). EPSS fell across the board on 25 November with the same model version
  (v2026.06.15): CVEs scored 50% or more, over all of EPSS, went from 4,446 to 3,412. Since the
  last daily watch's 24 November scores, 116 tracked CVEs changed band, all down but one, and
  tracked CVEs at 50% or more went from 209 to 164 (Ivanti CVE-2025-22457 100% to 41%, PHP2Shell
  CVE-2026-109618 100% to 45%). The exception is Check Point CVE-2026-16232, 3.5% to 78.9%. No
  tracked CVE entered KEV (393 of 447).
- **Still open, for a decision:**
  - VMSA-2026-0011 (24 November): a second vCenter authentication bypass a week after the
    exploited one, CVE-2026-123903 (CVSS 9.8, in the VMware Directory Service), plus ESX code
    execution flaws CVE-2026-123910 and CVE-2026-123911. Broadcom reports no exploitation; the
    vCenter entry holds exploited flaws, so it is not added yet.
  - phpAfterShell (CVE-2026-126714, fixed in PHP's 19 November releases): named, and in the
    default files session handler, but code execution needs a gadget chain in the app or a
    second, undisclosed bug, and no attacks are reported. It was left out on 19 November with
    CVE-2026-115560; Google's GCP-2026-090 treats it as critical.
  - Carried over: Idunno.AntiCsrf, Apache XML-RPC as a component, SAP NetWeaver as a vendor
    engine, which PHP2Shell vendors to reopen, and a recheck for the NGINX2Root rows.
- **No change:** Cisco (v1.4 of 23 November), Fortinet (23 November), Citrix (20 November),
  Arista (rev 1.0), Hitachi Vantara (both alerts 23 November), Keycloak (19 November), Elastic
  (9.6.0 not out), Google GCP-2026-082 (23 November), Quarkus (25 November, closed on its side),
  OvalEdge (still 20 November; the update it promised for 25 November has not appeared),
  SonarSource, CloverDX, Splunk (25 November), Trend Micro, DigiCert, KNIME, Exalate, Tenable,
  Broadcom's EEM article, Apache Kafka, JetBrains, PaperCut (24 November); Check Point's sk185169
  and sk1000362, GreyNoise's GT13 post; Broadcom's VMSA-2026-0009.1.
- **Not read:** Esri's post and Mimecast's trust center (HTTP 403); F5's K000164290 (the page
  errors in the browser). Atlassian's post, Citrix, Arista, Check Point and Broadcom pages are
  drawn in the browser and were rendered.
- **Skipped as secondary or out of scope:** GeoServer exploitation of CVE-2026-120705 (watchTowr
  quoted by Cyber Daily; GeoServer is in no stored inventory); the new Drupal core flaw
  CVE-2026-136716 (Drupal is in no stored inventory); the musl-only OpenSSH bug, which GreyNoise
  still tracks.

## 2026-11-25: Java4Shell recheck

Last run of the daily recheck of vendors still pending on Java4Shell (CVE-2026-114938). 27 new
statements and 10 updated rows (496 Java4Shell statements in all), each read on the vendor's own
page.

- **Status changes:**
  - Atlassian (post updated 25 November) has released Data Center builds with a fixed Java: Jira
    and Jira Service Management 10.3.28 and 11.3.14, Bitbucket 9.2.28, 10.2.10 and 10.5.3,
    Confluence 9.2.30, Bamboo 13.0.2, and new Crowd Docker images. All six Data Center rows move
    from workaround to fixed. Confluence 10.2.x and Bamboo 10.2.x and 12.1.x releases are still to
    come and stay on the JVM flag until then; Crowd installers run on the customer's Java. Atlassian
    will publish a security advisory on 1 December.
  - Splunk SVD-2026-1102 (updated 25 November): AppDynamics Python Agent (26.7.3) and PHP Agent
    (26.9.1) move from affected to fixed.
- **New products from vendors already tracked:**
  - Splunk: AppDynamics Apache Web Server Agent (fixed in 26.9.1) and Splunk UBA (affected, fix in
    progress) were added to the affected list on 25 November.
  - JetBrains (security blog, 24 November): updates for the IDEs, ReSharper, Gateway and the
    Toolbox App turn the vulnerable Base64 intrinsic off by default. These 14 rows are marked fixed,
    as CloudBees CI and Logstash were for the same approach. JetBrains Runtime itself stays affected
    until new JBR builds carry the upstream fix; the HTTP Client CLI is named as affected with no
    update listed.
  - BellSoft: Liberica Native Image Kit 23.0.14.1, 23.1.13.1 and 25.0.5.1 (24 November) carry the
    fix.
  - ManageEngine: its cloud services post (19 November) says the mitigation and patched JDKs are
    rolled out and customers need do nothing.
  - Appian's KB-2445 adds 26.10.107.0 to the fixed self-managed releases.
- **New vendors:**
  - SonarSource (advisory on Sonar's community forum, posted by Sonar staff, updated 25
    November): SonarQube Server fixed in 2026.5.6, 2026.1.9 LTA and 2025.4.12 LTA (the images carry
    a fixed Java; ZIP installs need their own Java updated); Community Build and the MCP Server on
    the JVM flag; SonarScanner runs on the CI agent's Java.
  - CloverDX (KB article updated 25 November): Server fixed in Docker images 7.6.2.1, 7.5.1.1,
    7.4.2.1 and 7.3.1.1 and Marketplace 7.6.2; Designer and the evaluation Server Bundle (fix in
    7.7.0, due 15 December) on the JVM flag.
- **No change:** Cisco (v1.4 of 23 November, every fix TBD), Keycloak (19 November; Operator still
  on the workaround), Elastic (9.6.0 and Cloud Hosted's JDK update not out yet), PaperCut (25.x
  still without a fix), Sophos (v5 of 20 November), Arista (rev 1.0, eight platforms in triage),
  Barracuda, Fortinet (23 November, 47 under investigation), Hitachi Vantara (both alerts 23
  November), Citrix, Trend Micro (Deep Discovery Inspector patch due 4 December), Google
  GCP-2026-082 (23 November), Palo Alto Networks, Okta, Dynatrace, DigiCert, KNIME, Exalate,
  Jenkins, CloudBees, Broadcom's EEM article, Oracle's CSPU (still revision 1), Quarkus (now calls
  the incident closed on its side; builder images stay on the flag), OvalEdge (the update it
  promised for 25 November had not appeared).
- Exploitation unchanged: not in CISA KEV (1,795 entries, no additions since 24 November). Sophos
  notes reported exploit attempts but no confirmed success; Atlassian, JetBrains, Palo Alto
  Networks, Arista and PaperCut know of no malicious use.
- **Not read:** Esri's post, Mimecast's trust center and Azul's support article (HTTP 403), so
  their rows are unchanged; F5's K000164290 (drawn in the browser, not rendered this run); MuleSoft's
  knowledge article on Salesforce Help (drawn in the browser). Sophos' and Arista's advisories were
  read through the search tool's fetcher.
- **Not added:** Salesforce's blog (still assessing, no product named); securityonline.info's
  affected-products list (secondary; its Siemens entries already come in through Siemens' CSAF
  feed); Akamai's patch analysis; ManageEngine's Patch Manager guidance posts; the Canadian Cyber
  Centre's JFrog alert AV26-867 (older Artifactory CVEs, not this one).
- Still silent: Ping Identity, JFrog (no product statement), Broadcom's VMware Tanzu and Symantec
  products, IBM (none of the 18 bulletins the search found names the CVE), Oracle's own products,
  SAP and SapMachine.

## 2026-11-25: Daily watch

One newly reported compromise in a watchlist component: Check Point management servers, through
an older KEV flaw the watchlist had missed. 3 new statements (1,027 in all), each read on the
source's own page.

- **Added to the watchlist:** CVE-2026-16232 joins Check Point Gaia's KEV incident. It is an
  authentication bypass in the SmartConsole login of Security Management and Multi-Domain
  Security Management servers: anyone who can reach the server, where Trusted Clients are not
  restricted, gets full admin rights. CISA has listed it since 22 July 2026, but under the
  product name "SmartConsole", which is likely why it was missing beside the other five Check
  Point KEV entries. It now tops the Threats list.
- **Exploitation, new:** GreyNoise (23 November) describes an untracked actor, GT13, that took
  data from 24 Check Point Security Management servers at 22 organisations between 17 October
  and 2 November, and at one victim used CVE-2026-16232 to run more than 100 management tasks:
  copying the firewall database and internal CA, minting a certificate, unloading policies.
  GreyNoise expects the access is still in use. Quantum Security Management is marked exploited
  from that report.
- **New statements (sk185169, last modified 24 September):** Quantum Security Management and
  Multi-Domain Security Management, fixed in Jumbo Hotfix Take 36 (R82.10), 118 (R82) and 158
  (R81.20); no fix listed for R81.10, R81 and older. Check Point says the flaw was exploited at a
  handful of customers but not on which of the two products, so the multi-domain row carries no
  level. The page is drawn in the browser and was rendered.
- **KEV entries of 23 and 24 November left off the watchlist:** MONAI Label CVE-2026-133968,
  N-able Mail Assure CVE-2026-134624 and Optimizely Web Experimentation CVE-2026-132224 (one
  product each); Drupal core CVE-2026-132165 (no stored inventory lists Drupal); Idunno.AntiCsrf
  CVE-2026-131914, listed for a decision below.
- **No change:** Broadcom's VMSA-2026-0009.1 (20 November); Atlassian's CONFSERVER-104610 (17
  November); Rapid7's Axis report (19 November); Check Point's sk1000362 (12 November) and blog
  advisory (15 November). GreyNoise also saw GT13 fire exploit scripts at NetScaler, Ivanti
  Connect Secure and vCenter inside one victim's network; all are old KEV flaws whose products
  are already marked exploited, so nothing was added.
- **Scores:** FIRST.org had not published scores for 25 November when the run started (00:24
  UTC), so EPSS stays at 24 November. Since the last daily watch (22 November scores):
  Java4Shell CVE-2026-114938 crossed 50% on 23 November (45.6% to 57.3%, now 59.3%); Ivanti
  Connect Secure CVE-2021-22893 went from 47.5% to 88.8% and NetScaler CVE-2020-8195 from 33.0%
  to 63.9%, both already in KEV. CISA KEV has 1,795 entries; 393 tracked, the new one being
  CVE-2026-16232.
- **Still open:**
  - Idunno.AntiCsrf: an abandoned ASP.NET anti-CSRF module (last release 2008) that Mandiant
    (MNDT-2026-0048) saw exploited; CISA notes it may be inside other products. No stored
    inventory lists it and no vendor has named a product that ships it.
  - Carried over: Apache XML-RPC as a component, SAP NetWeaver as a vendor engine, which
    PHP2Shell vendors a daily run should reopen, and a recheck for the NGINX2Root rows.
- **Not read:** the CVE Brief archive page for 24 November (client error).
- **Skipped as secondary only:** news reports of the GreyNoise campaign (the GreyNoise post is
  cited instead) and of the AntiCsrf exploitation (Mandiant's disclosure was read).

## 2026-11-24: Java4Shell recheck

Daily recheck of vendors still pending on Java4Shell (CVE-2026-114938). 16 new statements and 13
updated rows (469 Java4Shell statements in all), each read on the vendor's own page.

- **Status changes:**
  - PaperCut (advisory updated 24 November): NG/MF 26.0.7 is out with a fixed Java, so the
    Application Server and Site Server move from workaround to fixed. 25.x has no fix yet and
    stays on the service.conf mitigation; the rows say so.
  - Splunk SVD-2026-1102 (updated 24 November) names fixed releases. AppDynamics On-Premises
    Virtual Appliance (26.7.2), Analytics Agent (26.10.2), Machine Agent (26.8.1) and Database
    Agent (26.7.2) move from affected to fixed; Events Service and Enterprise Console (26.7.4) from
    workaround to fixed. Splunk Attack Analyzer goes from affected to workaround: Splunk has
    deployed a mitigation on the hosted service but names no fix. EUM Server, Private Synthetic
    Agent, Python Agent and PHP Agent are still in progress.
  - Appian (KB-2445): self-managed Appian moves from affected to fixed, with a fixed release on each
    supported line from 24.4.2182.0 to 26.9.257.0.
- **New products from vendors already tracked:**
  - Splunk: AppDynamics On-Premises Controller (fixed in 26.7.4) and Splunk Observability Cloud
    (affected, fix in progress) were added to the affected list on 24 November; Splunk Enterprise
    Security was added as unaffected. Splunk OpenTelemetry Collector and Synthetics Runner, listed
    as unaffected on the advisory but missing from the census, are added too.
  - Hitachi Vantara now has a separate Ops Center alert (Solution 261120170710497, updated 23
    November). Common Services, Administrator, Configuration Manager and the Analyzer's Virtual
    Storage Software Agent and Adapter are affected; Hitachi's remedy is to swap in a fixed Amazon
    Corretto yourself (21.0.13.1.2 or 17.0.21.1.2), and no release bundles one, so they go in as
    workaround, as Broadcom's EEM did. The Analyzer's Probe and Detail View is affected only on
    Java 17.0.6 or later and has the JVM flag as a temporary mitigation. The not-affected Automator
    and Analyzer (Server, RAID Agent, Viewpoint) rows now cite this alert (Corretto 11).
  - Dynatrace (update of 24 November): an interim JVM flag for private Synthetic locations not yet
    upgraded; the row stays fixed.
- **New vendors:**
  - Paessler (advisory modified 20 November): PRTG Network Monitor, PRTG Enterprise Monitor and
    PRTG Hosted Monitor not affected.
  - Hootsuite (trust center notice, 18 November): Hootsuite and Lumen by Talkwalker not affected;
    the CPU feature the exploit needs isn't in its environments.
- **No change:** Cisco (still v1.4 of 23 November, every fix TBD), Atlassian (post edited 24
  November; Data Center releases with the fixed Temurin still "in coming days"), Keycloak (19
  November; Operator still on the workaround), Fortinet (23 November, 47 under investigation),
  Arista (rev 1.0), Hitachi Vantara's main alert (23 November), Citrix (20 November), Sophos (v5 of
  20 November), Trend Micro (20 November), Barracuda, DigiCert, KNIME, Exalate, OvalEdge (next
  update due 25 November), Elastic (9.6.0 and Cloud Hosted's JDK update still to come), Google
  GCP-2026-082 (23 November; Dataproc and Distroless still on the mitigation), Okta, Palo Alto
  Networks, Jenkins, CloudBees, Apache Kafka, Quarkus, BellSoft, Broadcom's EEM article, Tenable,
  Sonatype.
- Exploitation unchanged: probing and exploit attempts, no confirmed compromise. Not in CISA KEV
  (1,795 entries; the 24 November additions are Optimizely, Idunno AntiCsrf and Drupal core).
  PaperCut (24 November) and Fortinet still report no known exploitation.
- **Not read:** Mimecast's trust center and Esri's post (HTTP 403), so their rows are unchanged.
  F5's K000164290 (Oracle Java CVE-2026-114938) is a script-drawn page that neither plain fetching
  nor the search tool's fetcher renders, so F5 has no Java4Shell statement yet. Sophos' advisory (dropped
  connection) and Arista's (HTTP 406) were read through the search tool's fetcher.
- **Not added:** SecurityWeek, SC World, eSecurityPlanet and Previdian reports of exploit attempts
  (attempts have been noted since 19 November; none confirms a compromise); a news site's affected-products list;
  GitLab's and Datadog's posts (detection guidance, not statements about their own products);
  Check Point's IPS protection CPAI-2026-18722; an open Camunda GitHub issue about its 7-to-8
  Diagram Converter (an issue, not a statement).
- Still silent: Ping Identity, JFrog (no product statement), Broadcom's VMware Tanzu and Symantec
  products, IBM (none of the 18 bulletins the search found names the CVE), Oracle's own products
  (the CSPU is still at revision 1), SAP and SapMachine, JetBrains Runtime and the IDEs.

## 2026-11-23: Java4Shell recheck

Daily recheck of vendors still pending on Java4Shell (CVE-2026-114938). 43 new statements and 17
updated rows (453 Java4Shell statements in all), each read on the vendor's own page.

- **Status changes:**
  - Elastic shipped its fixes. Elasticsearch 8.19.26, 9.4.10 and 9.5.7 bundle JDK 27.0.1.1;
    Logstash 8.19.26 and 9.5.7 start the JVM with the Base64 intrinsic off; ECE 4.2.2 and 3.8.7
    turn it off for the clusters they host. All three move from workaround to fixed (9.6.0 is still
    to come). The advisory text itself still says "upcoming"; the release notes and the published
    artifacts say otherwise.
  - Google: Dataflow (service-side flag on Google-provided workers since 20 November, patched JDK
    in Beam 2.78.0 worker images) and Cloud Composer (composer-2.18.2-airflow-2.11.1 and three Gen 3
    builds, release notes of 20 November) move from workaround to fixed. GCP-2026-082 linked both on
    23 November. Dataproc's images are still in progress.
  - Barracuda: Data Inspector, WAF-as-a-Service and Active DDoS Protection go from under
    investigation to not affected, so all 35 products now have a final status. The page still shows
    18 November as its last update, so the change may have been there since then unnoticed.
  - Hitachi Vantara (alert updated 23 November): HCP for Cloud Scale is now not affected.
  - Fortinet FG-IR-26-278 (updated 23 November): 14 FortiAnalyzer models are now not impacted; the
    FortiAnalyzer 3750G gets its own row, still under investigation. 47 products remain under
    investigation.
- **New products from vendors already tracked:**
  - Cisco advisory v1.4 (23 November): Unified Contact Center Express added as affected (bug
    CSCwx86840). Every fixed release is still TBD; nothing else changed.
  - Atlassian (post updated 23 November): Cloud products remediated, new row. The six Data Center
    rows stay on the workaround: Temurin's fixed builds are out and Atlassian says Data Center
    releases bundling them follow "in coming days".
  - Okta: the gateway row now follows Okta's own Access Gateway advisory (20 November): versions
    before 2026.45.1 run an affected Java 21.
- **New vendors:**
  - Arista Networks (Security Advisory 0228, 19 November): 17 not affected, among them EOS,
    CloudVision as-a-Service, AGNI, the Wi-Fi access points, the NDR platform and VeloCloud; 8 under
    triage: CloudVision Portal and Appliance, CV-CUE cloud, Converged Cloud Fabric and the four DMF
    appliances.
  - Appian (KB-2445): Appian Cloud fixed; self-managed Appian affected, hotfix due 24 November.
  - KNIME: Business Hub on-premises on a workaround (it uses Keycloak), bugfix releases for 1.17 to
    1.19 to follow; Business Hub SaaS not affected; Analytics Platform on the JVM flag; KNIME Server
    runs on the customer's Java. KNIME's statement is undated, so the rows carry the date it was read.
  - Exalate (18 November): hosted service and Table Grid not affected; the Jira Data Center app
    follows Jira's Java; the self-hosted node Docker image is on the JVM flag until new images ship.
  - Esri (ArcGIS Trust Center post, modified 20 November): ArcGIS Web Adaptor (Java Platform) and
    the ArcGIS Enterprise SDK run on the customer's Java. Esri names no other product yet.
  - Trend Micro (KA-0025110, status as of 20 November): Deep Discovery Inspector affected, patch due
    4 December; Deep Discovery Analyzer affected, no date.
  - N-able: N-central 2026.4 HF4 (21 November) updates its Java package and is fixed.
- **No change:** Splunk (20 November), PaperCut (26.0.7 still not in the 26.0 release history),
  Keycloak (Operator still on the workaround), Sophos (v5 of 20 November), Citrix (19 November),
  Palo Alto Networks (20 November), Jenkins, DigiCert, Tenable, Quarkus, Apache Kafka, Sonatype,
  BellSoft, Broadcom's EEM article, OvalEdge (next update due 25 November). Dynatrace says its
  analysis is finished (23 November) with no new products. Okta's main notice was updated on 23
  November but only points to the gateway advisory.
- Exploitation unchanged: not in CISA KEV (1,790 entries, last additions 20 November). Cisco (23
  November), Fortinet (23 November), Arista and Sophos all say they know of no malicious use.
- **Not read directly:** Mimecast's trust center (HTTP 403), so its row is unchanged. Fortinet's
  advisory (HTTP 500 and dropped connections), Esri's post (HTTP 403), Arista's advisory (HTTP 406)
  and Sophos' advisory (dropped connection) were read through the search tool's fetcher.
- **Not added:** a news aggregator's affected-products table marks Java4Shell as exploited, which no
  vendor or CERT supports. Check Point's blog covers IPS and WAF protections, Trend Micro's list of
  "demonstrated RCE targets" repeats Calif's, and ManageEngine's Patch Manager posts are patching
  guidance; none is a product statement. SAP KBA 3762497 concerns older Java CVEs, not this one.
- Still silent: Ping Identity, JFrog (no product statement; its advisory page was last updated in
  September), Broadcom's VMware Tanzu and Symantec products, IBM (none of the WebSphere bulletins
  found names the CVE), Oracle's own products (the CSPU is still at revision 1 and maps the CVE
  only to Java SE and GraalVM), SAP and SapMachine, JetBrains Runtime and the IDEs.

## 2026-11-23: Daily watch

A quiet day for exploitation: no new CISA KEV entries and no new report of exploitation in a
watchlist component. The statement work went to NGINX2Root, where vendor advisories are arriving.
126 new statements and 1 changed (965 in all), each read on the vendor's own page.

- **Status change:** PAN-OS for PHP2Shell (CVE-2026-109618, CVE-2026-109619) moves from affected
  to fixed. Palo Alto Networks' advisory, last updated 29 October, lists a released hotfix for
  every supported branch (12.2.4-h1, 12.1.10-h3, 11.2.16-h1, 11.1.16-h4, 10.2.18-h13 and the
  older maintenance lines); the row now names them. It keeps its exploited level. PHP2Shell has
  203 products with no fix stated, down from 204.
- **NGINX2Root (CVE-2026-123007 and four more), new statements.** The incident is on the watching
  list, not the Threats list, so the daily recheck does not cover it. These were added because
  the advisories turned up in the vendor feeds read for the exploitation search:
  - Palo Alto Networks (20 November): PAN-OS and Panorama are affected by CVE-2026-123007 and
    CVE-2026-123633 only with HTTP/2 turned on, in 12.2 before 12.2.4-h3, 12.1.5 and later before
    12.1.10-h6 and 11.2.8 and later before 11.2.16-h3. Those three builds are out; hotfixes for
    the older maintenance lines (12.1.7-h15, 11.2.13-h6, 11.2.10-h19) are due 23 November.
    Turning HTTP/2 off is the workaround.
  - Fortinet (FG-IR-26-279, updated 21 November): 27 products confirmed not impacted, among them
    FortiOS, FortiProxy, FortiMail, FortiSwitch, FortiNAC and FortiPAM; 51 still under
    investigation, among them FortiManager, FortiAnalyzer, FortiWeb, FortiADC and FortiSIEM.
  - Barracuda (updated 20 November): 34 products. Content Shield and Security Awareness Training
    are not affected; 15, among them Email Security Gateway, Web Application Firewall, SecureEdge
    and Message Archiver, have a mitigation with the fix pending; 17 are under investigation,
    among them CloudGen Firewall.
  - Sophos (version 3, 20 November): Taegis XDR and Taegis VDR fixed by Sophos; ten products
    without the component, among them SG UTM and Sophos Mobile. Sophos Firewall is not in the
    list yet.
  - Cisco's nginx advisory of 21 November arrives through the CSAF crawl and was not added by
    hand.
  The watching entry goes from 61 to 187 products with a statement.
- **Exploitation:** none reported for NGINX2Root. CERT-EU (18 November), Barracuda and Palo Alto
  Networks each say they know of none; it is not in CISA KEV.
- **No change:** Broadcom's VMSA-2026-0009.1 (20 November); Check Point's sk1000362 (12
  November), blog advisory (15 November) and research report; Atlassian's CONFSERVER-104610
  (9.2.28 is still the one fixed Confluence release); Rapid7's Axis report (19 November);
  Mandiant's vCenter report. The four statements for Chromium CVE-2026-125350 come from the
  Microsoft and Red Hat CSAF feeds.
- **Scores:** FIRST.org had not published scores for 23 November when the run started (00:24
  UTC), so EPSS stays at 22 November. From 21 to 22 November no tracked CVE changed band or
  crossed 10% or 50%; the largest rise was Chromium CVE-2026-125350, from 1.9% to 6.8%. CISA KEV
  is unchanged since 20 November (1,790 entries, 392 tracked).
- **Considered and left out:** OpenSSL CVE-2026-121481 and CVE-2026-107494 (18 November), which
  one CVE digest scores 9.8 and 9.1. OpenSSL rates both Low and says it knows no way for an
  attacker to trigger the first.
- **Still open:**
  - Nothing rechecks the new nginx rows. Fortinet's 51 and Barracuda's 17 under-investigation
    products, Barracuda's 15 pending fixes and the PAN-OS hotfixes due 23 November will all
    move. Either the daily recheck takes in watching-list incidents while vendors are still
    publishing, or NGINX2Root gets its own recheck as Java4Shell has.
  - Carried over from 22 November: Apache XML-RPC as a watchlist component, SAP NetWeaver as a
    vendor engine, and which PHP2Shell vendors a daily run should reopen.
- **Not read:** N-able's remediation update page and CISA's advisories feed (both HTTP 403).
  Sophos' advisory drops plain connections; it was read through the search tool's fetcher.
- **Skipped as secondary only:** weekend news of exploited flaws in GL.iNet's cloud service and
  Microsoft Entra Connect Health (neither is a watchlist component, and no vendor page was
  opened).

## 2026-11-22: Java4Shell recheck

Daily recheck of vendors still pending on Java4Shell (CVE-2026-114938). 27 new statements and 3
updated rows (410 Java4Shell statements in all), each read on the vendor's own page.

- **Status changes:** Google's bulletin GCP-2026-082 (updated 20 November) says the patched Java
  17, 21 and 25 runtimes (17.0.21.1+2, 21.0.13.1+2, 25.0.5.1+2) have rolled out. Google Cloud
  Buildpacks, App Engine standard environment and Cloud Run move from workaround to fixed: services
  with automatic base image updates get the new runtime on their own, the rest need a rebuild.
  Dataproc, Dataflow and the Distroless images stay on the workaround.
- **New products from vendors already tracked:**
  - Google: Cloud Run functions, Cloud Functions (1st gen) and App Engine flexible environment
    fixed (the flexible environment needs a redeploy); Cloud Composer on a workaround.
  - Apache Kafka (the project's post of 19 November): Kafka runs on the JDK you install, so the fix
    is the JDK. The apache/kafka images bundle an affected Temurin JRE (every tag so far) and are on
    the JVM flag until new images ship; apache/kafka-native is not affected. Until now the census
    had only Calif's report for Kafka.
- **New vendors:**
  - DigiCert (page updated 20 November): eight DigiCert-run services, among them CertCentral,
    DigiCert ONE and Trust Lifecycle Manager, are mitigated with a JVM flag while the Java update is
    pending; eight others, among them UltraDNS and Constellix, are not affected.
  - OvalEdge (advisory of 20 November): the self-hosted application and the Bridge run on the
    customer's Java. The bundled Elasticsearch runs on JDK 26.0.1, which Oracle no longer fixes, so
    it stays on the JVM flag. OvalEdge's SaaS is affected (its Elasticsearch) and being patched.
    Next update due 25 November.
- **No change:** Cisco (still v1.3 of 20 November, every fix TBD), Splunk (20 November), PaperCut
  (26.0.7 not in the release history yet; still planned for the week of 23 November), Keycloak,
  Barracuda (18 November), Sophos (v5 of 20 November), Atlassian (patches still wait on Temurin;
  the newest reply in its thread is from 20 November), Elastic (8.19.26, 9.4.10, 9.5.7 and 9.6.0
  not released; 9.5.6 is the newest), Jenkins, Citrix (20 November), Hitachi Vantara (20
  November), Fortinet (19 November), Palo Alto Networks (20 November), Tenable, Quarkus, Apigee.
- Siemens' SSA-272816 (Industrial Edge Management) arrives through the Siemens CSAF crawl, so it
  was not added by hand.
- Exploitation unchanged: not in CISA KEV (1,790 entries, last additions 20 November). GreyNoise
  sees exploit-shaped requests from seven addresses and no confirmed successful exploitation;
  Cisco and Sophos report no malicious use.
- **Not read:** Esri's ArcGIS post, Mimecast's trust center and Jaspersoft's community FAQ (all
  HTTP 403), and Arista's security advisory 0228 of 19 November (HTTP 406), so none of the four
  has new rows. Sophos' advisory still drops plain connections; it was read through the search
  tool's fetcher.
- **Not added:** Asimily says only that its systems are not affected, without naming a product.
  Rapid7's and Black Duck's pages are detection guidance. Daily CyberSecurity's affected-products
  list adds nothing that the vendors' own pages don't already give.
- Still silent: Ping Identity, JFrog (no product statement; its advisory list was last updated in
  September), Broadcom's VMware Tanzu and Symantec products, IBM (no Semeru or WebSphere bulletin),
  Oracle's own products, SAP and SapMachine, JetBrains Runtime and the IDEs.

## 2026-11-22: Daily watch

First run of the daily watch: scores, new CISA KEV entries, and the vendor pages behind every
threat whose newest signal is under 14 days old (vCenter, Axis 1.x, Check Point Gaia, Chromium;
Java4Shell stays with its own recheck until 25 November). 7 new statements and 2 rewritten
(812 in all), each read on the source's own page.

- **Exploitation, new:** Check Point Quantum Security Gateway is marked exploited for PHP2Shell
  (CVE-2026-109618, CVE-2026-109619) and for the Gaia privilege escalation CVE-2026-123039.
  Check Point's blog advisory and its research report (both 12 November) describe the chain: from
  30 October attackers broke into unpatched internet-facing gateways through the Mobile Access
  portal with PHP2Shell, about a week after the hotfix, then used CVE-2026-123039 to become root.
  A couple of dozen systems in one region were compromised, a few followed by destructive
  activity. PHP2Shell's newest signal moves from 29 October to 12 November.
- **Exploitation, better source:** vCenter Server CVE-2026-123890 was already marked exploited
  from CISA KEV. A statement now cites the report from Mandiant and Google's threat intelligence
  group (19 November): a suspected China-linked group used the flaw as a zero-day in early
  September 2026, on a vCenter already patched against CVE-2026-59309. The incident note says so.
- **Statements rewritten:** the two Check Point rows for CVE-2026-123039 (Quantum Security
  Gateway, Quantum Security Management) carried only the versions of the CVE record. They now
  follow sk1000362: R82.20, R82.10, R82, R81.20, R81.10 and R81 affected; fixed in Jumbo Hotfix
  Take 14 (R82.20), 52 (R82.10), 132 (R82) and 174 (R81.20); no fix listed for R81.10 and R81.
- **New products from the same advisory:** Multi-Domain Security Management and Maestro
  Orchestrator (fixed), Spark Firewalls and Smart-1 Cloud (not affected). Only the gateway carries
  the exploitation level: the cases Check Point describes were all on gateways.
- **No change:** Broadcom's VMSA-2026-0009.1 (20 November) only clarifies the VMware Tools
  versions; Atlassian still names 9.2.28 as the one fixed Confluence release; Rapid7's Axis report
  (updated 19 November) adds the KEV listing and a Metasploit module, both already noted. N-able's
  2026.4 HF3 release notes can be read now and say the legacy APIs are permanently blocked, but
  they do not name the CVE, so the N-central statement still rests on Rapid7's account.
- **Scores:** FIRST.org had not published scores for 22 November when the run started (00:25
  UTC), so EPSS stays at 21 November. CISA KEV is unchanged since 20 November (1,790 entries, 392
  tracked). No tracked CVE entered KEV or changed EPSS band.
- **KEV entries of 20 November left off the watchlist:** Cisco Expressway CVE-2026-76466 (one
  product line). Apache Roller CVE-2026-129448 (no stored inventory lists Roller) and SAP NetWeaver
  Enterprise Portal CVE-2025-42884 are listed for a decision, see below.
- **Still open:**
  - Apache XML-RPC as a watchlist component. The setting Roller's advisory tells users to turn
    off (`enabledForExtensions`) is the library's, and three vendors' inventories list the
    library or a fork of it (Extreme Networks, WatchGuard, JetBrains). The KEV CVE belongs to
    Roller, and the library's own CVEs need the embedding product to enable the same setting.
  - SAP NetWeaver as a vendor engine: 11 KEV entries now, but SAP's security notes sit behind the
    support login, so per-product statements cannot be read.
  - PHP2Shell is back inside the 14-day window with 860 products, too many to recheck one by
    one each day. Which of its vendors a daily run should reopen is undecided.
- **Not read:** Check Point's CheckMates thread on the November fixes and CISA's alert page for
  the 20 November KEV additions (both HTTP 403; the KEV catalog itself was read from GitHub).
  N-able's incident page is drawn in the browser and was not rendered.
- **Skipped as secondary only:** news reports on the vCenter zero-day (the Mandiant report is
  cited instead) and on the MONAI Label zero-day (not a watchlist component; no stored inventory
  lists it).

## 2026-11-21: Java4Shell recheck

Daily recheck of vendors still pending on Java4Shell (CVE-2026-114938). 63 new statements from
seven new vendors and one updated row (383 Java4Shell statements in all), each read on the
vendor's own page.

- **Status change:** Elastic Cloud Hosted stays on a workaround, but Elastic now says it deployed
  the mitigating configuration change to the affected Azure deployments on 20 November (on the
  19th it was still rolling it out).
- **New vendors:**
  - CloudBees (advisory of 18 November): CloudBees CI fixed in 2.580.2.38436, which starts the JVM
    with -XX:-UseBASE64Intrinsics rather than updating Java; agents launched outside CloudBees'
    images and installers need their own JDK patched.
  - Sonatype: IQ Server 209.2 and 203.6 turn the affected optimization off; the latest Nexus
    Repository release is patched (version not named); SaaS not affected.
  - Dynatrace: OneAgent not affected; Managed, ActiveGate (1.327 and later) and Private Synthetic
    fixed in builds of 18 and 19 November (Managed and ActiveGate through the JVM flag); public
    Synthetic locations patched.
  - Hitachi Vantara (technical alert, updated 20 November): 41 of its own products. VSP 360 is
    affected (bundled OpenJDK 17 and 21) with no fix or mitigation yet; 23 are under investigation
    (most VSP block storage, HCP for Cloud Scale, HCP Anywhere Enterprise, VSP One Object,
    Advanced Server, IQ Studio, CCI, BCM, HDRS); 17 are not affected (VSP One File, HNAS, HCP,
    HCP Anywhere, Ops Center and others). The alert's four third-party products (Brocade switches
    and SANnav, Cisco MDS and Nexus, CyberSense) are left to their own vendors.
  - ManageEngine (UEMS advisory): 12 on-premises products, Endpoint Central and its family, not
    affected because their bundled Java is outside the affected range; the cloud editions moved
    to JDK 17.0.21.1 on 18 November.
  - Broadcom (KB 462982): CA Embedded Entitlements Manager 12.6.9.0 to 12.7.2.1 bundles Temurin 17
    and is on a workaround; Broadcom's permanent fix is swapping in a fixed Temurin yourself.
  - OPSWAT: MetaDefender OT Access bundles Java for its clientless tunnel but is not exploitable.
- **No change:** Cisco (still v1.3 of 20 November, every fix TBD), Splunk (20 November), PaperCut
  (26.0.7 still planned for the week of 23 November and not yet in the release history; no 25.x
  date), Keycloak (Operator still on the workaround), Barracuda (last updated 18 November),
  Atlassian (patches still wait on Temurin), Elastic self-managed (8.19.26, 9.4.10, 9.5.7 and
  9.6.0 not out), Jenkins, Citrix, Fortinet, Tenable.
- Exploitation unchanged: exploit attempts and privately held RCE exploits, no confirmed
  compromise, not in CISA KEV (catalog last updated 20 November).
- **Not added:** Sophos' advisory refused the connection again, so its rows are unchanged. Esri's
  ArcGIS post still returns HTTP 403; its community thread only links to it. SapMachine offers
  17.0.21.1, 21.0.13.1 and 25.0.5.1 builds on sapmachine.io, but no SAP page ties them to the CVE.
  JFrog's research post covers Xray detection, not Artifactory's status; Symantec's protection
  bulletin is detection content; Percona's and ManageEngine's cloud-services posts cover only
  their own infrastructure. Claims seen only in news or aggregators (Epic Systems not affected,
  GraalVM Native Image 25.1 and later affected with a fix due in 25.6) stay out.
- Still silent: Ping Identity, JFrog (product statement), Broadcom's VMware Tanzu and Symantec
  products, IBM (no Semeru or WebSphere bulletin), Oracle's own products, SAP, JetBrains Runtime
  and the IDEs.

## 2026-11-20: Java4Shell recheck

Evening recheck of vendors still pending on Java4Shell (CVE-2026-114938). 9 new statements and
6 updated rows (320 Java4Shell statements in all), each read on the vendor's own page.

- **Status changes:**
  - Cisco (advisory v1.3, 20 November): Catalyst Center moved from affected to not affected.
    NextFusion Platform, listed as affected in v1.2, is gone from v1.3 with no note in the revision
    history; its row is now `unknown`. Secure Network Analytics now has patches planned for 7.6.1,
    7.6.0 and 7.5.3 (date not set). Every other fixed release is still TBD.
  - Splunk (SVD-2026-1102, 20 November): AppDynamics On-Premises Events Service, EUM Server and
    Enterprise Console moved from affected to workaround (-XX:-UseBASE64Intrinsics).
- **New products from vendors already tracked:**
  - Cisco v1.3 adds Crosswork Hierarchical Controller, Optical Networking Controller, HyperFlex HX
    Data Platform and Unified Contact Center Enterprise Cloud Connect (fix planned in 15.0(1)SU3).
  - Splunk adds Splunk Attack Analyzer as affected, no fix named.
- **New vendor:** JetBrains (two posts of 20 November). YouTrack Server fixed in 2026.2.19884,
  2026.1.14193 and 2025.3.178461 with a patched bundled Java; TeamCity's 2026.1.6 and 2026.2.2
  Docker images republished with a patched Java, other installs need their Java updated;
  TeamCity Cloud and YouTrack Cloud not affected.
- **No change:** PaperCut (26.0.7 still planned for the week of 23 November; no 25.x fix date),
  Keycloak (Operator image still on the workaround), Barracuda (last updated 18 November),
  Atlassian (patches still wait on Temurin), Elastic (8.19.26, 9.4.10, 9.5.7 and 9.6.0 not
  released yet), Jenkins, Tenable, Fortinet, Eclipse Temurin.
- Exploitation unchanged: probing and exploit attempts, no confirmed compromise, not in CISA KEV.
- **Not added:** ManageEngine's community post gives Java patch IDs for Endpoint Central users,
  not a status for any ManageEngine product. Esri's ArcGIS post still refuses automated access
  (HTTP 403). Sophos' advisory timed out; the copy read through another fetcher was v3, older than
  the v5 already in the census, so its rows are unchanged.
- Still silent: Ping Identity, JFrog (product statement), CloudBees, Broadcom (VMware Tanzu,
  Symantec), IBM (no Semeru or WebSphere bulletin), Oracle's own products, SAP, SapMachine,
  JetBrains Runtime and the IDEs.

## 2026-11-21: xenolith-scan covers the whole watchlist; 19 products scanned

**Scanner**
- **Every watchlist component is linked by name.** `xenolith-scan` now marks a finding as a
  watchlist component with the same `notices_names` patterns the census uses on a submission
  (`scan/internal/watchlist`, written by `tools/export_watchlist.py`; a test keeps it current).
  Before, only the 18 components with a fingerprint were linked; now a `jenkins-core`,
  `shiro-core`, `struts2-core` or `grafana` finding is too.
- **Twelve new fingerprints**, each read off a real build: git, BIND, GNU inetutils, ExifTool,
  Gecko, WebKitGTK, dnsmasq, Samba, sudo, rsync, Net-SNMP, and Chrome's own binary. Gecko and
  WebKit gained watchlist names so a product that embeds them gets a statement.
- **`version: content`** path rules read a version from the matched file itself
  (`platform.ini`, `Image/ExifTool.pm`).
- **Qt WebEngine is reported as itself** (`qtwebengine`), not as a Chromium patch level: Qt
  backports fixes onto an old Chromium base, so "Chrome/87" in TeamViewer says nothing about
  Chromium CVEs.
- A name with no version in a credits file is a lead (0.6), not a statement.

**Census**
- **19 scans filed** under `community/sboms/`, 134 statements: Confluence, Jira and Bamboo Data
  Center, Nexus Repository, Artifactory, Jenkins, Grafana, Metabase, Splunk Enterprise,
  IntelliJ IDEA, Chrome, Tor Browser, Signal, 1Password, Postman, TeamViewer, Zoom, Netgear
  R7000 and Ubiquiti EdgeRouter firmware.
- **Images built from distribution packages skip the CVE range check** (new status `distro`):
  Debian, RPM and Alpine packages get fixes backported under the same version.
- Not scanned or not usable: MinIO (downloads withdrawn, HTTP 410), SonarQube (HTTP 403),
  ManageEngine ServiceDesk Plus (installer too large for the string scan and not unpacked),
  MikroTik RouterOS (`.npk` not unpacked), Microsoft Edge (no Chromium version in the binary),
  TeamCity (dropped for disk space). IntelliJ IDEA and Artifactory are partial: both hit the
  500,000-file unpack limit before their bundled Java runtime.

## 2026-11-21: Scores on every card, CVE lists that collapse

- **Scores are visible without opening a CVE.** Threat cards and each incident on a component page
  show the highest CVSS, the highest EPSS and how many of the CVEs are in CISA KEV.
- **CVE lists are scored tables, worst first** (KEV, then EPSS, then CVSS), showing three rows with
  a "Show all N CVEs" control. Chromium's 71 CVE chips now take the room of three rows.
- **CVE card** opens with three tiles side by side: CVSS severity, EPSS likelihood (with its
  percentile in words) and CISA KEV, then the description, then the details.
- **EPSS band tag** (Low, Medium, High, Critical) beside every EPSS score: on threat cards, in CVE
  tables and on the CVE card.
- Threat feed items carry per-CVE scores (`scores`, `cvss`) in `meta.json` and `feed.json`.

## 2026-11-21: Threat feeds, lighter search, and the rest of the design review

- **Feeds.** The build writes the threat list as Atom (`docs/data/feed.xml`) and JSON Feed 1.1
  (`docs/data/feed.json`). An entry's id is fixed by component and first CVE and its `updated`
  date is the newest exploitation signal, so readers resurface an old flaw when a new signal lands.
- **Search index split.** `inventory_index.json` (6.7 MB, 1.1 MB compressed) is replaced by
  `inventory_names.json` (259 KB compressed) and 256 shard files under `inventory_idx/`; a search
  reads the names and only the shards its hits fall in (about 8 KB each). **The old file is gone.**
- **Threat cards collapse** to three lines (title, level, first CVE, component, age) and open in
  place; the first is open.
- **Typeface.** Atkinson Hyperlegible Next and Mono, self-hosted under `docs/fonts/` (SIL OFL,
  52 KB together). Chosen because it keeps 0/O and 1/l/I apart in CVE IDs, versions and hashes.
- **CVE card** labels are sentence case; monospace is kept for identifiers only.
- **One `h1` per view**; the site name is no longer a heading. Product page titles include the vendor.
- Inline links have a 24 px hit area. Dates read "20 Nov 2026" everywhere on the site.

## 2026-11-21: Site usability and accessibility review

The site was measured at phone and desktop widths in light and dark, then checked against WCAG 2.2 AA
and published guidance on single-page apps and dashboards.

- **Each view now behaves like a page.** The browser title names the view, and keyboard and
  screen-reader focus moves to its heading. Before, the title never changed and the whole page was
  one live region, so a screen reader re-read everything on each change.
- **Skip link** to the content, and a message for browsers without JavaScript.
- **Form controls are visible.** Search box, filter box and chip borders were 1.2:1 against the
  page; they are now above 3:1 in both themes.
- **Tap targets.** CVE chips, back links, product links and disclosure rows are at least 24 px tall.
- **No type under 12 px**; most small labels moved to 13 px.
- **Threats loads without the product list.** `products.json` (281 KB compressed) no longer blocks
  the first screen; it loads in the background and views that need it wait for it.
- **Phone layout.** Smaller header, only the search box stays pinned, filter chips scroll in one
  row, figures sit in two columns. The first threat card starts about 95 px higher.
- **Threat cards** are an ordered list, show "3 days ago" next to the date, and the explanation of
  how the list is built is behind a disclosure. Text lines are capped near 76 characters.
- **CVE card** leads with "Exploited" when there is evidence of attacks, ahead of the EPSS band.
- The tagline and page title describe the Threats-first site. A CVE card keeps the tab it was
  opened from. Arrow suffixes on links are gone.

## 2026-11-21: EPSS scores and a card for every watchlist CVE

- **EPSS:** `python -m xenolith epss` fetches FIRST.org's EPSS score and percentile for every
  watchlist CVE on each refresh, and caches the CVSS score, publication date and description from
  the CVE record (`data/spine/epss.json`, `data/spine/cve_details.json`).
- **CVE card:** every CVE on the site now opens a score card (`#v=CVE-...`): EPSS probability
  and percentile, CVSS, CISA KEV status and date, ransomware use, whether a product has been named
  in attacks, the component, and how many products have a vendor statement. Searching a CVE ID
  offers its card.
- **When EPSS and KEV disagree** the card says so: 98 of the 392 KEV-listed watchlist CVEs score
  under 10% on EPSS, six of them under 1%. EPSS is a forecast; KEV is evidence.
- Threat cards show the highest EPSS score among their CVEs.

## 2026-11-20: Threats tab

The site now opens on a **Threats** tab: the five watchlist flaws with the newest sign of
exploitation, newest first, with ten more behind a button. The census moved to `#census`.

- A sign is a CISA KEV listing, a statement marked exploited or attempted, or a demonstrated
  exploit. An item is dated by its newest sign, so an old flaw newly added to KEV rises again.
- Each card shows the level, CVEs, KEV date and ransomware flag, the incident note, the products
  named in attacks, and how many products have a vendor statement or no stated fix.
- Incidents that only list KEV entries appear as one item per CVE, titled with KEV's name.
- Below the list: this year's watchlist flaws with no exploitation report yet.
- The feed is built into `docs/data/meta.json` (`threats`, `watching`) on every refresh.

## 2026-11-20: KEV gap list closed

Every KEV entry that fits the watchlist rules is now tracked: 392 of 1,790 KEV CVEs (21.9%),
up from 168. The watchlist has 91 components and 446 CVEs. What is left untracked is outside
the rules, listed at the end.

- **Tracked components brought up to date** with ranges from the CVE records: Struts (4 more),
  Tomcat (2), httpd (2), ActiveMQ, PHP (2), ImageMagick (2), Ghostscript, FreeType. New
  components `struts1`, `spring-cloud-function`, `spring-cloud-config`, `spring-data-commons`.
- **The 108 engine CVEs added earlier now have statements.** 97 vendor advisories opened and
  named their CVE; 129 statements and the exploitation flags come from them. 11 could not be
  read (old Fortinet and Cisco pages that returned errors or moved) and keep only their KEV row.
- **Chromium** (71 CVEs, ranges from the Chrome CVE records) for products that list Chromium or
  Chrome in their notices. Electron and CEF are not matched: their version numbers are their own.
- **Third-party components found in at least two stored inventories:** Elasticsearch, Kibana,
  BIND, InetUtils, Shiro, JBoss Seam, UnRAR, Starlette, Rails, Git, Jenkins core, ExifTool,
  Telerik UI, Spark, Flink, PHPUnit, PHPMailer, MinIO, Grafana, and 13 old Java SE flaws under
  `openjdk`. Where a CVE record has no usable version data the incident is marked `unranged`
  (new flag) instead of guessing.
- **More vendor engines:** `webkit` (24), `gecko` (13), `ivanti-connect-secure` (16), `junos` (7),
  `cisco-ios-xr` (6), `zyxel-zld` (6), `manageengine` (6), `check-point-gaia` (5),
  `vmware-workspace-one` (4), `cleo-file-transfer` (2), `wso2-carbon` (2). 73 of their 91
  advisories were read, giving 125 statements; 18 could not be read (Cleo and WSO2 refused
  automated access; several Pulse Secure and ManageEngine pages have moved).
- **Statements generated from advisories** carry a short factual note (the KEV name of the flaw,
  its KEV date, whether the vendor reports exploitation) and the versions from the vendor's CVE
  record. They were machine-read, with the exploitation sentences checked by hand.
- **Criteria:** "commonly bundled" is now measured as presence in at least two stored inventories.

**Still untracked, by rule (1,398 entries):** single-vendor products and applications (Windows,
Office, Exchange, routers, CMSs); Apple OS components other than WebKit, which KEV does not
name; the Linux kernel, Bash, polkit and chipset code, where a version check means nothing;
open-source servers no stored inventory lists (Roundcube, Exim, Drupal, OFBiz and others);
OpenSSH CVE-2026-123158 (musl-only). SonicWall SonicOS and SMA are single product lines.

## 2026-11-20: More engines, embedded products and a KEV coverage report

**New engines (52 to 56 components), 29 statements read on the vendors' advisories:**

- `cisco-ios-xe` (IOS and IOS XE): the 2023 web UI takeover (CVE-2023-20198, CVE-2023-20273) and
  the SNMP overflow CVE-2025-20352.
- `cisco-sdwan` (Controller, Manager, Validator): peering authentication bypasses CVE-2026-20127
  and CVE-2026-20182.
- `cisco-asyncos` (Secure Email Gateway, Secure Email and Web Manager): CVE-2025-20393.
- `vcenter` (vCenter, Cloud Foundation, vSphere Foundation, Telco Cloud): CVE-2026-123890,
  CVE-2026-59310, CVE-2024-37079.
- Left out: SonicWall SonicOS and SMA1000 (one product each, no shared engine).

**Products exploited through an embedded component**, each from a source that names the product:

- PAN-OS through PHP (PHP2Shell): Palo Alto Networks reports active exploitation of exposed
  management interfaces.
- VMware Cloud Foundation (NSX-V) through XStream: VMware reports exploitation in the wild.
- VMware Horizon through Log4j (Sophos).
- Google Chrome through libvpx (Google) and libwebp (CERT-EU relaying Google).
- Not marked: Next.js for React2Shell and any product for the Brotli flaw. No source opened
  names a product that was compromised.

**KEV depth for the engines:** each first-party engine gains an "Earlier exploited flaws (CISA
KEV)" incident with the 108 other KEV entries CISA files under that product family. They are
findable by CVE and carry the KEV badge; no vendor statements have been read for them yet.

**KEV coverage report:** `python -m xenolith kev --coverage` prints how much of the catalog the
census covers. On 20 November (1,790 entries): 168 CVEs on the watchlist (9.4%), 748 of 751
KEV products in the registry (99.6%), 85 with composition data (11.3%).

## 2026-11-20: First-party engines and an exploitation review

**Criteria.** The watchlist now also takes a vendor's own engine that it ships across several
product lines and reports on product by product (CONTRIBUTING.md, "What belongs on the
watchlist"). These entries have no notices patterns and need no version ranges.

**New components (48 to 52), 60 statements, each read on the vendor's advisory:**

- `netscaler` (NetScaler ADC and Gateway): CVE-2026-3055, CVE-2026-8452, CVE-2026-19490,
  CVE-2026-88771, CVE-2026-88772, CVE-2026-88779. Citrix reports exploits of 88771 and 88772.
- `fortios` (FortiOS code in FortiProxy, FortiSwitchManager, FortiWeb, FortiManager,
  FortiAnalyzer, FortiNAC-F): the FortiCloud SSO login bypasses CVE-2025-59718 and
  CVE-2026-24858, and the CAPWAP daemon overflow CVE-2025-25249.
- `pan-os` (firewalls, Panorama, Prisma Access, Cloud NGFW): CVE-2026-0300, CVE-2026-0257,
  CVE-2026-0322.
- `cisco-asa` (ASA Software and the ASA code in FTD): CVE-2025-20333, CVE-2025-20362,
  CVE-2026-20349, CVE-2026-76418.
- `f5-tmm` gains CVE-2026-94127 (BIG-IP APM OAuth), which F5 says has been exploited.

**Exploitation review of the whole census:**

- New `python -m xenolith kev` step checks every watchlist CVE against CISA KEV on each refresh.
  51 of 105 tracked CVEs are listed, across 26 of 52 components. Each incident now shows it on
  the component page and card. KEV names the component, not the products embedding it, so this
  is separate from the product-level signal.
- Products marked `exploited`, each from a source that names the product: NetScaler ADC and
  Gateway, PAN-OS, Cisco ASA and FTD, BIG-IP APM, and for Apache Axis 1.x Confluence Data Center
  and N-able N-central (Rapid7). PAN-OS also carries an `attempted` report for CVE-2026-0257.
- Not marked: Fortinet products (Fortinet and CISA report exploitation without naming the
  product) and every product embedding a third-party component whose KEV entry names only the
  component (Log4j, Struts, Tomcat and the rest).
- Looked at and left out: Ivanti Connect Secure (exploited, but one product, no shared engine),
  Check Point Gaia (the exploited flaws are in different products), F5 CVE-2025-53521 (apmd, not
  TMM), Fortinet CVE-2025-61624 (needs a privileged user).

## 2026-11-20: F5 TMM (BIG-IP data plane)

New component `f5-tmm` (48 on the watchlist) for the six critical TMM stack overflows in F5's
out-of-band notification of 18 November: CVE-2026-116953, CVE-2026-120285, CVE-2026-120292,
CVE-2026-120722, CVE-2026-121805 and CVE-2026-123637. 15 statements, each read on F5's advisory.

- **Affected, hotfix only:** BIG-IP (all modules), BIG-IP APM, BIG-IP DNS, BIG-IP PEM on 21.1.0,
  17.5.0 to 17.5.1 and 17.1.0 to 17.1.3; BIG-IP Next for Kubernetes and BIG-IP CNF 2.2.0 to 2.4.2.
- **Not affected:** BIG-IQ, F5 Insight, F5OS, F5OS-A, F5OS-C, F5 AI Gateway, F5 Distributed Cloud,
  NGINX One Console and the NGINX products.
- Each flaw needs a specific iRule command or APM policy on a virtual server; the incident note
  lists them. No exploitation reported; not in CISA KEV.
- TMM is F5's own engine, not a library other vendors bundle, so it sits outside the written
  watchlist criteria and has no notices patterns; its ranges are BIG-IP release numbers. It is here because F5 ships
  it across several product lines and states a status for each.

## 2026-11-20: Exploitation signal

Statements can now say whether a product is being exploited, apart from its status.

- **New `exploitation` column** in `community/assertions.csv`: `exploited`, `attempted`,
  `demonstrated_preauth`, `demonstrated_postauth`. The bar for each level is in CONTRIBUTING.md.
  Files with the old ten-column header still load.
- **Site:** a product with a report shows a badge on every statement and on its product card,
  sorts first on the component page, and each level has its own filter and count.
- **Java4Shell (CVE-2026-114938) as of 20 November:** no product is confirmed exploited and no
  observed attempt is tied to a product (the GreyNoise, watchTowr, Cloudflare and Previdian
  reports are sensor hits). Marked from Calif's write-up: exploit shown with no login needed for
  Keycloak, Jira, Confluence, Artifactory, Jenkins and PingFederate; login needed for Kafka,
  Solr, Elasticsearch, Gerrit and Spinnaker.

## 2026-11-20: Java4Shell research pass

Fresh read of every Java4Shell (CVE-2026-114938) source, plus new vendor pages. 34 new statements
and 8 updated rows (311 Java4Shell statements in all). Still not in CISA KEV; no confirmed
compromise.

- **Status changes:**
  - Citrix (CTX697367, modified 20 November): Linux VDA, Analytics, XenMobile Server, App Layering
    and UniconOS Management moved from under investigation to impacted, fixed builds to be named.
    Cloudpaging Server is now listed as not impacted, where the 19 November reading had 9.9 and
    later needing a JRE update. Secure Access is still under investigation.
  - Ubuntu: the CRaC builds on 26.04 and 26.10 are fixed.
- **New products from vendors already tracked:**
  - Sophos (advisory v5): Mobile EAS Proxy 9.8.3 and earlier bundle an affected runtime, fixed in
    9.8.4; Phish Threat fixed; Endpoint Protection and Home for Windows have no Java.
  - Splunk (SVD-2026-1102): ten AppDynamics on-premises products and agents confirmed affected,
    fixes in development; DB Connect, ITSI and the AppDynamics Java Agent depend on the Java you
    install; Apps & Add-ons, On-Call and AppDynamics SaaS unaffected.
- **New vendors:**
  - Palo Alto Networks: four Idira (privileged access) products fixed in named releases; PAN-OS,
    Panorama, WF-500-B and the PAN-DB private cloud appliance not impacted.
  - Tenable: Enclave Security and Tenable OT affected, patches pending; Security Center and
    Nessus do not include Java.
  - Mimecast: assessment continues, no customer action.
  - TuxCare: OpenJDK 17 builds fixed.
- **No change:** Cisco (still v1.2), Barracuda, PaperCut, Keycloak, Atlassian, Elastic, Jenkins,
  Debian, Fortinet (47 under investigation, 28 not impacted), Google, Okta.
- **Not added:** Gurucul's advisory and CISA's alert page both refused automated access, so
  neither was read; CISA's test results are known here only through press reports.
- The openjdk incident note now says what exploitation takes: a crash is easy, code execution
  needs a separate exploit for each application.

## 2026-11-19: Java4Shell recheck

Daily recheck of vendors still pending on Java4Shell (CVE-2026-114938). 121 new statements,
each read on the vendor's own page.

- **No status changes** on existing rows. Cisco is still at v1.2 (fixed releases TBD), PaperCut's
  fixed release is still planned for the week of 23 November, the Keycloak Operator image is
  unchanged, Barracuda still has Data Inspector and WAF-as-a-Service / Active DDoS Protection
  under investigation, Atlassian's patches still wait on Temurin builds, Elastic's fixed releases
  (8.19.26, 9.4.10, 9.5.7, 9.6.0) are not out yet, and Splunk names no new products.
- **New vendors:**
  - BellSoft: Liberica JDK fixed in 17.0.21.1, 21.0.13.1, 25.0.5.1 and 27.0.1.1.
  - Okta: Access Gateway (2026.45.1), LDAP Agent (5.26.3), On-Premises Provisioning Agent (3.3.4)
    and RADIUS Agent (2.30.0) fixed; Auth0 not affected.
  - Citrix (CTX697367, a script-drawn page read in the browser): Cloudpaging Server 9.9 and later
    runs on JRE 17 and needs the Azul Zulu JRE update; Linux VDA, Analytics, XenMobile Server,
    Secure Access, App Layering and UniconOS Management under investigation; 15 products,
    including NetScaler ADC and Gateway, not affected.
  - Fortinet (FG-IR-26-278): 47 products under investigation, 28 confirmed not impacted.
  - Google: GCP-2026-082 (Distroless Java, Cloud Buildpacks, Dataproc, Dataflow, App Engine
    standard and Cloud Run on interim mitigations; Container-Optimized OS has no Java; GKE control
    plane not affected) and the Apigee bulletin (Apigee X fixed in 1-18-0-apigee-10, hybrid in
    1.17.4; OPDK 4.54 depends on the JDK installed; Edge Public Cloud, Microgateway, Integrated
    Portals and API Gateway not affected).
  - Quarkus: the framework runs on the JDK you provide; its Mandrel and GraalVM CE builder images
    ship with the -XX:-UseBASE64Intrinsics workaround.
- Siemens SSA-272816 (Industrial Edge Management) is already in through Siemens' CSAF feed.
- Exploitation unchanged: probing and exploit attempts, no confirmed compromise, not in CISA KEV.
- Left out: Esri's ArcGIS post (HTTP 403 to automated clients); SapMachine, whose release data
  lists 17.0.21.1, 21.0.13.1, 25.0.5.1 and 27.0.1.1 builds, but no SapMachine page naming the CVE
  was found; and claims seen only in news or social media (Epic Systems not affected, GraalVM
  Native Image 25.1 and later affected with a fix due in 25.6, Omnissa Horizon, UniFi).
- Still silent: Ping Identity, JFrog (product statement), Broadcom, IBM, Oracle's own products,
  SAP and JetBrains. Sophos' page refused the connection, so its rows stay at advisory v3.

## 2026-11-19: second criteria pass; 41 → 47 components, 12 more incidents on existing ones

The rest of the backlog was checked against the criteria, 17 months of oss-security (July 2025
to November 2026, 3,042 threads) were matched to the components named in stored product lists,
and CISA KEV was checked for bugs in components already tracked.

- **New components:** Net-SNMP (CVE-2025-68615), Commons BeanUtils (CVE-2014-0114,
  CVE-2019-10086, CVE-2025-48734), Groovy (CVE-2015-3253), Spring Security (CVE-2022-22978),
  Ghostscript (CVE-2023-36664, CVE-2024-29510) and ImageMagick (ImageTragick, KEV).
- **More incidents on tracked components**, which until now carried one or two each:
  - OpenSSL: Heartbleed (KEV) and the January 2026 CMS stack overflow, CVE-2025-15467.
    Entries in an affected range went from 1 to 77.
  - Apache HTTP Server: CVE-2024-38475 (KEV); 0 to 43.
  - Tomcat: CVE-2017-12617 (KEV), CVE-2026-34486 (KEV) and the May 2026 fixes
    (CVE-2026-41293, -43512, -43515); 25 to 37.
  - ActiveMQ: CVE-2026-34197 (KEV); 14 to 17.
  - Struts 2: CVE-2017-9805, CVE-2018-11776 and CVE-2020-17530 (all KEV).
  - PHP: CVE-2024-4577 (KEV; PHP-CGI on Windows only).
- **Checked and left out:**
  - Apache MINA (CVE-2024-52046): rated 10.0, but no public exploit and only for
    applications that use ObjectSerializationDecoder.
  - Velocity, Xalan: need attacker-supplied templates or stylesheets.
  - BusyBox: applet bugs that need local or crafted-file input, not a network path.
  - Jetty, Netty: denial of service and desync bugs; MadeYouReset spans many implementations.
  - Telerik UI for ASP.NET AJAX, Exim, Roundcube: in KEV, but no stored product list names them.
  - Samba CVE-2025-10230: only AD domain controllers with a WINS hook script.
  - libssh2 CVE-2026-55200: critical but one release (1.11.1) and no public exploit yet.
  - FreeType CVE-2020-15999 (KEV): the CVE record gives Chrome versions only and the
    FreeType change log was unreachable, so the range is unverified.
- Still open: Spring Cloud Gateway and Function, Spring Data Commons, older Java SE KEV
  entries, MySQL Group Replication (CVE-2026-60163), rsync's 2026 fixes, dnsmasq's May 2026 fixes.

## 2026-11-19: watchlist criteria written down; 24 → 41 components

The watchlist was never meant to be limited to CISA KEV entries, but recent passes looked for
new components only there. [CONTRIBUTING.md](CONTRIBUTING.md#other-changes) now states the
criteria: commonly bundled, a critical or high remote bug, and exploited, named or with a public
exploit, or the cause of a vendor advisory wave. Four limits stay (a version check has to mean
something, one CVE per component, a clean name match, and a bug that matters to whoever runs
the product).

A first pass against those criteria ranked candidates by how many stored product lists name
them and swept the 840 most-listed packages against OSV. Seventeen components were added, with
ranges from each CVE record, the project's advisory or the reviewed GitHub advisory:

| Component | Incident | Products listing it | Statements in range |
|---|---|---|---|
| zlib | CVE-2022-37434 | 57 | 105 |
| Expat | CVE-2022-25235, -25236, -25315; CVE-2022-40674 | 36 | 71 |
| jackson-databind | CVE-2017-7525, CVE-2020-8840 | 57 | 36 |
| SnakeYAML | CVE-2022-1471 | 43 | 34 |
| FreeType | CVE-2025-27363 (KEV) | 9 | 34 |
| Commons Collections | CVE-2015-7501 | 40 | 24 |
| Apache Tika | CVE-2025-66516 | 11 | 18 |
| H2 | CVE-2021-42392 | 14 | 17 |
| pgjdbc | CVE-2024-1597 | 22 | 17 |
| XStream | CVE-2021-39144 (KEV) | 24 | 13 |
| Commons FileUpload | CVE-2016-1000031 | 20 | 13 |
| dnsmasq | DNSpooq, CVE-2020-25681 and -25682 | 14 | 12 |
| Samba | SambaCry, CVE-2017-7494 (KEV) | 7 | 6 |
| libssh | CVE-2018-10933 | 12 | 4 |
| rsync | CVE-2024-12084 | 24 | 3 |
| libvpx | CVE-2023-5217 (KEV) | 1 | 1 |
| Commons Configuration | CVE-2022-33980 | 15 | 0 |

"In range" means the listed version falls in the affected range. Most of these bugs need a
condition in the product (noted on each component's page), so it is a lead to check, not a
finding. The zlib, Expat and libssh fingerprints now link to the watchlist.

Considered and left out, with the limit that applied:

- Bash (Shellshock), libxml2: fixes ship as distribution backports, so listed versions mislead.
- Redis (RediShell), MongoDB (MongoBleed): the server shares its name with client libraries
  whose version numbers overlap.
- lodash, minimist, axios and other prototype-pollution findings: they depend on how the
  embedding application uses the library.
- SQLite (Magellan): needs attacker-controlled SQL, which few embedders allow.
- Chromium, Electron, Node.js: a steady stream of exploited bugs; any pinned range goes stale.
- Not yet checked against the criteria: net-snmp (CVE-2025-68615), Apache MINA, Commons
  BeanUtils, Velocity, Groovy, Xalan, BusyBox.

## 2026-11-19 (evening): second recheck

- **Java4Shell:**
  - Cisco advisory v1.2: IOS XE and UCS Central moved to not affected, and 10 more products
    were added as affected: Crosswork Assurance UX, Crosswork Workflow Manager, NextFusion,
    Ultra Cloud Core NRF, AppDynamics On-Prem Enterprise Console, Finesse, UCCE, Unified CVP,
    Unified Intelligence Center and Virtualized Voice Browser. Planned fixed releases for Smart
    Software Manager On-Prem, cnBNG and CAF are now in the rows.
  - Sophos advisory v3: Taegis fixed (hosted); Taegis Log Collector and NDR don't contain Java.
  - Distribution packages: Debian 12 and 13 fixed; Ubuntu fixed, except its CRaC builds.
  - Incident note: a proof of concept that triggers the bug is public.
- **NGINX2Root:** Debian 13 fixed (DSA-6642-1); Debian 12 still vulnerable. Incident note: public
  proof of concept (Rapid7), not in KEV.
- **Apache Axis 1.x:** Confluence Data Center (fixed in 9.2.28; 10.x removed the SOAP API).
  Incident note: Rapid7 saw exploitation against Confluence and N-able N-central from 13
  November. N-able's own page refused automated access, so N-central has no row.
- PHP shipped 8.5.13, 8.4.28, 8.3.37 and 8.2.36 today, fixing CVE-2026-115560 and two more
  session-handling bugs. These are left out of the PHP2Shell incident because they need unusual
  configurations.
- No new watchlist components: the only component-level KEV entries since 18 November are Axis
  and the musl-only OpenSSH bug.

## 2026-11-19: Java4Shell and NGINX2Root recheck; Apache Axis 1.x added

Every statement below was checked on the vendor's own page.

- **Java4Shell (CVE-2026-114938):**
  - Barracuda: 30 of its 35 products moved from under investigation to not affected; Email
    Gateway Defense and MSP / Maestro are remediated (hosted). Data Inspector and WAF-as-a-Service
    / Active DDoS Protection are still under investigation.
  - Keycloak: fixed container image 26.8.2-3 (tags latest, 26.8, 26.8.2), on Red Hat OpenJDK
    21.0.13.1. The Operator image is unchanged (workaround).
  - New vendor statements: Atlassian (six Data Center products, workaround
    `-XX:UseAVX=2 -XX:+IgnoreUnrecognizedVMOptions` until patches), Elastic (Elasticsearch,
    Logstash and ECE on a workaround with fixes planned; Kibana, Beats, Elastic Agent, APM Server,
    ECK and Maps Server don't use Java), the Jenkins project (patch the Java you run) and Splunk
    (Enterprise, Universal Forwarder, SOAR and its cloud services unaffected).
  - Incident note: probing and exploit attempts seen since 18 November; no confirmed compromise,
    not in KEV.
- **NGINX2Root (CVE-2026-123007 and four more):** F5's per-product table (NGINX Plus, Instance
  Manager, F5 WAF and DoS for NGINX, App Protect WAF and DoS, Gateway Fabric, Ingress Controller;
  BIG-IP, BIG-IQ and F5OS not vulnerable), Synology (DSM, DSM Enterprise, BeeStation OS, APM on a
  workaround with DSM fixes due 20 November; SRM not affected), and fixed packages from Ubuntu,
  Amazon Linux 2023, Amazon Linux 2 and AlmaLinux.
- **Watchlist: 23 → 24 components.** Apache Axis 1.x: unauthenticated class instantiation through
  SOAP faults (CVE-2026-90436), added to CISA KEV on 18 November. Axis 1 is end of life with no
  upstream fix. Matching uses only unambiguous Axis 1 names, because Axis2's version numbers
  overlap. Stored inventories show it in BMC Helix Innovation Suite, Extreme Networks' Site Engine,
  IQ Controller and Universal Compute Platform, and four JetBrains IDEs.
- Considered and left out: OpenSSH CVE-2026-123158 (KEV, but only musl-based builds without PAM,
  so a version range would flag nearly every product), PHP CVE-2026-115560 (non-default
  configuration; fixed in PHP's 19 November releases) and NGINX Rift CVE-2026-42945 (not in KEV).
- Still silent on Java4Shell: Ping Identity, JFrog (product statement), Broadcom, Esri, IBM,
  Oracle's own products, SAP, JetBrains, BellSoft Liberica and SapMachine.

## 2026-11-19: Java4Shell sources from Censys' advisory

Followed every source linked from [Censys' CVE-2026-114938 advisory](https://censys.com/advisory/cve-2026-114938/).

- **Apache Tomcat** (new statement, runtime_dependent): Wiz reports it proved remote
  exploitation feasible against Tomcat ([Wiz](https://www.wiz.io/blog/cve-2026-114938-rce-java4shell-openjdk),
  2026-11-17). Wiz also names Jenkins and Confluence; their existing rows now say so.
- **Amazon Corretto**: exact fixed builds from the Corretto changelogs (17.0.21.1.2,
  21.0.13.1.2, 25.0.5.1.2, 27.0.1.1.4).
- **Java4Shell incident note**: adds the second mitigation, `-XX:UseAVX=2` (x86-64 only; JVMs
  on ARM64 fail to start with it), named by Calif, Red Hat and Wiz and tested by VulnCheck,
  and that the CVE isn't in CISA KEV.
- Already covered: the OpenJDK advisory, Oracle's November CSPU, RHSA-2026:100573 (via Red
  Hat's CSAF), Calif's product list and the CVE record. CISA's alert page refused automated
  access and wasn't read.

## 2026-11-18: nine more watchlist components, Java4Shell vendor statements, Red Hat, GitLab and JFrog sources

From a research pass on components worth tracking, Java4Shell developments and new public
component lists. Every range below was checked against the CVE record (or the project's own
advisory where the record has none) and every vendor statement against the vendor's page.

- **Watchlist: 14 → 23 components.** Each is commonly bundled as a private copy inside
  appliances and enterprise servers, so OS patching doesn't reach it:
  - nginx: **NGINX2Root** (CVE-2026-123007 and four more, disclosed 18 November 2026; fixed in
    1.30.7 and 1.31.9). GitLab's own manifests show nginx 1.31.7 in every current release.
  - Apache Tomcat: partial PUT RCE (CVE-2025-24813, KEV) and Ghostcat (CVE-2020-1938, KEV).
  - sudo: Baron Samedit (CVE-2021-3156, KEV) and the chroot escalation (CVE-2025-32463, KEV).
  - jQuery: `<option>` HTML injection (CVE-2020-11023, KEV).
  - Erlang/OTP: SSH pre-authentication RCE (CVE-2025-32433, KEV).
  - Apache ActiveMQ Classic: OpenWire RCE (CVE-2023-46604, KEV); Artemis is excluded.
  - Apache Struts 2: S2-045 (CVE-2017-5638, KEV) and the S2-066/S2-067 upload flaws; Struts 1
    is excluded.
  - Apache HTTP Server: path traversal and RCE in 2.4.49 and 2.4.50 (CVE-2021-41773/42013, KEV).
  - Squid: **Squidbleed** (CVE-2026-47729, fixed in 7.6).

  Re-matching the stored inventories gave 362 new statements straight away (jQuery in 61
  products, Tomcat in 20, sudo in 19, nginx in 13). Left out on purpose: the Linux kernel and
  polkit (fixes ship as backports, so version ranges would mislead), HTTP/2 Rapid Reset (one
  CVE across many implementations), Jenkins core and GeoServer (no listings found yet), and
  libexpat, SnakeYAML and Jackson (no exploited incident).
- **Java4Shell: 67 new vendor statements.**
  - Cisco (advisory v1.1): 13 products affected, among them Catalyst Center, Secure Network
    Analytics, Secure Workload, Smart Software Manager On-Prem and Intersight Virtual
    Appliance; 11 not affected (ISE, ASA, FMC, FTD, NX-OS, IOS XR, SD-WAN); IOS XE and UCS
    Central still under investigation. Cisco's CSAF file has no product tree yet, so these
    come from the advisory page.
  - PaperCut NG/MF Application and Site Server 25.0.0–25.0.13 and 26.0.0–26.0.6 (workaround;
    fixed release planned for the week of 23 November).
  - Sophos (Java not present in UTM, the macOS agents, the mobile apps and the AV engine),
    Graylog (fixed package revisions), Openfire (uses the host's Java), Ory (no JVM), and Red
    Hat Single Sign-On 7.6 (affected only on OpenJDK 17).
  - Fixed Java builds: Oracle Java SE (17.0.21.1, 21.0.13.1, 25.0.5.1, 27.0.1.1, 8u513-perf),
    GraalVM for JDK and GraalVM Enterprise, Eclipse Temurin (17.0.21.1+2, 21.0.13.1+2, 25.0.5.1+2, 27.0.1.1+4), Azul Zulu and Azul
    Prime (26.08.110.0, 26.02.510.0), the Microsoft Build of OpenJDK, Amazon Corretto, and
    Amazon Linux 2 and 2023.
  - The incident now shows a note on the component page. It covers the AVX-512 VBMI
    condition, the extra Oracle builds the ranges can't express (Java 8 Enterprise
    Performance Pack 8u511b33-perf and GraalVM Enterprise 21.3.20.0.3) and the
    `-XX:-UseBASE64Intrinsics` mitigation.
  - Not yet published as of 18 November: statements from Atlassian, Jenkins, Ping Identity
    and Elastic. Splunk is investigating (SVD-2026-1102). Red Hat, Ubuntu and Debian stable
    fixes are pending. The CVE is not in CISA's KEV catalog; CISA's SSVC entry says no
    exploitation has been seen.
- **New sources.**
  - Red Hat's public SPDX SBOMs for 15 customer-run products (`type: file_index`;
    bzip2-compressed documents are unpacked): Keycloak, Single Sign-On, JBoss EAP and Web
    Server, AMQ, streams for Kafka, Data Grid, Satellite, Ansible Automation Platform, Quay,
    Directory Server, Certificate System, 3scale, Advanced Cluster Security and OpenJDK.
  - GitLab's Omnibus license manifest for each self-managed release (`versions_json` now
    takes a tag list; the new extractor reads Omnibus manifests).
  - JFrog's table of the OpenJDK and Tomcat versions bundled in each Artifactory release
    (`type: version_table`). Artifactory 7.173 ships OpenJDK 25.0.4.1, which is in the
    Java4Shell range.
- **Corrections.** The rest of JetBrains' stale YouTrack/Hub block (log4j 1.2, Spring
  4.0.1.RELEASE) is set aside too, by maintainer decision. The statement for each product
  names what wasn't counted.
- **Fixes.** The Rust `curl` crate (0.4.x) no longer counts as curl. Barracuda (lists only
  inside the appliance) and Ping Identity (no versioned list) were added to the vendors
  checked and found not crawlable.

## 2026-11-18: JetBrains and Oracle notices, and a browser fetch for client-side pages

- **JetBrains.** The third-party software page on jetbrains.com is drawn in the browser
  from JetBrains' product release API, where each release links a
  `third-party-libraries.json` (name, version and license for every library). A new
  discovery rule (`type: jetbrains`) reads it directly: TeamCity (2026.2.2, 2026.1.6,
  2025.11.8), YouTrack, Hub, IDE Services and Datalore Enterprise (two release lines each),
  IntelliJ IDEA (two) and PyCharm, WebStorm, GoLand, PhpStorm, Rider, CLion, RubyMine,
  DataGrip, RustRover, Toolbox App and Gateway (the latest each): 24 lists of 118 to 2,022
  libraries. JetBrains Runtime, the OpenJDK build inside the IDEs (listed as version 21),
  now counts as `openjdk` for Java4Shell.
- **Oracle.** Each Fusion Middleware 14.1.2 product has its own Licensing Information User
  Manual with a component and version table; a discovery rule on the 14.1.2 chapter of the
  FMW licensing manual picks up all 23 of them (WebLogic Server, HTTP Server with curl
  8.10.0 and OpenSSL 3.0.15, SOA Suite, WebCenter, Data Integrator and the rest). The
  WebLogic 15.1.1 and 26.1 manuals name components without versions and are left out.
- **BMC Helix Operations Management 25.1** added: its third-party page is plain HTML (2,357
  components), not client-side as noted before.
- **Browser fetch (`render: true`).** Documents and discovery rules can ask to be loaded
  in headless Chromium when their HTML is an empty shell. The plain fetch always comes
  first and decides; HTTP errors, login forms and bot challenges are never rendered. No
  catalog entry needs it yet: every page tried turned out to have a data source or to be
  gone, so the refresh workflow installs no browser.
- **Checked and not crawlable.** SolarWinds Kiwi Syslog Server and Kiwi CatTools: the
  pages were withdrawn ("request an SBOM"), also in a browser. ManageEngine OpManager:
  the third-party library page answers HTTP 404 (as do the OpUtils, NetFlow Analyzer and
  NCM copies). Microsoft's third-party archive moved to opensource.microsoft.com/3pc,
  backed by a JSON search API, but has nothing for Exchange or SharePoint.
- **Corrections for vendor lists.** A new `corrections:` section in `catalog/notices.yaml`
  sets aside entries in a vendor's list that are known to be wrong, with a reason and
  evidence. They stay in the stored inventory as published, and the statement says what
  wasn't counted and links the evidence. First use: YouTrack's and Hub's lists carry an old
  block that includes Log4j 2.10.0 (the pre-Log4Shell version, attributed to slf4j.org),
  although JetBrains has shipped Log4j 2.17 or later in both since December 2021; the
  products no longer show Log4j in the Log4Shell range.
- **Fixes.** "Log4j 1.7.36" (SLF4J's log4j-over-slf4j bridge, as JetBrains lists it) and
  "log4j 1.2-api" (Log4j 2's bridge) no longer count as Log4j 1. License names are no
  longer read as components from license texts. Re-matching offline
  (`notices --match-only`) keeps the discovery paths an online run recorded instead of
  re-inferring them.

## 2026-11-18: xenolith-scan recognises bundled Java runtimes

- **Fingerprint.** The shared fingerprint pack (`catalog/fingerprints.yaml`, used by
  `xenolith-scan` and `python -m xenolith fingerprint`) now finds the HotSpot Java runtime
  a product bundles by the build string in `libjvm.so` / `jvm.dll` and reports it as
  `openjdk` with the full Java version, linked to the Java4Shell watchlist entry. Syft's
  reading of the runtime's `release` file merges into the same component.
- **Checked on real builds:** Temurin 17.0.15+6 (Linux) and 21.0.7+6 (Windows), SapMachine
  21.0.7, Liberica 17.0.15+10 and Ubuntu's openjdk-21. IBM Semeru (OpenJ9, not HotSpot) is
  reported separately as `eclipse openj9` instead of being counted as affected.
- **Evaluation corpus:** added the Temurin 17.0.15+6 JRE, and Elasticsearch 8.15.0's
  bundled JDK (22.0.1+8-16) is now part of its ground truth; both are found at the right
  version.

## 2026-11-18: Java4Shell pass (CVE-2026-114938)

Java4Shell is a heap overflow in the HotSpot JVM's AVX-512 Base64 decoder, fixed on
2026-11-17 by the [OpenJDK Vulnerability Group](https://openjdk.org/groups/vulnerability/advisories/2026-11-17)
and [Oracle's November 2026 Critical Security Patch Update](https://www.oracle.com/security-alerts/cspunov2026.html).
It affects Java 17.0.6 and later 17 updates, 21, 25 and 27 (and the end-of-life 18–20, 22–24 and 26)
on x86-64 CPUs with AVX-512 VBMI. Java 8 and 11 aren't affected. Many products bundle their own
Java runtime, so customers can't fix them by updating the host's Java.

- **Watchlist.** Added `openjdk` (OpenJDK / HotSpot Java runtime) with the affected ranges
  17.0.6 to 17.0.21.1, 18 to 21.0.13.1, 22 to 25.0.5.1 and 26 to 27.0.1.1 (fixed versions
  excluded). It matches OpenJDK, Temurin, Corretto, Zulu, Liberica, SapMachine, Microsoft,
  Red Hat, GraalVM and Oracle/Sun JRE and JDK names in notices and SBOMs, and leaves out Java
  libraries that only have "jdk" in their names. IBM Semeru (OpenJ9, a different JVM) isn't matched.
- **Java version strings.** Build and packaging suffixes (`17.0.15+6`, `17.0.15_p6`,
  `21.0.7+6~us1`) are dropped before the range check, and a version written into the component
  name (`SapMachine sapmachine-17.0.17`) is used when the version column is empty.
- **Stored notices, re-matched.** All 302 inventories: 26 products from 11 vendors list a Java
  runtime. Eleven product versions list one in the Java4Shell range:
  Commvault Backup & Recovery 11.42, 2024E and 2023E; Elastic Stack 8.19.24, 8.19.25, 9.4.9
  and 9.5.6; NetApp Active IQ Unified Manager 9.18, 9.18P1 and 9.18P2; NetApp ONTAP tools for
  VMware vSphere 9.13P2. F5 BIG-IP, Ivanti Connect Secure, NetApp SnapCenter and WatchGuard
  Fireware OS list Java without a version. The rest list Java 8 or 11.
- **Vendor statements** (`community/assertions.csv`): Barracuda Networks lists 35 products as
  under investigation (2026-11-17); Keycloak says its 26.8.2 server images (OpenJDK 21.0.13)
  and Operator image (OpenJDK 25) are affected, with a JVM flag as the only workaround so far
  (2026-11-18).
- **Products from Calif's disclosure** ([calif.io/java4shell](https://calif.io/java4shell), 2026-11-17):
  Calif demonstrated code execution without logging in on Keycloak, Jira, Confluence, Artifactory,
  Jenkins and PingFederate, and by a logged-in user on Apache Kafka, Solr, Elasticsearch, Gerrit
  and Spinnaker, all on affected Java builds. Products that bundle their own Java (Jira and
  Confluence Data Center, Artifactory, Elasticsearch, Keycloak images, Spinnaker images) are
  recorded as affected; those that run on the Java the customer installs (Jenkins, PingFederate,
  Kafka, Solr, Gerrit) as runtime-dependent: patch the host's Java.
- **SAP.** No SAP statement yet. SAP's own knowledge base shows SapMachine 17 bundled in HANA
  XS Advanced (17.0.15 in its example, which is in range; HANA Cockpit runs on XSA) and
  SapMachine 21 as the runtime of SAP Commerce Cloud 2211-jdk21.x (hosted by SAP). Both are
  recorded as "present".
- **CSAF.** With the CVE on the watchlist, the refresh run straight after this pass picked up
  Red Hat's VEX data: 30 Red Hat products, 21 affected with only a workaround so far (RHEL 8–10,
  Red Hat build of OpenJDK 17/21/25, JBoss EAP 7 and 8, JBoss Web Server, Data Grid, AMQ Broker,
  streams for Apache Kafka, Red Hat build of Keycloak and others) and 9 not affected (OpenJDK 8
  and 11 builds, RHEL 6 and 7, Fuse 7, Single Sign-On 7 and others). Other CSAF providers'
  advisories arrive on daily refreshes as they publish. With Calif's list, the census
  holds 152 Java4Shell statements about 105 products.
- **Still open.** As of 2026-11-18 there is no community vendor-status tracker for Java4Shell,
  and Atlassian, Jenkins/CloudBees, JFrog, Ping Identity, Confluent, Elastic, Gerrit and
  Spinnaker hadn't published product guidance. Products that run on the host's Java (Jenkins
  packages, Kafka, Solr, Gerrit) depend on the host being updated.
