# xenolith-scan: design recommendation

> **Moved** to [benheise/xenolith-scanner](https://github.com/benheise/xenolith-scanner/blob/main/docs/design.md) (`docs/design.md`). This copy is frozen and will be removed with `scan/`.

**Status:** implemented through phase 10 in [`scan/`](../scan/README.md) (phases 1–4 November 2026, phases 5–10 and the 0.5.0 follow-up December 2026); see the delivery plan at the end for what each phase delivered and what is still open. The Python pieces that came first remain ([CONTRIBUTING.md §3](../CONTRIBUTING.md#3-submit-an-sbom)): `python -m xenolith fingerprint`, the reference implementation of the watchlist detection (fingerprints in [`catalog/fingerprints.yaml`](../catalog/fingerprints.yaml), shared with the Go scanner and checked identical by its tests), and `python -m xenolith prepare`, which turns any scanner's output into a submission.

## The problem it solves

Someone has a copy of a commercial product (a firmware image, an installer, an appliance VM, a container image) and wants to know what third-party components are inside. Often that person works for the vendor and still doesn't know: the product was assembled over years by teams that are gone, components came in through SDKs and toolchains, and nobody kept a list. Today they would need to know which unpacker handles the format, which scanner finds statically linked libraries, how to read a CycloneDX file, and what Xenolith needs on top of it.

`xenolith-scan` should make that one command, on whatever laptop they have:

```
xenolith-scan acme-fw-7.2.9.bin
```

and produce two things:

1. **A submission file**: a minimal CycloneDX 1.6 SBOM that passes `python -m xenolith community --check`, holding only the product's identity, the artifact's hash and the component list. It is safe to put in a public pull request.
2. **A local report** that never leaves the machine: every component with where it was found, the evidence string or symbol that identified it, the confidence, and a list of everything the tool couldn't open.

## Principles

- **Assemble, don't reinvent.** Mature open source engines already do most of the detection. Xenolith's value is the glue: unpacking chained formats, a fingerprint pack tuned to embedded components, product identity, privacy stripping, and the submission format.
- **Static analysis only.** The tool never executes, mounts or emulates anything from the artifact. That is what makes it safe on hostile input and lets an x86 laptop analyze ARM, MIPS or PowerPC firmware.
- **Offline by default.** No network access during a scan, no telemetry. The network is used only by an explicit `submit` and an optional fingerprint update.
- **Say what was not inspected.** A scan can show that a component is present. It can never show that one is absent (encrypted partitions, unknown formats, stripped binaries), so the tool never emits "absent" and always lists what it couldn't open.
- **Presence, not exposure.** Results become `present` statements with the version as detected. Vendors backport fixes without changing version strings, so "affected" stays the vendor's call (Xenolith already flags versions inside a CVE's range as a reason to ask).

## Recommended architecture

```
                 artifact (file, folder, image ref)
                               │
 1. Intake ── identify type, hash original, read product metadata (MSI, PE, Info.plist, os-release, firmware header)
                               │
 2. Unpack ── built-in Go extractors ──► optional helpers (unblob, 7-Zip, innoextract) ──► sandboxed temp tree
                               │                                   ▲
                               │          recurse into anything new (depth, size and count limits)
                               ▼
 3. Detect ── a. package databases & manifests  (Syft catalogers: dpkg, rpm, apk, opkg, jar, npm, pip, …)
              b. embedded build info             (Go buildinfo, cargo-auditable, .NET deps/PE, jar pom.properties)
              c. version-string classifiers      (Syft binary classifiers + Xenolith fingerprint pack)
              d. symbol / data fingerprints      (exported symbols, static tables, version probes)
              e. notices files inside the product (THIRD-PARTY-NOTICES, licenses/, LICENSES.chromium.html)
                               │
 4. Resolve ── canonical name + purl + CPE, merge evidence per component, confidence score
                               │
 5. Identify product ── prefill from metadata, match against Xenolith's product registry, confirm with user
                               │
 6. Emit ── submission.cdx.json (minimal, validated)  +  report.html (full, local only)
                               │
 7. Submit (optional) ── gh fork → branch → PR, or print the web upload link
```

### Language and distribution: Go, one static binary

Go is the right base because the two strongest engines are Go libraries under Apache-2.0, the same license as Xenolith: [Syft](https://github.com/anchore/syft) (Anchore) and [OSV-SCALIBR](https://github.com/google/osv-scalibr) (Google). Both can be embedded as libraries rather than driven as subprocesses. Go's standard library parses ELF, PE and Mach-O for every architecture (`debug/elf`, `debug/pe`, `debug/macho`), and `CGO_ENABLED=0` builds give one self-contained executable per target with no runtime to install.

Two notions of "architecture" need keeping apart:

| | What it means | How it's covered |
|---|---|---|
| **Host** | The machine the tool runs on | Release builds for linux, macOS and Windows on amd64 and arm64 (six binaries), plus linux on armv7, riscv64, ppc64le and s390x for running on servers and appliances |
| **Target** | The architecture of the binaries being analyzed | Irrelevant to the host: analysis is static, so any build reads x86, ARM, MIPS, PowerPC and RISC-V binaries |

Build and release with GoReleaser on GitHub Actions: sign every binary with Sigstore cosign (keyless), publish SLSA build provenance, publish the tool's own SBOM, and distribute through GitHub Releases, Homebrew, winget/Scoop and a container image. An organization that has to approve tools before employees run them can then verify exactly what it is approving.

### Engines and helpers

| Tool | Role | Language, license | How to use it |
|---|---|---|---|
| [Syft](https://github.com/anchore/syft) | Core cataloging: package databases, language manifests, Go/Rust/.NET/Java binaries, version-string classifiers for common native binaries | Go, Apache-2.0 | Embed as a library |
| [OSV-SCALIBR](https://github.com/google/osv-scalibr) | Second extractor set, strongest on Linux hosts and images | Go, Apache-2.0 | Embed selectively where it adds coverage; Windows/macOS support is still experimental |
| [unblob](https://github.com/onekey-sec/unblob) | Recursive firmware unpacking (30+ archive, compression and filesystem formats), carving of unknown chunks | Python + Rust, MIT | Optional helper: auto-detected on `PATH`, or run from its container image |
| 7-Zip, [innoextract](https://constexpr.org/innoextract/) | MSI, NSIS, Inno Setup, DMG, VMDK and other formats Go libraries don't cover well | C/C++ | Optional helpers |
| [cve-bin-tool](https://github.com/ossf/cve-bin-tool) | Several hundred version checkers for common native libraries | Python, **GPL-3.0** | Optional external cross-check only; don't copy its checkers into the Apache-licensed tool |
| [blint](https://github.com/owasp-dep-scan/blint) | ELF/PE/Mach-O/Android SBOMs; symbol database for statically linked native libraries | Python | Optional deep mode for vendored native code |

A "full" container image bundles every helper for people who can run Docker; the plain binary degrades gracefully and lists anything it skipped because a helper was missing.

### Unpacking

Most real artifacts are nested: an OVA holds a VMDK holding partitions holding a squashfs holding a JAR holding shaded JARs. The unpacker recurses until nothing new opens, with hard limits on depth (default 10), total extracted bytes (default 50× the input, capped) and file count. It refuses path traversal and symlinks pointing outside the extraction root, skips device files, never follows links on the host, and works in a private temp directory it deletes afterwards (`--keep` to retain it).

| Artifact | Handled by |
|---|---|
| zip, tar, gzip, bzip2, xz, zstd, cpio, ar/deb, rpm, ISO 9660, squashfs | Built in (Go libraries) |
| Container images (registry, OCI or docker archive) | Built in (Syft's image source) |
| JAR/WAR/EAR, nested and shaded jars, Electron `app.asar`, AppImage, snap | Built in |
| MSI, NSIS, Inno Setup, DMG, macOS PKG (xar/pbzx) | 7-Zip, innoextract (helpers) |
| Firmware blobs, UBI/UBIFS, JFFS2, YAFFS, cramfs, vendor containers | unblob (helper) |
| OVA, VMDK, qcow2, VHD(X), raw disk images with ext4/XFS/NTFS | go-diskfs where it can; 7-Zip or unblob otherwise |
| Encrypted or signed-and-encrypted images | **Not attempted.** Listed as not inspected; the tool contains no keys and does no decryption |

### Detection layers and confidence

Each finding records how it was made, and the strongest evidence wins when several layers find the same component:

| Layer | Example | Confidence |
|---|---|---|
| Package database | `/var/lib/dpkg/status` lists `libbrotli1 1.0.9-2+b6` | High |
| Embedded build info | Go buildinfo, cargo-auditable data, `META-INF/maven/.../pom.properties` | High |
| Notices file shipped in the product | `THIRD-PARTY-NOTICES.txt` lists `zlib 1.2.13` | High for presence, medium for version |
| Version-string classifier | `OpenSSL 3.0.13 30 Jan 2024`, `deflate 1.2.13 Copyright`, `libcurl/8.5.0`, `expat_2.5.0` | Medium to high |
| Symbol or data fingerprint | Exported `BrotliDecoderDecompressStream` plus Brotli's built-in dictionary | Medium for presence, version unknown |
| Version probe | The constant returned by `BrotliDecoderVersion`, read from its disassembly | Medium |
| File name only | `libfoo.so.1.2` with nothing else | Low, excluded from the submission by default |

Brotli shows why the fingerprint layer matters: the library carries no human-readable version string, so string classifiers miss it, yet its exported symbols and its large static dictionary are distinctive. That is the layer that would have found the vendored decoders in the October 2026 hunt.

**The fingerprint pack lives in this repository**, as [`catalog/fingerprints.yaml`](../catalog/fingerprints.yaml) next to `components.yaml` (it exists now, with the Python reference scanner): per watchlist component, the version-string regexes, distinctive symbols, data signatures and version probes. The scanner embeds a pinned copy at build time and can load a newer one with `--fingerprints`. Adding detection for the next incident's component is then a pull request here, reviewed with the same test fixtures, rather than a scanner release.

Notices files found inside the product are parsed with the same extractors Xenolith uses for vendor notices documents (`xenolith/sources/notices.py`); port the text extractors to Go and share the existing test fixtures so both behave identically.

### Product identity

The submission needs the vendor, product and version as Xenolith knows them. The tool prefills them from the artifact (MSI `Manufacturer`/`ProductName`/`ProductVersion`, PE `VERSIONINFO`, macOS `Info.plist`, `/etc/os-release`, firmware headers, image labels), then fuzzy-matches against a bundled snapshot of Xenolith's product registry (`docs/data/products.json`, which carries CPEs) so the result lands on the existing product page. The user confirms or corrects; nothing is submitted under a guessed name.

### Output

The submission file follows [CONTRIBUTING.md §3](../CONTRIBUTING.md#3-submit-an-sbom), with CycloneDX 1.6 fields carrying the extra detail:

| Content | CycloneDX field |
|---|---|
| Product, vendor, version, CPE | `metadata.component`, `metadata.supplier` |
| Scanner and engine versions, fingerprint pack version | `metadata.tools.components[]` |
| Artifact name, SHA-256, evidence type, attestation | `metadata.properties` (`xenolith:*`) |
| Component identity | `name`, `version`, `purl`, `cpe` |
| How it was found and how sure | `evidence.identity[]` with `methods[].technique` (`manifest-analysis`, `binary-analysis`, `hash-comparison`, `filename`) and `confidence` |

It deliberately omits file paths, evidence strings and anything from the vendor's own code; those stay in the local report. Low-confidence findings are excluded unless the user reviews and keeps them.

Matching change on the Xenolith side: read `evidence.identity[].confidence` during intake and turn only findings at 0.7 or above into statements, keeping the rest searchable in the inventory.

### Command-line shape

```
xenolith-scan scan <artifact>...      unpack, detect, write ./xenolith-out/
      --supplier --product --version  skip the prompts (CI use)
      --helpers auto|none|container   which optional helpers to use
      --max-depth 10 --max-bytes 50G  unpacking limits
      --fingerprints FILE             newer fingerprint pack
xenolith-scan review ./xenolith-out   table of findings: keep or drop each low-confidence item
xenolith-scan submit ./xenolith-out   --attest; fork, branch and open the PR with gh, or print the upload link
```

`./xenolith-out/` holds `submission.cdx.json`, `report.html`, `not-inspected.txt` and `scan.log`.

## The contributor's workflow

For an employee who doesn't know what's in their own company's product:

1. **Get permission first.** Ask whoever owns open source compliance or product security (an OSPO, PSIRT or legal). Frame it as the company publishing its own component list, which customers increasingly ask for anyway.
2. **Scan what ships, not the source tree.** Run the tool on the artifact customers receive. What's in the build system and what's in the shipped image differ, and customers are exposed to the second. If the source is available, a build-time SBOM (Syft or cdxgen on the build output, Yocto's `create-spdx`) is a useful cross-check.
3. **Review the local report.** Confirm the product identity, look at low-confidence findings, and read `not-inspected.txt` to see what the tool couldn't open.
4. **Best outcome: the company publishes it.** Put the SBOM or notices file at a stable public URL and contribute that URL (`catalog/notices.yaml`, or a `vendor-sbom` submission). It then carries the vendor's authority and stays current with each release.
5. **Otherwise submit the scan** with `xenolith-scan submit --attest`, which opens a pull request with the file and a filled-in template. CI validates it and a maintainer merges it.

A customer or researcher follows the same steps, except step 1 becomes reading the product's license terms. Some EULAs restrict reverse engineering, and the rules differ by country. A static inventory is far less intrusive than disassembly, but this is not legal advice: when in doubt, don't submit, and never circumvent encryption or copy protection.

For vendors who want to do this every release, ship a GitHub Action wrapping the same binary: it scans release artifacts and opens a pull request here automatically.

## Delivery plan

| Phase | Scope | Status |
|---|---|---|
| **0** | `python -m xenolith prepare`: converts Syft, cdxgen, cve-bin-tool, blint or Trivy output (CycloneDX or SPDX) into a validated submission. `python -m xenolith fingerprint` and `catalog/fingerprints.yaml`: version strings, defined ELF symbols, version-function constants (x86-64, AArch64), static data markers and archive metadata for all 13 watchlist components | **Done.** Tests on synthetic samples; the pack was checked against real builds (OpenSSL in the cryptography wheel, Brotli's version probe in the Brotli wheel) |
| **1: MVP** | Go CLI with Syft embedded; directories, common archives, deb/rpm and container images; the fingerprint pack pinned into the binary; product prompts with registry matching; submission and local report; signed releases for six host targets (plus linux arm, riscv64, ppc64le, s390x) | **Done** (`scan/`). `.github/workflows/release-scan.yml` builds, signs (cosign keyless), attests (GitHub build provenance + SLSA generic generator) and attaches a Syft SBOM per archive. The 90 % recall bar is measured by `xenolith-scan eval` on `scan/corpus/manifest.yaml`: 24 real artifacts with maker-published ground truth, closed-source products and Windows installers included (see *Real-artifact proofs* below); 39/39 watchlist components, 481 of 483 found components at the maker's version |
| **2: Installers and firmware** | MSI, NSIS, Inno, DMG/PKG, AppImage/snap, OVA/VMDK/qcow2; unblob helper and the "full" container image; notices files inside products; Electron and nested jars | **Done except the container image.** Built in: squashfs, ISO 9660, ext4, raw disk images with MBR/GPT, AppImage, Electron asar, nested jars, 7z. Through helpers found on `PATH`: 7-Zip (MSI, CAB, NSIS, InstallShield, xar/pkg, DMG, VMDK, qcow2, VHD/VHDX), innoextract (Inno Setup), unblob (UBI, JFFS2, cramfs, unknown firmware blobs). Notices files inside the product are parsed with a Go port of the text extractors. Running helpers from a bundled container image is not implemented; a missing helper is listed in `not-inspected.txt` |
| **3: Vendored code** | Symbol and data fingerprints, version probes, confidence scoring, optional blint deep mode, `review` and `submit` commands | **Done except blint.** Confidence scoring merges Syft catalogers, fingerprints and notices files per component (0.9 package metadata or exact string, 0.8 probe or classifier, 0.75 notices file, 0.7 declared manifest or defined symbols, 0.6 marker, 0.5 file name); findings below 0.7 stay local unless `review` keeps them, and Xenolith's intake reads the confidence and makes statements only at or above 0.7 |
| **4: At scale** | GitHub Action for vendors, diffing two versions of a product, read-only collection from a running appliance (with the owner's approval) | **Action and diff done** (`scan/action/`, `xenolith-scan diff`). Collection from a running appliance is deliberately not started: it needs a design of its own for consent, scope and what leaves the device |
| **5: Fingerprint engine and coverage** | Pack v2 (provenance, synthetic tests, `in:` file classes, windows), one-pass literal matching, about 90 more detect-only components (embedded, network, crypto, media, boot and JavaScript libraries), eval precision | **Done** (release `scan/v0.2.0`). 50 → 139 components; Aho-Corasick prefilter so a rule's regex runs only around its literal; eval adds `label`, `hide`, adjudicated precision and a per-component tally (`components.json`) |
| **6: Fingerprint factory** | Check every rule against real builds of many versions and architectures; a negative corpus; candidate strings from builds | **Done** (`scan/v0.2.0`). `xenolith-factory validate / negative / propose` over Debian, Alpine, OpenWrt and npm; results in `catalog/fingerprint_checks.json` and `fingerprint_negative.json`; manual *Fingerprint factory* workflow opens a pull request. GPL signature sets (cve-bin-tool, EMBA, FACT) were used only as a checklist of what to cover; every pattern was written from upstream source |
| **7: Architectures and stripped binaries** | Version probes beyond x86 and AArch64; Mach-O; binaries without section headers | **Done** (`scan/v0.2.0`). ARM/Thumb-2, MIPS o32/n64 and MIPS16e, PowerPC (ELFv1, ELFv2, 32-bit), RISC-V with compressed instructions, i386 PIC; Mach-O thin and fat; sstripped ELF read through `PT_DYNAMIC`; "return a literal" shape search when symbols are gone |
| **8: Firmware and installer formats** | Built-in readers for the containers firmware and installers use; sandboxed helpers | **Done** (`scan/v0.2.0`). Kernel bzImage/zImage, uImage, FIT, Android sparse/boot/super/payload.bin, UEFI firmware volumes, Intel HEX/S-records, xar+pbzx, makeself/.run; UPX and high-entropy blobs labelled; helpers under bubblewrap. The GHCR helper container image was not built (releases are tagged binaries) |
| **9: Standards outputs** | CycloneDX 1.7, SPDX 3, SBOM quality, signed scans | **Done** (`scan/v0.3.0`). CycloneDX 1.6 default and 1.7 by flag, lifecycles, product hash and dependency record; SPDX 3.0.1 JSON-LD; official-schema validation and an sbomqs floor (5.5) in CI; `attest-scan` in the Action signs the scan with Sigstore; local crypto-library section (CBOM starting point) |
| **Follow-up (0.5.0)** | Close the factory and corpus misses; Node.js single executable applications; blint deep mode | **Done** (`scan/v0.5.0`). Data-pointer rules and probes, buffer-writing and info-struct version functions, vcpkg build paths; 14 more components (153); factory 803 found, 0 missed, 0 wrong; corpus 593 of 600; SEA reader; `--blint`. See *Closing the gaps* below |
| **10: Exposure hints and application bundles** | What loads a component, what runs as a service, how programs were hardened; formats applications ship inside | **Done** (`scan/v0.4.0`). Loaded-by table from `DT_NEEDED`/`DT_SONAME`, services from systemd units and init scripts (procd included), checksec-style hardening; Rust crates from panic paths; PyInstaller one-file and .NET single-file bundles opened; `javax.inject` file-name lead. Not built: Node.js SEA/pkg executables and a Maven SHA-1 index (no dataset vendored, by decision) |

### Evaluation corpus

Xenolith already holds the best ground truth available: vendors' own notices documents and dependency reports for specific product versions. Where the matching artifact is freely downloadable (Elastic publishes both per release, for example), scan it and compare. `scan/corpus/manifest.yaml` is that corpus: URLs, hashes and a ground-truth inventory per artifact (the maker's own statement of what it bundles); `xenolith-scan eval scan/corpus/manifest.yaml` downloads, scans and reports recall per artifact and for the watchlist specifically, writing the missed and extra lists to `eval.json`. Measure recall against the vendor's list and treat anything the scanner finds that the vendor didn't list as something to investigate: it is either a false positive or a gap in the vendor's notices, and both are worth knowing. Keep the corpus as a manifest of download URLs and hashes, never the binaries themselves.

### Real-artifact proofs (November 2026)

The first round added 18 public artifacts, each with ground truth the maker published independently of the artifact's own package metadata where possible: Debian's signed `Packages` index, the version pins in Pillow's and psycopg2's wheel build scripts, NumPy's OpenBLAS pin, the React versions in Next.js's monorepo `package.json`, Spring Boot's `BOOT-INF/classpath.idx`, and OpenWrt's image manifest plus the profile's device packages from `profiles.json` and the signed package indexes. Every file was checked against the publisher's hash before scanning.

| Artifact | Listed | Found, same version | Watchlist |
|---|---|---|---|
| Debian bookworm `.deb` (libssl3, openssh-server arm64, liblzma5 arm64, libcurl4, php8.2-cli) | 10 | 10 | 6/6 |
| Pillow 10.0.0, 10.0.1 (x86-64), 10.0.1 (AArch64) | 3 × 12 | 3 × 4 | 9/9 |
| psycopg2-binary 2.9.9 | 5 | 2 | 1/1 |
| numpy 1.26.4 (negative control) | 2 | 1 | 0/0, no false hit |
| Next.js 15.0.4, 15.0.5 | 2 × 4 | 2 × 4 | 8/8 |
| Zipkin Server 2.23.8, 2.23.16 (Spring Boot jar) | 2 × 110 | 2 × 109 | 6/6 |
| OpenWrt 23.05.5 x86/64 combined image | 150 | 150 | 0/0 |

Every component found carries the maker's version. The misses are components with no watchlist fingerprint and no Syft classifier (libpng, freetype, libtiff and the other Pillow pins; libpq, OpenLDAP and Cyrus SASL in psycopg2; OpenBLAS) and one 2.5 KB jar with no metadata at all (`javax.inject-1.jar`). `xenolith-scan diff` between versions shows exactly the published changes: Pillow 10.0.0 to 10.0.1 moves brotli 1.0.9 to 1.1.0, liblzma 5.4.3 to 5.4.4 and libwebp 1.3.1 to 1.3.2 (the CVE-2023-4863 fix); Zipkin 2.23.8 to 2.23.16 moves log4j-core 2.13.3 to 2.17.1. Next.js 15.0.5, the React2Shell fix release, vendors the same React RC as 15.0.4: a version census records presence, not exposure.

Defects the proofs found and fixed, each now covered by a test: the version-string rule kept `OpenSSH_9.2` instead of `OpenSSH_9.2p1` (the most specific match now wins, and glob patterns such as `OpenSSH_7.4*` are skipped); version probes missed functions compiled with frame pointers (x86-64 `push rbp` prologues, AArch64 frame records); NumPy's GNU static library crashed the third-party ar reader (replaced by a hardened reader, with panic containment around every parser, Syft and the binary scanner, and fuzz targets); Next.js strips the version from the React packages it vendors (path rules can now read it from a sibling file, and experimental builds are reported under npm's `0.0.0-experimental-…` name); a single input file that is not an archive was never scanned, and Spring Boot's executable jar (a shell script with a zip appended) was not recognised; gzip with trailing data (OpenWrt) aborted extraction; filesystems read through go-diskfs returned no files, its squashfs reader dropped about 900 of 1,400 entries (replaced by CalebQ42/squashfs) and its ext4 reader rejects images without metadata checksums (7-Zip fallback, listed in `not-inspected.txt`); dependencies declared in the `pom.xml` of every bundled library, test scope included, were submitted as components (Zipkin listed junit, h2 and a log4j-core 2.11.1 it does not ship; those 272 declarations are now ignored); Syft's `UNKNOWN` versions and jars named from their OSGi symbolic name are normalised; unversioned in-tree kernel modules are kept as leads instead of one submission line per `.ko`.

### Java runtimes (November 2026, third round)

Java4Shell (CVE-2026-114938) lives in the Java runtime, and many products bundle their own, so the fingerprint pack now recognises HotSpot's JVM library by the build string it carries (`OpenJDK 64-Bit Server VM (17.0.15+6) for linux-amd64 JRE (17.0.15+6), built on …`). The finding reports the JRE's full version, the same string Syft reads from the runtime's `release` file, so the two layers merge into one component linked to the `openjdk` watchlist entry. Checked on Temurin 17.0.15+6 (Linux) and 21.0.7+6 (Windows `jvm.dll`), SapMachine 21.0.7, Liberica 17.0.15+10 (server and client VMs) and Ubuntu's openjdk-21 21.0.12.1. IBM Semeru 17.0.15 with OpenJ9 0.51.0 carries no HotSpot string and is reported as detect-only `eclipse openj9`, not as `openjdk`.

| Artifact | Listed | Found, same version | Watchlist |
|---|---|---|---|
| Eclipse Temurin JRE 17.0.15+6 (Linux x64), new | 7 | 5 (GIFLIB and libjpeg have no version string) | 1/1 |
| Elasticsearch 8.15.0, bundled JDK now listed | 26 | 26 (openjdk 22.0.1+8-16) | 2/2 |

### Closed-source and Windows proofs (November 2026, second round)

Six more corpus entries come from commercial or vendor-built downloads with a public statement of what they contain: Splunk Universal Forwarder 9.2.1 and 9.0.9 (Splunk's advisory SVD-2024-0304 names the OpenSSL and curl versions), Microsoft's Visual Studio Code 1.95.3 `.deb` (the repository's `cgmanifest.json`), Wireshark 4.4.19's Windows NSIS and MSI installers (the bundle list in `tools/win-setup.ps1`) and Elasticsearch 8.15.0 (`build-tools-internal/version.properties`). The corpus is now 24 artifacts: 483 of 521 listed components found, 481 of them at the maker's version, and 39 of 39 watchlist components.

| Artifact | Listed | Found, same version | Watchlist |
|---|---|---|---|
| Splunk Universal Forwarder 9.2.1, 9.0.9 | 2 × 2 | 2 × 2 (OpenSSL 1.0.2zj, curl 8.5.0) | 4/4 |
| Visual Studio Code 1.95.3 | 3 | 3 (Electron 32.2.1, Chromium 128.0.6613.186, Node.js 20.18.0) | 0/0 |
| Wireshark 4.4.19 NSIS / MSI | 27 / 27 | 14 / 13 (c-ares: see below) | 2/2 |
| Elasticsearch 8.15.0 | 25 | 25 | 1/1 |
| Pillow 10.0.0, 10.0.1 ×2 (re-run) | 3 × 12 | 3 × 10 (was 3 × 4) | 9/9 |

The two version disagreements are both c-ares in Wireshark: the build script names a 1.28.1 archive, but the `cares.dll` that ships was built by vcpkg and calls itself 1.27.0 in its version resource and in its code. Elasticsearch's own `NOTICE.txt` lists commons-logging 1.1.1 while every bundled jar is 1.2. Both are the kind of gap between a maker's paperwork and its artifact that the census is for.

Products with no public component list were scanned to see what the tool reports; they are not in the corpus:

- **Discord 0.0.75** (`.deb`): Electron 32.2.2, Chromium 128.0.6613.186 and Node.js 20.18.0, which is what Electron's own release metadata gives for 32.2.2.
- **Netgear R7000 firmware 1.0.11.136** (2022): opened by the new squashfs carver; curl 7.36.0, OpenSSL 1.0.2h, BusyBox 1.22.1 and zlib 1.2.5 in the base system, curl 7.59.0 and 7.61.1 with OpenSSL 1.0.2r in the bundled Bitdefender agent, curl 7.68.0 in the Ookla speed test. No public GPL archive for this build was found to confirm them.
- **Visual Studio Code's `bin/code-tunnel`** statically links OpenSSL 3.1.4 from an internal prebuilt package; Microsoft's notices for the CLI list only the Rust `openssl` crate.
- **Vault Enterprise 1.17.6** and **Grafana Enterprise 11.3.0** (Go): 443 of 451 and 409 of 424 modules shared with the open-source `go.mod` carry the same version; the rest are enterprise-only modules (54 and 20), local replacements and a few newer pins.

A version census still records presence, not exposure: Splunk states it is not affected by some CVEs in the libraries it ships, for example.

Defects and gaps this round found and fixed, each with a test:

- **MSI installers yielded nothing**: 7-Zip names cabinet members by File-table keys (`filWireshark_exe`), so neither Syft nor people could use them. The scanner now reads the MSI string pool and the File, Component and Directory tables and restores installed paths (Wireshark's MSI: 0 components before, 55 after). The table reader is fuzzed.
- **Any HTML notices file outside Chromium's format crashed the scan**: the Go port of the HTML-to-text step used a backreference RE2 does not support. Fixed, with panic containment around the notices layer; HTML table rows separated by blank lines were also dropped, in Go and in Python's notices extractor.
- **Firmware without unblob was not opened**: a built-in carver now finds squashfs superblocks inside unrecognised blobs (Netgear `.chk`, TRX). Files named `.bin` are treated as firmware only with a firmware header, a filesystem inside or a size of 4 MiB or more, so Electron's V8 snapshots no longer show up as "needs unblob".
- **Version probes read the wrong byte on odd addresses**: the Thumb-bit mask meant for 32-bit ARM was applied to x86, so a function at `0xed7f` (Pillow's lcms2) was missed. Fixed in Go and Python.
- **Windows DLLs had no probes**: the probe and symbol rules now use PE export tables (x86, x86-64, ARM64); Wireshark's `brotlidec.dll` gives brotli 1.2.0 from `BrotliDecoderVersion()`. Probes can also decode functions that return a version literal (`hb_version_string`, `opj_version`, `opus_get_version_string`), plus new number encodings for SQLite, Little CMS, libpq, LZ4 and zstd.
- **Common libraries outside the watchlist went unreported**: 23 detect-only fingerprints (`watchlist: false`; reported with versions, no watchlist link): zlib, zlib-ng, SQLite, libpng, libtiff, libjpeg-turbo, lcms2, libpq, bzip2, libarchive, expat, Electron, Chromium, Node.js, HarfBuzz, OpenJPEG, Opus, LZ4, zstd, libssh, GnuTLS, Lua and MIT Kerberos. Each rule was checked against a real build.
- **curl 8 linked statically kept no `libcurl/` string** (Splunk's `splunkd`): a rule reads `curl_version_info()`'s version among its feature names, at 0.8.
- **zlib-ng was reported as zlib 1.2.13** (it keeps zlib's banner): string rules take `unless_any`, and a binary that Syft names from its version resource (zlib-ng's DLL calls itself "zlib" 2.1.5) folds into the fingerprint finding at the same file and version.
- **Windows version-resource names and versions** are tidied ("The c-ares library" → c-ares, "6.7.3.0" → 6.7.3), and a DLL with no version resource is a lead (0.6), not a 0.9 component.
- **eval**: a listed name matches every finding with that name (the notices file and the jar), and names are compared without punctuation (node.js = nodejs) plus a short alias list (Zstandard = zstd).

### Phases 5 to 10 (December 2026)

Four decisions shaped the work: GPL-licensed signature sets serve only as a checklist (each pattern is written from the component's own source and checked against real builds); no third-party datasets are vendored (no Retire.js signatures, no endoflife.date snapshot); releases are tagged scanner binaries; and the fingerprint factory runs as a manual GitHub workflow, the only place the network is used, committing derived results and never binaries.

**Coverage.** The pack grew from 50 to 139 components. Each new rule names the upstream source line it reads, carries samples that must and must not match, and records the builds it was checked on. The factory's December run checked 788 package builds across Debian (bullseye, bookworm, trixie; six architectures), Alpine (3.16, 3.19, 3.22; four), OpenWrt (22.03, 23.05, 24.10; five) and npm: 751 found at the package's upstream version, 16 presence-only components found, none at a wrong version, 21 missed. The misses are recorded per build (wget's version string has no fixed neighbour in Debian's builds, iptables and mosquitto differ by build, systemd-boot's EFI stub). The negative corpus of 154 packages produced no finding. The run found and fixed, among others: Debian's `+really` versions, alignment padding between a version and its neighbour on MIPS and ARM, OpenWrt's section-header-less binaries, MIPS16e code in OpenWrt's libraries, mbedTLS 3.x building its version from immediates, a libpcap rule firing on arping, distribution patches that change the version text (accepted per package, by hand), and true positives in the first negative list (CMake bundles curl).

**Binaries alone.** Five OpenWrt 23.05.5 images (x86-64, ath79 MIPS, ramips MIPS, ipq40xx ARM, filogic AArch64) are in the corpus a second time with the package database removed, so recall measures what the binaries give away: 47 of 47 listed components at the image manifest's version (BusyBox, dropbear, dnsmasq, mbedTLS, wolfSSL, json-c, jansson, the kernel and others). Pillow's macOS wheels (x86-64 and arm64) give 11 of 12 each; before Mach-O support the scanner found 4.

**Corpus.** 32 artifacts: 567 of 600 listed components found, 560 of 562 at the maker's version (the two are Wireshark's c-ares, above), 100 % precision on the 567 adjudicated findings. On the 25 artifacts the November corpus already had, recall went from 489 to 498 of 529: lxml's libxml2 and libxslt, freetype in Pillow (presence only: the library does not carry its version as data), Cyrus SASL in psycopg2, OpenBLAS in NumPy (now with its `.dev` suffix) and `javax.inject-1.jar` in both Zipkin jars. A full evaluation takes 5 min 16 s with downloads cached, against 6 min 16 s for the smaller November corpus. Still missed: libxcb, OpenLDAP, GIFLIB and libjpeg in the JRE, and a dozen small Wireshark codec libraries. *Correction (0.5.0):* the evaluation counts what reaches the submission, and the `javax.inject` rule was lowered to a 0.5 lead after this run, so the 0.4.0 release itself gives 565 of 600; 0.5.0 restores it at 0.7 inside Spring Boot jars (below).

**Outputs.** Every submission validates against the official CycloneDX 1.6 and 1.7 and SPDX 3.0.1 schemas in CI. The product's SHA-256, the product-to-component dependency record, the post-build lifecycle and generic purls lifted sbomqs from 5.0 to 5.9 on the Brotli wheel; supplier and licence fields stay empty because a binary scan cannot know them, so CI holds a 5.5 floor rather than chasing the top score.

**Application bundles, checked on real builds.** A PyInstaller 6.22.3 one-file Linux executable opens to 27 members: requests 2.34.2 from its `dist-info`, CPython 3.13.18 and the OpenSSL, SQLite, expat, zlib, bzip2 and liblzma inside `libpython`. .NET 8 single-file apps open framework-dependent (4 files) and self-contained with compression (172 files, bundle format 6, deflate); Newtonsoft.Json 13.0.1 and the runtime pack come from the bundled `.deps.json`. Neither was visible before.

**Exposure hints** stay in the local report: for each component in an ELF file, the programs and libraries that list it in `DT_NEEDED`, which of those a systemd unit or init script starts (OpenWrt's procd `command` lines included), and PIE, RELRO, NX, canary and fortify for every program, with the services that lack a protection listed. They help a reader decide what to look at first; they are not reachability claims and never enter a submission.

### Closing the gaps (0.5.0, December 2026)

**Factory misses.** All 21 misses of the 0.4.0 run are closed, and OpenWrt 21.02 joined the sources: the latest run checks 113 components on 875 builds and finds 803 at the right version and 72 where the binaries carry no version (libxcb, giflib, snappy and the like), with none wrong and none missed; the 154-package negative corpus still produces nothing. The new rules were also tried on 24 builds per component where the factory normally takes 8 (wget, mosquitto, iptables, libxml2, tcpdump, pcre, avahi: 168 of 168). Three needed a new kind of evidence, because their version literal sits wherever the linker put it:

- **Data pointers.** wget's generated `version.c` defines `version_string`, `compilation_string` and `link_string` side by side. The compile command line is easy to recognise (`-DSYSTEM_WGETRC=`), so a pointer rule finds the data word that points to it (a relocation addend on x86-64, AArch64, RISC-V and PowerPC; the value in place on i386, ARM, MIPS and in packed RELR tables) and reads the strings its neighbours point to. libxml2 exports `xmlParserVersion`, a pointer whose literal Debian's x86-64 build merged into the tail of another string: a pointer probe reads it through the export. OpenLDAP keeps `LDAP_VENDOR_VERSION` (20603 for 2.6.3) as the integer after the pointer to "X_OPENLDAP" in its API feature table. Nothing is executed or relocated; the scanner reads the file.
- **New neighbours** for the rest: mosquitto's usage text and `mosquitto_ctrl`'s module list, iptables-xml's long options, systemd-boot's `LoaderInfo` marker (systemd 252 still named its SBAT component "systemd"), avahi's `STATUS=%s 0.8 starting up.`, pcre's version after arbitrary table bytes, tcpdump 4.9's `char version[]` (in .data among unrelated values, the only bare version in the program), and React 18.2.0's UMD builds, which were promoted from a "next" build and still say `18.2.0-next-9e3b772b8-20220608` next to the release's `reconcilerVersion`.
- The factory now writes Alpine's and OpenWrt's `0.9_rc5` as upstream's `0.9-rc5`, and drops results for components it no longer checks.

**Corpus misses.** 593 of 600 listed components found (was 565 for 0.4.0), 568 of 574 at the maker's version, 100 % precision on the 593 adjudicated findings, in 5 min 19 s. Closed: libxcb in the five Pillow wheels and GIFLIB in the JRE (exported functions; neither library carries its version), OpenLDAP 2.6.3 in psycopg2 (the feature table), IJG libjpeg 6b in the JRE (`JVERSION` in the message table; libjpeg-turbo, which keeps the same text, is told apart by its copyright), `javax.inject` in Zipkin (0.7 inside Spring Boot's `BOOT-INF/lib`, whose names the build writes from Maven coordinates), and in Wireshark's two installers bcg729, opencore-amr, sbc and snappy (exports), libilbc 2.0.2 (`WebRtcIlbcfix_version()` copies the version into the caller's buffer with two immediate stores, which a new probe decodes), libmaxminddb 1.4.3 (`MMDB_lib_version()` found by its shape in the static `mmdbresolve.exe`), nghttp3 (`nghttp3_version()` returns an info struct; its guard against the caller's minimum version needed a second x86-64 pattern), spandsp 0.0.6 and speexdsp. vcpkg builds also name each port's source directory in their assertion paths (`buildtrees\nghttp3\src\v0.14.0-….clean\`), which the scanner now reads as a version wherever it appears.

Two of those disagree with the maker's build script, like c-ares before them: Wireshark's archive list names nghttp3 1.1.0 and speexdsp 1.21.1, but the DLLs that ship are nghttp3 0.14.0 (its version function, its version string and its vcpkg path agree) and speexdsp 1.2.1 (there is no upstream 1.21.1). They are counted as wrong versions against the script, six in all. Seven listed components stay missed, and none of them can be found in the artifact: falcosecurity-libs (no plugin, code or string ships), zlib's contrib minizip (Wireshark links minizip-ng instead), minizip-ng's version (statically linked into `Wireshark.exe`, which names it only in its compiled-with list; reported as a 0.6 lead without version), and libpcap in the MSI (the MSI does not carry the Npcap installer).

**Node.js single executable applications.** postject puts the SEA blob in an ELF note, a Mach-O section (`NODE_SEA`/`__NODE_SEA_BLOB`) or a PE resource named `NODE_SEA_BLOB`; the scanner finds that region from the headers alone, the blob inside it by its magic number, and checks every length against the file (with and without the exec-argv byte Node 22.20 added, and 4-byte lengths for 32-bit builds). The main script and the assets are written out and scanned like any other files; a V8 snapshot is written as a blob. Checked on a real SEA built with Node 22.23.4 and postject: lodash 4.17.21 found in the bundled main script and in an asset (the minified lodash build needed a rule of its own), and node 22.23.4 in the host.

**blint deep mode.** `--blint` runs blint 4.x, when it is on `PATH`, once over the unpacked trees in the helpers' sandbox, without blintdb (a downloaded symbol dataset, left out by the no-datasets decision), and merges its components: what blint read from build metadata at 0.8, its guesses as leads, imported-library names and unversioned binaries dropped. On NewPipe 0.29.1's APK from F-Droid it adds 100 AndroidX and other libraries from their `.version` files, where the other layers find none. The corpus has no Android app. On it, blint finds nothing the other layers miss among the 600 listed components and adds four NuGet packages that the .NET bundle inside VS Code's `vsce-sign` names in its deps file (System.Text.Json 8.0.3 among them; blint gives no file for these, so they are located at the artifact), and the run takes 14 min 14 s instead of 5 min 19 s. Deep mode is for Android apps and for Go, Rust and .NET programs, not a default.

**Sandbox fix.** The helper sandbox mounted its private `/tmp` after binding the extraction directory, which hid both when the extraction root lived under `/tmp`, the default: with bubblewrap installed, 0.2.0 to 0.4.0 could not run 7-Zip, innoextract or unblob at all (the corpus runs had no bubblewrap). The private `/tmp` now goes on first, the inputs are bound back read-only and the output directory writable, a host that refuses bubblewrap new namespaces falls back with a note in the log, and a test runs a real program through bubblewrap. The corpus's Windows installers now open inside the sandbox.

### A test on 500 commercial apps (December 2026)

To find what the scanner misses outside the corpus, 500 commercial apps that are not in the census were scanned and nothing was submitted. They are free or trial downloads that winget lists with a proprietary licence: 348 Windows installers and 152 macOS builds of such products from Homebrew, each checked against the catalogue's SHA-256. Three unpacker defects came out of it:

- **bzip2 DMGs.** A DMG compressed with bzip2 begins with its first compressed chunk ("BZh") and was opened as a bzip2 file. The UDIF `koly` trailer is now read before the magic numbers.
- **macOS package payloads.** These are "odc" cpio archives (magic 070707), and the cpio library reads only the SVR4 formats. Every payload came back empty until a small odc reader was added.
- **Other Windows installers.** Anything but NSIS, Inno Setup and InstallShield was never opened. 7-Zip is now asked whether a program of 1 MB or more holds an archive, and only such programs are extracted; 83 of the 500 apps opened this way (Squirrel packages, Chromium-style 7z payloads, WiX Burn cabinets). Without 7-Zip, or at the depth limit, the guess is dropped without a note.

Two helpers were also too old. The system's 7-Zip 23.01 lists the partitions of an XZ-compressed (ULMO) DMG without decompressing them, which needs 7-Zip 24.01. innoextract 1.9, the latest release, reads Inno Setup only up to 6.0.5. `xenolith-scan helpers` now shows each helper's version and warns about both, and so does the scan log.

With those fixes, and with 7-Zip 26.00 and innoextract built from upstream source, 450 of the 500 opened: every macOS build and 298 of 348 Windows installers. The scan made 48,562 findings at 0.7 or above. Still closed: 20 installers made with Inno Setup 6.4.2 or later, which upstream innoextract doesn't read either; 21 custom bootstrappers, web-download stubs and install4j installers; and two UPX-packed stubs.

In the apps that do open, the largest gaps, by apps affected, are:

- Chromium linked in outside Electron: rebranded browsers, Qt WebEngine, CEF and NW.js on macOS (27).
- FFmpeg without a version (98, 93 of them the `ffmpeg.dll` that Chromium and Electron ship, which carries no version string).
- Frameworks embedded in macOS apps, whose Info.plist the scanner doesn't read: Mantle 49, Squirrel 47, ReactiveObjC 41, Sparkle 23, Qt 17.
- Programs left under MSI file-table keys: 1,569 in 36 apps, mostly .NET libraries.
- Libraries that ship as their own files and have no fingerprint yet: libffi, JNA, winpty, Mesa llvmpipe and the MinGW-w64 runtime.

## Security of the tool itself

The tool reads attacker-controlled input by design. Run every parser under the unpacking limits, fuzz the extractors (Go's native fuzzing), run optional helpers (and blint in deep mode) in a bubblewrap sandbox (read-only host, private `/tmp`, no network, only the output directory writable; `XENOLITH_SANDBOX=off` to disable) when `bwrap` is installed and usable, never execute or mount artifact content, and keep the dependency set small and pinned with automated update PRs. Treat a parser crash on a malformed artifact as a bug to fix, not a scan result.
