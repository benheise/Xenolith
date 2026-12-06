# xenolith-scan

> **Moved.** xenolith-scan now lives in [benheise/xenolith-scanner](https://github.com/benheise/xenolith-scanner), with its history, the fingerprint pack and the factory. This copy is frozen and will be removed once v0.5.0 is released there; send changes to the new repository.

What third-party components are inside a commercial product? Point this at the artifact
customers receive (an installer, a firmware image, an appliance disk image, an archive, a
container image) and get two things back:

- `submission.cdx.json`: a minimal CycloneDX 1.6 SBOM (`--cyclonedx 1.7` for 1.7) that
  passes Xenolith's `python -m xenolith community --check`: product identity, artifact
  hash, the component list with how each one was found and how sure the tool is, the
  product-to-component dependency record and a post-build lifecycle. No file paths, no
  evidence strings. Safe for a public pull request. `submission.spdx.json` carries the
  same list as SPDX 3.0.1 JSON-LD.
- `report.html`: everything, for your eyes: where each component was found, the string
  or symbol that identified it, and `not-inspected.txt`, the list of what the tool could
  not open (encrypted partitions, formats without a helper). A scan shows what is
  present; it never claims something is absent.

```
xenolith-scan scan acme-fw-7.2.9.bin               # unpack, detect, write ./xenolith-out/
xenolith-scan scan acme-app.apk --blint            # deep mode: blint as a fourth layer
xenolith-scan review xenolith-out                  # keep or drop low-confidence findings (--source-url to add the download link)
xenolith-scan submit xenolith-out --attest         # open the pull request (gh) or print the upload path
xenolith-scan diff old-scan/ new-scan/             # what changed between two versions
xenolith-scan eval scan/corpus/manifest.yaml       # recall and version accuracy on the evaluation corpus
xenolith-scan helpers                              # which optional unpackers (and blint) are installed
```

When it runs in a terminal, `scan` asks where the file can be downloaded (skip with Enter, or
pass `--source-url https://…`). The link goes into the submission next to the file's SHA-256, so
anyone can fetch the same bytes and check the result; it also becomes the first step of the
record's discovery path on the site. `review --source-url` adds it to an existing scan.

Design and rationale: [`design/xenolith-scan.md`](../design/xenolith-scan.md).
Contributor workflow: [CONTRIBUTING.md §3](../CONTRIBUTING.md#3-submit-an-sbom).

## How it works

1. **Unpack**, recursively and statically, into a private temporary tree: zip/jar, tar,
   gzip, bzip2, xz, zstd, lzma, 7z, ar/deb, rpm, cpio, squashfs, ISO 9660, ext4, raw disk
   images (MBR/GPT), AppImage, Electron asar, and squashfs carved out of firmware blobs
   (router `.chk`/`.trx` images). Also built in, for firmware and appliances: Linux kernel
   images (bzImage, zImage, with the initramfs), U-Boot uImage and FIT images, Android
   sparse, boot, super and OTA `payload.bin` images, UEFI firmware volumes, Intel HEX and
   S-records, macOS packages (xar with gzip or pbzx payloads in either cpio format), and
   makeself/`.run` archives; and for
   applications: PyInstaller one-file executables, .NET single-file bundles and Node.js
   single executable applications (the bundled libraries, `dist-info` metadata,
   `.deps.json`, the application's main script and its assets come out and are
   scanned).
   UPX-packed executables and high-entropy (likely encrypted) firmware are labelled in
   `not-inspected.txt`, not opened. Optional helpers found on `PATH`: 7-Zip (MSI, CAB,
   NSIS, InstallShield, DMG, VMDK, qcow2, VHD, and any other Windows installer of 1 MB or
   more that carries an archive, such as Squirrel, WiX Burn and Chromium-style installers;
   MSI files get their installed paths back from the MSI tables), innoextract (Inno
   Setup), unblob (firmware blobs, UBI, JFFS2, cramfs). Use 7-Zip 24.01 or later: older
   versions can't decompress DMGs compressed with XZ (ULMO), or ZIP, SquashFS and RPM
   archives compressed with Zstandard. innoextract 1.9, its latest release, reads Inno
   Setup only up to 6.0.5; 1.10 built from upstream source reads up to 6.3.3, and nothing
   yet reads 6.4.2 and later. `xenolith-scan helpers` shows each helper's version and
   warns about older ones, and so does the scan log. Helpers run inside bubblewrap when it is installed and usable (read-only
   host, private `/tmp`, no network; `XENOLITH_SANDBOX=off` turns it off; a host that
   refuses it new namespaces gets a note in the log). Nothing from the artifact is executed,
   mounted or emulated. Depth, byte and file limits bound the extraction; traversal
   names, links and device files are refused.
2. **Detect** with three layers (four with `--blint`) and merge the evidence per
   component:
   - [Syft](https://github.com/anchore/syft) (embedded as a library): package databases
     (dpkg, rpm, apk...), language manifests, Go/Rust/.NET/Java binaries, version-string
     classifiers for common native binaries.
   - the Xenolith **fingerprint pack** (`catalog/fingerprints.yaml`, pinned into the
     binary, `--fingerprints` for a newer one; 153 components): version strings, static
     data markers, defined ELF symbols, PE exports and Mach-O symbols, and what version
     functions return (a constant or a literal) on x86, x86-64, AArch64, ARM and Thumb-2,
     MIPS (o32, n64 and MIPS16e), PowerPC (32- and 64-bit) and RISC-V, for the watchlist
     components and for common libraries the census does not track (zlib, SQLite,
     libpng, BusyBox, dropbear, mbedTLS, wolfSSL, json-c, systemd, U-Boot, Electron,
     Chromium, Node.js, front-end JavaScript libraries and others, marked
     `watchlist: false`). Binaries stripped of their section headers (OpenWrt's
     `sstrip`) are read through their dynamic segment. Where a version has no fixed
     neighbour, the pack follows data pointers: the string an exported pointer
     variable points to (libxml2's `xmlParserVersion`), the pointer next to a pointer
     to a recognisable string (wget's `version_string` beside its compile command), or
     the integer stored next to one (OpenLDAP's feature table). It also reads version
     functions that copy their answer into the caller's buffer with immediate stores,
     and ones that return an info struct (nghttp2/nghttp3). Rust programs give up the
     crates they were built from through the source paths in their panic messages,
     and vcpkg builds through the port source directories in their assertion paths.
     Every literal in the pack is found in one pass per file, and a rule's regular
     expression runs only around a hit. This is what finds a statically
     linked Brotli or OpenSSL with no package metadata, and a Java runtime a product
     bundles: HotSpot's `libjvm.so` / `jvm.dll` carries its build string ("OpenJDK
     64-Bit Server VM (17.0.15+6) for linux-amd64 JRE (17.0.15+6)"), reported as
     `openjdk` with the full Java version. IBM Semeru's OpenJ9 VM is reported
     separately as `eclipse openj9`, since it isn't HotSpot.
   - **notices files inside the product** (THIRD-PARTY-NOTICES, LICENSES.chromium.html,
     embedded CycloneDX/SPDX files). A name such a file gives without a version is kept
     as a lead (0.6): credits files also list what the product was built with.
   - with `--blint`, [blint](https://github.com/owasp-dep-scan/blint) (`pip install
     blint`, found on `PATH`) runs once over the unpacked files in the same sandbox as
     the helpers. It adds what binaries say about their own dependencies that the other
     layers miss, above all Android apps (every AndroidX and other library's
     `.version` file: NewPipe's APK gives 100 libraries with blint, none without) and
     Go, Rust and .NET binaries. What blint read from build metadata counts 0.8; its
     guesses stay leads. blint's symbol database (blintdb, a downloaded dataset) is
     never used.

   Every finding is then **linked to the census watchlist by name**, with the same
   patterns the census uses when it reads a submission (`catalog/components.yaml`,
   embedded as `internal/watchlist/watchlist.min.json`; `make sync` refreshes it). So a
   `jenkins-core` jar, a `shiro-core` jar or a dpkg `bind9` is marked as a watchlist
   component without a fingerprint of its own. Fingerprints stay for what has no usable
   name: statically linked libraries, runtimes inside a larger binary, and files that
   state their own version (Gecko's `platform.ini`, `Image/ExifTool.pm`).
3. **Identify the product** from what the artifact says (PE VERSIONINFO, Info.plist,
   os-release, image labels, the file name), match it against Xenolith's product registry
   (embedded snapshot, so the result lands on the existing page with its CPE), and confirm
   with you. Nothing is submitted under a guessed name: `--supplier/--product/--version`
   for CI, prompts otherwise.
4. **Emit** the submission and the local report. Findings below 0.7 confidence stay in
   the report unless `review` keeps them. Xenolith reads the confidence and makes
   statements only from findings at or above that line. The local report also lists the
   libraries that implement cryptography (a starting point for a cryptographic bill of
   materials), which programs load each component's library and which of those a
   systemd unit or init script starts, and the hardening of the programs (PIE, RELRO,
   NX, stack canary, fortify). Those are triage hints for your eyes, never part of a
   submission, and they say nothing about whether vulnerable code is reachable.

| Evidence | Confidence |
|---|---|
| Installed-package database, embedded build info, exact version string | 0.9 |
| Version probe (constant returned by a version function), Syft binary classifier | 0.8 |
| Version read through a data pointer, a buffer-writing or info-struct version function | 0.8 |
| blint, from build metadata (Android `.version` files, Go/Rust/.NET build info) | 0.8 |
| Build path in the binary (vcpkg port directory, Rust crate source path) | 0.7 |
| Notices file shipped in the product | 0.75 |
| Name in a notices file with no version (a lead only) | 0.6 |
| Declared manifest (lock file) not confirmed by an installed copy | 0.7 |
| Defined symbols (presence, no version) | 0.7 |
| Static data marker, class file present | 0.6 |
| File name written by the build (Spring Boot `BOOT-INF/lib`) | 0.7 |
| File name only | 0.5 |

Some things Syft reports are not evidence of what ships and are handled accordingly: the
dependencies declared in the `pom.xml` of a bundled library are ignored (counted in
`not-inspected.txt`), a declared dependency without a resolved version drops to 0.5, and
an in-tree kernel module with no version of its own drops to 0.6.

## Checking fingerprints against real builds

Each fingerprint in pack v2 records where its pattern comes from in the upstream source
(`source`), synthetic samples that must and must not match (`tests`, run by the Go and
Python test suites), and the builds it was checked on (`checked`). `xenolith-factory`
does the checking:

```
go run ./cmd/xenolith-factory validate [-only zlib,curl]   # distro packages of every version and architecture
go run ./cmd/xenolith-factory negative                     # packages that must not match anything
go run ./cmd/xenolith-factory propose <file>...            # candidate version strings from builds you have
```

`validate` downloads the packages named in `catalog/factory.yaml` from Debian, Alpine,
OpenWrt and npm (signed indexes, each file checked against its index hash), unpacks
them, runs the pack, and compares what it finds with the package's upstream version;
results go to `catalog/fingerprint_checks.json`. The latest run covers 113 components
on 875 builds (OpenWrt back to 21.02): 803 found at the right version, 72 found where
the binaries carry no version (libxcb, giflib, snappy and the like), none at a wrong
version and none missed. `negative` runs the pack
over 154 packages that contain none of its components and records anything it reports
in `catalog/fingerprint_negative.json` (nothing at present). Only derived results are
committed, never the packages. The *Fingerprint factory* GitHub workflow runs both on
demand and opens a pull request with the refreshed files; the network is used there and
nowhere in a scan.

## Evaluation

`scan/corpus/manifest.yaml` lists 32 public artifacts (Debian packages, Python wheels
for Linux and macOS, npm and Maven packages, OpenWrt images for x86-64, MIPS and ARM
routers, Splunk's Universal Forwarder, Visual Studio Code, Wireshark's Windows
installers, Elasticsearch, a Temurin JRE) with ground truth the maker published. The
Windows installers need 7-Zip on `PATH`. Five OpenWrt entries are scanned with the
package database removed (`hide`), so they measure what the binaries alone give away.
`xenolith-scan eval` downloads them, checks the hashes, scans and prints recall, version
accuracy and watchlist recall per artifact, and precision over the findings whose
presence has been checked by hand (`adjudicated` in the manifest); `eval.json` has the
missed, wrong-version and unlisted lists and `components.json` the per-component tally.
December 2026 (0.5.0): 593 of 600 listed components found, 568 of 574 versions right,
and 100 % precision on the 593 adjudicated findings. The six wrong versions are where the
maker's build script and the shipped DLL disagree (Wireshark's c-ares, nghttp3 and
speexdsp), and the seven misses are components the artifact does not carry. Results and
the defects the corpus found are in the
[design doc](../design/xenolith-scan.md#closing-the-gaps-050-december-2026).

## Building

Go 1.26 or newer. From this directory:

```
make build        # copies the fingerprint pack and registry snapshot in, builds ./xenolith-scan
make test
```

Releases are built by `.github/workflows/release-scan.yml` on tags `scan/vX.Y.Z`:
linux, macOS and Windows on amd64 and arm64 plus linux arm/riscv64/ppc64le/s390x, signed
with Sigstore cosign (keyless), with checksums, SLSA build provenance and the tool's own SBOM.
Vendors can run the same binary in CI with the composite action in [`action/`](action/),
which can also sign the scan with a Sigstore attestation (`attest-scan: true`).
CI validates every submission against the official CycloneDX 1.6 and 1.7 and SPDX 3.0.1
schemas and holds a minimum sbomqs quality score.

## Privacy and safety

- No network during a scan (the one exception: a `registry:` image reference is pulled
  by Syft). `submit` talks to GitHub only when you run it; nothing else phones home.
- The submission carries the artifact's SHA-256 and file name, never its path, and never
  host paths, user names or build directories from the machine that ran the scan.
- Helpers run with a timeout, an empty environment and the extraction directory as
  their working directory, inside a bubblewrap sandbox (read-only host, no network,
  only the extraction directory writable) when `bwrap` is installed. Encrypted content is listed as not inspected; the tool holds
  no keys and attempts no decryption.
- Get permission before scanning and before submitting: see the contributor workflow.
