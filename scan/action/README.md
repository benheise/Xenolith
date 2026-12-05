# xenolith-scan GitHub Action

For vendors who want every release's component list in Xenolith: scan the release
artifact in CI and open the pull request automatically.

```yaml
name: Publish component list
on:
  release:
    types: [published]

jobs:
  xenolith:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: gh release download ${{ github.event.release.tag_name }} --pattern 'acme-fw-*.bin' --dir dist
        env:
          GH_TOKEN: ${{ github.token }}
      - uses: benheise/Xenolith/scan/action@main
        with:
          artifact: dist/acme-fw-${{ github.event.release.tag_name }}.bin
          supplier: Acme Networks
          product: Acme Firewall
          version: ${{ github.event.release.tag_name }}
          type: firmware
          source-url: ${{ github.event.release.html_url }}
          submit: "true"
        env:
          GH_TOKEN: ${{ secrets.XENOLITH_SUBMIT_TOKEN }}   # a fine-grained token that can fork and open PRs
```

Without `submit: "true"` the action only scans and uploads `report.html`,
`not-inspected.txt` and `submission.cdx.json` as a workflow artifact for your review.
The report never leaves your repository; only the submission goes to Xenolith, and only
when you ask. Setting `submit` is the attestation that your organization permits
publishing the list.

Pin `ref` to a release tag (`scan/v0.1.0`) once one exists; `main` builds the current
scanner from source with `go install`.

## Scan attestation (optional)

With `attest-scan: "true"` (and `permissions: id-token: write` on the job) the action
signs an in-toto attestation over `submission.cdx.json` with Sigstore's keyless flow.
Its predicate records the artifact's file name and SHA-256, the submission's SHA-256 and
the scanner, Syft and fingerprint-pack versions; the bundle is written next to the
submission as `submission.sigstore.json`. Anyone can then check that a submission came
from your workflow:

```
cosign verify-blob-attestation --bundle submission.sigstore.json \
  --type https://github.com/benheise/Xenolith/scan/attestation/v1 \
  --certificate-identity-regexp '^https://github.com/acme/firmware/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  submission.cdx.json
```

The attestation proves which workflow produced the submission and from which scanner
release; it does not prove that the scanned file was the one claimed unless the verifier
also holds that file and compares its SHA-256.

`cyclonedx: "1.7"` writes the submission as CycloneDX 1.7 (Xenolith reads 1.4 to 1.7).
Every scan also writes `submission.spdx.json`, the same content as SPDX 3.0.1.
