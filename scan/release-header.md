`xenolith-scan` finds the third-party components inside a commercial product's installer,
firmware image, archive, disk image or container image, and writes a submission for Xenolith.

**Verify a download.** Check the signature on the checksums file, then compare the file's
SHA-256 with the line for it in `checksums.txt`:

```
cosign verify-blob checksums.txt \
  --certificate checksums.txt.pem --signature checksums.txt.sig \
  --certificate-identity-regexp '^https://github.com/benheise/Xenolith/\.github/workflows/release-scan\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c checksums.txt
```

Each archive also has a GitHub build-provenance attestation (`gh attestation verify <file> -R benheise/Xenolith`)
and SLSA provenance (`*.intoto.jsonl`), and an SBOM of the binary (`*.cdx.json`).
