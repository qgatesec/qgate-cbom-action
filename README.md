# qgate-cbom-action

**Zero-custody Cryptographic Bill of Materials (CBOM) readiness check for GitHub Actions.**

`qgate-cbom-action` builds (or loads) a CycloneDX 1.6/1.7 CBOM **on your own runner**, strips every identifying detail from it locally, and writes a deterministic post-quantum readiness summary to the GitHub Actions job summary.

> Status: v1.0.0 (Apache-2.0). Apache-2.0. Not a compliance certification or security audit.

## Why zero-custody

Security teams should not have to hand their private repository to a vendor to learn which cryptography they use. This Action:

- runs **entirely on the customer's runner**;
- **never uploads** the repository, the raw CBOM, or the sanitized CBOM anywhere (there are no upload steps, no network calls except downloading the pinned cdxgen tool when generation is requested);
- writes the unsanitized CBOM and generator scratch files (which contain source paths) to a **private temp directory** and deletes them at the end;
- removes the `atom` AST cache (`.chen`) from the scanned tree if the Action created it;
- opens **no pull requests** and edits no code. All remediation guidance is manual and deterministic.

Because the Action is open source, you can audit exactly what it reads and writes.

## What gets stripped

The sanitizer (`scripts/sanitize_cbom.py`) is an **allowlist**: it rebuilds a new CBOM from known cryptographic fields instead of trying to block known-bad ones.

| Removed | Kept |
|---|---|
| `gitUrl`, `revision`, commit hashes, repository URLs, purls | Asset type (algorithm, certificate, protocol, related crypto material) |
| File paths, line numbers, evidence, call stacks, `.chen`/`atom` metadata | Algorithm name, primitive, algorithm family, curve, mode, padding |
| Authors, owners, emails, supplier/manufacturer | Parameter set / key size |
| Certificate subject / issuer names, serial numbers, validity dates | OIDs |
| Internal hostnames, component names of config files (e.g. `nginx.conf`) | Protocol type and version(s), cipher-suite names |
| BOM `serialNumber`, timestamps, tool metadata, annotations, dependencies, services | crypto functions, classical / NIST quantum security levels |
| Key material (`value`), key IDs, fingerprints, `securedBy` | Occurrence **counts** (not locations) |
| Free-form `properties` (except TLS configured versions) | References between assets, rewritten to opaque `qgate-*` IDs |

Every retained string must match a strict cryptographic-token pattern; anything else (paths, emails, hashes, UUIDs) is redacted. Before writing, the output is scanned again for residual paths, URLs, emails, UUIDs, commit-like hashes and sensitive keys; if anything is found the script exits non-zero and writes nothing.

## Usage

Use an existing CBOM (for example from OWASP cdxgen or IBM cbomkit):

```yaml
permissions:
  contents: read
steps:
  - uses: actions/checkout@v4
  - uses: qgatesec/qgate-cbom-action@v1.0.0
    with:
      cbom-file: cbom.json
```

Or let the Action generate the CBOM locally with OWASP cdxgen:

```yaml
permissions:
  contents: read
steps:
  - uses: actions/checkout@v4
  - uses: actions/setup-node@v4
    with:
      node-version: "24"
  - uses: qgatesec/qgate-cbom-action@v1.0.0
    with:
      project-type: python     # optional; auto-detected if empty
      spec-version: "1.7"
```

The sanitized CBOM is written to `qgate-output/cbom.sanitized.json` and the Markdown summary to `qgate-output/readiness-summary.md`. They stay in your workspace; add your own `actions/upload-artifact` step only if you choose to keep them.

### Inputs

| Input | Default | Description |
|---|---|---|
| `cbom-file` | `""` | Existing CycloneDX 1.6/1.7 CBOM JSON. If empty, cdxgen generates one locally. |
| `scan-path` | `.` | Directory to scan when generating. |
| `spec-version` | `1.7` | `1.6` or `1.7` (generation only). |
| `generator` | `cdxgen` | `cdxgen` or `none` (fail if no `cbom-file`). |
| `cdxgen-version` | `13.12.0` | Pinned `@cdxgen/cdxgen` version. |
| `project-type` | `""` | Optional cdxgen project type(s), space-separated. |
| `output-dir` | `qgate-output` | Where outputs are written. |
| `write-summary` | `true` | Append the summary to the job summary. |
| `fail-on-vulnerable` | `false` | Fail the step if quantum-vulnerable assets are found (summary is still written). |

### Outputs

| Output | Description |
|---|---|
| `sanitized-cbom` | Path to the sanitized CBOM JSON. |
| `summary-file` | Path to the Markdown readiness summary. |
| `raw-cbom` | Path to the unsanitized CBOM. Contains source paths; never upload or commit it. |

Requirements: `python3` (standard library only) and, for generation, Node.js with `npx`. Some cdxgen language analyzers need extra runtimes (for example Java for some ecosystems).

## Job summary contents

- Total cryptographic assets detected, with **quantum-vulnerable** vs **review/transitional** vs **quantum-safe** breakdown (for example RSA / ECDSA / ECDH / DH / SHA-1 / MD5 / 3DES flagged; AES-256 / SHA-384 / ML-KEM / ML-DSA counted as quantum-safe; AES-128, SHA-256 and hybrid key exchange marked for review).
- A deterministic readiness score (occurrence-weighted).
- **CNSA 2.0** and **EO 14412 / CBOM inventory** status. CISA/NIST CBOM minimum-elements guidance (EO 14412 §5(d)) is due around 19 March 2027 and was not final when this was written, so the summary maps to CycloneDX CBOM fields and says so.
- Deterministic next steps and TLS 1.3 hybrid key-exchange playbooks (Nginx + OpenSSL 3.5+, Cloudflare, AWS ALB).
- A footer pointing to QGATE for boardroom executive PDFs and ASD/CISA/NSA vendor questionnaire packs.

## Classification rules (deterministic)

| Status | Examples |
|---|---|
| quantum-vulnerable | RSA, DSA, DH, ECDH, ECDSA, EdDSA/Ed25519, X25519/X448 (non-hybrid), ElGamal; MD5, MD4, SHA-1, DES/3DES, RC4; certificates or keys tied to those algorithms; protocols whose cipher suites use classical RSA/ECDSA/DH; SSL/TLS 1.0/1.1 |
| review | AES-128/192, SHA-256, SHA3-224, hybrid key exchange (e.g. X25519MLKEM768), TLS 1.2, TLS 1.3 with no recorded key-exchange group |
| quantum-safe | ML-KEM, ML-DSA, SLH-DSA, FN-DSA, LMS, XMSS, HQC; AES-256, ChaCha20; SHA-384, SHA-512, SHA3-256/384/512 |

Static CBOM discovery can miss dynamically loaded code, proprietary implementations and runtime-only behaviour. Treat results as an inventory aid.

## Command line

```bash
python3 scripts/sanitize_cbom.py cbom.json -o cbom.sanitized.json --stats-json sanitize-stats.json
python3 scripts/summarize_readiness.py cbom.sanitized.json --output readiness-summary.md
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The tests plant repository URLs, commit hashes, serial UUIDs, file paths (Unix and Windows), emails, internal hostnames, author names and key material in a realistic CycloneDX 1.7 CBOM, then assert none survive. They also cover a hostile CBOM, CycloneDX 1.6, deterministic output, fail-closed residual scanning, readiness classification, the job-summary output, and a CBOM produced by real cdxgen 13.12.0.

## License

Apache-2.0. See [LICENSE](LICENSE).
