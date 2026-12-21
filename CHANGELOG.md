# Changelog

All notable changes to PQGuard are documented in this file.

## [Unreleased]

### Added
- `SECURITY.md`, `CONTRIBUTING.md`, GitHub issue and PR templates, `.github/dependabot.yml`, and README status badges.
- Starter configuration files under `examples/` (`.pqcignore.example`, `fleet.json`, `github-workflow-sarif.yml`, `kms-inventory.json`) and test coverage table in `docs/architecture.md`.
- Python 3.10 job in `.github/workflows/ci.yml` and expanded CLI smoke checks covering `--version`, `fleet`, `pr-comment`, and `audit`.

### Changed
- Updated minimum dependency versions in `pyproject.toml`: `cryptography>=51.0.1`, `tree-sitter-c>=0.24.2`, `tree-sitter-java>=0.23.5`, `tree-sitter-typescript>=0.23.2`, and build-system `setuptools>=84.2.1`.
- Bumped GitHub Actions to `actions/checkout@v7`, `actions/setup-python@v7`, and `actions/upload-artifact@v7`.

## [1.0.0] - 2026-12-16

### Added
- Root `pqguard --version` / `-V` CLI flag and contract-freeze tests covering all 9 CLI subcommands, CycloneDX 1.6/1.7 schemas, SARIF v2.1.0 outputs, and Dashboard REST API routes.
- Verified multi-language scanner benchmarks across Python (`paramiko`), Go (`golang-jwt/jwt`), C (`libssh2/libssh2`), Rust (`Keats/jsonwebtoken`), TypeScript (`panva/jose`), and Java (`jwtk/jjwt`) with 0 false positives.

### Fixed
- Hardened C concatenated-string recovery near preprocessor directives to avoid false MD5 findings.
- Scoped Rust `p384::ecdsa` and braced `use_list` handling so ECDSA is not misclassified as EdDSA.
- Classified X.509 `Ed25519` and `Ed448` certificates as `EdDSA`.

### Changed
- Promoted package metadata to `1.0.0` (`Development Status :: 5 - Production/Stable`) and documented `migrate` and local Docker/OCI scan boundaries in `README.md`.

## [0.9.0] - 2026-12-15

### Added
- Raw TLS 1.3 PQC key-share probing (`X25519MLKEM768`) regardless of local OpenSSL version, plus `--insecure` and `--ca-bundle` options.
- TLS 1.3 `EncryptedExtensions` AEAD decryption in `probe_mtc` for live `trust_anchors` (`0xCA34`) inspection.
- TCP stream reassembly for segmented TLS handshakes in `probe_pcap`.
- Positive PQC discovery (`include_pqc=True`), `Ed25519`/`Ed448` (`EdDSA`) rules across all 6 source languages, true `nistQuantumSecurityLevel` CBOM fields, and X.509/PKCS#12 `certificate` CBOM assets.
- Runnable `pqguard.crypto_agile` runtime helper (`create_kem`, `create_sig`) with automatic Python import insertion.

### Fixed
- Prevented `PQG-TLS-006` MTC double-counting in `fleet.py` and fixed `TLSv1.3` regex lookahead and legacy IaC drift suppression in `kms_audit.py`.

## [0.8.0] - 2026-12-15

### Added
- Multi-repo fleet aggregation (`pqguard fleet`) and automated PR summary bot (`pqguard pr-comment`) in `fleet.py`.
- Cloud KMS/HSM PQC readiness, firmware root-of-trust, and IaC TLS drift auditing (`pqguard audit`) in `kms_audit.py`.
- IETF `PLANTS` Merkle Tree Certificate (`0xCA34` `trust_anchors`) probing (`probe_mtc`, `--check-mtc`, `PQG-TLS-006`).

## [0.7.0] - 2026-12-14

### Added
- Concurrent multi-host and `--nmap` probing (`probe_targets`, `--targets-file`, `--workers`), `probe --fail-on` CI gates, and JSON/CSV/HTML probe exports.
- Apache-2.0 `LICENSE`, reusable GitHub Action (`action.yml`), cross-OS and Docker CI matrix, and PyPI release workflow.

## [0.6.0] - 2026-12-14

### Added
- X.509 (`.pem`, `.crt`, `.der`, `.p12`), `sshd_config`/`ssh_config`, `java.security`, and local Docker/OCI image layer scanning.
- Static scan SARIF output (`pqguard scan --format sarif`), SSH KEX parsing in `probe_pcap`, and live `get_verified_chain()` cert-chain byte sizing.

## [0.5.0] - 2026-12-14

### Added
- Crypto-agile scaffolding (`--mode crypto-agile`) with `UNKNOWN` abstention on ambiguous call sites and OpenSSL 3.5+ / `liboqs` wrapper generation.
- Reversible post-apply verification loop (`--apply --verify --test-cmd`) with secret redaction, syntax checks, re-scan, and automatic rollback.
- Dashboard REST API endpoints (`/api/history`, `/api/burndown`, `/api/owners`, `/api/scans`), history persistence (`--history-file`), and `--service`/`--owner` tags.

## [0.4.0] - 2026-12-14

### Added
- HNDL-weighted quantum risk scoring (`--exposure`, `--data-lifetime-years`).
- Certificate chain wire-budget analysis (`estimate_cert_chain_budget`, >10 KB `ML-DSA` bloat warnings, `PQG-TLS-005`) and fixed-width buffer checks.
- Go, JavaScript/TypeScript, and Java tree-sitter scanning.
- Passive `.pcap`/`.pcapng` TLS probing, `--nmap` XML target import, CycloneDX 1.7 CBOM output (`--cdx-version 1.7`), and fail-closed OPA/Rego policy export (`--format rego`).

## [0.3.0] - 2026-12-14

### Added
- `.pqcignore` suppression files, `--baseline` diffing, `--fail-on` CI gates, `UNRESOLVED_CRYPTO` flagging, broken/draft PQC rules (`SIDH`, `SIKE`, `KyberDraft`, `HashML-DSA`), manifest and IaC TLS scanning, and `pqguard explain`.
- Network prober state separation (`Negotiated`, `Supported`, `Classical Fallback`, `Inconclusive`), `ClientHello` MTU/HRR probing, and SSH/STARTTLS probes.

## [0.2.0] - 2026-12-13

### Added
- Envelope-aware migration classification distinguishing `KEY_REWRAP_ELIGIBLE` from `FULL_REENCRYPT_REQUIRED`.

## [0.1.0] - 2026-12-13

### Added
- Initial Python, C/C++, and Rust scanner emitting CycloneDX 1.6 CBOM reports, live TLS 1.3 fallback prober emitting SARIF v2.1.0, diff migrator, local dashboard UI, HTML reporter, and CLI.
