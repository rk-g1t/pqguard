# PQGuard Security and Migration Roadmap

Baseline: `v1.0.0` (`pqguard` CLI with `--version`, frozen 9-subcommand CLI and CycloneDX 1.6/1.7 + SARIF v2.1.0 + Dashboard REST contracts, 8-language AST and tree-sitter scanner verified across 6 open-source repositories, `Ed25519`/`Ed448` rules, positive PQC inventory, X.509/PKCS#12 `certificate` assets, `sshd_config`/`java.security`, and local Docker/OCI layer inspection, HNDL risk engine, fail-closed OPA/Rego policy export, concurrent TLS/SSH/STARTTLS and IETF PLANTS `EncryptedExtensions` MTC probing with `--insecure`/`--ca-bundle`, TCP-reassembled TLS/SSH PCAP and Nmap probing with `--fail-on` gates, runnable `crypto_agile` auto-migrator with reversible `--verify` loop, multi-repo fleet aggregation and PR bot, cloud KMS/HSM and IaC TLS drift audits, local dashboard REST API, Apache-2.0 `LICENSE`, expanded `action.yml`, cross-OS + Docker CI, and GitHub/PyPI release automation).

Mission: Help engineering teams discover quantum-vulnerable cryptography across code, configs, and live network endpoints, then migrate to NIST post-quantum standards (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA) without breaking production middleboxes, exceeding wire budgets, or introducing silent classical fallbacks.

See [docs/architecture.md](docs/architecture.md) for module interactions and file-level diagrams.

## Release Progression

```mermaid
flowchart LR
    v02["v0.2.0 (Shipped)<br/>Envelope Classification"] --> v03["v0.3.0 (Shipped)<br/>Precision, CI Gate, MTU/HRR, SSH/STARTTLS"]
    v03 --> v04["v0.4.0 (Shipped)<br/>HNDL Risk, >10KB Cert Bloat, Go/JS/TS/Java, PCAP/Nmap, CDX 1.7, Rego"]
    v04 --> v05["v0.5.0 (Shipped)<br/>Crypto-Agile Wrappers, Post-Apply Test Loop, Dashboard API"]
    v05 --> v06["v0.6.0 (Shipped)<br/>X.509/OCI Scan, Scan SARIF, Live Cert Chain, PCAP SSH"]
    v06 --> v07["v0.7.0 (Shipped)<br/>Concurrent Probing, Probe Gate, LICENSE, Action, CI/Docker"]
    v07 --> v08["v0.8.0 (Shipped)<br/>Multi-Repo Fleet, PR Bot, KMS/HSM Drift, MTC Probing"]
    v08 --> v09["v0.9.0 (Shipped)<br/>Protocol, CBOM, Crypto-Agile & Governance Stabilization"]
    v09 --> v10["v1.0.0 (Shipped)<br/>Cross-OS Freeze, Frozen Schemas and Governance"]
```

## 1. Competitor & Ecosystem Takeaways

Open-source PQC tooling currently splits between static CBOM scanners and network-only probers:

| Project | Category | Strengths to Adopt | Gaps PQGuard Closes |
|:--- |:--- |:--- |:--- |
| [cbomkit/cbomkit](https://github.com/cbomkit/cbomkit) | CBOM + Web UI | OPA Rego policy checks, REST/WebSocket scan jobs | No C/C++/Rust AST, no live TLS probing, no code migration |
| [cbomkit/sonar-cryptography](https://github.com/cbomkit/sonar-cryptography) | SonarQube SAST | Per-library API coverage matrix, behavior taxonomy | Requires SonarQube server, no TLS probing or patching |
| [XiantingWu/PQCensus](https://github.com/XiantingWu/PQCensus) | Static CLI | Abstaining on `UNKNOWN` purpose, HNDL scoring, `--fail-on`, baselines | Python-only stable AST, single-repo, no TLS probing or patching |
| [DrCintas/quantum-safe](https://github.com/DrCintas/quantum-safe) | Agent Skill + Scanner | `.pqcignore`, key material redaction, post-patch test loop | Relies on LLM runtime for edits, no CycloneDX or SARIF |
| [anvilsecure/pqcutils](https://github.com/anvilsecure/pqcutils) | Network CLI | Active TLS/SSH (`pqcscan`) + passive PCAP (`pqcdump`) | Network-only, no code AST, CBOM, SARIF, or patching |
| [Nextron-Labs/KEMtrail](https://github.com/Nextron-Labs/KEMtrail) | Network Prober | `Supported` vs `Negotiated` vs `Fallback` vs `Inconclusive`, `explain` CLI, `--nmap` XML import | Network-only, no source scan, CBOM, SARIF, or patching |
| [open-quantum-safe/oqs-provider](https://github.com/open-quantum-safe/oqs-provider) | OpenSSL 3 Provider | Canonical hybrid/PQC algorithm naming matrix | Runtime provider only |
| [cloudflare/circl](https://github.com/cloudflare/circl) | Go PQC Primitives | FIPS 203/204/205 + X-Wing + deprecated `SIDH`/`SIKE` markers | Primitive library only |

## 2. Enterprise Pain Points Driving This Roadmap

Research across NIST NCCoE, NIST IR 8547 (Oct 2026), CISA, Cloudflare, Meta, AWS, Microsoft, IBM, and issue trackers (`liboqs`, `oqs-provider`, `cbomkit`, `sonar-cryptography`) points to five recurring blockers:

1. **ClientHello MTU Fragmentation & Middlebox Drops**: Adding `ML-KEM-768` (1,184-byte public key) plus classical key shares and PSKs pushes TLS `ClientHello` past a single ~1,440-byte TCP segment. Legacy middleboxes drop multi-packet handshakes, and TCP Fast Open (TFO) incurs a +1 RTT penalty when `ClientHello` overflows the SYN packet.
2. **HelloRetryRequest (HRR) Breakage & Resumption Thrash**: Cloudflare measured 0.34% connection breakage largely from servers mishandling `HelloRetryRequest`, and Meta hit +1 RTT HRR thrash across fleets with mixed classical and hybrid TLS ticket scopes.
3. **Certificate Chain Bloat (>10 KB)**: `ML-DSA-44` signatures (2,420 bytes) and public keys (1,312 bytes) inflate multi-cert TLS chains and CT SCTs past 10 KB, breaking legacy clients and middleboxes and driving work on Merkle Tree Certificates (MTCs). Pure `ML-DSA` vs. prehashed `HashML-DSA` adds further interoperability splits.
4. **Noisy or Incomplete Discovery ("Cryptographic Debt")**: Enterprises lack visibility across code, dependencies, configs/IaC, runtime libraries, and network endpoints. Existing scanners either silently drop dynamic calls (`sonar-cryptography#600`), miss newer APIs (`#573`, `#574`, `#577`), or trigger false compliance verdicts from naive string matching (`cbomkit#380`, `#342`).
5. **ABI, Threading, & Performance Traps in Migration**: Teams hit `liboqs` multithreading race conditions (`liboqs#1548`), CPU-specific verifier divergence (`liboqs#2721`), `oqs-provider` method-cache disablement under OpenSSL 3.5+ (`oqs-provider#871`), upstream symbol removals (`oqs-provider#895`), and ~40% CPU increases on hybrid TLS handshakes. Default IaC/load-balancer TLS policies also silently regress to classical fallback unless explicitly constrained.

## 3. Versioned Release Plan

### v0.3.0 (Shipped): Discovery Precision & Network Transport Reality
Goal: Eliminate noisy false positives, detect silent network/middlebox breakage before rollout, and make `pqguard` CI-gate ready.

- **Scanner Precision & CI Gating (`scanner.py`, `policy.py`, `cli.py`)**:
  - Added `.pqcignore` suppression files, baseline diffing (`--baseline`), and CI exit-code gating (`--fail-on critical|high`).
  - Surfaced unresolved or dynamic crypto calls (`UNRESOLVED_CRYPTO`) instead of silently dropping them.
  - Added broken and draft PQC markers (`HashML-DSA`, `KyberDraft`, `SIDH`, `SIKE`).
  - Added dependency manifest (`requirements.txt`, `pyproject.toml`, `Cargo.toml`, `package.json`, `go.mod`) and IaC/proxy TLS config scans (Nginx, Terraform/AWS ALB policies).
- **Network Transport & Multi-Protocol Prober (`prober.py`, `sarif.py`)**:
  - Separated `Negotiated`, `Supported`, `Classical Fallback`, and `Inconclusive` states so timeouts or middlebox resets are never misreported as classical-only.
  - Measured `ClientHello` byte size and tested `HelloRetryRequest` and multi-packet MTU tolerance (>1,440 bytes).
  - Added SSH PQC KEX probing (`mlkem768x25519`, `sntrup761`) and SMTP/IMAP STARTTLS probing.
- **Developer UX & Release Hygiene (`cli.py`, `pyproject.toml`)**:
  - Added `pqguard explain <RULE_ID>` with byte-size deltas and remediation notes.

### v0.4.0 (Shipped): HNDL Risk Engine, Wire-Budget Analysis & Language Expansion
Goal: Prioritize what threatens long-lived data first, catch >10 KB certificate/buffer issues early, and expand multi-language AST coverage.

- **HNDL Risk Scoring (`cbom.py`, `rules.py`, `cli.py`)**:
  - Upgraded `compute_quantum_risk_score` to a HNDL-weighted model accepting `--exposure` (`public`, `internal`, `airgapped`) and `--data-lifetime-years` with repeat-occurrence decay.
- **Certificate Chain & Wire-Budget Analyzer (`prober.py`, `sarif.py`, `migrator.py`)**:
  - Added `estimate_cert_chain_budget` under `ML-DSA-44`/`ML-DSA-65`/`ML-DSA-87` vs. classical ECDSA/RSA and flagged >10 KB handshake bloat risks (`PQG-TLS-005`, `--cert-sig-alg`).
  - Added pure `ML-DSA` vs. `HashML-DSA` compatibility mismatch detection and fixed-width DB/JWT/packet buffer warnings in source findings.
- **Broad Language, Runtime & Passive Traffic Coverage (`scanner.py`, `cbom.py`, `policy.py`, `prober.py`)**:
  - Added Go, JavaScript/TypeScript, and Java tree-sitter scanning, including Java `javax.crypto.KEM`/`KDF` and BouncyCastle 1.86+ rules.
  - Added passive `.pcap`/`.pcapng` handshake inspection (`--pcap`) and `--nmap` XML target import.
  - Added CycloneDX 1.7 CBOM output (`--cdx-version 1.7`) alongside 1.6 and fail-closed OPA/Rego policy export (`--format rego`).

### v0.5.0 (Shipped): Crypto-Agile Scaffolding, Verified Migration & Fleet Telemetry
Goal: Prevent teams from hardcoding a second generation of algorithms and verify every generated patch safely.

```mermaid
flowchart TD
    v05in["Scan Findings + Target Repo"] --> ambig{"Call-site intent clear?"}
    ambig -->|"No"| abst["Abstain as UNKNOWN / manual review"]
    ambig -->|"Yes"| wrap["Generate Crypto-Agile Wrapper (OpenSSL 3.5+ first, liboqs second)"]
    wrap --> verify["Post-Apply Verification Loop: re-scan, syntax check, run pytest/tests, redact secrets"]
    verify --> api["Dashboard REST API: /api/history, owner tags, burndown metrics"]
```

- **Crypto-Agile Abstraction Mode (`migrator.py`, `cli.py`)**:
  - Added `--mode crypto-agile` abstaining (`UNKNOWN` / manual review) on ambiguous `ECC`, `RSA`, and `UNRESOLVED_CRYPTO` call sites.
  - Emits wrappers targeting OpenSSL 3.5+ native PQC first and `liboqs`/`oqs-provider` second, with explicit `liboqs` version-pinning and `*no_cache` warnings.
- **Automated Post-Migration Verification Loop (`migrator.py`, `cli.py`)**:
  - Added reversible `--apply --verify` flow running PEM key redaction, AST/tree-sitter syntax checks, re-scan, optional `--test-cmd` execution, and automatic rollback on failure.
- **Dashboard API & Ownership Tracking (`dashboard.py`, `cli.py`)**:
  - Added JSON REST API endpoints (`/api/history`, `/api/burndown`, `/api/owners`, `/api/scans`), JSON snapshot persistence (`--history-file`), and `--service`/`--owner` tags.

### v0.6.0 (Shipped): Artifact Scanning & Competitor Parity
Goal: Close discovery and runtime measurement gaps identified against `cbomkit-theia`, `PQCensus`, `KEMtrail`, and `pqcutils` before scaling to fleet orchestration.

- **Artifact, Certificate & Container Scanning (`scanner.py`)**:
  - Parse `.pem`, `.crt`, `.der`, and `.p12` X.509 certificates, `sshd_config`/`ssh_config`, `java.security`, and Docker/OCI image layers to inventory deployed keys, signatures, and TLS policies (closing the gap with `cbomkit-theia`).
- **Static Scan SARIF & SSH PCAP Parity (`sarif.py`, `prober.py`, `cli.py`)**:
  - Add `pqguard scan --format sarif` so static source findings upload directly to GitHub Code Scanning PR annotations (matching `PQCensus`).
  - Add SSH KEX parsing inside `probe_pcap` for `.pcap`/`.pcapng` captures (matching `anvilsecure/pqcutils`).
- **Live Certificate Chain Measurement (`prober.py`)**:
  - Read real peer certificate chains via `tls_sock.get_verified_chain()` / `getpeercert(binary_form=True)` during `probe_tls` so `classical_cert_chain_bytes` and `estimated_pqc_cert_chain_bytes` reflect actual server chain depth.

### v0.7.0 (Shipped): Scale, CI/CD & Distribution Readiness
Goal: Match production distribution, cross-platform verification, and bulk probing speed before `v1.0.0`.

- **Concurrent Fleet Probing & Probe CI Gating (`prober.py`, `cli.py`)**:
  - Probe `--nmap` and multi-host target lists concurrently and add `--fail-on` exit-code gating plus JSON/CSV/HTML exports on `pqguard probe` (matching `KEMtrail`).
- **OSS & Release Hygiene (`LICENSE`, `action.yml`, `.github/workflows/ci.yml`, `Dockerfile`)**:
  - Add an explicit `LICENSE` file, a reusable GitHub Action (`action.yml`, matching `cbomkit-action`), Windows/macOS CI matrix runs, automated `Dockerfile` build verification with all 8 language grammars, and PyPI release automation.

### v0.8.0 (Shipped): Enterprise Fleet & Governance Pre-Release
Goal: Complete all `v1.0.0` governance modules in a staging minor release so schemas and APIs can stabilize before `v1.0.0`.

- **Multi-Repo & Fleet Orchestration (`fleet.py`, `cli.py`)**: Added `pqguard fleet` (aggregating CBOMs, SARIF probes, and `fleet.json` manifests into JSON/Markdown/HTML with `--fail-on-score`) and `pqguard pr-comment` (baseline-diffed PR summaries and `gh` comment posting).
- **KMS, HSM & Root-of-Trust Readiness (`kms_audit.py`, `cli.py`)**: Added `pqguard audit` to evaluate AWS KMS, GCP Cloud KMS, Azure Key Vault, HashiCorp Vault, PKCS#11 inventories, firmware code-signing roots, and live-vs-IaC TLS policy drift.
- **Merkle Tree Certificate (MTC) Readiness (`prober.py`, `sarif.py`, `policy.py`, `cli.py`)**: Added IETF `PLANTS` `trust_anchors` (`0xCA34`) probing (`probe_mtc`, `--check-mtc`, `PQG-TLS-006`) alongside hybrid TLS 1.3 deployments.

### v0.9.0 (Shipped): Pre-1.0 Stabilization & Protocol Hardening
Goal: Resolve protocol, CBOM accuracy, runtime migration, and aggregation defects surfaced by competitive benchmarking before freezing `v1.0.0` contracts.

- **Network Prober & Transport Hardening (`prober.py`, `cli.py`)**:
  - Updated `probe_tls` to always probe raw TLS 1.3 PQC key shares (`X25519MLKEM768`) even when local OpenSSL (< 3.5) negotiates classical `X25519`, and added `--insecure` and `--ca-bundle` for internal PKI.
  - Added TLS 1.3 `EncryptedExtensions` AEAD decryption in `probe_mtc` for live `trust_anchors` (`0xCA34`) MTC probing and preserved peer certificate chain metrics.
  - Reassembled TCP streams for TLS handshakes in `probe_pcap` so segmented >1,440 B `ClientHello` and `ServerHello` messages are parsed intact.
- **CBOM Accuracy, Positive PQC & Ed25519 Discovery (`cbom.py`, `scanner.py`, `rules.py`, `policy.py`)**:
  - Populated true `nistQuantumSecurityLevel` and `parameterSetIdentifier` values in CycloneDX CBOMs, emitted `certificate` assets for X.509/PKCS#12 artifacts, added `include_pqc=True` positive PQC detection (`ML-KEM`, `ML-DSA`, `SLH-DSA`, OpenSSL 3.5+, Go `crypto/mlkem`, Java 24 `KEM`/BouncyCastle), and added `Ed25519`/`Ed448` (`EdDSA`) rules across all 6 source languages.
- **Runnable Crypto-Agile Runtime, Audit Fixes & Docs Sync (`migrator.py`, `crypto_agile.py`, `fleet.py`, `kms_audit.py`, `action.yml`, `docs/architecture.md`)**:
  - Shipped `pqguard.crypto_agile` (`create_kem`, `create_sig`) and automatic import insertion for `--mode crypto-agile` Python migrations.
  - Fixed `PQG-TLS-006` MTC double-counting in `fleet.py`, fixed `TLSv1.3` regex lookahead and legacy IaC drift suppression in `kms_audit.py`, expanded `action.yml` to cover `fleet`/`pr-comment`/`audit`, and synced `docs/architecture.md` to `v0.9.0`.

### v1.0.0 (Shipped): Continuous PQC Governance & Production Readiness
Goal: Declare SemVer stability with frozen CBOM/SARIF/REST schemas, cross-OS release artifacts, multi-language open-source precision verification, and full enterprise readiness ahead of 2027 confidentiality and 2029 authentication regulatory milestones.

```mermaid
flowchart LR
    repos["Multi-Repo Scanners"] --> fleet["Fleet Aggregation Hub"]
    lb["Load Balancers and MTC Endpoints"] --> fleet
    kms["Cloud KMS / HSM and IaC Drift Auditors"] --> fleet
    fleet --> prbot["Automated PR Bots and Compliance Dashboards"]
```

- **Track 1 (Shipped) - CLI & Schema Contract Freeze (`cli.py`, `cbom.py`, `sarif.py`, `dashboard.py`)**:
  - Added root `pqguard --version` / `-V` CLI flag and froze all 9 subcommands (`scan`, `probe`, `migrate`, `dashboard`, `report`, `explain`, `fleet`, `pr-comment`, `audit`) and their flags.
  - Added dedicated contract-freeze tests (`test_v100_contract_freeze.py`) locking CycloneDX 1.6/1.7 CBOM fields, SARIF v2.1.0 outputs, and Dashboard REST API routes (`/api/summary`, `/api/history`, `/api/burndown`, `/api/owners`, `/api/scans`, `/health`).
- **Track 2 (Shipped) - Multi-Language Open-Source Precision Benchmark Audits (`scanner.py`, `prober.py`)**:
  - Verified precision across 6 open-source repositories covering Python (`paramiko`, 70 files / 11 findings), Go (`golang-jwt/jwt`, 49 files / 35 findings), C (`libssh2/libssh2`, 138 files / 39 findings), Rust (`Keats/jsonwebtoken`, 37 files / 70 findings), TypeScript (`panva/jose`, 145 files / 21 findings), and Java (`jwtk/jjwt`, 407 files / 17 findings) with `0` false positives.
  - Fixed C `ERROR`/`concatenated_string` recovery false positives, Rust scoped `p384::ecdsa` and braced `use_list` imports, and X.509 `Ed25519`/`Ed448` `EdDSA` classification, plus validated live `pq.cloudflareresearch.com:443` / `github.com:443` probing.
- **Track 3 (Shipped) - Packaging, Scope Docs & Release Promotion (`pyproject.toml`, `README.md`, `release.yml`)**:
  - Bumped version metadata to `1.0.0`, promoted `Development Status :: 5 - Production/Stable`, documented `v1.0.0` boundaries (`migrate` auto-diffs for Python/C/C++/Rust; `scan` local Docker `.tar`/OCI layout directories) in `README.md`, verified cross-OS + Docker CI, and tagged `v1.0.0`.
