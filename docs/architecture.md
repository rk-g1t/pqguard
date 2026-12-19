# PQGuard Architecture and File Reference

This document explains how every file in `src/pqguard/` and `tests/` works together. All data flows through immutable dataclasses and enums in `src/pqguard/models.py`.

## 1. Module Dependency Graph

`cli.py` is the single CLI entrypoint. Core domain modules (`scanner.py`, `prober.py`, `migrator.py`, `crypto_agile.py`, `cbom.py`, `sarif.py`, `policy.py`, `rules.py`, `fleet.py`, `kms_audit.py`) share `models.py` and avoid circular imports.

```mermaid
flowchart LR
    cli["cli.py<br/>CLI parser and dispatch"]
    dash["dashboard.py<br/>HTTP server, REST API, HTML report"]
    scan["scanner.py<br/>AST, tree-sitter, X.509, OCI scanner"]
    cbom["cbom.py<br/>HNDL score and CycloneDX 1.6/1.7"]
    pol["policy.py<br/>Ignore, baseline, fail-on, Rego"]
    rules["rules.py<br/>Algorithm rules, NIST levels, HNDL"]
    probe["prober.py<br/>TLS, MTC, SSH, STARTTLS, PCAP, Nmap"]
    sarif["sarif.py<br/>SARIF v2.1.0 builder"]
    mig["migrator.py<br/>Diff planner and verification loop"]
    ca["crypto_agile.py<br/>OpenSSL 3.5+ and liboqs runtime helper"]
    fleet["fleet.py<br/>Multi-repo aggregation and PR bot"]
    kms["kms_audit.py<br/>KMS/HSM and IaC TLS drift audit"]
    mod["models.py<br/>Shared dataclasses and enums"]

    cli --> scan
    cli --> cbom
    cli --> pol
    cli --> probe
    cli --> sarif
    cli --> mig
    cli --> dash
    cli --> fleet
    cli --> kms
    cli --> mod

    dash --> scan
    dash --> cbom
    dash --> probe
    dash --> sarif
    dash --> mig
    dash --> mod

    mig --> scan
    mig --> ca
    mig --> mod
    fleet --> scan
    fleet --> mod
    kms --> prober
    kms --> mod
    scan --> pol
    scan --> rules
    scan --> mod
    cbom --> rules
    cbom --> mod
    pol --> rules
    pol --> mod
    rules --> mod
    probe --> mod
    sarif --> mod
```

## 2. Command Data Flows

### Static Scan (`pqguard scan`)

```mermaid
flowchart TD
    in["Target files or directory"] --> route{"File extension or config name"}
    route -->|".py"| py["Python ast.NodeVisitor"]
    route -->|".c, .cpp, .rs, .go, .js, .ts, .java"| ts["tree-sitter parsers"]
    route -->|"manifests, .tf, .conf, .yaml"| cfg["Manifest and IaC TLS scanners"]
    py --> env["Attach EnvelopeContext"]
    ts --> env
    cfg --> env
    env --> filt["Filter .pqcignore and --baseline via policy.py"]
    filt --> out{"--format"}
    out -->|"cbom"| cdx["cbom.py: HNDL score, NIST levels, cert assets, CDX 1.6/1.7"]
    out -->|"sarif"| scanSarif["sarif.py: SARIF v2.1.0 static findings"]
    out -->|"rego"| rego["policy.py: Fail-closed OPA/Rego policy"]
    filt --> gate["meets_fail_threshold (--fail-on)"]
```

### Network and Capture Probing (`pqguard probe`)

```mermaid
flowchart TD
    src{"Probe input"} -->|"host[:port]"| live["probe_tls / probe_mtc / probe_ssh / probe_starttls"]
    src -->|"--nmap scan.xml"| nmap["parse_nmap_xml -> open TCP targets"]
    nmap --> live
    src -->|"--pcap capture.pcap/pcapng"| pcap["probe_pcap TCP stream reassembly"]
    live --> budget["estimate_cert_chain_budget (ML-DSA vs 10 KB limit)"]
    pcap --> budget
    budget --> res["TLSProbeResult (Negotiated, Supported, Fallback, Inconclusive)"]
    res --> sarifOut["sarif.py: SARIF v2.1.0 (PQG-TLS-001..006, PQG-SSH-001..002)"]
```

### Migration and Reporting (`pqguard migrate`, `dashboard`, `report`)

```mermaid
sequenceDiagram
    participant CLI as cli.py
    participant Scan as scanner.py
    participant Mig as migrator.py
    participant Dash as dashboard.py

    CLI->>Scan: scan_path(target)
    Scan-->>CLI: list[CryptoFinding]
    CLI->>Mig: build_migration(findings, apply)
    Mig->>Mig: Classify envelope (KEY_REWRAP_ELIGIBLE vs FULL_REENCRYPT_REQUIRED)
    Mig->>Mig: Check fixed-width DB/JWT/packet buffers and ML-DSA vs HashML-DSA
    Mig-->>CLI: MigrationPlan + unified diffs + wire_warnings
    CLI->>Dash: build_dashboard_summary(target, hosts)
    Dash->>Scan: scan_path(target)
    Dash->>Mig: plan_migrations(findings)
    Dash-->>CLI: DashboardSummary (HTTP /api/summary or HTML report)
```

## 3. Source File Reference (`src/pqguard/`)

| File | Primary Responsibility | Key Public Symbols |
|:--- |:--- |:--- |
| `__init__.py` | Package version string (`1.0.0`). | `__version__` |
| `models.py` | Shared enums and dataclasses connecting all modules. | `CryptoFinding`, `CBOMReport`, `TLSProbeResult`, `CertChainBudget`, `MigrationPlan`, `DashboardSummary`, `FleetReport`, `KMSAuditReport` |
| `rules.py` | Algorithm risk weights, NIST quantum security levels, and HNDL multipliers. | `ALGORITHM_RULES`, `NIST_QUANTUM_SECURITY_LEVELS`, `EXPOSURE_MULTIPLIERS`, `PRIMITIVE_HNDL_MULTIPLIERS` |
| `policy.py` | Suppression rules, baseline diffing, CI gates, rule docs, and OPA/Rego. | `load_ignore_rules`, `filter_baseline_findings`, `meets_fail_threshold`, `format_rule_explanation`, `generate_opa_rego_policy`, `evaluate_cbom_fail_closed` |
| `scanner.py` | 8-language AST, tree-sitter, X.509/PKCS#12, OCI/Docker, manifest, and IaC config scanner. | `scan_file`, `scan_path`, `detect_envelope_context`, `detect_envelope_context_from_source` |
| `cbom.py` | HNDL quantum risk scoring, NIST levels, cert assets, and CycloneDX 1.6 / 1.7 serialization. | `compute_quantum_risk_score`, `build_cbom_report` |
| `prober.py` | Active TLS/MTC/SSH/STARTTLS probing, EncryptedExtensions decryption, TCP-reassembled PCAP, Nmap. | `probe_tls`, `probe_mtc`, `probe_ssh`, `probe_starttls`, `probe_pcap`, `probe_targets`, `parse_nmap_xml`, `estimate_cert_chain_budget` |
| `sarif.py` | Converts `CryptoFinding` and `TLSProbeResult` items into SARIF v2.1.0 reports. | `build_sarif_report`, `build_scan_sarif_report`, `SARIF_SCHEMA_URL` |
| `migrator.py` | Envelope classification, direct and crypto-agile diffs, post-apply verification loop. | `build_migration`, `plan_migrations`, `migrate_path`, `plan_to_dict` |
| `crypto_agile.py` | Runtime OpenSSL 3.5+ and liboqs wrapper helpers for crypto-agile Python migrations. | `CryptoAgileHandle`, `create_kem`, `create_sig` |
| `dashboard.py` | Aggregates CBOM, SARIF, history, owners, and migration plans into HTML and REST API. | `build_dashboard_summary`, `summary_to_dict`, `render_dashboard_html`, `write_html_report`, `serve_dashboard` |
| `fleet.py` | Multi-repo CBOM/SARIF fleet aggregation and automated PR bot comments. | `aggregate_fleet`, `build_pr_bot_payload`, `render_pr_comment`, `post_pr_comment` |
| `kms_audit.py` | Cloud KMS/HSM PQC inventory, firmware roots, and live-vs-IaC TLS drift audits. | `audit_kms_path`, `audit_kms_inventory`, `detect_iac_tls_drift`, `run_kms_audit` |
| `cli.py` | Parses CLI subcommands (`scan`, `probe`, `migrate`, `dashboard`, `report`, `explain`, `fleet`, `pr-comment`, `audit`). | `main` |

## 4. Test Suite Reference (`tests/`)

| Test File | Lines | Coverage Scope |
|:--- |:--- |:--- |
| `test_scanner.py` | 274 | Python, C++, Rust fixtures, CycloneDX 1.6 validation, false-positive hardening |
| `test_policy_precision.py` | 207 | `.pqcignore`, `--baseline`, `--fail-on`, `UNRESOLVED_CRYPTO`, manifests, `explain`, version sync |
| `test_hndl_scoring.py` | 180 | Exposure tiers, data lifetime scaling, repeat decay, CycloneDX metadata |
| `test_language_expansion.py` | 126 | Go, JavaScript/TypeScript, and Java `KEM`/`KDF`/BouncyCastle 1.86+ scanning |
| `test_prober.py` | 265 | Target parsing, TLS 1.3 hybrid vs fallback, TLS 1.2 critical, SARIF v2.1.0 |
| `test_prober_v030.py` | 236 | `ClientHello` MTU/HRR, `INCONCLUSIVE` timeouts/resets, SSH KEX, SMTP/IMAP STARTTLS |
| `test_wire_budget.py` | 163 | >10 KB cert-chain bloat, `PQG-TLS-005`, DB/JWT buffers, `HashML-DSA` mismatch |
| `test_phase2b_pcap_nmap_cdx_rego.py` | 298 | `.pcap`/`.pcapng` inspection, `--nmap` XML import, CycloneDX 1.7, fail-closed Rego |
| `test_migrator.py` | 324 | Dry-run vs `--apply`, unified diffs, envelope classification (`KEY_REWRAP_ELIGIBLE` vs `FULL_REENCRYPT_REQUIRED`) |
| `test_dashboard.py` | 250 | Dashboard summary aggregation, HTML escaping, HTTP routes (`/`, `/api/summary`, `/health`) |
| `test_v050_crypto_agile_verify.py` | 128 | Crypto-agile `UNKNOWN` abstention, OpenSSL 3.5+ wrapper diffs, secret redaction, `--verify` rollback |
| `test_v050_dashboard_api.py` | 174 | REST routes (`/api/history`, `/api/burndown`, `/api/owners`, `/api/scans`), owner and service tags |
| `test_v060_artifact_scanning.py` | 251 | X.509 `.pem`/`.crt`/`.der`/`.p12` certs, `sshd_config`, `java.security`, Docker/OCI layers |
| `test_v060_sarif_and_prober_parity.py` | 319 | `scan --format sarif`, live `get_verified_chain()` sizing, SSH KEX parsing in `probe_pcap` |
| `test_v070_concurrent_probing.py` | 196 | Concurrent `probe_targets`, `--targets-file`, `probe --fail-on`, JSON/CSV/HTML probe exports |
| `test_v070_distribution_ci.py` | 69 | Apache-2.0 `LICENSE`, `pyproject.toml` metadata, `action.yml`, cross-OS/Docker CI, PyPI workflow |
| `test_v080_fleet_and_pr_bot.py` | 187 | Multi-repo `aggregate_fleet`, `pr-comment` baseline delta rendering, `gh` CLI integration |
| `test_v080_kms_audit.py` | 176 | Cloud KMS/HSM inventory checks, firmware roots, live-vs-IaC TLS drift detection |
| `test_v080_mtc_probing.py` | 94 | IETF `PLANTS` `trust_anchors` (`0xCA34`) ClientHello extension, `probe_mtc`, `PQG-TLS-006` |
| `test_v090_cbom_and_ed25519.py` | 122 | `Ed25519`/`Ed448` source rules, positive PQC CBOM inventory, `nistQuantumSecurityLevel`, cert assets |
| `test_v090_prober_hardening.py` | 347 | OpenSSL < 3.5 raw PQC probing, `--insecure`/`--ca-bundle`, TLS 1.3 `EncryptedExtensions`, TCP PCAP |
| `test_v090_stabilization_track3.py` | 108 | Runnable `crypto_agile` apply loop, MTC SARIF dedup, KMS legacy IaC drift, `action.yml`/docs sync |
| `test_v100_contract_freeze.py` | 244 | `pqguard --version`/`-V`, frozen 9 subcommands/flags, CDX 1.6/1.7, SARIF v2.1.0, Dashboard REST routes |
| `test_v100_multilang_benchmarks.py` | 91 | C concatenated-string recovery, Rust `p384::ecdsa`/braced imports, X.509 `Ed25519`/`Ed448` regressions |
| `test_v100_release_docs.py` | 60 | `CHANGELOG.md`, `SECURITY.md`, `docs/architecture.md` test coverage, `README.md` release badges |
| `test_community_and_examples.py` | 74 | `CONTRIBUTING.md`, `.github/` templates, Dependabot config, and validated `examples/` starter files |
