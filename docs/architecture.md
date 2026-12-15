# PQGuard Architecture and File Reference

This document explains how every file in `src/pqguard/` and `tests/` works together. All data flows through immutable dataclasses and enums in `src/pqguard/models.py`.

## 1. Module Dependency Graph

`cli.py` is the single CLI entrypoint. Core domain modules (`scanner.py`, `prober.py`, `migrator.py`, `cbom.py`, `sarif.py`, `policy.py`, `rules.py`) share `models.py` and avoid circular imports.

```mermaid
flowchart LR
    cli["cli.py (413 lines)<br/>CLI parser and dispatch"]
    dash["dashboard.py (963 lines)<br/>HTTP server and HTML report"]
    scan["scanner.py (1500 lines)<br/>AST and tree-sitter scanner"]
    cbom["cbom.py (162 lines)<br/>HNDL score and CycloneDX 1.6/1.7"]
    pol["policy.py (308 lines)<br/>Ignore, baseline, fail-on, Rego"]
    rules["rules.py (145 lines)<br/>Algorithm rules and HNDL weights"]
    probe["prober.py (754 lines)<br/>TLS, SSH, STARTTLS, PCAP, Nmap"]
    sarif["sarif.py (277 lines)<br/>SARIF v2.1.0 builder"]
    mig["migrator.py (765 lines)<br/>Diff planner and wire warnings"]
    mod["models.py (190 lines)<br/>Shared dataclasses and enums"]

    cli --> scan
    cli --> cbom
    cli --> pol
    cli --> probe
    cli --> sarif
    cli --> mig
    cli --> dash
    cli --> mod

    dash --> scan
    dash --> cbom
    dash --> probe
    dash --> sarif
    dash --> mig
    dash --> mod

    mig --> scan
    mig --> mod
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
    out -->|"cbom"| cdx["cbom.py: HNDL score + CycloneDX 1.6 or 1.7 JSON"]
    out -->|"rego"| rego["policy.py: Fail-closed OPA/Rego policy"]
    filt --> gate["meets_fail_threshold (--fail-on)"]
```

### Network and Capture Probing (`pqguard probe`)

```mermaid
flowchart TD
    src{"Probe input"} -->|"host[:port]"| live["probe_tls / probe_ssh / probe_starttls"]
    src -->|"--nmap scan.xml"| nmap["parse_nmap_xml -> open TCP targets"]
    nmap --> live
    src -->|"--pcap capture.pcap/pcapng"| pcap["probe_pcap offline parser"]
    live --> budget["estimate_cert_chain_budget (ML-DSA vs 10 KB limit)"]
    pcap --> budget
    budget --> res["TLSProbeResult (Negotiated, Supported, Fallback, Inconclusive)"]
    res --> sarifOut["sarif.py: SARIF v2.1.0 (PQG-TLS-001..005, PQG-SSH-001..002)"]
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

| File | Lines | Primary Responsibility | Key Public Symbols |
|:--- |:--- |:--- |:--- |
| `__init__.py` | 3 | Package version string (`0.4.0`). | `__version__` |
| `models.py` | 190 | Shared enums and dataclasses connecting all modules. | `CryptoFinding`, `CBOMReport`, `TLSProbeResult`, `CertChainBudget`, `MigrationPlan`, `DashboardSummary` |
| `rules.py` | 145 | Algorithm risk weights, recommendations, and HNDL multipliers. | `ALGORITHM_RULES`, `EXPOSURE_MULTIPLIERS`, `PRIMITIVE_HNDL_MULTIPLIERS`, `data_lifetime_multiplier` |
| `policy.py` | 308 | Suppression rules, baseline diffing, CI gates, rule docs, and OPA/Rego. | `load_ignore_rules`, `filter_baseline_findings`, `meets_fail_threshold`, `format_rule_explanation`, `generate_opa_rego_policy`, `evaluate_cbom_fail_closed` |
| `scanner.py` | 1500 | Multi-language AST, tree-sitter, manifest, and IaC config scanner. | `scan_file`, `scan_path`, `detect_envelope_context`, `detect_envelope_context_from_source` |
| `cbom.py` | 162 | HNDL quantum risk scoring and CycloneDX 1.6 / 1.7 serialization. | `compute_quantum_risk_score`, `build_cbom_report` |
| `prober.py` | 754 | Active TLS/SSH/STARTTLS probing, MTU/HRR checks, cert bloat, PCAP, Nmap. | `probe_tls`, `probe_ssh`, `probe_starttls`, `probe_pcap`, `parse_nmap_xml`, `estimate_cert_chain_budget` |
| `sarif.py` | 277 | Converts `TLSProbeResult` items into SARIF v2.1.0 reports. | `build_sarif_report`, `SARIF_SCHEMA_URL` |
| `migrator.py` | 765 | Envelope classification, patch diffs, ABI/buffer/HashML-DSA checks. | `build_migration`, `plan_migrations`, `migrate_path`, `plan_to_dict` |
| `dashboard.py` | 963 | Aggregates CBOM, SARIF, and migration plans into HTML and HTTP server. | `build_dashboard_summary`, `summary_to_dict`, `render_dashboard_html`, `write_html_report`, `serve_dashboard` |
| `cli.py` | 413 | Parses CLI subcommands (`scan`, `probe`, `migrate`, `dashboard`, `report`, `explain`). | `main` |

## 4. Test Suite Reference (`tests/`)

| Test File | Lines | Coverage Scope |
|:--- |:--- |:--- |
| `test_scanner.py` | 270 | Python, C++, Rust fixtures, CycloneDX 1.6 validation, false-positive hardening |
| `test_policy_precision.py` | 207 | `.pqcignore`, `--baseline`, `--fail-on`, `UNRESOLVED_CRYPTO`, manifests, `explain`, version sync |
| `test_hndl_scoring.py` | 180 | Exposure tiers, data lifetime scaling, repeat decay, CycloneDX metadata |
| `test_language_expansion.py` | 126 | Go, JavaScript/TypeScript, and Java `KEM`/`KDF`/BouncyCastle 1.86+ scanning |
| `test_prober.py` | 265 | Target parsing, TLS 1.3 hybrid vs fallback, TLS 1.2 critical, SARIF v2.1.0 |
| `test_prober_v030.py` | 236 | `ClientHello` MTU/HRR, `INCONCLUSIVE` timeouts/resets, SSH KEX, SMTP/IMAP STARTTLS |
| `test_wire_budget.py` | 163 | >10 KB cert-chain bloat, `PQG-TLS-005`, DB/JWT buffers, `HashML-DSA` mismatch |
| `test_phase2b_pcap_nmap_cdx_rego.py` | 298 | `.pcap`/`.pcapng` inspection, `--nmap` XML import, CycloneDX 1.7, fail-closed Rego |
| `test_migrator.py` | 324 | Dry-run vs `--apply`, unified diffs, envelope classification (`KEY_REWRAP_ELIGIBLE` vs `FULL_REENCRYPT_REQUIRED`) |
| `test_dashboard.py` | 250 | Dashboard summary aggregation, HTML escaping, HTTP routes (`/`, `/api/summary`, `/health`) |
