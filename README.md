# PQGuard

[![CI](https://github.com/rk-g1t/pqguard/actions/workflows/ci.yml/badge.svg)](https://github.com/rk-g1t/pqguard/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/rk-g1t/pqguard)](https://github.com/rk-g1t/pqguard/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

Post-quantum cryptography readiness scanner, TLS 1.3 fallback prober, automated diff migrator, and local reporting dashboard.

## Problem

Adversaries can capture encrypted traffic and long-lived artifacts today and decrypt them later once fault-tolerant quantum computers break RSA, ECC, ECDSA, and Diffie-Hellman (the harvest-now, decrypt-later threat). On the network, TLS 1.3 servers that lack post-quantum hybrid key exchange silently fall back to classical groups such as `X25519` or `secp256r1` without raising client errors.

PQGuard inventories quantum-vulnerable primitives across source repositories, verifies live TLS 1.3 key-exchange negotiation, generates migration patches toward NIST post-quantum standards (ML-KEM, ML-DSA, SLH-DSA), and consolidates results into a local dashboard and standalone HTML report.

## Architecture

See [docs/architecture.md](docs/architecture.md) for file-by-file internals and [ROADMAP.md](ROADMAP.md) for the release roadmap (`v1.0.0` shipped).

```mermaid
flowchart LR
    CLI["cli.py"] --> Scan["scanner.py (8 languages, certs, OCI, configs)"]
    CLI --> Probe["prober.py (TLS, SSH, STARTTLS, MTC, PCAP, Nmap)"]
    CLI --> Mig["migrator.py (diffs + wire warnings)"]
    CLI --> Dash["dashboard.py (HTTP UI + HTML report)"]
    CLI --> Fleet["fleet.py (multi-repo + PR bot)"]
    CLI --> Audit["kms_audit.py (KMS/HSM + IaC drift)"]
    Scan --> Pol["policy.py (.pqcignore, baseline, Rego)"]
    Scan --> CBOM["cbom.py (HNDL score, CycloneDX 1.6/1.7)"]
    Scan --> SARIF["sarif.py (SARIF v2.1.0)"]
    Probe --> SARIF
```

| Module | Source | Role | Output |
|:--- |:--- |:--- |:--- |
| `scanner` | `src/pqguard/scanner.py`, `cbom.py`, `rules.py`, `policy.py`, `sarif.py` | Scans Python, C/C++, Rust, Go, JS/TS, Java, X.509/PKCS#12 certs, `sshd_config`/`java.security`, Docker/OCI layers, manifests, and IaC TLS configs with HNDL scoring and OPA/Rego policy export. | CycloneDX 1.6/1.7 CBOM, SARIF v2.1.0, Rego |
| `prober` | `src/pqguard/prober.py`, `sarif.py`, `policy.py` | Concurrently probes TLS 1.3 (MTU/HRR, MTC/PLANTS `0xCA34`, live `get_verified_chain()` cert-chain sizing), SSH, STARTTLS, passive TLS/SSH PCAP/PCAPNG captures, and Nmap XML targets with `--fail-on` CI gates. | SARIF v2.1.0, JSON, CSV, HTML |
| `migrator` | `src/pqguard/migrator.py`, `crypto_agile.py` | Plans and applies `direct` or `crypto-agile` patches with runtime OpenSSL 3.5+/liboqs helper, `UNKNOWN` abstention, and reversible `--verify` rollback. | Unified diff / JSON plan |
| `dashboard` | `src/pqguard/dashboard.py`, `cli.py` | Aggregates CBOM, probe, and migration data into an HTTP REST API (history, owners, burndown) and HTML report. | Live web UI / REST / HTML |
| `fleet` | `src/pqguard/fleet.py`, `cli.py` | Aggregates CBOMs and SARIF reports across multiple repositories and generates baseline-diffed PR comments (`fleet`, `pr-comment`). | JSON, Markdown, HTML |
| `audit` | `src/pqguard/kms_audit.py`, `cli.py` | Audits cloud KMS/HSM PQC readiness (AWS, GCP, Azure, Vault, PKCS#11), firmware roots, and IaC TLS drift (`audit`). | JSON, Markdown |

## Installation

Requires Python 3.10 or newer.

```bash
pip install -e .
```

To install test dependencies and run the test suite:

```bash
pip install -e ".[dev]"
pytest
```

## CLI Quickstart

### Scan source code, certificates, configs, and container layers (CBOM, SARIF, Rego)

```bash
pqguard scan tests/fixtures/ --format cbom -o cbom.json
pqguard scan tests/fixtures/ --cdx-version 1.7 -o cbom17.json
pqguard scan tests/fixtures/ --format sarif -o scan.sarif
pqguard scan tests/fixtures/ --format rego -o policy.rego
pqguard scan ./image.tar --format sarif --fail-on high
```

Weight HNDL risk scores by exposure and data lifetime, filter known findings, or enforce CI thresholds:

```bash
pqguard scan . --exposure public --data-lifetime-years 15 --baseline cbom-baseline.json --fail-on high
```

### Probe live endpoints, passive PCAPs, and Nmap XML scans (SARIF, JSON, CSV, HTML)

```bash
pqguard probe pq.cloudflareresearch.com:443 github.com:443 --workers 8 --check-mtc --fail-on high --format sarif -o probe.sarif
pqguard probe internal.corp.local:443 --ca-bundle ./corp-ca.pem --format json
pqguard probe --targets-file targets.txt --format csv -o probe.csv
pqguard probe example.com:22 --protocol ssh
pqguard probe mail.example.com:587 --protocol starttls --starttls-mode smtp
pqguard probe --pcap capture.pcapng -o pcap.sarif
pqguard probe --nmap scan.xml --format html -o nmap.html
```

### Multi-repo fleet, PR bot, and KMS/IaC drift audit

```bash
pqguard fleet ./reports --format markdown
pqguard pr-comment . --baseline cbom-baseline.json --dry-run
pqguard audit . --inventory kms-inventory.json --host api.example.com:443 --fail-on high
```

### GitHub Action (`action.yml`)

```yaml
- uses: rk-g1t/pqguard@v1.0.0
  with:
    command: scan
    path: .
    format: sarif
    fail-on: high
    output: pqguard-results.sarif
```

### Explain rule IDs and PQC wire sizes

```bash
pqguard explain RSA
pqguard explain PQG-TLS-001
pqguard explain PQG-TLS-005
```

### Generate PQC migration diffs (Unified diff / JSON)

Preview unified diffs without modifying files:

```bash
pqguard migrate tests/fixtures/vuln_python.py --format diff
```

Export a JSON migration plan, use crypto-agile OpenSSL 3.5+ wrapper mode, or apply patches with reversible verification:

```bash
pqguard migrate ./src --format json -o migration-plan.json
pqguard migrate ./src --mode crypto-agile --format json
pqguard migrate ./src --apply --verify --test-cmd "pytest -q"
```

`pqguard migrate` classifies each finding by envelope-encryption readiness:
- `KEY_REWRAP_ELIGIBLE`: Files already encrypted with `AES-256`, `AESGCM`, or `ChaCha20Poly1305` that only need fast DEK re-wrapping under `ML-KEM-768`.
- `FULL_REENCRYPT_REQUIRED`: Legacy ciphers (`3DES`, `RC4`, `DES`, `AES-128`) or un-enveloped asymmetric encryption that require full data re-encryption.

### Docker Quickstart

```bash
docker build -t pqguard .
docker run --rm -v $(pwd):/target pqguard scan . --format cbom
```

### Real-World Scanner Benchmarks

Verified across six open-source repositories covering Python, Go, C, Rust, TypeScript, and Java (`0` false positives after `v1.0.0` Track 2 hardening):

| Repository | Language | Source Files | Verified Findings | False Positives |
|:--- |:--- | ---: | ---: | ---: |
| `paramiko` | Python | 70 | 11 | 0 |
| `golang-jwt/jwt` | Go | 49 | 35 | 0 |
| `libssh2/libssh2` | C | 138 | 39 | 0 |
| `Keats/jsonwebtoken` | Rust | 37 | 70 | 0 |
| `panva/jose` | TypeScript | 145 | 21 | 0 |
| `jwtk/jjwt` | Java | 407 | 17 | 0 |

### Scope Boundaries (`v1.0.0`)

- **Code scanning (`pqguard scan`):** Covers Python, C, C++, Rust, Go, JavaScript, TypeScript, and Java source files, X.509/PKCS#12 certificates, `sshd_config`/`java.security`, dependency manifests, IaC TLS configs, and local Docker `.tar` or OCI layout directories. Remote container registry pulls (`docker://...`) are not included in `v1.0.0`.
- **Automated code migration (`pqguard migrate`):** Generates and applies `direct` or `crypto-agile` diffs for Python, C, C++, and Rust. Go, JavaScript, TypeScript, and Java findings are scanned and reported for manual remediation.

### Launch local dashboard and REST API

Start the local web UI and JSON telemetry API (`/api/summary`, `/api/history`, `/api/burndown`, `/api/owners`, `/api/scans`) on `http://127.0.0.1:8501`:

```bash
pqguard dashboard tests/fixtures/ --host pq.cloudflareresearch.com --service auth-api --owner sec-team --history-file .pqguard-history.json --port 8501
```

### Export standalone HTML report

Generate a single self-contained HTML report (`pqguard-report.html` by default):

```bash
pqguard report tests/fixtures/ --host pq.cloudflareresearch.com -o pqguard-report.html
```
