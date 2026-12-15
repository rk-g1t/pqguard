# PQGuard

Post-quantum cryptography readiness scanner, TLS 1.3 fallback prober, automated diff migrator, and local reporting dashboard.

## Problem

Adversaries can capture encrypted traffic and long-lived artifacts today and decrypt them later once fault-tolerant quantum computers break RSA, ECC, ECDSA, and Diffie-Hellman (the harvest-now, decrypt-later threat). On the network, TLS 1.3 servers that lack post-quantum hybrid key exchange silently fall back to classical groups such as `X25519` or `secp256r1` without raising client errors.

PQGuard inventories quantum-vulnerable primitives across source repositories, verifies live TLS 1.3 key-exchange negotiation, generates migration patches toward NIST post-quantum standards (ML-KEM, ML-DSA, SLH-DSA), and consolidates results into a local dashboard and standalone HTML report.

## Architecture

| Module | Source | Role | Output |
|:--- |:--- |:--- |:--- |
| `scanner` | `src/pqguard/scanner.py`, `cbom.py`, `rules.py`, `policy.py` | Scans Python (`ast`), C/C++/Rust (`tree-sitter`), manifests, and IaC TLS configs for classical, broken/draft PQC, and unresolved crypto calls. | CycloneDX 1.6 CBOM JSON |
| `prober` | `src/pqguard/prober.py`, `sarif.py` | Probes live TLS 1.3 (including MTU/HRR checks), SSH, and SMTP/IMAP STARTTLS endpoints and separates supported, negotiated, fallback, and inconclusive states. | SARIF v2.1.0 JSON |
| `migrator` | `src/pqguard/migrator.py` | Plans and formats dry-run or `--apply` patches targeting `ML-KEM-768`, `ML-DSA-65`, `liboqs`, and `SHA-256` with ABI warnings. | Unified diff / JSON plan |
| `dashboard` | `src/pqguard/dashboard.py`, `cli.py` | Aggregates CBOM, TLS probe, Quantum Risk Score, and migration diffs into a local HTTP server or static HTML file. | Live web UI / HTML report |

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

### Scan source code (CycloneDX 1.6 CBOM)

```bash
pqguard scan tests/fixtures/ --format cbom -o cbom.json
```

Filter known findings or enforce CI thresholds with `.pqcignore`, `--baseline`, and `--fail-on`:

```bash
pqguard scan . --baseline cbom-baseline.json --fail-on high
```

### Probe live TLS, SSH, and STARTTLS endpoints (SARIF v2.1.0)

```bash
pqguard probe pq.cloudflareresearch.com:443 --format sarif -o probe.sarif
pqguard probe example.com:22 --protocol ssh
pqguard probe mail.example.com:587 --protocol starttls --starttls-mode smtp
```

### Explain rule IDs and PQC wire sizes

```bash
pqguard explain RSA
pqguard explain PQG-TLS-001
```

### Generate PQC migration diffs (Unified diff / JSON)

Preview unified diffs without modifying files:

```bash
pqguard migrate tests/fixtures/vuln_python.py --format diff
```

Export a JSON migration plan or apply patches in place:

```bash
pqguard migrate ./src --format json -o migration-plan.json
pqguard migrate ./src --apply
```

`pqguard migrate` classifies each finding by envelope-encryption readiness:
- `KEY_REWRAP_ELIGIBLE`: Files already encrypted with `AES-256`, `AESGCM`, or `ChaCha20Poly1305` that only need fast DEK re-wrapping under `ML-KEM-768`.
- `FULL_REENCRYPT_REQUIRED`: Legacy ciphers (`3DES`, `RC4`, `DES`, `AES-128`) or un-enveloped asymmetric encryption that require full data re-encryption.

### Docker Quickstart

```bash
docker build -t pqguard .
docker run --rm -v $(pwd):/target pqguard scan . --format cbom
```

### Real-World Scanner Benchmark

Tested against `paramiko` (`70` Python files scanned):
- `11/11` true positives detected
- `0` false positives

### Launch local dashboard

Start the local web UI on `http://127.0.0.1:8501` combining AST scan findings, TLS probes, and migration diffs (`--host` is repeatable):

```bash
pqguard dashboard tests/fixtures/ --host pq.cloudflareresearch.com --port 8501
```

### Export standalone HTML report

Generate a single self-contained HTML report (`pqguard-report.html` by default):

```bash
pqguard report tests/fixtures/ --host pq.cloudflareresearch.com -o pqguard-report.html
```
