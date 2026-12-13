# PQGuard

Post-quantum cryptography readiness scanner, TLS 1.3 fallback prober, automated diff migrator, and local reporting dashboard.

## Problem

Adversaries can capture encrypted traffic and long-lived artifacts today and decrypt them later once fault-tolerant quantum computers break RSA, ECC, ECDSA, and Diffie-Hellman (the harvest-now, decrypt-later threat). On the network, TLS 1.3 servers that lack post-quantum hybrid key exchange silently fall back to classical groups such as `X25519` or `secp256r1` without raising client errors.

PQGuard inventories quantum-vulnerable primitives across source repositories, verifies live TLS 1.3 key-exchange negotiation, generates migration patches toward NIST post-quantum standards (ML-KEM, ML-DSA, SLH-DSA), and consolidates results into a local dashboard and standalone HTML report.

## Architecture

| Module | Source | Role | Output |
|:--- |:--- |:--- |:--- |
| `scanner` | `src/pqguard/scanner.py`, `cbom.py`, `rules.py` | Scans Python (`ast`) and C, C++, Rust (`tree-sitter`) for RSA, ECDSA, ECDH, ECC, DSA, DH, MD5, and SHA-1. | CycloneDX 1.6 CBOM JSON |
| `prober` | `src/pqguard/prober.py`, `sarif.py` | Sends TLS 1.3 `ClientHello` probes offering `X25519MLKEM768` and hybrid groups to detect silent classical fallback. | SARIF v2.1.0 JSON |
| `migrator` | `src/pqguard/migrator.py` | Plans and formats dry-run or `--apply` patches targeting `ML-KEM-768`, `ML-DSA-65`, `liboqs`, and `SHA-256` with ABI warnings. | Unified diff / JSON plan |
| `dashboard` | `src/pqguard/dashboard.py`, `cli.py` | Aggregates CBOM, TLS probe, Quantum Risk Score, and migration diffs into a local HTTP server or static HTML file. | Live web UI / HTML report |
