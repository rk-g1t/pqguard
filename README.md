# PQGuard

Static AST scanner and TLS 1.3 handshake prober for post-quantum cryptography readiness.

## Features
- Scans Python, C/C++, and Rust repositories for RSA, ECDSA, and SHA-1 usage.
- Exports CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON.
- Probes TLS 1.3 endpoints to detect classical key-exchange fallback and outputs SARIF reports.
- Generates refactoring diffs targeting `liboqs` and NIST post-quantum standards (ML-KEM, ML-DSA).

## Setup
    pip install -e .
    pytest
