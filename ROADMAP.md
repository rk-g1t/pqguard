# PQGuard Post-v0.2.0 Security & Migration Roadmap

Baseline: `v0.2.0` (`pqguard` CLI, CycloneDX 1.6 CBOM scanner, TLS 1.3 fallback prober with SARIF v2.1.0 output, envelope-aware auto-migrator, and local web dashboard).

Mission: Help engineering teams discover quantum-vulnerable cryptography across code, configs, and live network endpoints, then migrate to NIST post-quantum standards (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA) without breaking production middleboxes, exceeding wire budgets, or introducing silent classical fallbacks.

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

### v0.3.0: Discovery Precision & Network Transport Reality
Goal: Eliminate noisy false positives, detect silent network/middlebox breakage before rollout, and make `pqguard` CI-gate ready.

- **Scanner Precision & CI Gating (`scanner.py`, `cli.py`)**:
  - Add `.pqcignore` suppression files, baseline diffing (`--baseline`), and CI exit-code gating (`--fail-on critical|high`).
  - Surface unresolved or dynamic crypto calls as explicit review items instead of silently dropping them.
  - Detect existing, draft, and broken PQC markers (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `HashML-DSA`, `KyberDraft00`, `SIDH`/`SIKE`) so inventories track both classical debt and partial/deprecated PQC adoption.
  - Scan dependency manifests (`requirements.txt`, `pyproject.toml`, `Cargo.toml`, `package.json`, `go.mod`) and IaC/proxy TLS configs (Nginx, Envoy, Terraform/AWS ALB TLS policies).
- **Network Transport & Multi-Protocol Prober (`prober.py`)**:
  - Separate `Supported`, `Negotiated`, `Classical Fallback`, and `Inconclusive` states so timeouts or middlebox resets are never misreported as "no PQ support".
  - Measure `ClientHello` byte size and test `HelloRetryRequest` and multi-packet MTU tolerance (>1,440 bytes) to flag middlebox and TFO +1 RTT risks before production rollout.
  - Add SSH PQC KEX probing (`mlkem768x25519`, `sntrup761`) and SMTP/IMAP STARTTLS probing.
- **Developer UX & Release Hygiene (`cli.py`, `pyproject.toml`)**:
  - Add `pqguard explain <RULE_ID>` with byte-size deltas and remediation notes.
  - Sync `pyproject.toml` package version with git release tags (`0.2.0` -> `0.3.0`).

### v0.4.0: HNDL Risk Engine, Wire-Budget Analysis & Language Expansion
Goal: Prioritize what threatens long-lived data first, catch >10 KB certificate/buffer issues early, and expand multi-language AST coverage.

- **HNDL Risk Scoring (`cbom.py`, `rules.py`)**:
  - Upgrade `compute_quantum_risk_score` from a capped additive sum to a HNDL-weighted model accepting `--exposure` (`public`, `internal`, `airgapped`) and `--data-lifetime-years`.
- **Certificate Chain & Wire-Budget Analyzer (`prober.py`, `migrator.py`)**:
  - Estimate TLS certificate chain size under `ML-DSA-44`/`ML-DSA-65` vs. classical ECDSA/RSA and flag >10 KB handshake bloat risks.
  - Detect pure `ML-DSA` vs. `HashML-DSA` compatibility mismatches and warn on fixed-width DB/JWT/packet buffers in source findings.
- **Broad Language, Runtime & Passive Traffic Coverage (`scanner.py`, `cbom.py`)**:
  - Add Go and TypeScript/JavaScript AST/tree-sitter scanning, plus Java `javax.crypto.KEM`/`KDF` and BouncyCastle 1.86+ rules.
  - Add passive `.pcap`/`.pcapng` handshake inspection and `--nmap` XML target import.
  - Support CycloneDX 1.7 CBOM output alongside 1.6 and export fail-closed OPA/Rego compliance policies (matching full parametrized names like `ML-KEM-768` and `ML-DSA-65`).

### v0.5.0: Crypto-Agile Scaffolding, Verified Migration & Fleet Telemetry
Goal: Prevent teams from hardcoding a second generation of algorithms and verify every generated patch safely.

- **Crypto-Agile Abstraction Mode (`migrator.py`)**:
  - Abstain (`UNKNOWN` / manual-review state) on ambiguous call sites instead of guessing between KEM and signature replacements.
  - Offer a crypto-agile provider/wrapper migration mode targeting OpenSSL 3.5+ native PQC first and `liboqs`/`oqs-provider` second, with explicit ABI and thread-safety warnings (`liboqs` version pinning, avoiding OpenSSL 3.5 `oqs-provider` `*no_cache` traps).
- **Automated Post-Migration Verification Loop (`migrator.py`, `cli.py`)**:
  - Run automated re-scan, syntax/build checks, and project test suites after `--apply` (in a reversible check flow), plus payload-size and secret-redaction checks (never logging private key material).
- **Dashboard API & Ownership Tracking (`dashboard.py`)**:
  - Add JSON REST API endpoints for scan/probe history, service/owner tagging, and migration burndown trends over time.

### v1.0.0: Continuous PQC Governance & Production Readiness
Goal: Support enterprise-wide continuous verification ahead of 2027 confidentiality and 2029 authentication regulatory milestones.

- **Multi-Repo & Fleet Orchestration**: Aggregate CBOMs and network probes across repositories, clusters, and load balancers into unified organizational compliance dashboards and automated PR bots.
- **KMS, HSM & Root-of-Trust Readiness**: Audit cloud KMS/HSM algorithm capabilities, IaC TLS policy drift, and long-lived firmware/code-signing roots of trust.
- **Merkle Tree Certificate (MTC) Readiness**: Track and probe emerging MTC / IETF `PLANTS` certificate mechanisms alongside hybrid TLS 1.3 deployments.
