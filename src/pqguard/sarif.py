from typing import Any

from pqguard import __version__
from pqguard.models import ProbeStatus, SARIFReport, TLSProbeResult

SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"

_RULES: list[dict[str, Any]] = [
    {
        "id": "PQG-TLS-001",
        "name": "ClassicalKeyExchangeFallback",
        "shortDescription": {
            "text": "TLS 1.3 endpoint negotiated classical key exchange without post-quantum hybrid support."
        },
        "fullDescription": {
            "text": "The probed TLS 1.3 endpoint fell back to a classical key exchange group rather than a hybrid post-quantum group such as X25519MLKEM768."
        },
        "help": {
            "text": "Enable hybrid ML-KEM key exchange (X25519MLKEM768) in your TLS configuration.",
            "markdown": "Enable hybrid ML-KEM key exchange (`X25519MLKEM768`) in your TLS configuration.",
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "cryptography", "post-quantum", "tls"],
            "security-severity": "7.5",
        },
    },
    {
        "id": "PQG-TLS-002",
        "name": "LegacyTLSVersionFallback",
        "shortDescription": {
            "text": "Endpoint negotiated a pre-TLS 1.3 protocol without post-quantum hybrid key exchange."
        },
        "fullDescription": {
            "text": "The probed endpoint did not negotiate TLS 1.3, preventing hybrid post-quantum key exchange."
        },
        "help": {
            "text": "Upgrade endpoint configuration to TLS 1.3 with X25519MLKEM768 support.",
            "markdown": "Upgrade endpoint configuration to TLS 1.3 with `X25519MLKEM768` support.",
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "cryptography", "post-quantum", "tls"],
            "security-severity": "9.0",
        },
    },
    {
        "id": "PQG-TLS-003",
        "name": "PostQuantumHybridNegotiated",
        "shortDescription": {
            "text": "TLS 1.3 endpoint negotiated hybrid post-quantum key exchange."
        },
        "fullDescription": {
            "text": "The probed endpoint negotiated TLS 1.3 with a hybrid post-quantum key exchange group."
        },
        "help": {
            "text": "No action required; endpoint supports hybrid post-quantum key exchange.",
        },
        "defaultConfiguration": {"level": "note"},
        "properties": {
            "tags": ["security", "cryptography", "post-quantum", "tls"],
            "security-severity": "0.0",
        },
    },
    {
        "id": "PQG-TLS-004",
        "name": "EndpointProbeInconclusive",
        "shortDescription": {
            "text": "Endpoint probe timed out or reset before key-exchange support could be determined."
        },
        "fullDescription": {
            "text": "The endpoint did not complete the handshake probe; treat status as inconclusive rather than classical-only until retested."
        },
        "help": {
            "text": "Verify reachability, firewall/middlebox rules, and ClientHello MTU tolerance before retrying.",
        },
        "defaultConfiguration": {"level": "warning"},
        "properties": {
            "tags": ["security", "cryptography", "post-quantum", "tls"],
            "security-severity": "4.0",
        },
    },
    {
        "id": "PQG-TLS-005",
        "name": "CertChainWireBudgetExceeded",
        "shortDescription": {
            "text": "Estimated post-quantum TLS certificate chain exceeds the 10 KB handshake wire budget."
        },
        "fullDescription": {
            "text": "Transitioning a multi-certificate chain to ML-DSA-44 or ML-DSA-65 expands the handshake past 10,240 bytes, risking legacy client and middlebox failures."
        },
        "help": {
            "text": "Minimize intermediate depth, prefer ML-DSA-44 or Merkle Tree Certificates (MTC), and test handshake size limits.",
        },
        "defaultConfiguration": {"level": "warning"},
        "properties": {
            "tags": ["security", "cryptography", "post-quantum", "tls"],
            "security-severity": "5.0",
        },
    },
    {
        "id": "PQG-SSH-001",
        "name": "ClassicalSSHKexFallback",
        "shortDescription": {
            "text": "SSH endpoint advertises only classical key-exchange algorithms."
        },
        "fullDescription": {
            "text": "The probed SSH server did not advertise hybrid post-quantum key exchange such as mlkem768x25519-sha256 or sntrup761x25519-sha512."
        },
        "help": {
            "text": "Upgrade OpenSSH (9.9+ for mlkem768x25519-sha256) and enable PQ hybrid KEX in sshd_config.",
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "cryptography", "post-quantum", "ssh"],
            "security-severity": "7.5",
        },
    },
    {
        "id": "PQG-SSH-002",
        "name": "PostQuantumSSHKexSupported",
        "shortDescription": {
            "text": "SSH endpoint advertises hybrid post-quantum key exchange."
        },
        "fullDescription": {
            "text": "The probed SSH server advertises a post-quantum hybrid KEX algorithm in SSH_MSG_KEXINIT."
        },
        "help": {
            "text": "No action required; SSH endpoint supports post-quantum hybrid KEX.",
        },
        "defaultConfiguration": {"level": "note"},
        "properties": {
            "tags": ["security", "cryptography", "post-quantum", "ssh"],
            "security-severity": "0.0",
        },
    },
]


def _classify_result(result: TLSProbeResult) -> tuple[str, str, str, str]:
    endpoint = f"{result.host}:{result.port}"
    if result.status == ProbeStatus.INCONCLUSIVE:
        detail = result.error or "handshake failed or timed out"
        return (
            "PQG-TLS-004",
            "warning",
            "fail",
            f"{endpoint} ({result.protocol}) probe inconclusive: {detail}.",
        )
    if result.protocol == "ssh":
        if result.pqc_hybrid_supported:
            return (
                "PQG-SSH-002",
                "none",
                "pass",
                f"{endpoint} ({result.tls_version}) advertises PQC SSH KEX {result.negotiated_group}.",
            )
        return (
            "PQG-SSH-001",
            "error",
            "fail",
            f"{endpoint} ({result.tls_version}) advertises only classical SSH KEX ({result.negotiated_group}).",
        )
    if result.pqc_hybrid_supported:
        return (
            "PQG-TLS-003",
            "none",
            "pass",
            f"{endpoint} negotiated {result.tls_version} with hybrid PQC group {result.negotiated_group} ({result.cipher_suite}).",
        )
    if result.tls_version != "TLSv1.3":
        return (
            "PQG-TLS-002",
            "error",
            "fail",
            f"{endpoint} fell back to {result.tls_version} ({result.negotiated_group}, {result.cipher_suite}) without TLS 1.3 PQC hybrid key exchange.",
        )
    return (
        "PQG-TLS-001",
        "error",
        "fail",
        f"{endpoint} negotiated {result.tls_version} with classical group {result.negotiated_group} ({result.cipher_suite}); no PQC hybrid group negotiated.",
    )


def build_sarif_report(target: str, results: list[TLSProbeResult]) -> SARIFReport:
    sarif_results: list[dict[str, Any]] = []
    for result in results:
        rule_id, level, kind, message = _classify_result(result)
        props: dict[str, Any] = {
            "host": result.host,
            "port": result.port,
            "protocol": result.protocol,
            "status": result.status.value if result.status else ProbeStatus.CLASSICAL_FALLBACK.value,
            "tls_version": result.tls_version,
            "negotiated_group": result.negotiated_group,
            "cipher_suite": result.cipher_suite,
            "pqc_hybrid_supported": result.pqc_hybrid_supported,
            "classical_fallback_detected": result.classical_fallback_detected,
            "severity": result.severity.value,
            "client_hello_bytes": result.client_hello_bytes,
            "mtu_exceeded": result.mtu_exceeded,
            "hello_retry_requested": result.hello_retry_requested,
            "supported_groups": list(result.supported_groups),
            "classical_cert_chain_bytes": result.classical_cert_chain_bytes,
            "estimated_pqc_cert_chain_bytes": result.estimated_pqc_cert_chain_bytes,
            "cert_chain_bloat_risk": result.cert_chain_bloat_risk,
            "signature_algorithm": result.signature_algorithm,
        }
        if result.error is not None:
            props["error"] = result.error
        location_entry = [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": f"{result.protocol}://{result.host}:{result.port}",
                    }
                },
                "logicalLocations": [
                    {
                        "name": f"{result.host}:{result.port}",
                        "kind": "endpoint",
                    }
                ],
            }
        ]
        sarif_results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "kind": kind,
                "message": {"text": message},
                "locations": location_entry,
                "properties": props,
            }
        )
        if result.cert_chain_bloat_risk and result.status != ProbeStatus.INCONCLUSIVE:
            sarif_results.append(
                {
                    "ruleId": "PQG-TLS-005",
                    "level": "warning",
                    "kind": "fail",
                    "message": {
                        "text": (
                            f"{result.host}:{result.port} estimated {result.signature_algorithm} certificate chain "
                            f"({result.estimated_pqc_cert_chain_bytes}B vs. {result.classical_cert_chain_bytes}B classical) "
                            "exceeds 10,240B (10 KB) handshake wire budget."
                        )
                    },
                    "locations": location_entry,
                    "properties": props,
                }
            )

    sarif_json: dict[str, Any] = {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PQGuard",
                        "version": __version__,
                        "informationUri": "https://github.com/rk-g1t/pqguard",
                        "rules": _RULES,
                    }
                },
                "results": sarif_results,
            }
        ],
    }

    return SARIFReport(
        target=target,
        results=results,
        sarif_json=sarif_json,
    )
