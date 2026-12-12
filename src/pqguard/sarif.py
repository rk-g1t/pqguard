from typing import Any

from pqguard import __version__
from pqguard.models import SARIFReport, TLSProbeResult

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
]


def _classify_result(result: TLSProbeResult) -> tuple[str, str, str, str]:
    endpoint = f"{result.host}:{result.port}"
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
        sarif_results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "kind": kind,
                "message": {"text": message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": f"tls://{result.host}:{result.port}",
                            }
                        },
                        "logicalLocations": [
                            {
                                "name": f"{result.host}:{result.port}",
                                "kind": "endpoint",
                            }
                        ],
                    }
                ],
                "properties": {
                    "host": result.host,
                    "port": result.port,
                    "tls_version": result.tls_version,
                    "negotiated_group": result.negotiated_group,
                    "cipher_suite": result.cipher_suite,
                    "pqc_hybrid_supported": result.pqc_hybrid_supported,
                    "classical_fallback_detected": result.classical_fallback_detected,
                    "severity": result.severity.value,
                },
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
