import csv
from html import escape
import io
import json
from pathlib import Path
import re
from typing import Any

from pqguard import __version__
from pqguard.cbom import compute_quantum_risk_score
from pqguard.models import (
    CryptoFinding,
    ExposureLevel,
    ProbeStatus,
    QuantumRisk,
    SARIFReport,
    TLSProbeResult,
)
from pqguard.rules import ALGORITHM_RULES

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
        "id": "PQG-TLS-006",
        "name": "MerkleTreeCertificateSupported",
        "shortDescription": {
            "text": "Endpoint advertises Merkle Tree Certificate (MTC / PLANTS) trust_anchors support."
        },
        "fullDescription": {
            "text": "The endpoint supports IETF PLANTS Merkle Tree Certificates via the trust_anchors TLS extension (0xCA34), avoiding multi-kilobyte ML-DSA certificate chain bloat."
        },
        "help": {
            "text": "Keep landmark checkpoints updated and continue monitoring hybrid PQC key exchange.",
        },
        "defaultConfiguration": {"level": "note"},
        "properties": {
            "tags": ["security", "cryptography", "post-quantum", "tls", "mtc"],
            "security-severity": "0.0",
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


_RISK_TO_SARIF: dict[QuantumRisk, tuple[str, str]] = {
    QuantumRisk.CRITICAL: ("error", "9.0"),
    QuantumRisk.HIGH: ("error", "7.5"),
    QuantumRisk.MEDIUM: ("warning", "5.0"),
    QuantumRisk.LOW: ("note", "3.0"),
}


def _build_sarif_document(
    rules: list[dict[str, Any]],
    sarif_results: list[dict[str, Any]],
    *,
    run_properties: dict[str, Any] | None = None,
) -> dict[str, Any]:
    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "PQGuard",
                "version": __version__,
                "informationUri": "https://github.com/rk-g1t/pqguard",
                "rules": rules,
            }
        },
        "results": sarif_results,
    }
    if run_properties:
        run["properties"] = run_properties
    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [run],
    }


def _scan_rule_id(algorithm: str) -> str:
    slug = re.sub(r"[^A-Z0-9]+", "-", algorithm.upper()).strip("-") or "UNKNOWN"
    return f"PQG-SCAN-{slug}"


def _to_sarif_uri(file_path: str, target_root: Path) -> str:
    base = target_root if target_root.is_dir() else target_root.parent
    candidate = Path(file_path)
    try:
        return candidate.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return candidate.as_posix().lstrip("./")


def build_scan_sarif_report(
    target: str,
    findings: list[CryptoFinding],
    *,
    exposure: ExposureLevel | str = ExposureLevel.PUBLIC,
    data_lifetime_years: int | float = 10,
) -> dict[str, Any]:
    resolved_exposure = (
        exposure if isinstance(exposure, ExposureLevel) else ExposureLevel(exposure)
    )
    risk_score = compute_quantum_risk_score(
        findings,
        exposure=resolved_exposure,
        data_lifetime_years=data_lifetime_years,
    )
    target_root = Path(target)
    rules_by_id: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []

    for finding in findings:
        rule_id = _scan_rule_id(finding.algorithm)
        level, sec_severity = _RISK_TO_SARIF[finding.quantum_risk]
        if rule_id not in rules_by_id:
            alg_rule = ALGORITHM_RULES.get(finding.algorithm)
            help_text = alg_rule.recommendation if alg_rule else finding.recommendation
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": f"QuantumVulnerable{re.sub(r'[^A-Za-z0-9]+', '', finding.algorithm)}",
                "shortDescription": {
                    "text": f"Quantum-vulnerable or unverified {finding.algorithm} ({finding.primitive_type.value}) usage."
                },
                "fullDescription": {"text": help_text},
                "help": {"text": help_text},
                "defaultConfiguration": {"level": level},
                "properties": {
                    "tags": ["security", "cryptography", "post-quantum", finding.language.value],
                    "security-severity": sec_severity,
                },
            }

        sarif_results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "kind": "fail",
                "message": {
                    "text": (
                        f"{finding.algorithm} ({finding.primitive_type.value}, "
                        f"risk={finding.quantum_risk.value}) in {finding.symbol}: "
                        f"{finding.recommendation}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _to_sarif_uri(finding.file_path, target_root)},
                            "region": {"startLine": max(1, finding.line_number)},
                        }
                    }
                ],
                "properties": {
                    "algorithm": finding.algorithm,
                    "primitive_type": finding.primitive_type.value,
                    "quantum_risk": finding.quantum_risk.value,
                    "language": finding.language.value,
                    "symbol": finding.symbol,
                    "recommendation": finding.recommendation,
                },
            }
        )

    return _build_sarif_document(
        list(rules_by_id.values()),
        sarif_results,
        run_properties={
            "target_path": target,
            "quantum_risk_score": risk_score,
            "finding_count": len(findings),
            "exposure": resolved_exposure.value,
            "data_lifetime_years": data_lifetime_years,
        },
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
            "mtc_supported": result.mtc_supported,
            "mtc_mode": result.mtc_mode,
            "trust_anchor_ids": list(result.trust_anchor_ids),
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
        if result.mtc_supported and result.status != ProbeStatus.INCONCLUSIVE:
            sarif_results.append(
                {
                    "ruleId": "PQG-TLS-006",
                    "level": "none",
                    "kind": "pass",
                    "message": {
                        "text": (
                            f"{result.host}:{result.port} advertises PLANTS Merkle Tree Certificate support "
                            f"(mode={result.mtc_mode})."
                        )
                    },
                    "locations": location_entry,
                    "properties": props,
                }
            )

    sarif_json = _build_sarif_document(_RULES, sarif_results)

    return SARIFReport(
        target=target,
        results=results,
        sarif_json=sarif_json,
    )


def _probe_result_to_dict(result: TLSProbeResult) -> dict[str, Any]:
    return {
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
        "mtc_supported": result.mtc_supported,
        "mtc_mode": result.mtc_mode,
        "trust_anchor_ids": list(result.trust_anchor_ids),
        "error": result.error or "",
    }


def format_probe_results(
    target: str, results: list[TLSProbeResult], output_format: str
) -> str:
    fmt = output_format.lower()
    if fmt == "sarif":
        return json.dumps(build_sarif_report(target, results).sarif_json, indent=2)

    rows = [_probe_result_to_dict(r) for r in results]
    if fmt == "json":
        summary = {
            "negotiated": sum(1 for r in rows if r["status"] == ProbeStatus.NEGOTIATED.value),
            "supported": sum(1 for r in rows if r["status"] == ProbeStatus.SUPPORTED.value),
            "classical_fallback": sum(
                1 for r in rows if r["status"] == ProbeStatus.CLASSICAL_FALLBACK.value
            ),
            "inconclusive": sum(1 for r in rows if r["status"] == ProbeStatus.INCONCLUSIVE.value),
            "cert_chain_bloat_risk": sum(1 for r in rows if r["cert_chain_bloat_risk"]),
        }
        return json.dumps(
            {
                "target": target,
                "count": len(rows),
                "summary": summary,
                "results": rows,
            },
            indent=2,
        )

    if fmt == "csv":
        fieldnames = [
            "host",
            "port",
            "protocol",
            "status",
            "tls_version",
            "negotiated_group",
            "cipher_suite",
            "pqc_hybrid_supported",
            "classical_fallback_detected",
            "severity",
            "client_hello_bytes",
            "mtu_exceeded",
            "hello_retry_requested",
            "classical_cert_chain_bytes",
            "estimated_pqc_cert_chain_bytes",
            "cert_chain_bloat_risk",
            "signature_algorithm",
            "error",
        ]
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore", lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
        return buf.getvalue()

    if fmt == "html":
        table_rows = "\n".join(
            "<tr>"
            f"<td>{escape(str(r['host']))}:{escape(str(r['port']))}</td>"
            f"<td>{escape(str(r['protocol']))}</td>"
            f"<td>{escape(str(r['status']))}</td>"
            f"<td>{escape(str(r['tls_version']))}</td>"
            f"<td>{escape(str(r['negotiated_group']))}</td>"
            f"<td>{escape(str(r['severity']))}</td>"
            f"<td>{escape(str(r['estimated_pqc_cert_chain_bytes']))} B</td>"
            f"<td>{escape(str(r['error']))}</td>"
            "</tr>"
            for r in rows
        )
        return (
            "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
            f"<title>PQGuard Probe Report - {escape(target)}</title>\n"
            "<style>body{background:#0f172a;color:#e2e8f0;font-family:system-ui,sans-serif;padding:24px}"
            "table{width:100%;border-collapse:collapse;margin-top:16px}"
            "th,td{border:1px solid #334155;padding:8px 10px;text-align:left;font-size:14px}"
            "th{background:#1e293b}</style>\n</head>\n<body>\n"
            f"<h1>PQGuard Probe Report: {escape(target)}</h1>\n"
            f"<p>Endpoints probed: {len(rows)}</p>\n"
            "<table><thead><tr><th>Endpoint</th><th>Protocol</th><th>Status</th>"
            "<th>Version</th><th>Group</th><th>Severity</th><th>Est. PQC Chain</th>"
            f"<th>Error</th></tr></thead>\n<tbody>\n{table_rows}\n</tbody></table>\n</body>\n</html>\n"
        )

    raise ValueError(f"Unsupported probe output format: {output_format}")
