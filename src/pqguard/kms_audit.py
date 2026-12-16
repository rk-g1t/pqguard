from dataclasses import asdict
import json
from pathlib import Path
import re
from typing import Any

from pqguard.models import (
    IaCDriftFinding,
    KMSAuditReport,
    KMSFinding,
    QuantumRisk,
    TLSProbeResult,
)
from pqguard.prober import parse_target, probe_targets

_PQC_KEY_TOKENS = (
    "ML_DSA",
    "ML-DSA",
    "ML_KEM",
    "ML-KEM",
    "SLH_DSA",
    "SLH-DSA",
    "PQ_SIGN",
    "SYMMETRIC_DEFAULT",
    "GOOGLE_SYMMETRIC_ENCRYPTION",
    "AES_256",
    "AES-256",
    "CKM_ML_KEM",
    "CKM_ML_DSA",
    "CKM_SLH_DSA",
)

_CLASSICAL_KEY_TOKENS = (
    "RSA",
    "ECDSA",
    "ECDH",
    "ECC",
    "EC_SIGN",
    "EC-HSM",
    "ED25519",
    "ED448",
    "DSA",
    "DH",
    "SHA-1",
    "SHA1",
    "MD5",
    "CKM_RSA",
    "CKM_ECDSA",
    "CKM_ECDH",
    "CKM_DSA",
    "CKM_SHA_1",
    "CKM_MD5",
)

_TF_RESOURCE_MAP = {
    "aws_kms_key": ("aws-kms", ("customer_master_key_spec", "key_spec")),
    "google_kms_crypto_key": ("gcp-kms", ("algorithm",)),
    "azurerm_key_vault_key": ("azure-keyvault", ("key_type",)),
    "vault_transit_secret_backend_key": ("hashicorp-vault", ("type",)),
}

_PKCS11_RE = re.compile(r"\b(CKM_[A-Z0-9_]+)\b")
_TF_BLOCK_RE = re.compile(r'resource\s+"([^"]+)"\s+"([^"]+)"\s*\{')
_KV_RE = re.compile(r'([A-Za-z0-9_.-]+)\s*=\s*"([^"]+)"')
_BOTO_KEYSPEC_RE = re.compile(r'KeySpec\s*=\s*["\']([A-Za-z0-9_-]+)["\']')
_FIRMWARE_FILE_HINTS = ("firmware", "uefi", "cosign", "sigstore", "codesign", "code-signing", "root_of_trust")
_RISK_ORDER = {
    QuantumRisk.LOW: 1,
    QuantumRisk.MEDIUM: 2,
    QuantumRisk.HIGH: 3,
    QuantumRisk.CRITICAL: 4,
}


def _classify_kms_algorithm(
    provider: str,
    resource_id: str,
    algorithm: str,
    source: str,
) -> KMSFinding | None:
    upper = algorithm.upper().strip()
    if any(tok in upper for tok in _PQC_KEY_TOKENS):
        return KMSFinding(
            provider=provider,
            resource_id=resource_id,
            algorithm=algorithm,
            quantum_risk=QuantumRisk.LOW,
            pqc_ready=True,
            detail=f"{provider} resource {resource_id} uses PQC-ready/symmetric specification {algorithm}.",
            recommendation="No PQC key-type migration needed; verify rotation and hybrid policy enforcement.",
            source=source,
        )

    if upper in {"EC", "EC-HSM"} or any(tok in upper for tok in _CLASSICAL_KEY_TOKENS):
        risk = QuantumRisk.HIGH if ("SHA1" in upper or "SHA-1" in upper or "MD5" in upper) else QuantumRisk.CRITICAL
        return KMSFinding(
            provider=provider,
            resource_id=resource_id,
            algorithm=algorithm,
            quantum_risk=risk,
            pqc_ready=False,
            detail=f"{provider} resource {resource_id} relies on quantum-vulnerable specification {algorithm}.",
            recommendation=f"Provision PQC replacement (ML-DSA / ML-KEM / PQ_SIGN) in {provider} and rotate {resource_id}.",
            source=source,
        )
    return None


def _scan_terraform_kms(display_path: str, text: str) -> list[KMSFinding]:
    findings: list[KMSFinding] = []
    lines = text.splitlines()
    current_provider: str | None = None
    current_res_id = ""
    expected_keys: tuple[str, ...] = ()
    brace_depth = 0

    for line in lines:
        res_match = _TF_BLOCK_RE.search(line)
        if res_match and res_match.group(1) in _TF_RESOURCE_MAP:
            current_provider, expected_keys = _TF_RESOURCE_MAP[res_match.group(1)]
            current_res_id = f"{res_match.group(1)}.{res_match.group(2)}"
            brace_depth = line.count("{") - line.count("}")
            continue

        if current_provider is not None:
            brace_depth += line.count("{") - line.count("}")
            for kv in _KV_RE.finditer(line):
                key_name, val = kv.group(1).lower(), kv.group(2)
                if key_name in expected_keys:
                    item = _classify_kms_algorithm(current_provider, current_res_id, val, display_path)
                    if item is not None:
                        findings.append(item)
            if brace_depth <= 0:
                current_provider = None
                current_res_id = ""
                expected_keys = ()
    return findings


def _scan_firmware_and_code_signing(display_path: str, text: str) -> list[KMSFinding]:
    lower_path = display_path.lower()
    lower_text = text.lower()
    if not any(hint in lower_path or hint in lower_text for hint in _FIRMWARE_FILE_HINTS):
        return []

    findings: list[KMSFinding] = []
    seen: set[str] = set()
    for match in re.finditer(
        r"\b(RSA(?:[-_ ]?(?:1024|2048|3072|4096))?|ECDSA(?:[-_A-Z0-9]+)?|ED25519|SHA-?1|MD5|ML-DSA(?:[-0-9]+)?|SLH-DSA(?:[-A-Z0-9]+)?)\b",
        text,
        re.IGNORECASE,
    ):
        alg = match.group(1)
        if alg.upper() in seen:
            continue
        seen.add(alg.upper())
        item = _classify_kms_algorithm("firmware-root", Path(display_path).name, alg, display_path)
        if item is not None:
            findings.append(item)
    return findings


def audit_kms_path(target: str | Path) -> list[KMSFinding]:
    root = Path(target)
    if not root.exists():
        raise FileNotFoundError(f"Audit target not found: {target}")

    files = [root] if root.is_file() else [p for p in sorted(root.rglob("*")) if p.is_file()]
    findings: list[KMSFinding] = []
    for file_path in files:
        suffix = file_path.suffix.lower()
        display = file_path.as_posix()
        text = file_path.read_text(encoding="utf-8", errors="replace")

        if suffix in {".tf", ".tfvars"}:
            findings.extend(_scan_terraform_kms(display, text))
        if suffix in {".c", ".cc", ".cpp", ".h", ".hpp", ".py", ".go", ".rs", ".java", ".json", ".yaml", ".yml", ".conf"}:
            for m in _PKCS11_RE.finditer(text):
                mech = m.group(1)
                item = _classify_kms_algorithm("pkcs11", mech, mech, display)
                if item is not None:
                    findings.append(item)
            for m in _BOTO_KEYSPEC_RE.finditer(text):
                spec = m.group(1)
                item = _classify_kms_algorithm("aws-kms", "boto3.create_key", spec, display)
                if item is not None:
                    findings.append(item)
            findings.extend(_scan_firmware_and_code_signing(display, text))
    return findings


def audit_kms_inventory(inventory_path: str | Path) -> list[KMSFinding]:
    path = Path(inventory_path)
    if not path.is_file():
        raise FileNotFoundError(f"KMS inventory file not found: {inventory_path}")
    doc = json.loads(path.read_text(encoding="utf-8"))
    source = path.as_posix()
    findings: list[KMSFinding] = []

    for row in doc.get("aws_kms", []):
        alg = str(row.get("KeySpec") or row.get("CustomerMasterKeySpec") or "")
        res_id = str(row.get("KeyId") or row.get("Arn") or "aws-key")
        item = _classify_kms_algorithm("aws-kms", res_id, alg, source)
        if item is not None:
            findings.append(item)

    for row in doc.get("gcp_kms", []):
        alg = str(row.get("algorithm") or "")
        res_id = str(row.get("name") or "gcp-key")
        item = _classify_kms_algorithm("gcp-kms", res_id, alg, source)
        if item is not None:
            findings.append(item)

    for row in doc.get("azure_keyvault", []):
        alg = str(row.get("kty") or row.get("key_type") or "")
        res_id = str(row.get("kid") or row.get("name") or "azure-key")
        item = _classify_kms_algorithm("azure-keyvault", res_id, alg, source)
        if item is not None:
            findings.append(item)

    for row in doc.get("hashicorp_vault", []):
        alg = str(row.get("type") or "")
        res_id = str(row.get("name") or "vault-key")
        item = _classify_kms_algorithm("hashicorp-vault", res_id, alg, source)
        if item is not None:
            findings.append(item)

    for row in doc.get("pkcs11", []):
        mech = str(row.get("mechanism") or "")
        slot = row.get("slot", 0)
        item = _classify_kms_algorithm("pkcs11", f"slot:{slot}/{mech}", mech, source)
        if item is not None:
            findings.append(item)

    return findings


def _extract_iac_tls_expectations(target: Path) -> list[dict[str, Any]]:
    files = [target] if target.is_file() else [p for p in sorted(target.rglob("*")) if p.is_file()]
    expectations: list[dict[str, Any]] = []
    for file_path in files:
        if file_path.suffix.lower() not in {".conf", ".nginx", ".tf", ".tfvars", ".yaml", ".yml"}:
            continue
        text = file_path.read_text(encoding="utf-8", errors="replace")
        lower = text.lower()
        if "ssl_protocols" not in lower and "ssl_ecdh_curve" not in lower and "ssl_policy" not in lower:
            continue
        hosts: list[str] = []
        server_match = re.search(r"server_name\s+([^;]+);", text)
        if server_match:
            hosts = [h.strip() for h in server_match.group(1).split() if h.strip() and h.strip() != "_"]

        requires_pqc = "mlkem" in lower or "kyber" in lower
        requires_tls13 = "tlsv1.3" in lower or "tls13" in lower
        allows_legacy = bool(
            re.search(
                r"\b(?:TLSv1(?:\.[012])?(?!\.\d)|ELBSecurityPolicy-2016-08|ELBSecurityPolicy-TLS-1-2)\b",
                text,
                re.IGNORECASE,
            )
        )
        expectations.append(
            {
                "source": file_path.as_posix(),
                "hosts": hosts,
                "requires_pqc": requires_pqc,
                "requires_tls13": requires_tls13,
                "allows_legacy": allows_legacy,
            }
        )
    return expectations


def _load_probe_observations(
    probe_report_path: str | Path | None,
    hosts: list[str] | None,
) -> list[dict[str, Any]]:
    observations: list[dict[str, Any]] = []
    if probe_report_path is not None:
        doc = json.loads(Path(probe_report_path).read_text(encoding="utf-8"))
        if doc.get("version") == "2.1.0" and "runs" in doc:
            for run in doc.get("runs", []):
                for item in run.get("results", []):
                    if item.get("ruleId") in {"PQG-TLS-005", "PQG-TLS-006"}:
                        continue
                    props = item.get("properties", {})
                    if "host" in props:
                        observations.append(props)
        elif isinstance(doc.get("results"), list):
            observations.extend(doc["results"])

    if hosts:
        parsed_targets = [(h, p, "tls") for h, p in (parse_target(raw) for raw in hosts)]
        for res in probe_targets(parsed_targets):
            if isinstance(res, TLSProbeResult):
                observations.append(
                    {
                        "host": res.host,
                        "port": res.port,
                        "tls_version": res.tls_version,
                        "negotiated_group": res.negotiated_group,
                        "pqc_hybrid_supported": res.pqc_hybrid_supported,
                        "classical_fallback_detected": res.classical_fallback_detected,
                        "status": res.status.value if res.status else "classical_fallback",
                    }
                )
    return observations


def detect_iac_tls_drift(
    target: str | Path,
    *,
    probe_report_path: str | Path | None = None,
    hosts: list[str] | None = None,
) -> list[IaCDriftFinding]:
    root = Path(target)
    expectations = _extract_iac_tls_expectations(root)
    observations = _load_probe_observations(probe_report_path, hosts)
    drift_findings: list[IaCDriftFinding] = []

    for exp in expectations:
        expected_parts: list[str] = []
        if exp["requires_tls13"]:
            expected_parts.append("TLSv1.3")
        if exp["requires_pqc"]:
            expected_parts.append("X25519MLKEM768")
        expected_str = " + ".join(expected_parts) if expected_parts else "TLS policy"

        if exp["allows_legacy"]:
            drift_findings.append(
                IaCDriftFinding(
                    resource=exp["source"],
                    expected_policy="TLSv1.3 + PQC hybrid",
                    actual_policy="legacy TLS policy in IaC",
                    drifted=True,
                    quantum_risk=QuantumRisk.HIGH,
                    detail=f"IaC file {exp['source']} permits legacy pre-TLS 1.3 or classical-only policies.",
                    recommendation="Enforce TLSv1.3 minimum and X25519MLKEM768 in IaC configuration.",
                )
            )
            if not observations:
                continue

        matched_obs = [
            obs
            for obs in observations
            if not exp["hosts"] or obs.get("host") in exp["hosts"]
        ]
        for obs in matched_obs:
            endpoint = f"{obs.get('host')}:{obs.get('port', 443)}"
            actual_ver = str(obs.get("tls_version", "unknown"))
            actual_group = str(obs.get("negotiated_group", "unknown"))
            pqc_ok = bool(obs.get("pqc_hybrid_supported"))
            is_drifted = (exp["requires_tls13"] and actual_ver != "TLSv1.3") or (
                exp["requires_pqc"] and not pqc_ok
            )
            if is_drifted:
                risk = QuantumRisk.CRITICAL if actual_ver != "TLSv1.3" else QuantumRisk.HIGH
                drift_findings.append(
                    IaCDriftFinding(
                        resource=f"{exp['source']} -> {endpoint}",
                        expected_policy=expected_str,
                        actual_policy=f"{actual_ver} ({actual_group})",
                        drifted=True,
                        quantum_risk=risk,
                        detail=f"Live endpoint {endpoint} drifted from declared IaC policy ({expected_str}) to {actual_ver} / {actual_group}.",
                        recommendation="Reconcile load balancer / proxy TLS config with IaC and disable classical-only fallback.",
                    )
                )
    return drift_findings


def run_kms_audit(
    target: str | Path,
    *,
    inventory_path: str | Path | None = None,
    probe_report_path: str | Path | None = None,
    hosts: list[str] | None = None,
) -> KMSAuditReport:
    kms_findings = audit_kms_path(target)
    if inventory_path is not None:
        kms_findings.extend(audit_kms_inventory(inventory_path))
    drift_findings = detect_iac_tls_drift(
        target,
        probe_report_path=probe_report_path,
        hosts=hosts,
    )
    pqc_ready = sum(1 for f in kms_findings if f.pqc_ready)
    vulnerable = sum(1 for f in kms_findings if not f.pqc_ready)
    return KMSAuditReport(
        target=Path(target).as_posix(),
        kms_findings=kms_findings,
        drift_findings=drift_findings,
        total_resources=len(kms_findings),
        pqc_ready_count=pqc_ready,
        vulnerable_count=vulnerable,
        drift_count=len(drift_findings),
    )


def audit_meets_fail_threshold(report: KMSAuditReport, fail_on: str | None) -> bool:
    if not fail_on:
        return False
    normalized = fail_on.lower()
    non_ready = [f for f in report.kms_findings if not f.pqc_ready]
    drifted = [d for d in report.drift_findings if d.drifted]
    if normalized == "any":
        return bool(non_ready or drifted)
    threshold = _RISK_ORDER[QuantumRisk(normalized)]
    return any(_RISK_ORDER[f.quantum_risk] >= threshold for f in non_ready) or any(
        _RISK_ORDER[d.quantum_risk] >= threshold for d in drifted
    )


def format_kms_audit_report(report: KMSAuditReport, output_format: str) -> str:
    fmt = output_format.lower()
    if fmt == "json":
        return json.dumps(
            {
                "target": report.target,
                "total_resources": report.total_resources,
                "pqc_ready_count": report.pqc_ready_count,
                "vulnerable_count": report.vulnerable_count,
                "drift_count": report.drift_count,
                "kms_findings": [
                    {**asdict(f), "quantum_risk": f.quantum_risk.value}
                    for f in report.kms_findings
                ],
                "drift_findings": [
                    {**asdict(d), "quantum_risk": d.quantum_risk.value}
                    for d in report.drift_findings
                ],
            },
            indent=2,
        )

    if fmt == "markdown":
        lines = [
            "# PQGuard KMS, HSM & IaC Drift Audit",
            "",
            f"- **Target:** `{report.target}`",
            f"- **KMS/HSM Resources Audited:** {report.total_resources} (PQC-ready: {report.pqc_ready_count}, Vulnerable: {report.vulnerable_count})",
            f"- **IaC TLS Drift Findings:** {report.drift_count}",
            "",
            "| Provider | Resource | Algorithm | PQC Ready | Risk |",
            "| :--- | :--- | :--- | :---: | :--- |",
        ]
        for f in report.kms_findings:
            lines.append(
                f"| `{f.provider}` | `{f.resource_id}` | `{f.algorithm}` | "
                f"{'yes' if f.pqc_ready else 'no'} | {f.quantum_risk.value} |"
            )
        if report.drift_findings:
            lines.extend(["", "## IaC Drift Findings", ""])
            for d in report.drift_findings:
                lines.append(
                    f"- **{d.resource}** ({d.quantum_risk.value}): expected `{d.expected_policy}`, observed `{d.actual_policy}`."
                )
        return "\n".join(lines) + "\n"

    raise ValueError(f"Unsupported audit output format: {output_format}")
