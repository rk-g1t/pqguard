import json
from pathlib import Path

from pqguard.cli import main
from pqguard.kms_audit import (
    audit_kms_inventory,
    audit_kms_path,
    detect_iac_tls_drift,
    run_kms_audit,
)
from pqguard.models import ProbeSeverity, ProbeStatus, QuantumRisk, TLSProbeResult
from pqguard.sarif import build_sarif_report


def test_audit_kms_static_iac_pkcs11_and_firmware(tmp_path: Path):
    infra = tmp_path / "infra"
    infra.mkdir()

    (infra / "kms.tf").write_text(
        'resource "aws_kms_key" "legacy_signing" {\n'
        '  customer_master_key_spec = "RSA_2048"\n'
        "}\n"
        'resource "aws_kms_key" "symmetric_dek" {\n'
        '  customer_master_key_spec = "SYMMETRIC_DEFAULT"\n'
        "}\n"
        'resource "google_kms_crypto_key" "gcp_rsa" {\n'
        "  version_template {\n"
        '    algorithm = "RSA_SIGN_PKCS1_2048_SHA256"\n'
        "  }\n"
        "}\n"
        'resource "google_kms_crypto_key" "gcp_pq" {\n'
        "  version_template {\n"
        '    algorithm = "PQ_SIGN_ML_DSA_65"\n'
        "  }\n"
        "}\n"
        'resource "azurerm_key_vault_key" "az_hsm" {\n'
        '  key_type = "RSA-HSM"\n'
        "}\n"
        'resource "vault_transit_secret_backend_key" "vault_ec" {\n'
        '  type = "ecdsa-p256"\n'
        "}\n",
        encoding="utf-8",
    )

    (infra / "hsm_pkcs11.c").write_text(
        "CK_MECHANISM mech_rsa = { CKM_RSA_PKCS, NULL, 0 };\n"
        "CK_MECHANISM mech_pq = { CKM_ML_KEM, NULL, 0 };\n",
        encoding="utf-8",
    )

    (infra / "firmware-signing.yaml").write_text(
        "root_of_trust:\n"
        "  algorithm: RSA-2048\n"
        "  digest: SHA-1\n",
        encoding="utf-8",
    )

    findings = audit_kms_path(infra)
    providers = {f.provider for f in findings}
    assert {
        "aws-kms",
        "gcp-kms",
        "azure-keyvault",
        "hashicorp-vault",
        "pkcs11",
        "firmware-root",
    } <= providers

    vulnerable = [f for f in findings if not f.pqc_ready]
    pqc_ready = [f for f in findings if f.pqc_ready]
    assert len(vulnerable) >= 6
    assert any(f.provider == "gcp-kms" and "ML_DSA" in f.algorithm for f in pqc_ready)
    assert any(f.provider == "pkcs11" and "CKM_ML_KEM" in f.algorithm for f in pqc_ready)


def test_audit_kms_inventory_json(tmp_path: Path):
    inv = tmp_path / "kms-inventory.json"
    inv.write_text(
        json.dumps(
            {
                "aws_kms": [
                    {"KeyId": "key-1", "KeySpec": "RSA_2048"},
                    {"KeyId": "key-2", "KeySpec": "ML_DSA_65"},
                ],
                "gcp_kms": [
                    {"name": "projects/p/cryptoKeys/k1", "algorithm": "EC_SIGN_P256_SHA256"},
                    {"name": "projects/p/cryptoKeys/k2", "algorithm": "PQ_SIGN_SLH_DSA_SHA2_128S"},
                ],
                "azure_keyvault": [
                    {"kid": "https://vault.azure.net/keys/k1", "kty": "EC-HSM"},
                ],
                "hashicorp_vault": [
                    {"name": "transit-sign", "type": "ed25519"},
                ],
                "pkcs11": [
                    {"slot": 0, "mechanism": "CKM_ECDSA"},
                    {"slot": 0, "mechanism": "CKM_ML_DSA"},
                ],
            }
        ),
        encoding="utf-8",
    )

    findings = audit_kms_inventory(inv)
    assert len(findings) == 8
    assert sum(1 for f in findings if f.pqc_ready) == 3
    assert sum(1 for f in findings if not f.pqc_ready) == 5


def test_detect_iac_tls_drift_and_cli_audit(tmp_path: Path, capsys):
    repo = tmp_path / "edge"
    repo.mkdir()
    (repo / "nginx.conf").write_text(
        "server {\n"
        "  server_name edge.example.com;\n"
        "  ssl_protocols TLSv1.3;\n"
        "  ssl_ecdh_curve X25519MLKEM768;\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "kms.tf").write_text(
        'resource "aws_kms_key" "app_key" {\n'
        '  key_spec = "RSA_2048"\n'
        "}\n",
        encoding="utf-8",
    )

    probe_sarif = build_sarif_report(
        "edge.example.com:443",
        [
            TLSProbeResult(
                host="edge.example.com",
                port=443,
                tls_version="TLSv1.2",
                negotiated_group="ECDHE",
                cipher_suite="ECDHE-RSA-AES256-GCM-SHA384",
                pqc_hybrid_supported=False,
                classical_fallback_detected=True,
                severity=ProbeSeverity.CRITICAL,
                status=ProbeStatus.CLASSICAL_FALLBACK,
            )
        ],
    )
    probe_path = tmp_path / "probe.sarif"
    probe_path.write_text(json.dumps(probe_sarif.sarif_json), encoding="utf-8")

    drift = detect_iac_tls_drift(repo, probe_report_path=probe_path)
    assert len(drift) == 1
    assert drift[0].drifted is True
    assert drift[0].quantum_risk == QuantumRisk.CRITICAL
    assert "X25519MLKEM768" in drift[0].expected_policy

    report = run_kms_audit(repo, probe_report_path=probe_path)
    assert report.drift_count == 1
    assert report.vulnerable_count >= 1

    out_json = tmp_path / "audit.json"
    rc = main(
        [
            "audit",
            str(repo),
            "--probe-report",
            str(probe_path),
            "--format",
            "json",
            "--fail-on",
            "critical",
            "-o",
            str(out_json),
        ]
    )
    assert rc == 2
    capsys.readouterr()
    parsed = json.loads(out_json.read_text(encoding="utf-8"))
    assert parsed["drift_count"] == 1
    assert parsed["vulnerable_count"] >= 1
