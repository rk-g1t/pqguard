import json
from pathlib import Path
from unittest.mock import patch

import pytest

from pqguard.cli import main
from pqguard.migrator import build_migration, plan_to_dict
from pqguard.models import (
    CertChainBudget,
    CryptoFinding,
    Language,
    PrimitiveType,
    ProbeSeverity,
    ProbeStatus,
    QuantumRisk,
    TLSProbeResult,
)
from pqguard.policy import format_rule_explanation
from pqguard.prober import (
    CERT_CHAIN_BLOAT_THRESHOLD_BYTES,
    estimate_cert_chain_budget,
    probe_tls,
)
from pqguard.sarif import build_sarif_report
from pqguard.scanner import scan_path


def test_estimate_cert_chain_budget_flags_over_10kb():
    small_chain = estimate_cert_chain_budget(chain_certs=2, pqc_algorithm="ML-DSA-44")
    bloat_44 = estimate_cert_chain_budget(chain_certs=3, pqc_algorithm="ML-DSA-44")
    bloat_65 = estimate_cert_chain_budget(chain_certs=2, pqc_algorithm="ML-DSA-65")

    assert isinstance(small_chain, CertChainBudget)
    assert small_chain.threshold_bytes == CERT_CHAIN_BLOAT_THRESHOLD_BYTES == 10240
    assert small_chain.estimated_pqc_bytes <= CERT_CHAIN_BLOAT_THRESHOLD_BYTES
    assert small_chain.bloat_risk is False

    assert bloat_44.estimated_pqc_bytes > CERT_CHAIN_BLOAT_THRESHOLD_BYTES
    assert bloat_44.delta_bytes > 0
    assert bloat_44.bloat_risk is True

    assert bloat_65.estimated_pqc_bytes > CERT_CHAIN_BLOAT_THRESHOLD_BYTES
    assert bloat_65.bloat_risk is True

    with pytest.raises(ValueError):
        estimate_cert_chain_budget(chain_certs=0, pqc_algorithm="ML-DSA-44")
    with pytest.raises(ValueError):
        estimate_cert_chain_budget(chain_certs=3, pqc_algorithm="UNKNOWN-SIG")


def test_probe_tls_populates_cert_chain_budget_and_sarif_rule():
    with patch(
        "pqguard.prober._ssl_handshake",
        return_value=("TLSv1.3", "TLS_AES_256_GCM_SHA384", "X25519MLKEM768"),
    ):
        result = probe_tls("pq.example.com", port=443, cert_sig_alg="ML-DSA-65")

    assert result.pqc_hybrid_supported is True
    assert result.signature_algorithm == "ML-DSA-65"
    assert result.classical_cert_chain_bytes > 0
    assert result.estimated_pqc_cert_chain_bytes > CERT_CHAIN_BLOAT_THRESHOLD_BYTES
    assert result.cert_chain_bloat_risk is True

    sarif_report = build_sarif_report("pq.example.com:443", [result])
    sarif_results = sarif_report.sarif_json["runs"][0]["results"]
    rule_ids = [r["ruleId"] for r in sarif_results]
    assert "PQG-TLS-003" in rule_ids
    assert "PQG-TLS-005" in rule_ids

    bloat_entry = next(r for r in sarif_results if r["ruleId"] == "PQG-TLS-005")
    assert bloat_entry["level"] == "warning"
    assert bloat_entry["properties"]["cert_chain_bloat_risk"] is True
    assert (
        bloat_entry["properties"]["estimated_pqc_cert_chain_bytes"]
        > CERT_CHAIN_BLOAT_THRESHOLD_BYTES
    )

    explanation = format_rule_explanation("PQG-TLS-005")
    assert explanation is not None
    assert "10 KB" in explanation or "10,240" in explanation


def test_migrator_warns_on_fixed_width_buffers_and_hash_mldsa_mismatch(tmp_path: Path):
    py_file = tmp_path / "token_store.py"
    py_file.write_text(
        "import jwt\n"
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        'COLUMN_DDL = "signature VARCHAR(256)"\n'
        'PURE_ALG = "ML-DSA-65"\n'
        'PREHASH_ALG = "HashML-DSA"\n'
        "key = ec.generate_private_key(ec.SECP256R1())\n"
        "sig = ec.ECDSA(None)\n",
        encoding="utf-8",
    )

    findings = scan_path(py_file)
    findings.append(
        CryptoFinding(
            file_path=str(py_file),
            line_number=5,
            language=Language.PYTHON,
            algorithm="HashML-DSA",
            primitive_type=PrimitiveType.SIGNATURE,
            quantum_risk=QuantumRisk.LOW,
            symbol="HashML-DSA",
            recommendation="Verify HashML-DSA interoperability.",
        )
    )

    plan, _ = build_migration(findings, apply=False)
    serialized = plan_to_dict(plan)

    assert len(plan.patches) >= 1
    combined_patch_warnings = " ".join(
        w for patch_item in plan.patches for w in patch_item.warnings
    )
    assert "VARCHAR(256)" in combined_patch_warnings
    assert "JWT" in combined_patch_warnings

    combined_wire_warnings = " ".join(plan.wire_warnings)
    assert "HashML-DSA" in combined_wire_warnings
    assert "ML-DSA" in combined_wire_warnings
    assert serialized["wire_warnings"] == plan.wire_warnings


def test_cli_probe_cert_sig_alg_flag(tmp_path: Path, capsys):
    out_file = tmp_path / "probe.sarif"
    fake_result = TLSProbeResult(
        host="pq.example.com",
        port=443,
        tls_version="TLSv1.3",
        negotiated_group="X25519MLKEM768",
        cipher_suite="TLS_AES_256_GCM_SHA384",
        pqc_hybrid_supported=True,
        classical_fallback_detected=False,
        severity=ProbeSeverity.NONE,
        status=ProbeStatus.NEGOTIATED,
        classical_cert_chain_bytes=2250,
        estimated_pqc_cert_chain_bytes=17283,
        cert_chain_bloat_risk=True,
        signature_algorithm="ML-DSA-65",
    )

    with patch("pqguard.cli.probe_tls", return_value=fake_result) as mock_probe:
        rc = main(
            [
                "probe",
                "pq.example.com:443",
                "--cert-sig-alg",
                "ML-DSA-65",
                "-o",
                str(out_file),
            ]
        )

    assert rc == 0
    mock_probe.assert_called_once()
    assert mock_probe.call_args.kwargs["cert_sig_alg"] == "ML-DSA-65"
    sarif_payload = json.loads(out_file.read_text(encoding="utf-8"))
    rule_ids = [r["ruleId"] for r in sarif_payload["runs"][0]["results"]]
    assert "PQG-TLS-005" in rule_ids
    capsys.readouterr()
