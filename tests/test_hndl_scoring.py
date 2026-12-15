import json
from pathlib import Path

import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from pqguard.cbom import build_cbom_report, compute_quantum_risk_score
from pqguard.cli import main
from pqguard.models import (
    CryptoFinding,
    EnvelopeContext,
    ExposureLevel,
    Language,
    PrimitiveType,
    QuantumRisk,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def _make_finding(
    algorithm: str,
    primitive_type: PrimitiveType,
    quantum_risk: QuantumRisk = QuantumRisk.CRITICAL,
    line_number: int = 1,
    has_asymmetric_encryption: bool = False,
) -> CryptoFinding:
    return CryptoFinding(
        file_path="app.py",
        line_number=line_number,
        language=Language.PYTHON,
        algorithm=algorithm,
        primitive_type=primitive_type,
        quantum_risk=quantum_risk,
        symbol=algorithm.lower(),
        recommendation=f"Migrate {algorithm}",
        envelope_context=EnvelopeContext(
            has_asymmetric_encryption=has_asymmetric_encryption
        ),
    )


def test_hndl_exposure_ordering_and_validation():
    findings = [
        _make_finding("RSA", PrimitiveType.PKE, line_number=1),
        _make_finding("ECDH", PrimitiveType.KEY_AGREE, line_number=2),
    ]

    public_score = compute_quantum_risk_score(
        findings, exposure=ExposureLevel.PUBLIC, data_lifetime_years=10
    )
    internal_score = compute_quantum_risk_score(
        findings, exposure=ExposureLevel.INTERNAL, data_lifetime_years=10
    )
    airgapped_score = compute_quantum_risk_score(
        findings, exposure=ExposureLevel.AIRGAPPED, data_lifetime_years=10
    )

    assert 0.0 < airgapped_score < internal_score < public_score <= 100.0
    assert compute_quantum_risk_score([], exposure=ExposureLevel.PUBLIC) == 0.0

    with pytest.raises(ValueError):
        compute_quantum_risk_score(findings, data_lifetime_years=-1)


def test_hndl_data_lifetime_and_confidentiality_weighting():
    enc_finding = [_make_finding("RSA", PrimitiveType.PKE, has_asymmetric_encryption=True)]
    sig_finding = [_make_finding("ECDSA", PrimitiveType.SIGNATURE)]

    short_life = compute_quantum_risk_score(
        enc_finding, exposure=ExposureLevel.PUBLIC, data_lifetime_years=1
    )
    medium_life = compute_quantum_risk_score(
        enc_finding, exposure=ExposureLevel.PUBLIC, data_lifetime_years=10
    )
    long_life = compute_quantum_risk_score(
        enc_finding, exposure=ExposureLevel.PUBLIC, data_lifetime_years=20
    )

    assert short_life < medium_life < long_life

    sig_score = compute_quantum_risk_score(
        sig_finding, exposure=ExposureLevel.PUBLIC, data_lifetime_years=10
    )
    assert medium_life > sig_score


def test_hndl_avoids_premature_saturation_on_isolated_repeats():
    findings = [
        _make_finding("RSA", PrimitiveType.PKE, line_number=i)
        for i in range(1, 11)
    ]

    isolated_score = compute_quantum_risk_score(
        findings, exposure=ExposureLevel.AIRGAPPED, data_lifetime_years=1
    )
    exposed_score = compute_quantum_risk_score(
        findings, exposure=ExposureLevel.PUBLIC, data_lifetime_years=20
    )

    assert isolated_score < 50.0
    assert exposed_score > isolated_score


def test_cbom_metadata_includes_hndl_parameters_and_validates_cyclonedx():
    findings = [_make_finding("RSA", PrimitiveType.PKE)]
    report = build_cbom_report(
        "app.py",
        findings,
        exposure=ExposureLevel.INTERNAL,
        data_lifetime_years=15,
    )

    assert report.exposure == ExposureLevel.INTERNAL
    assert report.data_lifetime_years == 15

    props = {
        prop["name"]: prop["value"]
        for prop in report.bom_json["metadata"]["properties"]
    }
    assert props["pqguard:exposure"] == "internal"
    assert props["pqguard:data_lifetime_years"] == "15"
    assert props["pqguard:quantum_risk_score"] == str(report.quantum_risk_score)

    validator = JsonStrictValidator(SchemaVersion.V1_6)
    validation_errors = validator.validate_str(json.dumps(report.bom_json))
    assert validation_errors is None


def test_cli_scan_hndl_flags(tmp_path: Path, capsys):
    target = FIXTURES_DIR / "vuln_python.py"
    low_out = tmp_path / "low.json"
    high_out = tmp_path / "high.json"

    rc_low = main(
        [
            "scan",
            str(target),
            "--exposure",
            "airgapped",
            "--data-lifetime-years",
            "1",
            "-o",
            str(low_out),
        ]
    )
    rc_high = main(
        [
            "scan",
            str(target),
            "--exposure",
            "public",
            "--data-lifetime-years",
            "20",
            "-o",
            str(high_out),
        ]
    )

    assert rc_low == 0
    assert rc_high == 0

    low_bom = json.loads(low_out.read_text(encoding="utf-8"))
    high_bom = json.loads(high_out.read_text(encoding="utf-8"))

    low_props = {p["name"]: p["value"] for p in low_bom["metadata"]["properties"]}
    high_props = {p["name"]: p["value"] for p in high_bom["metadata"]["properties"]}

    assert low_props["pqguard:exposure"] == "airgapped"
    assert low_props["pqguard:data_lifetime_years"] == "1"
    assert high_props["pqguard:exposure"] == "public"
    assert high_props["pqguard:data_lifetime_years"] == "20"
    assert float(low_props["pqguard:quantum_risk_score"]) < float(
        high_props["pqguard:quantum_risk_score"]
    )

    bad_rc = main(["scan", str(target), "--data-lifetime-years", "-1"])
    assert bad_rc != 0
    capsys.readouterr()
