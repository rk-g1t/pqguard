import json
from pathlib import Path

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from pqguard.cbom import build_cbom_report
from pqguard.cli import main
from pqguard.models import Language, QuantumRisk
from pqguard.scanner import scan_file, scan_path

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def test_scan_python_fixture():
    findings = scan_file(FIXTURES_DIR / "vuln_python.py")
    algorithms = {f.algorithm for f in findings}

    assert {"RSA", "ECC", "DSA", "DH", "ECDSA", "MD5", "SHA-1"}.issubset(algorithms)
    assert all(f.language == Language.PYTHON for f in findings)
    assert all(f.line_number != 6 for f in findings)

    rsa_finding = next(f for f in findings if f.algorithm == "RSA")
    assert rsa_finding.quantum_risk == QuantumRisk.CRITICAL


def test_scan_cpp_fixture():
    findings = scan_file(FIXTURES_DIR / "vuln_cpp.cpp")
    algorithms = {f.algorithm for f in findings}

    assert {"RSA", "ECC", "ECDSA", "DSA", "DH", "MD5", "SHA-1"}.issubset(algorithms)
    assert all(f.language == Language.CPP for f in findings)
    assert all(f.line_number != 7 for f in findings)


def test_scan_rust_fixture():
    findings = scan_file(FIXTURES_DIR / "vuln_rust.rs")
    algorithms = {f.algorithm for f in findings}

    assert {"RSA", "ECDSA", "ECDH", "DSA", "MD5", "SHA-1"}.issubset(algorithms)
    assert all(f.language == Language.RUST for f in findings)
    assert all(f.line_number != 7 for f in findings)


def test_build_cbom_is_valid_cyclonedx_1_6():
    findings = scan_path(FIXTURES_DIR)
    report = build_cbom_report(FIXTURES_DIR.as_posix(), findings)

    assert report.quantum_risk_score > 0
    assert report.bom_json["bomFormat"] == "CycloneDX"
    assert report.bom_json["specVersion"] == "1.6"
    assert len(report.bom_json["components"]) >= 6

    validator = JsonStrictValidator(SchemaVersion.V1_6)
    validation_error = validator.validate_str(json.dumps(report.bom_json))
    assert validation_error is None


def test_cli_scan_cbom_output(capsys):
    exit_code = main(["scan", str(FIXTURES_DIR), "--format", "cbom"])
    assert exit_code == 0

    captured = capsys.readouterr()
    parsed = json.loads(captured.out)
    assert parsed["bomFormat"] == "CycloneDX"
    assert parsed["specVersion"] == "1.6"

    validator = JsonStrictValidator(SchemaVersion.V1_6)
    assert validator.validate_str(captured.out) is None


def test_cli_scan_missing_path():
    exit_code = main(["scan", str(FIXTURES_DIR / "nonexistent_dir"), "--format", "cbom"])
    assert exit_code == 1
