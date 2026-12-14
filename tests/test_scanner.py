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


def test_python_ignores_attribute_suffix_wildcard_false_positives(tmp_path):
    target = tmp_path / "custom_wrapper.py"
    target.write_text(
        "class Client:\n"
        "    def run(self, data):\n"
        "        self.rsa.sign(data)\n"
        "        self.rsa.encrypt(data)\n"
        "        self.hashlib.md5(data)\n",
        encoding="utf-8",
    )
    assert scan_file(target) == []


def test_python_ignores_shadowed_crypto_imports(tmp_path):
    target = tmp_path / "shadowed.py"
    target.write_text(
        "from hashlib import md5, sha1\n"
        "\n"
        "def verify(sha1):\n"
        "    return sha1(b'x')\n"
        "\n"
        "def local_override():\n"
        "    md5 = lambda data: data\n"
        "    return md5(b'y')\n"
        "\n"
        "def real_digest():\n"
        "    return sha1(b'z').hexdigest()\n",
        encoding="utf-8",
    )
    findings = scan_file(target)
    assert len(findings) == 1
    assert findings[0].algorithm == "SHA-1"
    assert findings[0].line_number == 11


def test_cpp_ignores_non_crypto_string_literals_and_fields(tmp_path):
    target = tmp_path / "logging.cpp"
    target.write_text(
        '#include <stdio.h>\n'
        '#include <string.h>\n'
        'struct Metrics { int MD5; int SHA1; };\n'
        'void log_status(const char *alg, Metrics *m) {\n'
        '    printf("md5");\n'
        '    strcmp(alg, "sha1");\n'
        '    m->MD5 = 1;\n'
        '    m->SHA1 = 2;\n'
        '    EVP_get_digestbyname("sha1");\n'
        '}\n',
        encoding="utf-8",
    )
    findings = scan_file(target)
    assert len(findings) == 1
    assert findings[0].algorithm == "SHA-1"
    assert findings[0].line_number == 9


def test_rust_ignores_non_ecdsa_or_pqc_signing_key(tmp_path):
    target = tmp_path / "pqc_and_ed25519.rs"
    target.write_text(
        "use ml_dsa::SigningKey;\n"
        "use ed25519_dalek::VerifyingKey;\n"
        "use x25519_dalek::EphemeralSecret;\n"
        "\n"
        "pub fn key_ops() {\n"
        "    let _pqc = ml_dsa::SigningKey::generate();\n"
        "    let _sk = SigningKey::from_bytes(&[0u8; 32]);\n"
        "    let _vk = VerifyingKey::from_bytes(&[0u8; 32]);\n"
        "    let _dh = EphemeralSecret::random();\n"
        "}\n",
        encoding="utf-8",
    )
    assert scan_file(target) == []
