import json
from pathlib import Path

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

import pqguard
from pqguard.cbom import build_cbom_report
from pqguard.cli import main
from pqguard.migrator import plan_migrations
from pqguard.models import Language, QuantumRisk
from pqguard.scanner import scan_file, scan_path


def test_pqcignore_glob_algorithm_and_line_suppression(tmp_path: Path, capsys):
    vendor_dir = tmp_path / "vendor"
    vendor_dir.mkdir()
    (vendor_dir / "old.py").write_text("import hashlib\nhashlib.md5(b'a')\n", encoding="utf-8")

    (tmp_path / "legacy.py").write_text(
        "import hashlib\n"
        "from Crypto.PublicKey import RSA\n"
        "hashlib.md5(b'b')\n"
        "RSA.generate(2048)\n",
        encoding="utf-8",
    )

    (tmp_path / "auth.py").write_text(
        "import hashlib\n"
        "\n"
        "def digest():\n"
        "    a = hashlib.sha1(b'x')\n"
        "    b = hashlib.sha1(b'y')\n"
        "    return a, b\n",
        encoding="utf-8",
    )

    (tmp_path / ".pqcignore").write_text(
        "# Ignore vendored files and legacy MD5\n"
        "vendor/**\n"
        "legacy.py:MD5\n"
        "auth.py:4\n",
        encoding="utf-8",
    )

    filtered = scan_path(tmp_path)
    assert {(Path(f.file_path).name, f.algorithm, f.line_number) for f in filtered} == {
        ("legacy.py", "RSA", 4),
        ("auth.py", "SHA-1", 5),
    }

    unfiltered = scan_path(tmp_path, use_ignore=False)
    assert len(unfiltered) == 4

    custom_ignore = tmp_path / "custom.ignore"
    custom_ignore.write_text("legacy.py\nauth.py:5\n", encoding="utf-8")
    assert main(["scan", str(tmp_path), "--ignore-file", str(custom_ignore), "--format", "cbom"]) == 0
    bom = json.loads(capsys.readouterr().out)
    names = {c["name"] for c in bom.get("components", [])}
    assert "RSA" not in names
    assert "SHA-1" in names


def test_baseline_diff_and_fail_on_gate(tmp_path: Path, capsys):
    app = tmp_path / "app.py"
    app.write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "key = rsa.generate_private_key(65537, 2048)\n",
        encoding="utf-8",
    )
    baseline = tmp_path / "baseline.cbom.json"

    assert main(["scan", str(tmp_path), "--format", "cbom", "-o", str(baseline)]) == 0
    assert main(["scan", str(tmp_path), "--baseline", str(baseline), "--fail-on", "critical"]) == 0
    bom_unchanged = json.loads(capsys.readouterr().out)
    assert bom_unchanged.get("components", []) == []

    app.write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa, ec\n"
        "from cryptography.hazmat.primitives import hashes\n"
        "key = rsa.generate_private_key(65537, 2048)\n"
        "sig = key.sign(b'm', ec.ECDSA(hashes.SHA256()))\n",
        encoding="utf-8",
    )

    exit_code = main(["scan", str(tmp_path), "--baseline", str(baseline), "--fail-on", "critical"])
    assert exit_code == 2
    bom_delta = json.loads(capsys.readouterr().out)
    delta_names = [c["name"] for c in bom_delta.get("components", [])]
    assert delta_names == ["ECDSA"]


def test_unresolved_dynamic_calls_and_deprecated_pqc_markers(tmp_path: Path):
    dyn_py = tmp_path / "dynamic_digest.py"
    dyn_py.write_text(
        "import hashlib\n"
        "import oqs\n"
        "def make_hash(alg_name: str, data: bytes):\n"
        "    return hashlib.new(alg_name, data).digest()\n"
        "def ok_hash(data: bytes):\n"
        "    return hashlib.new('sha256', data).digest()\n"
        "def draft_kem():\n"
        "    return oqs.KeyEncapsulation('Kyber768')\n"
        "def final_kem():\n"
        "    return oqs.KeyEncapsulation('ML-KEM-768')\n",
        encoding="utf-8",
    )
    py_findings = scan_file(dyn_py)
    by_alg = {f.algorithm: f for f in py_findings}
    assert "UNRESOLVED_CRYPTO" in by_alg
    assert by_alg["UNRESOLVED_CRYPTO"].line_number == 4
    assert by_alg["UNRESOLVED_CRYPTO"].quantum_risk == QuantumRisk.MEDIUM
    assert "KyberDraft" in by_alg
    assert by_alg["KyberDraft"].line_number == 8
    assert all(f.line_number not in (6, 10) for f in py_findings)

    dyn_cpp = tmp_path / "dynamic_evp.cpp"
    dyn_cpp.write_text(
        "#include <openssl/evp.h>\n"
        "#include <oqs/oqs.h>\n"
        "void run(const char *alg) {\n"
        "    EVP_get_digestbyname(alg);\n"
        "    OQS_KEM_new(OQS_KEM_alg_sike_p434);\n"
        "}\n",
        encoding="utf-8",
    )
    cpp_findings = scan_file(dyn_cpp)
    assert {f.algorithm for f in cpp_findings} == {"UNRESOLVED_CRYPTO", "SIKE"}

    all_findings = py_findings + cpp_findings
    report = build_cbom_report(tmp_path.as_posix(), all_findings)
    validator = JsonStrictValidator(SchemaVersion.V1_6)
    assert validator.validate_str(json.dumps(report.bom_json)) is None

    plan = plan_migrations(py_findings, apply=False)
    assert plan.patches == []
    assert any(f.algorithm == "UNRESOLVED_CRYPTO" for f in plan.skipped_findings)


def test_dependency_manifest_and_iac_tls_config_scanning(tmp_path: Path):
    req = tmp_path / "requirements.txt"
    req.write_text(
        "# legacy comment: pycryptodome==3.19.0\n"
        "rsa==4.9\n"
        "ecdsa>=0.18.0\n"
        "liboqs-python==0.10.0\n",
        encoding="utf-8",
    )
    cargo = tmp_path / "Cargo.toml"
    cargo.write_text(
        "[dependencies]\n"
        'rsa = "0.9"\n'
        'oqs = "0.10"\n',
        encoding="utf-8",
    )
    nginx_bad = tmp_path / "nginx.conf"
    nginx_bad.write_text(
        "ssl_protocols TLSv1.2 TLSv1.3;\n"
        "ssl_ecdh_curve X25519;\n",
        encoding="utf-8",
    )
    nginx_ok = tmp_path / "nginx_pq.conf"
    nginx_ok.write_text(
        "ssl_protocols TLSv1.3;\n"
        "ssl_ecdh_curve X25519MLKEM768;\n",
        encoding="utf-8",
    )
    tf_bad = tmp_path / "alb.tf"
    tf_bad.write_text(
        'resource "aws_lb_listener" "https" {\n'
        '  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n'
        "}\n",
        encoding="utf-8",
    )

    req_findings = scan_file(req)
    assert len(req_findings) == 2
    assert all(f.language == Language.CONFIG and f.algorithm == "CLASSICAL_CRYPTO_DEP" for f in req_findings)

    cargo_findings = scan_file(cargo)
    assert len(cargo_findings) == 1
    assert cargo_findings[0].algorithm == "CLASSICAL_CRYPTO_DEP"

    assert len(scan_file(nginx_bad)) == 2
    assert all(f.algorithm == "LEGACY_TLS_POLICY" for f in scan_file(nginx_bad))
    assert scan_file(nginx_ok) == []

    tf_findings = scan_file(tf_bad)
    assert len(tf_findings) == 1
    assert tf_findings[0].algorithm == "LEGACY_TLS_POLICY"


def test_cli_explain_and_version_sync(capsys):
    assert main(["explain", "RSA"]) == 0
    out_rsa = capsys.readouterr().out
    assert "ML-KEM-768" in out_rsa
    assert "ML-DSA-65" in out_rsa
    assert "1,184" in out_rsa

    assert main(["explain", "PQG-TLS-001"]) == 0
    out_tls = capsys.readouterr().out
    assert "X25519MLKEM768" in out_tls

    assert main(["explain", "UNKNOWN-RULE-999"]) == 1
    assert pqguard.__version__ == "0.3.0"
    pyproject_text = (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "0.3.0"' in pyproject_text
