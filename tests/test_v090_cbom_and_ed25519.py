import datetime
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from pqguard.cbom import build_cbom_report
from pqguard.cli import main
from pqguard.models import QuantumRisk
from pqguard.policy import evaluate_cbom_fail_closed
from pqguard.scanner import scan_file, scan_path


def test_ed25519_ed448_detected_across_languages(tmp_path: Path):
    py_file = tmp_path / "sig.py"
    py_file.write_text(
        "from cryptography.hazmat.primitives.asymmetric import ed25519\n"
        "k = ed25519.Ed25519PrivateKey.generate()\n",
        encoding="utf-8",
    )
    c_file = tmp_path / "sig.c"
    c_file.write_text(
        "void f(void) { EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL); }\n",
        encoding="utf-8",
    )
    go_file = tmp_path / "sig.go"
    go_file.write_text(
        'package main\nimport "crypto/ed25519"\nfunc f() { _, _, _ = ed25519.GenerateKey(nil) }\n',
        encoding="utf-8",
    )
    rs_file = tmp_path / "sig.rs"
    rs_file.write_text(
        "use ed25519_dalek::SigningKey;\nfn f() {}\n",
        encoding="utf-8",
    )
    js_file = tmp_path / "sig.js"
    js_file.write_text(
        'const crypto = require("node:crypto");\n'
        'crypto.generateKeyPairSync("ed25519");\n',
        encoding="utf-8",
    )
    java_file = tmp_path / "Sig.java"
    java_file.write_text(
        'import java.security.Signature;\n'
        'class Sig { void f() throws Exception { Signature.getInstance("Ed25519"); } }\n',
        encoding="utf-8",
    )

    for src in (py_file, c_file, go_file, rs_file, js_file, java_file):
        findings = scan_file(src)
        assert any(f.algorithm == "EdDSA" and f.quantum_risk == QuantumRisk.CRITICAL for f in findings), src.name


def test_cbom_nist_levels_positive_pqc_and_certificate_assets(tmp_path: Path, capsys):
    pqc_repo = tmp_path / "pqc_only"
    pqc_repo.mkdir()
    (pqc_repo / "kem.go").write_text(
        'package main\nimport "crypto/mlkem"\nfunc f() { _, _ = mlkem.GenerateKey768() }\n',
        encoding="utf-8",
    )
    (pqc_repo / "kem.c").write_text(
        'void f(void) { EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL); }\n',
        encoding="utf-8",
    )
    (pqc_repo / "Sig.java").write_text(
        "import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator;\n"
        'public class Sig { void f() throws Exception { javax.crypto.KEM.getInstance("ML-KEM-1024"); new MLDSAKeyPairGenerator(); } }\n',
        encoding="utf-8",
    )

    # Default vulnerability scan still reports 0 vulnerable findings on compliant PQC code
    assert scan_path(pqc_repo) == []

    # include_pqc=True inventories positive PQC algorithms with QuantumRisk.NONE
    pqc_findings = scan_path(pqc_repo, include_pqc=True)
    algs = {f.algorithm for f in pqc_findings}
    assert {"ML-KEM-768", "ML-KEM-1024", "ML-DSA-65"} <= algs
    assert all(f.quantum_risk == QuantumRisk.NONE for f in pqc_findings)

    cbom_out = tmp_path / "pqc-cbom.json"
    rc = main(["scan", str(pqc_repo), "--format", "cbom", "--cdx-version", "1.7", "--fail-on", "any", "-o", str(cbom_out)])
    assert rc == 0
    capsys.readouterr()

    cbom_data = json.loads(cbom_out.read_text(encoding="utf-8"))
    assert JsonStrictValidator(SchemaVersion.V1_7).validate_str(json.dumps(cbom_data)) is None

    by_name = {c["name"]: c for c in cbom_data["components"]}
    assert by_name["ML-KEM-768"]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 3
    assert by_name["ML-KEM-1024"]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 5
    assert by_name["ML-DSA-65"]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 3

    allowed, violations = evaluate_cbom_fail_closed(cbom_data)
    assert allowed is True
    assert violations == []

    # Certificate artifact emits CryptoAssetType.CERTIFICATE alongside algorithm
    key = rsa.generate_private_key(65537, 2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api.example.com")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api.example.com")]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    pem_path = tmp_path / "api.pem"
    pem_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    cert_findings = scan_file(pem_path)
    cert_cbom = build_cbom_report(pem_path.as_posix(), cert_findings, schema_version="1.6")
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(cert_cbom.bom_json)) is None
    asset_types = {c["cryptoProperties"]["assetType"] for c in cert_cbom.bom_json["components"]}
    assert "certificate" in asset_types
    assert "algorithm" in asset_types
