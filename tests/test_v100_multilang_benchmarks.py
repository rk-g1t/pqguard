import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed448, ed25519
from cryptography.x509.oid import NameOID

from pqguard.models import Language, QuantumRisk
from pqguard.scanner import scan_file


def test_c_concatenated_string_with_preprocessor_does_not_false_positive_md5(tmp_path: Path):
    c_file = tmp_path / "version.c"
    c_file.write_text(
        'static const char *build_opts =\n'
        '    "crypto:" ENGINE_NAME\n'
        '    " "\n'
        '    "MD5:"\n'
        '#if LIBSSH2_MD5\n'
        '    "on"\n'
        '#else\n'
        '    "off"\n'
        '#endif\n'
        '    " "\n'
        '    "MD5-PEM:"\n'
        '#if LIBSSH2_MD5_PEM\n'
        '    "on"\n'
        '#else\n'
        '    "off"\n'
        '#endif\n'
        '    " ";\n',
        encoding="utf-8",
    )

    assert scan_file(c_file) == []


def test_rust_p384_ecdsa_not_misclassified_as_eddsa_when_ed25519_aliased(tmp_path: Path):
    rs_file = tmp_path / "rust_crypto_mod.rs"
    rs_file.write_text(
        "use ed25519_dalek::SigningKey as Ed25519SigningKey;\n"
        "use p256::{ecdsa::SigningKey as P256SigningKey, pkcs8::DecodePrivateKey};\n"
        "use p384::ecdsa::SigningKey as P384SigningKey;\n"
        "use p384::ecdh::EphemeralSecret as P384Secret;\n"
        "fn build() {}\n",
        encoding="utf-8",
    )

    findings = scan_file(rs_file)
    by_line = {f.line_number: f for f in findings}
    assert by_line[1].algorithm == "EdDSA"
    assert by_line[2].algorithm == "ECDSA"
    assert by_line[3].algorithm == "ECDSA"
    assert by_line[4].algorithm == "ECDH"

    braced_eddsa = tmp_path / "eddsa_braced.rs"
    braced_eddsa.write_text(
        "use ed25519_dalek::{Signature, SigningKey, VerifyingKey};\n"
        "fn verify(k: VerifyingKey) {}\n",
        encoding="utf-8",
    )
    braced_findings = scan_file(braced_eddsa)
    assert any(f.line_number == 2 and f.algorithm == "EdDSA" for f in braced_findings)


def test_x509_ed25519_and_ed448_certificates_classified_as_eddsa(tmp_path: Path):
    now = datetime.datetime.now(datetime.timezone.utc)
    for label, key, expected_sym in (
        ("ed25519", ed25519.Ed25519PrivateKey.generate(), "x509:Ed25519"),
        ("ed448", ed448.Ed448PrivateKey.generate(), "x509:Ed448"),
    ):
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{label}.example.com")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .sign(key, None)
        )
        pem_path = tmp_path / f"{label}.crt.pem"
        pem_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        findings = scan_file(pem_path)
        assert len(findings) == 1
        assert findings[0].language == Language.CONFIG
        assert findings[0].algorithm == "EdDSA"
        assert findings[0].quantum_risk == QuantumRisk.CRITICAL
        assert findings[0].symbol == expected_sym
