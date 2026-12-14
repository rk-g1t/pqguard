import ast
import json
import shutil
from pathlib import Path

from pqguard.cli import main
from pqguard.migrator import migrate_path, plan_migrations, plan_to_dict
from pqguard.models import (
    CryptoFinding,
    Language,
    MigrationClassification,
    MigrationConfidence,
    PrimitiveType,
    QuantumRisk,
)
from pqguard.scanner import scan_path

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def _copy_fixtures(tmp_path: Path) -> Path:
    dest = tmp_path / "fixtures"
    shutil.copytree(FIXTURES_DIR, dest)
    return dest


def test_migrate_dry_run_preserves_files(tmp_path: Path):
    work_dir = _copy_fixtures(tmp_path)
    before_bytes = {p.name: p.read_bytes() for p in sorted(work_dir.iterdir())}

    plan = migrate_path(work_dir, apply=False)
    assert plan.findings_analyzed == 30
    assert len(plan.patches) == 30
    assert len(plan.skipped_findings) == 0

    exit_code = main(["migrate", str(work_dir), "--format", "diff"])
    assert exit_code == 0

    after_bytes = {p.name: p.read_bytes() for p in sorted(work_dir.iterdir())}
    assert after_bytes == before_bytes


def test_unified_diff_format_and_targets():
    target = FIXTURES_DIR / "vuln_python.py"
    plan = migrate_path(target, apply=False)

    assert plan.findings_analyzed == 8
    assert len(plan.patches) == 8
    assert len(plan.skipped_findings) == 0

    by_primitive = {p.original_primitive: p for p in plan.patches}
    assert by_primitive["RSA"].target_pqc_algorithm == "ML-DSA-65"
    assert by_primitive["ECDSA"].target_pqc_algorithm == "ECDSA+ML-DSA-65"
    assert by_primitive["DH"].target_pqc_algorithm == "ML-KEM-768"
    assert by_primitive["MD5"].target_pqc_algorithm == "SHA-256"
    assert by_primitive["SHA-1"].target_pqc_algorithm == "SHA-256"
    assert by_primitive["MD5"].confidence == MigrationConfidence.HIGH
    assert by_primitive["RSA"].confidence == MigrationConfidence.MEDIUM

    for patch in plan.patches:
        assert patch.unified_diff.startswith("--- a/")
        assert "\n+++ b/" in patch.unified_diff
        assert "\n@@ " in patch.unified_diff
        assert "\n-" in patch.unified_diff
        assert "\n+" in patch.unified_diff


def test_parameter_size_and_liboqs_warnings():
    plan = migrate_path(FIXTURES_DIR, apply=False)

    kem_patches = [p for p in plan.patches if "ML-KEM-768" in p.target_pqc_algorithm]
    assert kem_patches
    for patch in kem_patches:
        joined = " ".join(patch.warnings)
        assert "1,184" in joined
        assert "1,088" in joined
        assert "liboqs" in joined

    sig_patches = [
        p
        for p in plan.patches
        if "ML-DSA-65" in p.target_pqc_algorithm and p.original_primitive != "ECC"
    ]
    assert sig_patches
    for patch in sig_patches:
        joined = " ".join(patch.warnings)
        assert "1,952" in joined
        assert "3,309" in joined
        assert "liboqs" in joined

    hash_patches = [p for p in plan.patches if p.original_primitive in {"MD5", "SHA-1"}]
    assert hash_patches
    for patch in hash_patches:
        joined = " ".join(patch.warnings)
        assert "32 bytes" in joined


def test_migrate_apply_on_temp_copies(tmp_path: Path, capsys):
    work_dir = _copy_fixtures(tmp_path)

    exit_code = main(["migrate", str(work_dir), "--apply", "--format", "json"])
    assert exit_code == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["applied"] is True
    assert payload["patch_count"] == 30
    assert payload["skipped_count"] == 0

    migrated_py = (work_dir / "vuln_python.py").read_text(encoding="utf-8")
    ast.parse(migrated_py)
    assert 'oqs.Signature("ML-DSA-65")' in migrated_py
    assert 'oqs.KeyEncapsulation("ML-KEM-768")' in migrated_py
    assert "hashlib.sha256" in migrated_py

    migrated_cpp = (work_dir / "vuln_cpp.cpp").read_text(encoding="utf-8")
    assert "OQS_SIG_new(OQS_SIG_alg_ml_dsa_65)" in migrated_cpp
    assert "OQS_KEM_new(OQS_KEM_alg_ml_kem_768)" in migrated_cpp
    assert "EVP_sha256()" in migrated_cpp

    migrated_rs = (work_dir / "vuln_rust.rs").read_text(encoding="utf-8")
    assert "oqs::sig::Algorithm::MlDsa65" in migrated_rs
    assert "oqs::kem::Algorithm::MlKem768" in migrated_rs
    assert "Sha256::new()" in migrated_rs

    remaining_findings = scan_path(work_dir)
    assert remaining_findings == []


def test_skipped_findings_for_unknown_or_missing(tmp_path: Path):
    sample = tmp_path / "sample.py"
    sample.write_text("x = unknown_cipher()\n", encoding="utf-8")

    unknown = CryptoFinding(
        file_path=sample.as_posix(),
        line_number=1,
        language=Language.PYTHON,
        algorithm="BLOWFISH",
        primitive_type=PrimitiveType.PKE,
        quantum_risk=QuantumRisk.MEDIUM,
        symbol="unknown_cipher",
        recommendation="Replace legacy cipher.",
    )
    missing = CryptoFinding(
        file_path=(tmp_path / "missing.py").as_posix(),
        line_number=1,
        language=Language.PYTHON,
        algorithm="MD5",
        primitive_type=PrimitiveType.HASH,
        quantum_risk=QuantumRisk.HIGH,
        symbol="hashlib.md5",
        recommendation="Use SHA-256.",
    )

    plan = plan_migrations([unknown, missing], apply=False)
    assert plan.findings_analyzed == 2
    assert plan.patches == []
    assert set(plan.skipped_findings) == {unknown, missing}


def test_cli_migrate_diff_json_and_missing_path(capsys):
    exit_diff = main(["migrate", str(FIXTURES_DIR / "vuln_cpp.cpp"), "--format", "diff"])
    assert exit_diff == 0
    captured = capsys.readouterr()
    assert "--- a/" in captured.out
    assert "+++ b/" in captured.out
    assert "[warning]" in captured.err
    assert "liboqs" in captured.err

    exit_json = main(["migrate", str(FIXTURES_DIR / "vuln_rust.rs"), "--format", "json"])
    assert exit_json == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["applied"] is False
    assert parsed["patch_count"] == 12
    assert all("warnings" in p and len(p["warnings"]) >= 1 for p in parsed["patches"])

    exit_missing = main(["migrate", str(FIXTURES_DIR / "nonexistent_dir")])
    assert exit_missing == 1


def test_envelope_classification_key_rewrap_eligible(tmp_path: Path, capsys):
    rsa_aesgcm = tmp_path / "envelope_rsa_aesgcm.py"
    rsa_aesgcm.write_text(
        "from cryptography.hazmat.primitives import hashes\n"
        "from cryptography.hazmat.primitives.asymmetric import padding, rsa\n"
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
        "\n"
        "def encrypt_record(data: bytes) -> tuple[bytes, bytes]:\n"
        "    dek = AESGCM.generate_key(bit_length=256)\n"
        "    ciphertext = AESGCM(dek).encrypt(b'0' * 12, data, None)\n"
        "    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "    wrapped_dek = priv.public_key().encrypt(\n"
        "        dek, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)\n"
        "    )\n"
        "    return wrapped_dek, ciphertext\n",
        encoding="utf-8",
    )

    plan = migrate_path(rsa_aesgcm, apply=False)
    assert len(plan.patches) == 1
    patch = plan.patches[0]
    assert patch.classification == MigrationClassification.KEY_REWRAP_ELIGIBLE
    assert patch.target_pqc_algorithm == "ML-KEM-768"
    assert "AESGCM" in patch.symmetric_ciphers
    warnings_text = " ".join(patch.warnings).lower()
    assert "ml-kem-768" in warnings_text
    assert "re-wrap" in warnings_text or "rewrap" in warnings_text
    assert "zero bulk" in warnings_text

    ecdh_chacha = tmp_path / "envelope_ecdh_chacha.py"
    ecdh_chacha.write_text(
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305\n"
        "\n"
        "def wrap_dek(peer_pub, key):\n"
        "    shared = key.exchange(ec.ECDH(), peer_pub)\n"
        "    return ChaCha20Poly1305(shared[:32])\n",
        encoding="utf-8",
    )
    ecdh_plan = migrate_path(ecdh_chacha, apply=False)
    assert len(ecdh_plan.patches) == 1
    ecdh_patch = ecdh_plan.patches[0]
    assert ecdh_patch.classification == MigrationClassification.KEY_REWRAP_ELIGIBLE
    assert ecdh_patch.target_pqc_algorithm == "ML-KEM-768"
    assert "ChaCha20Poly1305" in ecdh_patch.symmetric_ciphers

    assert main(["migrate", str(rsa_aesgcm), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["patches"][0]["classification"] == "KEY_REWRAP_ELIGIBLE"
    assert "AESGCM" in payload["patches"][0]["symmetric_ciphers"]

    assert main(["migrate", str(rsa_aesgcm), "--format", "diff"]) == 0
    diff_captured = capsys.readouterr()
    assert "KEY_REWRAP_ELIGIBLE" in diff_captured.err


def test_envelope_classification_full_reencrypt_required_legacy_ciphers(tmp_path: Path):
    triple_des_rsa = tmp_path / "legacy_3des.py"
    triple_des_rsa.write_text(
        "from Crypto.Cipher import DES3, PKCS1_OAEP\n"
        "from Crypto.PublicKey import RSA\n"
        "\n"
        "def seal_legacy(key_bytes: bytes, iv: bytes, data: bytes) -> bytes:\n"
        "    cipher = DES3.new(key_bytes, DES3.MODE_CBC, iv)\n"
        "    rsa_key = RSA.generate(2048)\n"
        "    return PKCS1_OAEP.new(rsa_key).encrypt(key_bytes) + cipher.encrypt(data)\n",
        encoding="utf-8",
    )
    plan_3des = migrate_path(triple_des_rsa, apply=False)
    assert len(plan_3des.patches) >= 1
    for patch in plan_3des.patches:
        assert patch.classification == MigrationClassification.FULL_REENCRYPT_REQUIRED
        assert "3DES" in patch.symmetric_ciphers
        assert "full payload re-encryption" in " ".join(patch.warnings).lower()

    rc4_dh = tmp_path / "legacy_rc4.py"
    rc4_dh.write_text(
        "from cryptography.hazmat.primitives.asymmetric import dh\n"
        "from cryptography.hazmat.primitives.ciphers.algorithms import ARC4\n"
        "\n"
        "def exchange_and_stream(key: bytes):\n"
        "    params = dh.generate_parameters(generator=2, key_size=2048)\n"
        "    return params, ARC4(key)\n",
        encoding="utf-8",
    )
    plan_rc4 = migrate_path(rc4_dh, apply=False)
    assert len(plan_rc4.patches) == 1
    assert plan_rc4.patches[0].classification == MigrationClassification.FULL_REENCRYPT_REQUIRED
    assert "RC4" in plan_rc4.patches[0].symmetric_ciphers

    mixed_aes128 = tmp_path / "mixed_aes128.cpp"
    mixed_aes128.write_text(
        "#include <openssl/evp.h>\n"
        "#include <openssl/rsa.h>\n"
        "void seal() {\n"
        "    const EVP_CIPHER *a = EVP_aes_256_gcm();\n"
        "    const EVP_CIPHER *b = EVP_aes_128_cbc();\n"
        "    RSA *r = RSA_new();\n"
        "}\n",
        encoding="utf-8",
    )
    plan_mixed = migrate_path(mixed_aes128, apply=False)
    rsa_patches = [p for p in plan_mixed.patches if p.original_primitive == "RSA"]
    assert rsa_patches
    assert all(p.classification == MigrationClassification.FULL_REENCRYPT_REQUIRED for p in rsa_patches)


def test_envelope_classification_full_reencrypt_direct_asymmetric(tmp_path: Path):
    direct_rsa = tmp_path / "direct_rsa.py"
    direct_rsa.write_text(
        "from cryptography.hazmat.primitives import hashes\n"
        "from cryptography.hazmat.primitives.asymmetric import padding, rsa\n"
        "\n"
        "def encrypt_blob(blob: bytes) -> bytes:\n"
        "    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "    return priv.public_key().encrypt(\n"
        "        blob, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)\n"
        "    )\n",
        encoding="utf-8",
    )
    plan = migrate_path(direct_rsa, apply=False)
    assert len(plan.patches) == 1
    patch = plan.patches[0]
    assert patch.classification == MigrationClassification.FULL_REENCRYPT_REQUIRED
    assert patch.target_pqc_algorithm == "ML-KEM-768"
    assert patch.symmetric_ciphers == []
    assert "full payload re-encryption" in " ".join(patch.warnings).lower()


def test_envelope_classification_standard_handshake_and_signature(tmp_path: Path):
    handshake_and_sig = tmp_path / "tls_and_sig.py"
    handshake_and_sig.write_text(
        "from cryptography.hazmat.primitives import hashes\n"
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "\n"
        "def handshake_and_sign(key, peer_pub, msg: bytes):\n"
        "    secret = key.exchange(ec.ECDH(), peer_pub)\n"
        "    sig = key.sign(msg, ec.ECDSA(hashes.SHA256()))\n"
        "    return secret, sig\n",
        encoding="utf-8",
    )
    plan = migrate_path(handshake_and_sig, apply=False)
    by_alg = {p.original_primitive: p for p in plan.patches}
    assert by_alg["ECDH"].classification == MigrationClassification.ASYMMETRIC_KEY_EXCHANGE
    assert by_alg["ECDSA"].classification == MigrationClassification.SIGNATURE_MIGRATION
