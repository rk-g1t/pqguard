import json
import sys
from pathlib import Path

from pqguard.cli import main
from pqguard.migrator import migrate_path, plan_to_dict, redact_secret_material
from pqguard.models import MigrationClassification


def test_crypto_agile_mode_abstains_on_ambiguous_calls_and_emits_wrappers(tmp_path: Path):
    py_file = tmp_path / "ambiguous_and_clear.py"
    py_file.write_text(
        "import hashlib\n"
        "from cryptography.hazmat.primitives.asymmetric import ec, rsa, dh\n"
        "ambig_ec = ec.generate_private_key(ec.SECP256R1())\n"
        "ambig_rsa = rsa.generate_private_key(65537, 2048)\n"
        "kex = dh.generate_parameters(generator=2, key_size=2048)\n"
        "digest = hashlib.sha1(b'hello').hexdigest()\n",
        encoding="utf-8",
    )

    plan = migrate_path(py_file, apply=False, mode="crypto-agile")
    serialized = plan_to_dict(plan)

    abstained_algs = {item.algorithm for item in plan.abstained_findings}
    assert abstained_algs == {"ECC", "RSA"}
    assert serialized["abstained_count"] == 2
    assert all(
        entry["classification"] == MigrationClassification.UNKNOWN.value
        for entry in serialized["abstained_findings"]
    )

    by_orig = {p.original_primitive: p for p in plan.patches}
    assert "DH" in by_orig
    assert "SHA-1" in by_orig
    dh_patch = by_orig["DH"]
    assert "openssl35" in dh_patch.unified_diff
    assert "liboqs" in dh_patch.unified_diff
    joined_warnings = " ".join(dh_patch.warnings)
    assert "OpenSSL 3.5+" in joined_warnings
    assert "no_cache" in joined_warnings
    assert "liboqs" in joined_warnings


def test_crypto_agile_c_cpp_uses_openssl35_evp_first(tmp_path: Path):
    c_file = tmp_path / "kex.c"
    c_file.write_text(
        "#include <openssl/dh.h>\n"
        "void setup(void) {\n"
        "    DH *d = DH_new();\n"
        "}\n",
        encoding="utf-8",
    )

    plan = migrate_path(c_file, apply=False, mode="crypto-agile")
    assert len(plan.patches) >= 1
    diffs = "\n".join(p.unified_diff for p in plan.patches)
    assert "EVP_PKEY_CTX_new_from_name" in diffs
    assert "ML-KEM-768" in diffs


def test_post_apply_verification_loop_passes_and_rolls_back_on_test_failure(tmp_path: Path, capsys):
    ok_file = tmp_path / "clean_hash.py"
    ok_file.write_text(
        "import hashlib\n"
        "def h(x: bytes) -> str:\n"
        "    return hashlib.sha1(x).hexdigest()\n",
        encoding="utf-8",
    )

    rc_pass = main(
        [
            "migrate",
            str(ok_file),
            "--apply",
            "--verify",
            "--format",
            "json",
        ]
    )
    assert rc_pass == 0
    ok_payload = json.loads(capsys.readouterr().out)
    assert ok_payload["applied"] is True
    assert ok_payload["verification"]["passed"] is True
    assert ok_payload["verification"]["syntax_ok"] is True
    assert ok_payload["verification"]["rescan_remaining"] == 0
    assert ok_payload["verification"]["rolled_back"] is False

    fail_dir = tmp_path / "rollback_proj"
    fail_dir.mkdir()
    target = fail_dir / "app.py"
    original_src = (
        "import hashlib\n"
        "def digest(x: bytes) -> str:\n"
        "    return hashlib.md5(x).hexdigest()\n"
    )
    target.write_text(original_src, encoding="utf-8")

    rc_fail = main(
        [
            "migrate",
            str(target),
            "--apply",
            "--verify",
            "--test-cmd",
            f"{sys.executable} -c 'raise SystemExit(1)'",
            "--format",
            "json",
        ]
    )
    assert rc_fail != 0
    fail_payload = json.loads(capsys.readouterr().out)
    assert fail_payload["verification"]["passed"] is False
    assert fail_payload["verification"]["rolled_back"] is True
    assert target.read_text(encoding="utf-8") == original_src


def test_secret_redaction_strips_private_key_blocks():
    leaked = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA1234567890secretmaterial\n"
        "-----END RSA PRIVATE KEY-----\n"
        "other text\n"
    )
    cleaned = redact_secret_material(leaked)
    assert "MIIEowIBAAKCAQEA1234567890secretmaterial" not in cleaned
    assert "[REDACTED PRIVATE KEY]" in cleaned
    assert "other text" in cleaned
