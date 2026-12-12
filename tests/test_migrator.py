import ast
import json
import shutil
from pathlib import Path

from pqguard.cli import main
from pqguard.migrator import migrate_path, plan_migrations
from pqguard.models import (
    CryptoFinding,
    Language,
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
