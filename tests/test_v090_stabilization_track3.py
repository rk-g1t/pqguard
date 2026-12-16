import importlib.util
import json
from pathlib import Path

from pqguard.fleet import aggregate_fleet
from pqguard.kms_audit import detect_iac_tls_drift
from pqguard.migrator import migrate_path
from pqguard.models import ProbeSeverity, ProbeStatus, TLSProbeResult
from pqguard.sarif import build_sarif_report

ROOT = Path(__file__).resolve().parent.parent


def test_crypto_agile_apply_inserts_import_and_ships_runtime_module(tmp_path: Path):
    py_file = tmp_path / "kex_mod.py"
    py_file.write_text(
        "from cryptography.hazmat.primitives.asymmetric import dh\n"
        "def make_params():\n"
        "    return dh.generate_parameters(generator=2, key_size=2048)\n",
        encoding="utf-8",
    )

    plan = migrate_path(py_file, apply=True, mode="crypto-agile", verify=True)
    assert plan.verification is not None
    assert plan.verification.passed is True

    updated_src = py_file.read_text(encoding="utf-8")
    assert "from pqguard import crypto_agile as pqguard_crypto" in updated_src

    spec = importlib.util.spec_from_file_location("kex_mod_verified", py_file)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert hasattr(mod.pqguard_crypto, "create_kem")
    assert hasattr(mod.pqguard_crypto, "create_sig")


def test_fleet_does_not_double_count_mtc_sarif_results(tmp_path: Path):
    probe_sarif = build_sarif_report(
        "mtc.example.com:443",
        [
            TLSProbeResult(
                host="mtc.example.com",
                port=443,
                tls_version="TLSv1.3",
                negotiated_group="X25519MLKEM768",
                cipher_suite="TLS_AES_256_GCM_SHA384",
                pqc_hybrid_supported=True,
                classical_fallback_detected=False,
                severity=ProbeSeverity.NONE,
                status=ProbeStatus.NEGOTIATED,
                mtc_supported=True,
                mtc_mode="landmark_relative",
                trust_anchor_ids=("ta:2b0601",),
            )
        ],
    )
    sarif_path = tmp_path / "mtc.probe.sarif"
    sarif_path.write_text(json.dumps(probe_sarif.sarif_json), encoding="utf-8")

    fleet = aggregate_fleet([sarif_path])
    assert fleet.total_probe_endpoints == 1
    assert fleet.pqc_ready_endpoints == 1
    assert fleet.classical_fallback_endpoints == 0


def test_kms_audit_reports_legacy_iac_even_when_probe_observations_supplied(tmp_path: Path):
    repo = tmp_path / "infra"
    repo.mkdir()
    (repo / "nginx.conf").write_text(
        "server {\n"
        "  server_name legacy.example.com;\n"
        "  ssl_protocols TLSv1.2 TLSv1.3;\n"
        "}\n",
        encoding="utf-8",
    )
    probe_sarif = build_sarif_report(
        "other.example.com:443",
        [
            TLSProbeResult(
                host="other.example.com",
                port=443,
                tls_version="TLSv1.3",
                negotiated_group="X25519MLKEM768",
                cipher_suite="TLS_AES_256_GCM_SHA384",
                pqc_hybrid_supported=True,
                classical_fallback_detected=False,
                severity=ProbeSeverity.NONE,
                status=ProbeStatus.NEGOTIATED,
            )
        ],
    )
    probe_path = tmp_path / "probe.sarif"
    probe_path.write_text(json.dumps(probe_sarif.sarif_json), encoding="utf-8")

    drift = detect_iac_tls_drift(repo, probe_report_path=probe_path)
    assert len(drift) >= 1
    assert any(d.drifted and "legacy" in d.actual_policy.lower() for d in drift)


def test_action_yml_and_architecture_docs_cover_v090_surface():
    action_text = (ROOT / "action.yml").read_text(encoding="utf-8")
    for token in ("fleet", "pr-comment", "audit", "cdx-version", "baseline", "check-mtc", "workers"):
        assert token in action_text

    arch_text = (ROOT / "docs" / "architecture.md").read_text(encoding="utf-8")
    for module_name in ("fleet.py", "kms_audit.py", "crypto_agile.py"):
        assert module_name in arch_text
