import json
from pathlib import Path
from unittest.mock import patch

from pqguard.cbom import build_cbom_report
from pqguard.cli import main
from pqguard.fleet import aggregate_fleet, build_pr_bot_payload, render_pr_comment
from pqguard.models import ProbeSeverity, ProbeStatus, TLSProbeResult
from pqguard.sarif import build_sarif_report, build_scan_sarif_report
from pqguard.scanner import scan_path


def test_aggregate_fleet_from_cbom_sarif_and_manifest(tmp_path: Path, capsys):
    svc_a = tmp_path / "svc-auth"
    svc_a.mkdir()
    (svc_a / "auth.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "rsa.generate_private_key(65537, 2048)\n",
        encoding="utf-8",
    )
    cbom_a = build_cbom_report(svc_a.as_posix(), scan_path(svc_a))
    cbom_a_path = tmp_path / "auth.cbom.json"
    cbom_a_path.write_text(json.dumps(cbom_a.bom_json), encoding="utf-8")

    svc_b = tmp_path / "svc-edge"
    svc_b.mkdir()
    (svc_b / "hash.py").write_text(
        "import hashlib\nhashlib.sha1(b'x')\n",
        encoding="utf-8",
    )
    scan_sarif_b = build_scan_sarif_report(svc_b.as_posix(), scan_path(svc_b))
    sarif_b_path = tmp_path / "edge.scan.sarif"
    sarif_b_path.write_text(json.dumps(scan_sarif_b), encoding="utf-8")

    probe_sarif = build_sarif_report(
        "fleet-edge",
        [
            TLSProbeResult(
                host="pq.example.com",
                port=443,
                tls_version="TLSv1.3",
                negotiated_group="X25519MLKEM768",
                cipher_suite="TLS_AES_256_GCM_SHA384",
                pqc_hybrid_supported=True,
                classical_fallback_detected=False,
                severity=ProbeSeverity.NONE,
                status=ProbeStatus.NEGOTIATED,
            ),
            TLSProbeResult(
                host="legacy.example.com",
                port=443,
                tls_version="TLSv1.3",
                negotiated_group="X25519",
                cipher_suite="TLS_AES_128_GCM_SHA256",
                pqc_hybrid_supported=False,
                classical_fallback_detected=True,
                severity=ProbeSeverity.HIGH,
                status=ProbeStatus.CLASSICAL_FALLBACK,
                cert_chain_bloat_risk=True,
                estimated_pqc_cert_chain_bytes=12696,
            ),
        ],
    )
    probe_path = tmp_path / "edge.probe.sarif"
    probe_path.write_text(json.dumps(probe_sarif.sarif_json), encoding="utf-8")

    manifest_path = tmp_path / "fleet.json"
    manifest_path.write_text(
        json.dumps(
            {
                "repos": [
                    {
                        "name": "svc-auth",
                        "owner": "identity-team",
                        "service": "auth",
                        "cbom": str(cbom_a_path),
                    },
                    {
                        "name": "svc-edge",
                        "owner": "platform-team",
                        "service": "edge",
                        "sarif": str(sarif_b_path),
                        "probe_sarif": str(probe_path),
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    fleet = aggregate_fleet(manifest_path=manifest_path)
    assert fleet.total_repos == 2
    assert fleet.total_findings == 2
    assert fleet.total_probe_endpoints == 2
    assert fleet.pqc_ready_endpoints == 1
    assert fleet.classical_fallback_endpoints == 1
    assert fleet.algorithms_by_count["RSA"] == 1
    assert fleet.algorithms_by_count["SHA-1"] == 1
    assert set(fleet.owners.keys()) == {"identity-team", "platform-team"}
    assert fleet.average_risk_score > 0

    out_json = tmp_path / "fleet-report.json"
    rc = main(["fleet", "--manifest", str(manifest_path), "--format", "json", "-o", str(out_json)])
    assert rc == 0
    capsys.readouterr()
    loaded = json.loads(out_json.read_text(encoding="utf-8"))
    assert loaded["total_repos"] == 2
    assert loaded["total_findings"] == 2

    rc_fail = main(["fleet", "--manifest", str(manifest_path), "--fail-on-score", "5.0"])
    assert rc_fail == 2
    capsys.readouterr()


def test_pr_bot_comment_delta_and_cli_pr_comment(tmp_path: Path, capsys):
    repo = tmp_path / "app"
    repo.mkdir()
    target_py = repo / "service.py"
    target_py.write_text(
        "import hashlib\nhashlib.sha1(b'old')\n",
        encoding="utf-8",
    )
    baseline_cbom = build_cbom_report(repo.as_posix(), scan_path(repo))
    baseline_path = tmp_path / "baseline.cbom.json"
    baseline_path.write_text(json.dumps(baseline_cbom.bom_json), encoding="utf-8")

    target_py.write_text(
        "import hashlib\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "hashlib.sha1(b'old')\n"
        "rsa.generate_private_key(65537, 2048)\n",
        encoding="utf-8",
    )
    findings = scan_path(repo)

    payload = build_pr_bot_payload(
        repo.as_posix(),
        findings,
        baseline_file=baseline_path,
        fail_on="critical",
    )
    assert payload["gate_passed"] is False
    assert payload["total_findings"] == 2
    assert payload["new_findings"] == 1
    assert payload["new_algorithms"] == ["RSA"]

    md = render_pr_comment(payload)
    assert "<!-- pqguard-pr-bot -->" in md
    assert "BLOCKED" in md
    assert "RSA" in md
    assert "ML-KEM" in md

    out_md = tmp_path / "pr-comment.md"
    rc = main(
        [
            "pr-comment",
            str(repo),
            "--baseline",
            str(baseline_path),
            "--fail-on",
            "critical",
            "--dry-run",
            "-o",
            str(out_md),
        ]
    )
    assert rc == 2
    capsys.readouterr()
    assert "<!-- pqguard-pr-bot -->" in out_md.read_text(encoding="utf-8")

    with patch("pqguard.fleet.subprocess.run") as mock_run:
        mock_run.return_value.returncode = 0
        rc_post = main(
            [
                "pr-comment",
                str(repo),
                "--baseline",
                str(baseline_path),
                "--pr",
                "42",
            ]
        )
    assert rc_post == 0
    capsys.readouterr()
    assert mock_run.called
    cmd_args = mock_run.call_args[0][0]
    assert "gh" in cmd_args and "pr" in cmd_args and "comment" in cmd_args and "42" in cmd_args
