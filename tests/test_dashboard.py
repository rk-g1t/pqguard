import json
from pathlib import Path
import re
import threading
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import urlopen

import pytest

from pqguard.cli import main
from pqguard.dashboard import (
    build_dashboard_summary,
    create_dashboard_server,
    render_dashboard_html,
    summary_to_dict,
    write_html_report,
)
from pqguard.models import (
    CBOMReport,
    CryptoFinding,
    DashboardSummary,
    Language,
    MigrationPlan,
    PrimitiveType,
    ProbeSeverity,
    QuantumRisk,
    SARIFReport,
    TLSProbeResult,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def _mock_probe_results(host: str, port: int = 443, timeout: float = 5.0) -> TLSProbeResult:
    if "cloudflare" in host:
        return TLSProbeResult(
            host=host,
            port=port,
            tls_version="TLSv1.3",
            negotiated_group="X25519MLKEM768",
            cipher_suite="TLS_AES_256_GCM_SHA384",
            pqc_hybrid_supported=True,
            classical_fallback_detected=False,
            severity=ProbeSeverity.NONE,
        )
    return TLSProbeResult(
        host=host,
        port=port,
        tls_version="TLSv1.3",
        negotiated_group="X25519",
        cipher_suite="TLS_AES_128_GCM_SHA256",
        pqc_hybrid_supported=False,
        classical_fallback_detected=True,
        severity=ProbeSeverity.HIGH,
    )


def test_build_dashboard_summary_aggregates_all_modules():
    with patch("pqguard.dashboard.probe_tls", side_effect=_mock_probe_results):
        summary = build_dashboard_summary(
            FIXTURES_DIR,
            hosts=["pq.cloudflareresearch.com", "github.com:443"],
        )

    assert isinstance(summary, DashboardSummary)
    assert summary.probed_hosts == ["pq.cloudflareresearch.com:443", "github.com:443"]
    assert summary.quantum_risk_score == 100.0
    assert summary.total_findings == 30
    assert summary.high_risk_count == 30
    assert summary.tls_hybrid_count == 1
    assert summary.patchable_count == 30
    assert summary.cbom_report is not None
    assert summary.cbom_report.bom_json["specVersion"] == "1.6"
    assert summary.sarif_report is not None
    assert summary.sarif_report.sarif_json["version"] == "2.1.0"
    assert len(summary.sarif_report.results) == 2
    assert summary.migration_plan is not None
    assert len(summary.migration_plan.patches) == 30

    serialized = summary_to_dict(summary)
    assert serialized["quantum_risk_score"] == 100.0
    assert len(serialized["findings"]) == 30
    assert len(serialized["tls_results"]) == 2
    assert serialized["migration"]["patch_count"] == 30


def test_standalone_html_report_self_contained_and_safe(tmp_path: Path):
    summary = build_dashboard_summary(FIXTURES_DIR)
    out_file = tmp_path / "pqguard-report.html"
    written = write_html_report(summary, out_file)

    assert written == out_file
    html = out_file.read_text(encoding="utf-8")

    assert "PQGuard Readiness Dashboard" in html
    assert not re.search(r'<(?:script|link|img)\b[^>]+\b(?:src|href)=["\']https?://', html, re.I)

    match = re.search(
        r'<script id="pqguard-data" type="application/json">(.*?)</script>',
        html,
        re.DOTALL,
    )
    assert match is not None
    embedded = json.loads(match.group(1))
    assert embedded["live_mode"] is False
    assert embedded["total_findings"] == 30
    assert embedded["patchable_count"] == 30
    assert embedded["cbom"]["bomFormat"] == "CycloneDX"
    assert len(embedded["migration"]["patches"]) == 30

    tricky = DashboardSummary(
        target_path="sample.py",
        probed_hosts=[],
        quantum_risk_score=10.0,
        total_findings=1,
        high_risk_count=1,
        tls_hybrid_count=0,
        patchable_count=0,
        cbom_report=CBOMReport(
            target_path="sample.py",
            findings=[
                CryptoFinding(
                    file_path="sample.py",
                    line_number=1,
                    language=Language.PYTHON,
                    algorithm="RSA",
                    primitive_type=PrimitiveType.PKE,
                    quantum_risk=QuantumRisk.CRITICAL,
                    symbol="</script><script>alert(1)</script>",
                    recommendation="Use ML-KEM.",
                )
            ],
            quantum_risk_score=10.0,
            bom_json={},
        ),
        sarif_report=SARIFReport(target="none", results=[], sarif_json={}),
        migration_plan=MigrationPlan(findings_analyzed=1, patches=[], skipped_findings=[]),
    )
    safe_html = render_dashboard_html(tricky, live_mode=False)
    assert "</script><script>alert(1)</script>" not in safe_html
    assert "<\\/script>" in safe_html


def test_http_routes_root_api_summary_and_404():
    with patch("pqguard.dashboard.probe_tls", side_effect=_mock_probe_results):
        initial = build_dashboard_summary(FIXTURES_DIR, hosts=["pq.cloudflareresearch.com"])

    refresh_calls = 0

    def _refresh() -> DashboardSummary:
        nonlocal refresh_calls
        refresh_calls += 1
        with patch("pqguard.dashboard.probe_tls", side_effect=_mock_probe_results):
            return build_dashboard_summary(
                FIXTURES_DIR, hosts=["pq.cloudflareresearch.com", "github.com"]
            )

    server = create_dashboard_server(
        initial,
        host="127.0.0.1",
        port=0,
        refresh_callback=_refresh,
        quiet=True,
    )
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        with urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
            assert resp.status == 200
            assert "text/html" in resp.headers["Content-Type"]
            body = resp.read().decode("utf-8")
            assert "PQGuard Readiness Dashboard" in body
            assert '"live_mode": true' in body

        with urlopen(f"http://127.0.0.1:{port}/api/summary", timeout=5) as resp:
            assert resp.status == 200
            assert "application/json" in resp.headers["Content-Type"]
            payload = json.loads(resp.read().decode("utf-8"))
            assert payload["total_findings"] == 30
            assert payload["probed_hosts"] == ["pq.cloudflareresearch.com:443"]
            assert payload["tls_hybrid_count"] == 1

        with urlopen(f"http://127.0.0.1:{port}/api/summary?refresh=1", timeout=5) as resp:
            assert resp.status == 200
            refreshed = json.loads(resp.read().decode("utf-8"))
            assert refresh_calls == 1
            assert refreshed["probed_hosts"] == [
                "pq.cloudflareresearch.com:443",
                "github.com:443",
            ]

        with urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as resp:
            assert resp.status == 200
            assert json.loads(resp.read().decode("utf-8")) == {"status": "ok"}

        with pytest.raises(HTTPError) as exc_info:
            urlopen(f"http://127.0.0.1:{port}/missing", timeout=5)
        assert exc_info.value.code == 404
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_cli_report_and_dashboard_commands(tmp_path: Path, capsys):
    report_path = tmp_path / "pqguard-report.html"
    with patch("pqguard.dashboard.probe_tls", side_effect=_mock_probe_results):
        exit_report = main(
            [
                "report",
                str(FIXTURES_DIR),
                "--host",
                "pq.cloudflareresearch.com",
                "--output",
                str(report_path),
            ]
        )

    assert exit_report == 0
    assert report_path.is_file()
    out_text = capsys.readouterr().out
    assert "Wrote PQGuard report" in out_text
    assert "X25519MLKEM768" in report_path.read_text(encoding="utf-8")

    with (
        patch("pqguard.dashboard.probe_tls", side_effect=_mock_probe_results),
        patch("pqguard.cli.serve_dashboard") as mock_serve,
    ):
        exit_dash = main(
            [
                "dashboard",
                str(FIXTURES_DIR),
                "--host",
                "github.com:443",
                "--port",
                "8501",
            ]
        )

    assert exit_dash == 0
    mock_serve.assert_called_once()
    served_summary = mock_serve.call_args.args[0]
    assert served_summary.probed_hosts == ["github.com:443"]
    assert mock_serve.call_args.kwargs["port"] == 8501

    assert main(["report", str(FIXTURES_DIR / "does_not_exist")]) == 1
    assert main(["dashboard", str(FIXTURES_DIR), "--port", "70000"]) == 1
