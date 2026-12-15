import csv
import io
import json
from pathlib import Path
import threading
import time
from unittest.mock import patch

from pqguard.cli import main
from pqguard.models import ProbeSeverity, ProbeStatus, TLSProbeResult
from pqguard.policy import probe_meets_fail_threshold
from pqguard.prober import probe_targets
from pqguard.sarif import format_probe_results


def _make_probe_result(
    host: str,
    port: int = 443,
    *,
    protocol: str = "tls",
    pqc: bool = True,
    tls_version: str = "TLSv1.3",
    severity: ProbeSeverity = ProbeSeverity.NONE,
    status: ProbeStatus | None = None,
    error: str | None = None,
) -> TLSProbeResult:
    resolved_status = status or (
        ProbeStatus.NEGOTIATED if pqc else ProbeStatus.CLASSICAL_FALLBACK
    )
    return TLSProbeResult(
        host=host,
        port=port,
        tls_version=tls_version,
        negotiated_group="X25519MLKEM768" if pqc else "X25519",
        cipher_suite="TLS_AES_256_GCM_SHA384",
        pqc_hybrid_supported=pqc,
        classical_fallback_detected=(not pqc and resolved_status != ProbeStatus.INCONCLUSIVE),
        severity=severity,
        protocol=protocol,
        status=resolved_status,
        error=error,
    )


def test_probe_targets_runs_concurrently_and_preserves_order():
    active = 0
    peak_active = 0
    lock = threading.Lock()

    def _slow_tls(host: str, port: int = 443, timeout: float = 5.0, *, cert_sig_alg: str = "ML-DSA-44"):
        nonlocal active, peak_active
        with lock:
            active += 1
            peak_active = max(peak_active, active)
        time.sleep(0.05 if host.endswith("1") else 0.01)
        with lock:
            active -= 1
        return _make_probe_result(host, port=port, pqc=True)

    targets = [(f"h{i}.example", 443, "tls") for i in range(1, 7)]
    results = probe_targets(targets, max_workers=6, tls_probe_fn=_slow_tls)

    assert [r.host for r in results] == [f"h{i}.example" for i in range(1, 7)]
    assert peak_active >= 2


def test_probe_fail_threshold_and_export_formats():
    ok_res = _make_probe_result("ok.example", pqc=True, severity=ProbeSeverity.NONE)
    inconclusive_res = _make_probe_result(
        "timeout.example",
        pqc=False,
        severity=ProbeSeverity.MEDIUM,
        status=ProbeStatus.INCONCLUSIVE,
        error="timed out <script>alert(1)</script>",
    )
    fallback_res = _make_probe_result(
        "fallback.example",
        pqc=False,
        severity=ProbeSeverity.HIGH,
        status=ProbeStatus.CLASSICAL_FALLBACK,
    )
    legacy_res = _make_probe_result(
        "legacy.example",
        pqc=False,
        tls_version="TLSv1.2",
        severity=ProbeSeverity.CRITICAL,
        status=ProbeStatus.CLASSICAL_FALLBACK,
    )

    assert probe_meets_fail_threshold([ok_res], "any") is False
    assert probe_meets_fail_threshold([ok_res, inconclusive_res], "any") is True
    assert probe_meets_fail_threshold([ok_res, inconclusive_res], "high") is False
    assert probe_meets_fail_threshold([ok_res, inconclusive_res], "medium") is True
    assert probe_meets_fail_threshold([fallback_res], "critical") is False
    assert probe_meets_fail_threshold([fallback_res], "high") is True
    assert probe_meets_fail_threshold([legacy_res], "critical") is True

    all_results = [ok_res, inconclusive_res, fallback_res]

    json_payload = json.loads(format_probe_results("batch", all_results, "json"))
    assert json_payload["target"] == "batch"
    assert json_payload["count"] == 3
    assert json_payload["summary"]["negotiated"] == 1
    assert json_payload["summary"]["inconclusive"] == 1
    assert json_payload["summary"]["classical_fallback"] == 1
    assert [r["host"] for r in json_payload["results"]] == [
        "ok.example",
        "timeout.example",
        "fallback.example",
    ]

    csv_text = format_probe_results("batch", all_results, "csv")
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert len(rows) == 3
    assert rows[0]["host"] == "ok.example"
    assert rows[2]["severity"] == "high"

    html_text = format_probe_results("batch", all_results, "html")
    assert "<!DOCTYPE html>" in html_text
    assert "ok.example" in html_text
    assert "<script>alert(1)</script>" not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text


def test_cli_probe_multi_targets_targets_file_exports_and_fail_on(tmp_path: Path, capsys):
    targets_file = tmp_path / "targets.txt"
    targets_file.write_text(
        "# Production TLS endpoints\n"
        "pq.example.com:443\n"
        "\n"
        "legacy.example.com:8443\n",
        encoding="utf-8",
    )

    def _mock_tls(host: str, port: int = 443, timeout: float = 5.0, *, cert_sig_alg: str = "ML-DSA-44"):
        if host == "pq.example.com":
            return _make_probe_result(host, port=port, pqc=True, severity=ProbeSeverity.NONE)
        return _make_probe_result(host, port=port, pqc=False, severity=ProbeSeverity.HIGH)

    json_out = tmp_path / "probe.json"
    with patch("pqguard.cli.probe_tls", side_effect=_mock_tls):
        rc_fail = main(
            [
                "probe",
                "--targets-file",
                str(targets_file),
                "--workers",
                "4",
                "--format",
                "json",
                "--fail-on",
                "high",
                "-o",
                str(json_out),
            ]
        )
    assert rc_fail == 2
    capsys.readouterr()
    parsed = json.loads(json_out.read_text(encoding="utf-8"))
    assert [r["host"] for r in parsed["results"]] == ["pq.example.com", "legacy.example.com"]

    csv_out = tmp_path / "probe.csv"
    with patch("pqguard.cli.probe_tls", side_effect=_mock_tls):
        rc_pass = main(
            [
                "probe",
                "pq.example.com:443",
                "pq.example.com:8443",
                "--format",
                "csv",
                "--fail-on",
                "high",
                "-o",
                str(csv_out),
            ]
        )
    assert rc_pass == 0
    capsys.readouterr()
    csv_rows = list(csv.DictReader(io.StringIO(csv_out.read_text(encoding="utf-8"))))
    assert len(csv_rows) == 2
    assert [r["port"] for r in csv_rows] == ["443", "8443"]

    html_out = tmp_path / "probe.html"
    with patch("pqguard.cli.probe_tls", side_effect=_mock_tls):
        rc_html = main(
            [
                "probe",
                "pq.example.com",
                "--format",
                "html",
                "-o",
                str(html_out),
            ]
        )
    assert rc_html == 0
    assert "pq.example.com" in html_out.read_text(encoding="utf-8")
