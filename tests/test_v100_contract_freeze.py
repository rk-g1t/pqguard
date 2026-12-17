import argparse
import json
from pathlib import Path
import threading
import urllib.error
import urllib.request

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
import pytest

from pqguard import __version__
from pqguard.cbom import build_cbom_report
from pqguard.cli import _build_parser, main
from pqguard.dashboard import build_dashboard_summary, create_dashboard_server
from pqguard.models import ProbeSeverity, ProbeStatus, TLSProbeResult
from pqguard.sarif import SARIF_SCHEMA_URL, build_sarif_report, build_scan_sarif_report
from pqguard.scanner import scan_path


def _subcommand_parsers(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return dict(action.choices)
    raise AssertionError("Root parser missing subparsers")


def _option_strings(parser: argparse.ArgumentParser) -> set[str]:
    opts: set[str] = set()
    for action in parser._actions:
        opts.update(action.option_strings)
    return opts


@pytest.mark.parametrize("flag", ["--version", "-V"])
def test_cli_version_flag_outputs_package_version(capsys, flag: str):
    with pytest.raises(SystemExit) as exc_info:
        main([flag])
    assert exc_info.value.code == 0
    out = capsys.readouterr().out.strip()
    assert out == f"pqguard {__version__}"


def test_cli_subcommands_and_frozen_flags():
    parser = _build_parser()
    assert {"--version", "-V"} <= _option_strings(parser)

    subcommands = _subcommand_parsers(parser)
    expected_commands = {
        "scan",
        "probe",
        "migrate",
        "dashboard",
        "report",
        "explain",
        "fleet",
        "pr-comment",
        "audit",
    }
    assert set(subcommands) == expected_commands

    expected_flags = {
        "scan": {
            "--format",
            "--cdx-version",
            "-o",
            "--output",
            "--ignore-file",
            "--no-ignore",
            "--baseline",
            "--fail-on",
            "--exposure",
            "--data-lifetime-years",
        },
        "probe": {
            "--targets-file",
            "--pcap",
            "--nmap",
            "--protocol",
            "--starttls-mode",
            "--format",
            "--fail-on",
            "--workers",
            "--timeout",
            "--cert-sig-alg",
            "--check-mtc",
            "--insecure",
            "--ca-bundle",
            "-o",
            "--output",
        },
        "migrate": {"--apply", "--format", "--mode", "--verify", "--test-cmd", "-o", "--output"},
        "dashboard": {"--host", "--port", "--bind", "--timeout", "--service", "--owner", "--history-file"},
        "report": {"--host", "--timeout", "--service", "--owner", "-o", "--output"},
        "explain": set(),
        "fleet": {"--manifest", "--format", "--fail-on-score", "-o", "--output"},
        "pr-comment": {"--baseline", "--fail-on", "--format", "--pr", "--repo", "--dry-run", "-o", "--output"},
        "audit": {"--inventory", "--probe-report", "--host", "--format", "--fail-on", "-o", "--output"},
    }
    for cmd, required_opts in expected_flags.items():
        actual_opts = _option_strings(subcommands[cmd])
        assert required_opts <= actual_opts, f"Missing frozen flags on `{cmd}`: {required_opts - actual_opts}"


@pytest.mark.parametrize(
    ("cdx_version", "schema_enum"),
    [("1.6", SchemaVersion.V1_6), ("1.7", SchemaVersion.V1_7)],
)
def test_frozen_cyclonedx_cbom_contract(cdx_version: str, schema_enum: SchemaVersion):
    fixtures = Path("tests/fixtures")
    findings = scan_path(fixtures, include_pqc=True)
    report = build_cbom_report(
        fixtures.as_posix(),
        findings,
        exposure="public",
        data_lifetime_years=10,
        schema_version=cdx_version,
    )
    bom = report.bom_json
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == cdx_version
    assert JsonStrictValidator(schema_enum).validate_str(json.dumps(bom)) is None

    meta_props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    assert {
        "pqguard:target_path",
        "pqguard:quantum_risk_score",
        "pqguard:finding_count",
        "pqguard:exposure",
        "pqguard:data_lifetime_years",
    } <= set(meta_props)
    assert bom["components"], "Expected CBOM components for fixture scan"
    first_comp = bom["components"][0]
    assert "cryptoProperties" in first_comp
    assert "nistQuantumSecurityLevel" in first_comp["cryptoProperties"]["algorithmProperties"]


def test_frozen_sarif_v210_contracts():
    fixtures = Path("tests/fixtures")
    findings = scan_path(fixtures)
    scan_sarif = build_scan_sarif_report(fixtures.as_posix(), findings)
    assert scan_sarif["$schema"] == SARIF_SCHEMA_URL
    assert scan_sarif["version"] == "2.1.0"
    scan_run = scan_sarif["runs"][0]
    assert scan_run["tool"]["driver"]["name"] == "PQGuard"
    assert scan_run["tool"]["driver"]["version"] == __version__
    assert {
        "target_path",
        "quantum_risk_score",
        "finding_count",
        "exposure",
        "data_lifetime_years",
    } <= set(scan_run["properties"])
    assert all(r["ruleId"].startswith("PQG-SCAN-") for r in scan_run["results"])

    probe_results = [
        TLSProbeResult(
            host="fallback.example.com",
            port=443,
            tls_version="TLSv1.3",
            negotiated_group="X25519",
            cipher_suite="TLS_AES_256_GCM_SHA384",
            pqc_hybrid_supported=False,
            classical_fallback_detected=True,
            severity=ProbeSeverity.HIGH,
            status=ProbeStatus.CLASSICAL_FALLBACK,
            cert_chain_bloat_risk=True,
            classical_cert_chain_bytes=3200,
            estimated_pqc_cert_chain_bytes=12400,
        ),
        TLSProbeResult(
            host="ssh.example.com",
            port=22,
            protocol="ssh",
            tls_version="SSH-2.0",
            negotiated_group="mlkem768x25519-sha256",
            cipher_suite="mlkem768x25519-sha256",
            pqc_hybrid_supported=True,
            classical_fallback_detected=False,
            severity=ProbeSeverity.NONE,
            status=ProbeStatus.NEGOTIATED,
        ),
    ]
    probe_sarif = build_sarif_report("fallback.example.com, ssh.example.com", probe_results).sarif_json
    assert probe_sarif["$schema"] == SARIF_SCHEMA_URL
    assert probe_sarif["version"] == "2.1.0"
    driver_rules = {r["id"] for r in probe_sarif["runs"][0]["tool"]["driver"]["rules"]}
    assert {
        "PQG-TLS-001",
        "PQG-TLS-002",
        "PQG-TLS-003",
        "PQG-TLS-004",
        "PQG-TLS-005",
        "PQG-TLS-006",
        "PQG-SSH-001",
        "PQG-SSH-002",
    } <= driver_rules
    emitted_ids = {r["ruleId"] for r in probe_sarif["runs"][0]["results"]}
    assert {"PQG-TLS-001", "PQG-TLS-005", "PQG-SSH-002"} <= emitted_ids


def test_frozen_dashboard_rest_api_routes(tmp_path: Path):
    summary = build_dashboard_summary("tests/fixtures", hosts=[])
    history_file = tmp_path / "history.json"
    server = create_dashboard_server(
        summary,
        host="127.0.0.1",
        port=0,
        history_file=history_file,
        quiet=True,
    )
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        for route in ("/", "/health", "/api/summary", "/api/history", "/api/burndown", "/api/owners"):
            with urllib.request.urlopen(f"{base}{route}") as resp:
                assert resp.status == 200
                body = resp.read().decode("utf-8")
                if route == "/":
                    assert "PQGuard" in body
                elif route == "/health":
                    assert json.loads(body) == {"status": "ok"}
                else:
                    assert isinstance(json.loads(body), dict)

        for post_route, expected_status in (("/api/owners", 200), ("/api/scans", 201)):
            req = urllib.request.Request(
                f"{base}{post_route}",
                data=json.dumps({"service": "auth-api", "owner": "sec-team"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req) as resp:
                assert resp.status == expected_status

        with pytest.raises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(f"{base}/api/nonexistent")
        assert err.value.code == 404
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
