import json
import struct
from unittest.mock import MagicMock, patch

import pytest

from pqguard.cli import main
from pqguard.models import ProbeSeverity, TLSProbeResult
from pqguard.prober import parse_server_hello_record, parse_target, probe_tls
from pqguard.sarif import SARIF_SCHEMA_URL, build_sarif_report


def _build_mock_server_hello(
    group_id: int,
    cipher_id: int = 0x1302,
    tls_version: int = 0x0304,
    hello_retry: bool = False,
) -> bytes:
    server_random = (
        bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
        if hello_retry
        else b"\x11" * 32
    )
    ext_ver = struct.pack("!HHH", 0x002B, 2, tls_version)
    key_share_payload = (
        struct.pack("!H", group_id)
        if hello_retry
        else struct.pack("!HH", group_id, 4) + b"\xaa\xbb\xcc\xdd"
    )
    ext_ks = struct.pack("!HH", 0x0033, len(key_share_payload)) + key_share_payload
    extensions = ext_ver + ext_ks

    body = (
        struct.pack("!H", 0x0303)
        + server_random
        + struct.pack("!B", 32)
        + (b"\x22" * 32)
        + struct.pack("!HBH", cipher_id, 0, len(extensions))
        + extensions
    )
    handshake = struct.pack("!B", 2) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 22, 0x0303, len(handshake)) + handshake


def test_parse_target_variants():
    assert parse_target("pq.cloudflareresearch.com") == ("pq.cloudflareresearch.com", 443)
    assert parse_target("example.com:8443") == ("example.com", 8443)
    assert parse_target("[::1]:9443") == ("::1", 9443)

    with pytest.raises(ValueError):
        parse_target("")
    with pytest.raises(ValueError):
        parse_target("example.com:99999")
    with pytest.raises(ValueError):
        parse_target("example.com:abc")


def test_probe_tls_native_group_pqc_hybrid():
    mock_ssl_sock = MagicMock()
    mock_ssl_sock.version.return_value = "TLSv1.3"
    mock_ssl_sock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
    mock_ssl_sock.group.return_value = "X25519MLKEM768"
    mock_ssl_sock.__enter__.return_value = mock_ssl_sock

    mock_raw_sock = MagicMock()
    mock_raw_sock.__enter__.return_value = mock_raw_sock

    mock_ctx = MagicMock()
    mock_ctx.wrap_socket.return_value = mock_ssl_sock

    with (
        patch("pqguard.prober.socket.create_connection", return_value=mock_raw_sock),
        patch("pqguard.prober.ssl.create_default_context", return_value=mock_ctx),
    ):
        result = probe_tls("pq.cloudflareresearch.com", 443)

    assert result.host == "pq.cloudflareresearch.com"
    assert result.port == 443
    assert result.tls_version == "TLSv1.3"
    assert result.negotiated_group == "X25519MLKEM768"
    assert result.cipher_suite == "TLS_AES_256_GCM_SHA384"
    assert result.pqc_hybrid_supported is True
    assert result.classical_fallback_detected is False
    assert result.severity == ProbeSeverity.NONE


def test_probe_tls_native_group_kyber_and_classical():
    for group_name, expected_pqc, expected_severity in [
        ("x25519_kyber768", True, ProbeSeverity.NONE),
        ("X25519", False, ProbeSeverity.HIGH),
    ]:
        mock_ssl_sock = MagicMock()
        mock_ssl_sock.version.return_value = "TLSv1.3"
        mock_ssl_sock.cipher.return_value = ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)
        mock_ssl_sock.group.return_value = group_name
        mock_ssl_sock.__enter__.return_value = mock_ssl_sock

        mock_raw_sock = MagicMock()
        mock_raw_sock.__enter__.return_value = mock_raw_sock

        mock_ctx = MagicMock()
        mock_ctx.wrap_socket.return_value = mock_ssl_sock

        with (
            patch("pqguard.prober.socket.create_connection", return_value=mock_raw_sock),
            patch("pqguard.prober.ssl.create_default_context", return_value=mock_ctx),
        ):
            result = probe_tls("test.example", 443)

        assert result.pqc_hybrid_supported is expected_pqc
        assert result.classical_fallback_detected is (not expected_pqc)
        assert result.severity == expected_severity


def test_probe_tls_raw_server_hello_fallback_when_group_unsupported():
    class NoGroupSSLSocket:
        def version(self):
            return "TLSv1.3"

        def cipher(self):
            return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    record_pqc = _build_mock_server_hello(0x11EC)
    record_hrr = _build_mock_server_hello(0x6399, hello_retry=True)
    record_classical = _build_mock_server_hello(0x001D, cipher_id=0x1301)

    assert parse_server_hello_record(record_pqc) == ("TLSv1.3", "X25519MLKEM768", "TLS_AES_256_GCM_SHA384")
    assert parse_server_hello_record(record_hrr) == ("TLSv1.3", "X25519Kyber768Draft00", "TLS_AES_256_GCM_SHA384")
    assert parse_server_hello_record(record_classical) == ("TLSv1.3", "X25519", "TLS_AES_128_GCM_SHA256")

    mock_ctx = MagicMock()
    mock_ctx.wrap_socket.return_value = NoGroupSSLSocket()
    mock_raw_sock = MagicMock()
    mock_raw_sock.__enter__.return_value = mock_raw_sock

    with (
        patch("pqguard.prober.socket.create_connection", return_value=mock_raw_sock),
        patch("pqguard.prober.ssl.create_default_context", return_value=mock_ctx),
        patch("pqguard.prober._probe_tls13_group", return_value=("TLSv1.3", "X25519", "TLS_AES_128_GCM_SHA256")),
    ):
        result = probe_tls("github.com", 443)

    assert result.negotiated_group == "X25519"
    assert result.pqc_hybrid_supported is False
    assert result.classical_fallback_detected is True
    assert result.severity == ProbeSeverity.HIGH


def test_probe_tls_legacy_tls12_critical():
    mock_ssl_sock = MagicMock()
    mock_ssl_sock.version.return_value = "TLSv1.2"
    mock_ssl_sock.cipher.return_value = ("ECDHE-RSA-AES256-GCM-SHA384", "TLSv1.2", 256)
    mock_ssl_sock.group.return_value = None
    mock_ssl_sock.__enter__.return_value = mock_ssl_sock

    mock_raw_sock = MagicMock()
    mock_raw_sock.__enter__.return_value = mock_raw_sock

    mock_ctx = MagicMock()
    mock_ctx.wrap_socket.return_value = mock_ssl_sock

    with (
        patch("pqguard.prober.socket.create_connection", return_value=mock_raw_sock),
        patch("pqguard.prober.ssl.create_default_context", return_value=mock_ctx),
    ):
        result = probe_tls("legacy.example", 443)

    assert result.tls_version == "TLSv1.2"
    assert result.negotiated_group == "ECDHE"
    assert result.pqc_hybrid_supported is False
    assert result.classical_fallback_detected is True
    assert result.severity == ProbeSeverity.CRITICAL


def test_sarif_v210_schema_compliance():
    results = [
        TLSProbeResult(
            host="pq.cloudflareresearch.com",
            port=443,
            tls_version="TLSv1.3",
            negotiated_group="X25519MLKEM768",
            cipher_suite="TLS_AES_256_GCM_SHA384",
            pqc_hybrid_supported=True,
            classical_fallback_detected=False,
            severity=ProbeSeverity.NONE,
        ),
        TLSProbeResult(
            host="github.com",
            port=443,
            tls_version="TLSv1.3",
            negotiated_group="X25519",
            cipher_suite="TLS_AES_128_GCM_SHA256",
            pqc_hybrid_supported=False,
            classical_fallback_detected=True,
            severity=ProbeSeverity.HIGH,
        ),
        TLSProbeResult(
            host="legacy.example",
            port=8443,
            tls_version="TLSv1.2",
            negotiated_group="RSA",
            cipher_suite="AES256-GCM-SHA384",
            pqc_hybrid_supported=False,
            classical_fallback_detected=True,
            severity=ProbeSeverity.CRITICAL,
        ),
    ]
    report = build_sarif_report("batch", results)
    sarif = report.sarif_json

    assert sarif["$schema"] == SARIF_SCHEMA_URL
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "PQGuard"
    rule_ids = {rule["id"] for rule in driver["rules"]}
    for rule in driver["rules"]:
        assert "security-severity" in rule["properties"]

    assert len(run["results"]) == 3
    for item in run["results"]:
        assert item["ruleId"] in rule_ids
        assert item["level"] in {"none", "note", "warning", "error"}
        assert item["kind"] in {"pass", "fail"}
        if item["kind"] == "pass":
            assert item["level"] == "none"
        else:
            assert item["level"] == "error"
        uri = item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert uri.startswith("tls://")


def test_cli_probe_sarif_output(capsys):
    mocked = TLSProbeResult(
        host="github.com",
        port=443,
        tls_version="TLSv1.3",
        negotiated_group="X25519",
        cipher_suite="TLS_AES_128_GCM_SHA256",
        pqc_hybrid_supported=False,
        classical_fallback_detected=True,
        severity=ProbeSeverity.HIGH,
    )
    with patch("pqguard.cli.probe_tls", return_value=mocked):
        exit_code = main(["probe", "github.com:443", "--format", "sarif"])

    assert exit_code == 0
    captured = capsys.readouterr()
    parsed = json.loads(captured.out)
    assert parsed["version"] == "2.1.0"
    assert parsed["runs"][0]["results"][0]["ruleId"] == "PQG-TLS-001"
    assert parsed["runs"][0]["results"][0]["properties"]["classical_fallback_detected"] is True


def test_cli_probe_invalid_target():
    exit_code = main(["probe", "example.com:99999", "--format", "sarif"])
    assert exit_code == 1
