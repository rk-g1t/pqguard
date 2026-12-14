import json
import struct
from unittest.mock import MagicMock, patch

from pqguard.cli import main
from pqguard.models import ProbeSeverity, ProbeStatus, TLSProbeResult
from pqguard.prober import (
    build_tls13_client_hello,
    parse_server_hello_details,
    probe_ssh,
    probe_starttls,
    probe_tls,
)
from pqguard.sarif import build_sarif_report


def _build_ssh_kexinit_packet(kex_algorithms: list[str]) -> bytes:
    cookie = b"\x01" * 16
    kex_bytes = ",".join(kex_algorithms).encode("ascii")
    empty_list = struct.pack("!I", 0)
    payload = (
        b"\x14"
        + cookie
        + struct.pack("!I", len(kex_bytes))
        + kex_bytes
        + (empty_list * 9)
        + b"\x00"
        + struct.pack("!I", 0)
    )
    pad_len = 8 - ((len(payload) + 5) % 8)
    if pad_len < 4:
        pad_len += 8
    packet_len = len(payload) + pad_len + 1
    return struct.pack("!IB", packet_len, pad_len) + payload + (b"\x00" * pad_len)


def _build_mock_server_hello(group_id: int, *, hello_retry: bool = False) -> bytes:
    server_random = (
        bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
        if hello_retry
        else b"\x11" * 32
    )
    ext_ver = struct.pack("!HHH", 0x002B, 2, 0x0304)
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
        + struct.pack("!HBH", 0x1302, 0, len(extensions))
        + extensions
    )
    handshake = struct.pack("!B", 2) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 22, 0x0303, len(handshake)) + handshake


def test_probe_tls_client_hello_mtu_and_hrr_detection():
    long_hello = build_tls13_client_hello("pq.cloudflareresearch.com")
    short_hello = build_tls13_client_hello("a.co")
    assert len(long_hello) > 1440
    assert len(short_hello) <= 1440

    hrr_record = _build_mock_server_hello(0x11EC, hello_retry=True)
    normal_record = _build_mock_server_hello(0x11EC, hello_retry=False)
    assert parse_server_hello_details(hrr_record) == (
        "TLSv1.3",
        "X25519MLKEM768",
        "TLS_AES_256_GCM_SHA384",
        True,
    )
    assert parse_server_hello_details(normal_record) == (
        "TLSv1.3",
        "X25519MLKEM768",
        "TLS_AES_256_GCM_SHA384",
        False,
    )

    class NoGroupSSLSocket:
        def version(self):
            return "TLSv1.3"

        def cipher(self):
            return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    mock_ctx = MagicMock()
    mock_ctx.wrap_socket.return_value = NoGroupSSLSocket()
    mock_raw_sock = MagicMock()
    mock_raw_sock.__enter__.return_value = mock_raw_sock

    with (
        patch("pqguard.prober.socket.create_connection", return_value=mock_raw_sock),
        patch("pqguard.prober.ssl.create_default_context", return_value=mock_ctx),
        patch(
            "pqguard.prober._probe_tls13_group_details",
            return_value=("TLSv1.3", "X25519MLKEM768", "TLS_AES_256_GCM_SHA384", True, len(long_hello)),
        ),
    ):
        result = probe_tls("pq.cloudflareresearch.com", 443)

    assert result.client_hello_bytes == len(long_hello)
    assert result.mtu_exceeded is True
    assert result.hello_retry_requested is True
    assert result.status == ProbeStatus.SUPPORTED
    assert result.pqc_hybrid_supported is True


def test_probe_tls_inconclusive_on_timeout_or_reset():
    with patch("pqguard.prober.socket.create_connection", side_effect=TimeoutError("timed out")):
        result = probe_tls("middlebox.example", 443, timeout=1.0)

    assert result.status == ProbeStatus.INCONCLUSIVE
    assert result.pqc_hybrid_supported is False
    assert result.classical_fallback_detected is False
    assert result.severity == ProbeSeverity.MEDIUM
    assert result.error is not None and "timed out" in result.error

    sarif = build_sarif_report("middlebox.example:443", [result]).sarif_json
    item = sarif["runs"][0]["results"][0]
    assert item["ruleId"] == "PQG-TLS-004"
    assert item["level"] == "warning"
    assert item["properties"]["status"] == "inconclusive"


def test_probe_ssh_pqc_kex_and_classical_fallback():
    pq_kex_pkt = _build_ssh_kexinit_packet(["mlkem768x25519-sha256", "curve25519-sha256"])
    cl_kex_pkt = _build_ssh_kexinit_packet(["curve25519-sha256", "ecdh-sha2-nistp256"])

    for stream_data, expect_pq, expect_status, expect_rule in [
        (b"SSH-2.0-OpenSSH_9.9\r\n" + pq_kex_pkt, True, ProbeStatus.NEGOTIATED, "PQG-SSH-002"),
        (b"SSH-2.0-OpenSSH_8.9\r\n" + cl_kex_pkt, False, ProbeStatus.CLASSICAL_FALLBACK, "PQG-SSH-001"),
    ]:
        buf = bytearray(stream_data)

        class FakeSSHSock:
            def settimeout(self, t):
                pass

            def sendall(self, data):
                pass

            def recv(self, n):
                if not buf:
                    return b""
                out = bytes(buf[:n])
                del buf[:n]
                return out

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        with patch("pqguard.prober.socket.create_connection", return_value=FakeSSHSock()):
            res = probe_ssh("git.example", 22)

        assert res.protocol == "ssh"
        assert res.pqc_hybrid_supported is expect_pq
        assert res.classical_fallback_detected is (not expect_pq)
        assert res.status == expect_status
        sarif = build_sarif_report("git.example:22", [res]).sarif_json
        assert sarif["runs"][0]["results"][0]["ruleId"] == expect_rule


def test_probe_starttls_smtp_and_imap(capsys):
    smtp_lines = [b"220 mail.example ESMTP\r\n", b"250-SIZE 1024\r\n250 STARTTLS\r\n", b"220 Ready to start TLS\r\n"]
    sent_cmds = []

    class FakeSMTPSock:
        def settimeout(self, t):
            pass

        def sendall(self, data):
            sent_cmds.append(data)

        def recv(self, n):
            return smtp_lines.pop(0) if smtp_lines else b""

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    mock_ssl_sock = MagicMock()
    mock_ssl_sock.version.return_value = "TLSv1.3"
    mock_ssl_sock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
    mock_ssl_sock.group.return_value = "X25519MLKEM768"
    mock_ssl_sock.__enter__.return_value = mock_ssl_sock

    mock_ctx = MagicMock()
    mock_ctx.wrap_socket.return_value = mock_ssl_sock

    with (
        patch("pqguard.prober.socket.create_connection", return_value=FakeSMTPSock()),
        patch("pqguard.prober.ssl.create_default_context", return_value=mock_ctx),
    ):
        res = probe_starttls("mail.example", 587, starttls_protocol="smtp")

    assert any(b"STARTTLS" in c for c in sent_cmds)
    assert res.protocol == "starttls"
    assert res.pqc_hybrid_supported is True
    assert res.status == ProbeStatus.NEGOTIATED

    mocked_ssh = TLSProbeResult(
        host="git.example",
        port=22,
        tls_version="SSH-2.0-OpenSSH_9.9",
        negotiated_group="mlkem768x25519-sha256",
        cipher_suite="ssh-kex",
        pqc_hybrid_supported=True,
        classical_fallback_detected=False,
        severity=ProbeSeverity.NONE,
        protocol="ssh",
        status=ProbeStatus.NEGOTIATED,
        supported_groups=("mlkem768x25519-sha256",),
    )
    with patch("pqguard.cli.probe_ssh", return_value=mocked_ssh) as ssh_fn:
        exit_code = main(["probe", "git.example", "--protocol", "ssh", "--format", "sarif"])
    assert exit_code == 0
    ssh_fn.assert_called_once_with("git.example", port=22, timeout=5.0)
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["runs"][0]["results"][0]["properties"]["protocol"] == "ssh"
    assert parsed["runs"][0]["results"][0]["properties"]["status"] == "negotiated"
