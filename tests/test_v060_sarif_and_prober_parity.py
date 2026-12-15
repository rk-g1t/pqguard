import json
import struct
from pathlib import Path
from unittest.mock import MagicMock, patch

from pqguard.cli import main
from pqguard.models import ExposureLevel, ProbeSeverity, ProbeStatus
from pqguard.prober import probe_pcap, probe_starttls, probe_tls
from pqguard.sarif import SARIF_SCHEMA_URL, build_scan_sarif_report
from pqguard.scanner import scan_path


def _wrap_ipv4_tcp_ethernet(
    src_ip: tuple[int, int, int, int],
    dst_ip: tuple[int, int, int, int],
    src_port: int,
    dst_port: int,
    payload: bytes,
) -> bytes:
    tcp_header = struct.pack(
        "!HHIIHHHH",
        src_port,
        dst_port,
        1,
        1,
        (5 << 12) | 0x018,
        65535,
        0,
        0,
    )
    total_len = 20 + len(tcp_header) + len(payload)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        6,
        0,
        bytes(src_ip),
        bytes(dst_ip),
    )
    eth_header = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!H", 0x0800)
    return eth_header + ip_header + tcp_header + payload


def _write_pcap(path: Path, frames: list[bytes]) -> None:
    global_header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    chunks = [global_header]
    for frame in frames:
        chunks.append(struct.pack("<IIII", 1700000000, 0, len(frame), len(frame)))
        chunks.append(frame)
    path.write_bytes(b"".join(chunks))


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


def _build_tls_server_hello_record(group_id: int, cipher_id: int = 0x1302) -> bytes:
    extensions = struct.pack("!HHH", 0x002B, 2, 0x0304) + struct.pack(
        "!HHHH", 0x0033, 4, group_id, 0
    )
    body = (
        struct.pack("!H", 0x0303)
        + (b"\x11" * 32)
        + struct.pack("!B", 0)
        + struct.pack("!HB", cipher_id, 0)
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = struct.pack("!B", 2) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 22, 0x0303, len(handshake)) + handshake


def test_build_scan_sarif_report_and_cli_scan_sarif(tmp_path: Path, capsys):
    src_dir = tmp_path / "repo"
    src_dir.mkdir()
    app_py = src_dir / "auth.py"
    app_py.write_text(
        "import hashlib\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa, ec\n"
        "key = rsa.generate_private_key(65537, 2048)\n"
        "sig = ec.ECDSA(None)\n"
        "digest = hashlib.sha1(b'test')\n",
        encoding="utf-8",
    )

    findings = scan_path(src_dir)
    sarif_report = build_scan_sarif_report(
        src_dir.as_posix(),
        findings,
        exposure=ExposureLevel.INTERNAL,
        data_lifetime_years=15,
    )
    assert sarif_report["$schema"] == SARIF_SCHEMA_URL
    assert sarif_report["version"] == "2.1.0"
    run = sarif_report["runs"][0]
    assert run["tool"]["driver"]["name"] == "PQGuard"
    driver_rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert len(run["results"]) == len(findings)
    assert run["properties"]["exposure"] == "internal"
    assert run["properties"]["data_lifetime_years"] == 15
    assert run["properties"]["quantum_risk_score"] > 0

    for item in run["results"]:
        assert item["ruleId"] in driver_rule_ids
        assert item["ruleId"].startswith("PQG-SCAN-")
        assert item["kind"] == "fail"
        loc = item["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == "auth.py"
        assert loc["region"]["startLine"] >= 1
        assert "algorithm" in item["properties"]
        assert "quantum_risk" in item["properties"]

    out_sarif = tmp_path / "scan.sarif"
    rc = main(
        [
            "scan",
            str(src_dir),
            "--format",
            "sarif",
            "--fail-on",
            "critical",
            "-o",
            str(out_sarif),
        ]
    )
    assert rc == 2
    capsys.readouterr()
    cli_payload = json.loads(out_sarif.read_text(encoding="utf-8"))
    assert cli_payload["version"] == "2.1.0"
    assert len(cli_payload["runs"][0]["results"]) == len(findings)

    empty_sarif = build_scan_sarif_report(src_dir.as_posix(), [])
    assert empty_sarif["runs"][0]["results"] == []


def test_probe_tls_uses_live_verified_chain_and_peercert_fallback():
    class VerifiedChainSocket:
        def __init__(self, chain: list[bytes]) -> None:
            self._chain = chain

        def version(self) -> str:
            return "TLSv1.3"

        def cipher(self) -> tuple[str, str, int]:
            return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

        def group(self) -> str:
            return "X25519MLKEM768"

        def get_verified_chain(self) -> list[bytes]:
            return self._chain

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class LegacyPeerCertSocket:
        def version(self) -> str:
            return "TLSv1.3"

        def cipher(self) -> tuple[str, str, int]:
            return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

        def group(self) -> str:
            return "X25519MLKEM768"

        def getpeercert(self, binary_form: bool = False):
            return b"\x30" * 1234 if binary_form else {}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    mock_raw = MagicMock()
    mock_raw.__enter__.return_value = mock_raw

    two_cert_ctx = MagicMock()
    two_cert_ctx.wrap_socket.return_value = VerifiedChainSocket([b"\x30" * 1100, b"\x30" * 950])
    with (
        patch("pqguard.prober.socket.create_connection", return_value=mock_raw),
        patch("pqguard.prober.ssl.create_default_context", return_value=two_cert_ctx),
    ):
        two_cert_result = probe_tls("two.example.com", 443, cert_sig_alg="ML-DSA-44")

    assert two_cert_result.classical_cert_chain_bytes == 2050
    assert two_cert_result.estimated_pqc_cert_chain_bytes == 2 * (1312 + 2420 + 400) + 300
    assert two_cert_result.cert_chain_bloat_risk is False

    four_cert_ctx = MagicMock()
    four_cert_ctx.wrap_socket.return_value = VerifiedChainSocket([b"\x30" * 700] * 4)
    with (
        patch("pqguard.prober.socket.create_connection", return_value=mock_raw),
        patch("pqguard.prober.ssl.create_default_context", return_value=four_cert_ctx),
    ):
        four_cert_result = probe_tls("four.example.com", 443, cert_sig_alg="ML-DSA-44")

    assert four_cert_result.classical_cert_chain_bytes == 2800
    assert four_cert_result.estimated_pqc_cert_chain_bytes == 4 * (1312 + 2420 + 400) + 300
    assert four_cert_result.cert_chain_bloat_risk is True

    legacy_ctx = MagicMock()
    legacy_ctx.wrap_socket.return_value = LegacyPeerCertSocket()
    with (
        patch("pqguard.prober.socket.create_connection", return_value=mock_raw),
        patch("pqguard.prober.ssl.create_default_context", return_value=legacy_ctx),
    ):
        leaf_result = probe_tls("leaf.example.com", 443, cert_sig_alg="ML-DSA-44")

    assert leaf_result.classical_cert_chain_bytes == 1234
    assert leaf_result.estimated_pqc_cert_chain_bytes == (1312 + 2420 + 400) + 300
    assert leaf_result.cert_chain_bloat_risk is False

    smtp_lines = [b"220 mail.example ESMTP\r\n", b"250 STARTTLS\r\n", b"220 Ready\r\n"]

    class FakeSMTPSock:
        def settimeout(self, t):
            pass

        def sendall(self, data):
            pass

        def recv(self, n):
            return smtp_lines.pop(0) if smtp_lines else b""

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    with (
        patch("pqguard.prober.socket.create_connection", return_value=FakeSMTPSock()),
        patch("pqguard.prober.ssl.create_default_context", return_value=two_cert_ctx),
    ):
        starttls_res = probe_starttls("mail.example", 587, cert_sig_alg="ML-DSA-44")

    assert starttls_res.classical_cert_chain_bytes == 2050
    assert starttls_res.cert_chain_bloat_risk is False


def test_probe_pcap_parses_ssh_kex_and_mixed_tls(tmp_path: Path, capsys):
    pq_kex = _build_ssh_kexinit_packet(["mlkem768x25519-sha256", "curve25519-sha256"])
    cl_kex = _build_ssh_kexinit_packet(["curve25519-sha256", "ecdh-sha2-nistp256"])
    client_kex = _build_ssh_kexinit_packet(["curve25519-sha256"])
    tls_sh = _build_tls_server_hello_record(0x11EC)

    frames = [
        _wrap_ipv4_tcp_ethernet((10, 0, 0, 20), (192, 168, 1, 10), 22, 50001, b"SSH-2.0-OpenSSH_9.9\r\n"),
        _wrap_ipv4_tcp_ethernet((192, 168, 1, 10), (10, 0, 0, 20), 50001, 22, b"SSH-2.0-Client\r\n" + client_kex),
        _wrap_ipv4_tcp_ethernet((10, 0, 0, 20), (192, 168, 1, 10), 22, 50001, pq_kex),
        _wrap_ipv4_tcp_ethernet(
            (10, 0, 0, 21),
            (192, 168, 1, 10),
            2222,
            50002,
            b"SSH-2.0-OpenSSH_8.9\r\n" + cl_kex,
        ),
        _wrap_ipv4_tcp_ethernet((10, 0, 0, 30), (192, 168, 1, 10), 443, 50003, tls_sh),
    ]

    pcap_file = tmp_path / "mixed.pcap"
    _write_pcap(pcap_file, frames)

    results = probe_pcap(pcap_file)
    ssh_results = [r for r in results if r.protocol == "ssh"]
    tls_results = [r for r in results if r.protocol == "pcap"]

    assert len(ssh_results) == 2
    assert len(tls_results) == 1

    pq_ssh = next(r for r in ssh_results if r.host == "10.0.0.20")
    assert pq_ssh.port == 22
    assert pq_ssh.tls_version == "SSH-2.0-OpenSSH_9.9"
    assert pq_ssh.pqc_hybrid_supported is True
    assert pq_ssh.negotiated_group == "mlkem768x25519-sha256"
    assert pq_ssh.status == ProbeStatus.NEGOTIATED
    assert pq_ssh.severity == ProbeSeverity.NONE

    cl_ssh = next(r for r in ssh_results if r.host == "10.0.0.21")
    assert cl_ssh.port == 2222
    assert cl_ssh.tls_version == "SSH-2.0-OpenSSH_8.9"
    assert cl_ssh.pqc_hybrid_supported is False
    assert cl_ssh.status == ProbeStatus.CLASSICAL_FALLBACK
    assert cl_ssh.severity == ProbeSeverity.HIGH

    sarif_out = tmp_path / "mixed.sarif"
    rc = main(["probe", "--pcap", str(pcap_file), "-o", str(sarif_out)])
    assert rc == 0
    capsys.readouterr()
    sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
    rule_ids = {r["ruleId"] for r in sarif_data["runs"][0]["results"]}
    assert "PQG-SSH-002" in rule_ids
    assert "PQG-SSH-001" in rule_ids
    assert "PQG-TLS-003" in rule_ids
