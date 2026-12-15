import json
import struct
from pathlib import Path
from unittest.mock import patch

import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from pqguard.cbom import build_cbom_report
from pqguard.cli import main
from pqguard.models import (
    CryptoFinding,
    Language,
    PrimitiveType,
    ProbeSeverity,
    ProbeStatus,
    QuantumRisk,
    TLSProbeResult,
)
from pqguard.policy import evaluate_cbom_fail_closed, generate_opa_rego_policy
from pqguard.prober import parse_nmap_xml, probe_pcap
from pqguard.scanner import scan_file

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def _build_tls_server_hello_record(
    *, group_id: int | None, cipher_id: int = 0x1302, tls13: bool = True
) -> bytes:
    extensions = bytearray()
    if tls13:
        extensions.extend(struct.pack("!HHH", 0x002B, 2, 0x0304))
    if group_id is not None:
        extensions.extend(struct.pack("!HHHH", 0x0033, 4, group_id, 0))

    body = (
        struct.pack("!H", 0x0303)
        + (b"\x11" * 32)
        + struct.pack("!B", 0)
        + struct.pack("!HB", cipher_id, 0)
        + struct.pack("!H", len(extensions))
        + bytes(extensions)
    )
    handshake = struct.pack("!B", 2) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 22, 0x0303, len(handshake)) + handshake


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


def _write_pcapng(path: Path, frames: list[bytes]) -> None:
    def _block(block_type: int, body: bytes) -> bytes:
        pad_len = (4 - (len(body) % 4)) % 4
        padded = body + (b"\x00" * pad_len)
        total_len = 12 + len(padded)
        return struct.pack("<II", block_type, total_len) + padded + struct.pack("<I", total_len)

    shb = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = _block(0x00000001, struct.pack("<HHI", 1, 0, 65535))
    blocks = [shb, idb]
    for frame in frames:
        epb_body = struct.pack("<IIIII", 0, 0, 0, len(frame), len(frame)) + frame
        blocks.append(_block(0x00000006, epb_body))
    path.write_bytes(b"".join(blocks))


def test_probe_pcap_and_pcapng_extract_hybrid_and_classical_handshakes(tmp_path: Path):
    hybrid_sh = _build_tls_server_hello_record(group_id=0x11EC, tls13=True)
    classical_sh = _build_tls_server_hello_record(group_id=0x001D, tls13=True)

    frame_hybrid = _wrap_ipv4_tcp_ethernet((10, 0, 0, 5), (192, 168, 1, 10), 443, 51234, hybrid_sh)
    frame_classical = _wrap_ipv4_tcp_ethernet((10, 0, 0, 6), (192, 168, 1, 10), 8443, 51235, classical_sh)

    pcap_file = tmp_path / "traffic.pcap"
    _write_pcap(pcap_file, [frame_hybrid, frame_classical])
    pcap_results = probe_pcap(pcap_file)
    assert len(pcap_results) == 2
    assert pcap_results[0].host == "10.0.0.5"
    assert pcap_results[0].port == 443
    assert pcap_results[0].protocol == "pcap"
    assert pcap_results[0].pqc_hybrid_supported is True
    assert pcap_results[0].negotiated_group == "X25519MLKEM768"
    assert pcap_results[1].host == "10.0.0.6"
    assert pcap_results[1].port == 8443
    assert pcap_results[1].pqc_hybrid_supported is False
    assert pcap_results[1].negotiated_group == "X25519"

    pcapng_file = tmp_path / "traffic.pcapng"
    _write_pcapng(pcapng_file, [frame_hybrid])
    pcapng_results = probe_pcap(pcapng_file)
    assert len(pcapng_results) == 1
    assert pcapng_results[0].negotiated_group == "X25519MLKEM768"


def test_parse_nmap_xml_and_cli_probe_import(tmp_path: Path, capsys):
    nmap_xml = tmp_path / "scan.xml"
    nmap_xml.write_text(
        '<?xml version="1.0"?>\n'
        "<nmaprun>\n"
        '  <host><address addr="10.0.0.10" addrtype="ipv4"/>'
        '    <hostnames><hostname name="edge.example.com" type="user"/></hostnames>'
        "    <ports>"
        '      <port protocol="tcp" portid="443"><state state="open"/><service name="https" tunnel="ssl"/></port>'
        '      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>'
        '      <port protocol="tcp" portid="587"><state state="open"/><service name="smtp"/></port>'
        '      <port protocol="tcp" portid="8080"><state state="closed"/><service name="http"/></port>'
        "    </ports>"
        "  </host>\n"
        "</nmaprun>\n",
        encoding="utf-8",
    )

    targets = parse_nmap_xml(nmap_xml)
    assert targets == [
        ("edge.example.com", 443, "tls"),
        ("edge.example.com", 22, "ssh"),
        ("edge.example.com", 587, "starttls"),
    ]

    sarif_out = tmp_path / "nmap.sarif"
    tls_res = TLSProbeResult(
        host="edge.example.com",
        port=443,
        tls_version="TLSv1.3",
        negotiated_group="X25519MLKEM768",
        cipher_suite="TLS_AES_256_GCM_SHA384",
        pqc_hybrid_supported=True,
        classical_fallback_detected=False,
        severity=ProbeSeverity.NONE,
        status=ProbeStatus.NEGOTIATED,
    )
    ssh_res = TLSProbeResult(
        host="edge.example.com",
        port=22,
        tls_version="SSH-2.0-OpenSSH_9.9",
        negotiated_group="mlkem768x25519-sha256",
        cipher_suite="ssh-kex",
        pqc_hybrid_supported=True,
        classical_fallback_detected=False,
        severity=ProbeSeverity.NONE,
        protocol="ssh",
        status=ProbeStatus.NEGOTIATED,
    )
    smtp_res = TLSProbeResult(
        host="edge.example.com",
        port=587,
        tls_version="TLSv1.3",
        negotiated_group="X25519",
        cipher_suite="TLS_AES_128_GCM_SHA256",
        pqc_hybrid_supported=False,
        classical_fallback_detected=True,
        severity=ProbeSeverity.HIGH,
        protocol="starttls",
        status=ProbeStatus.CLASSICAL_FALLBACK,
    )

    with (
        patch("pqguard.cli.probe_tls", return_value=tls_res),
        patch("pqguard.cli.probe_ssh", return_value=ssh_res),
        patch("pqguard.cli.probe_starttls", return_value=smtp_res),
    ):
        rc = main(["probe", "--nmap", str(nmap_xml), "-o", str(sarif_out)])

    assert rc == 0
    sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert len(sarif_data["runs"][0]["results"]) == 3
    capsys.readouterr()


def test_cyclonedx_17_validation_and_cli_cdx_version(tmp_path: Path, capsys):
    findings = scan_file(FIXTURES_DIR / "vuln_python.py")
    report_17 = build_cbom_report(
        (FIXTURES_DIR / "vuln_python.py").as_posix(),
        findings,
        schema_version="1.7",
    )

    assert report_17.schema_version == "1.7"
    assert report_17.bom_json["specVersion"] == "1.7"
    validator = JsonStrictValidator(SchemaVersion.V1_7)
    assert validator.validate_str(json.dumps(report_17.bom_json)) is None

    out_17 = tmp_path / "cbom17.json"
    rc = main(
        [
            "scan",
            str(FIXTURES_DIR / "vuln_python.py"),
            "--cdx-version",
            "1.7",
            "-o",
            str(out_17),
        ]
    )
    assert rc == 0
    payload = json.loads(out_17.read_text(encoding="utf-8"))
    assert payload["specVersion"] == "1.7"

    with pytest.raises(ValueError):
        build_cbom_report("x.py", findings, schema_version="1.4")
    capsys.readouterr()


def test_opa_rego_policy_export_and_fail_closed_evaluation(tmp_path: Path, capsys):
    rego_text = generate_opa_rego_policy()
    assert "package pqguard.compliance" in rego_text
    assert "default allow := false" in rego_text
    assert '"ML-KEM-768"' in rego_text
    assert '"ML-DSA-65"' in rego_text
    assert '"ML-KEM"' not in rego_text.replace('"ML-KEM-512"', "").replace('"ML-KEM-768"', "").replace('"ML-KEM-1024"', "")

    rego_out = tmp_path / "pqc.rego"
    rc = main(["scan", str(FIXTURES_DIR / "vuln_python.py"), "--format", "rego", "-o", str(rego_out)])
    assert rc == 0
    assert "default allow := false" in rego_out.read_text(encoding="utf-8")

    partial_bom = {
        "specVersion": "1.7",
        "components": [{"name": "ML-KEM", "type": "cryptographic-asset"}],
    }
    allowed_partial, violations_partial = evaluate_cbom_fail_closed(partial_bom)
    assert allowed_partial is False
    assert len(violations_partial) == 1

    vuln_finding = CryptoFinding(
        file_path="a.py",
        line_number=1,
        language=Language.PYTHON,
        algorithm="RSA",
        primitive_type=PrimitiveType.PKE,
        quantum_risk=QuantumRisk.CRITICAL,
        symbol="rsa",
        recommendation="Migrate",
    )
    vuln_bom = build_cbom_report("a.py", [vuln_finding], schema_version="1.7").bom_json
    allowed_vuln, violations_vuln = evaluate_cbom_fail_closed(vuln_bom)
    assert allowed_vuln is False
    assert violations_vuln

    approved_bom = {
        "specVersion": "1.7",
        "components": [
            {
                "name": "ML-KEM-768",
                "type": "cryptographic-asset",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {"nistQuantumSecurityLevel": 3},
                },
            }
        ],
    }
    allowed_ok, violations_ok = evaluate_cbom_fail_closed(approved_bom)
    assert allowed_ok is True
    assert violations_ok == []
    capsys.readouterr()
