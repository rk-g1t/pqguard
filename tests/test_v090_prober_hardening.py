import os
import socket
import struct
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pqguard.cli import main
from pqguard.models import ProbeStatus
from pqguard.prober import (
    EXT_TRUST_ANCHORS,
    build_tls13_client_hello,
    build_tls13_client_hello_with_key,
    probe_mtc,
    probe_pcap,
    probe_tls,
)


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    h = hmac.HMAC(salt, hashes.SHA256())
    h.update(ikm)
    return h.finalize()


def _hkdf_expand_label(secret: bytes, label: bytes, context: bytes, length: int) -> bytes:
    full_label = b"tls13 " + label
    hkdf_label = (
        struct.pack("!H", length)
        + struct.pack("!B", len(full_label))
        + full_label
        + struct.pack("!B", len(context))
        + context
    )
    out = b""
    prev = b""
    counter = 1
    while len(out) < length:
        h = hmac.HMAC(secret, hashes.SHA256())
        h.update(prev + hkdf_label + bytes([counter]))
        prev = h.finalize()
        out += prev
        counter += 1
    return out[:length]


def _derive_server_hs_keys(shared_secret: bytes, transcript: bytes) -> tuple[bytes, bytes]:
    digest = hashes.Hash(hashes.SHA256())
    digest.update(transcript)
    thash = digest.finalize()
    early_secret = _hkdf_extract(b"\x00" * 32, b"\x00" * 32)
    empty_hash = hashes.Hash(hashes.SHA256())
    empty_digest = empty_hash.finalize()
    derived = _hkdf_expand_label(early_secret, b"derived", empty_digest, 32)
    hs_secret = _hkdf_extract(derived, shared_secret)
    s_hs_traffic = _hkdf_expand_label(hs_secret, b"s hs traffic", thash, 32)
    key = _hkdf_expand_label(s_hs_traffic, b"key", b"", 16)
    iv = _hkdf_expand_label(s_hs_traffic, b"iv", b"", 12)
    return key, iv


def _build_encrypted_tls13_mtc_server_flight(client_hello_record: bytes) -> bytes:
    # Extract client's X25519 share (0x001d) from ClientHello extensions
    ch_hs = client_hello_record[5:]
    pos = 4 + 2 + 32
    sid_len = ch_hs[pos]
    pos += 1 + sid_len
    cs_len = struct.unpack("!H", ch_hs[pos : pos + 2])[0]
    pos += 2 + cs_len
    comp_len = ch_hs[pos]
    pos += 1 + comp_len
    ext_len = struct.unpack("!H", ch_hs[pos : pos + 2])[0]
    pos += 2
    ext_end = pos + ext_len
    client_x25519_pub = None
    while pos + 4 <= ext_end:
        etype, elen = struct.unpack("!HH", ch_hs[pos : pos + 4])
        pos += 4
        edata = ch_hs[pos : pos + elen]
        pos += elen
        if etype == 0x0033:
            kpos = 2
            while kpos + 4 <= len(edata):
                gid, klen = struct.unpack("!HH", edata[kpos : kpos + 4])
                kpos += 4
                kbytes = edata[kpos : kpos + klen]
                kpos += klen
                if gid == 0x001D:
                    client_x25519_pub = kbytes
                    break
    assert client_x25519_pub is not None

    srv_priv = x25519.X25519PrivateKey.generate()
    srv_pub = srv_priv.public_key().public_bytes_raw()
    shared = srv_priv.exchange(x25519.X25519PublicKey.from_public_bytes(client_x25519_pub))

    ext_ver = struct.pack("!HHH", 0x002B, 2, 0x0304)
    ks_payload = struct.pack("!HH", 0x001D, len(srv_pub)) + srv_pub
    ext_ks = struct.pack("!HH", 0x0033, len(ks_payload)) + ks_payload
    sh_exts = ext_ver + ext_ks
    sh_body = (
        struct.pack("!H", 0x0303)
        + os.urandom(32)
        + struct.pack("!B", 32)
        + os.urandom(32)
        + struct.pack("!H", 0x1301)
        + struct.pack("!B", 0)
        + struct.pack("!H", len(sh_exts))
        + sh_exts
    )
    sh_hs = struct.pack("!B", 2) + len(sh_body).to_bytes(3, "big") + sh_body
    sh_rec = struct.pack("!BHH", 22, 0x0303, len(sh_hs)) + sh_hs

    key, iv = _derive_server_hs_keys(shared, ch_hs + sh_hs)

    ta_entries = struct.pack("!B", 3) + b"\x2b\x06\x01"
    ta_payload = struct.pack("!H", len(ta_entries)) + ta_entries
    ee_exts = struct.pack("!HH", EXT_TRUST_ANCHORS, len(ta_payload)) + ta_payload
    ee_body = struct.pack("!H", len(ee_exts)) + ee_exts
    ee_hs = struct.pack("!B", 8) + len(ee_body).to_bytes(3, "big") + ee_body
    inner_plaintext = ee_hs + b"\x16"

    aad = struct.pack("!BHH", 23, 0x0303, len(inner_plaintext) + 16)
    ciphertext = AESGCM(key).encrypt(iv, inner_plaintext, aad)
    enc_rec = aad + ciphertext
    return sh_rec + enc_rec


def _wrap_eth_ipv4_tcp(src_ip: str, src_port: int, dst_ip: str, dst_port: int, payload: bytes) -> bytes:
    eth = b"\x00" * 12 + struct.pack("!H", 0x0800)
    tcp_hdr = struct.pack("!HHIIHHHH", src_port, dst_port, 1, 1, 0x5018, 65535, 0, 0)
    ip_total = 20 + len(tcp_hdr) + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_total,
        1,
        0,
        64,
        6,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return eth + ip_hdr + tcp_hdr + payload


def _build_pcap_from_frames(frames: list[bytes]) -> bytes:
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    chunks = [header]
    for frame in frames:
        chunks.append(struct.pack("<IIII", 0, 0, len(frame), len(frame)))
        chunks.append(frame)
    return b"".join(chunks)


def test_probe_tls_runs_raw_pqc_probe_even_when_openssl_returns_x25519_and_supports_insecure(tmp_path: Path):
    with (
        patch(
            "pqguard.prober._ssl_handshake",
            return_value=("TLSv1.3", "TLS_AES_256_GCM_SHA384", "X25519", 2, 1800),
        ) as mock_ssl,
        patch(
            "pqguard.prober._probe_tls13_group",
            return_value=("TLSv1.3", "X25519MLKEM768", "TLS_AES_256_GCM_SHA384", False, 1520),
        ) as mock_raw,
    ):
        res = probe_tls("hybrid.example.com", 443, insecure=True)

    assert res.pqc_hybrid_supported is True
    assert res.negotiated_group == "X25519MLKEM768"
    assert res.status == ProbeStatus.NEGOTIATED
    mock_raw.assert_called_once()
    assert mock_ssl.call_args.kwargs.get("insecure") is True

    ca_file = tmp_path / "ca.pem"
    ca_file.write_text("dummy", encoding="utf-8")
    with patch("pqguard.cli.probe_targets", return_value=[res]) as mock_targets:
        rc = main(
            [
                "probe",
                "hybrid.example.com:443",
                "--insecure",
                "--ca-bundle",
                str(ca_file),
                "--format",
                "json",
            ]
        )
    assert rc == 0
    assert mock_targets.call_args.kwargs.get("insecure") is True
    assert mock_targets.call_args.kwargs.get("ca_bundle") == str(ca_file)


def test_probe_mtc_decrypts_tls13_encrypted_extensions_for_trust_anchors():
    class _FakeSock:
        def __init__(self) -> None:
            self._buf = b""
            self._pos = 0

        def settimeout(self, _timeout: float) -> None:
            pass

        def sendall(self, data: bytes) -> None:
            self._buf = _build_encrypted_tls13_mtc_server_flight(data)
            self._pos = 0

        def recv(self, size: int) -> bytes:
            chunk = self._buf[self._pos : self._pos + size]
            self._pos += len(chunk)
            return chunk

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    with patch("pqguard.prober.socket.create_connection", return_value=_FakeSock()):
        res = probe_mtc("mtc.example.com", 443)

    assert res.tls_version == "TLSv1.3"
    assert res.mtc_supported is True
    assert res.mtc_mode == "landmark_relative"
    assert res.trust_anchor_ids == ("ta:2b0601",)


def test_probe_pcap_reassembles_segmented_tls_client_and_server_hello(tmp_path: Path):
    ch = build_tls13_client_hello("pq-segmented.example.com")
    assert len(ch) > 1440

    sh_exts = struct.pack("!HHH", 0x002B, 2, 0x0304) + struct.pack("!HHHH", 0x0033, 4, 0x11EC, 0)
    sh_body = (
        struct.pack("!H", 0x0303)
        + os.urandom(32)
        + struct.pack("!B", 32)
        + os.urandom(32)
        + struct.pack("!H", 0x1302)
        + struct.pack("!B", 0)
        + struct.pack("!H", len(sh_exts))
        + sh_exts
    )
    sh_hs = struct.pack("!B", 2) + len(sh_body).to_bytes(3, "big") + sh_body
    sh = struct.pack("!BHH", 22, 0x0303, len(sh_hs)) + sh_hs

    frames = [
        _wrap_eth_ipv4_tcp("10.0.0.10", 54321, "10.0.0.20", 443, ch[:700]),
        _wrap_eth_ipv4_tcp("10.0.0.10", 54321, "10.0.0.20", 443, ch[700:]),
        _wrap_eth_ipv4_tcp("10.0.0.20", 443, "10.0.0.10", 54321, sh[:40]),
        _wrap_eth_ipv4_tcp("10.0.0.20", 443, "10.0.0.10", 54321, sh[40:]),
    ]
    pcap_file = tmp_path / "segmented_tls.pcap"
    pcap_file.write_bytes(_build_pcap_from_frames(frames))

    results = probe_pcap(pcap_file)
    assert len(results) == 1
    assert results[0].negotiated_group == "X25519MLKEM768"
    assert results[0].client_hello_bytes == len(ch)
    assert results[0].mtu_exceeded is True


def test_live_localhost_tls13_probe_with_ca_bundle_and_insecure(tmp_path: Path):
    import datetime
    import ipaddress
    import ssl
    import threading
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "srv.pem"
    key_path = tmp_path / "srv.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )

    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    srv_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(4)
    port = srv_sock.getsockname()[1]

    def _serve() -> None:
        while True:
            try:
                conn, _ = srv_sock.accept()
            except OSError:
                break
            try:
                conn.settimeout(2.0)
                with srv_ctx.wrap_socket(conn, server_side=True) as tls_conn:
                    tls_conn.recv(1024)
            except (OSError, ssl.SSLError):
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    try:
        strict_res = probe_tls("127.0.0.1", port, timeout=2.0)
        assert strict_res.status == ProbeStatus.INCONCLUSIVE

        ca_res = probe_tls("127.0.0.1", port, timeout=2.0, ca_bundle=str(cert_path))
        assert ca_res.tls_version == "TLSv1.3"
        assert ca_res.status != ProbeStatus.INCONCLUSIVE
        assert ca_res.classical_cert_chain_bytes is not None and ca_res.classical_cert_chain_bytes > 0

        insecure_res = probe_tls("127.0.0.1", port, timeout=2.0, insecure=True)
        assert insecure_res.tls_version == "TLSv1.3"
        assert insecure_res.status != ProbeStatus.INCONCLUSIVE
    finally:
        srv_sock.close()
        thread.join(timeout=2.0)
