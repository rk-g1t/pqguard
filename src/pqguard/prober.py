import os
import socket
import ssl
import struct

from pqguard.models import ProbeSeverity, TLSProbeResult

_TLS_HANDSHAKE_CONTENT_TYPE = 22
_TLS_SERVER_HELLO_TYPE = 2
_EXT_SERVER_NAME = 0x0000
_EXT_SUPPORTED_GROUPS = 0x000A
_EXT_SIGNATURE_ALGORITHMS = 0x000D
_EXT_SUPPORTED_VERSIONS = 0x002B
_EXT_PSK_KEY_EXCHANGE_MODES = 0x002D
_EXT_KEY_SHARE = 0x0033

NAMED_GROUPS: dict[int, str] = {
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
    0x639A: "SecP256r1Kyber768Draft00",
    0x639B: "X25519Kyber512Draft00",
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x001D: "X25519",
    0x001E: "X448",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
    0x0102: "ffdhe4096",
}

TLS13_CIPHER_SUITES: dict[int, str] = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0x1304: "TLS_AES_128_CCM_SHA256",
    0x1305: "TLS_AES_128_CCM_8_SHA256",
}

_OFFERED_GROUPS = (0x11EC, 0x6399, 0x11EB, 0x11ED, 0x001D, 0x0017, 0x0018, 0x0019)
_SIG_ALGS = (0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0603, 0x0806, 0x0601)


def parse_target(target: str, default_port: int = 443) -> tuple[str, int]:
    cleaned = target.strip()
    if not cleaned:
        raise ValueError("Target host cannot be empty.")

    if cleaned.startswith("["):
        end_bracket = cleaned.find("]")
        if end_bracket == -1:
            raise ValueError(f"Invalid IPv6 target: {target}")
        host = cleaned[1:end_bracket]
        remainder = cleaned[end_bracket + 1 :]
        if not remainder:
            return host, default_port
        if not remainder.startswith(":"):
            raise ValueError(f"Invalid target port syntax: {target}")
        port_str = remainder[1:]
    elif cleaned.count(":") == 1:
        host, port_str = cleaned.split(":", 1)
    else:
        return cleaned, default_port

    if not host:
        raise ValueError(f"Missing host in target: {target}")
    try:
        port = int(port_str)
    except ValueError as exc:
        raise ValueError(f"Invalid port in target '{target}': {port_str}") from exc
    if not 1 <= port <= 65535:
        raise ValueError(f"Port out of range (1-65535): {port}")
    return host, port


def is_pqc_hybrid_group(group_name: str | None) -> bool:
    if not group_name:
        return False
    normalized = group_name.lower()
    return "mlkem" in normalized or "kyber" in normalized


def _encode_extension(ext_type: int, payload: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(payload)) + payload


def build_tls13_client_hello(host: str) -> bytes:
    sni_bytes = host.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(sni_bytes)) + sni_bytes
    ext_sni = _encode_extension(_EXT_SERVER_NAME, struct.pack("!H", len(sni_entry)) + sni_entry)

    ext_versions = _encode_extension(_EXT_SUPPORTED_VERSIONS, struct.pack("!BH", 2, 0x0304))

    groups_payload = b"".join(struct.pack("!H", group_id) for group_id in _OFFERED_GROUPS)
    ext_groups = _encode_extension(_EXT_SUPPORTED_GROUPS, struct.pack("!H", len(groups_payload)) + groups_payload)

    sig_payload = b"".join(struct.pack("!H", sig_id) for sig_id in _SIG_ALGS)
    ext_sig_algs = _encode_extension(_EXT_SIGNATURE_ALGORITHMS, struct.pack("!H", len(sig_payload)) + sig_payload)

    ext_psk_modes = _encode_extension(_EXT_PSK_KEY_EXCHANGE_MODES, struct.pack("!BB", 1, 1))

    # ML-KEM-768 ek requires 12-bit polynomial coefficients < 3329 (0x0001 satisfies this) plus 32B rho and 32B X25519 share.
    mlkem_x25519_share = (b"\x01\x00" * 576) + os.urandom(32) + os.urandom(32)
    x25519_share = b"\x09" + (b"\x00" * 31)
    shares_payload = (
        struct.pack("!HH", 0x11EC, len(mlkem_x25519_share))
        + mlkem_x25519_share
        + struct.pack("!HH", 0x001D, len(x25519_share))
        + x25519_share
    )
    ext_key_share = _encode_extension(_EXT_KEY_SHARE, struct.pack("!H", len(shares_payload)) + shares_payload)

    extensions = ext_sni + ext_versions + ext_groups + ext_sig_algs + ext_psk_modes + ext_key_share
    ciphers = struct.pack("!HHH", 0x1302, 0x1301, 0x1303)

    body = (
        struct.pack("!H", 0x0303)
        + os.urandom(32)
        + struct.pack("!B", 32)
        + os.urandom(32)
        + struct.pack("!H", len(ciphers))
        + ciphers
        + struct.pack("!BB", 1, 0)
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = struct.pack("!B", 1) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", _TLS_HANDSHAKE_CONTENT_TYPE, 0x0301, len(handshake)) + handshake


def parse_server_hello_record(record: bytes) -> tuple[str | None, str | None, str | None]:
    if len(record) < 9 or record[0] != _TLS_HANDSHAKE_CONTENT_TYPE:
        return None, None, None
    rec_len = struct.unpack("!H", record[3:5])[0]
    handshake = record[5 : 5 + rec_len]
    if len(handshake) < 42 or handshake[0] != _TLS_SERVER_HELLO_TYPE:
        return None, None, None

    hs_len = int.from_bytes(handshake[1:4], "big")
    if len(handshake) < 4 + hs_len:
        return None, None, None

    pos = 4 + 2 + 32
    session_id_len = handshake[pos]
    pos += 1 + session_id_len
    if pos + 5 > len(handshake):
        return None, None, None

    cipher_id = struct.unpack("!H", handshake[pos : pos + 2])[0]
    pos += 3
    ext_len = struct.unpack("!H", handshake[pos : pos + 2])[0]
    pos += 2
    ext_end = min(pos + ext_len, len(handshake))

    tls_version: str | None = None
    negotiated_group: str | None = None
    cipher_suite = TLS13_CIPHER_SUITES.get(cipher_id)

    while pos + 4 <= ext_end:
        ext_type, length = struct.unpack("!HH", handshake[pos : pos + 4])
        pos += 4
        ext_data = handshake[pos : pos + length]
        pos += length
        if len(ext_data) < length:
            break
        if ext_type == _EXT_SUPPORTED_VERSIONS and length >= 2:
            ver_code = struct.unpack("!H", ext_data[:2])[0]
            if ver_code == 0x0304:
                tls_version = "TLSv1.3"
        elif ext_type == _EXT_KEY_SHARE and length >= 2:
            group_id = struct.unpack("!H", ext_data[:2])[0]
            negotiated_group = NAMED_GROUPS.get(group_id, f"0x{group_id:04x}")

    return tls_version, negotiated_group, cipher_suite


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _probe_tls13_group(host: str, port: int, timeout: float) -> tuple[str | None, str | None, str | None]:
    client_hello = build_tls13_client_hello(host)
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(client_hello)
        header = _recv_exact(sock, 5)
        if len(header) < 5:
            return None, None, None
        content_type, _, record_len = struct.unpack("!BHH", header)
        if content_type != _TLS_HANDSHAKE_CONTENT_TYPE or record_len > 32768:
            return None, None, None
        payload = _recv_exact(sock, record_len)
        return parse_server_hello_record(header + payload)


def _ssl_handshake(host: str, port: int, timeout: float) -> tuple[str, str, str | None]:
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as raw_sock:
        raw_sock.settimeout(timeout)
        with context.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
            tls_version = tls_sock.version() or "unknown"
            cipher_info = tls_sock.cipher()
            cipher_suite = cipher_info[0] if cipher_info else "unknown"
            group_getter = getattr(tls_sock, "group", None)
            native_group = group_getter() if callable(group_getter) else None
            return tls_version, cipher_suite, native_group


def _infer_classical_group(cipher_suite: str) -> str:
    upper = cipher_suite.upper()
    if "ECDHE" in upper:
        return "ECDHE"
    if "DHE" in upper:
        return "DHE"
    if "RSA" in upper:
        return "RSA"
    return "unknown"


def probe_tls(host: str, port: int = 443, timeout: float = 5.0) -> TLSProbeResult:
    tls_version, cipher_suite, negotiated_group = _ssl_handshake(host, port, timeout)

    if tls_version == "TLSv1.3" and not negotiated_group:
        raw_ver, raw_group, raw_cipher = _probe_tls13_group(host, port, timeout)
        if raw_ver:
            tls_version = raw_ver
        if raw_group:
            negotiated_group = raw_group
        if raw_cipher and cipher_suite == "unknown":
            cipher_suite = raw_cipher

    if not negotiated_group:
        negotiated_group = _infer_classical_group(cipher_suite)

    is_tls13 = tls_version == "TLSv1.3"
    pqc_hybrid_supported = is_tls13 and is_pqc_hybrid_group(negotiated_group)
    classical_fallback_detected = not pqc_hybrid_supported

    if pqc_hybrid_supported:
        severity = ProbeSeverity.NONE
    elif not is_tls13:
        severity = ProbeSeverity.CRITICAL
    else:
        severity = ProbeSeverity.HIGH

    return TLSProbeResult(
        host=host,
        port=port,
        tls_version=tls_version,
        negotiated_group=negotiated_group,
        cipher_suite=cipher_suite,
        pqc_hybrid_supported=pqc_hybrid_supported,
        classical_fallback_detected=classical_fallback_detected,
        severity=severity,
    )
