from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import socket
import ssl
import struct
import xml.etree.ElementTree as ET

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from pqguard.models import CertChainBudget, ProbeSeverity, ProbeStatus, TLSProbeResult

SINGLE_PACKET_MSS = 1440
CERT_CHAIN_BLOAT_THRESHOLD_BYTES = 10240
_PQC_CERT_SIG_BYTES: dict[str, tuple[int, int]] = {
    "ML-DSA-44": (1312, 2420),
    "ML-DSA-65": (1952, 3309),
    "ML-DSA-87": (2592, 4627),
}
_HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
_SSH_PQC_KEX_PREFIXES = ("mlkem", "sntrup761")

_TLS_HANDSHAKE_CONTENT_TYPE = 22
_TLS_SERVER_HELLO_TYPE = 2
_EXT_SERVER_NAME = 0x0000
_EXT_SUPPORTED_GROUPS = 0x000A
_EXT_SIGNATURE_ALGORITHMS = 0x000D
_EXT_SUPPORTED_VERSIONS = 0x002B
_EXT_PSK_KEY_EXCHANGE_MODES = 0x002D
_EXT_KEY_SHARE = 0x0033
_EXT_SERVER_CERT_TYPE = 0x0014
EXT_TRUST_ANCHORS = 0xCA34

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


def build_tls13_client_hello_with_key(
    host: str,
    *,
    include_trust_anchors: bool = False,
    trust_anchor_ids: tuple[bytes, ...] = (),
    classical_only_share: bool = False,
) -> tuple[bytes, x25519.X25519PrivateKey]:
    sni_bytes = host.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(sni_bytes)) + sni_bytes
    ext_sni = _encode_extension(_EXT_SERVER_NAME, struct.pack("!H", len(sni_entry)) + sni_entry)

    ext_versions = _encode_extension(_EXT_SUPPORTED_VERSIONS, struct.pack("!BH", 2, 0x0304))

    offered = (0x001D, 0x0017, 0x0018, 0x0019) if classical_only_share else _OFFERED_GROUPS
    groups_payload = b"".join(struct.pack("!H", group_id) for group_id in offered)
    ext_groups = _encode_extension(_EXT_SUPPORTED_GROUPS, struct.pack("!H", len(groups_payload)) + groups_payload)

    sig_payload = b"".join(struct.pack("!H", sig_id) for sig_id in _SIG_ALGS)
    ext_sig_algs = _encode_extension(_EXT_SIGNATURE_ALGORITHMS, struct.pack("!H", len(sig_payload)) + sig_payload)

    ext_psk_modes = _encode_extension(_EXT_PSK_KEY_EXCHANGE_MODES, struct.pack("!BB", 1, 1))

    client_x25519_priv = x25519.X25519PrivateKey.generate()
    x25519_share = client_x25519_priv.public_key().public_bytes_raw()
    if classical_only_share:
        shares_payload = struct.pack("!HH", 0x001D, len(x25519_share)) + x25519_share
    else:
        # ML-KEM-768 ek requires 12-bit polynomial coefficients < 3329 (0x0001 satisfies this) plus 32B rho and 32B X25519 share.
        mlkem_x25519_share = (b"\x01\x00" * 576) + os.urandom(32) + os.urandom(32)
        shares_payload = (
            struct.pack("!HH", 0x11EC, len(mlkem_x25519_share))
            + mlkem_x25519_share
            + struct.pack("!HH", 0x001D, len(x25519_share))
            + x25519_share
        )
    ext_key_share = _encode_extension(_EXT_KEY_SHARE, struct.pack("!H", len(shares_payload)) + shares_payload)

    extensions = ext_sni + ext_versions + ext_groups + ext_sig_algs + ext_psk_modes + ext_key_share
    if include_trust_anchors:
        entries = b"".join(
            struct.pack("!B", len(aid)) + aid for aid in trust_anchor_ids if len(aid) <= 255
        )
        extensions += _encode_extension(
            EXT_TRUST_ANCHORS, struct.pack("!H", len(entries)) + entries
        )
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
    record = struct.pack("!BHH", _TLS_HANDSHAKE_CONTENT_TYPE, 0x0301, len(handshake)) + handshake
    return record, client_x25519_priv


def build_tls13_client_hello(
    host: str,
    *,
    include_trust_anchors: bool = False,
    trust_anchor_ids: tuple[bytes, ...] = (),
) -> bytes:
    record, _ = build_tls13_client_hello_with_key(
        host,
        include_trust_anchors=include_trust_anchors,
        trust_anchor_ids=trust_anchor_ids,
    )
    return record


def parse_trust_anchors_extension(ext_data: bytes) -> tuple[str, ...]:
    if len(ext_data) < 2:
        return ()
    list_len = struct.unpack("!H", ext_data[:2])[0]
    pos = 2
    end = min(2 + list_len, len(ext_data))
    ids: list[str] = []
    while pos < end:
        id_len = ext_data[pos]
        pos += 1
        if id_len == 0 or pos + id_len > end:
            break
        ids.append(f"ta:{ext_data[pos : pos + id_len].hex()}")
        pos += id_len
    return tuple(ids)


def parse_mtc_server_extensions(extensions_bytes: bytes) -> tuple[bool, str, tuple[str, ...]]:
    pos = 0
    mtc_supported = False
    mtc_mode = "none"
    anchor_ids: tuple[str, ...] = ()
    while pos + 4 <= len(extensions_bytes):
        ext_type, length = struct.unpack("!HH", extensions_bytes[pos : pos + 4])
        pos += 4
        ext_data = extensions_bytes[pos : pos + length]
        pos += length
        if len(ext_data) < length:
            break
        if ext_type == EXT_TRUST_ANCHORS:
            mtc_supported = True
            anchor_ids = parse_trust_anchors_extension(ext_data)
            mtc_mode = "landmark_relative" if anchor_ids else "trust_anchors_advertised"
        elif ext_type == _EXT_SERVER_CERT_TYPE and length >= 1 and ext_data[0] in {2, 3}:
            mtc_supported = True
            if mtc_mode == "none":
                mtc_mode = "standalone"
    return mtc_supported, mtc_mode, anchor_ids


def parse_server_hello_details(record: bytes) -> tuple[str | None, str | None, str | None, bool]:
    if len(record) < 9 or record[0] != _TLS_HANDSHAKE_CONTENT_TYPE:
        return None, None, None, False
    rec_len = struct.unpack("!H", record[3:5])[0]
    handshake = record[5 : 5 + rec_len]
    if len(handshake) < 42 or handshake[0] != _TLS_SERVER_HELLO_TYPE:
        return None, None, None, False

    hs_len = int.from_bytes(handshake[1:4], "big")
    if len(handshake) < 4 + hs_len:
        return None, None, None, False

    server_random = handshake[6:38]
    is_hrr = server_random == _HRR_RANDOM

    pos = 4 + 2 + 32
    session_id_len = handshake[pos]
    pos += 1 + session_id_len
    if pos + 5 > len(handshake):
        return None, None, None, is_hrr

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

    return tls_version, negotiated_group, cipher_suite, is_hrr


def parse_server_hello_record(record: bytes) -> tuple[str | None, str | None, str | None]:
    tls_version, negotiated_group, cipher_suite, _ = parse_server_hello_details(record)
    return tls_version, negotiated_group, cipher_suite


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk or not isinstance(chunk, (bytes, bytearray)):
            break
        chunks.append(bytes(chunk))
        remaining -= len(chunk)
    return b"".join(chunks)


def _tls13_hkdf_extract(salt: bytes, ikm: bytes, hash_alg: hashes.HashAlgorithm) -> bytes:
    h = hmac.HMAC(salt, hash_alg)
    h.update(ikm)
    return h.finalize()


def _tls13_hkdf_expand_label(
    secret: bytes,
    label: bytes,
    context: bytes,
    length: int,
    hash_alg: hashes.HashAlgorithm,
) -> bytes:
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
        h = hmac.HMAC(secret, hash_alg)
        h.update(prev + hkdf_label + bytes([counter]))
        prev = h.finalize()
        out += prev
        counter += 1
    return out[:length]


def _extract_server_hello_key_share(handshake: bytes) -> tuple[int, int, bytes] | None:
    if len(handshake) < 42 or handshake[0] != _TLS_SERVER_HELLO_TYPE:
        return None
    pos = 4 + 2 + 32
    sid_len = handshake[pos]
    pos += 1 + sid_len
    if pos + 5 > len(handshake):
        return None
    cipher_id = struct.unpack("!H", handshake[pos : pos + 2])[0]
    pos += 3
    ext_len = struct.unpack("!H", handshake[pos : pos + 2])[0]
    pos += 2
    ext_end = min(pos + ext_len, len(handshake))
    while pos + 4 <= ext_end:
        ext_type, length = struct.unpack("!HH", handshake[pos : pos + 4])
        pos += 4
        ext_data = handshake[pos : pos + length]
        pos += length
        if len(ext_data) < length:
            break
        if ext_type == _EXT_KEY_SHARE and length >= 4:
            group_id, key_len = struct.unpack("!HH", ext_data[:4])
            if 4 + key_len <= len(ext_data):
                return cipher_id, group_id, ext_data[4 : 4 + key_len]
    return None


def _decrypt_encrypted_extensions(
    sock: socket.socket,
    client_hello_rec: bytes,
    server_hello_rec: bytes,
    client_priv: x25519.X25519PrivateKey,
) -> bytes | None:
    sh_hs = server_hello_rec[5:]
    ks_info = _extract_server_hello_key_share(sh_hs)
    if ks_info is None:
        return None
    cipher_id, group_id, server_pub = ks_info
    if group_id != 0x001D or len(server_pub) != 32 or cipher_id not in {0x1301, 0x1302, 0x1303}:
        return None

    shared_secret = client_priv.exchange(x25519.X25519PublicKey.from_public_bytes(server_pub))
    hash_alg: hashes.HashAlgorithm = hashes.SHA384() if cipher_id == 0x1302 else hashes.SHA256()
    digest_len = hash_alg.digest_size
    key_len = 32 if cipher_id in {0x1302, 0x1303} else 16

    empty_digest = hashes.Hash(hash_alg).finalize()
    th = hashes.Hash(hash_alg)
    th.update(client_hello_rec[5:] + sh_hs)
    transcript_hash = th.finalize()

    early_secret = _tls13_hkdf_extract(b"\x00" * digest_len, b"\x00" * digest_len, hash_alg)
    derived = _tls13_hkdf_expand_label(early_secret, b"derived", empty_digest, digest_len, hash_alg)
    hs_secret = _tls13_hkdf_extract(derived, shared_secret, hash_alg)
    s_hs_traffic = _tls13_hkdf_expand_label(hs_secret, b"s hs traffic", transcript_hash, digest_len, hash_alg)
    key = _tls13_hkdf_expand_label(s_hs_traffic, b"key", b"", key_len, hash_alg)
    iv = _tls13_hkdf_expand_label(s_hs_traffic, b"iv", b"", 12, hash_alg)
    aead: AESGCM | ChaCha20Poly1305 = ChaCha20Poly1305(key) if cipher_id == 0x1303 else AESGCM(key)

    seq = 0
    hs_buf = bytearray()
    for _ in range(16):
        hdr = _recv_exact(sock, 5)
        if len(hdr) < 5:
            break
        ctype, _, rlen = struct.unpack("!BHH", hdr)
        if rlen > 32768:
            break
        rec_body = _recv_exact(sock, rlen)
        if len(rec_body) < rlen:
            break
        if ctype == 20:
            continue
        if ctype != 23:
            break
        nonce = (int.from_bytes(iv, "big") ^ seq).to_bytes(12, "big")
        seq += 1
        try:
            inner = aead.decrypt(nonce, rec_body, hdr)
        except InvalidTag:
            break
        stripped = inner.rstrip(b"\x00")
        if not stripped:
            continue
        inner_type = stripped[-1]
        if inner_type != _TLS_HANDSHAKE_CONTENT_TYPE:
            continue
        hs_buf.extend(stripped[:-1])
        pos = 0
        while pos + 4 <= len(hs_buf):
            msg_type = hs_buf[pos]
            msg_len = int.from_bytes(hs_buf[pos + 1 : pos + 4], "big")
            if pos + 4 + msg_len > len(hs_buf):
                break
            msg_body = bytes(hs_buf[pos + 4 : pos + 4 + msg_len])
            pos += 4 + msg_len
            if msg_type == 8 and len(msg_body) >= 2:
                ext_len = struct.unpack("!H", msg_body[:2])[0]
                return msg_body[2 : 2 + ext_len]
    return None


def _probe_tls13_group_details(
    host: str, port: int, timeout: float
) -> tuple[str | None, str | None, str | None, bool, int]:
    client_hello = build_tls13_client_hello(host)
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(client_hello)
        header = _recv_exact(sock, 5)
        if len(header) < 5:
            return None, None, None, False, len(client_hello)
        content_type, _, record_len = struct.unpack("!BHH", header)
        if content_type != _TLS_HANDSHAKE_CONTENT_TYPE or record_len > 32768:
            return None, None, None, False, len(client_hello)
        payload = _recv_exact(sock, record_len)
        tls_ver, group, cipher, is_hrr = parse_server_hello_details(header + payload)
        return tls_ver, group, cipher, is_hrr, len(client_hello)


def _probe_tls13_group(
    host: str, port: int, timeout: float
) -> tuple[str | None, str | None, str | None] | tuple[str | None, str | None, str | None, bool, int]:
    return _probe_tls13_group_details(host, port, timeout)


def _extract_cert_chain_metrics(tls_sock: ssl.SSLSocket) -> tuple[int | None, int | None]:
    chain_getter = getattr(tls_sock, "get_verified_chain", None)
    if callable(chain_getter):
        raw_chain = chain_getter()
        if isinstance(raw_chain, (list, tuple)):
            der_certs = [c for c in raw_chain if isinstance(c, (bytes, bytearray)) and len(c) > 0]
            if der_certs:
                return len(der_certs), sum(len(c) for c in der_certs)

    peercert_getter = getattr(tls_sock, "getpeercert", None)
    if callable(peercert_getter):
        leaf_der = peercert_getter(binary_form=True)
        if isinstance(leaf_der, (bytes, bytearray)) and len(leaf_der) > 0:
            return 1, len(leaf_der)

    return None, None


def _extract_tls_socket_info(tls_sock: ssl.SSLSocket) -> tuple[str, str, str | None]:
    tls_version = tls_sock.version() or "unknown"
    cipher_info = tls_sock.cipher()
    cipher_suite = cipher_info[0] if cipher_info else "unknown"
    group_getter = getattr(tls_sock, "group", None)
    native_group = group_getter() if callable(group_getter) else None
    return tls_version, cipher_suite, native_group


def _ssl_handshake(
    host: str,
    port: int,
    timeout: float,
    *,
    insecure: bool = False,
    ca_bundle: str | None = None,
) -> tuple[str, str, str | None, int | None, int | None]:
    context = ssl.create_default_context(cafile=ca_bundle) if ca_bundle else ssl.create_default_context()
    if insecure:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as raw_sock:
        raw_sock.settimeout(timeout)
        with context.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
            tls_version, cipher_suite, native_group = _extract_tls_socket_info(tls_sock)
            chain_certs, classical_cert_bytes = _extract_cert_chain_metrics(tls_sock)
            return tls_version, cipher_suite, native_group, chain_certs, classical_cert_bytes


def _infer_classical_group(cipher_suite: str) -> str:
    upper = cipher_suite.upper()
    if "ECDHE" in upper:
        return "ECDHE"
    if "DHE" in upper:
        return "DHE"
    if "RSA" in upper:
        return "RSA"
    return "unknown"


def _build_inconclusive_result(
    host: str, port: int, protocol: str, client_hello_bytes: int, exc: Exception
) -> TLSProbeResult:
    return TLSProbeResult(
        host=host,
        port=port,
        tls_version="unknown",
        negotiated_group="unknown",
        cipher_suite="unknown",
        pqc_hybrid_supported=False,
        classical_fallback_detected=False,
        severity=ProbeSeverity.MEDIUM,
        protocol=protocol,
        status=ProbeStatus.INCONCLUSIVE,
        client_hello_bytes=client_hello_bytes,
        mtu_exceeded=client_hello_bytes > SINGLE_PACKET_MSS,
        hello_retry_requested=False,
        supported_groups=(),
        error=str(exc),
    )


def estimate_cert_chain_budget(
    chain_certs: int = 3,
    *,
    pqc_algorithm: str = "ML-DSA-44",
    classical_bytes: int | None = None,
    include_sct: bool = True,
) -> CertChainBudget:
    if chain_certs < 1:
        raise ValueError("chain_certs must be at least 1")
    normalized_alg = pqc_algorithm.upper()
    if normalized_alg not in _PQC_CERT_SIG_BYTES:
        raise ValueError(f"Unsupported PQC signature algorithm: {pqc_algorithm}")

    pk_bytes, sig_bytes = _PQC_CERT_SIG_BYTES[normalized_alg]
    sct_bytes = 300 if include_sct else 0
    resolved_classical = (
        classical_bytes if classical_bytes is not None else (chain_certs * 650 + sct_bytes)
    )
    estimated_pqc = chain_certs * (pk_bytes + sig_bytes + 400) + sct_bytes
    return CertChainBudget(
        signature_algorithm=normalized_alg,
        chain_certs=chain_certs,
        classical_bytes=resolved_classical,
        estimated_pqc_bytes=estimated_pqc,
        delta_bytes=estimated_pqc - resolved_classical,
        bloat_risk=estimated_pqc > CERT_CHAIN_BLOAT_THRESHOLD_BYTES,
        threshold_bytes=CERT_CHAIN_BLOAT_THRESHOLD_BYTES,
    )


def _finalize_tls_result(
    host: str,
    port: int,
    tls_version: str,
    negotiated_group: str,
    cipher_suite: str,
    *,
    protocol: str,
    client_hello_bytes: int,
    is_hrr: bool,
    cert_sig_alg: str = "ML-DSA-44",
    chain_certs: int | None = None,
    classical_cert_bytes: int | None = None,
    mtc_supported: bool = False,
    mtc_mode: str = "none",
    trust_anchor_ids: tuple[str, ...] = (),
) -> TLSProbeResult:
    is_tls13 = tls_version == "TLSv1.3"
    pqc_hybrid_supported = is_tls13 and is_pqc_hybrid_group(negotiated_group)
    classical_fallback_detected = not pqc_hybrid_supported
    resolved_chain_certs = chain_certs if chain_certs is not None else 3
    cert_budget = estimate_cert_chain_budget(
        chain_certs=resolved_chain_certs,
        pqc_algorithm=cert_sig_alg,
        classical_bytes=classical_cert_bytes,
    )
    bloat_risk = False if mtc_supported else cert_budget.bloat_risk

    if pqc_hybrid_supported:
        severity = ProbeSeverity.NONE
        status = ProbeStatus.SUPPORTED if is_hrr else ProbeStatus.NEGOTIATED
        supported_groups = (negotiated_group,)
    elif not is_tls13:
        severity = ProbeSeverity.CRITICAL
        status = ProbeStatus.CLASSICAL_FALLBACK
        supported_groups = ()
    else:
        severity = ProbeSeverity.HIGH
        status = ProbeStatus.CLASSICAL_FALLBACK
        supported_groups = ()

    return TLSProbeResult(
        host=host,
        port=port,
        tls_version=tls_version,
        negotiated_group=negotiated_group,
        cipher_suite=cipher_suite,
        pqc_hybrid_supported=pqc_hybrid_supported,
        classical_fallback_detected=classical_fallback_detected,
        severity=severity,
        protocol=protocol,
        status=status,
        client_hello_bytes=client_hello_bytes,
        mtu_exceeded=client_hello_bytes > SINGLE_PACKET_MSS,
        hello_retry_requested=is_hrr,
        supported_groups=supported_groups,
        classical_cert_chain_bytes=cert_budget.classical_bytes,
        estimated_pqc_cert_chain_bytes=cert_budget.estimated_pqc_bytes,
        cert_chain_bloat_risk=bloat_risk,
        signature_algorithm=cert_budget.signature_algorithm,
        mtc_supported=mtc_supported,
        mtc_mode=mtc_mode,
        trust_anchor_ids=trust_anchor_ids,
    )


def _probe_mtc_extensions_via_x25519(
    host: str,
    port: int,
    timeout: float,
    trust_anchor_ids: tuple[bytes, ...],
) -> tuple[bool, str, tuple[str, ...]]:
    ch, priv = build_tls13_client_hello_with_key(
        host,
        include_trust_anchors=True,
        trust_anchor_ids=trust_anchor_ids,
        classical_only_share=True,
    )
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(ch)
        header = _recv_exact(sock, 5)
        if len(header) < 5:
            return False, "none", ()
        ctype, _, rlen = struct.unpack("!BHH", header)
        if ctype != _TLS_HANDSHAKE_CONTENT_TYPE or rlen > 32768:
            return False, "none", ()
        payload = _recv_exact(sock, rlen)
        ee_exts = _decrypt_encrypted_extensions(sock, ch, header + payload, priv)
        if ee_exts is not None:
            return parse_mtc_server_extensions(ee_exts)
    return False, "none", ()


def _probe_mtc_handshake(
    host: str,
    port: int,
    timeout: float,
    trust_anchor_ids: tuple[bytes, ...] = (),
) -> tuple[str, str, str, bool, int, bool, str, tuple[str, ...]]:
    client_hello, client_priv = build_tls13_client_hello_with_key(
        host,
        include_trust_anchors=True,
        trust_anchor_ids=trust_anchor_ids,
    )
    tls_ver: str | None = None
    group: str | None = None
    cipher: str | None = None
    is_hrr = False
    mtc_supported = False
    mtc_mode = "none"
    parsed_anchors: tuple[str, ...] = ()

    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(client_hello)
        header = _recv_exact(sock, 5)
        if len(header) == 5:
            content_type, _, record_len = struct.unpack("!BHH", header)
            if content_type == _TLS_HANDSHAKE_CONTENT_TYPE and record_len <= 32768:
                payload = _recv_exact(sock, record_len)
                record = header + payload
                tls_ver, group, cipher, is_hrr = parse_server_hello_details(record)
                ee_exts = _decrypt_encrypted_extensions(sock, client_hello, record, client_priv)
                if ee_exts is not None:
                    mtc_supported, mtc_mode, parsed_anchors = parse_mtc_server_extensions(ee_exts)
                elif len(payload) >= 42:
                    pos = 4 + 2 + 32
                    sid_len = payload[pos]
                    pos += 1 + sid_len + 3
                    if pos + 2 <= len(payload):
                        ext_len = struct.unpack("!H", payload[pos : pos + 2])[0]
                        pos += 2
                        mtc_supported, mtc_mode, parsed_anchors = parse_mtc_server_extensions(
                            payload[pos : pos + ext_len]
                        )

    if not mtc_supported and tls_ver == "TLSv1.3" and is_pqc_hybrid_group(group):
        try:
            mtc_supported, mtc_mode, parsed_anchors = _probe_mtc_extensions_via_x25519(
                host, port, timeout, trust_anchor_ids
            )
        except (OSError, TimeoutError, ValueError):
            pass

    return (
        tls_ver or "TLSv1.2",
        group or _infer_classical_group(cipher or "unknown"),
        cipher or "unknown",
        is_hrr,
        len(client_hello),
        mtc_supported,
        mtc_mode,
        parsed_anchors,
    )


def probe_mtc(
    host: str,
    port: int = 443,
    timeout: float = 5.0,
    *,
    cert_sig_alg: str = "ML-DSA-44",
    trust_anchor_ids: tuple[bytes, ...] = (),
    insecure: bool = False,
    ca_bundle: str | None = None,
) -> TLSProbeResult:
    try:
        (
            tls_version,
            negotiated_group,
            cipher_suite,
            is_hrr,
            client_hello_bytes,
            mtc_supported,
            mtc_mode,
            parsed_anchors,
        ) = _probe_mtc_handshake(host, port, timeout, trust_anchor_ids=trust_anchor_ids)
    except (OSError, TimeoutError, ValueError) as exc:
        client_hello_bytes = len(
            build_tls13_client_hello(
                host,
                include_trust_anchors=True,
                trust_anchor_ids=trust_anchor_ids,
            )
        )
        return _build_inconclusive_result(host, port, "tls", client_hello_bytes, exc)

    chain_certs: int | None = None
    classical_cert_bytes: int | None = None
    if not mtc_supported:
        try:
            hs_kwargs: dict[str, object] = {}
            if insecure:
                hs_kwargs["insecure"] = True
            if ca_bundle is not None:
                hs_kwargs["ca_bundle"] = ca_bundle
            raw_hs = _ssl_handshake(host, port, timeout, **hs_kwargs)
            if len(raw_hs) == 5:
                chain_certs, classical_cert_bytes = raw_hs[3], raw_hs[4]
        except (OSError, ssl.SSLError, TimeoutError):
            pass

    return _finalize_tls_result(
        host,
        port,
        tls_version,
        negotiated_group,
        cipher_suite,
        protocol="tls",
        client_hello_bytes=client_hello_bytes,
        is_hrr=is_hrr,
        cert_sig_alg=cert_sig_alg,
        chain_certs=chain_certs,
        classical_cert_bytes=classical_cert_bytes,
        mtc_supported=mtc_supported,
        mtc_mode=mtc_mode,
        trust_anchor_ids=parsed_anchors,
    )


def probe_tls(
    host: str,
    port: int = 443,
    timeout: float = 5.0,
    *,
    cert_sig_alg: str = "ML-DSA-44",
    insecure: bool = False,
    ca_bundle: str | None = None,
) -> TLSProbeResult:
    client_hello_bytes = len(build_tls13_client_hello(host))
    try:
        hs_kwargs: dict[str, object] = {}
        if insecure:
            hs_kwargs["insecure"] = True
        if ca_bundle is not None:
            hs_kwargs["ca_bundle"] = ca_bundle
        raw_hs = _ssl_handshake(host, port, timeout, **hs_kwargs)
    except (OSError, ssl.SSLError, TimeoutError) as exc:
        return _build_inconclusive_result(host, port, "tls", client_hello_bytes, exc)

    if len(raw_hs) == 5:
        tls_version, cipher_suite, negotiated_group, chain_certs, classical_cert_bytes = raw_hs
    else:
        tls_version, cipher_suite, negotiated_group = raw_hs
        chain_certs, classical_cert_bytes = None, None

    is_hrr = False
    if tls_version == "TLSv1.3" and not is_pqc_hybrid_group(negotiated_group):
        try:
            raw = _probe_tls13_group(host, port, timeout)
            if len(raw) == 5:
                raw_ver, raw_group, raw_cipher, is_hrr, client_hello_bytes = raw
            else:
                raw_ver, raw_group, raw_cipher = raw
            if raw_ver:
                tls_version = raw_ver
            if raw_group:
                negotiated_group = raw_group
            if raw_cipher and cipher_suite == "unknown":
                cipher_suite = raw_cipher
        except (OSError, TimeoutError) as exc:
            if not negotiated_group:
                return _build_inconclusive_result(host, port, "tls", client_hello_bytes, exc)

    if not negotiated_group:
        negotiated_group = _infer_classical_group(cipher_suite)

    return _finalize_tls_result(
        host,
        port,
        tls_version,
        negotiated_group,
        cipher_suite,
        protocol="tls",
        client_hello_bytes=client_hello_bytes,
        is_hrr=is_hrr,
        cert_sig_alg=cert_sig_alg,
        chain_certs=chain_certs,
        classical_cert_bytes=classical_cert_bytes,
    )


def _read_ssh_line(sock: socket.socket) -> str:
    buf = bytearray()
    while len(buf) < 512:
        ch = sock.recv(1)
        if not ch:
            break
        buf.extend(ch)
        if buf.endswith(b"\n"):
            break
    return bytes(buf).decode("ascii", errors="replace").strip()


def _parse_ssh_kexinit(payload: bytes) -> list[str]:
    if len(payload) < 21 or payload[0] != 20:
        return []
    name_len = struct.unpack("!I", payload[17:21])[0]
    raw_names = payload[21 : 21 + name_len].decode("ascii", errors="replace")
    return [name.strip() for name in raw_names.split(",") if name.strip()]


def _build_ssh_probe_result(
    host: str, port: int, banner: str, kex_algs: list[str]
) -> TLSProbeResult:
    pqc_kex = tuple(alg for alg in kex_algs if alg.lower().startswith(_SSH_PQC_KEX_PREFIXES))
    pqc_supported = bool(pqc_kex)
    preferred = pqc_kex[0] if pqc_supported else kex_algs[0]
    status = (
        ProbeStatus.NEGOTIATED
        if kex_algs[0].lower().startswith(_SSH_PQC_KEX_PREFIXES)
        else (ProbeStatus.SUPPORTED if pqc_supported else ProbeStatus.CLASSICAL_FALLBACK)
    )

    return TLSProbeResult(
        host=host,
        port=port,
        tls_version=banner,
        negotiated_group=preferred,
        cipher_suite="ssh-kex",
        pqc_hybrid_supported=pqc_supported,
        classical_fallback_detected=not pqc_supported,
        severity=ProbeSeverity.NONE if pqc_supported else ProbeSeverity.HIGH,
        protocol="ssh",
        status=status,
        supported_groups=pqc_kex,
    )


def probe_ssh(host: str, port: int = 22, timeout: float = 5.0) -> TLSProbeResult:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            banner = _read_ssh_line(sock)
            if not banner.startswith("SSH-"):
                return _build_inconclusive_result(host, port, "ssh", 0, ValueError("Missing SSH banner"))
            sock.sendall(b"SSH-2.0-PQGuard_0.3\r\n")
            header = _recv_exact(sock, 5)
            if len(header) < 5:
                return _build_inconclusive_result(host, port, "ssh", 0, ValueError("Truncated SSH packet header"))
            packet_len, padding_len = struct.unpack("!IB", header)
            if packet_len < 2 or packet_len > 65536:
                return _build_inconclusive_result(host, port, "ssh", 0, ValueError("Invalid SSH packet length"))
            body = _recv_exact(sock, packet_len - 1)
            payload_len = max(0, len(body) - padding_len)
            kex_algs = _parse_ssh_kexinit(body[:payload_len])
    except (OSError, TimeoutError, ValueError) as exc:
        return _build_inconclusive_result(host, port, "ssh", 0, exc)

    if not kex_algs:
        return _build_inconclusive_result(host, port, "ssh", 0, ValueError("No SSH KEX algorithms advertised"))

    return _build_ssh_probe_result(host, port, banner, kex_algs)


def _recv_text_chunk(sock: socket.socket) -> str:
    return sock.recv(4096).decode("ascii", errors="replace")


def probe_starttls(
    host: str,
    port: int = 587,
    timeout: float = 5.0,
    *,
    starttls_protocol: str = "smtp",
    cert_sig_alg: str = "ML-DSA-44",
) -> TLSProbeResult:
    client_hello_bytes = len(build_tls13_client_hello(host))
    mode = starttls_protocol.lower()
    if mode not in {"smtp", "imap"}:
        raise ValueError(f"Unsupported STARTTLS protocol: {starttls_protocol}")

    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            raw_sock.settimeout(timeout)
            greeting = _recv_text_chunk(raw_sock)
            if mode == "smtp":
                if not greeting.startswith("220"):
                    return _build_inconclusive_result(host, port, "starttls", client_hello_bytes, ValueError("Unexpected SMTP greeting"))
                raw_sock.sendall(b"EHLO pqguard.local\r\n")
                ehlo_resp = _recv_text_chunk(raw_sock)
                if "STARTTLS" not in ehlo_resp.upper():
                    return _build_inconclusive_result(host, port, "starttls", client_hello_bytes, ValueError("SMTP server does not advertise STARTTLS"))
                raw_sock.sendall(b"STARTTLS\r\n")
                ready = _recv_text_chunk(raw_sock)
                if not ready.startswith("220"):
                    return _build_inconclusive_result(host, port, "starttls", client_hello_bytes, ValueError("SMTP STARTTLS rejected"))
            else:
                if "* OK" not in greeting.upper():
                    return _build_inconclusive_result(host, port, "starttls", client_hello_bytes, ValueError("Unexpected IMAP greeting"))
                raw_sock.sendall(b"a1 STARTTLS\r\n")
                ready = _recv_text_chunk(raw_sock)
                if "A1 OK" not in ready.upper():
                    return _build_inconclusive_result(host, port, "starttls", client_hello_bytes, ValueError("IMAP STARTTLS rejected"))

            with context.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                tls_version, cipher_suite, negotiated_group = _extract_tls_socket_info(tls_sock)
                chain_certs, classical_cert_bytes = _extract_cert_chain_metrics(tls_sock)
    except (OSError, ssl.SSLError, TimeoutError, ValueError) as exc:
        return _build_inconclusive_result(host, port, "starttls", client_hello_bytes, exc)

    if not negotiated_group:
        negotiated_group = _infer_classical_group(cipher_suite)

    return _finalize_tls_result(
        host,
        port,
        tls_version,
        negotiated_group,
        cipher_suite,
        protocol="starttls",
        client_hello_bytes=client_hello_bytes,
        is_hrr=False,
        cert_sig_alg=cert_sig_alg,
        chain_certs=chain_certs,
        classical_cert_bytes=classical_cert_bytes,
    )


def _extract_ip_tcp_payload(frame: bytes, link_type: int) -> tuple[str, int, str, int, bytes] | None:
    offset = 0
    if link_type == 1:
        if len(frame) < 14:
            return None
        ethertype = struct.unpack("!H", frame[12:14])[0]
        offset = 14
        if ethertype == 0x8100 and len(frame) >= 18:
            ethertype = struct.unpack("!H", frame[16:18])[0]
            offset = 18
        if ethertype not in {0x0800, 0x86DD}:
            return None
    elif link_type == 0:
        if len(frame) < 4:
            return None
        offset = 4
    elif link_type != 101:
        return None

    if offset >= len(frame):
        return None
    version = frame[offset] >> 4
    if version == 4:
        if len(frame) < offset + 20:
            return None
        ihl = (frame[offset] & 0x0F) * 4
        if ihl < 20 or len(frame) < offset + ihl or frame[offset + 9] != 6:
            return None
        src_ip = socket.inet_ntop(socket.AF_INET, frame[offset + 12 : offset + 16])
        dst_ip = socket.inet_ntop(socket.AF_INET, frame[offset + 16 : offset + 20])
        tcp_offset = offset + ihl
    elif version == 6:
        if len(frame) < offset + 40 or frame[offset + 6] != 6:
            return None
        src_ip = socket.inet_ntop(socket.AF_INET6, frame[offset + 8 : offset + 24])
        dst_ip = socket.inet_ntop(socket.AF_INET6, frame[offset + 24 : offset + 40])
        tcp_offset = offset + 40
    else:
        return None

    if len(frame) < tcp_offset + 20:
        return None
    src_port, dst_port = struct.unpack("!HH", frame[tcp_offset : tcp_offset + 4])
    tcp_hdr_len = (frame[tcp_offset + 12] >> 4) * 4
    if tcp_hdr_len < 20 or len(frame) < tcp_offset + tcp_hdr_len:
        return None
    return src_ip, src_port, dst_ip, dst_port, frame[tcp_offset + tcp_hdr_len :]


def _iter_pcap_frames(raw: bytes) -> list[tuple[int, bytes]]:
    if len(raw) < 4:
        raise ValueError("Empty or invalid capture file.")
    magic_le = struct.unpack("<I", raw[:4])[0]
    if magic_le in {0xA1B2C3D4, 0xA1B23C4D, 0xD4C3B2A1, 0x4D3CB2A1}:
        if len(raw) < 24:
            raise ValueError("Truncated PCAP global header.")
        endian = "<" if magic_le in {0xA1B2C3D4, 0xA1B23C4D} else ">"
        link_type = struct.unpack(f"{endian}I", raw[20:24])[0]
        pos = 24
        frames: list[tuple[int, bytes]] = []
        while pos + 16 <= len(raw):
            _, _, incl_len, _ = struct.unpack(f"{endian}IIII", raw[pos : pos + 16])
            pos += 16
            if pos + incl_len > len(raw):
                break
            frames.append((link_type, raw[pos : pos + incl_len]))
            pos += incl_len
        return frames

    if magic_le == 0x0A0D0D0A:
        if len(raw) < 28:
            raise ValueError("Truncated PCAPNG section header.")
        bom = struct.unpack("<I", raw[8:12])[0]
        endian = "<" if bom == 0x1A2B3C4D else ">"
        pos = 0
        link_types: list[int] = []
        frames = []
        while pos + 12 <= len(raw):
            block_type, total_len = struct.unpack(f"{endian}II", raw[pos : pos + 8])
            if total_len < 12 or pos + total_len > len(raw):
                break
            body = raw[pos + 8 : pos + total_len - 4]
            if block_type == 0x00000001 and len(body) >= 2:
                link_types.append(struct.unpack(f"{endian}H", body[:2])[0])
            elif block_type == 0x00000006 and len(body) >= 20:
                iface_id, _, _, cap_len, _ = struct.unpack(f"{endian}IIIII", body[:20])
                lt = link_types[iface_id] if iface_id < len(link_types) else 1
                frames.append((lt, body[20 : 20 + cap_len]))
            elif block_type == 0x00000003 and len(body) >= 4:
                lt = link_types[0] if link_types else 1
                frames.append((lt, body[4:]))
            pos += total_len
        return frames

    raise ValueError("Unrecognized PCAP/PCAPNG file signature.")


def _iter_tls_records(payload: bytes) -> list[bytes]:
    records: list[bytes] = []
    pos = 0
    while pos + 5 <= len(payload):
        content_type = payload[pos]
        rec_len = struct.unpack("!H", payload[pos + 3 : pos + 5])[0]
        if content_type != _TLS_HANDSHAKE_CONTENT_TYPE or pos + 5 + rec_len > len(payload):
            break
        records.append(payload[pos : pos + 5 + rec_len])
        pos += 5 + rec_len
    return records


def _parse_ssh_stream(stream: bytes) -> tuple[str | None, list[str]]:
    banner: str | None = None
    pos = 0
    if stream.startswith(b"SSH-"):
        newline = stream.find(b"\n")
        if newline == -1:
            return stream.decode("ascii", errors="replace").strip(), []
        banner = stream[:newline].decode("ascii", errors="replace").strip()
        pos = newline + 1

    while pos + 5 <= len(stream):
        packet_len, padding_len = struct.unpack("!IB", stream[pos : pos + 5])
        if packet_len < 2 or packet_len > 65536 or pos + 4 + packet_len > len(stream):
            break
        if padding_len >= packet_len - 1:
            break
        payload = stream[pos + 5 : pos + 4 + packet_len - padding_len]
        if payload and payload[0] == 20:
            kex_algs = _parse_ssh_kexinit(payload)
            if kex_algs:
                return banner, kex_algs
        pos += 4 + packet_len
    return banner, []


def _is_ssh_server_flow(
    flow: tuple[str, int, str, int], parsed_flows: dict[tuple[str, int, str, int], tuple[str | None, list[str]]]
) -> bool:
    src_ip, src_port, dst_ip, dst_port = flow
    reverse = (dst_ip, dst_port, src_ip, src_port)
    if reverse in parsed_flows:
        if src_port == 22 and dst_port != 22:
            return True
        if dst_port == 22 and src_port != 22:
            return False
        if src_port in {22, 2222} and dst_port not in {22, 2222}:
            return True
        if dst_port in {22, 2222} and src_port not in {22, 2222}:
            return False
        return src_port < dst_port
    if dst_port == 22 and src_port != 22:
        return False
    return True


def probe_pcap(
    pcap_path: str | Path, *, cert_sig_alg: str = "ML-DSA-44"
) -> list[TLSProbeResult]:
    path = Path(pcap_path)
    if not path.is_file():
        raise FileNotFoundError(f"Capture file not found: {pcap_path}")

    frames = _iter_pcap_frames(path.read_bytes())
    client_hello_sizes: dict[tuple[str, int, str, int], int] = {}
    tcp_streams: dict[tuple[str, int, str, int], bytearray] = {}
    results: list[TLSProbeResult] = []
    seen_endpoints: set[tuple[str, int, str, bool]] = set()

    for link_type, frame in frames:
        parsed = _extract_ip_tcp_payload(frame, link_type)
        if parsed is None:
            continue
        src_ip, src_port, dst_ip, dst_port, payload = parsed
        if payload:
            flow_key = (src_ip, src_port, dst_ip, dst_port)
            tcp_streams.setdefault(flow_key, bytearray()).extend(payload)

    for (src_ip, src_port, dst_ip, dst_port), stream in tcp_streams.items():
        for record in _iter_tls_records(bytes(stream)):
            if len(record) < 6:
                continue
            hs_type = record[5]
            if hs_type == 1:
                client_hello_sizes[(src_ip, src_port, dst_ip, dst_port)] = len(record)

    for (src_ip, src_port, dst_ip, dst_port), stream in tcp_streams.items():
        for record in _iter_tls_records(bytes(stream)):
            if len(record) < 6 or record[5] != 2:
                continue
            tls_ver, group, cipher, is_hrr = parse_server_hello_details(record)
            if cipher is None and tls_ver is None and group is None:
                continue
            resolved_ver = tls_ver or "TLSv1.2"
            resolved_cipher = cipher or "unknown"
            resolved_group = group or _infer_classical_group(resolved_cipher)
            dedup_key = (src_ip, src_port, resolved_group, is_hrr)
            if dedup_key in seen_endpoints:
                continue
            seen_endpoints.add(dedup_key)
            ch_len = client_hello_sizes.get((dst_ip, dst_port, src_ip, src_port), 0)
            results.append(
                _finalize_tls_result(
                    src_ip,
                    src_port,
                    resolved_ver,
                    resolved_group,
                    resolved_cipher,
                    protocol="pcap",
                    client_hello_bytes=ch_len,
                    is_hrr=is_hrr,
                    cert_sig_alg=cert_sig_alg,
                )
            )

    ssh_parsed: dict[tuple[str, int, str, int], tuple[str | None, list[str]]] = {}
    for flow, stream in tcp_streams.items():
        banner, kex_algs = _parse_ssh_stream(bytes(stream))
        if kex_algs:
            ssh_parsed[flow] = (banner, kex_algs)

    seen_ssh: set[tuple[str, int, tuple[str, ...]]] = set()
    for flow, (banner, kex_algs) in ssh_parsed.items():
        if not _is_ssh_server_flow(flow, ssh_parsed):
            continue
        src_ip, src_port, _, _ = flow
        dedup_ssh = (src_ip, src_port, tuple(kex_algs))
        if dedup_ssh in seen_ssh:
            continue
        seen_ssh.add(dedup_ssh)
        results.append(
            _build_ssh_probe_result(
                src_ip,
                src_port,
                banner or "SSH-2.0",
                kex_algs,
            )
        )
    return results


def parse_nmap_xml(xml_path: str | Path) -> list[tuple[str, int, str]]:
    path = Path(xml_path)
    if not path.is_file():
        raise FileNotFoundError(f"Nmap XML file not found: {xml_path}")
    tree = ET.parse(path)
    root = tree.getroot()
    targets: list[tuple[str, int, str]] = []
    seen: set[tuple[str, int, str]] = set()

    for host_el in root.findall("host"):
        hostname_el = host_el.find("./hostnames/hostname")
        host_name = hostname_el.attrib.get("name", "").strip() if hostname_el is not None else ""
        if not host_name:
            for addr_el in host_el.findall("address"):
                if addr_el.attrib.get("addrtype") in {"ipv4", "ipv6"}:
                    host_name = addr_el.attrib.get("addr", "").strip()
                    break
        if not host_name:
            continue

        for port_el in host_el.findall("./ports/port"):
            if port_el.attrib.get("protocol", "tcp") != "tcp":
                continue
            state_el = port_el.find("state")
            if state_el is None or state_el.attrib.get("state") != "open":
                continue
            port_id = int(port_el.attrib["portid"])
            svc_el = port_el.find("service")
            svc_name = svc_el.attrib.get("name", "").lower() if svc_el is not None else ""
            tunnel = svc_el.attrib.get("tunnel", "").lower() if svc_el is not None else ""

            if svc_name == "ssh" or port_id == 22:
                proto = "ssh"
            elif svc_name in {"smtp", "submission", "imap"} or port_id in {587, 143}:
                proto = "starttls"
            elif tunnel == "ssl" or svc_name in {"https", "ssl", "tls", "smtps", "imaps", "pop3s"} or port_id in {443, 8443, 465, 993, 995}:
                proto = "tls"
            else:
                continue

            entry = (host_name, port_id, proto)
            if entry not in seen:
                seen.add(entry)
                targets.append(entry)
    return targets


def parse_targets_file(
    targets_path: str | Path,
    *,
    default_port: int = 443,
    protocol: str = "tls",
) -> list[tuple[str, int, str]]:
    path = Path(targets_path)
    if not path.is_file():
        raise FileNotFoundError(f"Targets file not found: {targets_path}")

    targets: list[tuple[str, int, str]] = []
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        cleaned = raw_line.split("#", 1)[0].strip()
        if not cleaned:
            continue
        host, port = parse_target(cleaned, default_port=default_port)
        targets.append((host, port, protocol))
    return targets


def probe_targets(
    targets: list[tuple[str, int, str]],
    *,
    timeout: float = 5.0,
    cert_sig_alg: str | None = None,
    starttls_mode: str = "smtp",
    max_workers: int = 16,
    insecure: bool = False,
    ca_bundle: str | None = None,
    tls_probe_fn: Callable[..., TLSProbeResult] = probe_tls,
    ssh_probe_fn: Callable[..., TLSProbeResult] = probe_ssh,
    starttls_probe_fn: Callable[..., TLSProbeResult] = probe_starttls,
) -> list[TLSProbeResult]:
    if max_workers < 1:
        raise ValueError("max_workers must be at least 1")
    if not targets:
        return []

    extra_kwargs: dict[str, object] = {}
    if cert_sig_alg is not None:
        extra_kwargs["cert_sig_alg"] = cert_sig_alg
    tls_extra_kwargs: dict[str, object] = dict(extra_kwargs)
    if insecure:
        tls_extra_kwargs["insecure"] = True
    if ca_bundle is not None:
        tls_extra_kwargs["ca_bundle"] = ca_bundle

    def _run_target(item: tuple[str, int, str]) -> TLSProbeResult:
        host, port, proto = item
        if proto == "ssh":
            return ssh_probe_fn(host, port=port, timeout=timeout)
        if proto == "starttls":
            mode = "imap" if port == 143 else starttls_mode
            return starttls_probe_fn(
                host,
                port=port,
                timeout=timeout,
                starttls_protocol=mode,
                **extra_kwargs,
            )
        return tls_probe_fn(
            host,
            port=port,
            timeout=timeout,
            **tls_extra_kwargs,
        )

    if len(targets) == 1 or max_workers == 1:
        return [_run_target(item) for item in targets]

    with ThreadPoolExecutor(max_workers=min(max_workers, len(targets))) as executor:
        return list(executor.map(_run_target, targets))
