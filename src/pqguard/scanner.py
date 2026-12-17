import ast
from collections.abc import Callable
import io
import json
from pathlib import Path
import re
import tarfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs12

import tree_sitter
import tree_sitter_c
import tree_sitter_cpp
import tree_sitter_go
import tree_sitter_java
import tree_sitter_javascript
import tree_sitter_rust
import tree_sitter_typescript

from pqguard.models import CryptoFinding, EnvelopeContext, Language
from pqguard.policy import (
    filter_baseline_findings,
    filter_ignored_findings,
    find_ignore_file,
    load_ignore_rules,
)
from pqguard.rules import ALGORITHM_RULES

_EXTENSION_LANGUAGE: dict[str, Language] = {
    ".py": Language.PYTHON,
    ".c": Language.C,
    ".h": Language.C,
    ".cpp": Language.CPP,
    ".cc": Language.CPP,
    ".cxx": Language.CPP,
    ".hpp": Language.CPP,
    ".hh": Language.CPP,
    ".hxx": Language.CPP,
    ".rs": Language.RUST,
    ".go": Language.GO,
    ".js": Language.JAVASCRIPT,
    ".mjs": Language.JAVASCRIPT,
    ".cjs": Language.JAVASCRIPT,
    ".jsx": Language.JAVASCRIPT,
    ".ts": Language.TYPESCRIPT,
    ".tsx": Language.TYPESCRIPT,
    ".mts": Language.TYPESCRIPT,
    ".cts": Language.TYPESCRIPT,
    ".java": Language.JAVA,
}

_TS_PARSERS: dict[Language, tree_sitter.Parser] = {
    Language.C: tree_sitter.Parser(tree_sitter.Language(tree_sitter_c.language())),
    Language.CPP: tree_sitter.Parser(tree_sitter.Language(tree_sitter_cpp.language())),
    Language.RUST: tree_sitter.Parser(tree_sitter.Language(tree_sitter_rust.language())),
    Language.GO: tree_sitter.Parser(tree_sitter.Language(tree_sitter_go.language())),
    Language.JAVASCRIPT: tree_sitter.Parser(
        tree_sitter.Language(tree_sitter_javascript.language())
    ),
    Language.TYPESCRIPT: tree_sitter.Parser(
        tree_sitter.Language(tree_sitter_typescript.language_typescript())
    ),
    Language.JAVA: tree_sitter.Parser(tree_sitter.Language(tree_sitter_java.language())),
}
_TSX_PARSER = tree_sitter.Parser(
    tree_sitter.Language(tree_sitter_typescript.language_tsx())
)

_PYTHON_EXACT_SYMBOLS: dict[str, str] = {
    "hashlib.md5": "MD5",
    "hashlib.sha1": "SHA-1",
    "cryptography.hazmat.primitives.hashes.MD5": "MD5",
    "cryptography.hazmat.primitives.hashes.SHA1": "SHA-1",
    "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key": "RSA",
    "cryptography.hazmat.primitives.asymmetric.ec.generate_private_key": "ECC",
    "cryptography.hazmat.primitives.asymmetric.ec.ECDSA": "ECDSA",
    "cryptography.hazmat.primitives.asymmetric.ec.ECDH": "ECDH",
    "cryptography.hazmat.primitives.asymmetric.dsa.generate_private_key": "DSA",
    "cryptography.hazmat.primitives.asymmetric.dh.generate_parameters": "DH",
    "Crypto.PublicKey.RSA.generate": "RSA",
    "Crypto.PublicKey.RSA.import_key": "RSA",
    "Cryptodome.PublicKey.RSA.generate": "RSA",
    "Cryptodome.PublicKey.RSA.import_key": "RSA",
    "Crypto.PublicKey.ECC.generate": "ECC",
    "Cryptodome.PublicKey.ECC.generate": "ECC",
    "Crypto.PublicKey.DSA.generate": "DSA",
    "Cryptodome.PublicKey.DSA.generate": "DSA",
    "Crypto.Hash.MD5.new": "MD5",
    "Cryptodome.Hash.MD5.new": "MD5",
    "Crypto.Hash.SHA1.new": "SHA-1",
    "Cryptodome.Hash.SHA1.new": "SHA-1",
    "Crypto.Hash.SHA.new": "SHA-1",
    "Cryptodome.Hash.SHA.new": "SHA-1",
    "Crypto.Cipher.PKCS1_OAEP.new": "RSA",
    "Crypto.Signature.pkcs1_15.new": "RSA",
    "rsa.newkeys": "RSA",
    "rsa.encrypt": "RSA",
    "rsa.sign": "RSA",
    "ecdsa.SigningKey.generate": "ECDSA",
    "ecdsa.VerifyingKey.from_pem": "ECDSA",
    "cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey.generate": "EdDSA",
    "cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PublicKey.from_public_bytes": "EdDSA",
    "cryptography.hazmat.primitives.asymmetric.ed448.Ed448PrivateKey.generate": "EdDSA",
    "cryptography.hazmat.primitives.asymmetric.ed448.Ed448PublicKey.from_public_bytes": "EdDSA",
    "nacl.signing.SigningKey": "EdDSA",
    "nacl.signing.SigningKey.generate": "EdDSA",
}

_PYTHON_HASHLIB_NAMES: dict[str, str] = {
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha-1": "SHA-1",
    "ed25519": "EdDSA",
    "ed448": "EdDSA",
    "eddsa": "EdDSA",
    "edec": "EdDSA",
}

_C_CPP_SYMBOLS: dict[str, str] = {
    "RSA_new": "RSA",
    "RSA_generate_key": "RSA",
    "RSA_generate_key_ex": "RSA",
    "RSA_public_encrypt": "RSA",
    "RSA_private_decrypt": "RSA",
    "EVP_PKEY_RSA": "RSA",
    "EVP_RSA_gen": "RSA",
    "mbedtls_rsa_init": "RSA",
    "EC_KEY_new": "ECC",
    "EC_KEY_new_by_curve_name": "ECC",
    "EVP_PKEY_EC": "ECC",
    "EVP_EC_gen": "ECC",
    "ECDSA_sign": "ECDSA",
    "ECDSA_verify": "ECDSA",
    "mbedtls_ecdsa_init": "ECDSA",
    "ECDH_compute_key": "ECDH",
    "mbedtls_ecdh_init": "ECDH",
    "DSA_new": "DSA",
    "DSA_generate_parameters_ex": "DSA",
    "DSA_generate_key": "DSA",
    "DSA_sign": "DSA",
    "EVP_PKEY_DSA": "DSA",
    "DH_new": "DH",
    "DH_generate_parameters_ex": "DH",
    "DH_generate_key": "DH",
    "DH_compute_key": "DH",
    "EVP_PKEY_DH": "DH",
    "mbedtls_dhm_init": "DH",
    "MD5": "MD5",
    "MD5_Init": "MD5",
    "MD5_Update": "MD5",
    "MD5_Final": "MD5",
    "EVP_md5": "MD5",
    "mbedtls_md5": "MD5",
    "mbedtls_md5_init": "MD5",
    "SHA1": "SHA-1",
    "SHA1_Init": "SHA-1",
    "SHA1_Update": "SHA-1",
    "SHA1_Final": "SHA-1",
    "EVP_sha1": "SHA-1",
    "mbedtls_sha1": "SHA-1",
    "mbedtls_sha1_init": "SHA-1",
    "EVP_PKEY_ED25519": "EdDSA",
    "EVP_PKEY_ED448": "EdDSA",
    "crypto_sign_ed25519": "EdDSA",
}

_C_CPP_INCLUDE_HINTS: dict[str, str] = {
    "openssl/rsa.h": "RSA",
    "openssl/ecdsa.h": "ECDSA",
    "openssl/dsa.h": "DSA",
    "openssl/dh.h": "DH",
    "openssl/md5.h": "MD5",
    "botan/rsa.h": "RSA",
    "botan/ecdsa.h": "ECDSA",
    "botan/dh.h": "DH",
}

_RUST_SYMBOLS: dict[str, str] = {
    "RsaPrivateKey": "RSA",
    "RsaPublicKey": "RSA",
    "Pkcs1v15Encrypt": "RSA",
    "Pkcs1v15Sign": "RSA",
    "Oaep": "RSA",
    "SigningKey": "ECDSA",
    "VerifyingKey": "ECDSA",
    "EphemeralSecret": "ECDH",
    "ECDSA_P256_SHA256_ASN1_SIGNING": "ECDSA",
    "ECDH_P256": "ECDH",
    "DsaPrivateKey": "DSA",
    "DiffieHellman": "DH",
    "Md5": "MD5",
    "Sha1": "SHA-1",
    "SHA1_FOR_LEGACY_USE_ONLY": "SHA-1",
}

_RUST_SCOPED_PREFIXES: dict[str, str] = {
    "rsa::": "RSA",
    "ecdsa::": "ECDSA",
    "p256::ecdsa": "ECDSA",
    "p384::ecdsa": "ECDSA",
    "p521::ecdsa": "ECDSA",
    "k256::ecdsa": "ECDSA",
    "p256::ecdh": "ECDH",
    "p384::ecdh": "ECDH",
    "p521::ecdh": "ECDH",
    "k256::ecdh": "ECDH",
    "dsa::": "DSA",
    "md5::": "MD5",
    "sha1::": "SHA-1",
    "sike::": "SIKE",
    "sidh::": "SIDH",
    "kyber::": "KyberDraft",
    "pqc_kyber::": "KyberDraft",
    "ed25519_dalek::": "EdDSA",
    "ed25519::": "EdDSA",
}

_RUST_AMBIGUOUS_SYMBOLS: set[str] = {
    "SigningKey",
    "VerifyingKey",
    "EphemeralSecret",
    "Oaep",
}

_C_CPP_DISPATCH_ARG_INDEX: dict[str, int] = {
    "EVP_get_digestbyname": 0,
    "EVP_get_cipherbyname": 0,
    "gcry_md_map_name": 0,
    "gnutls_digest_get_id": 0,
    "EVP_MD_fetch": 1,
    "EVP_Q_digest": 1,
    "EVP_CIPHER_fetch": 1,
    "EVP_PKEY_CTX_new_from_name": 1,
}

_C_CPP_STRING_DISPATCH_CALLS: set[str] = set(_C_CPP_DISPATCH_ARG_INDEX)

_STRING_ALG_MAP: dict[str, str] = {
    "rsa": "RSA",
    "ecdsa": "ECDSA",
    "ecdh": "ECDH",
    "dsa": "DSA",
    "dh": "DH",
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha-1": "SHA-1",
    "ed25519": "EdDSA",
    "ed448": "EdDSA",
    "eddsa": "EdDSA",
    "edec": "EdDSA",
}

_PYTHON_STRONG_SYMMETRIC: dict[str, str] = {
    "cryptography.hazmat.primitives.ciphers.aead.AESGCM": "AESGCM",
    "cryptography.hazmat.primitives.ciphers.aead.ChaCha20Poly1305": "ChaCha20Poly1305",
    "cryptography.hazmat.primitives.ciphers.algorithms.AES256": "AES-256",
    "Crypto.Cipher.ChaCha20_Poly1305.new": "ChaCha20Poly1305",
    "Cryptodome.Cipher.ChaCha20_Poly1305.new": "ChaCha20Poly1305",
    "Crypto.Cipher.ChaCha20_Poly1305": "ChaCha20Poly1305",
    "Cryptodome.Cipher.ChaCha20_Poly1305": "ChaCha20Poly1305",
}

_PYTHON_WEAK_SYMMETRIC: dict[str, str] = {
    "cryptography.hazmat.primitives.ciphers.algorithms.TripleDES": "3DES",
    "cryptography.hazmat.primitives.ciphers.algorithms.ARC4": "RC4",
    "cryptography.hazmat.primitives.ciphers.algorithms.Blowfish": "Blowfish",
    "cryptography.hazmat.primitives.ciphers.algorithms.AES128": "AES-128",
    "Crypto.Cipher.DES.new": "DES",
    "Cryptodome.Cipher.DES.new": "DES",
    "Crypto.Cipher.DES": "DES",
    "Cryptodome.Cipher.DES": "DES",
    "Crypto.Cipher.DES3.new": "3DES",
    "Cryptodome.Cipher.DES3.new": "3DES",
    "Crypto.Cipher.DES3": "3DES",
    "Cryptodome.Cipher.DES3": "3DES",
    "Crypto.Cipher.ARC4.new": "RC4",
    "Cryptodome.Cipher.ARC4.new": "RC4",
    "Crypto.Cipher.ARC4": "RC4",
    "Cryptodome.Cipher.ARC4": "RC4",
    "Crypto.Cipher.Blowfish.new": "Blowfish",
    "Cryptodome.Cipher.Blowfish.new": "Blowfish",
    "Crypto.Cipher.Blowfish": "Blowfish",
    "Cryptodome.Cipher.Blowfish": "Blowfish",
}

_PYTHON_ASYM_ENC_SYMBOLS: set[str] = {
    "cryptography.hazmat.primitives.asymmetric.padding.OAEP",
    "Crypto.Cipher.PKCS1_OAEP.new",
    "Cryptodome.Cipher.PKCS1_OAEP.new",
    "Crypto.Cipher.PKCS1_v1_5.new",
    "Cryptodome.Cipher.PKCS1_v1_5.new",
    "rsa.encrypt",
    "rsa.decrypt",
}

_C_CPP_STRONG_SYMMETRIC: dict[str, str] = {
    "EVP_aes_256_gcm": "AES-256",
    "EVP_aes_256_cbc": "AES-256",
    "EVP_aes_256_ctr": "AES-256",
    "EVP_aes_256_cfb": "AES-256",
    "EVP_aes_256_ofb": "AES-256",
    "EVP_aes_256_ccm": "AES-256",
    "EVP_aes_256_xts": "AES-256",
    "EVP_chacha20_poly1305": "ChaCha20Poly1305",
    "mbedtls_chachapoly_init": "ChaCha20Poly1305",
    "mbedtls_chachapoly_crypt_and_tag": "ChaCha20Poly1305",
}

_C_CPP_WEAK_SYMMETRIC: dict[str, str] = {
    "EVP_aes_128_gcm": "AES-128",
    "EVP_aes_128_cbc": "AES-128",
    "EVP_aes_128_ctr": "AES-128",
    "EVP_aes_128_ecb": "AES-128",
    "EVP_des_cbc": "DES",
    "EVP_des_ecb": "DES",
    "EVP_des_ede3_cbc": "3DES",
    "EVP_des_ede3": "3DES",
    "EVP_rc4": "RC4",
    "EVP_bf_cbc": "Blowfish",
    "EVP_bf_ecb": "Blowfish",
    "DES_ecb_encrypt": "DES",
    "DES_cbc_encrypt": "DES",
    "DES_ede3_cbc_encrypt": "3DES",
    "DES_set_key": "DES",
    "RC4": "RC4",
    "RC4_set_key": "RC4",
    "BF_cbc_encrypt": "Blowfish",
    "BF_set_key": "Blowfish",
    "mbedtls_des_init": "DES",
    "mbedtls_des3_init": "3DES",
    "mbedtls_arc4_init": "RC4",
    "mbedtls_blowfish_init": "Blowfish",
}

_C_CPP_ASYM_ENC_SYMBOLS: set[str] = {
    "RSA_public_encrypt",
    "RSA_private_decrypt",
    "EVP_PKEY_encrypt",
    "EVP_PKEY_decrypt",
    "RSA_PKCS1_OAEP_PADDING",
    "mbedtls_rsa_pkcs1_encrypt",
    "mbedtls_rsa_pkcs1_decrypt",
    "mbedtls_rsa_rsaes_oaep_encrypt",
}

_STRING_STRONG_SYMMETRIC: dict[str, str] = {
    "aes-256-gcm": "AES-256",
    "aes-256-cbc": "AES-256",
    "aes-256-ctr": "AES-256",
    "aes256": "AES-256",
    "chacha20-poly1305": "ChaCha20Poly1305",
    "chacha20poly1305": "ChaCha20Poly1305",
}

_STRING_WEAK_SYMMETRIC: dict[str, str] = {
    "aes-128-gcm": "AES-128",
    "aes-128-cbc": "AES-128",
    "aes-128-ctr": "AES-128",
    "aes128": "AES-128",
    "des": "DES",
    "des-cbc": "DES",
    "des-ecb": "DES",
    "3des": "3DES",
    "des-ede3": "3DES",
    "des-ede3-cbc": "3DES",
    "rc4": "RC4",
    "arc4": "RC4",
    "blowfish": "Blowfish",
    "bf-cbc": "Blowfish",
    "bf-ecb": "Blowfish",
}

_RUST_STRONG_SYMMETRIC: dict[str, str] = {
    "Aes256Gcm": "AES-256",
    "Aes256": "AES-256",
    "AES_256_GCM": "AES-256",
    "ChaCha20Poly1305": "ChaCha20Poly1305",
    "CHACHA20_POLY1305": "ChaCha20Poly1305",
}

_RUST_WEAK_SYMMETRIC: dict[str, str] = {
    "Aes128Gcm": "AES-128",
    "Aes128": "AES-128",
    "AES_128_GCM": "AES-128",
    "TdesEde3": "3DES",
    "TripleDes": "3DES",
    "Blowfish": "Blowfish",
}

_RUST_SCOPED_WEAK_SYMMETRIC: dict[str, str] = {
    "des::": "DES",
    "rc4::": "RC4",
    "blowfish::": "Blowfish",
}

_RUST_ASYM_ENC_SYMBOLS: set[str] = {
    "Pkcs1v15Encrypt",
    "Oaep",
}

_TS_COMMENT_TYPES = {"comment", "line_comment", "block_comment"}

_GO_IMPORT_MAP: dict[str, str] = {
    "crypto/rsa": "RSA",
    "crypto/ecdsa": "ECDSA",
    "crypto/ecdh": "ECDH",
    "crypto/elliptic": "ECC",
    "crypto/dsa": "DSA",
    "crypto/md5": "MD5",
    "crypto/sha1": "SHA-1",
    "crypto/ed25519": "EdDSA",
}

_GO_PKG_MAP: dict[str, str] = {
    "rsa": "RSA",
    "ecdsa": "ECDSA",
    "ecdh": "ECDH",
    "elliptic": "ECC",
    "dsa": "DSA",
    "md5": "MD5",
    "sha1": "SHA-1",
    "ed25519": "EdDSA",
}

_JS_CLASSICAL_IMPORTS: dict[str, str] = {
    "node-rsa": "RSA",
    "jsrsasign": "RSA",
    "elliptic": "ECC",
}

_JS_DISPATCH_CALLS: set[str] = {
    "createHash",
    "createHmac",
    "createSign",
    "createVerify",
    "generateKeyPair",
    "generateKeyPairSync",
    "createCipheriv",
    "generateKey",
    "sign",
    "verify",
    "encrypt",
    "decrypt",
    "deriveKey",
    "digest",
}

_JAVA_DISPATCH_RECEIVERS: set[str] = {
    "KEM",
    "KDF",
    "KeyPairGenerator",
    "KeyGenerator",
    "KeyAgreement",
    "Signature",
    "Cipher",
    "MessageDigest",
}

_JAVA_BC_CLASS_MAP: dict[str, str] = {
    "RSAKeyPairGenerator": "RSA",
    "RSABlindedEngine": "RSA",
    "RSAEngine": "RSA",
    "OAEPEncoding": "RSA",
    "PKCS1Encoding": "RSA",
    "ECKeyPairGenerator": "ECC",
    "ECDSASigner": "ECDSA",
    "ECDHBasicAgreement": "ECDH",
    "ECDHCBasicAgreement": "ECDH",
    "DSAKeyPairGenerator": "DSA",
    "DSASigner": "DSA",
    "DHKeyPairGenerator": "DH",
    "DHBasicAgreement": "DH",
    "MD5Digest": "MD5",
    "SHA1Digest": "SHA-1",
    "KyberKeyPairGenerator": "KyberDraft",
    "KyberKEMGenerator": "KyberDraft",
    "HashMLDSASigner": "HashML-DSA",
    "Ed25519Signer": "EdDSA",
    "Ed448Signer": "EdDSA",
}

_JAVA_POSITIVE_PQC_CLASS_MAP: dict[str, str] = {
    "MLKEMKeyPairGenerator": "ML-KEM-768",
    "MLKEMGenerator": "ML-KEM-768",
    "MLDSAKeyPairGenerator": "ML-DSA-65",
    "MLDSASigner": "ML-DSA-65",
    "SLHDSAKeyPairGenerator": "SLH-DSA-SHA2-128s",
    "SLHDSASigner": "SLH-DSA-SHA2-128s",
}

_SAFE_PQC_SUBSTRINGS = (
    "ml-kem",
    "ml_kem",
    "mlkem",
    "ml-dsa",
    "ml_dsa",
    "mldsa",
    "slh-dsa",
    "slh_dsa",
    "slhdsa",
    "sha-256",
    "sha256",
    "sha-384",
    "sha384",
    "sha-512",
    "sha512",
    "sha3-256",
    "hkdf-sha256",
)


def _classify_crypto_string(raw_value: str, *, include_pqc: bool = False) -> str | None:
    lower = raw_value.strip().strip("\"'`").lower()
    if not lower:
        return None
    pqc_marker = _classify_pqc_marker(lower)
    if pqc_marker is not None:
        return pqc_marker
    if include_pqc:
        positive_pqc = _classify_positive_pqc(lower)
        if positive_pqc is not None:
            return positive_pqc
    if any(safe in lower for safe in _SAFE_PQC_SUBSTRINGS):
        return None
    if lower in _STRING_ALG_MAP:
        return _STRING_ALG_MAP[lower]
    if lower in {"dhkem", "xdh", "x25519", "x448"} or "ecdh" in lower:
        return "ECDH"
    if "ed25519" in lower or "ed448" in lower or "eddsa" in lower:
        return "EdDSA"
    if "ecdsa" in lower:
        return "ECDSA"
    if lower == "ec":
        return "ECC"
    if "rsa" in lower:
        return "RSA"
    if "dsa" in lower:
        return "DSA"
    if lower in {"dh", "diffiehellman"}:
        return "DH"
    if "md5" in lower:
        return "MD5"
    if "sha1" in lower or "sha-1" in lower:
        return "SHA-1"
    return None


def _make_finding(
    file_path: str,
    line_number: int,
    language: Language,
    algorithm: str,
    symbol: str,
    envelope_context: EnvelopeContext | None = None,
) -> CryptoFinding:
    rule = ALGORITHM_RULES[algorithm]
    return CryptoFinding(
        file_path=file_path,
        line_number=line_number,
        language=language,
        algorithm=algorithm,
        primitive_type=rule.primitive_type,
        quantum_risk=rule.quantum_risk,
        symbol=symbol,
        recommendation=rule.recommendation,
        envelope_context=envelope_context or EnvelopeContext(),
    )


def _deduplicate(findings: list[CryptoFinding]) -> list[CryptoFinding]:
    seen: set[tuple[str, int, str]] = set()
    unique: list[CryptoFinding] = []
    for item in findings:
        key = (item.file_path, item.line_number, item.algorithm)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


class _EnvelopeAccumulator:
    def __init__(self) -> None:
        self._strong: list[str] = []
        self._weak: list[str] = []
        self.has_asymmetric_encryption = False

    def add_strong(self, cipher: str) -> None:
        if cipher not in self._strong:
            self._strong.append(cipher)

    def add_weak(self, cipher: str) -> None:
        if cipher not in self._weak:
            self._weak.append(cipher)

    def build(self) -> EnvelopeContext:
        return EnvelopeContext(
            strong_ciphers=tuple(self._strong),
            weak_ciphers=tuple(self._weak),
            has_asymmetric_encryption=self.has_asymmetric_encryption,
        )


class _PythonCryptoVisitor(ast.NodeVisitor):
    def __init__(self, file_path: str, *, include_pqc: bool = False) -> None:
        self.file_path = file_path
        self.include_pqc = include_pqc
        self.aliases: dict[str, str] = {}
        self.findings: list[CryptoFinding] = []
        self.envelope = _EnvelopeAccumulator()

    def _resolve_name(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self._resolve_name(node.value)
            return f"{base}.{node.attr}" if base else node.attr
        return ""

    def _record(self, line: int, algorithm: str, symbol: str) -> None:
        self.findings.append(
            _make_finding(self.file_path, line, Language.PYTHON, algorithm, symbol)
        )

    def _match_symbol(self, resolved: str) -> str | None:
        return _PYTHON_EXACT_SYMBOLS.get(resolved)

    def _record_envelope_symbol(self, resolved: str, node: ast.AST | None = None) -> None:
        if resolved == "cryptography.hazmat.primitives.ciphers.aead.AESGCM.generate_key" and isinstance(node, ast.Call):
            bit_length = None
            if node.args and isinstance(node.args[0], ast.Constant):
                bit_length = node.args[0].value
            for kw in node.keywords:
                if kw.arg == "bit_length" and isinstance(kw.value, ast.Constant):
                    bit_length = kw.value.value
            if bit_length == 128:
                self.envelope.add_weak("AES-128")
            else:
                self.envelope.add_strong("AESGCM")
            return

        if resolved in _PYTHON_STRONG_SYMMETRIC:
            self.envelope.add_strong(_PYTHON_STRONG_SYMMETRIC[resolved])
        if resolved in _PYTHON_WEAK_SYMMETRIC:
            self.envelope.add_weak(_PYTHON_WEAK_SYMMETRIC[resolved])
        if resolved in _PYTHON_ASYM_ENC_SYMBOLS:
            self.envelope.has_asymmetric_encryption = True

        if isinstance(node, ast.Call) and resolved in {
            "cryptography.hazmat.primitives.ciphers.algorithms.AES",
            "Crypto.Cipher.AES.new",
            "Cryptodome.Cipher.AES.new",
        } and node.args:
            key_node = node.args[0]
            if isinstance(key_node, ast.Constant) and isinstance(key_node.value, (bytes, bytearray)):
                if len(key_node.value) == 16:
                    self.envelope.add_weak("AES-128")
                elif len(key_node.value) == 32:
                    self.envelope.add_strong("AES-256")
            elif isinstance(key_node, ast.Call) and key_node.args:
                size_arg = key_node.args[0]
                if isinstance(size_arg, ast.Constant) and size_arg.value in (16, 32):
                    if size_arg.value == 16:
                        self.envelope.add_weak("AES-128")
                    else:
                        self.envelope.add_strong("AES-256")

        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in {"encrypt", "decrypt"}:
                for arg in node.args:
                    if isinstance(arg, ast.Call) and self._resolve_name(arg.func) == "cryptography.hazmat.primitives.asymmetric.padding.PKCS1v15":
                        self.envelope.has_asymmetric_encryption = True

    def _shadow_target(self, target: ast.AST) -> None:
        if isinstance(target, ast.Name):
            self.aliases.pop(target.id, None)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._shadow_target(elt)
        elif isinstance(target, ast.Starred):
            self._shadow_target(target.value)

    def _arg_names(self, args: ast.arguments) -> list[str]:
        names = [a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)]
        if args.vararg is not None:
            names.append(args.vararg.arg)
        if args.kwarg is not None:
            names.append(args.kwarg.arg)
        return names

    def _visit_defaults(self, args: ast.arguments) -> None:
        for default in args.defaults:
            self.visit(default)
        for kw_default in args.kw_defaults:
            if kw_default is not None:
                self.visit(kw_default)

    def _visit_scoped(self, nodes: list[ast.stmt] | list[ast.expr], bound_names: list[str]) -> None:
        saved = dict(self.aliases)
        for name in bound_names:
            self.aliases.pop(name, None)
        for item in nodes:
            self.visit(item)
        self.aliases = saved

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        self._visit_defaults(node.args)
        if node.returns is not None:
            self.visit(node.returns)
        self.aliases.pop(node.name, None)
        self._visit_scoped(node.body, self._arg_names(node.args))

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        for base in node.bases:
            self.visit(base)
        for kw in node.keywords:
            self.visit(kw.value)
        self.aliases.pop(node.name, None)
        self._visit_scoped(node.body, [])

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self._visit_defaults(node.args)
        self._visit_scoped([node.body], self._arg_names(node.args))

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        for target in node.targets:
            self._shadow_target(target)
            if not isinstance(target, ast.Name):
                self.visit(target)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.visit(node.annotation)
        if node.value is not None:
            self.visit(node.value)
        self._shadow_target(node.target)
        if not isinstance(node.target, ast.Name):
            self.visit(node.target)

    def _visit_for(self, node: ast.For | ast.AsyncFor) -> None:
        self.visit(node.iter)
        self._shadow_target(node.target)
        for stmt in (*node.body, *node.orelse):
            self.visit(stmt)

    visit_For = _visit_for
    visit_AsyncFor = _visit_for

    def _visit_with(self, node: ast.With | ast.AsyncWith) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                self._shadow_target(item.optional_vars)
        for stmt in node.body:
            self.visit(stmt)

    visit_With = _visit_with
    visit_AsyncWith = _visit_with

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type is not None:
            self.visit(node.type)
        saved = dict(self.aliases)
        if node.name:
            self.aliases.pop(node.name, None)
        for stmt in node.body:
            self.visit(stmt)
        self.aliases = saved

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            bound = alias.asname or alias.name.split(".")[0]
            self.aliases[bound] = alias.name

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for alias in node.names:
            bound = alias.asname or alias.name
            self.aliases[bound] = f"{module}.{alias.name}" if module else alias.name

    def visit_Call(self, node: ast.Call) -> None:
        resolved = self._resolve_name(node.func)
        self._record_envelope_symbol(resolved, node)
        matched = False
        if resolved in {"hashlib.new", "Crypto.Hash.new", "Cryptodome.Hash.new"} and node.args:
            arg = node.args[0]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                alg = _PYTHON_HASHLIB_NAMES.get(arg.value.lower())
                if alg:
                    self._record(node.lineno, alg, f"{resolved}({arg.value!r})")
                    matched = True
            else:
                self._record(node.lineno, "UNRESOLVED_CRYPTO", f"{resolved}(<dynamic>)")
                matched = True
        elif resolved == "hmac.new":
            digest_node = node.args[2] if len(node.args) >= 3 else next(
                (kw.value for kw in node.keywords if kw.arg == "digestmod"), None
            )
            if digest_node is not None:
                if isinstance(digest_node, ast.Constant) and isinstance(digest_node.value, str):
                    alg = _PYTHON_HASHLIB_NAMES.get(digest_node.value.lower())
                    if alg:
                        self._record(node.lineno, alg, f"hmac.new({digest_node.value!r})")
                        matched = True
                elif isinstance(digest_node, (ast.Name, ast.Call, ast.Subscript)):
                    self._record(node.lineno, "UNRESOLVED_CRYPTO", "hmac.new(digestmod=<dynamic>)")
                    matched = True
        elif resolved in {"oqs.KeyEncapsulation", "oqs.Signature"} and node.args:
            arg = node.args[0]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                pqc_alg = _classify_pqc_marker(arg.value)
                if not pqc_alg and self.include_pqc:
                    pqc_alg = _classify_positive_pqc(arg.value)
                if pqc_alg:
                    self._record(node.lineno, pqc_alg, f"{resolved}({arg.value!r})")
                    matched = True
            else:
                self._record(node.lineno, "UNRESOLVED_CRYPTO", f"{resolved}(<dynamic>)")
                matched = True
        else:
            alg = self._match_symbol(resolved)
            if alg:
                self._record(node.lineno, alg, resolved)
                matched = True

        if isinstance(node.func, ast.Attribute) and (not matched or isinstance(node.func.value, ast.Call)):
            self.visit(node.func.value)

        for arg in node.args:
            self.visit(arg)
        for kw in node.keywords:
            self.visit(kw.value)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        resolved = self._resolve_name(node)
        self._record_envelope_symbol(resolved)
        alg = self._match_symbol(resolved)
        if alg:
            self._record(node.lineno, alg, resolved)
            return
        self.visit(node.value)


def _attach_envelope(findings: list[CryptoFinding], context: EnvelopeContext) -> list[CryptoFinding]:
    return [
        CryptoFinding(
            file_path=f.file_path,
            line_number=f.line_number,
            language=f.language,
            algorithm=f.algorithm,
            primitive_type=f.primitive_type,
            quantum_risk=f.quantum_risk,
            symbol=f.symbol,
            recommendation=f.recommendation,
            envelope_context=context,
        )
        for f in findings
    ]


def _scan_python_with_context(
    file_path: str, source: str, *, include_pqc: bool = False
) -> tuple[list[CryptoFinding], EnvelopeContext]:
    tree = ast.parse(source, filename=file_path)
    visitor = _PythonCryptoVisitor(file_path, include_pqc=include_pqc)
    visitor.visit(tree)
    context = visitor.envelope.build()
    return _attach_envelope(_deduplicate(visitor.findings), context), context


def _scan_python(file_path: str, source: str, *, include_pqc: bool = False) -> list[CryptoFinding]:
    findings, _ = _scan_python_with_context(file_path, source, include_pqc=include_pqc)
    return findings


def _classify_pqc_marker(name: str) -> str | None:
    lower = name.lower()
    if "sike" in lower:
        return "SIKE"
    if "sidh" in lower:
        return "SIDH"
    if "kyber" in lower:
        return "KyberDraft"
    if "hashml-dsa" in lower or "hash_ml_dsa" in lower or "hashmldsa" in lower:
        return "HashML-DSA"
    return None


def _classify_positive_pqc(name: str) -> str | None:
    lower = name.lower()
    if "x25519mlkem768" in lower or "x25519_mlkem768" in lower:
        return "X25519MLKEM768"
    if "ml-kem-512" in lower or "ml_kem_512" in lower or "mlkem512" in lower or "generatekey512" in lower:
        return "ML-KEM-512"
    if "ml-kem-1024" in lower or "ml_kem_1024" in lower or "mlkem1024" in lower or "generatekey1024" in lower:
        return "ML-KEM-1024"
    if "ml-kem" in lower or "ml_kem" in lower or "mlkem" in lower:
        return "ML-KEM-768"
    if "ml-dsa-44" in lower or "ml_dsa_44" in lower or "mldsa44" in lower:
        return "ML-DSA-44"
    if "ml-dsa-87" in lower or "ml_dsa_87" in lower or "mldsa87" in lower:
        return "ML-DSA-87"
    if "ml-dsa" in lower or "ml_dsa" in lower or "mldsa" in lower:
        return "ML-DSA-65"
    if "slh-dsa" in lower or "slh_dsa" in lower or "slhdsa" in lower:
        return "SLH-DSA-SHA2-128s"
    return None


def _node_text(node: tree_sitter.Node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _has_ancestor(node: tree_sitter.Node, node_types: set[str]) -> bool:
    parent = node.parent
    while parent is not None:
        if parent.type in node_types:
            return True
        parent = parent.parent
    return False


def _match_c_cpp_node(
    node: tree_sitter.Node, source_bytes: bytes, *, include_pqc: bool = False
) -> tuple[str, str] | None:
    text = _node_text(node, source_bytes)
    if node.type == "preproc_include":
        cleaned = text.replace('"', "").replace("<", "").replace(">", "")
        for header, alg in _C_CPP_INCLUDE_HINTS.items():
            if header in cleaned:
                return alg, header
        return None

    if node.type == "call_expression":
        func_node = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        if func_node is not None and args_node is not None:
            func_name = _node_text(func_node, source_bytes).split("::")[-1]
            if func_name in _C_CPP_DISPATCH_ARG_INDEX:
                arg_idx = _C_CPP_DISPATCH_ARG_INDEX[func_name]
                named_args = [c for c in args_node.named_children if c.type != "comment"]
                if arg_idx < len(named_args):
                    target_arg = named_args[arg_idx]
                    arg_text = _node_text(target_arg, source_bytes)
                    if target_arg.type != "string_literal" and arg_text not in {"NULL", "nullptr", "0"}:
                        return "UNRESOLVED_CRYPTO", f"{func_name}({arg_text})"
        return None

    if node.type == "string_literal":
        parent = node.parent
        if parent and parent.type == "argument_list" and parent.parent and parent.parent.type == "call_expression":
            func_node = parent.parent.child_by_field_name("function")
            if func_node is not None and _node_text(func_node, source_bytes).split("::")[-1] in _C_CPP_STRING_DISPATCH_CALLS:
                unquoted = text.strip('"').lower()
                if unquoted in _STRING_ALG_MAP:
                    return _STRING_ALG_MAP[unquoted], text
                pqc_alg = _classify_pqc_marker(unquoted)
                if not pqc_alg and include_pqc:
                    pqc_alg = _classify_positive_pqc(unquoted)
                if pqc_alg:
                    return pqc_alg, text
        return None

    if node.type in {"identifier", "type_identifier"}:
        if _has_ancestor(node, {"ERROR", "concatenated_string"}):
            return None
        if text in _C_CPP_SYMBOLS:
            return _C_CPP_SYMBOLS[text], text
        if text.startswith(("OQS_KEM_alg_", "OQS_SIG_alg_")):
            pqc_alg = _classify_pqc_marker(text)
            if not pqc_alg and include_pqc:
                pqc_alg = _classify_positive_pqc(text)
            if pqc_alg:
                return pqc_alg, text
    return None


def _expand_rust_use_items(use_text: str) -> list[str]:
    if "{" not in use_text or "}" not in use_text:
        return [use_text]
    prefix, rest = use_text.split("{", 1)
    inner = rest.rsplit("}", 1)[0]
    base = prefix.strip()
    return [f"{base}{item.strip()}" for item in inner.split(",") if item.strip()]


def _collect_rust_vuln_imports(root: tree_sitter.Node, source_bytes: bytes) -> dict[str, str]:
    imported: dict[str, str] = {}
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type == "use_declaration":
            use_text = _node_text(node, source_bytes).removeprefix("pub").strip().removeprefix("use").strip().rstrip(";")
            for item in _expand_rust_use_items(use_text):
                target_path = item.split(" as ")[0].strip()
                bound_name = (
                    item.split(" as ")[1].strip()
                    if " as " in item
                    else target_path.split("::")[-1]
                )
                if target_path.split("::")[-1] not in _RUST_AMBIGUOUS_SYMBOLS:
                    continue
                for prefix, alg in _RUST_SCOPED_PREFIXES.items():
                    if target_path.startswith(prefix):
                        imported[bound_name] = alg
                        break
            continue
        stack.extend(node.children)
    return imported


def _match_rust_scoped_segment(text: str) -> str | None:
    parts = [part.lower() for part in text.split("::")[:-1]]
    if "ecdsa" in parts:
        return "ECDSA"
    if "ecdh" in parts:
        return "ECDH"
    if "ed25519" in parts or "ed25519_dalek" in parts or "ed448" in parts:
        return "EdDSA"
    if "rsa" in parts:
        return "RSA"
    return None


def _match_rust_node(
    node: tree_sitter.Node, source_bytes: bytes, vuln_imports: dict[str, str], *, include_pqc: bool = False
) -> tuple[str, str] | None:
    text = _node_text(node, source_bytes)
    if node.type in {"scoped_identifier", "scoped_type_identifier"}:
        for prefix, alg in _RUST_SCOPED_PREFIXES.items():
            if text.startswith(prefix):
                return alg, text
        scoped_alg = _match_rust_scoped_segment(text)
        if scoped_alg is not None:
            return scoped_alg, text
        if include_pqc:
            pqc_alg = _classify_positive_pqc(text)
            if pqc_alg:
                return pqc_alg, text
        leaf = text.split("::")[-1]
        if leaf in vuln_imports:
            return vuln_imports[leaf], text
        if leaf in _RUST_SYMBOLS and leaf not in _RUST_AMBIGUOUS_SYMBOLS:
            return _RUST_SYMBOLS[leaf], text
        return None

    if node.type in {"identifier", "type_identifier"}:
        parent = node.parent
        if parent and parent.type in {"scoped_identifier", "scoped_type_identifier"}:
            if parent.child_by_field_name("name") == node:
                return None
        if text in _RUST_AMBIGUOUS_SYMBOLS:
            if text in vuln_imports:
                return vuln_imports[text], text
            return None
        if text in _RUST_SYMBOLS:
            return _RUST_SYMBOLS[text], text
    return None


def _collect_c_cpp_envelope(
    node: tree_sitter.Node, source_bytes: bytes, envelope: _EnvelopeAccumulator
) -> None:
    text = _node_text(node, source_bytes)
    if node.type == "string_literal":
        parent = node.parent
        if parent and parent.type == "argument_list" and parent.parent and parent.parent.type == "call_expression":
            func_node = parent.parent.child_by_field_name("function")
            if func_node is not None and _node_text(func_node, source_bytes).split("::")[-1] in _C_CPP_STRING_DISPATCH_CALLS:
                unquoted = text.strip('"').lower()
                if unquoted in _STRING_STRONG_SYMMETRIC:
                    envelope.add_strong(_STRING_STRONG_SYMMETRIC[unquoted])
                if unquoted in _STRING_WEAK_SYMMETRIC:
                    envelope.add_weak(_STRING_WEAK_SYMMETRIC[unquoted])
        return

    if node.type in {"identifier", "type_identifier"}:
        if text in _C_CPP_STRONG_SYMMETRIC:
            envelope.add_strong(_C_CPP_STRONG_SYMMETRIC[text])
        if text in _C_CPP_WEAK_SYMMETRIC:
            envelope.add_weak(_C_CPP_WEAK_SYMMETRIC[text])
        if text in _C_CPP_ASYM_ENC_SYMBOLS:
            envelope.has_asymmetric_encryption = True


def _collect_rust_envelope(
    node: tree_sitter.Node, source_bytes: bytes, vuln_imports: dict[str, str], envelope: _EnvelopeAccumulator
) -> None:
    text = _node_text(node, source_bytes)
    if node.type in {"scoped_identifier", "scoped_type_identifier"}:
        for prefix, cipher in _RUST_SCOPED_WEAK_SYMMETRIC.items():
            if text.startswith(prefix):
                envelope.add_weak(cipher)
        leaf = text.split("::")[-1]
        if leaf in _RUST_STRONG_SYMMETRIC:
            envelope.add_strong(_RUST_STRONG_SYMMETRIC[leaf])
        if leaf in _RUST_WEAK_SYMMETRIC:
            envelope.add_weak(_RUST_WEAK_SYMMETRIC[leaf])
        if leaf in _RUST_ASYM_ENC_SYMBOLS and (leaf not in _RUST_AMBIGUOUS_SYMBOLS or text.startswith("rsa::")):
            envelope.has_asymmetric_encryption = True
        return

    if node.type in {"identifier", "type_identifier"}:
        if text in _RUST_STRONG_SYMMETRIC:
            envelope.add_strong(_RUST_STRONG_SYMMETRIC[text])
        if text in _RUST_WEAK_SYMMETRIC:
            envelope.add_weak(_RUST_WEAK_SYMMETRIC[text])
        if text in _RUST_ASYM_ENC_SYMBOLS and (text not in _RUST_AMBIGUOUS_SYMBOLS or text in vuln_imports):
            envelope.has_asymmetric_encryption = True


def _collect_go_envelope(
    node: tree_sitter.Node, source_bytes: bytes, envelope: _EnvelopeAccumulator
) -> None:
    if node.type != "selector_expression":
        return
    text = _node_text(node, source_bytes)
    if text in {"cipher.NewGCM", "aes.NewCipher"}:
        envelope.add_strong("AESGCM" if text == "cipher.NewGCM" else "AES-256")
    elif text == "chacha20poly1305.New":
        envelope.add_strong("ChaCha20Poly1305")
    elif text == "des.NewCipher":
        envelope.add_weak("DES")
    elif text == "des.NewTripleDESCipher":
        envelope.add_weak("3DES")
    elif text == "rc4.NewCipher":
        envelope.add_weak("RC4")
    elif text in {"rsa.EncryptOAEP", "rsa.EncryptPKCS1v15"}:
        envelope.has_asymmetric_encryption = True


def _match_go_node(
    node: tree_sitter.Node, source_bytes: bytes, *, include_pqc: bool = False
) -> tuple[str, str] | None:
    if node.type == "import_spec":
        path_node = node.child_by_field_name("path")
        if path_node is None:
            return None
        pkg_path = _node_text(path_node, source_bytes).strip('"')
        if pkg_path in _GO_IMPORT_MAP:
            return _GO_IMPORT_MAP[pkg_path], pkg_path
        pqc_marker = _classify_pqc_marker(pkg_path)
        if pqc_marker is not None:
            return pqc_marker, pkg_path
        if include_pqc:
            pos_pqc = _classify_positive_pqc(pkg_path)
            if pos_pqc is not None:
                return pos_pqc, pkg_path
        return None

    if node.type == "selector_expression":
        operand = node.child_by_field_name("operand")
        if operand is None:
            return None
        pkg_name = _node_text(operand, source_bytes)
        full_text = _node_text(node, source_bytes)
        if pkg_name in _GO_PKG_MAP:
            return _GO_PKG_MAP[pkg_name], full_text
        pqc_marker = _classify_pqc_marker(pkg_name)
        if pqc_marker is not None:
            return pqc_marker, full_text
        if include_pqc:
            pos_pqc = _classify_positive_pqc(full_text)
            if pos_pqc is not None:
                return pos_pqc, full_text
    return None


def _js_call_parts(
    node: tree_sitter.Node, source_bytes: bytes
) -> tuple[str, str, list[tree_sitter.Node]] | None:
    if node.type != "call_expression":
        return None
    func_node = node.child_by_field_name("function")
    args_node = node.child_by_field_name("arguments")
    if func_node is None or args_node is None:
        return None
    args = [c for c in args_node.named_children if c.type not in _TS_COMMENT_TYPES]
    if func_node.type == "member_expression":
        obj_node = func_node.child_by_field_name("object")
        prop_node = func_node.child_by_field_name("property")
        obj_name = _node_text(obj_node, source_bytes) if obj_node else ""
        method_name = _node_text(prop_node, source_bytes) if prop_node else ""
        return obj_name, method_name, args
    return "", _node_text(func_node, source_bytes), args


def _collect_js_ts_envelope(
    node: tree_sitter.Node, source_bytes: bytes, envelope: _EnvelopeAccumulator
) -> None:
    if node.type == "string":
        lower = _node_text(node, source_bytes).strip("\"'`").lower()
        if lower in _STRING_STRONG_SYMMETRIC or lower == "aes-gcm":
            envelope.add_strong(_STRING_STRONG_SYMMETRIC.get(lower, "AESGCM"))
        if lower in _STRING_WEAK_SYMMETRIC:
            envelope.add_weak(_STRING_WEAK_SYMMETRIC[lower])
        if lower == "rsa-oaep":
            envelope.has_asymmetric_encryption = True
        return
    parts = _js_call_parts(node, source_bytes)
    if parts is None:
        return
    _, method_name, _ = parts
    if method_name in {"publicEncrypt", "privateDecrypt"}:
        envelope.has_asymmetric_encryption = True


def _match_js_ts_node(
    node: tree_sitter.Node, source_bytes: bytes, *, include_pqc: bool = False
) -> tuple[str, str] | None:
    if node.type == "import_statement":
        src_node = node.child_by_field_name("source")
        if src_node is not None:
            mod = _node_text(src_node, source_bytes).strip("\"'")
            if mod in _JS_CLASSICAL_IMPORTS:
                return _JS_CLASSICAL_IMPORTS[mod], mod
        return None

    parts = _js_call_parts(node, source_bytes)
    if parts is None:
        return None
    obj_name, method_name, args = parts

    if method_name == "require" and args and args[0].type == "string":
        mod = _node_text(args[0], source_bytes).strip("\"'")
        if mod in _JS_CLASSICAL_IMPORTS:
            return _JS_CLASSICAL_IMPORTS[mod], mod
        return None

    if method_name in {"publicEncrypt", "privateDecrypt"}:
        return "RSA", f"{obj_name}.{method_name}".strip(".")
    if method_name == "createDiffieHellman":
        return "DH", f"{obj_name}.{method_name}".strip(".")
    if method_name == "createECDH":
        return "ECDH", f"{obj_name}.{method_name}".strip(".")

    if method_name in _JS_DISPATCH_CALLS and args:
        is_crypto_call = obj_name.endswith("crypto") or obj_name.endswith("subtle") or obj_name == "crypto"
        if not is_crypto_call:
            return None
        first_arg = args[0]
        if first_arg.type == "string":
            raw = _node_text(first_arg, source_bytes)
            lower = raw.strip("\"'").lower()
            if lower in _STRING_STRONG_SYMMETRIC or lower in _STRING_WEAK_SYMMETRIC:
                return None
            alg = _classify_crypto_string(raw, include_pqc=include_pqc)
            return (alg, f"{method_name}({raw})") if alg else None
        if first_arg.type == "object":
            for child in first_arg.named_children:
                if child.type == "pair":
                    key_node = child.child_by_field_name("key")
                    val_node = child.child_by_field_name("value")
                    if key_node and val_node and _node_text(key_node, source_bytes).strip("\"'") == "name":
                        if val_node.type == "string":
                            raw = _node_text(val_node, source_bytes)
                            alg = _classify_crypto_string(raw, include_pqc=include_pqc)
                            return (alg, f"{method_name}({raw})") if alg else None
                        return "UNRESOLVED_CRYPTO", f"{obj_name}.{method_name}"
            return None
        return "UNRESOLVED_CRYPTO", f"{obj_name}.{method_name}({_node_text(first_arg, source_bytes)})"
    return None


def _collect_java_envelope(
    node: tree_sitter.Node, source_bytes: bytes, envelope: _EnvelopeAccumulator
) -> None:
    if node.type != "method_invocation":
        return
    obj_node = node.child_by_field_name("object")
    name_node = node.child_by_field_name("name")
    args_node = node.child_by_field_name("arguments")
    if obj_node is None or name_node is None or args_node is None:
        return
    if _node_text(obj_node, source_bytes).split(".")[-1] != "Cipher":
        return
    if _node_text(name_node, source_bytes) != "getInstance":
        return
    args = [c for c in args_node.named_children if c.type not in _TS_COMMENT_TYPES]
    if not args or args[0].type != "string_literal":
        return
    lower = _node_text(args[0], source_bytes).strip('"').lower()
    if "aes/gcm" in lower:
        envelope.add_strong("AESGCM")
    elif "chacha20" in lower:
        envelope.add_strong("ChaCha20Poly1305")
    elif any(weak in lower for weak in ("desede", "3des")):
        envelope.add_weak("3DES")
    elif lower.startswith("des/") or lower == "des":
        envelope.add_weak("DES")
    elif "rc4" in lower or "arcfour" in lower:
        envelope.add_weak("RC4")
    elif "rsa" in lower:
        envelope.has_asymmetric_encryption = True


def _match_java_node(
    node: tree_sitter.Node, source_bytes: bytes, *, include_pqc: bool = False
) -> tuple[str, str] | None:
    if node.type == "import_declaration":
        text = _node_text(node, source_bytes)
        pqc_marker = _classify_pqc_marker(text)
        if pqc_marker is not None and "hashmldsa" not in text.lower():
            return pqc_marker, text.strip()
        if include_pqc:
            pos_pqc = _classify_positive_pqc(text)
            if pos_pqc is not None:
                return pos_pqc, text.strip()
        return None

    if node.type == "object_creation_expression":
        type_node = node.child_by_field_name("type")
        if type_node is not None:
            cls_name = _node_text(type_node, source_bytes).split(".")[-1]
            if cls_name in _JAVA_BC_CLASS_MAP:
                return _JAVA_BC_CLASS_MAP[cls_name], cls_name
            if include_pqc and cls_name in _JAVA_POSITIVE_PQC_CLASS_MAP:
                return _JAVA_POSITIVE_PQC_CLASS_MAP[cls_name], cls_name
        return None

    if node.type == "method_invocation":
        obj_node = node.child_by_field_name("object")
        name_node = node.child_by_field_name("name")
        args_node = node.child_by_field_name("arguments")
        if obj_node is None or name_node is None or args_node is None:
            return None
        receiver = _node_text(obj_node, source_bytes).split(".")[-1]
        method = _node_text(name_node, source_bytes)
        if receiver not in _JAVA_DISPATCH_RECEIVERS or method != "getInstance":
            return None
        args = [c for c in args_node.named_children if c.type not in _TS_COMMENT_TYPES]
        if not args:
            return None
        first_arg = args[0]
        if first_arg.type != "string_literal":
            return "UNRESOLVED_CRYPTO", f"{receiver}.getInstance({_node_text(first_arg, source_bytes)})"
        raw = _node_text(first_arg, source_bytes)
        lower = raw.strip('"').lower()
        if any(safe in lower for safe in ("aes/", "chacha20")):
            return None
        alg = _classify_crypto_string(raw, include_pqc=include_pqc)
        if alg is not None:
            return alg, f"{receiver}.getInstance({raw})"
    return None


def _scan_tree_sitter_with_context(
    file_path: str, source_bytes: bytes, language: Language, *, include_pqc: bool = False
) -> tuple[list[CryptoFinding], EnvelopeContext]:
    parser = _TSX_PARSER if file_path.lower().endswith(".tsx") else _TS_PARSERS[language]
    tree = parser.parse(source_bytes)
    vuln_imports = _collect_rust_vuln_imports(tree.root_node, source_bytes) if language == Language.RUST else {}
    findings: list[CryptoFinding] = []
    envelope = _EnvelopeAccumulator()

    stack: list[tree_sitter.Node] = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type in _TS_COMMENT_TYPES:
            continue
        if language == Language.RUST:
            _collect_rust_envelope(node, source_bytes, vuln_imports, envelope)
            match = _match_rust_node(node, source_bytes, vuln_imports, include_pqc=include_pqc)
        elif language == Language.GO:
            _collect_go_envelope(node, source_bytes, envelope)
            match = _match_go_node(node, source_bytes, include_pqc=include_pqc)
        elif language in {Language.JAVASCRIPT, Language.TYPESCRIPT}:
            _collect_js_ts_envelope(node, source_bytes, envelope)
            match = _match_js_ts_node(node, source_bytes, include_pqc=include_pqc)
        elif language == Language.JAVA:
            _collect_java_envelope(node, source_bytes, envelope)
            match = _match_java_node(node, source_bytes, include_pqc=include_pqc)
        else:
            _collect_c_cpp_envelope(node, source_bytes, envelope)
            match = _match_c_cpp_node(node, source_bytes, include_pqc=include_pqc)
        if match:
            alg, symbol = match
            findings.append(
                _make_finding(
                    file_path,
                    node.start_point[0] + 1,
                    language,
                    alg,
                    symbol,
                )
            )
        stack.extend(reversed(node.children))

    context = envelope.build()
    return _attach_envelope(_deduplicate(findings), context), context


def _scan_tree_sitter(
    file_path: str, source_bytes: bytes, language: Language, *, include_pqc: bool = False
) -> list[CryptoFinding]:
    findings, _ = _scan_tree_sitter_with_context(
        file_path, source_bytes, language, include_pqc=include_pqc
    )
    return findings


def detect_envelope_context_from_source(
    file_path: str, raw_bytes: bytes, language: Language
) -> EnvelopeContext:
    if language == Language.PYTHON:
        _, context = _scan_python_with_context(
            file_path, raw_bytes.decode("utf-8", errors="replace")
        )
        return context
    _, context = _scan_tree_sitter_with_context(file_path, raw_bytes, language)
    return context


def detect_envelope_context(path: str | Path) -> EnvelopeContext:
    file_path = Path(path)
    language = _EXTENSION_LANGUAGE.get(file_path.suffix.lower())
    if language is None or not file_path.is_file():
        return EnvelopeContext()
    return detect_envelope_context_from_source(
        file_path.as_posix(), file_path.read_bytes(), language
    )


_MANIFEST_FILENAMES: set[str] = {
    "requirements.txt",
    "pyproject.toml",
    "cargo.toml",
    "package.json",
    "go.mod",
}
_TLS_CONFIG_EXTENSIONS: set[str] = {".tf", ".tfvars", ".conf", ".nginx"}
_TLS_YAML_EXTENSIONS: set[str] = {".yml", ".yaml"}
_SSH_CONFIG_NAMES: set[str] = {"sshd_config", "ssh_config"}
_JAVA_SECURITY_NAME = "java.security"
_PEM_CERT_EXTENSIONS: set[str] = {".pem", ".crt"}
_DER_CERT_EXTENSIONS: set[str] = {".der", ".cer"}
_PKCS12_EXTENSIONS: set[str] = {".p12", ".pfx"}
_ARCHIVE_SUFFIXES: tuple[str, ...] = (".tar", ".tar.gz", ".tgz")
_MAX_ARCHIVE_MEMBER_BYTES = 10 * 1024 * 1024
_PEM_BLOCK_RE = re.compile(
    rb"-----BEGIN ([A-Z0-9 ]+)-----\r?\n.*?-----END \1-----",
    re.DOTALL,
)
_SSH_DIRECTIVE_HINTS = (
    "kexalgorithms",
    "hostkeyalgorithms",
    "pubkeyacceptedalgorithms",
    "pubkeyacceptedkeytypes",
)

_PYTHON_CLASSICAL_DEPS: set[str] = {
    "rsa",
    "ecdsa",
    "pycryptodome",
    "pycryptodomex",
    "pyopenssl",
    "paramiko",
    "m2crypto",
}
_RUST_CLASSICAL_DEPS: set[str] = {
    "rsa",
    "ecdsa",
    "dsa",
    "md-5",
    "md5",
    "sha1",
    "sha-1",
    "p256",
    "k256",
    "secp256k1",
}
_JS_CLASSICAL_DEPS: set[str] = {
    "node-rsa",
    "elliptic",
    "crypto-js",
    "jsrsasign",
    "rsa",
}
_LEGACY_TLS_PROTOCOL_RE = re.compile(r"\b(?:SSLv2|SSLv3|TLSv1(?:\.[012])?)\b(?!\.[0-9])", re.IGNORECASE)
_LEGACY_ELB_POLICY_RE = re.compile(
    r"\bELBSecurityPolicy-(?:2016-08|TLS-1-2-|TLS13-1-2-|FS-1-2-)[A-Za-z0-9-]*"
)
_ECDH_CURVE_RE = re.compile(r"\b(?:ssl_ecdh_curve|ecdh_curve)\b", re.IGNORECASE)


def _is_archive_name(name: str) -> bool:
    return name.lower().endswith(_ARCHIVE_SUFFIXES)


def _is_config_target(file_path: Path) -> bool:
    name = file_path.name.lower()
    suffix = file_path.suffix.lower()
    return (
        name in _MANIFEST_FILENAMES
        or (name.startswith("requirements") and suffix == ".txt")
        or name in _SSH_CONFIG_NAMES
        or name == _JAVA_SECURITY_NAME
        or suffix in _TLS_CONFIG_EXTENSIONS
        or suffix in _TLS_YAML_EXTENSIONS
    )


def _is_scannable_name(file_name: str) -> bool:
    lower = file_name.lower()
    suffix = Path(lower).suffix
    return (
        suffix in _EXTENSION_LANGUAGE
        or suffix in _PEM_CERT_EXTENSIONS
        or suffix in _DER_CERT_EXTENSIONS
        or suffix in _PKCS12_EXTENSIONS
        or _is_archive_name(lower)
        or lower in _MANIFEST_FILENAMES
        or (lower.startswith("requirements") and suffix == ".txt")
        or lower in _SSH_CONFIG_NAMES
        or lower == _JAVA_SECURITY_NAME
        or suffix in _TLS_CONFIG_EXTENSIONS
        or suffix in _TLS_YAML_EXTENSIONS
    )


def _scan_manifest_lines(display_path: str, name: str, lines: list[str]) -> list[CryptoFinding]:
    findings: list[CryptoFinding] = []
    if name == "requirements.txt" or (name.startswith("requirements") and name.endswith(".txt")):
        for idx, raw in enumerate(lines, start=1):
            code = raw.split("#", 1)[0].strip()
            if not code or code.startswith("-"):
                continue
            match = re.match(r"^([A-Za-z0-9_.-]+)", code)
            if match and match.group(1).lower() in _PYTHON_CLASSICAL_DEPS:
                findings.append(_make_finding(display_path, idx, Language.CONFIG, "CLASSICAL_CRYPTO_DEP", match.group(1)))
        return findings

    if name == "pyproject.toml":
        in_deps = False
        section = ""
        for idx, raw in enumerate(lines, start=1):
            code = raw.split("#", 1)[0].strip()
            if not code:
                continue
            if code.startswith("[") and code.endswith("]"):
                section = code.lower()
                in_deps = section in {"[project.optional-dependencies]", "[tool.poetry.dependencies]"}
                continue
            if section == "[project]" and re.match(r"^(?:dependencies)\s*=\s*\[", code):
                in_deps = "]" not in code
                for pkg in re.findall(r"""['"]([A-Za-z0-9_.-]+)""", code):
                    if pkg.lower() in _PYTHON_CLASSICAL_DEPS:
                        findings.append(_make_finding(display_path, idx, Language.CONFIG, "CLASSICAL_CRYPTO_DEP", pkg))
                continue
            if in_deps:
                if section == "[tool.poetry.dependencies]":
                    match = re.match(r"^([A-Za-z0-9_.-]+)\s*=", code)
                    if match and match.group(1).lower() in _PYTHON_CLASSICAL_DEPS:
                        findings.append(_make_finding(display_path, idx, Language.CONFIG, "CLASSICAL_CRYPTO_DEP", match.group(1)))
                else:
                    for pkg in re.findall(r"""['"]([A-Za-z0-9_.-]+)""", code):
                        if pkg.lower() in _PYTHON_CLASSICAL_DEPS:
                            findings.append(_make_finding(display_path, idx, Language.CONFIG, "CLASSICAL_CRYPTO_DEP", pkg))
                    if "]" in code:
                        in_deps = False
        return findings

    if name == "cargo.toml":
        in_deps = False
        for idx, raw in enumerate(lines, start=1):
            code = raw.split("#", 1)[0].strip()
            if not code:
                continue
            if code.startswith("[") and code.endswith("]"):
                sec = code.lower()
                in_deps = sec in {"[dependencies]", "[dev-dependencies]", "[build-dependencies]"}
                continue
            if in_deps:
                match = re.match(r"^([A-Za-z0-9_-]+)\s*(?:=|\.)", code)
                if match and match.group(1).lower() in _RUST_CLASSICAL_DEPS:
                    findings.append(_make_finding(display_path, idx, Language.CONFIG, "CLASSICAL_CRYPTO_DEP", match.group(1)))
        return findings

    if name == "package.json":
        in_deps = False
        for idx, raw in enumerate(lines, start=1):
            stripped = raw.strip()
            if re.match(r'^"(?:dependencies|devDependencies)"\s*:\s*\{', stripped):
                in_deps = "}" not in stripped
                continue
            if in_deps:
                if stripped.startswith("}"):
                    in_deps = False
                    continue
                match = re.match(r'^"([^"]+)"\s*:', stripped)
                if match and match.group(1).lower() in _JS_CLASSICAL_DEPS:
                    findings.append(_make_finding(display_path, idx, Language.CONFIG, "CLASSICAL_CRYPTO_DEP", match.group(1)))
        return findings

    if name == "go.mod":
        for idx, raw in enumerate(lines, start=1):
            code = raw.split("//", 1)[0].strip()
            if "golang.org/x/crypto" in code:
                findings.append(_make_finding(display_path, idx, Language.CONFIG, "CLASSICAL_CRYPTO_DEP", "golang.org/x/crypto"))
    return findings


def _scan_tls_config_lines(display_path: str, lines: list[str], *, yaml_mode: bool) -> list[CryptoFinding]:
    findings: list[CryptoFinding] = []
    for idx, raw in enumerate(lines, start=1):
        code = raw.split("#", 1)[0].split("//", 1)[0].strip()
        if not code:
            continue
        if yaml_mode and not any(
            kw in code.lower()
            for kw in ("ssl_protocol", "ssl_policy", "tls_version", "min_protocol", "ecdh_curve")
        ):
            continue
        proto_match = _LEGACY_TLS_PROTOCOL_RE.search(code)
        if proto_match:
            findings.append(_make_finding(display_path, idx, Language.CONFIG, "LEGACY_TLS_POLICY", proto_match.group(0)))
            continue
        elb_match = _LEGACY_ELB_POLICY_RE.search(code)
        if elb_match:
            findings.append(_make_finding(display_path, idx, Language.CONFIG, "LEGACY_TLS_POLICY", elb_match.group(0)))
            continue
        if _ECDH_CURVE_RE.search(code) and "mlkem" not in code.lower() and "kyber" not in code.lower():
            findings.append(_make_finding(display_path, idx, Language.CONFIG, "LEGACY_TLS_POLICY", code))
    return findings


def _inspect_x509_cert(
    display_path: str, line_number: int, cert: x509.Certificate
) -> list[CryptoFinding]:
    findings: list[CryptoFinding] = []
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        findings.append(
            _make_finding(display_path, line_number, Language.CONFIG, "RSA", f"x509:RSA-{pub.key_size}")
        )
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        findings.append(
            _make_finding(display_path, line_number, Language.CONFIG, "ECDSA", f"x509:ECDSA-{pub.curve.name}")
        )
    elif isinstance(pub, dsa.DSAPublicKey):
        findings.append(
            _make_finding(display_path, line_number, Language.CONFIG, "DSA", f"x509:DSA-{pub.key_size}")
        )
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        findings.append(
            _make_finding(display_path, line_number, Language.CONFIG, "EdDSA", "x509:Ed25519")
        )
    elif isinstance(pub, ed448.Ed448PublicKey):
        findings.append(
            _make_finding(display_path, line_number, Language.CONFIG, "EdDSA", "x509:Ed448")
        )

    sig_hash = cert.signature_hash_algorithm
    if isinstance(sig_hash, hashes.MD5):
        findings.append(_make_finding(display_path, line_number, Language.CONFIG, "MD5", "x509:sig-md5"))
    elif isinstance(sig_hash, hashes.SHA1):
        findings.append(_make_finding(display_path, line_number, Language.CONFIG, "SHA-1", "x509:sig-sha1"))
    return findings


def _scan_der_bytes(display_path: str, raw_bytes: bytes) -> list[CryptoFinding]:
    if raw_bytes.lstrip().startswith(b"-----BEGIN "):
        return _scan_pem_bytes(display_path, raw_bytes)
    try:
        cert = x509.load_der_x509_certificate(raw_bytes)
    except ValueError:
        return []
    return _inspect_x509_cert(display_path, 1, cert)


def _scan_pem_bytes(display_path: str, raw_bytes: bytes) -> list[CryptoFinding]:
    if b"-----BEGIN " not in raw_bytes and raw_bytes.startswith(b"\x30"):
        return _scan_der_bytes(display_path, raw_bytes)
    findings: list[CryptoFinding] = []
    priv_key_labels = {
        b"RSA PRIVATE KEY": "RSA",
        b"EC PRIVATE KEY": "ECDSA",
        b"DSA PRIVATE KEY": "DSA",
    }
    for match in _PEM_BLOCK_RE.finditer(raw_bytes):
        label = match.group(1)
        line_number = raw_bytes[: match.start()].count(b"\n") + 1
        if label == b"CERTIFICATE":
            try:
                cert = x509.load_pem_x509_certificate(match.group(0))
            except ValueError:
                continue
            findings.extend(_inspect_x509_cert(display_path, line_number, cert))
        elif label in priv_key_labels:
            alg = priv_key_labels[label]
            findings.append(
                _make_finding(
                    display_path,
                    line_number,
                    Language.CONFIG,
                    alg,
                    f"pem:{label.decode('ascii').replace(' ', '_')}",
                )
            )
    return _deduplicate(findings)


def _scan_pkcs12_bytes(display_path: str, raw_bytes: bytes) -> list[CryptoFinding]:
    try:
        _, primary_cert, extra_certs = pkcs12.load_key_and_certificates(raw_bytes, password=None)
    except ValueError:
        return [
            _make_finding(
                display_path,
                1,
                Language.CONFIG,
                "UNRESOLVED_CRYPTO",
                "pkcs12:encrypted",
            )
        ]
    findings: list[CryptoFinding] = []
    for cert in [primary_cert, *(extra_certs or [])]:
        if cert is not None:
            findings.extend(_inspect_x509_cert(display_path, 1, cert))
    return _deduplicate(findings)


def _scan_ssh_config_lines(display_path: str, lines: list[str]) -> list[CryptoFinding]:
    findings: list[CryptoFinding] = []
    for idx, raw in enumerate(lines, start=1):
        code = raw.split("#", 1)[0].strip()
        if not code:
            continue
        parts = code.split(None, 1)
        if len(parts) < 2:
            continue
        directive = parts[0].lower()
        items = [tok.strip().lower() for tok in parts[1].lstrip("+-^").split(",") if tok.strip()]
        if not items:
            continue

        if directive == "kexalgorithms":
            if any("sha1" in item for item in items):
                findings.append(_make_finding(display_path, idx, Language.CONFIG, "SHA-1", code))
            if not any("mlkem" in item or "sntrup761" in item for item in items):
                alg = "DH" if all("diffie-hellman" in item for item in items) else "ECDH"
                findings.append(_make_finding(display_path, idx, Language.CONFIG, alg, code))
        elif directive in {"hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes"}:
            if not any("mldsa" in item or "slhdsa" in item for item in items):
                if any("ssh-dss" in item for item in items):
                    findings.append(_make_finding(display_path, idx, Language.CONFIG, "DSA", code))
                if any("rsa" in item for item in items):
                    findings.append(_make_finding(display_path, idx, Language.CONFIG, "RSA", code))
                elif any("ecdsa" in item or "ed25519" in item or "ed448" in item for item in items):
                    findings.append(_make_finding(display_path, idx, Language.CONFIG, "ECDSA", code))
        elif directive == "macs":
            if any("hmac-md5" in item for item in items):
                findings.append(_make_finding(display_path, idx, Language.CONFIG, "MD5", code))
            if any("hmac-sha1" in item for item in items):
                findings.append(_make_finding(display_path, idx, Language.CONFIG, "SHA-1", code))
    return _deduplicate(findings)


def _iter_java_properties(lines: list[str]) -> list[tuple[int, str, str]]:
    props: list[tuple[int, str, str]] = []
    idx = 0
    while idx < len(lines):
        start_line = idx + 1
        raw = lines[idx].strip()
        idx += 1
        if not raw or raw.startswith(("#", "!")):
            continue
        buf = raw
        while buf.endswith("\\") and idx < len(lines):
            buf = buf[:-1] + lines[idx].strip()
            idx += 1
        if "=" not in buf:
            continue
        key, value = buf.split("=", 1)
        props.append((start_line, key.strip().lower(), value.strip()))
    return props


def _scan_java_security_lines(display_path: str, lines: list[str]) -> list[CryptoFinding]:
    findings: list[CryptoFinding] = []
    for line_num, key, value in _iter_java_properties(lines):
        tokens = {tok.strip().upper() for tok in value.split(",") if tok.strip()}
        if key == "jdk.tls.namedgroups":
            lower_val = value.lower()
            if "mlkem" not in lower_val and "kyber" not in lower_val:
                findings.append(
                    _make_finding(display_path, line_num, Language.CONFIG, "LEGACY_TLS_POLICY", f"{key}={value}")
                )
        elif key == "jdk.tls.disabledalgorithms":
            if not {"TLSV1", "TLSV1.1"}.issubset(tokens):
                findings.append(
                    _make_finding(display_path, line_num, Language.CONFIG, "LEGACY_TLS_POLICY", f"{key}={value}")
                )
        elif key == "jdk.certpath.disabledalgorithms":
            if "MD5" not in tokens:
                findings.append(
                    _make_finding(display_path, line_num, Language.CONFIG, "MD5", f"{key}={value}")
                )
    return _deduplicate(findings)


def _scan_config_bytes(display_path: str, file_name: str, raw_bytes: bytes) -> list[CryptoFinding]:
    lines = raw_bytes.decode("utf-8", errors="replace").splitlines()
    name = file_name.lower()
    suffix = Path(name).suffix
    if name in _MANIFEST_FILENAMES or (name.startswith("requirements") and suffix == ".txt"):
        return _scan_manifest_lines(display_path, name, lines)
    if name in _SSH_CONFIG_NAMES:
        return _scan_ssh_config_lines(display_path, lines)
    if name == _JAVA_SECURITY_NAME:
        return _scan_java_security_lines(display_path, lines)
    if suffix in _TLS_CONFIG_EXTENSIONS:
        if any(hint in raw_bytes.lower() for hint in tuple(h.encode("ascii") for h in _SSH_DIRECTIVE_HINTS)):
            return _scan_ssh_config_lines(display_path, lines)
        return _scan_tls_config_lines(display_path, lines, yaml_mode=False)
    if suffix in _TLS_YAML_EXTENSIONS:
        return _scan_tls_config_lines(display_path, lines, yaml_mode=True)
    return []


def _read_tar_member_bytes(tf: tarfile.TarFile, member: tarfile.TarInfo) -> bytes | None:
    if not member.isfile() or member.size > _MAX_ARCHIVE_MEMBER_BYTES:
        return None
    handle = tf.extractfile(member)
    if handle is None:
        return None
    with handle:
        return handle.read(_MAX_ARCHIVE_MEMBER_BYTES + 1)[:_MAX_ARCHIVE_MEMBER_BYTES]


def _scan_tar_layer(archive_display: str, layer_label: str, layer_bytes: bytes) -> list[CryptoFinding]:
    findings: list[CryptoFinding] = []
    try:
        with tarfile.open(fileobj=io.BytesIO(layer_bytes), mode="r:*") as layer_tf:
            for member in layer_tf.getmembers():
                clean_name = member.name.lstrip("./")
                base_name = Path(clean_name).name
                if base_name.startswith(".wh.") or not _is_scannable_name(base_name):
                    continue
                if _is_archive_name(base_name):
                    continue
                member_bytes = _read_tar_member_bytes(layer_tf, member)
                if member_bytes is None:
                    continue
                virtual_path = (
                    f"{archive_display}!{layer_label}:{clean_name}"
                    if layer_label
                    else f"{archive_display}!{clean_name}"
                )
                findings.extend(_scan_bytes_for_name(virtual_path, base_name, member_bytes))
    except (tarfile.TarError, OSError):
        return []
    return findings


def _scan_oci_index(
    display_root: str, read_rel_bytes: Callable[[str], bytes | None]
) -> list[CryptoFinding]:
    index_bytes = read_rel_bytes("index.json")
    if not index_bytes:
        return []
    try:
        index_doc = json.loads(index_bytes.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return []

    findings: list[CryptoFinding] = []
    for desc in index_doc.get("manifests", []) if isinstance(index_doc, dict) else []:
        digest = str(desc.get("digest", ""))
        if not digest.startswith("sha256:"):
            continue
        manifest_bytes = read_rel_bytes(f"blobs/sha256/{digest.split(':', 1)[1]}")
        if not manifest_bytes:
            continue
        try:
            manifest_doc = json.loads(manifest_bytes.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            continue
        for layer in manifest_doc.get("layers", []) if isinstance(manifest_doc, dict) else []:
            l_digest = str(layer.get("digest", ""))
            if not l_digest.startswith("sha256:"):
                continue
            l_hex = l_digest.split(":", 1)[1]
            layer_bytes = read_rel_bytes(f"blobs/sha256/{l_hex}")
            if layer_bytes:
                findings.extend(_scan_tar_layer(display_root, l_hex[:12], layer_bytes))
    return findings


def _scan_tar_archive(display_path: str, raw_bytes: bytes) -> list[CryptoFinding]:
    try:
        with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:*") as tf:
            members_by_name = {m.name.lstrip("./"): m for m in tf.getmembers() if m.isfile()}

            manifest_member = members_by_name.get("manifest.json")
            if manifest_member is not None:
                manifest_bytes = _read_tar_member_bytes(tf, manifest_member)
                if manifest_bytes:
                    try:
                        entries = json.loads(manifest_bytes.decode("utf-8", errors="replace"))
                    except json.JSONDecodeError:
                        entries = []
                    if isinstance(entries, list):
                        findings: list[CryptoFinding] = []
                        for entry in entries:
                            for layer_path in entry.get("Layers", []) if isinstance(entry, dict) else []:
                                clean_layer = str(layer_path).lstrip("./")
                                layer_member = members_by_name.get(clean_layer)
                                if layer_member is None:
                                    continue
                                layer_bytes = _read_tar_member_bytes(tf, layer_member)
                                if layer_bytes:
                                    findings.extend(_scan_tar_layer(display_path, clean_layer, layer_bytes))
                        if findings:
                            return findings

            if "index.json" in members_by_name:
                def _read_member(rel: str) -> bytes | None:
                    member = members_by_name.get(rel)
                    return _read_tar_member_bytes(tf, member) if member is not None else None

                return _scan_oci_index(display_path, _read_member)
    except (tarfile.TarError, OSError):
        return []

    return _scan_tar_layer(display_path, "", raw_bytes)


def _scan_oci_directory(root: Path) -> list[CryptoFinding]:
    def _read_disk(rel: str) -> bytes | None:
        target = root / rel
        return target.read_bytes() if target.is_file() else None

    return _scan_oci_index(root.as_posix(), _read_disk)


def _scan_bytes_for_name(
    display_path: str, file_name: str, raw_bytes: bytes, *, include_pqc: bool = False
) -> list[CryptoFinding]:
    lower = file_name.lower()
    suffix = Path(lower).suffix
    language = _EXTENSION_LANGUAGE.get(suffix)
    if language == Language.PYTHON:
        return _scan_python(
            display_path, raw_bytes.decode("utf-8", errors="replace"), include_pqc=include_pqc
        )
    if language is not None:
        return _scan_tree_sitter(display_path, raw_bytes, language, include_pqc=include_pqc)
    if suffix in _PEM_CERT_EXTENSIONS:
        return _scan_pem_bytes(display_path, raw_bytes)
    if suffix in _DER_CERT_EXTENSIONS:
        return _scan_der_bytes(display_path, raw_bytes)
    if suffix in _PKCS12_EXTENSIONS:
        return _scan_pkcs12_bytes(display_path, raw_bytes)
    if _is_archive_name(lower):
        return _scan_tar_archive(display_path, raw_bytes)
    return _scan_config_bytes(display_path, file_name, raw_bytes)


def scan_file(path: str | Path, *, include_pqc: bool = False) -> list[CryptoFinding]:
    file_path = Path(path)
    if not file_path.is_file() or not _is_scannable_name(file_path.name):
        return []
    return _scan_bytes_for_name(
        file_path.as_posix(), file_path.name, file_path.read_bytes(), include_pqc=include_pqc
    )


def scan_path(
    target: str | Path,
    *,
    ignore_file: str | Path | None = None,
    use_ignore: bool = True,
    baseline_file: str | Path | None = None,
    include_pqc: bool = False,
) -> list[CryptoFinding]:
    root = Path(target)
    if not root.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target}")

    if root.is_file():
        findings = scan_file(root, include_pqc=include_pqc)
    elif (root / "oci-layout").is_file() and (root / "index.json").is_file():
        findings = _scan_oci_directory(root)
    else:
        findings = []
        for entry in sorted(root.rglob("*")):
            if entry.is_dir() and (entry / "oci-layout").is_file() and (entry / "index.json").is_file():
                findings.extend(_scan_oci_directory(entry))
            elif entry.is_file() and _is_scannable_name(entry.name):
                findings.extend(scan_file(entry, include_pqc=include_pqc))

    if use_ignore or ignore_file is not None:
        resolved_ignore = find_ignore_file(root, explicit_ignore=ignore_file)
        if resolved_ignore is not None:
            rules = load_ignore_rules(resolved_ignore)
            findings = filter_ignored_findings(findings, rules, root)

    if baseline_file is not None:
        findings = filter_baseline_findings(findings, Path(baseline_file), root)

    return findings
