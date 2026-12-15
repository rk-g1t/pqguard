import difflib
import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pqguard.models import (
    CryptoFinding,
    EnvelopeContext,
    Language,
    MigrationClassification,
    MigrationConfidence,
    MigrationPatch,
    MigrationPlan,
    PrimitiveType,
)
from pqguard.scanner import detect_envelope_context_from_source, scan_path


@dataclass(frozen=True)
class _TargetSpec:
    target_algorithm: str
    warnings: tuple[str, ...]


_LIBOQS_ABI_WARNING = (
    "Requires liboqs C-ABI shared library (liboqs.so / oqs.dll) and matching "
    "liboqs-python or Rust oqs bindings; prebuilt PyPI wheels do not bundle liboqs on all platforms."
)

_TARGET_SPECS: dict[str, _TargetSpec] = {
    "MD5": _TargetSpec(
        target_algorithm="SHA-256",
        warnings=(
            "Digest expands from 16 bytes (MD5, 32 hex chars) to 32 bytes (SHA-256, 64 hex chars); "
            "verify fixed-width database columns, struct buffers, and protocol headers.",
            "Changing the hash breaks existing stored digests, HMAC tags, and content IDs unless versioned; "
            "SHA3-256 is an alternative drop-in.",
        ),
    ),
    "SHA-1": _TargetSpec(
        target_algorithm="SHA-256",
        warnings=(
            "Digest expands from 20 bytes (SHA-1, 40 hex chars) to 32 bytes (SHA-256, 64 hex chars); "
            "verify fixed-width database columns, struct buffers, and protocol headers.",
            "Changing the hash breaks existing stored digests, HMAC tags, and legacy verification unless versioned; "
            "SHA3-256 is an alternative drop-in.",
        ),
    ),
    "ECDH": _TargetSpec(
        target_algorithm="X25519MLKEM768",
        warnings=(
            "ML-KEM-768 / X25519MLKEM768 expands key shares: ML-KEM-768 public key is 1,184 bytes "
            "(X25519MLKEM768: 1,216 bytes) and ciphertext is 1,088 bytes (X25519MLKEM768: 1,120 bytes) "
            "vs 32-65 bytes for ECDH; resize wire buffers and MTU-sensitive frames.",
            "KEM is not a drop-in Diffie-Hellman API: replace point multiplication with "
            "encap_secret(pk) -> (ciphertext, shared_secret) and decap_secret(ciphertext) -> shared_secret.",
            _LIBOQS_ABI_WARNING,
        ),
    ),
    "DH": _TargetSpec(
        target_algorithm="ML-KEM-768",
        warnings=(
            "ML-KEM-768 public key is 1,184 bytes, secret key is 2,400 bytes, and ciphertext is 1,088 bytes "
            "(shared secret: 32 bytes); update fixed-size key-exchange buffers and wire formats.",
            "KEM replaces DH parameter generation and modular exponentiation with encap_secret/decap_secret.",
            _LIBOQS_ABI_WARNING,
        ),
    ),
    "ECC": _TargetSpec(
        target_algorithm="ML-KEM-768 / ML-DSA-65",
        warnings=(
            "ECC keygen may serve key agreement (ML-KEM-768: 1,184-byte pk, 1,088-byte ct) or "
            "signatures (ML-DSA-65: 1,952-byte pk, 3,309-byte sig); confirm call-site intent.",
            _LIBOQS_ABI_WARNING,
        ),
    ),
    "ECDSA": _TargetSpec(
        target_algorithm="ECDSA+ML-DSA-65",
        warnings=(
            "ML-DSA-65 expands public key to 1,952 bytes, secret key to 4,032 bytes, and signature to 3,309 bytes "
            "(plus classical ECDSA signature in hybrid ECDSA+ML-DSA-65 mode); verify JWT/COSE/X.509 and packet limits.",
            "Hybrid ECDSA+ML-DSA-65 requires verifying both classical and post-quantum signatures during transition.",
            _LIBOQS_ABI_WARNING,
        ),
    ),
    "DSA": _TargetSpec(
        target_algorithm="ML-DSA-65",
        warnings=(
            "ML-DSA-65 expands public key to 1,952 bytes, secret key to 4,032 bytes, and signature to 3,309 bytes "
            "vs ~40-72 bytes for DSA; update certificate and signature buffer sizes.",
            _LIBOQS_ABI_WARNING,
        ),
    ),
    "RSA_SIG": _TargetSpec(
        target_algorithm="ML-DSA-65",
        warnings=(
            "ML-DSA-65 public key is 1,952 bytes, secret key is 4,032 bytes, and signature is 3,309 bytes "
            "(vs 256 bytes for RSA-2048); verify X.509/JWT/wire buffer limits. "
            "If RSA was used for encryption/key-transport, migrate to ML-KEM-768 (1,184-byte pk, 1,088-byte ct) instead.",
            _LIBOQS_ABI_WARNING,
        ),
    ),
    "RSA_KEM": _TargetSpec(
        target_algorithm="ML-KEM-768",
        warnings=(
            "ML-KEM-768 public key is 1,184 bytes, secret key is 2,400 bytes, and ciphertext is 1,088 bytes "
            "(vs 256 bytes for RSA-2048); resize fixed wire buffers and switch from RSA-OAEP to KEM encap_secret/decap_secret.",
            _LIBOQS_ABI_WARNING,
        ),
    ),
}

_RSA_KEM_HINTS = ("encrypt", "decrypt", "oaep", "pkcs1_oaep")
_RSA_SIG_HINTS = ("sign", "pkcs1_15", "pkcs1v15sign", "verify")
_DB_WIDTH_RE = re.compile(
    r"\b((?:VARCHAR|CHAR|VARBINARY|BINARY|String)\s*\(\s*(\d+)\s*\)|max_length\s*=\s*(\d+))",
    re.IGNORECASE,
)
_FIXED_BUF_RE = re.compile(
    r"(\b(?:uint8_t|char)\s+\w+\s*\[\s*(\d+)\s*\]|\[u8;\s*(\d+)\s*\]|\bbytearray\(\s*(\d+)\s*\))"
)
_JWT_COSE_RE = re.compile(r"\b(jwt|jws|cose)\b", re.IGNORECASE)
_HASH_ML_DSA_RE = re.compile(r"\bhash[-_]?ml[-_]?dsa\b|\bhashmldsa\b", re.IGNORECASE)
_PURE_ML_DSA_RE = re.compile(r"(?<![a-z0-9_-])ml[-_]?dsa(?:[-_]?(?:44|65|87))?\b", re.IGNORECASE)


def _detect_fixed_width_buffer_warnings(raw_text: str) -> list[str]:
    warnings: list[str] = []
    seen: set[str] = set()

    for match in _DB_WIDTH_RE.finditer(raw_text):
        size_str = match.group(2) or match.group(3)
        if size_str and int(size_str) < 3500:
            label = match.group(1)
            if label not in seen:
                seen.add(label)
                warnings.append(
                    f"Fixed-width DB column ({label}): ML-DSA-65 signatures (3,309B) and "
                    "ML-KEM-768 keys (1,184B) exceed small fixed-width schemas."
                )

    for match in _FIXED_BUF_RE.finditer(raw_text):
        size_str = match.group(2) or match.group(3) or match.group(4)
        if size_str and int(size_str) < 4096:
            label = match.group(1)
            if label not in seen:
                seen.add(label)
                warnings.append(
                    f"Fixed-width packet/byte buffer ({label}): resize buffers below 4,096B before "
                    "storing ML-KEM ciphertexts (1,088B) or ML-DSA signatures (3,309B)."
                )

    jwt_match = _JWT_COSE_RE.search(raw_text)
    if jwt_match and "JWT" not in seen:
        seen.add("JWT")
        warnings.append(
            f"JWT/COSE token wire budget ({jwt_match.group(1).upper()}): ML-DSA-65 signatures (3,309B) "
            "inflate bearer tokens and HTTP headers past common 4 KB proxy/cookie limits."
        )

    return warnings


def _detect_mldsa_mode_mismatches(
    findings: list[CryptoFinding],
    file_texts: dict[str, str],
    patches: list[MigrationPatch],
) -> list[str]:
    has_hash_mldsa = any(f.algorithm == "HashML-DSA" for f in findings) or any(
        _HASH_ML_DSA_RE.search(text) for text in file_texts.values()
    )
    if not has_hash_mldsa:
        return []

    has_pure_mldsa = any(
        "ML-DSA" in patch.target_pqc_algorithm for patch in patches
    ) or any(
        _PURE_ML_DSA_RE.search(_HASH_ML_DSA_RE.sub(" ", text))
        for text in file_texts.values()
    )
    if has_pure_mldsa:
        return [
            "Pure ML-DSA vs. HashML-DSA compatibility mismatch: FIPS 204 defines distinct OIDs "
            "and domain-separation prefixes for ML-DSA and HashML-DSA; standardize signing and "
            "verification endpoints on one mode."
        ]
    return [
        "HashML-DSA prehashed mode detected: verify peer, HSM, and PKCS#11 support because "
        "HashML-DSA does not verify against pure ML-DSA endpoints."
    ]


def _classify_finding(
    finding: CryptoFinding, context: EnvelopeContext
) -> MigrationClassification:
    if finding.primitive_type == PrimitiveType.HASH:
        return MigrationClassification.HASH_MIGRATION
    if finding.algorithm in {"ECDSA", "DSA"}:
        return MigrationClassification.SIGNATURE_MIGRATION

    lower_sym = finding.symbol.lower()
    if finding.algorithm == "RSA":
        if any(h in lower_sym for h in _RSA_SIG_HINTS):
            return MigrationClassification.SIGNATURE_MIGRATION
        if context.weak_ciphers:
            return MigrationClassification.FULL_REENCRYPT_REQUIRED
        if context.strong_ciphers:
            return MigrationClassification.KEY_REWRAP_ELIGIBLE
        if context.has_asymmetric_encryption or any(h in lower_sym for h in _RSA_KEM_HINTS):
            return MigrationClassification.FULL_REENCRYPT_REQUIRED
        return MigrationClassification.SIGNATURE_MIGRATION

    if finding.algorithm in {"ECDH", "DH", "ECC"}:
        if context.weak_ciphers:
            return MigrationClassification.FULL_REENCRYPT_REQUIRED
        if context.strong_ciphers:
            return MigrationClassification.KEY_REWRAP_ELIGIBLE
        return MigrationClassification.ASYMMETRIC_KEY_EXCHANGE

    return MigrationClassification.SIGNATURE_MIGRATION


def _is_rsa_kem(finding: CryptoFinding, classification: MigrationClassification) -> bool:
    return classification in {
        MigrationClassification.KEY_REWRAP_ELIGIBLE,
        MigrationClassification.FULL_REENCRYPT_REQUIRED,
    } or any(h in finding.symbol.lower() for h in _RSA_KEM_HINTS)


def _spec_for_finding(
    finding: CryptoFinding,
    classification: MigrationClassification,
    context: EnvelopeContext,
) -> _TargetSpec | None:
    base_spec: _TargetSpec | None
    if finding.algorithm == "RSA":
        key = "RSA_KEM" if _is_rsa_kem(finding, classification) else "RSA_SIG"
        base_spec = _TARGET_SPECS[key]
    elif finding.algorithm in {"ECDH", "ECC"} and classification == MigrationClassification.KEY_REWRAP_ELIGIBLE:
        base_spec = _TargetSpec(
            target_algorithm="ML-KEM-768",
            warnings=_TARGET_SPECS[finding.algorithm].warnings,
        )
    elif finding.algorithm == "ECC" and classification == MigrationClassification.FULL_REENCRYPT_REQUIRED:
        base_spec = _TargetSpec(
            target_algorithm="ML-KEM-768",
            warnings=_TARGET_SPECS["ECC"].warnings,
        )
    else:
        base_spec = _TARGET_SPECS.get(finding.algorithm)

    if base_spec is None:
        return None

    extra_warnings: list[str] = []
    if classification == MigrationClassification.KEY_REWRAP_ELIGIBLE:
        ciphers_label = ", ".join(context.strong_ciphers)
        extra_warnings.append(
            f"KEY_REWRAP_ELIGIBLE ({ciphers_label}): Rotate only the wrapped DEK under ML-KEM-768 "
            "(fast metadata/header re-wrap, zero bulk payload re-encryption)."
        )
    elif classification == MigrationClassification.FULL_REENCRYPT_REQUIRED:
        if context.weak_ciphers:
            ciphers_label = ", ".join(context.weak_ciphers)
            extra_warnings.append(
                f"FULL_REENCRYPT_REQUIRED (weak symmetric cipher(s): {ciphers_label}): "
                "Full payload re-encryption to AES-256-GCM or ChaCha20-Poly1305 is required alongside PQC key migration."
            )
        else:
            extra_warnings.append(
                "FULL_REENCRYPT_REQUIRED (asymmetric encryption without AES-256/ChaCha20-Poly1305 DEK): "
                "Full payload re-encryption is required alongside PQC key migration."
            )

    if not extra_warnings:
        return base_spec
    return _TargetSpec(
        target_algorithm=base_spec.target_algorithm,
        warnings=(*extra_warnings, *base_spec.warnings),
    )


def _replace_call(line: str, func_pattern: str, replacement: str) -> str | None:
    match = re.search(func_pattern + r"\s*\(", line)
    if not match:
        return None
    open_idx = line.find("(", match.start())
    depth = 0
    in_quote: str | None = None
    escaped = False
    for idx in range(open_idx, len(line)):
        ch = line[idx]
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quote is not None:
            escaped = True
            continue
        if in_quote is not None:
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ('"', "'"):
            in_quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return line[: match.start()] + replacement + line[idx + 1 :]
    return None


def _rewrite_python(
    line: str, finding: CryptoFinding, *, rsa_kem: bool = False
) -> tuple[str, MigrationConfidence] | None:
    alg = finding.algorithm
    if alg in {"MD5", "SHA-1"}:
        if "hashlib.new" in finding.symbol or "Hash.new" in finding.symbol:
            updated, count = re.subn(
                r"""(['"])(?:md5|sha-?1)\1""",
                '"sha256"',
                line,
                count=1,
                flags=re.IGNORECASE,
            )
            if count:
                return updated, MigrationConfidence.HIGH
        for pat, repl in (
            (r"\bhashlib\.(?:md5|sha1)\b", "hashlib.sha256"),
            (r"\b(?:MD5|SHA1|SHA)\.new\b", "SHA256.new"),
            (r"\b(?:MD5|SHA1)\b", "SHA256"),
        ):
            updated, count = re.subn(pat, repl, line, count=1)
            if count:
                return updated, MigrationConfidence.HIGH
        return None

    if alg == "RSA":
        target_call = (
            'oqs.KeyEncapsulation("ML-KEM-768")'
            if rsa_kem
            else 'oqs.Signature("ML-DSA-65")'
        )
        for pat in (
            r"\b(?:\w+\.)*rsa\.(?:generate_private_key|newkeys|encrypt|sign)",
            r"\b(?:\w+\.)*(?:RSA\.(?:generate|import_key)|PKCS1_OAEP\.new|pkcs1_15\.new)",
            r"\bgenerate_private_key",
        ):
            updated = _replace_call(line, pat, target_call)
            if updated is not None:
                return updated, MigrationConfidence.MEDIUM
        return None

    if alg == "ECDSA":
        for pat in (
            r"\b(?:\w+\.)*ECDSA",
            r"\b(?:\w+\.)*(?:SigningKey\.generate|VerifyingKey\.from_pem)",
        ):
            updated = _replace_call(line, pat, 'oqs.Signature("ML-DSA-65")')
            if updated is not None:
                return updated, MigrationConfidence.MEDIUM
        return None

    if alg == "DSA":
        for pat in (
            r"\b(?:\w+\.)*dsa\.generate_private_key",
            r"\b(?:\w+\.)*DSA\.generate",
            r"\bgenerate_private_key",
        ):
            updated = _replace_call(line, pat, 'oqs.Signature("ML-DSA-65")')
            if updated is not None:
                return updated, MigrationConfidence.MEDIUM
        return None

    if alg == "ECC":
        for pat in (
            r"\b(?:\w+\.)*ec\.generate_private_key",
            r"\b(?:\w+\.)*ECC\.generate",
            r"\bgenerate_private_key",
        ):
            updated = _replace_call(line, pat, 'oqs.KeyEncapsulation("ML-KEM-768")')
            if updated is not None:
                return updated, MigrationConfidence.MEDIUM
        return None

    if alg == "ECDH":
        updated = _replace_call(line, r"\b(?:\w+\.)*ECDH", 'oqs.KeyEncapsulation("ML-KEM-768")')
        if updated is not None:
            return updated, MigrationConfidence.MEDIUM
        return None

    if alg == "DH":
        for pat in (r"\b(?:\w+\.)*dh\.generate_parameters", r"\bgenerate_parameters"):
            updated = _replace_call(line, pat, 'oqs.KeyEncapsulation("ML-KEM-768")')
            if updated is not None:
                return updated, MigrationConfidence.MEDIUM
        return None

    return None


def _rewrite_c_cpp(
    line: str, finding: CryptoFinding, *, rsa_kem: bool = False
) -> tuple[str, MigrationConfidence] | None:
    stripped = line.lstrip()
    if stripped.startswith("#include"):
        if finding.algorithm in {"MD5", "SHA-1"}:
            updated, count = re.subn(r'[<"](?:openssl|botan)/\w+\.h[>"]', "<openssl/evp.h>", line, count=1)
        else:
            updated, count = re.subn(r'[<"](?:openssl|botan)/\w+\.h[>"]', "<oqs/oqs.h>", line, count=1)
        if count:
            return updated, MigrationConfidence.LOW
        return None

    alg = finding.algorithm
    if alg in {"MD5", "SHA-1"}:
        for pat, repl in (
            (r"\bEVP_(?:md5|sha1)\s*\(\s*\)", "EVP_sha256()"),
            (r"\bmbedtls_(?:md5|sha1)_init\b", "mbedtls_sha256_init"),
            (r"\bmbedtls_(?:md5|sha1)\b", "mbedtls_sha256"),
            (r"\b(?:MD5|SHA1)_(Init|Update|Final)\b", r"SHA256_\1"),
            (r"\b(?:MD5|SHA1)\b", "SHA256"),
        ):
            updated, count = re.subn(pat, repl, line, count=1)
            if count:
                conf = MigrationConfidence.HIGH if "EVP_sha256" in updated else MigrationConfidence.MEDIUM
                return updated, conf
        return None

    call_targets: dict[str, tuple[tuple[str, ...], str]] = {
        "RSA": (
            (
                r"\bRSA_(?:new|generate_key_ex|generate_key|public_encrypt|private_decrypt)",
                r"\bEVP_RSA_gen",
                r"\bmbedtls_rsa_init",
            ),
            (
                "OQS_KEM_new(OQS_KEM_alg_ml_kem_768)"
                if rsa_kem
                else "OQS_SIG_new(OQS_SIG_alg_ml_dsa_65)"
            ),
        ),
        "ECDSA": (
            (r"\bECDSA_(?:sign|verify)", r"\bmbedtls_ecdsa_init"),
            "OQS_SIG_new(OQS_SIG_alg_ml_dsa_65)",
        ),
        "DSA": (
            (r"\bDSA_(?:new|generate_parameters_ex|generate_key|sign)",),
            "OQS_SIG_new(OQS_SIG_alg_ml_dsa_65)",
        ),
        "ECC": (
            (r"\bEC_KEY_new_by_curve_name", r"\bEC_KEY_new", r"\bEVP_EC_gen"),
            "OQS_KEM_new(OQS_KEM_alg_ml_kem_768)",
        ),
        "ECDH": (
            (r"\bECDH_compute_key", r"\bmbedtls_ecdh_init"),
            "OQS_KEM_new(OQS_KEM_alg_ml_kem_768)",
        ),
        "DH": (
            (r"\bDH_(?:new|generate_parameters_ex|generate_key|compute_key)", r"\bmbedtls_dhm_init"),
            "OQS_KEM_new(OQS_KEM_alg_ml_kem_768)",
        ),
    }

    if alg in call_targets:
        patterns, repl = call_targets[alg]
        for pat in patterns:
            updated = _replace_call(line, pat, repl)
            if updated is not None:
                return updated, MigrationConfidence.MEDIUM
        for evp_const, pqc_const in (
            (r"\bEVP_PKEY_RSA\b", "OQS_SIG_alg_ml_dsa_65"),
            (r"\bEVP_PKEY_DSA\b", "OQS_SIG_alg_ml_dsa_65"),
            (r"\bEVP_PKEY_EC\b", "OQS_KEM_alg_ml_kem_768"),
            (r"\bEVP_PKEY_DH\b", "OQS_KEM_alg_ml_kem_768"),
        ):
            updated, count = re.subn(evp_const, pqc_const, line, count=1)
            if count:
                return updated, MigrationConfidence.LOW

    return None


def _rewrite_rust(
    line: str, finding: CryptoFinding, *, rsa_kem: bool = False
) -> tuple[str, MigrationConfidence] | None:
    stripped = line.lstrip()
    indent = line[: len(line) - len(stripped)]
    alg = finding.algorithm

    if stripped.startswith("use "):
        if alg in {"MD5", "SHA-1"}:
            return f"{indent}use sha2::{{Digest, Sha256}};", MigrationConfidence.HIGH
        if alg in {"ECDH", "DH"}:
            return f"{indent}use oqs::kem::Kem;", MigrationConfidence.LOW
        if alg == "RSA" and rsa_kem:
            return f"{indent}use oqs::kem::Kem;", MigrationConfidence.LOW
        return f"{indent}use oqs::sig::Sig;", MigrationConfidence.LOW

    if alg in {"MD5", "SHA-1"}:
        for pat in (r"\bmd5::Md5\b", r"\bMd5\b", r"\bsha1::Sha1\b", r"\bSha1\b", r"\bSHA1_FOR_LEGACY_USE_ONLY\b"):
            updated, count = re.subn(pat, "Sha256", line, count=1)
            if count:
                return updated, MigrationConfidence.HIGH
        return None

    kem_expr = "oqs::kem::Kem::new(oqs::kem::Algorithm::MlKem768)"
    sig_expr = "oqs::sig::Sig::new(oqs::sig::Algorithm::MlDsa65)"

    if alg == "RSA":
        target_expr = kem_expr if rsa_kem else sig_expr
        if rsa_kem:
            updated, count = re.subn(r"\b(?:Pkcs1v15Encrypt|Oaep)\b", f"{kem_expr}.unwrap()", line, count=1)
            if count:
                return updated, MigrationConfidence.MEDIUM
        for pat in (r"\bRsaPrivateKey::(?:new|generate)\b", r"\bRsaPublicKey::\w+\b"):
            updated = _replace_call(line, pat, target_expr)
            if updated is not None:
                return updated, MigrationConfidence.MEDIUM
        updated, count = re.subn(r"\b(?:RsaPrivateKey|RsaPublicKey|Pkcs1v15Sign)\b", f"{target_expr}.unwrap()", line, count=1)
        if count:
            return updated, MigrationConfidence.MEDIUM
        return None

    if alg == "ECDSA":
        for pat in (r"\b(?:ecdsa::)?SigningKey::\w+", r"\b(?:ecdsa::)?VerifyingKey::\w+"):
            updated = _replace_call(line, pat, sig_expr)
            if updated is not None:
                if not re.search(r"\.(?:unwrap|expect)\b|\?\s*;?\s*$", updated):
                    updated = updated.replace(sig_expr, f"{sig_expr}.unwrap()", 1)
                return updated, MigrationConfidence.MEDIUM
        updated, count = re.subn(
            r"\b(?:ECDSA_P256_SHA256_ASN1_SIGNING|SigningKey|VerifyingKey)\b",
            f"{sig_expr}.unwrap()",
            line,
            count=1,
        )
        if count:
            return updated, MigrationConfidence.MEDIUM
        return None

    if alg == "DSA":
        updated = _replace_call(line, r"\b(?:dsa::)?DsaPrivateKey::\w+", sig_expr)
        if updated is not None:
            if not re.search(r"\.(?:unwrap|expect)\b|\?\s*;?\s*$", updated):
                updated = updated.replace(sig_expr, f"{sig_expr}.unwrap()", 1)
            return updated, MigrationConfidence.MEDIUM
        return None

    if alg in {"ECDH", "DH"}:
        for pat in (r"\bring::agreement::ECDH_P256\b", r"\bEphemeralSecret\b", r"\bDiffieHellman\b"):
            updated, count = re.subn(pat, f"{kem_expr}.unwrap()", line, count=1)
            if count:
                return updated, MigrationConfidence.MEDIUM
        return None

    return None


def _rewrite_line(
    line: str, finding: CryptoFinding, *, rsa_kem: bool = False
) -> tuple[str, MigrationConfidence] | None:
    if finding.language == Language.PYTHON:
        return _rewrite_python(line, finding, rsa_kem=rsa_kem)
    if finding.language in {Language.C, Language.CPP}:
        return _rewrite_c_cpp(line, finding, rsa_kem=rsa_kem)
    if finding.language == Language.RUST:
        return _rewrite_rust(line, finding, rsa_kem=rsa_kem)
    return None


def _build_unified_diff(
    file_path: str, original_lines: list[str], updated_lines: list[str]
) -> str:
    return "\n".join(
        difflib.unified_diff(
            original_lines,
            updated_lines,
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            lineterm="",
        )
    )


def _split_lines_preserve_endings(text: str) -> tuple[list[str], list[str]]:
    raw_lines = text.splitlines(keepends=True)
    bodies: list[str] = []
    endings: list[str] = []
    for raw in raw_lines:
        if raw.endswith("\r\n"):
            bodies.append(raw[:-2])
            endings.append("\r\n")
        elif raw.endswith("\n"):
            bodies.append(raw[:-1])
            endings.append("\n")
        else:
            bodies.append(raw)
            endings.append("")
    return bodies, endings


def _finding_sort_key(finding: CryptoFinding) -> tuple[int, int]:
    priority = 0 if finding.primitive_type == PrimitiveType.HASH else 1
    return (finding.line_number, priority)


def build_migration(
    findings: list[CryptoFinding], *, apply: bool = False
) -> tuple[MigrationPlan, str]:
    patches: list[MigrationPatch] = []
    skipped: list[CryptoFinding] = []
    coalesced_diffs: list[str] = []
    wire_warnings: list[str] = []
    file_texts: dict[str, str] = {}

    by_file: dict[str, list[CryptoFinding]] = defaultdict(list)
    for finding in findings:
        by_file[finding.file_path].append(finding)

    for file_path in sorted(by_file):
        path = Path(file_path)
        file_findings = sorted(by_file[file_path], key=_finding_sort_key)
        if not path.is_file():
            skipped.extend(file_findings)
            continue

        raw_bytes = path.read_bytes()
        raw_text = raw_bytes.decode("utf-8", errors="replace")
        file_texts[file_path] = raw_text
        buffer_warnings = _detect_fixed_width_buffer_warnings(raw_text)
        for warning in buffer_warnings:
            scoped_warning = f"{file_path}: {warning}"
            if scoped_warning not in wire_warnings:
                wire_warnings.append(scoped_warning)
        orig_bodies, endings = _split_lines_preserve_endings(raw_text)
        current_bodies = list(orig_bodies)
        file_changed = False
        cached_contexts: dict[Language, EnvelopeContext] = {}

        for finding in file_findings:
            if finding.envelope_context != EnvelopeContext():
                context = finding.envelope_context
            else:
                if finding.language not in cached_contexts:
                    cached_contexts[finding.language] = detect_envelope_context_from_source(
                        file_path, raw_bytes, finding.language
                    )
                context = cached_contexts[finding.language]

            classification = _classify_finding(finding, context)
            spec = _spec_for_finding(finding, classification, context)
            line_idx = finding.line_number - 1
            if spec is None or line_idx < 0 or line_idx >= len(orig_bodies):
                skipped.append(finding)
                continue

            rsa_kem = _is_rsa_kem(finding, classification)
            orig_line = orig_bodies[line_idx]
            patch_rewrite = _rewrite_line(orig_line, finding, rsa_kem=rsa_kem)
            if patch_rewrite is None:
                skipped.append(finding)
                continue

            patched_line, confidence = patch_rewrite
            if patched_line == orig_line:
                skipped.append(finding)
                continue

            single_patched_bodies = list(orig_bodies)
            single_patched_bodies[line_idx] = patched_line
            patch_diff = _build_unified_diff(file_path, orig_bodies, single_patched_bodies)
            symmetric_ciphers = list(dict.fromkeys([*context.weak_ciphers, *context.strong_ciphers]))
            combined_warnings = list(dict.fromkeys([*spec.warnings, *buffer_warnings]))

            patches.append(
                MigrationPatch(
                    file_path=file_path,
                    line_number=finding.line_number,
                    original_primitive=finding.algorithm,
                    target_pqc_algorithm=spec.target_algorithm,
                    unified_diff=patch_diff,
                    confidence=confidence,
                    warnings=combined_warnings,
                    classification=classification,
                    symmetric_ciphers=symmetric_ciphers,
                )
            )

            seq_rewrite = _rewrite_line(current_bodies[line_idx], finding, rsa_kem=rsa_kem)
            if seq_rewrite is not None:
                current_bodies[line_idx] = seq_rewrite[0]
                file_changed = True

        if file_changed:
            coalesced_diffs.append(_build_unified_diff(file_path, orig_bodies, current_bodies))
            if apply:
                rebuilt = "".join(
                    body + ending for body, ending in zip(current_bodies, endings)
                )
                path.write_text(rebuilt, encoding="utf-8")

    for warning in _detect_mldsa_mode_mismatches(findings, file_texts, patches):
        if warning not in wire_warnings:
            wire_warnings.append(warning)

    plan = MigrationPlan(
        findings_analyzed=len(findings),
        patches=patches,
        skipped_findings=skipped,
        wire_warnings=wire_warnings,
    )
    return plan, "\n".join(coalesced_diffs)


def plan_migrations(
    findings: list[CryptoFinding], *, apply: bool = False
) -> MigrationPlan:
    plan, _ = build_migration(findings, apply=apply)
    return plan


def migrate_path(target: str | Path, *, apply: bool = False) -> MigrationPlan:
    findings = scan_path(target)
    return plan_migrations(findings, apply=apply)


def plan_to_dict(plan: MigrationPlan, *, applied: bool = False) -> dict[str, Any]:
    return {
        "findings_analyzed": plan.findings_analyzed,
        "applied": applied,
        "patch_count": len(plan.patches),
        "skipped_count": len(plan.skipped_findings),
        "wire_warnings": list(plan.wire_warnings),
        "patches": [
            {
                "file_path": p.file_path,
                "line_number": p.line_number,
                "original_primitive": p.original_primitive,
                "target_pqc_algorithm": p.target_pqc_algorithm,
                "unified_diff": p.unified_diff,
                "confidence": p.confidence.value,
                "classification": p.classification.value,
                "symmetric_ciphers": list(p.symmetric_ciphers),
                "warnings": list(p.warnings),
            }
            for p in plan.patches
        ],
        "skipped_findings": [
            {
                "file_path": f.file_path,
                "line_number": f.line_number,
                "language": f.language.value,
                "algorithm": f.algorithm,
                "primitive_type": f.primitive_type.value,
                "quantum_risk": f.quantum_risk.value,
                "symbol": f.symbol,
                "recommendation": f.recommendation,
            }
            for f in plan.skipped_findings
        ],
    }
