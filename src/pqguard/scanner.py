import ast
from pathlib import Path

import tree_sitter
import tree_sitter_c
import tree_sitter_cpp
import tree_sitter_rust

from pqguard.models import CryptoFinding, EnvelopeContext, Language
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
}

_TS_PARSERS: dict[Language, tree_sitter.Parser] = {
    Language.C: tree_sitter.Parser(tree_sitter.Language(tree_sitter_c.language())),
    Language.CPP: tree_sitter.Parser(tree_sitter.Language(tree_sitter_cpp.language())),
    Language.RUST: tree_sitter.Parser(tree_sitter.Language(tree_sitter_rust.language())),
}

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
}

_PYTHON_HASHLIB_NAMES: dict[str, str] = {
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha-1": "SHA-1",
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
    "k256::ecdsa": "ECDSA",
    "p256::ecdh": "ECDH",
    "k256::ecdh": "ECDH",
    "dsa::": "DSA",
    "md5::": "MD5",
    "sha1::": "SHA-1",
}

_RUST_AMBIGUOUS_SYMBOLS: set[str] = {
    "SigningKey",
    "VerifyingKey",
    "EphemeralSecret",
    "Oaep",
}

_C_CPP_STRING_DISPATCH_CALLS: set[str] = {
    "EVP_get_digestbyname",
    "EVP_get_cipherbyname",
    "EVP_MD_fetch",
    "EVP_Q_digest",
    "EVP_CIPHER_fetch",
    "EVP_PKEY_CTX_new_from_name",
    "gcry_md_map_name",
    "gnutls_digest_get_id",
}

_STRING_ALG_MAP: dict[str, str] = {
    "rsa": "RSA",
    "ecdsa": "ECDSA",
    "ecdh": "ECDH",
    "dsa": "DSA",
    "dh": "DH",
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha-1": "SHA-1",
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
    def __init__(self, file_path: str) -> None:
        self.file_path = file_path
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


def _scan_python_with_context(file_path: str, source: str) -> tuple[list[CryptoFinding], EnvelopeContext]:
    tree = ast.parse(source, filename=file_path)
    visitor = _PythonCryptoVisitor(file_path)
    visitor.visit(tree)
    context = visitor.envelope.build()
    return _attach_envelope(_deduplicate(visitor.findings), context), context


def _scan_python(file_path: str, source: str) -> list[CryptoFinding]:
    findings, _ = _scan_python_with_context(file_path, source)
    return findings


def _node_text(node: tree_sitter.Node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _match_c_cpp_node(
    node: tree_sitter.Node, source_bytes: bytes
) -> tuple[str, str] | None:
    text = _node_text(node, source_bytes)
    if node.type == "preproc_include":
        cleaned = text.replace('"', "").replace("<", "").replace(">", "")
        for header, alg in _C_CPP_INCLUDE_HINTS.items():
            if header in cleaned:
                return alg, header
        return None

    if node.type == "string_literal":
        parent = node.parent
        if parent and parent.type == "argument_list" and parent.parent and parent.parent.type == "call_expression":
            func_node = parent.parent.child_by_field_name("function")
            if func_node is not None and _node_text(func_node, source_bytes).split("::")[-1] in _C_CPP_STRING_DISPATCH_CALLS:
                unquoted = text.strip('"').lower()
                if unquoted in _STRING_ALG_MAP:
                    return _STRING_ALG_MAP[unquoted], text
        return None

    if node.type in {"identifier", "type_identifier"}:
        if text in _C_CPP_SYMBOLS:
            return _C_CPP_SYMBOLS[text], text
    return None


def _collect_rust_vuln_imports(root: tree_sitter.Node, source_bytes: bytes) -> set[str]:
    imported: set[str] = set()
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type == "use_declaration":
            use_text = _node_text(node, source_bytes).removeprefix("pub").strip().removeprefix("use").strip()
            if any(use_text.startswith(prefix) for prefix in _RUST_SCOPED_PREFIXES):
                for sym in _RUST_AMBIGUOUS_SYMBOLS:
                    if sym in use_text:
                        imported.add(sym)
            continue
        stack.extend(node.children)
    return imported


def _match_rust_node(
    node: tree_sitter.Node, source_bytes: bytes, vuln_imports: set[str]
) -> tuple[str, str] | None:
    text = _node_text(node, source_bytes)
    if node.type in {"scoped_identifier", "scoped_type_identifier"}:
        for prefix, alg in _RUST_SCOPED_PREFIXES.items():
            if text.startswith(prefix):
                return alg, text
        leaf = text.split("::")[-1]
        if leaf in _RUST_SYMBOLS and leaf not in _RUST_AMBIGUOUS_SYMBOLS:
            return _RUST_SYMBOLS[leaf], text
        return None

    if node.type in {"identifier", "type_identifier"}:
        parent = node.parent
        if parent and parent.type in {"scoped_identifier", "scoped_type_identifier"}:
            if parent.child_by_field_name("name") == node:
                return None
        if text in _RUST_AMBIGUOUS_SYMBOLS and text not in vuln_imports:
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
    node: tree_sitter.Node, source_bytes: bytes, vuln_imports: set[str], envelope: _EnvelopeAccumulator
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


def _scan_tree_sitter_with_context(
    file_path: str, source_bytes: bytes, language: Language
) -> tuple[list[CryptoFinding], EnvelopeContext]:
    parser = _TS_PARSERS[language]
    tree = parser.parse(source_bytes)
    vuln_imports = _collect_rust_vuln_imports(tree.root_node, source_bytes) if language == Language.RUST else set()
    findings: list[CryptoFinding] = []
    envelope = _EnvelopeAccumulator()

    stack: list[tree_sitter.Node] = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type in _TS_COMMENT_TYPES:
            continue
        if language == Language.RUST:
            _collect_rust_envelope(node, source_bytes, vuln_imports, envelope)
            match = _match_rust_node(node, source_bytes, vuln_imports)
        else:
            _collect_c_cpp_envelope(node, source_bytes, envelope)
            match = _match_c_cpp_node(node, source_bytes)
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
    file_path: str, source_bytes: bytes, language: Language
) -> list[CryptoFinding]:
    findings, _ = _scan_tree_sitter_with_context(file_path, source_bytes, language)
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


def scan_file(path: str | Path) -> list[CryptoFinding]:
    file_path = Path(path)
    language = _EXTENSION_LANGUAGE.get(file_path.suffix.lower())
    if language is None:
        return []

    raw_bytes = file_path.read_bytes()
    display_path = file_path.as_posix()
    if language == Language.PYTHON:
        return _scan_python(display_path, raw_bytes.decode("utf-8", errors="replace"))
    return _scan_tree_sitter(display_path, raw_bytes, language)


def scan_path(target: str | Path) -> list[CryptoFinding]:
    root = Path(target)
    if not root.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target}")
    if root.is_file():
        return scan_file(root)

    findings: list[CryptoFinding] = []
    for file_path in sorted(root.rglob("*")):
        if file_path.is_file() and file_path.suffix.lower() in _EXTENSION_LANGUAGE:
            findings.extend(scan_file(file_path))
    return findings
