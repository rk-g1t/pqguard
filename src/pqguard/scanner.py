import ast
from pathlib import Path

import tree_sitter
import tree_sitter_c
import tree_sitter_cpp
import tree_sitter_rust

from pqguard.models import CryptoFinding, Language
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
    "dsa::": "DSA",
    "md5::": "MD5",
    "sha1::": "SHA-1",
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

_TS_COMMENT_TYPES = {"comment", "line_comment", "block_comment"}


def _make_finding(
    file_path: str,
    line_number: int,
    language: Language,
    algorithm: str,
    symbol: str,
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


class _PythonCryptoVisitor(ast.NodeVisitor):
    def __init__(self, file_path: str) -> None:
        self.file_path = file_path
        self.aliases: dict[str, str] = {}
        self.findings: list[CryptoFinding] = []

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
        if resolved in _PYTHON_EXACT_SYMBOLS:
            return _PYTHON_EXACT_SYMBOLS[resolved]
        for pattern, alg in _PYTHON_EXACT_SYMBOLS.items():
            if resolved.endswith(f".{pattern}"):
                return alg
        return None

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
        alg = self._match_symbol(resolved)
        if alg:
            self._record(node.lineno, alg, resolved)
            return
        self.visit(node.value)


def _scan_python(file_path: str, source: str) -> list[CryptoFinding]:
    tree = ast.parse(source, filename=file_path)
    visitor = _PythonCryptoVisitor(file_path)
    visitor.visit(tree)
    return _deduplicate(visitor.findings)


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
        unquoted = text.strip('"').lower()
        if unquoted in _STRING_ALG_MAP and node.parent and node.parent.type == "argument_list":
            return _STRING_ALG_MAP[unquoted], text
        return None

    if node.type in {"identifier", "type_identifier", "field_identifier"}:
        if text in _C_CPP_SYMBOLS:
            return _C_CPP_SYMBOLS[text], text
    return None


def _match_rust_node(
    node: tree_sitter.Node, source_bytes: bytes
) -> tuple[str, str] | None:
    text = _node_text(node, source_bytes)
    if node.type in {"scoped_identifier", "scoped_type_identifier"}:
        for prefix, alg in _RUST_SCOPED_PREFIXES.items():
            if text.startswith(prefix):
                return alg, text
        leaf = text.split("::")[-1]
        if leaf in _RUST_SYMBOLS:
            return _RUST_SYMBOLS[leaf], text
        return None

    if node.type in {"identifier", "type_identifier"}:
        if text in _RUST_SYMBOLS:
            return _RUST_SYMBOLS[text], text
    return None


def _scan_tree_sitter(
    file_path: str, source_bytes: bytes, language: Language
) -> list[CryptoFinding]:
    parser = _TS_PARSERS[language]
    tree = parser.parse(source_bytes)
    matcher = _match_rust_node if language == Language.RUST else _match_c_cpp_node
    findings: list[CryptoFinding] = []

    stack: list[tree_sitter.Node] = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type in _TS_COMMENT_TYPES:
            continue
        match = matcher(node, source_bytes)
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

    return _deduplicate(findings)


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
