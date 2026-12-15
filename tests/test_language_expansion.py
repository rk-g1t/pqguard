from pathlib import Path

from pqguard.models import Language
from pqguard.scanner import detect_envelope_context, scan_file, scan_path


def test_scan_go_crypto_and_ignore_safe_mlkem(tmp_path: Path):
    go_file = tmp_path / "crypto_service.go"
    go_file.write_text(
        'package main\n'
        'import (\n'
        '    "crypto/aes"\n'
        '    "crypto/cipher"\n'
        '    "crypto/ecdsa"\n'
        '    "crypto/elliptic"\n'
        '    "crypto/md5"\n'
        '    "crypto/mlkem"\n'
        '    "crypto/rsa"\n'
        '    "crypto/sha1"\n'
        '    "github.com/cloudflare/circl/kem/kyber/kyber768"\n'
        ')\n'
        '// rsa.GenerateKey comment should be ignored\n'
        'func run() {\n'
        '    _, _ = rsa.GenerateKey(nil, 2048)\n'
        '    _, _ = ecdsa.GenerateKey(elliptic.P256(), nil)\n'
        '    _ = md5.New()\n'
        '    _ = sha1.New()\n'
        '    _ = kyber768.Scheme()\n'
        '    _, _ = mlkem.GenerateKey768()\n'
        '    block, _ := aes.NewCipher(make([]byte, 32))\n'
        '    _, _ = cipher.NewGCM(block)\n'
        '}\n',
        encoding="utf-8",
    )

    findings = scan_file(go_file)
    algs = {f.algorithm for f in findings}
    assert {"RSA", "ECDSA", "ECC", "MD5", "SHA-1", "KyberDraft"} <= algs
    assert all(f.language == Language.GO for f in findings)
    assert all(f.line_number != 13 for f in findings)
    assert all(f.line_number != 20 for f in findings)

    ctx = detect_envelope_context(go_file)
    assert "AES-256" in ctx.strong_ciphers or "AESGCM" in ctx.strong_ciphers


def test_scan_js_and_ts_crypto_and_unresolved(tmp_path: Path):
    js_file = tmp_path / "auth.js"
    js_file.write_text(
        'const crypto = require("node:crypto");\n'
        'const NodeRSA = require("node-rsa");\n'
        'function digest(alg, data) {\n'
        '  const a = crypto.createHash("sha1").update(data).digest("hex");\n'
        '  const b = crypto.createHash(alg).update(data).digest("hex");\n'
        '  const ok = crypto.createHash("sha256").update(data).digest("hex");\n'
        '  return [a, b, ok];\n'
        '}\n'
        'function encryptKey(pub, buf) {\n'
        '  return crypto.publicEncrypt(pub, buf);\n'
        '}\n',
        encoding="utf-8",
    )

    ts_file = tmp_path / "webcrypto.ts"
    ts_file.write_text(
        'export async function setupKeys(subtle: SubtleCrypto) {\n'
        '  await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);\n'
        '  await subtle.generateKey({ name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["encrypt"]);\n'
        '  await subtle.digest("SHA-256", new Uint8Array([1, 2]));\n'
        '}\n',
        encoding="utf-8",
    )

    js_findings = scan_file(js_file)
    assert {f.algorithm for f in js_findings} >= {"RSA", "SHA-1", "UNRESOLVED_CRYPTO"}
    assert all(f.language == Language.JAVASCRIPT for f in js_findings)
    assert any(f.envelope_context.has_asymmetric_encryption for f in js_findings)
    assert all(f.line_number != 6 for f in js_findings)

    ts_findings = scan_file(ts_file)
    assert {f.algorithm for f in ts_findings} == {"ECDSA", "RSA"}
    assert all(f.language == Language.TYPESCRIPT for f in ts_findings)
    assert all(f.line_number != 4 for f in ts_findings)


def test_scan_java_kem_kdf_and_bouncycastle_186(tmp_path: Path):
    java_file = tmp_path / "PqcVault.java"
    java_file.write_text(
        "import javax.crypto.KEM;\n"
        "import javax.crypto.KDF;\n"
        "import javax.crypto.Cipher;\n"
        "import org.bouncycastle.crypto.generators.RSAKeyPairGenerator;\n"
        "import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator;\n"
        "import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator;\n"
        "import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyPairGenerator;\n"
        "import org.bouncycastle.pqc.crypto.mldsa.HashMLDSASigner;\n"
        "public class PqcVault {\n"
        "    public void run(String dynamicAlg) throws Exception {\n"
        '        KEM.getInstance("DHKEM");\n'
        '        KEM.getInstance("ML-KEM-768");\n'
        "        KEM.getInstance(dynamicAlg);\n"
        '        KDF.getInstance("HKDF-SHA1");\n'
        '        KDF.getInstance("HKDF-SHA256");\n'
        '        Cipher.getInstance("AES/GCM/NoPadding");\n'
        "        new RSAKeyPairGenerator();\n"
        "        new MLKEMKeyPairGenerator();\n"
        "        new MLDSAKeyPairGenerator();\n"
        "        new SLHDSAKeyPairGenerator();\n"
        "        new HashMLDSASigner();\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    findings = scan_file(java_file)
    algs = {f.algorithm for f in findings}
    assert algs == {"ECDH", "UNRESOLVED_CRYPTO", "SHA-1", "RSA", "HashML-DSA"}
    assert all(f.language == Language.JAVA for f in findings)
    for safe_line in (12, 15, 16, 18, 19, 20):
        assert all(f.line_number != safe_line for f in findings)

    ctx = detect_envelope_context(java_file)
    assert "AESGCM" in ctx.strong_ciphers

    repo_findings = scan_path(tmp_path)
    assert {f.language for f in repo_findings} == {Language.JAVA}
