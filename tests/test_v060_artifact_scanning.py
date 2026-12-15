import datetime
import hashlib
import io
import json
from pathlib import Path
import tarfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from pqguard.cli import main
from pqguard.models import Language
from pqguard.scanner import scan_file, scan_path


def _generate_self_signed_cert(
    key,
    common_name: str,
    hash_alg: hashes.HashAlgorithm | None = None,
) -> x509.Certificate:
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hash_alg or hashes.SHA256())
    )


def _tar_bytes(entries: dict[str, bytes], *, gzip_compress: bool = False) -> bytes:
    buf = io.BytesIO()
    mode = "w:gz" if gzip_compress else "w"
    with tarfile.open(fileobj=buf, mode=mode) as tf:
        for name, data in entries.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_scan_x509_pem_crt_der_and_pkcs12(tmp_path: Path):
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    rsa_cert = _generate_self_signed_cert(rsa_key, "rsa.example.com", hashes.SHA256())
    ec_cert = _generate_self_signed_cert(ec_key, "ec.example.com", hashes.SHA256())

    rsa_pem_bytes = rsa_cert.public_bytes(serialization.Encoding.PEM)
    ec_pem_bytes = ec_cert.public_bytes(serialization.Encoding.PEM)

    pem_file = tmp_path / "server.pem"
    pem_file.write_bytes(rsa_pem_bytes)
    pem_findings = scan_file(pem_file)
    assert [(f.algorithm, f.language) for f in pem_findings] == [("RSA", Language.CONFIG)]
    assert "BEGIN RSA PRIVATE KEY" not in pem_findings[0].symbol

    der_file = tmp_path / "server.der"
    der_file.write_bytes(rsa_cert.public_bytes(serialization.Encoding.DER))
    der_findings = scan_file(der_file)
    assert [f.algorithm for f in der_findings] == ["RSA"]

    bundle_crt = tmp_path / "bundle.crt"
    bundle_crt.write_bytes(rsa_pem_bytes + b"\n" + ec_pem_bytes)
    bundle_findings = scan_file(bundle_crt)
    bundle_algs = {f.algorithm for f in bundle_findings}
    assert {"RSA", "ECDSA"} <= bundle_algs
    ec_line = next(f.line_number for f in bundle_findings if f.algorithm == "ECDSA")
    rsa_line = next(f.line_number for f in bundle_findings if f.algorithm == "RSA")
    assert ec_line > rsa_line

    p12_plain = tmp_path / "identity.p12"
    p12_plain.write_bytes(
        pkcs12.serialize_key_and_certificates(
            b"server",
            rsa_key,
            rsa_cert,
            [ec_cert],
            serialization.NoEncryption(),
        )
    )
    p12_findings = scan_file(p12_plain)
    assert {"RSA", "ECDSA"} <= {f.algorithm for f in p12_findings}

    p12_enc = tmp_path / "locked.p12"
    p12_enc.write_bytes(
        pkcs12.serialize_key_and_certificates(
            b"locked",
            rsa_key,
            rsa_cert,
            None,
            serialization.BestAvailableEncryption(b"secret"),
        )
    )
    enc_findings = scan_file(p12_enc)
    assert [f.algorithm for f in enc_findings] == ["UNRESOLVED_CRYPTO"]


def test_scan_ssh_config_and_java_security(tmp_path: Path):
    weak_sshd = tmp_path / "sshd_config"
    weak_sshd.write_text(
        "# Legacy OpenSSH settings\n"
        "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n"
        "HostKeyAlgorithms rsa-sha2-512,rsa-sha2-256\n"
        "MACs hmac-sha1,hmac-sha2-256\n",
        encoding="utf-8",
    )
    sshd_algs = {f.algorithm for f in scan_file(weak_sshd)}
    assert {"ECDH", "RSA", "SHA-1"} <= sshd_algs

    pqc_dir = tmp_path / "pqc_ssh"
    pqc_dir.mkdir()
    pqc_sshd = pqc_dir / "sshd_config"
    pqc_sshd.write_text(
        "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512\n",
        encoding="utf-8",
    )
    assert scan_file(pqc_sshd) == []

    weak_java = tmp_path / "java.security"
    weak_java.write_text(
        "jdk.tls.namedGroups=x25519, secp256r1\n"
        "jdk.tls.disabledAlgorithms=SSLv3, RC4\n"
        "jdk.certpath.disabledAlgorithms=SHA1\n",
        encoding="utf-8",
    )
    java_algs = {f.algorithm for f in scan_file(weak_java)}
    assert {"LEGACY_TLS_POLICY", "MD5"} <= java_algs

    safe_java_dir = tmp_path / "safe_java"
    safe_java_dir.mkdir()
    safe_java = safe_java_dir / "java.security"
    safe_java.write_text(
        "jdk.tls.namedGroups=X25519MLKEM768, x25519\n"
        "jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, TLSv1.2, RC4, DES, MD5, SHA1\n"
        "jdk.certpath.disabledAlgorithms=MD2, MD5, SHA1\n",
        encoding="utf-8",
    )
    assert scan_file(safe_java) == []


def test_scan_docker_save_and_oci_image_layers(tmp_path: Path, capsys):
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    rsa_pem = _generate_self_signed_cert(rsa_key, "docker.example").public_bytes(serialization.Encoding.PEM)
    ec_pem = _generate_self_signed_cert(ec_key, "oci.example").public_bytes(serialization.Encoding.PEM)

    layer1_bytes = _tar_bytes(
        {
            "etc/ssl/certs/server.pem": rsa_pem,
            "etc/ssh/sshd_config": b"KexAlgorithms curve25519-sha256\n",
        }
    )
    layer2_bytes = _tar_bytes(
        {
            "app/digest.py": b"import hashlib\nhashlib.sha1(b'x')\n",
            "usr/lib/jvm/conf/security/java.security": b"jdk.tls.namedGroups=x25519, secp256r1\n",
        }
    )
    docker_manifest = json.dumps(
        [{"Config": "config.json", "RepoTags": ["demo:latest"], "Layers": ["l1/layer.tar", "l2/layer.tar"]}]
    ).encode("utf-8")
    docker_tar = tmp_path / "app-image.tar"
    docker_tar.write_bytes(
        _tar_bytes(
            {
                "manifest.json": docker_manifest,
                "l1/layer.tar": layer1_bytes,
                "l2/layer.tar": layer2_bytes,
            }
        )
    )

    docker_findings = scan_file(docker_tar)
    docker_algs = {f.algorithm for f in docker_findings}
    assert {"RSA", "ECDH", "SHA-1", "LEGACY_TLS_POLICY"} <= docker_algs
    assert all("app-image.tar!" in f.file_path for f in docker_findings)

    oci_layer = _tar_bytes(
        {
            "etc/ssl/oci.crt": ec_pem,
            "srv/app.py": b"from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(65537, 2048)\n",
        },
        gzip_compress=True,
    )
    layer_digest = hashlib.sha256(oci_layer).hexdigest()
    oci_manifest = json.dumps(
        {
            "schemaVersion": 2,
            "layers": [
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": f"sha256:{layer_digest}",
                    "size": len(oci_layer),
                }
            ],
        }
    ).encode("utf-8")
    manifest_digest = hashlib.sha256(oci_manifest).hexdigest()
    oci_index = json.dumps(
        {
            "schemaVersion": 2,
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": f"sha256:{manifest_digest}",
                    "size": len(oci_manifest),
                }
            ],
        }
    ).encode("utf-8")
    oci_layout = json.dumps({"imageLayoutVersion": "1.0.0"}).encode("utf-8")

    oci_tgz = tmp_path / "oci-image.tar.gz"
    oci_tgz.write_bytes(
        _tar_bytes(
            {
                "oci-layout": oci_layout,
                "index.json": oci_index,
                f"blobs/sha256/{manifest_digest}": oci_manifest,
                f"blobs/sha256/{layer_digest}": oci_layer,
            },
            gzip_compress=True,
        )
    )
    oci_findings = scan_path(oci_tgz)
    assert {"ECDSA", "RSA"} <= {f.algorithm for f in oci_findings}

    oci_dir = tmp_path / "oci-dir"
    (oci_dir / "blobs" / "sha256").mkdir(parents=True)
    (oci_dir / "oci-layout").write_bytes(oci_layout)
    (oci_dir / "index.json").write_bytes(oci_index)
    (oci_dir / "blobs" / "sha256" / manifest_digest).write_bytes(oci_manifest)
    (oci_dir / "blobs" / "sha256" / layer_digest).write_bytes(oci_layer)

    oci_dir_findings = scan_path(oci_dir)
    assert {"ECDSA", "RSA"} <= {f.algorithm for f in oci_dir_findings}

    cbom_out = tmp_path / "oci.cbom.json"
    rc = main(["scan", str(oci_tgz), "--format", "cbom", "--fail-on", "critical", "-o", str(cbom_out)])
    assert rc == 2
    capsys.readouterr()
    cbom_payload = json.loads(cbom_out.read_text(encoding="utf-8"))
    component_names = {c["name"] for c in cbom_payload.get("components", [])}
    assert {"ECDSA", "RSA"} <= component_names
