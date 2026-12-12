import hashlib
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, rsa


# Comment mentioning RSA_new and hashlib.md5 should not trigger false positives.
def legacy_crypto_operations(payload: bytes) -> dict[str, object]:
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    dsa_key = dsa.generate_private_key(key_size=2048)
    dh_params = dh.generate_parameters(generator=2, key_size=2048)
    signature = ec_key.sign(payload, ec.ECDSA(hashes.SHA1()))
    digest_md5 = hashlib.md5(payload).hexdigest()
    digest_sha1 = hashlib.new("sha1", payload).hexdigest()
    return {
        "rsa": rsa_key,
        "dsa": dsa_key,
        "dh": dh_params,
        "sig": signature,
        "md5": digest_md5,
        "sha1": digest_sha1,
    }
