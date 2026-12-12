use rsa::{Pkcs1v15Encrypt, RsaPrivateKey};
use ecdsa::SigningKey;
use dsa::DsaPrivateKey;
use md5::Md5;
use sha1::Sha1;

// Comment: RSA and MD5 in comments must be ignored.
pub fn run_legacy_crypto() {
    let mut rng = rand::thread_rng();
    let _rsa = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let _pad = Pkcs1v15Encrypt;
    let _sig = SigningKey::random(&mut rng);
    let _dsa = DsaPrivateKey::generate(&mut rng, 2048);
    let _m = Md5::new();
    let _s = Sha1::new();
    let _ecdh = ring::agreement::ECDH_P256;
}
