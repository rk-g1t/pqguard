#include <openssl/rsa.h>
#include <openssl/ecdsa.h>
#include <openssl/dsa.h>
#include <openssl/dh.h>
#include <openssl/evp.h>

// Comment: MD5_Init and SHA1_Init here must be ignored by AST traversal.
void legacy_openssl_routines(const unsigned char *data, size_t len) {
    RSA *rsa = RSA_new();
    EC_KEY *ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    ECDSA_SIG *sig = nullptr;
    (void)sig;
    DSA *dsa = DSA_new();
    DH *dh = DH_new();

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_md5(), nullptr);
    EVP_DigestInit_ex(ctx, EVP_sha1(), nullptr);
    EVP_DigestUpdate(ctx, data, len);

    EVP_MD_CTX_free(ctx);
    DH_free(dh);
    DSA_free(dsa);
    EC_KEY_free(ec);
    RSA_free(rsa);
}
