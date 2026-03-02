/*
 * Mini-IKE-TB — Cryptographic primitives (OpenSSL backend)
 *
 * Wraps X25519, SHA-256, HMAC-SHA256, and CSPRNG via libcrypto.
 */

#include "crypto.h"

#include <string.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/err.h>

/* ── helpers ────────────────────────────────────────────────────────── */

static void die_ssl(const char *msg)
{
    fprintf(stderr, "[crypto] %s: ", msg);
    ERR_print_errors_fp(stderr);
    exit(1);
}

#include <stdio.h>
#include <stdlib.h>

/* ── random bytes ───────────────────────────────────────────────────── */

void random_bytes(uint8_t *buf, size_t len)
{
    if (RAND_bytes(buf, (int)len) != 1)
        die_ssl("RAND_bytes");
}

/* ── X25519 key-pair ────────────────────────────────────────────────── */

void generate_keypair(uint8_t pub[32], uint8_t priv[32])
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    if (!ctx)
        die_ssl("EVP_PKEY_CTX_new_id");

    if (EVP_PKEY_keygen_init(ctx) <= 0)
        die_ssl("keygen_init");

    if (EVP_PKEY_keygen(ctx, &pkey) <= 0)
        die_ssl("keygen");

    size_t len;

    /* Extract private key raw bytes */
    len = 32;
    if (EVP_PKEY_get_raw_private_key(pkey, priv, &len) != 1)
        die_ssl("get_raw_private_key");

    /* Extract public key raw bytes */
    len = 32;
    if (EVP_PKEY_get_raw_public_key(pkey, pub, &len) != 1)
        die_ssl("get_raw_public_key");

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
}

/* ── X25519 shared secret ──────────────────────────────────────────── */

void compute_shared(uint8_t shared[32],
                    const uint8_t priv[32],
                    const uint8_t peer_pub[32])
{
    EVP_PKEY *our_key  = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519,
                                                       NULL, priv, 32);
    EVP_PKEY *peer_key = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519,
                                                      NULL, peer_pub, 32);
    if (!our_key || !peer_key)
        die_ssl("raw key import");

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(our_key, NULL);
    if (!ctx)
        die_ssl("CTX_new derive");

    if (EVP_PKEY_derive_init(ctx) <= 0)
        die_ssl("derive_init");

    if (EVP_PKEY_derive_set_peer(ctx, peer_key) <= 0)
        die_ssl("derive_set_peer");

    size_t len = 32;
    if (EVP_PKEY_derive(ctx, shared, &len) <= 0)
        die_ssl("derive");

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(our_key);
    EVP_PKEY_free(peer_key);
}

/* ── SHA-256 ────────────────────────────────────────────────────────── */

void sha256(uint8_t out[32], const uint8_t *data, size_t len)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx)
        die_ssl("MD_CTX_new");

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1)
        die_ssl("DigestInit");
    if (EVP_DigestUpdate(ctx, data, len) != 1)
        die_ssl("DigestUpdate");

    unsigned int dlen = 32;
    if (EVP_DigestFinal_ex(ctx, out, &dlen) != 1)
        die_ssl("DigestFinal");

    EVP_MD_CTX_free(ctx);
}

/* ── HMAC-SHA256 ────────────────────────────────────────────────────── */

void hmac_sha256(uint8_t out[32],
                 const uint8_t *key,  size_t keylen,
                 const uint8_t *data, size_t datalen)
{
    unsigned int len = 32;
    if (!HMAC(EVP_sha256(), key, (int)keylen, data, datalen, out, &len))
        die_ssl("HMAC");
}
