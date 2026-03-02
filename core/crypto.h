/*
 * Mini-IKE-TB — Cryptographic primitives
 */

#ifndef CRYPTO_H
#define CRYPTO_H

#include <stdint.h>
#include <stddef.h>

/* Generate an X25519 key-pair.
 * pub  – 32-byte public key  (output)
 * priv – 32-byte private key (output)                                */
void generate_keypair(uint8_t pub[32], uint8_t priv[32]);

/* X25519 shared-secret computation.
 * shared   – 32-byte output
 * priv     – our private key
 * peer_pub – peer's public key                                       */
void compute_shared(uint8_t shared[32],
                    const uint8_t priv[32],
                    const uint8_t peer_pub[32]);

/* SHA-256 hash.
 * out  – 32-byte digest
 * data – input buffer
 * len  – input length                                                */
void sha256(uint8_t out[32],
            const uint8_t *data,
            size_t len);

/* HMAC-SHA256.
 * out     – 32-byte tag
 * key     – HMAC key
 * keylen  – key length
 * data    – input buffer
 * datalen – input length                                             */
void hmac_sha256(uint8_t out[32],
                 const uint8_t *key,  size_t keylen,
                 const uint8_t *data, size_t datalen);

/* Fill buf with len cryptographically random bytes.                   */
void random_bytes(uint8_t *buf, size_t len);

#endif /* CRYPTO_H */
