/*
 * Mini-IKE-TB — Key Derivation Functions
 */

#ifndef KDF_H
#define KDF_H

#include <stdint.h>
#include <stddef.h>

/*
 * Compute SKEYSEED = HMAC-SHA256(Ni || Nr, Z)
 *
 * ni, nr     – initiator / responder nonces  (32 bytes each)
 * z          – shared secret material
 * z_len      – length of Z  (32 for classical, 64 for hybrid)
 * skeyseed   – 32-byte output
 */
void kdf_skeyseed(uint8_t skeyseed[32],
                  const uint8_t ni[32],
                  const uint8_t nr[32],
                  const uint8_t *z, size_t z_len);

/*
 * Derive SK_auth = HMAC-SHA256(SKEYSEED, "auth")
 */
void kdf_sk_auth(uint8_t sk_auth[32],
                 const uint8_t skeyseed[32]);

/*
 * Derive SK_enc = HMAC-SHA256(SKEYSEED, "enc")
 * (reserved for future use)
 */
void kdf_sk_enc(uint8_t sk_enc[32],
                const uint8_t skeyseed[32]);

#endif /* KDF_H */
