/*
 * Mini-IKE-TB — Key Derivation Functions
 *
 * Mirrors IKEv2 key schedule:
 *   SKEYSEED = HMAC(Ni || Nr, Z)
 *   SK_auth  = HMAC(SKEYSEED, "auth")
 *   SK_enc   = HMAC(SKEYSEED, "enc")
 */

#include "kdf.h"
#include "crypto.h"

#include <string.h>

/* ── SKEYSEED ───────────────────────────────────────────────────────── */

void kdf_skeyseed(uint8_t skeyseed[32],
                  const uint8_t ni[32],
                  const uint8_t nr[32],
                  const uint8_t *z, size_t z_len)
{
    /* key = Ni || Nr  (64 bytes) */
    uint8_t key[64];
    memcpy(key,      ni, 32);
    memcpy(key + 32, nr, 32);

    hmac_sha256(skeyseed, key, 64, z, z_len);
}

/* ── SK_auth ────────────────────────────────────────────────────────── */

void kdf_sk_auth(uint8_t sk_auth[32],
                 const uint8_t skeyseed[32])
{
    const char *label = "auth";
    hmac_sha256(sk_auth,
                skeyseed, 32,
                (const uint8_t *)label, strlen(label));
}

/* ── SK_enc (reserved) ──────────────────────────────────────────────── */

void kdf_sk_enc(uint8_t sk_enc[32],
                const uint8_t skeyseed[32])
{
    const char *label = "enc";
    hmac_sha256(sk_enc,
                skeyseed, 32,
                (const uint8_t *)label, strlen(label));
}
