/*
 * Mini-IKE-TB — Authentication tag computation and verification
 *
 * Two modes:
 *   SECURE      – AUTH = HMAC(SK_auth, SHA256(INIT || RESP))
 *   VULNERABLE  – AUTH = HMAC(SK_auth, selected_algo)  ← no binding
 */

#include "auth.h"
#include "crypto.h"

#include <openssl/crypto.h>   /* CRYPTO_memcmp */

/* ── Secure (transcript-bound) ──────────────────────────────────────── */

void auth_compute_secure(uint8_t tag[32],
                         const uint8_t sk_auth[32],
                         const uint8_t transcript_hash[32])
{
    hmac_sha256(tag, sk_auth, 32, transcript_hash, 32);
}

/* ── Vulnerable (algo-only) ─────────────────────────────────────────── */

void auth_compute_vulnerable(uint8_t tag[32],
                             const uint8_t sk_auth[32],
                             uint8_t selected_algo)
{
    /* Bind only to the one-byte algorithm selector — trivially
     * downgrade-able if a MITM edits the INIT message.              */
    hmac_sha256(tag, sk_auth, 32, &selected_algo, 1);
}

/* ── Verify (constant-time) ─────────────────────────────────────────── */

int auth_verify(const uint8_t expected[32],
                const uint8_t received[32])
{
    return CRYPTO_memcmp(expected, received, 32);
}
