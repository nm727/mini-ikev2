/*
 * Mini-IKE-TB — Authentication helpers
 */

#ifndef AUTH_H
#define AUTH_H

#include <stdint.h>

/*
 * Compute AUTH tag (transcript-bound — secure).
 *   AUTH = HMAC(SK_auth, transcript_hash)
 */
void auth_compute_secure(uint8_t tag[32],
                         const uint8_t sk_auth[32],
                         const uint8_t transcript_hash[32]);

/*
 * Compute AUTH tag (vulnerable — binds only to selected_algo).
 *   AUTH = HMAC(SK_auth, selected_algo)
 */
void auth_compute_vulnerable(uint8_t tag[32],
                             const uint8_t sk_auth[32],
                             uint8_t selected_algo);

/*
 * Verify AUTH tag (constant-time compare).
 * Returns 0 on match, non-zero on mismatch.
 */
int auth_verify(const uint8_t expected[32],
                const uint8_t received[32]);

#endif /* AUTH_H */
