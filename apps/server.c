/*
 * Mini-IKE-TB — Responder (Server)
 *
 * State machine:
 *   WAIT_INIT → SEND_RESP → DERIVE_KEYS → WAIT_AUTH → VERIFY → DONE
 *
 * Compile-time flags:
 *   -DVULNERABLE   use algo-only AUTH (no transcript binding)
 *
 * Usage:
 *   ./server [port]
 *
 * Default port: 4500
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../core/protocol.h"
#include "../core/crypto.h"
#include "../core/transcript.h"
#include "../core/kdf.h"
#include "../core/auth.h"
#include "../net/udp.h"

int main(int argc, char *argv[])
{
    uint16_t port = DEFAULT_PORT;
    if (argc >= 2) port = (uint16_t)atoi(argv[1]);

    printf("═══════════════════════════════════════════════════════\n");
    printf("  Mini-IKE-TB  ·  RESPONDER (server)\n");
#ifdef VULNERABLE
    printf("  Mode: VULNERABLE (no transcript binding)\n");
#else
    printf("  Mode: SECURE (transcript-bound AUTH)\n");
#endif
    printf("  Listening on 0.0.0.0:%u\n", port);
    printf("═══════════════════════════════════════════════════════\n\n");

    int fd = udp_bind(port);
    if (fd < 0) return 1;

    /* ── 1. Wait for INIT ─────────────────────────────────────────── */

    init_msg_t init;
    char       client_ip[16];
    uint16_t   client_port;

    printf("[WAIT] Waiting for INIT...\n");
    ssize_t n = udp_recv(fd, &init, sizeof(init), client_ip, &client_port);
    if (n < (ssize_t)sizeof(init)) {
        fprintf(stderr, "[!] short INIT (%zd bytes)\n", n);
        close(fd);
        return 1;
    }

    printf("\n[INIT] Received INIT from %s:%u (%zd bytes)\n",
           client_ip, client_port, n);
    printf("[INIT] Version: %u\n", init.version);
    printf("[INIT] Supported algos: 0x%02x (classical%s)\n",
           init.supported_algos,
           (init.supported_algos & ALGO_HYBRID) ? " + hybrid" : "");
    hex_dump("pubkey_i", init.pubkey, KEY_LEN);
    hex_dump("nonce_i",  init.nonce,  NONCE_LEN);

    /* ── 2. Select algorithm & generate key material ──────────────── */

    uint8_t pub_r[KEY_LEN], priv_r[KEY_LEN];
    uint8_t nonce_r[NONCE_LEN];

    generate_keypair(pub_r, priv_r);
    random_bytes(nonce_r, NONCE_LEN);

    /* Prefer hybrid if both sides support it */
    uint8_t selected;
    if (init.supported_algos & ALGO_HYBRID)
        selected = ALGO_HYBRID;
    else
        selected = ALGO_CLASSICAL;

    printf("\n[RESP] Selected algo: 0x%02x (%s)\n",
           selected,
           (selected & ALGO_HYBRID) ? "hybrid" : "classical");

    /* ── 3. Build & send RESP ─────────────────────────────────────── */

    resp_msg_t resp;
    memset(&resp, 0, sizeof(resp));
    resp.selected_algo = selected;
    memcpy(resp.pubkey, pub_r,   KEY_LEN);
    memcpy(resp.nonce,  nonce_r, NONCE_LEN);

    hex_dump("pubkey_r", pub_r,   KEY_LEN);
    hex_dump("nonce_r",  nonce_r, NONCE_LEN);

    printf("[RESP] Sending RESP (%zu bytes) → %s:%u\n",
           sizeof(resp), client_ip, client_port);
    if (udp_send(fd, client_ip, client_port, &resp, sizeof(resp)) < 0) {
        close(fd);
        return 1;
    }

    /* ── 4. Transcript ────────────────────────────────────────────── */

    transcript_ctx_t transcript;
    transcript_init(&transcript);
    transcript_append(&transcript, (const uint8_t *)&init, sizeof(init));
    transcript_append(&transcript, (const uint8_t *)&resp, sizeof(resp));

    uint8_t th[HASH_LEN];
    transcript_hash(&transcript, th);
    hex_dump("transcript hash", th, HASH_LEN);

    /* ── 5. Derive keys ───────────────────────────────────────────── */

    uint8_t z_classical[KEY_LEN];
    compute_shared(z_classical, priv_r, init.pubkey);

    uint8_t z[KEY_LEN + PQC_SS_LEN];
    size_t  z_len;

    if (selected & ALGO_HYBRID) {
        uint8_t z_pqc[PQC_SS_LEN];
        sha256(z_pqc, z_classical, KEY_LEN);

        memcpy(z,            z_classical, KEY_LEN);
        memcpy(z + KEY_LEN,  z_pqc,      PQC_SS_LEN);
        z_len = KEY_LEN + PQC_SS_LEN;
        printf("\n[KEY] Hybrid key exchange (classical + simulated PQC)\n");
    } else {
        memcpy(z, z_classical, KEY_LEN);
        z_len = KEY_LEN;
        printf("\n[KEY] Classical-only key exchange\n");
    }

    hex_dump("Z (shared secret)", z, z_len);

    uint8_t skeyseed[HASH_LEN];
    kdf_skeyseed(skeyseed, init.nonce, nonce_r, z, z_len);
    hex_dump("SKEYSEED", skeyseed, HASH_LEN);

    uint8_t sk_auth[HASH_LEN];
    kdf_sk_auth(sk_auth, skeyseed);
    hex_dump("SK_auth", sk_auth, HASH_LEN);

    /* ── 6. Wait for AUTH ─────────────────────────────────────────── */

    auth_msg_t auth;

    printf("\n[WAIT] Waiting for AUTH...\n");
    n = udp_recv(fd, &auth, sizeof(auth), NULL, NULL);
    if (n < (ssize_t)sizeof(auth)) {
        fprintf(stderr, "[!] short AUTH (%zd bytes)\n", n);
        close(fd);
        return 1;
    }

    printf("[AUTH] Received AUTH (%zd bytes)\n", n);
    hex_dump("received AUTH tag", auth.auth_tag, HMAC_LEN);

    /* ── 7. Verify AUTH ───────────────────────────────────────────── */

    uint8_t expected[HMAC_LEN];

#ifdef VULNERABLE
    printf("[AUTH] Verifying AUTH (VULNERABLE — algo-only binding)\n");
    auth_compute_vulnerable(expected, sk_auth, selected);
#else
    printf("[AUTH] Verifying AUTH (SECURE — transcript-bound)\n");
    auth_compute_secure(expected, sk_auth, th);
#endif

    hex_dump("expected AUTH tag", expected, HMAC_LEN);

    if (auth_verify(expected, auth.auth_tag) == 0) {
        printf("\n╔═══════════════════════════════════════════════════╗\n");
        printf("║  ✓  AUTH VERIFIED — Handshake successful          ║\n");
        printf("╚═══════════════════════════════════════════════════╝\n");
    } else {
        printf("\n╔═══════════════════════════════════════════════════╗\n");
        printf("║  ✗  AUTH FAILED — Possible downgrade attack!      ║\n");
        printf("╚═══════════════════════════════════════════════════╝\n");
        close(fd);
        return 1;
    }

    close(fd);
    return 0;
}
