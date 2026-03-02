/*
 * Mini-IKE-TB — Initiator (Client)
 *
 * State machine:
 *   START → SEND_INIT → WAIT_RESP → DERIVE_KEYS → SEND_AUTH → DONE
 *
 * Compile-time flags:
 *   -DVULNERABLE   use algo-only AUTH (no transcript binding)
 *
 * Usage:
 *   ./client [server_ip] [server_port]
 *
 * Defaults: 127.0.0.1:4500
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
    const char *server_ip   = "127.0.0.1";
    uint16_t    server_port = DEFAULT_PORT;

    if (argc >= 2) server_ip   = argv[1];
    if (argc >= 3) server_port = (uint16_t)atoi(argv[2]);

    printf("═══════════════════════════════════════════════════════\n");
    printf("  Mini-IKE-TB  ·  INITIATOR (client)\n");
#ifdef VULNERABLE
    printf("  Mode: VULNERABLE (no transcript binding)\n");
#else
    printf("  Mode: SECURE (transcript-bound AUTH)\n");
#endif
    printf("  Target: %s:%u\n", server_ip, server_port);
    printf("═══════════════════════════════════════════════════════\n\n");

    /* ── 1. Generate key material ─────────────────────────────────── */

    uint8_t pub_i[KEY_LEN], priv_i[KEY_LEN];
    uint8_t nonce_i[NONCE_LEN];

    generate_keypair(pub_i, priv_i);
    random_bytes(nonce_i, NONCE_LEN);

    printf("[INIT] Generated key-pair and nonce\n");
    hex_dump("pubkey_i", pub_i, KEY_LEN);
    hex_dump("nonce_i",  nonce_i, NONCE_LEN);

    /* ── 2. Build & send INIT ─────────────────────────────────────── */

    init_msg_t init;
    memset(&init, 0, sizeof(init));
    init.version         = PROTOCOL_VERSION;
    init.supported_algos = ALGO_CLASSICAL | ALGO_HYBRID;
    memcpy(init.pubkey, pub_i,   KEY_LEN);
    memcpy(init.nonce,  nonce_i, NONCE_LEN);

    printf("[INIT] Supported algos: 0x%02x (classical%s)\n",
           init.supported_algos,
           (init.supported_algos & ALGO_HYBRID) ? " + hybrid" : "");

    int fd = udp_socket();
    if (fd < 0) return 1;

    printf("[INIT] Sending INIT (%zu bytes) → %s:%u\n",
           sizeof(init), server_ip, server_port);
    if (udp_send(fd, server_ip, server_port, &init, sizeof(init)) < 0)
        return 1;

    /* ── 3. Receive RESP ──────────────────────────────────────────── */

    resp_msg_t resp;
    ssize_t n = udp_recv(fd, &resp, sizeof(resp), NULL, NULL);
    if (n < (ssize_t)sizeof(resp)) {
        fprintf(stderr, "[!] short RESP (%zd bytes)\n", n);
        close(fd);
        return 1;
    }

    printf("\n[RESP] Received RESP (%zd bytes)\n", n);
    printf("[RESP] Selected algo: 0x%02x (%s)\n",
           resp.selected_algo,
           (resp.selected_algo & ALGO_HYBRID) ? "hybrid" : "classical");
    hex_dump("pubkey_r", resp.pubkey, KEY_LEN);
    hex_dump("nonce_r",  resp.nonce,  NONCE_LEN);

    /* ── 4. Transcript ────────────────────────────────────────────── */

    transcript_ctx_t transcript;
    transcript_init(&transcript);
    transcript_append(&transcript, (const uint8_t *)&init, sizeof(init));
    transcript_append(&transcript, (const uint8_t *)&resp, sizeof(resp));

    uint8_t th[HASH_LEN];
    transcript_hash(&transcript, th);
    hex_dump("transcript hash", th, HASH_LEN);

    /* ── 5. Derive keys ───────────────────────────────────────────── */

    /* Classical shared secret */
    uint8_t z_classical[KEY_LEN];
    compute_shared(z_classical, priv_i, resp.pubkey);

    uint8_t z[KEY_LEN + PQC_SS_LEN];   /* worst-case hybrid length */
    size_t  z_len;

    if (resp.selected_algo & ALGO_HYBRID) {
        /* Simulated PQC: both sides deterministically derive
         * the "KEM shared secret" from the classical shared secret.
         * In a real system this would be a proper KEM encaps/decaps. */
        uint8_t z_pqc[PQC_SS_LEN];
        sha256(z_pqc, z_classical, KEY_LEN);   /* deterministic sim */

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
    kdf_skeyseed(skeyseed, nonce_i, resp.nonce, z, z_len);
    hex_dump("SKEYSEED", skeyseed, HASH_LEN);

    uint8_t sk_auth[HASH_LEN];
    kdf_sk_auth(sk_auth, skeyseed);
    hex_dump("SK_auth", sk_auth, HASH_LEN);

    /* ── 6. Compute & send AUTH ───────────────────────────────────── */

    auth_msg_t auth;
    memset(&auth, 0, sizeof(auth));

#ifdef VULNERABLE
    printf("\n[AUTH] Computing AUTH (VULNERABLE — algo-only binding)\n");
    auth_compute_vulnerable(auth.auth_tag, sk_auth, resp.selected_algo);
#else
    printf("\n[AUTH] Computing AUTH (SECURE — transcript-bound)\n");
    auth_compute_secure(auth.auth_tag, sk_auth, th);
#endif

    hex_dump("AUTH tag", auth.auth_tag, HMAC_LEN);

    printf("[AUTH] Sending AUTH (%zu bytes)\n", sizeof(auth));
    if (udp_send(fd, server_ip, server_port, &auth, sizeof(auth)) < 0) {
        close(fd);
        return 1;
    }

    printf("\n[✓] Handshake complete (client side)\n");

    close(fd);
    return 0;
}
