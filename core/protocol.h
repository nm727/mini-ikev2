/*
 * Mini-IKE-TB (Transcript Bound)
 * protocol.h — Shared protocol definitions, structures, and constants
 */

#ifndef PROTOCOL_H
#define PROTOCOL_H

#include <stdint.h>
#include <stddef.h>

/* ── Version ────────────────────────────────────────────────────────── */

#define PROTOCOL_VERSION  1

/* ── Algorithm bitmask ──────────────────────────────────────────────── */

#define ALGO_CLASSICAL  0x01   /* X25519 only                         */
#define ALGO_HYBRID     0x02   /* X25519 + simulated PQC KEM          */

/* ── Network defaults ───────────────────────────────────────────────── */

#define DEFAULT_PORT       4500
#define DEFAULT_MITM_PORT  4501

/* ── Crypto sizes ───────────────────────────────────────────────────── */

#define KEY_LEN     32   /* X25519 key length                         */
#define NONCE_LEN   32   /* nonce length                              */
#define HASH_LEN    32   /* SHA-256 output                            */
#define HMAC_LEN    32   /* HMAC-SHA256 output                        */
#define PQC_SS_LEN  32   /* simulated PQC shared-secret length        */

/* ── Maximum transcript buffer ──────────────────────────────────────── */

#define TRANSCRIPT_MAX  2048

/* ── Message structures ─────────────────────────────────────────────── */

/*
 * INIT  (Client → Server)
 *
 *  version          1 byte
 *  supported_algos  1 byte   (bitmask: ALGO_CLASSICAL | ALGO_HYBRID)
 *  pubkey          32 bytes  (X25519 public key)
 *  nonce           32 bytes
 */
typedef struct __attribute__((packed)) {
    uint8_t  version;
    uint8_t  supported_algos;
    uint8_t  pubkey[KEY_LEN];
    uint8_t  nonce[NONCE_LEN];
} init_msg_t;

/*
 * RESP  (Server → Client)
 *
 *  selected_algo    1 byte
 *  pubkey          32 bytes
 *  nonce           32 bytes
 */
typedef struct __attribute__((packed)) {
    uint8_t  selected_algo;
    uint8_t  pubkey[KEY_LEN];
    uint8_t  nonce[NONCE_LEN];
} resp_msg_t;

/*
 * AUTH  (Client → Server)
 *
 *  auth_tag        32 bytes  (HMAC-SHA256)
 */
typedef struct __attribute__((packed)) {
    uint8_t  auth_tag[HMAC_LEN];
} auth_msg_t;

/* ── Utility ────────────────────────────────────────────────────────── */

/* Print len bytes of data in hex with a label */
void hex_dump(const char *label, const uint8_t *data, size_t len);

#endif /* PROTOCOL_H */
