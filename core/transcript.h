/*
 * Mini-IKE-TB — Transcript hashing
 */

#ifndef TRANSCRIPT_H
#define TRANSCRIPT_H

#include <stdint.h>
#include <stddef.h>

/* Opaque transcript context */
typedef struct {
    uint8_t  buf[2048];   /* raw concatenation of handshake bytes     */
    size_t   len;         /* current length in buf                    */
} transcript_ctx_t;

/* Reset the transcript to empty.                                      */
void transcript_init(transcript_ctx_t *ctx);

/* Append raw message bytes to the transcript.                         */
void transcript_append(transcript_ctx_t *ctx,
                       const uint8_t *data, size_t len);

/* Compute SHA-256 over the accumulated transcript.
 * out – 32-byte hash (output)                                        */
void transcript_hash(const transcript_ctx_t *ctx, uint8_t out[32]);

#endif /* TRANSCRIPT_H */
