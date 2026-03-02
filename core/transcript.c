/*
 * Mini-IKE-TB — Transcript accumulation and hashing
 *
 * Maintains a raw byte buffer of every handshake message exchanged.
 * The final transcript hash (TH) is SHA-256 over that buffer.
 */

#include "transcript.h"
#include "crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void transcript_init(transcript_ctx_t *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
}

void transcript_append(transcript_ctx_t *ctx,
                       const uint8_t *data, size_t len)
{
    if (ctx->len + len > sizeof(ctx->buf)) {
        fprintf(stderr,
                "[transcript] overflow: have %zu, adding %zu, max %zu\n",
                ctx->len, len, sizeof(ctx->buf));
        exit(1);
    }
    memcpy(ctx->buf + ctx->len, data, len);
    ctx->len += len;
}

void transcript_hash(const transcript_ctx_t *ctx, uint8_t out[32])
{
    sha256(out, ctx->buf, ctx->len);
}
