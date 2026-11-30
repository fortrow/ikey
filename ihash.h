/*
 * ihash.h - Standard Keyless SHA-Like Cryptographic Hash Family (IHASH-256 / 512)
 *
 * Built on the exact 32-bit integer 16-angle unit-circle rotor + symbolic pi
 * sponge permutation (zero floating-point, zero uint64_t, -mgeneral-regs-only).
 *
 * Provides:
 *   - IHASH-256 (32-byte / 256-bit digest, 512-bit sponge capacity)
 *   - IHASH-512 (64-byte / 512-bit digest, 512-bit sponge capacity)
 *   - Streaming init / update / final API and arbitrary-length XOF squeeze
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef IHASH_H
#define IHASH_H

#include "ikey.h"

#ifdef __cplusplus
extern "C" {
#endif

#define IHASH256_BYTES  32u
#define IHASH512_BYTES  64u
#define IHASH_RATE      16u  /* 128-bit rate, 512-bit tumbler capacity */

typedef struct ihash_ctx {
    ikey_ctx_t state;                 /* 16-angle unit-circle + pi sponge */
    uint8_t    buf[IHASH_RATE];       /* Partial block absorption buffer  */
    uint32_t   buf_len;               /* Bytes currently in buf (0..15)   */
    uint32_t   total_lo;              /* Total absorbed bytes (low 32b)   */
    uint32_t   total_hi;              /* Total absorbed bytes (high 32b)  */
    uint32_t   out_bits;              /* 256, 512, or 0 (arbitrary XOF)   */
} ihash_ctx_t;

/* Streaming API */
void ihash256_init(ihash_ctx_t *ctx);
void ihash512_init(ihash_ctx_t *ctx);
void ihash_xof_init(ihash_ctx_t *ctx);

void ihash_update(ihash_ctx_t *ctx, const uint8_t *data, size_t len);

void ihash256_final(ihash_ctx_t *ctx, uint8_t digest[IHASH256_BYTES]);
void ihash512_final(ihash_ctx_t *ctx, uint8_t digest[IHASH512_BYTES]);
void ihash_xof_squeeze(ihash_ctx_t *ctx, uint8_t *out, size_t out_len);

/* One-shot SHA-like convenience functions */
void ihash256(const uint8_t *data, size_t len, uint8_t digest[IHASH256_BYTES]);
void ihash512(const uint8_t *data, size_t len, uint8_t digest[IHASH512_BYTES]);

#ifdef __cplusplus
}
#endif

#endif /* IHASH_H */
