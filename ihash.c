/*
 * ihash.c - Keyless Unit-Circle Sponge Hash Implementation (IHASH-256 / 512)
 *
 * Strictly 32-bit unsigned integer arithmetic (uint32_t, -mgeneral-regs-only,
 * zero floating-point, zero uint64_t).
 *
 * Construction:
 *   - 640+ bit internal state (16 x 32-bit tumblers seeded with fractional hex
 *     digits of pi + exact r=1 algebraic unit-circle rotor + symbolic pi lanes)
 *   - 128-bit (16-byte) absorption rate with SHA-3/Keccak-style multi-rate
 *     domain-separated padding (0x1F / 0x3F / 0x5F ... | 0x80) and 64-bit byte
 *     length injection, followed by full unit-circle diffusion permutations.
 *
 * SPDX-License-Identifier: MIT
 */

#include "ihash.h"
#include <string.h>

#define IHASH_DOM_256  0x49483235u  /* "IH25" */
#define IHASH_DOM_512  0x49483531u  /* "IH51" */
#define IHASH_DOM_XOF  0x4948584Fu  /* "IHXO" */

static inline uint32_t ih_rol32(uint32_t x, uint32_t r)
{
    uint32_t s = r & 31u;
    return (x << s) | (x >> ((32u - s) & 31u));
}

static inline uint32_t ih_load_le32(const uint8_t b[4])
{
    return (uint32_t)b[0] |
           ((uint32_t)b[1] << 8) |
           ((uint32_t)b[2] << 16) |
           ((uint32_t)b[3] << 24);
}

static inline void ih_store_le32(uint8_t b[4], uint32_t v)
{
    b[0] = (uint8_t)(v & 0xFFu);
    b[1] = (uint8_t)((v >> 8) & 0xFFu);
    b[2] = (uint8_t)((v >> 16) & 0xFFu);
    b[3] = (uint8_t)((v >> 24) & 0xFFu);
}

/*
 * Keyless Sponge Permutation P(state):
 *   1. Rotates the exact r=1 algebraic unit-circle rotor across 4 state-derived
 *      special angles in Z_{2^31 - 1}[sqrt(2), sqrt(3)]
 *   2. Couples the 8 exact rotor coordinates and symbolic pi lanes into the 16
 *      tumbler words
 *   3. Executes 8 double-rounds (column + diagonal ARX rounds) over the 16
 *      32-bit tumblers for full 512-bit cryptographic diffusion.
 */
static void ihash_permute(ikey_ctx_t *st, uint32_t domain_const)
{
    uint32_t r, i;

    /* Step exact r=1 unit-circle rotor using 4 nibbles from the state */
    for (i = 0u; i < 4u; ++i) {
        uint32_t nib = (st->tumblers[i * 4u] ^ (st->pi_reg.a >> (i * 4u))) & 15u;
        const ikey_angle_spec_t *spec = ikey_get_angle_spec(nib);
        st->rotor = ikey_uc_rotate(st->rotor, nib, (int)(i & 1u));
        st->pi_reg.tick24 = (st->pi_reg.tick24 + spec->tick24) % IKEY_TICKS_2PI;
        st->pi_reg.bam32 += spec->bam32;
        st->pi_reg.a      = ih_rol32(st->pi_reg.a + 3u * st->pi_reg.b_pi + domain_const, 7u)
                            ^ spec->bam32;
        st->pi_reg.b_pi   = ih_rol32(st->pi_reg.b_pi + 0x3243F6A8u, 13u)
                            + (st->pi_reg.a ^ spec->tick24);
    }

    /* Inject exact unit-circle algebraic coordinates into capacity lanes 12..15 */
    st->tumblers[12] ^= st->rotor.x.c1 ^ ih_rol32(st->rotor.y.c6, 11u);
    st->tumblers[13] ^= st->rotor.x.c2 ^ ih_rol32(st->rotor.y.c3, 17u);
    st->tumblers[14] ^= st->rotor.x.c3 ^ ih_rol32(st->rotor.y.c2, 23u);
    st->tumblers[15] ^= st->rotor.x.c6 ^ ih_rol32(st->rotor.y.c1,  5u) ^ st->pi_reg.a;

    /* 8 full column + diagonal ARX rounds across T[0..15] */
    for (r = 0u; r < 8u; ++r) {
        st->tumblers[0] ^= (domain_const + r);
        for (i = 0u; i < 4u; ++i) {
            /* Column quarter-round */
            uint32_t a = st->tumblers[i];
            uint32_t b = st->tumblers[i + 4u];
            uint32_t c = st->tumblers[i + 8u];
            uint32_t d = st->tumblers[i + 12u];
            a += b; d = ih_rol32(d ^ a, 16u);
            c += d; b = ih_rol32(b ^ c, 12u);
            a += b; d = ih_rol32(d ^ a,  8u);
            c += d; b = ih_rol32(b ^ c,  7u);
            st->tumblers[i]       = a;
            st->tumblers[i + 4u]  = b;
            st->tumblers[i + 8u]  = c;
            st->tumblers[i + 12u] = d;
        }
        for (i = 0u; i < 4u; ++i) {
            /* Diagonal quarter-round */
            uint32_t i0 = i;
            uint32_t i1 = ((i + 1u) & 3u) + 4u;
            uint32_t i2 = ((i + 2u) & 3u) + 8u;
            uint32_t i3 = ((i + 3u) & 3u) + 12u;
            uint32_t a = st->tumblers[i0];
            uint32_t b = st->tumblers[i1];
            uint32_t c = st->tumblers[i2];
            uint32_t d = st->tumblers[i3];
            a += b; d = ih_rol32(d ^ a, 16u);
            c += d; b = ih_rol32(b ^ c, 12u);
            a += b; d = ih_rol32(d ^ a,  8u);
            c += d; b = ih_rol32(b ^ c,  7u);
            st->tumblers[i0] = a;
            st->tumblers[i1] = b;
            st->tumblers[i2] = c;
            st->tumblers[i3] = d;
        }
    }
}

static void ihash_absorb_block(ihash_ctx_t *ctx, const uint8_t block[IHASH_RATE], uint32_t dom)
{
    /* XOR 128-bit rate block into lanes 0..3 (lanes 4..15 = 384b + rotor = capacity) */
    ctx->state.tumblers[0] ^= ih_load_le32(block);
    ctx->state.tumblers[1] ^= ih_load_le32(block + 4u);
    ctx->state.tumblers[2] ^= ih_load_le32(block + 8u);
    ctx->state.tumblers[3] ^= ih_load_le32(block + 12u);
    ihash_permute(&ctx->state, dom);
}

static void ihash_init_common(ihash_ctx_t *ctx, uint32_t out_bits, uint32_t dom)
{
    ikey_key_begin(&ctx->state);
    ctx->state.tumblers[4] ^= dom;
    ctx->state.tumblers[5] ^= out_bits;
    ihash_permute(&ctx->state, dom);
    memset(ctx->buf, 0, sizeof(ctx->buf));
    ctx->buf_len  = 0u;
    ctx->total_lo = 0u;
    ctx->total_hi = 0u;
    ctx->out_bits = out_bits;
}

void ihash256_init(ihash_ctx_t *ctx)
{
    ihash_init_common(ctx, 256u, IHASH_DOM_256);
}

void ihash512_init(ihash_ctx_t *ctx)
{
    ihash_init_common(ctx, 512u, IHASH_DOM_512);
}

void ihash_xof_init(ihash_ctx_t *ctx)
{
    ihash_init_common(ctx, 0u, IHASH_DOM_XOF);
}

static uint32_t ihash_dom_for_bits(uint32_t out_bits)
{
    if (out_bits == 256u) return IHASH_DOM_256;
    if (out_bits == 512u) return IHASH_DOM_512;
    return IHASH_DOM_XOF;
}

void ihash_update(ihash_ctx_t *ctx, const uint8_t *data, size_t len)
{
    uint32_t dom = ihash_dom_for_bits(ctx->out_bits);
    size_t pos = 0u;

    if (data == NULL || len == 0u) {
        return;
    }

    while (pos < len) {
        size_t space = (size_t)(IHASH_RATE - ctx->buf_len);
        size_t take  = ((len - pos) < space) ? (len - pos) : space;
        uint32_t prev_lo = ctx->total_lo;

        memcpy(ctx->buf + ctx->buf_len, data + pos, take);
        ctx->buf_len  += (uint32_t)take;
        ctx->total_lo += (uint32_t)take;
        if (ctx->total_lo < prev_lo) {
            ctx->total_hi += 1u;
        }
        pos += take;

        if (ctx->buf_len == IHASH_RATE) {
            ihash_absorb_block(ctx, ctx->buf, dom);
            ctx->buf_len = 0u;
        }
    }
}

static void ihash_finalize_sponge(ihash_ctx_t *ctx, uint8_t pad_byte)
{
    uint32_t dom = ihash_dom_for_bits(ctx->out_bits);

    if (!ctx->state.finalized) {
        memset(ctx->buf + ctx->buf_len, 0, (size_t)(IHASH_RATE - ctx->buf_len));
        ctx->buf[ctx->buf_len]    ^= pad_byte;
        ctx->buf[IHASH_RATE - 1u] ^= 0x80u;
        ihash_absorb_block(ctx, ctx->buf, dom ^ 0xF1u);

        /* Inject exact 64-bit byte count into capacity and permute twice */
        ctx->state.tumblers[8] ^= ctx->total_lo;
        ctx->state.tumblers[9] ^= ctx->total_hi;
        ihash_permute(&ctx->state, dom ^ 0xA5A5A5A5u);
        ihash_permute(&ctx->state, dom ^ 0x5A5A5A5Au);
        ctx->state.finalized = 1u;
        ctx->buf_len = 0u;
    }
}

void ihash_xof_squeeze(ihash_ctx_t *ctx, uint8_t *out, size_t out_len)
{
    uint32_t dom = ihash_dom_for_bits(ctx->out_bits);
    size_t pos = 0u;

    ihash_finalize_sponge(ctx, (ctx->out_bits == 0u) ? 0x1Fu : 0x06u);

    while (pos < out_len) {
        uint8_t block[IHASH_RATE];
        size_t take;
        ih_store_le32(block,       ctx->state.tumblers[0]);
        ih_store_le32(block + 4u,  ctx->state.tumblers[1]);
        ih_store_le32(block + 8u,  ctx->state.tumblers[2]);
        ih_store_le32(block + 12u, ctx->state.tumblers[3]);

        take = ((out_len - pos) < IHASH_RATE) ? (out_len - pos) : IHASH_RATE;
        memcpy(out + pos, block, take);
        pos += take;

        if (pos < out_len) {
            ihash_permute(&ctx->state, dom ^ 0x3C3C3C3Cu);
        }
        ikey_zeroize(block, sizeof(block));
    }
}

void ihash256_final(ihash_ctx_t *ctx, uint8_t digest[IHASH256_BYTES])
{
    ihash_xof_squeeze(ctx, digest, IHASH256_BYTES);
    ikey_zeroize(ctx, sizeof(*ctx));
}

void ihash512_final(ihash_ctx_t *ctx, uint8_t digest[IHASH512_BYTES])
{
    ihash_xof_squeeze(ctx, digest, IHASH512_BYTES);
    ikey_zeroize(ctx, sizeof(*ctx));
}

void ihash256(const uint8_t *data, size_t len, uint8_t digest[IHASH256_BYTES])
{
    ihash_ctx_t ctx;
    ihash256_init(&ctx);
    ihash_update(&ctx, data, len);
    ihash256_final(&ctx, digest);
}

void ihash512(const uint8_t *data, size_t len, uint8_t digest[IHASH512_BYTES])
{
    ihash_ctx_t ctx;
    ihash512_init(&ctx);
    ihash_update(&ctx, data, len);
    ihash512_final(&ctx, digest);
}
