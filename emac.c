/*
 * emac.c - Strict 32-Bit Integer Implementation of EMAC (HMAC with Time as Key)
 *
 * Uses keyless `IHASH-512` as the base SHA-like cryptographic hash function,
 * constructs `IHMAC` with the current Epoch Timestamp `(epoch_hi, epoch_lo,
 * sub_seq)` as the HMAC key, and binds the password/value anchor `P = s * G`
 * via a 252-bit Warped-Tangent Schnorr proof for Browser -> Backend auth.
 *
 * Zero floating-point types, zero FPU/SIMD registers, zero uint64_t.
 *
 * SPDX-License-Identifier: MIT
 */

#define _POSIX_C_SOURCE 200809L

#include "emac.h"
#include "ihash.h"
#include "ikey.h"
#include "ikey_tan.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

static const uint8_t EMAC_DOM_SCALAR[]    = "EMAC-IHASH-SCALAR-v2";
static const uint8_t EMAC_DOM_NONCE[]     = "EMAC-IHMAC-NONCE-v2";
static const uint8_t EMAC_DOM_CHAL[]      = "EMAC-IHMAC-CHALLENGE-v2";
static const uint8_t EMAC_DOM_BLIND[]     = "EMAC-OUTER-TOKEN-BLIND-v2";
static const uint8_t EMAC_DOM_TIME_MASK[] = "EMAC-EPOCH-MASK-v2";
static const uint8_t EMAC_DOM_RING[]      = "EMAC-COLLISION-RING-v2";

/*
 * Exact prime subgroup order L of Circular-Edwards25519 basepoint G:
 *   L = 2^252 + 27742317777372353535851937790883648493
 */
static const uint32_t EMAC_ORDER_L33[33] = {
    0xEDu, 0xD3u, 0xF5u, 0x5Cu, 0x1Au, 0x63u, 0x12u, 0x58u,
    0xD6u, 0x9Cu, 0xF7u, 0xA2u, 0xDEu, 0xF9u, 0xDEu, 0x14u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x10u,
    0x00u
};

static const char BASE32_ALPHABET[32] = {
    'a','b','c','d','e','f','g','h','i','j','k','l','m','n','o','p',
    'q','r','s','t','u','v','w','x','y','z','2','3','4','5','6','7'
};

static uint32_t g_last_epoch_hi = 0u;
static uint32_t g_last_epoch_lo = 0u;
static uint32_t g_sub_seq       = 0u;

const char *emac_strerror(int status)
{
    switch (status) {
    case EMAC_OK:                   return "VALID";
    case EMAC_ERR_FORMAT:           return "INVALID (malformed EMAC token)";
    case EMAC_ERR_FORGED_PROOF:     return "INVALID (forged proof or tampered hash)";
    case EMAC_ERR_MISMATCH:         return "INVALID (plaintext value mismatch)";
    case EMAC_ERR_TIME_ORDER:       return "INVALID (second hash is earlier or equal in time)";
    case EMAC_ERR_UNDER_TIMEFRAME:  return "INVALID (current hash active under minimum timeframe)";
    case EMAC_ERR_OVER_TIMEFRAME:   return "INVALID (current hash active over maximum timeframe / expired)";
    case EMAC_ERR_CLOCK_SPOOF:      return "INVALID (client clock spoofed ahead of verifier)";
    default:                        return "INVALID (unknown error)";
    }
}

/* --- Pure uint32_t Endian & 64-Bit Epoch Pair Helpers --- */

static void put_le32(uint8_t out[4], uint32_t v)
{
    out[0] = (uint8_t)(v & 0xFFu);
    out[1] = (uint8_t)((v >> 8) & 0xFFu);
    out[2] = (uint8_t)((v >> 16) & 0xFFu);
    out[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static uint32_t get_le32(const uint8_t in[4])
{
    return (uint32_t)in[0] |
           ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) |
           ((uint32_t)in[3] << 24);
}

static void split_system_epoch(time_t t, uint32_t *hi, uint32_t *lo)
{
    uint32_t low  = (uint32_t)t;
    uint32_t high = 0u;
    if (sizeof(t) > 4u) {
        high = (uint32_t)((t >> 16) >> 16);
    }
    *hi = high;
    *lo = low;
}

static void add_u64_pair(uint32_t a_hi, uint32_t a_lo, uint32_t add_lo,
                         uint32_t *out_hi, uint32_t *out_lo)
{
    uint32_t lo = a_lo + add_lo;
    uint32_t hi = a_hi + ((lo < a_lo) ? 1u : 0u);
    *out_hi = hi;
    *out_lo = lo;
}

static int gt_u64_pair(uint32_t a_hi, uint32_t a_lo, uint32_t b_hi, uint32_t b_lo)
{
    if (a_hi != b_hi) {
        return (a_hi > b_hi) ? 1 : 0;
    }
    return (a_lo > b_lo) ? 1 : 0;
}

static void sub_u64_pair(uint32_t a_hi, uint32_t a_lo,
                         uint32_t b_hi, uint32_t b_lo,
                         uint32_t *diff_hi, uint32_t *diff_lo)
{
    uint32_t borrow = (a_lo < b_lo) ? 1u : 0u;
    *diff_lo = a_lo - b_lo;
    *diff_hi = a_hi - b_hi - borrow;
}

/* --- RFC-2104 Epoch-HMAC (`IHMAC-512` with Epoch Time as the Key) --- */

#define IHMAC_BLOCK_BYTES 64u

void emac_ihmac_epoch512(uint32_t epoch_hi, uint32_t epoch_lo, uint32_t sub_seq,
                         const uint8_t *data, size_t data_len,
                         uint8_t mac_out[IHASH512_BYTES])
{
    uint8_t k_pad[IHMAC_BLOCK_BYTES];
    uint8_t ipad[IHMAC_BLOCK_BYTES];
    uint8_t opad[IHMAC_BLOCK_BYTES];
    uint8_t inner_digest[IHASH512_BYTES];
    ihash_ctx_t hctx;
    uint32_t i;

    /* Encode 96-bit Epoch Timestamp directly as the HMAC Key */
    memset(k_pad, 0, sizeof(k_pad));
    put_le32(k_pad,      epoch_hi);
    put_le32(k_pad + 4u, epoch_lo);
    put_le32(k_pad + 8u, sub_seq);

    for (i = 0u; i < IHMAC_BLOCK_BYTES; ++i) {
        ipad[i] = (uint8_t)(k_pad[i] ^ 0x36u);
        opad[i] = (uint8_t)(k_pad[i] ^ 0x5Cu);
    }

    /* Inner hash: IHASH512((EpochKey ^ ipad) || data) */
    ihash512_init(&hctx);
    ihash_update(&hctx, ipad, sizeof(ipad));
    ihash_update(&hctx, data, data_len);
    ihash512_final(&hctx, inner_digest);

    /* Outer hash: IHASH512((EpochKey ^ opad) || inner_digest) */
    ihash512_init(&hctx);
    ihash_update(&hctx, opad, sizeof(opad));
    ihash_update(&hctx, inner_digest, sizeof(inner_digest));
    ihash512_final(&hctx, mac_out);

    ikey_zeroize(k_pad, sizeof(k_pad));
    ikey_zeroize(ipad, sizeof(ipad));
    ikey_zeroize(opad, sizeof(opad));
    ikey_zeroize(inner_digest, sizeof(inner_digest));
}

/* --- Base32 Codec (128 bytes <-> 205 lowercase alphanumeric chars) --- */

static void base32_encode_128(char out[EMAC_STR_BUF_SIZE], const uint8_t in[EMAC_RAW_BYTES])
{
    uint32_t bit_pos = 0u;
    uint32_t idx;

    for (idx = 0u; idx < EMAC_STR_LEN; ++idx) {
        uint32_t val = 0u;
        uint32_t b;
        for (b = 0u; b < 5u; ++b) {
            uint32_t bp = bit_pos + b;
            uint32_t bit = 0u;
            if (bp < EMAC_RAW_BYTES * 8u) {
                bit = (in[bp >> 3] >> (7u - (bp & 7u))) & 1u;
            }
            val = (val << 1) | bit;
        }
        out[idx] = BASE32_ALPHABET[val & 31u];
        bit_pos += 5u;
    }
    out[EMAC_STR_LEN] = '\0';
}

static int base32_char_val(char c)
{
    if (c >= 'a' && c <= 'z') return c - 'a';
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= '2' && c <= '7') return (c - '2') + 26;
    return -1;
}

static int base32_decode_128(uint8_t out[EMAC_RAW_BYTES], const char *in)
{
    uint32_t idx, b;
    uint32_t bit_pos = 0u;

    if (in == NULL || strlen(in) != EMAC_STR_LEN) {
        return -1;
    }
    memset(out, 0, EMAC_RAW_BYTES);

    for (idx = 0u; idx < EMAC_STR_LEN; ++idx) {
        int v = base32_char_val(in[idx]);
        if (v < 0) {
            return -1;
        }
        for (b = 0u; b < 5u; ++b) {
            uint32_t bit = ((uint32_t)v >> (4u - b)) & 1u;
            if (bit_pos < EMAC_RAW_BYTES * 8u) {
                out[bit_pos >> 3] |= (uint8_t)(bit << (7u - (bit_pos & 7u)));
            } else if (bit != 0u) {
                return -1;
            }
            bit_pos++;
        }
    }
    return 0;
}

/* --- Pure 32-Bit Scalar Arithmetic Modulo Prime Order L --- */

static void sc_reduce512(uint8_t out[32], const uint8_t in[64])
{
    uint32_t rem[33];
    uint32_t diff[33];
    uint32_t i;
    int bit;

    for (i = 0u; i < 33u; ++i) {
        rem[i] = 0u;
    }

    for (bit = 511; bit >= 0; --bit) {
        uint32_t carry = (in[(uint32_t)bit >> 3] >> ((uint32_t)bit & 7u)) & 1u;
        uint32_t borrow = 0u;
        uint32_t mask;

        for (i = 0u; i < 33u; ++i) {
            uint32_t v = (rem[i] << 1) | carry;
            rem[i] = v & 0xFFu;
            carry  = (v >> 8) & 1u;
        }

        for (i = 0u; i < 33u; ++i) {
            uint32_t sub = EMAC_ORDER_L33[i] + borrow;
            borrow  = (rem[i] < sub) ? 1u : 0u;
            diff[i] = (rem[i] + 256u - sub) & 0xFFu;
        }

        mask = borrow - 1u;
        for (i = 0u; i < 33u; ++i) {
            rem[i] = (rem[i] & ~mask) | (diff[i] & mask);
        }
    }

    for (i = 0u; i < 32u; ++i) {
        out[i] = (uint8_t)(rem[i] & 0xFFu);
    }
}

static int sc_is_canonical(const uint8_t s[32])
{
    uint32_t borrow = 0u;
    uint32_t i;
    for (i = 0u; i < 32u; ++i) {
        uint32_t sub = EMAC_ORDER_L33[i] + borrow;
        borrow = ((uint32_t)s[i] < sub) ? 1u : 0u;
    }
    return (borrow == 1u) ? 1 : 0;
}

static void sc_muladd(uint8_t out[32],
                      const uint8_t e[32],
                      const uint8_t s[32],
                      const uint8_t k[32])
{
    uint32_t acc[64];
    uint8_t prod[64];
    uint32_t i, j;

    for (i = 0u; i < 32u; ++i) {
        acc[i]       = (uint32_t)k[i];
        acc[i + 32u] = 0u;
    }
    for (i = 0u; i < 32u; ++i) {
        uint32_t ei = (uint32_t)e[i];
        for (j = 0u; j < 32u; ++j) {
            acc[i + j] += ei * (uint32_t)s[j];
        }
    }
    for (i = 0u; i < 63u; ++i) {
        acc[i + 1u] += acc[i] >> 8;
        prod[i] = (uint8_t)(acc[i] & 0xFFu);
    }
    prod[63] = (uint8_t)(acc[63] & 0xFFu);

    sc_reduce512(out, prod);
    ikey_zeroize(acc, sizeof(acc));
    ikey_zeroize(prod, sizeof(prod));
}

/* --- Keyless IHASH-512 Scalar Compression & Epoch-HMAC Schnorr Core --- */

/*
 * Compress arbitrary `value` via iterated keyless `IHASH-512` (64 rounds) into
 * a 252-bit scalar `s` in [1, L - 1]. Intentional many-to-one collision class
 * prevents unique plaintext recovery even with infinite compute and known time.
 */
static void derive_value_scalar(const uint8_t *value, size_t value_len,
                                uint8_t s_out[32])
{
    ihash_ctx_t hctx;
    uint8_t state512[IHASH512_BYTES];
    uint8_t round_in[IHASH512_BYTES + 4u];
    uint32_t r, all_zero = 1u;

    ihash512_init(&hctx);
    ihash_update(&hctx, EMAC_DOM_SCALAR, sizeof(EMAC_DOM_SCALAR) - 1u);
    ihash_update(&hctx, value, value_len);
    ihash512_final(&hctx, state512);

    for (r = 0u; r < 64u; ++r) {
        memcpy(round_in, state512, IHASH512_BYTES);
        put_le32(round_in + IHASH512_BYTES, r);
        ihash512(round_in, sizeof(round_in), state512);
    }

    sc_reduce512(s_out, state512);
    for (r = 0u; r < 32u; ++r) {
        if (s_out[r] != 0u) all_zero = 0u;
    }
    if (all_zero) {
        s_out[0] = 1u;
    }

    ikey_zeroize(state512, sizeof(state512));
    ikey_zeroize(round_in, sizeof(round_in));
}

static uint32_t compute_collision_bucket16(const uint8_t P_enc[32])
{
    uint8_t d[IHASH256_BYTES];
    ihash256(P_enc, 32u, d);
    return (uint32_t)d[0] | ((uint32_t)d[1] << 8);
}

/*
 * Epoch Collision Ring Tag: computed via `IHMAC-512` using the integer Epoch
 * `(epoch_hi, epoch_lo, 0)` as the HMAC key over the 16-bit collision bucket!
 */
static uint32_t compute_epoch_ring_tag(uint32_t bucket16,
                                       uint32_t epoch_hi,
                                       uint32_t epoch_lo)
{
    uint8_t msg[sizeof(EMAC_DOM_RING) + 4u];
    uint8_t mac[IHASH512_BYTES];

    size_t dlen = sizeof(EMAC_DOM_RING) - 1u;
    memcpy(msg, EMAC_DOM_RING, dlen);
    put_le32(msg + dlen, bucket16);
    emac_ihmac_epoch512(epoch_hi, epoch_lo, 0u, msg, dlen + 4u, mac);
    return get_le32(mac);
}

static void mask_epoch_meta(const uint8_t P_enc[32],
                            const uint8_t salt[16],
                            uint8_t meta_inout[12])
{
    ihash_ctx_t hctx;
    uint8_t pad[IHASH256_BYTES];
    uint32_t i;

    ihash256_init(&hctx);
    ihash_update(&hctx, EMAC_DOM_TIME_MASK, sizeof(EMAC_DOM_TIME_MASK) - 1u);
    ihash_update(&hctx, P_enc, 32u);
    ihash_update(&hctx, salt, 16u);
    ihash256_final(&hctx, pad);

    for (i = 0u; i < 12u; ++i) {
        meta_inout[i] ^= pad[i];
    }
    ikey_zeroize(pad, sizeof(pad));
}

/*
 * Schnorr Challenge `e`: computed via `IHMAC-512` with the exact Epoch
 * Timestamp `(epoch_hi, epoch_lo, sub_seq)` as the HMAC key!
 */
static void compute_challenge_scalar(const uint8_t P_enc[32],
                                     const uint8_t R_enc[32],
                                     uint32_t epoch_hi,
                                     uint32_t epoch_lo,
                                     uint32_t sub_seq,
                                     uint32_t ring_tag,
                                     uint8_t e_out[32])
{
    uint8_t msg[sizeof(EMAC_DOM_CHAL) + 68u];
    uint8_t mac[IHASH512_BYTES];
    size_t off = sizeof(EMAC_DOM_CHAL) - 1u;

    memcpy(msg, EMAC_DOM_CHAL, off);
    memcpy(msg + off,       P_enc, 32u);
    memcpy(msg + off + 32u, R_enc, 32u);
    put_le32(msg + off + 64u, ring_tag);

    emac_ihmac_epoch512(epoch_hi, epoch_lo, sub_seq, msg, off + 68u, mac);
    sc_reduce512(e_out, mac);
    ikey_zeroize(mac, sizeof(mac));
}

static void point_mul8(ikey_tan_point_t *out, const ikey_tan_point_t *P)
{
    ikey_tan_point_t t;
    ikey_tan_point_add(&t, P, P);
    ikey_tan_point_add(&t, &t, &t);
    ikey_tan_point_add(out, &t, &t);
}

typedef struct emac_unpacked {
    uint8_t  P_enc[32];
    uint32_t epoch_hi;
    uint32_t epoch_lo;
    uint32_t sub_seq;
    uint32_t bucket16;
    uint32_t ring_tag;
} emac_unpacked_t;

void emac_hash_at(const uint8_t *value, size_t value_len,
                  uint32_t epoch_hi, uint32_t epoch_lo, uint32_t sub_seq,
                  const uint8_t rand_salt[16],
                  char out_token[EMAC_STR_BUF_SIZE])
{
    uint8_t s_scalar[32];
    uint8_t k_scalar[32];
    uint8_t e_scalar[32];
    uint8_t z_scalar[32];
    uint8_t P_enc[32];
    uint8_t R_enc[32];
    uint8_t outer_salt[16];
    uint8_t raw[EMAC_RAW_BYTES];
    uint8_t body[112];
    uint8_t meta_time[12];
    uint8_t nonce_in[sizeof(EMAC_DOM_NONCE) + 48u];
    uint8_t wide_nonce[IHASH512_BYTES];
    ikey_tan_point_t G, P_pt, R_pt;
    uint32_t bucket16, ring_tag;

    derive_value_scalar(value, value_len, s_scalar);

    ikey_tan_basepoint(&G);
    ikey_tan_scalarmult(&P_pt, s_scalar, &G);
    ikey_tan_point_encode(P_enc, &P_pt);

    bucket16 = compute_collision_bucket16(P_enc);
    ring_tag = compute_epoch_ring_tag(bucket16, epoch_hi, epoch_lo);

    put_le32(meta_time,     epoch_hi);
    put_le32(meta_time + 4, epoch_lo);
    put_le32(meta_time + 8, sub_seq);

    /* Diffuse (rand_salt, P_enc) under Epoch-HMAC so byte 0 is uncorrelated */
    {
        uint8_t b_in[48];
        uint8_t b_mac[IHASH512_BYTES];
        memcpy(b_in,       rand_salt, 16u);
        memcpy(b_in + 16u, P_enc,     32u);
        emac_ihmac_epoch512(epoch_hi, epoch_lo, sub_seq, b_in, sizeof(b_in), b_mac);
        memcpy(outer_salt, b_mac, 16u);
        ikey_zeroize(b_mac, sizeof(b_mac));
    }

    /* Derive per-token Schnorr nonce k via Epoch-HMAC(EpochKey, DOM || s || outer_salt) */
    {
        size_t dlen = sizeof(EMAC_DOM_NONCE) - 1u;
        memcpy(nonce_in,              EMAC_DOM_NONCE, dlen);
        memcpy(nonce_in + dlen,       s_scalar,       32u);
        memcpy(nonce_in + dlen + 32u, outer_salt,     16u);
        emac_ihmac_epoch512(epoch_hi, epoch_lo, sub_seq,
                            nonce_in, dlen + 48u, wide_nonce);
        sc_reduce512(k_scalar, wide_nonce);
        if (k_scalar[0] == 0u && k_scalar[1] == 0u) {
            k_scalar[0] = 1u;
        }
    }

    ikey_tan_scalarmult(&R_pt, k_scalar, &G);
    ikey_tan_point_encode(R_enc, &R_pt);

    compute_challenge_scalar(P_enc, R_enc, epoch_hi, epoch_lo,
                             sub_seq, ring_tag, e_scalar);
    sc_muladd(z_scalar, e_scalar, s_scalar, k_scalar);

    memcpy(body,       P_enc,    32u);
    memcpy(body + 32u, R_enc,    32u);
    memcpy(body + 64u, z_scalar, 32u);
    mask_epoch_meta(P_enc, outer_salt, meta_time);
    memcpy(body + 96u, meta_time, 12u);
    put_le32(body + 108u, ring_tag);

    memcpy(raw, outer_salt, 16u);
    ikey_encrypt(EMAC_DOM_BLIND, sizeof(EMAC_DOM_BLIND) - 1u,
                 outer_salt, 16u, body, raw + 16u, sizeof(body));

    base32_encode_128(out_token, raw);

    ikey_zeroize(s_scalar, sizeof(s_scalar));
    ikey_zeroize(k_scalar, sizeof(k_scalar));
    ikey_zeroize(nonce_in, sizeof(nonce_in));
    ikey_zeroize(wide_nonce, sizeof(wide_nonce));
    ikey_zeroize(&P_pt, sizeof(P_pt));
    ikey_zeroize(&R_pt, sizeof(R_pt));
    ikey_zeroize(body, sizeof(body));
    ikey_zeroize(raw, sizeof(raw));
}

int emac_hash(const uint8_t *value, size_t value_len,
              char out_token[EMAC_STR_BUF_SIZE])
{
    FILE *fp;
    uint8_t salt[16];
    struct timespec ts;
    uint32_t hi, lo, seq;

    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return -1;
    }
    split_system_epoch(ts.tv_sec, &hi, &lo);
    seq = (uint32_t)ts.tv_nsec;

    if (hi == g_last_epoch_hi && lo == g_last_epoch_lo && seq <= g_sub_seq) {
        seq = g_sub_seq + 1u;
    }
    g_last_epoch_hi = hi;
    g_last_epoch_lo = lo;
    g_sub_seq       = seq;

    fp = fopen("/dev/urandom", "rb");
    if (!fp || fread(salt, 1u, sizeof(salt), fp) != sizeof(salt)) {
        if (fp) fclose(fp);
        return -1;
    }
    fclose(fp);

    emac_hash_at(value, value_len, hi, lo, seq, salt, out_token);
    ikey_zeroize(salt, sizeof(salt));
    return 0;
}

static int unpack_and_verify_single(const char *token_str, emac_unpacked_t *out)
{
    uint8_t raw[EMAC_RAW_BYTES];
    uint8_t body[112];
    uint8_t R_enc[32];
    uint8_t z_sc[32];
    uint8_t e_sc[32];
    uint8_t lhs_enc[32], rhs_enc[32];
    uint8_t meta_time[12];
    ikey_tan_point_t G, P_pt, P8_pt, R_pt, eP_pt, zG_pt, sum_pt, lhs8, rhs8;
    uint32_t expected_ring, diff = 0u, i;

    if (base32_decode_128(raw, token_str) != 0) {
        return EMAC_ERR_FORMAT;
    }

    ikey_decrypt(EMAC_DOM_BLIND, sizeof(EMAC_DOM_BLIND) - 1u,
                 raw, 16u, raw + 16u, body, sizeof(body));

    memcpy(out->P_enc, body,       32u);
    memcpy(R_enc,      body + 32u, 32u);
    memcpy(z_sc,       body + 64u, 32u);
    memcpy(meta_time,  body + 96u, 12u);
    out->ring_tag = get_le32(body + 108u);

    if (!sc_is_canonical(z_sc)) {
        return EMAC_ERR_FORGED_PROOF;
    }
    if (ikey_tan_point_decode(&P_pt, out->P_enc) != 0 ||
        ikey_tan_point_decode(&R_pt, R_enc) != 0) {
        return EMAC_ERR_FORGED_PROOF;
    }

    point_mul8(&P8_pt, &P_pt);
    if (ikey_tan_point_is_identity(&P8_pt)) {
        return EMAC_ERR_FORGED_PROOF;
    }

    mask_epoch_meta(out->P_enc, raw, meta_time);
    out->epoch_hi = get_le32(meta_time);
    out->epoch_lo = get_le32(meta_time + 4u);
    out->sub_seq  = get_le32(meta_time + 8u);
    out->bucket16 = compute_collision_bucket16(out->P_enc);

    expected_ring = compute_epoch_ring_tag(out->bucket16, out->epoch_hi, out->epoch_lo);
    if (expected_ring != out->ring_tag) {
        return EMAC_ERR_FORGED_PROOF;
    }

    /* Verify Schnorr equation: 8 * (z * G) == 8 * (R + e * P) */
    compute_challenge_scalar(out->P_enc, R_enc,
                             out->epoch_hi, out->epoch_lo,
                             out->sub_seq, out->ring_tag, e_sc);

    ikey_tan_basepoint(&G);
    ikey_tan_scalarmult(&zG_pt, z_sc, &G);
    ikey_tan_scalarmult(&eP_pt, e_sc, &P_pt);
    ikey_tan_point_add(&sum_pt, &R_pt, &eP_pt);

    point_mul8(&lhs8, &zG_pt);
    point_mul8(&rhs8, &sum_pt);
    ikey_tan_point_encode(lhs_enc, &lhs8);
    ikey_tan_point_encode(rhs_enc, &rhs8);

    for (i = 0u; i < 32u; ++i) {
        diff |= (uint32_t)(lhs_enc[i] ^ rhs_enc[i]);
    }
    if (diff != 0u) {
        return EMAC_ERR_FORGED_PROOF;
    }

    return EMAC_OK;
}

/* Check active age of a token's timestamp against server clock `now` */
static int check_active_window_against_clock(uint32_t tok_hi, uint32_t tok_lo,
                                             uint32_t now_hi, uint32_t now_lo,
                                             uint32_t min_active_sec,
                                             uint32_t max_active_sec,
                                             uint32_t max_skew_sec,
                                             uint32_t *active_sec_out)
{
    uint32_t max_fut_hi, max_fut_lo;

    add_u64_pair(now_hi, now_lo, max_skew_sec, &max_fut_hi, &max_fut_lo);
    if (gt_u64_pair(tok_hi, tok_lo, max_fut_hi, max_fut_lo)) {
        return EMAC_ERR_CLOCK_SPOOF;
    }

    if (gt_u64_pair(tok_hi, tok_lo, now_hi, now_lo)) {
        /* Within tolerated minor forward clock skew (<= max_skew_sec): age = 0 */
        if (min_active_sec > 0u) {
            return EMAC_ERR_UNDER_TIMEFRAME;
        }
        if (active_sec_out) *active_sec_out = 0u;
        return EMAC_OK;
    } else {
        uint32_t age_hi, age_lo;
        sub_u64_pair(now_hi, now_lo, tok_hi, tok_lo, &age_hi, &age_lo);
        if (age_hi != 0u || age_lo > max_active_sec) {
            return EMAC_ERR_OVER_TIMEFRAME;
        }
        if (age_lo < min_active_sec) {
            return EMAC_ERR_UNDER_TIMEFRAME;
        }
        if (active_sec_out) *active_sec_out = age_lo;
        return EMAC_OK;
    }
}

int emac_verify_fresh_at(const char *reg_token,
                         uint32_t min_active_sec,
                         uint32_t max_active_sec,
                         uint32_t now_epoch_hi,
                         uint32_t now_epoch_lo,
                         uint32_t max_skew_sec,
                         uint32_t *active_sec_out)
{
    emac_unpacked_t tok;
    int rc = unpack_and_verify_single(reg_token, &tok);
    if (rc != EMAC_OK) return rc;

    return check_active_window_against_clock(tok.epoch_hi, tok.epoch_lo,
                                             now_epoch_hi, now_epoch_lo,
                                             min_active_sec, max_active_sec,
                                             max_skew_sec, active_sec_out);
}

int emac_verify_fresh(const char *reg_token,
                      uint32_t min_active_sec,
                      uint32_t max_active_sec,
                      uint32_t *active_sec_out)
{
    time_t now = time(NULL);
    uint32_t now_hi, now_lo;
    if (now == (time_t)-1) return EMAC_ERR_CLOCK_SPOOF;
    split_system_epoch(now, &now_hi, &now_lo);
    return emac_verify_fresh_at(reg_token, min_active_sec, max_active_sec,
                                now_hi, now_lo, EMAC_DEFAULT_SKEW,
                                active_sec_out);
}

int emac_check_at(const char *earlier_token,
                  const char *later_token,
                  uint32_t min_active_sec,
                  uint32_t max_active_sec,
                  int check_server_clock,
                  uint32_t now_epoch_hi,
                  uint32_t now_epoch_lo,
                  uint32_t max_skew_sec,
                  uint32_t *active_sec_out)
{
    emac_unpacked_t t1, t2;
    uint32_t diff_p = 0u;
    uint32_t dt_hi, dt_lo, stepped_hi, stepped_lo, stepped_ring;
    uint32_t i;
    int rc;

    if (active_sec_out) *active_sec_out = 0u;

    rc = unpack_and_verify_single(earlier_token, &t1);
    if (rc != EMAC_OK) return rc;

    rc = unpack_and_verify_single(later_token, &t2);
    if (rc != EMAC_OK) return rc;

    /* 1. Verify collision bucket + full 255-bit curve identity match */
    if (t1.bucket16 != t2.bucket16) {
        return EMAC_ERR_MISMATCH;
    }
    for (i = 0u; i < 32u; ++i) {
        diff_p |= (uint32_t)(t1.P_enc[i] ^ t2.P_enc[i]);
    }
    if (diff_p != 0u) {
        return EMAC_ERR_MISMATCH;
    }

    /* 2. Strict forward-in-time ordering: check(rjf, djt) == OK, check(djt, rjf) == ERR */
    if (gt_u64_pair(t1.epoch_hi, t1.epoch_lo, t2.epoch_hi, t2.epoch_lo) ||
        (t1.epoch_hi == t2.epoch_hi && t1.epoch_lo == t2.epoch_lo &&
         t2.sub_seq <= t1.sub_seq)) {
        return EMAC_ERR_TIME_ORDER;
    }

    /* 3. Verify stepped Epoch-HMAC Collision Ring from t1 -> t2 */
    sub_u64_pair(t2.epoch_hi, t2.epoch_lo, t1.epoch_hi, t1.epoch_lo, &dt_hi, &dt_lo);
    if (dt_hi == 0u) {
        add_u64_pair(t1.epoch_hi, t1.epoch_lo, dt_lo, &stepped_hi, &stepped_lo);
        stepped_ring = compute_epoch_ring_tag(t1.bucket16, stepped_hi, stepped_lo);
    } else {
        stepped_ring = compute_epoch_ring_tag(t1.bucket16, t2.epoch_hi, t2.epoch_lo);
    }
    if (stepped_ring != t2.ring_tag) {
        return EMAC_ERR_FORGED_PROOF;
    }

    /* 4. Check active lifetime: either current hash vs server clock, or relative delta */
    if (check_server_clock) {
        return check_active_window_against_clock(t2.epoch_hi, t2.epoch_lo,
                                                 now_epoch_hi, now_epoch_lo,
                                                 min_active_sec, max_active_sec,
                                                 max_skew_sec, active_sec_out);
    } else {
        if (dt_hi != 0u || dt_lo > max_active_sec) {
            return EMAC_ERR_OVER_TIMEFRAME;
        }
        if (dt_lo < min_active_sec) {
            return EMAC_ERR_UNDER_TIMEFRAME;
        }
        if (active_sec_out) *active_sec_out = dt_lo;
        return EMAC_OK;
    }
}

int emac_check(const char *earlier_token,
               const char *later_token,
               uint32_t min_active_sec,
               uint32_t max_active_sec,
               uint32_t *active_sec_out)
{
    time_t now = time(NULL);
    uint32_t now_hi, now_lo;
    if (now == (time_t)-1) {
        return EMAC_ERR_CLOCK_SPOOF;
    }
    split_system_epoch(now, &now_hi, &now_lo);
    return emac_check_at(earlier_token, later_token,
                         min_active_sec, max_active_sec,
                         1, now_hi, now_lo, EMAC_DEFAULT_SKEW,
                         active_sec_out);
}
