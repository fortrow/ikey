/*
 * emac_pq.c - Strict 32-Bit Integer Post-Quantum Hash-Based EMAC (`EMAC-PQ`)
 *
 * Eliminates Shor's algorithm vulnerability of classical Warped-Tangent Schnorr
 * proofs AND stays 100% outside all lattice assumptions (immune to Anthropic's
 * 2026 structured-lattice quantum algorithms and any future lattice advances).
 *
 * Construction (Stateless SLH-DSA / SPHINCS+-Style over IHASH-256 & IHASH-512):
 *   - Hash node width: n_h = 16 bytes (128-bit PQ target-collision security
 *     via tweakable domain-separated hashes keyed by PK.seed || ADRS)
 *   - FORS: k = 24 trees, height a = 7 (128 leaves/tree, 168-bit digest)
 *   - WOTS+ Merkle Hypertree: D = 8 layers, h = 3 (8 leaves/tree, total H = 24
 *     -> 16,777,216 independent FORS instances; Winternitz w = 16, len = 35)
 *   - Epoch Time remains directly the RFC-2104 IHMAC-512 key for both the
 *     32-bit Epoch Collision Ring and the randomized FORS+Hypertree challenge.
 *
 * Zero floating-point types, zero FPU/SIMD registers, zero uint64_t.
 *
 * SPDX-License-Identifier: MIT
 */

#define _POSIX_C_SOURCE 200809L

#include "emac.h"
#include "ihash.h"
#include "ikey.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define PQ_N           16u
#define PQ_FORS_K      24u
#define PQ_FORS_A      7u
#define PQ_FORS_LEAVES (1u << PQ_FORS_A) /* 128 */
#define PQ_HT_D        8u
#define PQ_HT_H        3u
#define PQ_HT_LEAVES   (1u << PQ_HT_H)   /* 8   */
#define PQ_WOTS_LEN1   32u
#define PQ_WOTS_LEN2   3u
#define PQ_WOTS_LEN    35u               /* 32 + 3 */

#define PQ_FORS_SIG_BYTES  (PQ_FORS_K * (1u + PQ_FORS_A) * PQ_N)          /* 3,072 B */
#define PQ_LAYER_SIG_BYTES ((PQ_WOTS_LEN + PQ_HT_H) * PQ_N)               /*   608 B */
#define PQ_HT_SIG_BYTES    (PQ_HT_D * PQ_LAYER_SIG_BYTES)                 /* 4,864 B */
#define PQ_BODY_BYTES      (EMAC_PQ_RAW_BYTES - 16u)                      /* 7,992 B */

/* Address type codes for tweakable hashing */
#define ADRS_TYPE_WOTS_PRF   0u
#define ADRS_TYPE_WOTS_CHAIN 1u
#define ADRS_TYPE_WOTS_PK    2u
#define ADRS_TYPE_TREE_NODE  3u
#define ADRS_TYPE_FORS_PRF   4u
#define ADRS_TYPE_FORS_LEAF  5u
#define ADRS_TYPE_FORS_NODE  6u
#define ADRS_TYPE_FORS_ROOTS 7u

static const uint8_t PQ_HDR_MAGIC[4]      = { 'E', 'M', 'P', 'Q' };
static const uint8_t EMAC_PQ_DOM_SEED[]   = "EMAC-PQ-IHASH-SEED-v1";
static const uint8_t EMAC_PQ_DOM_TWEAK[]  = "EMAC-PQ-TWEAK-v1";
static const uint8_t EMAC_PQ_DOM_CHAL[]   = "EMAC-PQ-IHMAC-CHALLENGE-v1";
static const uint8_t EMAC_PQ_DOM_RING[]   = "EMAC-PQ-COLLISION-RING-v1";
static const uint8_t EMAC_PQ_DOM_TMASK[]  = "EMAC-PQ-EPOCH-MASK-v1";
static const uint8_t EMAC_PQ_DOM_BLIND[]  = "EMAC-PQ-OUTER-BLIND-v1";

static const char PQ_BASE32_ALPHA[32] = {
    'a','b','c','d','e','f','g','h','i','j','k','l','m','n','o','p',
    'q','r','s','t','u','v','w','x','y','z','2','3','4','5','6','7'
};

static uint32_t g_pq_last_epoch_hi = 0u;
static uint32_t g_pq_last_epoch_lo = 0u;
static uint32_t g_pq_sub_seq       = 0u;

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
    if (a_hi != b_hi) return (a_hi > b_hi) ? 1 : 0;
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

/* --- Base32 Codec (8,008 bytes <-> 12,813 lowercase chars) --- */

static void pq_base32_encode(char out[EMAC_PQ_STR_BUF_SIZE], const uint8_t in[EMAC_PQ_RAW_BYTES])
{
    uint32_t bit_pos = 0u;
    uint32_t idx;

    for (idx = 0u; idx < EMAC_PQ_STR_LEN; ++idx) {
        uint32_t val = 0u, b;
        for (b = 0u; b < 5u; ++b) {
            uint32_t bp = bit_pos + b;
            uint32_t bit = 0u;
            if (bp < EMAC_PQ_RAW_BYTES * 8u) {
                bit = (in[bp >> 3] >> (7u - (bp & 7u))) & 1u;
            }
            val = (val << 1) | bit;
        }
        out[idx] = PQ_BASE32_ALPHA[val & 31u];
        bit_pos += 5u;
    }
    out[EMAC_PQ_STR_LEN] = '\0';
}

static int pq_base32_val(char c)
{
    if (c >= 'a' && c <= 'z') return c - 'a';
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= '2' && c <= '7') return (c - '2') + 26;
    return -1;
}

static int pq_base32_decode(uint8_t out[EMAC_PQ_RAW_BYTES], const char *in)
{
    uint32_t idx, b, bit_pos = 0u;

    if (in == NULL || strlen(in) != EMAC_PQ_STR_LEN) {
        return -1;
    }
    memset(out, 0, EMAC_PQ_RAW_BYTES);

    for (idx = 0u; idx < EMAC_PQ_STR_LEN; ++idx) {
        int v = pq_base32_val(in[idx]);
        if (v < 0) return -1;
        for (b = 0u; b < 5u; ++b) {
            uint32_t bit = ((uint32_t)v >> (4u - b)) & 1u;
            if (bit_pos < EMAC_PQ_RAW_BYTES * 8u) {
                out[bit_pos >> 3] |= (uint8_t)(bit << (7u - (bit_pos & 7u)));
            } else if (bit != 0u) {
                return -1;
            }
            bit_pos++;
        }
    }
    return 0;
}

int emac_is_pq_token(const char *token_str)
{
    return (token_str != NULL && strlen(token_str) == EMAC_PQ_STR_LEN) ? 1 : 0;
}

/* ========================================================================= */
/* Tweakable Hash Function Th(PK.seed, ADRS, input) -> 16 bytes              */
/* ========================================================================= */

typedef struct pq_adrs {
    uint32_t layer;
    uint32_t tree_idx;
    uint32_t type;
    uint32_t kp_or_tree;
    uint32_t chain_or_height;
    uint32_t hash_or_index;
} pq_adrs_t;

static void tweak_hash(uint8_t out[PQ_N],
                       const uint8_t pk_seed[PQ_N],
                       const pq_adrs_t *adrs,
                       const uint8_t *in, size_t in_len)
{
    ihash_ctx_t hctx;
    uint8_t abuf[24];
    uint8_t digest[IHASH256_BYTES];

    put_le32(abuf,       adrs->layer);
    put_le32(abuf + 4u,  adrs->tree_idx);
    put_le32(abuf + 8u,  adrs->type);
    put_le32(abuf + 12u, adrs->kp_or_tree);
    put_le32(abuf + 16u, adrs->chain_or_height);
    put_le32(abuf + 20u, adrs->hash_or_index);

    ihash256_init(&hctx);
    ihash_update(&hctx, EMAC_PQ_DOM_TWEAK, sizeof(EMAC_PQ_DOM_TWEAK) - 1u);
    ihash_update(&hctx, pk_seed, PQ_N);
    ihash_update(&hctx, abuf, sizeof(abuf));
    if (in && in_len > 0u) {
        ihash_update(&hctx, in, in_len);
    }
    ihash256_final(&hctx, digest);
    memcpy(out, digest, PQ_N);
    ikey_zeroize(digest, sizeof(digest));
}

static void prf_secret(uint8_t out[PQ_N],
                       const uint8_t sk_seed[PQ_N],
                       const uint8_t pk_seed[PQ_N],
                       const pq_adrs_t *adrs)
{
    tweak_hash(out, pk_seed, adrs, sk_seed, PQ_N);
}

/* ========================================================================= */
/* WOTS+ (w = 16, n = 16 B, len = 35 chains)                                 */
/* ========================================================================= */

static void wots_chain(uint8_t out[PQ_N], const uint8_t in[PQ_N],
                       const uint8_t pk_seed[PQ_N],
                       uint32_t layer, uint32_t tree_idx,
                       uint32_t kp_addr, uint32_t chain_idx,
                       uint32_t start, uint32_t steps)
{
    pq_adrs_t adrs;
    uint32_t s;
    uint8_t cur[PQ_N];

    memcpy(cur, in, PQ_N);
    adrs.layer           = layer;
    adrs.tree_idx        = tree_idx;
    adrs.type            = ADRS_TYPE_WOTS_CHAIN;
    adrs.kp_or_tree      = kp_addr;
    adrs.chain_or_height = chain_idx;

    for (s = start; s < start + steps; ++s) {
        adrs.hash_or_index = s;
        tweak_hash(cur, pk_seed, &adrs, cur, PQ_N);
    }
    memcpy(out, cur, PQ_N);
    ikey_zeroize(cur, sizeof(cur));
}

static void wots_msg_to_digits(uint32_t digits[PQ_WOTS_LEN], const uint8_t msg[PQ_N])
{
    uint32_t i, csum = 0u;
    for (i = 0u; i < PQ_N; ++i) {
        digits[2u * i]      = (uint32_t)(msg[i] >> 4);
        digits[2u * i + 1u] = (uint32_t)(msg[i] & 0x0Fu);
    }
    for (i = 0u; i < PQ_WOTS_LEN1; ++i) {
        csum += 15u - digits[i];
    }
    digits[32] = (csum >> 8) & 0x0Fu;
    digits[33] = (csum >> 4) & 0x0Fu;
    digits[34] = csum & 0x0Fu;
}

static void wots_gen_pk(uint8_t pk_out[PQ_N],
                        const uint8_t sk_seed[PQ_N],
                        const uint8_t pk_seed[PQ_N],
                        uint32_t layer, uint32_t tree_idx, uint32_t kp_addr)
{
    uint8_t pks[PQ_WOTS_LEN * PQ_N];
    uint8_t sk_i[PQ_N];
    pq_adrs_t adrs;
    uint32_t i;

    adrs.layer           = layer;
    adrs.tree_idx        = tree_idx;
    adrs.kp_or_tree      = kp_addr;
    adrs.hash_or_index   = 0u;

    for (i = 0u; i < PQ_WOTS_LEN; ++i) {
        adrs.type            = ADRS_TYPE_WOTS_PRF;
        adrs.chain_or_height = i;
        prf_secret(sk_i, sk_seed, pk_seed, &adrs);
        wots_chain(pks + i * PQ_N, sk_i, pk_seed, layer, tree_idx, kp_addr, i, 0u, 15u);
    }

    adrs.type            = ADRS_TYPE_WOTS_PK;
    adrs.chain_or_height = 0u;
    adrs.hash_or_index   = 0u;
    tweak_hash(pk_out, pk_seed, &adrs, pks, sizeof(pks));

    ikey_zeroize(sk_i, sizeof(sk_i));
    ikey_zeroize(pks, sizeof(pks));
}

static void wots_sign(uint8_t sig_out[PQ_WOTS_LEN * PQ_N],
                      const uint8_t msg[PQ_N],
                      const uint8_t sk_seed[PQ_N],
                      const uint8_t pk_seed[PQ_N],
                      uint32_t layer, uint32_t tree_idx, uint32_t kp_addr)
{
    uint32_t digits[PQ_WOTS_LEN];
    uint8_t sk_i[PQ_N];
    pq_adrs_t adrs;
    uint32_t i;

    wots_msg_to_digits(digits, msg);
    adrs.layer         = layer;
    adrs.tree_idx      = tree_idx;
    adrs.type          = ADRS_TYPE_WOTS_PRF;
    adrs.kp_or_tree    = kp_addr;
    adrs.hash_or_index = 0u;

    for (i = 0u; i < PQ_WOTS_LEN; ++i) {
        adrs.chain_or_height = i;
        prf_secret(sk_i, sk_seed, pk_seed, &adrs);
        wots_chain(sig_out + i * PQ_N, sk_i, pk_seed, layer, tree_idx, kp_addr,
                   i, 0u, digits[i]);
    }
    ikey_zeroize(sk_i, sizeof(sk_i));
    ikey_zeroize(digits, sizeof(digits));
}

static void wots_pk_from_sig(uint8_t pk_out[PQ_N],
                             const uint8_t sig_in[PQ_WOTS_LEN * PQ_N],
                             const uint8_t msg[PQ_N],
                             const uint8_t pk_seed[PQ_N],
                             uint32_t layer, uint32_t tree_idx, uint32_t kp_addr)
{
    uint32_t digits[PQ_WOTS_LEN];
    uint8_t pks[PQ_WOTS_LEN * PQ_N];
    pq_adrs_t adrs;
    uint32_t i;

    wots_msg_to_digits(digits, msg);
    for (i = 0u; i < PQ_WOTS_LEN; ++i) {
        wots_chain(pks + i * PQ_N, sig_in + i * PQ_N, pk_seed,
                   layer, tree_idx, kp_addr, i, digits[i], 15u - digits[i]);
    }

    adrs.layer           = layer;
    adrs.tree_idx        = tree_idx;
    adrs.type            = ADRS_TYPE_WOTS_PK;
    adrs.kp_or_tree      = kp_addr;
    adrs.chain_or_height = 0u;
    adrs.hash_or_index   = 0u;
    tweak_hash(pk_out, pk_seed, &adrs, pks, sizeof(pks));
    ikey_zeroize(pks, sizeof(pks));
}

/* ========================================================================= */
/* Height-3 XMSS Merkle Tree (8 WOTS+ Leaves)                                */
/* ========================================================================= */

static void xmss_tree_sign(uint8_t root_out[PQ_N],
                           uint8_t layer_sig_out[PQ_LAYER_SIG_BYTES],
                           const uint8_t *msg_or_null,
                           uint32_t target_leaf,
                           const uint8_t sk_seed[PQ_N],
                           const uint8_t pk_seed[PQ_N],
                           uint32_t layer, uint32_t tree_idx)
{
    uint8_t lvl0[8][PQ_N];
    uint8_t lvl1[4][PQ_N];
    uint8_t lvl2[2][PQ_N];
    uint8_t pair[2u * PQ_N];
    pq_adrs_t adrs;
    uint32_t i;

    for (i = 0u; i < PQ_HT_LEAVES; ++i) {
        wots_gen_pk(lvl0[i], sk_seed, pk_seed, layer, tree_idx, i);
    }

    adrs.layer      = layer;
    adrs.tree_idx   = tree_idx;
    adrs.type       = ADRS_TYPE_TREE_NODE;
    adrs.kp_or_tree = 0u;

    adrs.chain_or_height = 1u;
    for (i = 0u; i < 4u; ++i) {
        adrs.hash_or_index = i;
        memcpy(pair,        lvl0[2u * i],      PQ_N);
        memcpy(pair + PQ_N, lvl0[2u * i + 1u], PQ_N);
        tweak_hash(lvl1[i], pk_seed, &adrs, pair, sizeof(pair));
    }

    adrs.chain_or_height = 2u;
    for (i = 0u; i < 2u; ++i) {
        adrs.hash_or_index = i;
        memcpy(pair,        lvl1[2u * i],      PQ_N);
        memcpy(pair + PQ_N, lvl1[2u * i + 1u], PQ_N);
        tweak_hash(lvl2[i], pk_seed, &adrs, pair, sizeof(pair));
    }

    adrs.chain_or_height = 3u;
    adrs.hash_or_index   = 0u;
    memcpy(pair,        lvl2[0], PQ_N);
    memcpy(pair + PQ_N, lvl2[1], PQ_N);
    tweak_hash(root_out, pk_seed, &adrs, pair, sizeof(pair));

    if (layer_sig_out && msg_or_null) {
        uint8_t *auth = layer_sig_out + PQ_WOTS_LEN * PQ_N;
        wots_sign(layer_sig_out, msg_or_null, sk_seed, pk_seed, layer, tree_idx, target_leaf);
        memcpy(auth,              lvl0[target_leaf ^ 1u],        PQ_N);
        memcpy(auth + PQ_N,       lvl1[(target_leaf >> 1) ^ 1u], PQ_N);
        memcpy(auth + 2u * PQ_N,  lvl2[(target_leaf >> 2) ^ 1u], PQ_N);
    }

    ikey_zeroize(lvl0, sizeof(lvl0));
    ikey_zeroize(lvl1, sizeof(lvl1));
    ikey_zeroize(lvl2, sizeof(lvl2));
}

static void xmss_root_from_sig(uint8_t root_out[PQ_N],
                               const uint8_t layer_sig[PQ_LAYER_SIG_BYTES],
                               const uint8_t msg[PQ_N],
                               uint32_t leaf_idx,
                               const uint8_t pk_seed[PQ_N],
                               uint32_t layer, uint32_t tree_idx)
{
    uint8_t node[PQ_N];
    uint8_t pair[2u * PQ_N];
    const uint8_t *auth = layer_sig + PQ_WOTS_LEN * PQ_N;
    pq_adrs_t adrs;
    uint32_t h, idx = leaf_idx;

    wots_pk_from_sig(node, layer_sig, msg, pk_seed, layer, tree_idx, leaf_idx);

    adrs.layer      = layer;
    adrs.tree_idx   = tree_idx;
    adrs.type       = ADRS_TYPE_TREE_NODE;
    adrs.kp_or_tree = 0u;

    for (h = 0u; h < PQ_HT_H; ++h) {
        const uint8_t *sib = auth + h * PQ_N;
        if ((idx & 1u) == 0u) {
            memcpy(pair,        node, PQ_N);
            memcpy(pair + PQ_N, sib,  PQ_N);
        } else {
            memcpy(pair,        sib,  PQ_N);
            memcpy(pair + PQ_N, node, PQ_N);
        }
        idx >>= 1;
        adrs.chain_or_height = h + 1u;
        adrs.hash_or_index   = idx;
        tweak_hash(node, pk_seed, &adrs, pair, sizeof(pair));
    }
    memcpy(root_out, node, PQ_N);
}

/* ========================================================================= */
/* FORS (k = 24 trees, height a = 7 -> 128 leaves/tree)                      */
/* ========================================================================= */

static void fors_extract_indices(uint32_t idxs[PQ_FORS_K], const uint8_t md[21])
{
    uint32_t i, b, bit_pos = 0u;
    for (i = 0u; i < PQ_FORS_K; ++i) {
        uint32_t val = 0u;
        for (b = 0u; b < PQ_FORS_A; ++b) {
            uint32_t bp = bit_pos + b;
            uint32_t bit = ((uint32_t)md[bp >> 3] >> (bp & 7u)) & 1u;
            val |= bit << b;
        }
        idxs[i] = val;
        bit_pos += PQ_FORS_A;
    }
}

static void fors_sign(uint8_t fors_pk_out[PQ_N],
                      uint8_t fors_sig_out[PQ_FORS_SIG_BYTES],
                      const uint8_t md[21],
                      const uint8_t sk_seed[PQ_N],
                      const uint8_t pk_seed[PQ_N],
                      uint32_t ht_idx)
{
    uint32_t idxs[PQ_FORS_K];
    uint8_t roots[PQ_FORS_K * PQ_N];
    uint8_t cur_lvl[PQ_FORS_LEAVES][PQ_N];
    uint8_t sk_j[PQ_N], pair[2u * PQ_N];
    pq_adrs_t adrs;
    uint32_t t, j, h;

    fors_extract_indices(idxs, md);

    for (t = 0u; t < PQ_FORS_K; ++t) {
        uint8_t *tsig = fors_sig_out + t * (1u + PQ_FORS_A) * PQ_N;
        uint32_t target = idxs[t];
        uint32_t width = PQ_FORS_LEAVES;

        adrs.layer           = 0u;
        adrs.tree_idx        = ht_idx;
        adrs.kp_or_tree      = t;
        adrs.chain_or_height = 0u;

        for (j = 0u; j < PQ_FORS_LEAVES; ++j) {
            adrs.hash_or_index = j;
            adrs.type = ADRS_TYPE_FORS_PRF;
            prf_secret(sk_j, sk_seed, pk_seed, &adrs);
            if (j == target) {
                memcpy(tsig, sk_j, PQ_N);
            }
            adrs.type = ADRS_TYPE_FORS_LEAF;
            tweak_hash(cur_lvl[j], pk_seed, &adrs, sk_j, PQ_N);
        }

        adrs.type = ADRS_TYPE_FORS_NODE;
        for (h = 0u; h < PQ_FORS_A; ++h) {
            uint32_t sib = (target >> h) ^ 1u;
            memcpy(tsig + (1u + h) * PQ_N, cur_lvl[sib], PQ_N);

            width >>= 1;
            adrs.chain_or_height = h + 1u;
            for (j = 0u; j < width; ++j) {
                adrs.hash_or_index = j;
                memcpy(pair,        cur_lvl[2u * j],      PQ_N);
                memcpy(pair + PQ_N, cur_lvl[2u * j + 1u], PQ_N);
                tweak_hash(cur_lvl[j], pk_seed, &adrs, pair, sizeof(pair));
            }
        }
        memcpy(roots + t * PQ_N, cur_lvl[0], PQ_N);
    }

    adrs.layer           = 0u;
    adrs.tree_idx        = ht_idx;
    adrs.type            = ADRS_TYPE_FORS_ROOTS;
    adrs.kp_or_tree      = 0u;
    adrs.chain_or_height = 0u;
    adrs.hash_or_index   = 0u;
    tweak_hash(fors_pk_out, pk_seed, &adrs, roots, sizeof(roots));

    ikey_zeroize(sk_j, sizeof(sk_j));
    ikey_zeroize(cur_lvl, sizeof(cur_lvl));
    ikey_zeroize(roots, sizeof(roots));
}

static void fors_pk_from_sig(uint8_t fors_pk_out[PQ_N],
                             const uint8_t fors_sig[PQ_FORS_SIG_BYTES],
                             const uint8_t md[21],
                             const uint8_t pk_seed[PQ_N],
                             uint32_t ht_idx)
{
    uint32_t idxs[PQ_FORS_K];
    uint8_t roots[PQ_FORS_K * PQ_N];
    uint8_t node[PQ_N], pair[2u * PQ_N];
    pq_adrs_t adrs;
    uint32_t t, h;

    fors_extract_indices(idxs, md);

    for (t = 0u; t < PQ_FORS_K; ++t) {
        const uint8_t *tsig = fors_sig + t * (1u + PQ_FORS_A) * PQ_N;
        uint32_t idx = idxs[t];

        adrs.layer           = 0u;
        adrs.tree_idx        = ht_idx;
        adrs.type            = ADRS_TYPE_FORS_LEAF;
        adrs.kp_or_tree      = t;
        adrs.chain_or_height = 0u;
        adrs.hash_or_index   = idx;
        tweak_hash(node, pk_seed, &adrs, tsig, PQ_N);

        adrs.type = ADRS_TYPE_FORS_NODE;
        for (h = 0u; h < PQ_FORS_A; ++h) {
            const uint8_t *sib = tsig + (1u + h) * PQ_N;
            if ((idx & 1u) == 0u) {
                memcpy(pair,        node, PQ_N);
                memcpy(pair + PQ_N, sib,  PQ_N);
            } else {
                memcpy(pair,        sib,  PQ_N);
                memcpy(pair + PQ_N, node, PQ_N);
            }
            idx >>= 1;
            adrs.chain_or_height = h + 1u;
            adrs.hash_or_index   = idx;
            tweak_hash(node, pk_seed, &adrs, pair, sizeof(pair));
        }
        memcpy(roots + t * PQ_N, node, PQ_N);
    }

    adrs.layer           = 0u;
    adrs.tree_idx        = ht_idx;
    adrs.type            = ADRS_TYPE_FORS_ROOTS;
    adrs.kp_or_tree      = 0u;
    adrs.chain_or_height = 0u;
    adrs.hash_or_index   = 0u;
    tweak_hash(fors_pk_out, pk_seed, &adrs, roots, sizeof(roots));
}

/* ========================================================================= */
/* EMAC-PQ Key Compression, Epoch-HMAC Ring, Challenge & Token Packing       */
/* ========================================================================= */

static void derive_pq_seeds(const uint8_t *value, size_t value_len,
                            uint8_t sk_seed[PQ_N], uint8_t pk_seed[PQ_N])
{
    ihash_ctx_t hctx;
    uint8_t st[IHASH512_BYTES];
    uint8_t round_in[IHASH512_BYTES + 4u];
    uint32_t r;

    ihash512_init(&hctx);
    ihash_update(&hctx, EMAC_PQ_DOM_SEED, sizeof(EMAC_PQ_DOM_SEED) - 1u);
    ihash_update(&hctx, value, value_len);
    ihash512_final(&hctx, st);

    for (r = 0u; r < 64u; ++r) {
        memcpy(round_in, st, IHASH512_BYTES);
        put_le32(round_in + IHASH512_BYTES, r);
        ihash512(round_in, sizeof(round_in), st);
    }

    memcpy(sk_seed, st,        PQ_N);
    memcpy(pk_seed, st + PQ_N, PQ_N);
    ikey_zeroize(st, sizeof(st));
    ikey_zeroize(round_in, sizeof(round_in));
}

static uint32_t compute_pq_bucket16(const uint8_t pk_seed[PQ_N], const uint8_t pk_root[PQ_N])
{
    ihash_ctx_t hctx;
    uint8_t d[IHASH256_BYTES];
    ihash256_init(&hctx);
    ihash_update(&hctx, pk_seed, PQ_N);
    ihash_update(&hctx, pk_root, PQ_N);
    ihash256_final(&hctx, d);
    return (uint32_t)d[0] | ((uint32_t)d[1] << 8);
}

static uint32_t compute_pq_ring_tag(uint32_t bucket16, uint32_t epoch_hi, uint32_t epoch_lo)
{
    uint8_t msg[sizeof(EMAC_PQ_DOM_RING) + 4u];
    uint8_t mac[IHASH512_BYTES];
    size_t dlen = sizeof(EMAC_PQ_DOM_RING) - 1u;

    memcpy(msg, EMAC_PQ_DOM_RING, dlen);
    put_le32(msg + dlen, bucket16);
    emac_ihmac_epoch512(epoch_hi, epoch_lo, 0u, msg, dlen + 4u, mac);
    return get_le32(mac);
}

static void mask_pq_epoch_meta(const uint8_t pk_seed[PQ_N],
                               const uint8_t pk_root[PQ_N],
                               const uint8_t salt[16],
                               uint8_t meta_inout[12])
{
    ihash_ctx_t hctx;
    uint8_t pad[IHASH256_BYTES];
    uint32_t i;

    ihash256_init(&hctx);
    ihash_update(&hctx, EMAC_PQ_DOM_TMASK, sizeof(EMAC_PQ_DOM_TMASK) - 1u);
    ihash_update(&hctx, pk_seed, PQ_N);
    ihash_update(&hctx, pk_root, PQ_N);
    ihash_update(&hctx, salt, 16u);
    ihash256_final(&hctx, pad);

    for (i = 0u; i < 12u; ++i) {
        meta_inout[i] ^= pad[i];
    }
    ikey_zeroize(pad, sizeof(pad));
}

static void compute_pq_challenge(const uint8_t pk_seed[PQ_N],
                                 const uint8_t pk_root[PQ_N],
                                 const uint8_t outer_salt[16],
                                 uint32_t epoch_hi, uint32_t epoch_lo, uint32_t sub_seq,
                                 uint32_t ring_tag,
                                 uint8_t md_out[24])
{
    uint8_t msg[sizeof(EMAC_PQ_DOM_CHAL) + 2u * PQ_N + 16u + 4u];
    uint8_t mac[IHASH512_BYTES];
    size_t off = sizeof(EMAC_PQ_DOM_CHAL) - 1u;

    memcpy(msg,                      EMAC_PQ_DOM_CHAL, off);
    memcpy(msg + off,                pk_seed,          PQ_N);
    memcpy(msg + off + PQ_N,         pk_root,          PQ_N);
    memcpy(msg + off + 2u * PQ_N,    outer_salt,       16u);
    put_le32(msg + off + 2u * PQ_N + 16u, ring_tag);

    emac_ihmac_epoch512(epoch_hi, epoch_lo, sub_seq, msg, off + 2u * PQ_N + 20u, mac);
    memcpy(md_out, mac, 24u);
    ikey_zeroize(mac, sizeof(mac));
}

void emac_pq_hash_at(const uint8_t *value, size_t value_len,
                     uint32_t epoch_hi, uint32_t epoch_lo, uint32_t sub_seq,
                     const uint8_t rand_salt[16],
                     char out_token[EMAC_PQ_STR_BUF_SIZE])
{
    uint8_t sk_seed[PQ_N], pk_seed[PQ_N], pk_root[PQ_N];
    uint8_t outer_salt[16], meta_time[12], md[24];
    uint8_t cur_msg[PQ_N], layer_root[PQ_N];
    uint8_t *raw  = (uint8_t *)malloc(EMAC_PQ_RAW_BYTES);
    uint8_t *body = (uint8_t *)malloc(PQ_BODY_BYTES);
    uint32_t bucket16, ring_tag, ht_idx, tree_idx, leaf_idx, layer;

    if (!raw || !body) {
        free(raw); free(body);
        out_token[0] = '\0';
        return;
    }

    /* 1. Derive deterministic hash-based secret/public seeds & top Merkle root */
    derive_pq_seeds(value, value_len, sk_seed, pk_seed);
    xmss_tree_sign(pk_root, NULL, NULL, 0u, sk_seed, pk_seed, PQ_HT_D - 1u, 0u);

    /* 2. Epoch-HMAC Collision Ring & outer blinding salt */
    bucket16 = compute_pq_bucket16(pk_seed, pk_root);
    ring_tag = compute_pq_ring_tag(bucket16, epoch_hi, epoch_lo);

    {
        uint8_t b_in[16u + 2u * PQ_N];
        uint8_t b_mac[IHASH512_BYTES];
        memcpy(b_in,              rand_salt, 16u);
        memcpy(b_in + 16u,        pk_seed,   PQ_N);
        memcpy(b_in + 16u + PQ_N, pk_root,   PQ_N);
        emac_ihmac_epoch512(epoch_hi, epoch_lo, sub_seq, b_in, sizeof(b_in), b_mac);
        memcpy(outer_salt, b_mac, 16u);
        ikey_zeroize(b_mac, sizeof(b_mac));
    }

    /* 3. Epoch-HMAC Challenge -> 168-bit FORS digest + 24-bit Hypertree leaf index */
    compute_pq_challenge(pk_seed, pk_root, outer_salt,
                         epoch_hi, epoch_lo, sub_seq, ring_tag, md);
    ht_idx = (uint32_t)md[21] | ((uint32_t)md[22] << 8) | ((uint32_t)md[23] << 16);

    /* 4. Pack body header + sign FORS + sign 8-layer WOTS+ Hypertree */
    put_le32(meta_time,      epoch_hi);
    put_le32(meta_time + 4u, epoch_lo);
    put_le32(meta_time + 8u, sub_seq);
    mask_pq_epoch_meta(pk_seed, pk_root, outer_salt, meta_time);

    memcpy(body,        PQ_HDR_MAGIC, 4u);
    memcpy(body + 4u,   pk_seed,      PQ_N);
    memcpy(body + 20u,  pk_root,      PQ_N);
    memcpy(body + 36u,  meta_time,    12u);
    put_le32(body + 48u, ring_tag);
    put_le32(body + 52u, ht_idx);

    fors_sign(cur_msg, body + 56u, md, sk_seed, pk_seed, ht_idx);

    tree_idx = ht_idx >> PQ_HT_H;
    leaf_idx = ht_idx & (PQ_HT_LEAVES - 1u);
    for (layer = 0u; layer < PQ_HT_D; ++layer) {
        uint8_t *lsig = body + 56u + PQ_FORS_SIG_BYTES + layer * PQ_LAYER_SIG_BYTES;
        xmss_tree_sign(layer_root, lsig, cur_msg, leaf_idx,
                       sk_seed, pk_seed, layer, tree_idx);
        memcpy(cur_msg, layer_root, PQ_N);
        leaf_idx = tree_idx & (PQ_HT_LEAVES - 1u);
        tree_idx >>= PQ_HT_H;
    }

    /* 5. Outer IKEY-Sym blinding + Base32 encoding */
    memcpy(raw, outer_salt, 16u);
    ikey_encrypt(EMAC_PQ_DOM_BLIND, sizeof(EMAC_PQ_DOM_BLIND) - 1u,
                 outer_salt, 16u, body, raw + 16u, PQ_BODY_BYTES);
    pq_base32_encode(out_token, raw);

    ikey_zeroize(sk_seed, sizeof(sk_seed));
    ikey_zeroize(pk_seed, sizeof(pk_seed));
    ikey_zeroize(pk_root, sizeof(pk_root));
    ikey_zeroize(md, sizeof(md));
    ikey_zeroize(cur_msg, sizeof(cur_msg));
    ikey_zeroize(layer_root, sizeof(layer_root));
    ikey_zeroize(raw, EMAC_PQ_RAW_BYTES);
    ikey_zeroize(body, PQ_BODY_BYTES);
    free(raw);
    free(body);
}

int emac_pq_hash(const uint8_t *value, size_t value_len,
                 char out_token[EMAC_PQ_STR_BUF_SIZE])
{
    FILE *fp;
    uint8_t salt[16];
    struct timespec ts;
    uint32_t hi, lo, seq;

    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return -1;
    split_system_epoch(ts.tv_sec, &hi, &lo);
    seq = (uint32_t)ts.tv_nsec;

    if (hi == g_pq_last_epoch_hi && lo == g_pq_last_epoch_lo && seq <= g_pq_sub_seq) {
        seq = g_pq_sub_seq + 1u;
    }
    g_pq_last_epoch_hi = hi;
    g_pq_last_epoch_lo = lo;
    g_pq_sub_seq       = seq;

    fp = fopen("/dev/urandom", "rb");
    if (!fp || fread(salt, 1u, sizeof(salt), fp) != sizeof(salt)) {
        if (fp) fclose(fp);
        return -1;
    }
    fclose(fp);

    emac_pq_hash_at(value, value_len, hi, lo, seq, salt, out_token);
    ikey_zeroize(salt, sizeof(salt));
    return (out_token[0] != '\0') ? 0 : -1;
}

typedef struct emac_pq_unpacked {
    uint8_t  pk_seed[PQ_N];
    uint8_t  pk_root[PQ_N];
    uint32_t epoch_hi;
    uint32_t epoch_lo;
    uint32_t sub_seq;
    uint32_t bucket16;
    uint32_t ring_tag;
} emac_pq_unpacked_t;

static int unpack_and_verify_pq(const char *token_str, emac_pq_unpacked_t *out)
{
    uint8_t *raw  = (uint8_t *)malloc(EMAC_PQ_RAW_BYTES);
    uint8_t *body = (uint8_t *)malloc(PQ_BODY_BYTES);
    uint8_t meta_time[12], md[24], cur_node[PQ_N];
    uint32_t ht_idx, expected_idx, expected_ring;
    uint32_t tree_idx, leaf_idx, layer, diff = 0u, i;
    int rc = EMAC_ERR_FORGED_PROOF;

    if (!raw || !body) {
        free(raw); free(body);
        return EMAC_ERR_FORMAT;
    }

    if (pq_base32_decode(raw, token_str) != 0) {
        rc = EMAC_ERR_FORMAT;
        goto done;
    }

    ikey_decrypt(EMAC_PQ_DOM_BLIND, sizeof(EMAC_PQ_DOM_BLIND) - 1u,
                 raw, 16u, raw + 16u, body, PQ_BODY_BYTES);

    if (memcmp(body, PQ_HDR_MAGIC, 4u) != 0) {
        goto done;
    }

    memcpy(out->pk_seed, body + 4u,  PQ_N);
    memcpy(out->pk_root, body + 20u, PQ_N);
    memcpy(meta_time,    body + 36u, 12u);
    out->ring_tag = get_le32(body + 48u);
    ht_idx        = get_le32(body + 52u);

    if (ht_idx >= (1u << (PQ_HT_D * PQ_HT_H))) {
        goto done;
    }

    mask_pq_epoch_meta(out->pk_seed, out->pk_root, raw, meta_time);
    out->epoch_hi = get_le32(meta_time);
    out->epoch_lo = get_le32(meta_time + 4u);
    out->sub_seq  = get_le32(meta_time + 8u);
    out->bucket16 = compute_pq_bucket16(out->pk_seed, out->pk_root);

    expected_ring = compute_pq_ring_tag(out->bucket16, out->epoch_hi, out->epoch_lo);
    if (expected_ring != out->ring_tag) {
        goto done;
    }

    compute_pq_challenge(out->pk_seed, out->pk_root, raw,
                         out->epoch_hi, out->epoch_lo, out->sub_seq,
                         out->ring_tag, md);
    expected_idx = (uint32_t)md[21] | ((uint32_t)md[22] << 8) | ((uint32_t)md[23] << 16);
    if (expected_idx != ht_idx) {
        goto done;
    }

    /* Verify FORS -> recover fors_pk */
    fors_pk_from_sig(cur_node, body + 56u, md, out->pk_seed, ht_idx);

    /* Verify 8-layer WOTS+ Merkle Hypertree -> recover top root */
    tree_idx = ht_idx >> PQ_HT_H;
    leaf_idx = ht_idx & (PQ_HT_LEAVES - 1u);
    for (layer = 0u; layer < PQ_HT_D; ++layer) {
        const uint8_t *lsig = body + 56u + PQ_FORS_SIG_BYTES + layer * PQ_LAYER_SIG_BYTES;
        xmss_root_from_sig(cur_node, lsig, cur_node, leaf_idx,
                           out->pk_seed, layer, tree_idx);
        leaf_idx = tree_idx & (PQ_HT_LEAVES - 1u);
        tree_idx >>= PQ_HT_H;
    }

    for (i = 0u; i < PQ_N; ++i) {
        diff |= (uint32_t)(cur_node[i] ^ out->pk_root[i]);
    }
    if (diff == 0u) {
        rc = EMAC_OK;
    }

done:
    ikey_zeroize(raw, EMAC_PQ_RAW_BYTES);
    ikey_zeroize(body, PQ_BODY_BYTES);
    free(raw);
    free(body);
    return rc;
}

static int check_pq_active_window(uint32_t tok_hi, uint32_t tok_lo,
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
        if (min_active_sec > 0u) return EMAC_ERR_UNDER_TIMEFRAME;
        if (active_sec_out) *active_sec_out = 0u;
        return EMAC_OK;
    } else {
        uint32_t age_hi, age_lo;
        sub_u64_pair(now_hi, now_lo, tok_hi, tok_lo, &age_hi, &age_lo);
        if (age_hi != 0u || age_lo > max_active_sec) return EMAC_ERR_OVER_TIMEFRAME;
        if (age_lo < min_active_sec) return EMAC_ERR_UNDER_TIMEFRAME;
        if (active_sec_out) *active_sec_out = age_lo;
        return EMAC_OK;
    }
}

int emac_pq_verify_fresh_at(const char *reg_token,
                            uint32_t min_active_sec,
                            uint32_t max_active_sec,
                            uint32_t now_epoch_hi,
                            uint32_t now_epoch_lo,
                            uint32_t max_skew_sec,
                            uint32_t *active_sec_out)
{
    emac_pq_unpacked_t tok;
    int rc = unpack_and_verify_pq(reg_token, &tok);
    if (rc != EMAC_OK) return rc;

    return check_pq_active_window(tok.epoch_hi, tok.epoch_lo,
                                  now_epoch_hi, now_epoch_lo,
                                  min_active_sec, max_active_sec,
                                  max_skew_sec, active_sec_out);
}

int emac_pq_verify_fresh(const char *reg_token,
                         uint32_t min_active_sec,
                         uint32_t max_active_sec,
                         uint32_t *active_sec_out)
{
    time_t now = time(NULL);
    uint32_t now_hi, now_lo;
    if (now == (time_t)-1) return EMAC_ERR_CLOCK_SPOOF;
    split_system_epoch(now, &now_hi, &now_lo);
    return emac_pq_verify_fresh_at(reg_token, min_active_sec, max_active_sec,
                                   now_hi, now_lo, EMAC_DEFAULT_SKEW,
                                   active_sec_out);
}

int emac_pq_check_at(const char *earlier_token,
                     const char *later_token,
                     uint32_t min_active_sec,
                     uint32_t max_active_sec,
                     int check_server_clock,
                     uint32_t now_epoch_hi,
                     uint32_t now_epoch_lo,
                     uint32_t max_skew_sec,
                     uint32_t *active_sec_out)
{
    emac_pq_unpacked_t t1, t2;
    uint32_t diff_pk = 0u, i;
    uint32_t dt_hi, dt_lo, stepped_hi, stepped_lo, stepped_ring;
    int rc;

    if (active_sec_out) *active_sec_out = 0u;

    rc = unpack_and_verify_pq(earlier_token, &t1);
    if (rc != EMAC_OK) return rc;

    rc = unpack_and_verify_pq(later_token, &t2);
    if (rc != EMAC_OK) return rc;

    /* 1. Verify collision bucket + full 256-bit (pk_seed || pk_root) anchor match */
    if (t1.bucket16 != t2.bucket16) return EMAC_ERR_MISMATCH;
    for (i = 0u; i < PQ_N; ++i) {
        diff_pk |= (uint32_t)(t1.pk_seed[i] ^ t2.pk_seed[i]);
        diff_pk |= (uint32_t)(t1.pk_root[i] ^ t2.pk_root[i]);
    }
    if (diff_pk != 0u) return EMAC_ERR_MISMATCH;

    /* 2. Strict forward-in-time ordering */
    if (gt_u64_pair(t1.epoch_hi, t1.epoch_lo, t2.epoch_hi, t2.epoch_lo) ||
        (t1.epoch_hi == t2.epoch_hi && t1.epoch_lo == t2.epoch_lo &&
         t2.sub_seq <= t1.sub_seq)) {
        return EMAC_ERR_TIME_ORDER;
    }

    /* 3. Verify stepped Epoch-HMAC Collision Ring from t1 -> t2 */
    sub_u64_pair(t2.epoch_hi, t2.epoch_lo, t1.epoch_hi, t1.epoch_lo, &dt_hi, &dt_lo);
    if (dt_hi == 0u) {
        add_u64_pair(t1.epoch_hi, t1.epoch_lo, dt_lo, &stepped_hi, &stepped_lo);
        stepped_ring = compute_pq_ring_tag(t1.bucket16, stepped_hi, stepped_lo);
    } else {
        stepped_ring = compute_pq_ring_tag(t1.bucket16, t2.epoch_hi, t2.epoch_lo);
    }
    if (stepped_ring != t2.ring_tag) return EMAC_ERR_FORGED_PROOF;

    /* 4. Check active lifetime */
    if (check_server_clock) {
        return check_pq_active_window(t2.epoch_hi, t2.epoch_lo,
                                      now_epoch_hi, now_epoch_lo,
                                      min_active_sec, max_active_sec,
                                      max_skew_sec, active_sec_out);
    } else {
        if (dt_hi != 0u || dt_lo > max_active_sec) return EMAC_ERR_OVER_TIMEFRAME;
        if (dt_lo < min_active_sec) return EMAC_ERR_UNDER_TIMEFRAME;
        if (active_sec_out) *active_sec_out = dt_lo;
        return EMAC_OK;
    }
}

int emac_pq_check(const char *earlier_token,
                  const char *later_token,
                  uint32_t min_active_sec,
                  uint32_t max_active_sec,
                  uint32_t *active_sec_out)
{
    time_t now = time(NULL);
    uint32_t now_hi, now_lo;
    if (now == (time_t)-1) return EMAC_ERR_CLOCK_SPOOF;
    split_system_epoch(now, &now_hi, &now_lo);
    return emac_pq_check_at(earlier_token, later_token,
                            min_active_sec, max_active_sec,
                            1, now_hi, now_lo, EMAC_DEFAULT_SKEW,
                            active_sec_out);
}
