/*
 * ikey_pq.c - Strict 32-Bit Integer Crypto-Agile Post-Quantum Hybrid KEM Suite
 *
 * Supports:
 *   - Legacy `IKEY-PQTAN-768`  (Warped-Tangent + Module-LWE-768, k=3)
 *   - `IKEY-PQTAN-1024`        (Warped-Tangent + Module-LWE-1024, k=4, Cat-5)
 *   - `IKEY-ULWE-1344`         (Warped-Tangent + Unstructured LWE-1344, Cat-5)
 *   - `IKEY-CODE-HQC256`       (Warped-Tangent + Unit-Circle Code-HQC-256, Cat-5)
 *   - `IKEY-PQ-QUAD-MAX`       (Quad-Hybrid: Tangent + MLWE-1024 + ULWE-1344 + HQC-256)
 *
 * Zero floating-point types, zero FPU/SIMD registers, zero uint64_t, and
 * branchless constant-time arithmetic modulo q = 3329.
 *
 * SPDX-License-Identifier: MIT
 */

#include "ikey_pq.h"
#include "ihash.h"

#include <stdlib.h>
#include <string.h>

/* Legacy MLWE-768 domain tags (kept identical for KAT / backward compatibility) */
static const uint8_t PQ_DOM_KEYGEN[]   = "IKEY-PQTAN768-KEYGEN-v1";
static const uint8_t PQ_DOM_MAT_A[]    = "IKEY-PQTAN768-MATRIX-A-v1";
static const uint8_t PQ_DOM_CBD[]      = "IKEY-PQTAN768-CBD2-NOISE-v1";
static const uint8_t PQ_DOM_SEAL_RNG[] = "IKEY-PQTAN768-SEAL-EXPAND-v1";
static const uint8_t PQ_DOM_FO_G[]     = "IKEY-PQTAN768-FO-DERAND-v1";
static const uint8_t PQ_DOM_FO_REJ[]   = "IKEY-PQTAN768-FO-IMPLICIT-REJ-v1";
static const uint8_t PQ_DOM_COMBINER[] = "IKEY-PQTAN768-XWING-COMBINER-v1";

/* Crypto-Agile V2 domain tags */
static const uint8_t PQ_V2_DOM_KG[]    = "IKEY-PQ-V2-KEYGEN-EXPAND-v1";
static const uint8_t PQ_V2_DOM_SEAL[]  = "IKEY-PQ-V2-SEAL-EXPAND-v1";
static const uint8_t PQ_V2_DOM_COMB[]  = "IKEY-PQ-V2-AGILE-COMBINER-v1";
static const uint8_t PQ_V2_DOM_M1024_A[]   = "IKEY-MLWE1024-MATRIX-A-v1";
static const uint8_t PQ_V2_DOM_M1024_CBD[] = "IKEY-MLWE1024-CBD2-NOISE-v1";
static const uint8_t PQ_V2_DOM_M1024_G[]   = "IKEY-MLWE1024-FO-DERAND-v1";
static const uint8_t PQ_V2_DOM_M1024_REJ[] = "IKEY-MLWE1024-FO-IMPLICIT-REJ-v1";

static const uint8_t PQ_HDR_MAGIC[4] = { 'I', 'K', 'P', 'Q' };

typedef struct pq_poly {
    uint32_t coeffs[IKEY_PQ_N];
} pq_poly_t;

typedef struct pq_vec_max {
    pq_poly_t v[IKEY_PQ_K1024]; /* Supports k = 3 (MLWE-768) and k = 4 (MLWE-1024) */
} pq_vec_max_t;

/*
 * Exact, branchless, division-free reduction of x in [0, 2,835,349,504]
 * modulo q = 3329 using pure 32-bit uint32_t operations.
 */
static inline uint32_t mod3329_u32(uint32_t x)
{
    uint32_t t, over;
    x = (x >> 16) * 2285u + (x & 0xFFFFu);
    x = (x >> 16) * 2285u + (x & 0xFFFFu);
    x = (x >> 16) * 2285u + (x & 0xFFFFu);
    t = x - ((x * 20158u) >> 26) * 3329u;
    over = (3328u - t) >> 31; /* 1 iff t >= 3329, else 0 */
    return t - ((0u - over) & 3329u);
}

/* --- Polynomial Arithmetic in R_q = Z_{3329}[X] / (X^256 + 1) --- */

static void poly_zero(pq_poly_t *r)
{
    uint32_t i;
    for (i = 0u; i < IKEY_PQ_N; ++i) r->coeffs[i] = 0u;
}

static void poly_add(pq_poly_t *r, const pq_poly_t *a, const pq_poly_t *b)
{
    uint32_t i;
    for (i = 0u; i < IKEY_PQ_N; ++i) {
        r->coeffs[i] = mod3329_u32(a->coeffs[i] + b->coeffs[i]);
    }
}

static void poly_sub(pq_poly_t *r, const pq_poly_t *a, const pq_poly_t *b)
{
    uint32_t i;
    for (i = 0u; i < IKEY_PQ_N; ++i) {
        r->coeffs[i] = mod3329_u32(a->coeffs[i] + IKEY_PQ_Q - b->coeffs[i]);
    }
}

static void poly_mul_acc(pq_poly_t *acc, const pq_poly_t *a, const pq_poly_t *b)
{
    uint32_t pos_sum[IKEY_PQ_N];
    uint32_t neg_sum[IKEY_PQ_N];
    uint32_t i, j;

    for (i = 0u; i < IKEY_PQ_N; ++i) {
        pos_sum[i] = 0u;
        neg_sum[i] = 0u;
    }
    for (i = 0u; i < IKEY_PQ_N; ++i) {
        uint32_t ai = a->coeffs[i];
        for (j = 0u; j < IKEY_PQ_N - i; ++j) {
            pos_sum[i + j] += ai * b->coeffs[j];
        }
        for (j = IKEY_PQ_N - i; j < IKEY_PQ_N; ++j) {
            neg_sum[i + j - IKEY_PQ_N] += ai * b->coeffs[j];
        }
    }
    for (i = 0u; i < IKEY_PQ_N; ++i) {
        uint32_t pm = mod3329_u32(pos_sum[i]);
        uint32_t nm = mod3329_u32(neg_sum[i]);
        acc->coeffs[i] = mod3329_u32(acc->coeffs[i] + pm + IKEY_PQ_Q - nm);
    }
}

/* --- 12-Bit Canonical Polynomial Serialization (384 bytes/poly) --- */

static void poly_to_bytes(uint8_t out[IKEY_PQ_POLY_BYTES], const pq_poly_t *p)
{
    uint32_t i;
    for (i = 0u; i < IKEY_PQ_N / 2u; ++i) {
        uint32_t c0 = mod3329_u32(p->coeffs[2u * i]);
        uint32_t c1 = mod3329_u32(p->coeffs[2u * i + 1u]);
        out[3u * i]      = (uint8_t)(c0 & 0xFFu);
        out[3u * i + 1u] = (uint8_t)(((c0 >> 8) & 0x0Fu) | ((c1 & 0x0Fu) << 4));
        out[3u * i + 2u] = (uint8_t)((c1 >> 4) & 0xFFu);
    }
}

static int poly_from_bytes_checked(pq_poly_t *p, const uint8_t in[IKEY_PQ_POLY_BYTES])
{
    uint32_t i;
    uint32_t bad = 0u;
    for (i = 0u; i < IKEY_PQ_N / 2u; ++i) {
        uint32_t c0 = (uint32_t)in[3u * i] | (((uint32_t)in[3u * i + 1u] & 0x0Fu) << 8);
        uint32_t c1 = ((uint32_t)in[3u * i + 1u] >> 4) | ((uint32_t)in[3u * i + 2u] << 4);
        bad |= (3328u - c0) >> 31;
        bad |= (3328u - c1) >> 31;
        p->coeffs[2u * i]      = c0;
        p->coeffs[2u * i + 1u] = c1;
    }
    return (bad == 0u) ? 0 : -1;
}

static void vec_to_bytes_k(uint8_t *out, const pq_vec_max_t *v, uint32_t k)
{
    uint32_t i;
    for (i = 0u; i < k; ++i) {
        poly_to_bytes(out + i * IKEY_PQ_POLY_BYTES, &v->v[i]);
    }
}

static int vec_from_bytes_checked_k(pq_vec_max_t *v, const uint8_t *in, uint32_t k)
{
    uint32_t i;
    int rc = 0;
    for (i = 0u; i < k; ++i) {
        if (poly_from_bytes_checked(&v->v[i], in + i * IKEY_PQ_POLY_BYTES) != 0) {
            rc = -1;
        }
    }
    return rc;
}

/* --- Parameterized Matrix Sampling & CBD_2 Noise (k = 3 or k = 4) --- */

static void gen_matrix_entry_dom(pq_poly_t *a_ij, const uint8_t *dom, size_t dom_len,
                                 const uint8_t rho_A[32], uint8_t row, uint8_t col)
{
    ihash_ctx_t xof;
    uint8_t idx[2];
    uint8_t buf[48];
    uint32_t count = 0u;

    idx[0] = col;
    idx[1] = row;
    ihash_xof_init(&xof);
    ihash_update(&xof, dom, dom_len);
    ihash_update(&xof, rho_A, 32u);
    ihash_update(&xof, idx, 2u);

    while (count < IKEY_PQ_N) {
        uint32_t m;
        ihash_xof_squeeze(&xof, buf, sizeof(buf));
        for (m = 0u; m + 3u <= sizeof(buf) && count < IKEY_PQ_N; m += 3u) {
            uint32_t d1 = (uint32_t)buf[m] | (((uint32_t)buf[m + 1u] & 0x0Fu) << 8);
            uint32_t d2 = ((uint32_t)buf[m + 1u] >> 4) | ((uint32_t)buf[m + 2u] << 4);
            if (d1 < IKEY_PQ_Q) a_ij->coeffs[count++] = d1;
            if (d2 < IKEY_PQ_Q && count < IKEY_PQ_N) a_ij->coeffs[count++] = d2;
        }
    }
    ikey_zeroize(&xof, sizeof(xof));
    ikey_zeroize(buf, sizeof(buf));
}

static void poly_sample_cbd2_dom(pq_poly_t *r, const uint8_t *dom, size_t dom_len,
                                 const uint8_t coins[32], uint8_t nonce)
{
    ihash_ctx_t xof;
    uint8_t rnd[128];
    uint32_t i;

    ihash_xof_init(&xof);
    ihash_update(&xof, dom, dom_len);
    ihash_update(&xof, coins, 32u);
    ihash_update(&xof, &nonce, 1u);
    ihash_xof_squeeze(&xof, rnd, sizeof(rnd));

    for (i = 0u; i < 128u; ++i) {
        uint32_t n0 = (uint32_t)rnd[i] & 0x0Fu;
        uint32_t n1 = (uint32_t)rnd[i] >> 4;
        uint32_t a0 = (n0 & 1u) + ((n0 >> 1) & 1u);
        uint32_t b0 = ((n0 >> 2) & 1u) + ((n0 >> 3) & 1u);
        uint32_t a1 = (n1 & 1u) + ((n1 >> 1) & 1u);
        uint32_t b1 = ((n1 >> 2) & 1u) + ((n1 >> 3) & 1u);

        r->coeffs[2u * i]      = mod3329_u32(a0 + IKEY_PQ_Q - b0);
        r->coeffs[2u * i + 1u] = mod3329_u32(a1 + IKEY_PQ_Q - b1);
    }

    ikey_zeroize(&xof, sizeof(xof));
    ikey_zeroize(rnd, sizeof(rnd));
}

static void poly_from_msg(pq_poly_t *r, const uint8_t msg[32])
{
    uint32_t i;
    for (i = 0u; i < IKEY_PQ_N; ++i) {
        uint32_t bit  = ((uint32_t)msg[i >> 3] >> (i & 7u)) & 1u;
        uint32_t mask = 0u - bit;
        r->coeffs[i] = mask & 1665u;
    }
}

static void poly_to_msg(uint8_t msg[32], const pq_poly_t *p)
{
    uint32_t i;
    memset(msg, 0, 32u);
    for (i = 0u; i < IKEY_PQ_N; ++i) {
        uint32_t c = mod3329_u32(p->coeffs[i]);
        uint32_t bit = ((832u - c) >> 31) & ((c - 2497u) >> 31) & 1u;
        msg[i >> 3] |= (uint8_t)(bit << (i & 7u));
    }
}

/* --- Parameterized Module-LWE IND-CPA Core (k = 3 or k = 4) --- */

static void mlwe_keygen_k(uint32_t k,
                          const uint8_t *dom_a, size_t dom_a_len,
                          const uint8_t *dom_cbd, size_t dom_cbd_len,
                          const uint8_t rho_A[32],
                          const uint8_t sigma[32],
                          const uint8_t z_fo[32],
                          uint8_t *pk_out,
                          uint8_t *sk_out)
{
    pq_vec_max_t s_vec, e_vec, t_vec;
    pq_poly_t a_ij;
    uint32_t i, j;
    uint8_t nonce = 0u;
    size_t vec_bytes = (size_t)k * IKEY_PQ_POLY_BYTES;

    memcpy(pk_out, rho_A, 32u);

    for (i = 0u; i < k; ++i) poly_sample_cbd2_dom(&s_vec.v[i], dom_cbd, dom_cbd_len, sigma, nonce++);
    for (i = 0u; i < k; ++i) poly_sample_cbd2_dom(&e_vec.v[i], dom_cbd, dom_cbd_len, sigma, nonce++);

    for (i = 0u; i < k; ++i) {
        poly_zero(&t_vec.v[i]);
        for (j = 0u; j < k; ++j) {
            gen_matrix_entry_dom(&a_ij, dom_a, dom_a_len, rho_A, (uint8_t)i, (uint8_t)j);
            poly_mul_acc(&t_vec.v[i], &a_ij, &s_vec.v[j]);
        }
        poly_add(&t_vec.v[i], &t_vec.v[i], &e_vec.v[i]);
    }

    vec_to_bytes_k(pk_out + 32u, &t_vec, k);

    /* Pack sk: [vec_bytes s_vec][32+vec_bytes pk_mlwe][32B z_fo] */
    vec_to_bytes_k(sk_out, &s_vec, k);
    memcpy(sk_out + vec_bytes, pk_out, 32u + vec_bytes);
    memcpy(sk_out + vec_bytes + 32u + vec_bytes, z_fo, 32u);

    ikey_zeroize(&s_vec, sizeof(s_vec));
    ikey_zeroize(&e_vec, sizeof(e_vec));
    ikey_zeroize(&a_ij, sizeof(a_ij));
}

static int mlwe_indcpa_enc_k(uint32_t k,
                             const uint8_t *dom_a, size_t dom_a_len,
                             const uint8_t *dom_cbd, size_t dom_cbd_len,
                             uint8_t *ct_out,
                             const uint8_t *pk_mlwe,
                             const uint8_t msg[32],
                             const uint8_t coins[32])
{
    const uint8_t *rho_A = pk_mlwe;
    pq_vec_max_t t_vec, r_vec, e1_vec, u_vec;
    pq_poly_t e2, m_poly, v_poly, a_ji;
    uint32_t i, j;
    uint8_t nonce = 0u;
    size_t vec_bytes = (size_t)k * IKEY_PQ_POLY_BYTES;

    if (vec_from_bytes_checked_k(&t_vec, pk_mlwe + 32u, k) != 0) {
        return -1;
    }

    for (i = 0u; i < k; ++i) poly_sample_cbd2_dom(&r_vec.v[i],  dom_cbd, dom_cbd_len, coins, nonce++);
    for (i = 0u; i < k; ++i) poly_sample_cbd2_dom(&e1_vec.v[i], dom_cbd, dom_cbd_len, coins, nonce++);
    poly_sample_cbd2_dom(&e2, dom_cbd, dom_cbd_len, coins, nonce++);

    for (i = 0u; i < k; ++i) {
        poly_zero(&u_vec.v[i]);
        for (j = 0u; j < k; ++j) {
            gen_matrix_entry_dom(&a_ji, dom_a, dom_a_len, rho_A, (uint8_t)j, (uint8_t)i);
            poly_mul_acc(&u_vec.v[i], &a_ji, &r_vec.v[j]);
        }
        poly_add(&u_vec.v[i], &u_vec.v[i], &e1_vec.v[i]);
    }

    poly_zero(&v_poly);
    for (i = 0u; i < k; ++i) {
        poly_mul_acc(&v_poly, &t_vec.v[i], &r_vec.v[i]);
    }
    poly_add(&v_poly, &v_poly, &e2);
    poly_from_msg(&m_poly, msg);
    poly_add(&v_poly, &v_poly, &m_poly);

    vec_to_bytes_k(ct_out, &u_vec, k);
    poly_to_bytes(ct_out + vec_bytes, &v_poly);

    ikey_zeroize(&r_vec, sizeof(r_vec));
    ikey_zeroize(&e1_vec, sizeof(e1_vec));
    ikey_zeroize(&e2, sizeof(e2));
    ikey_zeroize(&m_poly, sizeof(m_poly));
    return 0;
}

static int mlwe_indcpa_dec_k(uint32_t k,
                             uint8_t msg_out[32],
                             const uint8_t *s_bytes,
                             const uint8_t *ct_in)
{
    pq_vec_max_t s_vec, u_vec;
    pq_poly_t v_poly, inner, w_poly;
    uint32_t i;
    size_t vec_bytes = (size_t)k * IKEY_PQ_POLY_BYTES;

    if (vec_from_bytes_checked_k(&s_vec, s_bytes, k) != 0 ||
        vec_from_bytes_checked_k(&u_vec, ct_in, k) != 0 ||
        poly_from_bytes_checked(&v_poly, ct_in + vec_bytes) != 0) {
        ikey_zeroize(&s_vec, sizeof(s_vec));
        return -1;
    }

    poly_zero(&inner);
    for (i = 0u; i < k; ++i) {
        poly_mul_acc(&inner, &s_vec.v[i], &u_vec.v[i]);
    }
    poly_sub(&w_poly, &v_poly, &inner);
    poly_to_msg(msg_out, &w_poly);

    ikey_zeroize(&s_vec, sizeof(s_vec));
    ikey_zeroize(&inner, sizeof(inner));
    ikey_zeroize(&w_poly, sizeof(w_poly));
    return 0;
}

static void fo_derive_kr_dom(const uint8_t *dom_g, size_t dom_g_len,
                             const uint8_t m[32],
                             const uint8_t *pk_mlwe, size_t pk_mlwe_len,
                             uint8_t k_pq_out[32],
                             uint8_t coins_out[32])
{
    uint8_t h_pk[IHASH256_BYTES];
    uint8_t kr[IHASH512_BYTES];
    ihash_ctx_t hctx;

    ihash256(pk_mlwe, pk_mlwe_len, h_pk);
    ihash512_init(&hctx);
    ihash_update(&hctx, dom_g, dom_g_len);
    ihash_update(&hctx, m, 32u);
    ihash_update(&hctx, h_pk, sizeof(h_pk));
    ihash512_final(&hctx, kr);

    memcpy(k_pq_out,  kr,       32u);
    memcpy(coins_out, kr + 32u, 32u);
    ikey_zeroize(kr, sizeof(kr));
}

/* MLWE-1024 FO Encap & Decap helpers */
static int mlwe1024_encap(const uint8_t pk_mlwe[IKEY_PQ_MLWE1024_PK_BYTES],
                          const uint8_t m_seed[32],
                          uint8_t ct_out[IKEY_PQ_MLWE1024_CT_BYTES],
                          uint8_t ss_out[32])
{
    uint8_t coins[32];
    int rc;
    fo_derive_kr_dom(PQ_V2_DOM_M1024_G, sizeof(PQ_V2_DOM_M1024_G) - 1u,
                     m_seed, pk_mlwe, IKEY_PQ_MLWE1024_PK_BYTES, ss_out, coins);
    rc = mlwe_indcpa_enc_k(IKEY_PQ_K1024,
                           PQ_V2_DOM_M1024_A, sizeof(PQ_V2_DOM_M1024_A) - 1u,
                           PQ_V2_DOM_M1024_CBD, sizeof(PQ_V2_DOM_M1024_CBD) - 1u,
                           ct_out, pk_mlwe, m_seed, coins);
    ikey_zeroize(coins, sizeof(coins));
    return rc;
}

static int mlwe1024_decap(const uint8_t sk_mlwe[IKEY_PQ_MLWE1024_SK_BYTES],
                          const uint8_t ct_in[IKEY_PQ_MLWE1024_CT_BYTES],
                          uint8_t ss_out[32])
{
    const uint8_t *s_bytes = sk_mlwe;
    const uint8_t *pk_mlwe = sk_mlwe + IKEY_PQ_VEC1024_BYTES;
    const uint8_t *z_fo    = sk_mlwe + IKEY_PQ_VEC1024_BYTES + IKEY_PQ_MLWE1024_PK_BYTES;
    uint8_t m_prime[32], k_prime[32], k_rej[32], coins_prime[32];
    uint8_t ct_reenc[IKEY_PQ_MLWE1024_CT_BYTES];
    uint32_t diff = 0u, fail_bit, mask, i;
    ihash_ctx_t hctx;

    if (mlwe_indcpa_dec_k(IKEY_PQ_K1024, m_prime, s_bytes, ct_in) != 0) {
        return -1;
    }
    fo_derive_kr_dom(PQ_V2_DOM_M1024_G, sizeof(PQ_V2_DOM_M1024_G) - 1u,
                     m_prime, pk_mlwe, IKEY_PQ_MLWE1024_PK_BYTES, k_prime, coins_prime);
    if (mlwe_indcpa_enc_k(IKEY_PQ_K1024,
                          PQ_V2_DOM_M1024_A, sizeof(PQ_V2_DOM_M1024_A) - 1u,
                          PQ_V2_DOM_M1024_CBD, sizeof(PQ_V2_DOM_M1024_CBD) - 1u,
                          ct_reenc, pk_mlwe, m_prime, coins_prime) != 0) {
        ikey_zeroize(m_prime, sizeof(m_prime));
        ikey_zeroize(k_prime, sizeof(k_prime));
        ikey_zeroize(coins_prime, sizeof(coins_prime));
        return -1;
    }

    for (i = 0u; i < IKEY_PQ_MLWE1024_CT_BYTES; ++i) {
        diff |= (uint32_t)(ct_reenc[i] ^ ct_in[i]);
    }
    fail_bit = (0u - diff) >> 31;
    mask     = 0u - fail_bit;

    ihash256_init(&hctx);
    ihash_update(&hctx, PQ_V2_DOM_M1024_REJ, sizeof(PQ_V2_DOM_M1024_REJ) - 1u);
    ihash_update(&hctx, z_fo, 32u);
    ihash_update(&hctx, ct_in, IKEY_PQ_MLWE1024_CT_BYTES);
    ihash256_final(&hctx, k_rej);

    for (i = 0u; i < 32u; ++i) {
        ss_out[i] = (uint8_t)((k_prime[i] & ~mask) | (k_rej[i] & mask));
    }

    ikey_zeroize(m_prime, sizeof(m_prime));
    ikey_zeroize(k_prime, sizeof(k_prime));
    ikey_zeroize(k_rej, sizeof(k_rej));
    ikey_zeroize(coins_prime, sizeof(coins_prime));
    ikey_zeroize(ct_reenc, sizeof(ct_reenc));
    return 0;
}

/* --- Warped-Tangent Ephemeral Helper --- */

static int tan_shared_bytes(const uint8_t my_priv[32],
                            const uint8_t peer_pub[32],
                            uint8_t s_pt_out[32],
                            uint8_t s_tan_out[32])
{
    uint8_t clamped[32];
    ikey_tan_point_t Peer, Shared;

    if (ikey_tan_point_decode(&Peer, peer_pub) != 0) {
        return -1;
    }
    memcpy(clamped, my_priv, 32u);
    clamped[0]  &= 248u;
    clamped[31] &= 127u;
    clamped[31] |= 64u;

    ikey_tan_scalarmult(&Shared, clamped, &Peer);
    ikey_zeroize(clamped, sizeof(clamped));

    if (ikey_tan_point_is_identity(&Shared)) {
        ikey_zeroize(&Shared, sizeof(Shared));
        return -1;
    }
    ikey_tan_point_encode(s_pt_out, &Shared);
    ikey_tan_extract_ratio(s_tan_out, &Shared);
    ikey_zeroize(&Shared, sizeof(Shared));
    return 0;
}

/* ========================================================================= */
/* Legacy `IKEY-PQTAN-768` Implementation (Bit-for-Bit Unchanged Behavior)   */
/* ========================================================================= */

static void pq_hybrid_combine(const uint8_t k_pq[32],
                              const uint8_t s_pt_tan[32],
                              const uint8_t s_ratio_tan[32],
                              const uint8_t ephem_pub_tan[32],
                              const uint8_t recip_pub[IKEY_PQ_PUBKEY_BYTES],
                              const uint8_t ct_pq[IKEY_PQ_CT_BYTES],
                              uint8_t wrap_key_out[64])
{
    uint8_t h_ct[IHASH256_BYTES];
    uint8_t h_pk[IHASH256_BYTES];
    ihash_ctx_t hctx;

    ihash256(ct_pq, IKEY_PQ_CT_BYTES, h_ct);
    ihash256(recip_pub, IKEY_PQ_PUBKEY_BYTES, h_pk);

    ihash512_init(&hctx);
    ihash_update(&hctx, PQ_DOM_COMBINER, sizeof(PQ_DOM_COMBINER) - 1u);
    ihash_update(&hctx, k_pq, 32u);
    ihash_update(&hctx, s_pt_tan, 32u);
    ihash_update(&hctx, s_ratio_tan, 32u);
    ihash_update(&hctx, ephem_pub_tan, 32u);
    ihash_update(&hctx, recip_pub, 32u);
    ihash_update(&hctx, h_ct, sizeof(h_ct));
    ihash_update(&hctx, h_pk, sizeof(h_pk));
    ihash512_final(&hctx, wrap_key_out);
}

void ikey_pq_keygen_from_seed(const uint8_t *seed, size_t seed_len,
                              uint8_t priv_out[IKEY_PQ_PRIVKEY_BYTES],
                              uint8_t pub_out[IKEY_PQ_PUBKEY_BYTES])
{
    ihash_ctx_t xof;
    uint8_t expanded[128];

    ihash_xof_init(&xof);
    ihash_update(&xof, PQ_DOM_KEYGEN, sizeof(PQ_DOM_KEYGEN) - 1u);
    ihash_update(&xof, seed, seed_len);
    ihash_xof_squeeze(&xof, expanded, sizeof(expanded));
    ikey_zeroize(&xof, sizeof(xof));

    ikey_tan_keygen_from_seed(expanded, 32u, priv_out, pub_out);
    mlwe_keygen_k(IKEY_PQ_K,
                  PQ_DOM_MAT_A, sizeof(PQ_DOM_MAT_A) - 1u,
                  PQ_DOM_CBD, sizeof(PQ_DOM_CBD) - 1u,
                  expanded + 32u, expanded + 64u, expanded + 96u,
                  pub_out + 32u, priv_out + 32u);

    ikey_zeroize(expanded, sizeof(expanded));
}

int ikey_pq_seal_key(const uint8_t recipient_pub[IKEY_PQ_PUBKEY_BYTES],
                     const uint8_t *ephem_seed, size_t ephem_seed_len,
                     const uint8_t *key_data, size_t key_data_len,
                     uint8_t *sealed_out)
{
    ihash_ctx_t xof;
    uint8_t rng[64];
    uint8_t ephem_priv_tan[32], ephem_pub_tan[32];
    uint8_t s_pt_tan[32], s_ratio_tan[32];
    uint8_t k_pq[32], coins[32];
    uint8_t wrap_key[64];
    uint8_t *ct_pq_out = sealed_out + 32u;
    uint8_t *siv_out   = sealed_out + 32u + IKEY_PQ_CT_BYTES;
    uint8_t *body_out  = sealed_out + IKEY_PQ_SEAL_OVERHEAD;

    ihash_xof_init(&xof);
    ihash_update(&xof, PQ_DOM_SEAL_RNG, sizeof(PQ_DOM_SEAL_RNG) - 1u);
    ihash_update(&xof, ephem_seed, ephem_seed_len);
    ihash_xof_squeeze(&xof, rng, sizeof(rng));
    ikey_zeroize(&xof, sizeof(xof));

    ikey_tan_keygen_from_seed(rng, 32u, ephem_priv_tan, ephem_pub_tan);
    if (tan_shared_bytes(ephem_priv_tan, recipient_pub, s_pt_tan, s_ratio_tan) != 0) {
        ikey_zeroize(rng, sizeof(rng));
        ikey_zeroize(ephem_priv_tan, sizeof(ephem_priv_tan));
        return -1;
    }

    fo_derive_kr_dom(PQ_DOM_FO_G, sizeof(PQ_DOM_FO_G) - 1u,
                     rng + 32u, recipient_pub + 32u, 32u + IKEY_PQ_VEC_BYTES,
                     k_pq, coins);
    if (mlwe_indcpa_enc_k(IKEY_PQ_K,
                          PQ_DOM_MAT_A, sizeof(PQ_DOM_MAT_A) - 1u,
                          PQ_DOM_CBD, sizeof(PQ_DOM_CBD) - 1u,
                          ct_pq_out, recipient_pub + 32u, rng + 32u, coins) != 0) {
        ikey_zeroize(rng, sizeof(rng));
        ikey_zeroize(ephem_priv_tan, sizeof(ephem_priv_tan));
        ikey_zeroize(s_pt_tan, sizeof(s_pt_tan));
        ikey_zeroize(s_ratio_tan, sizeof(s_ratio_tan));
        ikey_zeroize(k_pq, sizeof(k_pq));
        ikey_zeroize(coins, sizeof(coins));
        return -1;
    }

    memcpy(sealed_out, ephem_pub_tan, 32u);
    pq_hybrid_combine(k_pq, s_pt_tan, s_ratio_tan, ephem_pub_tan,
                      recipient_pub, ct_pq_out, wrap_key);

    ikey_encrypt_siv(wrap_key, sizeof(wrap_key),
                     ephem_pub_tan, 32u,
                     key_data, key_data_len,
                     siv_out, body_out);

    ikey_zeroize(rng, sizeof(rng));
    ikey_zeroize(ephem_priv_tan, sizeof(ephem_priv_tan));
    ikey_zeroize(s_pt_tan, sizeof(s_pt_tan));
    ikey_zeroize(s_ratio_tan, sizeof(s_ratio_tan));
    ikey_zeroize(k_pq, sizeof(k_pq));
    ikey_zeroize(coins, sizeof(coins));
    ikey_zeroize(wrap_key, sizeof(wrap_key));
    return 0;
}

int ikey_pq_open_key(const uint8_t recipient_priv[IKEY_PQ_PRIVKEY_BYTES],
                     const uint8_t recipient_pub[IKEY_PQ_PUBKEY_BYTES],
                     const uint8_t *sealed_in, size_t sealed_len,
                     uint8_t *key_data_out)
{
    const uint8_t *ephem_pub_tan;
    const uint8_t *ct_pq_in;
    const uint8_t *siv_tag;
    const uint8_t *body_in;
    const uint8_t *s_bytes = recipient_priv + 32u;
    const uint8_t *pk_mlwe = recipient_priv + 32u + IKEY_PQ_VEC_BYTES;
    const uint8_t *z_fo    = recipient_priv + IKEY_PQ_PRIVKEY_BYTES - 32u;
    size_t key_data_len;

    uint8_t s_pt_tan[32], s_ratio_tan[32];
    uint8_t m_prime[32], k_pq[32], k_rej[32], coins_prime[32];
    uint8_t ct_reenc[IKEY_PQ_CT_BYTES];
    uint8_t wrap_key[64];
    ihash_ctx_t hctx;
    uint32_t diff = 0u, fail_bit, mask, i;
    int rc;

    if (sealed_len < IKEY_PQ_SEAL_OVERHEAD) return -1;

    ephem_pub_tan = sealed_in;
    ct_pq_in      = sealed_in + 32u;
    siv_tag       = sealed_in + 32u + IKEY_PQ_CT_BYTES;
    body_in       = sealed_in + IKEY_PQ_SEAL_OVERHEAD;
    key_data_len  = sealed_len - IKEY_PQ_SEAL_OVERHEAD;

    if (tan_shared_bytes(recipient_priv, ephem_pub_tan, s_pt_tan, s_ratio_tan) != 0) {
        return -1;
    }
    if (mlwe_indcpa_dec_k(IKEY_PQ_K, m_prime, s_bytes, ct_pq_in) != 0) {
        ikey_zeroize(s_pt_tan, sizeof(s_pt_tan));
        ikey_zeroize(s_ratio_tan, sizeof(s_ratio_tan));
        return -1;
    }

    fo_derive_kr_dom(PQ_DOM_FO_G, sizeof(PQ_DOM_FO_G) - 1u,
                     m_prime, pk_mlwe, 32u + IKEY_PQ_VEC_BYTES, k_pq, coins_prime);
    if (mlwe_indcpa_enc_k(IKEY_PQ_K,
                          PQ_DOM_MAT_A, sizeof(PQ_DOM_MAT_A) - 1u,
                          PQ_DOM_CBD, sizeof(PQ_DOM_CBD) - 1u,
                          ct_reenc, pk_mlwe, m_prime, coins_prime) != 0) {
        ikey_zeroize(s_pt_tan, sizeof(s_pt_tan));
        ikey_zeroize(s_ratio_tan, sizeof(s_ratio_tan));
        ikey_zeroize(m_prime, sizeof(m_prime));
        return -1;
    }

    for (i = 0u; i < IKEY_PQ_CT_BYTES; ++i) {
        diff |= (uint32_t)(ct_reenc[i] ^ ct_pq_in[i]);
    }
    fail_bit = (0u - diff) >> 31;
    mask     = 0u - fail_bit;

    ihash256_init(&hctx);
    ihash_update(&hctx, PQ_DOM_FO_REJ, sizeof(PQ_DOM_FO_REJ) - 1u);
    ihash_update(&hctx, z_fo, 32u);
    ihash_update(&hctx, ct_pq_in, IKEY_PQ_CT_BYTES);
    ihash256_final(&hctx, k_rej);

    for (i = 0u; i < 32u; ++i) {
        k_pq[i] = (uint8_t)((k_pq[i] & ~mask) | (k_rej[i] & mask));
    }

    pq_hybrid_combine(k_pq, s_pt_tan, s_ratio_tan, ephem_pub_tan,
                      recipient_pub, ct_pq_in, wrap_key);

    rc = ikey_decrypt_siv(wrap_key, sizeof(wrap_key),
                          ephem_pub_tan, 32u,
                          siv_tag, body_in, key_data_len,
                          key_data_out);

    ikey_zeroize(s_pt_tan, sizeof(s_pt_tan));
    ikey_zeroize(s_ratio_tan, sizeof(s_ratio_tan));
    ikey_zeroize(m_prime, sizeof(m_prime));
    ikey_zeroize(k_pq, sizeof(k_pq));
    ikey_zeroize(k_rej, sizeof(k_rej));
    ikey_zeroize(coins_prime, sizeof(coins_prime));
    ikey_zeroize(wrap_key, sizeof(wrap_key));
    return rc;
}

/* ========================================================================= */
/* Crypto-Agile V2 Implementation (`MLWE-1024`, `ULWE-1344`, `CODE-HQC256`,  */
/* and `QUAD-MAX`)                                                           */
/* ========================================================================= */

static int profile_has_mlwe1024(ikey_pq_profile_t p)
{
    return (p == IKEY_PQ_PROFILE_MLWE1024 || p == IKEY_PQ_PROFILE_QUAD_MAX) ? 1 : 0;
}

static int profile_has_ulwe(ikey_pq_profile_t p)
{
    return (p == IKEY_PQ_PROFILE_ULWE1344 || p == IKEY_PQ_PROFILE_QUAD_MAX) ? 1 : 0;
}

static int profile_has_code(ikey_pq_profile_t p)
{
    return (p == IKEY_PQ_PROFILE_CODE256 || p == IKEY_PQ_PROFILE_QUAD_MAX) ? 1 : 0;
}

const char *ikey_pq_profile_name(ikey_pq_profile_t profile)
{
    switch (profile) {
    case IKEY_PQ_PROFILE_MLWE768:  return "IKEY-PQTAN-768 (Tangent + MLWE-768 Cat-3)";
    case IKEY_PQ_PROFILE_MLWE1024: return "IKEY-PQTAN-1024 (Tangent + MLWE-1024 Cat-5)";
    case IKEY_PQ_PROFILE_ULWE1344: return "IKEY-ULWE-1344 (Tangent + Unstructured-LWE-1344 Cat-5)";
    case IKEY_PQ_PROFILE_CODE256:  return "IKEY-CODE-HQC256 (Tangent + Unit-Circle Code-HQC-256 Cat-5)";
    case IKEY_PQ_PROFILE_QUAD_MAX: return "IKEY-PQ-MAX (Quad-Hybrid: Tangent + MLWE-1024 + ULWE-1344 + Code-HQC-256)";
    default:                       return "UNKNOWN";
    }
}

size_t ikey_pq_pubkey_size(ikey_pq_profile_t profile)
{
    size_t sz;
    if (profile == IKEY_PQ_PROFILE_MLWE768) return IKEY_PQ_PUBKEY_BYTES;
    if (profile < IKEY_PQ_PROFILE_MLWE1024 || profile > IKEY_PQ_PROFILE_QUAD_MAX) return 0u;
    sz = IKEY_PQ_HDR_BYTES + IKEY_TAN_PUBKEY_BYTES;
    if (profile_has_mlwe1024(profile)) sz += IKEY_PQ_MLWE1024_PK_BYTES;
    if (profile_has_ulwe(profile))     sz += IKEY_LWE_PUBKEY_BYTES;
    if (profile_has_code(profile))     sz += IKEY_CODE_PUBKEY_BYTES;
    return sz;
}

size_t ikey_pq_privkey_size(ikey_pq_profile_t profile)
{
    size_t sz;
    if (profile == IKEY_PQ_PROFILE_MLWE768) return IKEY_PQ_PRIVKEY_BYTES;
    if (profile < IKEY_PQ_PROFILE_MLWE1024 || profile > IKEY_PQ_PROFILE_QUAD_MAX) return 0u;
    sz = IKEY_PQ_HDR_BYTES + IKEY_TAN_PRIVKEY_BYTES;
    if (profile_has_mlwe1024(profile)) sz += IKEY_PQ_MLWE1024_SK_BYTES;
    if (profile_has_ulwe(profile))     sz += IKEY_LWE_PRIVKEY_BYTES;
    if (profile_has_code(profile))     sz += IKEY_CODE_PRIVKEY_BYTES;
    return sz;
}

size_t ikey_pq_seal_overhead(ikey_pq_profile_t profile)
{
    size_t sz;
    if (profile == IKEY_PQ_PROFILE_MLWE768) return IKEY_PQ_SEAL_OVERHEAD;
    if (profile < IKEY_PQ_PROFILE_MLWE1024 || profile > IKEY_PQ_PROFILE_QUAD_MAX) return 0u;
    sz = IKEY_PQ_HDR_BYTES + IKEY_TAN_PUBKEY_BYTES;
    if (profile_has_mlwe1024(profile)) sz += IKEY_PQ_MLWE1024_CT_BYTES;
    if (profile_has_ulwe(profile))     sz += IKEY_LWE_CT_BYTES;
    if (profile_has_code(profile))     sz += IKEY_CODE_CT_BYTES;
    sz += IKEY_SIV_TAG_BYTES;
    return sz;
}

static void write_v2_hdr(uint8_t hdr[IKEY_PQ_HDR_BYTES],
                         ikey_pq_profile_t profile, uint8_t kind)
{
    memcpy(hdr, PQ_HDR_MAGIC, 4u);
    hdr[4] = (uint8_t)IKEY_PQ_HDR_VERSION;
    hdr[5] = (uint8_t)profile;
    hdr[6] = kind;
    hdr[7] = 0u;
}

static int parse_v2_hdr(const uint8_t *buf, size_t len,
                        ikey_pq_profile_t *prof_out, uint8_t *kind_out)
{
    uint8_t p;
    if (!buf || len < IKEY_PQ_HDR_BYTES) return -1;
    if (memcmp(buf, PQ_HDR_MAGIC, 4u) != 0) return -1;
    if (buf[4] != (uint8_t)IKEY_PQ_HDR_VERSION || buf[7] != 0u) return -1;
    p = buf[5];
    if (p < (uint8_t)IKEY_PQ_PROFILE_MLWE1024 || p > (uint8_t)IKEY_PQ_PROFILE_QUAD_MAX) {
        return -1;
    }
    if (prof_out) *prof_out = (ikey_pq_profile_t)p;
    if (kind_out) *kind_out = buf[6];
    return 0;
}

ikey_pq_profile_t ikey_pq_detect_profile(const uint8_t *buf, size_t len)
{
    ikey_pq_profile_t p = IKEY_PQ_PROFILE_UNKNOWN;
    if (parse_v2_hdr(buf, len, &p, NULL) == 0) {
        return p;
    }
    if (len == IKEY_PQ_PUBKEY_BYTES || len == IKEY_PQ_PRIVKEY_BYTES) {
        return IKEY_PQ_PROFILE_MLWE768;
    }
    return IKEY_PQ_PROFILE_UNKNOWN;
}

/*
 * Agile Multi-PRF Combiner:
 *   Combines Warped-Tangent + all active PQ shared secrets + full public key
 *   and ciphertext transcript + profile header into a 64-byte IKEY-SIV wrap key.
 */
static void pq_v2_combine(ikey_pq_profile_t profile,
                          const uint8_t s_pt_tan[32],
                          const uint8_t s_ratio_tan[32],
                          const uint8_t *ss_mlwe,
                          const uint8_t *ss_ulwe,
                          const uint8_t *ss_code,
                          const uint8_t ephem_pub_tan[32],
                          const uint8_t *recip_pub, size_t recip_pub_len,
                          const uint8_t *ct_block,  size_t ct_block_len,
                          uint8_t wrap_key_out[64])
{
    uint8_t h_pk[IHASH256_BYTES];
    uint8_t h_ct[IHASH256_BYTES];
    uint8_t prof_byte = (uint8_t)profile;
    ihash_ctx_t hctx;

    ihash256(recip_pub, recip_pub_len, h_pk);
    ihash256(ct_block,  ct_block_len,  h_ct);

    ihash512_init(&hctx);
    ihash_update(&hctx, PQ_V2_DOM_COMB, sizeof(PQ_V2_DOM_COMB) - 1u);
    ihash_update(&hctx, &prof_byte, 1u);
    ihash_update(&hctx, s_pt_tan, 32u);
    ihash_update(&hctx, s_ratio_tan, 32u);
    if (ss_mlwe) ihash_update(&hctx, ss_mlwe, 32u);
    if (ss_ulwe) ihash_update(&hctx, ss_ulwe, 32u);
    if (ss_code) ihash_update(&hctx, ss_code, 32u);
    ihash_update(&hctx, ephem_pub_tan, 32u);
    ihash_update(&hctx, h_pk, sizeof(h_pk));
    ihash_update(&hctx, h_ct, sizeof(h_ct));
    ihash512_final(&hctx, wrap_key_out);
}

int ikey_pq_keygen_ex(ikey_pq_profile_t profile,
                      const uint8_t *seed, size_t seed_len,
                      uint8_t *priv_out, size_t priv_cap, size_t *priv_len_out,
                      uint8_t *pub_out,  size_t pub_cap,  size_t *pub_len_out)
{
    size_t req_priv = ikey_pq_privkey_size(profile);
    size_t req_pub  = ikey_pq_pubkey_size(profile);
    ihash_ctx_t xof;
    uint8_t prof_byte = (uint8_t)profile;
    uint8_t seeds[256]; /* [0..31] tan, [32..127] mlwe1024, [128..191] ulwe, [192..255] code */
    size_t pk_off, sk_off;

    if (req_priv == 0u || req_pub == 0u || priv_cap < req_priv || pub_cap < req_pub) {
        return -1;
    }

    if (profile == IKEY_PQ_PROFILE_MLWE768) {
        ikey_pq_keygen_from_seed(seed, seed_len, priv_out, pub_out);
        if (priv_len_out) *priv_len_out = req_priv;
        if (pub_len_out)  *pub_len_out  = req_pub;
        return 0;
    }

    ihash_xof_init(&xof);
    ihash_update(&xof, PQ_V2_DOM_KG, sizeof(PQ_V2_DOM_KG) - 1u);
    ihash_update(&xof, &prof_byte, 1u);
    ihash_update(&xof, seed, seed_len);
    ihash_xof_squeeze(&xof, seeds, sizeof(seeds));
    ikey_zeroize(&xof, sizeof(xof));

    write_v2_hdr(pub_out,  profile, IKEY_PQ_KIND_PUBKEY);
    write_v2_hdr(priv_out, profile, IKEY_PQ_KIND_PRIVKEY);
    pk_off = IKEY_PQ_HDR_BYTES;
    sk_off = IKEY_PQ_HDR_BYTES;

    /* 1. Classical Warped-Tangent component */
    ikey_tan_keygen_from_seed(seeds, 32u, priv_out + sk_off, pub_out + pk_off);
    pk_off += IKEY_TAN_PUBKEY_BYTES;
    sk_off += IKEY_TAN_PRIVKEY_BYTES;

    /* 2. Module-LWE-1024 (k = 4, Cat-5) */
    if (profile_has_mlwe1024(profile)) {
        mlwe_keygen_k(IKEY_PQ_K1024,
                      PQ_V2_DOM_M1024_A, sizeof(PQ_V2_DOM_M1024_A) - 1u,
                      PQ_V2_DOM_M1024_CBD, sizeof(PQ_V2_DOM_M1024_CBD) - 1u,
                      seeds + 32u, seeds + 64u, seeds + 96u,
                      pub_out + pk_off, priv_out + sk_off);
        pk_off += IKEY_PQ_MLWE1024_PK_BYTES;
        sk_off += IKEY_PQ_MLWE1024_SK_BYTES;
    }

    /* 3. Unstructured LWE-1344 (Cat-5, immune to structured-lattice attacks) */
    if (profile_has_ulwe(profile)) {
        if (ikey_lwe_keygen_from_seed(seeds + 128u, 64u,
                                      priv_out + sk_off, pub_out + pk_off) != 0) {
            ikey_zeroize(seeds, sizeof(seeds));
            ikey_zeroize(priv_out, req_priv);
            return -1;
        }
        pk_off += IKEY_LWE_PUBKEY_BYTES;
        sk_off += IKEY_LWE_PRIVKEY_BYTES;
    }

    /* 4. Unit-Circle Multi-Lap Code-HQC-256 (Cat-5, non-lattice diversity) */
    if (profile_has_code(profile)) {
        if (ikey_code_keygen_from_seed(seeds + 192u, 64u,
                                       priv_out + sk_off, pub_out + pk_off) != 0) {
            ikey_zeroize(seeds, sizeof(seeds));
            ikey_zeroize(priv_out, req_priv);
            return -1;
        }
        pk_off += IKEY_CODE_PUBKEY_BYTES;
        sk_off += IKEY_CODE_PRIVKEY_BYTES;
    }

    ikey_zeroize(seeds, sizeof(seeds));
    if (priv_len_out) *priv_len_out = sk_off;
    if (pub_len_out)  *pub_len_out  = pk_off;
    return 0;
}

int ikey_pq_seal_ex(const uint8_t *recipient_pub, size_t recipient_pub_len,
                    const uint8_t *ephem_seed, size_t ephem_seed_len,
                    const uint8_t *key_data, size_t key_data_len,
                    uint8_t *sealed_out, size_t sealed_cap, size_t *sealed_len_out)
{
    ikey_pq_profile_t profile;
    uint8_t kind = 0u;
    size_t req_pub, overhead, total_out;
    ihash_ctx_t xof;
    uint8_t prof_byte;
    uint8_t rng[160]; /* [0..31] tan, [32..63] m_mlwe, [64..95] mu_lwe, [96..127] m_code, [128..159] salt_code */
    uint8_t ephem_priv_tan[32], ephem_pub_tan[32];
    uint8_t s_pt_tan[32], s_ratio_tan[32];
    uint8_t ss_mlwe[32], ss_ulwe[32], ss_code[32];
    uint8_t wrap_key[64];
    size_t pk_off, ct_off, ct_start;
    int rc = -1;

    /* Legacy MLWE-768 auto-dispatch */
    if (recipient_pub_len == IKEY_PQ_PUBKEY_BYTES &&
        parse_v2_hdr(recipient_pub, recipient_pub_len, NULL, NULL) != 0) {
        total_out = key_data_len + IKEY_PQ_SEAL_OVERHEAD;
        if (sealed_cap < total_out) return -1;
        if (ikey_pq_seal_key(recipient_pub, ephem_seed, ephem_seed_len,
                             key_data, key_data_len, sealed_out) != 0) {
            return -1;
        }
        if (sealed_len_out) *sealed_len_out = total_out;
        return 0;
    }

    if (parse_v2_hdr(recipient_pub, recipient_pub_len, &profile, &kind) != 0 ||
        kind != IKEY_PQ_KIND_PUBKEY) {
        return -1;
    }

    req_pub   = ikey_pq_pubkey_size(profile);
    overhead  = ikey_pq_seal_overhead(profile);
    total_out = key_data_len + overhead;
    if (recipient_pub_len != req_pub || sealed_cap < total_out) {
        return -1;
    }

    prof_byte = (uint8_t)profile;
    ihash_xof_init(&xof);
    ihash_update(&xof, PQ_V2_DOM_SEAL, sizeof(PQ_V2_DOM_SEAL) - 1u);
    ihash_update(&xof, &prof_byte, 1u);
    ihash_update(&xof, ephem_seed, ephem_seed_len);
    ihash_xof_squeeze(&xof, rng, sizeof(rng));
    ikey_zeroize(&xof, sizeof(xof));

    write_v2_hdr(sealed_out, profile, IKEY_PQ_KIND_ENVELOPE);
    pk_off   = IKEY_PQ_HDR_BYTES;
    ct_off   = IKEY_PQ_HDR_BYTES;
    ct_start = IKEY_PQ_HDR_BYTES;

    /* 1. Ephemeral Warped-Tangent */
    ikey_tan_keygen_from_seed(rng, 32u, ephem_priv_tan, ephem_pub_tan);
    if (tan_shared_bytes(ephem_priv_tan, recipient_pub + pk_off, s_pt_tan, s_ratio_tan) != 0) {
        goto cleanup;
    }
    memcpy(sealed_out + ct_off, ephem_pub_tan, IKEY_TAN_PUBKEY_BYTES);
    pk_off += IKEY_TAN_PUBKEY_BYTES;
    ct_off += IKEY_TAN_PUBKEY_BYTES;

    /* 2. Module-LWE-1024 */
    if (profile_has_mlwe1024(profile)) {
        if (mlwe1024_encap(recipient_pub + pk_off, rng + 32u,
                           sealed_out + ct_off, ss_mlwe) != 0) {
            goto cleanup;
        }
        pk_off += IKEY_PQ_MLWE1024_PK_BYTES;
        ct_off += IKEY_PQ_MLWE1024_CT_BYTES;
    }

    /* 3. Unstructured LWE-1344 */
    if (profile_has_ulwe(profile)) {
        if (ikey_lwe_encap(recipient_pub + pk_off, rng + 64u,
                           sealed_out + ct_off, ss_ulwe) != 0) {
            goto cleanup;
        }
        pk_off += IKEY_LWE_PUBKEY_BYTES;
        ct_off += IKEY_LWE_CT_BYTES;
    }

    /* 4. Unit-Circle Multi-Lap Code-HQC-256 */
    if (profile_has_code(profile)) {
        if (ikey_code_encap(recipient_pub + pk_off, rng + 96u, rng + 128u,
                            sealed_out + ct_off, ss_code) != 0) {
            goto cleanup;
        }
        pk_off += IKEY_CODE_PUBKEY_BYTES;
        ct_off += IKEY_CODE_CT_BYTES;
    }

    pq_v2_combine(profile, s_pt_tan, s_ratio_tan,
                  profile_has_mlwe1024(profile) ? ss_mlwe : NULL,
                  profile_has_ulwe(profile)     ? ss_ulwe : NULL,
                  profile_has_code(profile)     ? ss_code : NULL,
                  ephem_pub_tan,
                  recipient_pub, recipient_pub_len,
                  sealed_out + ct_start, ct_off - ct_start,
                  wrap_key);

    ikey_encrypt_siv(wrap_key, sizeof(wrap_key),
                     ephem_pub_tan, 32u,
                     key_data, key_data_len,
                     sealed_out + ct_off,
                     sealed_out + ct_off + IKEY_SIV_TAG_BYTES);

    if (sealed_len_out) *sealed_len_out = total_out;
    rc = 0;

cleanup:
    ikey_zeroize(rng, sizeof(rng));
    ikey_zeroize(ephem_priv_tan, sizeof(ephem_priv_tan));
    ikey_zeroize(s_pt_tan, sizeof(s_pt_tan));
    ikey_zeroize(s_ratio_tan, sizeof(s_ratio_tan));
    ikey_zeroize(ss_mlwe, sizeof(ss_mlwe));
    ikey_zeroize(ss_ulwe, sizeof(ss_ulwe));
    ikey_zeroize(ss_code, sizeof(ss_code));
    ikey_zeroize(wrap_key, sizeof(wrap_key));
    return rc;
}

int ikey_pq_open_ex(const uint8_t *recipient_priv, size_t recipient_priv_len,
                    const uint8_t *recipient_pub,  size_t recipient_pub_len,
                    const uint8_t *sealed_in,      size_t sealed_len,
                    uint8_t *key_data_out, size_t key_data_cap, size_t *key_data_len_out)
{
    ikey_pq_profile_t p_sk, p_pk, p_env;
    uint8_t k_sk = 0u, k_pk = 0u, k_env = 0u;
    size_t overhead, key_len;
    const uint8_t *ephem_pub_tan;
    uint8_t s_pt_tan[32], s_ratio_tan[32];
    uint8_t ss_mlwe[32], ss_ulwe[32], ss_code[32];
    uint8_t wrap_key[64];
    size_t sk_off, ct_off, ct_start;
    int rc = -1;

    /* Legacy MLWE-768 auto-dispatch */
    if (recipient_priv_len == IKEY_PQ_PRIVKEY_BYTES &&
        recipient_pub_len  == IKEY_PQ_PUBKEY_BYTES &&
        parse_v2_hdr(recipient_pub, recipient_pub_len, NULL, NULL) != 0) {
        if (sealed_len < IKEY_PQ_SEAL_OVERHEAD) return -1;
        key_len = sealed_len - IKEY_PQ_SEAL_OVERHEAD;
        if (key_data_cap < key_len) return -1;
        if (ikey_pq_open_key(recipient_priv, recipient_pub,
                             sealed_in, sealed_len, key_data_out) != 0) {
            return -1;
        }
        if (key_data_len_out) *key_data_len_out = key_len;
        return 0;
    }

    if (parse_v2_hdr(recipient_priv, recipient_priv_len, &p_sk,  &k_sk)  != 0 ||
        parse_v2_hdr(recipient_pub,  recipient_pub_len,  &p_pk,  &k_pk)  != 0 ||
        parse_v2_hdr(sealed_in,      sealed_len,         &p_env, &k_env) != 0) {
        return -1;
    }
    if (k_sk != IKEY_PQ_KIND_PRIVKEY || k_pk != IKEY_PQ_KIND_PUBKEY ||
        k_env != IKEY_PQ_KIND_ENVELOPE || p_sk != p_pk || p_sk != p_env) {
        return -1;
    }

    if (recipient_priv_len != ikey_pq_privkey_size(p_sk) ||
        recipient_pub_len  != ikey_pq_pubkey_size(p_sk)) {
        return -1;
    }
    overhead = ikey_pq_seal_overhead(p_sk);
    if (sealed_len < overhead) return -1;
    key_len = sealed_len - overhead;
    if (key_data_cap < key_len) return -1;

    sk_off   = IKEY_PQ_HDR_BYTES;
    ct_off   = IKEY_PQ_HDR_BYTES;
    ct_start = IKEY_PQ_HDR_BYTES;

    /* 1. Ephemeral Warped-Tangent */
    ephem_pub_tan = sealed_in + ct_off;
    if (tan_shared_bytes(recipient_priv + sk_off, ephem_pub_tan,
                         s_pt_tan, s_ratio_tan) != 0) {
        goto cleanup;
    }
    sk_off += IKEY_TAN_PRIVKEY_BYTES;
    ct_off += IKEY_TAN_PUBKEY_BYTES;

    /* 2. Module-LWE-1024 */
    if (profile_has_mlwe1024(p_sk)) {
        if (mlwe1024_decap(recipient_priv + sk_off, sealed_in + ct_off, ss_mlwe) != 0) {
            goto cleanup;
        }
        sk_off += IKEY_PQ_MLWE1024_SK_BYTES;
        ct_off += IKEY_PQ_MLWE1024_CT_BYTES;
    }

    /* 3. Unstructured LWE-1344 */
    if (profile_has_ulwe(p_sk)) {
        if (ikey_lwe_decap(recipient_priv + sk_off, sealed_in + ct_off, ss_ulwe) != 0) {
            goto cleanup;
        }
        sk_off += IKEY_LWE_PRIVKEY_BYTES;
        ct_off += IKEY_LWE_CT_BYTES;
    }

    /* 4. Unit-Circle Multi-Lap Code-HQC-256 */
    if (profile_has_code(p_sk)) {
        if (ikey_code_decap(recipient_priv + sk_off, sealed_in + ct_off, ss_code) != 0) {
            goto cleanup;
        }
        sk_off += IKEY_CODE_PRIVKEY_BYTES;
        ct_off += IKEY_CODE_CT_BYTES;
    }

    pq_v2_combine(p_sk, s_pt_tan, s_ratio_tan,
                  profile_has_mlwe1024(p_sk) ? ss_mlwe : NULL,
                  profile_has_ulwe(p_sk)     ? ss_ulwe : NULL,
                  profile_has_code(p_sk)     ? ss_code : NULL,
                  ephem_pub_tan,
                  recipient_pub, recipient_pub_len,
                  sealed_in + ct_start, ct_off - ct_start,
                  wrap_key);

    rc = ikey_decrypt_siv(wrap_key, sizeof(wrap_key),
                          ephem_pub_tan, 32u,
                          sealed_in + ct_off,
                          sealed_in + ct_off + IKEY_SIV_TAG_BYTES,
                          key_len, key_data_out);
    if (rc == 0 && key_data_len_out) {
        *key_data_len_out = key_len;
    }

cleanup:
    ikey_zeroize(s_pt_tan, sizeof(s_pt_tan));
    ikey_zeroize(s_ratio_tan, sizeof(s_ratio_tan));
    ikey_zeroize(ss_mlwe, sizeof(ss_mlwe));
    ikey_zeroize(ss_ulwe, sizeof(ss_ulwe));
    ikey_zeroize(ss_code, sizeof(ss_code));
    ikey_zeroize(wrap_key, sizeof(wrap_key));
    return rc;
}
