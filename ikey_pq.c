/*
 * ikey_pq.c - Strict 32-Bit Integer Post-Quantum Hybrid Key Encapsulation
 *             (Warped-Tangent + Cyclotomic Unit-Circle Module-LWE-768)
 *
 * Zero floating-point types, zero FPU/SIMD registers, zero uint64_t, and
 * branchless constant-time arithmetic modulo q = 3329.
 *
 * SPDX-License-Identifier: MIT
 */

#include "ikey_pq.h"
#include "ihash.h"

#include <string.h>

static const uint8_t PQ_DOM_KEYGEN[]   = "IKEY-PQTAN768-KEYGEN-v1";
static const uint8_t PQ_DOM_MAT_A[]    = "IKEY-PQTAN768-MATRIX-A-v1";
static const uint8_t PQ_DOM_CBD[]      = "IKEY-PQTAN768-CBD2-NOISE-v1";
static const uint8_t PQ_DOM_SEAL_RNG[] = "IKEY-PQTAN768-SEAL-EXPAND-v1";
static const uint8_t PQ_DOM_FO_G[]     = "IKEY-PQTAN768-FO-DERAND-v1";
static const uint8_t PQ_DOM_FO_REJ[]   = "IKEY-PQTAN768-FO-IMPLICIT-REJ-v1";
static const uint8_t PQ_DOM_COMBINER[] = "IKEY-PQTAN768-XWING-COMBINER-v1";

typedef struct pq_poly {
    uint32_t coeffs[IKEY_PQ_N];
} pq_poly_t;

typedef struct pq_vec {
    pq_poly_t v[IKEY_PQ_K];
} pq_vec_t;

/*
 * Exact, branchless, division-free reduction of x in [0, 2,835,349,504]
 * modulo q = 3329 using pure 32-bit uint32_t operations:
 *   Since 2^16 == 2285 (mod 3329), three folds bring x < 160,000, after which
 *   floor(x / 3329) is approximated from below via 20158 = floor(2^26 / 3329).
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
    for (i = 0u; i < IKEY_PQ_N; ++i) {
        r->coeffs[i] = 0u;
    }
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

/*
 * Negacyclic unit-circle convolution c(X) = a(X)*b(X) mod (X^256 + 1, 3329):
 *   Since X^256 == -1, terms with i + j >= 256 subtract into index i + j - 256.
 *   Max uint32_t accumulator <= 256 * 3328^2 = 2,835,349,504 < 2^32 - 1.
 */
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

/* FIPS-203 style canonical decode: rejects any 12-bit lane >= 3329 */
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

static void vec_to_bytes(uint8_t out[IKEY_PQ_VEC_BYTES], const pq_vec_t *v)
{
    uint32_t i;
    for (i = 0u; i < IKEY_PQ_K; ++i) {
        poly_to_bytes(out + i * IKEY_PQ_POLY_BYTES, &v->v[i]);
    }
}

static int vec_from_bytes_checked(pq_vec_t *v, const uint8_t in[IKEY_PQ_VEC_BYTES])
{
    uint32_t i;
    int rc = 0;
    for (i = 0u; i < IKEY_PQ_K; ++i) {
        if (poly_from_bytes_checked(&v->v[i], in + i * IKEY_PQ_POLY_BYTES) != 0) {
            rc = -1;
        }
    }
    return rc;
}

/* --- Matrix Rejection Sampling & Centered Binomial Noise (CBD_2) --- */

static void gen_matrix_entry(pq_poly_t *a_ij, const uint8_t rho_A[32],
                             uint8_t row, uint8_t col)
{
    ihash_ctx_t xof;
    uint8_t idx[2];
    uint8_t buf[48];
    uint32_t count = 0u;

    idx[0] = col;
    idx[1] = row;
    ihash_xof_init(&xof);
    ihash_update(&xof, PQ_DOM_MAT_A, sizeof(PQ_DOM_MAT_A) - 1u);
    ihash_update(&xof, rho_A, 32u);
    ihash_update(&xof, idx, 2u);

    while (count < IKEY_PQ_N) {
        uint32_t k;
        ihash_xof_squeeze(&xof, buf, sizeof(buf));
        for (k = 0u; k + 3u <= sizeof(buf) && count < IKEY_PQ_N; k += 3u) {
            uint32_t d1 = (uint32_t)buf[k] | (((uint32_t)buf[k + 1u] & 0x0Fu) << 8);
            uint32_t d2 = ((uint32_t)buf[k + 1u] >> 4) | ((uint32_t)buf[k + 2u] << 4);
            if (d1 < IKEY_PQ_Q) {
                a_ij->coeffs[count++] = d1;
            }
            if (d2 < IKEY_PQ_Q && count < IKEY_PQ_N) {
                a_ij->coeffs[count++] = d2;
            }
        }
    }
    ikey_zeroize(&xof, sizeof(xof));
    ikey_zeroize(buf, sizeof(buf));
}

static void poly_sample_cbd2(pq_poly_t *r, const uint8_t coins[32], uint8_t nonce)
{
    ihash_ctx_t xof;
    uint8_t rnd[128];
    uint32_t i;

    ihash_xof_init(&xof);
    ihash_update(&xof, PQ_DOM_CBD, sizeof(PQ_DOM_CBD) - 1u);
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

/* --- 256-Bit Message <-> Polynomial Encoding (Threshold 1665 = ceil(q/2)) --- */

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
        /* Branchless test: 1 iff 833 <= c <= 2496 (closer to 1665 than 0/3329) */
        uint32_t bit = ((832u - c) >> 31) & ((c - 2497u) >> 31) & 1u;
        msg[i >> 3] |= (uint8_t)(bit << (i & 7u));
    }
}

/* --- IND-CPA Inner Module-LWE Encryption & Decryption --- */

static int mlwe_indcpa_enc(uint8_t ct_out[IKEY_PQ_CT_BYTES],
                           const uint8_t pk_mlwe[32u + IKEY_PQ_VEC_BYTES],
                           const uint8_t msg[32],
                           const uint8_t coins[32])
{
    const uint8_t *rho_A = pk_mlwe;
    pq_vec_t t_vec, r_vec, e1_vec, u_vec;
    pq_poly_t e2, m_poly, v_poly, a_ji;
    uint32_t i, j;
    uint8_t nonce = 0u;

    if (vec_from_bytes_checked(&t_vec, pk_mlwe + 32u) != 0) {
        return -1;
    }

    for (i = 0u; i < IKEY_PQ_K; ++i) {
        poly_sample_cbd2(&r_vec.v[i], coins, nonce++);
    }
    for (i = 0u; i < IKEY_PQ_K; ++i) {
        poly_sample_cbd2(&e1_vec.v[i], coins, nonce++);
    }
    poly_sample_cbd2(&e2, coins, nonce++);

    /* u = A^T * r + e1 (mod q) */
    for (i = 0u; i < IKEY_PQ_K; ++i) {
        poly_zero(&u_vec.v[i]);
        for (j = 0u; j < IKEY_PQ_K; ++j) {
            gen_matrix_entry(&a_ji, rho_A, (uint8_t)j, (uint8_t)i);
            poly_mul_acc(&u_vec.v[i], &a_ji, &r_vec.v[j]);
        }
        poly_add(&u_vec.v[i], &u_vec.v[i], &e1_vec.v[i]);
    }

    /* v = t^T * r + e2 + 1665 * m (mod q) */
    poly_zero(&v_poly);
    for (i = 0u; i < IKEY_PQ_K; ++i) {
        poly_mul_acc(&v_poly, &t_vec.v[i], &r_vec.v[i]);
    }
    poly_add(&v_poly, &v_poly, &e2);
    poly_from_msg(&m_poly, msg);
    poly_add(&v_poly, &v_poly, &m_poly);

    vec_to_bytes(ct_out, &u_vec);
    poly_to_bytes(ct_out + IKEY_PQ_VEC_BYTES, &v_poly);

    ikey_zeroize(&r_vec, sizeof(r_vec));
    ikey_zeroize(&e1_vec, sizeof(e1_vec));
    ikey_zeroize(&e2, sizeof(e2));
    ikey_zeroize(&m_poly, sizeof(m_poly));
    return 0;
}

static int mlwe_indcpa_dec(uint8_t msg_out[32],
                           const uint8_t s_bytes[IKEY_PQ_VEC_BYTES],
                           const uint8_t ct_in[IKEY_PQ_CT_BYTES])
{
    pq_vec_t s_vec, u_vec;
    pq_poly_t v_poly, inner, w_poly;
    uint32_t i;

    if (vec_from_bytes_checked(&s_vec, s_bytes) != 0 ||
        vec_from_bytes_checked(&u_vec, ct_in) != 0 ||
        poly_from_bytes_checked(&v_poly, ct_in + IKEY_PQ_VEC_BYTES) != 0) {
        ikey_zeroize(&s_vec, sizeof(s_vec));
        return -1;
    }

    poly_zero(&inner);
    for (i = 0u; i < IKEY_PQ_K; ++i) {
        poly_mul_acc(&inner, &s_vec.v[i], &u_vec.v[i]);
    }
    poly_sub(&w_poly, &v_poly, &inner);
    poly_to_msg(msg_out, &w_poly);

    ikey_zeroize(&s_vec, sizeof(s_vec));
    ikey_zeroize(&inner, sizeof(inner));
    ikey_zeroize(&w_poly, sizeof(w_poly));
    return 0;
}

/* --- Warped-Tangent Ephemeral Helper & X-Wing Hybrid Combiner --- */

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

/* Fujisaki-Okamoto G(m || H(pk_mlwe)) -> (K_pq[32], r_coins[32]) */
static void fo_derive_kr(const uint8_t m[32],
                         const uint8_t pk_mlwe[32u + IKEY_PQ_VEC_BYTES],
                         uint8_t k_pq_out[32],
                         uint8_t coins_out[32])
{
    uint8_t h_pk[IHASH256_BYTES];
    uint8_t kr[IHASH512_BYTES];
    ihash_ctx_t hctx;

    ihash256(pk_mlwe, 32u + IKEY_PQ_VEC_BYTES, h_pk);
    ihash512_init(&hctx);
    ihash_update(&hctx, PQ_DOM_FO_G, sizeof(PQ_DOM_FO_G) - 1u);
    ihash_update(&hctx, m, 32u);
    ihash_update(&hctx, h_pk, sizeof(h_pk));
    ihash512_final(&hctx, kr);

    memcpy(k_pq_out,  kr,       32u);
    memcpy(coins_out, kr + 32u, 32u);
    ikey_zeroize(kr, sizeof(kr));
}

/* X-Wing-style Dual-PRF Combiner: combines K_pq + Warped-Tangent + Transcript */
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
    ihash_update(&hctx, recip_pub, 32u); /* recipient tangent pubkey */
    ihash_update(&hctx, h_ct, sizeof(h_ct));
    ihash_update(&hctx, h_pk, sizeof(h_pk));
    ihash512_final(&hctx, wrap_key_out);
}

/* --- Public Post-Quantum Hybrid KeyGen, Seal & Open API --- */

void ikey_pq_keygen_from_seed(const uint8_t *seed, size_t seed_len,
                              uint8_t priv_out[IKEY_PQ_PRIVKEY_BYTES],
                              uint8_t pub_out[IKEY_PQ_PUBKEY_BYTES])
{
    ihash_ctx_t xof;
    uint8_t expanded[128]; /* [0..31] tan_seed, [32..63] rho_A, [64..95] sigma, [96..127] z_fo */
    pq_vec_t s_vec, e_vec, t_vec;
    pq_poly_t a_ij;
    uint32_t i, j;
    uint8_t nonce = 0u;

    ihash_xof_init(&xof);
    ihash_update(&xof, PQ_DOM_KEYGEN, sizeof(PQ_DOM_KEYGEN) - 1u);
    ihash_update(&xof, seed, seed_len);
    ihash_xof_squeeze(&xof, expanded, sizeof(expanded));
    ikey_zeroize(&xof, sizeof(xof));

    /* 1. Classical 255-bit Warped-Tangent keypair */
    ikey_tan_keygen_from_seed(expanded, 32u, priv_out, pub_out);

    /* 2. Post-Quantum Unit-Circle Module-LWE keypair: t = A*s + e (mod 3329) */
    memcpy(pub_out + 32u, expanded + 32u, 32u); /* rho_A */

    for (i = 0u; i < IKEY_PQ_K; ++i) {
        poly_sample_cbd2(&s_vec.v[i], expanded + 64u, nonce++);
    }
    for (i = 0u; i < IKEY_PQ_K; ++i) {
        poly_sample_cbd2(&e_vec.v[i], expanded + 64u, nonce++);
    }

    for (i = 0u; i < IKEY_PQ_K; ++i) {
        poly_zero(&t_vec.v[i]);
        for (j = 0u; j < IKEY_PQ_K; ++j) {
            gen_matrix_entry(&a_ij, expanded + 32u, (uint8_t)i, (uint8_t)j);
            poly_mul_acc(&t_vec.v[i], &a_ij, &s_vec.v[j]);
        }
        poly_add(&t_vec.v[i], &t_vec.v[i], &e_vec.v[i]);
    }

    vec_to_bytes(pub_out + 64u, &t_vec);

    /* Pack Hybrid Private Key: [32B sk_tan][1152B s_vec][1184B pk_mlwe][32B z_fo] */
    vec_to_bytes(priv_out + 32u, &s_vec);
    memcpy(priv_out + 32u + IKEY_PQ_VEC_BYTES, pub_out + 32u, 32u + IKEY_PQ_VEC_BYTES);
    memcpy(priv_out + IKEY_PQ_PRIVKEY_BYTES - 32u, expanded + 96u, 32u);

    ikey_zeroize(expanded, sizeof(expanded));
    ikey_zeroize(&s_vec, sizeof(s_vec));
    ikey_zeroize(&e_vec, sizeof(e_vec));
}

int ikey_pq_seal_key(const uint8_t recipient_pub[IKEY_PQ_PUBKEY_BYTES],
                     const uint8_t *ephem_seed, size_t ephem_seed_len,
                     const uint8_t *key_data, size_t key_data_len,
                     uint8_t *sealed_out)
{
    ihash_ctx_t xof;
    uint8_t rng[64]; /* [0..31] tan_ephem_seed, [32..63] m_pq */
    uint8_t ephem_priv_tan[32];
    uint8_t ephem_pub_tan[32];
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

    /* 1. Ephemeral Warped-Tangent step */
    ikey_tan_keygen_from_seed(rng, 32u, ephem_priv_tan, ephem_pub_tan);
    if (tan_shared_bytes(ephem_priv_tan, recipient_pub, s_pt_tan, s_ratio_tan) != 0) {
        ikey_zeroize(rng, sizeof(rng));
        ikey_zeroize(ephem_priv_tan, sizeof(ephem_priv_tan));
        return -1;
    }

    /* 2. Fujisaki-Okamoto Module-LWE encapsulation */
    fo_derive_kr(rng + 32u, recipient_pub + 32u, k_pq, coins);
    if (mlwe_indcpa_enc(ct_pq_out, recipient_pub + 32u, rng + 32u, coins) != 0) {
        ikey_zeroize(rng, sizeof(rng));
        ikey_zeroize(ephem_priv_tan, sizeof(ephem_priv_tan));
        ikey_zeroize(s_pt_tan, sizeof(s_pt_tan));
        ikey_zeroize(s_ratio_tan, sizeof(s_ratio_tan));
        ikey_zeroize(k_pq, sizeof(k_pq));
        ikey_zeroize(coins, sizeof(coins));
        return -1;
    }

    memcpy(sealed_out, ephem_pub_tan, 32u);

    /* 3. Hybrid combiner + IKEY-SIV wrap of arbitrary-length (up to MB+) key */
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

    if (sealed_len < IKEY_PQ_SEAL_OVERHEAD) {
        return -1;
    }

    ephem_pub_tan = sealed_in;
    ct_pq_in      = sealed_in + 32u;
    siv_tag       = sealed_in + 32u + IKEY_PQ_CT_BYTES;
    body_in       = sealed_in + IKEY_PQ_SEAL_OVERHEAD;
    key_data_len  = sealed_len - IKEY_PQ_SEAL_OVERHEAD;

    if (tan_shared_bytes(recipient_priv, ephem_pub_tan, s_pt_tan, s_ratio_tan) != 0) {
        return -1;
    }

    if (mlwe_indcpa_dec(m_prime, s_bytes, ct_pq_in) != 0) {
        ikey_zeroize(s_pt_tan, sizeof(s_pt_tan));
        ikey_zeroize(s_ratio_tan, sizeof(s_ratio_tan));
        return -1;
    }

    /* Fujisaki-Okamoto constant-time re-encryption + implicit rejection */
    fo_derive_kr(m_prime, pk_mlwe, k_pq, coins_prime);
    if (mlwe_indcpa_enc(ct_reenc, pk_mlwe, m_prime, coins_prime) != 0) {
        ikey_zeroize(s_pt_tan, sizeof(s_pt_tan));
        ikey_zeroize(s_ratio_tan, sizeof(s_ratio_tan));
        ikey_zeroize(m_prime, sizeof(m_prime));
        return -1;
    }

    for (i = 0u; i < IKEY_PQ_CT_BYTES; ++i) {
        diff |= (uint32_t)(ct_reenc[i] ^ ct_pq_in[i]);
    }
    fail_bit = (0u - diff) >> 31; /* 1 if ct_reenc != ct_pq_in, else 0 */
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
