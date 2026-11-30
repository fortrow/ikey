/*
 * ikey_tan.c - Strict 32-Bit Integer Warped-Tangent Asymmetric Key Exchange
 *              and MB-Scale Key Transport for Infinikey (IKEY)
 *
 * Zero floating-point types, zero FPU/SIMD registers, zero uint64_t.
 * All 255-bit prime-field arithmetic mod (2^255 - 19) uses 32 x 8-bit limbs
 * stored in uint32_t (max column product sum < 2^27, fitting safely inside
 * a 32-bit integer ALU).
 *
 * SPDX-License-Identifier: MIT
 */

#include "ikey_tan.h"
#include <string.h>

/* Domain tags for IKEY integration */
static const uint8_t IKEY_TAN_KEYGEN_DOM[] = "IKEY-TAN25519-KEYGEN-v1";
static const uint8_t IKEY_TAN_KDF_DOM[]    = "IKEY-TAN25519-SHARED-TANGENT-v1";
static const uint8_t IKEY_TAN_SEAL_DOM[]   = "IKEY-TAN25519-KEY-SEAL-v1";

/* --- 32-Limb (8-bit radix in uint32_t) Field Arithmetic mod (2^255 - 19) --- */

static void fe_zero(ikey_fe255_t *h)
{
    uint32_t i;
    for (i = 0u; i < 32u; ++i) {
        h->v[i] = 0u;
    }
}

static void fe_one(ikey_fe255_t *h)
{
    fe_zero(h);
    h->v[0] = 1u;
}

static void fe_from_u32(ikey_fe255_t *h, uint32_t val)
{
    fe_zero(h);
    h->v[0] = val & 0xFFu;
    h->v[1] = (val >> 8) & 0xFFu;
    h->v[2] = (val >> 16) & 0xFFu;
    h->v[3] = (val >> 24) & 0xFFu;
}

static void fe_carry(ikey_fe255_t *h)
{
    uint32_t i, c;
    for (i = 0u; i < 31u; ++i) {
        c = h->v[i] >> 8;
        h->v[i] &= 0xFFu;
        h->v[i + 1u] += c;
    }
    /* Bit 7 of limb 31 is bit 255; 2^255 == 19 (mod 2^255 - 19) */
    c = h->v[31] >> 7;
    h->v[31] &= 0x7Fu;
    h->v[0] += c * 19u;

    for (i = 0u; i < 31u; ++i) {
        c = h->v[i] >> 8;
        h->v[i] &= 0xFFu;
        h->v[i + 1u] += c;
    }
    c = h->v[31] >> 7;
    h->v[31] &= 0x7Fu;
    h->v[0] += c * 19u;
    c = h->v[0] >> 8;
    h->v[0] &= 0xFFu;
    h->v[1] += c;
}

/* Constant-time full canonical reduction into [0, 2^255 - 20] */
static void fe_freeze(ikey_fe255_t *h)
{
    uint32_t t[32];
    uint32_t i, over, mask;

    fe_carry(h);
    fe_carry(h);

    /* Compute t = h + 19; h >= 2^255 - 19 iff t >= 2^255 (bit 7 of t[31] == 1) */
    t[0] = h->v[0] + 19u;
    for (i = 0u; i < 31u; ++i) {
        t[i + 1u] = h->v[i + 1u] + (t[i] >> 8);
        t[i] &= 0xFFu;
    }
    over = (t[31] >> 7) & 1u;
    t[31] &= 0x7Fu;

    mask = 0u - over;
    for (i = 0u; i < 32u; ++i) {
        h->v[i] = (h->v[i] & ~mask) | (t[i] & mask);
    }
}

static void fe_from_bytes(ikey_fe255_t *h, const uint8_t s[32])
{
    uint32_t i;
    for (i = 0u; i < 32u; ++i) {
        h->v[i] = (uint32_t)s[i];
    }
    h->v[31] &= 0x7Fu;
    fe_freeze(h);
}

static void fe_to_bytes(uint8_t s[32], const ikey_fe255_t *h)
{
    ikey_fe255_t t = *h;
    uint32_t i;
    fe_freeze(&t);
    for (i = 0u; i < 32u; ++i) {
        s[i] = (uint8_t)(t.v[i] & 0xFFu);
    }
}

static int fe_equal(const ikey_fe255_t *a, const ikey_fe255_t *b)
{
    uint8_t sa[32], sb[32];
    uint32_t diff = 0u;
    uint32_t i;
    fe_to_bytes(sa, a);
    fe_to_bytes(sb, b);
    for (i = 0u; i < 32u; ++i) {
        diff |= (uint32_t)(sa[i] ^ sb[i]);
    }
    return (diff == 0u) ? 1 : 0;
}

static int fe_is_zero(const ikey_fe255_t *a)
{
    ikey_fe255_t z;
    fe_zero(&z);
    return fe_equal(a, &z);
}

static void fe_add(ikey_fe255_t *out, const ikey_fe255_t *a, const ikey_fe255_t *b)
{
    uint32_t i;
    for (i = 0u; i < 32u; ++i) {
        out->v[i] = a->v[i] + b->v[i];
    }
    fe_carry(out);
}

static void fe_sub(ikey_fe255_t *out, const ikey_fe255_t *a, const ikey_fe255_t *b)
{
    /* Add 2*p = (474, 510, ..., 510, 254) to prevent unsigned underflow */
    ikey_fe255_t cb = *b;
    uint32_t i;
    fe_carry(&cb);

    out->v[0] = a->v[0] + 474u - cb.v[0];
    for (i = 1u; i < 31u; ++i) {
        out->v[i] = a->v[i] + 510u - cb.v[i];
    }
    out->v[31] = a->v[31] + 254u - cb.v[31];
    fe_carry(out);
}

static void fe_neg(ikey_fe255_t *out, const ikey_fe255_t *a)
{
    ikey_fe255_t z;
    fe_zero(&z);
    fe_sub(out, &z, a);
}

/*
 * Pure 32-bit integer schoolbook + Mersenne-fold multiplication mod (2^255 - 19):
 *   Since 2^256 == 2 * 2^255 == 38 (mod 2^255 - 19), every term a[i]*b[j] with
 *   i + j >= 32 wraps to index (i + j - 32) multiplied by 38.
 *   Max column sum <= 32 * 38 * 255 * 255 = 79,070,400 < 2^27 << 2^32.
 */
static void fe_mul(ikey_fe255_t *out, const ikey_fe255_t *a, const ikey_fe255_t *b)
{
    ikey_fe255_t ca = *a;
    ikey_fe255_t cb = *b;
    uint32_t acc[32];
    uint32_t i, j;

    fe_carry(&ca);
    fe_carry(&cb);

    for (i = 0u; i < 32u; ++i) {
        acc[i] = 0u;
    }

    for (i = 0u; i < 32u; ++i) {
        uint32_t ai = ca.v[i];
        for (j = 0u; j < 32u - i; ++j) {
            acc[i + j] += ai * cb.v[j];
        }
        for (j = 32u - i; j < 32u; ++j) {
            acc[i + j - 32u] += 38u * ai * cb.v[j];
        }
    }

    for (i = 0u; i < 32u; ++i) {
        out->v[i] = acc[i];
    }
    fe_carry(out);
}

static void fe_sq(ikey_fe255_t *out, const ikey_fe255_t *a)
{
    fe_mul(out, a, a);
}

static void fe_pow_bytes(ikey_fe255_t *out, const ikey_fe255_t *base, const uint8_t exp_le[32])
{
    ikey_fe255_t res;
    ikey_fe255_t b = *base;
    int bit;

    fe_one(&res);
    for (bit = 255; bit >= 0; --bit) {
        uint32_t byte_idx = (uint32_t)bit >> 3;
        uint32_t bit_idx  = (uint32_t)bit & 7u;
        uint32_t ebit     = (exp_le[byte_idx] >> bit_idx) & 1u;
        fe_sq(&res, &res);
        if (ebit) {
            fe_mul(&res, &res, &b);
        }
    }
    *out = res;
}

static void fe_inv(ikey_fe255_t *out, const ikey_fe255_t *z)
{
    /* p - 2 = 2^255 - 21 */
    static const uint8_t EXP_P_MINUS_2[32] = {
        0xEBu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
        0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
        0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
        0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x7Fu
    };
    fe_pow_bytes(out, z, EXP_P_MINUS_2);
}

/* Compute square root of w mod (2^255 - 19); returns 1 if square, 0 if non-square */
static int fe_sqrt(ikey_fe255_t *root_out, const ikey_fe255_t *w)
{
    /* (p + 3) / 8 = 2^252 - 2 */
    static const uint8_t EXP_P3_DIV8[32] = {
        0xFEu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
        0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
        0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
        0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x0Fu
    };
    /* (p - 1) / 4 = 2^253 - 5, used for sqrt(-1) = 2^((p-1)/4) */
    static const uint8_t EXP_PM1_DIV4[32] = {
        0xFBu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
        0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
        0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
        0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x1Fu
    };

    ikey_fe255_t r, check, neg_w;
    fe_pow_bytes(&r, w, EXP_P3_DIV8);
    fe_sq(&check, &r);

    if (fe_equal(&check, w)) {
        *root_out = r;
        return 1;
    }

    fe_neg(&neg_w, w);
    if (fe_equal(&check, &neg_w)) {
        ikey_fe255_t two, sqrt_m1;
        fe_from_u32(&two, 2u);
        fe_pow_bytes(&sqrt_m1, &two, EXP_PM1_DIV4);
        fe_mul(root_out, &r, &sqrt_m1);
        return 1;
    }

    fe_zero(root_out);
    return 0;
}

/* --- Curve Constants for Circular Warped Unit Circle x^2 + y^2 = 1 + d*x^2*y^2 --- */

static int g_curve_ready = 0;
static ikey_fe255_t g_d_circ;       /* d = +121665 / 121666 mod (2^255 - 19) */
static ikey_tan_point_t g_base_pt;  /* Canonical prime-order generator G     */

static void ensure_curve_constants(void)
{
    ikey_fe255_t num, den, inv_den;
    ikey_fe255_t four, five, inv5, gy, gy2, one, u, v, inv_v, x2, gx;
    uint8_t gx_bytes[32];

    if (g_curve_ready) {
        return;
    }

    /* d_circ = +121665 * 121666^-1 mod (2^255 - 19) */
    fe_from_u32(&num, 121665u);
    fe_from_u32(&den, 121666u);
    fe_inv(&inv_den, &den);
    fe_mul(&g_d_circ, &num, &inv_den);
    fe_freeze(&g_d_circ);

    /* Base point y = 4/5 mod (2^255 - 19), solving x^2*(1 - d*y^2) = 1 - y^2 */
    fe_from_u32(&four, 4u);
    fe_from_u32(&five, 5u);
    fe_inv(&inv5, &five);
    fe_mul(&gy, &four, &inv5);
    fe_freeze(&gy);

    fe_one(&one);
    fe_sq(&gy2, &gy);
    fe_sub(&u, &one, &gy2);               /* u = 1 - y^2      */
    fe_mul(&v, &g_d_circ, &gy2);
    fe_sub(&v, &one, &v);                 /* v = 1 - d * y^2  */
    fe_inv(&inv_v, &v);
    fe_mul(&x2, &u, &inv_v);
    (void)fe_sqrt(&gx, &x2);

    /* Canonicalize positive (even) x coordinate */
    fe_to_bytes(gx_bytes, &gx);
    if ((gx_bytes[0] & 1u) != 0u) {
        fe_neg(&gx, &gx);
    }
    fe_freeze(&gx);

    g_base_pt.X = gx;
    g_base_pt.Y = gy;
    fe_one(&g_base_pt.Z);
    fe_mul(&g_base_pt.T, &gx, &gy);
    fe_freeze(&g_base_pt.T);

    g_curve_ready = 1;
}

/* --- Projective Warped-Tangent Point Arithmetic --- */

static void pt_identity(ikey_tan_point_t *P)
{
    fe_zero(&P->X);
    fe_one(&P->Y);
    fe_one(&P->Z);
    fe_zero(&P->T);
}

static void pt_cswap(ikey_tan_point_t *a, ikey_tan_point_t *b, uint32_t swap)
{
    uint32_t mask = 0u - (swap & 1u);
    uint32_t i, t;
    for (i = 0u; i < 32u; ++i) {
        t = mask & (a->X.v[i] ^ b->X.v[i]); a->X.v[i] ^= t; b->X.v[i] ^= t;
        t = mask & (a->Y.v[i] ^ b->Y.v[i]); a->Y.v[i] ^= t; b->Y.v[i] ^= t;
        t = mask & (a->Z.v[i] ^ b->Z.v[i]); a->Z.v[i] ^= t; b->Z.v[i] ^= t;
        t = mask & (a->T.v[i] ^ b->T.v[i]); a->T.v[i] ^= t; b->T.v[i] ^= t;
    }
}

void ikey_tan_basepoint(ikey_tan_point_t *G)
{
    ensure_curve_constants();
    *G = g_base_pt;
}

/*
 * Complete Unified Circular-Edwards / Warped-Tangent Addition Law (a = +1):
 *   X3 / Y3 = ((X1*Y2 + Y1*X2) / (Y1*Y2 - X1*X2)) * ((Z1*Z2 - d*T1*T2) / (Z1*Z2 + d*T1*T2))
 * Valid for ALL points (including P1 == P2 doubling and identity (0:1:1:0))
 * with zero secret branches and zero divisions!
 */
void ikey_tan_point_add(ikey_tan_point_t *out,
                        const ikey_tan_point_t *p1,
                        const ikey_tan_point_t *p2)
{
    ikey_fe255_t A, B, C, D, E, F, G, H, s1, s2;
    ensure_curve_constants();

    fe_mul(&A, &p1->X, &p2->X);           /* A = X1 * X2 */
    fe_mul(&B, &p1->Y, &p2->Y);           /* B = Y1 * Y2 */
    fe_mul(&C, &p1->T, &p2->T);
    fe_mul(&C, &C, &g_d_circ);            /* C = d * T1 * T2 */
    fe_mul(&D, &p1->Z, &p2->Z);           /* D = Z1 * Z2 */

    fe_add(&s1, &p1->X, &p1->Y);
    fe_add(&s2, &p2->X, &p2->Y);
    fe_mul(&E, &s1, &s2);
    fe_sub(&E, &E, &A);
    fe_sub(&E, &E, &B);                   /* E = X1*Y2 + Y1*X2 (tangent numerator) */

    fe_add(&F, &D, &C);                   /* F = Z1*Z2 + d*T1*T2 */
    fe_sub(&G, &D, &C);                   /* G = Z1*Z2 - d*T1*T2 */
    fe_sub(&H, &B, &A);                   /* H = Y1*Y2 - X1*X2 (tangent denominator) */

    fe_mul(&out->X, &E, &G);
    fe_mul(&out->Y, &H, &F);
    fe_mul(&out->Z, &F, &G);
    fe_mul(&out->T, &E, &H);
}

/* Constant-time 256-bit Montgomery ladder scalar multiplication */
void ikey_tan_scalarmult(ikey_tan_point_t *out,
                         const uint8_t scalar[IKEY_TAN_SCALAR_BYTES],
                         const ikey_tan_point_t *P)
{
    ikey_tan_point_t R0, R1;
    uint32_t prev_bit = 0u;
    int bit;

    pt_identity(&R0);
    R1 = *P;

    for (bit = 255; bit >= 0; --bit) {
        uint32_t b = (scalar[(uint32_t)bit >> 3] >> ((uint32_t)bit & 7u)) & 1u;
        uint32_t swap = prev_bit ^ b;
        pt_cswap(&R0, &R1, swap);
        ikey_tan_point_add(&R1, &R0, &R1);
        ikey_tan_point_add(&R0, &R0, &R0);
        prev_bit = b;
    }
    pt_cswap(&R0, &R1, prev_bit);
    *out = R0;
}

int ikey_tan_verify_on_curve(const ikey_tan_point_t *P)
{
    ikey_fe255_t invZ, x, y, x2, y2, lhs, rhs, one, t_chk;
    ensure_curve_constants();

    if (fe_is_zero(&P->Z)) {
        return 0;
    }
    fe_inv(&invZ, &P->Z);
    fe_mul(&x, &P->X, &invZ);
    fe_mul(&y, &P->Y, &invZ);

    /* Check T == X*Y / Z */
    fe_mul(&t_chk, &x, &y);
    fe_mul(&t_chk, &t_chk, &P->Z);
    if (!fe_equal(&t_chk, &P->T)) {
        return 0;
    }

    /* Check x^2 + y^2 == 1 + d * x^2 * y^2 */
    fe_sq(&x2, &x);
    fe_sq(&y2, &y);
    fe_add(&lhs, &x2, &y2);

    fe_one(&one);
    fe_mul(&rhs, &x2, &y2);
    fe_mul(&rhs, &rhs, &g_d_circ);
    fe_add(&rhs, &one, &rhs);

    return fe_equal(&lhs, &rhs);
}

void ikey_tan_extract_ratio(uint8_t tau_le32[32], const ikey_tan_point_t *P)
{
    /* Projective tangent tau = tan(theta) = X / Y (independent of Z!) */
    ikey_fe255_t invY, tau;
    fe_inv(&invY, &P->Y);
    fe_mul(&tau, &P->X, &invY);
    fe_to_bytes(tau_le32, &tau);
}

int ikey_tan_verify_addition_law(const ikey_tan_point_t *p1,
                                 const ikey_tan_point_t *p2)
{
    ikey_tan_point_t p3;
    ikey_fe255_t invZ1, invZ2, x1, y1, x2, y2;
    ikey_fe255_t invY1, invY2, tan1, tan2, tan_sum_num, tan_sum_den, inv_den;
    ikey_fe255_t classic_tan, prod, dprod, warp_num, warp_den, inv_wden, warp;
    ikey_fe255_t rhs_tan, lhs_tan, invY3, one;

    ensure_curve_constants();
    ikey_tan_point_add(&p3, p1, p2);

    fe_inv(&invZ1, &p1->Z); fe_mul(&x1, &p1->X, &invZ1); fe_mul(&y1, &p1->Y, &invZ1);
    fe_inv(&invZ2, &p2->Z); fe_mul(&x2, &p2->X, &invZ2); fe_mul(&y2, &p2->Y, &invZ2);

    /* Classical unit-circle tangent addition: (tan1 + tan2) / (1 - tan1 * tan2) */
    fe_one(&one);
    fe_inv(&invY1, &y1); fe_mul(&tan1, &x1, &invY1);
    fe_inv(&invY2, &y2); fe_mul(&tan2, &x2, &invY2);

    fe_add(&tan_sum_num, &tan1, &tan2);
    fe_mul(&tan_sum_den, &tan1, &tan2);
    fe_sub(&tan_sum_den, &one, &tan_sum_den);
    fe_inv(&inv_den, &tan_sum_den);
    fe_mul(&classic_tan, &tan_sum_num, &inv_den);

    /* Elliptic warp factor: (1 - d*x1*x2*y1*y2) / (1 + d*x1*x2*y1*y2) */
    fe_mul(&prod, &x1, &x2);
    fe_mul(&prod, &prod, &y1);
    fe_mul(&prod, &prod, &y2);
    fe_mul(&dprod, &g_d_circ, &prod);

    fe_sub(&warp_num, &one, &dprod);
    fe_add(&warp_den, &one, &dprod);
    fe_inv(&inv_wden, &warp_den);
    fe_mul(&warp, &warp_num, &inv_wden);

    /* Product vs projective X3 / Y3 */
    fe_mul(&rhs_tan, &classic_tan, &warp);
    fe_inv(&invY3, &p3.Y);
    fe_mul(&lhs_tan, &p3.X, &invY3);

    return fe_equal(&lhs_tan, &rhs_tan);
}

/* --- Point Compression & Decompression (32 bytes) --- */

void ikey_tan_point_encode(uint8_t out[IKEY_TAN_PUBKEY_BYTES], const ikey_tan_point_t *P)
{
    ikey_fe255_t invZ, x, y;
    uint8_t x_bytes[32];

    fe_inv(&invZ, &P->Z);
    fe_mul(&x, &P->X, &invZ);
    fe_mul(&y, &P->Y, &invZ);
    fe_to_bytes(out, &y);
    fe_to_bytes(x_bytes, &x);
    out[31] |= (uint8_t)((x_bytes[0] & 1u) << 7);
}

int ikey_tan_point_decode(ikey_tan_point_t *P, const uint8_t in[IKEY_TAN_PUBKEY_BYTES])
{
    ikey_fe255_t x, y, y2, one, u, v, inv_v, x2;
    uint8_t check_y[32], x_bytes[32];
    uint32_t x_sign = (uint32_t)(in[31] >> 7) & 1u;
    uint8_t masked_in[32];
    uint32_t i, non_canon = 0u;

    ensure_curve_constants();

    memcpy(masked_in, in, 32u);
    masked_in[31] &= 0x7Fu;
    fe_from_bytes(&y, masked_in);

    /* Reject non-canonical y >= 2^255 - 19 */
    fe_to_bytes(check_y, &y);
    for (i = 0u; i < 32u; ++i) {
        non_canon |= (uint32_t)(check_y[i] ^ masked_in[i]);
    }
    if (non_canon != 0u) {
        return -1;
    }

    fe_one(&one);
    fe_sq(&y2, &y);
    fe_sub(&u, &one, &y2);               /* u = 1 - y^2 */
    fe_mul(&v, &g_d_circ, &y2);
    fe_sub(&v, &one, &v);                 /* v = 1 - d*y^2 */
    if (fe_is_zero(&v)) {
        return -1;
    }
    fe_inv(&inv_v, &v);
    fe_mul(&x2, &u, &inv_v);

    if (!fe_sqrt(&x, &x2)) {
        return -1;
    }

    fe_to_bytes(x_bytes, &x);
    if (fe_is_zero(&x) && x_sign == 1u) {
        return -1;
    }
    if ((uint32_t)(x_bytes[0] & 1u) != x_sign) {
        fe_neg(&x, &x);
    }
    fe_freeze(&x);

    P->X = x;
    P->Y = y;
    fe_one(&P->Z);
    fe_mul(&P->T, &x, &y);
    fe_freeze(&P->T);
    return 0;
}

int ikey_tan_point_is_identity(const ikey_tan_point_t *P)
{
    /* Affine identity on x^2 + y^2 = 1 + d*x^2*y^2 is (0, 1), i.e., X == 0 and Y == Z */
    return (fe_is_zero(&P->X) && fe_equal(&P->Y, &P->Z)) ? 1 : 0;
}

/* --- Key Generation, Arbitrary-Length DH & MB-Scale Key Encapsulation --- */

static void clamp_scalar(uint8_t s[IKEY_TAN_SCALAR_BYTES])
{
    s[0]  &= 248u;  /* Clear low 3 bits (cofactor 8 safety) */
    s[31] &= 127u;  /* Clear bit 255                        */
    s[31] |= 64u;   /* Fix bit 254 for constant bit-length  */
}

void ikey_tan_keygen_from_seed(const uint8_t *seed, size_t seed_len,
                               uint8_t priv_out[IKEY_TAN_PRIVKEY_BYTES],
                               uint8_t pub_out[IKEY_TAN_PUBKEY_BYTES])
{
    ikey_ctx_t kdf;
    uint8_t zeros[IKEY_TAN_PRIVKEY_BYTES];
    ikey_tan_point_t G, A;

    memset(zeros, 0, sizeof(zeros));
    ikey_init(&kdf, seed, seed_len, IKEY_TAN_KEYGEN_DOM, sizeof(IKEY_TAN_KEYGEN_DOM) - 1u);
    ikey_encrypt_stream(&kdf, zeros, priv_out, IKEY_TAN_PRIVKEY_BYTES);
    ikey_zeroize(&kdf, sizeof(kdf));

    clamp_scalar(priv_out);
    ikey_tan_basepoint(&G);
    ikey_tan_scalarmult(&A, priv_out, &G);
    ikey_tan_point_encode(pub_out, &A);
    ikey_zeroize(&A, sizeof(A));
}

/* Order-independent transcript mix of both public keys (so Alice & Bob match) */
static void absorb_sorted_pubkeys(ikey_ctx_t *kctx,
                                  const uint8_t pub_a[IKEY_TAN_PUBKEY_BYTES],
                                  const uint8_t pub_b[IKEY_TAN_PUBKEY_BYTES])
{
    int cmp = memcmp(pub_a, pub_b, IKEY_TAN_PUBKEY_BYTES);
    if (cmp <= 0) {
        ikey_key_absorb(kctx, pub_a, IKEY_TAN_PUBKEY_BYTES);
        ikey_key_absorb(kctx, pub_b, IKEY_TAN_PUBKEY_BYTES);
    } else {
        ikey_key_absorb(kctx, pub_b, IKEY_TAN_PUBKEY_BYTES);
        ikey_key_absorb(kctx, pub_a, IKEY_TAN_PUBKEY_BYTES);
    }
}

/* Internal ephemeral wrapping-key derivation (not exposed as static DH) */
static int ikey_tan_derive_wrap_key(const uint8_t my_priv[IKEY_TAN_PRIVKEY_BYTES],
                                    const uint8_t my_pub[IKEY_TAN_PUBKEY_BYTES],
                                    const uint8_t peer_pub[IKEY_TAN_PUBKEY_BYTES],
                                    const uint8_t *context_info, size_t info_len,
                                    uint8_t wrap_key_out[64])
{
    uint8_t clamped[IKEY_TAN_PRIVKEY_BYTES];
    uint8_t s_encoded[32];
    uint8_t s_tangent[32];
    uint8_t counter_in[64];
    ikey_tan_point_t PeerPt, SharedPt;
    ikey_ctx_t kctx, sctx;
    size_t j;

    if (ikey_tan_point_decode(&PeerPt, peer_pub) != 0) {
        return -1;
    }

    memcpy(clamped, my_priv, IKEY_TAN_PRIVKEY_BYTES);
    clamp_scalar(clamped);
    ikey_tan_scalarmult(&SharedPt, clamped, &PeerPt);
    ikey_zeroize(clamped, sizeof(clamped));

    /* Cofactor-clamped scalar turns any low-order torsion point into identity */
    if (ikey_tan_point_is_identity(&SharedPt)) {
        ikey_zeroize(&SharedPt, sizeof(SharedPt));
        return -1;
    }

    ikey_tan_point_encode(s_encoded, &SharedPt);
    ikey_tan_extract_ratio(s_tangent, &SharedPt);
    ikey_zeroize(&SharedPt, sizeof(SharedPt));

    /* Absorb shared affine point, shared projective tangent X/Y, and public keys */
    ikey_key_begin(&kctx);
    ikey_key_absorb(&kctx, IKEY_TAN_KDF_DOM, sizeof(IKEY_TAN_KDF_DOM) - 1u);
    ikey_key_absorb(&kctx, s_encoded, sizeof(s_encoded));
    ikey_key_absorb(&kctx, s_tangent, sizeof(s_tangent));
    absorb_sorted_pubkeys(&kctx, my_pub, peer_pub);
    ikey_key_finalize(&kctx);

    ikey_set_iv(&sctx, &kctx, context_info, info_len);
    for (j = 0u; j < sizeof(counter_in); ++j) {
        counter_in[j] = (uint8_t)j;
    }
    ikey_encrypt_stream(&sctx, counter_in, wrap_key_out, 64u);

    ikey_zeroize(s_encoded, sizeof(s_encoded));
    ikey_zeroize(s_tangent, sizeof(s_tangent));
    ikey_zeroize(&kctx, sizeof(kctx));
    ikey_zeroize(&sctx, sizeof(sctx));
    return 0;
}

int ikey_tan_seal_key(const uint8_t recipient_pub[IKEY_TAN_PUBKEY_BYTES],
                      const uint8_t *ephem_seed, size_t ephem_seed_len,
                      const uint8_t *key_data, size_t key_data_len,
                      uint8_t *sealed_out)
{
    uint8_t ephem_priv[IKEY_TAN_PRIVKEY_BYTES];
    uint8_t ephem_pub[IKEY_TAN_PUBKEY_BYTES];
    uint8_t wrap_key[64];

    ikey_tan_keygen_from_seed(ephem_seed, ephem_seed_len, ephem_priv, ephem_pub);

    if (ikey_tan_derive_wrap_key(ephem_priv, ephem_pub, recipient_pub,
                                 IKEY_TAN_SEAL_DOM, sizeof(IKEY_TAN_SEAL_DOM) - 1u,
                                 wrap_key) != 0) {
        ikey_zeroize(ephem_priv, sizeof(ephem_priv));
        return -1;
    }

    /* Layout: [32-byte ephem_pub][16-byte SIV auth tag][key_data_len wrapped key] */
    memcpy(sealed_out, ephem_pub, IKEY_TAN_PUBKEY_BYTES);
    ikey_encrypt_siv(wrap_key, sizeof(wrap_key),
                     ephem_pub, IKEY_TAN_PUBKEY_BYTES,
                     key_data, key_data_len,
                     sealed_out + IKEY_TAN_PUBKEY_BYTES,
                     sealed_out + IKEY_TAN_SEAL_OVERHEAD);

    ikey_zeroize(ephem_priv, sizeof(ephem_priv));
    ikey_zeroize(wrap_key, sizeof(wrap_key));
    return 0;
}

int ikey_tan_open_key(const uint8_t recipient_priv[IKEY_TAN_PRIVKEY_BYTES],
                      const uint8_t recipient_pub[IKEY_TAN_PUBKEY_BYTES],
                      const uint8_t *sealed_in, size_t sealed_len,
                      uint8_t *key_data_out)
{
    const uint8_t *ephem_pub;
    const uint8_t *siv_tag;
    const uint8_t *ciphertext;
    size_t key_data_len;
    uint8_t wrap_key[64];
    int rc;

    if (sealed_len < IKEY_TAN_SEAL_OVERHEAD) {
        return -1;
    }

    ephem_pub    = sealed_in;
    siv_tag      = sealed_in + IKEY_TAN_PUBKEY_BYTES;
    ciphertext   = sealed_in + IKEY_TAN_SEAL_OVERHEAD;
    key_data_len = sealed_len - IKEY_TAN_SEAL_OVERHEAD;

    if (ikey_tan_derive_wrap_key(recipient_priv, recipient_pub, ephem_pub,
                                 IKEY_TAN_SEAL_DOM, sizeof(IKEY_TAN_SEAL_DOM) - 1u,
                                 wrap_key) != 0) {
        return -1;
    }

    rc = ikey_decrypt_siv(wrap_key, sizeof(wrap_key),
                          ephem_pub, IKEY_TAN_PUBKEY_BYTES,
                          siv_tag, ciphertext, key_data_len,
                          key_data_out);

    ikey_zeroize(wrap_key, sizeof(wrap_key));
    return rc;
}
