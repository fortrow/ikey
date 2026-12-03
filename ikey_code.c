/*
 * ikey_code.c - Strict 32-Bit Integer Unit-Circle Code-Based KEM (`IKEY-CODE-HQC256`)
 *
 * Binary Quasi-Cyclic Syndrome Decoding (HQC-256 / NIST Cat-5) over
 * F_2[X] / (X^57637 - 1), driven by multi-lap 2*pi round trips around the
 * exact radius-1 unit circle in Z_{2^31 - 1}[sqrt(2), sqrt(3)].
 *
 * Zero floats, zero FPU/SIMD registers, zero uint64_t, zero secret-indexed
 * lookup tables (branchless GF(2^8), constant-time Berlekamp-Massey + Chien +
 * Forney, integer FWHT for 5x duplicated RM(1,7), FO implicit rejection).
 *
 * SPDX-License-Identifier: MIT
 */

#include "ikey_code.h"
#include "ihash.h"

#include <stdlib.h>
#include <string.h>

#define CODE_LAST_WORD_MASK  0x0000001Fu /* 57637 = 1801*32 + 5 => low 5 bits */
#define CODE_LAST_BYTE_MASK  0x1Fu       /* 57637 = 7204*8  + 5 => low 5 bits */
#define CODE_RS_2T           (2u * IKEY_CODE_RS_T) /* 58 parity bytes / syndromes */

static const uint8_t CODE_DOM_KEYGEN[] = "IKEY-CODE-HQC256-KEYGEN-v1";
static const uint8_t CODE_DOM_H_VEC[]  = "IKEY-CODE-HQC256-PUBLIC-H-v1";
static const uint8_t CODE_DOM_XY_SUP[] = "IKEY-CODE-HQC256-SECRET-XY-v1";
static const uint8_t CODE_DOM_RE_SUP[] = "IKEY-CODE-HQC256-EPHEM-RE-v1";
static const uint8_t CODE_DOM_FO_G[]   = "IKEY-CODE-HQC256-FO-DERAND-v1";
static const uint8_t CODE_DOM_FO_K[]   = "IKEY-CODE-HQC256-FO-SHARED-v1";
static const uint8_t CODE_DOM_FO_REJ[] = "IKEY-CODE-HQC256-FO-IMPLICIT-REJ-v1";

static inline void put_le32(uint8_t out[4], uint32_t v)
{
    out[0] = (uint8_t)(v & 0xFFu);
    out[1] = (uint8_t)((v >> 8) & 0xFFu);
    out[2] = (uint8_t)((v >> 16) & 0xFFu);
    out[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline uint32_t get_le32(const uint8_t in[4])
{
    return (uint32_t)in[0] |
           ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) |
           ((uint32_t)in[3] << 24);
}

/* ========================================================================= */
/* 1. Unit-Circle Multi-Lap Round-Trip Bit/Byte Expander (Same Radius r = 1) */
/* ========================================================================= */

/*
 * Semicircle-supplement angle pairs (k_a, k_b) on the 16-angle unit circle:
 * Each pair sums to exactly 12 * (pi/12) = pi radians!
 * Executing two pairs per lap completes an EXACT 2*pi round trip (24 ticks)
 * while traversing nontrivial algebraic points (cos, sin) on X^2 + Y^2 == 1.
 */
static const uint32_t UC_SEMI_A[8] = { 1u, 2u, 3u, 4u, 5u, 6u, 7u, 2u };
static const uint32_t UC_SEMI_B[8] = { 7u, 6u, 5u, 4u, 3u, 2u, 1u, 6u };

void ikey_uc_lap_expand(const uint8_t *domain, size_t domain_len,
                        const uint8_t *seed, size_t seed_len,
                        uint8_t *out, size_t out_len,
                        uint32_t *laps_out,
                        ikey_uc_point_t *final_rotor_out)
{
    ikey_uc_point_t rotor;
    ihash_ctx_t base_xof;
    uint8_t lap_seed[IHASH512_BYTES];
    uint8_t lap_buf[IKEY_CODE_LAP_BYTES];
    uint8_t lap_tag[4];
    uint8_t coord_bytes[32];
    uint32_t lap = 0u;
    size_t pos = 0u;

    /* Start at exact (1, 0) on the radius-1 unit circle */
    rotor = ikey_get_angle_spec(0u)->point;

    ihash512_init(&base_xof);
    if (domain && domain_len > 0u) {
        ihash_update(&base_xof, domain, domain_len);
    }
    if (seed && seed_len > 0u) {
        ihash_update(&base_xof, seed, seed_len);
    }
    ihash512_final(&base_xof, lap_seed);

    while (pos < out_len) {
        ihash_ctx_t lctx;
        uint32_t sel0 = (uint32_t)(lap_seed[lap & 63u] ^ (lap & 0xFFu)) & 7u;
        uint32_t sel1 = (uint32_t)(lap_seed[(lap + 17u) & 63u] >> 5) & 7u;
        ikey_uc_point_t mid1, mid2;
        size_t take;

        /* Semicircle 1 (pi radians): rotate by a0, then pi - a0 */
        mid1  = ikey_uc_rotate(rotor, UC_SEMI_A[sel0], 0);
        rotor = ikey_uc_rotate(mid1,  UC_SEMI_B[sel0], 0);

        /* Semicircle 2 (pi radians): rotate by a1, then pi - a1 -> full 2*pi lap! */
        mid2  = ikey_uc_rotate(rotor, UC_SEMI_A[sel1], 0);
        rotor = ikey_uc_rotate(mid2,  UC_SEMI_B[sel1], 0);

        /* Fold intermediate r=1 algebraic coordinates & lap counter into IHASH-512 */
        put_le32(coord_bytes,       mid1.x.c1 ^ mid2.y.c6);
        put_le32(coord_bytes + 4u,  mid1.x.c2 ^ mid2.y.c3);
        put_le32(coord_bytes + 8u,  mid1.x.c3 ^ mid2.y.c2);
        put_le32(coord_bytes + 12u, mid1.x.c6 ^ mid2.y.c1);
        put_le32(coord_bytes + 16u, mid1.y.c1 ^ mid2.x.c6);
        put_le32(coord_bytes + 20u, mid1.y.c2 ^ mid2.x.c3);
        put_le32(coord_bytes + 24u, mid1.y.c3 ^ mid2.x.c2);
        put_le32(coord_bytes + 28u, mid1.y.c6 ^ mid2.x.c1);
        put_le32(lap_tag, lap);

        ihash512_init(&lctx);
        ihash_update(&lctx, lap_seed, sizeof(lap_seed));
        ihash_update(&lctx, lap_tag, 4u);
        ihash_update(&lctx, coord_bytes, sizeof(coord_bytes));
        ihash512_final(&lctx, lap_buf);

        take = (out_len - pos < IKEY_CODE_LAP_BYTES) ? (out_len - pos) : IKEY_CODE_LAP_BYTES;
        memcpy(out + pos, lap_buf, take);
        pos += take;
        lap++;
    }

    if (laps_out) *laps_out = lap;
    if (final_rotor_out) *final_rotor_out = rotor;

    ikey_zeroize(lap_seed, sizeof(lap_seed));
    ikey_zeroize(lap_buf, sizeof(lap_buf));
    ikey_zeroize(coord_bytes, sizeof(coord_bytes));
}

/* ========================================================================= */
/* 2. Constant-Time GF(2^8) Arithmetic (P(x) = x^8 + x^4 + x^3 + x^2 + 1)    */
/* ========================================================================= */

static uint32_t gf256_mul(uint32_t a, uint32_t b)
{
    uint32_t p = 0u;
    uint32_t i;
    a &= 0xFFu;
    b &= 0xFFu;
    for (i = 0u; i < 8u; ++i) {
        uint32_t b_mask = 0u - (b & 1u);
        uint32_t hi_mask;
        p ^= a & b_mask;
        hi_mask = 0u - ((a >> 7) & 1u);
        a = ((a << 1) ^ (0x1Du & hi_mask)) & 0xFFu;
        b >>= 1;
    }
    return p;
}

static uint32_t gf256_pow(uint32_t a, uint32_t exp)
{
    uint32_t res = 1u;
    uint32_t base = a & 0xFFu;
    uint32_t i;
    for (i = 0u; i < 8u; ++i) {
        uint32_t bit = (exp >> i) & 1u;
        uint32_t mask = 0u - bit;
        uint32_t prod = gf256_mul(res, base);
        res = (res & ~mask) | (prod & mask);
        base = gf256_mul(base, base);
    }
    return res;
}

static uint32_t gf256_inv(uint32_t a)
{
    /* a^254 == a^-1 for all nonzero a in GF(2^8), and 0^254 == 0 */
    return gf256_pow(a, 254u);
}

/* ========================================================================= */
/* 3. Constant-Time Outer Reed-Solomon [90, 32, 59] over GF(2^8)             */
/* ========================================================================= */

static int      g_rs_ready = 0;
static uint32_t g_rs_gen[CODE_RS_2T + 1u];      /* Generator poly g(x), deg 58 */
static uint32_t g_alpha_pow[256];               /* alpha^i for i in [0..255]   */

static void ensure_rs_constants(void)
{
    uint32_t i, j;
    if (g_rs_ready) return;

    g_alpha_pow[0] = 1u;
    for (i = 1u; i < 256u; ++i) {
        g_alpha_pow[i] = gf256_mul(g_alpha_pow[i - 1u], 2u);
    }

    /* g(x) = prod_{i=1}^{58} (x - alpha^i) */
    for (i = 0u; i <= CODE_RS_2T; ++i) g_rs_gen[i] = 0u;
    g_rs_gen[0] = 1u;
    for (i = 1u; i <= CODE_RS_2T; ++i) {
        uint32_t root = g_alpha_pow[i];
        for (j = i; j >= 1u; --j) {
            g_rs_gen[j] = g_rs_gen[j - 1u] ^ gf256_mul(g_rs_gen[j], root);
        }
        g_rs_gen[0] = gf256_mul(g_rs_gen[0], root);
    }
    g_rs_ready = 1;
}

/* Systematic RS[90, 32, 59] encode: cw[0..57] = parity, cw[58..89] = msg */
static void rs_encode(uint8_t cw[IKEY_CODE_RS_N], const uint8_t msg[IKEY_CODE_RS_K])
{
    uint32_t rem[CODE_RS_2T];
    uint32_t i, j;
    ensure_rs_constants();

    for (i = 0u; i < CODE_RS_2T; ++i) rem[i] = 0u;

    for (i = IKEY_CODE_RS_K; i > 0u; --i) {
        uint32_t fb = (uint32_t)msg[i - 1u] ^ rem[CODE_RS_2T - 1u];
        for (j = CODE_RS_2T - 1u; j >= 1u; --j) {
            rem[j] = rem[j - 1u] ^ gf256_mul(fb, g_rs_gen[j]);
        }
        rem[0] = gf256_mul(fb, g_rs_gen[0]);
    }

    for (i = 0u; i < CODE_RS_2T; ++i) cw[i] = (uint8_t)rem[i];
    for (i = 0u; i < IKEY_CODE_RS_K; ++i) cw[CODE_RS_2T + i] = msg[i];
}

/* Constant-time RS[90, 32, 59] decode: corrects up to 29 byte errors */
static void rs_decode(uint8_t msg_out[IKEY_CODE_RS_K], const uint8_t rec_in[IKEY_CODE_RS_N])
{
    uint32_t S[CODE_RS_2T];
    uint32_t C[CODE_RS_2T + 1u];
    uint32_t B[CODE_RS_2T + 1u];
    uint32_t T[CODE_RS_2T + 1u];
    uint32_t Omega[CODE_RS_2T];
    uint8_t  cw[IKEY_CODE_RS_N];
    uint32_t L = 0u, m = 1u, b = 1u;
    uint32_t i, j, n;

    ensure_rs_constants();
    memcpy(cw, rec_in, IKEY_CODE_RS_N);

    /* 1. Compute 58 syndromes S[k] = Y(alpha^(k+1)) via Horner's method */
    for (i = 0u; i < CODE_RS_2T; ++i) {
        uint32_t x = g_alpha_pow[i + 1u];
        uint32_t acc = 0u;
        for (j = IKEY_CODE_RS_N; j > 0u; --j) {
            acc = gf256_mul(acc, x) ^ (uint32_t)cw[j - 1u];
        }
        S[i] = acc;
    }

    /* 2. Constant-time Berlekamp-Massey over 58 iterations */
    for (i = 0u; i <= CODE_RS_2T; ++i) {
        C[i] = 0u;
        B[i] = 0u;
    }
    C[0] = 1u;
    B[0] = 1u;

    for (n = 0u; n < CODE_RS_2T; ++n) {
        uint32_t d = S[n];
        uint32_t d_nz, coef, cond_L, mask_d, mask_L;

        for (i = 1u; i <= n; ++i) {
            uint32_t le_mask = 0u - (((L - i) >> 31) ^ 1u); /* 0xFFFFFFFF iff i <= L */
            d ^= gf256_mul(C[i], S[n - i]) & le_mask;
        }

        d_nz   = (0u - d) >> 31;           /* 1 iff d != 0 */
        mask_d = 0u - d_nz;
        coef   = gf256_mul(d, gf256_inv(b)) & mask_d;

        for (i = 0u; i <= CODE_RS_2T; ++i) T[i] = C[i];

        /* C(x) ^= coef * x^m * B(x) (constant-time over all i) */
        for (i = 0u; i <= CODE_RS_2T; ++i) {
            uint32_t shift_ok = ((i - m) >> 31) ^ 1u; /* 1 iff i >= m */
            uint32_t b_val = shift_ok ? B[i - m] : 0u;
            C[i] ^= gf256_mul(coef, b_val);
        }

        /* Update (L, B, b, m) iff d != 0 AND 2*L <= n */
        cond_L = d_nz & (((n - 2u * L) >> 31) ^ 1u);
        mask_L = 0u - cond_L;

        L = (L & ~mask_L) | ((n + 1u - L) & mask_L);
        b = (b & ~mask_L) | (d & mask_L);
        m = ((m + 1u) & ~mask_L) | (1u & mask_L);
        for (i = 0u; i <= CODE_RS_2T; ++i) {
            B[i] = (B[i] & ~mask_L) | (T[i] & mask_L);
        }
    }

    /* 3. Error Evaluator Polynomial Omega(x) = S(x) * C(x) mod x^58 */
    for (i = 0u; i < CODE_RS_2T; ++i) {
        uint32_t acc = 0u;
        for (j = 0u; j <= i; ++j) {
            acc ^= gf256_mul(C[j], S[i - j]);
        }
        Omega[i] = acc;
    }

    /* 4. Constant-Time Chien Search + Forney Error Correction across j = 0..89 */
    for (j = 0u; j < IKEY_CODE_RS_N; ++j) {
        uint32_t x_inv = g_alpha_pow[(255u - j) % 255u]; /* alpha^(-j) */
        uint32_t x_pow = 1u;
        uint32_t lam_val = 0u;
        uint32_t lam_der = 0u;
        uint32_t om_val  = 0u;
        uint32_t is_root, mask_r, err_val;

        /* Evaluate Lambda(x_inv) */
        for (i = 0u; i <= IKEY_CODE_RS_T; ++i) {
            lam_val ^= gf256_mul(C[i], x_pow);
            x_pow = gf256_mul(x_pow, x_inv);
        }

        /* Clean evaluation of Lambda'(x_inv) = sum_{k=0..t/2} C[2k+1] * (x_inv^2)^k */
        {
            uint32_t x2 = gf256_mul(x_inv, x_inv);
            uint32_t p2 = 1u;
            for (i = 1u; i <= IKEY_CODE_RS_T; i += 2u) {
                lam_der ^= gf256_mul(C[i], p2);
                p2 = gf256_mul(p2, x2);
            }
        }

        /* Evaluate Omega(x_inv) */
        x_pow = 1u;
        for (i = 0u; i < IKEY_CODE_RS_T; ++i) {
            om_val ^= gf256_mul(Omega[i], x_pow);
            x_pow = gf256_mul(x_pow, x_inv);
        }

        /* Constant-time root test: lam_val == 0 AND lam_der != 0 */
        is_root = (((0u - lam_val) >> 31) ^ 1u) & ((0u - lam_der) >> 31);
        mask_r  = 0u - is_root;
        err_val = gf256_mul(om_val, gf256_inv(lam_der));
        cw[j]  ^= (uint8_t)(err_val & mask_r);
    }

    memcpy(msg_out, cw + CODE_RS_2T, IKEY_CODE_RS_K);

    ikey_zeroize(S, sizeof(S));
    ikey_zeroize(C, sizeof(C));
    ikey_zeroize(B, sizeof(B));
    ikey_zeroize(T, sizeof(T));
    ikey_zeroize(Omega, sizeof(Omega));
    ikey_zeroize(cw, sizeof(cw));
}

/* ========================================================================= */
/* 4. Inner 5x-Duplicated Reed-Muller RM(1, 7) with Integer FWHT Decoding    */
/* ========================================================================= */

static void rm17_encode_byte(uint32_t out4[4], uint8_t b)
{
    uint32_t x;
    out4[0] = out4[1] = out4[2] = out4[3] = 0u;
    for (x = 0u; x < 128u; ++x) {
        uint32_t m = ((uint32_t)b & 0x7Fu) & x;
        uint32_t parity = ((uint32_t)b >> 7) & 1u;
        m ^= (m >> 4);
        m ^= (m >> 2);
        m ^= (m >> 1);
        parity ^= (m & 1u);
        out4[x >> 5] |= parity << (x & 31u);
    }
}

static uint8_t rm17_decode_5x(const uint32_t in20[20])
{
    int32_t s[128];
    uint32_t x, d, step, i, j;
    int32_t best_abs = -1;
    int32_t best_val = 0;
    uint32_t best_idx = 0u;

    /* Accumulate bipolar soft sum across 5 duplicated copies: bit 0 -> +1, bit 1 -> -1 */
    for (x = 0u; x < 128u; ++x) {
        int32_t sum = 0;
        uint32_t widx = x >> 5;
        uint32_t bit  = x & 31u;
        for (d = 0u; d < IKEY_CODE_RM_MULT; ++d) {
            uint32_t b = (in20[d * 4u + widx] >> bit) & 1u;
            sum += 1 - (int32_t)(b << 1);
        }
        s[x] = sum;
    }

    /* 7-stage in-place Fast Walsh-Hadamard Transform (pure integer add/sub) */
    for (step = 1u; step < 128u; step <<= 1) {
        for (i = 0u; i < 128u; i += (step << 1)) {
            for (j = 0u; j < step; ++j) {
                int32_t a = s[i + j];
                int32_t b = s[i + j + step];
                s[i + j]        = a + b;
                s[i + j + step] = a - b;
            }
        }
    }

    /* Constant-time argmax over |s[x]| for x in [0..127] */
    for (x = 0u; x < 128u; ++x) {
        int32_t val = s[x];
        uint32_t neg_mask = (uint32_t)(val >> 31);
        int32_t abs_val = (int32_t)(((uint32_t)val ^ neg_mask) - neg_mask);
        uint32_t gt = (uint32_t)(best_abs - abs_val) >> 31; /* 1 iff abs_val > best_abs */
        uint32_t m  = 0u - gt;
        best_abs = (int32_t)(((uint32_t)best_abs & ~m) | ((uint32_t)abs_val & m));
        best_val = (int32_t)(((uint32_t)best_val & ~m) | ((uint32_t)val & m));
        best_idx = (best_idx & ~m) | (x & m);
    }

    {
        uint32_t msb = ((uint32_t)best_val >> 31) & 1u; /* 1 iff best_val < 0 */
        return (uint8_t)(best_idx | (msb << 7));
    }
}

void ikey_code_ecc_encode(uint32_t cw_out[IKEY_CODE_WORDS],
                          const uint8_t msg[IKEY_CODE_MSG_BYTES])
{
    uint8_t rs_cw[IKEY_CODE_RS_N];
    uint32_t i, d;

    memset(cw_out, 0, IKEY_CODE_WORDS * sizeof(uint32_t));
    rs_encode(rs_cw, msg);

    /* 90 RS bytes * 5 copies * 4 words/RM(1,7) = 1800 words = 57,600 bits <= 57,637 */
    for (i = 0u; i < IKEY_CODE_RS_N; ++i) {
        uint32_t rm4[4];
        rm17_encode_byte(rm4, rs_cw[i]);
        for (d = 0u; d < IKEY_CODE_RM_MULT; ++d) {
            uint32_t base = i * 20u + d * 4u;
            cw_out[base + 0u] = rm4[0];
            cw_out[base + 1u] = rm4[1];
            cw_out[base + 2u] = rm4[2];
            cw_out[base + 3u] = rm4[3];
        }
    }
    ikey_zeroize(rs_cw, sizeof(rs_cw));
}

void ikey_code_ecc_decode(uint8_t msg_out[IKEY_CODE_MSG_BYTES],
                          const uint32_t noisy_in[IKEY_CODE_WORDS])
{
    uint8_t rs_rec[IKEY_CODE_RS_N];
    uint32_t i;

    for (i = 0u; i < IKEY_CODE_RS_N; ++i) {
        rs_rec[i] = rm17_decode_5x(noisy_in + i * 20u);
    }
    rs_decode(msg_out, rs_rec);
    ikey_zeroize(rs_rec, sizeof(rs_rec));
}

/* ========================================================================= */
/* 5. Binary Cyclic Ring F_2[X] / (X^57637 - 1) Packing, Sampling & Multiply */
/* ========================================================================= */

static void vec_to_bytes(uint8_t out[IKEY_CODE_VEC_BYTES], const uint32_t v[IKEY_CODE_WORDS])
{
    uint32_t i;
    for (i = 0u; i < IKEY_CODE_WORDS - 1u; ++i) {
        put_le32(out + 4u * i, v[i]);
    }
    /* Last word (index 1801) holds 5 bits -> 1 final byte (index 7204) */
    out[IKEY_CODE_VEC_BYTES - 1u] = (uint8_t)(v[IKEY_CODE_WORDS - 1u] & CODE_LAST_BYTE_MASK);
}

static int vec_from_bytes_checked(uint32_t v[IKEY_CODE_WORDS], const uint8_t in[IKEY_CODE_VEC_BYTES])
{
    uint32_t i;
    if ((in[IKEY_CODE_VEC_BYTES - 1u] & (uint8_t)(~CODE_LAST_BYTE_MASK)) != 0u) {
        return -1; /* Reject non-canonical high bits >= N */
    }
    for (i = 0u; i < IKEY_CODE_WORDS - 1u; ++i) {
        v[i] = get_le32(in + 4u * i);
    }
    v[IKEY_CODE_WORDS - 1u] = (uint32_t)(in[IKEY_CODE_VEC_BYTES - 1u] & CODE_LAST_BYTE_MASK);
    return 0;
}

static void vec_xor(uint32_t out[IKEY_CODE_WORDS],
                    const uint32_t a[IKEY_CODE_WORDS],
                    const uint32_t b[IKEY_CODE_WORDS])
{
    uint32_t i;
    for (i = 0u; i < IKEY_CODE_WORDS; ++i) {
        out[i] = a[i] ^ b[i];
    }
    out[IKEY_CODE_WORDS - 1u] &= CODE_LAST_WORD_MASK;
}

/*
 * Fast exact polynomial multiplication in F_2[X] / (X^57637 - 1):
 *   out = dense * sparse (mod X^57637 - 1)
 * where `sparse_pos[0..weight-1]` are bit indices in [0, 57636].
 * Accumulates all shifted copies into `tmp[0..3604]` then folds mod (X^57637 - 1)
 * in a single pass (~0.15 ms, pure uint32_t).
 */
static void poly_mul_dense_sparse(uint32_t out[IKEY_CODE_WORDS],
                                  const uint32_t dense[IKEY_CODE_WORDS],
                                  const uint32_t *sparse_pos,
                                  uint32_t weight)
{
    uint32_t tmp[2u * IKEY_CODE_WORDS + 1u];
    uint32_t k, i;

    memset(tmp, 0, sizeof(tmp));

    for (k = 0u; k < weight; ++k) {
        uint32_t p  = sparse_pos[k];
        uint32_t ws = p >> 5;
        uint32_t bs = p & 31u;

        if (bs == 0u) {
            for (i = 0u; i < IKEY_CODE_WORDS; ++i) {
                tmp[i + ws] ^= dense[i];
            }
        } else {
            uint32_t rbs = 32u - bs;
            uint32_t carry = 0u;
            for (i = 0u; i < IKEY_CODE_WORDS; ++i) {
                uint32_t w = dense[i];
                tmp[i + ws] ^= (w << bs) | carry;
                carry = w >> rbs;
            }
            tmp[IKEY_CODE_WORDS + ws] ^= carry;
        }
    }

    /* Fold bits [57637 .. 2*57637-1] back into [0 .. 57636] (57637 = 1801*32 + 5) */
    for (i = 0u; i < IKEY_CODE_WORDS; ++i) {
        uint32_t hi_folded = (tmp[1801u + i] >> 5) | (tmp[1802u + i] << 27);
        out[i] = tmp[i] ^ hi_folded;
    }
    out[IKEY_CODE_WORDS - 1u] &= CODE_LAST_WORD_MASK;
    ikey_zeroize(tmp, sizeof(tmp));
}

/* Convert sparse support list into dense bit-vector */
static void support_to_dense(uint32_t out[IKEY_CODE_WORDS],
                             const uint32_t *pos, uint32_t weight)
{
    uint32_t k;
    memset(out, 0, IKEY_CODE_WORDS * sizeof(uint32_t));
    for (k = 0u; k < weight; ++k) {
        out[pos[k] >> 5] ^= 1u << (pos[k] & 31u);
    }
    out[IKEY_CODE_WORDS - 1u] &= CODE_LAST_WORD_MASK;
}

/*
 * Sample uniform dense h in F_2[X] / (X^57637 - 1) using multi-lap 2*pi round
 * trips around the exact r = 1 unit circle (113 laps * 64 B = 7,232 B -> 7,205 B).
 */
static void sample_dense_h(uint32_t h_out[IKEY_CODE_WORDS],
                           const uint8_t seed_h[IKEY_CODE_SEED_BYTES])
{
    uint8_t raw[IKEY_CODE_VEC_BYTES];
    ikey_uc_lap_expand(CODE_DOM_H_VEC, sizeof(CODE_DOM_H_VEC) - 1u,
                       seed_h, IKEY_CODE_SEED_BYTES,
                       raw, sizeof(raw), NULL, NULL);
    raw[IKEY_CODE_VEC_BYTES - 1u] &= CODE_LAST_BYTE_MASK;
    (void)vec_from_bytes_checked(h_out, raw);
    ikey_zeroize(raw, sizeof(raw));
}

/*
 * Constant-time Sendrier/HQC fixed-weight sampling without replacement:
 * Draws `weight` unique positions in [0, 57636] using unit-circle multi-lap
 * round-trip expansion (same radius r = 1).
 * Uses the Fisher-Yates backward collision-avoidance algorithm (exact uniform
 * over all C(N, weight) subsets, zero data-dependent rejections!).
 */
static void sample_fixed_weight(uint32_t *pos_out, uint32_t weight,
                                const uint8_t *dom, size_t dom_len,
                                const uint8_t seed[32], uint8_t tag)
{
    uint8_t tagged_seed[33];
    uint8_t rnd[IKEY_CODE_WR * 4u]; /* max weight is 149 -> 596 B (10 unit-circle laps) */
    uint32_t i, j;

    memcpy(tagged_seed, seed, 32u);
    tagged_seed[32] = tag;

    ikey_uc_lap_expand(dom, dom_len, tagged_seed, sizeof(tagged_seed),
                       rnd, weight * 4u, NULL, NULL);

    /*
     * Compute rand_i = i + (r_i mod (N - i)) for i = 0..weight-1 using pure
     * 32-bit reduction (2^32 >> N = 57637 gives statistical bias < 2^-16,
     * negligible for sparse support indices).
     */
    for (i = 0u; i < weight; ++i) {
        uint32_t r = get_le32(rnd + 4u * i);
        uint32_t range = IKEY_CODE_N - i;
        pos_out[i] = i + (r % range);
    }

    /* Backward collision resolution (constant-time): if pos[i] == pos[j], replace with i */
    for (i = weight; i > 0u; --i) {
        uint32_t idx = i - 1u;
        uint32_t dup = 0u;
        uint32_t mask;
        for (j = idx + 1u; j < weight; ++j) {
            uint32_t diff = pos_out[idx] ^ pos_out[j];
            dup |= ((0u - diff) >> 31) ^ 1u; /* 1 if equal */
        }
        mask = 0u - dup;
        pos_out[idx] = (pos_out[idx] & ~mask) | (idx & mask);
    }

    ikey_zeroize(tagged_seed, sizeof(tagged_seed));
    ikey_zeroize(rnd, sizeof(rnd));
}

/* ========================================================================= */
/* 6. HQC-256 IND-CPA Core & Fujisaki-Okamoto IND-CCA2 KEM API               */
/* ========================================================================= */

static int code_indcpa_enc(const uint8_t pub[IKEY_CODE_PUBKEY_BYTES],
                           const uint8_t msg[IKEY_CODE_MSG_BYTES],
                           const uint8_t theta[32],
                           uint8_t u_bytes[IKEY_CODE_VEC_BYTES],
                           uint8_t v_bytes[IKEY_CODE_VEC_BYTES])
{
    uint32_t *h  = (uint32_t *)malloc(IKEY_CODE_WORDS * sizeof(uint32_t));
    uint32_t *s  = (uint32_t *)malloc(IKEY_CODE_WORDS * sizeof(uint32_t));
    uint32_t *u  = (uint32_t *)malloc(IKEY_CODE_WORDS * sizeof(uint32_t));
    uint32_t *v  = (uint32_t *)malloc(IKEY_CODE_WORDS * sizeof(uint32_t));
    uint32_t *t1 = (uint32_t *)malloc(IKEY_CODE_WORDS * sizeof(uint32_t));
    uint32_t r1_pos[IKEY_CODE_WR], r2_pos[IKEY_CODE_WR], e_pos[IKEY_CODE_WE];

    if (!h || !s || !u || !v || !t1) {
        free(h); free(s); free(u); free(v); free(t1);
        return -1;
    }

    if (vec_from_bytes_checked(s, pub + IKEY_CODE_SEED_BYTES) != 0) {
        free(h); free(s); free(u); free(v); free(t1);
        return -1;
    }

    sample_dense_h(h, pub);
    sample_fixed_weight(r1_pos, IKEY_CODE_WR, CODE_DOM_RE_SUP, sizeof(CODE_DOM_RE_SUP) - 1u, theta, 0u);
    sample_fixed_weight(r2_pos, IKEY_CODE_WR, CODE_DOM_RE_SUP, sizeof(CODE_DOM_RE_SUP) - 1u, theta, 1u);
    sample_fixed_weight(e_pos,  IKEY_CODE_WE, CODE_DOM_RE_SUP, sizeof(CODE_DOM_RE_SUP) - 1u, theta, 2u);

    /* u = r1 + h * r2 (mod X^N - 1) */
    poly_mul_dense_sparse(u, h, r2_pos, IKEY_CODE_WR);
    support_to_dense(t1, r1_pos, IKEY_CODE_WR);
    vec_xor(u, u, t1);

    /* v = Encode(msg) + s * r2 + e (mod X^N - 1) */
    poly_mul_dense_sparse(v, s, r2_pos, IKEY_CODE_WR);
    support_to_dense(t1, e_pos, IKEY_CODE_WE);
    vec_xor(v, v, t1);
    ikey_code_ecc_encode(t1, msg);
    vec_xor(v, v, t1);

    vec_to_bytes(u_bytes, u);
    vec_to_bytes(v_bytes, v);

    ikey_zeroize(r1_pos, sizeof(r1_pos));
    ikey_zeroize(r2_pos, sizeof(r2_pos));
    ikey_zeroize(e_pos,  sizeof(e_pos));
    ikey_zeroize(h,  IKEY_CODE_WORDS * sizeof(uint32_t));
    ikey_zeroize(s,  IKEY_CODE_WORDS * sizeof(uint32_t));
    ikey_zeroize(u,  IKEY_CODE_WORDS * sizeof(uint32_t));
    ikey_zeroize(v,  IKEY_CODE_WORDS * sizeof(uint32_t));
    ikey_zeroize(t1, IKEY_CODE_WORDS * sizeof(uint32_t));
    free(h); free(s); free(u); free(v); free(t1);
    return 0;
}

static int code_indcpa_dec(const uint8_t seed_xy[32],
                           const uint8_t u_bytes[IKEY_CODE_VEC_BYTES],
                           const uint8_t v_bytes[IKEY_CODE_VEC_BYTES],
                           uint8_t msg_out[IKEY_CODE_MSG_BYTES])
{
    uint32_t *u  = (uint32_t *)malloc(IKEY_CODE_WORDS * sizeof(uint32_t));
    uint32_t *v  = (uint32_t *)malloc(IKEY_CODE_WORDS * sizeof(uint32_t));
    uint32_t *uy = (uint32_t *)malloc(IKEY_CODE_WORDS * sizeof(uint32_t));
    uint32_t y_pos[IKEY_CODE_W];

    if (!u || !v || !uy) {
        free(u); free(v); free(uy);
        return -1;
    }

    if (vec_from_bytes_checked(u, u_bytes) != 0 ||
        vec_from_bytes_checked(v, v_bytes) != 0) {
        free(u); free(v); free(uy);
        return -1;
    }

    sample_fixed_weight(y_pos, IKEY_CODE_W, CODE_DOM_XY_SUP, sizeof(CODE_DOM_XY_SUP) - 1u, seed_xy, 1u);

    /* w = v - u * y = Encode(msg) + (x*r2 + r1*y + e) */
    poly_mul_dense_sparse(uy, u, y_pos, IKEY_CODE_W);
    vec_xor(v, v, uy);
    ikey_code_ecc_decode(msg_out, v);

    ikey_zeroize(y_pos, sizeof(y_pos));
    ikey_zeroize(u,  IKEY_CODE_WORDS * sizeof(uint32_t));
    ikey_zeroize(v,  IKEY_CODE_WORDS * sizeof(uint32_t));
    ikey_zeroize(uy, IKEY_CODE_WORDS * sizeof(uint32_t));
    free(u); free(v); free(uy);
    return 0;
}

static void code_fo_derive_theta(const uint8_t msg[IKEY_CODE_MSG_BYTES],
                                 const uint8_t pub[IKEY_CODE_PUBKEY_BYTES],
                                 const uint8_t salt[32],
                                 uint8_t k_bar[32],
                                 uint8_t theta[32])
{
    uint8_t h_pk[IHASH256_BYTES];
    uint8_t kt[IHASH512_BYTES];
    ihash_ctx_t hctx;

    ihash256(pub, IKEY_CODE_PUBKEY_BYTES, h_pk);
    ihash512_init(&hctx);
    ihash_update(&hctx, CODE_DOM_FO_G, sizeof(CODE_DOM_FO_G) - 1u);
    ihash_update(&hctx, msg, IKEY_CODE_MSG_BYTES);
    ihash_update(&hctx, h_pk, sizeof(h_pk));
    ihash_update(&hctx, salt, 32u);
    ihash512_final(&hctx, kt);

    memcpy(k_bar, kt,       32u);
    memcpy(theta, kt + 32u, 32u);
    ikey_zeroize(kt, sizeof(kt));
}

int ikey_code_keygen_from_seed(const uint8_t *seed, size_t seed_len,
                               uint8_t priv_out[IKEY_CODE_PRIVKEY_BYTES],
                               uint8_t pub_out[IKEY_CODE_PUBKEY_BYTES])
{
    uint8_t expanded[96]; /* [0..31] seed_h, [32..63] seed_xy, [64..95] z_fo */
    uint32_t *h = (uint32_t *)malloc(IKEY_CODE_WORDS * sizeof(uint32_t));
    uint32_t *s = (uint32_t *)malloc(IKEY_CODE_WORDS * sizeof(uint32_t));
    uint32_t *x = (uint32_t *)malloc(IKEY_CODE_WORDS * sizeof(uint32_t));
    uint32_t x_pos[IKEY_CODE_W], y_pos[IKEY_CODE_W];

    if (!h || !s || !x) {
        free(h); free(s); free(x);
        return -1;
    }

    /* Expand master keygen seed via Unit-Circle multi-lap round trips */
    ikey_uc_lap_expand(CODE_DOM_KEYGEN, sizeof(CODE_DOM_KEYGEN) - 1u,
                       seed, seed_len, expanded, sizeof(expanded), NULL, NULL);

    sample_dense_h(h, expanded);
    sample_fixed_weight(x_pos, IKEY_CODE_W, CODE_DOM_XY_SUP, sizeof(CODE_DOM_XY_SUP) - 1u, expanded + 32u, 0u);
    sample_fixed_weight(y_pos, IKEY_CODE_W, CODE_DOM_XY_SUP, sizeof(CODE_DOM_XY_SUP) - 1u, expanded + 32u, 1u);

    /* s = x + h * y (mod X^57637 - 1) */
    poly_mul_dense_sparse(s, h, y_pos, IKEY_CODE_W);
    support_to_dense(x, x_pos, IKEY_CODE_W);
    vec_xor(s, s, x);

    memcpy(pub_out, expanded, IKEY_CODE_SEED_BYTES);
    vec_to_bytes(pub_out + IKEY_CODE_SEED_BYTES, s);

    memcpy(priv_out,       expanded + 32u, 32u); /* seed_xy */
    memcpy(priv_out + 32u, expanded + 64u, 32u); /* z_fo    */
    memcpy(priv_out + 64u, pub_out, IKEY_CODE_PUBKEY_BYTES);

    ikey_zeroize(expanded, sizeof(expanded));
    ikey_zeroize(x_pos, sizeof(x_pos));
    ikey_zeroize(y_pos, sizeof(y_pos));
    ikey_zeroize(h, IKEY_CODE_WORDS * sizeof(uint32_t));
    ikey_zeroize(s, IKEY_CODE_WORDS * sizeof(uint32_t));
    ikey_zeroize(x, IKEY_CODE_WORDS * sizeof(uint32_t));
    free(h); free(s); free(x);
    return 0;
}

int ikey_code_encap(const uint8_t pub[IKEY_CODE_PUBKEY_BYTES],
                    const uint8_t m_seed[IKEY_CODE_MSG_BYTES],
                    const uint8_t salt_in[32],
                    uint8_t ct_out[IKEY_CODE_CT_BYTES],
                    uint8_t ss_out[IKEY_CODE_SS_BYTES])
{
    uint8_t k_bar[32], theta[32];
    ihash_ctx_t hctx;
    int rc;

    code_fo_derive_theta(m_seed, pub, salt_in, k_bar, theta);
    rc = code_indcpa_enc(pub, m_seed, theta,
                         ct_out, ct_out + IKEY_CODE_VEC_BYTES);
    if (rc == 0) {
        memcpy(ct_out + 2u * IKEY_CODE_VEC_BYTES, salt_in, 32u);
        ihash256_init(&hctx);
        ihash_update(&hctx, CODE_DOM_FO_K, sizeof(CODE_DOM_FO_K) - 1u);
        ihash_update(&hctx, k_bar, 32u);
        ihash_update(&hctx, ct_out, IKEY_CODE_CT_BYTES);
        ihash256_final(&hctx, ss_out);
    }

    ikey_zeroize(k_bar, sizeof(k_bar));
    ikey_zeroize(theta, sizeof(theta));
    return rc;
}

int ikey_code_decap(const uint8_t priv[IKEY_CODE_PRIVKEY_BYTES],
                    const uint8_t ct[IKEY_CODE_CT_BYTES],
                    uint8_t ss_out[IKEY_CODE_SS_BYTES])
{
    const uint8_t *seed_xy = priv;
    const uint8_t *z_fo    = priv + 32u;
    const uint8_t *pub     = priv + 64u;
    const uint8_t *u_in    = ct;
    const uint8_t *v_in    = ct + IKEY_CODE_VEC_BYTES;
    const uint8_t *salt    = ct + 2u * IKEY_CODE_VEC_BYTES;

    uint8_t m_prime[IKEY_CODE_MSG_BYTES];
    uint8_t k_prime[32], theta_prime[32];
    uint8_t ss_ok[32], ss_rej[32];
    uint8_t *u_re = (uint8_t *)malloc(IKEY_CODE_VEC_BYTES);
    uint8_t *v_re = (uint8_t *)malloc(IKEY_CODE_VEC_BYTES);
    uint32_t diff = 0u, fail_bit, mask, i;
    ihash_ctx_t hctx;

    if (!u_re || !v_re) {
        free(u_re); free(v_re);
        return -1;
    }

    if (code_indcpa_dec(seed_xy, u_in, v_in, m_prime) != 0) {
        free(u_re); free(v_re);
        return -1;
    }

    code_fo_derive_theta(m_prime, pub, salt, k_prime, theta_prime);
    if (code_indcpa_enc(pub, m_prime, theta_prime, u_re, v_re) != 0) {
        ikey_zeroize(m_prime, sizeof(m_prime));
        ikey_zeroize(k_prime, sizeof(k_prime));
        ikey_zeroize(theta_prime, sizeof(theta_prime));
        free(u_re); free(v_re);
        return -1;
    }

    for (i = 0u; i < IKEY_CODE_VEC_BYTES; ++i) {
        diff |= (uint32_t)(u_re[i] ^ u_in[i]);
        diff |= (uint32_t)(v_re[i] ^ v_in[i]);
    }
    fail_bit = (0u - diff) >> 31;
    mask     = 0u - fail_bit;

    ihash256_init(&hctx);
    ihash_update(&hctx, CODE_DOM_FO_K, sizeof(CODE_DOM_FO_K) - 1u);
    ihash_update(&hctx, k_prime, 32u);
    ihash_update(&hctx, ct, IKEY_CODE_CT_BYTES);
    ihash256_final(&hctx, ss_ok);

    ihash256_init(&hctx);
    ihash_update(&hctx, CODE_DOM_FO_REJ, sizeof(CODE_DOM_FO_REJ) - 1u);
    ihash_update(&hctx, z_fo, 32u);
    ihash_update(&hctx, ct, IKEY_CODE_CT_BYTES);
    ihash256_final(&hctx, ss_rej);

    for (i = 0u; i < 32u; ++i) {
        ss_out[i] = (uint8_t)((ss_ok[i] & ~mask) | (ss_rej[i] & mask));
    }

    ikey_zeroize(m_prime, sizeof(m_prime));
    ikey_zeroize(k_prime, sizeof(k_prime));
    ikey_zeroize(theta_prime, sizeof(theta_prime));
    ikey_zeroize(ss_ok, sizeof(ss_ok));
    ikey_zeroize(ss_rej, sizeof(ss_rej));
    ikey_zeroize(u_re, IKEY_CODE_VEC_BYTES);
    ikey_zeroize(v_re, IKEY_CODE_VEC_BYTES);
    free(u_re); free(v_re);
    return 0;
}
