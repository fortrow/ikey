/*
 * Infinikey (IKEY) - Strict 32-Bit Integer Reference Implementation
 *
 * Zero floating-point types, zero FPU registers, zero 64-bit integer math.
 * Every operation uses exact 32-bit unsigned arithmetic (uint32_t).
 *
 * SPDX-License-Identifier: MIT
 */

#include "ikey.h"

/* Convenience macros for exact unit-circle coordinates mod (2^31 - 1) */
#define M31_ZERO      0x00000000u
#define M31_POS_ONE   0x00000001u
#define M31_NEG_ONE   0x7FFFFFFEu  /* -1 mod (2^31 - 1)   */
#define M31_POS_HALF  0x40000000u  /* +1/2 mod (2^31 - 1) */
#define M31_NEG_HALF  0x3FFFFFFFu  /* -1/2 mod (2^31 - 1) */

/* Domain separation constants (32-bit) */
#define IKEY_DOM_KEY_INIT   0x494B4559u  /* "IKEY" */
#define IKEY_DOM_KEY_FIN    0x55435231u  /* "UCR1" (Unit Circle r=1) */
#define IKEY_DOM_IV_PRESENT 0x49565F31u  /* "IV_1" */
#define IKEY_DOM_IV_ABSENT  0x49565F30u  /* "IV_0" */
#define IKEY_DOM_MAC_INIT   0x4D414331u  /* "MAC1" */
#define IKEY_DOM_MAC_FIN    0x4D414346u  /* "MACF" */
#define IKEY_DOM_SIV_TAG    0x53495654u  /* "SIVT" */

/*
 * Built-in CPU constants: first 16 32-bit hexadecimal words of fractional pi
 * pi = 3.243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89...
 */
static const uint32_t IKEY_PI_HEX_WORDS[IKEY_NUM_ANGLES] = {
    0x243F6A88u, 0x85A308D3u, 0x13198A2Eu, 0x03707344u,
    0xA4093822u, 0x299F31D0u, 0x082EFA98u, 0xEC4E6C89u,
    0x452821E6u, 0x38D01377u, 0xBE5466CFu, 0x34E90C6Cu,
    0xC0AC29B7u, 0xC97C50DDu, 0x3F84D5B5u, 0xB5470917u
};

/*
 * Symbolic Pi Operator Constants (integer part 3 and prime-ratio companions
 * treated as irreducible 32-bit symbolic words rather than float 3.14159...)
 */
#define IKEY_PI_INT_PART   0x00000003u
#define IKEY_PI_SYM_MIX_A  0x3243F6A8u  /* Leading hex digits of pi */
#define IKEY_PI_SYM_MIX_B  0x9E3779B9u  /* Odd golden-step Weyl companion */

/*
 * The 16 Exact Special Angles on the Unit Circle (radius r = 1):
 *   0, pi/6, pi/4, pi/3, pi/2, 2pi/3, 3pi/4, 5pi/6,
 *   pi, 7pi/6, 5pi/4, 4pi/3, 3pi/2, 5pi/3, 7pi/4, 11pi/6
 *
 * Each point (cos, sin) lies in R^2 where R = Z_{2^31 - 1}[sqrt(2), sqrt(3)]
 * with basis (1, sqrt(2), sqrt(3), sqrt(6)) and satisfies X^2 + Y^2 == 1.
 */
static const ikey_angle_spec_t IKEY_UNIT_CIRCLE_16[IKEY_NUM_ANGLES] = {
    /* 0: 0       (0 * pi/12)  cos = +1,        sin = 0         */
    {  0u,  0u, 0x00000000u, "0",
       { { M31_POS_ONE,  M31_ZERO,     M31_ZERO,     M31_ZERO },
         { M31_ZERO,     M31_ZERO,     M31_ZERO,     M31_ZERO } } },

    /* 1: pi/6    (2 * pi/12)  cos = +sqrt(3)/2, sin = +1/2     */
    {  1u,  2u, 0x15555555u, "pi/6",
       { { M31_ZERO,     M31_ZERO,     M31_POS_HALF, M31_ZERO },
         { M31_POS_HALF, M31_ZERO,     M31_ZERO,     M31_ZERO } } },

    /* 2: pi/4    (3 * pi/12)  cos = +sqrt(2)/2, sin = +sqrt(2)/2 */
    {  2u,  3u, 0x20000000u, "pi/4",
       { { M31_ZERO,     M31_POS_HALF, M31_ZERO,     M31_ZERO },
         { M31_ZERO,     M31_POS_HALF, M31_ZERO,     M31_ZERO } } },

    /* 3: pi/3    (4 * pi/12)  cos = +1/2,      sin = +sqrt(3)/2 */
    {  3u,  4u, 0x2AAAAAAAu, "pi/3",
       { { M31_POS_HALF, M31_ZERO,     M31_ZERO,     M31_ZERO },
         { M31_ZERO,     M31_ZERO,     M31_POS_HALF, M31_ZERO } } },

    /* 4: pi/2    (6 * pi/12)  cos = 0,         sin = +1        */
    {  4u,  6u, 0x40000000u, "pi/2",
       { { M31_ZERO,     M31_ZERO,     M31_ZERO,     M31_ZERO },
         { M31_POS_ONE,  M31_ZERO,     M31_ZERO,     M31_ZERO } } },

    /* 5: 2pi/3   (8 * pi/12)  cos = -1/2,      sin = +sqrt(3)/2 */
    {  5u,  8u, 0x55555555u, "2pi/3",
       { { M31_NEG_HALF, M31_ZERO,     M31_ZERO,     M31_ZERO },
         { M31_ZERO,     M31_ZERO,     M31_POS_HALF, M31_ZERO } } },

    /* 6: 3pi/4   (9 * pi/12)  cos = -sqrt(2)/2, sin = +sqrt(2)/2 */
    {  6u,  9u, 0x60000000u, "3pi/4",
       { { M31_ZERO,     M31_NEG_HALF, M31_ZERO,     M31_ZERO },
         { M31_ZERO,     M31_POS_HALF, M31_ZERO,     M31_ZERO } } },

    /* 7: 5pi/6   (10 * pi/12) cos = -sqrt(3)/2, sin = +1/2     */
    {  7u, 10u, 0x6AAAAAAAu, "5pi/6",
       { { M31_ZERO,     M31_ZERO,     M31_NEG_HALF, M31_ZERO },
         { M31_POS_HALF, M31_ZERO,     M31_ZERO,     M31_ZERO } } },

    /* 8: pi      (12 * pi/12) cos = -1,        sin = 0         */
    {  8u, 12u, 0x80000000u, "pi",
       { { M31_NEG_ONE,  M31_ZERO,     M31_ZERO,     M31_ZERO },
         { M31_ZERO,     M31_ZERO,     M31_ZERO,     M31_ZERO } } },

    /* 9: 7pi/6   (14 * pi/12) cos = -sqrt(3)/2, sin = -1/2     */
    {  9u, 14u, 0x95555555u, "7pi/6",
       { { M31_ZERO,     M31_ZERO,     M31_NEG_HALF, M31_ZERO },
         { M31_NEG_HALF, M31_ZERO,     M31_ZERO,     M31_ZERO } } },

    /* 10: 5pi/4  (15 * pi/12) cos = -sqrt(2)/2, sin = -sqrt(2)/2 */
    { 10u, 15u, 0xA0000000u, "5pi/4",
       { { M31_ZERO,     M31_NEG_HALF, M31_ZERO,     M31_ZERO },
         { M31_ZERO,     M31_NEG_HALF, M31_ZERO,     M31_ZERO } } },

    /* 11: 4pi/3  (16 * pi/12) cos = -1/2,      sin = -sqrt(3)/2 */
    { 11u, 16u, 0xAAAAAAAAu, "4pi/3",
       { { M31_NEG_HALF, M31_ZERO,     M31_ZERO,     M31_ZERO },
         { M31_ZERO,     M31_ZERO,     M31_NEG_HALF, M31_ZERO } } },

    /* 12: 3pi/2  (18 * pi/12) cos = 0,         sin = -1        */
    { 12u, 18u, 0xC0000000u, "3pi/2",
       { { M31_ZERO,     M31_ZERO,     M31_ZERO,     M31_ZERO },
         { M31_NEG_ONE,  M31_ZERO,     M31_ZERO,     M31_ZERO } } },

    /* 13: 5pi/3  (20 * pi/12) cos = +1/2,      sin = -sqrt(3)/2 */
    { 13u, 20u, 0xD5555555u, "5pi/3",
       { { M31_POS_HALF, M31_ZERO,     M31_ZERO,     M31_ZERO },
         { M31_ZERO,     M31_ZERO,     M31_NEG_HALF, M31_ZERO } } },

    /* 14: 7pi/4  (21 * pi/12) cos = +sqrt(2)/2, sin = -sqrt(2)/2 */
    { 14u, 21u, 0xE0000000u, "7pi/4",
       { { M31_ZERO,     M31_POS_HALF, M31_ZERO,     M31_ZERO },
         { M31_ZERO,     M31_NEG_HALF, M31_ZERO,     M31_ZERO } } },

    /* 15: 11pi/6 (22 * pi/12) cos = +sqrt(3)/2, sin = -1/2     */
    { 15u, 22u, 0xEAAAAAAAu, "11pi/6",
       { { M31_ZERO,     M31_ZERO,     M31_POS_HALF, M31_ZERO },
         { M31_NEG_HALF, M31_ZERO,     M31_ZERO,     M31_ZERO } } }
};

/* Safe 32-bit rotate-left (handles shift == 0 cleanly without UB) */
static inline uint32_t rol32(uint32_t x, uint32_t r)
{
    uint32_t s = r & 31u;
    return (x << s) | (x >> ((32u - s) & 31u));
}

static inline uint32_t ror32(uint32_t x, uint32_t r)
{
    uint32_t s = r & 31u;
    return (x >> s) | (x << ((32u - s) & 31u));
}

static inline void store_le32(uint8_t out[4], uint32_t v)
{
    out[0] = (uint8_t)(v & 0xFFu);
    out[1] = (uint8_t)((v >> 8) & 0xFFu);
    out[2] = (uint8_t)((v >> 16) & 0xFFu);
    out[3] = (uint8_t)((v >> 24) & 0xFFu);
}

/* --- Exact Mersenne Prime Z_{2^31 - 1} Arithmetic in Pure uint32_t --- */

static inline uint32_t m31_canon(uint32_t x)
{
    uint32_t s = (x & IKEY_M31_PRIME) + (x >> 31);
    return (s + ((s + 1u) >> 31)) & IKEY_M31_PRIME;
}

uint32_t ikey_m31_add(uint32_t a, uint32_t b)
{
    /* a, b in [0, 2^31 - 2] => a + b <= 2^32 - 4, no uint32_t overflow */
    uint32_t s = m31_canon(a) + m31_canon(b);
    s = (s & IKEY_M31_PRIME) + (s >> 31);
    return (s + ((s + 1u) >> 31)) & IKEY_M31_PRIME;
}

uint32_t ikey_m31_sub(uint32_t a, uint32_t b)
{
    uint32_t cb = m31_canon(b);
    return ikey_m31_add(a, IKEY_M31_PRIME - cb);
}

uint32_t ikey_m31_mul(uint32_t a, uint32_t b)
{
    /*
     * Pure 32-bit limb multiplication modulo M = 2^31 - 1 (zero uint64_t):
     *   a = a_hi * 2^16 + a_lo  (a_hi < 2^15, a_lo < 2^16)
     *   b = b_hi * 2^16 + b_lo  (b_hi < 2^15, b_lo < 2^16)
     */
    uint32_t ca   = m31_canon(a);
    uint32_t cb   = m31_canon(b);
    uint32_t a_lo = ca & 0xFFFFu;
    uint32_t a_hi = ca >> 16;
    uint32_t b_lo = cb & 0xFFFFu;
    uint32_t b_hi = cb >> 16;

    uint32_t p0   = a_lo * b_lo;          /* <= 0xFFFE0001 */
    uint32_t p1   = a_lo * b_hi;          /* <= 0x7FFE8001 */
    uint32_t p2   = a_hi * b_lo;          /* <= 0x7FFE8001 */
    uint32_t p3   = a_hi * b_hi;          /* <= 0x3FFF0001 */

    uint32_t r0   = m31_canon(p0);
    uint32_t mid  = p1 + p2;              /* <= 0xFFFD0002 */
    uint32_t m_lo = (mid & 0x7FFFu) << 16;/* < 2^31 - 1    */
    uint32_t m_hi = mid >> 15;            /* < 2^17        */
    uint32_t r3   = p3 << 1;              /* 2^32 == 2 mod (2^31 - 1) */

    return ikey_m31_add(ikey_m31_add(r0, r3), ikey_m31_add(m_lo, m_hi));
}

static inline uint32_t m31_mul2(uint32_t x)
{
    return ikey_m31_add(x, x);
}

static inline uint32_t m31_mul3(uint32_t x)
{
    return ikey_m31_add(ikey_m31_add(x, x), x);
}

static inline uint32_t m31_mul6(uint32_t x)
{
    uint32_t x3 = m31_mul3(x);
    return ikey_m31_add(x3, x3);
}

/* --- Exact Algebraic Ring Z_{2^31 - 1}[sqrt(2), sqrt(3)] Operations --- */

const ikey_angle_spec_t *ikey_get_angle_spec(uint32_t idx)
{
    return &IKEY_UNIT_CIRCLE_16[idx & 15u];
}

ikey_sym_ring_t ikey_ring_add(ikey_sym_ring_t a, ikey_sym_ring_t b)
{
    ikey_sym_ring_t r;
    r.c1 = ikey_m31_add(a.c1, b.c1);
    r.c2 = ikey_m31_add(a.c2, b.c2);
    r.c3 = ikey_m31_add(a.c3, b.c3);
    r.c6 = ikey_m31_add(a.c6, b.c6);
    return r;
}

ikey_sym_ring_t ikey_ring_sub(ikey_sym_ring_t a, ikey_sym_ring_t b)
{
    ikey_sym_ring_t r;
    r.c1 = ikey_m31_sub(a.c1, b.c1);
    r.c2 = ikey_m31_sub(a.c2, b.c2);
    r.c3 = ikey_m31_sub(a.c3, b.c3);
    r.c6 = ikey_m31_sub(a.c6, b.c6);
    return r;
}

ikey_sym_ring_t ikey_ring_mul(ikey_sym_ring_t a, ikey_sym_ring_t b)
{
    ikey_sym_ring_t r;

    /* c1 = a1*b1 + 2*a2*b2 + 3*a3*b3 + 6*a6*b6 */
    uint32_t t11 = ikey_m31_mul(a.c1, b.c1);
    uint32_t t22 = m31_mul2(ikey_m31_mul(a.c2, b.c2));
    uint32_t t33 = m31_mul3(ikey_m31_mul(a.c3, b.c3));
    uint32_t t66 = m31_mul6(ikey_m31_mul(a.c6, b.c6));
    r.c1 = ikey_m31_add(ikey_m31_add(t11, t22), ikey_m31_add(t33, t66));

    /* c2 = a1*b2 + a2*b1 + 3*(a3*b6 + a6*b3) */
    uint32_t u12 = ikey_m31_add(ikey_m31_mul(a.c1, b.c2), ikey_m31_mul(a.c2, b.c1));
    uint32_t u36 = m31_mul3(ikey_m31_add(ikey_m31_mul(a.c3, b.c6), ikey_m31_mul(a.c6, b.c3)));
    r.c2 = ikey_m31_add(u12, u36);

    /* c3 = a1*b3 + a3*b1 + 2*(a2*b6 + a6*b2) */
    uint32_t v13 = ikey_m31_add(ikey_m31_mul(a.c1, b.c3), ikey_m31_mul(a.c3, b.c1));
    uint32_t v26 = m31_mul2(ikey_m31_add(ikey_m31_mul(a.c2, b.c6), ikey_m31_mul(a.c6, b.c2)));
    r.c3 = ikey_m31_add(v13, v26);

    /* c6 = a1*b6 + a6*b1 + a2*b3 + a3*b2 */
    uint32_t w16 = ikey_m31_add(ikey_m31_mul(a.c1, b.c6), ikey_m31_mul(a.c6, b.c1));
    uint32_t w23 = ikey_m31_add(ikey_m31_mul(a.c2, b.c3), ikey_m31_mul(a.c3, b.c2));
    r.c6 = ikey_m31_add(w16, w23);

    return r;
}

ikey_uc_point_t ikey_uc_rotate(ikey_uc_point_t p, uint32_t angle_idx, int clockwise)
{
    const ikey_angle_spec_t *spec = &IKEY_UNIT_CIRCLE_16[angle_idx & 15u];
    ikey_sym_ring_t c = spec->point.x;
    ikey_sym_ring_t s = spec->point.y;
    ikey_uc_point_t out;

    ikey_sym_ring_t xc = ikey_ring_mul(p.x, c);
    ikey_sym_ring_t ys = ikey_ring_mul(p.y, s);
    ikey_sym_ring_t xs = ikey_ring_mul(p.x, s);
    ikey_sym_ring_t yc = ikey_ring_mul(p.y, c);

    if (clockwise) {
        /* Rotation by -theta: (x*cos + y*sin, y*cos - x*sin) */
        out.x = ikey_ring_add(xc, ys);
        out.y = ikey_ring_sub(yc, xs);
    } else {
        /* Rotation by +theta: (x*cos - y*sin, x*sin + y*cos) */
        out.x = ikey_ring_sub(xc, ys);
        out.y = ikey_ring_add(xs, yc);
    }
    return out;
}

int ikey_uc_verify_radius_one(ikey_uc_point_t p)
{
    ikey_sym_ring_t x2  = ikey_ring_mul(p.x, p.x);
    ikey_sym_ring_t y2  = ikey_ring_mul(p.y, p.y);
    ikey_sym_ring_t sum = ikey_ring_add(x2, y2);
    return (sum.c1 == M31_POS_ONE &&
            sum.c2 == M31_ZERO    &&
            sum.c3 == M31_ZERO    &&
            sum.c6 == M31_ZERO) ? 1 : 0;
}

/* --- Symbolic Pi CPU Register & Combination Lock Core --- */

static inline void ikey_inc_counter(uint32_t *lo, uint32_t *hi, uint32_t addend)
{
    uint32_t prev = *lo;
    *lo = prev + addend;
    if (*lo < prev) {
        *hi += 1u;
    }
}

/*
 * Advance the Symbolic Pi CPU Register by special angle idx:
 * Tracks exact discrete pi/12 ticks (mod 24, where 12 == symbolic PI) and
 * mixes the algebraic (a + b_pi * PI) lanes without float approximation.
 */
static inline void ikey_pi_reg_turn(ikey_sym_pi_t *pr, uint32_t angle_idx,
                                    int clockwise, uint32_t salt)
{
    const ikey_angle_spec_t *spec = &IKEY_UNIT_CIRCLE_16[angle_idx & 15u];
    uint32_t ticks = spec->tick24;
    uint32_t wraps = 0u;

    if (clockwise) {
        uint32_t inv_ticks = (IKEY_TICKS_2PI - ticks) % IKEY_TICKS_2PI;
        uint32_t sum = pr->tick24 + inv_ticks;
        wraps = (sum >= IKEY_TICKS_PI) ? 1u : 0u;
        pr->tick24 = sum % IKEY_TICKS_2PI;
        pr->bam32 -= spec->bam32;
    } else {
        uint32_t sum = pr->tick24 + ticks;
        wraps = (sum >= IKEY_TICKS_PI) ? 1u : 0u;
        pr->tick24 = sum % IKEY_TICKS_2PI;
        pr->bam32 += spec->bam32;
    }

    /*
     * Symbolic (a + b_pi * PI) 32-bit state transition:
     * Crossing half-turns injects symbolic PI; salt couples the lock tumblers.
     */
    uint32_t old_a = pr->a;
    uint32_t old_b = pr->b_pi;
    pr->a    = rol32(old_a + (old_b * IKEY_PI_INT_PART) + salt, 7u) ^ spec->bam32;
    pr->b_pi = rol32(old_b + wraps + IKEY_PI_SYM_MIX_A, 13u) + (old_a ^ ticks);
}

/*
 * Fold all 8 exact 31-bit coordinates of the r=1 unit-circle rotor into 4
 * 32-bit words for nonlinear coupling into the 16 ARX combination tumblers.
 */
static inline void ikey_fold_rotor(const ikey_uc_point_t *r, uint32_t out[4])
{
    out[0] = r->x.c1 ^ rol32(r->y.c6, 11u) ^ IKEY_PI_HEX_WORDS[0];
    out[1] = r->x.c2 ^ rol32(r->y.c3, 17u) ^ IKEY_PI_HEX_WORDS[5];
    out[2] = r->x.c3 ^ rol32(r->y.c2, 23u) ^ IKEY_PI_HEX_WORDS[10];
    out[3] = r->x.c6 ^ rol32(r->y.c1,  5u) ^ IKEY_PI_HEX_WORDS[15];
}

/*
 * Single non-commutative Combination Lock Turn:
 *   1. Rotates the exact r=1 unit-circle rotor (when step_rotor != 0)
 *   2. Advances the Symbolic Pi CPU register
 *   3. Engages the nonlinear ARX tumbler catch across adjacent dial slots so
 *      that turn order and direction strictly matter (R-a, L-b != R-b, L-a).
 */
static void ikey_lock_turn(ikey_ctx_t *ctx, uint32_t nibble, int clockwise,
                           uint32_t domain_word, int step_rotor)
{
    uint32_t angle_idx = nibble & 15u;
    uint32_t d0 = ctx->dial_idx & 15u;

    /* Nonlinear tumbler-gated effective angle keeps r=1 while breaking commutativity */
    uint32_t eff_angle = (angle_idx + (ctx->tumblers[d0] & 15u)) & 15u;

    if (step_rotor) {
        ctx->rotor = ikey_uc_rotate(ctx->rotor, eff_angle, clockwise);
    }

    ikey_pi_reg_turn(&ctx->pi_reg, eff_angle, clockwise,
                     ctx->tumblers[d0] ^ domain_word);

    /* Advance dial position around the 16-slot combination wheel */
    uint32_t step = (angle_idx | 1u);
    uint32_t d1   = clockwise ? ((d0 + 16u - (step & 15u)) & 15u)
                              : ((d0 + step) & 15u);
    uint32_t d2   = (d1 + 5u) & 15u;
    uint32_t d3   = (d1 + 11u) & 15u;

    uint32_t r_fold[4];
    ikey_fold_rotor(&ctx->rotor, r_fold);

    /* Quarter-round style ARX tumbler catch */
    uint32_t a = ctx->tumblers[d0] + domain_word + ctx->pi_reg.a;
    uint32_t b = ctx->tumblers[d1] ^ r_fold[eff_angle & 3u];
    uint32_t c = ctx->tumblers[d2] + ctx->pi_reg.b_pi + ctx->turn_count_lo;
    uint32_t d = ctx->tumblers[d3] ^ IKEY_UNIT_CIRCLE_16[eff_angle].bam32;

    a += b; d = rol32(d ^ a, 16u);
    c += d; b = rol32(b ^ c, 12u);
    a += b; d = rol32(d ^ a,  8u);
    c += d; b = rol32(b ^ c,  7u);

    ctx->tumblers[d0] = a;
    ctx->tumblers[d1] = b;
    ctx->tumblers[d2] = c;
    ctx->tumblers[d3] = d;
    ctx->dial_idx     = (d1 ^ (d & 15u)) & 15u;

    ikey_inc_counter(&ctx->turn_count_lo, &ctx->turn_count_hi, 1u);
}

/*
 * Full 16-angle revolution of the combination dial for full-state diffusion
 */
static void ikey_full_revolution(ikey_ctx_t *ctx, uint32_t domain_tag)
{
    uint32_t i;
    for (i = 0u; i < IKEY_NUM_ANGLES; ++i) {
        uint32_t sel = (i ^ (ctx->tumblers[(i + 7u) & 15u] >> 28)) & 15u;
        ikey_lock_turn(ctx, sel, (int)(i & 1u),
                       domain_tag ^ IKEY_PI_HEX_WORDS[i], 1);
    }
}

/* --- Public Key Schedule & Optional IV Implementation --- */

void ikey_key_begin(ikey_ctx_t *ctx)
{
    uint32_t i;
    for (i = 0u; i < IKEY_NUM_ANGLES; ++i) {
        ctx->tumblers[i] = IKEY_PI_HEX_WORDS[i] ^ IKEY_UNIT_CIRCLE_16[i].bam32;
    }

    /* Start on exact angle 0 of the r=1 unit circle: (1, 0) */
    ctx->rotor         = IKEY_UNIT_CIRCLE_16[0].point;
    ctx->pi_reg.a      = IKEY_PI_INT_PART;
    ctx->pi_reg.b_pi   = 1u;            /* 1 * symbolic PI */
    ctx->pi_reg.tick24 = IKEY_TICKS_PI; /* Symbolic pi = 12 * (pi/12) */
    ctx->pi_reg.bam32  = IKEY_BAM_PI;   /* Symbolic pi = 0x80000000   */
    ctx->dial_idx      = 0u;
    ctx->turn_count_lo = 0u;
    ctx->turn_count_hi = 0u;
    ctx->key_bytes_lo  = 0u;
    ctx->key_bytes_hi  = 0u;
    ctx->finalized     = 0u;
}

void ikey_key_absorb(ikey_ctx_t *ctx, const uint8_t *key_chunk, size_t chunk_len)
{
    size_t i;
    if (key_chunk == NULL || chunk_len == 0u) {
        return;
    }

    for (i = 0u; i < chunk_len; ++i) {
        uint32_t kb = (uint32_t)key_chunk[i];
        uint32_t hi = (kb >> 4) & 15u;
        uint32_t lo = kb & 15u;
        uint32_t salt = IKEY_DOM_KEY_INIT ^ (kb * IKEY_PI_SYM_MIX_B) ^ ctx->key_bytes_lo;

        /* Right turn by high nibble, left turn by low nibble */
        ikey_lock_turn(ctx, hi, 0, salt, 1);
        ikey_lock_turn(ctx, lo, 1, rol32(salt, 19u),
                       ((ctx->key_bytes_lo & 1u) == 0u) ? 1 : 0);

        ikey_inc_counter(&ctx->key_bytes_lo, &ctx->key_bytes_hi, 1u);
    }
}

void ikey_key_finalize(ikey_ctx_t *ctx)
{
    /* Mix exact 64-bit absorbed key byte length (stored as two 32-bit words) */
    ctx->tumblers[0]  ^= ctx->key_bytes_lo ^ IKEY_DOM_KEY_FIN;
    ctx->tumblers[8]  ^= ctx->key_bytes_hi ^ rol32(IKEY_DOM_KEY_FIN, 16u);
    ctx->pi_reg.a     += ctx->key_bytes_lo;
    ctx->pi_reg.b_pi  ^= ctx->key_bytes_hi;

    /* Two full combination-wheel revolutions cascade every bit across all lanes */
    ikey_full_revolution(ctx, IKEY_DOM_KEY_FIN);
    ikey_full_revolution(ctx, rol32(IKEY_DOM_KEY_FIN, 11u));
    ctx->finalized = 1u;
}

void ikey_set_iv(ikey_ctx_t *session_ctx, const ikey_ctx_t *key_ctx,
                 const uint8_t *iv, size_t iv_len)
{
    *session_ctx = *key_ctx;
    if (!session_ctx->finalized) {
        ikey_key_finalize(session_ctx);
    }

    if (iv != NULL && iv_len > 0u) {
        size_t i;
        uint32_t iv_lo = 0u;
        uint32_t iv_hi = 0u;

        session_ctx->tumblers[4]  ^= IKEY_DOM_IV_PRESENT;
        session_ctx->tumblers[12] += IKEY_PI_SYM_MIX_A;

        for (i = 0u; i < iv_len; ++i) {
            uint32_t vb   = (uint32_t)iv[i];
            uint32_t salt = IKEY_DOM_IV_PRESENT ^ (vb * IKEY_PI_SYM_MIX_A) ^ iv_lo;
            ikey_lock_turn(session_ctx, (vb >> 4) & 15u, 1, salt, 1);
            ikey_lock_turn(session_ctx, vb & 15u, 0, rol32(salt, 15u),
                           ((i & 1u) == 0u) ? 1 : 0);
            ikey_inc_counter(&iv_lo, &iv_hi, 1u);
        }

        session_ctx->tumblers[2]  ^= iv_lo;
        session_ctx->tumblers[10] ^= iv_hi;
        ikey_full_revolution(session_ctx, IKEY_DOM_IV_PRESENT ^ iv_lo);
        ikey_full_revolution(session_ctx, rol32(IKEY_DOM_IV_PRESENT, 9u) ^ iv_hi);
    } else {
        /* Explicit domain separation when no IV is supplied */
        session_ctx->tumblers[4] ^= IKEY_DOM_IV_ABSENT;
        ikey_full_revolution(session_ctx, IKEY_DOM_IV_ABSENT);
    }
}

void ikey_init(ikey_ctx_t *ctx,
               const uint8_t *key, size_t key_len,
               const uint8_t *iv, size_t iv_len)
{
    ikey_ctx_t base;
    ikey_key_begin(&base);
    ikey_key_absorb(&base, key, key_len);
    ikey_key_finalize(&base);
    ikey_set_iv(ctx, &base, iv, iv_len);
    ikey_zeroize(&base, sizeof(base));
}

/* --- Duplex Unit-Circle Stream Encryption & Decryption --- */

/*
 * Squeeze two independent 8-bit masks (k_xor, k_add) from the current lock
 * state BEFORE absorbing the current byte, so encrypt and decrypt derive
 * identical masks in pure 32-bit integer math.
 */
static inline void ikey_squeeze_byte_masks(const ikey_ctx_t *ctx,
                                           uint8_t *k_xor, uint8_t *k_add)
{
    uint32_t d  = ctx->dial_idx & 15u;
    uint32_t t0 = ctx->tumblers[d];
    uint32_t t1 = ctx->tumblers[(d + 4u) & 15u];
    uint32_t t2 = ctx->tumblers[(d + 8u) & 15u];
    uint32_t t3 = ctx->tumblers[(d + 12u) & 15u];

    uint32_t rx = ctx->rotor.x.c1 ^ rol32(ctx->rotor.x.c2, 7u) ^
                  rol32(ctx->rotor.x.c3, 15u) ^ rol32(ctx->rotor.x.c6, 23u);
    uint32_t ry = ctx->rotor.y.c1 ^ rol32(ctx->rotor.y.c2, 5u) ^
                  rol32(ctx->rotor.y.c3, 13u) ^ rol32(ctx->rotor.y.c6, 21u);

    uint32_t w1 = rol32(t0 + rx, 9u) ^ t2 ^ ctx->pi_reg.a ^ ctx->pi_reg.bam32;
    uint32_t w2 = rol32(t1 + ry, 15u) ^ t3 ^ ctx->pi_reg.b_pi;

    /* Fold 32-bit words cleanly down to bytes */
    w1 ^= (w1 >> 16);
    w1 ^= (w1 >> 8);
    w2 ^= (w2 >> 16);
    w2 += (w2 >> 8);

    *k_xor = (uint8_t)(w1 & 0xFFu);
    *k_add = (uint8_t)(w2 & 0xFFu);
}

/*
 * Duplex plaintext+ciphertext feedback turn:
 * Feeds BOTH plaintext and ciphertext nibbles back into the combination lock
 * tumblers, rotating the exact r=1 algebraic unit-circle rotor every 4 bytes.
 * Identical repeating plaintext signatures ("AAAA...", ELF/HTTP headers, zeros)
 * immediately scramble the lock state and leave zero trace in the ciphertext.
 */
static inline void ikey_duplex_feedback(ikey_ctx_t *ctx, uint8_t p, uint8_t c)
{
    uint32_t mix_byte = (uint32_t)p ^ rol32((uint32_t)c, 4u);
    uint32_t domain   = ((uint32_t)p << 8) | (uint32_t)c | 0x01000000u;
    int do_rotor      = ((ctx->turn_count_lo & 3u) == 0u) ? 1 : 0;

    ikey_lock_turn(ctx, ((uint32_t)p >> 4) ^ ((uint32_t)c & 15u),
                   0, domain ^ IKEY_PI_SYM_MIX_A, do_rotor);
    ikey_lock_turn(ctx, (mix_byte & 15u),
                   1, rol32(domain, 13u) ^ IKEY_PI_SYM_MIX_B, 0);
}

void ikey_encrypt_stream(ikey_ctx_t *ctx, const uint8_t *in, uint8_t *out, size_t len)
{
    size_t i;
    for (i = 0u; i < len; ++i) {
        uint8_t k_xor, k_add;
        uint8_t p = in[i];
        uint8_t c;

        ikey_squeeze_byte_masks(ctx, &k_xor, &k_add);
        c = (uint8_t)(((uint32_t)(p ^ k_xor) + (uint32_t)k_add) & 0xFFu);
        out[i] = c;
        ikey_duplex_feedback(ctx, p, c);
    }
}

void ikey_decrypt_stream(ikey_ctx_t *ctx, const uint8_t *in, uint8_t *out, size_t len)
{
    size_t i;
    for (i = 0u; i < len; ++i) {
        uint8_t k_xor, k_add;
        uint8_t c = in[i];
        uint8_t p;

        ikey_squeeze_byte_masks(ctx, &k_xor, &k_add);
        p = (uint8_t)((((uint32_t)c - (uint32_t)k_add) & 0xFFu) ^ k_xor);
        out[i] = p;
        ikey_duplex_feedback(ctx, p, c);
    }
}

void ikey_encrypt(const uint8_t *key, size_t key_len,
                  const uint8_t *iv, size_t iv_len,
                  const uint8_t *plaintext, uint8_t *ciphertext, size_t len)
{
    ikey_ctx_t ctx;
    ikey_init(&ctx, key, key_len, iv, iv_len);
    ikey_encrypt_stream(&ctx, plaintext, ciphertext, len);
    ikey_zeroize(&ctx, sizeof(ctx));
}

void ikey_decrypt(const uint8_t *key, size_t key_len,
                  const uint8_t *iv, size_t iv_len,
                  const uint8_t *ciphertext, uint8_t *plaintext, size_t len)
{
    ikey_ctx_t ctx;
    ikey_init(&ctx, key, key_len, iv, iv_len);
    ikey_decrypt_stream(&ctx, ciphertext, plaintext, len);
    ikey_zeroize(&ctx, sizeof(ctx));
}

/* --- Keyed Unit-Circle MAC & Synthetic IV (SIV) Mode --- */

void ikey_mac(const ikey_ctx_t *key_ctx,
              const uint8_t *iv, size_t iv_len,
              const uint8_t *data, size_t data_len,
              uint8_t tag_out[IKEY_MAC_BYTES])
{
    ikey_ctx_t mctx;
    size_t i;
    uint32_t len_lo = 0u;
    uint32_t len_hi = 0u;
    uint32_t r_fold[4];
    uint32_t w;

    ikey_set_iv(&mctx, key_ctx, iv, iv_len);
    mctx.tumblers[1]  ^= IKEY_DOM_MAC_INIT;
    mctx.tumblers[9]  += IKEY_DOM_SIV_TAG;

    for (i = 0u; i < data_len; ++i) {
        uint32_t b = (uint32_t)data[i];
        int do_rotor = ((i & 3u) == 0u) ? 1 : 0;
        ikey_lock_turn(&mctx, (b >> 4) & 15u, 0,
                       IKEY_DOM_MAC_INIT ^ b ^ len_lo, do_rotor);
        ikey_lock_turn(&mctx, b & 15u, 1,
                       rol32(IKEY_DOM_MAC_INIT ^ b, 11u) ^ len_hi, 0);
        ikey_inc_counter(&len_lo, &len_hi, 1u);
    }

    mctx.tumblers[3]  ^= len_lo ^ IKEY_DOM_MAC_FIN;
    mctx.tumblers[11] ^= len_hi ^ rol32(IKEY_DOM_MAC_FIN, 17u);
    ikey_full_revolution(&mctx, IKEY_DOM_MAC_FIN);
    ikey_full_revolution(&mctx, rol32(IKEY_DOM_MAC_FIN, 7u));

    ikey_fold_rotor(&mctx.rotor, r_fold);
    for (w = 0u; w < 4u; ++w) {
        uint32_t word = mctx.tumblers[w * 4u] ^
                        rol32(mctx.tumblers[w * 4u + 1u], 7u) ^
                        rol32(mctx.tumblers[w * 4u + 2u], 15u) ^
                        rol32(mctx.tumblers[w * 4u + 3u], 23u) ^
                        r_fold[w] ^
                        ((w & 1u) ? mctx.pi_reg.b_pi : mctx.pi_reg.a);
        store_le32(&tag_out[w * 4u], word);
    }

    ikey_zeroize(&mctx, sizeof(mctx));
}

/* Derive composite SIV session context from base key + optional IV + 16B SIV */
static void ikey_derive_siv_session(ikey_ctx_t *sctx,
                                    const ikey_ctx_t *key_ctx,
                                    const uint8_t *iv, size_t iv_len,
                                    const uint8_t siv_tag[IKEY_SIV_TAG_BYTES])
{
    size_t i;
    ikey_set_iv(sctx, key_ctx, iv, iv_len);
    sctx->tumblers[6] ^= IKEY_DOM_SIV_TAG;
    for (i = 0u; i < IKEY_SIV_TAG_BYTES; ++i) {
        uint32_t b = (uint32_t)siv_tag[i];
        ikey_lock_turn(sctx, (b >> 4) & 15u, 0, IKEY_DOM_SIV_TAG ^ (uint32_t)i, 1);
        ikey_lock_turn(sctx, b & 15u, 1, rol32(IKEY_DOM_SIV_TAG, (uint32_t)i), 0);
    }
    ikey_full_revolution(sctx, IKEY_DOM_SIV_TAG);
}

void ikey_encrypt_siv_ctx(const ikey_ctx_t *key_ctx,
                          const uint8_t *iv, size_t iv_len,
                          const uint8_t *plaintext, size_t len,
                          uint8_t tag_out[IKEY_SIV_TAG_BYTES],
                          uint8_t *ciphertext)
{
    ikey_ctx_t sctx;

    /* Pass 1: derive 16-byte Synthetic IV over the entire plaintext */
    ikey_mac(key_ctx, iv, iv_len, plaintext, len, tag_out);

    /* Pass 2: spin combination lock with SIV and encrypt */
    ikey_derive_siv_session(&sctx, key_ctx, iv, iv_len, tag_out);
    ikey_encrypt_stream(&sctx, plaintext, ciphertext, len);

    ikey_zeroize(&sctx, sizeof(sctx));
}

int ikey_decrypt_siv_ctx(const ikey_ctx_t *key_ctx,
                         const uint8_t *iv, size_t iv_len,
                         const uint8_t tag[IKEY_SIV_TAG_BYTES],
                         const uint8_t *ciphertext, size_t len,
                         uint8_t *plaintext)
{
    ikey_ctx_t sctx;
    uint8_t expected_tag[IKEY_SIV_TAG_BYTES];
    uint32_t diff = 0u;
    size_t i;

    ikey_derive_siv_session(&sctx, key_ctx, iv, iv_len, tag);
    ikey_decrypt_stream(&sctx, ciphertext, plaintext, len);

    /* Recompute SIV over recovered plaintext and compare in constant time */
    ikey_mac(key_ctx, iv, iv_len, plaintext, len, expected_tag);
    for (i = 0u; i < IKEY_SIV_TAG_BYTES; ++i) {
        diff |= (uint32_t)(expected_tag[i] ^ tag[i]);
    }

    ikey_zeroize(&sctx, sizeof(sctx));
    ikey_zeroize(expected_tag, sizeof(expected_tag));

    if (diff != 0u) {
        ikey_zeroize(plaintext, len);
        return -1;
    }
    return 0;
}

void ikey_encrypt_siv(const uint8_t *key, size_t key_len,
                      const uint8_t *iv, size_t iv_len,
                      const uint8_t *plaintext, size_t len,
                      uint8_t tag_out[IKEY_SIV_TAG_BYTES],
                      uint8_t *ciphertext)
{
    ikey_ctx_t kctx;
    ikey_key_begin(&kctx);
    ikey_key_absorb(&kctx, key, key_len);
    ikey_key_finalize(&kctx);
    ikey_encrypt_siv_ctx(&kctx, iv, iv_len, plaintext, len, tag_out, ciphertext);
    ikey_zeroize(&kctx, sizeof(kctx));
}

int ikey_decrypt_siv(const uint8_t *key, size_t key_len,
                     const uint8_t *iv, size_t iv_len,
                     const uint8_t tag[IKEY_SIV_TAG_BYTES],
                     const uint8_t *ciphertext, size_t len,
                     uint8_t *plaintext)
{
    ikey_ctx_t kctx;
    int rc;
    ikey_key_begin(&kctx);
    ikey_key_absorb(&kctx, key, key_len);
    ikey_key_finalize(&kctx);
    rc = ikey_decrypt_siv_ctx(&kctx, iv, iv_len, tag, ciphertext, len, plaintext);
    ikey_zeroize(&kctx, sizeof(kctx));
    return rc;
}

void ikey_zeroize(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0u;
    }
}
