/*
 * Infinikey (IKEY) - Symmetric Cipher on the Exact 32-Bit Integer Unit Circle
 *
 * Core Principles:
 *   1. Strict 32-bit integer arithmetic ONLY (uint32_t, zero floating-point,
 *      zero 64-bit requirement). Compiles cleanly with -mgeneral-regs-only.
 *   2. Exact Unit Circle (radius r = 1) with all 16 special angles:
 *        0, pi/6, pi/4, pi/3, pi/2, 2pi/3, 3pi/4, 5pi/6,
 *        pi, 7pi/6, 5pi/4, 4pi/3, 3pi/2, 5pi/3, 7pi/4, 11pi/6
 *      represented algebraically in Z_{2^31 - 1}[sqrt(2), sqrt(3)] so that
 *      cos^2(theta) + sin^2(theta) == 1 holds identically forever with zero
 *      rounding drift.
 *   3. Symbolic Pi CPU Register: treats pi as an exact symbolic constant
 *      (both in pi/12 discrete ticks where pi == 12, 32-bit Binary Angular
 *      Measurement where pi == 0x80000000, and hexadecimal pi dial constants)
 *      rather than an approximate 3.14159... floating-point value.
 *   4. Rotary Combination Lock Key Schedule: supports an UNLIMITED key size
 *      (from 0 bytes to gigabytes via streaming absorption) and an OPTIONAL IV
 *      (also unlimited length), plus an optional Synthetic IV (SIV) mode that
 *      achieves full-message diffusion and authentication even without an IV.
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef IKEY_H
#define IKEY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Constants */
#define IKEY_NUM_ANGLES     16u
#define IKEY_BLOCK_BYTES    16u
#define IKEY_SIV_TAG_BYTES  16u
#define IKEY_MAC_BYTES      16u
#define IKEY_M31_PRIME      0x7FFFFFFFu  /* Mersenne prime 2^31 - 1 */
#define IKEY_M31_INV2       0x40000000u  /* 2^-1 mod (2^31 - 1) == 2^30 */
#define IKEY_BAM_PI         0x80000000u  /* Exact symbolic pi in 32-bit BAM */
#define IKEY_TICKS_PI       12u          /* Exact symbolic pi in pi/12 units */
#define IKEY_TICKS_2PI      24u          /* Full unit circle in pi/12 units */

/*
 * Exact algebraic element in R = Z_{2^31 - 1}[sqrt(2), sqrt(3)]:
 *   val = c1 + c2*sqrt(2) + c3*sqrt(3) + c6*sqrt(6)  (mod 2^31 - 1)
 * All 16 special unit-circle cosines and sines live inside this exact 32-bit
 * integer ring with zero floating-point approximation.
 */
typedef struct ikey_sym_ring {
    uint32_t c1;  /* Rational / integer basis (1)       */
    uint32_t c2;  /* Irrational basis sqrt(2)           */
    uint32_t c3;  /* Irrational basis sqrt(3)           */
    uint32_t c6;  /* Product basis sqrt(6) = sqrt(2*3)  */
} ikey_sym_ring_t;

/*
 * Point (X, Y) = (cos theta, sin theta) on the exact unit circle X^2 + Y^2 = 1
 */
typedef struct ikey_uc_point {
    ikey_sym_ring_t x;
    ikey_sym_ring_t y;
} ikey_uc_point_t;

/*
 * Symbolic Pi CPU Register:
 * Represents values of the form (a + b * PI_SYMBOL) in 32-bit integer space
 * alongside exact discrete pi/12 unit-circle ticks and 32-bit BAM angle.
 */
typedef struct ikey_sym_pi {
    uint32_t a;         /* Rational integer lane                   */
    uint32_t b_pi;      /* Symbolic coefficient of PI              */
    uint32_t tick24;    /* Exact angle mod 24 in units of pi/12    */
    uint32_t bam32;     /* 32-bit Binary Angular Measurement angle */
} ikey_sym_pi_t;

/*
 * Descriptor for one of the 16 exact special angles of the unit circle
 */
typedef struct ikey_angle_spec {
    uint32_t        index;    /* 0..15 (4-bit nibble)             */
    uint32_t        tick24;   /* Exact multiple of pi/12 (0..22)  */
    uint32_t        bam32;    /* Closest 32-bit BAM angle         */
    const char     *name;     /* Symbolic radian label, e.g. pi/6 */
    ikey_uc_point_t point;    /* Exact (cos, sin) in R^2          */
} ikey_angle_spec_t;

/*
 * Infinikey (IKEY) Combination Lock State
 */
typedef struct ikey_ctx {
    uint32_t        tumblers[IKEY_NUM_ANGLES]; /* 16 32-bit ARX lock tumblers */
    ikey_uc_point_t rotor;                     /* Exact r=1 unit-circle rotor */
    ikey_sym_pi_t   pi_reg;                    /* Symbolic Pi CPU register    */
    uint32_t        dial_idx;                  /* Current tumbler index 0..15 */
    uint32_t        turn_count_lo;             /* 32-bit low turn counter     */
    uint32_t        turn_count_hi;             /* 32-bit high turn counter    */
    uint32_t        key_bytes_lo;              /* Absorbed key length (low)   */
    uint32_t        key_bytes_hi;              /* Absorbed key length (high)  */
    uint32_t        finalized;                 /* State readiness flag        */
} ikey_ctx_t;

/* --- Exact 32-Bit Unit Circle & Symbolic Pi Algebra API --- */

/* Return descriptor for special unit-circle angle idx (0..15) */
const ikey_angle_spec_t *ikey_get_angle_spec(uint32_t idx);

/* Exact ring operations in Z_{2^31 - 1}[sqrt(2), sqrt(3)] */
uint32_t        ikey_m31_add(uint32_t a, uint32_t b);
uint32_t        ikey_m31_sub(uint32_t a, uint32_t b);
uint32_t        ikey_m31_mul(uint32_t a, uint32_t b);
ikey_sym_ring_t ikey_ring_add(ikey_sym_ring_t a, ikey_sym_ring_t b);
ikey_sym_ring_t ikey_ring_sub(ikey_sym_ring_t a, ikey_sym_ring_t b);
ikey_sym_ring_t ikey_ring_mul(ikey_sym_ring_t a, ikey_sym_ring_t b);

/* Rotate point p on the exact unit circle by special angle idx (ccw or cw) */
ikey_uc_point_t ikey_uc_rotate(ikey_uc_point_t p, uint32_t angle_idx, int clockwise);

/* Verify algebraic unit-circle invariant: X^2 + Y^2 == (1, 0, 0, 0) */
int ikey_uc_verify_radius_one(ikey_uc_point_t p);

/* --- Streaming Unlimited-Key & Optional-IV Combination Lock API --- */

/* Seed context with the built-in Symbolic Pi dial constants */
void ikey_key_begin(ikey_ctx_t *ctx);

/* Absorb key chunk of any length; call repeatedly for gigabyte/stream keys */
void ikey_key_absorb(ikey_ctx_t *ctx, const uint8_t *key_chunk, size_t chunk_len);

/* Lock in the absorbed key with full-circle combination-lock revolutions */
void ikey_key_finalize(ikey_ctx_t *ctx);

/* Clone a finalized key context and apply an optional IV (NULL/0 = no IV) */
void ikey_set_iv(ikey_ctx_t *session_ctx, const ikey_ctx_t *key_ctx,
                 const uint8_t *iv, size_t iv_len);

/* One-shot initialization with arbitrary-length key and optional IV */
void ikey_init(ikey_ctx_t *ctx,
               const uint8_t *key, size_t key_len,
               const uint8_t *iv, size_t iv_len);

/* --- Symmetric Encryption, Decryption & SIV Modes --- */

/*
 * Duplex Stream-Chained Encryption / Decryption (in-place safe: out == in).
 * Erases repeating plaintext signatures via continuous plaintext+ciphertext
 * tumbler feedback across the message.
 */
void ikey_encrypt_stream(ikey_ctx_t *ctx, const uint8_t *in, uint8_t *out, size_t len);
void ikey_decrypt_stream(ikey_ctx_t *ctx, const uint8_t *in, uint8_t *out, size_t len);

/* One-shot convenience wrappers with unlimited key and optional IV */
void ikey_encrypt(const uint8_t *key, size_t key_len,
                  const uint8_t *iv, size_t iv_len,
                  const uint8_t *plaintext, uint8_t *ciphertext, size_t len);

void ikey_decrypt(const uint8_t *key, size_t key_len,
                  const uint8_t *iv, size_t iv_len,
                  const uint8_t *ciphertext, uint8_t *plaintext, size_t len);

/*
 * Keyed 128-bit (16-byte) authentication / SIV tag over arbitrary input.
 */
void ikey_mac(const ikey_ctx_t *key_ctx,
              const uint8_t *iv, size_t iv_len,
              const uint8_t *data, size_t data_len,
              uint8_t tag_out[IKEY_MAC_BYTES]);

/*
 * Synthetic IV (SIV) Authenticated Encryption / Decryption:
 * Even when iv == NULL, derives a 16-byte synthetic IV from the entire
 * plaintext so flipping 1 bit anywhere in the file avalanches across EVERY
 * byte of ciphertext, and verifies authenticity on decryption.
 * Returns 0 on valid tag, -1 on authentication failure (zeroizing plaintext).
 */
void ikey_encrypt_siv_ctx(const ikey_ctx_t *key_ctx,
                          const uint8_t *iv, size_t iv_len,
                          const uint8_t *plaintext, size_t len,
                          uint8_t tag_out[IKEY_SIV_TAG_BYTES],
                          uint8_t *ciphertext);

int ikey_decrypt_siv_ctx(const ikey_ctx_t *key_ctx,
                         const uint8_t *iv, size_t iv_len,
                         const uint8_t tag[IKEY_SIV_TAG_BYTES],
                         const uint8_t *ciphertext, size_t len,
                         uint8_t *plaintext);

void ikey_encrypt_siv(const uint8_t *key, size_t key_len,
                      const uint8_t *iv, size_t iv_len,
                      const uint8_t *plaintext, size_t len,
                      uint8_t tag_out[IKEY_SIV_TAG_BYTES],
                      uint8_t *ciphertext);

int ikey_decrypt_siv(const uint8_t *key, size_t key_len,
                     const uint8_t *iv, size_t iv_len,
                     const uint8_t tag[IKEY_SIV_TAG_BYTES],
                     const uint8_t *ciphertext, size_t len,
                     uint8_t *plaintext);

/* Securely wipe context memory */
void ikey_zeroize(void *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* IKEY_H */
