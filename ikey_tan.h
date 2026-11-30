/*
 * ikey_tan.h - Asymmetric Warped-Tangent Key Exchange & MB-Scale Key Transport
 *              for Infinikey (IKEY)
 *
 * Mathematical Foundation:
 *   Operates on the Circular Edwards ("Warped Unit Circle") curve isomorphic
 *   to Curve25519/Ed25519 over the prime field F_{2^255 - 19}:
 *
 *       x^2 + y^2 == 1 + d * x^2 * y^2   (mod 2^255 - 19)
 *       where d = +121665 / 121666       (mod 2^255 - 19)
 *
 *   Setting tau = tan(theta) = x / y (represented projectively as [X : Y] so
 *   vertical asymptotes Y == 0 never divide by zero), angle addition obeys
 *   the exact Warped-Tangent Law:
 *
 *       tan(a (+) b) = ( (tan a + tan b) / (1 - tan a * tan b) )
 *                    * ( (1 - d*x1*x2*y1*y2) / (1 + d*x1*x2*y1*y2) )
 *
 *   Implemented in STRICT 32-bit integer arithmetic (32 x 8-bit limbs stored
 *   in uint32_t; zero floats, zero FPU/SIMD, zero uint64_t).
 *
 *   Supports exchanging and encapsulating IKEY symmetric keys of ANY size
 *   (tested at 1 MB = 1,048,576 bytes and beyond).
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef IKEY_TAN_H
#define IKEY_TAN_H

#include "ikey.h"

#ifdef __cplusplus
extern "C" {
#endif

#define IKEY_TAN_SCALAR_BYTES  32u
#define IKEY_TAN_PUBKEY_BYTES  32u  /* Encoded tangent tau = x/y + sign(y) */
#define IKEY_TAN_PRIVKEY_BYTES 32u
#define IKEY_TAN_SEAL_OVERHEAD (IKEY_TAN_PUBKEY_BYTES + IKEY_SIV_TAG_BYTES)

/* 255-bit field element mod (2^255 - 19) in 32 x 8-bit uint32_t limbs */
typedef struct ikey_fe255 {
    uint32_t v[32];
} ikey_fe255_t;

/* Extended projective point (X : Y : Z : T) on x^2 + y^2 = 1 + d*x^2*y^2 */
typedef struct ikey_tan_point {
    ikey_fe255_t X;  /* Numerator of sin(theta) & projective tan = X/Y */
    ikey_fe255_t Y;  /* Numerator of cos(theta) & denominator of tan   */
    ikey_fe255_t Z;  /* Common projective scale                        */
    ikey_fe255_t T;  /* Cross product X*Y / Z                          */
} ikey_tan_point_t;

/* --- Low-Level Tangent Curve Primitives (Exposed for Verification) --- */

/* Load canonical Circular-Edwards base generator G (prime order l ~ 2^252) */
void ikey_tan_basepoint(ikey_tan_point_t *G);

/* Unified complete warped-tangent point addition P3 = P1 (+) P2 */
void ikey_tan_point_add(ikey_tan_point_t *out,
                        const ikey_tan_point_t *p1,
                        const ikey_tan_point_t *p2);

/* Constant-time 255-bit scalar multiplication out = scalar * P */
void ikey_tan_scalarmult(ikey_tan_point_t *out,
                         const uint8_t scalar[IKEY_TAN_SCALAR_BYTES],
                         const ikey_tan_point_t *P);

/* Verify point lies on x^2 + y^2 == 1 + d*x^2*y^2 (mod 2^255 - 19) */
int ikey_tan_verify_on_curve(const ikey_tan_point_t *P);

/* Extract normalized affine tangent tau = x * y^-1 (mod 2^255 - 19) */
void ikey_tan_extract_ratio(uint8_t tau_le32[32], const ikey_tan_point_t *P);

/* Canonical 32-byte point compression/decompression & identity check */
void ikey_tan_point_encode(uint8_t out[IKEY_TAN_PUBKEY_BYTES], const ikey_tan_point_t *P);
int  ikey_tan_point_decode(ikey_tan_point_t *P, const uint8_t in[IKEY_TAN_PUBKEY_BYTES]);
int  ikey_tan_point_is_identity(const ikey_tan_point_t *P);

/*
 * Verify the algebraic Warped-Tangent Addition Theorem directly on P1, P2:
 *   tan(P1 (+) P2) == ((tan1 + tan2)/(1 - tan1*tan2)) * ((1 - d*p)/(1 + d*p))
 * Returns 1 if exact mod (2^255 - 19), 0 otherwise.
 */
int ikey_tan_verify_addition_law(const ikey_tan_point_t *p1,
                                 const ikey_tan_point_t *p2);

/* --- Public-Key & Ephemeral MB-Scale IKEY Key Encapsulation API --- */

/*
 * Derive a clamped 256-bit private scalar & 32-byte Warped-Tangent public key
 * from arbitrary-length seed entropy (e.g. 64 bytes from /dev/urandom).
 * For forward secrecy in TLS-style protocols, generate ephemeral recipient
 * keypairs per session and zeroize private keys immediately after opening.
 */
void ikey_tan_keygen_from_seed(const uint8_t *seed, size_t seed_len,
                               uint8_t priv_out[IKEY_TAN_PRIVKEY_BYTES],
                               uint8_t pub_out[IKEY_TAN_PUBKEY_BYTES]);

/*
 * Workflow A - Asymmetric Up-to-MB IKEY Key Encapsulation (Sender -> Recipient):
 * Wraps an arbitrary-length secret IKEY key (e.g., a 1 MB true-random key!)
 * under `recipient_pub` using a one-time ephemeral Warped-Tangent keypair
 * derived from `ephem_seed` + authenticated IKEY-SIV encryption.
 *
 * Output buffer `sealed_out` has length `key_data_len + IKEY_TAN_SEAL_OVERHEAD`
 * (48 bytes overhead: 32-byte ephemeral tangent pubkey + 16-byte SIV auth tag).
 * Returns 0 on success, -1 if `recipient_pub` is invalid or low-order.
 */
int ikey_tan_seal_key(const uint8_t recipient_pub[IKEY_TAN_PUBKEY_BYTES],
                      const uint8_t *ephem_seed, size_t ephem_seed_len,
                      const uint8_t *key_data, size_t key_data_len,
                      uint8_t *sealed_out);

/*
 * Recipient decapsulation of an asymmetrically transported up-to-MB IKEY key.
 * Verifies the 16-byte SIV authentication tag in constant time before
 * releasing the unwrapped MB-scale IKEY key.
 * Returns 0 on success, -1 on invalid ephemeral key or authentication failure.
 */
int ikey_tan_open_key(const uint8_t recipient_priv[IKEY_TAN_PRIVKEY_BYTES],
                      const uint8_t recipient_pub[IKEY_TAN_PUBKEY_BYTES],
                      const uint8_t *sealed_in, size_t sealed_len,
                      uint8_t *key_data_out);

#ifdef __cplusplus
}
#endif

#endif /* IKEY_TAN_H */
