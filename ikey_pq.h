/*
 * ikey_pq.h - Post-Quantum Hybrid Key Encapsulation (`--pq` / `--lattice`)
 *             Combining Warped-Tangent + Cyclotomic Unit-Circle Module-LWE
 *
 * Construction (`IKEY-PQTAN-768`):
 *   Pairs the 255-bit Circular Edwards Warped-Tangent trapdoor with a
 *   NIST Category-3 (`ML-KEM-768`-parameterized) Module-LWE trapdoor over the
 *   512-th roots-of-unity cyclotomic unit-circle ring:
 *
 *       R_q = Z_{3329}[X] / (X^256 + 1),   rank k = 3,   CBD_eta = 2
 *
 *   Hardened with the Fujisaki-Okamoto (`FO`) implicit-rejection IND-CCA2
 *   transform and an X-Wing-style dual-PRF combiner (`IHASH-512`), then used
 *   to encapsulate + `IKEY-SIV`-authenticate arbitrary-length `IKEY` keys
 *   (up to 1 MiB and beyond).
 *
 *   Strictly 32-bit unsigned integer arithmetic (`uint32_t`, `-mgeneral-regs-only`,
 *   branchless constant-time reduction mod 3329, zero floats, zero `uint64_t`).
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef IKEY_PQ_H
#define IKEY_PQ_H

#include "ikey.h"
#include "ikey_tan.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Cyclotomic Unit-Circle Module-LWE Parameters (ML-KEM-768 / Category 3) */
#define IKEY_PQ_N               256u
#define IKEY_PQ_Q               3329u
#define IKEY_PQ_K               3u
#define IKEY_PQ_POLY_BYTES      384u  /* 256 * 12 bits / 8 = 384 bytes       */
#define IKEY_PQ_VEC_BYTES       (IKEY_PQ_K * IKEY_PQ_POLY_BYTES) /* 1152 B   */

/* Hybrid Public Key: [32B pk_tan][32B rho_A][1152B t_vec] = 1,216 bytes */
#define IKEY_PQ_PUBKEY_BYTES    (IKEY_TAN_PUBKEY_BYTES + 32u + IKEY_PQ_VEC_BYTES)

/* Hybrid Private Key: [32B sk_tan][1152B s_vec][1184B pk_mlwe][32B z_fo] = 2,400 bytes */
#define IKEY_PQ_PRIVKEY_BYTES   (IKEY_TAN_PRIVKEY_BYTES + IKEY_PQ_VEC_BYTES + \
                                 (32u + IKEY_PQ_VEC_BYTES) + 32u)

/* MLWE Ciphertext: [1152B u_vec][384B v_poly] = 1,536 bytes */
#define IKEY_PQ_CT_BYTES        (IKEY_PQ_VEC_BYTES + IKEY_PQ_POLY_BYTES)

/* Total Hybrid Envelope Overhead: [32B ephem_tan][1536B ct_pq][16B SIV] = 1,584 bytes */
#define IKEY_PQ_SEAL_OVERHEAD   (IKEY_TAN_PUBKEY_BYTES + IKEY_PQ_CT_BYTES + IKEY_SIV_TAG_BYTES)

/*
 * Generate a Post-Quantum Hybrid (`Warped-Tangent + Unit-Circle Module-LWE`)
 * keypair deterministically from arbitrary-length CSPRNG seed material.
 */
void ikey_pq_keygen_from_seed(const uint8_t *seed, size_t seed_len,
                              uint8_t priv_out[IKEY_PQ_PRIVKEY_BYTES],
                              uint8_t pub_out[IKEY_PQ_PUBKEY_BYTES]);

/*
 * Post-Quantum Hybrid Up-to-MB Key Encapsulation (`--pq` / `--lattice`):
 * Wraps `key_data` (`key_data_len` bytes, e.g. 1 MiB) under `recipient_pub`
 * using BOTH an ephemeral Warped-Tangent key share AND an IND-CCA2 Module-LWE
 * encapsulation, authenticated with `IKEY-SIV`.
 * Output buffer `sealed_out` has length `key_data_len + IKEY_PQ_SEAL_OVERHEAD`.
 * Returns 0 on success, -1 if `recipient_pub` is invalid or non-canonical.
 */
int ikey_pq_seal_key(const uint8_t recipient_pub[IKEY_PQ_PUBKEY_BYTES],
                     const uint8_t *ephem_seed, size_t ephem_seed_len,
                     const uint8_t *key_data, size_t key_data_len,
                     uint8_t *sealed_out);

/*
 * Recipient Post-Quantum Hybrid Decapsulation:
 * Performs constant-time Fujisaki-Okamoto re-encryption verification on the
 * Module-LWE ciphertext + Warped-Tangent decapsulation + constant-time
 * `IKEY-SIV` tag verification before releasing `key_data_out`.
 * Returns 0 on success, -1 on tampered ciphertext or invalid key.
 */
int ikey_pq_open_key(const uint8_t recipient_priv[IKEY_PQ_PRIVKEY_BYTES],
                     const uint8_t recipient_pub[IKEY_PQ_PUBKEY_BYTES],
                     const uint8_t *sealed_in, size_t sealed_len,
                     uint8_t *key_data_out);

#ifdef __cplusplus
}
#endif

#endif /* IKEY_PQ_H */
