/*
 * ikey_lwe.h - Strict 32-Bit Integer Unstructured LWE KEM (`IKEY-ULWE-1344`)
 *
 * Security Rationale (Post-Anthropic 2026 Lattice Research):
 *   Unlike structured Ring-LWE / Module-LWE over power-of-two cyclotomic rings,
 *   plain unstructured LWE has NO ring or module algebra (n_ring = 1) and is
 *   provably immune to the canonical-filtration / Weyl-module quantum algorithm
 *   of Anthropic's lead paper (Paper 1, Sec. 9.6 & Remark 1.6), while its
 *   theoretical foundation is strengthened by companion Papers 2-4 (worst-case
 *   search SVP -> LWE, quantum SIVP equivalence, classical O~(n)-GapSVP PKE).
 *
 * Parameterization (FrodoKEM-1344 / NIST Category 5):
 *   n = 1344, n_bar = m_bar = 8, q = 2^16 = 65536, B = 4 bits/entry (256-bit
 *   shared message), rounded discrete Gaussian chi (sigma = 1.4, support [-6,6],
 *   DFR < 2^-252), hardened with Fujisaki-Okamoto implicit-rejection IND-CCA2.
 *
 *   Strictly 32-bit unsigned integer arithmetic (`uint32_t`, `-mgeneral-regs-only`,
 *   zero floats, zero `uint64_t`, branchless constant-time CDF sampling).
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef IKEY_LWE_H
#define IKEY_LWE_H

#include "ikey.h"

#ifdef __cplusplus
extern "C" {
#endif

#define IKEY_LWE_N              1344u
#define IKEY_LWE_NBAR           8u
#define IKEY_LWE_Q              65536u  /* 2^16: reduction is `& 0xFFFFu` */
#define IKEY_LWE_B_BITS         4u      /* 8 * 8 * 4 = 256 message bits   */

#define IKEY_LWE_SEED_BYTES     32u
#define IKEY_LWE_MSG_BYTES      32u
#define IKEY_LWE_SS_BYTES       32u
#define IKEY_LWE_MAT_B_BYTES    (IKEY_LWE_N * IKEY_LWE_NBAR * 2u)       /* 21,504 B */
#define IKEY_LWE_C1_BYTES       (IKEY_LWE_NBAR * IKEY_LWE_N * 2u)       /* 21,504 B */
#define IKEY_LWE_C2_BYTES       (IKEY_LWE_NBAR * IKEY_LWE_NBAR * 2u)    /*    128 B */

/* Public Key: [32B seed_A][21,504B B = A*S + E] = 21,536 bytes */
#define IKEY_LWE_PUBKEY_BYTES   (IKEY_LWE_SEED_BYTES + IKEY_LWE_MAT_B_BYTES)

/* Private Key: [32B z_fo][21,504B S^T][21,536B pk] = 43,072 bytes */
#define IKEY_LWE_PRIVKEY_BYTES  (32u + IKEY_LWE_MAT_B_BYTES + IKEY_LWE_PUBKEY_BYTES)

/* Ciphertext: [21,504B C1][128B C2] = 21,632 bytes */
#define IKEY_LWE_CT_BYTES       (IKEY_LWE_C1_BYTES + IKEY_LWE_C2_BYTES)

/* Generate unstructured LWE-1344 keypair from seed material. Returns 0 or -1. */
int ikey_lwe_keygen_from_seed(const uint8_t *seed, size_t seed_len,
                              uint8_t priv_out[IKEY_LWE_PRIVKEY_BYTES],
                              uint8_t pub_out[IKEY_LWE_PUBKEY_BYTES]);

/* IND-CCA2 Encapsulation: outputs 21,632-byte ciphertext and 32-byte shared secret. */
int ikey_lwe_encap(const uint8_t pub[IKEY_LWE_PUBKEY_BYTES],
                   const uint8_t mu_seed[IKEY_LWE_MSG_BYTES],
                   uint8_t ct_out[IKEY_LWE_CT_BYTES],
                   uint8_t ss_out[IKEY_LWE_SS_BYTES]);

/* IND-CCA2 Decapsulation with constant-time FO re-encryption & implicit rejection. */
int ikey_lwe_decap(const uint8_t priv[IKEY_LWE_PRIVKEY_BYTES],
                   const uint8_t ct[IKEY_LWE_CT_BYTES],
                   uint8_t ss_out[IKEY_LWE_SS_BYTES]);

#ifdef __cplusplus
}
#endif

#endif /* IKEY_LWE_H */
