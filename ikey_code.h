/*
 * ikey_code.h - Strict 32-Bit Integer Unit-Circle Code-Based KEM (`IKEY-CODE-HQC256`)
 *
 * Non-Lattice Post-Quantum Diversity (NIST Category 5 / HQC-256 Parameters):
 *   Security reduces to the binary Quasi-Cyclic Syndrome Decoding (QCSD)
 *   problem in F_2[X] / (X^57637 - 1) — completely outside Euclidean lattices
 *   and therefore structurally immune to Shor's algorithm AND all lattice
 *   algorithms (including Anthropic's 2026 structured-lattice papers).
 *
 * Unit-Circle Multi-Lap Winding Expansion:
 *   To scale from 4-bit special angles on the r = 1 unit circle to 57,637-bit
 *   (7,205-byte) quasi-cyclic binary codewords and sparse weight-w supports,
 *   `ikey_uc_lap_expand()` takes closed 2*pi round trips (24 exact pi/12 ticks
 *   per lap) around the SAME radius-1 unit circle in Z_{2^31-1}[sqrt(2),sqrt(3)].
 *   Every lap preserves X^2 + Y^2 == (1,0,0,0) identically while incrementing
 *   the winding lap counter to emit 64 fresh bytes (512 bits) per full orbit.
 *
 * Error-Correcting Code (DFR < 2^-256):
 *   Concatenated Outer Reed-Solomon [90, 32, 59] over F_{2^8} (corrects up to
 *   29 byte errors, branchless constant-time Berlekamp-Massey + Chien + Forney)
 *   with Inner 5x-Duplicated Reed-Muller RM(1, 7) decoded via integer FWHT
 *   (90 * 5 * 128 = 57,600 bits <= 57,637 bits), hardened with FO implicit
 *   rejection for IND-CCA2 security.
 *
 *   Strictly 32-bit unsigned integer arithmetic (`uint32_t`, `-mgeneral-regs-only`,
 *   zero floats, zero `uint64_t`, zero secret-indexed lookup tables).
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef IKEY_CODE_H
#define IKEY_CODE_H

#include "ikey.h"

#ifdef __cplusplus
extern "C" {
#endif

/* HQC-256 / NIST Category-5 Binary Cyclic Ring Parameters */
#define IKEY_CODE_N              57637u  /* Prime bit length of F_2[X]/(X^N - 1) */
#define IKEY_CODE_WORDS          1802u   /* ceil(57637 / 32)                     */
#define IKEY_CODE_VEC_BYTES      7205u   /* ceil(57637 / 8)                      */
#define IKEY_CODE_W              131u    /* Secret (x, y) Hamming weight         */
#define IKEY_CODE_WR             149u    /* Ephemeral (r1, r2) Hamming weight    */
#define IKEY_CODE_WE             149u    /* Error e Hamming weight               */
#define IKEY_CODE_LAP_BYTES      64u     /* 512 bits emitted per 2*pi round trip */

/* Concatenated RS[90,32,59] + 5x RM(1,7) Code Parameters */
#define IKEY_CODE_RS_N           90u
#define IKEY_CODE_RS_K           32u
#define IKEY_CODE_RS_T           29u     /* Max correctable RS byte errors       */
#define IKEY_CODE_RM_MULT        5u      /* Duplication factor of RM(1, 7)       */
#define IKEY_CODE_MSG_BYTES      32u
#define IKEY_CODE_SS_BYTES       32u
#define IKEY_CODE_SEED_BYTES     32u

/* Public Key: [32B seed_h][7205B s = x + h*y] = 7,237 bytes */
#define IKEY_CODE_PUBKEY_BYTES   (IKEY_CODE_SEED_BYTES + IKEY_CODE_VEC_BYTES)

/* Private Key: [32B seed_xy][32B z_fo][7237B pk] = 7,301 bytes */
#define IKEY_CODE_PRIVKEY_BYTES  (32u + 32u + IKEY_CODE_PUBKEY_BYTES)

/* Ciphertext: [7205B u][7205B v][32B salt] = 14,442 bytes */
#define IKEY_CODE_CT_BYTES       (IKEY_CODE_VEC_BYTES + IKEY_CODE_VEC_BYTES + 32u)

/*
 * Unit-Circle Multi-Lap Round-Trip Bit/Byte Expander:
 *   Expands `seed` into `out_len` bytes by taking ceil(out_len / 64) closed
 *   2*pi round trips (24 exact pi/12 ticks each) around the exact r = 1 unit
 *   circle in Z_{2^31 - 1}[sqrt(2), sqrt(3)].
 *   If `laps_out != NULL`, writes the exact number of 2*pi round trips taken.
 *   If `final_rotor_out != NULL`, writes the final r = 1 rotor point so
 *   callers can verify `ikey_uc_verify_radius_one(*final_rotor_out) == 1`.
 */
void ikey_uc_lap_expand(const uint8_t *domain, size_t domain_len,
                        const uint8_t *seed, size_t seed_len,
                        uint8_t *out, size_t out_len,
                        uint32_t *laps_out,
                        ikey_uc_point_t *final_rotor_out);

/* Concatenated RS[90,32,59] + 5x RM(1,7) encode/decode helpers (also testable) */
void ikey_code_ecc_encode(uint32_t cw_out[IKEY_CODE_WORDS],
                          const uint8_t msg[IKEY_CODE_MSG_BYTES]);
void ikey_code_ecc_decode(uint8_t msg_out[IKEY_CODE_MSG_BYTES],
                          const uint32_t noisy_in[IKEY_CODE_WORDS]);

/* Generate Unit-Circle HQC-256 keypair from seed material. Returns 0 or -1. */
int ikey_code_keygen_from_seed(const uint8_t *seed, size_t seed_len,
                               uint8_t priv_out[IKEY_CODE_PRIVKEY_BYTES],
                               uint8_t pub_out[IKEY_CODE_PUBKEY_BYTES]);

/* IND-CCA2 Encapsulation: outputs 14,442-byte ciphertext and 32-byte shared secret. */
int ikey_code_encap(const uint8_t pub[IKEY_CODE_PUBKEY_BYTES],
                    const uint8_t m_seed[IKEY_CODE_MSG_BYTES],
                    const uint8_t salt_in[32],
                    uint8_t ct_out[IKEY_CODE_CT_BYTES],
                    uint8_t ss_out[IKEY_CODE_SS_BYTES]);

/* IND-CCA2 Decapsulation with constant-time FO re-encryption & implicit rejection. */
int ikey_code_decap(const uint8_t priv[IKEY_CODE_PRIVKEY_BYTES],
                    const uint8_t ct[IKEY_CODE_CT_BYTES],
                    uint8_t ss_out[IKEY_CODE_SS_BYTES]);

#ifdef __cplusplus
}
#endif

#endif /* IKEY_CODE_H */
