/*
 * ikey_pq.h - Crypto-Agile Post-Quantum Hybrid Key Encapsulation Suite
 *
 * Provides both the legacy `IKEY-PQTAN-768` API and a self-describing
 * Crypto-Agile V2 API (`"IKPQ"` 8-byte headers) supporting five profiles:
 *
 *   1. IKEY_PQ_PROFILE_MLWE768  (0x01): Warped-Tangent + Module-LWE-768 (k=3, Cat-3)
 *   2. IKEY_PQ_PROFILE_MLWE1024 (0x02): Warped-Tangent + Module-LWE-1024 (k=4, Cat-5)
 *   3. IKEY_PQ_PROFILE_ULWE1344 (0x03): Warped-Tangent + Unstructured LWE-1344 (Cat-5)
 *                                       (Structurally immune to structured-lattice
 *                                       quantum algorithms; backed by Papers 2-4)
 *   4. IKEY_PQ_PROFILE_CODE256  (0x04): Warped-Tangent + Unit-Circle Code-HQC-256 (Cat-5)
 *                                       (Non-lattice binary QCSD + multi-lap r=1 circle)
 *   5. IKEY_PQ_PROFILE_QUAD_MAX (0x05): Quad-Hybrid combining ALL FOUR independent
 *                                       foundations (Warped-Tangent + MLWE-1024 +
 *                                       Unstructured LWE-1344 + Unit-Circle HQC-256)
 *
 *   Strictly 32-bit unsigned integer arithmetic (`uint32_t`, `-mgeneral-regs-only`,
 *   zero floats, zero `uint64_t`).
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef IKEY_PQ_H
#define IKEY_PQ_H

#include "ikey.h"
#include "ikey_tan.h"
#include "ikey_lwe.h"
#include "ikey_code.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* Legacy `IKEY-PQTAN-768` Constants & API (100% Backward Compatible)        */
/* ========================================================================= */

#define IKEY_PQ_N               256u
#define IKEY_PQ_Q               3329u
#define IKEY_PQ_K               3u
#define IKEY_PQ_K1024           4u
#define IKEY_PQ_POLY_BYTES      384u  /* 256 * 12 bits / 8 = 384 bytes       */
#define IKEY_PQ_VEC_BYTES       (IKEY_PQ_K * IKEY_PQ_POLY_BYTES)     /* 1,152 B */
#define IKEY_PQ_VEC1024_BYTES   (IKEY_PQ_K1024 * IKEY_PQ_POLY_BYTES) /* 1,536 B */

/* Legacy Hybrid Public Key: [32B pk_tan][32B rho_A][1152B t_vec] = 1,216 bytes */
#define IKEY_PQ_PUBKEY_BYTES    (IKEY_TAN_PUBKEY_BYTES + 32u + IKEY_PQ_VEC_BYTES)

/* Legacy Hybrid Private Key: [32B sk_tan][1152B s_vec][1184B pk_mlwe][32B z_fo] = 2,400 bytes */
#define IKEY_PQ_PRIVKEY_BYTES   (IKEY_TAN_PRIVKEY_BYTES + IKEY_PQ_VEC_BYTES + \
                                 (32u + IKEY_PQ_VEC_BYTES) + 32u)

/* Legacy MLWE-768 Ciphertext: [1152B u_vec][384B v_poly] = 1,536 bytes */
#define IKEY_PQ_CT_BYTES        (IKEY_PQ_VEC_BYTES + IKEY_PQ_POLY_BYTES)

/* Legacy Hybrid Envelope Overhead: [32B ephem_tan][1536B ct_pq][16B SIV] = 1,584 bytes */
#define IKEY_PQ_SEAL_OVERHEAD   (IKEY_TAN_PUBKEY_BYTES + IKEY_PQ_CT_BYTES + IKEY_SIV_TAG_BYTES)

void ikey_pq_keygen_from_seed(const uint8_t *seed, size_t seed_len,
                              uint8_t priv_out[IKEY_PQ_PRIVKEY_BYTES],
                              uint8_t pub_out[IKEY_PQ_PUBKEY_BYTES]);

int ikey_pq_seal_key(const uint8_t recipient_pub[IKEY_PQ_PUBKEY_BYTES],
                     const uint8_t *ephem_seed, size_t ephem_seed_len,
                     const uint8_t *key_data, size_t key_data_len,
                     uint8_t *sealed_out);

int ikey_pq_open_key(const uint8_t recipient_priv[IKEY_PQ_PRIVKEY_BYTES],
                     const uint8_t recipient_pub[IKEY_PQ_PUBKEY_BYTES],
                     const uint8_t *sealed_in, size_t sealed_len,
                     uint8_t *key_data_out);

/* ========================================================================= */
/* Crypto-Agile V2 API (`"IKPQ"` Self-Describing Versioned Headers)          */
/* ========================================================================= */

#define IKEY_PQ_HDR_BYTES       8u
#define IKEY_PQ_HDR_VERSION     1u

/* Header object kind byte (hdr[6]) */
#define IKEY_PQ_KIND_PUBKEY     0x01u
#define IKEY_PQ_KIND_PRIVKEY    0x02u
#define IKEY_PQ_KIND_ENVELOPE   0x03u

typedef enum ikey_pq_profile {
    IKEY_PQ_PROFILE_UNKNOWN  = 0,
    IKEY_PQ_PROFILE_MLWE768  = 1, /* Warped-Tangent + Module-LWE-768 (k=3, Cat-3)           */
    IKEY_PQ_PROFILE_MLWE1024 = 2, /* Warped-Tangent + Module-LWE-1024 (k=4, Cat-5)          */
    IKEY_PQ_PROFILE_ULWE1344 = 3, /* Warped-Tangent + Unstructured LWE-1344 (Cat-5)         */
    IKEY_PQ_PROFILE_CODE256  = 4, /* Warped-Tangent + Unit-Circle Code-HQC-256 (Cat-5)      */
    IKEY_PQ_PROFILE_QUAD_MAX = 5  /* Quad-Hybrid: Tangent + MLWE-1024 + ULWE-1344 + HQC-256 */
} ikey_pq_profile_t;

/* MLWE-1024 component sizes */
#define IKEY_PQ_MLWE1024_PK_BYTES   (32u + IKEY_PQ_VEC1024_BYTES)               /* 1,568 B */
#define IKEY_PQ_MLWE1024_SK_BYTES   (IKEY_PQ_VEC1024_BYTES + IKEY_PQ_MLWE1024_PK_BYTES + 32u) /* 3,136 B */
#define IKEY_PQ_MLWE1024_CT_BYTES   (IKEY_PQ_VEC1024_BYTES + IKEY_PQ_POLY_BYTES) /* 1,920 B */

/* Maximum buffer sizes across all profiles (useful for static/heap sizing) */
#define IKEY_PQ_MAX_PUBKEY_BYTES    (IKEY_PQ_HDR_BYTES + IKEY_TAN_PUBKEY_BYTES + \
                                     IKEY_PQ_MLWE1024_PK_BYTES + IKEY_LWE_PUBKEY_BYTES + \
                                     IKEY_CODE_PUBKEY_BYTES)
#define IKEY_PQ_MAX_PRIVKEY_BYTES   (IKEY_PQ_HDR_BYTES + IKEY_TAN_PRIVKEY_BYTES + \
                                     IKEY_PQ_MLWE1024_SK_BYTES + IKEY_LWE_PRIVKEY_BYTES + \
                                     IKEY_CODE_PRIVKEY_BYTES)
#define IKEY_PQ_MAX_SEAL_OVERHEAD   (IKEY_PQ_HDR_BYTES + IKEY_TAN_PUBKEY_BYTES + \
                                     IKEY_PQ_MLWE1024_CT_BYTES + IKEY_LWE_CT_BYTES + \
                                     IKEY_CODE_CT_BYTES + IKEY_SIV_TAG_BYTES)

/* Profile introspection & exact size queries */
const char *ikey_pq_profile_name(ikey_pq_profile_t profile);
size_t      ikey_pq_pubkey_size(ikey_pq_profile_t profile);
size_t      ikey_pq_privkey_size(ikey_pq_profile_t profile);
size_t      ikey_pq_seal_overhead(ikey_pq_profile_t profile);

/*
 * Detect profile from a serialized public key, private key, or sealed envelope.
 * Recognizes `"IKPQ"` v1 headers as well as legacy raw 1,216-byte MLWE-768 keys.
 */
ikey_pq_profile_t ikey_pq_detect_profile(const uint8_t *buf, size_t len);

/*
 * Crypto-Agile KeyGen:
 *   Generates a self-describing `"IKPQ"` keypair for any `ikey_pq_profile_t`
 *   (or legacy raw format for IKEY_PQ_PROFILE_MLWE768 if desired; `keygen_ex`
 *   writes `"IKPQ"` v1 headers for profiles 2..5 and legacy raw for profile 1).
 *   Returns 0 on success, -1 on invalid profile, small buffer, or alloc failure.
 */
int ikey_pq_keygen_ex(ikey_pq_profile_t profile,
                      const uint8_t *seed, size_t seed_len,
                      uint8_t *priv_out, size_t priv_cap, size_t *priv_len_out,
                      uint8_t *pub_out,  size_t pub_cap,  size_t *pub_len_out);

/*
 * Crypto-Agile Seal:
 *   Auto-detects the profile from `recipient_pub` (`"IKPQ"` header or legacy
 *   1,216 B MLWE-768), encapsulates under all component KEMs of that profile,
 *   combines all shared secrets via `IHASH-512` transcript-bound combiner, and
 *   authenticates `key_data` with `IKEY-SIV`.
 */
int ikey_pq_seal_ex(const uint8_t *recipient_pub, size_t recipient_pub_len,
                    const uint8_t *ephem_seed, size_t ephem_seed_len,
                    const uint8_t *key_data, size_t key_data_len,
                    uint8_t *sealed_out, size_t sealed_cap, size_t *sealed_len_out);

/*
 * Crypto-Agile Open:
 *   Auto-detects and cross-checks the profile across `recipient_priv`,
 *   `recipient_pub`, and `sealed_in`, runs constant-time FO decapsulation on
 *   every component KEM, derives the combined `IKEY-SIV` wrapping key, and
 *   authenticates/decrypts `key_data_out`.
 */
int ikey_pq_open_ex(const uint8_t *recipient_priv, size_t recipient_priv_len,
                    const uint8_t *recipient_pub,  size_t recipient_pub_len,
                    const uint8_t *sealed_in,      size_t sealed_len,
                    uint8_t *key_data_out, size_t key_data_cap, size_t *key_data_len_out);

#ifdef __cplusplus
}
#endif

#endif /* IKEY_PQ_H */
