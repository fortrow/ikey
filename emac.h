/*
 * emac.h - Epoch-Based Message Authentication Code (EMAC: HMAC with Time as Key)
 *
 * Designed for Browser-to-Backend Password Registration & Authentication:
 *   1. No Shared Secret Key Required — Epoch Time IS the HMAC Key:
 *      Uses the keyless SHA-like `IHASH-512` primitive inside an RFC-2104
 *      HMAC construction keyed by the current Epoch timestamp `T`.
 *   2. Registration -> Login Flow (Plaintext Never Leaves the Browser):
 *      - Registration (t1): Browser computes `rjf = emac_hash(password)` and
 *        sends `rjf` to the backend. Backend validates `emac_verify_fresh(rjf)`
 *        and stores `rjf` in the database.
 *      - Login (t2 > t1, seconds or years later): Browser computes a fresh,
 *        completely different token `djt = emac_hash(password)` and sends `djt`
 *        to the backend.
 *      - Backend Validation: `emac_check(rjf, djt, min_sec, max_sec, &age)`
 *        verifies `djt` matches `rjf`'s underlying password WITHOUT knowing
 *        the plaintext, enforces `t2 > t1` (`check(rjf, djt) == EMAC_OK`,
 *        `check(djt, rjf) == EMAC_ERR_TIME_ORDER`), and verifies how long the
 *        current hash `djt` has been active (`min_sec <= now - t2 <= max_sec`)
 *        so a client cannot spoof its computer clock forward or backward.
 *   3. Pass-the-Hash & Collision Immunity:
 *      Stealing `rjf` from the backend database neither reveals `password`
 *      (many-to-one collision compression + one-way scalar) nor allows forging
 *      a newer `djt` (protected by a 252-bit Warped-Tangent Schnorr proof).
 *   4. Strict 32-Bit Integer Math Only (uint32_t, -mgeneral-regs-only, zero
 *      floating-point, zero uint64_t, Year-2038 safe).
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef EMAC_H
#define EMAC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EMAC_RAW_BYTES      128u
#define EMAC_STR_LEN        205u  /* 128 bytes encoded in 205 Base32 chars     */
#define EMAC_STR_BUF_SIZE   208u  /* Includes NUL terminator + alignment       */
#define EMAC_DEFAULT_SKEW   5u    /* Max tolerated forward clock drift (sec)   */

/* Verification status codes */
#define EMAC_OK                   0
#define EMAC_ERR_FORMAT          -1  /* Malformed Base32 token string          */
#define EMAC_ERR_FORGED_PROOF    -2  /* Invalid Schnorr proof or Epoch-HMAC    */
#define EMAC_ERR_MISMATCH        -3  /* Tokens came from different plaintexts  */
#define EMAC_ERR_TIME_ORDER      -4  /* Second hash is earlier/equal to first  */
#define EMAC_ERR_UNDER_TIMEFRAME -5  /* Current hash age < min_active_sec      */
#define EMAC_ERR_OVER_TIMEFRAME  -6  /* Current hash age > max_active_sec      */
#define EMAC_ERR_CLOCK_SPOOF     -7  /* Client clock spoofed ahead of server   */

/* Human-readable status description */
const char *emac_strerror(int status);

/*
 * Standard RFC-2104 HMAC over `IHASH-512` where the 96-bit Epoch Timestamp
 * `(epoch_hi, epoch_lo, sub_seq)` serves directly as the HMAC Key!
 */
void emac_ihmac_epoch512(uint32_t epoch_hi, uint32_t epoch_lo, uint32_t sub_seq,
                         const uint8_t *data, size_t data_len,
                         uint8_t mac_out[64]);

/*
 * Deterministic / Testable EMAC Generation with explicit Epoch Time as Key:
 *   Hashes `value` using `(epoch_hi, epoch_lo, sub_seq)` as the Epoch-HMAC key.
 */
void emac_hash_at(const uint8_t *value, size_t value_len,
                  uint32_t epoch_hi, uint32_t epoch_lo, uint32_t sub_seq,
                  const uint8_t rand_salt[16],
                  char out_token[EMAC_STR_BUF_SIZE]);

/*
 * Live EMAC Generation (for Browser / Client):
 *   Hashes `value` using the current system Epoch clock (sec + nanosec) as the
 *   key and OS randomness for outer blinding. Produces a completely distinct
 *   token string every call.
 *   Returns 0 on success, -1 if OS clock/entropy unavailable.
 */
int emac_hash(const uint8_t *value, size_t value_len,
              char out_token[EMAC_STR_BUF_SIZE]);

/*
 * Validate a newly received Registration token `reg_token` on the Backend
 * (when no earlier hash exists yet), verifying cryptographic integrity and
 * checking that its active age `now - t_reg` is within `[min_sec, max_sec]`.
 */
int emac_verify_fresh_at(const char *reg_token,
                         uint32_t min_active_sec,
                         uint32_t max_active_sec,
                         uint32_t now_epoch_hi,
                         uint32_t now_epoch_lo,
                         uint32_t max_skew_sec,
                         uint32_t *active_sec_out);

int emac_verify_fresh(const char *reg_token,
                      uint32_t min_active_sec,
                      uint32_t max_active_sec,
                      uint32_t *active_sec_out);

/*
 * Deterministic / Configurable EMAC Check (`check(earlier, later)`):
 *   - Verifies both tokens' Epoch-HMAC collision rings & Schnorr proofs.
 *   - Verifies `later_token` encodes the exact same underlying `value` as
 *     `earlier_token` (e.g. `stored_registration_hash` vs `login_hash`),
 *     even if `earlier_token` was registered months or years ago!
 *   - Enforces strict forward ordering: `t_later > t_earlier`
 *     (`check(rjf, djt) == EMAC_OK`, `check(djt, rjf) == EMAC_ERR_TIME_ORDER`).
 *   - When `check_server_clock != 0`: measures how long `later_token` (the
 *     current hash) has been active (`age = now - t_later`), rejecting forward
 *     clock spoofing (`t_later > now + max_skew_sec`) and enforcing
 *     `min_active_sec <= age <= max_active_sec`.
 *   - When `check_server_clock == 0` (offline delta mode): measures relative
 *     span `age = t_later - t_earlier` against `[min_active_sec, max_active_sec]`.
 */
int emac_check_at(const char *earlier_token,
                  const char *later_token,
                  uint32_t min_active_sec,
                  uint32_t max_active_sec,
                  int check_server_clock,
                  uint32_t now_epoch_hi,
                  uint32_t now_epoch_lo,
                  uint32_t max_skew_sec,
                  uint32_t *active_sec_out);

/*
 * Live Backend EMAC Validation (`check(stored_reg_hash, incoming_login_hash)`):
 *   Validates `later_token` against `earlier_token` and current server clock.
 */
int emac_check(const char *earlier_token,
               const char *later_token,
               uint32_t min_active_sec,
               uint32_t max_active_sec,
               uint32_t *active_sec_out);

/* ========================================================================= */
/* Post-Quantum Hash-Based EMAC (`EMAC-PQ` — Zero Elliptic Curves, Zero      */
/* Lattices; Stateless SLH-DSA-Style FORS + WOTS+ Hypertree over IHASH)      */
/* ========================================================================= */

#define EMAC_PQ_RAW_BYTES     8008u   /* 16B salt + 7992B blinded hash-based proof */
#define EMAC_PQ_STR_LEN       12813u  /* ceil(8008 * 8 / 5) Base32 chars           */
#define EMAC_PQ_STR_BUF_SIZE  12816u  /* Includes NUL terminator + alignment       */

/* Returns 1 if `token_str` has EMAC-PQ length (12,813 chars), else 0 */
int emac_is_pq_token(const char *token_str);

/* Deterministic / Testable Post-Quantum Hash-Based EMAC generation */
void emac_pq_hash_at(const uint8_t *value, size_t value_len,
                     uint32_t epoch_hi, uint32_t epoch_lo, uint32_t sub_seq,
                     const uint8_t rand_salt[16],
                     char out_token[EMAC_PQ_STR_BUF_SIZE]);

/* Live OS-clock Post-Quantum Hash-Based EMAC generation */
int emac_pq_hash(const uint8_t *value, size_t value_len,
                 char out_token[EMAC_PQ_STR_BUF_SIZE]);

/* Validate a newly received EMAC-PQ registration token */
int emac_pq_verify_fresh_at(const char *reg_token,
                            uint32_t min_active_sec,
                            uint32_t max_active_sec,
                            uint32_t now_epoch_hi,
                            uint32_t now_epoch_lo,
                            uint32_t max_skew_sec,
                            uint32_t *active_sec_out);

int emac_pq_verify_fresh(const char *reg_token,
                         uint32_t min_active_sec,
                         uint32_t max_active_sec,
                         uint32_t *active_sec_out);

/* Directed forward-in-time EMAC-PQ validation (`check(rjf, djt)`) */
int emac_pq_check_at(const char *earlier_token,
                     const char *later_token,
                     uint32_t min_active_sec,
                     uint32_t max_active_sec,
                     int check_server_clock,
                     uint32_t now_epoch_hi,
                     uint32_t now_epoch_lo,
                     uint32_t max_skew_sec,
                     uint32_t *active_sec_out);

int emac_pq_check(const char *earlier_token,
                  const char *later_token,
                  uint32_t min_active_sec,
                  uint32_t max_active_sec,
                  uint32_t *active_sec_out);

#ifdef __cplusplus
}
#endif

#endif /* EMAC_H */
