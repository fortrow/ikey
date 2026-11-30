/*
 * ikey_util.h - Encoding/Decoding Helpers, CSPRNG Key/IV Generation, and
 *               Auto-IV Convenience Wrappers for Infinikey (IKEY)
 *
 * Provides:
 *   - Hexadecimal, Base64 (RFC 4648), Base64URL (URL-safe unpadded), and
 *     Base32 (lowercase RFC 4648) encoders & whitespace-tolerant decoders
 *   - Cryptographically secure random byte, key, and IV generators backed by
 *     OS CSPRNG (`/dev/urandom` / `BCryptGenRandom`) + clock/counter whitening
 *   - Auto-IV encryption/decryption wrappers (`[16B random IV][payload]`)
 *   - Constant-time byte comparison helper (`ikey_ct_memcmp`)
 *
 * Strictly 32-bit unsigned integer arithmetic (`uint32_t`, `-mgeneral-regs-only`,
 * zero floating-point, zero `uint64_t`).
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef IKEY_UTIL_H
#define IKEY_UTIL_H

#include "ikey.h"

#ifdef __cplusplus
extern "C" {
#endif

#define IKEY_DEFAULT_KEY_BYTES  32u
#define IKEY_DEFAULT_IV_BYTES   16u
#define IKEY_AUTO_IV_BYTES      16u

/* Text encoding format identifiers */
typedef enum ikey_encoding {
    IKEY_FMT_RAW       = 0,
    IKEY_FMT_HEX       = 1,
    IKEY_FMT_BASE64    = 2,
    IKEY_FMT_BASE64URL = 3,
    IKEY_FMT_BASE32    = 4
} ikey_encoding_t;

/* --- Constant-Time Comparison --- */

/* Returns 0 if `a[0..len-1] == b[0..len-1]`, non-zero otherwise */
int ikey_ct_memcmp(const void *a, const void *b, size_t len);

/* --- Exact Buffer Size Calculation Helpers (Include NUL Terminator) --- */

size_t ikey_hex_encoded_size(size_t raw_len);
size_t ikey_base64_encoded_size(size_t raw_len);
size_t ikey_base64url_encoded_size(size_t raw_len);
size_t ikey_base32_encoded_size(size_t raw_len);
size_t ikey_encoded_size(ikey_encoding_t fmt, size_t raw_len);
size_t ikey_max_decoded_size(ikey_encoding_t fmt, size_t text_len);

/* --- Binary <-> Text Encoding & Decoding Helpers --- */

/* Encoders write a NUL-terminated string and return string length (excluding NUL) */
size_t ikey_hex_encode(const uint8_t *in, size_t in_len, char *out_str);
size_t ikey_base64_encode(const uint8_t *in, size_t in_len, char *out_str);
size_t ikey_base64url_encode(const uint8_t *in, size_t in_len, char *out_str);
size_t ikey_base32_encode(const uint8_t *in, size_t in_len, char *out_str);

/*
 * Decoders ignore ASCII whitespace (' ', '\t', '\r', '\n').
 * Return 0 on success (setting `*out_len`), or -1 on invalid input.
 */
int ikey_hex_decode(const char *in_str, size_t str_len,
                    uint8_t *out, size_t *out_len);
int ikey_base64_decode(const char *in_str, size_t str_len,
                       uint8_t *out, size_t *out_len);
int ikey_base64url_decode(const char *in_str, size_t str_len,
                          uint8_t *out, size_t *out_len);
int ikey_base32_decode(const char *in_str, size_t str_len,
                       uint8_t *out, size_t *out_len);

/* Unified format dispatcher (for non-RAW text formats) */
size_t ikey_encode_format(ikey_encoding_t fmt,
                          const uint8_t *in, size_t in_len,
                          char *out_str);
int    ikey_decode_format(ikey_encoding_t fmt,
                          const char *in_str, size_t str_len,
                          uint8_t *out, size_t *out_len);

/* Parse format name ("raw", "hex", "base64"/"b64", "base64url"/"b64url", "base32"/"b32") */
int ikey_parse_format_name(const char *name, ikey_encoding_t *fmt_out);

/* --- Secure CSPRNG Key & IV Generation --- */

/* Fill `buf[0..len-1]` with cryptographically secure random bytes; returns 0 or -1 */
int ikey_random_bytes(uint8_t *buf, size_t len);

/* Generate a secure random IKEY symmetric key of arbitrary length (`key_len > 0`) */
int ikey_generate_key(uint8_t *key_out, size_t key_len);

/* Generate a secure random IKEY Initialization Vector (`iv_len > 0`, typically 16 B) */
int ikey_generate_iv(uint8_t *iv_out, size_t iv_len);

/* Generate and immediately text-encode a random key or IV (hex, base64, etc.) */
int ikey_generate_encoded(ikey_encoding_t fmt, size_t raw_bytes,
                          char *out_str, size_t out_buf_cap);

/* --- Auto-IV Convenience Wrappers (`[16B Random IV][Payload]`) --- */

/*
 * Generates a fresh 16-byte CSPRNG IV, prepends it to `out` (`len + 16` bytes),
 * and encrypts `plaintext` under `(key, random_iv)`.
 * If `use_siv != 0`, outputs `[16B random IV][16B SIV tag][ciphertext]`
 * (`len + 32` bytes total) with full AEAD tamper detection.
 */
int ikey_encrypt_auto_iv(const uint8_t *key, size_t key_len,
                         int use_siv,
                         const uint8_t *plaintext, size_t pt_len,
                         uint8_t *out, size_t *out_len);

int ikey_decrypt_auto_iv(const uint8_t *key, size_t key_len,
                         int use_siv,
                         const uint8_t *in, size_t in_len,
                         uint8_t *plaintext_out, size_t *pt_len_out);

#ifdef __cplusplus
}
#endif

#endif /* IKEY_UTIL_H */
