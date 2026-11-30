/*
 * ikey_util.c - Strict 32-Bit Integer Implementation of Encoding/Decoding
 *               Helpers, CSPRNG Key/IV Generation, and Auto-IV Wrappers
 *
 * Zero floating-point types, zero FPU/SIMD registers, zero uint64_t.
 *
 * SPDX-License-Identifier: MIT
 */

#define _POSIX_C_SOURCE 200809L

#include "ikey_util.h"
#include "ihash.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#endif

static const char HEX_DIGITS[16] = "0123456789abcdef";

static const char B64_STD[64] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static const char B64_URL[64] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static const char B32_LOW[32] =
    "abcdefghijklmnopqrstuvwxyz234567";

static uint32_t g_rng_counter = 0x243F6A88u;

static int is_ascii_space(char c)
{
    return (c == ' ' || c == '\t' || c == '\r' || c == '\n') ? 1 : 0;
}

int ikey_ct_memcmp(const void *a, const void *b, size_t len)
{
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    uint32_t diff = 0u;
    size_t i;
    for (i = 0u; i < len; ++i) {
        diff |= (uint32_t)(pa[i] ^ pb[i]);
    }
    return (diff == 0u) ? 0 : -1;
}

/* --- Size Helpers --- */

size_t ikey_hex_encoded_size(size_t raw_len)
{
    return raw_len * 2u + 1u;
}

size_t ikey_base64_encoded_size(size_t raw_len)
{
    return ((raw_len + 2u) / 3u) * 4u + 1u;
}

size_t ikey_base64url_encoded_size(size_t raw_len)
{
    size_t full = (raw_len / 3u) * 4u;
    size_t rem  = raw_len % 3u;
    size_t tail = (rem == 0u) ? 0u : (rem + 1u);
    return full + tail + 1u;
}

size_t ikey_base32_encoded_size(size_t raw_len)
{
    return ((raw_len * 8u + 4u) / 5u) + 1u;
}

size_t ikey_encoded_size(ikey_encoding_t fmt, size_t raw_len)
{
    switch (fmt) {
    case IKEY_FMT_HEX:       return ikey_hex_encoded_size(raw_len);
    case IKEY_FMT_BASE64:    return ikey_base64_encoded_size(raw_len);
    case IKEY_FMT_BASE64URL: return ikey_base64url_encoded_size(raw_len);
    case IKEY_FMT_BASE32:    return ikey_base32_encoded_size(raw_len);
    default:                 return raw_len + 1u;
    }
}

size_t ikey_max_decoded_size(ikey_encoding_t fmt, size_t text_len)
{
    switch (fmt) {
    case IKEY_FMT_HEX:       return (text_len / 2u) + 1u;
    case IKEY_FMT_BASE64:
    case IKEY_FMT_BASE64URL: return ((text_len * 3u) / 4u) + 4u;
    case IKEY_FMT_BASE32:    return ((text_len * 5u) / 8u) + 4u;
    default:                 return text_len + 1u;
    }
}

/* --- Hexadecimal Codec --- */

size_t ikey_hex_encode(const uint8_t *in, size_t in_len, char *out_str)
{
    size_t i;
    for (i = 0u; i < in_len; ++i) {
        out_str[2u * i]      = HEX_DIGITS[(in[i] >> 4) & 0x0Fu];
        out_str[2u * i + 1u] = HEX_DIGITS[in[i] & 0x0Fu];
    }
    out_str[2u * in_len] = '\0';
    return 2u * in_len;
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return (c - 'a') + 10;
    if (c >= 'A' && c <= 'F') return (c - 'A') + 10;
    return -1;
}

int ikey_hex_decode(const char *in_str, size_t str_len,
                    uint8_t *out, size_t *out_len)
{
    size_t i, out_pos = 0u;
    int hi_nib = -1;

    if (!in_str || !out_len) return -1;

    /* Allow optional leading 0x / 0X prefix */
    i = 0u;
    while (i < str_len && is_ascii_space(in_str[i])) i++;
    if (i + 2u <= str_len && in_str[i] == '0' &&
        (in_str[i + 1u] == 'x' || in_str[i + 1u] == 'X')) {
        i += 2u;
    }

    for (; i < str_len; ++i) {
        char c = in_str[i];
        int v;
        if (is_ascii_space(c)) continue;
        v = hex_val(c);
        if (v < 0) return -1;

        if (hi_nib < 0) {
            hi_nib = v;
        } else {
            out[out_pos++] = (uint8_t)((hi_nib << 4) | v);
            hi_nib = -1;
        }
    }
    if (hi_nib >= 0) {
        /* Odd number of hex digits */
        return -1;
    }
    *out_len = out_pos;
    return 0;
}

/* --- Base64 & Base64URL Codecs --- */

static size_t base64_encode_impl(const uint8_t *in, size_t in_len,
                                 char *out_str, const char table[64], int pad)
{
    size_t i = 0u, o = 0u;

    while (i + 3u <= in_len) {
        uint32_t v = ((uint32_t)in[i] << 16) |
                     ((uint32_t)in[i + 1u] << 8) |
                     (uint32_t)in[i + 2u];
        out_str[o++] = table[(v >> 18) & 63u];
        out_str[o++] = table[(v >> 12) & 63u];
        out_str[o++] = table[(v >> 6) & 63u];
        out_str[o++] = table[v & 63u];
        i += 3u;
    }

    if (in_len - i == 1u) {
        uint32_t v = (uint32_t)in[i] << 16;
        out_str[o++] = table[(v >> 18) & 63u];
        out_str[o++] = table[(v >> 12) & 63u];
        if (pad) {
            out_str[o++] = '=';
            out_str[o++] = '=';
        }
    } else if (in_len - i == 2u) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1u] << 8);
        out_str[o++] = table[(v >> 18) & 63u];
        out_str[o++] = table[(v >> 12) & 63u];
        out_str[o++] = table[(v >> 6) & 63u];
        if (pad) {
            out_str[o++] = '=';
        }
    }

    out_str[o] = '\0';
    return o;
}

size_t ikey_base64_encode(const uint8_t *in, size_t in_len, char *out_str)
{
    return base64_encode_impl(in, in_len, out_str, B64_STD, 1);
}

size_t ikey_base64url_encode(const uint8_t *in, size_t in_len, char *out_str)
{
    return base64_encode_impl(in, in_len, out_str, B64_URL, 0);
}

static int b64_val(char c, int url_mode)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return (c - 'a') + 26;
    if (c >= '0' && c <= '9') return (c - '0') + 52;
    if (!url_mode) {
        if (c == '+') return 62;
        if (c == '/') return 63;
    } else {
        if (c == '-') return 62;
        if (c == '_') return 63;
    }
    return -1;
}

static int base64_decode_impl(const char *in_str, size_t str_len,
                              uint8_t *out, size_t *out_len, int url_mode)
{
    uint32_t q[4];
    uint32_t qlen = 0u;
    uint32_t pad_seen = 0u;
    size_t i, o = 0u;

    if (!in_str || !out_len) return -1;

    for (i = 0u; i < str_len; ++i) {
        char c = in_str[i];
        int v;

        if (is_ascii_space(c)) continue;
        if (c == '=') {
            pad_seen++;
            if (qlen < 2u || pad_seen > 2u) return -1;
            continue;
        }
        if (pad_seen > 0u) {
            /* Data character after '=' padding is invalid */
            return -1;
        }

        v = b64_val(c, url_mode);
        if (v < 0) return -1;
        q[qlen++] = (uint32_t)v;

        if (qlen == 4u) {
            uint32_t w = (q[0] << 18) | (q[1] << 12) | (q[2] << 6) | q[3];
            out[o++] = (uint8_t)((w >> 16) & 0xFFu);
            out[o++] = (uint8_t)((w >> 8) & 0xFFu);
            out[o++] = (uint8_t)(w & 0xFFu);
            qlen = 0u;
        }
    }

    if (qlen == 1u) {
        return -1;
    } else if (qlen == 2u) {
        if (!url_mode && pad_seen != 0u && pad_seen != 2u) return -1;
        if ((q[1] & 0x0Fu) != 0u) return -1;
        out[o++] = (uint8_t)((q[0] << 2) | (q[1] >> 4));
    } else if (qlen == 3u) {
        if (!url_mode && pad_seen != 0u && pad_seen != 1u) return -1;
        if ((q[2] & 0x03u) != 0u) return -1;
        out[o++] = (uint8_t)((q[0] << 2) | (q[1] >> 4));
        out[o++] = (uint8_t)(((q[1] & 0x0Fu) << 4) | (q[2] >> 2));
    } else if (pad_seen != 0u) {
        return -1;
    }

    *out_len = o;
    return 0;
}

int ikey_base64_decode(const char *in_str, size_t str_len,
                       uint8_t *out, size_t *out_len)
{
    return base64_decode_impl(in_str, str_len, out, out_len, 0);
}

int ikey_base64url_decode(const char *in_str, size_t str_len,
                          uint8_t *out, size_t *out_len)
{
    return base64_decode_impl(in_str, str_len, out, out_len, 1);
}

/* --- Base32 Codec (Arbitrary Length, RFC 4648 Lowercase Unpadded) --- */

size_t ikey_base32_encode(const uint8_t *in, size_t in_len, char *out_str)
{
    uint32_t bit_buf = 0u;
    uint32_t bit_cnt = 0u;
    size_t i, o = 0u;

    for (i = 0u; i < in_len; ++i) {
        bit_buf = (bit_buf << 8) | (uint32_t)in[i];
        bit_cnt += 8u;
        while (bit_cnt >= 5u) {
            bit_cnt -= 5u;
            out_str[o++] = B32_LOW[(bit_buf >> bit_cnt) & 31u];
        }
    }
    if (bit_cnt > 0u) {
        out_str[o++] = B32_LOW[(bit_buf << (5u - bit_cnt)) & 31u];
    }
    out_str[o] = '\0';
    return o;
}

static int b32_val(char c)
{
    if (c >= 'a' && c <= 'z') return c - 'a';
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= '2' && c <= '7') return (c - '2') + 26;
    return -1;
}

int ikey_base32_decode(const char *in_str, size_t str_len,
                       uint8_t *out, size_t *out_len)
{
    uint32_t bit_buf = 0u;
    uint32_t bit_cnt = 0u;
    int pad_seen = 0;
    size_t i, o = 0u;

    if (!in_str || !out_len) return -1;

    for (i = 0u; i < str_len; ++i) {
        char c = in_str[i];
        int v;

        if (is_ascii_space(c)) continue;
        if (c == '=') {
            pad_seen = 1;
            continue;
        }
        if (pad_seen) return -1;

        v = b32_val(c);
        if (v < 0) return -1;

        bit_buf = (bit_buf << 5) | (uint32_t)v;
        bit_cnt += 5u;
        if (bit_cnt >= 8u) {
            bit_cnt -= 8u;
            out[o++] = (uint8_t)((bit_buf >> bit_cnt) & 0xFFu);
        }
    }

    if (bit_cnt >= 5u) {
        return -1;
    }
    if (bit_cnt > 0u && (bit_buf & ((1u << bit_cnt) - 1u)) != 0u) {
        /* Reject non-zero trailing pad bits */
        return -1;
    }

    *out_len = o;
    return 0;
}

/* --- Unified Format Dispatchers --- */

size_t ikey_encode_format(ikey_encoding_t fmt,
                          const uint8_t *in, size_t in_len,
                          char *out_str)
{
    switch (fmt) {
    case IKEY_FMT_HEX:       return ikey_hex_encode(in, in_len, out_str);
    case IKEY_FMT_BASE64:    return ikey_base64_encode(in, in_len, out_str);
    case IKEY_FMT_BASE64URL: return ikey_base64url_encode(in, in_len, out_str);
    case IKEY_FMT_BASE32:    return ikey_base32_encode(in, in_len, out_str);
    default:
        memcpy(out_str, in, in_len);
        out_str[in_len] = '\0';
        return in_len;
    }
}

int ikey_decode_format(ikey_encoding_t fmt,
                       const char *in_str, size_t str_len,
                       uint8_t *out, size_t *out_len)
{
    switch (fmt) {
    case IKEY_FMT_HEX:       return ikey_hex_decode(in_str, str_len, out, out_len);
    case IKEY_FMT_BASE64:    return ikey_base64_decode(in_str, str_len, out, out_len);
    case IKEY_FMT_BASE64URL: return ikey_base64url_decode(in_str, str_len, out, out_len);
    case IKEY_FMT_BASE32:    return ikey_base32_decode(in_str, str_len, out, out_len);
    case IKEY_FMT_RAW:
        memcpy(out, in_str, str_len);
        *out_len = str_len;
        return 0;
    default:
        return -1;
    }
}

int ikey_parse_format_name(const char *name, ikey_encoding_t *fmt_out)
{
    if (!name || !fmt_out) return -1;
    if (strcmp(name, "raw") == 0 || strcmp(name, "bin") == 0) {
        *fmt_out = IKEY_FMT_RAW;
        return 0;
    }
    if (strcmp(name, "hex") == 0) {
        *fmt_out = IKEY_FMT_HEX;
        return 0;
    }
    if (strcmp(name, "base64") == 0 || strcmp(name, "b64") == 0) {
        *fmt_out = IKEY_FMT_BASE64;
        return 0;
    }
    if (strcmp(name, "base64url") == 0 || strcmp(name, "b64url") == 0) {
        *fmt_out = IKEY_FMT_BASE64URL;
        return 0;
    }
    if (strcmp(name, "base32") == 0 || strcmp(name, "b32") == 0) {
        *fmt_out = IKEY_FMT_BASE32;
        return 0;
    }
    return -1;
}

/* --- Cryptographically Secure Random Key & IV Generation --- */

static int read_os_csprng(uint8_t *buf, size_t len)
{
#if defined(_WIN32)
    if (BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        return -1;
    }
    return 0;
#else
    FILE *fp = fopen("/dev/urandom", "rb");
    size_t pos = 0u;
    if (!fp) return -1;
    while (pos < len) {
        size_t got = fread(buf + pos, 1u, len - pos, fp);
        if (got == 0u) {
            fclose(fp);
            return -1;
        }
        pos += got;
    }
    fclose(fp);
    return 0;
#endif
}

int ikey_random_bytes(uint8_t *buf, size_t len)
{
    uint8_t os_seed[48];
    uint8_t time_meta[12];
    ihash_ctx_t xof;
    struct timespec ts;
    uint8_t mask_chunk[64];
    size_t pos = 0u;

    if (!buf && len > 0u) return -1;
    if (len == 0u) return 0;

    /* 1. Fill output directly from OS CSPRNG */
    if (read_os_csprng(buf, len) != 0) {
        return -1;
    }

    /*
     * 2. Defense-in-depth whitening: XOR with an independent IHASH-XOF stream
     *    seeded from a separate 48-byte OS CSPRNG read + high-res clock +
     *    monotonic counter (strictly preserves full entropy of `buf`).
     */
    if (read_os_csprng(os_seed, sizeof(os_seed)) != 0) {
        ikey_zeroize(buf, len);
        return -1;
    }

    memset(time_meta, 0, sizeof(time_meta));
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
        uint32_t sec_lo = (uint32_t)ts.tv_sec;
        uint32_t nsec   = (uint32_t)ts.tv_nsec;
        time_meta[0] = (uint8_t)(sec_lo & 0xFFu);
        time_meta[1] = (uint8_t)((sec_lo >> 8) & 0xFFu);
        time_meta[2] = (uint8_t)((sec_lo >> 16) & 0xFFu);
        time_meta[3] = (uint8_t)((sec_lo >> 24) & 0xFFu);
        time_meta[4] = (uint8_t)(nsec & 0xFFu);
        time_meta[5] = (uint8_t)((nsec >> 8) & 0xFFu);
        time_meta[6] = (uint8_t)((nsec >> 16) & 0xFFu);
        time_meta[7] = (uint8_t)((nsec >> 24) & 0xFFu);
    }
    g_rng_counter += 0x9E3779B9u;
    time_meta[8]  = (uint8_t)(g_rng_counter & 0xFFu);
    time_meta[9]  = (uint8_t)((g_rng_counter >> 8) & 0xFFu);
    time_meta[10] = (uint8_t)((g_rng_counter >> 16) & 0xFFu);
    time_meta[11] = (uint8_t)((g_rng_counter >> 24) & 0xFFu);

    ihash_xof_init(&xof);
    ihash_update(&xof, (const uint8_t *)"IKEY-CSPRNG-WHITEN-v1", 21u);
    ihash_update(&xof, os_seed, sizeof(os_seed));
    ihash_update(&xof, time_meta, sizeof(time_meta));

    while (pos < len) {
        size_t take = ((len - pos) < sizeof(mask_chunk)) ? (len - pos) : sizeof(mask_chunk);
        size_t j;
        ihash_xof_squeeze(&xof, mask_chunk, take);
        for (j = 0u; j < take; ++j) {
            buf[pos + j] ^= mask_chunk[j];
        }
        pos += take;
    }

    ikey_zeroize(os_seed, sizeof(os_seed));
    ikey_zeroize(mask_chunk, sizeof(mask_chunk));
    ikey_zeroize(&xof, sizeof(xof));
    return 0;
}

int ikey_generate_key(uint8_t *key_out, size_t key_len)
{
    if (!key_out || key_len == 0u) return -1;
    return ikey_random_bytes(key_out, key_len);
}

int ikey_generate_iv(uint8_t *iv_out, size_t iv_len)
{
    if (!iv_out || iv_len == 0u) return -1;
    return ikey_random_bytes(iv_out, iv_len);
}

int ikey_generate_encoded(ikey_encoding_t fmt, size_t raw_bytes,
                          char *out_str, size_t out_buf_cap)
{
    size_t need = ikey_encoded_size(fmt, raw_bytes);
    uint8_t stack_buf[256];
    uint8_t *raw = stack_buf;

    if (!out_str || raw_bytes == 0u || out_buf_cap < need) {
        return -1;
    }
    if (raw_bytes > sizeof(stack_buf)) {
        return -1;
    }
    if (ikey_random_bytes(raw, raw_bytes) != 0) {
        return -1;
    }
    (void)ikey_encode_format(fmt, raw, raw_bytes, out_str);
    ikey_zeroize(raw, raw_bytes);
    return 0;
}

/* --- Auto-IV Encryption & Decryption Wrappers --- */

int ikey_encrypt_auto_iv(const uint8_t *key, size_t key_len,
                         int use_siv,
                         const uint8_t *plaintext, size_t pt_len,
                         uint8_t *out, size_t *out_len)
{
    uint8_t iv[IKEY_AUTO_IV_BYTES];

    if (!out || !out_len) return -1;
    if (ikey_generate_iv(iv, sizeof(iv)) != 0) {
        return -1;
    }

    memcpy(out, iv, sizeof(iv));
    if (use_siv) {
        ikey_encrypt_siv(key, key_len, iv, sizeof(iv),
                         plaintext, pt_len,
                         out + IKEY_AUTO_IV_BYTES,
                         out + IKEY_AUTO_IV_BYTES + IKEY_SIV_TAG_BYTES);
        *out_len = IKEY_AUTO_IV_BYTES + IKEY_SIV_TAG_BYTES + pt_len;
    } else {
        ikey_encrypt(key, key_len, iv, sizeof(iv),
                     plaintext, out + IKEY_AUTO_IV_BYTES, pt_len);
        *out_len = IKEY_AUTO_IV_BYTES + pt_len;
    }

    ikey_zeroize(iv, sizeof(iv));
    return 0;
}

int ikey_decrypt_auto_iv(const uint8_t *key, size_t key_len,
                         int use_siv,
                         const uint8_t *in, size_t in_len,
                         uint8_t *plaintext_out, size_t *pt_len_out)
{
    size_t min_len = use_siv ? (IKEY_AUTO_IV_BYTES + IKEY_SIV_TAG_BYTES)
                             : IKEY_AUTO_IV_BYTES;
    size_t pt_len;

    if (!in || !plaintext_out || !pt_len_out || in_len < min_len) {
        return -1;
    }

    if (use_siv) {
        pt_len = in_len - IKEY_AUTO_IV_BYTES - IKEY_SIV_TAG_BYTES;
        if (ikey_decrypt_siv(key, key_len,
                             in, IKEY_AUTO_IV_BYTES,
                             in + IKEY_AUTO_IV_BYTES,
                             in + IKEY_AUTO_IV_BYTES + IKEY_SIV_TAG_BYTES,
                             pt_len, plaintext_out) != 0) {
            return -1;
        }
    } else {
        pt_len = in_len - IKEY_AUTO_IV_BYTES;
        ikey_decrypt(key, key_len,
                     in, IKEY_AUTO_IV_BYTES,
                     in + IKEY_AUTO_IV_BYTES, plaintext_out, pt_len);
    }

    *pt_len_out = pt_len;
    return 0;
}
