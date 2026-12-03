/*
 * ikey_cli.c - Full Command-Line Toolkit for Infinikey (IKEY), IHASH,
 *              Post-Quantum Warped-Tangent KEM, Random Key/IV Generation,
 *              Encoding/Decoding, KAT Vectors, Statistical Inspection & Bench
 *
 * Strictly 32-bit integer arithmetic (`-mgeneral-regs-only`, zero floats).
 *
 * SPDX-License-Identifier: MIT
 */

#define _POSIX_C_SOURCE 200809L

#include "ikey.h"
#include "ihash.h"
#include "ikey_tan.h"
#include "ikey_pq.h"
#include "ikey_util.h"
#include "emac.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CLI_CHUNK_SIZE 4096u

static const uint8_t PI_TEST_KEY_BYTES[64] = {
    0x24u, 0x3Fu, 0x6Au, 0x88u, 0x85u, 0xA3u, 0x08u, 0xD3u,
    0x13u, 0x19u, 0x8Au, 0x2Eu, 0x03u, 0x70u, 0x73u, 0x44u,
    0xA4u, 0x09u, 0x38u, 0x22u, 0x29u, 0x9Fu, 0x31u, 0xD0u,
    0x08u, 0x2Eu, 0xFAu, 0x98u, 0xECu, 0x4Eu, 0x6Cu, 0x89u,
    0x45u, 0x28u, 0x21u, 0xE6u, 0x38u, 0xD0u, 0x13u, 0x77u,
    0xBEu, 0x54u, 0x66u, 0xCFu, 0x34u, 0xE9u, 0x0Cu, 0x6Cu,
    0xC0u, 0xACu, 0x29u, 0xB7u, 0xC9u, 0x7Cu, 0x50u, 0xDDu,
    0x3Fu, 0x84u, 0xD5u, 0xB5u, 0xB5u, 0x47u, 0x09u, 0x17u
};

static void print_usage(const char *prog)
{
    fprintf(stderr,
        "Infinikey (IKEY) - 32-Bit Unit-Circle Cipher, Hash, PQ-KEM & Testing Toolkit\n\n"
        "Key / IV Generation & Encoding Utilities:\n"
        "  %s gen-key [-bytes <N>|-kb <N>|-mb <N>] [--hex|--base64|--base64url|--base32|--raw] [-out <f>]\n"
        "  %s gen-iv  [-bytes <N>] [--hex|--base64|--base64url|--base32|--raw] [-out <f>]\n"
        "  %s encode  <hex|base64|base64url|base32> [-in <file>] [-out <file>]\n"
        "  %s decode  <hex|base64|base64url|base32> [-in <file>] [-out <file>]\n\n"
        "Symmetric Cipher & Sponge Hash Commands:\n"
        "  %s enc  [options] [-in <file>] [-out <file>]\n"
        "  %s dec  [options] [-in <file>] [-out <file>]\n"
        "  %s hash [-256|-512] [--hex|--base64|--base64url|--base32|--raw] [-in <file>]\n\n"
        "Asymmetric Warped-Tangent & Crypto-Agile Post-Quantum Hybrid Commands:\n"
        "  %s tan-keygen [--pq|--pq-max|--pq-lwe|--pq-code|--pq-1024|--pq-768] -pub <pub> -sec <sec> [-seed <text>]\n"
        "  %s tan-seal   [-peer <peer.pub>] -in <ikey.key> -out <sealed.kex>  (auto-detects profile)\n"
        "  %s tan-open   -sec <my.sec> -pub <my.pub> -in <sealed.kex> -out <ikey.key>  (auto-detects profile)\n\n"
        "Testing, Cryptanalysis & Inspection Commands:\n"
        "  %s angles              Print all 16 exact 32-bit integer unit-circle angles\n"
        "  %s kat                 Print deterministic Known-Answer Test (KAT) vectors\n"
        "  %s inspect [-in <f>]   Run chi^2, monobit, serial & duplicate-block analysis\n"
        "  %s bench               Run throughput & latency benchmarks (pure 32-bit int)\n\n"
        "Symmetric Key, IV & Output Format Options (for enc / dec):\n"
        "  -k <text>              Secret key passphrase string\n"
        "  -K <hex>               Secret key in hexadecimal\n"
        "  --key-b64 <b64>        Secret key in Base64 / Base64URL\n"
        "  --key-b32 <b32>        Secret key in Base32\n"
        "  --key-file <path>      Stream arbitrary-length key (e.g. 1 MB key) from file\n"
        "  --pi-key               Test mode: use 512-bit constant pi expansion as key\n"
        "  -i <text>              Optional Initialization Vector string\n"
        "  -I <hex>               Optional Initialization Vector in hexadecimal\n"
        "  --iv-b64 <b64>         Optional Initialization Vector in Base64\n"
        "  --iv-file <path>       Read optional IV bytes from file\n"
        "  --auto-iv              Prepend fresh 16B CSPRNG IV on enc / extract on dec\n"
        "  --siv                  Enable 16-byte Synthetic IV (full-file avalanche + auth)\n"
        "  --format <fmt>         Ciphertext format: raw, hex, base64, base64url, base32\n"
        "  --hex / --base64 / --base64url / --base32   Shorthand format flags\n",
        prog, prog, prog, prog, prog, prog, prog,
        prog, prog, prog, prog, prog, prog, prog);
}

static int check_fmt_shorthand(const char *arg, ikey_encoding_t *fmt_out)
{
    if (strcmp(arg, "--raw") == 0) { *fmt_out = IKEY_FMT_RAW; return 1; }
    if (strcmp(arg, "--hex") == 0) { *fmt_out = IKEY_FMT_HEX; return 1; }
    if (strcmp(arg, "--base64") == 0 || strcmp(arg, "-b64") == 0) {
        *fmt_out = IKEY_FMT_BASE64;
        return 1;
    }
    if (strcmp(arg, "--base64url") == 0 || strcmp(arg, "-b64url") == 0) {
        *fmt_out = IKEY_FMT_BASE64URL;
        return 1;
    }
    if (strcmp(arg, "--base32") == 0 || strcmp(arg, "-b32") == 0) {
        *fmt_out = IKEY_FMT_BASE32;
        return 1;
    }
    return 0;
}

static int decode_arg_text(ikey_encoding_t fmt, const char *str,
                           uint8_t **out_buf, size_t *out_len)
{
    size_t slen = strlen(str);
    size_t cap  = ikey_max_decoded_size(fmt, slen);
    uint8_t *buf = (uint8_t *)malloc(cap ? cap : 1u);
    if (!buf) return -1;
    if (ikey_decode_format(fmt, str, slen, buf, out_len) != 0) {
        free(buf);
        fprintf(stderr, "Error: invalid encoded parameter string.\n");
        return -1;
    }
    *out_buf = buf;
    return 0;
}

static int read_all_stream(FILE *fp, uint8_t **out_buf, size_t *out_len)
{
    size_t cap = 4096u;
    size_t len = 0u;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) return -1;

    for (;;) {
        size_t got = fread(buf + len, 1u, cap - len, fp);
        len += got;
        if (got == 0u) {
            if (ferror(fp)) {
                free(buf);
                return -1;
            }
            break;
        }
        if (len == cap) {
            uint8_t *nbuf;
            cap *= 2u;
            nbuf = (uint8_t *)realloc(buf, cap);
            if (!nbuf) {
                free(buf);
                return -1;
            }
            buf = nbuf;
        }
    }
    *out_buf = buf;
    *out_len = len;
    return 0;
}

static int write_file_bytes(const char *path, const uint8_t *buf, size_t len)
{
    FILE *fp = fopen(path, "wb");
    if (!fp) {
        fprintf(stderr, "Error: cannot open '%s' for writing\n", path);
        return -1;
    }
    if (len > 0u && fwrite(buf, 1u, len, fp) != len) {
        fclose(fp);
        fprintf(stderr, "Error: failed writing '%s'\n", path);
        return -1;
    }
    fclose(fp);
    return 0;
}

static int write_formatted_output(FILE *out_fp, ikey_encoding_t fmt,
                                  const uint8_t *data, size_t len)
{
    if (fmt == IKEY_FMT_RAW) {
        if (len > 0u && fwrite(data, 1u, len, out_fp) != len) {
            return -1;
        }
        return 0;
    } else {
        size_t cap = ikey_encoded_size(fmt, len);
        char *txt = (char *)malloc(cap);
        size_t tlen;
        if (!txt) return -1;
        tlen = ikey_encode_format(fmt, data, len, txt);
        if (tlen > 0u && fwrite(txt, 1u, tlen, out_fp) != tlen) {
            ikey_zeroize(txt, cap);
            free(txt);
            return -1;
        }
        fputc('\n', out_fp);
        ikey_zeroize(txt, cap);
        free(txt);
        return 0;
    }
}

static int absorb_key_file(ikey_ctx_t *kctx, const char *path)
{
    FILE *fp = fopen(path, "rb");
    uint8_t chunk[CLI_CHUNK_SIZE];
    if (!fp) {
        fprintf(stderr, "Error: unable to open key file '%s'\n", path);
        return -1;
    }
    for (;;) {
        size_t n = fread(chunk, 1u, sizeof(chunk), fp);
        if (n > 0u) ikey_key_absorb(kctx, chunk, n);
        if (n < sizeof(chunk)) {
            if (ferror(fp)) {
                ikey_zeroize(chunk, sizeof(chunk));
                fclose(fp);
                return -1;
            }
            break;
        }
    }
    ikey_zeroize(chunk, sizeof(chunk));
    fclose(fp);
    return 0;
}

/* --- 1. Random Key & IV Generation Commands (`gen-key` / `gen-iv`) --- */

static int cmd_gen_random(int argc, char **argv, size_t default_bytes)
{
    size_t nbytes = default_bytes;
    const char *out_path = NULL;
    ikey_encoding_t fmt = IKEY_FMT_HEX;
    int fmt_explicit = 0;
    uint8_t *buf = NULL;
    FILE *out_fp = stdout;
    int i, rc = 1;

    for (i = 2; i < argc; ++i) {
        if (strcmp(argv[i], "-bytes") == 0 && i + 1 < argc) {
            nbytes = (size_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "-kb") == 0 && i + 1 < argc) {
            nbytes = (size_t)strtoul(argv[++i], NULL, 10) * 1024u;
        } else if (strcmp(argv[i], "-mb") == 0 && i + 1 < argc) {
            nbytes = (size_t)strtoul(argv[++i], NULL, 10) * 1048576u;
        } else if (strcmp(argv[i], "--format") == 0 && i + 1 < argc) {
            if (ikey_parse_format_name(argv[++i], &fmt) != 0) {
                fprintf(stderr, "Error: unknown format '%s'\n", argv[i]);
                return 1;
            }
            fmt_explicit = 1;
        } else if (check_fmt_shorthand(argv[i], &fmt)) {
            fmt_explicit = 1;
        } else if (strcmp(argv[i], "-out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 1;
        }
    }

    if (nbytes == 0u) {
        fprintf(stderr, "Error: byte length must be > 0\n");
        return 1;
    }

    /* Default to binary RAW when writing directly to `-out <file>` unless specified */
    if (out_path && !fmt_explicit) {
        fmt = IKEY_FMT_RAW;
    }

    buf = (uint8_t *)malloc(nbytes);
    if (!buf) return 1;

    if (ikey_random_bytes(buf, nbytes) != 0) {
        fprintf(stderr, "Error: CSPRNG failure.\n");
        goto done;
    }

    if (out_path) {
        out_fp = fopen(out_path, "wb");
        if (!out_fp) {
            fprintf(stderr, "Error: cannot open '%s'\n", out_path);
            goto done;
        }
    }

    if (write_formatted_output(out_fp, fmt, buf, nbytes) == 0) {
        rc = 0;
    }

done:
    if (out_fp && out_fp != stdout) fclose(out_fp);
    ikey_zeroize(buf, nbytes);
    free(buf);
    return rc;
}

/* --- 2. Standalone `encode` & `decode` Commands --- */

static int cmd_codec(int argc, char **argv, int is_encode)
{
    ikey_encoding_t fmt;
    const char *in_path = NULL;
    const char *out_path = NULL;
    FILE *in_fp = stdin;
    FILE *out_fp = stdout;
    uint8_t *in_buf = NULL;
    size_t in_len = 0u;
    int i, rc = 1;

    if (argc < 3 || ikey_parse_format_name(argv[2], &fmt) != 0 || fmt == IKEY_FMT_RAW) {
        fprintf(stderr, "Usage: %s %s <hex|base64|base64url|base32> [-in <f>] [-out <f>]\n",
                argv[0], is_encode ? "encode" : "decode");
        return 1;
    }

    for (i = 3; i < argc; ++i) {
        if (strcmp(argv[i], "-in") == 0 && i + 1 < argc) in_path = argv[++i];
        else if (strcmp(argv[i], "-out") == 0 && i + 1 < argc) out_path = argv[++i];
        else { fprintf(stderr, "Unknown option: %s\n", argv[i]); return 1; }
    }

    if (in_path) {
        in_fp = fopen(in_path, "rb");
        if (!in_fp) { fprintf(stderr, "Error: cannot open '%s'\n", in_path); return 1; }
    }
    if (read_all_stream(in_fp, &in_buf, &in_len) != 0) goto done;

    if (out_path) {
        out_fp = fopen(out_path, "wb");
        if (!out_fp) { fprintf(stderr, "Error: cannot open '%s'\n", out_path); goto done; }
    }

    if (is_encode) {
        rc = (write_formatted_output(out_fp, fmt, in_buf, in_len) == 0) ? 0 : 1;
    } else {
        size_t cap = ikey_max_decoded_size(fmt, in_len);
        uint8_t *dec = (uint8_t *)malloc(cap ? cap : 1u);
        size_t dec_len = 0u;
        if (!dec) goto done;
        if (ikey_decode_format(fmt, (const char *)in_buf, in_len, dec, &dec_len) != 0) {
            fprintf(stderr, "Error: failed to decode input as %s.\n", argv[2]);
            free(dec);
            goto done;
        }
        if (dec_len == 0u || fwrite(dec, 1u, dec_len, out_fp) == dec_len) {
            rc = 0;
        }
        ikey_zeroize(dec, cap);
        free(dec);
    }

done:
    if (in_fp && in_fp != stdin) fclose(in_fp);
    if (out_fp && out_fp != stdout) fclose(out_fp);
    if (in_buf) { ikey_zeroize(in_buf, in_len); free(in_buf); }
    return rc;
}

/* --- 3. Unit-Circle Angle Table & Keyless `hash` --- */

static void cmd_angles(void)
{
    uint32_t i;
    printf("Infinikey (IKEY) - 16 Exact Unit-Circle Angles in Z_{2^31-1}[sqrt(2), sqrt(3)]\n");
    printf("--------------------------------------------------------------------------------\n");
    printf("Idx | Angle  | pi/12 | 32-bit BAM | cos(theta) [1,s2,s3,s6]               | r^2==1\n");
    printf("--------------------------------------------------------------------------------\n");
    for (i = 0u; i < IKEY_NUM_ANGLES; ++i) {
        const ikey_angle_spec_t *s = ikey_get_angle_spec(i);
        int ok = ikey_uc_verify_radius_one(s->point);
        printf("%2u  | %-6s | %2u    | 0x%08X | (%08X,%08X,%08X,%08X) | %s\n",
               s->index, s->name, s->tick24, s->bam32,
               s->point.x.c1, s->point.x.c2, s->point.x.c3, s->point.x.c6,
               ok ? "EXACT" : "FAIL");
    }
}

static int cmd_hash(int argc, char **argv)
{
    int bits = 256;
    ikey_encoding_t fmt = IKEY_FMT_HEX;
    const char *in_path = NULL;
    FILE *fp = stdin;
    ihash_ctx_t hctx;
    uint8_t chunk[CLI_CHUNK_SIZE];
    uint8_t digest[IHASH512_BYTES];
    size_t dlen;
    int i;

    for (i = 2; i < argc; ++i) {
        if (strcmp(argv[i], "-256") == 0) bits = 256;
        else if (strcmp(argv[i], "-512") == 0) bits = 512;
        else if (strcmp(argv[i], "--format") == 0 && i + 1 < argc) {
            if (ikey_parse_format_name(argv[++i], &fmt) != 0) return 1;
        } else if (check_fmt_shorthand(argv[i], &fmt)) {
            /* handled */
        } else if (strcmp(argv[i], "-in") == 0 && i + 1 < argc) {
            in_path = argv[++i];
        } else {
            fprintf(stderr, "Unknown hash option: %s\n", argv[i]);
            return 1;
        }
    }

    if (in_path) {
        fp = fopen(in_path, "rb");
        if (!fp) {
            fprintf(stderr, "Error: cannot open '%s'\n", in_path);
            return 1;
        }
    }

    if (bits == 512) ihash512_init(&hctx);
    else ihash256_init(&hctx);

    for (;;) {
        size_t n = fread(chunk, 1u, sizeof(chunk), fp);
        if (n > 0u) ihash_update(&hctx, chunk, n);
        if (n < sizeof(chunk)) {
            if (ferror(fp)) {
                if (fp != stdin) fclose(fp);
                return 1;
            }
            break;
        }
    }
    if (fp != stdin) fclose(fp);

    if (bits == 512) {
        ihash512_final(&hctx, digest);
        dlen = IHASH512_BYTES;
    } else {
        ihash256_final(&hctx, digest);
        dlen = IHASH256_BYTES;
    }

    return (write_formatted_output(stdout, fmt, digest, dlen) == 0) ? 0 : 1;
}

/* --- 4. Known-Answer Test Vectors (`kat`), `inspect`, and `bench` --- */

static void print_hex_line(const char *label, const uint8_t *b, size_t n)
{
    size_t i;
    printf("%-18s = ", label);
    for (i = 0u; i < n; ++i) {
        printf("%02x", b[i]);
    }
    printf("\n");
}

static int cmd_kat(void)
{
    static const uint8_t kat_msg[] = "Infinikey-KAT-Vector-2026"; /* 25 bytes */
    static const uint8_t kat_key[] = "0123456789ABCDEF-IKEY-Secret";
    static const uint8_t kat_iv[]  = "KAT-Nonce-16Byte";
    static const uint8_t kat_salt[16] = "EMAC-KAT-Salt-01";

    uint8_t h256[IHASH256_BYTES];
    uint8_t h512[IHASH512_BYTES];
    uint8_t ct_no_iv[25];
    uint8_t ct_iv[25];
    uint8_t siv_tag[IKEY_SIV_TAG_BYTES];
    uint8_t ct_siv[25];
    uint8_t tan_priv[IKEY_TAN_PRIVKEY_BYTES], tan_pub[IKEY_TAN_PUBKEY_BYTES];
    char emac_tok[EMAC_STR_BUF_SIZE];

    printf("# Infinikey (IKEY), IHASH & EMAC Official Known-Answer Test (KAT) Vectors\n\n");
    print_hex_line("Msg (ASCII)", kat_msg, sizeof(kat_msg) - 1u);
    print_hex_line("Key (ASCII)", kat_key, sizeof(kat_key) - 1u);
    print_hex_line("IV  (ASCII)", kat_iv,  sizeof(kat_iv) - 1u);
    printf("\n");

    ihash256(kat_msg, sizeof(kat_msg) - 1u, h256);
    ihash512(kat_msg, sizeof(kat_msg) - 1u, h512);
    print_hex_line("IHASH-256(Msg)", h256, sizeof(h256));
    print_hex_line("IHASH-512(Msg)", h512, sizeof(h512));
    printf("\n");

    ikey_encrypt(kat_key, sizeof(kat_key) - 1u, NULL, 0u,
                 kat_msg, ct_no_iv, sizeof(kat_msg) - 1u);
    ikey_encrypt(kat_key, sizeof(kat_key) - 1u, kat_iv, sizeof(kat_iv) - 1u,
                 kat_msg, ct_iv, sizeof(kat_msg) - 1u);
    ikey_encrypt_siv(kat_key, sizeof(kat_key) - 1u, kat_iv, sizeof(kat_iv) - 1u,
                     kat_msg, sizeof(kat_msg) - 1u, siv_tag, ct_siv);

    print_hex_line("IKEY(IV=NULL)", ct_no_iv, sizeof(ct_no_iv));
    print_hex_line("IKEY(IV)",      ct_iv,    sizeof(ct_iv));
    print_hex_line("IKEY-SIV Tag",  siv_tag,  sizeof(siv_tag));
    print_hex_line("IKEY-SIV Body", ct_siv,   sizeof(ct_siv));
    printf("\n");

    ikey_tan_keygen_from_seed(kat_key, sizeof(kat_key) - 1u, tan_priv, tan_pub);
    print_hex_line("TAN-KEM PubKey", tan_pub, sizeof(tan_pub));

    emac_hash_at(kat_msg, sizeof(kat_msg) - 1u, 0u, 1700000000u, 0u, kat_salt, emac_tok);
    printf("%-18s = %s\n", "EMAC(t=1700000000)", emac_tok);
    return 0;
}

static uint32_t popcnt8(uint8_t b)
{
    uint32_t c = 0u;
    while (b) { c += (uint32_t)(b & 1u); b >>= 1; }
    return c;
}

static int cmd_inspect(int argc, char **argv)
{
    const char *in_path = NULL;
    FILE *fp = stdin;
    uint8_t *buf = NULL;
    size_t len = 0u, i, j;
    uint32_t hist[256];
    uint32_t ones = 0u, adj_flip_bits = 0u;
    uint32_t min_bin = 0xFFFFFFFFu, max_bin = 0u;
    uint32_t dup_blocks = 0u;
    int argi;

    for (argi = 2; argi < argc; ++argi) {
        if (strcmp(argv[argi], "-in") == 0 && argi + 1 < argc) {
            in_path = argv[++argi];
        } else {
            fprintf(stderr, "Usage: %s inspect [-in <file>]\n", argv[0]);
            return 1;
        }
    }

    if (in_path) {
        fp = fopen(in_path, "rb");
        if (!fp) { fprintf(stderr, "Error: cannot open '%s'\n", in_path); return 1; }
    }
    if (read_all_stream(fp, &buf, &len) != 0) {
        if (fp != stdin) fclose(fp);
        return 1;
    }
    if (fp != stdin) fclose(fp);

    if (len == 0u) {
        fprintf(stderr, "Error: cannot inspect empty 0-byte input.\n");
        free(buf);
        return 1;
    }

    memset(hist, 0, sizeof(hist));
    for (i = 0u; i < len; ++i) {
        hist[buf[i]]++;
        ones += popcnt8(buf[i]);
        if (i + 1u < len) {
            adj_flip_bits += popcnt8((uint8_t)(buf[i] ^ buf[i + 1u]));
        }
    }

    for (i = 0u; i < 256u; ++i) {
        if (hist[i] < min_bin) min_bin = hist[i];
        if (hist[i] > max_bin) max_bin = hist[i];
    }

    /* Check up to first 2,048 16-byte blocks for exact duplicates */
    {
        size_t nblocks = len / 16u;
        if (nblocks > 2048u) nblocks = 2048u;
        for (i = 0u; i < nblocks; ++i) {
            for (j = i + 1u; j < nblocks; ++j) {
                if (memcmp(buf + i * 16u, buf + j * 16u, 16u) == 0) {
                    dup_blocks++;
                }
            }
        }
    }

    printf("Infinikey Statistical Ciphertext Inspector (Pure 32-Bit Integer Analysis)\n");
    printf("-------------------------------------------------------------------------\n");
    printf("Sample size              : %lu bytes (%lu bits)\n",
           (unsigned long)len, (unsigned long)(len * 8u));
    {
        uint32_t total_bits = (uint32_t)(len * 8u);
        uint32_t mono_bps = (total_bits > 0u) ? (uint32_t)((ones * 10000u) / total_bits) : 0u;
        printf("Monobit '1' balance      : %u.%02u%%  (ideal: 50.00%%)\n",
               mono_bps / 100u, mono_bps % 100u);
    }
    if (len > 1u) {
        uint32_t adj_bits = (uint32_t)((len - 1u) * 8u);
        uint32_t adj_bps  = (uint32_t)((adj_flip_bits * 10000u) / adj_bits);
        printf("Serial byte XOR diff     : %u.%02u%%  (ideal: 50.00%%)\n",
               adj_bps / 100u, adj_bps % 100u);
    }
    printf("Byte bin counts (0..255) : min=%u, max=%u, ideal=%lu\n",
           min_bin, max_bin, (unsigned long)(len / 256u));

    if (len >= 256u) {
        uint32_t exp_cnt = (uint32_t)(len / 256u);
        uint32_t sum_sq  = 0u;
        for (i = 0u; i < 256u; ++i) {
            int32_t d = (int32_t)hist[i] - (int32_t)exp_cnt;
            sum_sq += (uint32_t)(d * d);
        }
        printf("Chi-squared (df=255)     : %u.%02u   (uniform range: ~190..325)\n",
               sum_sq / exp_cnt, ((sum_sq % exp_cnt) * 100u) / exp_cnt);
    }
    printf("Duplicate 16-byte blocks : %u\n", dup_blocks);

    free(buf);
    return 0;
}

/* Elapsed microseconds between two timespecs using pure 32-bit math */
static uint32_t elapsed_usec(struct timespec t0, struct timespec t1)
{
    uint32_t d_sec = (uint32_t)(t1.tv_sec - t0.tv_sec);
    int32_t  d_ns  = (int32_t)t1.tv_nsec - (int32_t)t0.tv_nsec;
    if (d_ns < 0) {
        d_sec -= 1u;
        d_ns  += 1000000000;
    }
    return d_sec * 1000000u + (uint32_t)(d_ns / 1000);
}

static int cmd_bench(void)
{
    const size_t BUF_SZ = 1048576u; /* 1 MiB */
    uint8_t *buf = (uint8_t *)malloc(BUF_SZ);
    uint8_t key[32], iv[16], tag[16], d256[32];
    struct timespec t0, t1;
    uint32_t us, iters, i;

    if (!buf) return 1;
    memset(key, 0x5Au, sizeof(key));
    memset(iv,  0x3Cu, sizeof(iv));
    for (i = 0u; i < BUF_SZ; ++i) buf[i] = (uint8_t)(i & 0xFFu);

    printf("Infinikey (IKEY) & EMAC Pure 32-Bit Integer Benchmark (-mgeneral-regs-only)\n");
    printf("---------------------------------------------------------------------------\n");

    /* 1. IKEY Stream (8 MiB) */
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (i = 0u; i < 8u; ++i) {
        ikey_encrypt(key, sizeof(key), iv, sizeof(iv), buf, buf, BUF_SZ);
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    us = elapsed_usec(t0, t1);
    if (us == 0u) us = 1u;
    printf("IKEY-Sym Stream Encrypt  : %4u.%02u MiB/s  (8 MiB in %u.%03u ms)\n",
           (8u * 1000000u) / us, ((8u * 100000000u) / us) % 100u, us / 1000u, us % 1000u);

    /* 2. IKEY-SIV AEAD (4 MiB) */
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (i = 0u; i < 4u; ++i) {
        ikey_encrypt_siv(key, sizeof(key), iv, sizeof(iv), buf, BUF_SZ, tag, buf);
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    us = elapsed_usec(t0, t1);
    if (us == 0u) us = 1u;
    printf("IKEY-SIV 2-Pass AEAD     : %4u.%02u MiB/s  (4 MiB in %u.%03u ms)\n",
           (4u * 1000000u) / us, ((4u * 100000000u) / us) % 100u, us / 1000u, us % 1000u);

    /* 3. IHASH-256 (8 MiB) */
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (i = 0u; i < 8u; ++i) {
        ihash256(buf, BUF_SZ, d256);
        buf[0] ^= d256[0];
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    us = elapsed_usec(t0, t1);
    if (us == 0u) us = 1u;
    printf("IHASH-256 Keyless Sponge : %4u.%02u MiB/s  (8 MiB in %u.%03u ms)\n",
           (8u * 1000000u) / us, ((8u * 100000000u) / us) % 100u, us / 1000u, us % 1000u);

    /* 4. PQTAN-768 (--pq / --lattice) KeyGen + Seal + Open */
    {
        uint8_t *pq_priv = (uint8_t *)malloc(IKEY_PQ_PRIVKEY_BYTES);
        uint8_t *pq_pub  = (uint8_t *)malloc(IKEY_PQ_PUBKEY_BYTES);
        uint8_t *pq_seal = (uint8_t *)malloc(32u + IKEY_PQ_SEAL_OVERHEAD);
        uint8_t pq_out[32];
        iters = 20u;
        if (pq_priv && pq_pub && pq_seal) {
            clock_gettime(CLOCK_MONOTONIC, &t0);
            for (i = 0u; i < iters; ++i) {
                key[0] = (uint8_t)i;
                ikey_pq_keygen_from_seed(key, sizeof(key), pq_priv, pq_pub);
                (void)ikey_pq_seal_key(pq_pub, iv, sizeof(iv), key, 32u, pq_seal);
                (void)ikey_pq_open_key(pq_priv, pq_pub, pq_seal,
                                       32u + IKEY_PQ_SEAL_OVERHEAD, pq_out);
            }
            clock_gettime(CLOCK_MONOTONIC, &t1);
            us = elapsed_usec(t0, t1);
            if (us == 0u) us = 1u;
            printf("IKEY-PQTAN-768 Full Cycle: %4u ops/s    (%u us / keygen+seal+open)\n",
                   (iters * 1000000u) / us, us / iters);
        }
        free(pq_priv); free(pq_pub); free(pq_seal);
    }

    /* 5. EMAC Browser Hash + Backend Check */
    {
        char rjf[EMAC_STR_BUF_SIZE], djt[EMAC_STR_BUF_SIZE];
        uint32_t age = 0u;
        iters = 20u;
        emac_hash_at((const uint8_t *)"bench-pw", 8u, 0u, 1000u, 0u, iv, rjf);
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (i = 0u; i < iters; ++i) {
            emac_hash_at((const uint8_t *)"bench-pw", 8u, 0u, 1005u + i, 0u, iv, djt);
            (void)emac_check_at(rjf, djt, 0u, 60u, 1, 0u, 1006u + i, 5u, &age);
        }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        us = elapsed_usec(t0, t1);
        if (us == 0u) us = 1u;
        printf("EMAC Hash + Check Cycle  : %4u ops/s    (%u us / login+verify)\n",
               (iters * 1000000u) / us, us / iters);
    }

    free(buf);
    return 0;
}

/* --- 5. Asymmetric Warped-Tangent & Crypto-Agile Post-Quantum Hybrid Commands --- */

static int parse_pq_profile_flag(const char *arg, ikey_pq_profile_t *prof_out)
{
    if (strcmp(arg, "--pq") == 0 || strcmp(arg, "--pq-max") == 0 ||
        strcmp(arg, "--pq-immune") == 0) {
        *prof_out = IKEY_PQ_PROFILE_QUAD_MAX;
        return 1;
    }
    if (strcmp(arg, "--pq-lwe") == 0 || strcmp(arg, "--lattice") == 0 ||
        strcmp(arg, "--pq-unstructured") == 0) {
        *prof_out = IKEY_PQ_PROFILE_ULWE1344;
        return 1;
    }
    if (strcmp(arg, "--pq-code") == 0 || strcmp(arg, "--code") == 0) {
        *prof_out = IKEY_PQ_PROFILE_CODE256;
        return 1;
    }
    if (strcmp(arg, "--pq-1024") == 0) {
        *prof_out = IKEY_PQ_PROFILE_MLWE1024;
        return 1;
    }
    if (strcmp(arg, "--pq-768") == 0) {
        *prof_out = IKEY_PQ_PROFILE_MLWE768;
        return 1;
    }
    return 0;
}

static int read_file_all_path(const char *path, uint8_t **out_buf, size_t *out_len)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "Error: cannot open '%s'\n", path);
        return -1;
    }
    if (read_all_stream(fp, out_buf, out_len) != 0) {
        fclose(fp);
        return -1;
    }
    fclose(fp);
    return 0;
}

static int cmd_tan_keygen(int argc, char **argv)
{
    const char *pub_path = NULL;
    const char *sec_path = NULL;
    const char *seed_str = NULL;
    ikey_pq_profile_t profile = IKEY_PQ_PROFILE_UNKNOWN;
    uint8_t entropy[64];
    uint8_t *priv = NULL;
    uint8_t *pub  = NULL;
    size_t priv_cap, pub_cap, priv_len = 0u, pub_len = 0u;
    int i, rc = 1;

    for (i = 2; i < argc; ++i) {
        if (parse_pq_profile_flag(argv[i], &profile)) { /* handled */ }
        else if (strcmp(argv[i], "-pub") == 0 && i + 1 < argc) pub_path = argv[++i];
        else if (strcmp(argv[i], "-sec") == 0 && i + 1 < argc) sec_path = argv[++i];
        else if (strcmp(argv[i], "-seed") == 0 && i + 1 < argc) seed_str = argv[++i];
        else { fprintf(stderr, "Unknown option: %s\n", argv[i]); return 1; }
    }
    if (!pub_path || !sec_path) {
        fprintf(stderr, "Error: tan-keygen requires -pub <file> and -sec <file>\n");
        return 1;
    }

    priv_cap = (profile != IKEY_PQ_PROFILE_UNKNOWN)
               ? ikey_pq_privkey_size(profile) : IKEY_TAN_PRIVKEY_BYTES;
    pub_cap  = (profile != IKEY_PQ_PROFILE_UNKNOWN)
               ? ikey_pq_pubkey_size(profile) : IKEY_TAN_PUBKEY_BYTES;
    priv = (uint8_t *)malloc(priv_cap);
    pub  = (uint8_t *)malloc(pub_cap);
    if (!priv || !pub) {
        free(priv); free(pub);
        return 1;
    }

    {
        const uint8_t *s_ptr;
        size_t s_len;
        if (seed_str) {
            s_ptr = (const uint8_t *)seed_str;
            s_len = strlen(seed_str);
        } else {
            if (ikey_random_bytes(entropy, sizeof(entropy)) != 0) goto cleanup;
            s_ptr = entropy;
            s_len = sizeof(entropy);
        }

        if (profile != IKEY_PQ_PROFILE_UNKNOWN) {
            if (ikey_pq_keygen_ex(profile, s_ptr, s_len,
                                  priv, priv_cap, &priv_len,
                                  pub,  pub_cap,  &pub_len) != 0) {
                fprintf(stderr, "Error: PQ key generation failed.\n");
                goto cleanup;
            }
        } else {
            ikey_tan_keygen_from_seed(s_ptr, s_len, priv, pub);
            priv_len = IKEY_TAN_PRIVKEY_BYTES;
            pub_len  = IKEY_TAN_PUBKEY_BYTES;
        }
    }

    if (write_file_bytes(pub_path, pub, pub_len) == 0 &&
        write_file_bytes(sec_path, priv, priv_len) == 0) {
        rc = 0;
    }

cleanup:
    ikey_zeroize(entropy, sizeof(entropy));
    ikey_zeroize(priv, priv_cap);
    free(priv);
    free(pub);
    return rc;
}

static int cmd_tan_seal(int argc, char **argv)
{
    const char *peer_path = NULL;
    const char *in_path   = NULL;
    const char *out_path  = NULL;
    ikey_pq_profile_t ignored_flag = IKEY_PQ_PROFILE_UNKNOWN;
    ikey_pq_profile_t detected;
    uint8_t *peer = NULL;
    size_t peer_len = 0u;
    uint8_t ephem_seed[64];
    uint8_t *key_in = NULL;
    size_t key_len = 0u, overhead, sealed_len = 0u;
    uint8_t *sealed = NULL;
    int i, rc = 1, seal_rc;

    for (i = 2; i < argc; ++i) {
        if (parse_pq_profile_flag(argv[i], &ignored_flag)) { /* auto-detected from pubkey */ }
        else if (strcmp(argv[i], "-peer") == 0 && i + 1 < argc) peer_path = argv[++i];
        else if (strcmp(argv[i], "-in") == 0 && i + 1 < argc) in_path = argv[++i];
        else if (strcmp(argv[i], "-out") == 0 && i + 1 < argc) out_path = argv[++i];
        else { fprintf(stderr, "Unknown option: %s\n", argv[i]); return 1; }
    }
    if (!peer_path || !in_path || !out_path) {
        fprintf(stderr, "Error: tan-seal requires -peer <pub>, -in <keyfile>, -out <sealed>\n");
        return 1;
    }

    if (read_file_all_path(peer_path, &peer, &peer_len) != 0) return 1;
    if (read_file_all_path(in_path, &key_in, &key_len) != 0) {
        free(peer);
        return 1;
    }
    if (ikey_random_bytes(ephem_seed, sizeof(ephem_seed)) != 0) goto done;

    detected = ikey_pq_detect_profile(peer, peer_len);
    if (detected != IKEY_PQ_PROFILE_UNKNOWN) {
        overhead = ikey_pq_seal_overhead(detected);
        sealed = (uint8_t *)malloc(key_len + overhead);
        if (!sealed) goto done;
        seal_rc = ikey_pq_seal_ex(peer, peer_len,
                                  ephem_seed, sizeof(ephem_seed),
                                  key_in, key_len,
                                  sealed, key_len + overhead, &sealed_len);
    } else if (peer_len == IKEY_TAN_PUBKEY_BYTES) {
        overhead = IKEY_TAN_SEAL_OVERHEAD;
        sealed_len = key_len + overhead;
        sealed = (uint8_t *)malloc(sealed_len);
        if (!sealed) goto done;
        seal_rc = ikey_tan_seal_key(peer, ephem_seed, sizeof(ephem_seed),
                                    key_in, key_len, sealed);
    } else {
        fprintf(stderr, "Error: unrecognized recipient public key format (%u bytes).\n",
                (unsigned)peer_len);
        goto done;
    }

    if (seal_rc != 0) {
        fprintf(stderr, "Error: invalid recipient public key.\n");
        goto done;
    }
    if (write_file_bytes(out_path, sealed, sealed_len) == 0) {
        rc = 0;
    }

done:
    ikey_zeroize(ephem_seed, sizeof(ephem_seed));
    free(peer);
    if (key_in) { ikey_zeroize(key_in, key_len); free(key_in); }
    if (sealed) { free(sealed); }
    return rc;
}

static int cmd_tan_open(int argc, char **argv)
{
    const char *sec_path = NULL;
    const char *pub_path = NULL;
    const char *in_path  = NULL;
    const char *out_path = NULL;
    ikey_pq_profile_t ignored_flag = IKEY_PQ_PROFILE_UNKNOWN;
    ikey_pq_profile_t detected;
    uint8_t *priv = NULL, *pub = NULL, *sealed = NULL, *key_out = NULL;
    size_t priv_len = 0u, pub_len = 0u, sealed_len = 0u, overhead, key_len = 0u;
    int i, rc = 1, open_rc;

    for (i = 2; i < argc; ++i) {
        if (parse_pq_profile_flag(argv[i], &ignored_flag)) { /* auto-detected from key */ }
        else if (strcmp(argv[i], "-sec") == 0 && i + 1 < argc) sec_path = argv[++i];
        else if (strcmp(argv[i], "-pub") == 0 && i + 1 < argc) pub_path = argv[++i];
        else if (strcmp(argv[i], "-in") == 0 && i + 1 < argc) in_path = argv[++i];
        else if (strcmp(argv[i], "-out") == 0 && i + 1 < argc) out_path = argv[++i];
        else { fprintf(stderr, "Unknown option: %s\n", argv[i]); return 1; }
    }
    if (!sec_path || !pub_path || !in_path || !out_path) {
        fprintf(stderr, "Error: tan-open requires -sec, -pub, -in, -out\n");
        return 1;
    }

    if (read_file_all_path(sec_path, &priv, &priv_len) != 0 ||
        read_file_all_path(pub_path, &pub, &pub_len) != 0 ||
        read_file_all_path(in_path, &sealed, &sealed_len) != 0) {
        goto done;
    }

    detected = ikey_pq_detect_profile(pub, pub_len);
    if (detected != IKEY_PQ_PROFILE_UNKNOWN) {
        overhead = ikey_pq_seal_overhead(detected);
        if (sealed_len < overhead) {
            fprintf(stderr, "Error: sealed key envelope truncated.\n");
            goto done;
        }
        key_len = sealed_len - overhead;
        key_out = (uint8_t *)malloc(key_len ? key_len : 1u);
        if (!key_out) goto done;
        open_rc = ikey_pq_open_ex(priv, priv_len, pub, pub_len,
                                  sealed, sealed_len,
                                  key_out, key_len, &key_len);
    } else if (priv_len == IKEY_TAN_PRIVKEY_BYTES && pub_len == IKEY_TAN_PUBKEY_BYTES) {
        overhead = IKEY_TAN_SEAL_OVERHEAD;
        if (sealed_len < overhead) {
            fprintf(stderr, "Error: sealed key envelope truncated.\n");
            goto done;
        }
        key_len = sealed_len - overhead;
        key_out = (uint8_t *)malloc(key_len ? key_len : 1u);
        if (!key_out) goto done;
        open_rc = ikey_tan_open_key(priv, pub, sealed, sealed_len, key_out);
    } else {
        fprintf(stderr, "Error: unrecognized key format.\n");
        goto done;
    }

    if (open_rc != 0) {
        fprintf(stderr, "Error: key unwrap failed (tampered envelope or wrong key).\n");
        goto done;
    }
    if (write_file_bytes(out_path, key_out, key_len) == 0) {
        rc = 0;
    }

done:
    if (priv)    { ikey_zeroize(priv, priv_len); free(priv); }
    if (pub)     { free(pub); }
    if (sealed)  { free(sealed); }
    if (key_out) { ikey_zeroize(key_out, key_len); free(key_out); }
    return rc;
}

/* --- Main Dispatcher & `enc` / `dec` --- */

int main(int argc, char **argv)
{
    int is_enc       = 0;
    int use_siv      = 0;
    int auto_iv      = 0;
    int key_supplied = 0;
    ikey_encoding_t fmt = IKEY_FMT_RAW;
    const char *in_path  = NULL;
    const char *out_path = NULL;

    ikey_ctx_t kctx;
    uint8_t auto_iv_buf[IKEY_AUTO_IV_BYTES];
    uint8_t *iv_buf     = NULL;
    size_t iv_len       = 0u;
    uint8_t *in_buf     = NULL;
    size_t in_len       = 0u;
    uint8_t *work_in    = NULL;
    size_t work_in_len  = 0u;
    uint8_t *out_buf    = NULL;
    size_t out_len      = 0u;
    FILE *in_fp  = stdin;
    FILE *out_fp = stdout;
    int rc = 1;
    int argi;

    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    if (strcmp(argv[1], "gen-key") == 0) {
        return cmd_gen_random(argc, argv, IKEY_DEFAULT_KEY_BYTES);
    } else if (strcmp(argv[1], "gen-iv") == 0) {
        return cmd_gen_random(argc, argv, IKEY_DEFAULT_IV_BYTES);
    } else if (strcmp(argv[1], "encode") == 0) {
        return cmd_codec(argc, argv, 1);
    } else if (strcmp(argv[1], "decode") == 0) {
        return cmd_codec(argc, argv, 0);
    } else if (strcmp(argv[1], "angles") == 0) {
        cmd_angles();
        return 0;
    } else if (strcmp(argv[1], "kat") == 0) {
        return cmd_kat();
    } else if (strcmp(argv[1], "inspect") == 0 || strcmp(argv[1], "stat-test") == 0) {
        return cmd_inspect(argc, argv);
    } else if (strcmp(argv[1], "bench") == 0) {
        return cmd_bench();
    } else if (strcmp(argv[1], "hash") == 0) {
        return cmd_hash(argc, argv);
    } else if (strcmp(argv[1], "tan-keygen") == 0) {
        return cmd_tan_keygen(argc, argv);
    } else if (strcmp(argv[1], "tan-seal") == 0) {
        return cmd_tan_seal(argc, argv);
    } else if (strcmp(argv[1], "tan-open") == 0) {
        return cmd_tan_open(argc, argv);
    } else if (strcmp(argv[1], "enc") == 0) {
        is_enc = 1;
    } else if (strcmp(argv[1], "dec") == 0) {
        is_enc = 0;
    } else {
        print_usage(argv[0]);
        return 1;
    }

    ikey_key_begin(&kctx);

    for (argi = 2; argi < argc; ++argi) {
        if (strcmp(argv[argi], "-k") == 0 && argi + 1 < argc) {
            const char *ks = argv[++argi];
            ikey_key_absorb(&kctx, (const uint8_t *)ks, strlen(ks));
            key_supplied = 1;
        } else if (strcmp(argv[argi], "-K") == 0 && argi + 1 < argc) {
            uint8_t *kb = NULL; size_t kl = 0u;
            if (decode_arg_text(IKEY_FMT_HEX, argv[++argi], &kb, &kl) != 0) goto cleanup;
            ikey_key_absorb(&kctx, kb, kl);
            ikey_zeroize(kb, kl); free(kb);
            key_supplied = 1;
        } else if (strcmp(argv[argi], "--key-b64") == 0 && argi + 1 < argc) {
            const char *s = argv[++argi];
            ikey_encoding_t kf = (strchr(s, '-') || strchr(s, '_'))
                                 ? IKEY_FMT_BASE64URL : IKEY_FMT_BASE64;
            uint8_t *kb = NULL; size_t kl = 0u;
            if (decode_arg_text(kf, s, &kb, &kl) != 0) goto cleanup;
            ikey_key_absorb(&kctx, kb, kl);
            ikey_zeroize(kb, kl); free(kb);
            key_supplied = 1;
        } else if (strcmp(argv[argi], "--key-b32") == 0 && argi + 1 < argc) {
            uint8_t *kb = NULL; size_t kl = 0u;
            if (decode_arg_text(IKEY_FMT_BASE32, argv[++argi], &kb, &kl) != 0) goto cleanup;
            ikey_key_absorb(&kctx, kb, kl);
            ikey_zeroize(kb, kl); free(kb);
            key_supplied = 1;
        } else if (strcmp(argv[argi], "--key-file") == 0 && argi + 1 < argc) {
            if (absorb_key_file(&kctx, argv[++argi]) != 0) goto cleanup;
            key_supplied = 1;
        } else if (strcmp(argv[argi], "--pi-key") == 0) {
            ikey_key_absorb(&kctx, PI_TEST_KEY_BYTES, sizeof(PI_TEST_KEY_BYTES));
            key_supplied = 1;
        } else if (strcmp(argv[argi], "-i") == 0 && argi + 1 < argc) {
            const char *is = argv[++argi];
            free(iv_buf);
            iv_len = strlen(is);
            iv_buf = (uint8_t *)malloc(iv_len ? iv_len : 1u);
            if (!iv_buf) goto cleanup;
            memcpy(iv_buf, is, iv_len);
        } else if (strcmp(argv[argi], "-I") == 0 && argi + 1 < argc) {
            free(iv_buf); iv_buf = NULL;
            if (decode_arg_text(IKEY_FMT_HEX, argv[++argi], &iv_buf, &iv_len) != 0) goto cleanup;
        } else if (strcmp(argv[argi], "--iv-b64") == 0 && argi + 1 < argc) {
            const char *s = argv[++argi];
            ikey_encoding_t ivf = (strchr(s, '-') || strchr(s, '_'))
                                  ? IKEY_FMT_BASE64URL : IKEY_FMT_BASE64;
            free(iv_buf); iv_buf = NULL;
            if (decode_arg_text(ivf, s, &iv_buf, &iv_len) != 0) goto cleanup;
        } else if (strcmp(argv[argi], "--iv-file") == 0 && argi + 1 < argc) {
            FILE *ifp = fopen(argv[++argi], "rb");
            if (!ifp) { fprintf(stderr, "Error: cannot open IV file.\n"); goto cleanup; }
            free(iv_buf); iv_buf = NULL;
            if (read_all_stream(ifp, &iv_buf, &iv_len) != 0) { fclose(ifp); goto cleanup; }
            fclose(ifp);
        } else if (strcmp(argv[argi], "--auto-iv") == 0) {
            auto_iv = 1;
        } else if (strcmp(argv[argi], "--siv") == 0) {
            use_siv = 1;
        } else if (strcmp(argv[argi], "--format") == 0 && argi + 1 < argc) {
            if (ikey_parse_format_name(argv[++argi], &fmt) != 0) {
                fprintf(stderr, "Error: unknown format '%s'\n", argv[argi]);
                goto cleanup;
            }
        } else if (check_fmt_shorthand(argv[argi], &fmt)) {
            /* handled */
        } else if (strcmp(argv[argi], "-in") == 0 && argi + 1 < argc) {
            in_path = argv[++argi];
        } else if (strcmp(argv[argi], "-out") == 0 && argi + 1 < argc) {
            out_path = argv[++argi];
        } else {
            fprintf(stderr, "Unknown or incomplete option: %s\n", argv[argi]);
            print_usage(argv[0]);
            goto cleanup;
        }
    }

    if (!key_supplied) {
        fprintf(stderr, "Error: please specify a key (-k, -K, --key-b64, --key-file, or --pi-key).\n");
        goto cleanup;
    }
    if (auto_iv && iv_buf != NULL) {
        fprintf(stderr, "Error: --auto-iv cannot be combined with an explicit IV option.\n");
        goto cleanup;
    }

    ikey_key_finalize(&kctx);

    if (in_path) {
        in_fp = fopen(in_path, "rb");
        if (!in_fp) { fprintf(stderr, "Error: cannot open '%s'\n", in_path); goto cleanup; }
    }
    if (read_all_stream(in_fp, &in_buf, &in_len) != 0) goto cleanup;

    /* On `dec`, decode ciphertext from hex / base64 / base64url / base32 if requested */
    if (!is_enc && fmt != IKEY_FMT_RAW) {
        size_t cap = ikey_max_decoded_size(fmt, in_len);
        work_in = (uint8_t *)malloc(cap ? cap : 1u);
        if (!work_in) goto cleanup;
        if (ikey_decode_format(fmt, (const char *)in_buf, in_len,
                               work_in, &work_in_len) != 0) {
            fprintf(stderr, "Error: failed decoding input ciphertext.\n");
            goto cleanup;
        }
    } else {
        work_in = in_buf;
        work_in_len = in_len;
        in_buf = NULL;
    }

    /* Handle `--auto-iv` prefix generation (`enc`) or extraction (`dec`) */
    {
        const uint8_t *active_iv = iv_buf;
        size_t active_iv_len     = iv_len;
        const uint8_t *payload   = work_in;
        size_t payload_len       = work_in_len;
        size_t iv_prefix         = 0u;

        if (auto_iv) {
            if (is_enc) {
                if (ikey_generate_iv(auto_iv_buf, sizeof(auto_iv_buf)) != 0) goto cleanup;
                active_iv     = auto_iv_buf;
                active_iv_len = sizeof(auto_iv_buf);
                iv_prefix     = IKEY_AUTO_IV_BYTES;
            } else {
                if (work_in_len < IKEY_AUTO_IV_BYTES) {
                    fprintf(stderr, "Error: input shorter than 16-byte --auto-iv header.\n");
                    goto cleanup;
                }
                active_iv     = work_in;
                active_iv_len = IKEY_AUTO_IV_BYTES;
                payload       = work_in + IKEY_AUTO_IV_BYTES;
                payload_len   = work_in_len - IKEY_AUTO_IV_BYTES;
            }
        }

        if (!use_siv) {
            ikey_ctx_t sctx;
            out_len = iv_prefix + payload_len;
            out_buf = (uint8_t *)malloc(out_len ? out_len : 1u);
            if (!out_buf) goto cleanup;

            if (iv_prefix) {
                memcpy(out_buf, active_iv, IKEY_AUTO_IV_BYTES);
            }
            ikey_set_iv(&sctx, &kctx, active_iv, active_iv_len);
            if (is_enc) {
                ikey_encrypt_stream(&sctx, payload, out_buf + iv_prefix, payload_len);
            } else {
                ikey_decrypt_stream(&sctx, payload, out_buf, payload_len);
            }
            ikey_zeroize(&sctx, sizeof(sctx));
        } else {
            if (is_enc) {
                out_len = iv_prefix + IKEY_SIV_TAG_BYTES + payload_len;
                out_buf = (uint8_t *)malloc(out_len ? out_len : 1u);
                if (!out_buf) goto cleanup;

                if (iv_prefix) {
                    memcpy(out_buf, active_iv, IKEY_AUTO_IV_BYTES);
                }
                ikey_encrypt_siv_ctx(&kctx, active_iv, active_iv_len,
                                     payload, payload_len,
                                     out_buf + iv_prefix,
                                     out_buf + iv_prefix + IKEY_SIV_TAG_BYTES);
            } else {
                if (payload_len < IKEY_SIV_TAG_BYTES) {
                    fprintf(stderr, "Error: SIV ciphertext shorter than 16-byte tag.\n");
                    goto cleanup;
                }
                out_len = payload_len - IKEY_SIV_TAG_BYTES;
                out_buf = (uint8_t *)malloc(out_len ? out_len : 1u);
                if (!out_buf) goto cleanup;

                if (ikey_decrypt_siv_ctx(&kctx, active_iv, active_iv_len,
                                         payload,
                                         payload + IKEY_SIV_TAG_BYTES, out_len,
                                         out_buf) != 0) {
                    fprintf(stderr, "Error: SIV authentication failed (wrong key/IV or tampered data).\n");
                    goto cleanup;
                }
            }
        }
    }

    if (out_path) {
        out_fp = fopen(out_path, "wb");
        if (!out_fp) { fprintf(stderr, "Error: cannot open '%s'\n", out_path); goto cleanup; }
    }

    if (is_enc && fmt != IKEY_FMT_RAW) {
        if (write_formatted_output(out_fp, fmt, out_buf, out_len) != 0) goto cleanup;
    } else if (out_len > 0u) {
        if (fwrite(out_buf, 1u, out_len, out_fp) != out_len) goto cleanup;
    }

    rc = 0;

cleanup:
    if (in_fp && in_fp != stdin) fclose(in_fp);
    if (out_fp && out_fp != stdout) fclose(out_fp);
    ikey_zeroize(&kctx, sizeof(kctx));
    ikey_zeroize(auto_iv_buf, sizeof(auto_iv_buf));
    if (iv_buf) { ikey_zeroize(iv_buf, iv_len); free(iv_buf); }
    if (in_buf) { ikey_zeroize(in_buf, in_len); free(in_buf); }
    if (work_in) { ikey_zeroize(work_in, work_in_len); free(work_in); }
    if (out_buf) { ikey_zeroize(out_buf, out_len); free(out_buf); }
    return rc;
}
