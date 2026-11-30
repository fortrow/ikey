/*
 * ikey_cli.c - Command-Line Utility for Infinikey (IKEY) Symmetric Cipher &
 *              Warped-Tangent Asymmetric MB-Scale Key Exchange
 *
 * SPDX-License-Identifier: MIT
 */

#include "ikey.h"
#include "ihash.h"
#include "ikey_tan.h"
#include "ikey_pq.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CLI_CHUNK_SIZE 4096u

/* 64-byte exact hexadecimal fractional expansion of pi for --pi-key testing */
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
        "Infinikey (IKEY) - 32-Bit Integer Unit-Circle Cipher, Hash & Tangent KEM\n\n"
        "Hash & Symmetric Commands:\n"
        "  %s angles\n"
        "  %s hash [-256|-512] [-in <file>]\n"
        "  %s enc  [options] [-in <file>] [-out <file>]\n"
        "  %s dec  [options] [-in <file>] [-out <file>]\n\n"
        "Asymmetric Warped-Tangent & Post-Quantum Hybrid Commands (MB-scale keys):\n"
        "  %s tan-keygen [--pq|--lattice] -pub <pubfile> -sec <secfile> [-seed <text>]\n"
        "  %s tan-seal   [--pq|--lattice] -peer <peer.pub> -in <ikey.key> -out <sealed.kex>\n"
        "  %s tan-open   [--pq|--lattice] -sec <my.sec> -pub <my.pub> -in <sealed.kex> -out <ikey.key>\n\n"
        "Symmetric Key & IV Options:\n"
        "  -k <text>         Secret key passphrase string\n"
        "  -K <hex>          Secret key as hexadecimal bytes\n"
        "  --key-file <path> Stream arbitrary-length key (e.g. 1 MB key) from a file\n"
        "  --pi-key          Test mode: use 512-bit constant pi expansion as key\n"
        "  -i <text>         Optional Initialization Vector string\n"
        "  -I <hex>          Optional Initialization Vector as hex bytes\n"
        "  --iv-file <path>  Read optional IV bytes from file\n"
        "  --siv             Enable 16-byte Synthetic IV (full-file avalanche + auth)\n"
        "  --hex             Hex-encode ciphertext on 'enc' / hex-decode on 'dec'\n",
        prog, prog, prog, prog, prog, prog, prog);
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int decode_hex(const char *hex, uint8_t **out_buf, size_t *out_len)
{
    size_t slen = strlen(hex);
    size_t i, nbytes;
    uint8_t *buf;

    if ((slen & 1u) != 0u) {
        fprintf(stderr, "Error: hex string must have an even number of digits.\n");
        return -1;
    }
    nbytes = slen / 2u;
    buf = (uint8_t *)malloc(nbytes ? nbytes : 1u);
    if (!buf) {
        return -1;
    }
    for (i = 0u; i < nbytes; ++i) {
        int hi = hex_nibble(hex[2u * i]);
        int lo = hex_nibble(hex[2u * i + 1u]);
        if (hi < 0 || lo < 0) {
            free(buf);
            fprintf(stderr, "Error: invalid character in hex string.\n");
            return -1;
        }
        buf[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_buf = buf;
    *out_len = nbytes;
    return 0;
}

static int read_all_stream(FILE *fp, uint8_t **out_buf, size_t *out_len)
{
    size_t cap = 4096u;
    size_t len = 0u;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) {
        return -1;
    }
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

static int read_file_exact(const char *path, uint8_t *buf, size_t expected_len)
{
    FILE *fp = fopen(path, "rb");
    size_t got;
    uint8_t extra;
    if (!fp) {
        fprintf(stderr, "Error: cannot open '%s'\n", path);
        return -1;
    }
    got = fread(buf, 1u, expected_len, fp);
    if (got != expected_len || fread(&extra, 1u, 1u, fp) != 0u) {
        fclose(fp);
        fprintf(stderr, "Error: expected %lu bytes in '%s'\n",
                (unsigned long)expected_len, path);
        return -1;
    }
    fclose(fp);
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

static int get_os_urandom(uint8_t *buf, size_t len)
{
    FILE *fp = fopen("/dev/urandom", "rb");
    if (!fp) {
        fprintf(stderr, "Error: cannot open /dev/urandom for entropy\n");
        return -1;
    }
    if (fread(buf, 1u, len, fp) != len) {
        fclose(fp);
        return -1;
    }
    fclose(fp);
    return 0;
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
        if (n > 0u) {
            ikey_key_absorb(kctx, chunk, n);
        }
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
    const char *in_path = NULL;
    FILE *fp = stdin;
    ihash_ctx_t hctx;
    uint8_t chunk[CLI_CHUNK_SIZE];
    uint8_t digest[IHASH512_BYTES];
    size_t dlen, j;
    int i;

    for (i = 2; i < argc; ++i) {
        if (strcmp(argv[i], "-256") == 0) bits = 256;
        else if (strcmp(argv[i], "-512") == 0) bits = 512;
        else if (strcmp(argv[i], "-in") == 0 && i + 1 < argc) in_path = argv[++i];
        else { fprintf(stderr, "Unknown hash option: %s\n", argv[i]); return 1; }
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

    for (j = 0u; j < dlen; ++j) {
        printf("%02x", digest[j]);
    }
    printf("\n");
    return 0;
}

static int is_pq_flag(const char *arg)
{
    return (strcmp(arg, "--pq") == 0 || strcmp(arg, "--lattice") == 0) ? 1 : 0;
}

static int cmd_tan_keygen(int argc, char **argv)
{
    const char *pub_path = NULL;
    const char *sec_path = NULL;
    const char *seed_str = NULL;
    int use_pq = 0;
    uint8_t entropy[64];
    uint8_t priv[IKEY_PQ_PRIVKEY_BYTES];
    uint8_t pub[IKEY_PQ_PUBKEY_BYTES];
    size_t priv_len, pub_len;
    int i, rc = 1;

    for (i = 2; i < argc; ++i) {
        if (is_pq_flag(argv[i])) use_pq = 1;
        else if (strcmp(argv[i], "-pub") == 0 && i + 1 < argc) pub_path = argv[++i];
        else if (strcmp(argv[i], "-sec") == 0 && i + 1 < argc) sec_path = argv[++i];
        else if (strcmp(argv[i], "-seed") == 0 && i + 1 < argc) seed_str = argv[++i];
        else { fprintf(stderr, "Unknown option: %s\n", argv[i]); return 1; }
    }
    if (!pub_path || !sec_path) {
        fprintf(stderr, "Error: tan-keygen requires -pub <file> and -sec <file>\n");
        return 1;
    }

    priv_len = use_pq ? IKEY_PQ_PRIVKEY_BYTES : IKEY_TAN_PRIVKEY_BYTES;
    pub_len  = use_pq ? IKEY_PQ_PUBKEY_BYTES  : IKEY_TAN_PUBKEY_BYTES;

    if (seed_str) {
        if (use_pq) {
            ikey_pq_keygen_from_seed((const uint8_t *)seed_str, strlen(seed_str), priv, pub);
        } else {
            ikey_tan_keygen_from_seed((const uint8_t *)seed_str, strlen(seed_str), priv, pub);
        }
    } else {
        if (get_os_urandom(entropy, sizeof(entropy)) != 0) return 1;
        if (use_pq) {
            ikey_pq_keygen_from_seed(entropy, sizeof(entropy), priv, pub);
        } else {
            ikey_tan_keygen_from_seed(entropy, sizeof(entropy), priv, pub);
        }
        ikey_zeroize(entropy, sizeof(entropy));
    }

    if (write_file_bytes(pub_path, pub, pub_len) == 0 &&
        write_file_bytes(sec_path, priv, priv_len) == 0) {
        rc = 0;
    }
    ikey_zeroize(priv, sizeof(priv));
    return rc;
}

static int cmd_tan_seal(int argc, char **argv)
{
    const char *peer_path = NULL;
    const char *in_path   = NULL;
    const char *out_path  = NULL;
    int use_pq = 0;
    uint8_t peer[IKEY_PQ_PUBKEY_BYTES];
    uint8_t ephem_seed[64];
    uint8_t *key_in = NULL;
    size_t key_len = 0u, peer_len, overhead;
    uint8_t *sealed = NULL;
    FILE *fp;
    int i, rc = 1, seal_rc;

    for (i = 2; i < argc; ++i) {
        if (is_pq_flag(argv[i])) use_pq = 1;
        else if (strcmp(argv[i], "-peer") == 0 && i + 1 < argc) peer_path = argv[++i];
        else if (strcmp(argv[i], "-in") == 0 && i + 1 < argc) in_path = argv[++i];
        else if (strcmp(argv[i], "-out") == 0 && i + 1 < argc) out_path = argv[++i];
        else { fprintf(stderr, "Unknown option: %s\n", argv[i]); return 1; }
    }
    if (!peer_path || !in_path || !out_path) {
        fprintf(stderr, "Error: tan-seal requires -peer <pub>, -in <keyfile>, -out <sealed>\n");
        return 1;
    }

    peer_len = use_pq ? IKEY_PQ_PUBKEY_BYTES  : IKEY_TAN_PUBKEY_BYTES;
    overhead = use_pq ? IKEY_PQ_SEAL_OVERHEAD : IKEY_TAN_SEAL_OVERHEAD;

    if (read_file_exact(peer_path, peer, peer_len) != 0) return 1;
    if (get_os_urandom(ephem_seed, sizeof(ephem_seed)) != 0) return 1;

    fp = fopen(in_path, "rb");
    if (!fp) {
        fprintf(stderr, "Error: cannot open '%s'\n", in_path);
        ikey_zeroize(ephem_seed, sizeof(ephem_seed));
        return 1;
    }
    if (read_all_stream(fp, &key_in, &key_len) != 0) {
        fclose(fp);
        ikey_zeroize(ephem_seed, sizeof(ephem_seed));
        return 1;
    }
    fclose(fp);

    sealed = (uint8_t *)malloc(key_len + overhead);
    if (!sealed) goto done;

    seal_rc = use_pq
        ? ikey_pq_seal_key(peer, ephem_seed, sizeof(ephem_seed), key_in, key_len, sealed)
        : ikey_tan_seal_key(peer, ephem_seed, sizeof(ephem_seed), key_in, key_len, sealed);

    if (seal_rc != 0) {
        fprintf(stderr, "Error: invalid recipient public key.\n");
        goto done;
    }
    if (write_file_bytes(out_path, sealed, key_len + overhead) == 0) {
        rc = 0;
    }

done:
    ikey_zeroize(ephem_seed, sizeof(ephem_seed));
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
    int use_pq = 0;
    uint8_t priv[IKEY_PQ_PRIVKEY_BYTES];
    uint8_t pub[IKEY_PQ_PUBKEY_BYTES];
    uint8_t *sealed = NULL;
    size_t sealed_len = 0u, priv_len, pub_len, overhead;
    uint8_t *key_out = NULL;
    size_t key_len = 0u;
    FILE *fp;
    int i, rc = 1, open_rc;

    for (i = 2; i < argc; ++i) {
        if (is_pq_flag(argv[i])) use_pq = 1;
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

    priv_len = use_pq ? IKEY_PQ_PRIVKEY_BYTES : IKEY_TAN_PRIVKEY_BYTES;
    pub_len  = use_pq ? IKEY_PQ_PUBKEY_BYTES  : IKEY_TAN_PUBKEY_BYTES;
    overhead = use_pq ? IKEY_PQ_SEAL_OVERHEAD : IKEY_TAN_SEAL_OVERHEAD;

    if (read_file_exact(sec_path, priv, priv_len) != 0 ||
        read_file_exact(pub_path, pub, pub_len) != 0) {
        ikey_zeroize(priv, sizeof(priv));
        return 1;
    }

    fp = fopen(in_path, "rb");
    if (!fp) {
        fprintf(stderr, "Error: cannot open '%s'\n", in_path);
        ikey_zeroize(priv, sizeof(priv));
        return 1;
    }
    if (read_all_stream(fp, &sealed, &sealed_len) != 0) {
        fclose(fp);
        ikey_zeroize(priv, sizeof(priv));
        return 1;
    }
    fclose(fp);

    if (sealed_len < overhead) {
        fprintf(stderr, "Error: sealed key envelope truncated.\n");
        goto done;
    }
    key_len = sealed_len - overhead;
    key_out = (uint8_t *)malloc(key_len ? key_len : 1u);
    if (!key_out) goto done;

    open_rc = use_pq
        ? ikey_pq_open_key(priv, pub, sealed, sealed_len, key_out)
        : ikey_tan_open_key(priv, pub, sealed, sealed_len, key_out);

    if (open_rc != 0) {
        fprintf(stderr, "Error: key unwrap failed (tampered envelope or wrong key).\n");
        goto done;
    }
    if (write_file_bytes(out_path, key_out, key_len) == 0) {
        rc = 0;
    }

done:
    ikey_zeroize(priv, sizeof(priv));
    if (sealed) free(sealed);
    if (key_out) { ikey_zeroize(key_out, key_len); free(key_out); }
    return rc;
}

int main(int argc, char **argv)
{
    int is_enc = 0;
    int use_siv = 0;
    int use_hex = 0;
    int key_supplied = 0;
    const char *in_path = NULL;
    const char *out_path = NULL;

    ikey_ctx_t kctx;
    uint8_t *iv_buf = NULL;
    size_t iv_len = 0u;
    uint8_t *in_buf = NULL;
    size_t in_len = 0u;
    uint8_t *work_in = NULL;
    size_t work_in_len = 0u;
    uint8_t *out_buf = NULL;
    size_t out_len = 0u;
    FILE *in_fp = stdin;
    FILE *out_fp = stdout;
    int rc = 1;
    int argi;

    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    if (strcmp(argv[1], "angles") == 0) {
        cmd_angles();
        return 0;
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
            uint8_t *kb = NULL;
            size_t kl = 0u;
            if (decode_hex(argv[++argi], &kb, &kl) != 0) goto cleanup;
            ikey_key_absorb(&kctx, kb, kl);
            ikey_zeroize(kb, kl);
            free(kb);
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
            free(iv_buf);
            iv_buf = NULL;
            if (decode_hex(argv[++argi], &iv_buf, &iv_len) != 0) goto cleanup;
        } else if (strcmp(argv[argi], "--iv-file") == 0 && argi + 1 < argc) {
            FILE *ifp = fopen(argv[++argi], "rb");
            if (!ifp) {
                fprintf(stderr, "Error: cannot open IV file.\n");
                goto cleanup;
            }
            free(iv_buf);
            iv_buf = NULL;
            if (read_all_stream(ifp, &iv_buf, &iv_len) != 0) {
                fclose(ifp);
                goto cleanup;
            }
            fclose(ifp);
        } else if (strcmp(argv[argi], "--siv") == 0) {
            use_siv = 1;
        } else if (strcmp(argv[argi], "--hex") == 0) {
            use_hex = 1;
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
        fprintf(stderr, "Error: please specify a key (-k, -K, --key-file, or --pi-key).\n");
        goto cleanup;
    }

    ikey_key_finalize(&kctx);

    if (in_path) {
        in_fp = fopen(in_path, "rb");
        if (!in_fp) {
            fprintf(stderr, "Error: cannot open input '%s'\n", in_path);
            goto cleanup;
        }
    }
    if (read_all_stream(in_fp, &in_buf, &in_len) != 0) {
        fprintf(stderr, "Error: failed reading input.\n");
        goto cleanup;
    }

    if (!is_enc && use_hex) {
        while (in_len > 0u &&
               (in_buf[in_len - 1u] == '\n' || in_buf[in_len - 1u] == '\r')) {
            in_len--;
        }
        char *hex_str = (char *)malloc(in_len + 1u);
        if (!hex_str) goto cleanup;
        memcpy(hex_str, in_buf, in_len);
        hex_str[in_len] = '\0';
        if (decode_hex(hex_str, &work_in, &work_in_len) != 0) {
            free(hex_str);
            goto cleanup;
        }
        free(hex_str);
    } else {
        work_in = in_buf;
        work_in_len = in_len;
        in_buf = NULL;
    }

    if (!use_siv) {
        ikey_ctx_t sctx;
        out_len = work_in_len;
        out_buf = (uint8_t *)malloc(out_len ? out_len : 1u);
        if (!out_buf) goto cleanup;

        ikey_set_iv(&sctx, &kctx, iv_buf, iv_len);
        if (is_enc) {
            ikey_encrypt_stream(&sctx, work_in, out_buf, work_in_len);
        } else {
            ikey_decrypt_stream(&sctx, work_in, out_buf, work_in_len);
        }
        ikey_zeroize(&sctx, sizeof(sctx));
    } else {
        if (is_enc) {
            out_len = IKEY_SIV_TAG_BYTES + work_in_len;
            out_buf = (uint8_t *)malloc(out_len ? out_len : 1u);
            if (!out_buf) goto cleanup;

            ikey_encrypt_siv_ctx(&kctx, iv_buf, iv_len,
                                 work_in, work_in_len,
                                 out_buf, out_buf + IKEY_SIV_TAG_BYTES);
        } else {
            if (work_in_len < IKEY_SIV_TAG_BYTES) {
                fprintf(stderr, "Error: SIV ciphertext shorter than 16-byte tag.\n");
                goto cleanup;
            }
            out_len = work_in_len - IKEY_SIV_TAG_BYTES;
            out_buf = (uint8_t *)malloc(out_len ? out_len : 1u);
            if (!out_buf) goto cleanup;

            if (ikey_decrypt_siv_ctx(&kctx, iv_buf, iv_len,
                                     work_in,
                                     work_in + IKEY_SIV_TAG_BYTES, out_len,
                                     out_buf) != 0) {
                fprintf(stderr, "Error: SIV authentication failed (wrong key/IV or tampered data).\n");
                goto cleanup;
            }
        }
    }

    if (out_path) {
        out_fp = fopen(out_path, "wb");
        if (!out_fp) {
            fprintf(stderr, "Error: cannot open output '%s'\n", out_path);
            goto cleanup;
        }
    }

    if (is_enc && use_hex) {
        size_t j;
        for (j = 0u; j < out_len; ++j) {
            fprintf(out_fp, "%02x", out_buf[j]);
        }
        fprintf(out_fp, "\n");
    } else if (out_len > 0u) {
        if (fwrite(out_buf, 1u, out_len, out_fp) != out_len) {
            fprintf(stderr, "Error: failed writing output.\n");
            goto cleanup;
        }
    }

    rc = 0;

cleanup:
    if (in_fp && in_fp != stdin) fclose(in_fp);
    if (out_fp && out_fp != stdout) fclose(out_fp);
    ikey_zeroize(&kctx, sizeof(kctx));
    if (iv_buf) { ikey_zeroize(iv_buf, iv_len); free(iv_buf); }
    if (in_buf) { ikey_zeroize(in_buf, in_len); free(in_buf); }
    if (work_in) { ikey_zeroize(work_in, work_in_len); free(work_in); }
    if (out_buf) { ikey_zeroize(out_buf, out_len); free(out_buf); }
    return rc;
}
