/*
 * ikey_lwe.c - Strict 32-Bit Integer Unstructured LWE KEM (`IKEY-ULWE-1344`)
 *
 * FrodoKEM-1344 parameterization (n = 1344, n_bar = 8, q = 2^16, B = 4,
 * sigma = 1.4, DFR < 2^-252) with Fujisaki-Okamoto implicit rejection.
 *
 * Matrix A (1344 x 1344 over Z_{2^16}) is expanded row-by-row via IHASH-XOF
 * so peak working memory stays small and zero 64-bit/FPU instructions are used.
 *
 * SPDX-License-Identifier: MIT
 */

#include "ikey_lwe.h"
#include "ihash.h"

#include <stdlib.h>
#include <string.h>

static const uint8_t LWE_DOM_KEYGEN[] = "IKEY-ULWE1344-KEYGEN-v1";
static const uint8_t LWE_DOM_ROW_A[]  = "IKEY-ULWE1344-MATRIX-A-ROW-v1";
static const uint8_t LWE_DOM_NOISE[]  = "IKEY-ULWE1344-GAUSS-NOISE-v1";
static const uint8_t LWE_DOM_FO_G[]   = "IKEY-ULWE1344-FO-DERAND-v1";
static const uint8_t LWE_DOM_FO_REJ[] = "IKEY-ULWE1344-FO-IMPLICIT-REJ-v1";

/*
 * Official FrodoKEM-1344 discrete Gaussian CDF table (sigma = 1.4, support [-6, 6]):
 * For a uniform 16-bit integer r:
 *   prnd = r & 0x7FFF, sign = r >> 15
 *   sample = sum_{k=0..5} [prnd > CDF_1344[k]]  in [0, 6]
 *   signed_val = sign ? (-sample mod 2^16) : sample
 */
static const uint32_t LWE_CDF_1344[6] = {
    9142u, 23462u, 30338u, 32361u, 32725u, 32765u
};

static inline uint32_t load_le16(const uint8_t b[2])
{
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8);
}

static inline void store_le16(uint8_t b[2], uint32_t v)
{
    b[0] = (uint8_t)(v & 0xFFu);
    b[1] = (uint8_t)((v >> 8) & 0xFFu);
}

/* Constant-time branchless discrete Gaussian sample mod 2^16 */
static inline uint16_t sample_chi_1344(uint32_t r16)
{
    uint32_t prnd = r16 & 0x7FFFu;
    uint32_t sign = (r16 >> 15) & 1u;
    uint32_t sample = 0u;
    uint32_t k, mask;

    for (k = 0u; k < 6u; ++k) {
        sample += (LWE_CDF_1344[k] - prnd) >> 31;
    }
    mask = 0u - sign;
    return (uint16_t)(((sample ^ mask) + sign) & 0xFFFFu);
}

/* Fill `out[0..count-1]` with i.i.d. FrodoKEM-1344 Gaussian samples mod 2^16 */
static void sample_noise_matrix(uint16_t *out, uint32_t count,
                                const uint8_t seed[32], uint8_t tag)
{
    ihash_ctx_t xof;
    uint8_t buf[64];
    uint32_t pos = 0u;

    ihash_xof_init(&xof);
    ihash_update(&xof, LWE_DOM_NOISE, sizeof(LWE_DOM_NOISE) - 1u);
    ihash_update(&xof, seed, 32u);
    ihash_update(&xof, &tag, 1u);

    while (pos < count) {
        uint32_t k;
        ihash_xof_squeeze(&xof, buf, sizeof(buf));
        for (k = 0u; k + 2u <= sizeof(buf) && pos < count; k += 2u) {
            out[pos++] = sample_chi_1344(load_le16(buf + k));
        }
    }
    ikey_zeroize(&xof, sizeof(xof));
    ikey_zeroize(buf, sizeof(buf));
}

/*
 * Fast pure-uint32_t row expansion for A[row][0..N-1] mod 2^16:
 * Seeds an IHASH-256 context per row, then stretches the 256-bit row seed via
 * 12-round ChaCha-style 16-word pure-uint32_t ARX blocks (64 bytes = 32 entries
 * per block, 42 blocks per row) so 1344x1344 matrix generation stays crisp (<15ms)
 * while remaining domain-separated per row and strictly uint32_t / zero-FPU.
 */
static inline uint32_t lwe_rol32(uint32_t x, uint32_t r)
{
    return (x << r) | (x >> (32u - r));
}

static void gen_matrix_row(uint16_t row_out[IKEY_LWE_N],
                           const uint8_t seed_A[IKEY_LWE_SEED_BYTES],
                           uint32_t row_idx)
{
    ihash_ctx_t hctx;
    uint8_t row_seed[IHASH256_BYTES];
    uint8_t idx_le[2];
    uint32_t key_w[8];
    uint32_t blk, i, pos = 0u;

    idx_le[0] = (uint8_t)(row_idx & 0xFFu);
    idx_le[1] = (uint8_t)((row_idx >> 8) & 0xFFu);

    ihash256_init(&hctx);
    ihash_update(&hctx, LWE_DOM_ROW_A, sizeof(LWE_DOM_ROW_A) - 1u);
    ihash_update(&hctx, seed_A, IKEY_LWE_SEED_BYTES);
    ihash_update(&hctx, idx_le, 2u);
    ihash256_final(&hctx, row_seed);

    for (i = 0u; i < 8u; ++i) {
        key_w[i] = (uint32_t)row_seed[4u * i] |
                   ((uint32_t)row_seed[4u * i + 1u] << 8) |
                   ((uint32_t)row_seed[4u * i + 2u] << 16) |
                   ((uint32_t)row_seed[4u * i + 3u] << 24);
    }

    for (blk = 0u; pos < IKEY_LWE_N; ++blk) {
        uint32_t init_st[16], x[16];
        uint32_t r;
        init_st[0]  = 0x243F6A88u; /* Pi constants */
        init_st[1]  = 0x85A308D3u;
        init_st[2]  = 0x13198A2Eu;
        init_st[3]  = 0x03707344u;
        for (i = 0u; i < 8u; ++i) init_st[4u + i] = key_w[i];
        init_st[12] = blk;
        init_st[13] = row_idx;
        init_st[14] = 0x554C5745u; /* "ULWE" */
        init_st[15] = 0x31333434u; /* "1344" */

        for (i = 0u; i < 16u; ++i) x[i] = init_st[i];

        /* 6 double-rounds = 12 ChaCha ARX rounds (256-bit security margin) */
        for (r = 0u; r < 6u; ++r) {
            /* Columns */
            for (i = 0u; i < 4u; ++i) {
                uint32_t a = x[i], b = x[i + 4u], c = x[i + 8u], d = x[i + 12u];
                a += b; d = lwe_rol32(d ^ a, 16u);
                c += d; b = lwe_rol32(b ^ c, 12u);
                a += b; d = lwe_rol32(d ^ a,  8u);
                c += d; b = lwe_rol32(b ^ c,  7u);
                x[i] = a; x[i + 4u] = b; x[i + 8u] = c; x[i + 12u] = d;
            }
            /* Diagonals */
            for (i = 0u; i < 4u; ++i) {
                uint32_t i0 = i;
                uint32_t i1 = ((i + 1u) & 3u) + 4u;
                uint32_t i2 = ((i + 2u) & 3u) + 8u;
                uint32_t i3 = ((i + 3u) & 3u) + 12u;
                uint32_t a = x[i0], b = x[i1], c = x[i2], d = x[i3];
                a += b; d = lwe_rol32(d ^ a, 16u);
                c += d; b = lwe_rol32(b ^ c, 12u);
                a += b; d = lwe_rol32(d ^ a,  8u);
                c += d; b = lwe_rol32(b ^ c,  7u);
                x[i0] = a; x[i1] = b; x[i2] = c; x[i3] = d;
            }
        }

        for (i = 0u; i < 16u && pos < IKEY_LWE_N; ++i) {
            uint32_t w = x[i] + init_st[i];
            row_out[pos++] = (uint16_t)(w & 0xFFFFu);
            if (pos < IKEY_LWE_N) {
                row_out[pos++] = (uint16_t)(w >> 16);
            }
        }
    }
    ikey_zeroize(row_seed, sizeof(row_seed));
    ikey_zeroize(key_w, sizeof(key_w));
}

/* Pack/unpack uint16_t arrays in canonical little-endian */
static void pack_u16(uint8_t *out, const uint16_t *in, uint32_t count)
{
    uint32_t i;
    for (i = 0u; i < count; ++i) {
        store_le16(out + 2u * i, (uint32_t)in[i]);
    }
}

static void unpack_u16(uint16_t *out, const uint8_t *in, uint32_t count)
{
    uint32_t i;
    for (i = 0u; i < count; ++i) {
        out[i] = (uint16_t)load_le16(in + 2u * i);
    }
}

/* Encode 32-byte message (64 nibbles) into 8x8 matrix scaled by 2^(16-4) = 4096 */
static void encode_msg_8x8(uint16_t out[64], const uint8_t mu[32])
{
    uint32_t i;
    for (i = 0u; i < 32u; ++i) {
        out[2u * i]      = (uint16_t)(((uint32_t)mu[i] & 0x0Fu) << 12);
        out[2u * i + 1u] = (uint16_t)(((uint32_t)mu[i] >> 4) << 12);
    }
}

/* Decode 8x8 matrix back into 32-byte message with nearest-multiple rounding */
static void decode_msg_8x8(uint8_t mu[32], const uint16_t in[64])
{
    uint32_t i;
    for (i = 0u; i < 32u; ++i) {
        uint32_t n0 = (((uint32_t)in[2u * i]      + 2048u) >> 12) & 0x0Fu;
        uint32_t n1 = (((uint32_t)in[2u * i + 1u] + 2048u) >> 12) & 0x0Fu;
        mu[i] = (uint8_t)(n0 | (n1 << 4));
    }
}

/* IND-CPA Encryption: (C1 = S'*A + E', C2 = S'*B + E'' + encode(mu)) */
static int lwe_indcpa_enc(const uint8_t pub[IKEY_LWE_PUBKEY_BYTES],
                          const uint8_t mu[IKEY_LWE_MSG_BYTES],
                          const uint8_t coins[32],
                          uint8_t ct_out[IKEY_LWE_CT_BYTES])
{
    const uint8_t *seed_A = pub;
    const uint8_t *b_bytes = pub + IKEY_LWE_SEED_BYTES;
    uint16_t *Sp = (uint16_t *)malloc(IKEY_LWE_NBAR * IKEY_LWE_N * sizeof(uint16_t));
    uint16_t *C1 = (uint16_t *)malloc(IKEY_LWE_NBAR * IKEY_LWE_N * sizeof(uint16_t));
    uint16_t *B  = (uint16_t *)malloc(IKEY_LWE_N * IKEY_LWE_NBAR * sizeof(uint16_t));
    uint16_t a_row[IKEY_LWE_N];
    uint16_t C2[64], msg_mat[64];
    uint32_t i, j, k;

    if (!Sp || !C1 || !B) {
        free(Sp); free(C1); free(B);
        return -1;
    }

    /* Sample S' (8 x N), E' (8 x N -> stored directly in C1), E'' (8 x 8 -> C2) */
    sample_noise_matrix(Sp, IKEY_LWE_NBAR * IKEY_LWE_N, coins, 0u);
    sample_noise_matrix(C1, IKEY_LWE_NBAR * IKEY_LWE_N, coins, 1u);
    sample_noise_matrix(C2, IKEY_LWE_NBAR * IKEY_LWE_NBAR, coins, 2u);

    /* C1 += S' * A (row-streaming over A) */
    for (i = 0u; i < IKEY_LWE_N; ++i) {
        gen_matrix_row(a_row, seed_A, i);
        for (k = 0u; k < IKEY_LWE_NBAR; ++k) {
            uint32_t sp_ki = (uint32_t)Sp[k * IKEY_LWE_N + i];
            uint16_t *c1_row = C1 + k * IKEY_LWE_N;
            for (j = 0u; j < IKEY_LWE_N; ++j) {
                c1_row[j] = (uint16_t)((uint32_t)c1_row[j] + sp_ki * (uint32_t)a_row[j]);
            }
        }
    }

    /* C2 += S' * B + encode(mu) */
    unpack_u16(B, b_bytes, IKEY_LWE_N * IKEY_LWE_NBAR);
    encode_msg_8x8(msg_mat, mu);
    for (k = 0u; k < IKEY_LWE_NBAR; ++k) {
        const uint16_t *sp_row = Sp + k * IKEY_LWE_N;
        for (j = 0u; j < IKEY_LWE_NBAR; ++j) {
            uint32_t acc = (uint32_t)C2[k * IKEY_LWE_NBAR + j] + (uint32_t)msg_mat[k * IKEY_LWE_NBAR + j];
            for (i = 0u; i < IKEY_LWE_N; ++i) {
                acc += (uint32_t)sp_row[i] * (uint32_t)B[i * IKEY_LWE_NBAR + j];
            }
            C2[k * IKEY_LWE_NBAR + j] = (uint16_t)(acc & 0xFFFFu);
        }
    }

    pack_u16(ct_out, C1, IKEY_LWE_NBAR * IKEY_LWE_N);
    pack_u16(ct_out + IKEY_LWE_C1_BYTES, C2, IKEY_LWE_NBAR * IKEY_LWE_NBAR);

    ikey_zeroize(Sp, IKEY_LWE_NBAR * IKEY_LWE_N * sizeof(uint16_t));
    ikey_zeroize(C1, IKEY_LWE_NBAR * IKEY_LWE_N * sizeof(uint16_t));
    ikey_zeroize(B,  IKEY_LWE_N * IKEY_LWE_NBAR * sizeof(uint16_t));
    ikey_zeroize(a_row, sizeof(a_row));
    ikey_zeroize(C2, sizeof(C2));
    ikey_zeroize(msg_mat, sizeof(msg_mat));
    free(Sp);
    free(C1);
    free(B);
    return 0;
}

/* IND-CPA Decryption: W = C2 - C1 * S, decode(W) -> mu */
static int lwe_indcpa_dec(const uint8_t st_bytes[IKEY_LWE_MAT_B_BYTES],
                          const uint8_t ct[IKEY_LWE_CT_BYTES],
                          uint8_t mu_out[IKEY_LWE_MSG_BYTES])
{
    uint16_t *ST = (uint16_t *)malloc(IKEY_LWE_NBAR * IKEY_LWE_N * sizeof(uint16_t));
    uint16_t *C1 = (uint16_t *)malloc(IKEY_LWE_NBAR * IKEY_LWE_N * sizeof(uint16_t));
    uint16_t C2[64], W[64];
    uint32_t i, j, k;

    if (!ST || !C1) {
        free(ST); free(C1);
        return -1;
    }

    unpack_u16(ST, st_bytes, IKEY_LWE_NBAR * IKEY_LWE_N);
    unpack_u16(C1, ct, IKEY_LWE_NBAR * IKEY_LWE_N);
    unpack_u16(C2, ct + IKEY_LWE_C1_BYTES, IKEY_LWE_NBAR * IKEY_LWE_NBAR);

    /* W[k][j] = C2[k][j] - sum_i C1[k][i] * S^T[j][i] */
    for (k = 0u; k < IKEY_LWE_NBAR; ++k) {
        const uint16_t *c1_row = C1 + k * IKEY_LWE_N;
        for (j = 0u; j < IKEY_LWE_NBAR; ++j) {
            const uint16_t *st_row = ST + j * IKEY_LWE_N;
            uint32_t dot = 0u;
            for (i = 0u; i < IKEY_LWE_N; ++i) {
                dot += (uint32_t)c1_row[i] * (uint32_t)st_row[i];
            }
            W[k * IKEY_LWE_NBAR + j] = (uint16_t)(((uint32_t)C2[k * IKEY_LWE_NBAR + j] - dot) & 0xFFFFu);
        }
    }

    decode_msg_8x8(mu_out, W);

    ikey_zeroize(ST, IKEY_LWE_NBAR * IKEY_LWE_N * sizeof(uint16_t));
    ikey_zeroize(C1, IKEY_LWE_NBAR * IKEY_LWE_N * sizeof(uint16_t));
    ikey_zeroize(C2, sizeof(C2));
    ikey_zeroize(W, sizeof(W));
    free(ST);
    free(C1);
    return 0;
}

/* FO G(mu || H(pk)) -> (k_bar[32], coins[32]) */
static void lwe_fo_derive(const uint8_t mu[IKEY_LWE_MSG_BYTES],
                          const uint8_t pub[IKEY_LWE_PUBKEY_BYTES],
                          uint8_t k_out[32],
                          uint8_t coins_out[32])
{
    uint8_t h_pk[IHASH256_BYTES];
    uint8_t kr[IHASH512_BYTES];
    ihash_ctx_t hctx;

    ihash256(pub, IKEY_LWE_PUBKEY_BYTES, h_pk);
    ihash512_init(&hctx);
    ihash_update(&hctx, LWE_DOM_FO_G, sizeof(LWE_DOM_FO_G) - 1u);
    ihash_update(&hctx, mu, IKEY_LWE_MSG_BYTES);
    ihash_update(&hctx, h_pk, sizeof(h_pk));
    ihash512_final(&hctx, kr);

    memcpy(k_out,     kr,       32u);
    memcpy(coins_out, kr + 32u, 32u);
    ikey_zeroize(kr, sizeof(kr));
}

int ikey_lwe_keygen_from_seed(const uint8_t *seed, size_t seed_len,
                              uint8_t priv_out[IKEY_LWE_PRIVKEY_BYTES],
                              uint8_t pub_out[IKEY_LWE_PUBKEY_BYTES])
{
    ihash_ctx_t xof;
    uint8_t expanded[96]; /* [0..31] seed_A, [32..63] seed_SE, [64..95] z_fo */
    uint16_t *ST = (uint16_t *)malloc(IKEY_LWE_NBAR * IKEY_LWE_N * sizeof(uint16_t));
    uint16_t *B  = (uint16_t *)malloc(IKEY_LWE_N * IKEY_LWE_NBAR * sizeof(uint16_t));
    uint16_t a_row[IKEY_LWE_N];
    uint32_t i, j, k;

    if (!ST || !B) {
        free(ST); free(B);
        return -1;
    }

    ihash_xof_init(&xof);
    ihash_update(&xof, LWE_DOM_KEYGEN, sizeof(LWE_DOM_KEYGEN) - 1u);
    ihash_update(&xof, seed, seed_len);
    ihash_xof_squeeze(&xof, expanded, sizeof(expanded));
    ikey_zeroize(&xof, sizeof(xof));

    /* Sample S^T (8 x N) and E (N x 8 -> stored directly in B) */
    sample_noise_matrix(ST, IKEY_LWE_NBAR * IKEY_LWE_N, expanded + 32u, 0u);
    sample_noise_matrix(B,  IKEY_LWE_N * IKEY_LWE_NBAR, expanded + 32u, 1u);

    /* B[i][k] += sum_j A[i][j] * S^T[k][j] */
    for (i = 0u; i < IKEY_LWE_N; ++i) {
        gen_matrix_row(a_row, expanded, i);
        for (k = 0u; k < IKEY_LWE_NBAR; ++k) {
            const uint16_t *st_row = ST + k * IKEY_LWE_N;
            uint32_t acc = (uint32_t)B[i * IKEY_LWE_NBAR + k];
            for (j = 0u; j < IKEY_LWE_N; ++j) {
                acc += (uint32_t)a_row[j] * (uint32_t)st_row[j];
            }
            B[i * IKEY_LWE_NBAR + k] = (uint16_t)(acc & 0xFFFFu);
        }
    }

    memcpy(pub_out, expanded, IKEY_LWE_SEED_BYTES);
    pack_u16(pub_out + IKEY_LWE_SEED_BYTES, B, IKEY_LWE_N * IKEY_LWE_NBAR);

    memcpy(priv_out, expanded + 64u, 32u);
    pack_u16(priv_out + 32u, ST, IKEY_LWE_NBAR * IKEY_LWE_N);
    memcpy(priv_out + 32u + IKEY_LWE_MAT_B_BYTES, pub_out, IKEY_LWE_PUBKEY_BYTES);

    ikey_zeroize(expanded, sizeof(expanded));
    ikey_zeroize(ST, IKEY_LWE_NBAR * IKEY_LWE_N * sizeof(uint16_t));
    ikey_zeroize(B,  IKEY_LWE_N * IKEY_LWE_NBAR * sizeof(uint16_t));
    ikey_zeroize(a_row, sizeof(a_row));
    free(ST);
    free(B);
    return 0;
}

int ikey_lwe_encap(const uint8_t pub[IKEY_LWE_PUBKEY_BYTES],
                   const uint8_t mu_seed[IKEY_LWE_MSG_BYTES],
                   uint8_t ct_out[IKEY_LWE_CT_BYTES],
                   uint8_t ss_out[IKEY_LWE_SS_BYTES])
{
    uint8_t k_bar[32], coins[32];
    ihash_ctx_t hctx;
    int rc;

    lwe_fo_derive(mu_seed, pub, k_bar, coins);
    rc = lwe_indcpa_enc(pub, mu_seed, coins, ct_out);
    if (rc == 0) {
        /* Final shared secret binds ciphertext: ss = IHASH256(k_bar || ct) */
        ihash256_init(&hctx);
        ihash_update(&hctx, k_bar, 32u);
        ihash_update(&hctx, ct_out, IKEY_LWE_CT_BYTES);
        ihash256_final(&hctx, ss_out);
    }

    ikey_zeroize(k_bar, sizeof(k_bar));
    ikey_zeroize(coins, sizeof(coins));
    return rc;
}

int ikey_lwe_decap(const uint8_t priv[IKEY_LWE_PRIVKEY_BYTES],
                   const uint8_t ct[IKEY_LWE_CT_BYTES],
                   uint8_t ss_out[IKEY_LWE_SS_BYTES])
{
    const uint8_t *z_fo     = priv;
    const uint8_t *st_bytes = priv + 32u;
    const uint8_t *pub      = priv + 32u + IKEY_LWE_MAT_B_BYTES;
    uint8_t mu_prime[IKEY_LWE_MSG_BYTES];
    uint8_t k_prime[32], coins_prime[32];
    uint8_t *ct_reenc = (uint8_t *)malloc(IKEY_LWE_CT_BYTES);
    uint32_t diff = 0u, fail_bit, mask, i;
    ihash_ctx_t hctx;

    if (!ct_reenc) return -1;

    if (lwe_indcpa_dec(st_bytes, ct, mu_prime) != 0) {
        free(ct_reenc);
        return -1;
    }

    lwe_fo_derive(mu_prime, pub, k_prime, coins_prime);
    if (lwe_indcpa_enc(pub, mu_prime, coins_prime, ct_reenc) != 0) {
        ikey_zeroize(mu_prime, sizeof(mu_prime));
        ikey_zeroize(k_prime, sizeof(k_prime));
        ikey_zeroize(coins_prime, sizeof(coins_prime));
        free(ct_reenc);
        return -1;
    }

    for (i = 0u; i < IKEY_LWE_CT_BYTES; ++i) {
        diff |= (uint32_t)(ct_reenc[i] ^ ct[i]);
    }
    fail_bit = (0u - diff) >> 31;
    mask     = 0u - fail_bit;

    /* Branchless FO implicit rejection: compute both hashes, select via mask */
    {
        uint8_t ss_ok[32], ss_rej[32];
        ihash256_init(&hctx);
        ihash_update(&hctx, k_prime, 32u);
        ihash_update(&hctx, ct, IKEY_LWE_CT_BYTES);
        ihash256_final(&hctx, ss_ok);

        ihash256_init(&hctx);
        ihash_update(&hctx, LWE_DOM_FO_REJ, sizeof(LWE_DOM_FO_REJ) - 1u);
        ihash_update(&hctx, z_fo, 32u);
        ihash_update(&hctx, ct, IKEY_LWE_CT_BYTES);
        ihash256_final(&hctx, ss_rej);

        for (i = 0u; i < 32u; ++i) {
            ss_out[i] = (uint8_t)((ss_ok[i] & ~mask) | (ss_rej[i] & mask));
        }
        ikey_zeroize(ss_ok, sizeof(ss_ok));
        ikey_zeroize(ss_rej, sizeof(ss_rej));
    }

    ikey_zeroize(mu_prime, sizeof(mu_prime));
    ikey_zeroize(k_prime, sizeof(k_prime));
    ikey_zeroize(coins_prime, sizeof(coins_prime));
    ikey_zeroize(ct_reenc, IKEY_LWE_CT_BYTES);
    free(ct_reenc);
    return 0;
}
