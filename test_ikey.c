/*
 * test_ikey.c - Verification, Algebraic Invariant & Statistical Test Suite
 *               for Infinikey (IKEY)
 *
 * Uses strictly integer arithmetic (no floating-point types or FPU registers)
 * so the entire test binary also compiles cleanly under -mgeneral-regs-only.
 *
 * SPDX-License-Identifier: MIT
 */

#include "ikey.h"
#include "ihash.h"
#include "ikey_tan.h"
#include "ikey_pq.h"
#include "ikey_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "  [FAIL] %s (line %d)\n", (msg), __LINE__);      \
            g_failures++;                                                     \
        }                                                                     \
    } while (0)

static uint32_t popcount_byte(uint8_t b)
{
    uint32_t c = 0u;
    while (b) {
        c += (uint32_t)(b & 1u);
        b >>= 1;
    }
    return c;
}

static uint32_t hamming_distance(const uint8_t *a, const uint8_t *b, size_t len)
{
    size_t i;
    uint32_t dist = 0u;
    for (i = 0u; i < len; ++i) {
        dist += popcount_byte((uint8_t)(a[i] ^ b[i]));
    }
    return dist;
}

/*
 * 1. Test Exact 32-Bit Algebraic Unit Circle (r = 1) & Symbolic Angles
 */
static void test_unit_circle_algebra(void)
{
    uint32_t i;
    ikey_uc_point_t p;
    const ikey_uc_point_t origin_one = {
        { 1u, 0u, 0u, 0u },
        { 0u, 0u, 0u, 0u }
    };
    const ikey_uc_point_t neg_one = {
        { IKEY_M31_PRIME - 1u, 0u, 0u, 0u },
        { 0u, 0u, 0u, 0u }
    };

    printf("[1/9] Testing 16 exact unit-circle angles & r=1 integer algebra...\n");

    /* Verify X^2 + Y^2 == 1 identically for all 16 special angles */
    for (i = 0u; i < IKEY_NUM_ANGLES; ++i) {
        const ikey_angle_spec_t *spec = ikey_get_angle_spec(i);
        CHECK(ikey_uc_verify_radius_one(spec->point) == 1,
              "Special angle must satisfy exact cos^2 + sin^2 == 1");
    }

    /* 12 * (pi/6) == 2*pi => exact (1, 0), 6 * (pi/6) == pi => exact (-1, 0) */
    p = origin_one;
    for (i = 0u; i < 6u; ++i) {
        p = ikey_uc_rotate(p, 1u /* pi/6 */, 0);
    }
    CHECK(memcmp(&p, &neg_one, sizeof(p)) == 0, "6 * (pi/6) must equal exact (-1, 0) at pi");
    for (i = 0u; i < 6u; ++i) {
        p = ikey_uc_rotate(p, 1u /* pi/6 */, 0);
    }
    CHECK(memcmp(&p, &origin_one, sizeof(p)) == 0, "12 * (pi/6) must return to exact (1, 0)");

    /* 8 * (pi/4) == 2*pi => exact (1, 0) */
    p = origin_one;
    for (i = 0u; i < 8u; ++i) {
        p = ikey_uc_rotate(p, 2u /* pi/4 */, 0);
    }
    CHECK(memcmp(&p, &origin_one, sizeof(p)) == 0, "8 * (pi/4) must return to exact (1, 0)");

    /* Mixed special angles summing to 2*pi: pi/6 + pi/4 + pi/3 + 5pi/4 == 2*pi */
    p = origin_one;
    p = ikey_uc_rotate(p,  1u /* pi/6  */, 0);
    p = ikey_uc_rotate(p,  2u /* pi/4  */, 0);
    p = ikey_uc_rotate(p,  3u /* pi/3  */, 0);
    p = ikey_uc_rotate(p, 10u /* 5pi/4 */, 0);
    CHECK(memcmp(&p, &origin_one, sizeof(p)) == 0,
          "pi/6 + pi/4 + pi/3 + 5pi/4 must equal exact 2*pi = (1, 0)");

    /* Forward + clockwise inverse sequence across all 16 angles */
    p = origin_one;
    for (i = 0u; i < IKEY_NUM_ANGLES; ++i) {
        p = ikey_uc_rotate(p, i, 0);
        CHECK(ikey_uc_verify_radius_one(p) == 1, "Intermediate rotation stays on r=1");
    }
    for (i = IKEY_NUM_ANGLES; i > 0u; --i) {
        p = ikey_uc_rotate(p, i - 1u, 1);
    }
    CHECK(memcmp(&p, &origin_one, sizeof(p)) == 0,
          "Clockwise inverse rotations must restore exact (1, 0)");

    printf("      PASS: All 16 special angles exact; zero drift on r=1 unit circle.\n");
}

/*
 * 2. Test Unlimited Key Sizes (1 byte to 1 MB) & Combination-Lock Order
 */
static void test_unlimited_key_and_lock_order(void)
{
    const uint8_t msg[64] =
        "Infinikey unlimited-key rotary combination lock test vector!123";
    uint8_t c1[64], c2[64], dec[64];
    uint8_t *megakey;
    size_t i;
    uint32_t dist;

    printf("[2/9] Testing unlimited key schedule (1 B .. 1 MB) & lock non-commutativity...\n");

    /* Non-commutativity: "AB" != "BA" */
    ikey_encrypt((const uint8_t *)"AB", 2u, NULL, 0u, msg, c1, sizeof(msg));
    ikey_encrypt((const uint8_t *)"BA", 2u, NULL, 0u, msg, c2, sizeof(msg));
    CHECK(memcmp(c1, c2, sizeof(msg)) != 0, "Combination lock turn order AB vs BA must differ");

    /* 1-byte key round-trip */
    ikey_encrypt((const uint8_t *)"Z", 1u, NULL, 0u, msg, c1, sizeof(msg));
    ikey_decrypt((const uint8_t *)"Z", 1u, NULL, 0u, c1, dec, sizeof(msg));
    CHECK(memcmp(msg, dec, sizeof(msg)) == 0, "1-byte key round-trip failed");

    /* 1,000,000-byte (1 MB) key + sensitivity to 1 bit flip at byte #999,999 */
    megakey = (uint8_t *)malloc(1000000u);
    CHECK(megakey != NULL, "Allocate 1 MB key");
    if (!megakey) return;

    for (i = 0u; i < 1000000u; ++i) {
        megakey[i] = (uint8_t)((i * 73u + 19u) & 0xFFu);
    }

    ikey_encrypt(megakey, 1000000u, NULL, 0u, msg, c1, sizeof(msg));
    ikey_decrypt(megakey, 1000000u, NULL, 0u, c1, dec, sizeof(msg));
    CHECK(memcmp(msg, dec, sizeof(msg)) == 0, "1 MB key round-trip failed");

    /* Verify chunked streaming key absorption == one-shot absorption */
    {
        ikey_ctx_t kstream, sstream;
        size_t pos = 0u;
        size_t step = 1u;
        ikey_key_begin(&kstream);
        while (pos < 1000000u) {
            size_t rem = 1000000u - pos;
            size_t take = (step < rem) ? step : rem;
            ikey_key_absorb(&kstream, megakey + pos, take);
            pos += take;
            step = (step * 3u + 7u) & 1023u;
            if (step == 0u) step = 13u;
        }
        ikey_key_finalize(&kstream);
        ikey_set_iv(&sstream, &kstream, NULL, 0u);
        ikey_encrypt_stream(&sstream, msg, c2, sizeof(msg));
        CHECK(memcmp(c1, c2, sizeof(msg)) == 0,
              "Chunked 1 MB key absorption must match one-shot key absorption");
    }

    /* Flip 1 bit at the very last byte of the 1 MB key */
    megakey[999999u] ^= 0x01u;
    ikey_encrypt(megakey, 1000000u, NULL, 0u, msg, c2, sizeof(msg));
    dist = hamming_distance(c1, c2, sizeof(msg)); /* out of 512 bits */
    CHECK(dist >= 200u && dist <= 312u,
          "1-bit flip at end of 1 MB key must cause ~50% avalanche");

    printf("      PASS: 1 MB key verified; 1-bit flip at byte 999,999 flipped %u/512 bits (%u.%02u%%).\n",
           dist, (dist * 100u) / 512u, ((dist * 10000u) / 512u) % 100u);
    free(megakey);
}

/*
 * 3. Test Constant/Symbolic Pi as the Key Value (User Hypothesis Test)
 */
static void test_pi_constant_key_hypothesis(void)
{
    /* Exact hexadecimal expansion of fractional pi (64 bytes = 512 bits) */
    static const uint8_t pi_key[64] = {
        0x24u, 0x3Fu, 0x6Au, 0x88u, 0x85u, 0xA3u, 0x08u, 0xD3u,
        0x13u, 0x19u, 0x8Au, 0x2Eu, 0x03u, 0x70u, 0x73u, 0x44u,
        0xA4u, 0x09u, 0x38u, 0x22u, 0x29u, 0x9Fu, 0x31u, 0xD0u,
        0x08u, 0x2Eu, 0xFAu, 0x98u, 0xECu, 0x4Eu, 0x6Cu, 0x89u,
        0x45u, 0x28u, 0x21u, 0xE6u, 0x38u, 0xD0u, 0x13u, 0x77u,
        0xBEu, 0x54u, 0x66u, 0xCFu, 0x34u, 0xE9u, 0x0Cu, 0x6Cu,
        0xC0u, 0xACu, 0x29u, 0xB7u, 0xC9u, 0x7Cu, 0x50u, 0xDDu,
        0x3Fu, 0x84u, 0xD5u, 0xB5u, 0xB5u, 0x47u, 0x09u, 0x17u
    };
    const uint8_t iv1[12] = "unit-circle1";
    const uint8_t iv2[12] = "unit-circle0";
    uint8_t plain[256], c_no_iv[256], c_iv1[256], c_iv2[256], rec[256];
    ikey_ctx_t ctx;
    size_t i;
    uint32_t dist;

    printf("[3/9] Testing constant Pi key mode & long-run r=1 rotor invariant...\n");

    for (i = 0u; i < sizeof(plain); ++i) {
        plain[i] = (uint8_t)(i & 0xFFu);
    }

    ikey_init(&ctx, pi_key, sizeof(pi_key), NULL, 0u);
    ikey_encrypt_stream(&ctx, plain, c_no_iv, sizeof(plain));
    CHECK(ikey_uc_verify_radius_one(ctx.rotor) == 1,
          "Rotor must still satisfy exact X^2 + Y^2 == 1 after Pi-key encryption");

    ikey_decrypt(pi_key, sizeof(pi_key), NULL, 0u, c_no_iv, rec, sizeof(plain));
    CHECK(memcmp(plain, rec, sizeof(plain)) == 0, "Pi-key IV-less round-trip failed");

    ikey_encrypt(pi_key, sizeof(pi_key), iv1, sizeof(iv1), plain, c_iv1, sizeof(plain));
    ikey_encrypt(pi_key, sizeof(pi_key), iv2, sizeof(iv2), plain, c_iv2, sizeof(plain));
    ikey_decrypt(pi_key, sizeof(pi_key), iv1, sizeof(iv1), c_iv1, rec, sizeof(plain));
    CHECK(memcmp(plain, rec, sizeof(plain)) == 0, "Pi-key + IV round-trip failed");

    dist = hamming_distance(c_iv1, c_iv2, sizeof(plain)); /* out of 2048 bits */
    CHECK(dist >= 920u && dist <= 1128u, "Pi-key with 1-bit IV change must flip ~50% bits");

    printf("      PASS: Symbolic/hex Pi key round-trips cleanly; 1-bit IV delta flipped %u/2048 bits (%u.%02u%%).\n",
           dist, (dist * 100u) / 2048u, ((dist * 10000u) / 2048u) % 100u);
}

/*
 * 4. Test Optional IV Avalanche & Synthetic IV (SIV) Whole-Message Diffusion
 */
static void test_optional_iv_and_siv(void)
{
    const uint8_t key[] = "Infinikey-32bit-UnitCircle-SecretKey";
    uint8_t plain1[1024], plain2[1024];
    uint8_t ct1[1024], ct2[1024], dec[1024];
    uint8_t tag1[IKEY_SIV_TAG_BYTES], tag2[IKEY_SIV_TAG_BYTES];
    uint32_t total_bits_flipped = 0u;
    uint32_t total_bits_tested  = 0u;
    uint32_t trial;
    size_t i;

    printf("[4/9] Testing optional IV avalanche (128 trials) & SIV authentication...\n");

    for (i = 0u; i < sizeof(plain1); ++i) {
        plain1[i] = (uint8_t)((i * 29u + 7u) & 0xFFu);
    }

    /* 128 single-bit IV flip trials over 256-byte messages */
    for (trial = 0u; trial < 128u; ++trial) {
        uint8_t iv_a[16];
        uint8_t iv_b[16];
        for (i = 0u; i < 16u; ++i) {
            iv_a[i] = (uint8_t)((trial * 17u + i * 31u) & 0xFFu);
            iv_b[i] = iv_a[i];
        }
        iv_b[(trial >> 3) & 15u] ^= (uint8_t)(1u << (trial & 7u));

        ikey_encrypt(key, sizeof(key) - 1u, iv_a, 16u, plain1, ct1, 256u);
        ikey_encrypt(key, sizeof(key) - 1u, iv_b, 16u, plain1, ct2, 256u);

        total_bits_flipped += hamming_distance(ct1, ct2, 256u);
        total_bits_tested  += 256u * 8u;
    }

    {
        uint32_t bps = (total_bits_flipped * 10000u) / total_bits_tested;
        CHECK(bps >= 4900u && bps <= 5100u,
              "Average IV avalanche must be within 49.00%..51.00%");
        printf("      IV 1-bit flip mean avalanche: %u.%02u%% (ideal 50.00%%)\n",
               bps / 100u, bps % 100u);
    }

    /* SIV mode with NO external IV: flip 1 bit at LAST byte of 1024-byte message */
    memcpy(plain2, plain1, sizeof(plain1));
    plain2[1023u] ^= 0x01u;

    ikey_encrypt_siv(key, sizeof(key) - 1u, NULL, 0u, plain1, sizeof(plain1), tag1, ct1);
    ikey_encrypt_siv(key, sizeof(key) - 1u, NULL, 0u, plain2, sizeof(plain2), tag2, ct2);

    {
        uint32_t dist = hamming_distance(ct1, ct2, sizeof(ct1)); /* out of 8192 bits */
        CHECK(dist >= 3900u && dist <= 4300u,
              "SIV mode must diffuse a last-byte bit flip across the entire ciphertext");
        printf("      SIV last-byte 1-bit flip avalanche (IV=NULL): %u/8192 bits (%u.%02u%%)\n",
               dist, (dist * 100u) / 8192u, ((dist * 10000u) / 8192u) % 100u);
    }

    /* Valid SIV decrypt succeeds */
    CHECK(ikey_decrypt_siv(key, sizeof(key) - 1u, NULL, 0u, tag1, ct1, sizeof(ct1), dec) == 0,
          "Valid SIV decryption must succeed");
    CHECK(memcmp(plain1, dec, sizeof(plain1)) == 0, "SIV recovered plaintext mismatch");

    /* Tampered ciphertext bit must fail authentication and zeroize output */
    ct1[500u] ^= 0x80u;
    CHECK(ikey_decrypt_siv(key, sizeof(key) - 1u, NULL, 0u, tag1, ct1, sizeof(ct1), dec) == -1,
          "Tampered SIV ciphertext must be rejected");
    for (i = 0u; i < sizeof(dec); ++i) {
        if (dec[i] != 0u) break;
    }
    CHECK(i == sizeof(dec), "Failed SIV decryption must zeroize output buffer");
}

/*
 * 5. Test Known-Text Signature Erasure & Uniformity (Zero Repeating Patterns)
 */
static void test_known_text_signature_erasure(void)
{
    const uint8_t key[] = "Signature-Erasure-Test-Key-2026";
    const char *sig_line = "HTTP/1.1 200 OK\r\nServer: Pressurized\r\nX-Sig: AAAAAAAAAAAAAAAA\r\n\r\n";
    const size_t N = 16384u;
    uint8_t *plain = (uint8_t *)malloc(N);
    uint8_t *ct    = (uint8_t *)malloc(N);
    uint8_t *dec   = (uint8_t *)malloc(N);
    uint32_t hist[256];
    size_t sig_len = strlen(sig_line);
    size_t i, j;
    uint32_t chi_sq_num = 0u; /* Sum of (hist[b] - 64)^2; expected ~255 * 64 = 16320 */
    int dup_blocks = 0;

    printf("[5/9] Testing known-text signature erasure & byte-distribution uniformity...\n");
    CHECK(plain && ct && dec, "Allocate 16 KB signature buffers");
    if (!plain || !ct || !dec) {
        free(plain); free(ct); free(dec);
        return;
    }

    /* Fill 8 KB with repeating HTTP/ASCII signatures and 8 KB with pure 0x00 bytes */
    for (i = 0u; i < N / 2u; ++i) {
        plain[i] = (uint8_t)sig_line[i % sig_len];
    }
    memset(plain + (N / 2u), 0, N / 2u);

    /* Encrypt WITHOUT an IV to prove stream-feedback alone erases internal signatures */
    ikey_encrypt(key, sizeof(key) - 1u, NULL, 0u, plain, ct, N);
    ikey_decrypt(key, sizeof(key) - 1u, NULL, 0u, ct, dec, N);
    CHECK(memcmp(plain, dec, N) == 0, "16 KB signature buffer round-trip failed");

    /* Check for any duplicate 16-byte blocks anywhere across the 1,024 blocks */
    for (i = 0u; i < N; i += 16u) {
        for (j = i + 16u; j < N; j += 16u) {
            if (memcmp(ct + i, ct + j, 16u) == 0) {
                dup_blocks++;
            }
        }
    }
    CHECK(dup_blocks == 0, "Repeating plaintext signatures must produce 0 duplicate ciphertext blocks");

    /* Compute exact integer chi-squared statistic over 16,384 bytes (expected count = 64/bin) */
    memset(hist, 0, sizeof(hist));
    for (i = 0u; i < N; ++i) {
        hist[ct[i]]++;
    }
    for (i = 0u; i < 256u; ++i) {
        int32_t diff = (int32_t)hist[i] - 64;
        chi_sq_num += (uint32_t)(diff * diff);
    }
    /* chi^2 = chi_sq_num / 64; for df=255, healthy uniform range is roughly [180..340] */
    {
        uint32_t chi_sq_int  = chi_sq_num / 64u;
        uint32_t chi_sq_frac = ((chi_sq_num % 64u) * 100u) / 64u;
        CHECK(chi_sq_int >= 170u && chi_sq_int <= 350u,
              "Ciphertext byte histogram must pass chi-squared uniformity test");
        printf("      PASS: 0/1024 duplicate blocks; chi^2 = %u.%02u (df=255, uniform ~255.00).\n",
               chi_sq_int, chi_sq_frac);
    }

    free(plain);
    free(ct);
    free(dec);
}

/*
 * 6. Test Streaming Chunk Invariance, In-Place Safety & Edge Lengths (0..65 B)
 */
static void test_streaming_and_inplace(void)
{
    const uint8_t key[] = "Chunk-Invariance-Key";
    const uint8_t iv[]  = "Optional-IV-99";
    uint8_t msg[500], c_oneshot[500], c_chunked[500], inplace[500];
    size_t i, len;

    printf("[6/9] Testing byte-by-byte streaming invariance, in-place mode & edge lengths...\n");

    for (i = 0u; i < sizeof(msg); ++i) {
        msg[i] = (uint8_t)((i * 131u + 5u) & 0xFFu);
    }

    /* Edge lengths 0..65 bytes */
    for (len = 0u; len <= 65u; ++len) {
        ikey_encrypt(key, sizeof(key) - 1u, iv, sizeof(iv) - 1u, msg, c_oneshot, len);
        memcpy(inplace, msg, len);
        /* In-place encrypt & in-place decrypt */
        {
            ikey_ctx_t ctx;
            ikey_init(&ctx, key, sizeof(key) - 1u, iv, sizeof(iv) - 1u);
            ikey_encrypt_stream(&ctx, inplace, inplace, len);
            CHECK(memcmp(inplace, c_oneshot, len) == 0, "In-place encrypt mismatch");

            ikey_init(&ctx, key, sizeof(key) - 1u, iv, sizeof(iv) - 1u);
            ikey_decrypt_stream(&ctx, inplace, inplace, len);
            CHECK(memcmp(inplace, msg, len) == 0, "In-place decrypt mismatch");
        }
    }

    /* Irregular streaming chunks (1, 2, 3, 5, 7, ...) vs 500-byte one-shot */
    ikey_encrypt(key, sizeof(key) - 1u, iv, sizeof(iv) - 1u, msg, c_oneshot, sizeof(msg));
    {
        ikey_ctx_t ectx, dctx;
        size_t pos = 0u, step = 1u;
        ikey_init(&ectx, key, sizeof(key) - 1u, iv, sizeof(iv) - 1u);
        while (pos < sizeof(msg)) {
            size_t rem = sizeof(msg) - pos;
            size_t n = (step < rem) ? step : rem;
            ikey_encrypt_stream(&ectx, msg + pos, c_chunked + pos, n);
            pos += n;
            step = (step % 17u) + 1u;
        }
        CHECK(memcmp(c_oneshot, c_chunked, sizeof(msg)) == 0,
              "Arbitrary-chunk streaming encryption must match one-shot bit-for-bit");

        pos = 0u;
        step = 3u;
        ikey_init(&dctx, key, sizeof(key) - 1u, iv, sizeof(iv) - 1u);
        while (pos < sizeof(msg)) {
            size_t rem = sizeof(msg) - pos;
            size_t n = (step < rem) ? step : rem;
            ikey_decrypt_stream(&dctx, c_chunked + pos, inplace + pos, n);
            pos += n;
            step = (step % 13u) + 1u;
        }
        CHECK(memcmp(msg, inplace, sizeof(msg)) == 0,
              "Arbitrary-chunk streaming decryption must recover exact plaintext");
    }

    printf("      PASS: Streaming chunk invariance, 0..65B edge lengths & in-place mode verified.\n");
}

/*
 * 7. Test Warped-Tangent Addition Law & Curve Invariants mod (2^255 - 19)
 */
static void test_warped_tangent_algebra(void)
{
    ikey_tan_point_t G, P1, P2, P3, Sab, Sba;
    uint8_t s1[32], s2[32], t_ab[32], t_ba[32];
    uint8_t low_order_pub[32];
    uint8_t dummy_out[32];
    size_t i;

    printf("[7/9] Testing 32-bit Warped-Tangent law: tan(a+b) == ((tan a+tan b)/(1-tan a*tan b))*warp...\n");

    ikey_tan_basepoint(&G);
    CHECK(ikey_tan_verify_on_curve(&G) == 1,
          "Base generator G must lie on x^2 + y^2 == 1 + d*x^2*y^2 (mod 2^255-19)");

    for (i = 0u; i < 32u; ++i) {
        s1[i] = (uint8_t)(i * 19u + 7u);
        s2[i] = (uint8_t)(i * 37u + 11u);
    }
    s1[0] &= 248u; s1[31] = (uint8_t)((s1[31] & 127u) | 64u);
    s2[0] &= 248u; s2[31] = (uint8_t)((s2[31] & 127u) | 64u);

    ikey_tan_scalarmult(&P1, s1, &G);
    ikey_tan_scalarmult(&P2, s2, &G);
    ikey_tan_point_add(&P3, &P1, &P2);

    CHECK(ikey_tan_verify_on_curve(&P1) == 1, "P1 = s1*G must lie on warped unit circle");
    CHECK(ikey_tan_verify_on_curve(&P2) == 1, "P2 = s2*G must lie on warped unit circle");
    CHECK(ikey_tan_verify_on_curve(&P3) == 1, "P1 (+) P2 must lie on warped unit circle");

    /* Verify exact Warped-Tangent Addition Theorem for P1+P2 and P1+P1 (doubling) */
    CHECK(ikey_tan_verify_addition_law(&P1, &P2) == 1,
          "Warped-Tangent addition law failed on distinct points P1, P2");
    CHECK(ikey_tan_verify_addition_law(&P1, &P1) == 1,
          "Warped-Tangent double-angle law failed on P1 == P2");

    /* Verify DH commutativity on projective tangents: tan(s1*(s2*G)) == tan(s2*(s1*G)) */
    ikey_tan_scalarmult(&Sab, s1, &P2);
    ikey_tan_scalarmult(&Sba, s2, &P1);
    ikey_tan_extract_ratio(t_ab, &Sab);
    ikey_tan_extract_ratio(t_ba, &Sba);
    CHECK(memcmp(t_ab, t_ba, 32u) == 0,
          "Projective shared tangent tan(a*b*G) must commute with tan(b*a*G)");

    /* Verify low-order identity point (y = 1, x = 0) is rejected by seal */
    memset(low_order_pub, 0, sizeof(low_order_pub));
    low_order_pub[0] = 1u;
    {
        uint8_t dummy_sealed[32u + IKEY_TAN_SEAL_OVERHEAD];
        CHECK(ikey_tan_seal_key(low_order_pub, s1, sizeof(s1),
                                dummy_out, sizeof(dummy_out), dummy_sealed) == -1,
              "Low-order torsion/identity recipient public key must be rejected");
    }

    printf("      PASS: Exact Warped-Tangent law, doubling, commutativity & twist checks verified.\n");
}

/*
 * 8. Test Full 1 MB (1,048,576-Byte) Ephemeral Asymmetric Key Transport (Workflow A)
 */
static void test_asymmetric_1mb_key_exchange(void)
{
    const size_t MB_LEN = 1048576u; /* 1 MiB = 1,048,576 bytes */
    const uint8_t bob_seed[]    = "Bob-Ephemeral-Session-Tangent-Seed";
    const uint8_t ephem_seed1[] = "Ephemeral-1MB-Key-Transport-Nonce-1";
    const uint8_t ephem_seed2[] = "Ephemeral-1MB-Key-Transport-Nonce-2";
    const uint8_t sample_msg[]  = "Payload protected by asymmetrically transported 1 MB IKEY key!";

    uint8_t bob_priv[IKEY_TAN_PRIVKEY_BYTES], bob_pub[IKEY_TAN_PUBKEY_BYTES];

    uint8_t *orig_1mb_key = (uint8_t *)malloc(MB_LEN);
    uint8_t *sealed_1mb_a = (uint8_t *)malloc(MB_LEN + IKEY_TAN_SEAL_OVERHEAD);
    uint8_t *sealed_1mb_b = (uint8_t *)malloc(MB_LEN + IKEY_TAN_SEAL_OVERHEAD);
    uint8_t *opened_1mb   = (uint8_t *)malloc(MB_LEN);
    uint8_t ct[sizeof(sample_msg)], dec[sizeof(sample_msg)];
    size_t i;

    printf("[8/9] Testing 1 MB (1,048,576 B) Ephemeral Warped-Tangent Key Transport...\n");
    CHECK(orig_1mb_key && sealed_1mb_a && sealed_1mb_b && opened_1mb,
          "Allocate 1 MB key-transport test buffers");
    if (!orig_1mb_key || !sealed_1mb_a || !sealed_1mb_b || !opened_1mb) {
        free(orig_1mb_key); free(sealed_1mb_a); free(sealed_1mb_b); free(opened_1mb);
        return;
    }

    ikey_tan_keygen_from_seed(bob_seed, sizeof(bob_seed) - 1u, bob_priv, bob_pub);

    for (i = 0u; i < MB_LEN; ++i) {
        orig_1mb_key[i] = (uint8_t)((i * 197u + (i >> 8) * 31u + 0x5Au) & 0xFFu);
    }

    CHECK(ikey_tan_seal_key(bob_pub, ephem_seed1, sizeof(ephem_seed1) - 1u,
                            orig_1mb_key, MB_LEN, sealed_1mb_a) == 0,
          "Sealing 1 MB IKEY key (nonce 1) failed");
    CHECK(ikey_tan_seal_key(bob_pub, ephem_seed2, sizeof(ephem_seed2) - 1u,
                            orig_1mb_key, MB_LEN, sealed_1mb_b) == 0,
          "Sealing 1 MB IKEY key (nonce 2) failed");

    /* Two ephemeral seals of the SAME 1 MB key must produce completely distinct wire envelopes */
    {
        uint32_t dist = hamming_distance(sealed_1mb_a, sealed_1mb_b, 4096u);
        CHECK(dist >= 15500u && dist <= 17268u,
              "Distinct ephemeral seeds must randomize wire ciphertext (~50% bit diff)");
    }

    CHECK(ikey_tan_open_key(bob_priv, bob_pub,
                            sealed_1mb_a, MB_LEN + IKEY_TAN_SEAL_OVERHEAD,
                            opened_1mb) == 0,
          "Opening 1 MB sealed IKEY key with Bob's private key failed");

    CHECK(memcmp(orig_1mb_key, opened_1mb, MB_LEN) == 0,
          "Unwrapped 1 MB key must match original 1,048,576 bytes bit-for-bit");

    /* Encrypt with Alice's 1 MB key and decrypt with Bob's unwrapped 1 MB key */
    ikey_encrypt(orig_1mb_key, MB_LEN, (const uint8_t *)"iv-1mb", 6u,
                 sample_msg, ct, sizeof(sample_msg));
    ikey_decrypt(opened_1mb, MB_LEN, (const uint8_t *)"iv-1mb", 6u,
                 ct, dec, sizeof(sample_msg));
    CHECK(memcmp(sample_msg, dec, sizeof(sample_msg)) == 0,
          "IKEY payload encrypted with transported 1 MB key must decrypt cleanly");

    /* Flip 1 bit near the end of the 1 MB sealed envelope -> must fail auth */
    sealed_1mb_a[MB_LEN] ^= 0x01u;
    CHECK(ikey_tan_open_key(bob_priv, bob_pub,
                            sealed_1mb_a, MB_LEN + IKEY_TAN_SEAL_OVERHEAD,
                            opened_1mb) == -1,
          "Tampered 1 MB sealed key envelope must be rejected");

    printf("      PASS: 1 MB ephemeral Warped-Tangent key encapsulation & SIV auth verified.\n");

    free(orig_1mb_key);
    free(sealed_1mb_a);
    free(sealed_1mb_b);
    free(opened_1mb);
}

/*
 * 9. Test Keyless SHA-Like Sponge Hash Family (IHASH-256 & IHASH-512)
 */
static void test_ihash_sponge(void)
{
    uint8_t msg[300];
    uint8_t d256_a[IHASH256_BYTES], d256_b[IHASH256_BYTES];
    uint8_t d512_a[IHASH512_BYTES], d512_b[IHASH512_BYTES];
    ihash_ctx_t ctx;
    uint32_t total_flipped = 0u, trial;
    size_t i, pos, step;

    printf("[9/9] Testing keyless SHA-like IHASH-256 / IHASH-512 sponge & avalanche...\n");

    for (i = 0u; i < sizeof(msg); ++i) {
        msg[i] = (uint8_t)((i * 71u + 13u) & 0xFFu);
    }

    ihash256(msg, sizeof(msg), d256_a);
    ihash512(msg, sizeof(msg), d512_a);

    /* Domain separation: IHASH-256 must NOT equal prefix of IHASH-512 */
    CHECK(memcmp(d256_a, d512_a, IHASH256_BYTES) != 0,
          "IHASH-256 and IHASH-512 must be domain-separated");

    /* Streaming chunk invariance */
    ihash512_init(&ctx);
    pos = 0u; step = 1u;
    while (pos < sizeof(msg)) {
        size_t rem = sizeof(msg) - pos;
        size_t n = (step < rem) ? step : rem;
        ihash_update(&ctx, msg + pos, n);
        pos += n;
        step = (step % 19u) + 1u;
    }
    ihash512_final(&ctx, d512_b);
    CHECK(memcmp(d512_a, d512_b, IHASH512_BYTES) == 0,
          "Chunked streaming IHASH-512 must match one-shot digest");

    /* 128 single-bit flip avalanche trials on IHASH-256 */
    for (trial = 0u; trial < 128u; ++trial) {
        uint8_t m2[64];
        for (i = 0u; i < sizeof(m2); ++i) {
            m2[i] = (uint8_t)((trial * 23u + i * 9u) & 0xFFu);
        }
        ihash256(m2, sizeof(m2), d256_a);
        m2[(trial >> 3) & 63u] ^= (uint8_t)(1u << (trial & 7u));
        ihash256(m2, sizeof(m2), d256_b);
        total_flipped += hamming_distance(d256_a, d256_b, IHASH256_BYTES);
    }
    {
        uint32_t bps = (total_flipped * 10000u) / (128u * 256u);
        CHECK(bps >= 4850u && bps <= 5150u,
              "IHASH-256 1-bit flip avalanche must be ~50.0%");
        printf("      PASS: IHASH-256/512 verified; 1-bit avalanche = %u.%02u%% (ideal 50.00%%).\n",
               bps / 100u, bps % 100u);
    }
}

/*
 * 10. Test Post-Quantum Hybrid (--pq / --lattice) 1 MB Key Encapsulation
 */
static void test_pq_hybrid_1mb_kem(void)
{
    const size_t MB_LEN = 1048576u;
    const uint8_t recip_seed[]  = "PQ-Hybrid-Recipient-Seed-2026";
    const uint8_t ephem_seed1[] = "PQ-Hybrid-Ephem-Seed-001";
    const uint8_t ephem_seed2[] = "PQ-Hybrid-Ephem-Seed-002";

    uint8_t *priv_pq    = (uint8_t *)malloc(IKEY_PQ_PRIVKEY_BYTES);
    uint8_t *pub_pq     = (uint8_t *)malloc(IKEY_PQ_PUBKEY_BYTES);
    uint8_t *orig_1mb   = (uint8_t *)malloc(MB_LEN);
    uint8_t *sealed_a   = (uint8_t *)malloc(MB_LEN + IKEY_PQ_SEAL_OVERHEAD);
    uint8_t *sealed_b   = (uint8_t *)malloc(MB_LEN + IKEY_PQ_SEAL_OVERHEAD);
    uint8_t *opened_1mb = (uint8_t *)malloc(MB_LEN);
    size_t i;

    printf("[10/10] Testing Post-Quantum Hybrid (--pq/--lattice) 1 MB Key Transport...\n");
    CHECK(priv_pq && pub_pq && orig_1mb && sealed_a && sealed_b && opened_1mb,
          "Allocate PQ Hybrid 1 MB buffers");
    if (!priv_pq || !pub_pq || !orig_1mb || !sealed_a || !sealed_b || !opened_1mb) {
        free(priv_pq); free(pub_pq); free(orig_1mb);
        free(sealed_a); free(sealed_b); free(opened_1mb);
        return;
    }

    for (i = 0u; i < MB_LEN; ++i) {
        orig_1mb[i] = (uint8_t)((i * 157u + (i >> 9) * 43u + 0x3Cu) & 0xFFu);
    }

    ikey_pq_keygen_from_seed(recip_seed, sizeof(recip_seed) - 1u, priv_pq, pub_pq);

    CHECK(ikey_pq_seal_key(pub_pq, ephem_seed1, sizeof(ephem_seed1) - 1u,
                           orig_1mb, MB_LEN, sealed_a) == 0,
          "PQ Hybrid seal (nonce 1) of 1 MB key failed");
    CHECK(ikey_pq_seal_key(pub_pq, ephem_seed2, sizeof(ephem_seed2) - 1u,
                           orig_1mb, MB_LEN, sealed_b) == 0,
          "PQ Hybrid seal (nonce 2) of 1 MB key failed");

    /* Distinct ephemeral seeds must randomize wire ciphertext */
    {
        uint32_t dist = hamming_distance(sealed_a, sealed_b, 4096u);
        CHECK(dist >= 15000u && dist <= 17768u,
              "Distinct PQ ephemeral seeds must randomize wire envelope (~50% bit diff)");
    }

    CHECK(ikey_pq_open_key(priv_pq, pub_pq,
                           sealed_a, MB_LEN + IKEY_PQ_SEAL_OVERHEAD,
                           opened_1mb) == 0,
          "PQ Hybrid open of 1 MB key failed");
    CHECK(memcmp(orig_1mb, opened_1mb, MB_LEN) == 0,
          "PQ Hybrid unwrapped 1 MB key must match original bit-for-bit");

    /* Tamper inside Module-LWE lattice ciphertext -> FO implicit rejection + SIV fail */
    sealed_a[200u] ^= 0x04u;
    CHECK(ikey_pq_open_key(priv_pq, pub_pq,
                           sealed_a, MB_LEN + IKEY_PQ_SEAL_OVERHEAD,
                           opened_1mb) == -1,
          "Tampered Module-LWE lattice ciphertext must be rejected (IND-CCA2 FO)");

    /* Restore lattice ciphertext, tamper inside wrapped 1 MB body -> SIV fail */
    sealed_a[200u] ^= 0x04u;
    sealed_a[MB_LEN] ^= 0x01u;
    CHECK(ikey_pq_open_key(priv_pq, pub_pq,
                           sealed_a, MB_LEN + IKEY_PQ_SEAL_OVERHEAD,
                           opened_1mb) == -1,
          "Tampered PQ wrapped 1 MB key body must be rejected");

    /* Non-canonical public key coefficient (>= 3329 = 0xD01) must be rejected on seal */
    pub_pq[64u] = 0xFFu;
    pub_pq[65u] = 0xFFu;
    CHECK(ikey_pq_seal_key(pub_pq, ephem_seed1, sizeof(ephem_seed1) - 1u,
                           orig_1mb, 32u, sealed_a) == -1,
          "Non-canonical Module-LWE public key coefficient >= 3329 must be rejected");

    printf("        PASS: PQ Hybrid (Warped-Tangent + Unit-Circle MLWE-768) 1 MB verified.\n");

    free(priv_pq);
    free(pub_pq);
    free(orig_1mb);
    free(sealed_a);
    free(sealed_b);
    free(opened_1mb);
}

/*
 * 11. Test Encoding/Decoding Codecs, CSPRNG Key/IV Gen & Auto-IV Envelopes
 */
static void test_codecs_csprng_and_auto_iv(void)
{
    uint8_t raw[130], dec[140];
    char txt[300];
    uint8_t k1[64], k2[64], iv1[16], iv2[16];
    uint8_t msg[77], env1[128], env2[128], pt_out[128];
    size_t len, out_len = 0u, e1_len = 0u, e2_len = 0u, pt_len = 0u, i;

    printf("[11/11] Testing Hex/Base64/Base64URL/Base32 codecs, CSPRNG & Auto-IV...\n");

    for (i = 0u; i < sizeof(raw); ++i) {
        raw[i] = (uint8_t)((i * 179u + 0xA3u) & 0xFFu);
    }

    /* RFC 4648 known Base64 vector: "foobar" -> "Zm9vYmFy" */
    (void)ikey_base64_encode((const uint8_t *)"foobar", 6u, txt);
    CHECK(strcmp(txt, "Zm9vYmFy") == 0, "RFC 4648 Base64('foobar') must equal 'Zm9vYmFy'");

    /* Exhaustive round-trip across lengths 0..130 for all 4 formats */
    for (len = 0u; len <= 130u; ++len) {
        ikey_encoding_t fmts[4] = {
            IKEY_FMT_HEX, IKEY_FMT_BASE64, IKEY_FMT_BASE64URL, IKEY_FMT_BASE32
        };
        uint32_t f;
        for (f = 0u; f < 4u; ++f) {
            size_t slen = ikey_encode_format(fmts[f], raw, len, txt);
            CHECK(ikey_decode_format(fmts[f], txt, slen, dec, &out_len) == 0,
                  "Codec round-trip decode failed");
            CHECK(out_len == len && (len == 0u || memcmp(raw, dec, len) == 0),
                  "Codec round-trip byte mismatch");
        }
    }

    /* Whitespace tolerance & invalid string rejection */
    CHECK(ikey_hex_decode(" 0x4a 6f\n68\t6E ", 15u, dec, &out_len) == 0 &&
          out_len == 4u && memcmp(dec, "John", 4u) == 0,
          "Hex decoder must tolerate 0x prefix and whitespace");
    CHECK(ikey_hex_decode("abc", 3u, dec, &out_len) == -1,
          "Odd-length hex string must be rejected");
    CHECK(ikey_base64_decode("Zm9v====", 8u, dec, &out_len) == -1,
          "Malformed Base64 padding must be rejected");

    /* CSPRNG key & IV uniqueness */
    CHECK(ikey_generate_key(k1, sizeof(k1)) == 0 &&
          ikey_generate_key(k2, sizeof(k2)) == 0,
          "CSPRNG ikey_generate_key failed");
    CHECK(ikey_ct_memcmp(k1, k2, sizeof(k1)) != 0,
          "Consecutive CSPRNG 512-bit keys must differ");

    CHECK(ikey_generate_iv(iv1, sizeof(iv1)) == 0 &&
          ikey_generate_iv(iv2, sizeof(iv2)) == 0,
          "CSPRNG ikey_generate_iv failed");
    CHECK(ikey_ct_memcmp(iv1, iv2, sizeof(iv1)) != 0,
          "Consecutive CSPRNG 128-bit IVs must differ");

    /* Auto-IV + SIV AEAD round-trip, randomization & tamper rejection */
    for (i = 0u; i < sizeof(msg); ++i) msg[i] = (uint8_t)(i ^ 0x55u);
    CHECK(ikey_encrypt_auto_iv(k1, sizeof(k1), 1, msg, sizeof(msg), env1, &e1_len) == 0 &&
          ikey_encrypt_auto_iv(k1, sizeof(k1), 1, msg, sizeof(msg), env2, &e2_len) == 0,
          "Auto-IV SIV encryption failed");
    CHECK(e1_len == sizeof(msg) + 32u && memcmp(env1, env2, e1_len) != 0,
          "Two Auto-IV encryptions of identical plaintext must produce distinct outputs");
    CHECK(ikey_decrypt_auto_iv(k1, sizeof(k1), 1, env1, e1_len, pt_out, &pt_len) == 0 &&
          pt_len == sizeof(msg) && memcmp(msg, pt_out, sizeof(msg)) == 0,
          "Auto-IV SIV decryption round-trip failed");

    env1[20u] ^= 0x01u;
    CHECK(ikey_decrypt_auto_iv(k1, sizeof(k1), 1, env1, e1_len, pt_out, &pt_len) == -1,
          "Tampered Auto-IV SIV envelope must be rejected");

    printf("        PASS: All 4 codecs (0..130B), CSPRNG key/IV gen & Auto-IV verified.\n");
}

/*
 * 12. Test Crypto-Agile Module-LWE-1024 (k=4, NIST Cat-5) Hybrid KEM
 */
static void test_pq_mlwe1024_agile(void)
{
    const uint8_t seed[]   = "MLWE-1024-Cat5-Seed-2026";
    const uint8_t ephem[]  = "MLWE-1024-Ephem-Nonce-01";
    const uint8_t msg[64]  = "NIST Category-5 Module-LWE-1024 (k=4) + Warped-Tangent key wrap!";
    size_t sk_cap = ikey_pq_privkey_size(IKEY_PQ_PROFILE_MLWE1024);
    size_t pk_cap = ikey_pq_pubkey_size(IKEY_PQ_PROFILE_MLWE1024);
    size_t ov     = ikey_pq_seal_overhead(IKEY_PQ_PROFILE_MLWE1024);
    size_t sk_len = 0u, pk_len = 0u, seal_len = 0u, dec_len = 0u;
    uint8_t *sk = (uint8_t *)malloc(sk_cap);
    uint8_t *pk = (uint8_t *)malloc(pk_cap);
    uint8_t *sealed = (uint8_t *)malloc(sizeof(msg) + ov);
    uint8_t out[64];

    printf("[12/15] Testing Crypto-Agile IKEY-PQTAN-1024 (k=4, NIST Cat-5)...\n");
    CHECK(sk && pk && sealed, "Allocate MLWE-1024 buffers");
    if (!sk || !pk || !sealed) { free(sk); free(pk); free(sealed); return; }

    CHECK(ikey_pq_keygen_ex(IKEY_PQ_PROFILE_MLWE1024, seed, sizeof(seed) - 1u,
                            sk, sk_cap, &sk_len, pk, pk_cap, &pk_len) == 0,
          "MLWE-1024 keygen_ex failed");
    CHECK(ikey_pq_detect_profile(pk, pk_len) == IKEY_PQ_PROFILE_MLWE1024,
          "MLWE-1024 pubkey header detection failed");
    CHECK(ikey_pq_seal_ex(pk, pk_len, ephem, sizeof(ephem) - 1u,
                          msg, sizeof(msg), sealed, sizeof(msg) + ov, &seal_len) == 0,
          "MLWE-1024 seal_ex failed");
    CHECK(ikey_pq_open_ex(sk, sk_len, pk, pk_len, sealed, seal_len,
                          out, sizeof(out), &dec_len) == 0 &&
          dec_len == sizeof(msg) && memcmp(msg, out, sizeof(msg)) == 0,
          "MLWE-1024 open_ex round-trip failed");

    /* Tamper inside MLWE-1024 ciphertext -> FO implicit rejection */
    sealed[IKEY_PQ_HDR_BYTES + 32u + 500u] ^= 0x08u;
    CHECK(ikey_pq_open_ex(sk, sk_len, pk, pk_len, sealed, seal_len,
                          out, sizeof(out), &dec_len) == -1,
          "Tampered MLWE-1024 ciphertext must be rejected");

    printf("        PASS: IKEY-PQTAN-1024 (k=4, pk=%u B, +ov=%u B) & FO tamper verified.\n",
           (unsigned)pk_len, (unsigned)ov);
    free(sk); free(pk); free(sealed);
}

/*
 * 13. Test Unstructured LWE-1344 (FrodoKEM-1344 / Cat-5, Immune to Paper 1)
 */
static void test_pq_unstructured_lwe1344(void)
{
    const uint8_t seed[]  = "Unstructured-LWE-1344-Immune-Seed-2026";
    const uint8_t ephem[] = "Unstructured-LWE-1344-Ephem-01";
    const uint8_t mu[32]  = "32-byte-unstructured-LWE-secret!";
    const uint8_t msg[64] = "Protected by Unstructured LWE-1344 (n=1344, q=2^16, no rings)!";
    uint8_t *lwe_sk = (uint8_t *)malloc(IKEY_LWE_PRIVKEY_BYTES);
    uint8_t *lwe_pk = (uint8_t *)malloc(IKEY_LWE_PUBKEY_BYTES);
    uint8_t *lwe_ct = (uint8_t *)malloc(IKEY_LWE_CT_BYTES);
    uint8_t ss_enc[32], ss_dec[32], ss_bad[32];

    size_t sk_cap = ikey_pq_privkey_size(IKEY_PQ_PROFILE_ULWE1344);
    size_t pk_cap = ikey_pq_pubkey_size(IKEY_PQ_PROFILE_ULWE1344);
    size_t ov     = ikey_pq_seal_overhead(IKEY_PQ_PROFILE_ULWE1344);
    size_t sk_len = 0u, pk_len = 0u, seal_len = 0u, dec_len = 0u;
    uint8_t *sk = (uint8_t *)malloc(sk_cap);
    uint8_t *pk = (uint8_t *)malloc(pk_cap);
    uint8_t *sealed = (uint8_t *)malloc(sizeof(msg) + ov);
    uint8_t out[64];

    printf("[13/15] Testing Unstructured LWE-1344 (FrodoKEM-1344 Cat-5, Paper-1 Immune)...\n");
    CHECK(lwe_sk && lwe_pk && lwe_ct && sk && pk && sealed, "Allocate ULWE-1344 buffers");
    if (!lwe_sk || !lwe_pk || !lwe_ct || !sk || !pk || !sealed) {
        free(lwe_sk); free(lwe_pk); free(lwe_ct); free(sk); free(pk); free(sealed);
        return;
    }

    /* Standalone Unstructured LWE-1344 KEM round-trip & FO implicit rejection */
    CHECK(ikey_lwe_keygen_from_seed(seed, sizeof(seed) - 1u, lwe_sk, lwe_pk) == 0,
          "Standalone ULWE-1344 keygen failed");
    CHECK(ikey_lwe_encap(lwe_pk, mu, lwe_ct, ss_enc) == 0,
          "Standalone ULWE-1344 encap failed");
    CHECK(ikey_lwe_decap(lwe_sk, lwe_ct, ss_dec) == 0 &&
          memcmp(ss_enc, ss_dec, 32u) == 0,
          "Standalone ULWE-1344 decap shared secret mismatch");

    lwe_ct[1024u] ^= 0x01u;
    CHECK(ikey_lwe_decap(lwe_sk, lwe_ct, ss_bad) == 0 &&
          memcmp(ss_enc, ss_bad, 32u) != 0,
          "Tampered ULWE-1344 ciphertext must produce FO implicit-rejection secret");

    /* Crypto-Agile Hybrid Warped-Tangent + Unstructured LWE-1344 */
    CHECK(ikey_pq_keygen_ex(IKEY_PQ_PROFILE_ULWE1344, seed, sizeof(seed) - 1u,
                            sk, sk_cap, &sk_len, pk, pk_cap, &pk_len) == 0,
          "Hybrid ULWE-1344 keygen_ex failed");
    CHECK(ikey_pq_seal_ex(pk, pk_len, ephem, sizeof(ephem) - 1u,
                          msg, sizeof(msg), sealed, sizeof(msg) + ov, &seal_len) == 0,
          "Hybrid ULWE-1344 seal_ex failed");
    CHECK(ikey_pq_open_ex(sk, sk_len, pk, pk_len, sealed, seal_len,
                          out, sizeof(out), &dec_len) == 0 &&
          dec_len == sizeof(msg) && memcmp(msg, out, sizeof(msg)) == 0,
          "Hybrid ULWE-1344 open_ex round-trip failed");

    sealed[IKEY_PQ_HDR_BYTES + 32u + 4096u] ^= 0x20u;
    CHECK(ikey_pq_open_ex(sk, sk_len, pk, pk_len, sealed, seal_len,
                          out, sizeof(out), &dec_len) == -1,
          "Tampered Hybrid ULWE-1344 envelope must be rejected");

    printf("        PASS: Unstructured LWE-1344 (pk=%u B, +ov=%u B) & FO implicit-rej verified.\n",
           (unsigned)pk_len, (unsigned)ov);
    free(lwe_sk); free(lwe_pk); free(lwe_ct);
    free(sk); free(pk); free(sealed);
}

/*
 * 14. Test Unit-Circle Multi-Lap Code-Based KEM (HQC-256 / Cat-5, Non-Lattice)
 */
static void test_pq_unit_circle_code_hqc256(void)
{
    const uint8_t seed[]   = "Unit-Circle-Multi-Lap-Code-HQC256-Seed";
    const uint8_t ephem[]  = "Unit-Circle-HQC256-Ephem-01";
    const uint8_t msg32[32] = "RS[90,32,59]+5xRM(1,7) ECC Test!";
    const uint8_t salt32[32] = "HQC256-Salt-Value-0123456789abcd";
    const uint8_t payload[64] = "Non-lattice Code-Based HQC-256 driven by r=1 unit-circle laps!!";

    /* A. Verify Unit-Circle multi-lap 2*pi round trips preserve exact r = 1 */
    uint8_t expanded[IKEY_CODE_VEC_BYTES];
    uint32_t laps = 0u;
    ikey_uc_point_t final_rotor;

    /* B. Verify concatenated RS[90,32,59] + 5x RM(1,7) error correction */
    uint32_t *cw = (uint32_t *)malloc(IKEY_CODE_WORDS * sizeof(uint32_t));
    uint8_t decoded_msg[32];

    /* C. Standalone HQC-256 + Hybrid Crypto-Agile Code-256 */
    uint8_t *c_sk = (uint8_t *)malloc(IKEY_CODE_PRIVKEY_BYTES);
    uint8_t *c_pk = (uint8_t *)malloc(IKEY_CODE_PUBKEY_BYTES);
    uint8_t *c_ct = (uint8_t *)malloc(IKEY_CODE_CT_BYTES);
    uint8_t ss_enc[32], ss_dec[32], ss_bad[32];

    size_t sk_cap = ikey_pq_privkey_size(IKEY_PQ_PROFILE_CODE256);
    size_t pk_cap = ikey_pq_pubkey_size(IKEY_PQ_PROFILE_CODE256);
    size_t ov     = ikey_pq_seal_overhead(IKEY_PQ_PROFILE_CODE256);
    size_t sk_len = 0u, pk_len = 0u, seal_len = 0u, dec_len = 0u;
    uint8_t *sk = (uint8_t *)malloc(sk_cap);
    uint8_t *pk = (uint8_t *)malloc(pk_cap);
    uint8_t *sealed = (uint8_t *)malloc(sizeof(payload) + ov);
    uint8_t out[64];
    uint32_t i;

    printf("[14/15] Testing Unit-Circle Multi-Lap Code-Based KEM (HQC-256, Non-Lattice)...\n");
    CHECK(cw && c_sk && c_pk && c_ct && sk && pk && sealed, "Allocate Code-HQC256 buffers");
    if (!cw || !c_sk || !c_pk || !c_ct || !sk || !pk || !sealed) {
        free(cw); free(c_sk); free(c_pk); free(c_ct); free(sk); free(pk); free(sealed);
        return;
    }

    ikey_uc_lap_expand((const uint8_t *)"TEST-LAPS", 9u,
                       seed, sizeof(seed) - 1u,
                       expanded, sizeof(expanded), &laps, &final_rotor);
    CHECK(laps == 113u, "7,205-byte HQC-256 ring requires exactly 113 full 2*pi round trips");
    CHECK(ikey_uc_verify_radius_one(final_rotor) == 1,
          "Rotor must preserve exact X^2 + Y^2 == 1 after 113 full 2*pi round trips");

    /* ECC Torture Test: completely invert 29 entire RS symbols (29 * 640 = 18,560 flipped bits!) */
    ikey_code_ecc_encode(cw, msg32);
    for (i = 0u; i < IKEY_CODE_RS_T; ++i) {
        uint32_t sym = (i * 3u) % IKEY_CODE_RS_N;
        uint32_t w;
        for (w = 0u; w < 20u; ++w) {
            cw[sym * 20u + w] ^= 0xFFFFFFFFu;
        }
    }
    ikey_code_ecc_decode(decoded_msg, cw);
    CHECK(memcmp(msg32, decoded_msg, 32u) == 0,
          "RS[90,32,59]+5xRM(1,7) must recover 32B message after 29 full symbol inversions");

    /* Standalone HQC-256 KEM round-trip & FO implicit rejection */
    CHECK(ikey_code_keygen_from_seed(seed, sizeof(seed) - 1u, c_sk, c_pk) == 0,
          "Standalone HQC-256 keygen failed");
    CHECK(ikey_code_encap(c_pk, msg32, salt32, c_ct, ss_enc) == 0,
          "Standalone HQC-256 encap failed");
    CHECK(ikey_code_decap(c_sk, c_ct, ss_dec) == 0 &&
          memcmp(ss_enc, ss_dec, 32u) == 0,
          "Standalone HQC-256 decap shared secret mismatch");

    c_ct[5000u] ^= 0x04u;
    CHECK(ikey_code_decap(c_sk, c_ct, ss_bad) == 0 &&
          memcmp(ss_enc, ss_bad, 32u) != 0,
          "Tampered HQC-256 ciphertext must produce FO implicit-rejection secret");

    /* Crypto-Agile Hybrid Warped-Tangent + Unit-Circle HQC-256 */
    CHECK(ikey_pq_keygen_ex(IKEY_PQ_PROFILE_CODE256, seed, sizeof(seed) - 1u,
                            sk, sk_cap, &sk_len, pk, pk_cap, &pk_len) == 0,
          "Hybrid Code-HQC256 keygen_ex failed");
    CHECK(ikey_pq_seal_ex(pk, pk_len, ephem, sizeof(ephem) - 1u,
                          payload, sizeof(payload), sealed, sizeof(payload) + ov, &seal_len) == 0,
          "Hybrid Code-HQC256 seal_ex failed");
    CHECK(ikey_pq_open_ex(sk, sk_len, pk, pk_len, sealed, seal_len,
                          out, sizeof(out), &dec_len) == 0 &&
          dec_len == sizeof(payload) && memcmp(payload, out, sizeof(payload)) == 0,
          "Hybrid Code-HQC256 open_ex round-trip failed");

    sealed[IKEY_PQ_HDR_BYTES + 32u + 8000u] ^= 0x10u;
    CHECK(ikey_pq_open_ex(sk, sk_len, pk, pk_len, sealed, seal_len,
                          out, sizeof(out), &dec_len) == -1,
          "Tampered Hybrid Code-HQC256 envelope must be rejected");

    printf("        PASS: Unit-Circle HQC-256 (%u laps, r=1 exact, 29-sym ECC, pk=%u B, +ov=%u B).\n",
           laps, (unsigned)pk_len, (unsigned)ov);
    free(cw); free(c_sk); free(c_pk); free(c_ct);
    free(sk); free(pk); free(sealed);
}

/*
 * 15. Test Quad-Hybrid MAX (Tangent + MLWE-1024 + ULWE-1344 + Code-HQC-256) on 1 MiB Key
 */
static void test_pq_quad_hybrid_max_1mb(void)
{
    const size_t MB_LEN = 1048576u;
    const uint8_t seed[]  = "Quad-Hybrid-MAX-Defense-In-Depth-Seed-2026";
    const uint8_t ephem[] = "Quad-Hybrid-MAX-Ephem-1MB-Nonce";
    size_t sk_cap = ikey_pq_privkey_size(IKEY_PQ_PROFILE_QUAD_MAX);
    size_t pk_cap = ikey_pq_pubkey_size(IKEY_PQ_PROFILE_QUAD_MAX);
    size_t ov     = ikey_pq_seal_overhead(IKEY_PQ_PROFILE_QUAD_MAX);
    size_t sk_len = 0u, pk_len = 0u, seal_len = 0u, dec_len = 0u;
    uint8_t *sk = (uint8_t *)malloc(sk_cap);
    uint8_t *pk = (uint8_t *)malloc(pk_cap);
    uint8_t *orig_1mb   = (uint8_t *)malloc(MB_LEN);
    uint8_t *sealed_1mb = (uint8_t *)malloc(MB_LEN + ov);
    uint8_t *opened_1mb = (uint8_t *)malloc(MB_LEN);
    size_t i, off_mlwe, off_ulwe, off_code;

    printf("[15/15] Testing Quad-Hybrid MAX (Tangent+MLWE1024+ULWE1344+HQC256) 1 MiB Wrap...\n");
    CHECK(sk && pk && orig_1mb && sealed_1mb && opened_1mb, "Allocate Quad-Hybrid 1 MiB buffers");
    if (!sk || !pk || !orig_1mb || !sealed_1mb || !opened_1mb) {
        free(sk); free(pk); free(orig_1mb); free(sealed_1mb); free(opened_1mb);
        return;
    }

    for (i = 0u; i < MB_LEN; ++i) {
        orig_1mb[i] = (uint8_t)((i * 211u + (i >> 7) * 53u + 0xA5u) & 0xFFu);
    }

    CHECK(ikey_pq_keygen_ex(IKEY_PQ_PROFILE_QUAD_MAX, seed, sizeof(seed) - 1u,
                            sk, sk_cap, &sk_len, pk, pk_cap, &pk_len) == 0,
          "Quad-MAX keygen_ex failed");
    CHECK(ikey_pq_detect_profile(pk, pk_len) == IKEY_PQ_PROFILE_QUAD_MAX,
          "Quad-MAX pubkey profile auto-detection failed");
    CHECK(ikey_pq_seal_ex(pk, pk_len, ephem, sizeof(ephem) - 1u,
                          orig_1mb, MB_LEN, sealed_1mb, MB_LEN + ov, &seal_len) == 0,
          "Quad-MAX 1 MiB seal_ex failed");
    CHECK(ikey_pq_open_ex(sk, sk_len, pk, pk_len, sealed_1mb, seal_len,
                          opened_1mb, MB_LEN, &dec_len) == 0 &&
          dec_len == MB_LEN && memcmp(orig_1mb, opened_1mb, MB_LEN) == 0,
          "Quad-MAX 1 MiB open_ex round-trip mismatch");

    /* Tamper test across EVERY component of the Quad-Hybrid envelope */
    off_mlwe = IKEY_PQ_HDR_BYTES + IKEY_TAN_PUBKEY_BYTES;
    off_ulwe = off_mlwe + IKEY_PQ_MLWE1024_CT_BYTES;
    off_code = off_ulwe + IKEY_LWE_CT_BYTES;

    /* 1. Tamper MLWE-1024 ct */
    sealed_1mb[off_mlwe + 100u] ^= 0x02u;
    CHECK(ikey_pq_open_ex(sk, sk_len, pk, pk_len, sealed_1mb, seal_len,
                          opened_1mb, MB_LEN, &dec_len) == -1,
          "Quad-MAX must reject tampered MLWE-1024 ciphertext");
    sealed_1mb[off_mlwe + 100u] ^= 0x02u;

    /* 2. Tamper Unstructured LWE-1344 ct */
    sealed_1mb[off_ulwe + 500u] ^= 0x04u;
    CHECK(ikey_pq_open_ex(sk, sk_len, pk, pk_len, sealed_1mb, seal_len,
                          opened_1mb, MB_LEN, &dec_len) == -1,
          "Quad-MAX must reject tampered ULWE-1344 ciphertext");
    sealed_1mb[off_ulwe + 500u] ^= 0x04u;

    /* 3. Tamper Unit-Circle Code-HQC-256 ct */
    sealed_1mb[off_code + 1000u] ^= 0x08u;
    CHECK(ikey_pq_open_ex(sk, sk_len, pk, pk_len, sealed_1mb, seal_len,
                          opened_1mb, MB_LEN, &dec_len) == -1,
          "Quad-MAX must reject tampered Code-HQC-256 ciphertext");
    sealed_1mb[off_code + 1000u] ^= 0x08u;

    /* 4. Tamper wrapped 1 MiB body */
    sealed_1mb[seal_len - 10u] ^= 0x01u;
    CHECK(ikey_pq_open_ex(sk, sk_len, pk, pk_len, sealed_1mb, seal_len,
                          opened_1mb, MB_LEN, &dec_len) == -1,
          "Quad-MAX must reject tampered wrapped 1 MiB body");

    printf("        PASS: Quad-Hybrid MAX 1 MiB wrap (pk=%u B, +ov=%u B) & all 4 tamper checks!\n",
           (unsigned)pk_len, (unsigned)ov);
    free(sk); free(pk); free(orig_1mb); free(sealed_1mb); free(opened_1mb);
}

int main(void)
{
    printf("========================================================================\n");
    printf(" Infinikey (IKEY) - 32-Bit Unit-Circle, IHASH, PQ-KEM & Utility Suite\n");
    printf("========================================================================\n");

    test_unit_circle_algebra();
    test_unlimited_key_and_lock_order();
    test_pi_constant_key_hypothesis();
    test_optional_iv_and_siv();
    test_known_text_signature_erasure();
    test_streaming_and_inplace();
    test_warped_tangent_algebra();
    test_asymmetric_1mb_key_exchange();
    test_ihash_sponge();
    test_pq_hybrid_1mb_kem();
    test_codecs_csprng_and_auto_iv();
    test_pq_mlwe1024_agile();
    test_pq_unstructured_lwe1344();
    test_pq_unit_circle_code_hqc256();
    test_pq_quad_hybrid_max_1mb();

    printf("========================================================================\n");
    if (g_failures == 0) {
        printf(" ALL 15 SUITES PASSED (0 failures, 100%% 32-bit int math, 0 float ops)\n");
        printf("========================================================================\n");
        return 0;
    } else {
        printf(" FAILED: %d check(s) did not pass.\n", g_failures);
        printf("========================================================================\n");
        return 1;
    }
}
