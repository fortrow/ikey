/*
 * examples/demo_api.c - End-to-End Developer Quickstart for libikey
 *
 * Build & run with:  make demo
 *
 * Demonstrates:
 *   1. Generating a secure random IKEY symmetric key & Auto-IV SIV encryption
 *   2. Base64URL encoding & decoding ciphertext for JSON/HTTP transport
 *   3. Keyless IHASH-256 hashing
 *   4. Post-Quantum Hybrid (`IKEY-PQTAN-768`) key encapsulation
 *   5. Browser-to-Backend EMAC registration & login check
 *
 * SPDX-License-Identifier: MIT
 */

#include "../ikey.h"
#include "../ihash.h"
#include "../ikey_pq.h"
#include "../ikey_util.h"
#include "../emac.h"

#include <stdio.h>
#include <string.h>

int main(void)
{
    uint8_t sym_key[64];
    const uint8_t secret_msg[] = "Hello from the 32-bit Unit Circle!";
    uint8_t cipher_env[128], recovered[128];
    char b64url[256], hash_hex[65];
    uint8_t digest[IHASH256_BYTES];
    char reg_rjf[EMAC_STR_BUF_SIZE], login_djt[EMAC_STR_BUF_SIZE];
    size_t env_len = 0u, dec_raw_len = 0u, rec_len = 0u;
    uint32_t active_age = 0u;

    /* 1. Generate a 512-bit CSPRNG key & encrypt with Auto-IV + SIV AEAD */
    if (ikey_generate_key(sym_key, sizeof(sym_key)) != 0) return 1;
    if (ikey_encrypt_auto_iv(sym_key, sizeof(sym_key), 1,
                             secret_msg, sizeof(secret_msg),
                             cipher_env, &env_len) != 0) return 1;

    /* 2. Encode envelope as URL-safe Base64, then decode & decrypt */
    (void)ikey_base64url_encode(cipher_env, env_len, b64url);
    printf("1. Auto-IV SIV (Base64URL) : %s\n", b64url);

    if (ikey_base64url_decode(b64url, strlen(b64url), cipher_env, &dec_raw_len) != 0) return 1;
    if (ikey_decrypt_auto_iv(sym_key, sizeof(sym_key), 1,
                             cipher_env, dec_raw_len,
                             recovered, &rec_len) != 0) return 1;
    printf("2. Decrypted Plaintext     : %s\n", (const char *)recovered);

    /* 3. Keyless SHA-like IHASH-256 */
    ihash256(secret_msg, sizeof(secret_msg) - 1u, digest);
    (void)ikey_hex_encode(digest, sizeof(digest), hash_hex);
    printf("3. IHASH-256 Digest        : %s\n", hash_hex);

    /* 4. Browser -> Backend EMAC Registration & Login Verification */
    if (emac_hash((const uint8_t *)"hunter2-unit-circle", 19u, reg_rjf) != 0) return 1;
    if (emac_hash((const uint8_t *)"hunter2-unit-circle", 19u, login_djt) != 0) return 1;

    if (emac_check(reg_rjf, login_djt, 0u, 30u, &active_age) == EMAC_OK) {
        printf("4. EMAC Login Check        : VALID (active: %u sec)\n", active_age);
    }

    ikey_zeroize(sym_key, sizeof(sym_key));
    return 0;
}
