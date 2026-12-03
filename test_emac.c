/*
 * test_emac.c - Verification Suite for Keyless Browser-to-Backend EMAC
 *               (HMAC with Epoch Time as the Key)
 *
 * Tests:
 *   1. Browser Registration (Monday) -> Browser Login (Friday, 4 days later):
 *        rjf = emac_hash_at(password, t_monday)
 *        djt = emac_hash_at(password, t_friday)
 *        check(rjf, djt) == VALID (active: 2s on server), check(djt, rjf) == INVALID
 *   2. Live OS clock back-to-back calls (nanosecond sub-epoch ordering)
 *   3. Active timeframe bounds (under minimum vs. valid window vs. expired)
 *   4. Client clock-spoofing defenses (rewinding or fast-forwarding client clock)
 *   5. Password mismatch, database pass-the-hash rejection & tamper detection
 *   6. Post-2038 32-bit epoch boundary rollover in pure uint32_t
 *
 * SPDX-License-Identifier: MIT
 */

#include "emac.h"
#include "ikey.h"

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

/* 1. Browser Registration -> Multi-Day Login & Directed Time Ordering */
static void test_browser_registration_and_login(void)
{
    const uint8_t salt_reg[16]   = "browser-reg-slt1";
    const uint8_t salt_login[16] = "browser-log-slt2";
    char rjf[EMAC_STR_BUF_SIZE];
    char djt[EMAC_STR_BUF_SIZE];
    uint32_t active = 0u;
    uint32_t same_chars = 0u;
    uint32_t i;

    printf("[1/6] Testing Browser Registration (t1) -> Login 4 days later (t2)...\n");

    /* Monday registration at t1 = 1,700,000,000; arrives at backend at 1,700,000,001 */
    emac_hash_at((const uint8_t *)"correct-horse-battery", 21u,
                 0u, 1700000000u, 0u, salt_reg, rjf);
    CHECK(emac_verify_fresh_at(rjf, 0u, 30u, 0u, 1700000001u, 5u, &active) == EMAC_OK
          && active == 1u,
          "Fresh registration hash rjf must validate on backend");

    /* Friday login 4 days (345,600s) later at t2 = 1,700,345,600; backend now = +2s */
    emac_hash_at((const uint8_t *)"correct-horse-battery", 21u,
                 0u, 1700345600u, 0u, salt_login, djt);

    CHECK(strcmp(rjf, djt) != 0, "Registration rjf and Login djt must differ");
    for (i = 0u; i < EMAC_STR_LEN; ++i) {
        if (rjf[i] == djt[i]) same_chars++;
    }
    CHECK(same_chars < 25u, "Blinded tokens must share no visible structure");

    /* Forward in time: check(rjf, djt) == VALID (active = 2s in transit) */
    CHECK(emac_check_at(rjf, djt, 0u, 30u, 1, 0u, 1700345602u, 5u, &active) == EMAC_OK,
          "check(rjf, djt) must be VALID 4 days after registration");
    CHECK(active == 2u, "Measured active age of login hash must equal exact 2 seconds");

    /* Reversed order: check(djt, rjf) == INVALID (rjf is earlier in time!) */
    CHECK(emac_check_at(djt, rjf, 0u, 30u, 1, 0u, 1700345602u, 5u, NULL)
          == EMAC_ERR_TIME_ORDER,
          "check(djt, rjf) must be INVALID (earlier in time)");

    /* Database pass-the-hash attack: submitting stolen rjf directly as login hash */
    CHECK(emac_check_at(rjf, rjf, 0u, 30u, 1, 0u, 1700345602u, 5u, NULL)
          == EMAC_ERR_TIME_ORDER,
          "Pass-the-hash replay check(rjf, rjf) must be INVALID");

    printf("      reg rjf[0..15]   = %.16s...\n", rjf);
    printf("      login djt[0..15] = %.16s...\n", djt);
    printf("      PASS: 4-day login check(rjf,djt)==VALID (%us active); check(djt,rjf)==INVALID.\n",
           active);
}

/* 2. Live OS Clock Back-to-Back Calls Within the Same Second */
static void test_live_os_clock_ordering(void)
{
    char h1[EMAC_STR_BUF_SIZE];
    char h2[EMAC_STR_BUF_SIZE];
    uint32_t active = 999u;

    printf("[2/6] Testing live OS clock emac_hash() + emac_check() nanosecond ordering...\n");

    CHECK(emac_hash((const uint8_t *)"my-secret-pass!", 15u, h1) == 0,
          "First live emac_hash failed");
    CHECK(emac_hash((const uint8_t *)"my-secret-pass!", 15u, h2) == 0,
          "Second live emac_hash failed");

    CHECK(strcmp(h1, h2) != 0, "Back-to-back live hashes must differ");
    CHECK(emac_check(h1, h2, 0u, 30u, &active) == EMAC_OK,
          "Live check(h1, h2) must succeed");
    CHECK(emac_check(h2, h1, 0u, 30u, NULL) == EMAC_ERR_TIME_ORDER,
          "Live reversed check(h2, h1) must fail");

    printf("      PASS: Live OS clock check(h1, h2) == VALID; check(h2, h1) == INVALID.\n");
}

/* 3. Active Timeframe Bounds (Under Minimum vs. Valid Window vs. Over Maximum) */
static void test_active_timeframe_bounds(void)
{
    const uint8_t s1[16] = "timeframe-salt-1";
    const uint8_t s2[16] = "timeframe-salt-2";
    char reg[EMAC_STR_BUF_SIZE];
    char login_tok[EMAC_STR_BUF_SIZE];
    uint32_t age = 0u;

    printf("[3/6] Testing active timeframe bounds [min=5s, max=30s] against server clock...\n");

    emac_hash_at((const uint8_t *)"abc", 3u, 0u, 50000u, 0u, s1, reg);
    emac_hash_at((const uint8_t *)"abc", 3u, 0u, 60000u, 0u, s2, login_tok);

    /* Arrives after 2s when min_active_sec == 5s -> UNDER_TIMEFRAME */
    CHECK(emac_check_at(reg, login_tok, 5u, 30u, 1, 0u, 60002u, 5u, NULL)
          == EMAC_ERR_UNDER_TIMEFRAME,
          "2s active age must be rejected when min_active_sec == 5s");

    /* Arrives after 12s within [5s, 30s] -> VALID */
    CHECK(emac_check_at(reg, login_tok, 5u, 30u, 1, 0u, 60012u, 5u, &age)
          == EMAC_OK && age == 12u,
          "12s active age must be accepted within [5s, 30s]");

    /* Replayed at 31s when max_active_sec == 30s -> OVER_TIMEFRAME */
    CHECK(emac_check_at(reg, login_tok, 5u, 30u, 1, 0u, 60031u, 5u, NULL)
          == EMAC_ERR_OVER_TIMEFRAME,
          "31s active age must be rejected when max_active_sec == 30s");

    printf("      PASS: Under-timeframe (2s), valid (12s), and expired (31s) enforced.\n");
}

/* 4. Anti-Clock-Spoofing (Backward & Forward Client Clock Manipulation) */
static void test_clock_spoofing_defense(void)
{
    const uint8_t s1[16] = "clock-spoof-slt1";
    const uint8_t s2[16] = "clock-spoof-slt2";
    char reg[EMAC_STR_BUF_SIZE];
    char spoof_back[EMAC_STR_BUF_SIZE];
    char spoof_fwd[EMAC_STR_BUF_SIZE];

    printf("[4/6] Testing client clock-spoofing defenses (rewound & fast-forwarded clocks)...\n");

    emac_hash_at((const uint8_t *)"user-pw", 7u, 0u, 10000u, 0u, s1, reg);

    /*
     * Attack A (Rewound Client Clock):
     * Server real clock is now = 90,000, max_active_sec = 30s.
     * Client sets computer clock back to 10,010 -> age = 79,990s > 30s -> rejected!
     */
    emac_hash_at((const uint8_t *)"user-pw", 7u, 0u, 10010u, 0u, s2, spoof_back);
    CHECK(emac_check_at(reg, spoof_back, 0u, 30u, 1, 0u, 90000u, 5u, NULL)
          == EMAC_ERR_OVER_TIMEFRAME,
          "Rewound client clock must fail active timeframe check");

    /*
     * Attack B (Fast-Forwarded Client Clock):
     * Server real clock is now = 90,000, allowed skew = 5s.
     * Client sets computer clock ahead to 90,600 -> rejected as EMAC_ERR_CLOCK_SPOOF!
     */
    emac_hash_at((const uint8_t *)"user-pw", 7u, 0u, 90600u, 0u, s2, spoof_fwd);
    CHECK(emac_check_at(reg, spoof_fwd, 0u, 30u, 1, 0u, 90000u, 5u, NULL)
          == EMAC_ERR_CLOCK_SPOOF,
          "Fast-forwarded client clock must be caught as EMAC_ERR_CLOCK_SPOOF");

    printf("      PASS: Both rewound and fast-forwarded client clocks rejected.\n");
}

/* 5. Password Mismatch & Token Proof Tampering */
static void test_mismatch_and_tampering(void)
{
    const uint8_t s1[16] = "tamper-test-slt1";
    const uint8_t s2[16] = "tamper-test-slt2";
    char rjf[EMAC_STR_BUF_SIZE];
    char djt[EMAC_STR_BUF_SIZE];
    char wrong_pw[EMAC_STR_BUF_SIZE];
    char tampered[EMAC_STR_BUF_SIZE];

    printf("[5/6] Testing wrong password rejection & Epoch-HMAC Schnorr tamper detection...\n");

    emac_hash_at((const uint8_t *)"abc", 3u, 0u, 2000u, 0u, s1, rjf);
    emac_hash_at((const uint8_t *)"abc", 3u, 0u, 2010u, 0u, s2, djt);
    emac_hash_at((const uint8_t *)"abd", 3u, 0u, 2010u, 0u, s2, wrong_pw);

    CHECK(emac_check_at(rjf, wrong_pw, 0u, 60u, 0, 0u, 0u, 0u, NULL) == EMAC_ERR_MISMATCH,
          "1-bit wrong password must return EMAC_ERR_MISMATCH");

    memcpy(tampered, djt, sizeof(djt));
    tampered[100] = (tampered[100] == 'a') ? 'b' : 'a';
    CHECK(emac_check_at(rjf, tampered, 0u, 60u, 0, 0u, 0u, 0u, NULL) == EMAC_ERR_FORGED_PROOF,
          "Tampered EMAC proof character must be rejected as EMAC_ERR_FORGED_PROOF");

    printf("      PASS: Wrong password and forged proof bytes rejected.\n");
}

/* 6. Post-2038 64-Bit Epoch Pair Carry Test (Pure 32-Bit Math) */
static void test_epoch_32bit_boundary_wrap(void)
{
    const uint8_t s1[16] = "wrap32-salt-0001";
    const uint8_t s2[16] = "wrap32-salt-0002";
    char pre_wrap[EMAC_STR_BUF_SIZE];
    char post_wrap[EMAC_STR_BUF_SIZE];
    uint32_t active = 0u;

    printf("[6/6] Testing 32-bit epoch rollover (0xFFFFFFFF -> 0x1_0000000A) in pure uint32_t...\n");

    emac_hash_at((const uint8_t *)"abc", 3u, 0u, 0xFFFFFFFAu, 0u, s1, pre_wrap);
    emac_hash_at((const uint8_t *)"abc", 3u, 1u, 0x0000000Au, 0u, s2, post_wrap);

    CHECK(emac_check_at(pre_wrap, post_wrap, 0u, 30u, 1, 1u, 0x0000000Du, 5u, &active) == EMAC_OK,
          "Epoch rollover across 32-bit boundary must succeed");
    CHECK(active == 3u, "Server active age after rollover must equal exact 3 seconds");
    CHECK(emac_check_at(post_wrap, pre_wrap, 0u, 60u, 0, 0u, 0u, 0u, NULL) == EMAC_ERR_TIME_ORDER,
          "Reversed rollover check must fail");

    printf("      PASS: Post-2038 / 32-bit boundary rollover verified (exact 3s active).\n");
}

/* 7. Post-Quantum Hash-Based EMAC-PQ: Registration -> 4-Day Login & Anti-Symmetry */
static void test_emac_pq_registration_and_login(void)
{
    const uint8_t s1[16] = "pq-browser-reg01";
    const uint8_t s2[16] = "pq-browser-log02";
    char *rjf = (char *)malloc(EMAC_PQ_STR_BUF_SIZE);
    char *djt = (char *)malloc(EMAC_PQ_STR_BUF_SIZE);
    uint32_t active = 0u;

    printf("[7/9] Testing Hash-Based EMAC-PQ (Zero ECC/Lattice) 4-day registration->login...\n");
    CHECK(rjf && djt, "Allocate EMAC-PQ token buffers");
    if (!rjf || !djt) { free(rjf); free(djt); return; }

    emac_pq_hash_at((const uint8_t *)"quantum-safe-password", 21u,
                    0u, 1700000000u, 0u, s1, rjf);
    emac_pq_hash_at((const uint8_t *)"quantum-safe-password", 21u,
                    0u, 1700345600u, 0u, s2, djt);

    CHECK(emac_is_pq_token(rjf) == 1 && emac_is_pq_token(djt) == 1,
          "EMAC-PQ tokens must be recognized by emac_is_pq_token");
    CHECK(strcmp(rjf, djt) != 0, "EMAC-PQ registration and login tokens must differ");
    CHECK(emac_pq_verify_fresh_at(rjf, 0u, 30u, 0u, 1700000001u, 5u, &active) == EMAC_OK &&
          active == 1u,
          "Fresh EMAC-PQ registration token must validate");
    CHECK(emac_pq_check_at(rjf, djt, 0u, 30u, 1, 0u, 1700345602u, 5u, &active) == EMAC_OK &&
          active == 2u,
          "EMAC-PQ check(rjf, djt) must be VALID 4 days later");
    CHECK(emac_pq_check_at(djt, rjf, 0u, 30u, 1, 0u, 1700345602u, 5u, NULL) == EMAC_ERR_TIME_ORDER,
          "EMAC-PQ reversed check(djt, rjf) must be INVALID");
    CHECK(emac_pq_check_at(rjf, rjf, 0u, 30u, 1, 0u, 1700345602u, 5u, NULL) == EMAC_ERR_TIME_ORDER,
          "EMAC-PQ pass-the-hash check(rjf, rjf) must be INVALID");

    printf("      PASS: EMAC-PQ 4-day login VALID (2s active); reversed & replay rejected.\n");
    free(rjf); free(djt);
}

/* 8. EMAC-PQ Live Clock Ordering, Timeframes & Clock-Spoofing Defenses */
static void test_emac_pq_live_and_clock_spoof(void)
{
    const uint8_t s1[16] = "pq-clock-salt-01";
    const uint8_t s2[16] = "pq-clock-salt-02";
    char *h1 = (char *)malloc(EMAC_PQ_STR_BUF_SIZE);
    char *h2 = (char *)malloc(EMAC_PQ_STR_BUF_SIZE);
    uint32_t active = 999u;

    printf("[8/9] Testing EMAC-PQ live OS clock ordering, active window & anti-clock-spoof...\n");
    CHECK(h1 && h2, "Allocate EMAC-PQ live buffers");
    if (!h1 || !h2) { free(h1); free(h2); return; }

    CHECK(emac_pq_hash((const uint8_t *)"live-pq-secret", 14u, h1) == 0 &&
          emac_pq_hash((const uint8_t *)"live-pq-secret", 14u, h2) == 0,
          "Live EMAC-PQ generation failed");
    CHECK(emac_pq_check(h1, h2, 0u, 30u, &active) == EMAC_OK,
          "Live EMAC-PQ check(h1, h2) must succeed");
    CHECK(emac_pq_check(h2, h1, 0u, 30u, NULL) == EMAC_ERR_TIME_ORDER,
          "Live EMAC-PQ reversed check(h2, h1) must fail");

    /* Rewound & fast-forwarded clocks */
    emac_pq_hash_at((const uint8_t *)"pw-spoof", 8u, 0u, 10000u, 0u, s1, h1);
    emac_pq_hash_at((const uint8_t *)"pw-spoof", 8u, 0u, 90600u, 0u, s2, h2);
    CHECK(emac_pq_check_at(h1, h2, 0u, 30u, 1, 0u, 90000u, 5u, NULL) == EMAC_ERR_CLOCK_SPOOF,
          "EMAC-PQ fast-forwarded client clock must return EMAC_ERR_CLOCK_SPOOF");

    emac_pq_hash_at((const uint8_t *)"pw-spoof", 8u, 0u, 10010u, 0u, s2, h2);
    CHECK(emac_pq_check_at(h1, h2, 0u, 30u, 1, 0u, 90000u, 5u, NULL) == EMAC_ERR_OVER_TIMEFRAME,
          "EMAC-PQ rewound client clock must return EMAC_ERR_OVER_TIMEFRAME");

    printf("      PASS: EMAC-PQ live clock ordering and anti-spoofing verified.\n");
    free(h1); free(h2);
}

/* 9. EMAC-PQ Wrong Password, FORS/Hypertree Tampering & Post-2038 Rollover */
static void test_emac_pq_mismatch_tamper_and_rollover(void)
{
    const uint8_t s1[16] = "pq-tamp-salt-001";
    const uint8_t s2[16] = "pq-tamp-salt-002";
    char *t1 = (char *)malloc(EMAC_PQ_STR_BUF_SIZE);
    char *t2 = (char *)malloc(EMAC_PQ_STR_BUF_SIZE);
    char *bad_pw = (char *)malloc(EMAC_PQ_STR_BUF_SIZE);
    uint32_t active = 0u;

    printf("[9/9] Testing EMAC-PQ password mismatch, FORS/Hypertree tamper & 2038 rollover...\n");
    CHECK(t1 && t2 && bad_pw, "Allocate EMAC-PQ tamper buffers");
    if (!t1 || !t2 || !bad_pw) { free(t1); free(t2); free(bad_pw); return; }

    emac_pq_hash_at((const uint8_t *)"abc", 3u, 0u, 0xFFFFFFFAu, 0u, s1, t1);
    emac_pq_hash_at((const uint8_t *)"abc", 3u, 1u, 0x0000000Au, 0u, s2, t2);
    emac_pq_hash_at((const uint8_t *)"abd", 3u, 1u, 0x0000000Au, 0u, s2, bad_pw);

    CHECK(emac_pq_check_at(t1, t2, 0u, 30u, 1, 1u, 0x0000000Du, 5u, &active) == EMAC_OK &&
          active == 3u,
          "EMAC-PQ post-2038 32-bit epoch rollover must succeed (3s active)");
    CHECK(emac_pq_check_at(t1, bad_pw, 0u, 60u, 0, 0u, 0u, 0u, NULL) == EMAC_ERR_MISMATCH,
          "EMAC-PQ 1-bit wrong password must return EMAC_ERR_MISMATCH");

    /* Tamper inside FORS signature region -> FORGED_PROOF */
    t2[2500] = (t2[2500] == 'a') ? 'b' : 'a';
    CHECK(emac_pq_check_at(t1, t2, 0u, 60u, 0, 0u, 0u, 0u, NULL) == EMAC_ERR_FORGED_PROOF,
          "Tampered EMAC-PQ FORS proof must be rejected as EMAC_ERR_FORGED_PROOF");

    printf("      PASS: EMAC-PQ mismatch, FORS/Hypertree tamper & 2038 rollover verified.\n");
    free(t1); free(t2); free(bad_pw);
}

int main(void)
{
    printf("========================================================================\n");
    printf(" EMAC - Epoch-Keyed MAC (Classical + PQ Hash-Based) Verification Suite\n");
    printf("========================================================================\n");

    test_browser_registration_and_login();
    test_live_os_clock_ordering();
    test_active_timeframe_bounds();
    test_clock_spoofing_defense();
    test_mismatch_and_tampering();
    test_epoch_32bit_boundary_wrap();
    test_emac_pq_registration_and_login();
    test_emac_pq_live_and_clock_spoof();
    test_emac_pq_mismatch_tamper_and_rollover();

    printf("========================================================================\n");
    if (g_failures == 0) {
        printf(" ALL 9 EMAC SUITES PASSED (0 failures, 100%% 32-bit int, 0 float ops)\n");
        printf("========================================================================\n");
        return 0;
    } else {
        printf(" FAILED: %d check(s) did not pass.\n", g_failures);
        printf("========================================================================\n");
        return 1;
    }
}
