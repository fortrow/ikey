/*
 * emac_cli.c - CLI for Epoch-Based MAC (EMAC: HMAC with Epoch Time as Key)
 *
 * Browser -> Backend Workflow:
 *   1. Registration (Client):  RJF=$(./emac hash "password")
 *      Backend checks fresh:   ./emac verify-reg "$RJF" --max 30
 *   2. Login (Client later):   DJT=$(./emac hash "password")
 *      Backend validates:      ./emac check "$RJF" "$DJT" --max 30
 *
 * SPDX-License-Identifier: MIT
 */

#include "emac.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void print_usage(const char *prog)
{
    fprintf(stderr,
        "EMAC - Epoch-Based MAC (HMAC with Epoch Time as Key, 32-Bit Integer Engine)\n\n"
        "Usage:\n"
        "  %s hash       <value>\n"
        "  %s verify-reg <reg_hash> [--min <sec>] [--max <sec>] [--skew <sec>]\n"
        "  %s check      <earlier_hash> <later_hash> [options]\n\n"
        "Check Options:\n"
        "  --min <sec>    Minimum active duration in seconds (default: 0)\n"
        "  --max <sec>    Maximum active duration in seconds (default: 30)\n"
        "  --skew <sec>   Allowed forward clock drift vs server clock (default: 5)\n"
        "  --delta        Check relative span (t2 - t1) instead of live server clock\n",
        prog, prog, prog);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    if (strcmp(argv[1], "hash") == 0) {
        char token[EMAC_STR_BUF_SIZE];
        if (argc != 3) {
            print_usage(argv[0]);
            return 1;
        }
        if (emac_hash((const uint8_t *)argv[2], strlen(argv[2]), token) != 0) {
            fprintf(stderr, "Error: failed to generate EMAC token.\n");
            return 1;
        }
        printf("%s\n", token);
        return 0;
    } else if (strcmp(argv[1], "verify-reg") == 0) {
        const char *reg_tok;
        uint32_t min_sec  = 0u;
        uint32_t max_sec  = 30u;
        uint32_t skew_sec = EMAC_DEFAULT_SKEW;
        uint32_t active   = 0u;
        time_t now;
        uint32_t now_lo, now_hi;
        int i, status;

        if (argc < 3) {
            print_usage(argv[0]);
            return 1;
        }
        reg_tok = argv[2];
        for (i = 3; i < argc; ++i) {
            if (strcmp(argv[i], "--min") == 0 && i + 1 < argc)
                min_sec = (uint32_t)strtoul(argv[++i], NULL, 10);
            else if (strcmp(argv[i], "--max") == 0 && i + 1 < argc)
                max_sec = (uint32_t)strtoul(argv[++i], NULL, 10);
            else if (strcmp(argv[i], "--skew") == 0 && i + 1 < argc)
                skew_sec = (uint32_t)strtoul(argv[++i], NULL, 10);
            else {
                fprintf(stderr, "Unknown option: %s\n", argv[i]);
                return 1;
            }
        }
        now = time(NULL);
        now_lo = (uint32_t)now;
        now_hi = (sizeof(now) > 4u) ? (uint32_t)((now >> 16) >> 16) : 0u;
        status = emac_verify_fresh_at(reg_tok, min_sec, max_sec,
                                      now_hi, now_lo, skew_sec, &active);
        if (status == EMAC_OK) {
            printf("VALID REGISTRATION (active: %u sec)\n", active);
            return 0;
        }
        printf("%s\n", emac_strerror(status));
        return 1;
    } else if (strcmp(argv[1], "check") == 0) {
        const char *earlier;
        const char *later;
        uint32_t min_sec   = 0u;
        uint32_t max_sec   = 30u;
        uint32_t skew_sec  = EMAC_DEFAULT_SKEW;
        int delta_mode     = 0;
        uint32_t active_sec = 0u;
        int i, status;

        if (argc < 4) {
            print_usage(argv[0]);
            return 1;
        }
        earlier = argv[2];
        later   = argv[3];

        for (i = 4; i < argc; ++i) {
            if (strcmp(argv[i], "--min") == 0 && i + 1 < argc) {
                min_sec = (uint32_t)strtoul(argv[++i], NULL, 10);
            } else if (strcmp(argv[i], "--max") == 0 && i + 1 < argc) {
                max_sec = (uint32_t)strtoul(argv[++i], NULL, 10);
            } else if (strcmp(argv[i], "--skew") == 0 && i + 1 < argc) {
                skew_sec = (uint32_t)strtoul(argv[++i], NULL, 10);
            } else if (strcmp(argv[i], "--delta") == 0) {
                delta_mode = 1;
            } else {
                fprintf(stderr, "Unknown option: %s\n", argv[i]);
                print_usage(argv[0]);
                return 1;
            }
        }

        if (delta_mode) {
            status = emac_check_at(earlier, later, min_sec, max_sec,
                                   0, 0u, 0u, 0u, &active_sec);
        } else {
            time_t now = time(NULL);
            uint32_t now_lo = (uint32_t)now;
            uint32_t now_hi = (sizeof(now) > 4u) ? (uint32_t)((now >> 16) >> 16) : 0u;
            status = emac_check_at(earlier, later, min_sec, max_sec,
                                   1, now_hi, now_lo, skew_sec, &active_sec);
        }

        if (status == EMAC_OK) {
            printf("VALID (active: %u sec)\n", active_sec);
            return 0;
        } else {
            printf("%s\n", emac_strerror(status));
            return 1;
        }
    }

    print_usage(argv[0]);
    return 1;
}
