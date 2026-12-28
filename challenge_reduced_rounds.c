/* ============================================================================
 * challenge_reduced_rounds.c — Open Cryptanalysis Challenge Harness (2, 3, 4, 5 rounds)
 * Provides clean standalone entry points for reduced-round CAISSA-4096 & CAISSA-2048
 * differential, linear, rotational, and SAT/MILP distinguisher testing.
 *
 * Compile: gcc -O3 -std=gnu99 -mavx2 challenge_reduced_rounds.c -o challenge
 * ============================================================================ */
#define CAISSA2048_IMPLEMENTATION
#include "caissa2048.h"
#include "caissa4096.h"
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static void print_hex64(const uint64_t s[64], const char *label) {
    printf("%s:\n", label);
    for (int r = 0; r < 8; r++) {
        printf("  r%d: ", r);
        for (int c = 0; c < 4; c++) printf("%016llX ", (unsigned long long)s[r * 8 + c]);
        printf("\n");
    }
}

/* Compute Hamming distance of a single-bit flip in S[0,0] across r = 2, 3, 4, 5 rounds */
static void test_round(int rounds) {
    uint64_t s0[64] = {0}, s1[64] = {0};
    s1[0] = 1ULL; /* HW=1 single-bit difference in S[0,0] */
    caissa4096_permute_scalar(s0, rounds);
    caissa4096_permute_scalar(s1, rounds);

    int diff_bits = 0, active_words = 0;
    for (int i = 0; i < 64; i++) {
        uint64_t x = s0[i] ^ s1[i];
        if (x) {
            active_words++;
            diff_bits += __builtin_popcountll(x);
        }
    }
    printf("CAISSA-4096 [%d rounds] S[0,0] HW=1 -> active words: %d/64, diff bits: %d/4096 (%.2f%%)\n",
           rounds, active_words, diff_bits, 100.0 * diff_bits / 4096.0);
}

int main(void) {
    printf("=== CAISSA-2048 & CAISSA-4096 Reduced-Round Cryptanalysis Challenge ===\n");
    printf("Target: Distinguish 2, 3, 4, or 5 rounds (< 2^64 complexity) or find a 4-round hash collision.\n");
    printf("Contact: ahmed69boukhrouf@gmail.com | DOI: https://doi.org/10.5281/zenodo.25717215\n\n");

    int rounds_list[4] = { 2, 3, 4, 5 };
    for (int i = 0; i < 4; i++) test_round(rounds_list[i]);

    uint64_t sample[64] = {0};
    caissa4096_permute_scalar(sample, 4);
    print_hex64(sample, "\n4-round CAISSA-4096(0) first 4 columns");
    return 0;
}
