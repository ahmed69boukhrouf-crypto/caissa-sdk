/* ============================================================================
 * test_caissa512.c — Verifies CAISSA-512 diffusion, AVX2==Scalar & 1T speed
 * ============================================================================ */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "caissa512.h"

static volatile uint64_t g_sink = 0;

int main(void) {
    /* 1. Single-round full 16/16 word diffusion */
    for (int w = 0; w < 16; w++) {
        uint32_t s0[16] = {0}, s1[16] = {0};
        s1[w] = 1u;
        caissa512_permute_scalar(s0, 1);
        caissa512_permute_scalar(s1, 1);
        int active = 0;
        for (int i = 0; i < 16; i++) if ((s0[i] ^ s1[i]) != 0) active++;
        if (active != 16) {
            fprintf(stderr, "[FAIL] CAISSA-512 word %d only diffused to %d/16 words in R1!\n", w, active);
            return 1;
        }
    }
    printf("[PASS] CAISSA-512 achieves 16/16 full-state word diffusion in Round 1!\n");

#if defined(__AVX2__)
    /* 2. Exact AVX2 8-lane == Scalar equivalence (including 32-bit counter wraparound!) */
    uint32_t key8[8] = {1,2,3,4,5,6,7,8};
    uint32_t nonce4[4] = {0x11223344U, 0x55667788U, 0x99AABBCCU, 0xDDEEFF00U};
    uint8_t avx[512], sca[512];
    uint64_t ctrs[2] = { 0ULL, 0xFFFFFFFDULL };
    for (int t = 0; t < 2; t++) {
        caissa512_block8x_avx2(key8, nonce4, ctrs[t], avx, CAISSA512_ROUNDS);
        for (int l = 0; l < 8; l++)
            caissa512_block_scalar(key8, nonce4, ctrs[t] + (uint64_t)l, sca + l * 64, CAISSA512_ROUNDS);
        if (memcmp(avx, sca, 512) != 0) {
            fprintf(stderr, "[FAIL] CAISSA-512 AVX2 != Scalar at ctr=%llu\n", (unsigned long long)ctrs[t]);
            return 1;
        }
    }
    printf("[PASS] CAISSA-512 AVX2 8-lane == Scalar bit-for-bit (incl. counter wraparound)!\n");

    /* 3. Single-threaded 1T AVX2 throughput (32 MB, 12r & 8r) */
    size_t sz = 32u * 1024u * 1024u;
    uint8_t *buf = (uint8_t *)malloc(sz);
    if (!buf) return 1;
    for (int r = 12; r >= 8; r -= 4) {
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (size_t off = 0; off < sz; off += 512)
            caissa512_block8x_avx2(key8, nonce4, off / 64, buf + off, r);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        g_sink ^= buf[0] ^ buf[sz - 1];
        double sec = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) * 1e-9;
        printf("[BENCH] CAISSA-512 1T AVX2 (%2dr): %.1f MB/s (sink=%llu)\n",
               r, (double)sz / (1024.0 * 1024.0 * sec), (unsigned long long)g_sink);
    }
    free(buf);
#endif
    return 0;
}
