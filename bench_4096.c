#include "caissa4096.h"
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <omp.h>

static volatile uint64_t g_sink = 0;

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static void run_bench_and_audit(void) {
    caissa4096_init();
    printf("=== CAISSA-4096 PURE (64-bit, C99 AVX2 + OpenMP) — Verification & Speed ===\n");
    printf("CPU OpenMP max threads: %d\n\n", omp_get_max_threads());

    uint64_t key4[4] = { 0x0123456789ABCDEFULL, 0xFEDCBA9876543210ULL, 0x1122334455667788ULL, 0x99AABBCCDDEEFF00ULL };
    uint64_t nonce2[2] = { 0xCA155A0000000001ULL, 0xCA155A0000000002ULL };

    /* 1. AVX2 == Scalar bit-for-bit check */
#if defined(__AVX2__)
    uint8_t avx_out[2048], sca_out[2048];
    caissa4096_block4x_avx2(key4, nonce2, 77ULL, avx_out, 8);
    for (int lane = 0; lane < 4; lane++)
        caissa4096_block_scalar(key4, nonce2, 77ULL + (uint64_t)lane, sca_out + lane * 512, 8);
    if (memcmp(avx_out, sca_out, 2048) != 0) {
        fprintf(stderr, "[FAIL] AVX2 4-lane != Scalar!\n");
        exit(1);
    }
    printf("[PASS] AVX2 4-Lane + In-Register 4x4 Transpose == Scalar bit-for-bit (2048 B)\n");
#endif

    /* 2. Strict S[0,0] Single-Bit Differential (HW=1, N=3000 trials/round) */
    printf("\n1) STRICT Single-Bit S[0,0] Differential (4096-bit state, HW=1, N=3,000):\n");
    printf("   Rounds | Active Words (of 64) | Mean Bit Flip | Max Single-Bit Bias\n");
    int test_r[4] = { 1, 2, 4, 8 };
    uint64_t rng = 0x9E3779B97F4A7C15ULL;
    for (int ri = 0; ri < 4; ri++) {
        int r = test_r[ri];
        int flips[4096]; memset(flips, 0, sizeof(flips));
        int touched[64]; memset(touched, 0, sizeof(touched));
        double total = 0;
        for (int t = 0; t < 3000; t++) {
            uint64_t s0[64], s1[64];
            for (int i = 0; i < 64; i++) {
                rng ^= rng >> 12; rng ^= rng << 25; rng ^= rng >> 27;
                s0[i] = rng * 2685821657736338717ULL;
            }
            memcpy(s1, s0, sizeof(s0));
            s1[0] ^= 1ULL;
            caissa4096_permute_scalar(s0, r);
            caissa4096_permute_scalar(s1, r);
            for (int w = 0; w < 64; w++) {
                uint64_t x = s0[w] ^ s1[w];
                if (x) {
                    touched[w] = 1;
                    total += __builtin_popcountll(x);
                    for (int b = 0; b < 64; b++)
                        if ((x >> b) & 1ULL) flips[w * 64 + b]++;
                }
            }
        }
        int tw = 0; for (int i = 0; i < 64; i++) tw += touched[i];
        double maxb = 0;
        for (int i = 0; i < 4096; i++) {
            double b = fabs((double)flips[i] / 3000.0 - 0.5);
            if (b > maxb) maxb = b;
        }
        printf("   %6d | %20d | %12.3f%% | %19.5f\n", r, tw, 100.0 * total / (3000.0 * 4096.0), maxb);
    }

    /* 3. Throughput Benchmarks (256 MB buffer) */
    printf("\n2) Throughput Benchmarks (256 MB buffer, 100%% Pure CAISSA-4096 C AVX2):\n");
    size_t sz = 256ULL * 1024 * 1024;
    uint8_t *buf = (uint8_t *)malloc(sz);
    memset(buf, 0, sz);

    /* Warmup */
    int nthreads = omp_get_max_threads();
    caissa4096_xor_parallel(buf, 4 * 1024 * 1024, key4, nonce2, 0, 8, 1);
    g_sink ^= (uint64_t)buf[0];

    double t0 = now_sec();
    caissa4096_xor_parallel(buf, sz, key4, nonce2, 0, 8, 0);
    double t1 = now_sec();
    g_sink ^= (uint64_t)buf[0] ^ (uint64_t)buf[sz - 1];
    printf("   - Single-Core AVX2 (8 rounds):                       %7.1f MB/s\n", 256.0 / (t1 - t0));

    t0 = now_sec();
    caissa4096_xor_parallel(buf, sz, key4, nonce2, 0, 12, 0);
    t1 = now_sec();
    g_sink ^= (uint64_t)buf[0] ^ (uint64_t)buf[sz - 1];
    printf("   - Single-Core AVX2 (12 rounds):                      %7.1f MB/s\n", 256.0 / (t1 - t0));

    t0 = now_sec();
    caissa4096_xor_parallel(buf, sz, key4, nonce2, 0, 8, 1);
    t1 = now_sec();
    g_sink ^= (uint64_t)buf[0] ^ (uint64_t)buf[sz - 1];
    printf("   - Multi-Core OpenMP (%d threads) + AVX2 (8 rounds):  %7.1f MB/s\n", nthreads, 256.0 / (t1 - t0));

    t0 = now_sec();
    caissa4096_xor_parallel(buf, sz, key4, nonce2, 0, 12, 1);
    t1 = now_sec();
    g_sink ^= (uint64_t)buf[0] ^ (uint64_t)buf[sz - 1];
    printf("   - Multi-Core OpenMP (%d threads) + AVX2 (12 rounds): %7.1f MB/s\n", nthreads, 256.0 / (t1 - t0));
    free(buf);

    /* 4. dudect Constant-Time Audit (100,000 pre-allocated interleaved boards) */
    printf("\n3) Constant-Time Timing Audit (dudect, 100,000 interleaved 4096-bit boards, 8 rounds):\n");
    const int N = 100000;
    uint64_t *boards = (uint64_t *)calloc((size_t)N * 64, sizeof(uint64_t));
    uint8_t *coins = (uint8_t *)malloc(N);
    uint64_t *cA = (uint64_t *)malloc(N * sizeof(uint64_t));
    uint64_t *cB = (uint64_t *)malloc(N * sizeof(uint64_t));
    int nA = 0, nB = 0;
    for (int i = 0; i < N; i++) {
        rng ^= rng >> 12; rng ^= rng << 25; rng ^= rng >> 27;
        coins[i] = (uint8_t)(rng & 1);
        if (coins[i]) {
            for (int j = 0; j < 64; j++) boards[(size_t)i * 64 + j] = (uint64_t)i * 2685821657736338717ULL + (uint64_t)j;
        }
    }
    for (int i = 0; i < N; i++) {
        uint64_t s0 = now_ns();
        caissa4096_permute_scalar(&boards[(size_t)i * 64], 8);
        uint64_t dt = now_ns() - s0;
        g_sink ^= boards[(size_t)i * 64];
        if (coins[i]) cB[nB++] = dt; else cA[nA++] = dt;
    }
    qsort(cA, nA, sizeof(uint64_t), cmp_u64);
    qsort(cB, nB, sizeof(uint64_t), cmp_u64);
    int kA = (int)(nA * 0.95), kB = (int)(nB * 0.95);
    double mA = 0, mB = 0, vA = 0, vB = 0;
    for (int i = 0; i < kA; i++) mA += cA[i]; mA /= kA;
    for (int i = 0; i < kB; i++) mB += cB[i]; mB /= kB;
    for (int i = 0; i < kA; i++) { double d = cA[i] - mA; vA += d * d; } vA /= (kA - 1);
    for (int i = 0; i < kB; i++) { double d = cB[i] - mB; vB += d * d; } vB /= (kB - 1);
    double tStat = (mA - mB) / sqrt(vA / kA + vB / kB + 1e-18);
    printf("   - Class A (all-zero): mean = %.1f ns | Class B (random): mean = %.1f ns\n", mA, mB);
    printf("   - Welch's t-statistic: t = %.3f (threshold |t| < 4.5)  [%s]\n", tStat, fabs(tStat) < 4.5 ? "PASS" : "FAIL");
    free(boards); free(coins); free(cA); free(cB);
    if (fabs(tStat) >= 4.5) exit(2);
}

static void run_stream(long max_mb, int rounds) {
    caissa4096_init();
    uint64_t key4[4] = { 0x0123456789ABCDEFULL, 0xFEDCBA9876543210ULL, 0x1122334455667788ULL, 0x99AABBCCDDEEFF00ULL };
    uint64_t nonce2[2] = { 0xCA155A0000000001ULL, 0xCA155A0000000002ULL };
    size_t chunk = 1024 * 1024;
    uint8_t *buf = (uint8_t *)malloc(chunk);
    uint64_t ctr = 0;
    for (long m = 0; max_mb < 0 || m < max_mb; m++) {
        memset(buf, 0, chunk);
        caissa4096_xor_parallel(buf, chunk, key4, nonce2, ctr, rounds, 1);
        ctr += chunk / 512;
        if (fwrite(buf, 1, chunk, stdout) != chunk) break;
    }
    free(buf);
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "stream") == 0) {
        long max_mb = (argc >= 3) ? atol(argv[2]) : -1;
        int rounds = (argc >= 4) ? atoi(argv[3]) : CAISSA4096_ROUNDS;
        run_stream(max_mb, rounds);
        return 0;
    }
    run_bench_and_audit();
    return 0;
}
