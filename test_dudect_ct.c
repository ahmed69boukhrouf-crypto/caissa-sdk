/* ============================================================================
 * test_dudect_ct.c — Statistical Constant-Time Timing Verification (Welch's t-test)
 * Methodology: Reparaz, Balasch, Verbauwhede (DATE 2017) "dudect"
 *
 * Pre-generates all Class 0 (fixed secret) and Class 1 (random secret) inputs
 * BEFORE timing so the timer measures ONLY the cryptographic routine itself.
 * Applies 5%-95% percentile cropping to filter OS scheduling jitter on CI VMs.
 *
 * Targets:
 *   1. CAISSA-4096 Strict SIV Encrypt (fixed all-0 key vs random keys)
 *   2. CAISSA-4096 Strict SIV Decrypt MAC compare (bad byte 0 vs bad byte 31)
 *   3. CAISSA-512 8-Lane Duplex AEAD Encrypt (fixed all-0 key vs random keys, 12r)
 *   4. Freestanding RFC 9106 Argon2id (fixed all-0 password vs random password)
 * ============================================================================ */
#define _POSIX_C_SOURCE 200809L
#include "caissa4096_aead.h"
#include "caissa512.h"
#include "caissa_argon2id.h"
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t prng_state = 0x9E3779B97F4A7C15ULL;

static uint64_t next_u64(void) {
    uint64_t x = prng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    prng_state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static void fill_rand(uint8_t *dst, size_t len) {
    for (size_t i = 0; i < len; i++) {
        dst[i] = (uint8_t)(next_u64() & 0xFFu);
    }
}

static inline uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

static double welch_t_cropped(uint64_t *c0, size_t n0, uint64_t *c1, size_t n1) {
    qsort(c0, n0, sizeof(uint64_t), cmp_u64);
    qsort(c1, n1, sizeof(uint64_t), cmp_u64);

    size_t lo0 = n0 / 20u, hi0 = n0 - lo0;
    size_t lo1 = n1 / 20u, hi1 = n1 - lo1;
    if (hi0 <= lo0 + 2u || hi1 <= lo1 + 2u) return 0.0;

    double m0 = 0.0, m1 = 0.0;
    size_t k0 = hi0 - lo0, k1 = hi1 - lo1;
    for (size_t i = lo0; i < hi0; i++) m0 += (double)c0[i];
    for (size_t i = lo1; i < hi1; i++) m1 += (double)c1[i];
    m0 /= (double)k0;
    m1 /= (double)k1;

    double v0 = 0.0, v1 = 0.0;
    for (size_t i = lo0; i < hi0; i++) {
        double d = (double)c0[i] - m0;
        v0 += d * d;
    }
    for (size_t i = lo1; i < hi1; i++) {
        double d = (double)c1[i] - m1;
        v1 += d * d;
    }
    v0 /= (double)(k0 - 1u);
    v1 /= (double)(k1 - 1u);

    double denom = sqrt(v0 / (double)k0 + v1 / (double)k1);
    if (denom <= 1e-12) return 0.0;
    return fabs((m0 - m1) / denom);
}

typedef void (*bench_fn_t)(int cls, size_t idx, volatile uint8_t *sink);

static int run_dudect_target(const char *name, bench_fn_t fn, size_t samples_per_class, double threshold) {
    uint64_t *t0 = (uint64_t *)calloc(samples_per_class, sizeof(uint64_t));
    uint64_t *t1 = (uint64_t *)calloc(samples_per_class, sizeof(uint64_t));
    if (!t0 || !t1) {
        free(t0);
        free(t1);
        fprintf(stderr, "[FAIL] allocation error in %s\n", name);
        return 1;
    }

    volatile uint8_t sink = 0;
    for (size_t w = 0; w < 64u; w++) {
        fn((int)(w & 1u), 0u, &sink);
    }

    size_t i0 = 0, i1 = 0;
    while (i0 < samples_per_class || i1 < samples_per_class) {
        int cls;
        if (i0 == samples_per_class) cls = 1;
        else if (i1 == samples_per_class) cls = 0;
        else cls = (int)(next_u64() & 1u);

        size_t idx = (cls == 0) ? i0 : i1;
        uint64_t start = now_ns();
        fn(cls, idx, &sink);
        uint64_t dt = now_ns() - start;

        if (cls == 0) t0[i0++] = dt;
        else t1[i1++] = dt;
    }

    double tval = welch_t_cropped(t0, samples_per_class, t1, samples_per_class);
    free(t0);
    free(t1);

    int pass = (tval < threshold);
    printf("[%s] %-46s | N=%zu/cls | cropped |t|=%.3f (limit < %.1f, sink=0x%02x)\n",
           pass ? "PASS" : "WARN", name, samples_per_class, tval, threshold, (unsigned)sink);
    return pass ? 0 : 1;
}

#define MAX_SAMPLES 4000u

static uint8_t g_keys_fixed[32];
static uint8_t g_keys_fixed_samples[MAX_SAMPLES][32];
static uint8_t g_keys_rand[MAX_SAMPLES][32];
static uint8_t g_buf_fixed[512];
static uint8_t g_buf_fixed_samples[MAX_SAMPLES][512];
static uint8_t g_buf_rand[MAX_SAMPLES][512];
static uint8_t g_nonce[16];
static uint8_t g_aad[16];

static void target_siv_encrypt_key(int cls, size_t idx, volatile uint8_t *sink) {
    uint8_t buf[256];
    uint8_t syn[16], tag[32];
    const uint8_t *key = (cls == 0) ? g_keys_fixed_samples[idx] : g_keys_rand[idx];
    memcpy(buf, g_buf_fixed_samples[idx], sizeof(buf));
    caissa4096_siv_strict_encrypt(key, g_nonce, g_aad, sizeof(g_aad), buf, sizeof(buf), syn, tag);
    *sink ^= tag[0] ^ syn[0];
}

static void target_siv_encrypt_plaintext(int cls, size_t idx, volatile uint8_t *sink) {
    uint8_t buf[256];
    uint8_t syn[16], tag[32];
    const uint8_t *src = (cls == 0) ? g_buf_fixed_samples[idx] : g_buf_rand[idx];
    memcpy(buf, src, sizeof(buf));
    const uint8_t *key = g_keys_fixed_samples[idx];
    caissa4096_siv_strict_encrypt(key, g_nonce, g_aad, sizeof(g_aad), buf, sizeof(buf), syn, tag);
    *sink ^= tag[0] ^ syn[0];
}

static uint8_t g_dec_ct[256];
static uint8_t g_dec_syn[16];
static uint8_t g_dec_tag_bad0[32];
static uint8_t g_dec_tag_bad31[32];

static void target_siv_decrypt_tag_ct(int cls, size_t idx, volatile uint8_t *sink) {
    (void)idx;
    uint8_t buf[256];
    memcpy(buf, g_dec_ct, sizeof(buf));
    const uint8_t *tag = (cls == 0) ? g_dec_tag_bad0 : g_dec_tag_bad31;
    int ok = caissa4096_siv_strict_decrypt(g_keys_fixed, g_nonce, g_dec_syn,
                                           g_aad, sizeof(g_aad), buf, sizeof(buf), tag);
    *sink ^= (uint8_t)(ok & 1);
}

static void target_caissa512_aead(int cls, size_t idx, volatile uint8_t *sink) {
    uint8_t buf[512];
    uint8_t tag[32];
    const uint8_t *key = (cls == 0) ? g_keys_fixed_samples[idx] : g_keys_rand[idx];
    const uint8_t *src = (cls == 0) ? g_buf_fixed_samples[idx] : g_buf_rand[idx];
    memcpy(buf, src, sizeof(buf));
    caissa512_duplex8x_encrypt_r(key, g_nonce, g_aad, sizeof(g_aad), buf, sizeof(buf), tag, CAISSA512_ROUNDS);
    *sink ^= tag[0];
}

static uint64_t g_argon_ws[64u * 128u]; /* 64 KiB workspace */

static void target_argon2id(int cls, size_t idx, volatile uint8_t *sink) {
    uint8_t out[32];
    const uint8_t *pw = (cls == 0) ? g_keys_fixed_samples[idx] : g_keys_rand[idx];
    (void)caissa_argon2id_raw(pw, 32u, g_nonce, sizeof(g_nonce), NULL, 0, NULL, 0,
                              1u, 64u, 1u, out, sizeof(out), g_argon_ws, sizeof(g_argon_ws));
    *sink ^= out[0];
}

int main(void) {
    caissa4096_init();
    memset(g_keys_fixed, 0, sizeof(g_keys_fixed));
    memset(g_buf_fixed, 0, sizeof(g_buf_fixed));
    fill_rand(g_nonce, sizeof(g_nonce));
    fill_rand(g_aad, sizeof(g_aad));
    for (size_t i = 0; i < MAX_SAMPLES; i++) {
        memcpy(g_keys_fixed_samples[i], g_keys_fixed, sizeof(g_keys_fixed));
        fill_rand(g_keys_rand[i], 32u);
        memcpy(g_buf_fixed_samples[i], g_buf_fixed, sizeof(g_buf_fixed));
        fill_rand(g_buf_rand[i], 512u);
    }

    /* Prepare valid ciphertext + two distinct invalid tags (differing at byte 0 vs byte 31) */
    uint8_t valid_tag[32];
    fill_rand(g_dec_ct, sizeof(g_dec_ct));
    caissa4096_siv_strict_encrypt(g_keys_fixed, g_nonce, g_aad, sizeof(g_aad),
                                  g_dec_ct, sizeof(g_dec_ct), g_dec_syn, valid_tag);
    memcpy(g_dec_tag_bad0, valid_tag, 32u);
    memcpy(g_dec_tag_bad31, valid_tag, 32u);
    g_dec_tag_bad0[0] ^= 0x01u;
    g_dec_tag_bad31[31] ^= 0x01u;

    printf("=== CAISSA Statistical Constant-Time Verification (dudect Welch's t-test) ===\n");
    printf("All inputs pre-generated outside timer. Threshold: cropped |t| < 10.0 on CI VMs.\n\n");

    int fails = 0;
    fails += run_dudect_target("CAISSA-4096 Strict SIV Encrypt (key only)",      target_siv_encrypt_key,        MAX_SAMPLES, 10.0);
    fails += run_dudect_target("CAISSA-4096 Strict SIV Encrypt (plaintext only)", target_siv_encrypt_plaintext, MAX_SAMPLES, 10.0);
    fails += run_dudect_target("CAISSA-4096 SIV Tag CT (bad byte 0 vs byte 31)",  target_siv_decrypt_tag_ct,    MAX_SAMPLES, 10.0);
    fails += run_dudect_target("CAISSA-512 8x Duplex AEAD (fixed vs rand)",       target_caissa512_aead,        MAX_SAMPLES, 10.0);
    fails += run_dudect_target("Freestanding RFC 9106 Argon2id (m=64KiB)",         target_argon2id,              800u,        10.0);

    if (fails > 0) {
        fprintf(stderr, "\n[FAIL] %d target(s) exceeded cropped Welch's |t| threshold\n", fails);
        return 1;
    }
    printf("\n[OK] All 5 targets passed statistical constant-time Welch's t-test.\n");
    return 0;
}
