/* ============================================================================
 * test_simd_equiv.c — SIMD Equivalence (AVX-512 / AVX2 / NEON == Scalar)
 *                   + Wycheproof-style CAISSA-4096 AEAD & SIV Audit
 * ============================================================================ */
#include "caissa4096.h"
#include "caissa4096_aead.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void xor_ref_scalar(uint8_t *buf, size_t len, const uint64_t k[4], const uint64_t n[2], uint64_t ctr, int rounds) {
    uint8_t blk[512];
    size_t off = 0;
    while (off < len) {
        caissa4096_block_scalar(k, n, ctr++, blk, rounds);
        size_t take = (len - off < 512) ? (len - off) : 512;
        for (size_t i = 0; i < take; i++) buf[off + i] ^= blk[i];
        off += take;
    }
}

int main(void) {
    const char *backend =
#if defined(__AVX512F__)
        "AVX-512 (8-lane, 4096B/call)";
#elif defined(__AVX2__)
        "AVX2 (4-lane, 2048B/call)";
#elif defined(__ARM_NEON) || defined(__aarch64__)
        "ARM64 NEON (2-lane, 1024B/call)";
#else
        "Scalar";
#endif
    printf("=== SIMD Equivalence & Wycheproof-Style SIV Audit [%s] ===\n", backend);

    uint64_t k[4] = { 0x0123456789ABCDEFULL, 0xFEDCBA9876543210ULL, 0xCAFEBABEDEADBEEFULL, 0x13579BDF2468ACE0ULL };
    uint64_t n[2] = { 0x0F0E0D0C0B0A0908ULL, 0xF0E0D0C0B0A09080ULL };
    const size_t sizes[] = { 0, 1, 511, 512, 1023, 1024, 2048, 4095, 4096, 5000, 9999 };
    const int rounds_set[] = { 8, 12 };

    /* 1. Bit-for-bit SIMD == Scalar equivalence (including counter wraparound near UINT64_MAX) */
    const uint64_t ctrs[] = { 0, 1, UINT64_MAX - 3 };
    for (int ci = 0; ci < 3; ci++) {
        for (int ri = 0; ri < 2; ri++) {
            for (size_t si = 0; si < sizeof(sizes) / sizeof(sizes[0]); si++) {
                size_t sz = sizes[si];
                uint8_t *a = (uint8_t *)calloc(sz + 1, 1);
                uint8_t *b = (uint8_t *)calloc(sz + 1, 1);
                if (!a || !b) {
                    free(a); free(b);
                    return 1;
                }
                for (size_t i = 0; i < sz; i++) a[i] = b[i] = (uint8_t)((i * 73 + ci) & 0xFF);
                caissa4096_xor_parallel(a, sz, k, n, ctrs[ci], rounds_set[ri], 0);
                xor_ref_scalar(b, sz, k, n, ctrs[ci], rounds_set[ri]);
                if (sz && memcmp(a, b, sz) != 0) {
                    fprintf(stderr, "[FAIL] SIMD != Scalar (ctr=%llu, r=%d, sz=%zu)\n",
                            (unsigned long long)ctrs[ci], rounds_set[ri], sz);
                    free(a); free(b);
                    return 1;
                }
                free(a); free(b);
            }
        }
    }
    printf("[PASS] Bit-for-bit %s == Scalar (66 edge cases incl. UINT64_MAX counter wrap)\n", backend);

    /* 2. Wycheproof-style SIV tests: all-0 key, all-FF key, empty PT/AAD, every tag bit flipped */
    uint8_t k0[32] = {0}, kff[32], nonce[16] = {0}, syn[16], tag[32];
    memset(kff, 0xFF, 32);
    uint8_t pt[128] = "CAISSA-4096 Wycheproof-style SIV integrity vector";
    uint8_t orig[128]; memcpy(orig, pt, 128);
    uint8_t aad[] = "wycheproof-aad";

    /* Empty plaintext & empty AAD */
    caissa4096_siv_encrypt(k0, nonce, NULL, 0, NULL, 0, syn, tag);
    if (!caissa4096_siv_decrypt(k0, syn, NULL, 0, NULL, 0, tag)) {
        fprintf(stderr, "[FAIL] Empty PT/AAD SIV failed!\n"); return 1;
    }

    /* All-FF key + all 256 single-bit flips in tag must reject */
    caissa4096_siv_encrypt(kff, nonce, aad, sizeof(aad) - 1, pt, 128, syn, tag);
    for (int bit = 0; bit < 256; bit++) {
        uint8_t bad_tag[32];
        memcpy(bad_tag, tag, 32);
        bad_tag[bit >> 3] ^= (uint8_t)(1u << (bit & 7));
        if (caissa4096_siv_decrypt(kff, syn, aad, sizeof(aad) - 1, pt, 128, bad_tag)) {
            fprintf(stderr, "[FAIL] Flipped tag bit %d was NOT rejected!\n", bit); return 1;
        }
    }
    /* 1-bit AAD tamper must reject */
    aad[0] ^= 1;
    if (caissa4096_siv_decrypt(kff, syn, aad, sizeof(aad) - 1, pt, 128, tag)) {
        fprintf(stderr, "[FAIL] 1-bit AAD tamper was NOT rejected!\n"); return 1;
    }
    aad[0] ^= 1;
    /* Valid decrypt must succeed and recover original plaintext */
    if (!caissa4096_siv_decrypt(kff, syn, aad, sizeof(aad) - 1, pt, 128, tag) || memcmp(pt, orig, 128) != 0) {
        fprintf(stderr, "[FAIL] Valid SIV decrypt failed!\n"); return 1;
    }
    printf("[PASS] Wycheproof-style SIV: 256/256 tag bit-flips rejected, AAD tamper rejected, all-0/FF keys PASS\n");
    return 0;
}
