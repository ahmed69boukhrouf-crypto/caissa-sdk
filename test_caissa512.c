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

#if defined(__AVX512F__)
    {
        uint8_t avx512_buf[1024], sca16_buf[1024];
        memset(avx512_buf, 0x5A, sizeof(avx512_buf));
        memset(sca16_buf,  0x5A, sizeof(sca16_buf));
        caissa512_xor16x_avx512(avx512_buf, key8, nonce4, 0xFFFFFFF5ULL, CAISSA512_ROUNDS);
        for (int l = 0; l < 16; l++) {
            uint8_t ks[64];
            caissa512_block_scalar(key8, nonce4, 0xFFFFFFF5ULL + (uint64_t)l, ks, CAISSA512_ROUNDS);
            for (int j = 0; j < 64; j++) sca16_buf[l * 64 + j] ^= ks[j];
        }
        if (memcmp(avx512_buf, sca16_buf, 1024) != 0) {
            fprintf(stderr, "[FAIL] CAISSA-512 AVX-512 16-lane != Scalar!\n");
            return 1;
        }
        printf("[PASS] CAISSA-512 AVX-512 16-lane == Scalar bit-for-bit (incl. counter wraparound)!\n");
    }
#endif

    /* Streaming CTR (AVX-512 / AVX2 / scalar tail) == pure scalar keystream KAT */
    {
        size_t clen = 5000u;
        uint8_t *cbuf = (uint8_t *)malloc(clen), *cref = (uint8_t *)malloc(clen);
        if (!cbuf || !cref) return 1;
        for (size_t i = 0; i < clen; i++) cbuf[i] = cref[i] = (uint8_t)(i * 7u + 3u);
        caissa512_xor_ctr_r(cbuf, clen, key8, nonce4, CAISSA512_ROUNDS);
        for (size_t blk = 0; blk * 64u < clen; blk++) {
            uint8_t ks[64];
            caissa512_block_scalar(key8, nonce4, (uint64_t)blk, ks, CAISSA512_ROUNDS);
            for (size_t j = 0; j < 64u && blk * 64u + j < clen; j++) cref[blk * 64u + j] ^= ks[j];
        }
        if (memcmp(cbuf, cref, clen) != 0) {
            fprintf(stderr, "[FAIL] CAISSA-512 streaming CTR != Scalar keystream!\n");
            free(cbuf); free(cref); return 1;
        }
        free(cbuf); free(cref);
        printf("[PASS] CAISSA-512 streaming CTR (SIMD path + tail) == Scalar keystream bit-for-bit!\n");
    }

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
        printf("[BENCH] CAISSA-512 CTR 1T AVX2 (%2dr): %.1f MB/s (sink=%llu)\n",
               r, (double)sz / (1024.0 * 1024.0 * sec), (unsigned long long)g_sink);
    }

    /* 4. 8-Lane Tree-Hash AVX2 == Scalar equivalence across edge lengths */
    size_t lens[6] = {0, 17, 255, 256, 513, 4096};
    for (int t = 0; t < 6; t++) {
        uint8_t h_avx[32], h_sca[32];
        caissa512_tree_core(NULL, NULL, NULL, 0, buf, lens[t], h_avx, CAISSA512_ROUNDS, 0);
        caissa512_tree_core(NULL, NULL, NULL, 0, buf, lens[t], h_sca, CAISSA512_ROUNDS, 1);
        if (memcmp(h_avx, h_sca, 32) != 0) {
            fprintf(stderr, "[FAIL] CAISSA-512 Tree-Hash AVX2 != Scalar at len=%zu\n", lens[t]);
            free(buf); return 1;
        }
    }
    printf("[PASS] CAISSA-512 8-Lane Tree-Hash AVX2 == Scalar bit-for-bit!\n");

    /* 5. AEAD round-trip + tamper rejection */
    uint8_t k32[32], n16[16], tag[32], msg[1024], orig[1024];
    for (int i = 0; i < 32; i++) k32[i] = (uint8_t)(i + 1);
    for (int i = 0; i < 16; i++) n16[i] = (uint8_t)(0xB0 + i);
    for (int i = 0; i < 1024; i++) msg[i] = orig[i] = (uint8_t)((i * 29) ^ 0xA5);
    caissa512_aead_encrypt_r(k32, n16, (const uint8_t *)"C512-AAD", 8, msg, 1024, tag, CAISSA512_ROUNDS);
    tag[0] ^= 1;
    if (caissa512_aead_decrypt_r(k32, n16, (const uint8_t *)"C512-AAD", 8, msg, 1024, tag, CAISSA512_ROUNDS) != 0) {
        fprintf(stderr, "[FAIL] CAISSA-512 AEAD accepted tampered tag!\n"); free(buf); return 1;
    }
    tag[0] ^= 1;
    if (!caissa512_aead_decrypt_r(k32, n16, (const uint8_t *)"C512-AAD", 8, msg, 1024, tag, CAISSA512_ROUNDS) ||
        memcmp(msg, orig, 1024) != 0) {
        fprintf(stderr, "[FAIL] CAISSA-512 AEAD round-trip failed!\n"); free(buf); return 1;
    }
    printf("[PASS] CAISSA-512 8-Lane AVX2 AEAD round-trip & 1-bit tamper rejection!\n");

    /* 6. Single-threaded 1T AVX2 Tree-Hash & AEAD throughput (32 MB, 12r & 8r) */
    for (int r = 12; r >= 8; r -= 4) {
        uint8_t digest[32];
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        caissa512_hash_r(buf, sz, digest, r);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        g_sink ^= digest[0];
        double sec = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) * 1e-9;
        printf("[BENCH] CAISSA-512 Hash 1T AVX2 (%2dr): %.1f MB/s (sink=%llu)\n",
               r, (double)sz / (1024.0 * 1024.0 * sec), (unsigned long long)g_sink);

        clock_gettime(CLOCK_MONOTONIC, &t0);
        caissa512_aead_encrypt_r(k32, n16, (const uint8_t *)"BENCH", 5, buf, sz, tag, r);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        g_sink ^= tag[0] ^ buf[sz - 1];
        sec = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) * 1e-9;
        printf("[BENCH] CAISSA-512 EtM-AEAD 1T AVX2 (%2dr): %.1f MB/s (sink=%llu)\n",
               r, (double)sz / (1024.0 * 1024.0 * sec), (unsigned long long)g_sink);

        clock_gettime(CLOCK_MONOTONIC, &t0);
        caissa512_duplex8x_encrypt_r(k32, n16, (const uint8_t *)"BENCH", 5, buf, sz, tag, r);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        g_sink ^= tag[0] ^ buf[sz - 1];
        sec = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) * 1e-9;
        printf("[BENCH] CAISSA-512 1-Pass Duplex AEAD 1T AVX2 (%2dr): %.1f MB/s (sink=%llu)\n",
               r, (double)sz / (1024.0 * 1024.0 * sec), (unsigned long long)g_sink);
    }

    /* 7. 1-Pass 8-Lane Duplex AEAD round-trip + tamper rejection + zeroize */
    uint8_t dmsg[1029], dorig[1029];
    for (int i = 0; i < 1029; i++) dmsg[i] = dorig[i] = (uint8_t)((i * 43) ^ 0x3C);
    caissa512_duplex8x_encrypt_r(k32, n16, (const uint8_t *)"DUP-AAD", 7, dmsg, 1029, tag, CAISSA512_ROUNDS);
    uint8_t bad_copy[1029];
    memcpy(bad_copy, dmsg, 1029);
    bad_copy[500] ^= 1;
    if (caissa512_duplex8x_decrypt_r(k32, n16, (const uint8_t *)"DUP-AAD", 7, bad_copy, 1029, tag, CAISSA512_ROUNDS) != 0) {
        fprintf(stderr, "[FAIL] CAISSA-512 Duplex AEAD accepted tampered ciphertext!\n"); free(buf); return 1;
    }
    for (int i = 0; i < 1029; i++) {
        if (bad_copy[i] != 0) { fprintf(stderr, "[FAIL] CAISSA-512 Duplex AEAD did not zeroize on failure!\n"); free(buf); return 1; }
    }
    if (!caissa512_duplex8x_decrypt_r(k32, n16, (const uint8_t *)"DUP-AAD", 7, dmsg, 1029, tag, CAISSA512_ROUNDS) ||
        memcmp(dmsg, dorig, 1029) != 0) {
        fprintf(stderr, "[FAIL] CAISSA-512 Duplex AEAD round-trip failed!\n"); free(buf); return 1;
    }
    printf("CAISSA512_DUPLEX_TAG=");
    for (int i = 0; i < 32; i++) printf("%02x", tag[i]);
    printf("\n");
    printf("[PASS] CAISSA-512 1-Pass 8-Lane Duplex AEAD round-trip, tamper rejection & zeroize!\n");
    free(buf);
#endif
    return 0;
}
