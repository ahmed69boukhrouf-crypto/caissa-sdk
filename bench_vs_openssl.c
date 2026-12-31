/* bench_vs_openssl.c — Fair head-to-head throughput benchmark on the SAME CPU */
#include "caissa4096.h"
#include "caissa4096_aead.h"
#include "caissa512.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <omp.h>
#include <openssl/evp.h>

static volatile uint64_t g_sink = 0;

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

static double bench_evp_cipher(const EVP_CIPHER *c, const uint8_t *k, const uint8_t *iv, uint8_t *buf, size_t sz) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0;
    EVP_EncryptInit_ex(ctx, c, NULL, k, iv);
    /* Warmup */
    EVP_EncryptUpdate(ctx, buf, &outl, buf, 1024 * 1024);
    double t0 = now_sec();
    EVP_EncryptUpdate(ctx, buf, &outl, buf, (int)sz);
    double t1 = now_sec();
    g_sink ^= (uint64_t)buf[0] ^ (uint64_t)buf[sz - 1];
    EVP_CIPHER_CTX_free(ctx);
    return ((double)sz / 1048576.0) / (t1 - t0);
}

static double bench_evp_hash(const EVP_MD *md, const uint8_t *buf, size_t sz) {
    unsigned char out[64];
    unsigned int olen = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    /* Warmup (1 MB) */
    EVP_DigestInit_ex(ctx, md, NULL);
    EVP_DigestUpdate(ctx, buf, 1024 * 1024);
    EVP_DigestFinal_ex(ctx, out, &olen);
    g_sink ^= (uint64_t)out[0];
    double t0 = now_sec();
    EVP_DigestInit_ex(ctx, md, NULL);
    EVP_DigestUpdate(ctx, buf, sz);
    EVP_DigestFinal_ex(ctx, out, &olen);
    double t1 = now_sec();
    g_sink ^= (uint64_t)out[0];
    EVP_MD_CTX_free(ctx);
    return ((double)sz / 1048576.0) / (t1 - t0);
}

int main(void) {
    size_t sz = 128ULL * 1024 * 1024; /* 128 MB */
    uint8_t *buf = (uint8_t *)malloc(sz);
    if (!buf) return 1;
    memset(buf, 0x42, sz);

    uint64_t k4[4] = {1, 2, 3, 4}, n2[2] = {5, 6};
    uint8_t k32[32] = {0}, iv16[16] = {0};

    int nthreads = omp_get_max_threads();
    printf("=== HEAD-TO-HEAD BENCHMARK (128 MB, SAME CPU, %d OpenMP threads) ===\n", nthreads);

    /* Warmup CAISSA */
    caissa4096_xor_parallel(buf, 4 * 1024 * 1024, k4, n2, 0, 8, 1);
    g_sink ^= (uint64_t)buf[0];

    double t0 = now_sec();
    caissa4096_xor_parallel(buf, sz, k4, n2, 0, 8, 0);
    double c8_1c = 128.0 / (now_sec() - t0);
    g_sink ^= (uint64_t)buf[0] ^ (uint64_t)buf[sz - 1];

    t0 = now_sec();
    caissa4096_xor_parallel(buf, sz, k4, n2, 0, 12, 0);
    double c12_1c = 128.0 / (now_sec() - t0);
    g_sink ^= (uint64_t)buf[0] ^ (uint64_t)buf[sz - 1];

    t0 = now_sec();
    caissa4096_xor_parallel(buf, sz, k4, n2, 0, 8, 1);
    double c8_mp = 128.0 / (now_sec() - t0);
    g_sink ^= (uint64_t)buf[0] ^ (uint64_t)buf[sz - 1];

    t0 = now_sec();
    caissa4096_xor_parallel(buf, sz, k4, n2, 0, 12, 1);
    double c12_mp = 128.0 / (now_sec() - t0);
    g_sink ^= (uint64_t)buf[0] ^ (uint64_t)buf[sz - 1];

    double sha3_1c = bench_evp_hash(EVP_sha3_256(), buf, sz);
    double sha2_1c = bench_evp_hash(EVP_sha256(), buf, sz);
    double blake2b_1c = bench_evp_hash(EVP_blake2b512(), buf, sz);
    double chacha_1c = bench_evp_cipher(EVP_chacha20(), k32, iv16, buf, sz);
    double chacha_p1305_1c = bench_evp_cipher(EVP_chacha20_poly1305(), k32, iv16, buf, sz);
    double aes_ni_1c = bench_evp_cipher(EVP_aes_256_ctr(), k32, iv16, buf, sz);

    uint8_t digest[32], tag[32];
    uint32_t k512[8] = {1,2,3,4,5,6,7,8}, n512[4] = {9,10,11,12};
    t0 = now_sec(); caissa512_xor_ctr_r(buf, sz, k512, n512, 8);  double c512_ctr8_1c  = 128.0 / (now_sec() - t0); g_sink ^= buf[0];
    t0 = now_sec(); caissa512_xor_ctr_r(buf, sz, k512, n512, 12); double c512_ctr12_1c = 128.0 / (now_sec() - t0); g_sink ^= buf[0];
    t0 = now_sec(); caissa4096_hash_tree(buf, sz, digest); double c4096_th_1c = 128.0 / (now_sec() - t0); g_sink ^= digest[0];
    t0 = now_sec(); caissa512_hash_r(buf, sz, digest, 12); double c512_h12_1c = 128.0 / (now_sec() - t0); g_sink ^= digest[0];
    t0 = now_sec(); caissa512_hash_r(buf, sz, digest, 8);  double c512_h8_1c  = 128.0 / (now_sec() - t0); g_sink ^= digest[0];
    t0 = now_sec(); caissa512_duplex8x_encrypt_r(k32, iv16, NULL, 0, buf, sz, tag, 12); double c512_d12_1c = 128.0 / (now_sec() - t0); g_sink ^= tag[0];
    t0 = now_sec(); caissa512_duplex8x_encrypt_r(k32, iv16, NULL, 0, buf, sz, tag, 8);  double c512_d8_1c  = 128.0 / (now_sec() - t0); g_sink ^= tag[0];

    printf("\n--- Single-Core (1-core, Same-CPU 128 MB) ---\n");
    printf("RESULT|CAISSA-512 CTR (8r, 1-core)|%.1f\n", c512_ctr8_1c);
    printf("RESULT|CAISSA-512 CTR (12r, 1-core)|%.1f\n", c512_ctr12_1c);
    printf("RESULT|CAISSA-512 Tree-Hash (8r, 1-core)|%.1f\n", c512_h8_1c);
    printf("RESULT|CAISSA-512 Tree-Hash (12r, 1-core)|%.1f\n", c512_h12_1c);
    printf("RESULT|CAISSA-512 1-Pass Duplex AEAD (8r, 1-core)|%.1f\n", c512_d8_1c);
    printf("RESULT|CAISSA-512 1-Pass Duplex AEAD (12r, 1-core)|%.1f\n", c512_d12_1c);
    printf("RESULT|CAISSA-4096 Tree-Hash (12r, 1-core)|%.1f\n", c4096_th_1c);
    printf("RESULT|CAISSA-4096 CTR (8r, 1-core)|%.1f\n", c8_1c);
    printf("RESULT|CAISSA-4096 CTR (12r, 1-core)|%.1f\n", c12_1c);
    printf("RESULT|OpenSSL BLAKE2b-512 (1-core)|%.1f\n", blake2b_1c);
    printf("RESULT|OpenSSL SHA3-256 (1-core)|%.1f\n", sha3_1c);
    printf("RESULT|OpenSSL SHA-256 (1-core)|%.1f\n", sha2_1c);
    printf("RESULT|OpenSSL ChaCha20-Poly1305 (1-core)|%.1f\n", chacha_p1305_1c);
    printf("RESULT|OpenSSL ChaCha20 (1-core)|%.1f\n", chacha_1c);
    printf("RESULT|OpenSSL AES-256-CTR (1-core, HW)|%.1f\n", aes_ni_1c);
    printf("\n--- Multi-Core (%d threads OpenMP) ---\n", nthreads);
    printf("RESULT|CAISSA-4096 (8r, Multi-core %d threads OpenMP)|%.1f\n", nthreads, c8_mp);
    printf("RESULT|CAISSA-4096 (12r, Multi-core %d threads OpenMP)|%.1f\n", nthreads, c12_mp);
    if (g_sink == 0xFFFFFFFFFFFFFFFFULL) printf(" ");

    free(buf);
    return 0;
}
