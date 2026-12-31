/* ============================================================================
 * bench_siv_and_portable.c — Head-to-head SIV / AEAD / Hash benchmark
 * Works on x86-64 (HW & no-AES-NI), ARM64, and RISC-V (same CPU, 64 MB).
 * ============================================================================ */
#include "caissa4096.h"
#include "caissa4096_aead.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/evp.h>

static volatile uint64_t g_sink = 0;

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

static double bench_evp_aead(const char *name, const uint8_t *k, const uint8_t *iv,
                             const uint8_t *aad, size_t aad_len, uint8_t *buf, size_t sz, int iv_len) {
    EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, name, NULL);
    if (!c) return -1.0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0, flen = 0;
    uint8_t tag[16];
    double t0 = now_sec();
    EVP_EncryptInit_ex(ctx, c, NULL, NULL, NULL);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, iv_len, NULL);
    EVP_EncryptInit_ex(ctx, NULL, NULL, k, iv);
    if (aad_len) EVP_EncryptUpdate(ctx, NULL, &outl, aad, (int)aad_len);
    EVP_EncryptUpdate(ctx, buf, &outl, buf, (int)sz);
    EVP_EncryptFinal_ex(ctx, buf + outl, &flen);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag);
    double t1 = now_sec();
    g_sink ^= (uint64_t)tag[0] ^ (uint64_t)buf[0];
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(c);
    return ((double)sz / 1048576.0) / (t1 - t0);
}

static double bench_evp_hash(const EVP_MD *md, const uint8_t *buf, size_t sz) {
    unsigned char out[64];
    unsigned int olen = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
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
    const size_t sz = 64ULL * 1024 * 1024; /* 64 MB */
    uint8_t *buf = (uint8_t *)malloc(sz);
    if (!buf) return 1;
    memset(buf, 0x33, sz);

    const uint8_t key[32] = {1,2,3,4,5,6,7,8};
    const uint8_t nonce[16] = {9,10,11,12};
    const uint8_t aad[] = "caissa-siv-bench";
    uint8_t syn[16], tag32[32], digest[32];

    const char *arch =
#if defined(__aarch64__)
        "ARM64";
#elif defined(__x86_64__)
        "x86-64";
#else
        "generic";
#endif
    printf("=== SIV & PORTABLE BENCHMARK (%s, 64 MB, 1-core, same CPU) ===\n", arch);

    /* Warmup */
    caissa4096_hash(buf, 1024 * 1024, digest, 32);

    double t0 = now_sec();
    caissa4096_hash(buf, sz, digest, 32);
    double c_hash = 64.0 / (now_sec() - t0);
    g_sink ^= (uint64_t)digest[0];

    t0 = now_sec();
    caissa4096_aead_encrypt(key, nonce, aad, sizeof(aad) - 1, buf, sz, tag32);
    double c_aead = 64.0 / (now_sec() - t0);
    g_sink ^= (uint64_t)tag32[0] ^ (uint64_t)buf[0];

    t0 = now_sec();
    caissa4096_siv_encrypt(key, nonce, aad, sizeof(aad) - 1, buf, sz, syn, tag32);
    double c_siv = 64.0 / (now_sec() - t0);
    g_sink ^= (uint64_t)syn[0] ^ (uint64_t)tag32[0];

    t0 = now_sec();
    caissa4096_siv_encrypt_r(key, nonce, aad, sizeof(aad) - 1, buf, sz, syn, tag32, CAISSA4096_FAST_ROUNDS);
    double c_siv8 = 64.0 / (now_sec() - t0);
    g_sink ^= (uint64_t)syn[0] ^ (uint64_t)tag32[0];

    t0 = now_sec();
    caissa4096_siv8x_encrypt_r(key, nonce, aad, sizeof(aad) - 1, buf, sz, syn, tag32, CAISSA4096_FAST_ROUNDS);
    double c_siv8x = 64.0 / (now_sec() - t0);
    g_sink ^= (uint64_t)syn[0] ^ (uint64_t)tag32[0];

    double o_sha3 = bench_evp_hash(EVP_sha3_256(), buf, sz);
    double o_gcm = bench_evp_aead("AES-256-GCM", key, nonce, aad, sizeof(aad) - 1, buf, sz, 12);
    double o_gcm_siv = bench_evp_aead("AES-256-GCM-SIV", key, nonce, aad, sizeof(aad) - 1, buf, sz, 12);
    double o_chacha = bench_evp_aead("ChaCha20-Poly1305", key, nonce, aad, sizeof(aad) - 1, buf, sz, 12);

    printf("RESULT|CAISSA-4096 Hash (12r, 1-core)|%.1f MB/s\n", c_hash);
    printf("RESULT|CAISSA-4096 AEAD (12r, 1-core)|%.1f MB/s\n", c_aead);
    printf("RESULT|CAISSA-4096 SIV (12r, 1-core, NMR)|%.1f MB/s\n", c_siv);
    printf("RESULT|CAISSA-4096 SIV (8r fast, 1-core, NMR)|%.1f MB/s\n", c_siv8);
#if defined(__AVX512F__)
    printf("RESULT|CAISSA-4096 SIV 8x-AVX512 (8r, 1-core, NMR)|%.1f MB/s\n", c_siv8x);
#else
    printf("RESULT|CAISSA-4096 SIV 8x-fallback (8r, 1-core, NMR)|%.1f MB/s\n", c_siv8x);
#endif
    printf("RESULT|OpenSSL SHA3-256 (1-core)|%.1f MB/s\n", o_sha3);
    if (o_gcm > 0) printf("RESULT|OpenSSL AES-256-GCM (1-core)|%.1f MB/s\n", o_gcm);
    if (o_gcm_siv > 0) printf("RESULT|OpenSSL AES-256-GCM-SIV (1-core, NMR)|%.1f MB/s\n", o_gcm_siv);
    else printf("RESULT|OpenSSL AES-256-GCM-SIV|UNAVAILABLE in runner OpenSSL\n");
    if (o_chacha > 0) printf("RESULT|OpenSSL ChaCha20-Poly1305 (1-core)|%.1f MB/s\n", o_chacha);
    printf("SINK|0x%016llX\n", (unsigned long long)g_sink);

    free(buf);
    return 0;
}
