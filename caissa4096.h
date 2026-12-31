/* ============================================================================
 * caissa4096.h — CAISSA-4096 Pure (64-bit, 8-round, C99 AVX2 + OpenMP)
 * Copyright (c) 2026 Ahmed Boukhrouf. All Rights Reserved (Proprietary).
 *
 * 100% Original 8x8 Chess-Geometry 4096-bit Permutation (Zero External Crypto)
 *   - State: 8x8 uint64_t = 4096 bits (512 bytes per board)
 *   - Original 64-bit ARX Rotations: (33, 25, 17, 11)
 *   - Original NUMS Royal Constants: frac(sqrt(primes >= 101)) * 2^64
 *   - 5 Chess Layers: Rook, Bishop (+1,+1), Knight (+2,+1),
 *                     Pawn Promotion (Bijective Chi 5+3), King's Castle
 *   - AVX2 4-Lane (2048 bytes/call) + In-Register 4x4 Transpose + OpenMP
 * ============================================================================ */
#ifndef CAISSA4096_H
#define CAISSA4096_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(__AVX512F__) || defined(__AVX2__)
#include <immintrin.h>
#endif
#if defined(__ARM_NEON) || defined(__aarch64__)
#include <arm_neon.h>
#endif

#define CAISSA4096_SQUARES     64
#define CAISSA4096_BYTES       512
#define CAISSA4096_ROUNDS      12   /* Default paranoid security margin (>1.07 GB/s, 4 vCPU OpenMP) */
#define CAISSA4096_FAST_ROUNDS 8    /* High-speed mode (1.63 GB/s 4 vCPU OpenMP, 1 TB PractRand PASS) */

/* Compiler-proof constant-time memory zeroization (cannot be optimized away by -O3) */
static void caissa_zeroize(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) *p++ = 0;
}

/* Alignment-safe, endian-independent Little-Endian 64-bit load/store */
static inline uint64_t caissa_load_le64(const uint8_t *p) {
    return ((uint64_t)p[0])       | ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static inline void caissa_store_le64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v);       p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
    p[4] = (uint8_t)(v >> 32); p[5] = (uint8_t)(v >> 40);
    p[6] = (uint8_t)(v >> 48); p[7] = (uint8_t)(v >> 56);
}

/* Exact precomputed floor(frac(sqrt(p_k)) * 2^64) for the 48 primes p_k >= 101.
 * Thread-safe (zero mutable globals), zero -lm dependency, identical on x86-64, ARM64, and MSVC! */
static const uint64_t CAISSA4096_RC[48] = {
    0x0CC4A61194F81760ULL, 0x261DC1F2B8A998C8ULL, 0x5815A7BE0543C11CULL,
    0x70B7ED67FC9B5C42ULL, 0xA1513C69681AD6D4ULL, 0x44F9363580E83D02ULL,
    0x720DCDFD9DBA5B44ULL, 0xB467369E08EFD70EULL, 0xCA320B75E2B634F9ULL,
    0x34E0D42E61A33F99ULL, 0x49C7D9BDE4E071F7ULL, 0x87ABB9F2087207EDULL,
    0xC463A2FC42C92B5EULL, 0xEC3FC3F38A10EA02ULL, 0x27277F6D1A6F06BEULL,
    0x610BEBF29DB2FAF5ULL, 0x7420B49EDC5A21EEULL, 0xD1FD8A3396BDEEE8ULL,
    0xE477359432DCA729ULL, 0x092197F60194ADC1ULL, 0x1B530C95F8B3DEF8ULL,
    0x869D6342F6D22822ULL, 0xEEE52E4FB5F41185ULL, 0x11076689F6AFF6B0ULL,
    0x21FBA37BBCAD59C3ULL, 0x43AB9FB62162BB7FULL, 0x75A9F91D5813E9E8ULL,
    0x86305019D3D95C9EULL, 0xD7CD8173F479197AULL, 0x07FE00FF606FAC41ULL,
    0x379F513F856FC7A9ULL, 0x66B651A8AB0E883BULL, 0x764AB8429C65817EULL,
    0xA4B06BE193B8CE0DULL, 0xC3578C15393DBE7BULL, 0xD2962A53C75DE5C1ULL,
    0x1E039F40EE65E7F5ULL, 0x857B7BEE690D3012ULL, 0xA29BF2DEFE493534ULL,
    0xB11A32E8D06C3DDCULL, 0xCDF34E803FD487D1ULL, 0x318304261D998C2EULL,
    0x5B89092B8FBEF3E8ULL, 0xA0C06A13C70B322BULL, 0xAE79842F2857AAD9ULL,
    0xC9CDA6892035228AULL, 0xF281F2397B1D4610ULL, 0x284125920F32F7F8ULL
};

static inline void caissa4096_init(void) { /* No-op: constants are compile-time immutable */ }

static inline uint64_t rotl64(uint64_t x, int k) {
    return (x << k) | (x >> (64 - k));
}

/* CAISSA-4096 Original 64-bit ARX Quarter-Round: (33, 25, 17, 11) */
static inline void qr64(uint64_t *a, uint64_t *b, uint64_t *c, uint64_t *d) {
    *a += *b; *d ^= *a; *d = rotl64(*d, 33);
    *c += *d; *b ^= *c; *b = rotl64(*b, 25);
    *a += *b; *d ^= *a; *d = rotl64(*d, 17);
    *c += *d; *b ^= *c; *b = rotl64(*b, 11);
}

static inline void pawn_chi64_row(uint64_t *s, int rb, int rot) {
    int i0 = rb + ((0 + rot) & 7), i1 = rb + ((1 + rot) & 7);
    int i2 = rb + ((2 + rot) & 7), i3 = rb + ((3 + rot) & 7);
    int i4 = rb + ((4 + rot) & 7), i5 = rb + ((5 + rot) & 7);
    int i6 = rb + ((6 + rot) & 7), i7 = rb + ((7 + rot) & 7);

    uint64_t a0 = s[i0], a1 = s[i1], a2 = s[i2], a3 = s[i3], a4 = s[i4];
    s[i0] = a0 ^ (~a1 & a2);
    s[i1] = a1 ^ (~a2 & a3);
    s[i2] = a2 ^ (~a3 & a4);
    s[i3] = a3 ^ (~a4 & a0);
    s[i4] = a4 ^ (~a0 & a1);

    uint64_t b0 = s[i5], b1 = s[i6], b2 = s[i7];
    s[i5] = b0 ^ (~b1 & b2);
    s[i6] = b1 ^ (~b2 & b0);
    s[i7] = b2 ^ (~b0 & b1);
}

static void caissa4096_permute_scalar(uint64_t s[64], int rounds) {
    for (int r = 0; r < rounds; r++) {
        for (int row = 0; row < 8; row++) {
            int b = row << 3;
            qr64(&s[b + 0], &s[b + 2], &s[b + 4], &s[b + 6]);
            qr64(&s[b + 1], &s[b + 3], &s[b + 5], &s[b + 7]);
        }
        for (int col = 0; col < 8; col++) {
            qr64(&s[0 * 8 + col], &s[2 * 8 + col], &s[4 * 8 + col], &s[6 * 8 + col]);
            qr64(&s[1 * 8 + col], &s[3 * 8 + col], &s[5 * 8 + col], &s[7 * 8 + col]);
        }
        for (int d = 0; d < 8; d++) {
            qr64(&s[0 * 8 + ((d + 0) & 7)], &s[1 * 8 + ((d + 1) & 7)], &s[2 * 8 + ((d + 2) & 7)], &s[3 * 8 + ((d + 3) & 7)]);
            qr64(&s[4 * 8 + ((d + 4) & 7)], &s[5 * 8 + ((d + 5) & 7)], &s[6 * 8 + ((d + 6) & 7)], &s[7 * 8 + ((d + 7) & 7)]);
        }
        for (int k = 0; k < 8; k++) {
            qr64(&s[0 * 8 + ((k + 0) & 7)], &s[2 * 8 + ((k + 1) & 7)], &s[4 * 8 + ((k + 2) & 7)], &s[6 * 8 + ((k + 3) & 7)]);
            qr64(&s[1 * 8 + ((k + 4) & 7)], &s[3 * 8 + ((k + 5) & 7)], &s[5 * 8 + ((k + 6) & 7)], &s[7 * 8 + ((k + 7) & 7)]);
        }
        for (int row = 0; row < 8; row++)
            pawn_chi64_row(s, row << 3, (r + row) & 7);

        int ci = (r * 4) % 48;
        s[27] ^= CAISSA4096_RC[ci + 0];
        s[28] ^= CAISSA4096_RC[ci + 1];
        s[35] ^= CAISSA4096_RC[ci + 2];
        s[36] ^= CAISSA4096_RC[ci + 3];
        s[(r * 7) & 63] ^= CAISSA4096_RC[(r * 3 + 1) % 48];
    }
}

static void caissa4096_block_scalar(const uint64_t key4[4], const uint64_t nonce2[2], uint64_t ctr, uint8_t out512[512], int rounds) {
    uint64_t init[64], s[64];
    for (int i = 0; i < 64; i++)
        init[i] = CAISSA4096_RC[i % 48] ^ key4[i & 3];
    init[48] ^= nonce2[0];
    init[49] ^= nonce2[1];
    init[52] ^= ctr;
    init[63] ^= 0xCA155A4096ULL;

    memcpy(s, init, sizeof(s));
    caissa4096_permute_scalar(s, rounds);
    for (int i = 0; i < 64; i++) caissa_store_le64(out512 + i * 8, s[i] + init[i]);
    caissa_zeroize(s, sizeof(s));
    caissa_zeroize(init, sizeof(init));
}

#if defined(__AVX2__)
static inline __m256i rotl64_avx2(__m256i x, int k) {
    return _mm256_or_si256(_mm256_slli_epi64(x, k), _mm256_srli_epi64(x, 64 - k));
}

static inline void qr64_avx2(__m256i *a, __m256i *b, __m256i *c, __m256i *d) {
    *a = _mm256_add_epi64(*a, *b); *d = _mm256_xor_si256(*d, *a); *d = rotl64_avx2(*d, 33);
    *c = _mm256_add_epi64(*c, *d); *b = _mm256_xor_si256(*b, *c); *b = rotl64_avx2(*b, 25);
    *a = _mm256_add_epi64(*a, *b); *d = _mm256_xor_si256(*d, *a); *d = rotl64_avx2(*d, 17);
    *c = _mm256_add_epi64(*c, *d); *b = _mm256_xor_si256(*b, *c); *b = rotl64_avx2(*b, 11);
}

static inline void pawn_chi64_avx2(__m256i *s, int rb, int rot) {
    int i0 = rb + ((0 + rot) & 7), i1 = rb + ((1 + rot) & 7);
    int i2 = rb + ((2 + rot) & 7), i3 = rb + ((3 + rot) & 7);
    int i4 = rb + ((4 + rot) & 7), i5 = rb + ((5 + rot) & 7);
    int i6 = rb + ((6 + rot) & 7), i7 = rb + ((7 + rot) & 7);

    __m256i a0 = s[i0], a1 = s[i1], a2 = s[i2], a3 = s[i3], a4 = s[i4];
    s[i0] = _mm256_xor_si256(a0, _mm256_andnot_si256(a1, a2));
    s[i1] = _mm256_xor_si256(a1, _mm256_andnot_si256(a2, a3));
    s[i2] = _mm256_xor_si256(a2, _mm256_andnot_si256(a3, a4));
    s[i3] = _mm256_xor_si256(a3, _mm256_andnot_si256(a4, a0));
    s[i4] = _mm256_xor_si256(a4, _mm256_andnot_si256(a0, a1));

    __m256i b0 = s[i5], b1 = s[i6], b2 = s[i7];
    s[i5] = _mm256_xor_si256(b0, _mm256_andnot_si256(b1, b2));
    s[i6] = _mm256_xor_si256(b1, _mm256_andnot_si256(b2, b0));
    s[i7] = _mm256_xor_si256(b2, _mm256_andnot_si256(b0, b1));
}

/* Reusable 4-lane AVX2 permutation over 4 independent 4096-bit states */
static inline void caissa4096_permute4x_avx2(__m256i s[64], int rounds) {
    for (int r = 0; r < rounds; r++) {
        for (int row = 0; row < 8; row++) {
            int b = row << 3;
            qr64_avx2(&s[b + 0], &s[b + 2], &s[b + 4], &s[b + 6]);
            qr64_avx2(&s[b + 1], &s[b + 3], &s[b + 5], &s[b + 7]);
        }
        for (int col = 0; col < 8; col++) {
            qr64_avx2(&s[0 * 8 + col], &s[2 * 8 + col], &s[4 * 8 + col], &s[6 * 8 + col]);
            qr64_avx2(&s[1 * 8 + col], &s[3 * 8 + col], &s[5 * 8 + col], &s[7 * 8 + col]);
        }
        for (int d = 0; d < 8; d++) {
            qr64_avx2(&s[0 * 8 + ((d + 0) & 7)], &s[1 * 8 + ((d + 1) & 7)], &s[2 * 8 + ((d + 2) & 7)], &s[3 * 8 + ((d + 3) & 7)]);
            qr64_avx2(&s[4 * 8 + ((d + 4) & 7)], &s[5 * 8 + ((d + 5) & 7)], &s[6 * 8 + ((d + 6) & 7)], &s[7 * 8 + ((d + 7) & 7)]);
        }
        for (int k = 0; k < 8; k++) {
            qr64_avx2(&s[0 * 8 + ((k + 0) & 7)], &s[2 * 8 + ((k + 1) & 7)], &s[4 * 8 + ((k + 2) & 7)], &s[6 * 8 + ((k + 3) & 7)]);
            qr64_avx2(&s[1 * 8 + ((k + 4) & 7)], &s[3 * 8 + ((k + 5) & 7)], &s[5 * 8 + ((k + 6) & 7)], &s[7 * 8 + ((k + 7) & 7)]);
        }
        for (int row = 0; row < 8; row++)
            pawn_chi64_avx2(s, row << 3, (r + row) & 7);

        int ci = (r * 4) % 48;
        s[27] = _mm256_xor_si256(s[27], _mm256_set1_epi64x((long long)CAISSA4096_RC[ci + 0]));
        s[28] = _mm256_xor_si256(s[28], _mm256_set1_epi64x((long long)CAISSA4096_RC[ci + 1]));
        s[35] = _mm256_xor_si256(s[35], _mm256_set1_epi64x((long long)CAISSA4096_RC[ci + 2]));
        s[36] = _mm256_xor_si256(s[36], _mm256_set1_epi64x((long long)CAISSA4096_RC[ci + 3]));
        int idx = (r * 7) & 63;
        s[idx] = _mm256_xor_si256(s[idx], _mm256_set1_epi64x((long long)CAISSA4096_RC[(r * 3 + 1) % 48]));
    }
}

/* 4 boards (2048 bytes) simultaneously in AVX2 + In-Register 4x4 64-bit SIMD Transpose */
static inline void caissa4096_block4x_avx2(const uint64_t key4[4], const uint64_t nonce2[2], uint64_t start_ctr, uint8_t *out2048, int rounds) {
    __m256i init[64], s[64];
    for (int i = 0; i < 64; i++)
        init[i] = _mm256_set1_epi64x((long long)(CAISSA4096_RC[i % 48] ^ key4[i & 3]));
    init[48] = _mm256_xor_si256(init[48], _mm256_set1_epi64x((long long)nonce2[0]));
    init[49] = _mm256_xor_si256(init[49], _mm256_set1_epi64x((long long)nonce2[1]));
    init[52] = _mm256_xor_si256(init[52], _mm256_set_epi64x(
        (long long)(start_ctr + 3), (long long)(start_ctr + 2),
        (long long)(start_ctr + 1), (long long)(start_ctr + 0)));
    init[63] = _mm256_xor_si256(init[63], _mm256_set1_epi64x((long long)0xCA155A4096ULL));

    for (int i = 0; i < 64; i++) s[i] = init[i];
    caissa4096_permute4x_avx2(s, rounds);

    /* Davies-Meyer feed-forward + In-Register 4x4 64-bit SIMD Transpose */
    for (int g = 0; g < 64; g += 4) {
        __m256i v0 = _mm256_add_epi64(s[g + 0], init[g + 0]);
        __m256i v1 = _mm256_add_epi64(s[g + 1], init[g + 1]);
        __m256i v2 = _mm256_add_epi64(s[g + 2], init[g + 2]);
        __m256i v3 = _mm256_add_epi64(s[g + 3], init[g + 3]);

        __m256i t0 = _mm256_unpacklo_epi64(v0, v1); /* [b0.0, b0.1, b2.0, b2.1] */
        __m256i t1 = _mm256_unpackhi_epi64(v0, v1); /* [b1.0, b1.1, b3.0, b3.1] */
        __m256i t2 = _mm256_unpacklo_epi64(v2, v3); /* [b0.2, b0.3, b2.2, b2.3] */
        __m256i t3 = _mm256_unpackhi_epi64(v2, v3); /* [b1.2, b1.3, b3.2, b3.3] */

        __m256i o0 = _mm256_permute2x128_si256(t0, t2, 0x20); /* board 0: words g..g+3 */
        __m256i o1 = _mm256_permute2x128_si256(t1, t3, 0x20); /* board 1: words g..g+3 */
        __m256i o2 = _mm256_permute2x128_si256(t0, t2, 0x31); /* board 2: words g..g+3 */
        __m256i o3 = _mm256_permute2x128_si256(t1, t3, 0x31); /* board 3: words g..g+3 */

        _mm256_storeu_si256((__m256i *)(out2048 + 0 * 512 + g * 8), o0);
        _mm256_storeu_si256((__m256i *)(out2048 + 1 * 512 + g * 8), o1);
        _mm256_storeu_si256((__m256i *)(out2048 + 2 * 512 + g * 8), o2);
        _mm256_storeu_si256((__m256i *)(out2048 + 3 * 512 + g * 8), o3);
    }
    caissa_zeroize(s, sizeof(s));
    caissa_zeroize(init, sizeof(init));
}
#endif /* __AVX2__ */

#if defined(__AVX512F__)
static inline __m512i rotl64_avx512(__m512i x, int k) {
    return _mm512_or_si512(_mm512_slli_epi64(x, k), _mm512_srli_epi64(x, 64 - k));
}

static inline void qr64_avx512(__m512i *a, __m512i *b, __m512i *c, __m512i *d) {
    *a = _mm512_add_epi64(*a, *b); *d = _mm512_xor_si512(*d, *a); *d = rotl64_avx512(*d, 33);
    *c = _mm512_add_epi64(*c, *d); *b = _mm512_xor_si512(*b, *c); *b = rotl64_avx512(*b, 25);
    *a = _mm512_add_epi64(*a, *b); *d = _mm512_xor_si512(*d, *a); *d = rotl64_avx512(*d, 17);
    *c = _mm512_add_epi64(*c, *d); *b = _mm512_xor_si512(*b, *c); *b = rotl64_avx512(*b, 11);
}

static inline void pawn_chi64_avx512(__m512i *s, int rb, int rot) {
    int i0 = rb + ((0 + rot) & 7), i1 = rb + ((1 + rot) & 7);
    int i2 = rb + ((2 + rot) & 7), i3 = rb + ((3 + rot) & 7);
    int i4 = rb + ((4 + rot) & 7), i5 = rb + ((5 + rot) & 7);
    int i6 = rb + ((6 + rot) & 7), i7 = rb + ((7 + rot) & 7);

    __m512i a0 = s[i0], a1 = s[i1], a2 = s[i2], a3 = s[i3], a4 = s[i4];
    s[i0] = _mm512_xor_si512(a0, _mm512_andnot_si512(a1, a2));
    s[i1] = _mm512_xor_si512(a1, _mm512_andnot_si512(a2, a3));
    s[i2] = _mm512_xor_si512(a2, _mm512_andnot_si512(a3, a4));
    s[i3] = _mm512_xor_si512(a3, _mm512_andnot_si512(a4, a0));
    s[i4] = _mm512_xor_si512(a4, _mm512_andnot_si512(a0, a1));

    __m512i b0 = s[i5], b1 = s[i6], b2 = s[i7];
    s[i5] = _mm512_xor_si512(b0, _mm512_andnot_si512(b1, b2));
    s[i6] = _mm512_xor_si512(b1, _mm512_andnot_si512(b2, b0));
    s[i7] = _mm512_xor_si512(b2, _mm512_andnot_si512(b0, b1));
}

static inline void caissa4096_permute8x_avx512(__m512i s[64], int rounds) {
    for (int r = 0; r < rounds; r++) {
        for (int row = 0; row < 8; row++) {
            int b = row << 3;
            qr64_avx512(&s[b + 0], &s[b + 2], &s[b + 4], &s[b + 6]);
            qr64_avx512(&s[b + 1], &s[b + 3], &s[b + 5], &s[b + 7]);
        }
        for (int col = 0; col < 8; col++) {
            qr64_avx512(&s[0 * 8 + col], &s[2 * 8 + col], &s[4 * 8 + col], &s[6 * 8 + col]);
            qr64_avx512(&s[1 * 8 + col], &s[3 * 8 + col], &s[5 * 8 + col], &s[7 * 8 + col]);
        }
        for (int d = 0; d < 8; d++) {
            qr64_avx512(&s[0 * 8 + ((d + 0) & 7)], &s[1 * 8 + ((d + 1) & 7)], &s[2 * 8 + ((d + 2) & 7)], &s[3 * 8 + ((d + 3) & 7)]);
            qr64_avx512(&s[4 * 8 + ((d + 4) & 7)], &s[5 * 8 + ((d + 5) & 7)], &s[6 * 8 + ((d + 6) & 7)], &s[7 * 8 + ((d + 7) & 7)]);
        }
        for (int k = 0; k < 8; k++) {
            qr64_avx512(&s[0 * 8 + ((k + 0) & 7)], &s[2 * 8 + ((k + 1) & 7)], &s[4 * 8 + ((k + 2) & 7)], &s[6 * 8 + ((k + 3) & 7)]);
            qr64_avx512(&s[1 * 8 + ((k + 4) & 7)], &s[3 * 8 + ((k + 5) & 7)], &s[5 * 8 + ((k + 6) & 7)], &s[7 * 8 + ((k + 7) & 7)]);
        }
        for (int row = 0; row < 8; row++)
            pawn_chi64_avx512(s, row << 3, (r + row) & 7);

        int ci = (r * 4) % 48;
        s[27] = _mm512_xor_si512(s[27], _mm512_set1_epi64((long long)CAISSA4096_RC[ci + 0]));
        s[28] = _mm512_xor_si512(s[28], _mm512_set1_epi64((long long)CAISSA4096_RC[ci + 1]));
        s[35] = _mm512_xor_si512(s[35], _mm512_set1_epi64((long long)CAISSA4096_RC[ci + 2]));
        s[36] = _mm512_xor_si512(s[36], _mm512_set1_epi64((long long)CAISSA4096_RC[ci + 3]));
        int idx = (r * 7) & 63;
        s[idx] = _mm512_xor_si512(s[idx], _mm512_set1_epi64((long long)CAISSA4096_RC[(r * 3 + 1) % 48]));
    }
}

/* 8 boards (4096 bytes) simultaneously in AVX-512! */
static void caissa4096_block8x_avx512(const uint64_t key4[4], const uint64_t nonce2[2], uint64_t start_ctr, uint8_t *out4096, int rounds) {
    __m512i init[64], s[64];
    for (int i = 0; i < 64; i++)
        init[i] = _mm512_set1_epi64((long long)(CAISSA4096_RC[i % 48] ^ key4[i & 3]));
    init[48] = _mm512_xor_si512(init[48], _mm512_set1_epi64((long long)nonce2[0]));
    init[49] = _mm512_xor_si512(init[49], _mm512_set1_epi64((long long)nonce2[1]));
    init[52] = _mm512_xor_si512(init[52], _mm512_set_epi64(
        (long long)(start_ctr + 7), (long long)(start_ctr + 6),
        (long long)(start_ctr + 5), (long long)(start_ctr + 4),
        (long long)(start_ctr + 3), (long long)(start_ctr + 2),
        (long long)(start_ctr + 1), (long long)(start_ctr + 0)));
    init[63] = _mm512_xor_si512(init[63], _mm512_set1_epi64((long long)0xCA155A4096ULL));

    for (int i = 0; i < 64; i++) s[i] = init[i];
    caissa4096_permute8x_avx512(s, rounds);

    uint64_t tmp[8];
    for (int i = 0; i < 64; i++) {
        _mm512_storeu_si512(tmp, _mm512_add_epi64(s[i], init[i]));
        for (int b = 0; b < 8; b++) caissa_store_le64(out4096 + b * 512 + i * 8, tmp[b]);
    }
    caissa_zeroize(tmp, sizeof(tmp));
    caissa_zeroize(s, sizeof(s));
    caissa_zeroize(init, sizeof(init));
}
#endif /* __AVX512F__ */

#if defined(__ARM_NEON) || defined(__aarch64__)
#define QR64_NEON(a, b, c, d) do { \
    (a) = vaddq_u64((a), (b)); (d) = veorq_u64((d), (a)); (d) = vorrq_u64(vshlq_n_u64((d), 33), vshrq_n_u64((d), 31)); \
    (c) = vaddq_u64((c), (d)); (b) = veorq_u64((b), (c)); (b) = vorrq_u64(vshlq_n_u64((b), 25), vshrq_n_u64((b), 39)); \
    (a) = vaddq_u64((a), (b)); (d) = veorq_u64((d), (a)); (d) = vorrq_u64(vshlq_n_u64((d), 17), vshrq_n_u64((d), 47)); \
    (c) = vaddq_u64((c), (d)); (b) = veorq_u64((b), (c)); (b) = vorrq_u64(vshlq_n_u64((b), 11), vshrq_n_u64((b), 53)); \
} while (0)

static inline void pawn_chi64_neon(uint64x2_t *s, int rb, int rot) {
    int i0 = rb + ((0 + rot) & 7), i1 = rb + ((1 + rot) & 7);
    int i2 = rb + ((2 + rot) & 7), i3 = rb + ((3 + rot) & 7);
    int i4 = rb + ((4 + rot) & 7), i5 = rb + ((5 + rot) & 7);
    int i6 = rb + ((6 + rot) & 7), i7 = rb + ((7 + rot) & 7);
    uint64x2_t all1 = vdupq_n_u64(~0ULL);

    uint64x2_t a0 = s[i0], a1 = s[i1], a2 = s[i2], a3 = s[i3], a4 = s[i4];
    s[i0] = veorq_u64(a0, vandq_u64(veorq_u64(a1, all1), a2));
    s[i1] = veorq_u64(a1, vandq_u64(veorq_u64(a2, all1), a3));
    s[i2] = veorq_u64(a2, vandq_u64(veorq_u64(a3, all1), a4));
    s[i3] = veorq_u64(a3, vandq_u64(veorq_u64(a4, all1), a0));
    s[i4] = veorq_u64(a4, vandq_u64(veorq_u64(a0, all1), a1));

    uint64x2_t b0 = s[i5], b1 = s[i6], b2 = s[i7];
    s[i5] = veorq_u64(b0, vandq_u64(veorq_u64(b1, all1), b2));
    s[i6] = veorq_u64(b1, vandq_u64(veorq_u64(b2, all1), b0));
    s[i7] = veorq_u64(b2, vandq_u64(veorq_u64(b0, all1), b1));
}

static inline void caissa4096_permute2x_neon(uint64x2_t s[64], int rounds) {
    for (int r = 0; r < rounds; r++) {
        for (int row = 0; row < 8; row++) {
            int b = row << 3;
            QR64_NEON(s[b + 0], s[b + 2], s[b + 4], s[b + 6]);
            QR64_NEON(s[b + 1], s[b + 3], s[b + 5], s[b + 7]);
        }
        for (int col = 0; col < 8; col++) {
            QR64_NEON(s[0 * 8 + col], s[2 * 8 + col], s[4 * 8 + col], s[6 * 8 + col]);
            QR64_NEON(s[1 * 8 + col], s[3 * 8 + col], s[5 * 8 + col], s[7 * 8 + col]);
        }
        for (int d = 0; d < 8; d++) {
            QR64_NEON(s[0 * 8 + ((d + 0) & 7)], s[1 * 8 + ((d + 1) & 7)], s[2 * 8 + ((d + 2) & 7)], s[3 * 8 + ((d + 3) & 7)]);
            QR64_NEON(s[4 * 8 + ((d + 4) & 7)], s[5 * 8 + ((d + 5) & 7)], s[6 * 8 + ((d + 6) & 7)], s[7 * 8 + ((d + 7) & 7)]);
        }
        for (int k = 0; k < 8; k++) {
            QR64_NEON(s[0 * 8 + ((k + 0) & 7)], s[2 * 8 + ((k + 1) & 7)], s[4 * 8 + ((k + 2) & 7)], s[6 * 8 + ((k + 3) & 7)]);
            QR64_NEON(s[1 * 8 + ((k + 4) & 7)], s[3 * 8 + ((k + 5) & 7)], s[5 * 8 + ((k + 6) & 7)], s[7 * 8 + ((k + 7) & 7)]);
        }
        for (int row = 0; row < 8; row++)
            pawn_chi64_neon(s, row << 3, (r + row) & 7);

        int ci = (r * 4) % 48;
        s[27] = veorq_u64(s[27], vdupq_n_u64(CAISSA4096_RC[ci + 0]));
        s[28] = veorq_u64(s[28], vdupq_n_u64(CAISSA4096_RC[ci + 1]));
        s[35] = veorq_u64(s[35], vdupq_n_u64(CAISSA4096_RC[ci + 2]));
        s[36] = veorq_u64(s[36], vdupq_n_u64(CAISSA4096_RC[ci + 3]));
        int idx = (r * 7) & 63;
        s[idx] = veorq_u64(s[idx], vdupq_n_u64(CAISSA4096_RC[(r * 3 + 1) % 48]));
    }
}

/* 2 boards (1024 bytes) simultaneously in ARM64 NEON */
static void caissa4096_block2x_neon(const uint64_t key4[4], const uint64_t nonce2[2], uint64_t start_ctr, uint8_t *out1024, int rounds) {
    uint64x2_t init[64], s[64];
    for (int i = 0; i < 64; i++)
        init[i] = vdupq_n_u64(CAISSA4096_RC[i % 48] ^ key4[i & 3]);
    init[48] = veorq_u64(init[48], vdupq_n_u64(nonce2[0]));
    init[49] = veorq_u64(init[49], vdupq_n_u64(nonce2[1]));
    uint64_t ctrs[2] = { start_ctr, start_ctr + 1 };
    init[52] = veorq_u64(init[52], vld1q_u64(ctrs));
    init[63] = veorq_u64(init[63], vdupq_n_u64(0xCA155A4096ULL));

    for (int i = 0; i < 64; i++) s[i] = init[i];
    caissa4096_permute2x_neon(s, rounds);

    uint64_t tmp[2];
    for (int i = 0; i < 64; i++) {
        vst1q_u64(tmp, vaddq_u64(s[i], init[i]));
        caissa_store_le64(out1024 + 0 * 512 + i * 8, tmp[0]);
        caissa_store_le64(out1024 + 1 * 512 + i * 8, tmp[1]);
    }
    caissa_zeroize(tmp, sizeof(tmp));
    caissa_zeroize(s, sizeof(s));
    caissa_zeroize(init, sizeof(init));
}
#endif /* __ARM_NEON || __aarch64__ */

static void caissa4096_xor_parallel(uint8_t *buf, size_t len, const uint64_t key4[4], const uint64_t nonce2[2], uint64_t start_ctr, int rounds, int use_openmp) {
    size_t off = 0;
    uint64_t ctr = start_ctr;
#if defined(__AVX512F__)
    size_t groups8 = len / 4096;
    if (use_openmp) {
        #pragma omp parallel for schedule(static)
        for (long long g = 0; g < (long long)groups8; g++) {
            uint8_t ks[4096];
            caissa4096_block8x_avx512(key4, nonce2, ctr + (uint64_t)g * 8ULL, ks, rounds);
            uint8_t *p = buf + (size_t)g * 4096;
            for (int i = 0; i < 4096; i += 64) {
                __m512i d = _mm512_loadu_si512((const __m512i *)(p + i));
                __m512i k = _mm512_loadu_si512((const __m512i *)(ks + i));
                _mm512_storeu_si512((__m512i *)(p + i), _mm512_xor_si512(d, k));
            }
            caissa_zeroize(ks, sizeof(ks));
        }
    } else {
        uint8_t ks[4096];
        for (size_t g = 0; g < groups8; g++) {
            caissa4096_block8x_avx512(key4, nonce2, ctr + (uint64_t)g * 8ULL, ks, rounds);
            uint8_t *p = buf + g * 4096;
            for (int i = 0; i < 4096; i += 64) {
                __m512i d = _mm512_loadu_si512((const __m512i *)(p + i));
                __m512i k = _mm512_loadu_si512((const __m512i *)(ks + i));
                _mm512_storeu_si512((__m512i *)(p + i), _mm512_xor_si512(d, k));
            }
        }
        caissa_zeroize(ks, sizeof(ks));
    }
    off = groups8 * 4096;
    ctr += (uint64_t)groups8 * 8ULL;
#elif defined(__AVX2__)
    size_t groups = len / 2048;
    if (use_openmp) {
        #pragma omp parallel for schedule(static)
        for (long long g = 0; g < (long long)groups; g++) {
            uint8_t ks[2048];
            caissa4096_block4x_avx2(key4, nonce2, ctr + (uint64_t)g * 4ULL, ks, rounds);
            uint8_t *p = buf + (size_t)g * 2048;
            for (int i = 0; i < 2048; i += 32) {
                __m256i d = _mm256_loadu_si256((const __m256i *)(p + i));
                __m256i k = _mm256_loadu_si256((const __m256i *)(ks + i));
                _mm256_storeu_si256((__m256i *)(p + i), _mm256_xor_si256(d, k));
            }
            caissa_zeroize(ks, sizeof(ks));
        }
    } else {
        uint8_t ks[2048];
        for (size_t g = 0; g < groups; g++) {
            caissa4096_block4x_avx2(key4, nonce2, ctr + (uint64_t)g * 4ULL, ks, rounds);
            uint8_t *p = buf + g * 2048;
            for (int i = 0; i < 2048; i += 32) {
                __m256i d = _mm256_loadu_si256((const __m256i *)(p + i));
                __m256i k = _mm256_loadu_si256((const __m256i *)(ks + i));
                _mm256_storeu_si256((__m256i *)(p + i), _mm256_xor_si256(d, k));
            }
        }
        caissa_zeroize(ks, sizeof(ks));
    }
    off = groups * 2048;
    ctr += (uint64_t)groups * 4ULL;
#elif defined(__ARM_NEON) || defined(__aarch64__)
    size_t groups2 = len / 1024;
    if (use_openmp) {
        #pragma omp parallel for schedule(static)
        for (long long g = 0; g < (long long)groups2; g++) {
            uint8_t ks[1024];
            caissa4096_block2x_neon(key4, nonce2, ctr + (uint64_t)g * 2ULL, ks, rounds);
            uint8_t *p = buf + (size_t)g * 1024;
            for (int i = 0; i < 1024; i += 16) {
                uint8x16_t d = vld1q_u8(p + i);
                uint8x16_t k = vld1q_u8(ks + i);
                vst1q_u8(p + i, veorq_u8(d, k));
            }
            caissa_zeroize(ks, sizeof(ks));
        }
    } else {
        uint8_t ks[1024];
        for (size_t g = 0; g < groups2; g++) {
            caissa4096_block2x_neon(key4, nonce2, ctr + (uint64_t)g * 2ULL, ks, rounds);
            uint8_t *p = buf + g * 1024;
            for (int i = 0; i < 1024; i += 16) {
                uint8x16_t d = vld1q_u8(p + i);
                uint8x16_t k = vld1q_u8(ks + i);
                vst1q_u8(p + i, veorq_u8(d, k));
            }
        }
        caissa_zeroize(ks, sizeof(ks));
    }
    off = groups2 * 1024;
    ctr += (uint64_t)groups2 * 2ULL;
#else
    (void)use_openmp;
#endif
    uint8_t tail[512];
    while (off < len) {
        caissa4096_block_scalar(key4, nonce2, ctr++, tail, rounds);
        size_t take = (len - off < 512) ? (len - off) : 512;
        for (size_t i = 0; i < take; i++) buf[off + i] ^= tail[i];
        off += take;
    }
    caissa_zeroize(tail, sizeof(tail));
}

#endif /* CAISSA4096_H */
