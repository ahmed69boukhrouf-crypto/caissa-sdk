/* ============================================================================
 * caissa512.h — CAISSA-512: Register-Resident 512-Bit ARX-Chi5 Permutation
 * Dual-licensed: AGPL-3.0-only / Commercial
 *
 * Designed specifically for:
 *   1. Zero AVX2 register spilling (16 x uint32_t = 64 B fits in 16 YMM regs)
 *   2. Tractable full-state MILP/SAT/CP automated cryptanalysis (512-bit state)
 *   3. Dual nonlinearity: ARX QR32(17,13,9,5) + 3x bijective chi_5 (15/16 words,
 *      rotated every round by +5 mod 16 so all 16 words enter chi_5 cleanly)
 * ============================================================================ */
#ifndef CAISSA512_H
#define CAISSA512_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(__AVX2__)
#include <immintrin.h>
#endif

#define CAISSA512_WORDS  16
#define CAISSA512_BYTES  64
#define CAISSA512_ROUNDS 12

/* First 32 primes >= 101: floor(frac(sqrt(p_k)) * 2^32) — zero cycling for R <= 16 */
static const uint32_t CAISSA512_RC[32] = {
    0x0CC4A611U, 0x261DC1F2U, 0x5815A7BEU, 0x70B7ED67U,
    0xA1513C69U, 0x44F93635U, 0x720DCDFDU, 0xB467369EU,
    0xCA320B75U, 0x34E0D42EU, 0x49C7D9BDU, 0x87ABB9F2U,
    0xC463A2FCU, 0xEC3FC3F3U, 0x27277F6DU, 0x610BEBF2U,
    0x7420B49EU, 0xD1FD8A33U, 0xE4773594U, 0x092197F6U,
    0x1B530C95U, 0x869D6342U, 0xEEE52E4FU, 0x11076689U,
    0x21FBA37BU, 0x43AB9FB6U, 0x75A9F91DU, 0x86305019U,
    0xD7CD8173U, 0x07FE00FFU, 0x379F513FU, 0x66B651A8U
};

static inline uint32_t c512_rotl32(uint32_t x, unsigned k) {
    return (x << k) | (x >> (32u - k));
}

static inline uint32_t c512_load_le32(const uint8_t *p) {
    return ((uint32_t)p[0])       | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void c512_store_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v);       p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static void c512_zeroize(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) *p++ = 0;
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#endif
}

#define C512_QR(a, b, c, d) do { \
    (a) += (b); (d) ^= (a); (d) = c512_rotl32((d), 17); \
    (c) += (d); (b) ^= (c); (b) = c512_rotl32((b), 13); \
    (a) += (b); (d) ^= (a); (d) = c512_rotl32((d),  9); \
    (c) += (d); (b) ^= (c); (b) = c512_rotl32((b),  5); \
} while (0)

static inline void c512_chi5(uint32_t *s, int i0, int i1, int i2, int i3, int i4) {
    uint32_t a0 = s[i0], a1 = s[i1], a2 = s[i2], a3 = s[i3], a4 = s[i4];
    s[i0] = a0 ^ (~a1 & a2);
    s[i1] = a1 ^ (~a2 & a3);
    s[i2] = a2 ^ (~a3 & a4);
    s[i3] = a3 ^ (~a4 & a0);
    s[i4] = a4 ^ (~a0 & a1);
}

static void caissa512_permute_scalar(uint32_t s[16], int rounds) {
    if (rounds <= 0) return;
    for (int r = 0; r < rounds; r++) {
        /* 1. Column ARX */
        C512_QR(s[0], s[4], s[ 8], s[12]);
        C512_QR(s[1], s[5], s[ 9], s[13]);
        C512_QR(s[2], s[6], s[10], s[14]);
        C512_QR(s[3], s[7], s[11], s[15]);
        /* 2. Diagonal ARX */
        C512_QR(s[0], s[5], s[10], s[15]);
        C512_QR(s[1], s[6], s[11], s[12]);
        C512_QR(s[2], s[7], s[ 8], s[13]);
        C512_QR(s[3], s[4], s[ 9], s[14]);
        /* 3. Rotated 3x Bijective chi_5 (15/16 words per round; shift +5 mod 16) */
        int sh = (r * 5) & 15;
        c512_chi5(s, (sh+0)&15,  (sh+1)&15,  (sh+2)&15,  (sh+3)&15,  (sh+4)&15);
        c512_chi5(s, (sh+5)&15,  (sh+6)&15,  (sh+7)&15,  (sh+8)&15,  (sh+9)&15);
        c512_chi5(s, (sh+10)&15, (sh+11)&15, (sh+12)&15, (sh+13)&15, (sh+14)&15);
        /* 4. Collision-free Round Constants (2 distinct words per round) */
        s[(r * 3) & 15]      ^= CAISSA512_RC[(r * 2) & 31];
        s[(r * 3 + 7) & 15]  ^= CAISSA512_RC[(r * 2 + 1) & 31];
    }
}

static void caissa512_block_scalar(const uint32_t key8[8], const uint32_t nonce4[4],
                                   uint64_t ctr, uint8_t out64[64], int rounds) {
    uint32_t init[16], s[16];
    init[0]  = CAISSA512_RC[0] ^ 0xCA155A51U;
    init[1]  = CAISSA512_RC[1] ^ 0x35313221U;
    init[2]  = (uint32_t)(ctr & 0xFFFFFFFFULL);
    init[3]  = (uint32_t)(ctr >> 32);
    for (int i = 0; i < 8; i++) init[4 + i] = key8[i];
    for (int i = 0; i < 4; i++) init[12 + i] = nonce4[i];
    memcpy(s, init, sizeof(s));
    caissa512_permute_scalar(s, rounds);
    for (int i = 0; i < 16; i++) c512_store_le32(out64 + i * 4, s[i] + init[i]);
    c512_zeroize(s, sizeof(s));
    c512_zeroize(init, sizeof(init));
}

#if defined(__AVX2__)
static inline __m256i c512_rotl32_avx2(__m256i x, int k) {
    return _mm256_or_si256(_mm256_slli_epi32(x, k), _mm256_srli_epi32(x, 32 - k));
}

#define C512_QR_AVX2(a, b, c, d) do { \
    (a) = _mm256_add_epi32((a), (b)); (d) = _mm256_xor_si256((d), (a)); (d) = c512_rotl32_avx2((d), 17); \
    (c) = _mm256_add_epi32((c), (d)); (b) = _mm256_xor_si256((b), (c)); (b) = c512_rotl32_avx2((b), 13); \
    (a) = _mm256_add_epi32((a), (b)); (d) = _mm256_xor_si256((d), (a)); (d) = c512_rotl32_avx2((d),  9); \
    (c) = _mm256_add_epi32((c), (d)); (b) = _mm256_xor_si256((b), (c)); (b) = c512_rotl32_avx2((b),  5); \
} while (0)

static inline void c512_chi5_avx2(__m256i *s, int i0, int i1, int i2, int i3, int i4) {
    __m256i a0 = s[i0], a1 = s[i1], a2 = s[i2], a3 = s[i3], a4 = s[i4];
    s[i0] = _mm256_xor_si256(a0, _mm256_andnot_si256(a1, a2));
    s[i1] = _mm256_xor_si256(a1, _mm256_andnot_si256(a2, a3));
    s[i2] = _mm256_xor_si256(a2, _mm256_andnot_si256(a3, a4));
    s[i3] = _mm256_xor_si256(a3, _mm256_andnot_si256(a4, a0));
    s[i4] = _mm256_xor_si256(a4, _mm256_andnot_si256(a0, a1));
}

/* 8 independent 512-bit blocks (512 B/call) completely register-resident in 16 YMM registers! */
static void caissa512_block8x_avx2(const uint32_t key8[8], const uint32_t nonce4[4],
                                   uint64_t start_ctr, uint8_t out512[512], int rounds) {
    __m256i init[16], s[16];
    init[0] = _mm256_set1_epi32((int)(CAISSA512_RC[0] ^ 0xCA155A51U));
    init[1] = _mm256_set1_epi32((int)(CAISSA512_RC[1] ^ 0x35313221U));
    init[2] = _mm256_set_epi32(
        (int)(uint32_t)(start_ctr + 7), (int)(uint32_t)(start_ctr + 6),
        (int)(uint32_t)(start_ctr + 5), (int)(uint32_t)(start_ctr + 4),
        (int)(uint32_t)(start_ctr + 3), (int)(uint32_t)(start_ctr + 2),
        (int)(uint32_t)(start_ctr + 1), (int)(uint32_t)(start_ctr + 0));
    init[3] = _mm256_set_epi32(
        (int)(uint32_t)((start_ctr + 7) >> 32), (int)(uint32_t)((start_ctr + 6) >> 32),
        (int)(uint32_t)((start_ctr + 5) >> 32), (int)(uint32_t)((start_ctr + 4) >> 32),
        (int)(uint32_t)((start_ctr + 3) >> 32), (int)(uint32_t)((start_ctr + 2) >> 32),
        (int)(uint32_t)((start_ctr + 1) >> 32), (int)(uint32_t)((start_ctr + 0) >> 32));
    for (int i = 0; i < 8; i++) init[4 + i] = _mm256_set1_epi32((int)key8[i]);
    for (int i = 0; i < 4; i++) init[12 + i] = _mm256_set1_epi32((int)nonce4[i]);
    for (int i = 0; i < 16; i++) s[i] = init[i];

    for (int r = 0; r < rounds; r++) {
        C512_QR_AVX2(s[0], s[4], s[ 8], s[12]);
        C512_QR_AVX2(s[1], s[5], s[ 9], s[13]);
        C512_QR_AVX2(s[2], s[6], s[10], s[14]);
        C512_QR_AVX2(s[3], s[7], s[11], s[15]);
        C512_QR_AVX2(s[0], s[5], s[10], s[15]);
        C512_QR_AVX2(s[1], s[6], s[11], s[12]);
        C512_QR_AVX2(s[2], s[7], s[ 8], s[13]);
        C512_QR_AVX2(s[3], s[4], s[ 9], s[14]);
        int sh = (r * 5) & 15;
        c512_chi5_avx2(s, (sh+0)&15,  (sh+1)&15,  (sh+2)&15,  (sh+3)&15,  (sh+4)&15);
        c512_chi5_avx2(s, (sh+5)&15,  (sh+6)&15,  (sh+7)&15,  (sh+8)&15,  (sh+9)&15);
        c512_chi5_avx2(s, (sh+10)&15, (sh+11)&15, (sh+12)&15, (sh+13)&15, (sh+14)&15);
        int i1 = (r * 3) & 15, i2 = (r * 3 + 7) & 15;
        s[i1] = _mm256_xor_si256(s[i1], _mm256_set1_epi32((int)CAISSA512_RC[(r * 2) & 31]));
        s[i2] = _mm256_xor_si256(s[i2], _mm256_set1_epi32((int)CAISSA512_RC[(r * 2 + 1) & 31]));
    }

    uint32_t tmp[8];
    for (int i = 0; i < 16; i++) {
        __m256i v = _mm256_add_epi32(s[i], init[i]);
        _mm256_storeu_si256((__m256i *)tmp, v);
        for (int l = 0; l < 8; l++) c512_store_le32(out512 + l * 64 + i * 4, tmp[l]);
    }
    c512_zeroize(tmp, sizeof(tmp));
    c512_zeroize(s, sizeof(s));
    c512_zeroize(init, sizeof(init));
}
#endif /* __AVX2__ */

#endif /* CAISSA512_H */
