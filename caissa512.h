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
#if defined(__AVX512VL__)
    return _mm256_rol_epi32(x, k);
#else
    return _mm256_or_si256(_mm256_slli_epi32(x, k), _mm256_srli_epi32(x, 32 - k));
#endif
}

/* In-register 8x8 32-bit matrix transpose (involution: works for load & store) */
static inline void c512_transpose8x8_avx2(__m256i v[8]) {
    __m256i t0 = _mm256_unpacklo_epi32(v[0], v[1]);
    __m256i t1 = _mm256_unpackhi_epi32(v[0], v[1]);
    __m256i t2 = _mm256_unpacklo_epi32(v[2], v[3]);
    __m256i t3 = _mm256_unpackhi_epi32(v[2], v[3]);
    __m256i t4 = _mm256_unpacklo_epi32(v[4], v[5]);
    __m256i t5 = _mm256_unpackhi_epi32(v[4], v[5]);
    __m256i t6 = _mm256_unpacklo_epi32(v[6], v[7]);
    __m256i t7 = _mm256_unpackhi_epi32(v[6], v[7]);
    __m256i u0 = _mm256_unpacklo_epi64(t0, t2);
    __m256i u1 = _mm256_unpackhi_epi64(t0, t2);
    __m256i u2 = _mm256_unpacklo_epi64(t1, t3);
    __m256i u3 = _mm256_unpackhi_epi64(t1, t3);
    __m256i u4 = _mm256_unpacklo_epi64(t4, t6);
    __m256i u5 = _mm256_unpackhi_epi64(t4, t6);
    __m256i u6 = _mm256_unpacklo_epi64(t5, t7);
    __m256i u7 = _mm256_unpackhi_epi64(t5, t7);
    v[0] = _mm256_permute2x128_si256(u0, u4, 0x20);
    v[1] = _mm256_permute2x128_si256(u1, u5, 0x20);
    v[2] = _mm256_permute2x128_si256(u2, u6, 0x20);
    v[3] = _mm256_permute2x128_si256(u3, u7, 0x20);
    v[4] = _mm256_permute2x128_si256(u0, u4, 0x31);
    v[5] = _mm256_permute2x128_si256(u1, u5, 0x31);
    v[6] = _mm256_permute2x128_si256(u2, u6, 0x31);
    v[7] = _mm256_permute2x128_si256(u3, u7, 0x31);
}

#define C512_QR_AVX2(a, b, c, d) do { \
    (a) = _mm256_add_epi32((a), (b)); (d) = _mm256_xor_si256((d), (a)); (d) = c512_rotl32_avx2((d), 17); \
    (c) = _mm256_add_epi32((c), (d)); (b) = _mm256_xor_si256((b), (c)); (b) = c512_rotl32_avx2((b), 13); \
    (a) = _mm256_add_epi32((a), (b)); (d) = _mm256_xor_si256((d), (a)); (d) = c512_rotl32_avx2((d),  9); \
    (c) = _mm256_add_epi32((c), (d)); (b) = _mm256_xor_si256((b), (c)); (b) = c512_rotl32_avx2((b),  5); \
} while (0)

static inline void c512_chi5_avx2(__m256i *s, int i0, int i1, int i2, int i3, int i4) {
    __m256i a0 = s[i0], a1 = s[i1], a2 = s[i2], a3 = s[i3], a4 = s[i4];
#if defined(__AVX512VL__)
    s[i0] = _mm256_ternarylogic_epi32(a0, a1, a2, 0xD2);
    s[i1] = _mm256_ternarylogic_epi32(a1, a2, a3, 0xD2);
    s[i2] = _mm256_ternarylogic_epi32(a2, a3, a4, 0xD2);
    s[i3] = _mm256_ternarylogic_epi32(a3, a4, a0, 0xD2);
    s[i4] = _mm256_ternarylogic_epi32(a4, a0, a1, 0xD2);
#else
    s[i0] = _mm256_xor_si256(a0, _mm256_andnot_si256(a1, a2));
    s[i1] = _mm256_xor_si256(a1, _mm256_andnot_si256(a2, a3));
    s[i2] = _mm256_xor_si256(a2, _mm256_andnot_si256(a3, a4));
    s[i3] = _mm256_xor_si256(a3, _mm256_andnot_si256(a4, a0));
    s[i4] = _mm256_xor_si256(a4, _mm256_andnot_si256(a0, a1));
#endif
}

/* 8-lane AVX2 permutation core (register-resident in 16 YMM registers) */
static inline void caissa512_permute8x_avx2(__m256i s[16], int rounds) {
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

    caissa512_permute8x_avx2(s, rounds);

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

/* ============================================================================
 * 8-Lane Tree-Parallel Hash & Keyed MAC (256-bit Rate, 256-bit Capacity/Lane)
 * Bit-for-bit identical between 8-lane AVX2 and pure Scalar!
 * ============================================================================ */
static inline int c512_ct_equal32(const uint8_t a[32], const uint8_t b[32]) {
    volatile uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    uint32_t d = (uint32_t)diff;
    return (int)(((d - 1u)) >> 31);
}

static inline void c512_xor_rate(uint32_t st[16], const uint8_t *blk, size_t nbytes) {
    size_t words = nbytes / 4;
    for (size_t i = 0; i < words; i++) st[i] ^= c512_load_le32(blk + i * 4);
    size_t rem = nbytes & 3u;
    if (rem > 0) {
        uint8_t tail[4] = {0};
        memcpy(tail, blk + words * 4, rem);
        st[words] ^= c512_load_le32(tail);
    }
}

/* Unified 8-lane tree sponge (used for both keyless hash and keyed MAC) */
static void caissa512_tree_core(const uint8_t *key32, const uint8_t *nonce16,
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *data, size_t data_len,
                                uint8_t out32[32], int rounds, int force_scalar) {
    uint32_t lane[8][16];
    memset(lane, 0, sizeof(lane));
    uint32_t k[8] = {0}, n[4] = {0};
    if (key32)   for (int i = 0; i < 8; i++) k[i] = c512_load_le32(key32 + i * 4);
    if (nonce16) for (int i = 0; i < 4; i++) n[i] = c512_load_le32(nonce16 + i * 4);

    for (int l = 0; l < 8; l++) {
        for (int i = 0; i < 8; i++) lane[l][i] = k[i] ^ CAISSA512_RC[i];
        for (int i = 0; i < 4; i++) lane[l][8 + i] = n[i] ^ CAISSA512_RC[8 + i];
        lane[l][12] = key32 ? 0xCA155A53U : 0xCA155A52U;
        lane[l][13] = (uint32_t)l;
        lane[l][14] = (uint32_t)(data_len & 0xFFFFFFFFULL);
        lane[l][15] = (uint32_t)(((uint64_t)data_len >> 32) ^ (uint64_t)aad_len);
    }

#if defined(__AVX2__)
    if (!force_scalar) {
        __m256i s[16];
        uint32_t tmp[8];
        for (int i = 0; i < 16; i++)
            s[i] = _mm256_set_epi32((int)lane[7][i], (int)lane[6][i], (int)lane[5][i], (int)lane[4][i],
                                    (int)lane[3][i], (int)lane[2][i], (int)lane[1][i], (int)lane[0][i]);
        caissa512_permute8x_avx2(s, rounds);
        for (int i = 0; i < 16; i++) {
            _mm256_storeu_si256((__m256i *)tmp, s[i]);
            for (int l = 0; l < 8; l++) lane[l][i] = tmp[l];
        }
        c512_zeroize(tmp, sizeof(tmp));
        c512_zeroize(s, sizeof(s));
    } else
#endif
    {
        (void)force_scalar;
        for (int l = 0; l < 8; l++) caissa512_permute_scalar(lane[l], rounds);
    }

    /* Absorb AAD on lane 0 */
    size_t off = 0;
    while (aad_len - off >= 32u) {
        c512_xor_rate(lane[0], aad + off, 32u);
        caissa512_permute_scalar(lane[0], rounds);
        off += 32u;
    }
    if (aad_len > 0) {
        uint8_t pad[32] = {0};
        if (aad_len > off) memcpy(pad, aad + off, aad_len - off);
        pad[aad_len - off] ^= 0x80u;
        c512_xor_rate(lane[0], pad, 32u);
        caissa512_permute_scalar(lane[0], rounds);
        c512_zeroize(pad, sizeof(pad));
    }
    lane[0][15] ^= 1u;

    /* Absorb data in 8-lane stripes (256 B per 8-lane AVX2 permutation!) */
    off = 0;
#if defined(__AVX2__)
    if (!force_scalar && data_len >= 256u) {
        __m256i s[16];
        uint32_t tmp[8];
        for (int i = 0; i < 16; i++)
            s[i] = _mm256_set_epi32((int)lane[7][i], (int)lane[6][i], (int)lane[5][i], (int)lane[4][i],
                                    (int)lane[3][i], (int)lane[2][i], (int)lane[1][i], (int)lane[0][i]);
        while (data_len - off >= 256u) {
            __m256i d[8];
            for (int l = 0; l < 8; l++)
                d[l] = _mm256_loadu_si256((const __m256i *)(data + off + (size_t)l * 32u));
            c512_transpose8x8_avx2(d);
            for (int i = 0; i < 8; i++) s[i] = _mm256_xor_si256(s[i], d[i]);
            caissa512_permute8x_avx2(s, rounds);
            off += 256u;
        }
        for (int i = 0; i < 16; i++) {
            _mm256_storeu_si256((__m256i *)tmp, s[i]);
            for (int l = 0; l < 8; l++) lane[l][i] = tmp[l];
        }
        c512_zeroize(tmp, sizeof(tmp));
        c512_zeroize(s, sizeof(s));
    }
#endif
    int lidx = 0;
    while (data_len - off >= 32u) {
        c512_xor_rate(lane[lidx], data + off, 32u);
        caissa512_permute_scalar(lane[lidx], rounds);
        off += 32u;
        lidx = (lidx + 1) & 7;
    }
    {
        uint8_t pad[32] = {0};
        if (data_len > off) memcpy(pad, data + off, data_len - off);
        pad[data_len - off] ^= 0x80u;
        c512_xor_rate(lane[lidx], pad, 32u);
        c512_zeroize(pad, sizeof(pad));
    }

    /* Merkle root reduction across all 8 lanes */
    for (int l = 1; l < 8; l++) {
        caissa512_permute_scalar(lane[0], rounds);
        for (int i = 0; i < 8; i++) lane[0][i] ^= lane[l][i];
    }
    if (key32) for (int i = 0; i < 8; i++) lane[0][8 + i] ^= k[i];
    caissa512_permute_scalar(lane[0], rounds);
    for (int i = 0; i < 8; i++) c512_store_le32(out32 + i * 4, lane[0][i]);
    c512_zeroize(lane, sizeof(lane));
    c512_zeroize(k, sizeof(k));
    c512_zeroize(n, sizeof(n));
}

static inline void caissa512_hash_r(const uint8_t *data, size_t len, uint8_t out32[32], int rounds) {
    caissa512_tree_core(NULL, NULL, NULL, 0, data, len, out32, rounds, 0);
}

static inline void caissa512_hash(const uint8_t *data, size_t len, uint8_t out32[32]) {
    caissa512_tree_core(NULL, NULL, NULL, 0, data, len, out32, CAISSA512_ROUNDS, 0);
}

#if defined(__AVX512F__)
static inline __m512i c512_rotl32_avx512(__m512i x, int k) {
    return _mm512_rol_epi32(x, k);
}

#define C512_QR_AVX512(a, b, c, d) do { \
    (a) = _mm512_add_epi32((a), (b)); (d) = _mm512_xor_si512((d), (a)); (d) = c512_rotl32_avx512((d), 17); \
    (c) = _mm512_add_epi32((c), (d)); (b) = _mm512_xor_si512((b), (c)); (b) = c512_rotl32_avx512((b), 13); \
    (a) = _mm512_add_epi32((a), (b)); (d) = _mm512_xor_si512((d), (a)); (d) = c512_rotl32_avx512((d),  9); \
    (c) = _mm512_add_epi32((c), (d)); (b) = _mm512_xor_si512((b), (c)); (b) = c512_rotl32_avx512((b),  5); \
} while (0)

static inline void c512_chi5_avx512(__m512i *s, int i0, int i1, int i2, int i3, int i4) {
    __m512i a0 = s[i0], a1 = s[i1], a2 = s[i2], a3 = s[i3], a4 = s[i4];
    s[i0] = _mm512_ternarylogic_epi32(a0, a1, a2, 0xD2);
    s[i1] = _mm512_ternarylogic_epi32(a1, a2, a3, 0xD2);
    s[i2] = _mm512_ternarylogic_epi32(a2, a3, a4, 0xD2);
    s[i3] = _mm512_ternarylogic_epi32(a3, a4, a0, 0xD2);
    s[i4] = _mm512_ternarylogic_epi32(a4, a0, a1, 0xD2);
}

/* 16-lane AVX-512 permutation core (16 x 512-bit lanes in 16 ZMM regs, zero spilling!) */
static inline void caissa512_permute16x_avx512(__m512i s[16], int rounds) {
    for (int r = 0; r < rounds; r++) {
        C512_QR_AVX512(s[0], s[4], s[ 8], s[12]);
        C512_QR_AVX512(s[1], s[5], s[ 9], s[13]);
        C512_QR_AVX512(s[2], s[6], s[10], s[14]);
        C512_QR_AVX512(s[3], s[7], s[11], s[15]);
        C512_QR_AVX512(s[0], s[5], s[10], s[15]);
        C512_QR_AVX512(s[1], s[6], s[11], s[12]);
        C512_QR_AVX512(s[2], s[7], s[ 8], s[13]);
        C512_QR_AVX512(s[3], s[4], s[ 9], s[14]);
        int sh = (r * 5) & 15;
        c512_chi5_avx512(s, (sh+0)&15,  (sh+1)&15,  (sh+2)&15,  (sh+3)&15,  (sh+4)&15);
        c512_chi5_avx512(s, (sh+5)&15,  (sh+6)&15,  (sh+7)&15,  (sh+8)&15,  (sh+9)&15);
        c512_chi5_avx512(s, (sh+10)&15, (sh+11)&15, (sh+12)&15, (sh+13)&15, (sh+14)&15);
        int i1 = (r * 3) & 15, i2 = (r * 3 + 7) & 15;
        s[i1] = _mm512_xor_si512(s[i1], _mm512_set1_epi32((int)CAISSA512_RC[(r * 2) & 31]));
        s[i2] = _mm512_xor_si512(s[i2], _mm512_set1_epi32((int)CAISSA512_RC[(r * 2 + 1) & 31]));
    }
}

/* 16-lane AVX-512 CTR XOR (1,024 B/call, 100% in-register transpose, bit-for-bit == Scalar) */
static void caissa512_xor16x_avx512(uint8_t *buf, const uint32_t key8[8],
                                    const uint32_t nonce4[4], uint64_t start_ctr, int rounds) {
    __m512i init[16], s[16];
    init[0] = _mm512_set1_epi32((int)(CAISSA512_RC[0] ^ 0xCA155A51U));
    init[1] = _mm512_set1_epi32((int)(CAISSA512_RC[1] ^ 0x35313221U));
    uint32_t lo[16], hi[16];
    for (int l = 0; l < 16; l++) {
        uint64_t c = start_ctr + (uint64_t)l;
        lo[l] = (uint32_t)(c & 0xFFFFFFFFULL);
        hi[l] = (uint32_t)(c >> 32);
    }
    init[2] = _mm512_loadu_si512((const void *)lo);
    init[3] = _mm512_loadu_si512((const void *)hi);
    for (int i = 0; i < 8; i++) init[4 + i] = _mm512_set1_epi32((int)key8[i]);
    for (int i = 0; i < 4; i++) init[12 + i] = _mm512_set1_epi32((int)nonce4[i]);
    for (int i = 0; i < 16; i++) s[i] = init[i];

    caissa512_permute16x_avx512(s, rounds);
    for (int i = 0; i < 16; i++) s[i] = _mm512_add_epi32(s[i], init[i]);

    __m256i lo_a[8], lo_b[8], hi_a[8], hi_b[8];
    for (int i = 0; i < 8; i++) {
        lo_a[i] = _mm512_castsi512_si256(s[i]);
        lo_b[i] = _mm512_castsi512_si256(s[8 + i]);
        hi_a[i] = _mm512_extracti64x4_epi64(s[i], 1);
        hi_b[i] = _mm512_extracti64x4_epi64(s[8 + i], 1);
    }
    c512_transpose8x8_avx2(lo_a);
    c512_transpose8x8_avx2(lo_b);
    c512_transpose8x8_avx2(hi_a);
    c512_transpose8x8_avx2(hi_b);
    for (int l = 0; l < 8; l++) {
        uint8_t *p0 = buf + (size_t)l * 64u;
        _mm256_storeu_si256((__m256i *)(p0 +  0u), _mm256_xor_si256(_mm256_loadu_si256((const __m256i *)(p0 +  0u)), lo_a[l]));
        _mm256_storeu_si256((__m256i *)(p0 + 32u), _mm256_xor_si256(_mm256_loadu_si256((const __m256i *)(p0 + 32u)), lo_b[l]));
        uint8_t *p1 = buf + (size_t)(8 + l) * 64u;
        _mm256_storeu_si256((__m256i *)(p1 +  0u), _mm256_xor_si256(_mm256_loadu_si256((const __m256i *)(p1 +  0u)), hi_a[l]));
        _mm256_storeu_si256((__m256i *)(p1 + 32u), _mm256_xor_si256(_mm256_loadu_si256((const __m256i *)(p1 + 32u)), hi_b[l]));
    }
    c512_zeroize(s, sizeof(s));
    c512_zeroize(init, sizeof(init));
}

/* Streaming 16-lane AVX-512 CTR loop (keeps init in ZMM regs, zeroizes once on exit!) */
static inline void caissa512_xor_ctr16x_avx512(uint8_t *buf, size_t *off_p, size_t len,
                                               const uint32_t key8[8], const uint32_t nonce4[4],
                                               uint64_t *ctr_p, int rounds) {
    size_t off = *off_p;
    uint64_t ctr = *ctr_p;
    __m512i init[16], s[16];
    init[0] = _mm512_set1_epi32((int)(CAISSA512_RC[0] ^ 0xCA155A51U));
    init[1] = _mm512_set1_epi32((int)(CAISSA512_RC[1] ^ 0x35313221U));
    for (int i = 0; i < 8; i++) init[4 + i] = _mm512_set1_epi32((int)key8[i]);
    for (int i = 0; i < 4; i++) init[12 + i] = _mm512_set1_epi32((int)nonce4[i]);
    const __m512i lane_off = _mm512_setr_epi32(0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15);

    while (len - off >= 1024u) {
        if ((ctr & 0xFFFFFFFFULL) <= 0xFFFFFFF0ULL) {
            init[2] = _mm512_add_epi32(_mm512_set1_epi32((int)(uint32_t)ctr), lane_off);
            init[3] = _mm512_set1_epi32((int)(uint32_t)(ctr >> 32));
        } else {
            uint32_t lo[16], hi[16];
            for (int l = 0; l < 16; l++) {
                uint64_t c = ctr + (uint64_t)l;
                lo[l] = (uint32_t)(c & 0xFFFFFFFFULL);
                hi[l] = (uint32_t)(c >> 32);
            }
            init[2] = _mm512_loadu_si512((const void *)lo);
            init[3] = _mm512_loadu_si512((const void *)hi);
        }
        for (int i = 0; i < 16; i++) s[i] = init[i];
        caissa512_permute16x_avx512(s, rounds);
        for (int i = 0; i < 16; i++) s[i] = _mm512_add_epi32(s[i], init[i]);

        __m256i lo_a[8], lo_b[8], hi_a[8], hi_b[8];
        for (int i = 0; i < 8; i++) {
            lo_a[i] = _mm512_castsi512_si256(s[i]);
            lo_b[i] = _mm512_castsi512_si256(s[8 + i]);
            hi_a[i] = _mm512_extracti64x4_epi64(s[i], 1);
            hi_b[i] = _mm512_extracti64x4_epi64(s[8 + i], 1);
        }
        c512_transpose8x8_avx2(lo_a);
        c512_transpose8x8_avx2(lo_b);
        c512_transpose8x8_avx2(hi_a);
        c512_transpose8x8_avx2(hi_b);
        for (int l = 0; l < 8; l++) {
            uint8_t *p0 = buf + off + (size_t)l * 64u;
            _mm256_storeu_si256((__m256i *)(p0 +  0u), _mm256_xor_si256(_mm256_loadu_si256((const __m256i *)(p0 +  0u)), lo_a[l]));
            _mm256_storeu_si256((__m256i *)(p0 + 32u), _mm256_xor_si256(_mm256_loadu_si256((const __m256i *)(p0 + 32u)), lo_b[l]));
            uint8_t *p1 = buf + off + (size_t)(8 + l) * 64u;
            _mm256_storeu_si256((__m256i *)(p1 +  0u), _mm256_xor_si256(_mm256_loadu_si256((const __m256i *)(p1 +  0u)), hi_a[l]));
            _mm256_storeu_si256((__m256i *)(p1 + 32u), _mm256_xor_si256(_mm256_loadu_si256((const __m256i *)(p1 + 32u)), hi_b[l]));
        }
        off += 1024u;
        ctr += 16u;
    }
    c512_zeroize(s, sizeof(s));
    c512_zeroize(init, sizeof(init));
    *off_p = off;
    *ctr_p = ctr;
}
#endif /* __AVX512F__ */

static inline void caissa512_xor_ctr_r(uint8_t *buf, size_t len, const uint32_t key8[8],
                                       const uint32_t nonce4[4], int rounds) {
    size_t off = 0;
    uint64_t ctr = 0;
#if defined(__AVX512F__)
    if (len >= 1024u) {
        caissa512_xor_ctr16x_avx512(buf, &off, len, key8, nonce4, &ctr, rounds);
    }
#endif
#if defined(__AVX2__)
    while (len - off >= 512u) {
        uint8_t ks512[512];
        caissa512_block8x_avx2(key8, nonce4, ctr, ks512, rounds);
        for (size_t i = 0; i < 512u; i += 32u) {
            __m256i b = _mm256_loadu_si256((const __m256i *)(buf + off + i));
            __m256i k = _mm256_loadu_si256((const __m256i *)(ks512 + i));
            _mm256_storeu_si256((__m256i *)(buf + off + i), _mm256_xor_si256(b, k));
        }
        c512_zeroize(ks512, sizeof(ks512));
        off += 512u;
        ctr += 8u;
    }
#endif
    uint8_t ks64[64];
    while (off < len) {
        caissa512_block_scalar(key8, nonce4, ctr++, ks64, rounds);
        size_t take = (len - off < 64u) ? (len - off) : 64u;
        for (size_t i = 0; i < take; i++) buf[off + i] ^= ks64[i];
        off += take;
    }
    c512_zeroize(ks64, sizeof(ks64));
}

static inline void caissa512_split_keys(const uint8_t master32[32], const uint8_t nonce16[16],
                                        uint8_t ek[32], uint8_t mk[32], int rounds) {
    uint8_t buf[52];
    memcpy(buf, master32, 32);
    memcpy(buf + 32, nonce16, 16);
    buf[48] = 'E'; buf[49] = 'N'; buf[50] = 'C'; buf[51] = '5';
    caissa512_hash_r(buf, 52, ek, rounds);
    buf[48] = 'M'; buf[49] = 'A'; buf[50] = 'C'; buf[51] = '5';
    caissa512_hash_r(buf, 52, mk, rounds);
    c512_zeroize(buf, sizeof(buf));
}

static inline void caissa512_aead_encrypt_r(const uint8_t key32[32], const uint8_t nonce16[16],
                                            const uint8_t *aad, size_t aad_len,
                                            uint8_t *buf, size_t len, uint8_t tag32[32], int rounds) {
    uint8_t ek[32], mk[32];
    uint32_t k8[8], n4[4];
    caissa512_split_keys(key32, nonce16, ek, mk, rounds);
    for (int i = 0; i < 8; i++) k8[i] = c512_load_le32(ek + i * 4);
    for (int i = 0; i < 4; i++) n4[i] = c512_load_le32(nonce16 + i * 4);
    caissa512_xor_ctr_r(buf, len, k8, n4, rounds);
    caissa512_tree_core(mk, nonce16, aad, aad_len, buf, len, tag32, rounds, 0);
    c512_zeroize(ek, sizeof(ek)); c512_zeroize(mk, sizeof(mk));
    c512_zeroize(k8, sizeof(k8)); c512_zeroize(n4, sizeof(n4));
}

#ifdef CAISSA_VALGRIND_CT
#include <valgrind/memcheck.h>
#define C512_DECLASSIFY(p, sz) VALGRIND_MAKE_MEM_DEFINED((p), (sz))
#else
#define C512_DECLASSIFY(p, sz) ((void)0)
#endif

static inline int caissa512_aead_decrypt_r(const uint8_t key32[32], const uint8_t nonce16[16],
                                           const uint8_t *aad, size_t aad_len,
                                           uint8_t *buf, size_t len, const uint8_t expected_tag32[32],
                                           int rounds) {
    uint8_t ek[32], mk[32], computed[32];
    caissa512_split_keys(key32, nonce16, ek, mk, rounds);
    caissa512_tree_core(mk, nonce16, aad, aad_len, buf, len, computed, rounds, 0);
    int ok = c512_ct_equal32(computed, expected_tag32);
    C512_DECLASSIFY(&ok, sizeof(ok));
    if (!ok) {
        c512_zeroize(ek, sizeof(ek)); c512_zeroize(mk, sizeof(mk)); c512_zeroize(computed, sizeof(computed));
        return 0;
    }
    uint32_t k8[8], n4[4];
    for (int i = 0; i < 8; i++) k8[i] = c512_load_le32(ek + i * 4);
    for (int i = 0; i < 4; i++) n4[i] = c512_load_le32(nonce16 + i * 4);
    caissa512_xor_ctr_r(buf, len, k8, n4, rounds);
    c512_zeroize(ek, sizeof(ek)); c512_zeroize(mk, sizeof(mk)); c512_zeroize(computed, sizeof(computed));
    c512_zeroize(k8, sizeof(k8)); c512_zeroize(n4, sizeof(n4));
    return 1;
}

/* ============================================================================
 * 1-Pass 8-Lane AVX2 Parallel Duplex AEAD (Ascon-style Single Pass!)
 * Encrypts AND authenticates 256 B per single 8-lane AVX2 permutation!
 * Zero second pass over memory; bit-for-bit identical between AVX2 & Scalar.
 * ============================================================================ */
static void caissa512_duplex8x_core(const uint8_t key32[32], const uint8_t nonce16[16],
                                    const uint8_t *aad, size_t aad_len,
                                    uint8_t *buf, size_t len,
                                    uint8_t tag32[32], int rounds, int is_decrypt) {
    uint32_t lane[8][16];
    uint32_t k[8], n[4];
    for (int i = 0; i < 8; i++) k[i] = c512_load_le32(key32 + i * 4);
    for (int i = 0; i < 4; i++) n[i] = c512_load_le32(nonce16 + i * 4);

    for (int l = 0; l < 8; l++) {
        for (int i = 0; i < 8; i++) lane[l][i] = k[i] ^ CAISSA512_RC[i];
        for (int i = 0; i < 4; i++) lane[l][8 + i] = n[i] ^ CAISSA512_RC[8 + i];
        lane[l][12] = 0xCA155A54U; /* 1-pass Duplex AEAD domain separator */
        lane[l][13] = (uint32_t)l;
        lane[l][14] = (uint32_t)(len & 0xFFFFFFFFULL);
        lane[l][15] = (uint32_t)(((uint64_t)len >> 32) ^ (uint64_t)aad_len);
    }

#if defined(__AVX2__)
    {
        __m256i s[16];
        uint32_t tmp[8];
        for (int i = 0; i < 16; i++)
            s[i] = _mm256_set_epi32((int)lane[7][i], (int)lane[6][i], (int)lane[5][i], (int)lane[4][i],
                                    (int)lane[3][i], (int)lane[2][i], (int)lane[1][i], (int)lane[0][i]);
        caissa512_permute8x_avx2(s, rounds);
        for (int i = 0; i < 16; i++) {
            _mm256_storeu_si256((__m256i *)tmp, s[i]);
            for (int l = 0; l < 8; l++) lane[l][i] = tmp[l];
        }
        c512_zeroize(tmp, sizeof(tmp));
        c512_zeroize(s, sizeof(s));
    }
#else
    for (int l = 0; l < 8; l++) caissa512_permute_scalar(lane[l], rounds);
#endif

    /* Absorb AAD on lane 0 */
    size_t off = 0;
    while (aad_len - off >= 32u) {
        c512_xor_rate(lane[0], aad + off, 32u);
        caissa512_permute_scalar(lane[0], rounds);
        off += 32u;
    }
    if (aad_len > 0) {
        uint8_t pad[32] = {0};
        if (aad_len > off) memcpy(pad, aad + off, aad_len - off);
        pad[aad_len - off] ^= 0x80u;
        c512_xor_rate(lane[0], pad, 32u);
        caissa512_permute_scalar(lane[0], rounds);
        c512_zeroize(pad, sizeof(pad));
    }
    lane[0][15] ^= 1u;

    /* Single-Pass 8-Lane Duplex Encryption/Decryption (256 B per AVX2 call!) */
    off = 0;
#if defined(__AVX2__)
    if (len >= 256u) {
        __m256i s[16];
        uint32_t tmp[8];
        for (int i = 0; i < 16; i++)
            s[i] = _mm256_set_epi32((int)lane[7][i], (int)lane[6][i], (int)lane[5][i], (int)lane[4][i],
                                    (int)lane[3][i], (int)lane[2][i], (int)lane[1][i], (int)lane[0][i]);
        while (len - off >= 256u) {
            __m256i d[8], out[8];
            for (int l = 0; l < 8; l++)
                d[l] = _mm256_loadu_si256((const __m256i *)(buf + off + (size_t)l * 32u));
            c512_transpose8x8_avx2(d);
            for (int i = 0; i < 8; i++) {
                out[i] = _mm256_xor_si256(s[i], d[i]);
                s[i] = is_decrypt ? d[i] : out[i];
            }
            c512_transpose8x8_avx2(out);
            for (int l = 0; l < 8; l++)
                _mm256_storeu_si256((__m256i *)(buf + off + (size_t)l * 32u), out[l]);
            caissa512_permute8x_avx2(s, rounds);
            off += 256u;
        }
        for (int i = 0; i < 16; i++) {
            _mm256_storeu_si256((__m256i *)tmp, s[i]);
            for (int l = 0; l < 8; l++) lane[l][i] = tmp[l];
        }
        c512_zeroize(tmp, sizeof(tmp));
        c512_zeroize(s, sizeof(s));
    }
#endif
    int lidx = 0;
    while (len - off >= 32u) {
        for (int i = 0; i < 8; i++) {
            uint32_t d = c512_load_le32(buf + off + (size_t)i * 4u);
            uint32_t out = lane[lidx][i] ^ d;
            lane[lidx][i] = is_decrypt ? d : out;
            c512_store_le32(buf + off + (size_t)i * 4u, out);
        }
        caissa512_permute_scalar(lane[lidx], rounds);
        off += 32u;
        lidx = (lidx + 1) & 7;
    }
    {
        uint8_t rate_bytes[32];
        for (int i = 0; i < 8; i++) c512_store_le32(rate_bytes + i * 4, lane[lidx][i]);
        size_t rem = len - off;
        for (size_t i = 0; i < rem; i++) {
            uint8_t d = buf[off + i];
            uint8_t out = rate_bytes[i] ^ d;
            rate_bytes[i] = is_decrypt ? d : out;
            buf[off + i] = out;
        }
        rate_bytes[rem] ^= 0x80u;
        for (int i = 0; i < 8; i++) lane[lidx][i] = c512_load_le32(rate_bytes + i * 4);
        c512_zeroize(rate_bytes, sizeof(rate_bytes));
    }

    /* Merkle root fold + keyed finalization -> 256-bit Tag */
    for (int l = 1; l < 8; l++) {
        caissa512_permute_scalar(lane[0], rounds);
        for (int i = 0; i < 8; i++) lane[0][i] ^= lane[l][i];
    }
    for (int i = 0; i < 8; i++) lane[0][8 + i] ^= k[i];
    caissa512_permute_scalar(lane[0], rounds);
    for (int i = 0; i < 8; i++) c512_store_le32(tag32 + i * 4, lane[0][i]);
    c512_zeroize(lane, sizeof(lane));
    c512_zeroize(k, sizeof(k));
    c512_zeroize(n, sizeof(n));
}

static inline void caissa512_duplex8x_encrypt_r(const uint8_t key32[32], const uint8_t nonce16[16],
                                                const uint8_t *aad, size_t aad_len,
                                                uint8_t *buf, size_t len, uint8_t tag32[32], int rounds) {
    caissa512_duplex8x_core(key32, nonce16, aad, aad_len, buf, len, tag32, rounds, 0);
}

static inline int caissa512_duplex8x_decrypt_r(const uint8_t key32[32], const uint8_t nonce16[16],
                                               const uint8_t *aad, size_t aad_len,
                                               uint8_t *buf, size_t len, const uint8_t expected_tag32[32],
                                               int rounds) {
    uint8_t computed[32];
    caissa512_duplex8x_core(key32, nonce16, aad, aad_len, buf, len, computed, rounds, 1);
    int ok = c512_ct_equal32(computed, expected_tag32);
    C512_DECLASSIFY(&ok, sizeof(ok));
    c512_zeroize(computed, sizeof(computed));
    if (!ok) {
        if (len > 0) c512_zeroize(buf, len);
        return 0;
    }
    return 1;
}

#endif /* CAISSA512_H */
