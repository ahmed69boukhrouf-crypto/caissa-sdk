/* ============================================================================
 * caissa2048.h — CAISSA-2048 Pure v2.1 Single-Header C99 Reference SDK
 * Copyright (c) 2026 Ahmed Boukhrouf. Dual-licensed: AGPL-3.0-only / Commercial
 *
 * 100% Original 8x8 Chess-Geometry 2048-bit Permutation (Zero External Crypto)
 *   - ARX Rotations: (17, 13, 9, 5) — CAISSA-specific
 *   - Royal Constants: floor(frac(sqrt(p_k)) * 2^32) for primes p_k >= 101
 *   - 5 Chess Layers: Rook (Ranks+Files), Bishop (+1,+1), Knight (+2,+1),
 *                     Pawn Promotion (Bijective Chi 5+3), King's Castle
 *   - Primitives: caissa2048_permute, caissa2048_hash, caissa2048_keystream_block
 *
 * Usage: #define CAISSA2048_IMPLEMENTATION in ONE .c file before #include
 * ============================================================================ */
#ifndef CAISSA2048_H
#define CAISSA2048_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#if defined(_MSC_VER)
#include <intrin.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define CAISSA_BOARD_SQUARES 64
#define CAISSA_STATE_BYTES   256
#define CAISSA_RATE_BYTES    128
#define CAISSA_DEFAULT_ROUNDS 12

void caissa2048_permute(uint32_t state[64], int rounds);
void caissa2048_hash(const uint8_t *data, size_t len, uint8_t *out, size_t out_len);
void caissa2048_keystream_block(const uint32_t key[8], const uint32_t nonce[4], uint64_t counter, uint8_t out256[256]);

#ifdef __cplusplus
}
#endif

#ifdef CAISSA2048_IMPLEMENTATION

/* Precomputed floor(frac(sqrt(p_k)) * 2^32) for the 48 primes p_k >= 101 */
static const uint32_t CAISSA_ROYAL_CONSTANTS[48] = {
    0x0CC4A611u, 0x261DC1F2u, 0x5815A7BEu, 0x70B7ED67u,
    0xA1513C69u, 0x44F93635u, 0x720DCDFDu, 0xB467369Eu,
    0xCA320B75u, 0x34E0D42Eu, 0x49C7D9BDu, 0x87ABB9F2u,
    0xC463A2FCu, 0xEC3FC3F3u, 0x27277F6Du, 0x610BEBF2u,
    0x7420B49Eu, 0xD1FD8A33u, 0xE4773594u, 0x092197F6u,
    0x1B530C95u, 0x869D6342u, 0xEEE52E4Fu, 0x11076689u,
    0x21FBA37Bu, 0x43AB9FB6u, 0x75A9F91Du, 0x86305019u,
    0xD7CD8173u, 0x07FE00FFu, 0x379F513Fu, 0x66B651A8u,
    0x764AB842u, 0xA4B06BE1u, 0xC3578C15u, 0xD2962A53u,
    0x1E039F40u, 0x857B7BEEu, 0xA29BF2DEu, 0xB11A32E8u,
    0xCDF34E80u, 0x31830426u, 0x5B89092Bu, 0xA0C06A13u,
    0xAE79842Fu, 0xC9CDA689u, 0xF281F239u, 0x28412592u
};

static inline uint32_t caissa_rotl32(uint32_t x, int k) {
    return (x << k) | (x >> (32 - k));
}

static inline void caissa_qr(uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d) {
    *a += *b; *d ^= *a; *d = caissa_rotl32(*d, 17);
    *c += *d; *b ^= *c; *b = caissa_rotl32(*b, 13);
    *a += *b; *d ^= *a; *d = caissa_rotl32(*d, 9);
    *c += *d; *b ^= *c; *b = caissa_rotl32(*b, 5);
}

static inline void caissa_pawn_chi_row(uint32_t *s, int row_base, int rot) {
    int i0 = row_base + ((0 + rot) & 7), i1 = row_base + ((1 + rot) & 7);
    int i2 = row_base + ((2 + rot) & 7), i3 = row_base + ((3 + rot) & 7);
    int i4 = row_base + ((4 + rot) & 7), i5 = row_base + ((5 + rot) & 7);
    int i6 = row_base + ((6 + rot) & 7), i7 = row_base + ((7 + rot) & 7);

    uint32_t a0 = s[i0], a1 = s[i1], a2 = s[i2], a3 = s[i3], a4 = s[i4];
    s[i0] = a0 ^ (~a1 & a2);
    s[i1] = a1 ^ (~a2 & a3);
    s[i2] = a2 ^ (~a3 & a4);
    s[i3] = a3 ^ (~a4 & a0);
    s[i4] = a4 ^ (~a0 & a1);

    uint32_t b0 = s[i5], b1 = s[i6], b2 = s[i7];
    s[i5] = b0 ^ (~b1 & b2);
    s[i6] = b1 ^ (~b2 & b0);
    s[i7] = b2 ^ (~b0 & b1);
}

void caissa2048_permute(uint32_t s[64], int rounds) {
    if (rounds <= 0) return;
    for (int r = 0; r < rounds; r++) {
        /* 1. ROOK — Ranks & Files */
        for (int row = 0; row < 8; row++) {
            int b = row << 3;
            caissa_qr(&s[b + 0], &s[b + 2], &s[b + 4], &s[b + 6]);
            caissa_qr(&s[b + 1], &s[b + 3], &s[b + 5], &s[b + 7]);
        }
        for (int col = 0; col < 8; col++) {
            caissa_qr(&s[0 * 8 + col], &s[2 * 8 + col], &s[4 * 8 + col], &s[6 * 8 + col]);
            caissa_qr(&s[1 * 8 + col], &s[3 * 8 + col], &s[5 * 8 + col], &s[7 * 8 + col]);
        }
        /* 2. BISHOP — True (+1,+1) Torus Diagonals */
        for (int d = 0; d < 8; d++) {
            caissa_qr(&s[0 * 8 + ((d + 0) & 7)], &s[1 * 8 + ((d + 1) & 7)], &s[2 * 8 + ((d + 2) & 7)], &s[3 * 8 + ((d + 3) & 7)]);
            caissa_qr(&s[4 * 8 + ((d + 4) & 7)], &s[5 * 8 + ((d + 5) & 7)], &s[6 * 8 + ((d + 6) & 7)], &s[7 * 8 + ((d + 7) & 7)]);
        }
        /* 3. KNIGHT — (+2,+1) L-Jumps */
        for (int k = 0; k < 8; k++) {
            caissa_qr(&s[0 * 8 + ((k + 0) & 7)], &s[2 * 8 + ((k + 1) & 7)], &s[4 * 8 + ((k + 2) & 7)], &s[6 * 8 + ((k + 3) & 7)]);
            caissa_qr(&s[1 * 8 + ((k + 4) & 7)], &s[3 * 8 + ((k + 5) & 7)], &s[5 * 8 + ((k + 6) & 7)], &s[7 * 8 + ((k + 7) & 7)]);
        }
        /* 4. PAWN PROMOTION — Bijective Quadratic Boolean Chi (5+3) */
        for (int row = 0; row < 8; row++) {
            caissa_pawn_chi_row(s, row << 3, (r + row) & 7);
        }
        /* 5. KING'S CASTLE — Prime-Root Asymmetric Royal Round Constants */
        int ci = (r * 4) % 48;
        s[27] ^= CAISSA_ROYAL_CONSTANTS[ci + 0];
        s[28] ^= CAISSA_ROYAL_CONSTANTS[ci + 1];
        s[35] ^= CAISSA_ROYAL_CONSTANTS[ci + 2];
        s[36] ^= CAISSA_ROYAL_CONSTANTS[ci + 3];
        s[(r * 7) & 63] ^= CAISSA_ROYAL_CONSTANTS[(r * 3 + 1) % 48];
    }
}

static void caissa2048_zeroize(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) *p++ = 0;
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#elif defined(_MSC_VER)
    _ReadWriteBarrier();
#endif
}

static inline uint32_t caissa_load_le32(const uint8_t *p) {
    return ((uint32_t)p[0])       | ((uint32_t)p[1] << 8)  |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void caissa_store_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v);       p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

void caissa2048_hash(const uint8_t *data, size_t len, uint8_t *out, size_t out_len) {
    uint32_t state[64];
    memset(state, 0, sizeof(state));
    state[32] = 0xCA155A01u;
    state[33] = (uint32_t)out_len;
    state[63] = 0x48415348u;

    size_t off = 0;
    while (len - off >= CAISSA_RATE_BYTES) {
        for (size_t i = 0; i < 32; i++) state[i] ^= caissa_load_le32(data + off + i * 4);
        caissa2048_permute(state, CAISSA_DEFAULT_ROUNDS);
        off += CAISSA_RATE_BYTES;
    }

    uint8_t last[CAISSA_RATE_BYTES];
    memset(last, 0, sizeof(last));
    size_t rem = len - off;
    if (rem > 0) memcpy(last, data + off, rem);
    last[rem] ^= 0x06u;
    last[CAISSA_RATE_BYTES - 1] ^= 0x80u;
    for (size_t i = 0; i < 32; i++) state[i] ^= caissa_load_le32(last + i * 4);
    caissa2048_permute(state, CAISSA_DEFAULT_ROUNDS);

    size_t out_off = 0;
    while (out_off < out_len) {
        uint8_t block[CAISSA_RATE_BYTES];
        for (size_t i = 0; i < 32; i++) caissa_store_le32(block + i * 4, state[i]);
        size_t take = (out_len - out_off < CAISSA_RATE_BYTES) ? (out_len - out_off) : CAISSA_RATE_BYTES;
        memcpy(out + out_off, block, take);
        caissa2048_zeroize(block, sizeof(block));
        out_off += take;
        if (out_off < out_len) caissa2048_permute(state, CAISSA_DEFAULT_ROUNDS);
    }
    caissa2048_zeroize(last, sizeof(last));
    caissa2048_zeroize(state, sizeof(state));
}

void caissa2048_keystream_block(const uint32_t key[8], const uint32_t nonce[4], uint64_t counter, uint8_t out256[256]) {
    uint32_t init[64], s[64];
    for (int i = 0; i < 64; i++)
        init[i] = CAISSA_ROYAL_CONSTANTS[i % 48] ^ key[i & 7];
    for (int i = 0; i < 4; i++) init[48 + i] ^= nonce[i];
    init[52] ^= (uint32_t)counter;
    init[53] ^= (uint32_t)(counter >> 32);
    init[63] ^= 0xCA155A21u;

    memcpy(s, init, sizeof(s));
    caissa2048_permute(s, CAISSA_DEFAULT_ROUNDS);
    for (int i = 0; i < 64; i++) caissa_store_le32(out256 + i * 4, s[i] + init[i]);
    caissa2048_zeroize(s, sizeof(s));
    caissa2048_zeroize(init, sizeof(init));
}

#endif /* CAISSA2048_IMPLEMENTATION */
#endif /* CAISSA2048_H */
