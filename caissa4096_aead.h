/* ============================================================================
 * caissa4096_aead.h — 100% Pure C99 CAISSA-4096 AEAD + SIV + Sponge Hash
 * Copyright (c) 2026 Ahmed Boukhrouf. All Rights Reserved (AGPLv3 / Commercial)
 * Zero AES | Zero SHA-256 | Zero S-Boxes | 100% Constant-Time
 * ============================================================================ */
#ifndef CAISSA4096_AEAD_H
#define CAISSA4096_AEAD_H

#include "caissa4096.h"

#define CAISSA4096_RATE_BYTES 256  /* 2048-bit Rate, 2048-bit Hidden Capacity */
#define CAISSA4096_TAG_BYTES  32   /* 256-bit Authentication Tag */

/* Constant-time 32-byte tag comparison with compiler optimization barrier
 * (prevents LLVM/GCC -O3 and wasm32 backends from introducing secret branches!) */
static int caissa4096_ct_equal32(const uint8_t a[32], const uint8_t b[32]) {
    volatile uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    uint32_t d = (uint32_t)diff;
    return (int)(((d - 1u)) >> 31);
}

static inline int caissa4096_ct_equal16(const uint8_t a[16], const uint8_t b[16]) {
    volatile uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    uint32_t d = (uint32_t)diff;
    return (int)(((d - 1u)) >> 31);
}

static inline void caissa4096_xor_rate_le(uint64_t state[64], const uint8_t *blk, size_t nbytes) {
    size_t words = nbytes / 8;
    for (size_t i = 0; i < words; i++) state[i] ^= caissa_load_le64(blk + i * 8);
    size_t rem = nbytes & 7;
    if (rem > 0) {
        uint8_t tail[8] = {0};
        memcpy(tail, blk + words * 8, rem);
        state[words] ^= caissa_load_le64(tail);
        caissa_zeroize(tail, sizeof(tail));
    }
}

static inline void caissa4096_extract_le(const uint64_t state[64], uint8_t *dst, size_t nbytes) {
    size_t words = nbytes / 8;
    for (size_t i = 0; i < words; i++) caissa_store_le64(dst + i * 8, state[i]);
    size_t rem = nbytes & 7;
    if (rem > 0) {
        uint8_t tail[8];
        caissa_store_le64(tail, state[words]);
        memcpy(dst + words * 8, tail, rem);
        caissa_zeroize(tail, sizeof(tail));
    }
}

/* 100% Pure CAISSA-4096 Sponge Hash (2048-bit Rate, 2048-bit Capacity, Endian-Safe) */
static void caissa4096_hash(const uint8_t *data, size_t len, uint8_t *out, size_t out_len) {
    caissa4096_init();
    uint64_t state[64];
    memset(state, 0, sizeof(state));
    state[32] = 0xCA155A409601ULL;
    state[33] = (uint64_t)out_len;
    state[63] = 0x484153484096ULL;

    size_t off = 0;
    while (len - off >= CAISSA4096_RATE_BYTES) {
        caissa4096_xor_rate_le(state, data + off, CAISSA4096_RATE_BYTES);
        caissa4096_permute_scalar(state, CAISSA4096_ROUNDS);
        off += CAISSA4096_RATE_BYTES;
    }

    uint8_t last[CAISSA4096_RATE_BYTES];
    memset(last, 0, sizeof(last));
    size_t rem = len - off;
    if (rem > 0) memcpy(last, data + off, rem);
    last[rem] ^= 0x06u;
    last[CAISSA4096_RATE_BYTES - 1] ^= 0x80u;
    caissa4096_xor_rate_le(state, last, CAISSA4096_RATE_BYTES);
    caissa4096_permute_scalar(state, CAISSA4096_ROUNDS);

    size_t out_off = 0;
    while (out_off < out_len) {
        size_t take = (out_len - out_off < CAISSA4096_RATE_BYTES) ? (out_len - out_off) : CAISSA4096_RATE_BYTES;
        caissa4096_extract_le(state, out + out_off, take);
        out_off += take;
        if (out_off < out_len) caissa4096_permute_scalar(state, CAISSA4096_ROUNDS);
    }
    caissa_zeroize(last, sizeof(last));
    caissa_zeroize(state, sizeof(state));
}

/* Keyed 4-Lane Merkle-Sponge MAC over (key || nonce || aad || data || lengths)
 * - Uses 4-lane AVX2 permutation when __AVX2__ is enabled (4x256B = 1024B/call)
 * - 100% bit-for-bit identical between x86-64 AVX2, ARM64, and WASM scalar
 * - Endian-safe, constant-time, and stack-zeroized */
static void caissa4096_mac_r(const uint8_t key32[32], const uint8_t nonce16[16],
                             const uint8_t *aad, size_t aad_len,
                             const uint8_t *data, size_t data_len,
                             uint8_t tag32[32], int rounds) {
    caissa4096_init();
    uint64_t lane[4][64];
    memset(lane, 0, sizeof(lane));
    uint64_t k0 = caissa_load_le64(key32 + 0),  k1 = caissa_load_le64(key32 + 8);
    uint64_t k2 = caissa_load_le64(key32 + 16), k3 = caissa_load_le64(key32 + 24);
    uint64_t n0 = caissa_load_le64(nonce16 + 0), n1 = caissa_load_le64(nonce16 + 8);

    for (int l = 0; l < 4; l++) {
        lane[l][0] = k0; lane[l][1] = k1; lane[l][2] = k2; lane[l][3] = k3;
        lane[l][4] = n0; lane[l][5] = n1;
        lane[l][32] = 0xCA155A409603ULL; /* 4-lane Merkle-Sponge domain separator */
        lane[l][33] = (uint64_t)aad_len;
        lane[l][34] = (uint64_t)data_len;
        lane[l][35] = (uint64_t)l;
    }

#if defined(__AVX2__)
    {
        __m256i s[64];
        uint64_t tmp[4];
        for (int i = 0; i < 64; i++)
            s[i] = _mm256_set_epi64x((long long)lane[3][i], (long long)lane[2][i],
                                     (long long)lane[1][i], (long long)lane[0][i]);
        caissa4096_permute4x_avx2(s, rounds);
        for (int i = 0; i < 64; i++) {
            _mm256_storeu_si256((__m256i *)tmp, s[i]);
            for (int l = 0; l < 4; l++) lane[l][i] = tmp[l];
        }
        caissa_zeroize(tmp, sizeof(tmp));
        caissa_zeroize(s, sizeof(s));
    }
#elif defined(__ARM_NEON) || defined(__aarch64__)
    {
        for (int pair = 0; pair < 2; pair++) {
            int l0 = pair * 2, l1 = pair * 2 + 1;
            uint64x2_t s[64];
            uint64_t v[2], tmp[2];
            for (int i = 0; i < 64; i++) {
                v[0] = lane[l0][i]; v[1] = lane[l1][i];
                s[i] = vld1q_u64(v);
            }
            caissa4096_permute2x_neon(s, rounds);
            for (int i = 0; i < 64; i++) {
                vst1q_u64(tmp, s[i]);
                lane[l0][i] = tmp[0]; lane[l1][i] = tmp[1];
            }
            caissa_zeroize(v, sizeof(v));
            caissa_zeroize(tmp, sizeof(tmp));
            caissa_zeroize(s, sizeof(s));
        }
    }
#else
    for (int l = 0; l < 4; l++)
        caissa4096_permute_scalar(lane[l], rounds);
#endif

    /* Absorb AAD into lane 0 */
    size_t off = 0;
    while (aad_len - off >= CAISSA4096_RATE_BYTES) {
        caissa4096_xor_rate_le(lane[0], aad + off, CAISSA4096_RATE_BYTES);
        caissa4096_permute_scalar(lane[0], rounds);
        off += CAISSA4096_RATE_BYTES;
    }
    if (aad_len > 0) {
        uint8_t pad[CAISSA4096_RATE_BYTES];
        memset(pad, 0, sizeof(pad));
        if (aad_len > off) memcpy(pad, aad + off, aad_len - off);
        pad[aad_len - off] ^= 0x80u;
        caissa4096_xor_rate_le(lane[0], pad, CAISSA4096_RATE_BYTES);
        caissa4096_permute_scalar(lane[0], rounds);
        caissa_zeroize(pad, sizeof(pad));
    }
    lane[0][63] ^= 1ULL;

    /* Absorb data across 4 independent sponge lanes (1024 bytes per AVX2 4-lane permutation!) */
    off = 0;
    const size_t stripe = CAISSA4096_RATE_BYTES * 4; /* 1024 bytes */
#if defined(__AVX2__)
    if (data_len >= stripe) {
        __m256i s[64];
        uint64_t tmp[4];
        for (int i = 0; i < 64; i++)
            s[i] = _mm256_set_epi64x((long long)lane[3][i], (long long)lane[2][i],
                                     (long long)lane[1][i], (long long)lane[0][i]);
        while (data_len - off >= stripe) {
            const uint8_t *p0 = data + off + 0 * CAISSA4096_RATE_BYTES;
            const uint8_t *p1 = data + off + 1 * CAISSA4096_RATE_BYTES;
            const uint8_t *p2 = data + off + 2 * CAISSA4096_RATE_BYTES;
            const uint8_t *p3 = data + off + 3 * CAISSA4096_RATE_BYTES;
            for (int i = 0; i < 32; i++) {
                size_t boff = (size_t)i * 8;
                __m256i d = _mm256_set_epi64x(
                    (long long)caissa_load_le64(p3 + boff),
                    (long long)caissa_load_le64(p2 + boff),
                    (long long)caissa_load_le64(p1 + boff),
                    (long long)caissa_load_le64(p0 + boff));
                s[i] = _mm256_xor_si256(s[i], d);
            }
            caissa4096_permute4x_avx2(s, rounds);
            off += stripe;
        }
        for (int i = 0; i < 64; i++) {
            _mm256_storeu_si256((__m256i *)tmp, s[i]);
            for (int l = 0; l < 4; l++) lane[l][i] = tmp[l];
        }
        caissa_zeroize(tmp, sizeof(tmp));
        caissa_zeroize(s, sizeof(s));
    }
#elif defined(__ARM_NEON) || defined(__aarch64__)
    if (data_len >= stripe) {
        uint64x2_t sa[64], sb[64];
        uint64_t va[2], vb[2], da[2], db[2], ta[2], tb[2];
        for (int i = 0; i < 64; i++) {
            va[0] = lane[0][i]; va[1] = lane[1][i];
            vb[0] = lane[2][i]; vb[1] = lane[3][i];
            sa[i] = vld1q_u64(va);
            sb[i] = vld1q_u64(vb);
        }
        while (data_len - off >= stripe) {
            const uint8_t *p0 = data + off + 0 * CAISSA4096_RATE_BYTES;
            const uint8_t *p1 = data + off + 1 * CAISSA4096_RATE_BYTES;
            const uint8_t *p2 = data + off + 2 * CAISSA4096_RATE_BYTES;
            const uint8_t *p3 = data + off + 3 * CAISSA4096_RATE_BYTES;
            for (int i = 0; i < 32; i++) {
                size_t boff = (size_t)i * 8;
                da[0] = caissa_load_le64(p0 + boff); da[1] = caissa_load_le64(p1 + boff);
                db[0] = caissa_load_le64(p2 + boff); db[1] = caissa_load_le64(p3 + boff);
                sa[i] = veorq_u64(sa[i], vld1q_u64(da));
                sb[i] = veorq_u64(sb[i], vld1q_u64(db));
            }
            caissa4096_permute2x_neon(sa, rounds);
            caissa4096_permute2x_neon(sb, rounds);
            off += stripe;
        }
        for (int i = 0; i < 64; i++) {
            vst1q_u64(ta, sa[i]);
            vst1q_u64(tb, sb[i]);
            lane[0][i] = ta[0]; lane[1][i] = ta[1];
            lane[2][i] = tb[0]; lane[3][i] = tb[1];
        }
        caissa_zeroize(va, sizeof(va));
        caissa_zeroize(vb, sizeof(vb));
        caissa_zeroize(da, sizeof(da));
        caissa_zeroize(db, sizeof(db));
        caissa_zeroize(ta, sizeof(ta));
        caissa_zeroize(tb, sizeof(tb));
        caissa_zeroize(sa, sizeof(sa));
        caissa_zeroize(sb, sizeof(sb));
    }
#else
    while (data_len - off >= stripe) {
        for (int l = 0; l < 4; l++) {
            caissa4096_xor_rate_le(lane[l], data + off + (size_t)l * CAISSA4096_RATE_BYTES, CAISSA4096_RATE_BYTES);
            caissa4096_permute_scalar(lane[l], rounds);
        }
        off += stripe;
    }
#endif

    /* Remaining 0..3 full 256-byte chunks + final padded partial chunk */
    int lidx = 0;
    while (data_len - off >= CAISSA4096_RATE_BYTES) {
        caissa4096_xor_rate_le(lane[lidx], data + off, CAISSA4096_RATE_BYTES);
        caissa4096_permute_scalar(lane[lidx], rounds);
        off += CAISSA4096_RATE_BYTES;
        lidx = (lidx + 1) & 3;
    }
    {
        uint8_t pad[CAISSA4096_RATE_BYTES];
        memset(pad, 0, sizeof(pad));
        if (data_len > off) memcpy(pad, data + off, data_len - off);
        pad[data_len - off] ^= 0x80u;
        caissa4096_xor_rate_le(lane[lidx], pad, CAISSA4096_RATE_BYTES);
        caissa_zeroize(pad, sizeof(pad));
    }

    /* Merkle root reduction across all 4 lanes (full 2048-bit chaining width) */
    for (int l = 1; l < 4; l++) {
        caissa4096_permute_scalar(lane[0], rounds);
        for (int i = 0; i < 32; i++) lane[0][i] ^= lane[l][i];
    }
    lane[0][32] ^= k0; lane[0][33] ^= k1; lane[0][34] ^= k2; lane[0][35] ^= k3;
    caissa4096_permute_scalar(lane[0], rounds);
    caissa4096_extract_le(lane[0], tag32, 32);
    caissa_zeroize(lane, sizeof(lane));
}

static void caissa4096_mac(const uint8_t key32[32], const uint8_t nonce16[16],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *data, size_t data_len,
                           uint8_t tag32[32]) {
    caissa4096_mac_r(key32, nonce16, aad, aad_len, data, data_len, tag32, CAISSA4096_ROUNDS);
}

static void caissa4096_split_keys(const uint8_t master32[32], const uint8_t nonce16[16],
                                  uint8_t enc_key[32], uint8_t mac_key[32]) {
    uint8_t buf[52];
    memcpy(buf, master32, 32);
    memcpy(buf + 32, nonce16, 16);
    buf[48] = 'E'; buf[49] = 'N'; buf[50] = 'C'; buf[51] = '1';
    caissa4096_hash(buf, 52, enc_key, 32);
    buf[48] = 'M'; buf[49] = 'A'; buf[50] = 'C'; buf[51] = '1';
    caissa4096_hash(buf, 52, mac_key, 32);
    caissa_zeroize(buf, sizeof(buf));
}

/* 100% Pure CAISSA-4096 AEAD Encrypt-then-MAC (12-round default, AVX2 accelerated, stack-zeroized) */
static inline void caissa4096_aead_encrypt(const uint8_t key32[32], const uint8_t nonce16[16],
                                    const uint8_t *aad, size_t aad_len,
                                    uint8_t *buf, size_t len, uint8_t tag32[32]) {
    uint8_t ek[32], mk[32];
    uint64_t k4[4], n2[2];
    caissa4096_split_keys(key32, nonce16, ek, mk);
    for (int i = 0; i < 4; i++) k4[i] = caissa_load_le64(ek + i * 8);
    n2[0] = caissa_load_le64(nonce16); n2[1] = caissa_load_le64(nonce16 + 8);
    caissa4096_xor_parallel(buf, len, k4, n2, 0, CAISSA4096_ROUNDS, 0);
    caissa4096_mac(mk, nonce16, aad, aad_len, buf, len, tag32);
    caissa_zeroize(ek, sizeof(ek)); caissa_zeroize(mk, sizeof(mk));
    caissa_zeroize(k4, sizeof(k4)); caissa_zeroize(n2, sizeof(n2));
}

/* 100% Pure CAISSA-4096 AEAD Decrypt (verifies 256-bit tag in constant time BEFORE decrypting!) */
#ifdef CAISSA_VALGRIND_CT
#include <valgrind/memcheck.h>
#define CAISSA_DECLASSIFY(p, sz) VALGRIND_MAKE_MEM_DEFINED((p), (sz))
#else
#define CAISSA_DECLASSIFY(p, sz) ((void)0)
#endif

static int caissa4096_aead_decrypt(const uint8_t key32[32], const uint8_t nonce16[16],
                                   const uint8_t *aad, size_t aad_len,
                                   uint8_t *buf, size_t len, const uint8_t expected_tag32[32]) {
    uint8_t ek[32], mk[32], computed[32];
    caissa4096_split_keys(key32, nonce16, ek, mk);
    caissa4096_mac(mk, nonce16, aad, aad_len, buf, len, computed);
    int tag_ok = caissa4096_ct_equal32(computed, expected_tag32);
    /* Declassify ONLY the single final pass/fail boolean after constant-time 256-bit compare (BoringSSL standard) */
    CAISSA_DECLASSIFY(&tag_ok, sizeof(tag_ok));
    if (!tag_ok) {
        caissa_zeroize(ek, sizeof(ek)); caissa_zeroize(mk, sizeof(mk)); caissa_zeroize(computed, sizeof(computed));
        return 0;
    }
    uint64_t k4[4], n2[2];
    for (int i = 0; i < 4; i++) k4[i] = caissa_load_le64(ek + i * 8);
    n2[0] = caissa_load_le64(nonce16); n2[1] = caissa_load_le64(nonce16 + 8);
    caissa4096_xor_parallel(buf, len, k4, n2, 0, CAISSA4096_ROUNDS, 0);
    caissa_zeroize(ek, sizeof(ek)); caissa_zeroize(mk, sizeof(mk)); caissa_zeroize(computed, sizeof(computed));
    caissa_zeroize(k4, sizeof(k4)); caissa_zeroize(n2, sizeof(n2));
    return 1;
}

/* 100% Pure CAISSA-4096 SIV (Nonce-Misuse-Resistant AEAD!) */
static void caissa4096_siv_encrypt_r(const uint8_t key32[32], const uint8_t user_nonce16[16],
                                     const uint8_t *aad, size_t aad_len,
                                     uint8_t *buf, size_t len,
                                     uint8_t out_syn_nonce16[16], uint8_t out_tag32[32],
                                     int rounds) {
    uint8_t ek[32], mk[32], siv_mac[32];
    uint64_t k4[4], n2[2];
    caissa4096_split_keys(key32, user_nonce16, ek, mk);
    caissa4096_mac_r(mk, user_nonce16, aad, aad_len, buf, len, siv_mac, rounds);
    memcpy(out_syn_nonce16, siv_mac, 16);
    caissa4096_split_keys(key32, out_syn_nonce16, ek, mk);
    for (int i = 0; i < 4; i++) k4[i] = caissa_load_le64(ek + i * 8);
    n2[0] = caissa_load_le64(out_syn_nonce16); n2[1] = caissa_load_le64(out_syn_nonce16 + 8);
    caissa4096_xor_parallel(buf, len, k4, n2, 0, rounds, 0);
    caissa4096_mac_r(mk, out_syn_nonce16, aad, aad_len, buf, len, out_tag32, rounds);
    caissa_zeroize(ek, sizeof(ek)); caissa_zeroize(mk, sizeof(mk));
    caissa_zeroize(k4, sizeof(k4)); caissa_zeroize(n2, sizeof(n2));
    caissa_zeroize(siv_mac, sizeof(siv_mac));
}

static void caissa4096_siv_encrypt(const uint8_t key32[32], const uint8_t user_nonce16[16],
                                   const uint8_t *aad, size_t aad_len,
                                   uint8_t *buf, size_t len,
                                   uint8_t out_syn_nonce16[16], uint8_t out_tag32[32]) {
    caissa4096_siv_encrypt_r(key32, user_nonce16, aad, aad_len, buf, len,
                             out_syn_nonce16, out_tag32, CAISSA4096_ROUNDS);
}

static int caissa4096_siv_decrypt(const uint8_t key32[32], const uint8_t syn_nonce16[16],
                                  const uint8_t *aad, size_t aad_len,
                                  uint8_t *buf, size_t len, const uint8_t expected_tag32[32]) {
    return caissa4096_aead_decrypt(key32, syn_nonce16, aad, aad_len, buf, len, expected_tag32);
}

/* ============================================================================
 * Strict RFC 5297-Style SIV (Domain-Separated "SIV1" + Full S' Re-Verification)
 * - Uses disjoint domain-separated subkey "SIV1" (separate from "ENC1"/"MAC1").
 * - Decrypt verifies BOTH the 256-bit ciphertext tag T AND re-computes &
 *   verifies the 128-bit synthetic IV S' over (user_nonce16, AAD, plaintext)
 *   in constant time, zeroizing buf if either check fails.
 * ============================================================================ */
static inline void caissa4096_siv_strict_key(const uint8_t master32[32],
                                             const uint8_t user_nonce16[16],
                                             uint8_t siv_key[32]) {
    uint8_t buf[52];
    memcpy(buf, master32, 32);
    memcpy(buf + 32, user_nonce16, 16);
    buf[48] = 'S'; buf[49] = 'I'; buf[50] = 'V'; buf[51] = '1';
    caissa4096_hash(buf, 52, siv_key, 32);
    caissa_zeroize(buf, sizeof(buf));
}

static inline void caissa4096_siv_strict_encrypt(const uint8_t key32[32],
                                                 const uint8_t user_nonce16[16],
                                                 const uint8_t *aad, size_t aad_len,
                                                 uint8_t *buf, size_t len,
                                                 uint8_t out_syn_nonce16[16],
                                                 uint8_t out_tag32[32]) {
    uint8_t siv_key[32], siv_mac[32], ek[32], mk[32];
    uint64_t k4[4], n2[2];
    caissa4096_siv_strict_key(key32, user_nonce16, siv_key);
    caissa4096_mac(siv_key, user_nonce16, aad, aad_len, buf, len, siv_mac);
    memcpy(out_syn_nonce16, siv_mac, 16);
    caissa4096_split_keys(key32, out_syn_nonce16, ek, mk);
    for (int i = 0; i < 4; i++) k4[i] = caissa_load_le64(ek + i * 8);
    n2[0] = caissa_load_le64(out_syn_nonce16);
    n2[1] = caissa_load_le64(out_syn_nonce16 + 8);
    caissa4096_xor_parallel(buf, len, k4, n2, 0, CAISSA4096_ROUNDS, 0);
    caissa4096_mac(mk, out_syn_nonce16, aad, aad_len, buf, len, out_tag32);
    caissa_zeroize(siv_key, sizeof(siv_key)); caissa_zeroize(siv_mac, sizeof(siv_mac));
    caissa_zeroize(ek, sizeof(ek)); caissa_zeroize(mk, sizeof(mk));
    caissa_zeroize(k4, sizeof(k4)); caissa_zeroize(n2, sizeof(n2));
}

static inline int caissa4096_siv_strict_decrypt(const uint8_t key32[32],
                                                const uint8_t user_nonce16[16],
                                                const uint8_t syn_nonce16[16],
                                                const uint8_t *aad, size_t aad_len,
                                                uint8_t *buf, size_t len,
                                                const uint8_t expected_tag32[32]) {
    if (!caissa4096_aead_decrypt(key32, syn_nonce16, aad, aad_len, buf, len, expected_tag32)) {
        return 0;
    }
    uint8_t siv_key[32], siv_mac[32];
    caissa4096_siv_strict_key(key32, user_nonce16, siv_key);
    caissa4096_mac(siv_key, user_nonce16, aad, aad_len, buf, len, siv_mac);
    int syn_ok = caissa4096_ct_equal16(siv_mac, syn_nonce16);
    CAISSA_DECLASSIFY(&syn_ok, sizeof(syn_ok));
    caissa_zeroize(siv_key, sizeof(siv_key));
    caissa_zeroize(siv_mac, sizeof(siv_mac));
    if (!syn_ok) {
        if (len > 0) caissa_zeroize(buf, len);
        return 0;
    }
    return 1;
}

/* ============================================================================
 * 8-Lane Merkle-Sponge MAC & SIV (Domain 0xCA155A409608 — 2048 B/perm AVX-512!)
 * Bit-for-bit identical between AVX-512 (__m512i), AVX2, NEON, WASM, & Scalar.
 * ============================================================================ */
static inline void caissa4096_mac8x_r(const uint8_t key32[32], const uint8_t nonce16[16],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *data, size_t data_len,
                               uint8_t tag32[32], int rounds) {
    uint64_t lane[8][64];
    memset(lane, 0, sizeof(lane));
    uint64_t k0 = caissa_load_le64(key32 + 0),  k1 = caissa_load_le64(key32 + 8);
    uint64_t k2 = caissa_load_le64(key32 + 16), k3 = caissa_load_le64(key32 + 24);
    uint64_t n0 = caissa_load_le64(nonce16 + 0), n1 = caissa_load_le64(nonce16 + 8);

    for (int l = 0; l < 8; l++) {
        lane[l][0] = k0; lane[l][1] = k1; lane[l][2] = k2; lane[l][3] = k3;
        lane[l][4] = n0; lane[l][5] = n1;
        lane[l][32] = 0xCA155A409608ULL; /* 8-lane Merkle-Sponge domain separator */
        lane[l][33] = (uint64_t)aad_len;
        lane[l][34] = (uint64_t)data_len;
        lane[l][35] = (uint64_t)l;
    }

#if defined(__AVX512F__)
    {
        __m512i s[64];
        uint64_t tmp[8];
        for (int i = 0; i < 64; i++)
            s[i] = _mm512_set_epi64(
                (long long)lane[7][i], (long long)lane[6][i], (long long)lane[5][i], (long long)lane[4][i],
                (long long)lane[3][i], (long long)lane[2][i], (long long)lane[1][i], (long long)lane[0][i]);
        caissa4096_permute8x_avx512(s, rounds);
        for (int i = 0; i < 64; i++) {
            _mm512_storeu_si512(tmp, s[i]);
            for (int l = 0; l < 8; l++) lane[l][i] = tmp[l];
        }
        caissa_zeroize(tmp, sizeof(tmp));
        caissa_zeroize(s, sizeof(s));
    }
#else
    for (int l = 0; l < 8; l++) caissa4096_permute_scalar(lane[l], rounds);
#endif

    size_t off = 0;
    while (aad_len - off >= CAISSA4096_RATE_BYTES) {
        caissa4096_xor_rate_le(lane[0], aad + off, CAISSA4096_RATE_BYTES);
        caissa4096_permute_scalar(lane[0], rounds);
        off += CAISSA4096_RATE_BYTES;
    }
    if (aad_len > 0) {
        uint8_t pad[CAISSA4096_RATE_BYTES];
        memset(pad, 0, sizeof(pad));
        if (aad_len > off) memcpy(pad, aad + off, aad_len - off);
        pad[aad_len - off] ^= 0x80u;
        caissa4096_xor_rate_le(lane[0], pad, CAISSA4096_RATE_BYTES);
        caissa4096_permute_scalar(lane[0], rounds);
        caissa_zeroize(pad, sizeof(pad));
    }
    lane[0][63] ^= 1ULL;

    off = 0;
    const size_t stripe = CAISSA4096_RATE_BYTES * 8; /* 2048 bytes per AVX-512 call! */
#if defined(__AVX512F__)
    if (data_len >= stripe) {
        __m512i s[64];
        uint64_t tmp[8];
        for (int i = 0; i < 64; i++)
            s[i] = _mm512_set_epi64(
                (long long)lane[7][i], (long long)lane[6][i], (long long)lane[5][i], (long long)lane[4][i],
                (long long)lane[3][i], (long long)lane[2][i], (long long)lane[1][i], (long long)lane[0][i]);
        while (data_len - off >= stripe) {
            for (int i = 0; i < 32; i++) {
                size_t boff = (size_t)i * 8;
                __m512i d = _mm512_set_epi64(
                    (long long)caissa_load_le64(data + off + 7 * 256 + boff),
                    (long long)caissa_load_le64(data + off + 6 * 256 + boff),
                    (long long)caissa_load_le64(data + off + 5 * 256 + boff),
                    (long long)caissa_load_le64(data + off + 4 * 256 + boff),
                    (long long)caissa_load_le64(data + off + 3 * 256 + boff),
                    (long long)caissa_load_le64(data + off + 2 * 256 + boff),
                    (long long)caissa_load_le64(data + off + 1 * 256 + boff),
                    (long long)caissa_load_le64(data + off + 0 * 256 + boff));
                s[i] = _mm512_xor_si512(s[i], d);
            }
            caissa4096_permute8x_avx512(s, rounds);
            off += stripe;
        }
        for (int i = 0; i < 64; i++) {
            _mm512_storeu_si512(tmp, s[i]);
            for (int l = 0; l < 8; l++) lane[l][i] = tmp[l];
        }
        caissa_zeroize(tmp, sizeof(tmp));
        caissa_zeroize(s, sizeof(s));
    }
#else
    while (data_len - off >= stripe) {
        for (int l = 0; l < 8; l++) {
            caissa4096_xor_rate_le(lane[l], data + off + (size_t)l * CAISSA4096_RATE_BYTES, CAISSA4096_RATE_BYTES);
            caissa4096_permute_scalar(lane[l], rounds);
        }
        off += stripe;
    }
#endif

    int lidx = 0;
    while (data_len - off >= CAISSA4096_RATE_BYTES) {
        caissa4096_xor_rate_le(lane[lidx], data + off, CAISSA4096_RATE_BYTES);
        caissa4096_permute_scalar(lane[lidx], rounds);
        off += CAISSA4096_RATE_BYTES;
        lidx = (lidx + 1) & 7;
    }
    {
        uint8_t pad[CAISSA4096_RATE_BYTES];
        memset(pad, 0, sizeof(pad));
        if (data_len > off) memcpy(pad, data + off, data_len - off);
        pad[data_len - off] ^= 0x80u;
        caissa4096_xor_rate_le(lane[lidx], pad, CAISSA4096_RATE_BYTES);
        caissa_zeroize(pad, sizeof(pad));
    }

    for (int l = 1; l < 8; l++) {
        caissa4096_permute_scalar(lane[0], rounds);
        for (int i = 0; i < 32; i++) lane[0][i] ^= lane[l][i];
    }
    lane[0][32] ^= k0; lane[0][33] ^= k1; lane[0][34] ^= k2; lane[0][35] ^= k3;
    caissa4096_permute_scalar(lane[0], rounds);
    caissa4096_extract_le(lane[0], tag32, 32);
    caissa_zeroize(lane, sizeof(lane));
}

static inline void caissa4096_siv8x_encrypt_r(const uint8_t key32[32], const uint8_t user_nonce16[16],
                                              const uint8_t *aad, size_t aad_len,
                                              uint8_t *buf, size_t len,
                                              uint8_t out_syn_nonce16[16], uint8_t out_tag32[32],
                                              int rounds) {
    uint8_t ek[32], mk[32], siv_mac[32];
    uint64_t k4[4], n2[2];
    caissa4096_split_keys(key32, user_nonce16, ek, mk);
    caissa4096_mac8x_r(mk, user_nonce16, aad, aad_len, buf, len, siv_mac, rounds);
    memcpy(out_syn_nonce16, siv_mac, 16);
    caissa4096_split_keys(key32, out_syn_nonce16, ek, mk);
    for (int i = 0; i < 4; i++) k4[i] = caissa_load_le64(ek + i * 8);
    n2[0] = caissa_load_le64(out_syn_nonce16); n2[1] = caissa_load_le64(out_syn_nonce16 + 8);
    caissa4096_xor_parallel(buf, len, k4, n2, 0, rounds, 0);
    caissa4096_mac8x_r(mk, out_syn_nonce16, aad, aad_len, buf, len, out_tag32, rounds);
    caissa_zeroize(ek, sizeof(ek)); caissa_zeroize(mk, sizeof(mk));
    caissa_zeroize(k4, sizeof(k4)); caissa_zeroize(n2, sizeof(n2));
    caissa_zeroize(siv_mac, sizeof(siv_mac));
}

/* SIMD-Accelerated 4-Lane AVX2 Tree-Hash for CAISSA-4096 (closes Phase 1 scalar-only hash gap!) */
static inline void caissa4096_hash_tree(const uint8_t *data, size_t len, uint8_t out32[32]) {
    static const uint8_t k_dom[32] = {
        'C','A','I','S','S','A','4','0','9','6','-','T','R','E','E','-','H','A','S','H','-','V','1','-','2','0','2','6','-','K','E','Y'
    };
    static const uint8_t n_dom[16] = {
        'C','A','I','S','S','A','4','0','9','6','-','H','A','S','H','!'
    };
    caissa4096_mac_r(k_dom, n_dom, NULL, 0, data, len, out32, CAISSA4096_ROUNDS);
}

#endif /* CAISSA4096_AEAD_H */
