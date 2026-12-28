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

/* Constant-time 32-byte tag comparison (zero secret-dependent branches!) */
static int caissa4096_ct_equal32(const uint8_t a[32], const uint8_t b[32]) {
    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return (int)(((uint32_t)(diff - 1u)) >> 31);
}

static inline void caissa4096_xor_rate_le(uint64_t state[64], const uint8_t *blk, size_t nbytes) {
    size_t words = nbytes / 8;
    for (size_t i = 0; i < words; i++) state[i] ^= caissa_load_le64(blk + i * 8);
    size_t rem = nbytes & 7;
    if (rem > 0) {
        uint8_t tail[8] = {0};
        memcpy(tail, blk + words * 8, rem);
        state[words] ^= caissa_load_le64(tail);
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

/* Keyed Sponge MAC over (key || nonce || aad || data || lengths) — Endian-Safe & Zeroized */
static void caissa4096_mac(const uint8_t key32[32], const uint8_t nonce16[16],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *data, size_t data_len,
                           uint8_t tag32[32]) {
    caissa4096_init();
    uint64_t state[64];
    memset(state, 0, sizeof(state));
    for (int i = 0; i < 4; i++) state[i] = caissa_load_le64(key32 + i * 8);
    state[4] = caissa_load_le64(nonce16);
    state[5] = caissa_load_le64(nonce16 + 8);
    state[32] = 0xCA155A409602ULL;
    state[33] = (uint64_t)aad_len;
    state[34] = (uint64_t)data_len;
    caissa4096_permute_scalar(state, CAISSA4096_ROUNDS);

    size_t off = 0;
    while (aad_len - off >= CAISSA4096_RATE_BYTES) {
        caissa4096_xor_rate_le(state, aad + off, CAISSA4096_RATE_BYTES);
        caissa4096_permute_scalar(state, CAISSA4096_ROUNDS);
        off += CAISSA4096_RATE_BYTES;
    }
    if (aad_len > 0) {
        uint8_t pad[CAISSA4096_RATE_BYTES];
        memset(pad, 0, sizeof(pad));
        memcpy(pad, aad + off, aad_len - off);
        pad[aad_len - off] ^= 0x80u;
        caissa4096_xor_rate_le(state, pad, CAISSA4096_RATE_BYTES);
        caissa4096_permute_scalar(state, CAISSA4096_ROUNDS);
        caissa_zeroize(pad, sizeof(pad));
    }
    state[63] ^= 1ULL;

    off = 0;
    while (data_len - off >= CAISSA4096_RATE_BYTES) {
        caissa4096_xor_rate_le(state, data + off, CAISSA4096_RATE_BYTES);
        caissa4096_permute_scalar(state, CAISSA4096_ROUNDS);
        off += CAISSA4096_RATE_BYTES;
    }
    {
        uint8_t pad[CAISSA4096_RATE_BYTES];
        memset(pad, 0, sizeof(pad));
        if (data_len > off) memcpy(pad, data + off, data_len - off);
        pad[data_len - off] ^= 0x80u;
        caissa4096_xor_rate_le(state, pad, CAISSA4096_RATE_BYTES);
        caissa_zeroize(pad, sizeof(pad));
    }

    for (int i = 0; i < 4; i++) state[32 + i] ^= caissa_load_le64(key32 + i * 8);
    caissa4096_permute_scalar(state, CAISSA4096_ROUNDS);
    caissa4096_extract_le(state, tag32, 32);
    caissa_zeroize(state, sizeof(state));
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
static void caissa4096_aead_encrypt(const uint8_t key32[32], const uint8_t nonce16[16],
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
static void caissa4096_siv_encrypt(const uint8_t key32[32], const uint8_t user_nonce16[16],
                                   const uint8_t *aad, size_t aad_len,
                                   uint8_t *buf, size_t len,
                                   uint8_t out_syn_nonce16[16], uint8_t out_tag32[32]) {
    uint8_t ek[32], mk[32], siv_mac[32];
    caissa4096_split_keys(key32, user_nonce16, ek, mk);
    caissa4096_mac(mk, user_nonce16, aad, aad_len, buf, len, siv_mac);
    memcpy(out_syn_nonce16, siv_mac, 16);
    caissa4096_aead_encrypt(key32, out_syn_nonce16, aad, aad_len, buf, len, out_tag32);
    caissa_zeroize(ek, sizeof(ek)); caissa_zeroize(mk, sizeof(mk)); caissa_zeroize(siv_mac, sizeof(siv_mac));
}

static int caissa4096_siv_decrypt(const uint8_t key32[32], const uint8_t syn_nonce16[16],
                                  const uint8_t *aad, size_t aad_len,
                                  uint8_t *buf, size_t len, const uint8_t expected_tag32[32]) {
    return caissa4096_aead_decrypt(key32, syn_nonce16, aad, aad_len, buf, len, expected_tag32);
}

#endif /* CAISSA4096_AEAD_H */
