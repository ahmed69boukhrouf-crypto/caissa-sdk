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

/* 100% Pure CAISSA-4096 Sponge Hash (2048-bit Rate, 2048-bit Capacity) */
static void caissa4096_hash(const uint8_t *data, size_t len, uint8_t *out, size_t out_len) {
    caissa4096_init();
    uint64_t state[64];
    memset(state, 0, sizeof(state));
    state[32] = 0xCA155A409601ULL;
    state[33] = (uint64_t)out_len;
    state[63] = 0x484153484096ULL;

    uint8_t *sb = (uint8_t *)state;
    size_t off = 0;
    while (len - off >= CAISSA4096_RATE_BYTES) {
        for (size_t i = 0; i < CAISSA4096_RATE_BYTES; i++) sb[i] ^= data[off + i];
        caissa4096_permute_scalar(state, CAISSA4096_ROUNDS);
        off += CAISSA4096_RATE_BYTES;
    }

    uint8_t last[CAISSA4096_RATE_BYTES];
    memset(last, 0, sizeof(last));
    size_t rem = len - off;
    if (rem > 0) memcpy(last, data + off, rem);
    last[rem] ^= 0x06u;
    last[CAISSA4096_RATE_BYTES - 1] ^= 0x80u;
    for (size_t i = 0; i < CAISSA4096_RATE_BYTES; i++) sb[i] ^= last[i];
    caissa4096_permute_scalar(state, CAISSA4096_ROUNDS);

    size_t out_off = 0;
    while (out_off < out_len) {
        size_t take = (out_len - out_off < CAISSA4096_RATE_BYTES) ? (out_len - out_off) : CAISSA4096_RATE_BYTES;
        memcpy(out + out_off, sb, take);
        out_off += take;
        if (out_off < out_len) caissa4096_permute_scalar(state, CAISSA4096_ROUNDS);
    }
}

/* Keyed Sponge MAC over (key || nonce || aad || data || lengths) */
static void caissa4096_mac(const uint8_t key32[32], const uint8_t nonce16[16],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *data, size_t data_len,
                           uint8_t tag32[32]) {
    caissa4096_init();
    uint64_t state[64];
    memset(state, 0, sizeof(state));
    uint8_t *sb = (uint8_t *)state;
    memcpy(sb, key32, 32);
    memcpy(sb + 32, nonce16, 16);
    state[32] = 0xCA155A409602ULL;
    state[33] = (uint64_t)aad_len;
    state[34] = (uint64_t)data_len;
    caissa4096_permute_scalar(state, CAISSA4096_ROUNDS);

    /* Absorb AAD */
    size_t off = 0;
    while (aad_len - off >= CAISSA4096_RATE_BYTES) {
        for (size_t i = 0; i < CAISSA4096_RATE_BYTES; i++) sb[i] ^= aad[off + i];
        caissa4096_permute_scalar(state, CAISSA4096_ROUNDS);
        off += CAISSA4096_RATE_BYTES;
    }
    if (aad_len > 0) {
        for (size_t i = 0; i < aad_len - off; i++) sb[i] ^= aad[off + i];
        sb[aad_len - off] ^= 0x80u;
        caissa4096_permute_scalar(state, CAISSA4096_ROUNDS);
    }
    state[63] ^= 1ULL;

    /* Absorb Data */
    off = 0;
    while (data_len - off >= CAISSA4096_RATE_BYTES) {
        for (size_t i = 0; i < CAISSA4096_RATE_BYTES; i++) sb[i] ^= data[off + i];
        caissa4096_permute_scalar(state, CAISSA4096_ROUNDS);
        off += CAISSA4096_RATE_BYTES;
    }
    for (size_t i = 0; i < data_len - off; i++) sb[i] ^= data[off + i];
    sb[data_len - off] ^= 0x80u;

    /* Re-absorb key into hidden capacity before squeezing 256-bit tag */
    for (int i = 0; i < 32; i++) sb[CAISSA4096_RATE_BYTES + i] ^= key32[i];
    caissa4096_permute_scalar(state, CAISSA4096_ROUNDS);
    memcpy(tag32, sb, 32);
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
}

/* 100% Pure CAISSA-4096 AEAD Encrypt-then-MAC (AVX2 accelerated!) */
static void caissa4096_aead_encrypt(const uint8_t key32[32], const uint8_t nonce16[16],
                                    const uint8_t *aad, size_t aad_len,
                                    uint8_t *buf, size_t len, uint8_t tag32[32]) {
    uint8_t ek[32], mk[32];
    caissa4096_split_keys(key32, nonce16, ek, mk);
    uint64_t k4[4], n2[2];
    memcpy(k4, ek, 32); memcpy(n2, nonce16, 16);
    caissa4096_xor_parallel(buf, len, k4, n2, 0, CAISSA4096_ROUNDS, 0);
    caissa4096_mac(mk, nonce16, aad, aad_len, buf, len, tag32);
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
    if (!tag_ok) return 0;
    uint64_t k4[4], n2[2];
    memcpy(k4, ek, 32); memcpy(n2, nonce16, 16);
    caissa4096_xor_parallel(buf, len, k4, n2, 0, CAISSA4096_ROUNDS, 0);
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
}

static int caissa4096_siv_decrypt(const uint8_t key32[32], const uint8_t syn_nonce16[16],
                                  const uint8_t *aad, size_t aad_len,
                                  uint8_t *buf, size_t len, const uint8_t expected_tag32[32]) {
    return caissa4096_aead_decrypt(key32, syn_nonce16, aad, aad_len, buf, len, expected_tag32);
}

#endif /* CAISSA4096_AEAD_H */
