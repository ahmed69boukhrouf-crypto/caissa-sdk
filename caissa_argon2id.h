/* ============================================================================
 * caissa_argon2id.h — Freestanding C99 Argon2id (RFC 9106) + BLAKE2b (RFC 7693)
 * Dual-licensed: AGPL-3.0-only / Commercial
 * Zero external dependencies | Zero malloc (caller-supplied workspace) |
 * Works identically on x86-64, ARM64, and wasm32 -nostdlib!
 * ============================================================================ */
#ifndef CAISSA_ARGON2ID_H
#define CAISSA_ARGON2ID_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

static void caissa_a2_zeroize(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) *p++ = 0;
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#endif
}

static inline uint32_t caissa_a2_load32(const uint8_t *p) {
    return ((uint32_t)p[0])       | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline void caissa_a2_store32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v);       p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static inline uint64_t caissa_a2_load64(const uint8_t *p) {
    return ((uint64_t)caissa_a2_load32(p)) | ((uint64_t)caissa_a2_load32(p + 4) << 32);
}
static inline void caissa_a2_store64(uint8_t *p, uint64_t v) {
    caissa_a2_store32(p, (uint32_t)v);
    caissa_a2_store32(p + 4, (uint32_t)(v >> 32));
}
static inline uint64_t caissa_a2_rotr64(uint64_t x, unsigned n) {
    return (x >> n) | (x << (64u - n));
}

/* --- Minimal Freestanding BLAKE2b (RFC 7693, unkeyed, 1..64 byte digest) --- */
typedef struct {
    uint64_t h[8];
    uint64_t t[2];
    uint8_t  buf[128];
    size_t   buflen;
    size_t   outlen;
} caissa_blake2b_ctx;

static const uint64_t CAISSA_B2B_IV[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
    0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
    0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
};

static const uint8_t CAISSA_B2B_SIGMA[12][16] = {
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15},
    {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3},
    {11, 8,12, 0, 5, 2,15,13,10,14, 3, 6, 7, 1, 9, 4},
    { 7, 9, 3, 1,13,12,11,14, 2, 6, 5,10, 4, 0,15, 8},
    { 9, 0, 5, 7, 2, 4,10,15,14, 1,11,12, 6, 8, 3,13},
    { 2,12, 6,10, 0,11, 8, 3, 4,13, 7, 5,15,14, 1, 9},
    {12, 5, 1,15,14,13, 4,10, 0, 7, 6, 3, 9, 2, 8,11},
    {13,11, 7,14,12, 1, 3, 9, 5, 0,15, 4, 8, 6, 2,10},
    { 6,15,14, 9,11, 3, 0, 8,12, 2,13, 7, 1, 4,10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5,15,11, 9,14, 3,12,13, 0},
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15},
    {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3}
};

#define CAISSA_B2B_G(r, i, a, b, c, d) do { \
    (a) = (a) + (b) + m[CAISSA_B2B_SIGMA[r][2*(i)+0]]; \
    (d) = caissa_a2_rotr64((d) ^ (a), 32); \
    (c) = (c) + (d); \
    (b) = caissa_a2_rotr64((b) ^ (c), 24); \
    (a) = (a) + (b) + m[CAISSA_B2B_SIGMA[r][2*(i)+1]]; \
    (d) = caissa_a2_rotr64((d) ^ (a), 16); \
    (c) = (c) + (d); \
    (b) = caissa_a2_rotr64((b) ^ (c), 63); \
} while (0)

static void caissa_blake2b_compress(caissa_blake2b_ctx *S, const uint8_t block[128], int last) {
    uint64_t m[16], v[16];
    for (int i = 0; i < 16; i++) m[i] = caissa_a2_load64(block + (size_t)i * 8);
    for (int i = 0; i < 8; i++) { v[i] = S->h[i]; v[i + 8] = CAISSA_B2B_IV[i]; }
    v[12] ^= S->t[0];
    v[13] ^= S->t[1];
    if (last) v[14] = ~v[14];
    for (int r = 0; r < 12; r++) {
        CAISSA_B2B_G(r, 0, v[0], v[4], v[8],  v[12]);
        CAISSA_B2B_G(r, 1, v[1], v[5], v[9],  v[13]);
        CAISSA_B2B_G(r, 2, v[2], v[6], v[10], v[14]);
        CAISSA_B2B_G(r, 3, v[3], v[7], v[11], v[15]);
        CAISSA_B2B_G(r, 4, v[0], v[5], v[10], v[15]);
        CAISSA_B2B_G(r, 5, v[1], v[6], v[11], v[12]);
        CAISSA_B2B_G(r, 6, v[2], v[7], v[8],  v[13]);
        CAISSA_B2B_G(r, 7, v[3], v[4], v[9],  v[14]);
    }
    for (int i = 0; i < 8; i++) S->h[i] ^= v[i] ^ v[i + 8];
    caissa_a2_zeroize(m, sizeof(m));
    caissa_a2_zeroize(v, sizeof(v));
}

static void caissa_blake2b_init(caissa_blake2b_ctx *S, size_t outlen) {
    memset(S, 0, sizeof(*S));
    for (int i = 0; i < 8; i++) S->h[i] = CAISSA_B2B_IV[i];
    S->h[0] ^= 0x01010000ULL ^ (uint64_t)outlen;
    S->outlen = outlen;
}

static void caissa_blake2b_update(caissa_blake2b_ctx *S, const uint8_t *in, size_t inlen) {
    while (inlen > 0) {
        if (S->buflen == 128) {
            S->t[0] += 128;
            if (S->t[0] < 128) S->t[1]++;
            caissa_blake2b_compress(S, S->buf, 0);
            S->buflen = 0;
        }
        size_t take = 128 - S->buflen;
        if (take > inlen) take = inlen;
        memcpy(S->buf + S->buflen, in, take);
        S->buflen += take;
        in += take;
        inlen -= take;
    }
}

static void caissa_blake2b_update_u32(caissa_blake2b_ctx *S, uint32_t v) {
    uint8_t b[4];
    caissa_a2_store32(b, v);
    caissa_blake2b_update(S, b, 4);
}

static void caissa_blake2b_final(caissa_blake2b_ctx *S, uint8_t *out) {
    S->t[0] += S->buflen;
    if (S->t[0] < S->buflen) S->t[1]++;
    memset(S->buf + S->buflen, 0, 128 - S->buflen);
    caissa_blake2b_compress(S, S->buf, 1);
    uint8_t full[64];
    for (int i = 0; i < 8; i++) caissa_a2_store64(full + (size_t)i * 8, S->h[i]);
    memcpy(out, full, S->outlen);
    caissa_a2_zeroize(full, sizeof(full));
    caissa_a2_zeroize(S, sizeof(*S));
}

/* RFC 9106 Section 3.3 variable-length hash H' */
static void caissa_a2_hprime(uint8_t *out, uint32_t outlen, const uint8_t *in, size_t inlen) {
    caissa_blake2b_ctx ctx;
    if (outlen <= 64) {
        caissa_blake2b_init(&ctx, outlen);
        caissa_blake2b_update_u32(&ctx, outlen);
        caissa_blake2b_update(&ctx, in, inlen);
        caissa_blake2b_final(&ctx, out);
        return;
    }
    uint8_t v[64];
    caissa_blake2b_init(&ctx, 64);
    caissa_blake2b_update_u32(&ctx, outlen);
    caissa_blake2b_update(&ctx, in, inlen);
    caissa_blake2b_final(&ctx, v);
    memcpy(out, v, 32);
    out += 32;
    uint32_t rem = outlen - 32;
    while (rem > 64) {
        caissa_blake2b_init(&ctx, 64);
        caissa_blake2b_update(&ctx, v, 64);
        caissa_blake2b_final(&ctx, v);
        memcpy(out, v, 32);
        out += 32;
        rem -= 32;
    }
    caissa_blake2b_init(&ctx, rem);
    caissa_blake2b_update(&ctx, v, 64);
    caissa_blake2b_final(&ctx, out);
    caissa_a2_zeroize(v, sizeof(v));
}

/* --- RFC 9106 Section 3.5–3.6 BlaMka & Block Compression --- */
static inline uint64_t caissa_a2_fblamka(uint64_t x, uint64_t y) {
    uint64_t xy = (x & 0xFFFFFFFFULL) * (y & 0xFFFFFFFFULL);
    return x + y + 2ULL * xy;
}

#define CAISSA_A2_G(a, b, c, d) do { \
    (a) = caissa_a2_fblamka((a), (b)); (d) = caissa_a2_rotr64((d) ^ (a), 32); \
    (c) = caissa_a2_fblamka((c), (d)); (b) = caissa_a2_rotr64((b) ^ (c), 24); \
    (a) = caissa_a2_fblamka((a), (b)); (d) = caissa_a2_rotr64((d) ^ (a), 16); \
    (c) = caissa_a2_fblamka((c), (d)); (b) = caissa_a2_rotr64((b) ^ (c), 63); \
} while (0)

#define CAISSA_A2_P(v0,v1,v2,v3,v4,v5,v6,v7,v8,v9,v10,v11,v12,v13,v14,v15) do { \
    CAISSA_A2_G(v0, v4, v8,  v12); CAISSA_A2_G(v1, v5, v9,  v13); \
    CAISSA_A2_G(v2, v6, v10, v14); CAISSA_A2_G(v3, v7, v11, v15); \
    CAISSA_A2_G(v0, v5, v10, v15); CAISSA_A2_G(v1, v6, v11, v12); \
    CAISSA_A2_G(v2, v7, v8,  v13); CAISSA_A2_G(v3, v4, v9,  v14); \
} while (0)

static void caissa_a2_fill_block(const uint64_t prev[128], const uint64_t ref[128],
                                 uint64_t out[128], int with_xor) {
    uint64_t r[128], z[128];
    for (int i = 0; i < 128; i++) {
        r[i] = prev[i] ^ ref[i];
        z[i] = r[i];
    }
    /* Row-wise P (8 rows of 16 uint64) */
    for (int i = 0; i < 8; i++) {
        uint64_t *b = z + (size_t)i * 16;
        CAISSA_A2_P(b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],
                    b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]);
    }
    /* Column-wise P (8 columns of 2x8 uint64) */
    for (int i = 0; i < 8; i++) {
        int c = 2 * i;
        CAISSA_A2_P(z[c+0],  z[c+1],  z[c+16], z[c+17], z[c+32], z[c+33], z[c+48], z[c+49],
                    z[c+64], z[c+65], z[c+80], z[c+81], z[c+96], z[c+97], z[c+112],z[c+113]);
    }
    if (with_xor) {
        for (int i = 0; i < 128; i++) out[i] ^= z[i] ^ r[i];
    } else {
        for (int i = 0; i < 128; i++) out[i] = z[i] ^ r[i];
    }
    caissa_a2_zeroize(r, sizeof(r));
    caissa_a2_zeroize(z, sizeof(z));
}

/* Returns exact number of 1024-byte blocks required for workspace (m_prime).
 * Caller must supply `workspace` of at least `m_prime * 1024` bytes (aligned to uint64_t). */
static inline uint32_t caissa_argon2id_blocks(uint32_t m_kib, uint32_t lanes) {
    if (lanes == 0 || m_kib < 8u * lanes) return 0;
    return 4u * lanes * (m_kib / (4u * lanes));
}

/* RFC 9106 Argon2id (version 0x13, type 2). Returns 1 on success, 0 on invalid params.
 * Zeroizes `workspace` before returning! */
static int caissa_argon2id_raw(const uint8_t *pass, uint32_t pass_len,
                               const uint8_t *salt, uint32_t salt_len,
                               const uint8_t *secret, uint32_t secret_len,
                               const uint8_t *ad, uint32_t ad_len,
                               uint32_t t_cost, uint32_t m_kib, uint32_t lanes,
                               uint8_t *out, uint32_t out_len,
                               uint64_t *workspace, size_t workspace_bytes) {
    if (t_cost < 1 || lanes < 1 || out_len < 4 || !out || !workspace) return 0;
    uint32_t m_prime = caissa_argon2id_blocks(m_kib, lanes);
    if (m_prime == 0 || (size_t)m_prime * 1024u > workspace_bytes) return 0;
    uint32_t q = m_prime / lanes;
    uint32_t sl = q / 4u;

    /* H0 = BLAKE2b-64(p || T || m || t || 0x13 || 2 || |P| || P || |S| || S || |K| || K || |X| || X) */
    uint8_t h0[64];
    caissa_blake2b_ctx ctx;
    caissa_blake2b_init(&ctx, 64);
    caissa_blake2b_update_u32(&ctx, lanes);
    caissa_blake2b_update_u32(&ctx, out_len);
    caissa_blake2b_update_u32(&ctx, m_kib);
    caissa_blake2b_update_u32(&ctx, t_cost);
    caissa_blake2b_update_u32(&ctx, 0x13u);
    caissa_blake2b_update_u32(&ctx, 2u); /* Argon2id */
    caissa_blake2b_update_u32(&ctx, pass_len);
    if (pass_len > 0 && pass) caissa_blake2b_update(&ctx, pass, pass_len);
    caissa_blake2b_update_u32(&ctx, salt_len);
    if (salt_len > 0 && salt) caissa_blake2b_update(&ctx, salt, salt_len);
    caissa_blake2b_update_u32(&ctx, secret_len);
    if (secret_len > 0 && secret) caissa_blake2b_update(&ctx, secret, secret_len);
    caissa_blake2b_update_u32(&ctx, ad_len);
    if (ad_len > 0 && ad) caissa_blake2b_update(&ctx, ad, ad_len);
    caissa_blake2b_final(&ctx, h0);

    /* Initial two blocks per lane: B[i][0], B[i][1] */
    uint8_t h0_seed[72];
    uint8_t blk_bytes[1024];
    memcpy(h0_seed, h0, 64);
    for (uint32_t i = 0; i < lanes; i++) {
        caissa_a2_store32(h0_seed + 68, i);
        for (uint32_t bidx = 0; bidx < 2; bidx++) {
            caissa_a2_store32(h0_seed + 64, bidx);
            caissa_a2_hprime(blk_bytes, 1024, h0_seed, 72);
            uint64_t *dst = workspace + ((size_t)i * q + bidx) * 128u;
            for (int k = 0; k < 128; k++) dst[k] = caissa_a2_load64(blk_bytes + (size_t)k * 8);
        }
    }
    caissa_a2_zeroize(h0, sizeof(h0));
    caissa_a2_zeroize(h0_seed, sizeof(h0_seed));
    caissa_a2_zeroize(blk_bytes, sizeof(blk_bytes));

    uint64_t zero[128];
    uint64_t addr_in[128], addr_tmp[128], addr_blk[128];
    memset(zero, 0, sizeof(zero));

    for (uint32_t r = 0; r < t_cost; r++) {
        for (uint32_t s = 0; s < 4u; s++) {
            for (uint32_t i = 0; i < lanes; i++) {
                int data_indep = (r == 0 && s < 2u);
                uint32_t addr_ctr = 0;
                uint32_t start = (r == 0 && s == 0) ? 2u : 0u;
                for (uint32_t idx = start; idx < sl; idx++) {
                    uint32_t j = s * sl + idx;
                    uint32_t prev_j = (j == 0) ? (q - 1u) : (j - 1u);
                    const uint64_t *prev_blk = workspace + ((size_t)i * q + prev_j) * 128u;
                    uint32_t j1, j2;
                    if (data_indep) {
                        if ((idx & 127u) == 0) {
                            addr_ctr++;
                            memset(addr_in, 0, sizeof(addr_in));
                            addr_in[0] = r; addr_in[1] = i; addr_in[2] = s;
                            addr_in[3] = m_prime; addr_in[4] = t_cost;
                            addr_in[5] = 2u; addr_in[6] = addr_ctr;
                            caissa_a2_fill_block(zero, addr_in, addr_tmp, 0);
                            caissa_a2_fill_block(zero, addr_tmp, addr_blk, 0);
                        }
                        uint64_t val = addr_blk[idx & 127u];
                        j1 = (uint32_t)(val & 0xFFFFFFFFULL);
                        j2 = (uint32_t)(val >> 32);
                    } else {
                        j1 = (uint32_t)(prev_blk[0] & 0xFFFFFFFFULL);
                        j2 = (uint32_t)(prev_blk[0] >> 32);
                    }
                    uint32_t ref_lane = (r == 0 && s == 0) ? i : (j2 % lanes);
                    uint32_t ref_area;
                    if (r == 0) {
                        ref_area = (ref_lane == i) ? (s * sl + idx - 1u) : (s * sl - (idx == 0 ? 1u : 0u));
                    } else {
                        ref_area = (ref_lane == i) ? (q - sl + idx - 1u) : (q - sl - (idx == 0 ? 1u : 0u));
                    }
                    uint64_t x = ((uint64_t)j1 * (uint64_t)j1) >> 32;
                    uint64_t y = ((uint64_t)ref_area * x) >> 32;
                    uint32_t z = ref_area - 1u - (uint32_t)y;
                    uint32_t start_pos = (r == 0 || s == 3u) ? 0u : ((s + 1u) * sl);
                    uint32_t ref_j = (start_pos + z) % q;
                    const uint64_t *ref_blk = workspace + ((size_t)ref_lane * q + ref_j) * 128u;
                    uint64_t *cur_blk = workspace + ((size_t)i * q + j) * 128u;
                    caissa_a2_fill_block(prev_blk, ref_blk, cur_blk, r > 0);
                }
            }
        }
    }

    /* Final block C = XOR of last blocks across all lanes */
    uint64_t c_blk[128];
    memcpy(c_blk, workspace + ((size_t)(q - 1u)) * 128u, sizeof(c_blk));
    for (uint32_t i = 1; i < lanes; i++) {
        const uint64_t *last_blk = workspace + ((size_t)i * q + (q - 1u)) * 128u;
        for (int k = 0; k < 128; k++) c_blk[k] ^= last_blk[k];
    }
    for (int k = 0; k < 128; k++) caissa_a2_store64(blk_bytes + (size_t)k * 8, c_blk[k]);
    caissa_a2_hprime(out, out_len, blk_bytes, 1024);

    caissa_a2_zeroize(c_blk, sizeof(c_blk));
    caissa_a2_zeroize(blk_bytes, sizeof(blk_bytes));
    caissa_a2_zeroize(addr_in, sizeof(addr_in));
    caissa_a2_zeroize(addr_tmp, sizeof(addr_tmp));
    caissa_a2_zeroize(addr_blk, sizeof(addr_blk));
    caissa_a2_zeroize(workspace, (size_t)m_prime * 1024u);
    return 1;
}

#endif /* CAISSA_ARGON2ID_H */
