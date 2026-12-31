/* ============================================================================
 * caissa4096_wasm.c — Freestanding WebAssembly (wasm32, -nostdlib) build
 * Copyright (c) 2026 Ahmed Boukhrouf. Dual-licensed: AGPLv3 / Commercial.
 *
 * Exports pure CAISSA-4096 Hash, AEAD (Encrypt-then-MAC), and SIV
 * (Nonce-Misuse-Resistant AEAD) with ZERO libc / WASI / JS runtime imports.
 * ============================================================================ */
#include <stddef.h>
#include <stdint.h>

#ifdef __wasm__
/* Freestanding memory intrinsics so clang --target=wasm32 -nostdlib links cleanly */
void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    /* cppcheck-suppress uninitvar */
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    uint8_t v = (uint8_t)c;
    for (size_t i = 0; i < n; i++) d[i] = v;
    /* cppcheck-suppress uninitvar */
    return dst;
}

#define CAISSA_EXPORT __attribute__((visibility("default")))
#else
#define CAISSA_EXPORT
#endif

#include "caissa4096_aead.h"
#include "caissa_argon2id.h"

/* Scratch bump region starts cleanly after static data (managed by JS wrapper) */
extern unsigned char __heap_base;

CAISSA_EXPORT uint32_t caissa_heap_base(void) {
#ifdef __wasm__
    return (uint32_t)(uintptr_t)&__heap_base;
#else
    return 0;
#endif
}

CAISSA_EXPORT void caissa_wasm_hash(const uint8_t *data, size_t len, uint8_t *out, size_t out_len) {
    caissa4096_hash(data, len, out, out_len);
}

CAISSA_EXPORT void caissa_wasm_aead_encrypt(const uint8_t *key32, const uint8_t *nonce16,
                                            const uint8_t *aad, size_t aad_len,
                                            uint8_t *buf, size_t len, uint8_t *tag32) {
    caissa4096_aead_encrypt(key32, nonce16, aad, aad_len, buf, len, tag32);
}

CAISSA_EXPORT int caissa_wasm_aead_decrypt(const uint8_t *key32, const uint8_t *nonce16,
                                           const uint8_t *aad, size_t aad_len,
                                           uint8_t *buf, size_t len, const uint8_t *tag32) {
    return caissa4096_aead_decrypt(key32, nonce16, aad, aad_len, buf, len, tag32);
}

CAISSA_EXPORT void caissa_wasm_siv_encrypt(const uint8_t *key32, const uint8_t *nonce16,
                                           const uint8_t *aad, size_t aad_len,
                                           uint8_t *buf, size_t len,
                                           uint8_t *out_syn_nonce16, uint8_t *out_tag32) {
    caissa4096_siv_encrypt(key32, nonce16, aad, aad_len, buf, len, out_syn_nonce16, out_tag32);
}

CAISSA_EXPORT int caissa_wasm_siv_decrypt(const uint8_t *key32, const uint8_t *syn_nonce16,
                                          const uint8_t *aad, size_t aad_len,
                                          uint8_t *buf, size_t len, const uint8_t *tag32) {
    return caissa4096_siv_decrypt(key32, syn_nonce16, aad, aad_len, buf, len, tag32);
}

/* Zero-Escape In-WASM Iterated Sponge KDF + SIV:
 * Derives 32-byte key from (pass || salt) inside WASM linear memory, executes SIV,
 * and zeroizes the derived key BEFORE returning to JavaScript (key never touches JS heap!). */
static void caissa_wasm_kdf_internal(const uint8_t *pass, size_t pass_len,
                                     const uint8_t salt16[16], uint32_t iters,
                                     uint8_t out_key32[32]) {
    /* Support arbitrary passphrase lengths without silent truncation:
     * pre-hash full passphrase to 32 bytes inside WASM linear memory, then iterate with salt. */
    uint8_t pass_hash[32] = {0};
    uint8_t iter_buf[48] = {0};
    caissa4096_hash(pass, pass_len, pass_hash, 32);
    memcpy(iter_buf, salt16, 16);
    memcpy(iter_buf + 16, pass_hash, 32);
    caissa4096_hash(iter_buf, 48, out_key32, 32);
    if (iters < 1) iters = 1;
    for (uint32_t i = 0; i < iters; i++) {
        memcpy(iter_buf + 16, out_key32, 32);
        caissa4096_hash(iter_buf, 48, out_key32, 32);
    }
    caissa_zeroize(pass_hash, sizeof(pass_hash));
    caissa_zeroize(iter_buf, sizeof(iter_buf));
}

CAISSA_EXPORT void caissa_wasm_pass_siv_encrypt(const uint8_t *pass, size_t pass_len,
                                                const uint8_t *salt16, uint32_t iters,
                                                const uint8_t *nonce16,
                                                const uint8_t *aad, size_t aad_len,
                                                uint8_t *buf, size_t len,
                                                uint8_t *out_syn_nonce16, uint8_t *out_tag32) {
    uint8_t key32[32] = {0};
    caissa_wasm_kdf_internal(pass, pass_len, salt16, iters, key32);
    caissa4096_siv_encrypt(key32, nonce16, aad, aad_len, buf, len, out_syn_nonce16, out_tag32);
    caissa_zeroize(key32, sizeof(key32));
}

CAISSA_EXPORT int caissa_wasm_pass_siv_decrypt(const uint8_t *pass, size_t pass_len,
                                               const uint8_t *salt16, uint32_t iters,
                                               const uint8_t *syn_nonce16,
                                               const uint8_t *aad, size_t aad_len,
                                               uint8_t *buf, size_t len, const uint8_t *tag32) {
    uint8_t key32[32] = {0};
    caissa_wasm_kdf_internal(pass, pass_len, salt16, iters, key32);
    int ok = caissa4096_siv_decrypt(key32, syn_nonce16, aad, aad_len, buf, len, tag32);
    caissa_zeroize(key32, sizeof(key32));
    return ok;
}

/* Standard RFC 9106 Argon2id inside freestanding WASM linear memory (zero imports).
 * Caller passes 8-byte-aligned `workspace` of size >= caissa_argon2id_blocks(m_kib, lanes) * 1024. */
CAISSA_EXPORT uint32_t caissa_wasm_argon2id_blocks(uint32_t m_kib, uint32_t lanes) {
    return caissa_argon2id_blocks(m_kib, lanes);
}

CAISSA_EXPORT int caissa_wasm_argon2id(const uint8_t *pass, uint32_t pass_len,
                                       const uint8_t *salt, uint32_t salt_len,
                                       const uint8_t *secret, uint32_t secret_len,
                                       const uint8_t *ad, uint32_t ad_len,
                                       uint32_t t_cost, uint32_t m_kib, uint32_t lanes,
                                       uint8_t *out, uint32_t out_len,
                                       uint64_t *workspace, size_t workspace_bytes) {
    return caissa_argon2id_raw(pass, pass_len, salt, salt_len, secret, secret_len, ad, ad_len,
                               t_cost, m_kib, lanes, out, out_len, workspace, workspace_bytes);
}
