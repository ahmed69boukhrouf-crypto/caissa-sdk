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
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    uint8_t v = (uint8_t)c;
    for (size_t i = 0; i < n; i++) d[i] = v;
    return dst;
}

#define CAISSA_EXPORT __attribute__((visibility("default")))
#else
#define CAISSA_EXPORT
#endif

#include "caissa4096_aead.h"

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
