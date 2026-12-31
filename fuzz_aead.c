/* Google OSS-Fuzz libFuzzer Target for CAISSA-4096 & CAISSA-512 (ASan + UBSan) */
#include "caissa4096_aead.h"
#include "caissa512.h"
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* 1. Fuzz caissa4096_hash on arbitrary hostile sizes */
    uint8_t h32[32], h64[64];
    caissa4096_hash(data, size, h32, 32);
    caissa4096_hash(data, size, h64, 64);

    if (size < 50) return 0;

    uint8_t key[32], nonce[16], tag[32], syn[16], stag[32];
    memcpy(key, data, 32);
    memcpy(nonce, data + 32, 16);
    size_t aad_len = data[48] % 64;
    if (size < 49 + aad_len) return 0;

    const uint8_t *aad = data + 49;
    const uint8_t *msg = data + 49 + aad_len;
    size_t msg_len = size - (49 + aad_len);

    uint8_t *buf = (uint8_t *)malloc(msg_len + 1);
    if (!buf) return 0;

    /* 2. Fuzz AEAD encrypt -> decrypt round-trip */
    if (msg_len > 0) memcpy(buf, msg, msg_len);
    caissa4096_aead_encrypt(key, nonce, aad, aad_len, buf, msg_len, tag);
    if (!caissa4096_aead_decrypt(key, nonce, aad, aad_len, buf, msg_len, tag)) __builtin_trap();
    if (msg_len > 0 && memcmp(buf, msg, msg_len) != 0) __builtin_trap();

    /* 3. Fuzz 1-bit tamper rejection (must ALWAYS fail) */
    if (msg_len > 0) {
        memcpy(buf, msg, msg_len);
        caissa4096_aead_encrypt(key, nonce, aad, aad_len, buf, msg_len, tag);
        buf[0] ^= 1;
        if (caissa4096_aead_decrypt(key, nonce, aad, aad_len, buf, msg_len, tag)) __builtin_trap();
    }

    /* 4. Fuzz SIV encrypt -> decrypt round-trip */
    if (msg_len > 0) memcpy(buf, msg, msg_len);
    caissa4096_siv_encrypt(key, nonce, aad, aad_len, buf, msg_len, syn, stag);
    if (!caissa4096_siv_decrypt(key, syn, aad, aad_len, buf, msg_len, stag)) __builtin_trap();
    if (msg_len > 0 && memcmp(buf, msg, msg_len) != 0) __builtin_trap();

    /* 5. Fuzz SIV 1-bit tamper rejection (must ALWAYS fail) */
    if (msg_len > 0) memcpy(buf, msg, msg_len);
    caissa4096_siv_encrypt(key, nonce, aad, aad_len, buf, msg_len, syn, stag);
    stag[0] ^= 1;
    if (caissa4096_siv_decrypt(key, syn, aad, aad_len, buf, msg_len, stag)) __builtin_trap();

    /* 6. Fuzz Strict RFC 5297-style SIV + CAISSA-4096 Tree-Hash */
    uint8_t th4096[32];
    caissa4096_hash_tree(data, size, th4096);
    if (msg_len > 0) memcpy(buf, msg, msg_len);
    caissa4096_siv_strict_encrypt(key, nonce, aad, aad_len, buf, msg_len, syn, stag);
    if (!caissa4096_siv_strict_decrypt(key, nonce, syn, aad, aad_len, buf, msg_len, stag)) __builtin_trap();
    if (msg_len > 0 && memcmp(buf, msg, msg_len) != 0) __builtin_trap();

    /* 7. Differential Fuzz CAISSA-512 8-Lane Tree-Hash (AVX2 == Scalar) & 1-Pass Duplex AEAD */
    uint8_t h512_avx[32], h512_sca[32];
    caissa512_tree_core(NULL, NULL, NULL, 0, data, size, h512_avx, CAISSA512_ROUNDS, 0);
    caissa512_tree_core(NULL, NULL, NULL, 0, data, size, h512_sca, CAISSA512_ROUNDS, 1);
    if (memcmp(h512_avx, h512_sca, 32) != 0) __builtin_trap();

    if (msg_len > 0) memcpy(buf, msg, msg_len);
    caissa512_duplex8x_encrypt_r(key, nonce, aad, aad_len, buf, msg_len, tag, CAISSA512_ROUNDS);
    if (!caissa512_duplex8x_decrypt_r(key, nonce, aad, aad_len, buf, msg_len, tag, CAISSA512_ROUNDS)) __builtin_trap();
    if (msg_len > 0 && memcmp(buf, msg, msg_len) != 0) __builtin_trap();

    free(buf);
    return 0;
}
