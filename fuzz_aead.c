/* Google OSS-Fuzz libFuzzer Target for CAISSA-4096 Pure AEAD + SIV + Hash (ASan + UBSan) */
#include "caissa4096_aead.h"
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

    free(buf);
    return 0;
}
