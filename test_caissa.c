/* Compile on Linux/macOS/MinGW: gcc -O3 -std=c99 test_caissa.c -o test_caissa && ./test_caissa */
#define CAISSA2048_IMPLEMENTATION
#include "caissa2048.h"
#include <stdio.h>
#include <stdlib.h>

static void print_hex(const char *label, const uint8_t *buf, size_t n) {
    printf("%s = ", label);
    for (size_t i = 0; i < n; i++) printf("%02X", buf[i]);
    printf("\n");
}

int main(void) {
    static const uint8_t kat_empty[32] = {
        0xBF,0x75,0x09,0xBC,0xBC,0xE3,0x14,0x69,0x1C,0x6C,0x89,0x6B,0x7C,0x32,0xAB,0xD6,
        0x8E,0x39,0xDE,0xAA,0x92,0xCA,0x93,0xE3,0x41,0xF4,0x49,0x90,0xD9,0xAB,0xF8,0xA7
    };
    static const uint8_t kat_abc[32] = {
        0x95,0x64,0x85,0x01,0x15,0x7B,0xDA,0x4C,0xBF,0xD4,0xAE,0xB7,0x78,0x1D,0x59,0xC3,
        0xF3,0x53,0xB4,0x84,0xD3,0xA9,0x71,0xAA,0xBE,0x9F,0xE7,0xC6,0x28,0xC7,0x69,0xAA
    };
    static const uint8_t kat_v21[32] = {
        0x04,0x98,0xDF,0x4B,0x27,0x01,0xD2,0x76,0xF3,0xAA,0x01,0x45,0x02,0x50,0xA1,0x96,
        0x91,0xD5,0x37,0xC1,0xE5,0x53,0x06,0x4F,0xE8,0x69,0x7F,0x80,0xE1,0x2A,0x43,0xA0
    };

    uint8_t h1[32], h2[32], h3[32], blk[256];
    const char *msg = "CAISSA-2048 Pure v2.1";
    caissa2048_hash((const uint8_t *)"", 0, h1, 32);
    caissa2048_hash((const uint8_t *)"abc", 3, h2, 32);
    caissa2048_hash((const uint8_t *)msg, strlen(msg), h3, 32);

    print_hex("C-KAT-HASH-256(\"\")", h1, 32);
    print_hex("C-KAT-HASH-256(\"abc\")", h2, 32);
    print_hex("C-KAT-HASH-256(\"CAISSA-2048 Pure v2.1\")", h3, 32);

    if (memcmp(h1, kat_empty, 32) != 0) { fprintf(stderr, "[FAIL] KAT(\"\") mismatch!\n"); return 1; }
    if (memcmp(h2, kat_abc, 32)   != 0) { fprintf(stderr, "[FAIL] KAT(\"abc\") mismatch!\n"); return 1; }
    if (memcmp(h3, kat_v21, 32)   != 0) { fprintf(stderr, "[FAIL] KAT(\"CAISSA-2048 Pure v2.1\") mismatch!\n"); return 1; }

    /* Rate-boundary checks around CAISSA_RATE_BYTES (128): len = 127, 128, 129, 256 */
    uint8_t rb[256];
    for (size_t i = 0; i < sizeof(rb); i++) rb[i] = (uint8_t)i;
    uint8_t d127[32], d128[32], d128_b[32], d129[32], d256[32], squeeze129[129];
    caissa2048_hash(rb, 127, d127, 32);
    caissa2048_hash(rb, 128, d128, 32);
    caissa2048_hash(rb, 128, d128_b, 32);
    caissa2048_hash(rb, 129, d129, 32);
    caissa2048_hash(rb, 256, d256, 32);
    if (memcmp(d128, d128_b, 32) != 0) { fprintf(stderr, "[FAIL] Rate-boundary determinism!\n"); return 1; }
    if (memcmp(d127, d128, 32) == 0 || memcmp(d128, d129, 32) == 0 || memcmp(d128, d256, 32) == 0) {
        fprintf(stderr, "[FAIL] Rate-boundary collision!\n"); return 1;
    }
    /* Multi-block squeeze (> 128 bytes) & zero-length output checks */
    caissa2048_hash(rb, 128, squeeze129, sizeof(squeeze129));
    caissa2048_hash(rb, 128, squeeze129, 0);

    uint32_t zkey[8] = {0}, znonce[4] = {0};
    caissa2048_keystream_block(zkey, znonce, 0, blk);
    print_hex("C-KAT-KEYSTREAM[0..32]", blk, 32);
    printf("[PASS] C99 CAISSA-2048 KATs and rate-boundary checks passed!\n");
    return 0;
}
