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
    uint8_t h1[32], h2[32], blk[256];
    const char *msg = "CAISSA-2048 Pure v2.1";
    caissa2048_hash((const uint8_t *)"", 0, h1, 32);
    caissa2048_hash((const uint8_t *)msg, strlen(msg), h2, 32);

    print_hex("C-KAT-HASH-256(\"\")", h1, 32);
    print_hex("C-KAT-HASH-256(\"CAISSA-2048 Pure v2.1\")", h2, 32);

    uint32_t zkey[8] = {0}, znonce[4] = {0};
    caissa2048_keystream_block(zkey, znonce, 0, blk);
    print_hex("C-KAT-KEYSTREAM[0..32]", blk, 32);
    return 0;
}
