/* ============================================================================
 * test_argon2id_rfc9106.c — Verifies caissa_argon2id.h against RFC 9106 Sec 5.3
 * ============================================================================ */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "caissa_argon2id.h"

int main(void) {
    /* RFC 9106 Section 5.3 Official Argon2id Test Vector:
     * p=4, T=32, m=32 KiB, t=3, v=0x13, type=2
     * pass=0x01*32, salt=0x02*16, secret=0x03*8, ad=0x04*12 */
    uint8_t pass[32], salt[16], secret[8], ad[12], out[32];
    memset(pass, 0x01, sizeof(pass));
    memset(salt, 0x02, sizeof(salt));
    memset(secret, 0x03, sizeof(secret));
    memset(ad, 0x04, sizeof(ad));

    static const uint8_t expected[32] = {
        0x0d,0x64,0x0d,0xf5,0x8d,0x78,0x76,0x6c,
        0x08,0xc0,0x37,0xa3,0x4a,0x8b,0x53,0xc9,
        0xd0,0x1e,0xf0,0x45,0x2d,0x75,0xb6,0x5e,
        0xb5,0x25,0x20,0xe9,0x6b,0x01,0xe6,0x59
    };

    uint32_t blocks = caissa_argon2id_blocks(32, 4);
    size_t ws_sz = (size_t)blocks * 1024u;
    uint64_t *ws = (uint64_t *)malloc(ws_sz);
    if (!ws) { fprintf(stderr, "OOM\n"); return 1; }

    int ok = caissa_argon2id_raw(pass, 32, salt, 16, secret, 8, ad, 12,
                                 3, 32, 4, out, 32, ws, ws_sz);
    free(ws);
    if (!ok || memcmp(out, expected, 32) != 0) {
        fprintf(stderr, "[FAIL] RFC 9106 Argon2id Sec 5.3 mismatch! Got: ");
        for (int i = 0; i < 32; i++) fprintf(stderr, "%02x", out[i]);
        fprintf(stderr, "\n");
        return 1;
    }
    printf("[PASS] RFC 9106 Section 5.3 Argon2id KAT verified 100%%!\n");
    return 0;
}
