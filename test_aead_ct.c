/* Valgrind Secret-Taint CT + Functional + SIV Misuse Test for caissa4096_aead.h */
#include "caissa4096_aead.h"
#include "caissa512.h"
#include <stdio.h>
#include <stdlib.h>
#include <valgrind/memcheck.h>

int main(void) {
    printf("=== CAISSA-4096 Pure C99 AEAD + SIV — Valgrind Secret-Taint CT & Audit ===\n");
    uint8_t key[32], nonce[16], tag[32], syn1[16], syn2[16], tag1[32], tag2[32];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)(i + 1);
    for (int i = 0; i < 16; i++) nonce[i] = (uint8_t)(0xA0 + i);

    const char *orig = "Top-secret CAISSA-4096 Pure C99 AEAD+SIV payload — 0 AES, 0 SHA-256!";
    size_t len = strlen(orig);
    uint8_t buf[256];
    memcpy(buf, orig, len);

    /* 1. Mark secret key (and plaintext under CAISSA_VALGRIND_CT) UNDEFINED in Valgrind —
     *    ANY secret-dependent branch/index FAILS! */
    VALGRIND_MAKE_MEM_UNDEFINED(key, sizeof(key));
#ifdef CAISSA_VALGRIND_CT
    VALGRIND_MAKE_MEM_UNDEFINED(buf, len);
#endif
    caissa4096_aead_encrypt(key, nonce, (const uint8_t *)"AAD-v2", 6, buf, len, tag);
    int ok = caissa4096_aead_decrypt(key, nonce, (const uint8_t *)"AAD-v2", 6, buf, len, tag);
    VALGRIND_MAKE_MEM_DEFINED(&ok, sizeof(ok));
    VALGRIND_MAKE_MEM_DEFINED(buf, len);
    VALGRIND_MAKE_MEM_DEFINED(tag, sizeof(tag));
    if (!ok || memcmp(buf, orig, len) != 0) { fprintf(stderr, "[FAIL] AEAD round-trip!\n"); return 1; }
    printf("[PASS] AEAD Encrypt/Decrypt round-trip under Valgrind Secret-Taint CT (0 secret branches)\n");

    /* 2. 1-bit tamper rejection (AEAD) */
#ifdef CAISSA_VALGRIND_CT
    VALGRIND_MAKE_MEM_UNDEFINED(buf, len);
#endif
    caissa4096_aead_encrypt(key, nonce, (const uint8_t *)"AAD-v2", 6, buf, len, tag);
    buf[len / 2] ^= 1;
    int bad = caissa4096_aead_decrypt(key, nonce, (const uint8_t *)"AAD-v2", 6, buf, len, tag);
    VALGRIND_MAKE_MEM_DEFINED(&bad, sizeof(bad));
    if (bad != 0) { fprintf(stderr, "[FAIL] Tampered ciphertext was NOT rejected!\n"); return 1; }
    printf("[PASS] 1-bit ciphertext tamper rejected in constant time\n");

    /* 3. SIV Nonce-Misuse Resistance (same key + same nonce on 2 different messages!) */
    uint8_t m1[64], m2[64];
    memcpy(m1, "Message-1-Same-Nonce-SIV-Test", 29);
    memcpy(m2, "Message-2-Same-Nonce-SIV-Test", 29);
#ifdef CAISSA_VALGRIND_CT
    VALGRIND_MAKE_MEM_UNDEFINED(m1, 29);
    VALGRIND_MAKE_MEM_UNDEFINED(m2, 29);
#endif
    caissa4096_siv_encrypt(key, nonce, NULL, 0, m1, 29, syn1, tag1);
    caissa4096_siv_encrypt(key, nonce, NULL, 0, m2, 29, syn2, tag2);
    VALGRIND_MAKE_MEM_DEFINED(syn1, 16); VALGRIND_MAKE_MEM_DEFINED(syn2, 16);
    if (memcmp(syn1, syn2, 16) == 0) { fprintf(stderr, "[FAIL] SIV nonces collided!\n"); return 1; }
    int ok1 = caissa4096_siv_decrypt(key, syn1, NULL, 0, m1, 29, tag1);
    int ok2 = caissa4096_siv_decrypt(key, syn2, NULL, 0, m2, 29, tag2);
    VALGRIND_MAKE_MEM_DEFINED(&ok1, sizeof(ok1)); VALGRIND_MAKE_MEM_DEFINED(&ok2, sizeof(ok2));
    VALGRIND_MAKE_MEM_DEFINED(m1, 29); VALGRIND_MAKE_MEM_DEFINED(m2, 29);
    if (!ok1 || !ok2 || memcmp(m1, "Message-1-Same-Nonce-SIV-Test", 29) != 0 || memcmp(m2, "Message-2-Same-Nonce-SIV-Test", 29) != 0) {
        fprintf(stderr, "[FAIL] SIV round-trip failed!\n"); return 1;
    }
    printf("[PASS] Pure CAISSA-4096 SIV Nonce-Misuse Resistance under Valgrind CT\n");

    /* 3b. SIV 1-bit tag & ciphertext tamper rejection */
#ifdef CAISSA_VALGRIND_CT
    VALGRIND_MAKE_MEM_UNDEFINED(m1, 29);
#endif
    caissa4096_siv_encrypt(key, nonce, NULL, 0, m1, 29, syn1, tag1);
    tag1[0] ^= 1;
    int bad_siv_tag = caissa4096_siv_decrypt(key, syn1, NULL, 0, m1, 29, tag1);
    VALGRIND_MAKE_MEM_DEFINED(&bad_siv_tag, sizeof(bad_siv_tag));
    if (bad_siv_tag != 0) { fprintf(stderr, "[FAIL] Tampered SIV tag was NOT rejected!\n"); return 1; }
    tag1[0] ^= 1;
    m1[0] ^= 1;
    int bad_siv_ct = caissa4096_siv_decrypt(key, syn1, NULL, 0, m1, 29, tag1);
    VALGRIND_MAKE_MEM_DEFINED(&bad_siv_ct, sizeof(bad_siv_ct));
    if (bad_siv_ct != 0) { fprintf(stderr, "[FAIL] Tampered SIV ciphertext was NOT rejected!\n"); return 1; }
    printf("[PASS] SIV 1-bit tag & ciphertext tamper rejected in constant time\n");

    /* 3c. Zero-length plaintext (len = 0) AEAD & SIV checks */
    uint8_t empty_buf[1] = {0};
    caissa4096_aead_encrypt(key, nonce, (const uint8_t *)"AAD-0", 5, empty_buf, 0, tag);
    int ok_aead0 = caissa4096_aead_decrypt(key, nonce, (const uint8_t *)"AAD-0", 5, empty_buf, 0, tag);
    VALGRIND_MAKE_MEM_DEFINED(&ok_aead0, sizeof(ok_aead0));
    if (!ok_aead0) { fprintf(stderr, "[FAIL] Zero-length AEAD round-trip failed!\n"); return 1; }

    caissa4096_siv_encrypt(key, nonce, (const uint8_t *)"AAD-0", 5, empty_buf, 0, syn1, tag1);
    int ok_siv0 = caissa4096_siv_decrypt(key, syn1, (const uint8_t *)"AAD-0", 5, empty_buf, 0, tag1);
    VALGRIND_MAKE_MEM_DEFINED(&ok_siv0, sizeof(ok_siv0));
    if (!ok_siv0) { fprintf(stderr, "[FAIL] Zero-length SIV round-trip failed!\n"); return 1; }
    tag1[0] ^= 1;
    int bad_siv0 = caissa4096_siv_decrypt(key, syn1, (const uint8_t *)"AAD-0", 5, empty_buf, 0, tag1);
    VALGRIND_MAKE_MEM_DEFINED(&bad_siv0, sizeof(bad_siv0));
    if (bad_siv0 != 0) { fprintf(stderr, "[FAIL] Zero-length tampered SIV tag was NOT rejected!\n"); return 1; }
    printf("[PASS] Zero-length (len = 0) AEAD & SIV checks under Valgrind CT\n");

    /* 4. Large multi-stripe 4-lane AVX2 Merkle-Sponge SIV test (5000 bytes > 4*1024B) */
    uint8_t big[5000], big_orig[5000];
    for (int i = 0; i < 5000; i++) big[i] = big_orig[i] = (uint8_t)((i * 37) ^ 0x5A);
#ifdef CAISSA_VALGRIND_CT
    VALGRIND_MAKE_MEM_UNDEFINED(big, sizeof(big));
#endif
    caissa4096_siv_encrypt(key, nonce, (const uint8_t *)"BIG-AAD", 7, big, sizeof(big), syn1, tag1);
    int ok_big = caissa4096_siv_decrypt(key, syn1, (const uint8_t *)"BIG-AAD", 7, big, sizeof(big), tag1);
    VALGRIND_MAKE_MEM_DEFINED(&ok_big, sizeof(ok_big));
    VALGRIND_MAKE_MEM_DEFINED(big, sizeof(big));
    if (!ok_big || memcmp(big, big_orig, sizeof(big)) != 0) {
        fprintf(stderr, "[FAIL] 5000B 4-lane AVX2 Merkle-Sponge SIV round-trip failed!\n"); return 1;
    }
    printf("[PASS] 5000B 4-Lane AVX2 Merkle-Sponge SIV under Valgrind Secret-Taint CT\n");

    /* 5. Strict RFC 5297-style SIV ("SIV1" domain separation + S' re-verification) */
    uint8_t sm[64], bad_nonce[16];
    memcpy(sm, "Strict-RFC5297-SIV-Verification-Test", 36);
    memcpy(bad_nonce, nonce, 16);
    bad_nonce[0] ^= 1;
#ifdef CAISSA_VALGRIND_CT
    VALGRIND_MAKE_MEM_UNDEFINED(sm, 36);
#endif
    caissa4096_siv_strict_encrypt(key, nonce, (const uint8_t *)"STRICT-AAD", 10, sm, 36, syn1, tag1);
    /* Wrong user_nonce MUST fail S' re-verification and zeroize sm */
    uint8_t sm_copy[64];
    memcpy(sm_copy, sm, 36);
    int bad_un = caissa4096_siv_strict_decrypt(key, bad_nonce, syn1, (const uint8_t *)"STRICT-AAD", 10, sm_copy, 36, tag1);
    VALGRIND_MAKE_MEM_DEFINED(&bad_un, sizeof(bad_un));
    VALGRIND_MAKE_MEM_DEFINED(sm_copy, 36);
    if (bad_un != 0) { fprintf(stderr, "[FAIL] Strict SIV accepted wrong user_nonce!\n"); return 1; }
    for (int i = 0; i < 36; i++) {
        if (sm_copy[i] != 0) { fprintf(stderr, "[FAIL] Strict SIV did not zeroize buffer on S' mismatch!\n"); return 1; }
    }
    int ok_strict = caissa4096_siv_strict_decrypt(key, nonce, syn1, (const uint8_t *)"STRICT-AAD", 10, sm, 36, tag1);
    VALGRIND_MAKE_MEM_DEFINED(&ok_strict, sizeof(ok_strict));
    VALGRIND_MAKE_MEM_DEFINED(sm, 36);
    if (!ok_strict || memcmp(sm, "Strict-RFC5297-SIV-Verification-Test", 36) != 0) {
        fprintf(stderr, "[FAIL] Strict SIV round-trip failed!\n"); return 1;
    }
    printf("[PASS] Strict RFC 5297-style SIV (SIV1 + S' re-verification + zeroize) under Valgrind CT\n");

    /* 6. CAISSA-512 1-Pass 8-Lane Duplex AEAD under Valgrind Secret-Taint CT */
    uint8_t d512[1029], d512_orig[1029], d512_tag[32];
    for (int i = 0; i < 1029; i++) d512[i] = d512_orig[i] = (uint8_t)((i * 43) ^ 0x3C);
#ifdef CAISSA_VALGRIND_CT
    VALGRIND_MAKE_MEM_UNDEFINED(d512, sizeof(d512));
#endif
    caissa512_duplex8x_encrypt_r(key, nonce, (const uint8_t *)"DUP-CT", 6, d512, sizeof(d512), d512_tag, CAISSA512_ROUNDS);
    int ok_d512 = caissa512_duplex8x_decrypt_r(key, nonce, (const uint8_t *)"DUP-CT", 6, d512, sizeof(d512), d512_tag, CAISSA512_ROUNDS);
    VALGRIND_MAKE_MEM_DEFINED(&ok_d512, sizeof(ok_d512));
    VALGRIND_MAKE_MEM_DEFINED(d512, sizeof(d512));
    if (!ok_d512 || memcmp(d512, d512_orig, sizeof(d512)) != 0) {
        fprintf(stderr, "[FAIL] CAISSA-512 1-Pass Duplex AEAD Valgrind CT round-trip failed!\n"); return 1;
    }
    printf("[PASS] CAISSA-512 1-Pass 8-Lane Duplex AEAD under Valgrind Secret-Taint CT (0 secret branches)\n");
    return 0;
}
