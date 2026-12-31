/* ============================================================================
 * caissa_cli.c — Standalone Native CLI for CAISSA-4096 SIV + RFC 9106 Argon2id
 * Dual-licensed: AGPL-3.0-only / Commercial
 * Zero external dependencies | Constant-time verify-before-write | Stack-zeroized
 * ============================================================================ */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

#include "caissa4096_aead.h"
#include "caissa_argon2id.h"

static const uint8_t CLI_MAGIC[5] = { 'C', 'C', 'L', 'I', '1' }; /* CCLI1 | salt(16) | syn(16) | tag(32) | ct */

static int csprng_bytes(uint8_t *buf, size_t len) {
#ifdef _WIN32
    return BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return 0;
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n <= 0) { close(fd); return 0; }
        got += (size_t)n;
    }
    close(fd);
    return 1;
#endif
}

static uint8_t *read_entire_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    rewind(f);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1u);
    if (!buf) { fclose(f); return NULL; }
    if (sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf); fclose(f); return NULL;
    }
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

static int derive_key_argon2id(const char *pass, const uint8_t salt[16], uint8_t key32[32]) {
    uint32_t m_kib = 32768u; /* 32 MiB, t=3, p=1 (RFC 9106) */
    uint32_t blocks = caissa_argon2id_blocks(m_kib, 1u);
    size_t ws_sz = (size_t)blocks * 1024u;
    uint64_t *ws = (uint64_t *)malloc(ws_sz);
    if (!ws) return 0;
    int ok = caissa_argon2id_raw((const uint8_t *)pass, (uint32_t)strlen(pass),
                                 salt, 16u, NULL, 0u, NULL, 0u,
                                 3u, m_kib, 1u, key32, 32u, ws, ws_sz);
    free(ws);
    return ok;
}

static int cmd_selftest(void) {
    /* 1. RFC 9106 Sec 5.3 Argon2id KAT */
    uint8_t pass[32], salt[16], secret[8], ad[12], out[32];
    memset(pass, 0x01, 32); memset(salt, 0x02, 16);
    memset(secret, 0x03, 8); memset(ad, 0x04, 12);
    static const uint8_t exp_a2[32] = {
        0x0d,0x64,0x0d,0xf5,0x8d,0x78,0x76,0x6c, 0x08,0xc0,0x37,0xa3,0x4a,0x8b,0x53,0xc9,
        0xd0,0x1e,0xf0,0x45,0x2d,0x75,0xb6,0x5e, 0xb5,0x25,0x20,0xe9,0x6b,0x01,0xe6,0x59
    };
    uint32_t blocks = caissa_argon2id_blocks(32, 4);
    uint64_t *ws = (uint64_t *)malloc((size_t)blocks * 1024u);
    if (!ws) return 1;
    int ok = caissa_argon2id_raw(pass, 32, salt, 16, secret, 8, ad, 12,
                                 3, 32, 4, out, 32, ws, (size_t)blocks * 1024u);
    free(ws);
    if (!ok || memcmp(out, exp_a2, 32) != 0) {
        fprintf(stderr, "[FAIL] RFC 9106 Argon2id KAT failed\n");
        return 1;
    }

    /* 2. CAISSA-4096 SIV round-trip + 1-bit tamper rejection */
    uint8_t key[32], nonce[16], syn[16], tag[32];
    memset(key, 0x42, 32); memset(nonce, 0x11, 16);
    const char *msg = "CAISSA-CLI native selftest payload";
    size_t len = strlen(msg);
    uint8_t buf[64];
    memcpy(buf, msg, len);
    caissa4096_siv_encrypt(key, nonce, (const uint8_t *)"CLI", 3, buf, len, syn, tag);
    tag[0] ^= 1u;
    if (caissa4096_siv_decrypt(key, syn, (const uint8_t *)"CLI", 3, buf, len, tag) != 0) {
        fprintf(stderr, "[FAIL] Tampered SIV tag accepted!\n");
        return 1;
    }
    tag[0] ^= 1u;
    if (!caissa4096_siv_decrypt(key, syn, (const uint8_t *)"CLI", 3, buf, len, tag) || memcmp(buf, msg, len) != 0) {
        fprintf(stderr, "[FAIL] SIV decrypt mismatch!\n");
        return 1;
    }
    printf("[PASS] caissa-cli selftest: RFC 9106 Argon2id + CAISSA-4096 SIV verified!\n");
    return 0;
}

static int cmd_hash(const char *path) {
    size_t len = 0;
    uint8_t *data = read_entire_file(path, &len);
    if (!data) { fprintf(stderr, "Error: cannot read %s\n", path); return 1; }
    uint8_t digest[32];
    caissa4096_hash(data, len, digest, 32);
    free(data);
    for (int i = 0; i < 32; i++) printf("%02x", digest[i]);
    printf("  %s\n", path);
    return 0;
}

static int cmd_encrypt(const char *in_path, const char *out_path, const char *pass) {
    if (strlen(pass) < 8) { fprintf(stderr, "Error: passphrase must be at least 8 chars.\n"); return 1; }
    size_t len = 0;
    uint8_t *buf = read_entire_file(in_path, &len);
    if (!buf) { fprintf(stderr, "Error: cannot read %s\n", in_path); return 1; }
    uint8_t salt[16], nonce[16], key[32], syn[16], tag[32];
    if (!csprng_bytes(salt, 16) || !csprng_bytes(nonce, 16)) {
        fprintf(stderr, "Error: OS CSPRNG failed.\n");
        caissa_zeroize(buf, len); free(buf); return 1;
    }
    if (!derive_key_argon2id(pass, salt, key)) {
        fprintf(stderr, "Error: Argon2id KDF failed.\n");
        caissa_zeroize(buf, len); free(buf); return 1;
    }
    caissa4096_siv_encrypt(key, nonce, salt, 16, buf, len, syn, tag);
    caissa_zeroize(key, sizeof(key));

    FILE *out = fopen(out_path, "wb");
    if (!out) {
        fprintf(stderr, "Error: cannot open %s for writing.\n", out_path);
        free(buf); return 1;
    }
    int ok = (fwrite(CLI_MAGIC, 1, 5, out) == 5) &&
             (fwrite(salt, 1, 16, out) == 16) &&
             (fwrite(syn, 1, 16, out) == 16) &&
             (fwrite(tag, 1, 32, out) == 32) &&
             (len == 0 || fwrite(buf, 1, len, out) == len);
    fclose(out);
    free(buf);
    if (!ok) { fprintf(stderr, "Error: write failed.\n"); return 1; }
    printf("[OK] Encrypted %s (%zu B) -> %s (Argon2id 32 MiB + CAISSA-4096 SIV)\n", in_path, len, out_path);
    return 0;
}

static int cmd_decrypt(const char *in_path, const char *out_path, const char *pass) {
    size_t raw_len = 0;
    uint8_t *raw = read_entire_file(in_path, &raw_len);
    if (!raw) { fprintf(stderr, "Error: cannot read %s\n", in_path); return 1; }
    if (raw_len < 69 || memcmp(raw, CLI_MAGIC, 5) != 0) {
        fprintf(stderr, "Error: not a valid CCLI1 encrypted file.\n");
        free(raw); return 1;
    }
    const uint8_t *salt = raw + 5;
    const uint8_t *syn  = raw + 21;
    const uint8_t *tag  = raw + 37;
    uint8_t *ct = raw + 69;
    size_t ct_len = raw_len - 69;
    uint8_t key[32];
    if (!derive_key_argon2id(pass, salt, key)) {
        fprintf(stderr, "Error: Argon2id KDF failed.\n");
        free(raw); return 1;
    }
    int ok = caissa4096_siv_decrypt(key, syn, salt, 16, ct, ct_len, tag);
    caissa_zeroize(key, sizeof(key));
    if (!ok) {
        fprintf(stderr, "[REJECTED] Authentication failed (wrong passphrase or tampered file).\n");
        caissa_zeroize(raw, raw_len); free(raw); return 1;
    }
    FILE *out = fopen(out_path, "wb");
    if (!out) {
        fprintf(stderr, "Error: cannot open %s for writing.\n", out_path);
        caissa_zeroize(raw, raw_len); free(raw); return 1;
    }
    int w_ok = (ct_len == 0 || fwrite(ct, 1, ct_len, out) == ct_len);
    fclose(out);
    caissa_zeroize(raw, raw_len);
    free(raw);
    if (!w_ok) { fprintf(stderr, "Error: write failed.\n"); return 1; }
    printf("[OK] Verified 256-bit tag & decrypted %s (%zu B) -> %s\n", in_path, ct_len, out_path);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "CAISSA-4096 Native CLI (RFC 9106 Argon2id + CAISSA-4096 SIV)\n"
                        "Usage:\n"
                        "  caissa-cli selftest\n"
                        "  caissa-cli hash <file>\n"
                        "  caissa-cli encrypt <in> <out> <passphrase>\n"
                        "  caissa-cli decrypt <in> <out> <passphrase>\n");
        return 1;
    }
    if (strcmp(argv[1], "selftest") == 0) return cmd_selftest();
    if (strcmp(argv[1], "hash") == 0 && argc == 3) return cmd_hash(argv[2]);
    if (strcmp(argv[1], "encrypt") == 0 && argc == 5) return cmd_encrypt(argv[2], argv[3], argv[4]);
    if (strcmp(argv[1], "decrypt") == 0 && argc == 5) return cmd_decrypt(argv[2], argv[3], argv[4]);
    fprintf(stderr, "Invalid arguments. Run `caissa-cli` with no args for usage.\n");
    return 1;
}
