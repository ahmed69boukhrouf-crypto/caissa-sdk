/* ============================================================================
 * supercop_caissa4096.c — SUPERCOP / eBACS (bench.cr.yp.to) Standard API Adapter
 * Exposes standard SUPERCOP crypto_hash() and crypto_aead_encrypt/decrypt()
 * backed by 100% pure CAISSA-4096 (caissa4096_aead.h).
 * ============================================================================ */
#include "caissa4096_aead.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define CRYPTO_BYTES   32
#define CRYPTO_KEYBYTES 32
#define CRYPTO_NPUBBYTES 16
#define CRYPTO_ABYTES  32

int crypto_hash(unsigned char *out, const unsigned char *in, unsigned long long inlen) {
    caissa4096_hash(in, (size_t)inlen, out, CRYPTO_BYTES);
    return 0;
}

int crypto_aead_encrypt(
    unsigned char *c, unsigned long long *clen,
    const unsigned char *m, unsigned long long mlen,
    const unsigned char *ad, unsigned long long adlen,
    const unsigned char *nsec,
    const unsigned char *npub,
    const unsigned char *k) {
    (void)nsec;
    if (mlen > 0 && c != m) memcpy(c, m, (size_t)mlen);
    caissa4096_aead_encrypt(k, npub, ad, (size_t)adlen, c, (size_t)mlen, c + mlen);
    *clen = mlen + CRYPTO_ABYTES;
    return 0;
}

int crypto_aead_decrypt(
    unsigned char *m, unsigned long long *mlen,
    unsigned char *nsec,
    const unsigned char *c, unsigned long long clen,
    const unsigned char *ad, unsigned long long adlen,
    const unsigned char *npub,
    const unsigned char *k) {
    (void)nsec;
    if (clen < CRYPTO_ABYTES) return -1;
    unsigned long long plen = clen - CRYPTO_ABYTES;
    if (plen > 0 && m != c) memcpy(m, c, (size_t)plen);
    int ok = caissa4096_aead_decrypt(k, npub, ad, (size_t)adlen, m, (size_t)plen, c + plen);
    if (!ok) {
        if (plen > 0) caissa_zeroize(m, (size_t)plen);
        return -1;
    }
    *mlen = plen;
    return 0;
}
