# CAISSA-2048 & CAISSA-4096 Pure SDK — API Reference

> **Status:** `CAISSA-2048` and `CAISSA-4096 Pure` are experimental research primitives (Zenodo DOI: `10.5281/zenodo.25724626`, submitted to IACR ePrint (ID pending)). Do not use standalone for production confidentiality until independent third-party cryptanalysis is complete. For real files today, use `CAISSA Vault` Hybrid mode (`CAISSA-4096 SIV + NIST AES-256-GCM`).

---

## 1. C99 Core & SIMD API (`caissa4096.h`)

- `void caissa4096_permute_scalar(uint64_t s[64], int rounds)`
  - In-place bijective 8x8 toroidal ARX + `chi_(5+3)` permutation on a 4096-bit state (`rounds = 8` fast, `12` default).
- `void caissa4096_block_scalar(const uint64_t key4[4], const uint64_t nonce2[2], uint64_t ctr, uint8_t out512[512], int rounds)`
  - Generates one 512-byte keystream block (`key4`: 256-bit key, `nonce2`: 128-bit nonce, `ctr`: 64-bit counter).
- `void caissa4096_block4x_avx2(const uint64_t key4[4], const uint64_t nonce2[2], uint64_t start_ctr, uint8_t *out2048, int rounds)`
  - 4-lane AVX2 vectorized generator producing 2048 bytes bit-for-bit identical to scalar.
- `void caissa4096_block8x_avx512(...)` / `void caissa4096_block2x_neon(...)`
  - 8-lane AVX-512 (4096 B) and 2-lane ARM64 NEON (1024 B) bit-for-bit identical generators.
- `void caissa4096_xor_parallel(uint8_t *buf, size_t len, const uint64_t key4[4], const uint64_t nonce2[2], uint64_t start_ctr, int rounds, int use_openmp)`
  - Encrypts/decrypts `buf[0..len-1]` in place via CTR XOR.
- `void caissa_zeroize(void *ptr, size_t len)`
  - Volatile compiler-proof memory wipe.

---

## 2. C99 AEAD, SIV & Sponge Hash API (`caissa4096_aead.h`)

- `void caissa4096_hash(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len)`
  - Variable-length sponge hash (e.g., `out_len = 32` for 256-bit digest).
- `int caissa4096_ct_equal32(const uint8_t a[32], const uint8_t b[32])`
  - Constant-time 32-byte tag comparison with `volatile` compiler barrier. Returns `1` if equal, `0` otherwise.
- `void caissa4096_aead_encrypt(const uint8_t key32[32], const uint8_t nonce16[16], const uint8_t *aad, size_t aad_len, uint8_t *buf, size_t len, uint8_t tag32[32])`
  - Encrypt-then-MAC AEAD (`buf` encrypted in place; writes 32-byte `tag32`).
- `int caissa4096_aead_decrypt(const uint8_t key32[32], const uint8_t nonce16[16], const uint8_t *aad, size_t aad_len, uint8_t *buf, size_t len, const uint8_t expected_tag32[32])`
  - Verifies 32-byte tag in constant time before decrypting. Returns `1` on success, `0` on auth failure (never releases unauthenticated plaintext).
- `void caissa4096_siv_encrypt(const uint8_t key32[32], const uint8_t nonce16[16], const uint8_t *aad, size_t aad_len, uint8_t *buf, size_t len, uint8_t syn_nonce16[16], uint8_t tag32[32])`
  - Two-stage Synthetic-Nonce Encrypt-then-MAC (`SIV-then-EtM`) encryption: derives `syn_nonce16` from `MAC(key, nonce16, aad, plaintext)`, then encrypts under `(key, syn_nonce16)` and computes 256-bit EtM `tag32` over `(syn_nonce16, aad, ciphertext)` (`48`-byte overhead `syn_nonce16 || tag32`). **Key separation:** do not reuse the same 32-byte master key between `caissa4096_aead_encrypt` and `caissa4096_siv_encrypt`.
- `int caissa4096_siv_decrypt(const uint8_t key32[32], const uint8_t syn_nonce16[16], const uint8_t *aad, size_t aad_len, uint8_t *buf, size_t len, const uint8_t expected_tag32[32])`
  - Synthetic-Nonce EtM decryption: verifies the 256-bit EtM tag `expected_tag32` in constant time before decrypting (does not re-derive or re-verify `syn_nonce16` against the recovered plaintext). Returns `1` on success, `0` on rejection. **Key separation:** do not reuse keys between `caissa4096_aead_encrypt` and `caissa4096_siv_encrypt`.

---

## 3. JavaScript / WebAssembly API (`npm: caissa-2048`)

```js
import { loadCaissa4096Wasm } from 'caissa-2048/wasm';
const caissa = await loadCaissa4096Wasm('./caissa4096_siv.wasm');
const digest32 = caissa.hash(uint8Input, 32);
const { ciphertext, syntheticNonce, tag } = caissa.sivEncrypt(key32, nonce16, plaintext, aad);
const plaintextOrNull = caissa.sivDecrypt(key32, syntheticNonce, ciphertext, tag, aad);
```

- Freestanding WASM exports (`caissa4096_wasm.c`) also include zero-escape in-WASM passphrase SIV (`caissa_wasm_pass_siv_encrypt` / `caissa_wasm_pass_siv_decrypt`), zeroizing derived 32-byte keys inside WASM linear memory before returning.

**Public test vectors:** [`test_vectors.json`](test_vectors.json) contains deterministic CAISSA-2048 hash, CAISSA-4096 hash/SIV, and Argon2id vectors with matching wire formats. Verify with `node verify_test_vectors.mjs <path/to/caissa4096_siv.wasm>` (standalone, does not generate vectors); regenerate with `node gen_test_vectors.mjs <path/to/caissa4096_siv.wasm>`.

---

## 4. Rust Crate API (`crates.io: caissa-2048`)

- `caissa_2048::caissa_hash_256(data: &[u8]) -> [u8; 32]`
- `caissa_2048::caissa_permute(state: &mut [u32; 64], rounds: usize)`
- Binary `caissa2048-kat` verifies official Zenodo v2 Known-Answer Test vectors.
