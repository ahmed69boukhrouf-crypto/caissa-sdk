# Audit Scope — CAISSA SDK v4.0.0

**Project:** CAISSA-2048 / CAISSA-4096 / CAISSA-512 (original toroidal ARX–chi permutations)  
**Core freeze baseline:** `743ac764acfd838783f31f20e9e264ffb3a2c98a` (`caissa-sdk` `main`, 2026-12-31)  
**Current `main` HEAD:** `fbe4888` (all 7 frozen core files byte-identical to `743ac76`, verified via `git diff 743ac76..fbe4888`; no third-party audit has been performed yet)  
**License:** AGPL-3.0-only + commercial dual license  
**Author:** Ahmed Boukhrouf (independent researcher, Morocco) — `ahmed69boukhrouf@gmail.com`

## 1. Objectives

Independently evaluate whether the CAISSA design and reference implementation meet the claimed
security margins, and identify any break, distinguisher, key-recovery, forgery, side-channel, or
implementation flaw under the threat model below.

## 2. Primitive & Mode Coverage

1. **Permutations:** `CAISSA-4096` (64×64-bit state, 12r default / 8r fast), `CAISSA-2048` (64×32-bit),
   `CAISSA-512` (16×32-bit). Non-linear layer: odd-split bijective `chi_(5+3)`; ARX rotations
   `(33,25,17,11)` 64-bit and `(17,13,9,5)` 32-bit; prime-root NUMS round constants (`iota_t`).
2. **Hash / XOF:** `caissa4096_hash` sponge (rate 2048, capacity 2048 bits, 32/64-byte outputs),
   `CAISSA-512` 8-lane tree hash, `caissa2048` sponge hash.
3. **AEAD (Encrypt-then-MAC):** `caissa4096_aead_encrypt/decrypt` (256-bit key, 128-bit nonce,
   256-bit tag, counter-mode encryption + 4-lane/8-lane Merkle-sponge MAC).
4. **SIV-then-EtM (§500-style synthetic nonce):** `caissa4096_siv_encrypt/decrypt` — stage 1 derives
   `syn_nonce16 = MAC(key, nonce, aad, pt)`, stage 2 encrypts under `(key, syn_nonce16)` and
   authenticates `(syn_nonce16, aad, ct)` with 256-bit tag; 48-byte overhead. Strict variant
   `caissa4096_siv_strict` (derived `K_siv || K_enc || K_mac` subkeys).
5. **KDF:** original freestanding RFC 9106 Argon2id (`caissa_argon2id.h`, KAT `test_argon2id_rfc9106.c`).
6. **SIMD / language equivalence:** scalar, AVX2, AVX-512, ARM64 NEON; C99, Rust (`no_std`), Python,
   JavaScript/WASM (zero-import 36,860-byte module), C#/.NET 9 reference (NDA for full source).

## 3. Threat Model

- **In scope:** network/file attackers with full knowledge of the design and one or more
  ciphertexts; chosen-plaintext/ciphertext attackers; nonce-misuse (SIV guarantee); timing/cache
  side channels on the reference C99/WASM implementations; memory-safety/UB bugs; malicious
  ciphertext/AAD/filename parsing; interop divergence between bindings.
- **Out of scope:** side channels on the host OS/JS engine microarchitecture; physical attacks;
  faults; FIPS 140-3/CC certification; the consumer PWA UI (`caissa-2048` repo PWA uses
  `caissa4096_siv.wasm` + bundled MIT `@noble/post-quantum` ML-KEM-768 — the bundled library is a
  separate third-party component, not original CAISSA code).

## 4. Target Files (line counts)

| File | Lines | Role |
|---|---:|---|
| `caissa4096.h` | 543 | 4096-bit permutation, CTR block generators (scalar/AVX2/AVX-512/NEON), OpenMP CTR |
| `caissa4096_aead.h` | 608 | Sponge hash, AEAD, SIV-then-EtM, strict SIV, constant-time compare, zeroize |
| `caissa2048.h` | 200 | 2048-bit permutation/hash core |
| `caissa512.h` | 761 | CAISSA-512 permutation, tree hash, duplex AEAD |
| `caissa_argon2id.h` | 357 | Freestanding RFC 9106 Argon2id |
| `caissa4096_wasm.c` | 139 | `wasm32 -nostdlib` export surface (hash/SIV/Argon2id) |
| `caissa_cli.c` | 213 | Signed native CLI (Linux/macOS/Windows) |
| `caissa2048.mjs` / `.py` / `.rs`, `caissa512.rs`, `lib.rs` | 703 | Reference bindings |
| `test_vectors.json` | — | Public KAT vectors (CAISSA-2048/4096 hash, SIV, Argon2id) |

## 5. Existing Self-Verification (context, not a substitute)

- CI: 12+ GitHub Actions workflows (KATs, static analysis, OSS-Fuzz/libFuzzer 500k execs, PractRand
  1 TB, TestU01 BigCrush/Crush, Z3 proofs, Valgrind CT, cppcheck, NIST SP 800-22, publish/release
  with provenance attestations).
- Reduced-round cryptanalysis scripts (`phase2_*.py`, `sat_active_bounds.py`, `z3_*.py`) and the
  open 2–6 round challenge (`CRYPTANALYSIS_CHALLENGE.md`, `challenge_reduced_rounds.c`).
- Spec: [audit/spec/CAISSA_ePrint_v2.2.pdf](spec/CAISSA_ePrint_v2.2.pdf) and [audit/spec/CAISSA_ePrint_v2.2.html](spec/CAISSA_ePrint_v2.2.html) (SHA-256 in `ARTIFACT_MANIFEST.md`), Zenodo DOI
  `10.5281/zenodo.25724626`, IACR ePrint submission pending.

## 6. Deliverables Requested

1. Written report with findings ranked by severity and exact file/line references.
2. Reproduction scripts/vectors for every claimed attack or distinguisher.
3. Retest of fixed findings at a follow-up commit.
4. Optional short "security assessment summary" publishable alongside the spec.

## 7. Exclusions & Constraints

- No production data yet; cipher is labeled experimental research.
- Key separation is required by design: do not reuse one 32-byte key across standard AEAD and SIV.
- No claim of FIPS 140-3 / Common Criteria compliance.
- Code is provided as-is with no warranty (see `LICENSE`).
