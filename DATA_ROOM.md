# CAISSA-2048, CAISSA-4096 & CAISSA-512 SDK v4.0.0 — Enterprise Data Room & Due Diligence Pack

**Prepared By:** Ahmed Boukhrouf (`ahmed69boukhrouf@gmail.com`)  
**Date:** December 31, 2026  
**Official DOI (Concept):** https://doi.org/10.5281/zenodo.25717213  
**Latest Published Record:** https://doi.org/10.5281/zenodo.25724626  
**Public SDK & Reproducible CI:** https://github.com/ahmed69boukhrouf-crypto/caissa-sdk  
**Live Browser Demo:** https://ahmed69boukhrouf-crypto.github.io/caissa-2048/

> **Confidentiality:** This public summary contains zero private master keys or proprietary internal tooling. Full `.NET 9` source, test harnesses, and commercial evaluation terms are available under mutual NDA.

---

## 1. Clean-Room IP & Provenance Statement

| Attribute | Status |
|---|---|
| **Author & Sole Rights Holder** | Ahmed Boukhrouf (independent researcher, Morocco) |
| **External Crypto Dependencies (Pure SDK Core)** | **ZERO** — no imported AES, SHA-2, SHA-3, Blake2b, ChaCha20, or borrowed S-boxes; Argon2id is an original freestanding RFC 9106 implementation |
| **Bundled Third-Party Component (Vault PWA only)** | `@noble/post-quantum` (MIT License, © Paul Miller) for NIST FIPS 203 ML-KEM-768 in `ml_kem768.mjs` (SHA-256 `8f9a505a…a87e53d9`). Not original CAISSA code; pure SDK core does not depend on it. |
| **Round Constants** | Original prime-root NUMS values $\lfloor \operatorname{frac}(\sqrt{p_k}) \cdot 2^w \rfloor$ for the 48 primes $p_k \ge 101$ |
| **ARX Rotation Quadruples** | Original `(17, 13, 9, 5)` (32-bit) and `(33, 25, 17, 11)` (64-bit) |
| **Non-Linear Layer** | Original odd-split bijective $\chi_{5+3}$ (zero lookup tables, branch-free) |
| **AI Tooling Disclosure** | Transparently disclosed across public posts (`AI-assisted` for documentation, CI automation, and code scaffolding; core design, parameters, verification decisions, and IP ownership remain the author's) |
| **Patent Encumbrances** | None declared; no third-party patented algorithms or copyleft code imported (bundled `@noble/post-quantum` is MIT-licensed and its notice is preserved in-file) |

---

## 2. Threat Model & Honest Security Boundaries

### What CAISSA Pure v4.0.0 Protects Against
- **Cache-timing & S-box side channels:** Zero lookup tables, zero secret-dependent branches (verified via Valgrind secret-taint CT `0 errors` and `dudect` $t < 4.5$).
- **Nonce-misuse in AEAD (Two-Stage `SIV-then-EtM` & Key Separation):** `CAISSA-SIV` is a two-stage Synthetic-Nonce Encrypt-then-MAC construction (`48`-byte overhead: `syn_nonce16 || tag32`). Stage 1 derives `syn_nonce16 = MAC(key, user_nonce, aad, plaintext)`; Stage 2 encrypts under `(key, syn_nonce16)` and computes a 256-bit EtM `tag32` over `(syn_nonce16, aad, ciphertext)`. Decryption verifies `tag32` in constant time before decrypting (and does not re-derive or re-verify `syn_nonce16` against the recovered plaintext). **Key separation:** do not reuse the same 32-byte master key between `caissa4096_aead_encrypt` and `caissa4096_siv_encrypt`.
- **Subspace & slide attacks (component level):** `(+1,+1)` toroidal diagonals and `(+2,+1)` strides ensure `64/64` active words in Round 1; prime-root constants break all-zero fixed points (`Z3 UNSAT`).
- **Memory corruption & UB in reference C99 SDK:** `ASan + UBSan + libFuzzer` (`500,000` executions, `max_len=4 KB`, `0` crashes, `0` UB), explicit `caissa_zeroize()` wiping, endian-safe LE load/store.
- **Cross-platform divergence:** Precomputed immutable `static const` constants guarantee bit-for-bit identity on x86-64, ARM64, WASM, and MSVC.

### Explicit Limitations (No Hype)
1. **No paid third-party cryptanalytic audit yet.** Do **not** deploy `CAISSA` to protect life-safety or regulated production data without an independent external cryptographic review (e.g., Trail of Bits, Quarkslab, NCC Group, Kudelski).
2. **ARM64 NEON 2-lane intrinsics (`caissa4096_block2x_neon`, `caissa4096_permute2x_neon`) are implemented and verified bit-for-bit identical to scalar in CI.** Freestanding WASM builds currently use scalar C99 (`36,860 B`, zero imports, incl. RFC 9106 Argon2id). On x86-64 without AES-NI, the 4-lane AVX2 Merkle-Sponge MAC already beats `OpenSSL AES-256-GCM-SIV` by **`1.85×` (12r)** and **`2.47×` (8r)** (`268.8` / `358.5` vs `145.3 MB/s`).
3. **Not FIPS 140-3 / Common Criteria certified.**

---

## 3. Competitive Positioning Matrix

| Feature | `CAISSA-4096 Pure v4.0.0` | `Ascon` (NIST LWC) | `ChaCha20-Poly1305` | `AES-256-GCM-SIV` |
|---|---|---|---|---|
| **State Width** | **4096-bit** (8×8×64b) | 320-bit | 512-bit (cipher) | 128-bit |
| **All-in-One Construction** | Hash + AEAD + SIV + KDF + XOF | Hash + AEAD + XOF | Cipher + MAC | SIV AEAD only |
| **Zero Lookup Tables / CT** | Yes | Yes | Yes | Needs HW AES-NI |
| **Speed Drop w/o AES-NI** | **0%** (`268.8 MB/s` 12r · `358.5 MB/s` 8r) | Low | 0% (ARX/AVX2, no AES-NI) | **3.5× drop** (`502 → 145 MB/s`) |
| **Zero-Dep WASM Size** | **36,860 B** raw (zero-dep, incl. Argon2id + SIV) | ~5–12 KB | ~10–25 KB | Rare / large |
| **External Academic Audits** | **Pending ([Open Challenge: 2–6 rounds of CAISSA-4096](CRYPTANALYSIS_CHALLENGE.md))** | Extensive (NIST) | Extensive (IETF) | Extensive (RFC 8452) |

---

## 4. Verifiable Evidence Index (All Public, 0 CI Warnings)

| Artifact / Audit | Run ID / Link | Key Result |
|---|---|---|
| **TestU01 1.2.3 BigCrush** | `CAISSA-2048-Pure` run `52316283460` | `106 tests (160 statistics) — All passed` (`02:06:03`) |
| **TestU01 1.2.3 Crush** | `CAISSA-2048-Pure` run `52307713015` | `144 / 144 PASS` (`00:19:57`) |
| **PractRand v0.95 (1 TB)** | `caissa-sdk` run [`52639153155`](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/runs/52639153155) | `397 tests, 0 anomalies` |
| **Public Audit (Z3 + DDT/LAT + Valgrind + OSS-Fuzz)** | `caissa-sdk` run [`52346340871`](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/runs/52346340871) | `success`, `0 annotations`; `libFuzzer` `500,000 executions (max_len=4 KB, ASan + UBSan, 0 crashes, 0 UB)` |
| **WASM Build & SIV/ARM64/No-AES-NI Bench** | `caissa-sdk` run [`52349042006`](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/runs/52349042006) | `success`, `0 annotations`, SIV `2.47×` faster vs no-AES-NI GCM-SIV |
| **Public SDK CI (C99/Py/JS/Rust KATs)** | `caissa-sdk` run [`52344427133`](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/runs/52344427133) | `success`, `0 annotations` |
| **Core Footprint (`gcc -Os`)** | `caissa-sdk` run `52340300246` | `3,548 bytes` `.text` (`0` `.data`/`.bss`) |

---

## 5. Verified Phase 2 Reduced-Round Cryptanalysis & Fair Multi-Size WASM Benchmarks

### 5.1 Phase 2 Reduced-Round Cryptanalysis Summary
- **`L1..L3` Chessboard-Color Invariant:** Sub-layers `L1` (rows), `L2` (columns), and `L3` (`(+1,+1)` diagonals) preserve the chessboard parity `(row + col) mod 2`, yielding a probability-1 boomerang distinguisher across `L1..L3` before `L4` (`(+2,+1)` stride) and `L5` ($\chi_{5+3}$) destroy the invariant.
- **Exact `qr64` MSB Trail:** Within a single 64-bit ARX quarter-round `qr64`, the 3-word MSB difference `{a, b, c} = 2^{63}` propagates with probability 1 to `{b' = 2^{10}, c' = 2^{63}}`.
- **1-Round Practical Boomerang:** A 1-round (`r = 1`) exact boomerang distinguisher succeeds empirically at `3/200 ≈ 2^{-6.06}`.
- **Complete Saturation at `r = 2`:** Across rotational-XOR (`RX`, tested `r = 1..4`), boomerang, and `2^{12}` integral probes, all empirical distinguishers saturate completely at `r = 2` (providing a **4× margin** at `8` rounds and a **6× margin** at `12` rounds against these probes).
- **Round-Constant Injection Overlap (`iota_t`):** The dynamic injection slot `s[(7r) mod 64]` overlaps with the static center slots at rounds `r = 0, 1, 4, 5` (documented transparently in [DESIGN_RATIONALE.md](DESIGN_RATIONALE.md)).

### 5.2 Honest Multi-Size Node.js WASM Benchmark (`i5-6200U`, Node `v22.23.3`, 1T)
Measured as the median of 5 runs on a single thread (`Intel Core i5-6200U`, `Node.js v22.23.3`, freestanding `wasm32 -nostdlib`):
- **Artifact & Startup:** `36,860 B` raw WASM • `12,197 B` gzip • `0.409 ms` module init (includes Argon2id + SIV).

| Payload Size | `CAISSA-4096` Hash (WASM 1T) | `CAISSA-4096` SIV (WASM 1T) |
|---|---:|---:|
| `64 B` | `7.98 MB/s` | `0.38 MB/s` |
| `1 KB` | `29.58 MB/s` | `3.91 MB/s` |
| `16 KB` | `37.50 MB/s` | `11.90 MB/s` |
| `1 MB` | `38.35 MB/s` | `13.68 MB/s` |
| `8 MB` | `26.39 MB/s` | `13.10 MB/s` |

> **Honest Context:** Native OpenSSL C/assembly implementations (especially with hardware AES-NI / SHA-NI / AVX2) are substantially faster for bulk throughput. The freestanding WASM module targets zero-dependency portability, minimal bundle size (`12.2 KB` gzip), and sub-millisecond cold start (`0.409 ms`) inside browser and Node.js runtimes.

---

## 6. Commercial Licensing & Acquisition Options

| Tier | License Scope | Ideal For |
|---|---|---|
| **Open-Source / Research** | `AGPLv3` (public `caissa-sdk`) | Academic review, cryptanalysis, open-source tools |
| **Evaluation License** | 90-day private NDA evaluation + full C#/.NET 9 & C99 repos | Security firms, embedded vendors, due diligence |
| **Commercial Production** | Non-exclusive proprietary license (no AGPL copyleft) | SDKs, VPN/storage tools, IoT/WASM products |
| **Exclusive IP Acquisition** | Full copyright assignment (source, proofs, specs, domains) | Strategic buyers building a proprietary crypto stack |

**Contact for NDA / Evaluation / Licensing:** `ahmed69boukhrouf@gmail.com`
