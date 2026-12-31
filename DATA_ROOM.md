# CAISSA-2048 & CAISSA-4096 Pure v2.1 — Enterprise Data Room & Due Diligence Pack

**Prepared By:** Ahmed Boukhrouf (`ahmed69boukhrouf@gmail.com`)  
**Date:** December 28, 2026  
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
| **External Crypto Dependencies** | **ZERO** — no AES, SHA-2, SHA-3, Argon2, Blake2b, ChaCha20, or borrowed S-boxes |
| **Round Constants** | Original prime-root NUMS values $\lfloor \operatorname{frac}(\sqrt{p_k}) \cdot 2^w \rfloor$ for the 48 primes $p_k \ge 101$ |
| **ARX Rotation Quadruples** | Original `(17, 13, 9, 5)` (32-bit) and `(33, 25, 17, 11)` (64-bit) |
| **Non-Linear Layer** | Original odd-split bijective $\chi_{5+3}$ (zero lookup tables, branch-free) |
| **AI Tooling Disclosure** | Transparently disclosed across public posts (`AI-assisted` for documentation, CI automation, and code scaffolding; core design, parameters, verification decisions, and IP ownership remain the author's) |
| **Patent Encumbrances** | None declared; no third-party patented algorithms or copyleft code imported |

---

## 2. Threat Model & Honest Security Boundaries

### What CAISSA Pure v2.1 Protects Against
- **Cache-timing & S-box side channels:** Zero lookup tables, zero secret-dependent branches (verified via Valgrind secret-taint CT `0 errors` and `dudect` $t < 4.5$).
- **Nonce-misuse in AEAD:** `CAISSA-SIV` derives a synthetic nonce from `MAC(key, user_nonce, aad, plaintext)` before encrypting.
- **Subspace & slide attacks (component level):** `(+1,+1)` toroidal diagonals ensure `64/64` active words in Round 1; prime-root constants break all-zero fixed points (`Z3 UNSAT`).
- **Memory corruption & UB in reference C99 SDK:** `ASan + UBSan + libFuzzer` (`191,000+` runs, `0` crashes, `0` UB), explicit `caissa_zeroize()` wiping, endian-safe LE load/store.
- **Cross-platform divergence:** Precomputed immutable `static const` constants guarantee bit-for-bit identity on x86-64, ARM64, WASM, and MSVC.

### Explicit Limitations (No Hype)
1. **No paid third-party cryptanalytic audit yet.** Do **not** deploy `CAISSA` to protect life-safety or regulated production data without an independent external cryptographic review (e.g., Trail of Bits, Quarkslab, NCC Group, Kudelski).
2. **ARM64 NEON 2-lane intrinsics (`caissa4096_block2x_neon`, `caissa4096_permute2x_neon`) are implemented and verified bit-for-bit identical to scalar in CI.** Freestanding WASM builds currently use scalar C99 (`19,047 B`, zero imports). On x86-64 without AES-NI, the 4-lane AVX2 Merkle-Sponge MAC already beats `OpenSSL AES-256-GCM-SIV` by **`1.85×` (12r)** and **`2.47×` (8r)** (`268.8` / `358.5` vs `145.3 MB/s`).
3. **Not FIPS 140-3 / Common Criteria certified.**

---

## 3. Competitive Positioning Matrix

| Feature | `CAISSA-4096 Pure v2.1` | `Ascon` (NIST LWC) | `ChaCha20-Poly1305` | `AES-256-GCM-SIV` |
|---|---|---|---|---|
| **State Width** | **4096-bit** (8×8×64b) | 320-bit | 512-bit (cipher) | 128-bit |
| **All-in-One Construction** | Hash + AEAD + SIV + KDF + XOF | Hash + AEAD + XOF | Cipher + MAC | SIV AEAD only |
| **Zero Lookup Tables / CT** | Yes | Yes | Yes | Needs HW AES-NI |
| **Speed Drop w/o AES-NI** | **0%** (`268.8 MB/s` 12r · `358.5 MB/s` 8r) | Low | 0% (ARX/AVX2, no AES-NI) | **3.5× drop** (`502 → 145 MB/s`) |
| **Zero-Dep WASM Size** | **19,047 B** raw (zero-dep, incl. 4-lane MAC) | ~5–12 KB | ~10–25 KB | Rare / large |
| **External Academic Audits** | **Pending (Open Challenge)** | Extensive (NIST) | Extensive (IETF) | Extensive (RFC 8452) |

---

## 4. Verifiable Evidence Index (All Public, 0 CI Warnings)

| Artifact / Audit | Run ID / Link | Key Result |
|---|---|---|
| **TestU01 1.2.3 BigCrush** | `CAISSA-2048-Pure` run `52316283460` | `160 / 160 PASS` (`02:06:03`) |
| **TestU01 1.2.3 Crush** | `CAISSA-2048-Pure` run `52307713015` | `144 / 144 PASS` (`00:19:57`) |
| **PractRand v0.95 (1 TB)** | `caissa-sdk` run [`52639153155`](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/runs/52639153155) | `397 tests, 0 anomalies` |
| **Public Audit (Z3 + DDT/LAT + Valgrind + OSS-Fuzz)** | `caissa-sdk` run [`52346340871`](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/runs/52346340871) | `success`, `0 annotations` |
| **WASM Build & SIV/ARM64/No-AES-NI Bench** | `caissa-sdk` run [`52349042006`](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/runs/52349042006) | `success`, `0 annotations`, SIV `2.47×` faster vs no-AES-NI GCM-SIV |
| **Public SDK CI (C99/Py/JS/Rust KATs)** | `caissa-sdk` run [`52344427133`](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/runs/52344427133) | `success`, `0 annotations` |
| **Core Footprint (`gcc -Os`)** | `caissa-sdk` run `52340300246` | `3,548 bytes` `.text` (`0` `.data`/`.bss`) |

---

## 5. Commercial Licensing & Acquisition Options

| Tier | License Scope | Ideal For |
|---|---|---|
| **Open-Source / Research** | `AGPLv3` (public `caissa-sdk`) | Academic review, cryptanalysis, open-source tools |
| **Evaluation License** | 90-day private NDA evaluation + full C#/.NET 9 & C99 repos | Security firms, embedded vendors, due diligence |
| **Commercial Production** | Non-exclusive proprietary license (no AGPL copyleft) | SDKs, VPN/storage tools, IoT/WASM products |
| **Exclusive IP Acquisition** | Full copyright assignment (source, proofs, specs, domains) | Strategic buyers building a proprietary crypto stack |

**Contact for NDA / Evaluation / Licensing:** `ahmed69boukhrouf@gmail.com`
