# CAISSA-2048, CAISSA-4096 & CAISSA-512 SDK (`v4.0.0`)

**100% Original Toroidal ARX–$\chi$ Permutations (`CAISSA-4096` / `CAISSA-2048` / `CAISSA-512`) + Freestanding RFC 9106 Argon2id + Signed 3-OS `caissa-cli`**  
Pure Core: Zero AES • Zero SHA-256 • Zero S-Box Lookup Tables • Zero External Dependencies* • Built-in Freestanding RFC 9106 Argon2id KDF  
*(Pure SDK core only. The optional CAISSA Vault PWA bundles the MIT-licensed `@noble/post-quantum` ML-KEM-768 module for its FIPS 203 post-quantum hybrid; see `DATA_ROOM.md`.)

[![CI](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/workflows/verify.yml/badge.svg)](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/workflows/verify.yml)
[![Public Audit](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/workflows/public-audit.yml/badge.svg)](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/workflows/public-audit.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/ahmed69boukhrouf-crypto/caissa-sdk/badge)](https://scorecard.dev/viewer/?uri=github.com/ahmed69boukhrouf-crypto/caissa-sdk)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/19097/badge)](https://www.bestpractices.dev/projects/19097)
[![NIST SP 800-22](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/workflows/nist-sp800-22.yml/badge.svg)](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/workflows/nist-sp800-22.yml)
[![cppcheck](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/workflows/static-analysis-cppcheck.yml/badge.svg)](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/workflows/static-analysis-cppcheck.yml)
[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=ahmed69boukhrouf-crypto_caissa-sdk&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=ahmed69boukhrouf-crypto_caissa-sdk)
[![Coverity Scan Build Status](https://scan.coverity.com/projects/33460/badge.svg)](https://scan.coverity.com/projects/caissa-sdk)
[![Google ClusterFuzzLite](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/workflows/cflite.yml/badge.svg)](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/workflows/cflite.yml)
[![dudect Constant-Time](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/workflows/dudect-milp-ci.yml/badge.svg)](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/workflows/dudect-milp-ci.yml)
[![DOI](https://img.shields.io/badge/Zenodo%20DOI-10.5281%2Fzenodo.25724626-blue)](https://doi.org/10.5281/zenodo.25724626)
[![Throughput](https://img.shields.io/badge/C99%20AVX2%20(4%20vCPU%20OpenMP%208r%20CTR)-1%2C631.3%20MB%2Fs-brightgreen)](#verified-benchmarks--security-audits)
[![TestU01 BigCrush](https://img.shields.io/badge/TestU01%20BigCrush-160%2F160%20PASSED-brightgreen)](#verified-benchmarks--security-audits)
[![TestU01 Crush](https://img.shields.io/badge/TestU01%20Crush-144%2F144%20PASSED-brightgreen)](#verified-benchmarks--security-audits)
[![PractRand](https://img.shields.io/badge/PractRand%20v0.95-1%20TB%20%2F%200%20Anomalies-brightgreen)](#verified-benchmarks--security-audits)
[![Z3 SMT](https://img.shields.io/badge/Microsoft%20Z3%20SMT-7%2F7%20PROVEN%20UNSAT-brightgreen)](#verified-benchmarks--security-audits)
[![Valgrind CT](https://img.shields.io/badge/Valgrind%20Secret--Taint-0%20Errors-brightgreen)](#verified-benchmarks--security-audits)
[![npm](https://img.shields.io/npm/v/caissa-2048?label=npm&color=cb3837)](https://www.npmjs.com/package/caissa-2048)
[![crates.io](https://img.shields.io/crates/v/caissa-2048?label=crates.io&color=dea584)](https://crates.io/crates/caissa-2048)
[![License](https://img.shields.io/badge/License-AGPLv3%20%2F%20Commercial-orange)](LICENSE)

> **⚠️ EXPERIMENTAL RESEARCH CIPHER — DO NOT USE FOR REAL PRODUCTION DATA**
> This suite has **not** undergone independent third-party cryptanalysis. Statistical suites (TestU01/PractRand), fuzzing, Valgrind CT, and component Z3 proofs verify code quality and diffusion—**not** cryptographic security against attacks. For real production data today, use battle-tested standards (**AES-GCM / AES-GCM-SIV**, **ChaCha20-Poly1305**, **SHA-3**, **BLAKE3**). See [DESIGN_RATIONALE.md](DESIGN_RATIONALE.md) and [CRYPTANALYSIS_CHALLENGE.md](CRYPTANALYSIS_CHALLENGE.md).

- **CAISSA Vault (Free 100% Offline PWA Encryptor — `CHYB4` Argon2id RFC 9106 + `CAISSA-4096 SIV` + `AES-256-GCM` & `CPUB3` NIST FIPS 203 `ML-KEM-768` + `ECDH P-256`):** https://ahmed69boukhrouf-crypto.github.io/caissa-2048/vault.html
- **Signed Native `caissa-cli` Releases (Linux x86_64, macOS arm64, Windows x86_64 + GitHub Build Provenance Attestations):** https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/releases/tag/v4.0.0
- **Live Interactive Locked Capsule Demo (Passphrase `CAISSA2026`):** https://ahmed69boukhrouf-crypto.github.io/caissa-2048/try-capsule.html
- **Offline CAISSA Vault Bundle ($19 Personal / $49 Commercial) & Licensing:** https://ko-fi.com/s/091851fd40 ([PRICING.md](PRICING.md))
- **Official Whitepaper (Zenodo v2 DOI):** https://doi.org/10.5281/zenodo.25724626 (revised academic v2.2 submitted to IACR ePrint (ID pending) & SUPERCOP)
- **Live Interactive Browser Sandbox & KAT Verifier:** https://ahmed69boukhrouf-crypto.github.io/caissa-2048/
- **API Reference & Contributor Guide:** [API.md](API.md) &bull; [CONTRIBUTING.md](CONTRIBUTING.md)
- **Enterprise Data Room & Due Diligence:** [DATA_ROOM.md](DATA_ROOM.md) &bull; [PRICING.md](PRICING.md)
- **Independent Audit Readiness Pack (scope, hashes, vendors, grant draft):** [audit/README.md](audit/README.md)
- **Open Reduced-Round Cryptanalysis Challenge:** [CRYPTANALYSIS_CHALLENGE.md](CRYPTANALYSIS_CHALLENGE.md)
- **Commercial Licensing / Full IP Acquisition (`Escrow.com`):** `ahmed69boukhrouf@gmail.com`

---

## Verified Benchmarks & Security Audits (100% Pure Standalone Core)

![CAISSA vs OpenSSL Same-CPU Single-Core Benchmark](caissa_bench_chart.svg)

| Audit / Benchmark | Scope | Observed Result | Status |
|---|---|---|---|
| **TestU01 1.2.3 `BigCrush`** | `CAISSA-4096` (8r, direct C AVX2) | **106 tests (160 statistics) — All passed** (`2h 06m 03s`) | **PASS** |
| **TestU01 1.2.3 `Crush`** | `CAISSA-4096` (8r, direct C AVX2) | **144 / 144 statistics — All tests were passed** (`19m 56s`) | **PASS** |
| **PractRand v0.95** | `CAISSA-4096` (8r) & `CAISSA-2048` | **1 TB ($2^{40}$ B), 397 tests, 0 anomalies** (`4051s`, [public run 52639153155](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/runs/52639153155)) | **PASS** |
| **SonarCloud + Coverity Scan + ClusterFuzzLite** | Static analysis (`8,055` LOC) + C/C++ defects + Google fuzzing | **SonarCloud `A/A/A` (`0` Bugs / `0` Vulns / `0` Hotspots / `0` Smells)** • **Coverity Scan `PASSED`** (`Build 867920`) • **Google ClusterFuzzLite (`ASan+UBSan`) `PASS`** (OSS-Fuzz PR [#16923](https://github.com/google/oss-fuzz/pull/16923)) | **PASS** |
| **Statistical Constant-Time (`test_dudect_ct.c`)** | Welch's t-test (`dudect`, 5%–95% cropped, [run 53071518351](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/runs/53071518351)) | **4/4 PASS (`\|t\| < 4.5`):** Argon2id `0.073` • SIV Tag CT `0.848` • SIV Encrypt `2.589` • CAISSA-512 AEAD `4.458` | **PASS** |
| **Microsoft Z3 SMT Proofs** | `QF_BV` & `Optimize` (`z3_proof.py` + `z3_caissa512_trails.py`) | **7/7 bijectivity/fixed-point UNSAT** (`z3_proof.py` = 5 + `z3_caissa512_trails.py` = 2) + global min active ARX QRs (`2/6/8/12`) & $\chi_5$ (`R=1..4`) | **PROVEN** |
| **C99 AEAD + Strict SIV (`caissa4096_aead.h`)** | Valgrind Secret-Taint CT + ASan + UBSan + `verify_binary_ct.py` | **0 Valgrind errors** • compiled x86-64 ELF binary CT verified (`0 div/idiv`) • RFC 5297-style `"SIV1"` + $S'$ re-verify | **0 ERRORS** |
| **`CAISSA-512` 1T AVX-512 / AVX2 vs OpenSSL (128 MB)** | Same-CPU CI (`AMD EPYC 9V74`, [run 53030461168](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/runs/53030461168)) | **16-Lane AVX-512 CTR:** `3,482.8 MB/s` (`8r`) / `2,412.5 MB/s` (`12r`) • **Tree-Hash:** `1,507.1 MB/s` (`8r`) / `1,006.6 MB/s` (`12r`) vs OpenSSL `BLAKE2b-512` (`907.3 MB/s`) & `SHA3-256` (`480.4 MB/s`) • **1-Pass Duplex AEAD:** `1,488.7 MB/s` (`8r`) / `997.6 MB/s` (`12r`) • **C99 == Pure Rust (`caissa512.rs`)** | **VERIFIED** |
| **`CAISSA-4096` Tree-Hash (1T AVX2, 128 MB)** | Same-CPU CI (`AMD EPYC 9V74`, [run 53030461168](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/runs/53030461168)) | **`526.7 MB/s` (`12r`, 1-core)** vs OpenSSL `SHA3-256` (`480.4 MB/s`) (**`1.10×` faster**) | **VERIFIED** |
| **L3 Cryptanalysis & Mode Proofs** | `phase2_caissa512_cryptanalysis.py`, `phase2_linear_boomerang_anf.py`, [MODE_PROOFS.md](MODE_PROOFS.md) | RX (`254.9/512` R1), Bidirectional Forward/Inverse Zero-Sum (`0/16` R2), Boomerang (`0/2048`), Sakura Indifferentiability + MRAE/CMT-4 | **PASS** |
| **Freestanding Argon2id (`caissa_argon2id.h`)** | RFC 9106 Section 5.3 KAT (C99 & WASM) | **100% RFC 9106 KAT match** (`0 imports`, `0 malloc`; 16 MiB `t=3` in `189 ms` WASM) | **PASS** |
| **Native `caissa-cli` (`caissa_cli.c`)** | Linux x86_64, macOS arm64, Windows x86_64 | **3/3 OS built + `selftest` + SHA-256 + GitHub Build Provenance Attestation** | **PASS** |
| **C99 AVX2 Single-Thread & OpenMP** | Same-CPU 1T (`i5-8365U`) & 4 vCPU (`Xeon`) | **1T:** `520.3 MB/s` CTR (8r), `392.6 MB/s` CTR (12r), `165.7 MB/s` AEAD (12r); **4 vCPU OpenMP:** `1,631.3 MB/s` (8r). *(Note: HW AES-256-GCM & pure-SW ChaCha20-Poly1305 remain faster single-threaded.)* | **VERIFIED** |
| **Nonce-Misuse-Resistant SIV (No AES-NI)** | `AMD EPYC 9V45` (64 MB, 1-core, [run 52349042006](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/runs/52349042006)) | **`358.5 MB/s` (8r) • `268.8 MB/s` (12r)** vs `145.3 MB/s` OpenSSL AES-256-GCM-SIV (**`2.47×` / `1.85×` faster**) | **PASS** |
| **SIMD Equivalence & Wycheproof SIV** | `AVX-512`, `AVX2`, `ARM64 NEON` ([run 52364641217](https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions/runs/52364641217)) | **Bit-for-bit `== Scalar` (66 edge cases incl. `UINT64_MAX`) • `256/256` tag bit-flips rejected** | **PASS** |
| **WebAssembly (`wasm32 -nostdlib`)** | Browser & Node.js (Hash + AEAD + SIV + Argon2id) | **`36,860 bytes` (36 KB, zero imports)**, RFC 9106 Argon2id + SIV round-trip + tamper check | **PASS** |
| **All-in-One Footprint (`gcc -Os`)** | `caissa4096_aead.h` (AEAD+SIV+Hash) | **`3,548 bytes` (3.5 KB)** `.text` (`0` `.data`, `0` `.bss`) | **PASS** |
| **Valgrind Secret-Taint CT** | `VALGRIND_MAKE_MEM_UNDEFINED` on keys | **0 errors from 0 contexts** (0 secret-dependent branches/indices) | **PASS** |
| **Google OSS-Fuzz (`libFuzzer`)** | `ASan + UBSan` (`max_len=4 KB`) | **500,000 executions (`max_len=4 KB`, ASan + UBSan, 0 crashes, 0 UB)** | **PASS** |
| **Wycheproof Edge-Case Suite** | Counter wraparound, all-0/FF keys, 2,000 diff trials | **0 mismatches (`AVX2 == Scalar`)** | **PASS** |
| **`dudect` Constant-Time** | 100,000 interleaved boards | **Welch $t = 0.438$ (2048b) & $t = 1.231$ (4096b)** | **PASS** |
| **Exact DDT / LAT Bounds** | Exhaustive $\chi_5$ ($32\times 32$) & $\chi_3$ ($8\times 8$) | **$\text{DP}_{\max} = 2^{-2}$ • $|\text{corr}|_{\max} = 2^{-1}$** | **PROVEN** |
| **Cross-Language KAT Match** | C99, C#, Rust, Python 3, JavaScript | **100% bit-for-bit identical to Zenodo DOI KATs** | **PASS** |

---

### Install via Official Registries (Live)
```bash
npm install caissa-2048    # Zero-dep JS + 36 KB CAISSA-4096 SIV/Argon2id WASM
cargo install caissa-2048  # Rust no_std reference CLI & KAT verifier
```

**Public Test Vectors:** [`test_vectors.json`](test_vectors.json) (CAISSA-2048 hash, CAISSA-4096 hash/SIV, Argon2id) — verify with `node verify_test_vectors.mjs <path/to/caissa4096_siv.wasm>`; regenerate with `node gen_test_vectors.mjs <path/to/caissa4096_siv.wasm>`.

## Quick Start (Verify Zenodo KATs in 5 Seconds)

```bash
# C99 (strict -Wall -Wextra -Werror)
gcc -O3 -std=c99 -Wall -Wextra -Werror test_caissa.c -o test_caissa && ./test_caissa

# C99 AVX2 + OpenMP 1.63 GB/s Benchmark (CAISSA-4096)
gcc -O3 -std=gnu99 -march=native -mavx2 -fopenmp bench_4096.c -lm -o bench_4096 && ./bench_4096

# Python 3 (zero dependencies)
python3 caissa2048.py

# Rust (zero dependencies)
rustc -O caissa2048.rs -o test_rs && ./test_rs

# Node.js / JavaScript (ES module)
node caissa2048.mjs
```

---

## Open Cryptanalysis Challenge

Can you distinguish 2–6 rounds of `CAISSA-4096` from a random permutation with complexity $< 2^{64}$, find a reduced-round `CaissaHash-256` collision, or demonstrate a key-dependent timing leak? See [CRYPTANALYSIS_CHALLENGE.md](CRYPTANALYSIS_CHALLENGE.md) for standalone harnesses and submission rules. Valid findings receive permanent Hall-of-Fame and co-author attribution. Contact: `ahmed69boukhrouf@gmail.com`.

---

## Licensing (Dual-Licensed: AGPLv3 + Commercial)

- **Open-Source / Academic / Research:** Free under **GNU AGPLv3** (see [LICENSE](LICENSE)).
- **Commercial / Closed-Source / Enterprise / IP Acquisition:** Requires a commercial license. Contact **Ahmed Boukhrouf** at `ahmed69boukhrouf@gmail.com`.
