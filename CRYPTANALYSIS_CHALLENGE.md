# CAISSA-2048, CAISSA-4096 & CAISSA-512 — Open Reduced-Round Cryptanalysis Challenge

**Status:** Open (No breaks reported yet)  
**Author:** Ahmed Boukhrouf (`ahmed69boukhrouf@gmail.com`)  
**Specification / DOI:** https://doi.org/10.5281/zenodo.25724626  
**Public Verifiable SDK & CI:** https://github.com/ahmed69boukhrouf-crypto/caissa-sdk

> **Transparency Note:** CAISSA-2048, CAISSA-4096, and CAISSA-512 have **not** yet undergone a paid third-party cryptanalytic audit. We explicitly welcome independent researchers to try to break reduced-round variants (and full 8-round / 12-round versions) and will credit every valid finding publicly in the Hall of Fame below.

---

## 1. Challenge Targets

All targets use the exact unmodified reference headers (`caissa2048.h`, `caissa4096.h`, `caissa4096_aead.h`, `caissa512.h`) and standalone harness `challenge_reduced_rounds.c`.

| Tier | Primitive | Rounds | Target Goal | Complexity Bound |
|---|---|---:|---|---|
| **T1 (Warmup)** | `CAISSA-4096` | **2 rounds** | Any practical differential, linear, rotational, or algebraic distinguisher | `< 2^32` |
| **T2 (Core)** | `CAISSA-4096` | **3 rounds** | Distinguisher from a random 4096-bit permutation | `< 2^48` |
| **T3 (Target)** | `CAISSA-4096` | **4 rounds** | Distinguisher OR collision on 4-round `CAISSA-4096` Sponge Hash (256-bit output) | `< 2^64` |
| **T4 (Stretch)** | `CAISSA-4096` | **5 rounds** | Distinguisher OR related-key attack | `< 2^64` |
| **T5 (Full)** | `CAISSA-4096` | **8 rounds** (fast) / **12 rounds** (default) | Any theoretical distinguisher or key-recovery attack below the `2^128` generic/Grover bound for a 256-bit key | `< 2^128` |

---

## 2. Reproduce Locally in 10 Seconds

```bash
# 1. Reduced-round diffusion & test vector harness (2, 3, 4, 5 rounds)
gcc -O3 -std=gnu99 -mavx2 challenge_reduced_rounds.c -o challenge
./challenge

# 2. Microsoft Z3 SMT Formal Proofs (5/5 core bijectivity & zero-fixed-point theorems)
pip3 install z3-solver
python3 z3_proof.py

# 3. Exact Z3 SMT DDT/LAT bounds for Chi5 & Chi3 + 1..5 round active-word bounds
python3 sat_active_bounds.py
```

---

## 3. Proven Component Bounds (`Chi_{5+3}` + ARX)

| Component | Property | Exact Verified Bound |
|---|---|---|
| **$\chi_5$ (5-bit cycle)** | Bijectivity | `32/32` unique outputs (`Z3 UNSAT` for collisions) |
| **$\chi_3$ (3-bit cycle)** | Bijectivity | `8/8` unique outputs (`Z3 UNSAT` for collisions) |
| **$\chi_5$ DDT / LAT** | Differential / Linear | $\text{DP}_{\max} = 8/32 = 2^{-2}$ · $|\text{corr}|_{\max} = 16/32 = 2^{-1}$ |
| **$\chi_3$ DDT / LAT** | Differential / Linear | $\text{DP}_{\max} = 2/8 = 2^{-2}$ · $|\text{corr}|_{\max} = 4/8 = 2^{-1}$ |
| **32-bit ARX QR `(17,13,9,5)`** | Bijectivity | `Z3 UNSAT` over all $2^{128}$ inputs |
| **64-bit ARX QR `(33,25,17,11)`** | Bijectivity | `Z3 UNSAT` over all $2^{256}$ inputs |
| **Zero-state fixed point** | Zero-State Fixed Point | `Z3 UNSAT` (1-round `d4 XOR rc0 != 0` with NUMS prime-root constants `p_k >= 101`) |

**Official Comparison vs. NIST SP 800-232 (Ascon, 2025) & ChaCha20:**

| Property | Ascon (NIST SP 800-232) | ChaCha20 (RFC 8439) | `CAISSA-512` (`caissa512.h`) | `CAISSA-4096` (`caissa4096.h`) |
|---|---|---|---|---|
| **State Width** | 320 bits (`5×64`) | 512 bits (`16×32`) | 512 bits (`16×32`) | 4096 bits (`64×64`, 8×8 torus) |
| **Nonlinear Layer** | 5-bit $\chi_5$ (`DP=2^-2`) | Modular addition `mod 2^32` | ARX `QR32(17,13,9,5)` + $3\times\chi_5$ | ARX `QR64(33,25,17,11)` + $\chi_{5+3}$ |
| **Rounds (default / fast)** | 12 (`pa`) / 6–8 (`pb`) | 20 (10 double-rounds) | 12 / 8 | 12 / 8 |
| **Sponge Capacity $c$** | 192 / 256 bits | N/A (stream cipher) | 256 bits/lane (8-lane tree) | 2048 bits/lane (4/8-lane Merkle) |
| **AEAD / SIV Modes** | 1-pass Duplex AEAD | ChaCha20-Poly1305 (EtM) | 1-pass 8-lane Duplex + EtM | EtM + Strict RFC 5297-style SIV |
| **SIMD Register Fit** | Compact (5×64b) | Excellent (16×32b) | Zero-spill (16×32b, AVX-512) | Wide-state (spills on AVX2) |
| **1T Speed (EPYC 9V74)** | ~500–800 MB/s (ref) | 5,098 MB/s (asm) / 3,588 AEAD | 3,483 CTR / 1,507 Hash / 1,489 AEAD | 700 CTR / 527 Tree-Hash |
| **Best Known Distinguisher** | 7r zero-sum / 5r DL (reduced) | 7–7.5r differential-linear | None > 1r (inverse 1r cube: 7/16) | None > 1r (toroidal shift broken R2) |
| **Standardization** | NIST LWC Standard (2025) | IETF RFC 8439 | Experimental Research | Experimental Research |
| **Independent Peer Review** | 10+ years | 15+ years | < 1 year (ePrint submitted) | < 1 year (ePrint submitted) |

---

## 3b. Self-Audit Summary — The 3 Cryptanalyst Questions

1. **What is the strongest known distinguisher on CAISSA at each round count?**
   - **1 round (`R=1`):** On `CAISSA-512` inverse $P_1^{-1}$, a $2^{10}$ integral cube leaves `7/16` zero-sum words (`phase2_linear_boomerang_anf.py`). On `CAISSA-4096` `R=1`, word-level diffusion is already complete (`64/64` active words; whitepaper v2.2 Theorem 3 and `multiround_diff_check.py`), while deterministic truncated-differential distinguishers remain only at sub-rounds 0.25-0.75 (60/48/32 zero-difference words, v2.2 Section 4.1); no full-round distinguisher above 1 round is known.
   - **2–4 rounds (`R=2..4`):** Zero empirical distinguishers observed across Rotational-XOR (`254.9/512` HW), Bidirectional Forward/Inverse Zero-Sum Cubes (`0/16` at `R=2`), Boomerang Quartets (`0/2048` at `R=2,3`), Differential-Linear (`phase2_diff_linear_symmetry.py`), and 8×8 Toroidal Shift Symmetry (`~2048/4096` HW at `R=2`). Global Z3 `Optimize` (`z3_caissa512_trails.py`) proves $\ge 2 / 6 / 8 / 12$ active ARX QRs across `R=1..4` over all $2^{16}-1$ nonzero word patterns.
   - **8 & 12 rounds (fast / default):** No distinguishers or key-recovery attacks known; `1 TB` PractRand (0 anomalies) and `160/160` TestU01 BigCrush pass as statistical sanity checks only (not cryptographic proofs).

2. **How far are current results from Challenge Targets `T1–T5`?**
   - No target (`T1: 2r < 2^32` through `T5: 8r/12r < 2^128`) has been broken yet. Full bit-level MILP/SAT trails (CryptoSMT / CLAASP / Gurobi) remain open for external researchers.

3. **What is the mode-level security evidence (Bart Mennink Checklist)?**
   - **Domain Separation:** Disjoint ASCII/64-bit domain tags for Hash (`0x..9601`), 4-lane MAC (`0x..9603`), 8-lane MAC (`0x..9608`), `CAISSA-512` Hash/MAC/Duplex (`0xCA155A52..54`), and key-split tags (`"ENC1"`, `"MAC1"`, `"SIV1"`).
   - **Padding Injectivity:** Multi-rate `0x06 || 0* || 0x80` for Sponge Hash and `0x80 || 0*` with capacity domain bit-flip (`lane[0][cap] ^= 1`) between AAD and message blocks.
   - **Nonce-Misuse Resistance:** `caissa4096_siv_strict_encrypt/decrypt` enforces disjoint `"SIV1"` key derivation and constant-time re-verification of BOTH 256-bit $T$ and 128-bit $S'$ (zeroizing output buffer on mismatch).
   - **Transcript Binding & Reductions:** See [MODE_PROOFS.md](MODE_PROOFS.md) for Sakura tree-sponge indifferentiability, Rogaway–Shrimpton MRAE (PRIV/AUTH), and key-commitment (`CMT-4`) bounds (conditional on ideal permutation $P_R$).

---

## 4. How to Submit Findings

1. Open a **GitHub Security Advisory** or email **`ahmed69boukhrouf@gmail.com`** (subject: `[CAISSA-CRYPTANALYSIS] T<x> Finding`).
2. Include a minimal reproducible script (C / Python / Sage / Z3) and complexity estimate.
3. Valid breaks will be verified, documented honestly in our whitepaper/README, and credited permanently below.

*(No cash bounty is currently offered — this is an independent self-funded research project; all verified contributors receive permanent attribution, citation in Zenodo revisions, and acknowledgment in commercial licensing evaluations.)*

---

## 5. Hall of Fame

*No verified distinguishers, collisions, or attacks submitted yet. Be the first.*
