# CAISSA-2048 & CAISSA-4096 — Open Reduced-Round Cryptanalysis Challenge

**Status:** Open (No breaks reported yet)  
**Author:** Ahmed Boukhrouf (`ahmed69boukhrouf@gmail.com`)  
**Specification / DOI:** https://doi.org/10.5281/zenodo.25724626  
**Public Verifiable SDK & CI:** https://github.com/ahmed69boukhrouf-crypto/caissa-sdk

> **Transparency Note:** CAISSA-2048 & CAISSA-4096 have **not** yet undergone a paid third-party cryptanalytic audit. We explicitly welcome independent researchers to try to break reduced-round variants (and full 8-round / 12-round versions) and will credit every valid finding publicly in the Hall of Fame below.

---

## 1. Challenge Targets

All targets use the exact unmodified reference headers (`caissa2048.h`, `caissa4096.h`, `caissa4096_aead.h`) and standalone harness `challenge_reduced_rounds.c`.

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

**Comparison Reference (for cryptanalysts):**
- **Ascon-p** (NIST SP 800-232 LWC standard): 320-bit state, 5-bit $\chi_5$ S-box ($\text{DP}_{\max}=2^{-2}$), 12 rounds (`pa`) / 6–8 rounds (`pb`).
- **ChaCha20**: 512-bit state, pure ARX quarter-round `(16, 12, 8, 7)`, 20 rounds (best published distinguishers reach 7–7.5 rounds).
- **CAISSA-4096**: 4096-bit 8×8 toroidal state, 64 ARX quarter-rounds `(33, 25, 17, 11)` + bijective $\chi_{5+3}$ per round, 8 rounds (`fast`) / 12 rounds (`default`).

---

## 4. How to Submit Findings

1. Open a **GitHub Security Advisory** or email **`ahmed69boukhrouf@gmail.com`** (subject: `[CAISSA-CRYPTANALYSIS] T<x> Finding`).
2. Include a minimal reproducible script (C / Python / Sage / Z3) and complexity estimate.
3. Valid breaks will be verified, documented honestly in our whitepaper/README, and credited permanently below.

*(No cash bounty is currently offered — this is an independent self-funded research project; all verified contributors receive permanent attribution, citation in Zenodo revisions, and acknowledgment in commercial licensing evaluations.)*

---

## 5. Hall of Fame

*No verified distinguishers, collisions, or attacks submitted yet. Be the first.*
