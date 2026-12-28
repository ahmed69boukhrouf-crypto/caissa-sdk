# CAISSA-2048 & CAISSA-4096 — Design Rationale & Reduced-Round Cryptanalysis Notes

> **⚠️ WARNING — EXPERIMENTAL RESEARCH CIPHER:**  
> **Do NOT use CAISSA-2048 or CAISSA-4096 to protect real sensitive or production data.**  
> Statistical tests (`TestU01`, `PractRand`), fuzzing (`libFuzzer`), Valgrind constant-time checks, and component-level `Z3 SMT` proofs verify implementation quality and diffusion—they **do not** prove security against cryptographic attacks. For production systems today, use battle-tested standards: **AES-GCM / AES-GCM-SIV**, **ChaCha20-Poly1305**, **SHA-3**, or **BLAKE3**.

---

## 1. Why Every Operation Exists (Design Rationale)

### 1.1 State Geometry: $8 \times 8$ Toroidal Matrix ($w \in \{32, 64\}$)
- **Why 64 words (2048 / 4096 bits)?** A wide state allows a high sponge rate ($r = 1024$ or $2048$ bits) while retaining a large hidden capacity ($c = 1024$ or $2048$ bits) for multi-primitive unification (`Hash`, `AEAD`, `SIV`, `KDF`, `XOF`).
- **Trade-off (honest):** 64 words (`512 B` per lane) exceed the 32 vector registers of `ARM64 NEON` and `AVX-512` (8-lane), causing register spilling on wide SIMD. In practice, **4-lane `AVX2`** is the register-pressure sweet spot on x86-64.

### 1.2 ARX Quarter-Round Rotations: `(17, 13, 9, 5)` (32-bit) & `(33, 25, 17, 11)` (64-bit)
- **Why ARX (`Add–Rotate–XOR`)?** Constant-time by construction (zero secret-dependent memory lookups, zero S-box cache-timing channels).
- **Why odd, decreasing, pairwise-distinct rotation constants?**
  - Odd constants are coprime to $2^w$, preventing trivial bit-position partitioning.
  - Spreading rotations across high, mid, and low bit regions (`33 > 25 > 17 > 11` for 64-bit; `17 > 13 > 9 > 5` for 32-bit) accelerates carry propagation in both directions within a single quarter-round.
  - Bijectivity over the full $2^{128}$ (32-bit) and $2^{256}$ (64-bit) quarter-round domains is formally proven via `Z3 SMT` (`z3_proof.py`).

### 1.3 Four Directional Mixing Layers: Rows, Columns, `(+1,+1)` Diagonals, `(+2,+1)` Strides
- **Why `(+1,+1)` diagonals instead of `(+2,+2)`?** During early testing, a `(+2,+2)` diagonal stride exhibited a **real row-parity invariant subspace** (only `32/64` words activated under a single-bit `S[0,0]` flip—even though Shannon entropy and NIST SP 800-22 passed!). Switching to true wrapped `(+1,+1)` diagonals plus `(+2,+1)` non-local toroidal strides mathematically broke the parity invariant and achieved **`64/64` active words in Round 1** across all `512` tested single-bit positions (`multiround_diff_check.py`).

### 1.4 Nonlinear Boolean Layer: Odd-Split Bijective $\chi_{5+3}$
- **Why add $\chi$ on top of ARX?** Pure ARX designs can be vulnerable to rotational-XOR cryptanalysis when round constants are sparse. Adding a bit-sliced quadratic Boolean layer breaks pure-ARX rotational structure without introducing lookup tables.
- **Why split 8 words into $5 + 3$ instead of applying $\chi_8$?** The Keccak/Ascon $\chi_n$ map $x_i \leftarrow x_i \oplus (\neg x_{i+1} \land x_{i+2})$ is bijective **if and only if $n$ is odd**. Since row width is $8$ (even), $\chi_8$ is **not** invertible. Splitting each row (rotated by `(r + row) mod 8` each round so words cross the 5/3 boundary) into odd cycles of lengths $5$ and $3$ guarantees exact bijectivity (`32/32` and `8/8` unique outputs, `Z3 UNSAT` for collisions) while preserving exact $\text{DP}_{\max} = 2^{-2}$ and $|\text{corr}|_{\max} = 2^{-1}$.

### 1.5 Round Constants: Prime-Root NUMS (`p_k >= 101`)
- **Why $\lfloor \operatorname{frac}(\sqrt{p_k}) \cdot 2^w \rfloor$ for primes $p_k \ge 101$?** Transparent Nothing-Up-My-Sleeve (NUMS) construction with zero hidden degrees of freedom, precomputed as exact `static const` integers (avoiding x86 80-bit `long double` vs ARM64/MSVC 53-bit `sqrtl` divergence).
- **Why inject into asymmetric positions (`s[27], s[28], s[35], s[36]` + `s[(7r) mod 64]`)?** Breaks both rotational symmetry across rows/columns and slide symmetry across rounds.

### 1.6 4-Lane Keyed Merkle-Sponge MAC & SIV Mode
- **Why SIV (`CAISSA-SIV`)?** Accidental nonce reuse (VM snapshots, container restarts, poor RNGs) catastrophically breaks standard `AES-GCM` and `ChaCha20-Poly1305`. Deriving a 128-bit synthetic nonce from `MAC(key, user_nonce, aad, plaintext)` prevents keystream reuse.
- **Why 4-lane Merkle-Sponge with distinct domain separators?** Allows 4-lane `AVX2` (`1024 B/perm`) while keeping bit-for-bit identity on `ARM64`, `WASM`, and `Scalar`, with per-lane index `lane[l][35] = l` and domain constant `0xCA155A409603ULL` preventing cross-lane swap forgeries.

---

## 2. Preliminary Reduced-Round Attack Analysis (1–5 Rounds)

> **Honesty Note:** The bounds below are **preliminary author analyses**, NOT a substitute for independent third-party cryptanalysis (MILP/SAT global search or academic peer review).

### 2.1 Differential Cryptanalysis
- **Single-slice bounds (proven):** Both $\chi_5$ and $\chi_3$ have exact $\text{DP}_{\max} = 2^{-2}$ (min weight $2$ bits per active slice, verified in `sat_active_bounds.py`).
- **Diffusion (empirical, 512 trials/round):** Every tested `HW=1` input difference across all 64 words activates **`64/64` words in Round 1** (minimum Hamming weight `1791/4096` in R1; `1951/4096` in R2).
- **Open target for researchers:** Can a carefully chosen multi-word differential cancel inside the ARX additions to achieve fewer than `64` active $\chi$ slices across **2 or 3 rounds**? This is the primary target of `CRYPTANALYSIS_CHALLENGE.md`.

### 2.2 Linear Cryptanalysis
- **Single-slice bounds (proven):** Both $\chi_5$ and $\chi_3$ have exact $|\text{corr}|_{\max} = 2^{-1}$ (`sat_active_bounds.py`), matching Ascon's $\chi_5$ S-box.
- **Open target:** Full linear-hull / correlation-matrix analysis across 2–4 rounds combining ARX modular addition masks with $\chi_{5+3}$ masks has **not** yet been completed.

### 2.3 Rotational & Rotational-XOR Cryptanalysis
- Pure ARX ciphers without frequent round-constant injection can preserve rotational pairs $(x \lll \gamma, y \lll \gamma)$ with non-trivial probability (as studied on ChaCha/Salsa/Speck).
- **Mitigations in CAISSA:**
  1. Modular additions in 64 quarter-rounds per round accumulate rotational carry errors.
  2. Non-linear $\chi_{5+3}$ operates across words (row-wise) while shifting the 5/3 split by `(r + row) mod 8`.
  3. Five asymmetric 64-bit prime-root constants are injected every round into `s[27,28,35,36]` and `s[(7r) mod 64]`.
- **Open target:** Test whether a rotational-XOR distinguisher exists on **2 or 3 rounds** (where fewer constants have diffused).

### 2.4 Slide & Fixed-Point Attacks
- All-zero state fixed point is proven impossible in 1 round (`Z3 UNSAT`, `z3_proof.py`) due to distinct prime-root round constants.
- Round-dependent constant indexing `(4r) mod 48` and rotating $\chi$ offset `(r + row) mod 8` make rounds non-identical, obstructing basic slide attacks.

---

## 3. How to Help Break It
See [CRYPTANALYSIS_CHALLENGE.md](CRYPTANALYSIS_CHALLENGE.md) for standalone `2, 3, 4, 5`-round harnesses (`challenge_reduced_rounds.c`). Valid breaks are permanently credited in the Hall of Fame and future Zenodo / IACR ePrint revisions.
