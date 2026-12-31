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

### 1.6 4-Lane Keyed Merkle-Sponge MAC & Two-Stage SIV-then-EtM Mode
- **Why Two-Stage `SIV-then-EtM` (`CAISSA-SIV`)?** Accidental nonce reuse (VM snapshots, container restarts, poor RNGs) catastrophically breaks standard `AES-GCM` and `ChaCha20-Poly1305`. `CAISSA-SIV` uses a two-stage Synthetic-Nonce Encrypt-then-MAC construction (`48`-byte overhead: `syn_nonce16 || tag32`): Stage 1 derives a 128-bit synthetic nonce `syn_nonce16 = MAC(key, user_nonce, aad, plaintext)` to prevent keystream reuse; Stage 2 encrypts under `(key, syn_nonce16)` and computes a 256-bit EtM authentication tag `tag32` over `(syn_nonce16, aad, ciphertext)`. Decryption verifies `tag32` in constant time before decrypting and does not re-derive or re-verify `syn_nonce16` against the recovered plaintext.
- **Key Separation Requirement:** Do **not** reuse the same 32-byte master key between standard `caissa4096_aead_encrypt` and `caissa4096_siv_encrypt` (matching `API.md` and [audit/spec/CAISSA_ePrint_v2.2.html](audit/spec/CAISSA_ePrint_v2.2.html)).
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

### 2.5 Verified Phase 2 Reduced-Round Cryptanalysis Findings
Structured internal cryptanalysis (Phase 2) identified the following exact sub-round and reduced-round properties:
- **`L1..L3` Chessboard-Color Invariant:** Sub-layers `L1` (rows), `L2` (columns), and `L3` (`(+1,+1)` diagonals) preserve the chessboard parity `(row + col) mod 2`. Consequently, there is a **probability-1 boomerang distinguisher** on the `L1..L3` sub-round alone. Layer `L4` (`(+2,+1)` non-local toroidal stride) and layer `L5` ($\chi_{5+3}$) break this parity invariant.
- **Probability-1 3-Word MSB `qr64` Trail:** Within a single 64-bit ARX quarter-round `qr64`, the 3-word MSB difference `{a, b, c} = 2^{63}` propagates deterministically (probability 1) to `{b' = 2^{10}, c' = 2^{63}}`.
- **Practical 1-Round Exact Boomerang:** On `r = 1` full round, an exact boomerang distinguisher succeeds empirically at `3/200 ≈ 2^{-6.06}`.
- **Complete Empirical Saturation at `r = 2`:** Across rotational-XOR (`RX`, tested across `r = 1..4`), boomerang distinguishers, and `2^{12}` integral probes, all tested empirical distinguishers saturate completely at `r = 2`. Relative to this empirical saturation point, `8` rounds (`8r` fast) provides a **4× margin** and `12` rounds (`12r` default) provides a **6× margin**.
- **Round-Constant (`iota_t`) Overlaps:** The rotating constant injection index `s[(7r) mod 64]` overlaps with the static center slots at rounds `r = 0, 1, 4, 5`. While the remaining distinct center constants still break fixed points and round symmetry, this overlap is documented explicitly for external cryptanalysts.

---

## 3. Fair Multi-Size Node.js WASM Benchmarks (`i5-6200U`, 1T)

Measured on `Intel Core i5-6200U`, `Node.js v22.23.3`, single-threaded (`1T`), median of 5 runs (freestanding `wasm32 -nostdlib`):
- **Footprint & Startup:** `36,860 B` raw WASM • `12,197 B` gzip • `0.409 ms` init (includes RFC 9106 Argon2id + SIV).

| Payload Size | `CAISSA-4096` Hash (WASM 1T) | `CAISSA-4096` SIV (WASM 1T) |
|---|---:|---:|
| `64 B` | `7.98 MB/s` | `0.38 MB/s` |
| `1 KB` | `29.58 MB/s` | `3.91 MB/s` |
| `16 KB` | `37.50 MB/s` | `11.90 MB/s` |
| `1 MB` | `38.35 MB/s` | `13.68 MB/s` |
| `8 MB` | `26.39 MB/s` | `13.10 MB/s` |

> **Honest Context:** Native OpenSSL C/assembly implementations (with hardware AES-NI / SHA-NI / AVX2) are much faster for bulk throughput. The scalar WASM build optimizes for zero external dependencies, a `12.2 KB` gzip footprint, and `0.409 ms` cold-start latency in browser and Node.js environments.

---

## 4. How to Help Break It
See [CRYPTANALYSIS_CHALLENGE.md](CRYPTANALYSIS_CHALLENGE.md) for standalone `2–6` round `CAISSA-4096` harnesses (`challenge_reduced_rounds.c`). Valid breaks are permanently credited in the Hall of Fame and future Zenodo / IACR ePrint revisions.
