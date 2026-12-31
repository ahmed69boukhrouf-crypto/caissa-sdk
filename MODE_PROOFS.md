# Formal Mode Security Analysis — CAISSA-4096 & CAISSA-512

> **Scope & Honesty Statement:** All reductions below prove **mode-level security** in the **Ideal Permutation Model** (assuming the underlying permutation $P_R$ behaves as a random permutation). They do **not** replace multi-year independent third-party cryptanalysis of $P_R$ itself (Stage 6).

---

## 1. Multi-Lane Tree-Sponge Indifferentiability (`caissa4096_mac`, `caissa512_hash`)

### Construction
- **CAISSA-4096 4-Lane / 8-Lane Merkle-Sponge:** $L \in \{4, 8\}$ parallel sponge lanes, each with rate $r = 2048\text{ bits}$ ($256\text{ B}$) and capacity $c = 2048\text{ bits}$ ($256\text{ B}$).
- **CAISSA-512 8-Lane Tree-Sponge:** $L = 8$ parallel sponge lanes, each with rate $r = 256\text{ bits}$ ($32\text{ B}$) and capacity $c = 256\text{ bits}$ ($32\text{ B}$).
- Every lane $l \in \{0,\dots,L-1\}$ is initialized with distinct domain-separation and lane-index constants in the capacity (`lane[l][32..35]` for CAISSA-4096; `lane[l][12..15]` for CAISSA-512), followed by an initial permutation.
- AAD is absorbed on Lane 0 with injective `pad10*` (`0x80`) and domain-separator bit flip (`lane[0][cap_end] ^= 1`) before message striping.
- Finalization folds lanes $1 \dots L-1$ sequentially into Lane 0 via interleaved permutations, XORs key words into the capacity (for keyed MAC), and outputs a 256-bit digest/tag.

### Indifferentiability Bound (Bertoni et al. / Daemen et al. Sakura Conditions)
Because (i) every leaf lane carries a unique `(domain, lane_id)` tag, (ii) message padding `0x80 || 0*` is injective across fixed-length blocks, and (iii) finalization commits to every lane chaining value via full-width capacity-separated permutations, the tree topology satisfies **soundness (tree-freeness, message-completeness, final-node separability)**.

For an adversary making $q$ total queries to $P_R / P_R^{-1}$:
$$\text{Adv}^{\text{indiff}}_{\text{TreeSponge}}(\mathcal{A}) \le \frac{q(q+1)}{2^{c+1}}$$
- **CAISSA-4096 ($c = 2048$):** Indifferentiable from a random oracle up to $q \ll 2^{1024}$; 256-bit output gives generic $2^{128}$ collision and $2^{256}$ (second) preimage bounds.
- **CAISSA-512 ($c = 256$):** Indifferentiable from a random oracle up to $q \ll 2^{128}$ (matching 128-bit collision resistance of 256-bit digests).

---

## 2. Strict RFC 5297-Style SIV MRAE Reduction (`caissa4096_siv_strict_*`)

### Construction
Given master key $K \in \{0,1\}^{256}$, user nonce $N_u \in \{0,1\}^{128}$, associated data $A$, and plaintext $P$:
1. **Domain-Separated Key Derivation:**
   - $K_{\text{siv}} = H(K \parallel N_u \parallel \text{"SIV1"})$
   - $S = \text{MAC}(K_{\text{siv}}, N_u, A, P)[0..127]$
   - $(K_{\text{enc}}, K_{\text{mac}}) = \big(H(K \parallel S \parallel \text{"ENC1"}),\; H(K \parallel S \parallel \text{"MAC1"})\big)$
2. **Encryption & EtM Tag:**
   - $C = P \oplus \text{CTR}(K_{\text{enc}}, S)$
   - $T = \text{MAC}(K_{\text{mac}}, S, A, C) \in \{0,1\}^{256}$
3. **Strict Constant-Time Verification on Decrypt:**
   - First verifies $T' \stackrel{?}{=} T$ in constant time (`caissa4096_ct_equal32`); aborts before decrypting on mismatch.
   - Decrypts candidate $P' = C \oplus \text{CTR}(K_{\text{enc}}, S)$.
   - Recomputes $S' = \text{MAC}(K_{\text{siv}}, N_u, A, P')[0..127]$ and verifies $S' \stackrel{?}{=} S$ in constant time (`caissa4096_ct_equal16`).
   - If $S' \neq S$, **zeroizes the plaintext buffer** (`caissa_zeroize(buf, len)`) and returns failure (`0`).

### MRAE Security (Rogaway–Shrimpton PRIV & AUTH)
- **Domain Separation:** The 4-byte ASCII tags `"SIV1"`, `"ENC1"`, `"MAC1"` ensure $K_{\text{siv}}$, $K_{\text{enc}}$, and $K_{\text{mac}}$ are computationally independent pseudorandom keys under $H$.
- **PRIV (Nonce-Misuse Confidentiality):** If $(N_u, A, P) \neq (N_u, A', P')$, then $S \neq S'$ except with birthday probability $\le \frac{q_e^2}{2^{129}}$ across $q_e$ encryption queries under the same key $K$. Thus distinct messages under a reused $N_u$ receive independent $(K_{\text{enc}}, S)$ keystreams (no keystream-XOR leakage).
- **AUTH (Authenticity):** Forging $(N_u, A, S, T, C)$ requires forging either the 256-bit EtM tag $T$ (probability $\le 2^{-256}$ per attempt) **and** matching the 128-bit synthetic IV $S'$ over the resulting plaintext $P'$.
- **Operational Limit:** Because $S$ is 128 bits, users should rekey after $\ll 2^{48}$ messages per key (well below the $2^{64}$ birthday threshold).

---

## 3. Key Commitment (`CMT-4`) Notes
Because `caissa4096_siv_strict` derives $(K_{\text{siv}}, K_{\text{enc}}, K_{\text{mac}})$ via a 256-bit sponge hash of $K$ and verifies both a 256-bit MAC $T$ (which absorbs $K_{\text{mac}}$ into the 2048-bit capacity) and a 128-bit synthetic IV $S'$ (which absorbs $K_{\text{siv}}$), finding two distinct tuples $(K_1, N_{u,1}, A_1, P_1) \neq (K_2, N_{u,2}, A_2, P_2)$ that decrypt the same $(S, T, C)$ requires a collision in the 256-bit tag $T$ ($2^{128}$ generic birthday complexity under ideal $P_R$).
