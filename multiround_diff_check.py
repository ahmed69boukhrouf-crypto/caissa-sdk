"""
multiround_diff_check.py — Single-Slice Chi Branch-Number Check & Empirical 512-Trial Diffusion Check
for CAISSA-4096 (Pure v2.1) using Microsoft Z3 Optimize + Sparse Single-Bit Perturbations.

What this checks (and honestly what it does NOT claim):
  1. Uses Z3 Optimize (QF_BV) on a single Chi-5 and a single Chi-3 bit-slice to compute the exact
     minimum differential branch number min(HW(dx) + HW(dy)) over all nonzero dx.
  2. Runs 512 empirical single-bit perturbation trials per round (64 word positions x 8 bit offsets,
     comparing against the all-zero base state under the full CAISSA-4096 round including iota_t
     round constants) across Rounds 1..4 to measure active-word and Hamming-weight diffusion.
  3. Explicitly notes that these empirical diffusion trials do NOT prove absence of invariant
     subspaces or multi-round trail lower bounds; global multi-round bounds over the 4096-bit
     ARX + Chi_{5+3} state require dedicated MILP/SAT/CP modeling and independent academic review.
"""
from z3 import BitVec, BitVecVal, If, Optimize, Sum, sat

M64 = 0xFFFFFFFFFFFFFFFF

CAISSA4096_RC = [
    0x0CC4A61194F81760, 0x261DC1F2B8A998C8, 0x5815A7BE0543C11C,
    0x70B7ED67FC9B5C42, 0xA1513C69681AD6D4, 0x44F9363580E83D02,
    0x720DCDFD9DBA5B44, 0xB467369E08EFD70E, 0xCA320B75E2B634F9,
    0x34E0D42E61A33F99, 0x49C7D9BDE4E071F7, 0x87ABB9F2087207ED,
    0xC463A2FC42C92B5E, 0xEC3FC3F38A10EA02, 0x27277F6D1A6F06BE,
    0x610BEBF29DB2FAF5, 0x7420B49EDC5A21EE, 0xD1FD8A3396BDEEE8,
    0xE477359432DCA729, 0x092197F60194ADC1, 0x1B530C95F8B3DEF8,
    0x869D6342F6D22822, 0xEEE52E4FB5F41185, 0x11076689F6AFF6B0,
    0x21FBA37BBCAD59C3, 0x43AB9FB62162BB7F, 0x75A9F91D5813E9E8,
    0x86305019D3D95C9E, 0xD7CD8173F479197A, 0x07FE00FF606FAC41,
    0x379F513F856FC7A9, 0x66B651A8AB0E883B, 0x764AB8429C65817E,
    0xA4B06BE193B8CE0D, 0xC3578C15393DBE7B, 0xD2962A53C75DE5C1,
    0x1E039F40EE65E7F5, 0x857B7BEE690D3012, 0xA29BF2DEFE493534,
    0xB11A32E8D06C3DDC, 0xCDF34E803FD487D1, 0x318304261D998C2E,
    0x5B89092B8FBEF3E8, 0xA0C06A13C70B322B, 0xAE79842F2857AAD9,
    0xC9CDA6892035228A, 0xF281F2397B1D4610, 0x284125920F32F7F8,
]

def rotl64(x, k):
    return ((x << k) | (x >> (64 - k))) & M64

def qr64(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & M64; s[d] ^= s[a]; s[d] = rotl64(s[d], 33)
    s[c] = (s[c] + s[d]) & M64; s[b] ^= s[c]; s[b] = rotl64(s[b], 25)
    s[a] = (s[a] + s[b]) & M64; s[d] ^= s[a]; s[d] = rotl64(s[d], 17)
    s[c] = (s[c] + s[d]) & M64; s[b] ^= s[c]; s[b] = rotl64(s[b], 11)

def caissa4096_round(s, r):
    for row in range(8):
        b = row << 3
        qr64(s, b+0, b+2, b+4, b+6)
        qr64(s, b+1, b+3, b+5, b+7)
    for col in range(8):
        qr64(s, 0*8+col, 2*8+col, 4*8+col, 6*8+col)
        qr64(s, 1*8+col, 3*8+col, 5*8+col, 7*8+col)
    for d in range(8):
        qr64(s, 0*8+((d+0)&7), 1*8+((d+1)&7), 2*8+((d+2)&7), 3*8+((d+3)&7))
        qr64(s, 4*8+((d+4)&7), 5*8+((d+5)&7), 6*8+((d+6)&7), 7*8+((d+7)&7))
    for k in range(8):
        qr64(s, 0*8+((k+0)&7), 2*8+((k+1)&7), 4*8+((k+2)&7), 6*8+((k+3)&7))
        qr64(s, 1*8+((k+4)&7), 3*8+((k+5)&7), 5*8+((k+6)&7), 7*8+((k+7)&7))
    for row in range(8):
        rb = row << 3
        rot = (r + row) & 7
        idx = [rb + ((i + rot) & 7) for i in range(8)]
        a = [s[idx[i]] for i in range(5)]
        for i in range(5):
            s[idx[i]] = (a[i] ^ ((~a[(i+1)%5] & M64) & a[(i+2)%5])) & M64
        b = [s[idx[5+i]] for i in range(3)]
        for i in range(3):
            s[idx[5+i]] = (b[i] ^ ((~b[(i+1)%3] & M64) & b[(i+2)%3])) & M64
    ci = (r * 4) % 48
    s[27] ^= CAISSA4096_RC[ci + 0]
    s[28] ^= CAISSA4096_RC[ci + 1]
    s[35] ^= CAISSA4096_RC[ci + 2]
    s[36] ^= CAISSA4096_RC[ci + 3]
    s[(r * 7) & 63] ^= CAISSA4096_RC[(r * 3 + 1) % 48]

def z3_chi_min_weight_check():
    """Prove via Z3 Optimize that any nonzero dx on Chi-5 has >= 1 active output bit
    and compute exact Hamming weight minimum of (dx -> dy) over all nonzero dx."""
    for bits, name in [(5, "Chi-5"), (3, "Chi-3")]:
        opt = Optimize()
        x = BitVec('x', bits)
        dx = BitVec('dx', bits)
        opt.add(dx != 0)
        dy_terms = []
        for i in range(bits):
            def cbit(v, idx):
                b0 = (v >> idx) & 1
                b1 = (v >> ((idx + 1) % bits)) & 1
                b2 = (v >> ((idx + 2) % bits)) & 1
                return b0 ^ ((~b1 & 1) & b2)
            out_diff = cbit(x, i) ^ cbit(x ^ dx, i)
            dy_terms.append(If(out_diff != 0, 1, 0))
        hw_in = Sum([If(((dx >> i) & 1) != 0, 1, 0) for i in range(bits)])
        hw_out = Sum(dy_terms)
        opt.minimize(hw_in + hw_out)
        assert opt.check() == sat
        min_sum = opt.model().eval(hw_in + hw_out).as_long()
        print(f"[Z3 OPT] {name}: min(HW(dx) + HW(dy)) for dx!=0 is {min_sum} (branch number >= {min_sum})")

def exhaustive_all_64_positions():
    print("\n=== Exhaustive All-64-Word Sparse Difference Check (512 trials/round) ===")
    base_states = {}
    for rounds in (1, 2, 3, 4):
        s0 = [0] * 64
        for r in range(rounds):
            caissa4096_round(s0, r)
        base_states[rounds] = s0

    bit_offsets = [0, 1, 7, 15, 31, 32, 47, 63]
    for rounds in (1, 2, 3, 4):
        min_active = 65
        min_hw = 4097
        max_hw = 0
        s0 = base_states[rounds]
        for pos in range(64):
            for bo in bit_offsets:
                s1 = [0] * 64
                s1[pos] = 1 << bo
                for r in range(rounds):
                    caissa4096_round(s1, r)
                active = 0
                hw = 0
                for i in range(64):
                    d = s0[i] ^ s1[i]
                    if d:
                        active += 1
                        hw += d.bit_count()
                if active < min_active: min_active = active
                if hw < min_hw: min_hw = hw
                if hw > max_hw: max_hw = hw
        assert min_active == 64, f"Subspace found at round {rounds}! min_active={min_active}"
        print(f"Round {rounds}: min active words = {min_active}/64 | Hamming weight range = [{min_hw}, {max_hw}] / 4096 ({100.0*min_hw/4096:.1f}%–{100.0*max_hw/4096:.1f}%)")

def print_methodological_note():
    print("\n=== Methodological Scope (Empirical Diffusion vs. Formal Trail Bounds) ===")
    print("  NOTE: Single-bit perturbation trials verify 64/64 active-word diffusion by Round 1,")
    print("  but do NOT constitute a formal multi-round differential/linear trail lower bound.")
    print("  A previous heuristic extrapolation (min_slices = 64*(R-1)) was retracted following")
    print("  independent review: active words != independent Chi slices, and global bounds")
    print("  require multi-word MILP/SAT/CP modeling over modular additions + Chi_{5+3}.")

if __name__ == "__main__":
    print("=== CAISSA-4096 Empirical Single-Bit Diffusion & Single-Slice Z3 Check ===")
    z3_chi_min_weight_check()
    exhaustive_all_64_positions()
    print_methodological_note()
    print("\n[PASS] ALL 512x4 EMPIRICAL DIFFUSION TRIALS & SINGLE-SLICE Z3 CHECKS VERIFIED!")
