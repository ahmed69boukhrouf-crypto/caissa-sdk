"""
sat_active_bounds.py — Exact DDT/LAT Enumeration, Z3 Non-Zero Propagation, & Single-Trial Diffusion Check
Verifies:
  1. Exhaustive Python enumeration of exact max DDT count for Chi-5 (8/32 -> DP_max = 2^-2)
     and Chi-3 (2/8 -> DP_max = 2^-2) over all 2^5 / 2^3 inputs
  2. Exhaustive Python enumeration of exact max LAT bias for Chi-5 (|corr|_max = 2^-1)
     and Chi-3 (|corr|_max = 2^-1)
  3. Z3 SMT (QF_BV) proof that every nonzero input difference to Chi-5 or Chi-3 yields a nonzero output difference
  4. Single-trial empirical diffusion check (S[0,0] HW=1) across rounds 1..5 of the full CAISSA-4096 round
     including iota_t round-constant injection (sanity check, not a formal multi-round lower bound)
"""
from z3 import BitVec, Solver, unsat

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

def chi_int(bits, x):
    out = 0
    mask = (1 << bits) - 1
    for i in range(bits):
        b0 = (x >> i) & 1
        b1 = (x >> ((i + 1) % bits)) & 1
        b2 = (x >> ((i + 2) % bits)) & 1
        out |= (b0 ^ ((~b1 & 1) & b2)) << i
    return out & mask

def z3_verify_ddt_bound(bits, max_allowed, name):
    n = 1 << bits
    worst = 0
    for dx in range(1, n):
        counts = {}
        for x in range(n):
            dy = chi_int(bits, x) ^ chi_int(bits, x ^ dx)
            counts[dy] = counts.get(dy, 0) + 1
        m = max(counts.values())
        if m > worst:
            worst = m
    # Exhaustive check over all 2^bits inputs and nonzero differences
    assert worst == max_allowed, f"{name} DDT mismatch: got {worst}, expected {max_allowed}"
    dp_exp = bits - (worst.bit_length() - 1)
    print(f"[VERIFIED] {name} exact max DDT = {worst}/{n} (DP_max = 2^-{dp_exp}, min weight = {dp_exp} bits/slice)")
    return worst

def z3_verify_lat_bound(bits, max_bias, name):
    n = 1 << bits
    worst_abs = 0
    for mask_in in range(1, n):
        for mask_out in range(1, n):
            corr = 0
            for x in range(n):
                pin = (x & mask_in).bit_count() & 1
                pout = (chi_int(bits, x) & mask_out).bit_count() & 1
                corr += 1 if (pin == pout) else -1
            if abs(corr) > worst_abs:
                worst_abs = abs(corr)
    assert worst_abs == max_bias, f"{name} LAT mismatch: got {worst_abs}, expected {max_bias}"
    print(f"[VERIFIED] {name} exact max |LAT| = {worst_abs}/{n} (|corr|_max = {worst_abs/n:.4f} = 2^-1)")
    return worst_abs

def prove_chi_nonzero_diff_propagates(bits, name):
    s = Solver()
    x, dx = BitVec('x', bits), BitVec('dx', bits)
    s.add(dx != 0)
    def z3_chi(v):
        out = 0
        for i in range(bits):
            b0 = (v >> i) & 1
            b1 = (v >> ((i + 1) % bits)) & 1
            b2 = (v >> ((i + 2) % bits)) & 1
            out = out | ((b0 ^ ((~b1 & 1) & b2)) << i)
        return out
    s.add(z3_chi(x) == z3_chi(x ^ dx))
    assert s.check() == unsat, f"{name} allowed nonzero dx -> zero dy!"
    print(f"[Z3 UNSAT] {name}: every nonzero input difference produces a nonzero output difference")

def rotl64(x, k):
    return ((x << k) | (x >> (64 - k))) & 0xFFFFFFFFFFFFFFFF

def qr64(s, a, b, c, d):
    M = 0xFFFFFFFFFFFFFFFF
    s[a] = (s[a] + s[b]) & M; s[d] ^= s[a]; s[d] = rotl64(s[d], 33)
    s[c] = (s[c] + s[d]) & M; s[b] ^= s[c]; s[b] = rotl64(s[b], 25)
    s[a] = (s[a] + s[b]) & M; s[d] ^= s[a]; s[d] = rotl64(s[d], 17)
    s[c] = (s[c] + s[d]) & M; s[b] ^= s[c]; s[b] = rotl64(s[b], 11)

def caissa4096_round(s, r):
    M = 0xFFFFFFFFFFFFFFFF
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
            s[idx[i]] = (a[i] ^ ((~a[(i+1)%5] & M) & a[(i+2)%5])) & M
        b = [s[idx[5+i]] for i in range(3)]
        for i in range(3):
            s[idx[5+i]] = (b[i] ^ ((~b[(i+1)%3] & M) & b[(i+2)%3])) & M
    ci = (r * 4) % 48
    s[27] ^= CAISSA4096_RC[ci + 0]
    s[28] ^= CAISSA4096_RC[ci + 1]
    s[35] ^= CAISSA4096_RC[ci + 2]
    s[36] ^= CAISSA4096_RC[ci + 3]
    s[(r * 7) & 63] ^= CAISSA4096_RC[(r * 3 + 1) % 48]

def check_round_diffusion():
    print("\n=== CAISSA-4096 Reduced-Round Active Word & Bit Diffusion (S[0,0] HW=1) ===")
    for rounds in range(1, 6):
        s0 = [0] * 64
        s1 = [0] * 64
        s1[0] = 1
        for r in range(rounds):
            caissa4096_round(s0, r)
            caissa4096_round(s1, r)
        active = sum(1 for i in range(64) if s0[i] != s1[i])
        bits = sum((s0[i] ^ s1[i]).bit_count() for i in range(64))
        assert active == 64, f"Incomplete diffusion at round {rounds}: {active}/64"
        print(f"Round {rounds}: active words = {active}/64 | Hamming distance = {bits}/4096 ({100.0*bits/4096:.2f}%)")

if __name__ == "__main__":
    print("=== CAISSA Chi_{5+3} Exact DDT/LAT & SMT Propagation Bounds ===")
    z3_verify_ddt_bound(5, 8, "Chi-5")
    z3_verify_ddt_bound(3, 2, "Chi-3")
    z3_verify_lat_bound(5, 16, "Chi-5")
    z3_verify_lat_bound(3, 4, "Chi-3")
    prove_chi_nonzero_diff_propagates(5, "Chi-5")
    prove_chi_nonzero_diff_propagates(3, "Chi-3")
    check_round_diffusion()
    print("\n[PASS] ALL SMT/DDT/LAT & DIFFUSION BOUNDS VERIFIED!")
