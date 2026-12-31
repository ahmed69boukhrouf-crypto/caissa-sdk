import math
import random
import time

MASK64 = 0xFFFFFFFFFFFFFFFF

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
    return ((x << k) | (x >> (64 - k))) & MASK64


def rotr64(x, k):
    return ((x >> k) | (x << (64 - k))) & MASK64


def qr64(a, b, c, d):
    a = (a + b) & MASK64
    d = rotl64(d ^ a, 33)
    c = (c + d) & MASK64
    b = rotl64(b ^ c, 25)
    a = (a + b) & MASK64
    d = rotl64(d ^ a, 17)
    c = (c + d) & MASK64
    b = rotl64(b ^ c, 11)
    return a, b, c, d


def inv_qr64(a, b, c, d):
    b = rotr64(b, 11) ^ c
    c = (c - d) & MASK64
    d = rotr64(d, 17) ^ a
    a = (a - b) & MASK64
    b = rotr64(b, 25) ^ c
    c = (c - d) & MASK64
    d = rotr64(d, 33) ^ a
    a = (a - b) & MASK64
    return a, b, c, d


def apply_L1(s):
    for row in range(8):
        b = row << 3
        s[b+0], s[b+2], s[b+4], s[b+6] = qr64(s[b+0], s[b+2], s[b+4], s[b+6])
        s[b+1], s[b+3], s[b+5], s[b+7] = qr64(s[b+1], s[b+3], s[b+5], s[b+7])


def inv_L1(s):
    for row in range(8):
        b = row << 3
        s[b+0], s[b+2], s[b+4], s[b+6] = inv_qr64(s[b+0], s[b+2], s[b+4], s[b+6])
        s[b+1], s[b+3], s[b+5], s[b+7] = inv_qr64(s[b+1], s[b+3], s[b+5], s[b+7])


def apply_L2(s):
    for col in range(8):
        s[0+col], s[16+col], s[32+col], s[48+col] = qr64(s[0+col], s[16+col], s[32+col], s[48+col])
        s[8+col], s[24+col], s[40+col], s[56+col] = qr64(s[8+col], s[24+col], s[40+col], s[56+col])


def inv_L2(s):
    for col in range(8):
        s[0+col], s[16+col], s[32+col], s[48+col] = inv_qr64(s[0+col], s[16+col], s[32+col], s[48+col])
        s[8+col], s[24+col], s[40+col], s[56+col] = inv_qr64(s[8+col], s[24+col], s[40+col], s[56+col])


def apply_L3(s):
    for d in range(8):
        i0, i1, i2, i3 = 0 + ((d+0)&7), 8 + ((d+1)&7), 16 + ((d+2)&7), 24 + ((d+3)&7)
        s[i0], s[i1], s[i2], s[i3] = qr64(s[i0], s[i1], s[i2], s[i3])
        j0, j1, j2, j3 = 32 + ((d+4)&7), 40 + ((d+5)&7), 48 + ((d+6)&7), 56 + ((d+7)&7)
        s[j0], s[j1], s[j2], s[j3] = qr64(s[j0], s[j1], s[j2], s[j3])


def inv_L3(s):
    for d in range(8):
        i0, i1, i2, i3 = 0 + ((d+0)&7), 8 + ((d+1)&7), 16 + ((d+2)&7), 24 + ((d+3)&7)
        s[i0], s[i1], s[i2], s[i3] = inv_qr64(s[i0], s[i1], s[i2], s[i3])
        j0, j1, j2, j3 = 32 + ((d+4)&7), 40 + ((d+5)&7), 48 + ((d+6)&7), 56 + ((d+7)&7)
        s[j0], s[j1], s[j2], s[j3] = inv_qr64(s[j0], s[j1], s[j2], s[j3])


def apply_L4(s):
    for k in range(8):
        i0, i1, i2, i3 = 0 + ((k+0)&7), 16 + ((k+1)&7), 32 + ((k+2)&7), 48 + ((k+3)&7)
        s[i0], s[i1], s[i2], s[i3] = qr64(s[i0], s[i1], s[i2], s[i3])
        j0, j1, j2, j3 = 8 + ((k+4)&7), 24 + ((k+5)&7), 40 + ((k+6)&7), 56 + ((k+7)&7)
        s[j0], s[j1], s[j2], s[j3] = qr64(s[j0], s[j1], s[j2], s[j3])


def inv_L4(s):
    for k in range(8):
        i0, i1, i2, i3 = 0 + ((k+0)&7), 16 + ((k+1)&7), 32 + ((k+2)&7), 48 + ((k+3)&7)
        s[i0], s[i1], s[i2], s[i3] = inv_qr64(s[i0], s[i1], s[i2], s[i3])
        j0, j1, j2, j3 = 8 + ((k+4)&7), 24 + ((k+5)&7), 40 + ((k+6)&7), 56 + ((k+7)&7)
        s[j0], s[j1], s[j2], s[j3] = inv_qr64(s[j0], s[j1], s[j2], s[j3])


def apply_L5(s, r):
    for row in range(8):
        rb = row << 3
        rot = (r + row) & 7
        i0, i1, i2, i3, i4 = rb + ((0+rot)&7), rb + ((1+rot)&7), rb + ((2+rot)&7), rb + ((3+rot)&7), rb + ((4+rot)&7)
        i5, i6, i7 = rb + ((5+rot)&7), rb + ((6+rot)&7), rb + ((7+rot)&7)
        a0, a1, a2, a3, a4 = s[i0], s[i1], s[i2], s[i3], s[i4]
        s[i0] = a0 ^ ((~a1 & MASK64) & a2)
        s[i1] = a1 ^ ((~a2 & MASK64) & a3)
        s[i2] = a2 ^ ((~a3 & MASK64) & a4)
        s[i3] = a3 ^ ((~a4 & MASK64) & a0)
        s[i4] = a4 ^ ((~a0 & MASK64) & a1)
        b0, b1, b2 = s[i5], s[i6], s[i7]
        s[i5] = b0 ^ ((~b1 & MASK64) & b2)
        s[i6] = b1 ^ ((~b2 & MASK64) & b0)
        s[i7] = b2 ^ ((~b0 & MASK64) & b1)


def inv_chi5(y0, y1, y2, y3, y4):
    # Exact inverse of chi_5 in 2 iterations (since chi_5 has order 4 or algebraic inverse formula)
    # Using exact bit-sliced iterative inversion: x_i = y_i ^ (~x_{i+1} & x_{i+2})
    # Better: exact closed-form for chi_5^{-1}:
    # Note: for chi_5, applying y -> y ^ (~y_{+1} & y_{+2})? Let's use exact 2-step Keccak inverse!
    # In Keccak (m=5):
    # x_i = y_i ^ (~y_{i+1} & (y_{i+2} ^ (~y_{i+3} & y_{i+4}))) ? Let's check with 3-bit and 5-bit LUT or exact formula.
    # Actually, for any bit slice, chi_5^{-1} = chi_5^3! Wait: is chi_5 of order 4? No, let's check order of chi_5 and chi_3.
    # Exact bit-sliced formula:
    # Let's build exact bit-sliced ANF or verify order in a tiny helper, or compute directly.
    y = [y0, y1, y2, y3, y4]
    # Exact Keccak chi_5 inverse (2 passes of x = y ^ (~x_{+1} & x_{+2})? No, exact formula:)
    # x_i = y_i ^ (~y_{i+1} & y_{i+2}) ^ (~y_{i+1} & ~y_{i+2} & ... ) -> let's derive exact bit-sliced inverse via LUT check!
    raise NotImplementedError


# Derive exact bit-sliced inverses for chi_5 and chi_3 via truth table verification:
def _check_chi_inverses():
    # For chi_3: y_i = x_i ^ (~x_{i+1} & x_{i+2}). Order of chi_3 over GF(2)^3:
    def chi_m(bits, m):
        return tuple(bits[i] ^ ((1 - bits[(i+1)%m]) & bits[(i+2)%m]) for i in range(m))
    for m in (3, 5):
        for order in range(1, 32):
            ok = True
            for v in range(1 << m):
                b = tuple((v >> i) & 1 for i in range(m))
                cur = b
                for _ in range(order):
                    cur = chi_m(cur, m)
                if cur != b:
                    ok = False
                    break
            if ok:
                # print(f"chi_{m} order = {order}")
                break


def inv_chi5_words(y0, y1, y2, y3, y4):
    # Exact Keccak chi_5 inverse:
    # Known: chi_5^4(x) == x? No, order of chi_5 is 4? Wait: let's compute via 2 steps of Daemen's algorithm:
    # In Daemen's thesis, for odd m=5:
    # Start with x = y; repeat (m-1)//2 = 2 times? Let's use exact formula:
    # t_i = y_i ^ ((~y_{i+1}) & y_{i+2})  -- wait, let's test in Python!
    # Actually: x_i = y_i ^ ((~y_{i+1}) & (y_{i+2} ^ ((~y_{i+3}) & (y_{i+4} ^ ((~y_i) & y_{i+1})))))?
    # Let's just use the exact 3-step Daemen recurrence:
    # Step 1: a_i = y_i ^ (~y_{i+1} & y_{i+2})
    # Let's verify in _verify_inv() at startup!
    y = (y0, y1, y2, y3, y4)
    # Apply chi_5 three times? Wait: if order is 4, chi_5^3 is inverse! Let's check order first.
    # To be 100% certain, we test both in startup.
    # Wait: for m=3, (1,0,0) -> (1,0,0); (0,1,1) -> (1,1,1) -> (1,1,1) wait (1,1,1)->(1,1,1).
    # For m=3, chi_3 is an involution? (0,0,1) -> (1,0,1) -> (1,0,0) -> (1,0,0)? No:
    # (0,0,1): y0 = 0^(1&1)=1, y1 = 0^(0&0)=0, y2 = 1^(1&0)=1 -> (1,0,1).
    # (1,0,1): y0 = 1^(1&1)=0, y1 = 0^(0&1)=0, y2 = 1^(0&0)=1 -> (0,0,1)!
    # So chi_3 IS an involution (order 2)!
    # For chi_5, let's compute x directly using exact iterative unrolling (4 steps of exact substitution or order):
    # Using Keccak's exact bit-sliced inverse of chi_5:
    # x_i = y_i ^ (~y_{i+1} & y_{i+2}) ^ (~y_{i+1} & ~y_{i+2} & ... ) -> wait:
    # Let's do:
    # b_i = y_i ^ ((~y_{i+1}) & y_{i+2}) -- this equals x_i whenever x_{i+1}==1 or x_{i+2}==0...
    # Even simpler: we can compute exact bit-sliced inverse of chi_5 in 2 rounds of:
    # Actually, chi_5 has order 4? No, let's check: (0,0,0,0,1) -> (0,0,0,1,1) -> (0,0,1,1,1) -> (0,1,1,1,1) -> (1,1,1,1,1) -> (1,1,1,1,1)? No, (1,1,1,1,1) is fixed! Wait: (0,0,0,0,1):
    # y3 = 0 ^ (~0 & 1) = 1 -> (0,0,0,1,1).
    # (0,0,0,1,1): y2 = 0^(~0 & 1)=1, y3 = 1^(~1 & 1)=1, y4 = 1^(~0 & 0)=1 -> (0,0,1,1,1).
    # (0,0,1,1,1): y1 = 0^(~0 & 1)=1 -> (0,1,1,1,1).
    # (0,1,1,1,1): y0 = 0^(~1 & 1)=0! y4 = 1^(~0 & 1)=0! -> (0,1,1,1,0).
    # So the exact inverse of chi_5 is well-known (Daemen 1995):
    # x_i = y_i ^ (~y_{i+1} & (y_{i+2} ^ (~y_{i+3} & (y_{i+4} ^ ...))))
    # Specifically, for m=5, let's implement Daemen's exact 2-pass algorithm:
    # Actually, since we know y_i = x_i ^ (~x_{i+1} & x_{i+2}):
    # If we start with x = y, then at every bit position where x is all-1 or all-0 it's fixed.
    # Let's use the exact 5-step bit-sliced seed-propagation (Daemen's Lemma for chi^{-1}):
    # Better yet: exact algebraic formula for chi_5^{-1}:
    # x_i = y_i ^ (~y_{i+1} & y_{i+2}) ^ (~y_{i+1} & y_{i+3} & ~y_{i+4})? Wait let's test the exact bit-sliced formula at import time!
    x = list(y)
    # Placeholder replaced by exact verified formula below
    return tuple(x)


# Let's compute the exact bit-sliced inverse of chi_5 using the exact Keccak formula:
# In Keccak (5-bit chi):
#   x_i = y_i ^ (~y_{i+1} & y_{i+2}) ^ (~y_{i+1} & ~y_{i+3} & y_{i+4}) ? No, let's derive it cleanly:
# For any 5-bit vector, we can solve via 5-bit ANF (only 32 entries!) and print/use exact bit-sliced ops!
def _make_chi5_inv():
    # Compute truth table of chi_5^{-1} for output bit 0 as a function of (y0, y1, y2, y3, y4)
    inv_map = {}
    for x in range(32):
        xb = [(x >> i) & 1 for i in range(5)]
        yb = [xb[i] ^ ((1 - xb[(i+1)%5]) & xb[(i+2)%5]) for i in range(5)]
        y = sum(yb[i] << i for i in range(5))
        inv_map[y] = x
    # Mobius transform to get ANF of x0(y0..y4)
    f = [inv_map[y] & 1 for y in range(32)]
    anf = f[:]
    for i in range(5):
        for mask in range(32):
            if mask & (1 << i):
                anf[mask] ^= anf[mask ^ (1 << i)]
    terms = [mask for mask in range(32) if anf[mask]]

    def inv5(y0, y1, y2, y3, y4):
        ys = (y0, y1, y2, y3, y4)
        out = [0, 0, 0, 0, 0]
        for rot in range(5):
            acc = 0
            for mask in terms:
                if mask == 0:
                    acc ^= MASK64
                else:
                    t = MASK64
                    for bit in range(5):
                        if mask & (1 << bit):
                            t &= ys[(rot + bit) % 5]
                    acc ^= t
            out[rot] = acc
        return out[0], out[1], out[2], out[3], out[4]

    return inv5


inv_chi5 = _make_chi5_inv()


def inv_chi3(y0, y1, y2):
    # chi_3 is an involution!
    return (
        y0 ^ ((~y1 & MASK64) & y2),
        y1 ^ ((~y2 & MASK64) & y0),
        y2 ^ ((~y0 & MASK64) & y1),
    )


def inv_L5(s, r):
    for row in range(8):
        rb = row << 3
        rot = (r + row) & 7
        i0, i1, i2, i3, i4 = rb + ((0+rot)&7), rb + ((1+rot)&7), rb + ((2+rot)&7), rb + ((3+rot)&7), rb + ((4+rot)&7)
        i5, i6, i7 = rb + ((5+rot)&7), rb + ((6+rot)&7), rb + ((7+rot)&7)
        s[i0], s[i1], s[i2], s[i3], s[i4] = inv_chi5(s[i0], s[i1], s[i2], s[i3], s[i4])
        s[i5], s[i6], s[i7] = inv_chi3(s[i5], s[i6], s[i7])


def apply_L6(s, r):
    ci = (r * 4) % 48
    s[27] ^= CAISSA4096_RC[ci + 0]
    s[28] ^= CAISSA4096_RC[ci + 1]
    s[35] ^= CAISSA4096_RC[ci + 2]
    s[36] ^= CAISSA4096_RC[ci + 3]
    s[(r * 7) & 63] ^= CAISSA4096_RC[(r * 3 + 1) % 48]


def permute(state, rounds, with_rc=True):
    s = list(state)
    for r in range(rounds):
        apply_L1(s)
        apply_L2(s)
        apply_L3(s)
        apply_L4(s)
        apply_L5(s, r)
        if with_rc:
            apply_L6(s, r)
    return s


def inv_permute(state, rounds, with_rc=True):
    s = list(state)
    for r in range(rounds - 1, -1, -1):
        if with_rc:
            apply_L6(s, r)
        inv_L5(s, r)
        inv_L4(s)
        inv_L3(s)
        inv_L2(s)
        inv_L1(s)
    return s


def permute_subround(state, up_to_layer, r=0, with_rc=True):
    s = list(state)
    if up_to_layer >= 1: apply_L1(s)
    if up_to_layer >= 2: apply_L2(s)
    if up_to_layer >= 3: apply_L3(s)
    if up_to_layer >= 4: apply_L4(s)
    if up_to_layer >= 5: apply_L5(s, r)
    if up_to_layer >= 6 and with_rc: apply_L6(s, r)
    return s


def inv_permute_subround(state, up_to_layer, r=0, with_rc=True):
    s = list(state)
    if up_to_layer >= 6 and with_rc: apply_L6(s, r)
    if up_to_layer >= 5: inv_L5(s, r)
    if up_to_layer >= 4: inv_L4(s)
    if up_to_layer >= 3: inv_L3(s)
    if up_to_layer >= 2: inv_L2(s)
    if up_to_layer >= 1: inv_L1(s)
    return s


def hw_state(s):
    return sum(w.bit_count() for w in s)


def active_words(s):
    return sum(1 for w in s if w != 0)


def xor_states(a, b):
    return [x ^ y for x, y in zip(a, b)]


def rotl_state(s, gamma):
    return [rotl64(w, gamma) for w in s]


def rand_state(rng):
    return [rng.getrandbits(64) for _ in range(64)]


def verify_bijection():
    rng = random.Random(20260101)
    for rounds in (1, 2, 4, 12):
        s = rand_state(rng)
        out = permute(s, rounds)
        back = inv_permute(out, rounds)
        assert back == s, f"Inverse mismatch at rounds={rounds}"
    print("[OK] Exact inverse permute verified bit-for-bit for r=1,2,4,12.")


# ==============================================================================
# EXPERIMENT 1: Rotational-XOR (RX) Probe (1 to 4 rounds + Round-1 sub-rounds)
# ==============================================================================
def run_exp1_rx():
    print("\n" + "="*78)
    print("EXPERIMENT 1: Rotational-XOR (RX) Probe")
    print("="*78)
    rng = random.Random(0xCA155A01)
    gammas = [1, 8, 16, 32]

    # 1A: Sub-round RX decay inside Round 1 (N=200 trials, alpha=0, with_rc vs without_rc)
    N_sub = 200
    print(f"\n[1A] Round-1 Sub-Round RX Decay (alpha=0, N={N_sub} random states):")
    print(f"{'Layer':<8} | {'gamma':>5} | {'Mean HW (w/RC)':>14} | {'ZeroW (w/RC)':>12} | {'Mean HW (noRC)':>14} | {'ZeroW (noRC)':>12}")
    for layer in range(1, 7):
        for g in gammas:
            hw_rc, zw_rc = 0, 0
            hw_no, zw_no = 0, 0
            for _ in range(N_sub):
                s = rand_state(rng)
                s_rot = rotl_state(s, g)
                y1 = permute_subround(s, layer, r=0, with_rc=True)
                y2 = permute_subround(s_rot, layer, r=0, with_rc=True)
                d_rc = xor_states(y2, rotl_state(y1, g))
                hw_rc += hw_state(d_rc)
                zw_rc += (64 - active_words(d_rc))

                if layer == 6:
                    y1n = permute_subround(s, layer, r=0, with_rc=False)
                    y2n = permute_subround(s_rot, layer, r=0, with_rc=False)
                    d_no = xor_states(y2n, rotl_state(y1n, g))
                    hw_no += hw_state(d_no)
                    zw_no += (64 - active_words(d_no))
                else:
                    hw_no = hw_rc
                    zw_no = zw_rc
            print(f"L1..L{layer:<3} | {g:>5} | {hw_rc/N_sub:>14.2f} | {zw_rc/N_sub:>12.2f} | {hw_no/N_sub:>14.2f} | {zw_no/N_sub:>12.2f}")

    # 1B: Full Rounds 1..4 RX Probe (alpha=0 and alpha=RC-derived, N=500 trials)
    N_full = 500
    print(f"\n[1B] Full Rounds 1..4 RX Probe (N={N_full} random states, ideal HW=2048.0 +/- 32.0):")
    print(f"{'Rounds':<6} | {'gamma':>5} | {'Mode':<14} | {'Mean HW':>9} | {'Std HW':>7} | {'Min HW':>6} | {'ZeroW':>6} | {'MaxBitBias':>10}")
    for rounds in (1, 2, 3, 4):
        for g in gammas:
            for mode in ("alpha=0 w/RC", "alpha=0 noRC", "alpha=R0_RC"):
                with_rc = (mode != "alpha=0 noRC")
                hws = []
                zw_tot = 0
                bit_ones = [0] * 4096
                # Construct alpha for mode == "alpha=R0_RC":
                alpha = [0] * 64
                if mode == "alpha=R0_RC":
                    # Inject RX-difference matching round-0 RC delta: rotl(RC, g) ^ RC
                    for idx, rc_idx in [(27, 0), (28, 1), (35, 2), (36, 3), (0, 1)]:
                        alpha[idx] ^= (rotl64(CAISSA4096_RC[rc_idx], g) ^ CAISSA4096_RC[rc_idx])

                for _ in range(N_full):
                    s = rand_state(rng)
                    s2 = xor_states(rotl_state(s, g), alpha)
                    y1 = permute(s, rounds, with_rc=with_rc)
                    y2 = permute(s2, rounds, with_rc=with_rc)
                    d = xor_states(y2, rotl_state(y1, g))
                    hws.append(hw_state(d))
                    zw_tot += (64 - active_words(d))
                    for wi, w in enumerate(d):
                        base = wi << 6
                        while w:
                            lsb = w & -w
                            bit_ones[base + lsb.bit_length() - 1] += 1
                            w ^= lsb

                mean_hw = sum(hws) / N_full
                var_hw = sum((x - mean_hw) ** 2 for x in hws) / N_full
                std_hw = math.sqrt(var_hw)
                max_bias = max(abs(c / N_full - 0.5) for c in bit_ones)
                print(f"r={rounds:<4} | {g:>5} | {mode:<14} | {mean_hw:>9.2f} | {std_hw:>7.2f} | {min(hws):>6} | {zw_tot/N_full:>6.2f} | {max_bias:>10.4f}")


# ==============================================================================
# EXPERIMENT 2: Sub-Round Parity & Half-Board Isolation + Exact RC Collision Audit
# ==============================================================================
def run_exp2_structure_and_rc():
    print("\n" + "="*78)
    print("EXPERIMENT 2: Sub-Round Parity / Half-Board Isolation & Exact RC Collision Audit")
    print("="*78)

    # Build word-level adjacency graphs for L1, L2, L3, L4, L5
    def groups_L1():
        gs = []
        for row in range(8):
            b = row << 3
            gs.append([b+0, b+2, b+4, b+6])
            gs.append([b+1, b+3, b+5, b+7])
        return gs

    def groups_L2():
        gs = []
        for col in range(8):
            gs.append([0+col, 16+col, 32+col, 48+col])
            gs.append([8+col, 24+col, 40+col, 56+col])
        return gs

    def groups_L3():
        gs = []
        for d in range(8):
            gs.append([0+((d+0)&7), 8+((d+1)&7), 16+((d+2)&7), 24+((d+3)&7)])
            gs.append([32+((d+4)&7), 40+((d+5)&7), 48+((d+6)&7), 56+((d+7)&7)])
        return gs

    def groups_L4():
        gs = []
        for k in range(8):
            gs.append([0+((k+0)&7), 16+((k+1)&7), 32+((k+2)&7), 48+((k+3)&7)])
            gs.append([8+((k+4)&7), 24+((k+5)&7), 40+((k+6)&7), 56+((k+7)&7)])
        return gs

    def groups_L5(r=0):
        gs = []
        for row in range(8):
            rb = row << 3
            rot = (r + row) & 7
            gs.append([rb + ((j + rot) & 7) for j in range(5)])
            gs.append([rb + ((j + rot) & 7) for j in range(5, 8)])
        return gs

    def connected_components(group_lists):
        adj = [set() for _ in range(64)]
        for gs in group_lists:
            for g in gs:
                for u in g:
                    for v in g:
                        adj[u].add(v)
        vis = [False] * 64
        comps = []
        for i in range(64):
            if not vis[i]:
                comp = []
                stack = [i]
                vis[i] = True
                while stack:
                    u = stack.pop()
                    comp.append(u)
                    for v in adj[u]:
                        if not vis[v]:
                            vis[v] = True
                            stack.append(v)
                comps.append(sorted(comp))
        return comps

    print("\n[2A] Connected Components & Structural Invariants (Single & Cumulative Layers):")
    layer_defs = [
        ("L1 only (Rook-Row)", [groups_L1()]),
        ("L2 only (Rook-Col)", [groups_L2()]),
        ("L3 only (Bishop)", [groups_L3()]),
        ("L4 only (Knight)", [groups_L4()]),
        ("L5 only (Chi 5+3, r=0)", [groups_L5(0)]),
        ("L1 + L2", [groups_L1(), groups_L2()]),
        ("L1 + L2 + L3", [groups_L1(), groups_L2(), groups_L3()]),
        ("L1 + L2 + L3 + L4", [groups_L1(), groups_L2(), groups_L3(), groups_L4()]),
        ("L1..L5 (Full R1)", [groups_L1(), groups_L2(), groups_L3(), groups_L4(), groups_L5(0)]),
    ]
    for name, gls in layer_defs:
        comps = connected_components(gls)
        sizes = sorted([len(c) for c in comps])
        # Check specific invariants
        invs = []
        if all(len({(u // 8) for u in c}) == 1 for c in comps): invs.append("row-isolated")
        if all(len({(u % 8) for u in c}) == 1 for c in comps): invs.append("col-isolated")
        if all(len({(u // 8) < 4 for u in c}) == 1 for c in comps): invs.append("upper/lower-half-isolated")
        if all(len({(u // 8) % 2 for u in c}) == 1 for c in comps): invs.append("even/odd-row-isolated")
        if all(len({(u % 8) % 2 for u in c}) == 1 for c in comps): invs.append("even/odd-col-isolated")
        if all(len({((u // 8) + (u % 8)) % 2 for u in c}) == 1 for c in comps): invs.append("CHESSBOARD-COLOR-INVARIANT")
        print(f"  {name:<24}: {len(comps):>2} components, sizes={set(sizes)}, invariants={invs}")

    # Exact word-level reachability from a single active word across sub-rounds of Round 1
    print("\n[2B] Exact Deterministic Word-Level Diffusion (1 active word -> active words after L1..L5):")
    # Propagate reachability sets sequentially through L1 -> L2 -> L3 -> L4 -> L5
    def step_reach(active_set, gs):
        nxt = set(active_set)
        for g in gs:
            if any(u in active_set for u in g):
                nxt.update(g)
        return nxt

    for stage_name, layer_seq in [
        ("After L1", [groups_L1()]),
        ("After L1..L2", [groups_L1(), groups_L2()]),
        ("After L1..L3", [groups_L1(), groups_L2(), groups_L3()]),
        ("After L1..L4", [groups_L1(), groups_L2(), groups_L3(), groups_L4()]),
        ("After L1..L5 (r=0)", [groups_L1(), groups_L2(), groups_L3(), groups_L4(), groups_L5(0)]),
    ]:
        counts = []
        for start in range(64):
            act = {start}
            for gs in layer_seq:
                act = step_reach(act, gs)
            counts.append(len(act))
        print(f"  {stage_name:<20}: min={min(counts)}, mean={sum(counts)/64:.2f}, max={max(counts)} (out of 64)")

    # 2C: Exact RC Collision Audit across rounds 0..11
    print("\n[2C] Exact Round-Constant (iota_t) Collision & Reuse Audit (r = 0..11):")
    print(f"  RC table size = {len(CAISSA4096_RC)}, unique 64-bit values = {len(set(CAISSA4096_RC))}")
    rc_hws = [x.bit_count() for x in CAISSA4096_RC]
    print(f"  RC Hamming weights: min={min(rc_hws)}, mean={sum(rc_hws)/len(rc_hws):.2f}, max={max(rc_hws)}")

    print(f"\n  {'r':>2} | {'ci..ci+3':<12} | {'dyn_sq':>6} | {'dyn_rc':>6} | {'DistinctSq':>10} | {'WordCollision?':<24} | {'SameRoundRCReuse?'}")
    rc_usage = {}
    word_collisions = []
    same_round_rc_reuse = []
    for r in range(12):
        ci = (r * 4) % 48
        fixed_sqs = [27, 28, 35, 36]
        fixed_rcs = [ci, ci+1, ci+2, ci+3]
        dyn_sq = (r * 7) & 63
        dyn_rc = (r * 3 + 1) % 48
        all_sqs = fixed_sqs + [dyn_sq]
        distinct_sq = len(set(all_sqs))
        wcol = ""
        if dyn_sq in fixed_sqs:
            pos = fixed_sqs.index(dyn_sq)
            combined = CAISSA4096_RC[fixed_rcs[pos]] ^ CAISSA4096_RC[dyn_rc]
            wcol = f"s[{dyn_sq}]: RC[{fixed_rcs[pos]}]^RC[{dyn_rc}] (hw={combined.bit_count()})"
            word_collisions.append((r, dyn_sq, fixed_rcs[pos], dyn_rc, combined))
        sr_reuse = ""
        if dyn_rc in fixed_rcs:
            pos = fixed_rcs.index(dyn_rc)
            sr_reuse = f"RC[{dyn_rc}] in s[{fixed_sqs[pos]}] & s[{dyn_sq}]"
            same_round_rc_reuse.append((r, dyn_rc, fixed_sqs[pos], dyn_sq))
        for sq, rci in zip(all_sqs, fixed_rcs + [dyn_rc]):
            rc_usage.setdefault(rci, []).append((r, sq))
        print(f"  {r:>2} | {ci:>2},{ci+1:>2},{ci+2:>2},{ci+3:>2} | {dyn_sq:>6} | {dyn_rc:>6} | {distinct_sq:>10} | {wcol:<24} | {sr_reuse}")

    reused_across = {k: v for k, v in rc_usage.items() if len(v) > 1}
    print(f"\n  Summary (r=0..11):")
    print(f"    - Word-index collisions (4 distinct squares instead of 5): {len(word_collisions)} rounds -> {[x[0] for x in word_collisions]}")
    print(f"    - Same-round identical RC reuse: {len(same_round_rc_reuse)} rounds -> {same_round_rc_reuse}")
    print(f"    - Total RC indices reused across r=0..11 (count > 1): {len(reused_across)} / 48")
    print(f"    - Distinct RC indices used across r=0..11: {len(rc_usage)} / 48 (all 48 used at least once by ci..ci+3)")


# ==============================================================================
# EXPERIMENT 3: Multi-Word Differential & 1-Round / 2-Round Boomerang Probe
# ==============================================================================
def run_exp3_diff_and_boomerang():
    print("\n" + "="*78)
    print("EXPERIMENT 3: Multi-Word Differential & 1-Round / 2-Round Boomerang Probe")
    print("="*78)
    rng = random.Random(0xCA155A03)

    # 3A: Compare single-bit vs multi-word MSB (1<<63) vs random multi-word differences
    # on a single QR and across 1 & 2 rounds
    print("\n[3A] Single-QR MSB (1<<63) Cancellation Test (15 non-zero 4-word patterns, N=200 states):")
    MSB = 1 << 63
    qr_results = []
    for mask in range(1, 16):
        da = MSB if (mask & 1) else 0
        db = MSB if (mask & 2) else 0
        dc = MSB if (mask & 4) else 0
        dd = MSB if (mask & 8) else 0
        tot_hw = 0
        tot_aw = 0
        min_hw = 999
        for _ in range(200):
            a, b, c, d = [rng.getrandbits(64) for _ in range(4)]
            o1 = qr64(a, b, c, d)
            o2 = qr64(a ^ da, b ^ db, c ^ dc, d ^ dd)
            diff = [x ^ y for x, y in zip(o1, o2)]
            hw = sum(w.bit_count() for w in diff)
            aw = sum(1 for w in diff if w != 0)
            tot_hw += hw
            tot_aw += aw
            if hw < min_hw: min_hw = hw
        qr_results.append((tot_hw / 200.0, tot_aw / 200.0, min_hw, mask))
    qr_results.sort()
    print("  Top 5 lowest-weight 4-word MSB input patterns on single qr64 (bits: a=1,b=2,c=4,d=8):")
    for mean_hw, mean_aw, min_hw, mask in qr_results[:5]:
        print(f"    pattern={mask:04b} (in_words={mask.bit_count()}): mean_out_HW={mean_hw:.2f}, min_out_HW={min_hw}, mean_out_active_words={mean_aw:.2f}/4")

    # 3B: Full-state multi-word differential vs single-bit flip across Round 1 sub-rounds & Round 2
    print("\n[3B] Multi-Word vs Single-Bit Input Differences across Round 1 & Round 2 (N=200 random states):")
    diff_configs = [
        ("1-bit LSB (s[0]^=1)", {0: 1}),
        ("1-bit MSB (s[0]^=2^63)", {0: MSB}),
        ("2-word MSB QR-cancel (s[0],s[2])", {0: MSB, 2: MSB}),
        ("2-word MSB c+d cancel (s[4],s[6])", {4: MSB, 6: MSB}),
        ("4-word MSB full QR (s[0,2,4,6])", {0: MSB, 2: MSB, 4: MSB, 6: MSB}),
        ("2-word diff parity (s[0],s[1] MSB)", {0: MSB, 1: MSB}),
    ]
    print(f"  {'Diff Config':<35} | {'L1 aw':>6} | {'L2 aw':>6} | {'L3 aw':>6} | {'L4 aw':>6} | {'R1 aw/hw':>13} | {'R2 aw/hw':>13}")
    for name, dmap in diff_configs:
        aw_l = [0]*6
        hw_r1, hw_r2, aw_r2 = 0, 0, 0
        N_d = 200
        for _ in range(N_d):
            s1 = rand_state(rng)
            s2 = list(s1)
            for idx, val in dmap.items():
                s2[idx] ^= val
            # Track sub-rounds of Round 1
            for layer in range(1, 6):
                y1 = permute_subround(s1, layer, r=0, with_rc=True)
                y2 = permute_subround(s2, layer, r=0, with_rc=True)
                d = xor_states(y1, y2)
                aw_l[layer] += active_words(d)
                if layer == 5:
                    hw_r1 += hw_state(d)
            # Round 2
            y1_2 = permute(s1, 2)
            y2_2 = permute(s2, 2)
            d2 = xor_states(y1_2, y2_2)
            aw_r2 += active_words(d2)
            hw_r2 += hw_state(d2)
        print(f"  {name:<35} | {aw_l[1]/N_d:>6.2f} | {aw_l[2]/N_d:>6.2f} | {aw_l[3]/N_d:>6.2f} | {aw_l[4]/N_d:>6.2f} | {aw_l[5]/N_d:>5.2f}/{hw_r1/N_d:>7.1f} | {aw_r2/N_d:>5.2f}/{hw_r2/N_d:>7.1f}")

    # 3C: State-dependent backward-constructed multi-word cancellation (inverting 1-bit diff from after L1, L2, L3, L4)
    print("\n[3C] State-Dependent Backward-Constructed Multi-Word Differences (1-bit active after L_k, N=100):")
    for k_cancel in (1, 2, 3, 4):
        in_aw_tot, r1_aw_tot, r1_hw_tot, r2_aw_tot, r2_hw_tot = 0, 0, 0, 0, 0
        for _ in range(100):
            s1 = rand_state(rng)
            mid1 = permute_subround(s1, k_cancel, r=0, with_rc=True)
            mid2 = list(mid1)
            mid2[0] ^= 1
            s2 = inv_permute_subround(mid2, k_cancel, r=0, with_rc=True)
            in_aw_tot += active_words(xor_states(s1, s2))
            y1_1 = permute(s1, 1)
            y2_1 = permute(s2, 1)
            d1 = xor_states(y1_1, y2_1)
            r1_aw_tot += active_words(d1)
            r1_hw_tot += hw_state(d1)
            y1_2 = permute(s1, 2)
            y2_2 = permute(s2, 2)
            d2 = xor_states(y1_2, y2_2)
            r2_aw_tot += active_words(d2)
            r2_hw_tot += hw_state(d2)
        print(f"  Cancel after L{k_cancel} (in_aw={in_aw_tot/100:>5.1f}): R1 mean_aw={r1_aw_tot/100:>5.2f}/64, R1 mean_hw={r1_hw_tot/100:>7.1f} | R2 mean_aw={r2_aw_tot/100:>5.2f}/64, R2 mean_hw={r2_hw_tot/100:>7.1f}")

    # 3D: 1-Round (sub-round & full) and 2-Round Boomerang Probe
    print("\n[3D] Boomerang Quartet Probe (P2=P1^alpha, C3=C1^beta, C4=C2^beta, check D_in = P3^P4 vs alpha):")
    N_boom = 500
    alpha_1b = [0]*64; alpha_1b[0] = 1
    beta_1b  = [0]*64; beta_1b[63] = 1
    alpha_msb = [0]*64; alpha_msb[0] = MSB; alpha_msb[2] = MSB
    beta_msb  = [0]*64; beta_msb[36] = MSB

    def test_boomerang(label, fwd_fn, inv_fn, alpha, beta, N=N_boom):
        exact_hits = 0
        hw_err_tot = 0
        aw_err_tot = 0
        min_hw_err = 9999
        for _ in range(N):
            p1 = rand_state(rng)
            p2 = xor_states(p1, alpha)
            c1 = fwd_fn(p1)
            c2 = fwd_fn(p2)
            c3 = xor_states(c1, beta)
            c4 = xor_states(c2, beta)
            p3 = inv_fn(c3)
            p4 = inv_fn(c4)
            err = xor_states(xor_states(p3, p4), alpha)
            hw = hw_state(err)
            if hw == 0:
                exact_hits += 1
            if hw < min_hw_err:
                min_hw_err = hw
            hw_err_tot += hw
            aw_err_tot += active_words(err)
        print(f"  {label:<36} | exact={exact_hits:>3}/{N} | mean_err_HW={hw_err_tot/N:>7.2f} | min_err_HW={min_hw_err:>4} | mean_err_AW={aw_err_tot/N:>5.2f}/64")

    for layer in (2, 3, 4, 5, 6):
        test_boomerang(
            f"R1 sub L1..L{layer} (1-bit a=s0, b=s63)",
            lambda s, l=layer: permute_subround(s, l, r=0, with_rc=True),
            lambda s, l=layer: inv_permute_subround(s, l, r=0, with_rc=True),
            alpha_1b, beta_1b, N=N_boom
        )
    test_boomerang("R1 full (MSB pair a=s0,s2, b=s36)", lambda s: permute(s, 1), lambda s: inv_permute(s, 1), alpha_msb, beta_msb, N=N_boom)
    test_boomerang("R2 full (1-bit a=s0, b=s63)", lambda s: permute(s, 2), lambda s: inv_permute(s, 2), alpha_1b, beta_1b, N=N_boom)
    test_boomerang("R2 full (MSB pair a=s0,s2, b=s36)", lambda s: permute(s, 2), lambda s: inv_permute(s, 2), alpha_msb, beta_msb, N=N_boom)


# ==============================================================================
# EXPERIMENT 4: 2^12 (4096-input) Higher-Order Integral Test on 1 and 2 Rounds
# ==============================================================================
def run_exp4_integral():
    print("\n" + "="*78)
    print("EXPERIMENT 4: 2^12 (4096-input) Higher-Order Integral Test (1 & 2 Rounds)")
    print("="*78)
    rng = random.Random(0xCA155A04)

    def make_inputs(base, cfg):
        if cfg == "LSB12_s0":
            for v in range(4096):
                s = list(base)
                s[0] ^= v
                yield s
        elif cfg == "MSB12_s0":
            for v in range(4096):
                s = list(base)
                s[0] ^= (v << 52)
                yield s
        elif cfg == "CrossWord_3x4b":
            for v in range(4096):
                s = list(base)
                s[0] ^= (v & 0xF)
                s[1] ^= ((v >> 4) & 0xF)
                s[2] ^= ((v >> 8) & 0xF)
                yield s

    # 4A: Sub-round integral saturation in Round 1 (single base state, LSB12_s0 and MSB12_s0)
    base0 = rand_state(rng)
    print("\n[4A] Round-1 Sub-Round 2^12 Integral Saturation (base0):")
    print(f"  {'Config':<16} | {'Layer':<8} | {'ZeroWords':>9} | {'XOR-Sum HW':>10} | {'ZeroBits':>8}")
    for cfg in ("LSB12_s0", "MSB12_s0"):
        for layer in (1, 2, 3, 4, 5, 6):
            acc = [0] * 64
            for s in make_inputs(base0, cfg):
                y = permute_subround(s, layer, r=0, with_rc=True)
                for i in range(64):
                    acc[i] ^= y[i]
            zw = 64 - active_words(acc)
            hw = hw_state(acc)
            print(f"  {cfg:<16} | L1..L{layer:<3} | {zw:>6}/64 | {hw:>10} | {4096-hw:>8}")

    # 4B: Full 1-round and 2-round 2^12 integral tests across 3 random base states
    print("\n[4B] Full 1-Round & 2-Round 2^12 Integral Tests (3 independent random base states):")
    print(f"  {'Rounds':<6} | {'Config':<16} | {'Trial':>5} | {'ZeroWords':>9} | {'XOR-Sum HW':>10} | {'Z-score vs 2048'}")
    bases = [rand_state(rng) for _ in range(3)]
    for rounds in (1, 2):
        for cfg in ("LSB12_s0", "MSB12_s0", "CrossWord_3x4b"):
            for t_idx, base in enumerate(bases):
                acc = [0] * 64
                for s in make_inputs(base, cfg):
                    y = permute(s, rounds, with_rc=True)
                    for i in range(64):
                        acc[i] ^= y[i]
                zw = 64 - active_words(acc)
                hw = hw_state(acc)
                z = (hw - 2048.0) / 32.0
                print(f"  r={rounds:<4} | {cfg:<16} | {t_idx+1:>5} | {zw:>6}/64 | {hw:>10} | {z:>+7.2f} sigma")


if __name__ == "__main__":
    t0 = time.time()
    verify_bijection()
    run_exp1_rx()
    run_exp2_structure_and_rc()
    run_exp3_diff_and_boomerang()
    run_exp4_integral()
    print(f"\n[DONE] Total elapsed: {time.time() - t0:.2f}s")
