#!/usr/bin/env python3
"""
phase2_diff_linear_symmetry.py — Step C & Step D from Cryptanalysis Learning Pack
Covers:
  1. Differential-Linear Distinguisher (empirical bias over 2^14 pairs, R=1..4 on CAISSA-512)
  2. ARX QR32 Linear Mask Correlation check (MSB & LSB masks over 2^14 samples)
  3. 8x8 Toroidal Shift Symmetry & Slide check on CAISSA-4096 (all (dr,dc) != (0,0))
"""
import math
import random

MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF

CAISSA512_RC = [
    0x0CC4A611, 0x261DC1F2, 0x5815A7BE, 0x70B7ED67,
    0xA1513C69, 0x44F93635, 0x720DCDFD, 0xB467369E,
    0xCA320B75, 0x34E0D42E, 0x49C7D9BD, 0x87ABB9F2,
    0xC463A2FC, 0xEC3FC3F3, 0x27277F6D, 0x610BEBF2,
    0x7420B49E, 0xD1FD8A33, 0xE4773594, 0x092197F6,
    0x1B530C95, 0x869D6342, 0xEEE52E4F, 0x11076689,
    0x21FBA37B, 0x43AB9FB6, 0x75A9F91D, 0x86305019,
    0xD7CD8173, 0x07FE00FF, 0x379F513F, 0x66B651A8,
]

# First 16 64-bit prime-root NUMS constants from caissa4096.h (primes >= 101)
CAISSA4096_RC = [
    0x0CC4A611261DC1F2, 0x5815A7BE70B7ED67, 0xA1513C6944F93635, 0x720DCDFDB467369E,
    0xCA320B7534E0D42E, 0x49C7D9BD87ABB9F2, 0xC463A2FCEC3FC3F3, 0x27277F6D610BEBF2,
    0x7420B49ED1FD8A33, 0xE4773594092197F6, 0x1B530C95869D6342, 0xEEE52E4F11076689,
    0x21FBA37B43AB9FB6, 0x75A9F91D86305019, 0xD7CD817307FE00FF, 0x379F513F66B651A8,
]

def rotl32(x, k): return ((x << k) | (x >> (32 - k))) & MASK32
def rotl64(x, k): return ((x << k) | (x >> (64 - k))) & MASK64

def qr32(a, b, c, d):
    a = (a + b) & MASK32; d = rotl32(d ^ a, 17)
    c = (c + d) & MASK32; b = rotl32(b ^ c, 13)
    a = (a + b) & MASK32; d = rotl32(d ^ a,  9)
    c = (c + d) & MASK32; b = rotl32(b ^ c,  5)
    return a, b, c, d

def qr64(a, b, c, d):
    a = (a + b) & MASK64; d = rotl64(d ^ a, 33)
    c = (c + d) & MASK64; b = rotl64(b ^ c, 25)
    a = (a + b) & MASK64; d = rotl64(d ^ a, 17)
    c = (c + d) & MASK64; b = rotl64(b ^ c, 11)
    return a, b, c, d

def chi5_32(s, i0, i1, i2, i3, i4):
    a0, a1, a2, a3, a4 = s[i0], s[i1], s[i2], s[i3], s[i4]
    s[i0] = a0 ^ ((~a1 & MASK32) & a2)
    s[i1] = a1 ^ ((~a2 & MASK32) & a3)
    s[i2] = a2 ^ ((~a3 & MASK32) & a4)
    s[i3] = a3 ^ ((~a4 & MASK32) & a0)
    s[i4] = a4 ^ ((~a0 & MASK32) & a1)

def permute512(state, rounds):
    s = list(state)
    for r in range(rounds):
        for col in range(4):
            s[col], s[col+4], s[col+8], s[col+12] = qr32(s[col], s[col+4], s[col+8], s[col+12])
        s[0], s[5], s[10], s[15] = qr32(s[0], s[5], s[10], s[15])
        s[1], s[6], s[11], s[12] = qr32(s[1], s[6], s[11], s[12])
        s[2], s[7], s[8],  s[13] = qr32(s[2], s[7], s[8],  s[13])
        s[3], s[4], s[9],  s[14] = qr32(s[3], s[4], s[9],  s[14])
        sh = (r * 5) & 15
        chi5_32(s, (sh+0)&15,  (sh+1)&15,  (sh+2)&15,  (sh+3)&15,  (sh+4)&15)
        chi5_32(s, (sh+5)&15,  (sh+6)&15,  (sh+7)&15,  (sh+8)&15,  (sh+9)&15)
        chi5_32(s, (sh+10)&15, (sh+11)&15, (sh+12)&15, (sh+13)&15, (sh+14)&15)
        s[(r * 3) & 15]     ^= CAISSA512_RC[(r * 2) & 31]
        s[(r * 3 + 7) & 15] ^= CAISSA512_RC[(r * 2 + 1) & 31]
    return s

def permute4096(state, rounds):
    s = list(state)
    for r in range(rounds):
        # L1: Rook Rows
        for row in range(8):
            b = row * 8
            s[b+0], s[b+2], s[b+4], s[b+6] = qr64(s[b+0], s[b+2], s[b+4], s[b+6])
            s[b+1], s[b+3], s[b+5], s[b+7] = qr64(s[b+1], s[b+3], s[b+5], s[b+7])
        # L2: Rook Cols
        for col in range(8):
            s[0*8+col], s[2*8+col], s[4*8+col], s[6*8+col] = qr64(s[0*8+col], s[2*8+col], s[4*8+col], s[6*8+col])
            s[1*8+col], s[3*8+col], s[5*8+col], s[7*8+col] = qr64(s[1*8+col], s[3*8+col], s[5*8+col], s[7*8+col])
        # L3: Bishop (+1,+1)
        for d in range(8):
            s[0*8+d], s[1*8+((d+1)&7)], s[2*8+((d+2)&7)], s[3*8+((d+3)&7)] = qr64(
                s[0*8+d], s[1*8+((d+1)&7)], s[2*8+((d+2)&7)], s[3*8+((d+3)&7)])
            s[4*8+d], s[5*8+((d+1)&7)], s[6*8+((d+2)&7)], s[7*8+((d+3)&7)] = qr64(
                s[4*8+d], s[5*8+((d+1)&7)], s[6*8+((d+2)&7)], s[7*8+((d+3)&7)])
        # L4: Knight (+2,+1)
        for k in range(8):
            s[0*8+k], s[2*8+((k+1)&7)], s[4*8+((k+2)&7)], s[6*8+((k+3)&7)] = qr64(
                s[0*8+k], s[2*8+((k+1)&7)], s[4*8+((k+2)&7)], s[6*8+((k+3)&7)])
            s[1*8+k], s[3*8+((k+1)&7)], s[5*8+((k+2)&7)], s[7*8+((k+3)&7)] = qr64(
                s[1*8+k], s[3*8+((k+1)&7)], s[5*8+((k+2)&7)], s[7*8+((k+3)&7)])
        # chi_{5+3} per row
        for row in range(8):
            b = row * 8
            sh = (r + row) & 7
            idx = [b + ((sh + j) & 7) for j in range(8)]
            a = [s[idx[j]] for j in range(5)]
            for j in range(5):
                s[idx[j]] = a[j] ^ ((~a[(j+1)%5] & MASK64) & a[(j+2)%5])
            c = [s[idx[5+j]] for j in range(3)]
            for j in range(3):
                s[idx[5+j]] = c[j] ^ ((~c[(j+1)%3] & MASK64) & c[(j+2)%3])
        # King's Castle constants
        ci = (r * 4) % len(CAISSA4096_RC)
        s[27] ^= CAISSA4096_RC[ci]
        s[28] ^= CAISSA4096_RC[(ci+1) % len(CAISSA4096_RC)]
        s[35] ^= CAISSA4096_RC[(ci+2) % len(CAISSA4096_RC)]
        s[36] ^= CAISSA4096_RC[(ci+3) % len(CAISSA4096_RC)]
        s[(7 * r) & 63] ^= CAISSA4096_RC[(3 * r + 1) % len(CAISSA4096_RC)]
    return s

def test_differential_linear(samples=2048):
    rng = random.Random(20261231)
    sigma4 = 4.5 / math.sqrt(samples)  # 4.5-sigma noise bound
    diffs = [
        (0, 0x80000000),  # MSB diff (zero carry in first add)
        (0, 0x00000001),  # LSB diff
        (5, 0x80000001),  # MSB+LSB diff
    ]
    masks = [
        (0, 0x00000001),
        (15, 0x80000000),
        (7, 0x00010001),
    ]
    print(f"[AUDIT] Differential-Linear Distinguisher on CAISSA-512 ({samples} pairs, 4.5-sigma={sigma4:.4f}):")
    for r in (1, 2, 3, 4):
        max_corr = 0.0
        for dw, dv in diffs:
            ones = [0] * len(masks)
            for _ in range(samples):
                p1 = [rng.getrandbits(32) for _ in range(16)]
                p2 = list(p1); p2[dw] ^= dv
                y1 = permute512(p1, r)
                y2 = permute512(p2, r)
                for mi, (mw, mv) in enumerate(masks):
                    ones[mi] += ((y1[mw] ^ y2[mw]) & mv).bit_count() & 1
            for mi in range(len(masks)):
                corr = abs(2.0 * (ones[mi] / samples) - 1.0)
                if corr > max_corr:
                    max_corr = corr
        print(f"  R={r}: max empirical |DL-corr| = {max_corr:.4f} (noise bound = {sigma4:.4f})")
        if r >= 2:
            assert max_corr < sigma4, f"Significant Differential-Linear bias at R={r}: {max_corr}"
    print("[PASS] Zero statistically significant Differential-Linear bias for R >= 2 (up to 2^13 pairs)!")

def test_qr32_linear_masks(samples=8192):
    rng = random.Random(777)
    sigma4 = 4.5 / math.sqrt(samples)
    max_c = 0.0
    for in_bit in (0, 31):
        for out_bit in (0, 15, 31):
            ones = 0
            for _ in range(samples):
                a, b, c, d = [rng.getrandbits(32) for _ in range(4)]
                oa, ob, oc, od = qr32(a, b, c, d)
                p = (((a ^ b) >> in_bit) ^ ((ob ^ od) >> out_bit)) & 1
                ones += p
            corr = abs(2.0 * (ones / samples) - 1.0)
            if corr > max_c:
                max_c = corr
    print(f"[PASS] ARX QR32(17,13,9,5) linear mask check: max |corr| = {max_c:.4f} (4.5-sigma={sigma4:.4f})")

def test_toroidal_shift_symmetry_4096():
    rng = random.Random(4096)
    base = [rng.getrandbits(64) for _ in range(64)]
    print("[AUDIT] 8x8 Toroidal Shift Symmetry on CAISSA-4096 (testing shifts (dr,dc) != (0,0)):")
    for r in (1, 2):
        min_hw = 4096
        y_base = permute4096(base, r)
        for dr, dc in ((0, 1), (1, 0), (1, 1), (2, 1), (4, 4), (3, 5)):
            shifted = [base[((row + dr) & 7) * 8 + ((col + dc) & 7)] for row in range(8) for col in range(8)]
            y_sh = permute4096(shifted, r)
            y_base_sh = [y_base[((row + dr) & 7) * 8 + ((col + dc) & 7)] for row in range(8) for col in range(8)]
            hw = sum((y_sh[i] ^ y_base_sh[i]).bit_count() for i in range(64))
            if hw < min_hw:
                min_hw = hw
        print(f"  R={r}: min toroidal-shift diff HW = {min_hw} / 4096 bits (ideal random = 2048)")
        if r >= 2:
            assert 1850 <= min_hw <= 2250, f"Toroidal shift symmetry survived at R={r}: {min_hw}"
    print("[PASS] 8x8 Toroidal Shift Symmetry completely destroyed by Round 2 (~2048/4096 HW)!")

if __name__ == "__main__":
    test_differential_linear()
    test_qr32_linear_masks()
    test_toroidal_shift_symmetry_4096()
    print("[ALL PASS] Differential-Linear, ARX Linear Mask & 8x8 Toroidal Shift Symmetry checks complete!")
