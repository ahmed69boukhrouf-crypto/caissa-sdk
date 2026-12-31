"""
caissa2048.py — CAISSA-2048 Pure v2.1 Official Python 3 Binding
Copyright (c) 2026 Ahmed Boukhrouf. Dual-licensed: AGPL-3.0-only / Commercial
Official Specification (Zenodo v2 DOI): 10.5281/zenodo.25724626
Zero external dependencies (pure Python 3 reference implementation).
"""
import struct

MASK32 = 0xFFFFFFFF
ROYAL_CONSTANTS = (
    0x0CC4A611, 0x261DC1F2, 0x5815A7BE, 0x70B7ED67,
    0xA1513C69, 0x44F93635, 0x720DCDFD, 0xB467369E,
    0xCA320B75, 0x34E0D42E, 0x49C7D9BD, 0x87ABB9F2,
    0xC463A2FC, 0xEC3FC3F3, 0x27277F6D, 0x610BEBF2,
    0x7420B49E, 0xD1FD8A33, 0xE4773594, 0x092197F6,
    0x1B530C95, 0x869D6342, 0xEEE52E4F, 0x11076689,
    0x21FBA37B, 0x43AB9FB6, 0x75A9F91D, 0x86305019,
    0xD7CD8173, 0x07FE00FF, 0x379F513F, 0x66B651A8,
    0x764AB842, 0xA4B06BE1, 0xC3578C15, 0xD2962A53,
    0x1E039F40, 0x857B7BEE, 0xA29BF2DE, 0xB11A32E8,
    0xCDF34E80, 0x31830426, 0x5B89092B, 0xA0C06A13,
    0xAE79842F, 0xC9CDA689, 0xF281F239, 0x28412592,
)

def _rotl32(x: int, k: int) -> int:
    return ((x << k) | (x >> (32 - k))) & MASK32

def _qr(s: list[int], ia: int, ib: int, ic: int, id_: int) -> None:
    a, b, c, d = s[ia], s[ib], s[ic], s[id_]
    a = (a + b) & MASK32; d = _rotl32(d ^ a, 17)
    c = (c + d) & MASK32; b = _rotl32(b ^ c, 13)
    a = (a + b) & MASK32; d = _rotl32(d ^ a, 9)
    c = (c + d) & MASK32; b = _rotl32(b ^ c, 5)
    s[ia], s[ib], s[ic], s[id_] = a, b, c, d

def permute(s: list[int], rounds: int = 12) -> None:
    for r in range(rounds):
        for row in range(8):
            b = row << 3
            _qr(s, b+0, b+2, b+4, b+6)
            _qr(s, b+1, b+3, b+5, b+7)
        for col in range(8):
            _qr(s, col, 16+col, 32+col, 48+col)
            _qr(s, 8+col, 24+col, 40+col, 56+col)
        for d in range(8):
            _qr(s, d & 7, 8 + ((d+1) & 7), 16 + ((d+2) & 7), 24 + ((d+3) & 7))
            _qr(s, 32 + ((d+4) & 7), 40 + ((d+5) & 7), 48 + ((d+6) & 7), 56 + ((d+7) & 7))
        for k in range(8):
            _qr(s, k & 7, 16 + ((k+1) & 7), 32 + ((k+2) & 7), 48 + ((k+3) & 7))
            _qr(s, 8 + ((k+4) & 7), 24 + ((k+5) & 7), 40 + ((k+6) & 7), 56 + ((k+7) & 7))
        for row in range(8):
            rb = row << 3
            rot = (r + row) & 7
            i0, i1, i2, i3, i4, i5, i6, i7 = (rb + ((i + rot) & 7) for i in range(8))
            a0, a1, a2, a3, a4 = s[i0], s[i1], s[i2], s[i3], s[i4]
            s[i0] = (a0 ^ ((~a1 & MASK32) & a2)) & MASK32
            s[i1] = (a1 ^ ((~a2 & MASK32) & a3)) & MASK32
            s[i2] = (a2 ^ ((~a3 & MASK32) & a4)) & MASK32
            s[i3] = (a3 ^ ((~a4 & MASK32) & a0)) & MASK32
            s[i4] = (a4 ^ ((~a0 & MASK32) & a1)) & MASK32
            b0, b1, b2 = s[i5], s[i6], s[i7]
            s[i5] = (b0 ^ ((~b1 & MASK32) & b2)) & MASK32
            s[i6] = (b1 ^ ((~b2 & MASK32) & b0)) & MASK32
            s[i7] = (b2 ^ ((~b0 & MASK32) & b1)) & MASK32
        ci = (r * 4) % 48
        s[27] ^= ROYAL_CONSTANTS[ci + 0]
        s[28] ^= ROYAL_CONSTANTS[ci + 1]
        s[35] ^= ROYAL_CONSTANTS[ci + 2]
        s[36] ^= ROYAL_CONSTANTS[ci + 3]
        s[(r * 7) & 63] ^= ROYAL_CONSTANTS[(r * 3 + 1) % 48]

def caissa_hash(data: bytes, out_len: int = 32) -> bytes:
    if out_len < 0:
        raise ValueError("out_len must be >= 0")
    state = [0] * 64
    state[32] = 0xCA155A01
    state[33] = out_len & MASK32
    state[63] = 0x48415348

    def xor_rate(block128: bytes) -> None:
        words = struct.unpack("<32I", block128)
        for i in range(32):
            state[i] ^= words[i]

    off = 0
    while len(data) - off >= 128:
        xor_rate(data[off:off + 128])
        permute(state, 12)
        off += 128

    last = bytearray(128)
    rem = len(data) - off
    if rem:
        last[:rem] = data[off:]
    last[rem] ^= 0x06
    last[127] ^= 0x80
    xor_rate(bytes(last))
    permute(state, 12)

    out = bytearray()
    while len(out) < out_len:
        raw = struct.pack("<32I", *state[:32])
        take = min(128, out_len - len(out))
        out.extend(raw[:take])
        if len(out) < out_len:
            permute(state, 12)
    return bytes(out)

if __name__ == "__main__":
    h1 = caissa_hash(b"", 32).hex().upper()
    h2 = caissa_hash(b"abc", 32).hex().upper()
    h3 = caissa_hash(b"CAISSA-2048 Pure v2.1", 32).hex().upper()
    print("PY-KAT('')  =", h1)
    print("PY-KAT(abc) =", h2)
    print("PY-KAT(v21) =", h3)
    assert h1 == "BF7509BCBCE314691C6C896B7C32ABD68E39DEAA92CA93E341F44990D9ABF8A7"
    assert h2 == "95648501157BDA4CBFD4AEB7781D59C3F353B484D3A971AABE9FE7C628C769AA"
    assert h3 == "0498DF4B2701D276F3AA01450250A19691D537C1E553064FE8697F80E12A43A0"
    print("[PASS] Python 3 binding matches Zenodo DOI KAT vectors 100%!")
