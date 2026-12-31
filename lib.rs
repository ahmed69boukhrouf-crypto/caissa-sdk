//! CAISSA-2048 Pure v2.1 — Experimental 2048-bit Toroidal ARX-Chi Permutation & Sponge Hash
//! Copyright (c) 2026 Ahmed Boukhrouf. Dual-licensed: AGPL-3.0-only / Commercial
//!
//! **WARNING:** Experimental research cipher. Do **not** use to protect real production data
//! without an independent third-party cryptographic audit.
//!
//! Official Specification (Zenodo v2 DOI): <https://doi.org/10.5281/zenodo.25724626>

pub const ROYAL_CONSTANTS: [u32; 48] = [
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
];

#[inline(always)]
fn qr(s: &mut [u32; 64], ia: usize, ib: usize, ic: usize, id: usize) {
    let (mut a, mut b, mut c, mut d) = (s[ia], s[ib], s[ic], s[id]);
    a = a.wrapping_add(b); d = (d ^ a).rotate_left(17);
    c = c.wrapping_add(d); b = (b ^ c).rotate_left(13);
    a = a.wrapping_add(b); d = (d ^ a).rotate_left(9);
    c = c.wrapping_add(d); b = (b ^ c).rotate_left(5);
    s[ia] = a; s[ib] = b; s[ic] = c; s[id] = d;
}

/// Apply `rounds` rounds (default 12) of the 2048-bit CAISSA-P permutation in-place.
pub fn permute(s: &mut [u32; 64], rounds: usize) {
    for r in 0..rounds {
        for row in 0..8 {
            let b = row << 3;
            qr(s, b + 0, b + 2, b + 4, b + 6);
            qr(s, b + 1, b + 3, b + 5, b + 7);
        }
        for col in 0..8 {
            qr(s, col, 16 + col, 32 + col, 48 + col);
            qr(s, 8 + col, 24 + col, 40 + col, 56 + col);
        }
        for d in 0..8 {
            qr(s, d & 7, 8 + ((d + 1) & 7), 16 + ((d + 2) & 7), 24 + ((d + 3) & 7));
            qr(s, 32 + ((d + 4) & 7), 40 + ((d + 5) & 7), 48 + ((d + 6) & 7), 56 + ((d + 7) & 7));
        }
        for k in 0..8 {
            qr(s, k & 7, 16 + ((k + 1) & 7), 32 + ((k + 2) & 7), 48 + ((k + 3) & 7));
            qr(s, 8 + ((k + 4) & 7), 24 + ((k + 5) & 7), 40 + ((k + 6) & 7), 56 + ((k + 7) & 7));
        }
        for row in 0..8 {
            let rb = row << 3;
            let rot = (r + row) & 7;
            let i0 = rb + ((0 + rot) & 7); let i1 = rb + ((1 + rot) & 7);
            let i2 = rb + ((2 + rot) & 7); let i3 = rb + ((3 + rot) & 7);
            let i4 = rb + ((4 + rot) & 7); let i5 = rb + ((5 + rot) & 7);
            let i6 = rb + ((6 + rot) & 7); let i7 = rb + ((7 + rot) & 7);
            let (a0, a1, a2, a3, a4) = (s[i0], s[i1], s[i2], s[i3], s[i4]);
            s[i0] = a0 ^ (!a1 & a2); s[i1] = a1 ^ (!a2 & a3); s[i2] = a2 ^ (!a3 & a4);
            s[i3] = a3 ^ (!a4 & a0); s[i4] = a4 ^ (!a0 & a1);
            let (b0, b1, b2) = (s[i5], s[i6], s[i7]);
            s[i5] = b0 ^ (!b1 & b2); s[i6] = b1 ^ (!b2 & b0); s[i7] = b2 ^ (!b0 & b1);
        }
        let ci = (r * 4) % 48;
        s[27] ^= ROYAL_CONSTANTS[ci + 0];
        s[28] ^= ROYAL_CONSTANTS[ci + 1];
        s[35] ^= ROYAL_CONSTANTS[ci + 2];
        s[36] ^= ROYAL_CONSTANTS[ci + 3];
        s[(r * 7) & 63] ^= ROYAL_CONSTANTS[(r * 3 + 1) % 48];
    }
}

/// Variable-length CAISSA-2048 Sponge Hash (1024-bit rate, 1024-bit capacity).
pub fn caissa_hash(data: &[u8], out_len: usize) -> Vec<u8> {
    let mut state = [0u32; 64];
    state[32] = 0xCA155A01;
    state[33] = out_len as u32;
    state[63] = 0x48415348;

    let xor_rate = |st: &mut [u32; 64], blk: &[u8]| {
        for i in 0..32 {
            let w = u32::from_le_bytes([blk[i*4], blk[i*4+1], blk[i*4+2], blk[i*4+3]]);
            st[i] ^= w;
        }
    };

    let mut off = 0;
    while data.len() - off >= 128 {
        xor_rate(&mut state, &data[off..off + 128]);
        permute(&mut state, 12);
        off += 128;
    }

    let mut last = [0u8; 128];
    let rem = data.len() - off;
    if rem > 0 { last[..rem].copy_from_slice(&data[off..]); }
    last[rem] ^= 0x06;
    last[127] ^= 0x80;
    xor_rate(&mut state, &last);
    permute(&mut state, 12);

    let mut out = Vec::with_capacity(out_len);
    while out.len() < out_len {
        for i in 0..32 {
            for b in state[i].to_le_bytes() {
                if out.len() < out_len { out.push(b); }
            }
        }
        if out.len() < out_len { permute(&mut state, 12); }
    }
    for w in state.iter_mut() {
        unsafe { core::ptr::write_volatile(w, 0); }
    }
    for b in last.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0); }
    }
    out
}

/// Convenience 256-bit digest helper returning a fixed `[u8; 32]`.
pub fn caissa_hash256(data: &[u8]) -> [u8; 32] {
    let v = caissa_hash(data, 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02X}", x)).collect() }

    #[test]
    fn zenodo_kat_vectors() {
        assert_eq!(hex(&caissa_hash256(b"")), "BF7509BCBCE314691C6C896B7C32ABD68E39DEAA92CA93E341F44990D9ABF8A7");
        assert_eq!(hex(&caissa_hash256(b"abc")), "95648501157BDA4CBFD4AEB7781D59C3F353B484D3A971AABE9FE7C628C769AA");
        assert_eq!(hex(&caissa_hash256(b"CAISSA-2048 Pure v2.1")), "0498DF4B2701D276F3AA01450250A19691D537C1E553064FE8697F80E12A43A0");
    }
}
