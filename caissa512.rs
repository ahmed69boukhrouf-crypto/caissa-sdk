// ============================================================================
// caissa512.rs — Memory-Safe Pure Rust CAISSA-512 (no_std-compatible core)
// Matches caissa512.h bit-for-bit (Permutation, 8-Lane Tree-Hash, 1-Pass Duplex)
// ============================================================================

const CAISSA512_RC: [u32; 32] = [
    0x0CC4A611, 0x261DC1F2, 0x5815A7BE, 0x70B7ED67,
    0xA1513C69, 0x44F93635, 0x720DCDFD, 0xB467369E,
    0xCA320B75, 0x34E0D42E, 0x49C7D9BD, 0x87ABB9F2,
    0xC463A2FC, 0xEC3FC3F3, 0x27277F6D, 0x610BEBF2,
    0x7420B49E, 0xD1FD8A33, 0xE4773594, 0x092197F6,
    0x1B530C95, 0x869D6342, 0xEEE52E4F, 0x11076689,
    0x21FBA37B, 0x43AB9FB6, 0x75A9F91D, 0x86305019,
    0xD7CD8173, 0x07FE00FF, 0x379F513F, 0x66B651A8,
];

#[inline(always)]
fn qr(s: &mut [u32; 16], ia: usize, ib: usize, ic: usize, id: usize) {
    let (mut a, mut b, mut c, mut d) = (s[ia], s[ib], s[ic], s[id]);
    a = a.wrapping_add(b); d = (d ^ a).rotate_left(17);
    c = c.wrapping_add(d); b = (b ^ c).rotate_left(13);
    a = a.wrapping_add(b); d = (d ^ a).rotate_left(9);
    c = c.wrapping_add(d); b = (b ^ c).rotate_left(5);
    s[ia] = a; s[ib] = b; s[ic] = c; s[id] = d;
}

#[inline(always)]
fn chi5(s: &mut [u32; 16], i0: usize, i1: usize, i2: usize, i3: usize, i4: usize) {
    let (a0, a1, a2, a3, a4) = (s[i0], s[i1], s[i2], s[i3], s[i4]);
    s[i0] = a0 ^ (!a1 & a2);
    s[i1] = a1 ^ (!a2 & a3);
    s[i2] = a2 ^ (!a3 & a4);
    s[i3] = a3 ^ (!a4 & a0);
    s[i4] = a4 ^ (!a0 & a1);
}

pub fn permute(s: &mut [u32; 16], rounds: usize) {
    for r in 0..rounds {
        qr(s, 0, 4,  8, 12); qr(s, 1, 5,  9, 13);
        qr(s, 2, 6, 10, 14); qr(s, 3, 7, 11, 15);
        qr(s, 0, 5, 10, 15); qr(s, 1, 6, 11, 12);
        qr(s, 2, 7,  8, 13); qr(s, 3, 4,  9, 14);
        let sh = (r * 5) & 15;
        chi5(s, (sh+0)&15,  (sh+1)&15,  (sh+2)&15,  (sh+3)&15,  (sh+4)&15);
        chi5(s, (sh+5)&15,  (sh+6)&15,  (sh+7)&15,  (sh+8)&15,  (sh+9)&15);
        chi5(s, (sh+10)&15, (sh+11)&15, (sh+12)&15, (sh+13)&15, (sh+14)&15);
        s[(r * 3) & 15]     ^= CAISSA512_RC[(r * 2) & 31];
        s[(r * 3 + 7) & 15] ^= CAISSA512_RC[(r * 2 + 1) & 31];
    }
}

#[inline(never)]
fn zeroize_u32(buf: &mut [u32]) {
    for x in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(x, 0); }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[inline(never)]
fn ct_equal32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    for i in 0..32 {
        let d = a[i] ^ b[i];
        unsafe {
            let cur = core::ptr::read_volatile(&diff);
            core::ptr::write_volatile(&mut diff, cur | d);
        }
    }
    diff == 0
}

fn xor_rate(st: &mut [u32; 16], blk: &[u8]) {
    for (i, ch) in blk.chunks(4).enumerate() {
        let mut t = [0u8; 4];
        t[..ch.len()].copy_from_slice(ch);
        st[i] ^= u32::from_le_bytes(t);
    }
}

pub fn duplex8x_core(
    key: &[u8; 32], nonce: &[u8; 16], aad: &[u8],
    buf: &mut [u8], rounds: usize, is_decrypt: bool
) -> [u8; 32] {
    let mut k = [0u32; 8];
    let mut n = [0u32; 4];
    for i in 0..8 { k[i] = u32::from_le_bytes([key[4*i], key[4*i+1], key[4*i+2], key[4*i+3]]); }
    for i in 0..4 { n[i] = u32::from_le_bytes([nonce[4*i], nonce[4*i+1], nonce[4*i+2], nonce[4*i+3]]); }

    let mut lane = [[0u32; 16]; 8];
    for l in 0..8 {
        for i in 0..8 { lane[l][i] = k[i] ^ CAISSA512_RC[i]; }
        for i in 0..4 { lane[l][8 + i] = n[i] ^ CAISSA512_RC[8 + i]; }
        lane[l][12] = 0xCA155A54;
        lane[l][13] = l as u32;
        lane[l][14] = (buf.len() as u64 & 0xFFFF_FFFF) as u32;
        lane[l][15] = (((buf.len() as u64) >> 32) ^ (aad.len() as u64)) as u32;
        permute(&mut lane[l], rounds);
    }

    let mut off = 0usize;
    while aad.len() - off >= 32 {
        xor_rate(&mut lane[0], &aad[off..off+32]);
        permute(&mut lane[0], rounds);
        off += 32;
    }
    if !aad.is_empty() {
        let mut pad = [0u8; 32];
        let rem = aad.len() - off;
        pad[..rem].copy_from_slice(&aad[off..]);
        pad[rem] ^= 0x80;
        xor_rate(&mut lane[0], &pad);
        permute(&mut lane[0], rounds);
    }
    lane[0][15] ^= 1;

    off = 0;
    let mut lidx = 0usize;
    while buf.len() - off >= 32 {
        for i in 0..8 {
            let bo = off + i * 4;
            let d = u32::from_le_bytes([buf[bo], buf[bo+1], buf[bo+2], buf[bo+3]]);
            let out = lane[lidx][i] ^ d;
            lane[lidx][i] = if is_decrypt { d } else { out };
            buf[bo..bo+4].copy_from_slice(&out.to_le_bytes());
        }
        permute(&mut lane[lidx], rounds);
        off += 32;
        lidx = (lidx + 1) & 7;
    }
    let mut rate_bytes = [0u8; 32];
    for i in 0..8 { rate_bytes[4*i..4*i+4].copy_from_slice(&lane[lidx][i].to_le_bytes()); }
    let rem = buf.len() - off;
    for i in 0..rem {
        let d = buf[off + i];
        let out = rate_bytes[i] ^ d;
        rate_bytes[i] = if is_decrypt { d } else { out };
        buf[off + i] = out;
    }
    rate_bytes[rem] ^= 0x80;
    for i in 0..8 { lane[lidx][i] = u32::from_le_bytes([rate_bytes[4*i], rate_bytes[4*i+1], rate_bytes[4*i+2], rate_bytes[4*i+3]]); }

    for l in 1..8 {
        permute(&mut lane[0], rounds);
        for i in 0..8 { lane[0][i] ^= lane[l][i]; }
    }
    for i in 0..8 { lane[0][8 + i] ^= k[i]; }
    permute(&mut lane[0], rounds);

    let mut tag = [0u8; 32];
    for i in 0..8 { tag[4*i..4*i+4].copy_from_slice(&lane[0][i].to_le_bytes()); }
    for l in 0..8 { zeroize_u32(&mut lane[l]); }
    zeroize_u32(&mut k);
    zeroize_u32(&mut n);
    tag
}

fn main() {
    // Verify R1 16/16 diffusion + 1-Pass Duplex AEAD round-trip + tamper rejection
    for w in 0..16 {
        let mut s0 = [0u32; 16];
        let mut s1 = [0u32; 16];
        s1[w] = 1;
        permute(&mut s0, 1);
        permute(&mut s1, 1);
        let active = (0..16).filter(|&i| (s0[i] ^ s1[i]) != 0).count();
        assert_eq!(active, 16, "Rust CAISSA-512 R1 diffusion failed");
    }
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 16];
    for i in 0..32 { key[i] = (i + 1) as u8; }
    for i in 0..16 { nonce[i] = (0xB0 + i) as u8; }
    let orig: Vec<u8> = (0..1029).map(|i| (((i * 43) ^ 0x3C) & 0xFF) as u8).collect();
    let mut buf = orig.clone();
    let tag = duplex8x_core(&key, &nonce, b"DUP-AAD", &mut buf, 12, false);
    let mut bad = buf.clone();
    bad[500] ^= 1;
    let bad_tag = duplex8x_core(&key, &nonce, b"DUP-AAD", &mut bad, 12, true);
    assert!(!ct_equal32(&tag, &bad_tag), "Tampered ciphertext accepted!");
    let ok_tag = duplex8x_core(&key, &nonce, b"DUP-AAD", &mut buf, 12, true);
    assert!(ct_equal32(&tag, &ok_tag) && buf == orig, "Rust CAISSA-512 Duplex AEAD round-trip failed!");
    print!("CAISSA512_DUPLEX_TAG=");
    for b in &tag { print!("{:02x}", b); }
    println!();
    println!("[PASS] Pure Rust CAISSA-512 (R1 16/16 diffusion + 1-Pass Duplex AEAD + CT verify + zeroize)!");
}
