// caissa2048.mjs — CAISSA-2048 Pure v2.1 Official JavaScript / Node.js ES Module
// Copyright (c) 2026 Ahmed Boukhrouf. Dual-licensed: AGPL-3.0-only / Commercial
// Official Specification (Zenodo v2 DOI): 10.5281/zenodo.25724626

export const ROYAL_CONSTANTS = new Uint32Array([
  0x0CC4A611,0x261DC1F2,0x5815A7BE,0x70B7ED67,0xA1513C69,0x44F93635,0x720DCDFD,0xB467369E,
  0xCA320B75,0x34E0D42E,0x49C7D9BD,0x87ABB9F2,0xC463A2FC,0xEC3FC3F3,0x27277F6D,0x610BEBF2,
  0x7420B49E,0xD1FD8A33,0xE4773594,0x092197F6,0x1B530C95,0x869D6342,0xEEE52E4F,0x11076689,
  0x21FBA37B,0x43AB9FB6,0x75A9F91D,0x86305019,0xD7CD8173,0x07FE00FF,0x379F513F,0x66B651A8,
  0x764AB842,0xA4B06BE1,0xC3578C15,0xD2962A53,0x1E039F40,0x857B7BEE,0xA29BF2DE,0xB11A32E8,
  0xCDF34E80,0x31830426,0x5B89092B,0xA0C06A13,0xAE79842F,0xC9CDA689,0xF281F239,0x28412592
]);

const rotl32 = (x, k) => ((x << k) | (x >>> (32 - k))) >>> 0;

function qr(s, ia, ib, ic, id) {
  let a = s[ia], b = s[ib], c = s[ic], d = s[id];
  a = (a + b) >>> 0; d = rotl32(d ^ a, 17);
  c = (c + d) >>> 0; b = rotl32(b ^ c, 13);
  a = (a + b) >>> 0; d = rotl32(d ^ a, 9);
  c = (c + d) >>> 0; b = rotl32(b ^ c, 5);
  s[ia] = a; s[ib] = b; s[ic] = c; s[id] = d;
}

export function permute(s, rounds = 12) {
  for (let r = 0; r < rounds; r++) {
    for (let row = 0; row < 8; row++) {
      const b = row << 3;
      qr(s, b+0, b+2, b+4, b+6); qr(s, b+1, b+3, b+5, b+7);
    }
    for (let col = 0; col < 8; col++) {
      qr(s, col, 16+col, 32+col, 48+col); qr(s, 8+col, 24+col, 40+col, 56+col);
    }
    for (let d = 0; d < 8; d++) {
      qr(s, (d)&7, 8+((d+1)&7), 16+((d+2)&7), 24+((d+3)&7));
      qr(s, 32+((d+4)&7), 40+((d+5)&7), 48+((d+6)&7), 56+((d+7)&7));
    }
    for (let k = 0; k < 8; k++) {
      qr(s, (k)&7, 16+((k+1)&7), 32+((k+2)&7), 48+((k+3)&7));
      qr(s, 8+((k+4)&7), 24+((k+5)&7), 40+((k+6)&7), 56+((k+7)&7));
    }
    for (let row = 0; row < 8; row++) {
      const rb = row << 3, rot = (r + row) & 7;
      const i0=rb+((0+rot)&7),i1=rb+((1+rot)&7),i2=rb+((2+rot)&7),i3=rb+((3+rot)&7),
            i4=rb+((4+rot)&7),i5=rb+((5+rot)&7),i6=rb+((6+rot)&7),i7=rb+((7+rot)&7);
      const a0=s[i0],a1=s[i1],a2=s[i2],a3=s[i3],a4=s[i4];
      s[i0]=(a0^(~a1&a2))>>>0; s[i1]=(a1^(~a2&a3))>>>0; s[i2]=(a2^(~a3&a4))>>>0;
      s[i3]=(a3^(~a4&a0))>>>0; s[i4]=(a4^(~a0&a1))>>>0;
      const b0=s[i5],b1=s[i6],b2=s[i7];
      s[i5]=(b0^(~b1&b2))>>>0; s[i6]=(b1^(~b2&b0))>>>0; s[i7]=(b2^(~b0&b1))>>>0;
    }
    const ci = (r * 4) % 48;
    s[27]=(s[27]^ROYAL_CONSTANTS[ci])>>>0; s[28]=(s[28]^ROYAL_CONSTANTS[ci+1])>>>0;
    s[35]=(s[35]^ROYAL_CONSTANTS[ci+2])>>>0; s[36]=(s[36]^ROYAL_CONSTANTS[ci+3])>>>0;
    const ki = (r * 7) & 63; s[ki]=(s[ki]^ROYAL_CONSTANTS[(r*3+1)%48])>>>0;
  }
}

function xorRateLE(state, src, offset) {
  for (let i = 0; i < 32; i++) {
    const p = offset + (i << 2);
    const w = (src[p] | (src[p + 1] << 8) | (src[p + 2] << 16) | (src[p + 3] << 24)) >>> 0;
    state[i] = (state[i] ^ w) >>> 0;
  }
}

export function caissaHash(data, outLen = 32) {
  if (!Number.isInteger(outLen) || outLen < 0) {
    throw new RangeError('outLen must be a non-negative integer');
  }
  let bytes;
  if (typeof data === 'string') {
    bytes = new TextEncoder().encode(data);
  } else if (data instanceof Uint8Array) {
    bytes = data;
  } else if (data instanceof ArrayBuffer) {
    bytes = new Uint8Array(data);
  } else {
    throw new TypeError('data must be a string, Uint8Array, or ArrayBuffer');
  }

  const state = new Uint32Array(64);
  state[32] = 0xCA155A01; state[33] = outLen >>> 0; state[63] = 0x48415348;
  let off = 0;
  while (bytes.length - off >= 128) {
    xorRateLE(state, bytes, off);
    permute(state, 12); off += 128;
  }
  const last = new Uint8Array(128);
  const rem = bytes.length - off;
  if (rem > 0) last.set(bytes.subarray(off), 0);
  last[rem] ^= 0x06; last[127] ^= 0x80;
  xorRateLE(state, last, 0);
  permute(state, 12);
  const out = new Uint8Array(outLen);
  let outOff = 0;
  while (outOff < outLen) {
    const take = Math.min(128, outLen - outOff);
    for (let i = 0; i < take; i++) {
      out[outOff + i] = (state[i >>> 2] >>> ((i & 3) << 3)) & 0xFF;
    }
    outOff += take;
    if (outOff < outLen) permute(state, 12);
  }
  state.fill(0);
  last.fill(0);
  return out;
}

if (typeof process !== 'undefined' && process.argv[1]?.endsWith('caissa2048.mjs')) {
  const toHex = u => Array.from(u, b => b.toString(16).toUpperCase().padStart(2, '0')).join('');
  const h1 = toHex(caissaHash('', 32));
  const h2 = toHex(caissaHash('abc', 32));
  const h3 = toHex(caissaHash('CAISSA-2048 Pure v2.1', 32));
  console.log('JS-KAT("")  =', h1);
  console.log('JS-KAT(abc) =', h2);
  console.log('JS-KAT(v21) =', h3);
  if (h1 !== 'BF7509BCBCE314691C6C896B7C32ABD68E39DEAA92CA93E341F44990D9ABF8A7' ||
      h2 !== '95648501157BDA4CBFD4AEB7781D59C3F353B484D3A971AABE9FE7C628C769AA' ||
      h3 !== '0498DF4B2701D276F3AA01450250A19691D537C1E553064FE8697F80E12A43A0') {
    throw new Error('JS KAT mismatch!');
  }
  console.log('[PASS] JavaScript/Node.js binding matches Zenodo DOI KAT vectors 100%!');
}
