#!/usr/bin/env node
/**
 * gen_test_vectors.mjs — Regenerates test_vectors.json from the current
 * CAISSA-2048 JS reference and the freestanding CAISSA-4096 WASM build.
 *
 * Usage: node gen_test_vectors.mjs [path/to/caissa4096_siv.wasm]
 * Default wasm path: ../caissa-2048/caissa4096_siv.wasm
 */
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { caissaHash } from "./caissa2048.mjs";
import { loadCaissa4096Wasm } from "./caissa4096_wasm.mjs";

const wasmPath = resolve(process.argv[2] || "../caissa-2048/caissa4096_siv.wasm");
if (!wasmPath.endsWith(".wasm")) throw new Error("Expected a .wasm file path");
const wasm = await loadCaissa4096Wasm(readFileSync(wasmPath)); // NOSONAR - local CLI generator intentionally loads caller-supplied .wasm path

const hex = (u8) => Buffer.from(u8).toString("hex");
const seq = (n, seed = 0) => Uint8Array.from({ length: n }, (_, i) => (i * 7 + seed) & 0xff);
const fill = (n, v) => new Uint8Array(n).fill(v);
const enc = (s) => new TextEncoder().encode(s);

const vectors = {
  description: "CAISSA public known-answer test vectors (generated from current reference code).",
  generated_by: "gen_test_vectors.mjs",
  ciphers: {
    caissa2048: {
      hash_32: {},
    },
    caissa4096: {
      hash: [],
      siv: [],
      argon2id: [],
    },
  },
};

// --- CAISSA-2048 hash (32-byte digest) ---
for (const [label, input] of [
  ["empty", enc("")],
  ["abc", enc("abc")],
  ["hex_00_3f", seq(64)],
]) {
  vectors.ciphers.caissa2048.hash_32[label] = hex(caissaHash(input, 32));
}

// --- CAISSA-4096 hash ---
for (const [label, input, outLen] of [
  ["empty_32", enc(""), 32],
  ["abc_32", enc("abc"), 32],
  ["seq64_32", seq(64), 32],
  ["seq256_64", seq(256, 3), 64],
]) {
  vectors.ciphers.caissa4096.hash.push({
    name: label,
    input_hex: hex(input),
    out_len: outLen,
    digest_hex: hex(wasm.hash(input, outLen)),
  });
}

// --- CAISSA-4096 SIV ---
const sivCases = [
  {
    name: "empty_empty",
    key: seq(32),
    nonce: seq(16, 1),
    aad: enc(""),
    plaintext: enc(""),
  },
  {
    name: "abc_aad_hello",
    key: seq(32, 5),
    nonce: seq(16, 9),
    aad: enc("associated data"),
    plaintext: enc("hello caissa"),
  },
  {
    name: "all_ff_64B",
    key: fill(32, 0xff),
    nonce: fill(16, 0xff),
    aad: seq(16, 0xaa),
    plaintext: seq(64, 0xcc),
  },
];
for (const c of sivCases) {
  const { ciphertext, syntheticNonce, tag } = wasm.sivEncrypt(c.key, c.nonce, c.plaintext, c.aad);
  const dec = wasm.sivDecrypt(c.key, syntheticNonce, ciphertext, tag, c.aad);
  if (!dec || hex(dec) !== hex(c.plaintext)) throw new Error(`SIV self-check failed for ${c.name}`);
  vectors.ciphers.caissa4096.siv.push({
    name: c.name,
    key_hex: hex(c.key),
    nonce_hex: hex(c.nonce),
    aad_hex: hex(c.aad),
    plaintext_hex: hex(c.plaintext),
    synthetic_nonce_hex: hex(syntheticNonce),
    ciphertext_hex: hex(ciphertext),
    tag_hex: hex(tag),
  });
}

// --- Argon2id (RFC 9106, reduced memory for fast regression checks) ---
const argonCases = [
  {
    name: "basic_m1024_t1_p1",
    pass: "password",
    salt: "somesalt12345678",
    tCost: 1,
    mKib: 1024,
    lanes: 1,
    outLen: 32,
    secret: new Uint8Array(0),
    ad: new Uint8Array(0),
  },
  {
    name: "secret_ad_m1024_t2_p1",
    pass: "correct horse battery staple",
    salt: "saltsaltsaltsalt",
    tCost: 2,
    mKib: 1024,
    lanes: 1,
    outLen: 64,
    secret: enc("pepper"),
    ad: enc("context"),
  },
];
for (const c of argonCases) {
  const out = wasm.argon2id(c.pass, c.salt, {
    tCost: c.tCost,
    mKib: c.mKib,
    lanes: c.lanes,
    outLen: c.outLen,
    secret: c.secret,
    ad: c.ad,
  });
  vectors.ciphers.caissa4096.argon2id.push({
    name: c.name,
    pass: c.pass,
    salt: c.salt,
    t_cost: c.tCost,
    m_kib: c.mKib,
    lanes: c.lanes,
    out_len: c.outLen,
    secret_hex: hex(c.secret),
    ad_hex: hex(c.ad),
    out_hex: hex(out),
  });
}

writeFileSync(new URL("./test_vectors.json", import.meta.url), JSON.stringify(vectors, null, 2) + "\n");
console.log(`[OK] wrote test_vectors.json (${vectors.ciphers.caissa4096.siv.length} SIV, ${vectors.ciphers.caissa4096.hash.length} hash, ${vectors.ciphers.caissa4096.argon2id.length} Argon2id, 3 CAISSA-2048 hash vectors)`);
