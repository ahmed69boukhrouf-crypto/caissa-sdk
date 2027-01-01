#!/usr/bin/env node
/**
 * verify_test_vectors.mjs — Standalone verifier for test_vectors.json.
 * Does NOT generate vectors; checks every vector against the current reference code.
 *
 * Usage: node verify_test_vectors.mjs [path/to/caissa4096_siv.wasm]
 * Default wasm path: ../caissa-2048/caissa4096_siv.wasm
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { caissaHash } from "./caissa2048.mjs";
import { loadCaissa4096Wasm } from "./caissa4096_wasm.mjs";

const wasmPath = resolve(process.argv[2] || "../caissa-2048/caissa4096_siv.wasm");
if (!wasmPath.endsWith(".wasm")) throw new Error("Expected a .wasm file path");
const vectors = JSON.parse(readFileSync(new URL("./test_vectors.json", import.meta.url), "utf8"));
const wasm = await loadCaissa4096Wasm(readFileSync(wasmPath)); // NOSONAR - local CLI verifier intentionally loads caller-supplied .wasm path

const fromHex = (h) => Uint8Array.from(h ? h.match(/../g).map((b) => Number.parseInt(b, 16)) : []);
const hex = (u8) => Buffer.from(u8).toString("hex");
let pass = 0, fail = 0;
const check = (name, ok, detail = "") => {
  if (ok) { pass++; console.log(`[PASS] ${name}`); }
  else { fail++; console.error(`[FAIL] ${name}${detail ? " — " + detail : ""}`); }
};

// CAISSA-2048 hash vectors
const inputs2048 = { empty: new TextEncoder().encode(""), abc: new TextEncoder().encode("abc"), hex_00_3f: Uint8Array.from({ length: 64 }, (_, i) => (i * 7) & 0xff) };
for (const [k, expected] of Object.entries(vectors.ciphers.caissa2048.hash_32)) {
  check(`caissa2048.hash_32.${k}`, hex(caissaHash(inputs2048[k], 32)) === expected);
}

// CAISSA-4096 hash vectors
for (const v of vectors.ciphers.caissa4096.hash) {
  check(`caissa4096.hash.${v.name}`, hex(wasm.hash(fromHex(v.input_hex), v.out_len)) === v.digest_hex);
}

// CAISSA-4096 SIV vectors (round-trip + exact output + tamper rejection)
for (const v of vectors.ciphers.caissa4096.siv) {
  const key = fromHex(v.key_hex), nonce = fromHex(v.nonce_hex), aad = fromHex(v.aad_hex), pt = fromHex(v.plaintext_hex);
  const out = wasm.sivEncrypt(key, nonce, pt, aad);
  check(`caissa4096.siv.${v.name}.encrypt`,
    hex(out.syntheticNonce) === v.synthetic_nonce_hex && hex(out.ciphertext) === v.ciphertext_hex && hex(out.tag) === v.tag_hex);
  const dec = wasm.sivDecrypt(key, fromHex(v.synthetic_nonce_hex), fromHex(v.ciphertext_hex), fromHex(v.tag_hex), aad);
  check(`caissa4096.siv.${v.name}.decrypt`, dec !== null && hex(dec) === v.plaintext_hex);
  const badTag = fromHex(v.tag_hex); badTag[0] ^= 1;
  check(`caissa4096.siv.${v.name}.tamper_reject`, wasm.sivDecrypt(key, fromHex(v.synthetic_nonce_hex), fromHex(v.ciphertext_hex), badTag, aad) === null);
}

// Argon2id vectors
for (const v of vectors.ciphers.caissa4096.argon2id) {
  const out = wasm.argon2id(v.pass, v.salt, {
    tCost: v.t_cost, mKib: v.m_kib, lanes: v.lanes, outLen: v.out_len,
    secret: fromHex(v.secret_hex), ad: fromHex(v.ad_hex),
  });
  check(`caissa4096.argon2id.${v.name}`, hex(out) === v.out_hex);
}

console.log(`\n${fail === 0 ? "[OK]" : "[ERROR]"} ${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
