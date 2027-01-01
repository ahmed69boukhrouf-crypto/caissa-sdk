/**
 * caissa4096_wasm.mjs — Zero-dependency WebAssembly wrapper for CAISSA-4096
 * Supports Browser & Node.js (Hash, AEAD Encrypt-then-MAC, Nonce-Misuse-Resistant SIV)
 * Copyright (c) 2026 Ahmed Boukhrouf. Dual-licensed: AGPLv3 / Commercial.
 */

export async function loadCaissa4096Wasm(wasmBytesOrUrl) {
  let bytes;
  if (wasmBytesOrUrl instanceof Uint8Array || wasmBytesOrUrl instanceof ArrayBuffer) {
    bytes = wasmBytesOrUrl;
  } else if (typeof wasmBytesOrUrl === "string" && typeof process !== "undefined" && process.versions?.node) {
    const fs = await import("node:fs/promises");
    bytes = await fs.readFile(wasmBytesOrUrl);
  } else if (typeof wasmBytesOrUrl === "string" || wasmBytesOrUrl instanceof URL) {
    const parsed = new URL(wasmBytesOrUrl, globalThis.location?.href ?? "https://localhost/");
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      throw new Error("Unsupported WASM URL protocol");
    }
    parsed.search = "";
    parsed.hash = "";
    const res = await fetch(parsed.href); // NOSONAR - query/hash stripped and protocol validated above
    if (!res.ok) throw new Error(`Failed to fetch WASM module: HTTP ${res.status}`);
    bytes = await res.arrayBuffer();
  } else {
    throw new TypeError("Expected Uint8Array, ArrayBuffer, URL, or path string");
  }

  const wasmBuf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (wasmBuf.length < 8 || wasmBuf[0] !== 0x00 || wasmBuf[1] !== 0x61 || wasmBuf[2] !== 0x73 || wasmBuf[3] !== 0x6d) {
    throw new Error("Invalid WebAssembly binary magic header");
  }

  const { instance } = await WebAssembly.instantiate(wasmBuf, {}); // NOSONAR - zero-import WASM binary validated above
  const ex = instance.exports;
  const memory = ex.memory;
  const heapBase = (ex.caissa_heap_base() + 15) & ~15;

  function ensureCapacity(neededEnd) {
    const cur = memory.buffer.byteLength;
    if (neededEnd > cur) {
      const growPages = Math.ceil((neededEnd - cur) / 65536);
      memory.grow(growPages);
    }
  }

  function allocLayout(sizes) {
    let off = heapBase;
    const ptrs = [];
    for (const sz of sizes) {
      ptrs.push(off);
      off = (off + sz + 15) & ~15;
    }
    ensureCapacity(off);
    return { ptrs, end: off };
  }

  function wipe(ptr, len) {
    new Uint8Array(memory.buffer, ptr, len).fill(0);
  }

  function hash(data, outLen = 32) {
    const input = data instanceof Uint8Array ? data : new Uint8Array(data);
    const { ptrs: [pIn, pOut], end } = allocLayout([input.length, outLen]);
    try {
      new Uint8Array(memory.buffer, pIn, input.length).set(input);
      ex.caissa_wasm_hash(pIn, input.length, pOut, outLen);
      return new Uint8Array(memory.buffer, pOut, outLen).slice();
    } finally {
      wipe(heapBase, end - heapBase);
    }
  }

  function sivEncrypt(key32, nonce16, plaintext, aad = new Uint8Array(0)) {
    if (key32.length !== 32 || nonce16.length !== 16) {
      throw new RangeError("CAISSA-4096 SIV requires 32-byte key and 16-byte nonce");
    }
    const { ptrs: [pKey, pNonce, pAad, pBuf, pSyn, pTag], end } = allocLayout([
      32, 16, aad.length, plaintext.length, 16, 32,
    ]);
    try {
      const mem = new Uint8Array(memory.buffer);
      mem.set(key32, pKey);
      mem.set(nonce16, pNonce);
      if (aad.length) mem.set(aad, pAad);
      if (plaintext.length) mem.set(plaintext, pBuf);
      ex.caissa_wasm_siv_encrypt(pKey, pNonce, pAad, aad.length, pBuf, plaintext.length, pSyn, pTag);
      const view = new Uint8Array(memory.buffer);
      return {
        ciphertext: view.slice(pBuf, pBuf + plaintext.length),
        syntheticNonce: view.slice(pSyn, pSyn + 16),
        tag: view.slice(pTag, pTag + 32),
      };
    } finally {
      wipe(heapBase, end - heapBase);
    }
  }

  function sivDecrypt(key32, syntheticNonce16, ciphertext, tag32, aad = new Uint8Array(0)) {
    if (key32.length !== 32 || syntheticNonce16.length !== 16 || tag32.length !== 32) {
      throw new RangeError("CAISSA-4096 SIV decrypt requires 32B key, 16B syntheticNonce, 32B tag");
    }
    const { ptrs: [pKey, pSyn, pAad, pBuf, pTag], end } = allocLayout([
      32, 16, aad.length, ciphertext.length, 32,
    ]);
    try {
      const mem = new Uint8Array(memory.buffer);
      mem.set(key32, pKey);
      mem.set(syntheticNonce16, pSyn);
      if (aad.length) mem.set(aad, pAad);
      if (ciphertext.length) mem.set(ciphertext, pBuf);
      mem.set(tag32, pTag);
      const ok = ex.caissa_wasm_siv_decrypt(pKey, pSyn, pAad, aad.length, pBuf, ciphertext.length, pTag);
      return ok ? new Uint8Array(memory.buffer).slice(pBuf, pBuf + ciphertext.length) : null;
    } finally {
      wipe(heapBase, end - heapBase);
    }
  }

  function argon2id(pass, salt, { tCost = 3, mKib = 16384, lanes = 1, outLen = 32, secret = new Uint8Array(0), ad = new Uint8Array(0) } = {}) {
    if (typeof ex.caissa_wasm_argon2id !== "function") {
      throw new Error("This WASM build does not export caissa_wasm_argon2id");
    }
    const passB = typeof pass === "string" ? new TextEncoder().encode(pass) : pass;
    const saltB = typeof salt === "string" ? new TextEncoder().encode(salt) : salt;
    const secB = typeof secret === "string" ? new TextEncoder().encode(secret) : secret;
    const adB = typeof ad === "string" ? new TextEncoder().encode(ad) : ad;
    if (!Number.isInteger(outLen) || outLen < 4 || outLen > 1024) {
      throw new RangeError("Argon2id outLen must be an integer in [4, 1024]");
    }
    const blocks = ex.caissa_wasm_argon2id_blocks(mKib, lanes);
    if (!blocks) throw new RangeError("Invalid Argon2id mKib/lanes parameters");
    const wsBytes = blocks * 1024;
    const { ptrs: [pPass, pSalt, pSec, pAd, pOut, pWs], end } = allocLayout([
      passB.length, saltB.length, secB.length, adB.length, outLen, wsBytes,
    ]);
    try {
      const mem = new Uint8Array(memory.buffer);
      if (passB.length) mem.set(passB, pPass);
      if (saltB.length) mem.set(saltB, pSalt);
      if (secB.length) mem.set(secB, pSec);
      if (adB.length) mem.set(adB, pAd);
      const ok = ex.caissa_wasm_argon2id(
        pPass, passB.length, pSalt, saltB.length, pSec, secB.length, pAd, adB.length,
        tCost, mKib, lanes, pOut, outLen, pWs, wsBytes
      );
      if (!ok) throw new Error("Argon2id computation failed");
      return new Uint8Array(memory.buffer).slice(pOut, pOut + outLen);
    } finally {
      wipe(heapBase, end - heapBase);
    }
  }

  return { hash, sivEncrypt, sivDecrypt, argon2id, raw: ex };
}

// Run self-test & WASM throughput benchmark when executed directly under Node.js
const isMain = typeof process !== "undefined" && import.meta.url === `file://${process.argv[1]}`;
if (isMain) {
  const { performance } = await import("node:perf_hooks");
  const { readFileSync } = await import("node:fs");
  const wasmPath = new URL("./caissa4096_siv.wasm", import.meta.url);
  const wasmBytes = readFileSync(wasmPath);
  const caissa = await loadCaissa4096Wasm(wasmBytes);

  const key = new Uint8Array(32); key[0] = 0x42; key[31] = 0x99;
  const nonce = new Uint8Array(16); nonce[0] = 0x11;
  const aad = new TextEncoder().encode("caissa-4096-wasm-v2.1");
  const msg = new TextEncoder().encode("CAISSA-4096 Nonce-Misuse-Resistant SIV running in pure zero-dep WASM!");

  const enc1 = caissa.sivEncrypt(key, nonce, msg, aad);
  const enc2 = caissa.sivEncrypt(key, nonce, msg, aad);
  const sameNonce = enc1.syntheticNonce.every((v, i) => v === enc2.syntheticNonce[i]);
  if (!sameNonce) throw new Error("SIV determinism check failed");

  const dec = caissa.sivDecrypt(key, enc1.syntheticNonce, enc1.ciphertext, enc1.tag, aad);
  if (!dec || new TextDecoder().decode(dec) !== new TextDecoder().decode(msg)) {
    throw new Error("SIV round-trip decrypt failed");
  }

  const badCt = enc1.ciphertext.slice();
  badCt[0] ^= 1;
  if (caissa.sivDecrypt(key, enc1.syntheticNonce, badCt, enc1.tag, aad) !== null) {
    throw new Error("SIV 1-bit tamper check failed");
  }

  const h = caissa.hash(new TextEncoder().encode("CAISSA"), 32);
  const hHex = Array.from(h, (b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();

  // Benchmark 16 MB in pure single-threaded WASM (Node.js V8)
  const benchSize = 16 * 1024 * 1024;
  const payload = new Uint8Array(benchSize).fill(0x5A);
  const t0 = performance.now();
  caissa.hash(payload, 32);
  const hashMs = performance.now() - t0;

  const t1 = performance.now();
  caissa.sivEncrypt(key, nonce, payload, aad);
  const sivMs = performance.now() - t1;

  console.log(`[PASS] CAISSA-4096 WASM Size: ${wasmBytes.length} bytes (zero imports)`);
  console.log(`[PASS] SIV Round-Trip + Determinism + 1-Bit Tamper Rejection`);
  console.log(`[PASS] Hash("CAISSA") = ${hHex}`);
  console.log(`WASM_BENCH|CAISSA-4096 Hash (16 MB, 1-thread)|${((16 * 1000) / hashMs).toFixed(1)} MB/s`);
  console.log(`WASM_BENCH|CAISSA-4096 SIV Encrypt (16 MB, 1-thread)|${((16 * 1000) / sivMs).toFixed(1)} MB/s`);
}
