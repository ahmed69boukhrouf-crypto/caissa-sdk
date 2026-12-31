# Artifact Manifest — CAISSA SDK v4.0.0

**Core freeze baseline (`caissa-sdk`):** `743ac764acfd838783f31f20e9e264ffb3a2c98a`  
**Current `caissa-sdk` `main`:** `fbe4888` (0 diff vs `743ac76` across all 7 core files below)  
**Site repo (`caissa-2048`):** baseline `29c4ae8` → current `main` `ab0c89b` (WASM/ML-KEM artifacts byte-identical; docs/metrics updated only)  
**Generated:** 2026-12-31 *(no independent third-party audit has occurred yet)*

## Core source (SHA-256)

```
0a5674b9470ee776b96bdcde8fe6359c5f3fcb97117ed528747890b918efe1f7  caissa2048.h
9bbfd65ea236aeae697a75acc14bdb85ac2d486cfbb79ed9d51273f73620a33f  caissa4096.h
919151d63047f4d8203393a6ee324c5ab6e2d39fc1b0561d9e39f06bf22c2366  caissa4096_aead.h
fa84925dba884be6afa887d9da4d8839ddf98b7b76394e07a4e3b8ba026acf0a  caissa512.h
75d70ab561ede1107c86b16ed760eebdad01f84eb31156c3a24d0c58e13d7e0f  caissa_argon2id.h
136a7b972052238dd4dc3ddfc8d2348e146a4c7d94441787d2c2897db34e1924  caissa4096_wasm.c
e267572a54a08ad528d7bbb717cb558ef92121c451dab170d7b6045c9f9d3f04  test_vectors.json
```

## Built & bundled artifacts

```
37c293d3650305e24962ac0a551a5fa32c34a38662feef124258b97b740623cc  caissa4096_siv.wasm (36,860 B, 0 imports)
8f9a505acf2154f4ef6438828e6d601c5d5831c8205d870fbc325b75a87e53d9  ml_kem768.mjs (bundled @noble/post-quantum, MIT)
71d7b0318d61e58c74bc4effe3fe0b48f26c00620a41b3f69474c55a0958e126  audit/spec/CAISSA_ePrint_v2.2.pdf (468,248 B)
```

**WASM pin:** `EXPECTED_WASM_SHA256` in both `caissa-2048/index.html` and `caissa-2048/vault.html`
must equal `37c293d3650305e24962ac0a551a5fa32c34a38662feef124258b97b740623cc`.

## How to reproduce

```bash
git checkout fbe4888
git diff 743ac764acfd838783f31f20e9e264ffb3a2c98a..fbe4888 -- \
  caissa2048.h caissa4096.h caissa4096_aead.h caissa512.h caissa_argon2id.h caissa4096_wasm.c test_vectors.json
python3 scripts/check_docs.py
node verify_test_vectors.mjs <path/to/caissa4096_siv.wasm>
# CI runs the full KAT / ASan+UBSan / Valgrind CT / fuzzing / comparison suite:
# https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/actions
```

Note: `743ac764acfd838783f31f20e9e264ffb3a2c98a` is the core freeze baseline when this pack was
added; all 7 core source/vector files listed above are byte-identical at `fbe4888` (0 diff).
