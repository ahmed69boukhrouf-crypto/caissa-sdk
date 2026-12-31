# AGENTS.md — caissa-sdk

Guide for coding agents (OpenCode, Claude Code, Codex, Gemini CLI, etc.) working in this repository.

## Project summary

CAISSA-2048, CAISSA-4096 and CAISSA-512: original toroidal ARX–chi permutations with
freestanding C99/SIMD, Rust (`no_std`), Python, JavaScript/WebAssembly bindings, a signed
`caissa-cli`, test/benchmark harnesses, cryptanalysis scripts, and public documentation.
**Experimental research cipher** — never remove the "not independently audited / do not use
for production" warnings.

## Key files

- `caissa2048.h`, `caissa4096.h`, `caissa512.h` — reference scalar C99 + SIMD cores.
- `caissa4096_aead.h` — AEAD, SIV (SIV-then-EtM), strict SIV, sponge hash.
- `caissa_argon2id.h` — original freestanding RFC 9106 Argon2id (KAT: `test_argon2id_rfc9106.c`).
- `caissa4096_wasm.c` — freestanding `wasm32` build (zero imports; hash + AEAD + SIV + Argon2id).
- `caissa2048.py`, `caissa2048.mjs`, `caissa2048.rs`, `lib.rs` — language bindings (must match C KATs bit-for-bit).
- `test_caissa.c`, `test_caissa512.c`, `test_aead_ct.c`, `test_argon2id_rfc9106.c`, `test_simd_equiv.c`,
  `fuzz_aead.c` — regression, KAT, constant-time, SIMD-equivalence and fuzz tests.
- `challenge_reduced_rounds.c` — public 2–6 round cryptanalysis challenge harness.
- `phase2_*.py`, `sat_active_bounds.py`, `z3_*.py`, `multiround_diff_check.py` — cryptanalysis/proof scripts.
- `test_vectors.json` — public KAT vectors; `verify_test_vectors.mjs` verifies them (standalone),
  `gen_test_vectors.mjs` regenerates them from `../caissa-2048/caissa4096_siv.wasm`.
- `README.md`, `DATA_ROOM.md`, `API.md`, `DESIGN_RATIONALE.md`, `MODE_PROOFS.md`, `PRICING.md`,
  `SECURITY.md`, `CRYPTANALYSIS_CHALLENGE.md`, `RELEASES` — documentation (must stay consistent).
- `.github/workflows/` — 11+ CI workflows (KATs, static analysis, fuzzing, benchmarks, releases, Scorecard).

## Build / test commands

Run these before committing (CI runs them too):

```bash
# C KATs + Argon2id + CAISSA-512 streaming CTR equivalence
gcc -O3 -std=c99 -Wall -Wextra -Werror test_caissa.c -o test_caissa && ./test_caissa
gcc -O3 -std=c99 -Wall -Wextra -Werror test_argon2id_rfc9106.c -o test_argon2id && ./test_argon2id
gcc -O3 -std=gnu99 -march=native -Wall -Wextra -Werror test_caissa512.c -o test_caissa512 && ./test_caissa512

# Bindings
python3 caissa2048.py
node caissa2048.mjs
# Rust (if cargo installed): cargo test

# Docs / vectors consistency (fast, no compiler needed)
python3 scripts/check_docs.py
node verify_test_vectors.mjs <path/to/caissa4096_siv.wasm>
```

On Windows without gcc, you can still run the Python/doc checks and Node binding checks.

## Non-negotiable invariants

- **Signed KATs are frozen**: never change outputs for existing vectors. `""` → `BF7509BC…F8A7`,
  `"abc"` → `95648501…69AA`, `"CAISSA-2048 Pure v2.1"` → `0498DF4B…43A0` (CAISSA-2048 hash).
  `test_vectors.json` must keep passing.
- **Wire formats and SIV-then-EtM semantics are frozen** (`syn_nonce16 || tag32`, 48-byte overhead).
  New behavior goes behind a new versioned API, not a silent change.
- **Key separation**: never reuse one 32-byte key across standard AEAD and SIV; keep the warning in docs.
- **Constant time**: no secret-dependent branches or table lookups; zeroize secrets with `caissa_zeroize`
  / `write_volatile`; wipe WASM heap in `try/finally`.
- **Version single source of truth**: `package.json`, `Cargo.toml`, `pyproject.toml`, `SECURITY.md` and
  `DATA_ROOM.md` must carry the same SDK version. Do not leave stale numbers (WASM size, benchmark values).
- **English only** in repo files (no Arabic/French in Markdown/HTML/JSON/code comments).
- **Honesty**: keep "experimental / no third-party audit" disclosure; never claim FIPS/CC compliance or
  "unbreakable". Do not present the bundled `@noble/post-quantum` (MIT) ML-KEM module as original CAISSA code.
- **Licensing**: AGPL-3.0-only + commercial; preserve third-party license notices (e.g. noble MIT).
- Do not commit secrets, API keys, `.env`, or private keys. Do not add external runtime dependencies.

## Skills available to agents (see `.agents/skills/`)

`crypto-spec-audit`, `crypto-mode-review`, `crypto-constant-time-verify`, `crypto-fair-benchmark`,
`crypto-research-paper`, `arx-chi-cryptanalysis`, `crypto-milp-sat-trails`, `wasm-pwa-security-audit`,
`oss-release-supply-chain`, `dev-freelance-conversion`, `pqc-hybrid-kem-audit`, `crypto-audit-readiness`,
`crypto-challenge-triage`, `crypto-test-vector-interop`, `crypto-licensing-ip`, `crypto-paper-revision`.

## Style

- Minimal diffs; preserve existing formatting (CRLF in some files is fine).
- Update docs and test vectors in the same commit as code changes.
- Run `python3 scripts/check_docs.py` after any doc change.
