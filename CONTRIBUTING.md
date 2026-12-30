# Contributing to CAISSA-2048 & CAISSA-4096 Pure SDK

Contributions, bug reports, build improvements, and independent cryptanalysis are welcome!

## Coding & Quality Standards
- **C99 (`caissa2048.h`, `caissa4096.h`, `caissa4096_aead.h`, `caissa4096_wasm.c`):** Must compile cleanly with zero warnings under `gcc`/`clang -Wall -Wextra -Werror`, pass `cppcheck`, `ASan`, `UBSan`, and `Valgrind CT`.
- **Constant-Time Discipline:** Never introduce secret-dependent branches or secret-dependent memory indexing in encryption, MAC, or tag verification paths. Always wipe temporary key material with `caissa_zeroize()`.
- **Testing Policy:** Every new feature or bug fix **must** include regression tests verified in GitHub Actions (`CAISSA SDK Public CI` + `test_simd_equiv.c` + `test_aead_ct.c`).
- **Pull Requests:** Open an issue or PR at https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/issues describing the change and attaching test output.

## Cryptanalysis & Security Vulnerabilities
- For reduced-round or full-round cryptanalysis findings, see `CRYPTANALYSIS_CHALLENGE.md`.
- For private vulnerability disclosure, follow `SECURITY.md` (`ahmed69boukhrouf@gmail.com`).
