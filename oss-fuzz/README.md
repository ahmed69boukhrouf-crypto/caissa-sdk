# Google OSS-Fuzz Integration Pack (`caissa-sdk`)

This directory contains the upstream-ready files for submitting `caissa-sdk` to [google/oss-fuzz](https://github.com/google/oss-fuzz) (`projects/caissa-sdk/`).

## Files
- `project.yaml`: Fuzzing engines (`libfuzzer`, `afl`, `honggfuzz`) and sanitizers (`ASan`, `UBSan`, `MSan`).
- `Dockerfile`: Builds from `gcr.io/oss-fuzz-base/base-builder`.
- `build.sh`: Compiles `fuzz_aead.c` (covers `CAISSA-4096` Hash/Tree-Hash/AEAD/SIV/Strict-SIV + `CAISSA-512` AVX2==Scalar differential & 1-Pass Duplex AEAD).

## How to Submit to `google/oss-fuzz`
1. Fork `https://github.com/google/oss-fuzz`.
2. Copy `project.yaml`, `Dockerfile`, and `build.sh` into `projects/caissa-sdk/`.
3. Verify locally with `python3 infra/helper.py build_fuzzers caissa-sdk && python3 infra/helper.py check_build caissa-sdk`, then open a Pull Request to `google/oss-fuzz`.
