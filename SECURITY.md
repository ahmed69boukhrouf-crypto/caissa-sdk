# Security Policy & Open Cryptanalysis Challenge

## Supported Versions

| Version | Primitives | Status |
|---|---|---|
| `v2.1.2` | `caissa2048.h` (12r default), `caissa4096.h` (12r default / 8r fast), `caissa4096_aead.h` | Active |

## Reporting a Vulnerability or Cryptanalytic Finding

We actively welcome independent security audits, side-channel findings, implementation bugs, and reduced-round cryptanalysis results.

- **Contact:** `ahmed69boukhrouf@gmail.com`
- **Subject:** `CAISSA Security Report — <short summary>`
- **Please include:** affected file/commit, exact reproduction steps or proof-of-concept, and expected vs. observed behavior.

Please allow reasonable time for triage and verification before public disclosure. Valid findings receive permanent Hall-of-Fame attribution and co-author credit in the updated specification.

## Open Cryptanalysis Challenge

1. **Reduced-Round Distinguisher:** Distinguish 2–6 rounds of `CAISSA-4096` from a random permutation with complexity `< 2^64` (see [CRYPTANALYSIS_CHALLENGE.md](CRYPTANALYSIS_CHALLENGE.md)).
2. **Reduced-Round Hash Collision:** Produce a collision on 4-round `CaissaHash-256`.
3. **Side-Channel Audit:** Demonstrate a key-dependent timing leak or secret-dependent branch/index (`Valgrind` / `dudect |t| > 4.5`) in `caissa2048.h`, `caissa4096.h`, or `caissa4096_aead.h`.

## Formal References

- **Whitepaper v2 (Zenodo DOI):** https://doi.org/10.5281/zenodo.25724626 *(supersedes v1: https://doi.org/10.5281/zenodo.25717215)*
- **Live Browser KAT Verifier:** https://ahmed69boukhrouf-crypto.github.io/caissa-2048/
