# NLnet NGI0 Commons Fund — Ready-to-Paste Submission Pack

> **Submission portal:** `https://nlnet.nl/propose/` (select **NGI0 Commons Fund** or **NGI0 Core**)
> **Status:** Experimental research cipher suite — **NOT independently audited yet** (funding this first independent audit is the core purpose of this proposal).
> **License:** Dual-licensed AGPLv3 + Commercial; all grant-funded audit reports, test vectors, and remediation commits will be published openly under AGPLv3 / CC-BY-4.0.

---

## 1. Project Name
`CAISSA Pure — Independent Cryptanalysis Audit & Verification Hardening`

---

## 2. Website / Repository URL
- **SDK & Cryptanalysis Repo:** `https://github.com/ahmed69boukhrouf-crypto/caissa-sdk`
- **Offline Browser Vault & Spec Site:** `https://github.com/ahmed69boukhrouf-crypto/caissa-2048`
- **Live Release (`v4.0.0`):** `https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/releases/tag/v4.0.0`
- **Zenodo Preprint (v2):** `https://doi.org/10.5281/zenodo.25724626`

---

## 3. Abstract (Copy-Paste into "Abstract" Field)

CAISSA Pure is an original, zero-dependency symmetric cryptography suite (CAISSA-2048, CAISSA-4096, and register-resident CAISSA-512) built on an ARX–Chi permutation design, paired with freestanding RFC 9106 Argon2id, strict SIV/AEAD modes, a 36 KB zero-import WebAssembly core, and a 100% offline browser vault (with NIST FIPS 203 ML-KEM-768 + ECDH P-256 hybrid key exchange). While the codebase already ships reproducible C99/Rust/JS/Python implementations, 18 cross-language KATs, Valgrind constant-time taint checks, Z3 SMT bijectivity/trail proofs, PractRand/TestU01 statistical suites, and libFuzzer harnesses, it has not yet undergone independent third-party cryptanalysis. This proposal funds a two-phase independent security audit (Phase A: permutation and mode cryptanalysis; Phase B: implementation, constant-time, and wire-parser review plus retest), public remediation, expanded Wycheproof-style test vectors, and open publication of the full audit report.

---

## 4. Requested Amount (EUR)
**€20,000** (indicative range: €14,000–€25,000 depending on external audit firm quote; NLnet grants typically range from €5,000 to €50,000).

---

## 5. Detailed Proposal / Technical Description (Copy-Paste into Main Proposal Field)

### Problem Statement
Open-source privacy tools rely heavily on a narrow set of standardized symmetric primitives (AES, SHA-2/3, ChaCha20). On platforms without hardware AES acceleration or in constrained zero-dependency WebAssembly environments, auditable software-first alternatives with strong nonce-misuse resistance and compact footprints are valuable—but any novel symmetric primitive **must never be recommended for production** without rigorous, independent third-party cryptanalysis.

### Current State (Verifiable Public Baseline — `v4.0.0`)
The `caissa-sdk` repository (`v4.0.0`) provides a frozen, reproducible audit baseline:
- **Canonical Specification:** `audit/spec/CAISSA_ePrint_v2.2.pdf` (SHA-256 `71d7b0318d61e58c74bc4effe3fe0b48f26c00620a41b3f69474c55a0958e126`) and Zenodo DOI `10.5281/zenodo.25724626`.
- **Implementations:** Freestanding C99 headers (`caissa2048.h`, `caissa4096.h`, `caissa4096_aead.h`, `caissa512.h`, `caissa_argon2id.h`), zero-import WASM (`36,860 B`), Rust (`caissa-2048` on crates.io), Node/JS (`caissa-2048` on npm), and Python reference.
- **Automated Self-Verification (GitHub Actions CI):**
  - 18/18 cross-language KATs (`test_vectors.json`), RFC 9106 Argon2id KATs, and C99 vs Rust bit-for-bit parity.
  - Valgrind secret-taint constant-time verification (`0 errors`) and x86-64 ELF binary CT checks.
  - ASan + UBSan + libFuzzer differential harnesses (`fuzz_aead.c`, OSS-Fuzz integration pack in `oss-fuzz/`).
  - Microsoft Z3 SMT proofs (`7/7` UNSAT bijectivity/fixed-point + global min active ARX QRs `2/6/8/12`) and Python reduced-round cryptanalysis scripts (differential-linear, boomerang, ANF, shift symmetry).
  - Reproducible signed `caissa-cli` binaries with GitHub Build Provenance Attestations.
- **Honest Framing:** All documentation explicitly warns users that CAISSA is experimental, has not been independently audited, and should not replace AES-GCM, ChaCha20-Poly1305, or SHA-3 in production today.

### Proposed Work & Milestones (6 Months)

1. **Milestone 1 — Scope Freeze & Auditor Onboarding (Month 1, €2,000)**
   - Freeze target git tag and checksums (`audit/SCOPE.md`, `audit/ARTIFACT_MANIFEST.md`).
   - Select independent cryptanalysis lab/firm (e.g., Radically Open Security via NLnet, Quarkslab, Kudelski, Trail of Bits, or an academic symmetric-crypto group) and finalize audit contract.
2. **Milestone 2 — Phase A: Independent Cryptanalysis Review (Months 2–3, €10,000)**
   - Third-party evaluation of the CAISSA-2048/4096/512 ARX–Chi permutations, round constants, 8-round vs 12-round security margins, differential/linear/rotational-XOR/integral/boomerang resistance, and Sponge/Duplex/Strict-SIV mode proofs (`MODE_PROOFS.md`).
   - Public release of Phase A findings and severity classifications.
3. **Milestone 3 — Phase B: Implementation Audit, Remediation & Retest (Months 4–5, €6,000)**
   - Third-party review of C99, Rust, WASM, freestanding Argon2id, and offline Vault wire parsers (`CHYB4` / `CPUB3` / headerless hidden volume) for side-channel leaks, memory safety, and parsing edge cases.
   - Remediate all confirmed findings, add regression tests and Wycheproof-style edge-case vectors for every finding, and complete auditor retest.
4. **Milestone 4 — Public Report, Spec Revision & Community Handover (Month 6, €2,000)**
   - Publish the unredacted audit report, updated Zenodo/ePrint specification revision, expanded public test vectors, and updated Cryptanalysis Challenge Hall of Fame.

### Budget Summary

| Milestone / Item | Requested (EUR) | Notes |
|---|---:|---|
| Phase A: Independent permutation & mode cryptanalysis | €10,000 | Paid directly to independent auditor/lab (or via NLnet security audit support) |
| Phase B: Implementation & constant-time audit + retest | €6,000 | C99 / WASM / Rust / Vault parsers |
| Scope freeze, remediation, Wycheproof vectors & spec revision | €4,000 | Engineering & documentation (6 months part-time) |
| **Total** | **€20,000** | Flexible between €14,000 and €25,000 |

### Why NLnet / NGI0 Commons Fund
- **Public Benefit:** Produces open, reproducible cryptanalysis methodology, Z3/SAT tooling, Wycheproof-style test vectors, and a fully public audit report that benefits the broader open-source cryptography and WebAssembly privacy community.
- **NGI0 Security Audit Synergy:** NLnet already partners with independent security auditors (such as Radically Open Security); part or all of the audit line item can be fulfilled directly through NLnet's in-kind audit program if preferred.
- **Transparency:** No marketing hype—if the independent audit discovers a fundamental flaw in the permutation, it will be documented publicly as a scientific result.

---

## 6. Pre-Submission Checklist (Before Clicking Submit)
- [ ] Confirm your contact name, email, and country (Morocco) on `https://nlnet.nl/propose/`.
- [ ] Paste **Section 1** into *Project Name*, **Section 2** into *Website*, **Section 3** into *Abstract*, **Section 4** into *Requested Amount*, and **Section 5** into *Proposal Details*.
- [ ] Optionally check the box requesting **NLnet Security Audit** support (NLnet can pair grants with Radically Open Security directly).
- [ ] Save the confirmation email/reference ID from NLnet.
