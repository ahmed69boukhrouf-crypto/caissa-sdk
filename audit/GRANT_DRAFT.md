# Grant Application Draft (NLnet NGI Zero / OTF / academic)

> Draft only — adapt to the chosen funder's form and deadlines. Be honest about
> experimental-review status. Never overstate security guarantees.

## Project title

CAISSA Pure — an open, dependency-free ARX–chi cipher suite and offline privacy vault with an
independent cryptanalysis audit

## One-line summary

Fund the first independent security audit of an original open-source symmetric cipher suite and
its offline browser vault, while hardening reproducible verification and public test vectors.

## Problem / motivation

- Most open privacy tools depend on a small set of standardized primitives (AES/SHA/ChaCha). On
  devices without hardware AES, software-only implementations of these standards can be slower,
  and small-footprint embedded/WASM environments need compact, auditable alternatives.
- CAISSA is a fully original, dependency-free ARX–chi suite (CAISSA-2048/4096/512) with sponge
  hash, AEAD, SIV-then-EtM, freestanding Argon2id, 36 KB zero-import WASM, and a 100% offline PWA
  vault. It is reproducible, publicly documented (DOI + IACR ePrint submission), and has
  self-verification CI (KATs, ASan/UBSan, Valgrind CT, Z3, PractRand/TestU01, libFuzzer).
- **Gap:** it has not yet received independent third-party cryptanalysis. A novel cipher cannot be
  responsibly recommended without it, and an early scoped audit is the clear next milestone.

## Proposed work

1. **Independent audit (main deliverable)** — phased external review: permutation + mode design
   (differential/linear/structural cryptanalysis, security margins 8r vs 12r) and implementation
   review (constant-time, memory safety, wire parsing). Budget line dedicated to vendor/lab fee
   plus remediation and retest.
2. **Remediation & regression** — fix confirmed findings, add tests/vectors for every finding,
   publish a retest confirmation.
3. **Public artifacts** — publish the audit summary, updated spec (ePrint/Zenodo revision),
   expanded Wycheproof-style public test vectors, and a Hall-of-Fame response process for the
   reduced-round cryptanalysis challenge.
4. **Maintenance & release hygiene** — keep 12 CI workflows green, signed reproducible releases
   with provenance attestations, and documentation consistency checks.

## Budget sketch (indicative)

| Item | Amount (EUR) | Notes |
|---|---:|---|
| Independent Phase A design review (2–4 weeks) | €8,000–€15,000 | quote-dependent |
| Implementation review + retest | €4,000–€8,000 | after Phase A |
| Maintenance / documentation / test vectors | €2,000 | 6 months part-time |
| **Total** | **€14,000–€25,000** | adjust to vendor quote |

## Timeline (6 months)

- Month 1: finalize scope pack, code freeze tag, select vendor, sign NDA/contract.
- Months 2–3: Phase A review + public response to findings.
- Month 4: remediation + regression tests + Phase B/retest.
- Months 5–6: publish audit summary, spec revision, expanded vectors, final report.

## Open-source deliverables

- Audit readiness pack (`audit/`) and findings summary
- Updated spec + test vectors + remediation commits under AGPLv3
- Public reproducibility instructions and CI results

## Alignment with funder criteria

Open source, privacy-enhancing, reproducible, security-hardening, low-cost, reusable by embedded
and offline-tool developers; transparent limitations and no overclaiming.
