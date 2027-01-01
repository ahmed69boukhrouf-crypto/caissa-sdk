# Independent Audit & Funding Readiness Pack (CAISSA SDK v4.0.0)

This folder contains everything an independent cryptographer, security firm, or grant reviewer
needs to scope and price a review of the CAISSA-4096 / CAISSA-2048 / CAISSA-512 suite without
guesswork.

| File | Purpose |
|---|---|
| `SCOPE.md` | One–two page audit scope: primitives, modes, threat model, files, exclusions |
| `ARTIFACT_MANIFEST.md` | SHA-256 hashes of source, WASM, vectors, paper and audited commit |
| `VENDORS_AND_OUTREACH.md` | Vendor/academic shortlist + ready-to-send scope request email |
| `GRANT_DRAFT.md` | Draft NLnet / OTF / academic grant application with audit budget line |
| `NLNET_SUBMISSION_READY.md` | Ready-to-paste NLnet Open Call proposal pack (submitted: Ref `2027-01-422`, €20,000) |
| `REMEDIATION_CRITERIA.md` | Severity levels, fix/retest acceptance, disclosure timeline |

## Honest status

- **Independent audit:** none yet (this pack exists to start one).
- **Audit funding application:** NLnet Open Call application `2027-01-422` (€20,000) submitted on 1 Jan 2027 to fund independent third-party Phase A/B cryptanalysis and implementation review.
- **Self-verification evidence** (CI, TestU01/PractRand, Z3, Valgrind CT, libFuzzer, vectors) is
  useful context but is **not** a substitute for independent cryptanalysis.
- **Supported version:** `v4.0.0` (see `../SECURITY.md` for response SLA and disclosure policy).
- **Public test vectors:** `../test_vectors.json` (verify with `node verify_test_vectors.mjs <wasm>`).

## Suggested first step (lowest cost)

Ask for a phased review: Phase A = permutation + mode design review (2–4 weeks), Phase B =
implementation/CT review + retest of fixes. This keeps the entry quote small while covering the
highest-risk questions first.
