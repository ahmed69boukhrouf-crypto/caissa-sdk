# Remediation Acceptance Criteria & Disclosure Policy

## Severity levels

| Level | Definition | Required action |
|---|---|---|
| **Critical** | Practical full-round key recovery, universal forgery, authentication bypass, or remote code execution | Fix + regression test + retest + public advisory; recommend migration/deprecation until fixed |
| **High** | Practical distinguisher with complexity near the claimed margin, key/nonce misuse break, secret-dependent timing leak, or memory corruption | Fix + regression test + retest within 14 days of confirmation |
| **Medium** | Reduced-round academic attack that meaningfully reduces the claimed margin, non-critical CT/parsing issue, or doc/claim inconsistency | Fix or documented mitigation + test; update spec/margins |
| **Low / Info** | Hardening, style, docs | Address in next release |

## Acceptance checklist for every confirmed finding

1. Root cause identified with exact file/line reference.
2. Minimal regression test or test vector added (KAT/tamper/boundary).
3. Fix reviewed by someone other than the original fixer when possible.
4. `python3 scripts/check_docs.py` and full CI pass.
5. Spec / README / security-margin / `DATA_ROOM.md` updated if behavior or claims change.
6. Retest written confirmation received from the auditor (for Critical/High).
7. Public credit (Hall of Fame / co-author with consent) unless the reporter requests anonymity.

## Disclosure timeline

- Acknowledgement of report: **72 hours**.
- Initial triage & severity: **7 days**.
- Coordinated public disclosure: **90 days** after confirmed finding (earlier if public or actively
  exploited).
- If a full-round break is confirmed: publish a migration advisory and mark affected primitives
  deprecated for production use.

## Freeze rule during audit

- Freeze `main` changes to cryptographic code while the review is active except for urgent fixes
  approved by the auditor; tag the audit baseline commit (`audit-v4.0.0`) and record SHA-256 of all
  artifacts in `ARTIFACT_MANIFEST.md`.
