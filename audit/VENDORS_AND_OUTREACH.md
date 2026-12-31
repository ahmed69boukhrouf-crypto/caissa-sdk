# Audit Vendors, Academic Labs & Outreach Email

## Shortlist (matched to a symmetric-primitive + mode + implementation review)

| Vendor / Lab | Why relevant | Notes |
|---|---|---|
| **Trail of Bits** | Crypto review + implementation CT/memory review; publishes public work | Ask for a scoped Phase A (permutation + mode) quote |
| **Quarkslab** | Strong symmetric crypto + embedded/WASM; Europe-based | Good for design review + side-channel review |
| **NCC Group (Cryptography)** | Broad review + retest process | Request fixed-price scoped audit |
| **Kudelski Security** | Crypto design + implementation audit | Enterprise-friendly report |
| **Academic symmetric-crypto labs** (e.g. KU Leuven COSIC, Graz, Bochum/HGI, Inria) | Reduced-round cryptanalysis of ARX–chi designs; lower cost via grants | Offer co-authorship on published analysis |

## Scope request email (copy-paste, fill brackets)

```
Subject: Scope & quote request — independent review of CAISSA-4096/2048/512 (ARX–chi cipher + modes)

Hello [Vendor / Lab],

I am the author of CAISSA, an open-source experimental 4096/2048/512-bit toroidal ARX–chi
permutation suite with sponge hash, AEAD, SIV-then-EtM mode, freestanding RFC 9106 Argon2id, and
C99/Rust/WASM implementations. It is dual-licensed (AGPLv3 + commercial), has a published preprint
and public test vectors, and has NOT yet had an independent review.

I would like a quote for a phased independent review:
- Phase A (2–4 weeks): permutation design, diffusion/differential/linear bounds, mode composition
  (sponge/SIV/EtM), security-margin claims (8r vs 12r).
- Phase B: implementation review of the C99/WASM reference (constant-time, parsing, zeroization)
  plus retest of fixes.

Scope pack: https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/tree/main/audit
Public vectors: https://github.com/ahmed69boukhrouf-crypto/caissa-sdk/blob/main/test_vectors.json
Spec PDF: available at request / in the audit pack manifest (SHA-256 listed).

Could you share: effort estimate (person-weeks), fixed price or day-rate, deliverable format,
NDA requirements, and earliest start date? I am happy to start with Phase A only.

Best regards,
Ahmed Boukhrouf
ahmed69boukhrouf@gmail.com
```

## Outreach tracking (fill after each send)

| Date | Contact | Channel | Status | Quote / reply |
|---|---|---|---|---|
| | Trail of Bits | email/web form | | |
| | Quarkslab | email | | |
| | NCC Group | web form | | |
| | Academic lab | email | | |

## Tips

- Ask explicitly for a **phase A only** price to keep entry cost small.
- Confirm whether findings may be summarized publicly after remediation.
- Free alternatives for visibility: post the open challenge on Cryptography StackExchange /
  IACR ePrint forum / r/crypto with the `audit/` scope link.
