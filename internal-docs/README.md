# Internal Documentation

This directory contains internal documentation for maintainers of the httpsign library.

## Contents

- **FUZZ.md** — Fuzz suite playbook: targets, local/CI commands, how to read metrics and corpus layout.
- **JWX.md** — Optional jwx / foreign-JWS: cut over to jwx v4 on Go 1.27+ as **httpsign `v0.6.0`**, with **ML-DSA PQ signatures**.
- **JWS-ALG-POLICY.md** — Foreign-JWS alg allowlist + infer-alg `NewJWSVerifier` (ships in **`v0.6.1`**).
- **RELEASE-v0.6.0.md** — Shipped **v0.6.0** release notes (archive).
- **RELEASE-v0.6.1.md** — Shipped **v0.6.1** release notes (archive).
- **RELEASE-v0.7.0.md** — Shipped **v0.7.0** release notes (archive).
- **RELEASE-v0.7.1.md** — Shipped **v0.7.1** release notes (archive).
- **RELEASE-NEXT.md** — Draft notes for the next tagged release (unreleased).
- **SF-LIST-ITEM-OPTION3.md** — #62 design (shipped in **v0.7.0**): separate SF type map on Signer/Verifier.
- **UNBOUNDED-READS.md** — Scope and design for unbounded body reads: headers-only Details, bounded `*WithTrailers` helpers. Digest coverage and nonce ordering are out of scope for that note.

## Purpose

Internal documentation includes:
- Dependency migration plans
- Technical decision records
- Maintenance guides

This documentation is not meant for end users of the library. For user-facing documentation, see the main README.md.
