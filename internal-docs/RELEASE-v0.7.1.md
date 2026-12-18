# Release notes: httpsign v0.7.1 (shipped)

Published GitHub release for tag `v0.7.1`. Kept here for maintainers; do not treat as a draft for retagging.

---

## Summary

This release fixes security issues in body handling and `Content-Digest` validation, and runs the nonce validator only after the signature verifies ([#69](https://github.com/yaronf/httpsign/pull/69)). Upgrading is encouraged.

`WrapHandler` no longer buffers an unbounded request body before rejecting an unsigned request. `WrapHandler` and `Client` now check covered `Content-Digest` against the body when the digest is a dictionary member (`;key`) or a trailer (`;tr`). A swapped body no longer passes those wrapper checks.

### Breaking change: trailer discovery

`RequestDetails` / `ResponseDetails` read headers only. If `Signature` / `Signature-Input` for the name are missing from headers, they return `ErrSignatureNotInHeaders`. To also look in trailers, call `RequestDetailsWithTrailers` / `ResponseDetailsWithTrailers` with `maxBodySize > 0`.

`RequestSignatureNames(msg, true)` / `ResponseSignatureNames(msg, true)` return `ErrTrailersRequireMaxBodySize`. Use `*SignatureNamesWithTrailers(..., maxBodySize > 0)`. `withTrailers == false` is unchanged.

### Breaking change: WrapHandler and Client Content-Digest

No behavior change if you call `Verify*` / `Sign*` / `Message.Verify` directly, or if you set `SetComputeDigest(false)`.

No behavior change if `Signature` / `Signature-Input` are in headers **and** you cover plain `content-digest` (no `;key`, no `;tr`).

With default `computeDigest`, `WrapHandler` and `httpsign.Client` change if:

- you cover `content-digest;tr` — set Handler/Client `SetMaxBodySize > 0` (default `0` returns `ErrMaxBodySizeRequired`);
- `Signature` / `Signature-Input` are only in trailers and Handler/Client max is `0` — same error; or set a positive max, or `SetComputeDigest(false)`.

`WrapHandler` now validates covered `"content-digest";key=...` against the body. Sign-side auto-generation does the same for `;key`.

Covering `content-digest;tr` no longer auto-generates a header `Content-Digest`. Supply the trailer digest yourself.

### Nonce validator

`SetNonceValidator` runs only after the cryptographic signature verifies. An invalid signature no longer reaches the callback.

### Direct Verify

`VerifyRequest`, `VerifyResponse`, and `Message.Verify` cover the listed components, not the message body. If `Content-Digest` is covered, validate it against the body with `ValidateContentDigestHeader`.

## PRs in this release

- [#69](https://github.com/yaronf/httpsign/pull/69) — trailer body limits, Content-Digest coverage, nonce-after-verify
