# Release notes draft (unreleased)

Accumulator for the next httpsign release. Move into `RELEASE-vX.Y.Z.md` when tagging.

---

## Breaking changes

Upgrade notes for callers of the public APIs. Security fixes that reject messages which previously succeeded are listed with the behavior they replace.

### Trailer discovery on Details and SignatureNames

- `RequestDetails` / `ResponseDetails` read headers only. If `Signature` / `Signature-Input` for the name are missing from headers, they return `ErrSignatureNotInHeaders`. To also look in trailers, call `RequestDetailsWithTrailers` / `ResponseDetailsWithTrailers` with `maxBodySize > 0` (headers first; body read only if the name is missing from headers).
- `RequestSignatureNames(msg, true)` / `ResponseSignatureNames(msg, true)` return `ErrTrailersRequireMaxBodySize`. Use `*SignatureNamesWithTrailers(..., maxBodySize > 0)`.
- `withTrailers == false` is unchanged.

### WrapHandler and Client Content-Digest

No behavior change if you call `Verify*` / `Sign*` / `Message.Verify` directly, or if you set `SetComputeDigest(false)`.

No behavior change if `Signature` / `Signature-Input` are in headers **and** you cover plain `content-digest` (no `;key`, no `;tr`).

Behavior changes, with default `computeDigest`, if you use `WrapHandler` or `httpsign.Client` and:

- you cover `content-digest;tr` — set Handler/Client `SetMaxBodySize > 0` (default `0` → `ErrMaxBodySizeRequired`);
- `Signature` / `Signature-Input` are only in trailers and Handler/Client max is `0` — same error; or set a positive max / `SetComputeDigest(false)`.

Also: WrapHandler now validates covered `"content-digest";key=...` against the body. Sign-side auto-generation does the same for `;key`.

Rare sign-side behavior: auto-generation writes a **header** `Content-Digest` only when this message covers a header form. Covering `content-digest;tr` no longer creates that header. Supply the trailer digest yourself when you cover `;tr`.

## Unbounded body reads

- See **Breaking changes** above for Details and SignatureNames.
- `WrapHandler` trailer pre-check uses `HandlerConfig` max; the peek does not buffer an unlimited body. Maintainer notes: [UNBOUNDED-READS.md](UNBOUNDED-READS.md).

### Operator notes

- On `SignConfig` and `VerifyConfig`, default `SetMaxBodySize(0)` still means unlimited for paths that read the body.
- Set a positive `VerifyConfig.SetMaxBodySize` in production even if you do not use trailers: missing `Signature` / `Signature-Input` headers still trigger a trailer lookup that buffers the body.
- For `WrapHandler`, set `HandlerConfig.SetMaxBodySize` and the Verifier's `VerifyConfig.SetMaxBodySize`. Handler max `0` with default `computeDigest` refuses requests whose signature fields are not in headers, and refuses covered trailer `Content-Digest`.
- `ClientConfig.SetMaxBodySize` bounds Content-Digest body reads and the Client digest pre-check. Response verify body/trailer reads use the Verifier config. Client max `0` with default `computeDigest` has the same fail-closed cases as WrapHandler for trailer digest and missing signature headers.
