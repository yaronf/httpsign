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
