# Release notes draft (unreleased)

Accumulator for the next httpsign release. Move into `RELEASE-vX.Y.Z.md` when tagging.

---

## Unbounded body reads

- `RequestDetails` / `ResponseDetails`: headers only; missing → `ErrSignatureNotInHeaders`. Trailer path: `*DetailsWithTrailers(..., maxBodySize > 0)`.
- `*SignatureNames(..., true)` → `ErrTrailersRequireMaxBodySize`. Trailer path: `*SignatureNamesWithTrailers(..., maxBodySize > 0)`.
- `WrapHandler` trailer pre-check uses `HandlerConfig` max; no unlimited body buffer on that peek. See [UNBOUNDED-READS.md](UNBOUNDED-READS.md).

### Operator notes

- Default `SetMaxBodySize(0)` on Sign/Verify/Handler/Client still means unlimited for paths that read the body.
- Set a positive `VerifyConfig.SetMaxBodySize` in production even if you do not use trailers: missing `Signature` / `Signature-Input` headers still trigger a trailer lookup that buffers the body.
- For `WrapHandler`, set `HandlerConfig.SetMaxBodySize` and the Verifier's `VerifyConfig.SetMaxBodySize`.
- `ClientConfig.SetMaxBodySize` covers Content-Digest only; response verify body/trailer reads use the Verifier config.
