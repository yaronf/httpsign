# Unbounded body reads

Maintainer record for the headers-only Details / bounded trailer-discovery change. Not user-facing release notes. User-facing text lives in `README.md` and `RELEASE-v0.7.1.md`.

## Scope

**In scope:** library paths that can buffer an incoming HTTP body with no useful limit while looking up `Signature` / `Signature-Input` or scanning signature names. That includes:

- `RequestDetails` / `ResponseDetails` trailer fallback
- `RequestSignatureNames` / `ResponseSignatureNames` with `withTrailers == true`
- `WrapHandler` using `RequestDetails` as a digest pre-check (the peek itself must not read an unbounded body)

**Out of scope:**

- Content-Digest coverage and trailer-digest validation (`WrapHandler` / `Client`). Those sit on the bounded peek above; see `RELEASE-v0.7.1.md`.
- Nonce validator ordering relative to cryptographic verify.
- Header-size caps inside this library. Server request headers stay with `http.Server.MaxHeaderBytes` (and proxies).
- SFV parser allocation. Cap input at the HTTP stack; parser cost is upstream.

Header maps can still exhaust memory without a body read. That is a different shape from unbounded `duplicateBody` and is not fixed by this change (see Header size below).

## Inventory (after this change)

| Call site | Behavior | Body read |
|-----------|----------|-----------|
| `RequestDetails` / `ResponseDetails` | Headers only. Missing signature fields → `ErrSignatureNotInHeaders` | None |
| `*DetailsWithTrailers(..., maxBodySize)` | Trailer fallback. Requires `maxBodySize > 0` | Capped |
| `*SignatureNames(..., false)` | Headers only | None |
| `*SignatureNames(..., true)` | `ErrTrailersRequireMaxBodySize` | None |
| `*SignatureNamesWithTrailers(..., maxBodySize)` | Headers and trailers. Requires `maxBodySize > 0` | Capped |
| `Verify*` / `Sign*` / `Message.Verify` | Unchanged. Config `maxBodySize`; default `0` = unlimited | When needed |
| Digest helpers without opts | Caller-owned | Unlimited unless opts set |

Missing signature headers still cause `Verify*` to read the body looking for trailers, even when the application never uses trailers. Production deployments set a positive `VerifyConfig.SetMaxBodySize`.

## Design

### 1. Details: split API

Some callers use trailer-only signatures with Details. Trailer discovery stays available behind an explicit bounded API.

- Existing `RequestDetails` / `ResponseDetails`: headers only. Never read the body or trailers. Missing name → `ErrSignatureNotInHeaders` pointing at `*DetailsWithTrailers` or `Verify*`.
- `RequestDetailsWithTrailers` / `ResponseDetailsWithTrailers`: require `maxBodySize > 0` (`ErrMaxBodySizeRequired`). Skip the body if the signature is already in headers.

**`WrapHandler` peek (body-limit part):**

- Headers-only `RequestDetails` first.
- If that returns not-in-headers and `HandlerConfig.maxBodySize > 0`, call `RequestDetailsWithTrailers` with that max so a trailer-only signature can still be seen. Oversize body fails the request.
- If `maxBodySize <= 0` and the signature is not in headers: do not scan. Never `duplicateBody` with 0 on this peek.
- Trailer **verification** remains on `VerifyRequest`.

A later Content-Digest change uses this peek. When `computeDigest` is on and the peek cannot load signed coverage (`maxBodySize <= 0` and signature fields not in headers), WrapHandler and Client fail closed with `ErrMaxBodySizeRequired`. That rule belongs to the digest notes in `RELEASE-v0.7.1.md`, not to this body-limit change.

### 2. SignatureNames: keep the signature, loud error

- `withTrailers == false`: headers only.
- `withTrailers == true`: `ErrTrailersRequireMaxBodySize`. No body read.
- `*SignatureNamesWithTrailers(..., maxBodySize > 0)`: capped trailer scan.

### 3. Header size

Parsing `Signature` / `Signature-Input` can allocate from header bytes alone. This patch does not add a library header cap:

1. On `WrapHandler` / server `RequestDetails`, `net/http` already applies `Server.MaxHeaderBytes` (default 1 MiB) before the handler runs.
2. A second library knob would duplicate that control with unclear scope.
3. `maxBodySize` must not mean “max header bytes.”

`MaxHeaderBytes` does not limit the request body. The body-limit bug was that `RequestDetails` read an unbounded body while looking for trailers.

Residuals:

- Server request headers: `http.Server.MaxHeaderBytes` and proxies.
- Client verifying responses: Go does not apply the same request `MaxHeaderBytes` to response headers. Large response `Signature-Input` is a residual risk outside the Handler body-buffering report.
- `httpsfv` parse cost within `MaxHeaderBytes` is upstream.

No `SetMaxSignatureHeaderBytes` unless a later need appears.

### 4. Plumbing

- Trailer-driven body reads on Details / SignatureNames helpers take an explicit max. `0` means refuse the trailer/body read.
- Sign/Verify config may keep `0` = unlimited for body. Document a positive production limit: missing Signature headers still trigger trailer lookup on verify.

## Tests

- `RequestDetails` + large body, no signature headers → `ErrSignatureNotInHeaders`, body unread.
- `*DetailsWithTrailers` with max ≤ 0 → error; with max → capped; over-max → error.
- `WrapHandler` + `SetMaxBodySize` + large body, no signature headers → no unbounded body read.
- `SignatureNames(..., true)` → dedicated error, body unread; `*SignatureNamesWithTrailers` with max ≤ 0 → error; with max → capped.
- Header-signature Details / Handler happy path unchanged.

## Breaking changes (this change only)

### B1. `RequestDetails` / `ResponseDetails`

**Before:** missing `Signature*` in headers → unbounded body read → trailers.

**After:** headers only + `ErrSignatureNotInHeaders`. Trailer path is `*DetailsWithTrailers` with `maxBodySize > 0`.

**Break:** trailer-only Details callers switch API and pass a max.

### B2. `RequestSignatureNames` / `ResponseSignatureNames`

**Before:** `withTrailers=true` scanned trailers with unlimited body read.

**After:** existing signatures unchanged. `withTrailers=true` → `ErrTrailersRequireMaxBodySize`. Trailer path is `*SignatureNamesWithTrailers` with `maxBodySize > 0`.

**Break:** `...(msg, true)` callers. `withTrailers=false` stays compatible.

### Not breaking under this change

- `VerifyRequest` / `VerifyResponse` / `Sign*` / `Message.Verify` contracts (aside from already-documented `maxBodySize`).
- Default `maxBodySize=0` meaning unlimited on Sign/Verify config.
- Details for signatures present in headers, including covering trailer components such as `content-digest;tr` when `Signature` / `Signature-Input` themselves are in headers.
