# Fix plan: unbounded reads / OOM (GHSA-cj7h and kin)

Maintainer plan for the unbounded-body fix. Not user-facing release notes.

## Goal

Close every library path that can buffer an incoming message with no useful limit. Cover body reads **and** remember that **OOM does not require reading the body**: oversized `Signature` / `Signature-Input` (or other header maps we parse) can exhaust memory on a headers-only path. Body unboundedness is the reported PoC; header blow-up is the same class of “parse untrusted input without a bound.”

## Inventory

| Call site | Today | Trigger |
|-----------|--------|---------|
| `RequestDetails` | `extractSignatureFields(..., 0)` | Missing sig in headers → trailer fallback → `duplicateBody`; also parses attacker-controlled header dictionaries |
| `ResponseDetails` | same | same |
| `WrapHandler` → `RequestDetails` | inherits above | Large body *or* huge Signature-Input without needing trailers “enabled” |
| `RequestSignatureNames(req, true)` | `parseRequest(..., 0)` | Explicit trailer scan (body); header parse always |
| `ResponseSignatureNames(res, true)` | `parseResponse(..., 0)` | same |
| `Verify*` / `Sign*` / `Message.Verify` | config `maxBodySize` | Body OK when set; default `0` = unlimited by design |
| Digest helpers without opts | unlimited body | Caller-owned; Handler/Client pass opts |

Trailer config is **not** required for the Handler DoS: missing signature headers alone triggers the body fallback.

## Recommended design

### 1. Details: split API (**decided: A3**)

Assumption: some callers use trailer-only signatures with Details. Preserve that behind an explicit, bounded API — do not silently drop trailer discovery.

**`RequestDetails` / `ResponseDetails` (existing):** headers only. Never read the body / trailers.

- If `Signature` / `Signature-Input` for the name are absent from headers → return a **dedicated** error (`ErrSignatureNotInHeaders`) that says trailer-only signatures need `RequestDetailsWithTrailers` / `ResponseDetailsWithTrailers` (or `Verify*`). Not a vague “could not extract.”

**`RequestDetailsWithTrailers(name, req, maxBodySize int64)`** and **`ResponseDetailsWithTrailers(...)`** (new):

- Require `maxBodySize > 0`; otherwise error (`ErrMaxBodySizeRequired`).
- May read the body and look in trailers (same fallback as today), capped by `duplicateBody(..., maxBodySize)`.

**`WrapHandler`:**

- Prefer headers-only `RequestDetails` for the digest pre-check (no body read).
- If that returns “not in headers” and `maxBodySize > 0`, call `RequestDetailsWithTrailers` with `HandlerConfig.maxBodySize` so a trailer-only signature can still drive the Content-Digest pre-check. Any error other than “still not found” (including body over the limit) fails the request. Then `VerifyRequest`, which already honors verifier `maxBodySize`.
- If `maxBodySize <= 0` and the signature is not in headers: do **not** scan. Skip the pre-check and still `VerifyRequest`. Never `duplicateBody` with 0 on this path.

Trailer **verification** remains on `VerifyRequest` regardless.

### 2. SignatureNames: **decided B2 — no signature change, loud error**

Keep `RequestSignatureNames(req, withTrailers bool)` / `ResponseSignatureNames(res, withTrailers bool)` signatures unchanged.

- `withTrailers == false`: unchanged (headers only; no body read).
- `withTrailers == true`: **do not** read the body. Return a **dedicated** error (`ErrTrailersRequireMaxBodySize`) that points callers at `RequestSignatureNamesWithTrailers` / `ResponseSignatureNamesWithTrailers`. Not a silent empty list.

**`RequestSignatureNamesWithTrailers(req, maxBodySize int64)`** / **`ResponseSignatureNamesWithTrailers(...)`** (new):

- Require `maxBodySize > 0`; otherwise `ErrMaxBodySizeRequired`.
- May scan trailers via `parseRequest` / `parseResponse` capped by that max.

### 3. Header-only OOM — design decisions

**Fact:** Parsing `Signature` / `Signature-Input` can allocate from header bytes alone. No body read required. That is a real DoS shape, but it is **not** the same bug as unbounded `duplicateBody`.

**Decision A — Not fixed by a library header cap in this patch.**
Do not add `MaxHeaderBytes` / per-field SFV caps to httpsign in the GHSA-cj7h fix. Reasons:

1. On the reported path (`WrapHandler` / server `RequestDetails`), `net/http` already applies `Server.MaxHeaderBytes` (**default 1 MiB**) before the handler runs. Oversized request headers never reach our parser on a default server.
2. A second library knob duplicates that control with unclear scope (which headers? total vs per-field? Details only vs all `httpsfv`?). Easy to get wrong and still incomplete (e.g. `Content-Digest` SFV, covered component values).
3. `maxBodySize` must not be overloaded to mean “max header bytes.”

**Decision B — Body fix remains mandatory.**
`MaxHeaderBytes` does **not** limit the request body. The GHSA is that `RequestDetails` reads an unbounded **body** while looking for trailers. That bypasses `SetMaxBodySize`. Headers-only Details closes that hole; it does not need a new header limiter to do so.

**Decision C — Document residual, do not claim total OOM immunity.**
In godoc / advisory notes:

- Server request headers: rely on `http.Server.MaxHeaderBytes` (and proxies).
- Client verifying **responses**: Go does not apply the same request `MaxHeaderBytes` to response headers; large response `Signature-Input` is a residual risk outside this GHSA’s Handler PoC. Track as a possible follow-up, not this patch.

**Decision D — SFV parse cost is not on us.**
`httpsfv.UnmarshalDictionary` (and related SFV parsing) may still allocate heavily or OOM on adversarial input even within `MaxHeaderBytes`. That risk sits in the SFV parser / the act of parsing Structured Fields, not in httpsign’s body-buffering bug. We do not take a GHSA or add mitigations for “SFV parse might OOM” in this work. Cap input size at the HTTP stack; parser behavior is upstream.

**Decision E — No follow-up header API planned for this family.**
No `SetMaxSignatureHeaderBytes` unless a later need appears. Body limits stay separate.

**Summary for this release:** fix unbounded **body** reads (§1 A3 + §2); server request headers rely on `MaxHeaderBytes`; SFV parse OOM is out of scope / not our bug.

### 4. Plumbing consistency

- Trailer-driven **body** reads always take an explicit max; for Details/SignatureNames helpers, `0` means refuse trailer/body read, not unlimited.
- Sign/Verify config may keep `0` = unlimited for body. Docs (godoc, README, release notes) must say to set a positive limit in production even when the app does not use trailers: missing Signature headers still trigger trailer lookup.

### 5. Tests

- `RequestDetails` + large body, no sig headers → dedicated not-in-headers error, body unread.
- `RequestDetailsWithTrailers` without max / max==0 → error; with max → capped read; over-max → error.
- `WrapHandler` + `SetMaxBodySize` + large body, no sig headers → no unbounded body read.
- `SignatureNames(..., true)` → dedicated error, body unread; `*SignatureNamesWithTrailers` without max / max==0 → error; with max → capped.
- Header-signature Details / Handler happy path unchanged.
- No new library test for multi-MiB headers in this patch (server `MaxHeaderBytes` owns that).

### 6. Advisories / release

- Patch: Details split (A3); SignatureNames B2 (keep sig; `true` → loud error; WithTrailers + max).
- GHSA-cj7h: unbounded **body** buffering; migrate trailer Details callers to `*DetailsWithTrailers` + max. Header size = HTTP server; SFV parse OOM not ours.

## Breaking changes (explicit)

Yes — two behavioral (and possibly API) breaks:

### B1. `RequestDetails` / `ResponseDetails` — **decided A3 (split API)**

**Before:** missing `Signature*` in headers → unbounded body read → trailers.

**After:**

- Existing Details = **headers only** + **dedicated** error if not in headers (points at `*DetailsWithTrailers`).
- New `RequestDetailsWithTrailers` / `ResponseDetailsWithTrailers(name, msg, maxBodySize)` with `maxBodySize > 0` required.

**Break:** behavior break for trailer-only Details callers (must switch API + pass max). Loud and documentable — not a silent “signature missing.” Additive API for the trailer path (no removal of symbols).

Rejected alts: silent headers-only; A1 single-function opts; A4 Handler-only.

### B2. `RequestSignatureNames` / `ResponseSignatureNames` — **decided: no sig change, loud error**

**Before:** `withTrailers=true` scanned trailers with unlimited body read (`maxBodySize=0`).

**After:**

- Existing `(msg, withTrailers bool)` signatures **unchanged**.
- `withTrailers=true` → **dedicated** error (points at `*SignatureNamesWithTrailers`); never unbounded body read.
- New `RequestSignatureNamesWithTrailers` / `ResponseSignatureNamesWithTrailers(msg, maxBodySize)` with `maxBodySize > 0` required.

**Break:** behavior only for `...(msg, true)` callers (must switch to WithTrailers + max). Loud and documentable — not a silent empty name list. No Go signature change on the existing helpers.

`withTrailers=false` stays compatible.

### Not breaking under this plan

- `VerifyRequest` / `VerifyResponse` / `Sign*` / `Message.Verify` contracts (aside from already-documented `maxBodySize`).
- Default `maxBodySize=0` meaning unlimited on Sign/Verify config (unchanged).
- Details for signatures present in **headers** (including covering trailer *components* like `content-digest;tr` when the signature dictionary itself is in headers).

## Out of scope here

- Nonce-before-verify (GHSA-2prr).
- Trailer Content-Digest wrong source (GHSA-fq62).
