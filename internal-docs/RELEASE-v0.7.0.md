# Release notes: httpsign v0.7.0 (shipped)

Published GitHub release for tag `v0.7.0`. Kept here for maintainers; do not treat as a draft for retagging.

---

## Summary

This release tightens RFC 9421 compliance around low-level signature-base details: encodings, whitespace, derived components, and related edge cases ([#63](https://github.com/yaronf/httpsign/pull/63), [#55](https://github.com/yaronf/httpsign/pull/55)). Upgrading is encouraged: some of the fixes are marginally security-related (what gets into the signed base, and what is rejected).

It also adds Dictionary/List/Item support for `;sf` via an explicit type map ([#67](https://github.com/yaronf/httpsign/pull/67) / [#62](https://github.com/yaronf/httpsign/issues/62)), and clarifies when to use `Message` versus `VerifyRequest` / `VerifyResponse` ([#66](https://github.com/yaronf/httpsign/pull/66)).

### Breaking change: `;sf` needs `StructuredFieldTypes`

RFC 9421 puts only `;sf` on the wire; Dictionary vs List vs Item is application knowledge. Call `SetStructuredFieldTypes` on both signer and verifier (`AddDictionary` / `AddList` / `AddItem`). Missing types fail closed. Previously every `;sf` field was treated as a Dictionary.

`AddStructuredField` is unchanged: it still only requests the `;sf` flag. It does not select Dictionary, List, or Item.

### Compliance fixes (high level)

- Signature-base values: reject non-ASCII and control bytes; trim SP/HTAB only (not Unicode spaces).
- `@query-param`: decode and encode per RFC 9421 §2.2.8.
- `@request-target` / `@path` / `@authority`: prefer wire forms; do not mutate the caller’s URL; sensible Host/port fallbacks.
- Reject duplicate covered component identifiers.

### Other

Dependency and toolchain bumps (Go 1.27.5, jwx, `x/text`, golangci-lint).

## PRs in this release

- [#55](https://github.com/yaronf/httpsign/pull/55) — `@query-param` (§2.2.8)
- [#63](https://github.com/yaronf/httpsign/pull/63) — encoding hardening
- [#66](https://github.com/yaronf/httpsign/pull/66) — Message docs/examples
- [#67](https://github.com/yaronf/httpsign/pull/67) — StructuredFieldTypes
- [#56](https://github.com/yaronf/httpsign/pull/56)–[#60](https://github.com/yaronf/httpsign/pull/60), [#64](https://github.com/yaronf/httpsign/pull/64), [#65](https://github.com/yaronf/httpsign/pull/65) — deps / toolchain
