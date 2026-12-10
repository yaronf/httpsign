# Design note: SF types as a separate map (option 3, #62)

**Status:** Implemented on branch `ys-62` (see also [RELEASE-NEXT.md](RELEASE-NEXT.md)).

**Parked prior approach:** branch `wip/ys-62-sfkind-on-fields`; see [SF-LIST-ITEM-FIELDS-KIND.md](SF-LIST-ITEM-FIELDS-KIND.md) on that branch.

## Problem

RFC 9421 §2.1.1: wire has only `;sf`; Dictionary vs List vs Item is application knowledge. Coverage policy (`Fields` / required / optional / `contains`) is orthogonal to that type. Storing kind on `Fields` couples them.

## Design

- **`Fields`:** which components are signed or required, including the `;sf` boolean. Keep `AddStructuredField` as “cover with `;sf`”. Do not store kind on `field`.
- **`StructuredFieldTypes` (name TBD):** map from component identity → Dictionary | List | Item. **Same** API for sign and verify.
- **Canonicalize:** look up type in the map; **fail closed** if missing. No Dictionary guess.
- **Matching key:** header name plus `req` / `tr` (extend if needed).
- **No combined helper** that registers coverage and type in one call: that would re-blur the split. Callers set `Fields` and the type map separately.

```text
Fields (;sf coverage) --> Signature-Input
StructuredFieldTypes  --> sign canonicalize
Signature-Input       --> verify base components
StructuredFieldTypes  --> verify canonicalize
```

## Where the map hangs: **Signer / Verifier** (decided)

Types sit next to `fields` (coverage vs type stay separate values). **Do not** add a constructor argument — that would break every `New*Signer` / `New*Verifier`.

- **API:** post-`New*` setter on both, e.g. `SetStructuredFieldTypes(types)` (name TBD), returning `*Signer` / `*Verifier` for chaining if that matches local style.
- **Zero value:** `nil` map; first `;sf` canonicalize **fails closed** on sign and verify (missing setter is loud, not a silent Dictionary base).
- **Lifecycle:** set once after construct, before first sign/verify; document as immutable afterward (avoid races).
- **Handler / Client:** expose the same types without breaking those APIs (setter on the wrapper config or on the built signer/verifier the wrapper holds — follow existing patterns when implementing).

Not on `SignConfig` / `VerifyConfig`: keeps type next to coverage at the call site people already look at.

## Implementation sketch

1. New API file: kind enum or Dictionary/List/Item builders; lookup by component.
2. Unexported field on `Signer` / `Verifier` + post-`New*` setter (no ctor signature change).
3. `signatures.go`: canonicalize from signer/verifier type map; no `mergeSfKinds` / no `sfKind` on `field`.
4. `fields.go`: `AddStructuredField` (and any List/Item-named coverage helpers, if kept) only mark the component with `;sf` for Signature-Input / required coverage. They do not record Dictionary vs List vs Item. Fix godoc on helpers that currently read as sign-only (e.g. `AddQueryParam`) so they describe sign coverage and verify requirements.
5. Handler/Client: thread or set types without breaking existing constructors.
6. Tests: Dict/List/Item round-trips; ambiguous tokens; missing type fails both sides; **required Fields subset smaller than typed `;sf` set still verifies**; sign List vs verify Dictionary map fails.
7. Docs (method comments + one runnable Example; no new README section unless needed for the break):
   - Godoc on `AddStructuredField` / type-map / setter: coverage vs type are separate; fail closed if type missing.
   - Example showing both knobs, e.g.:

```go
fields := NewFields().AddStructuredField("example-list")
types := NewStructuredFieldTypes().AddList("example-list") // name TBD

signer, err := NewHMACSHA256Signer(key, NewSignConfig().SignCreated(false), *fields)
// ...
signer.SetStructuredFieldTypes(types)

verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetVerifyCreated(false), *fields)
// ...
verifier.SetStructuredFieldTypes(types)
```

   - `RELEASE-NEXT.md`: breaking note only if verify of `;sf` without a type map used to succeed (Dictionary-only era); migration = set types on signer and verifier.

## Out of scope

- Type on the wire; auto-detect; §2.1.2 `key`.
- Retaining kind-on-`Fields` from the parked WIP branch.
