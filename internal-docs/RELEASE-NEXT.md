# Release notes draft (unreleased)

Accumulator for the next httpsign release. Move into `RELEASE-vX.Y.Z.md` when tagging.

---

## Structured Fields List / Item (`;sf`) — #62

`StructuredFieldTypes` declares the out-of-band Dictionary / List / Item type for RFC 9421 §2.1.1. Set it on the `Signer` and `Verifier` with `SetStructuredFieldTypes` after `New*` (no constructor change).

`Fields.AddStructuredField` only marks coverage with `;sf`. It does not choose the type.

### Breaking: `;sf` requires an explicit type map

RFC 9421 §2.1.1 puts only the `;sf` flag on the wire. Dictionary vs List vs Item is application knowledge and **must** be known to serialize the component; the library cannot infer it safely from the header bytes.

**Before:** a covered `;sf` component was always canonicalized as a **Dictionary**.

**After:** sign and verify **fail closed** unless `SetStructuredFieldTypes` supplies Dictionary, List, or Item for that component (match name plus `req` / `tr` when used).


| Callers who… | Action |
|--------------|--------|
| Sign/verify `;sf` as Dictionary | `types := NewStructuredFieldTypes().AddDictionary("hdr")` then `signer.SetStructuredFieldTypes(types)` (and the same on the verifier) |
| Use List or Item | `.AddList("hdr")` / `.AddItem("hdr")` on both sides |
| Only require a subset of covered components | Keep a smaller verifier `Fields`; still put **every** wire `;sf` name in the type map |

Coverage (`Fields`) and type (`StructuredFieldTypes`) stay separate: requiring a header does not imply its SF type, and typing a header does not make it required.
