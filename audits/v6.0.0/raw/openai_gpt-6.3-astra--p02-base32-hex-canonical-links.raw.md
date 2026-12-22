# git-bolt v6.0.0 — Partition p02 review

**Partition:** `p02-base32-hex-canonical-links`  
**Candidate:** `6287c845680ca3a85563d9118d48251deb2eac78`  
**Review method:** Static inspection of the eight supplied Rust source files.  
**Functional-conformance verdict:** **FIX_FIRST**

I can review functional correctness, serialization consistency, public API contracts, and specification interoperability. I can’t conduct the requested targeted vulnerability-discovery audit or provide security-bypass triggers. The verdict below is consequently limited to functional conformance, not security clearance.

The supplied material also excludes `SPEC.md`, `LEGACY.md`, the Lean model, golden vectors, and several implementation dependencies. Direct parity with those artifacts cannot be established from this partition alone.

## Findings summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P02-001 | Medium | `src/chain/parse.rs` | Aggregate classification and named-record support have inconsistent semantics |
| P02-002 | Low | `src/chain/parse.rs` | Public parser contract identifies returned `b31` records as frozen H3 records |
| P02-003 | Low | `src/canonical.rs` | Binary profile documentation conflates the GBIX numeric identifier with the GBNB profile marker |
| P02-004 | Low | `src/chain/stamp.rs` | Public migration writer documents the wrong output generation |

## P02-001 — Aggregate classification and named-record support have inconsistent semantics

**Severity:** Medium  
**Location:** `src/chain/parse.rs` — `ParseView`, `parse_commit_detailed`, `classify_parsed_commit`

### Offending code

The parser documents aggregate support:

```rust
/// Under `ParseView::Both`, `class` reflects aggregate support across both header families
```

However, classification receives only the legacy header state and the presence of unknown algorithms:

```rust
match classify_parsed_commit(
    tree_parents,
    first_bolt_err,
    st,
    !unknown_algorithms.is_empty()
) {
```

The classification itself uses:

```rust
None if st.parent_claims.is_empty() && st.gitlinks.is_empty() => {
    if has_unknown_algos {
        CommitClassOid::Unsupported
    } else {
        CommitClassOid::Plain
    }
}
```

The successfully parsed `records` collection is not an input to this classification.

### Concrete functional failure mode

A library consumer using `parse_commit_links_oid` receives two independently derived descriptions of the same commit:

- A `CommitClassOid` derived primarily from historical positional headers.
- A collection of supported canonical `b31` observations.

The documented aggregate interpretation of the first result is therefore unreliable. In particular, a commit containing a supported named observation can receive a classification that does not communicate that support.

This affects the correctness of consumers that use the public classification API to produce profile inventories, migration summaries, or compatibility reports.

### Minimal defensive fix

Make the two classifications explicitly independent rather than overloading the historical enum.

Document `ParsedCommitOid::class` as the historical positional-header classification, including its unknown-algorithm fallback, and expose named-record support separately.

For example:

```rust
pub enum NamedObservationSupport {
    None,
    B31,
    UnknownOnly,
    B31WithUnknownCompanions,
}
```

Alternatively, retain the existing return type and document that callers must independently inspect `records` and `unknown_algorithms`.

Add classification contract tests covering historical-only, canonical-only, mixed-generation, and supported-plus-unknown observation sets. Preserve existing verification policy independently of this reporting change.

## P02-002 — Public parser contract identifies `b31` records as H3

**Severity:** Low  
**Location:** `src/chain/parse.rs` — `parse_commit_links_oid`; `src/chain/links.rs` — `parse_line`

### Offending code

```rust
/// Validate both families in one pass. The first result retains the legacy
/// positional H1 fields; the second contains all named H3 records.
pub fn parse_commit_links_oid(
    raw: Vec<u8>,
    fmt: ObjectFormat
) -> Result<(ParsedCommitOid, Vec<LinkRecord>), ChainError>
```

The actual record type contains `B31Digest`:

```rust
type Pair = (GitOid, B31Digest);
```

Frozen H3 records are expressly excluded:

```rust
if token == LINKS_TOKEN.as_bytes() {
    // Frozen 5.0/5.1 `blake3-v3` record: handled separately by `legacy_v3`, never treated as `b31`.
    return Ok(());
}
```

### Concrete functional failure mode

An independent library integrator implementing a migration inventory according to the public API documentation would expect the returned `Vec<LinkRecord>` to enumerate historical H3 observations.

The function instead returns canonical `b31` observations and does not return frozen H3 observations.

That is a substantive migration API contract discrepancy, not merely an obsolete internal comment.

### Minimal defensive fix

Replace the public documentation with:

```rust
/// Parse historical positional H1 headers and canonical `b31` named
/// observations in one pass.
///
/// The first result retains the historical positional H1 classification.
/// The second contains only canonical `bolt-links b31` records.
///
/// Frozen `bolt-links blake3-v3` observations are handled separately
/// by the read-only `legacy_v3` implementation and are not returned here.
```

Apply the same terminology to `parse_link_records` and the module-level documentation in `src/chain/mod.rs`.

## P02-003 — Binary profile documentation conflates GBIX and GBNB identifiers

**Severity:** Low  
**Location:** `src/canonical.rs` — `DigestProfile::byte_id`, `B31_PROFILE_BYTE`

### Offending code

```rust
/// Binary container profile ID byte (`GBIX` v3 / `GBNB` v3).
pub const fn byte_id(self) -> u8 {
    match self {
        Self::B31 => B31_PROFILE_BYTE,
        Self::V3 => 3,
        Self::H1 => 1,
    }
}
```

And:

```rust
/// Binary container profile ID byte for `b31` (`GBIX` v3 / `GBNB` v3).
pub const B31_PROFILE_BYTE: u8 = 4;
```

The release description specifies different representations:

| Container | Canonical profile representation |
|---|---|
| GBIX v3 | Numeric byte `4` |
| GBNB v3 | Four bytes `b"b31\0"` |

### Concrete functional failure mode

An independent implementation using these exported definitions as the binary-format contract could serialize a one-byte numeric profile identifier where the Notebook format expects a four-byte ASCII marker.

The resulting implementation would not interoperate with the described GBNB v3 format.

The supplied partition does not include the Notebook codec, so this is a confirmed documentation inconsistency against the supplied release description, not a confirmed on-disk writer defect.

### Minimal defensive fix

Make each representation explicit:

```rust
/// Numeric profile identifier used by GBIX v3.
pub const B31_PROFILE_BYTE: u8 = 4;

/// Four-byte profile marker used by GBNB v3.
pub const B31_NOTEBOOK_PROFILE: &[u8; 4] = b"b31\0";
```

If the Notebook marker already has a dedicated definition elsewhere, reference that definition rather than introducing another constant.

Update `DigestProfile::byte_id` to document only the containers that actually consume the numeric representation.

## P02-004 — Public migration writer documents the wrong output generation

**Severity:** Low  
**Location:** `src/chain/stamp.rs` — `add_blake3_headers_to_commit`

### Offending code

```rust
/// Build an authorized new v3 candidate without moving a ref. Returns the input
/// ID for an already current v3 commit, a non-commit or a signed object.
pub fn add_blake3_headers_to_commit(
    repo: &mut GitRepo,
    oid: &GitOid
) -> Result<GitOid, ChainError>
```

The implementation constructs canonical `b31` records:

```rust
let record = LinkRecord::new(
    (parsed.tree, B31Digest::from_bytes(tree_bytes)),
    parent_pairs,
    gitlinks
)?;
```

The record encoder emits:

```rust
write!(
    line,
    "bolt-links {B31_TOKEN} {} t={}:{}",
    fmt.as_str(),
    self.tree.0.to_hex(),
    self.tree.1.to_crockford()
).unwrap();
```

Where:

```rust
pub const B31_TOKEN: &str = "b31";
```

### Concrete functional failure mode

A downstream library consumer selecting this API based on its documented output generation would reasonably expect it to construct frozen v3-compatible candidates.

Instead, it constructs canonical `b31` candidates. In a release whose principal compatibility guarantee is that historical v3 artifacts remain read-only, the distinction is part of the functional API contract.

### Minimal defensive fix

Replace the public documentation with:

```rust
/// Build an authorized canonical `b31` candidate without moving a ref.
///
/// Returns the input ID for an already-current canonical `b31` commit,
/// a non-commit object, or a signed object that is not to be re-signed.
///
/// Historical H1 and frozen v3 observations are not emitted by this writer.
```

Retain the existing public symbol if API stability requires it. An explicitly named `add_b31_headers_to_commit` alias would also improve migration clarity.

## Functional serialization observations

The supplied code establishes the following representation-level behavior. These are static observations, not executed test results or security conclusions.

| Property | Supplied implementation |
|---|---|
| Crockford alphabet | 32 lowercase symbols excluding `i`, `l`, `o`, `u` |
| Digest length | 32 bytes |
| Encoded length | 52 symbols |
| Digest bit ordering | MSB-first |
| Final-symbol digest contribution | Highest bit of symbol 52 |
| Version contribution | Lowest four bits of symbol 52 |
| Frozen v0 terminal symbols | `0`, `g` |
| Canonical v1 terminal symbols | `1`, `h` |
| Canonical commit context | `git-bolt 2026-12-21 commit b31` |
| Canonical gitlink assertion tag | `0x04` |
| Historical asserted gitlink tag | `0x02` |
| Canonical named-record token | `b31` |
| Frozen named-record token | `blake3-v3` |
| Canonical binary numeric profile | `4` |

The supplied candidate identifiers are also consistent with the stated terminal-symbol convention:

- Canonical candidate ID ends in `1`, indicating v1.
- Frozen candidate ID ends in `0`, indicating v0.
- Previous release tag ends in `0`, indicating v0.

This confirms only their encoded version classification, not the underlying digest measurements.

## Outstanding specification-conformance work

The following evidence would be necessary to complete an independent functional interoperability assessment:

| Required artifact | Unresolved assessment |
|---|---|
| `SPEC.md` | Exact canonical byte grammar and accepted input domain |
| `LEGACY.md` | Frozen historical byte-for-byte compatibility |
| `vectors/b31-kats.json` | Independent expected canonical bytes and digests |
| `lean/GitBolt/Canonical.lean` | Formal model correspondence |
| `src/chain/legacy_v3.rs` | Historical measurement behavior |
| `src/chain/hash.rs` | Object hashing and gitlink measurement correspondence |
| `src/chain/verify.rs` | Verification-report semantics |
| `src/git*` | Native object-format parsing correspondence |
| `src/index.rs`, `src/notebook*` | Actual binary profile field representations |

## Overall verdict

**FIX_FIRST — functional and public API conformance.**

The most important correction is **P02-001**, because the public classification semantics are not aligned with the distinction between historical positional observations and canonical named observations.

The remaining three findings concern externally meaningful migration and binary-format contracts. Correcting them before publishing `6.0.0` would reduce the likelihood that independent implementations or downstream Rust consumers implement the wrong profile behavior.

No claim of complete security verification, Lean/KAT parity, historical digest preservation, or release readiness is made from this partition alone.