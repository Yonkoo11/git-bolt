# git-bolt 6.0.0 — Independent Migration Bridge Review

**Partition:** Rust implementation (`p02` or `p03`)  
**Review method:** Static inspection of the six supplied source files. No compilation or execution performed.  
**Verdict: `FIX_FIRST`**

I can review functional correctness, serialization, version interoperability, and specification consistency. I cannot conduct vulnerability discovery or provide exploit-oriented reproducers. The findings below are confined to ordinary functional and interoperability defects.

Neither `SPEC.md` nor the known-answer vectors were supplied, so specification conformance cannot be independently established. Likewise, the migration command, persistent-cache implementation, WAL, and Git subprocess implementation are outside the supplied material.

## Executive summary

The fundamental idea of encoding the format version in the unused four bits of the final Crockford symbol is sound. The supplied encoder and decoder implement that representation consistently by inspection.

However, the implementation contains a concrete binary profile identifier collision, an overstated compatibility guarantee, ordinary refname compatibility problems, and inconsistent user-facing version terminology.

| ID | Severity | Finding | Confidence |
|---|---|---|---|
| F01 | HIGH | `B31` and `H1` receive the same binary profile identifier | Confirmed API behavior; container impact unconfirmed |
| F02 | MEDIUM | Unqualified cross-object-format compatibility claim exceeds what the encoding guarantees | Confirmed |
| F03 | MEDIUM | Ordinary descriptive branch names can be rejected as malformed digest pins | Confirmed |
| F04 | LOW | Stamp diagnostic emits the obsolete/inconsistent `b31:` representation | Confirmed |
| F05 | LOW | Frozen-profile decoder describes a supported canonical version as unsupported | Confirmed |
| F06 | LOW | Public stamp-writer documentation describes the previous generation | Confirmed |
| F07 | LOW | Base32 byte-order regression test lacks an independent expected encoding | Confirmed test gap |

Line references below refer to the supplied excerpts.

---

## 1. HIGH — F01: Binary profile identifiers are not unique

**Location:** `src/canonical.rs:64–72, 142–147`

```rust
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
pub const B31_PROFILE_BYTE: u8 = 1;
```

The resulting registry is:

| Profile | Header token | Binary profile ID |
|---|---|---:|
| H1 | `blake3` | `1` |
| H3 | `blake3-v3` | `3` |
| B31 | `b31` | `1` |

The function's documentation explicitly calls this a binary container profile ID for `GBIX` v3 and `GBNB` v3.

### Functional reproducer

The following registry consistency assertion fails:

```rust
assert_ne!(
    DigestProfile::B31.byte_id(),
    DigestProfile::H1.byte_id(),
);
```

### Consequence

A generic serializer cannot round-trip all three `DigestProfile` variants through `byte_id()` alone. The mapping is not injective.

There is an important distinction between:

- A profile identifier unique across the profile registry.
- A profile identifier unique only within a particular container version.

The current API does not express that distinction.

The actual impact on persisted containers cannot be determined without the container readers and writers. If those containers deliberately permit only B31, the problem is primarily an incorrect registry abstraction rather than demonstrated on-disk incompatibility.

### Minimal fix

Choose one explicitly documented model:

1. Assign distinct binary identifiers to every supported profile; or
2. Make identifier encoding and decoding container-version-specific, and reject profiles that the particular container cannot represent.

Do not change identifiers already assigned by a published wire specification without defining the corresponding compatibility rules.

**Required regression:** Round-trip every supported `(container version, profile)` combination through the actual serializer and deserializer.

---

## 2. MEDIUM — F02: The cross-object-format compatibility guarantee is too broad

**Locations:**

- `src/canonical.rs:189–192`
- `src/canonical.rs:405–425`
- `src/canonical.rs:544–549`
- `src/chain/hash.rs`, `legacy_gitlink_target`
- `src/chain/hash.rs`, `walk_tree`

The documentation for the B31 canonical commit builder states:

```rust
/// and legacy `bolt-*`/`signet-*` headers, ensuring 100% parity with stock Git
/// `extensions.compatObjectFormat` and forward compatibility across future tokens and Git signature formats.
```

But the tree representation explicitly distinguishes native SHA-1 and SHA-256 gitlinks:

```rust
pub const GITLINK_TAG_LEGACY_SHA1: u8 = 0x01;
pub const GITLINK_TAG_LEGACY_SHA256: u8 = 0x03;
```

The distinction is preserved by serialization:

```rust
Self::LegacySha1(sha1) =>
    (GITLINK_TAG_LEGACY_SHA1, sha1),

Self::LegacySha256(sha256) =>
    (GITLINK_TAG_LEGACY_SHA256, sha256),
```

### Functional reproducer

Consider equivalent logical repository snapshots containing a submodule for which no canonical B31 measurement is available.

Their serialized gitlink targets are:

```text
SHA-1 representation:   01 || <20 native OID bytes>
SHA-256 representation: 03 || <32 native OID bytes>
```

These are necessarily different canonical tree inputs.

Removing `mergetag` and signature headers from commit canonicalization does not eliminate that difference in the supplied tree digest.

### Consequence

The implementation does not establish unconditional cross-object-format identity for trees containing unresolved native gitlinks.

That is not necessarily a defect in the gitlink encoding itself. Keeping the native types distinct is internally consistent. The defect is the unconditional compatibility promise.

### Minimal fix

Qualify the compatibility guarantee:

> B31 commit-header canonicalization excludes object-format-dependent headers. Cross-object-format identity additionally requires equivalent canonical parent and tree measurements, including equivalent B31 measurements for format-dependent gitlinks.

Add interoperability fixtures covering:

| Repository contents | Expected comparison |
|---|---|
| Ordinary files and directories | Equivalent canonical measurements |
| Equivalent commits with format-specific signatures | Equivalent canonical measurements |
| Equivalent merge commits with rewritten `mergetag` | Equivalent canonical measurements |
| Submodules with shared B31 measurements | Equivalent canonical measurements |
| Unresolved native gitlinks | Explicitly format-dependent behavior |

Actual behavior with stock Git's compatibility extension still requires integration testing against the supported Git versions.

---

## 3. MEDIUM — F03: Ordinary descriptive branch names are rejected as pins

**Location:** `src/hex.rs:181–192, 263–282`

The implementation states:

```rust
// Require a digit (or >= 32 non-hyphenated alnum chars) so descriptive branch names
// like `feat/b3-cleanup` or `b3-fast-walk` are allowed while digest typos fail closed.
```

However, the classifier accepts an eight-character alphanumeric segment containing any digit as digest-shaped.

### Functional reproducer

Ordinary development branch names such as:

```text
refs/heads/b3-release2026
refs/heads/feature/b3-support2026
refs/heads/b3-migration2
```

are classified as malformed digest pins rather than unpinned branch names.

For example:

```rust
assert_eq!(
    extract_digest_pin_from_refname(
        "refs/heads/b3-release2026"
    ),
    Ok(None),
);
```

This assertion fails against the supplied implementation.

### Consequence

The new branding can interfere with ordinary development workflows that use `b3-` as a descriptive branch prefix.

The existing tests explicitly establish that ordinary branch names should continue working, but cover only examples without sufficiently long digit-containing descriptive segments.

### Minimal fix

Specify the reserved refname grammar explicitly, including whether descriptive `b3-` namespace components are reserved.

Keep recognition of explicit digest-bound syntax separate from classification of ordinary branch namespaces. Add ordinary release, migration, and feature branch names to the regression corpus alongside the existing malformed-pin tests.

If these names are intentionally reserved, document that restriction as a compatibility constraint rather than claiming ordinary descriptive branch names are generally accepted.

---

## 4. LOW — F04: Stamp diagnostics use the wrong user-facing digest prefix

**Location:** `src/chain/stamp.rs:165–176`

```rust
"bolt-links g mismatch for {} {}: header b31:{} on {}, computed b31:{}",
```

The Migration Bridge's stated external representation is:

```text
b3:<52>
```

The canonical formatter agrees:

**`src/canonical.rs:82–95`**

```rust
Self::B31 | Self::V3 => "b3:",
```

Other diagnostics in `src/chain/links.rs` also use `b3:`.

### Consequence

The stamp path prints identifiers in a different notation from the rest of the application. A user copying that diagnostic obtains an identifier inconsistent with the documented external format.

### Minimal fix

```diff
- "bolt-links g mismatch for {} {}: header b31:{} on {}, computed b31:{}",
+ "bolt-links g mismatch for {} {}: header b3:{} on {}, computed b3:{}",
```

Preferably, route all digest diagnostics through `DigestProfile::format_digest` or an equivalent typed display implementation.

The algorithm token `b31` and presentation prefix `b3:` should remain separate concepts.

---

## 5. LOW — F05: A supported version is reported as unsupported

**Location:** `src/base32.rs:126–150`

The version-specific decoder uses:

```rust
return if ver == B3_FORMAT_V0 {
    Err(format!(
        "b3 format version 0 (pre-6.0, final char {last:?}); expected version {expected} ..."
    ))
} else {
    Err(format!(
        "unsupported b3 format version {ver} ..."
    ))
};
```

### Functional reproducer

```rust
let current = to_crockford_32(&[0u8; 32]);
let err = decode_crockford_32_v0(&current).unwrap_err();
```

The error describes version `1` as unsupported.

Version `1` is, of course, the current canonical version of the software. It is supported, but inappropriate for this particular decoder.

### Consequence

Migration diagnostics can incorrectly suggest that an engineer needs a different software version rather than explaining that the supplied identifier belongs to a different profile.

### Minimal fix

Distinguish known-but-unexpected versions from unknown versions.

For example:

```text
b3 format version mismatch: expected 0 (H3), got 1 (B31)
```

Reserve:

```text
unsupported b3 format version 2
```

for genuinely unrecognized versions.

---

## 6. LOW — F06: Stamp-writer documentation describes the old generation

**Location:** `src/chain/stamp.rs:82–84`

```rust
/// Build an authorized new v3 candidate without moving a ref. Returns the input
/// ID for an already current v3 commit, a non-commit or a signed object.
pub fn add_blake3_headers_to_commit(...)
```

This contradicts the writer's actual purpose and the module-level documentation:

```rust
//! The only stamp writer. Historical overlays are read and checked, never emitted.
```

The emitted record uses `B31_TOKEN`.

The distinction matters because frozen V3 is a recognized historical format with different canonicalization rules. It is not simply an alternative spelling of B31.

### Minimal fix

```rust
/// Build a new B31-stamped commit without moving a ref.
/// Returns the input ID when the commit already carries a verified
/// current B31 stamp, is not a commit, or is signed.
```

An additional stale description appears in `src/chain/links.rs`:

```rust
/// Single authoritative v3 link-coverage summary for a commit.
```

That description should identify B31 coverage, consistent with `LinkReport`.

These are meaningful API documentation defects during a migration between two simultaneously supported profiles.

---

## 7. LOW — F07: The Base32 byte-order regression test is not independent

**Location:** `src/base32.rs`, `crockford_bijection_and_known_vectors`, approximately lines 216–228.

```rust
// Non-palindromic ascending bytes verify MSB-first big-endian bit order.
```

The test constructs a nonuniform input, encodes it, and checks that the decoder reconstructs the input.

That establishes round-trip consistency. It does not independently establish the specified byte or bit order. An encoder and decoder using the same incorrect ordering could still pass.

The all-zero and all-one known-answer vectors do not distinguish these orderings either.

### Minimal fix

Include an independently calculated nonuniform known-answer vector.

For example:

```rust
#[test]
fn crockford_independent_msb_first_vector() {
    let mut bytes = [0u8; 32];
    bytes[..5].copy_from_slice(&[
        0x01, 0x23, 0x45, 0x67, 0x89,
    ]);
    bytes[31] = 0x01;

    let v0 = format!("04hmasw9{}g", "0".repeat(43));
    let v1 = format!("04hmasw9{}h", "0".repeat(43));

    assert_eq!(to_crockford_32_v0(&bytes), v0);
    assert_eq!(to_crockford_32(&bytes), v1);

    assert_eq!(
        decode_crockford_32_any(&v0).unwrap(),
        (bytes, 0)
    );
    assert_eq!(
        decode_crockford_32_any(&v1).unwrap(),
        (bytes, 1)
    );
}
```

The first five bytes independently establish the first eight symbols, and the final input bit distinguishes the upper half of the last-symbol alphabet.

This is a test coverage deficiency, not evidence that the present encoder produces incorrect byte ordering.

---

## What appears correct in the supplied implementation

The following functional properties are supported by static inspection.

### Base32 representation

The implementation correctly distinguishes the final digest bit from the format nibble:

| Final digest bit | Version | Symbol value | Character |
|---:|---:|---:|---|
| 0 | 0 | 0 | `0` |
| 1 | 0 | 16 | `g` |
| 0 | 1 | 1 | `1` |
| 1 | 1 | 17 | `h` |

The representation carries exactly:

```text
51 × 5 + 1 = 256 digest bits
             + 4 version bits
             = 260 bits
```

The supplied encoder and decoder agree with this layout.

### Typed digest formatting

The following functions consistently use the intended external representation:

- `B31Digest::to_crockford`
- `H3Digest::to_crockford`
- `CommitDigestPin::display`
- `TreeDigestPin::display`
- `DigestProfile::format_digest`

### Canonicalization generation differences

The supplied canonical commit dispatcher explicitly distinguishes the three generations:

| Header category | H1 | Frozen H3 | B31 |
|---|---|---|---|
| Native `tree` and `parent` | Replaced | Replaced | Replaced |
| Standard signature headers | Omitted | Omitted | Omitted |
| `mergetag` | Retained | Retained | Omitted |
| `bolt-links blake3-v3` | Retained | Omitted | Omitted |
| Other `bolt-links` algorithms | Retained | Retained | Omitted |

This matches the migration architecture described in the supplied comments. Historical byte-for-byte equivalence still requires the original historical vectors.

### Prefix representation

For prefix lengths below 52, the version nibble is not present. Treating those prefixes as digest-bit ranges is consistent with the encoding.

At length 52, `decode_crockford_prefix` explicitly requires B31. That is consistent with its documented contract, which specifically references `to_crockford_32`, rather than a generic multi-profile prefix decoder.

---

## Release-critical evidence not supplied

The following questions cannot be answered from this partition alone:

| Question | Required additional material |
|---|---|
| Does the binary profile ID collision affect persisted data? | GBIX/GBNB readers, writers, and format specifications |
| Are frozen H3 measurements byte-for-byte compatible with 5.0/5.1? | Historical canonicalization implementation and independent vectors |
| Are the stated migration semantics implemented correctly? | Migration command and associated integration tests |
| Are interrupted migrations recoverable? | Migration transaction and recovery implementation |
| Are WAL and checksum formats implemented correctly? | Persistent-cache serialization and recovery code |
| Do ordinary SHA-1 and SHA-256 repositories retain equivalent B31 measurements? | Git adapter and compatibility integration fixtures |
| Does the Rust implementation conform to the normative specification? | `SPEC.md` and `vectors/b31-kats.json` |

The absence of these files is not itself a finding against the implementation, but it prevents an unconditional release recommendation.

---

# Final verdict: `FIX_FIRST`

The version-nibble representation itself does not need redesign. The immediate work is to resolve the profile registry contract, establish the actual boundaries of object-format interoperability, and make user-facing behavior consistent with the Migration Bridge's stated compatibility promises.

**Findings, sorted by severity:**

1. **HIGH — F01:** B31 and H1 share binary profile identifier `1`; establish an unambiguous serialization contract before freezing container formats.
2. **MEDIUM — F02:** The unconditional compatibility claim does not account for format-dependent unresolved gitlinks.
3. **MEDIUM — F03:** The refname heuristic rejects ordinary descriptive development branches.
4. **LOW — F04:** Stamp diagnostics emit `b31:` instead of the specified `b3:` representation.
5. **LOW — F05:** The historical decoder misleadingly calls supported version `1` unsupported.
6. **LOW — F06:** Stamp and coverage API documentation incorrectly identifies B31 behavior as frozen V3 behavior.
7. **LOW — F07:** Base32 regression tests need an independent, nonuniform byte-order known-answer vector.

**Release recommendation:** Fix or explicitly resolve F01–F03 before declaring the Migration Bridge's interoperability contract stable. The remaining findings are straightforward release-quality corrections.