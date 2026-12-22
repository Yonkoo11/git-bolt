# git-bolt 6.0.0 — Independent migration compatibility review

**Partition:** Rust source review (`p02` / `p03`)  
**Files reviewed:** `src/index.rs`, `src/pins/policy.rs`  
**Review method:** Static inspection of the supplied source; no compilation or test execution.

I can review functional correctness, migration compatibility, serialization, diagnostics, and specification consistency. I can’t conduct the requested vulnerability hunt or provide security-bypass reproducers. The findings below are limited to non-security software defects and compatibility issues.

## Executive summary

The supplied implementation shows a substantially completed migration to `b31`, but several remnants of earlier designs remain in executable code, diagnostics, and documentation.

The most important migration-specific problem is that **the implementation still emits user-facing `b31:` identifiers that its own index query parser rejects**. Additionally, the intended retired-GBIX-v2 diagnostic is unreachable for many ordinary legacy shards because the reader applies v3 record-size requirements before examining the version byte.

There are also functional problems unrelated to digest computation, notably false-positive workflow rejection and inconsistent remote-path handling.

| Severity | Findings |
|---|---:|
| CRITICAL | Not assessed |
| HIGH | Not assessed |
| MEDIUM | 3 |
| LOW | 5 |
| **Total reported** | **8** |

Line references below refer to the supplied source listings.

---

# Findings

## 1. MEDIUM — User-facing `b31:` diagnostics are incompatible with the canonical `b3:` interface

**File:** `src/index.rs`  
**Lines:** 56–65, 83–85, 868–885, 1363–1369  
**Functions:** `IndexQuery::parse`, `IndexQuery::display_id`, `verify_candidate_commit`

### Evidence

The query parser recognizes the established external representation:

```rust
let stripped = raw.strip_prefix("b3:").unwrap_or(raw);
```

The display formatter likewise emits:

```rust
format!("b3:{}", self.prefix)
```

The unit test explicitly rejects the internal profile name as a query prefix:

```rust
assert!(IndexQuery::parse("b31:01234567").is_err());
```

However, `verify_candidate_commit` emits:

```rust
"untrusted index hint {} disagrees with b31:{}: {msg}"
```

and:

```rust
"untrusted index hint {oid_hex} computed b31:{} instead of b31:{}"
```

### Impact

A user receiving one of these diagnostics cannot copy the displayed identifier directly into the index lookup command.

This contradicts the stated Migration Bridge requirement that user-facing identifiers retain `b3:<52>`, with the format version carried by the final character.

It also unnecessarily exposes two different textual conventions for the same profile.

### Functional reproduction

Compare the reported identifier format with the existing `crockford_query_parsing_and_ref_predicates` test. The diagnostic emits precisely the textual prefix that the test requires the parser to reject.

### Minimal fix

Change both diagnostic format strings:

```diff
- "untrusted index hint {} disagrees with b31:{}: {msg}"
+ "untrusted index hint {} disagrees with b3:{}: {msg}"
```

```diff
- "untrusted index hint {oid_hex} computed b31:{} instead of b31:{}"
+ "untrusted index hint {oid_hex} computed b3:{} instead of b3:{}"
```

Retain `b31` when naming the internal algorithm or profile, but use `b3:` when rendering an identifier.

Ideally, provide a single typed display helper for complete external identifiers so individual error messages do not reconstruct the prefix manually.

**Confidence:** Confirmed directly from the supplied code.

---

## 2. MEDIUM — Retired GBIX v2 shards frequently produce the wrong migration diagnostic

**File:** `src/index.rs`  
**Lines:** 123–125, 159–174, 501–522  
**Functions:** `row_len`, `validate_shard`, `read_shard_blob_in`

### Evidence

The new shard width is:

```rust
fn row_len(fmt: ObjectFormat) -> usize {
    32 + fmt.oid_len()
}
```

The subprocess reader checks this width before reading the GBIX header:

```rust
let stride = row_len(fmt);
if size <= HEADER_LEN || !(size - HEADER_LEN).is_multiple_of(stride) {
    return Err(format!(
        "invalid index shard {shard_byte:02x} size {size} ..."
    ));
}
```

Only afterward does it inspect the version:

```rust
if hdr[4] == RETIRED_V2_VERSION {
    return Err(
        "retired GBIX v2 commit lookup index (pre-b31); \
         run `git bolt index update --rebuild` to rebuild for b31"
            .to_owned()
    );
}
```

By contrast, `validate_shard` identifies the retired version before checking the body width.

### Compatibility problem

The supplied description of the old v2 layout is:

```rust
digest[1..32] || oid
```

That gives the following record widths:

| Repository | v2 record | v3 record | One-row v2 blob including header |
|---|---:|---:|---:|
| SHA-1 | 51 bytes | 52 bytes | 59 bytes |
| SHA-256 | 63 bytes | 64 bytes | 71 bytes |

A normal one-row v2 shard therefore fails v3 divisibility before its version is examined.

The user receives a generic alignment error instead of the intended migration instruction.

For a v2 shard containing `n` records, the old body length happens to satisfy the new alignment requirement only when:

- SHA-1: `n` is divisible by 52.
- SHA-256: `n` is divisible by 64.

Consequently, the legacy diagnostic depends on the shard's population.

### Minimal fix

Reorder the checks in `read_shard_blob_in`:

1. Parse the Git batch header and reported object size.
2. Require enough bytes for the eight-byte GBIX header.
3. Read the header into the existing stack buffer.
4. Validate magic and identify the version.
5. Return the dedicated retired-version diagnostic when appropriate.
6. Validate the current profile, OID length, shard byte, and v3 body width.
7. Allocate and read the body.

This preserves the existing header-before-body allocation design.

### Regression tests

Exercise the actual Git blob-reading path, rather than exclusively testing `lookup_shard` with in-memory bytes.

Include:

| Format | Legacy record count | Expected diagnostic |
|---|---:|---|
| SHA-1 | 1 | Retired GBIX v2; rebuild |
| SHA-1 | 52 | Retired GBIX v2; rebuild |
| SHA-256 | 1 | Retired GBIX v2; rebuild |
| SHA-256 | 64 | Retired GBIX v2; rebuild |

The diagnostic should not depend on record count.

**Confidence:** Confirmed, assuming the documented v2 record layout.

---

## 3. MEDIUM — Valid workflow shell commands can be rejected as unsupported YAML flow mappings

**File:** `src/pins/policy.rs`  
**Lines:** approximately 369–401, 507–521, 609–643  
**Functions:** `contains_flow_uses_key`, `line_opens_flow`, `detect_unsupported_uses_syntax`

### Evidence

The scanner includes a raw substring backstop:

```rust
if (stripped.contains('{') || stripped.contains('['))
    && contains_flow_uses_key(stripped)
{
    return Err(
        "flow-collection `{ uses: ... }` is not supported; \
         use standard block `uses: owner/repo@<sha>`"
    );
}
```

`contains_flow_uses_key` scans the original text for a word boundary followed by `uses` and a colon. It does not distinguish a YAML mapping key from ordinary quoted scalar content.

### Functional reproducer

Consider an ordinary workflow step that prints a documentation example:

```yaml
name: Documentation

on: push

jobs:
  demonstrate:
    runs-on: ubuntu-latest
    steps:
      - run: 'echo "uses: {example}"'
```

The step contains no external action reference.

Nevertheless:

1. The line contains `{`.
2. The quoted shell command contains `uses:`.
3. The raw substring backstop matches.
4. The scanner reports an unsupported flow collection.

The same problem can affect documentation generators, logging commands, and scripts that manipulate workflow examples.

### Impact

Users can encounter policy-check failures while making entirely unrelated changes to shell commands.

The diagnostic is particularly confusing because it reports YAML flow syntax that does not exist as a YAML collection in the input.

### Minimal fix

Distinguish recognized, complete quoted scalar values from structural YAML collections before applying the flow-collection diagnostic.

For broader maintainability, use a YAML tokenization or event layer that distinguishes mapping keys, scalar contents, and flow delimiters. Retain an explicit supported-syntax policy above that layer.

Do not simply remove the scanner's existing rejection checks without replacing their intended behavior.

### Regression test

A normal quoted `run:` value containing a documentation example should parse successfully and produce zero `WorkflowPin` entries.

**Confidence:** Confirmed by tracing the supplied scanner.

---

## 4. LOW — Configured local remote paths lose meaningful whitespace

**File:** `src/index.rs`  
**Lines:** 1061–1094  
**Function:** `resolve_fetch_location`

### Evidence

Configured remote locations are read using:

```rust
Ok(out) if out.status.success() =>
    String::from_utf8_lossy(&out.stdout).trim().to_owned(),
```

`trim()` removes considerably more than Git's output record terminator. It removes leading and trailing Unicode whitespace.

### Functional reproducer

On a filesystem supporting trailing spaces in directory names, consider a configured local remote whose directory name ends in a space:

```text
../archives/project.git␠
```

Here `␠` represents a literal space belonging to the filename.

The configured remote and an otherwise equivalent directly supplied path can resolve differently because the configured form passes through `.trim()`.

### Impact

A valid Git remote can become unusable through `git bolt index fetch`, even though stock Git recognizes the configured path.

### Minimal fix

Remove only the output record terminator rather than trimming the entire value.

For example:

```rust
let text = String::from_utf8_lossy(&out.stdout);
let text = text.strip_suffix('\n').unwrap_or(&text);
let text = text.strip_suffix('\r').unwrap_or(text);
let raw = text.to_owned();
```

If remote discovery supports arbitrary native filesystem encodings, consider preserving native path bytes separately from URL strings.

**Confidence:** Confirmed whitespace transformation; practical impact depends on platform and filename.

---

## 5. LOW — Cross-source prefix ambiguity is attributed to the wrong source

**File:** `src/index.rs`  
**Lines:** 951–999  
**Function:** `lookup_index`

### Evidence

The source starts as:

```rust
let mut source = LookupSource::Index;
```

During a prefix lookup, index and notebook matches are combined:

```rust
distinct.insert(*idx_dig);
for (d, _) in nb_matches {
    distinct.insert(d);
}
```

When there is more than one distinct digest:

```rust
lookup = ShardLookup::Ambiguous(
    distinct.into_iter()
        .take(MAX_AMBIGUOUS_REPORTED)
        .collect()
);
```

The error subsequently identifies the source using:

```rust
"ambiguous BLAKE3 prefix {} in {}; matches include: {}"
```

with:

```rust
source.describe()
```

At this point `source` remains `LookupSource::Index`.

### Functional reproducer

A sufficiently populated local index and notebook can independently contain different commits sharing an abbreviated digest prefix.

When the index has one matching digest and the notebook supplies another, the diagnostic attributes both matches to `refs/bolt/index`.

### Impact

The user is directed toward the wrong data source when investigating the ambiguity. Rebuilding or inspecting the index may do nothing to explain the second match.

### Minimal fix

Track the origin of an ambiguity separately from the source of a successful resolution.

For example, emit:

```text
ambiguous BLAKE3 prefix ... across refs/bolt/index and local notebook
```

when both sources contribute distinct digests.

This does not require changing the public successful-resolution `LookupSource` enum.

**Confidence:** Confirmed directly from the supplied code.

---

## 6. LOW — Public lockfile documentation specifies a digest prefix rejected by the parser

**File:** `src/pins/policy.rs`  
**Lines:** 19–20, 106–112, 210–246  
**Items:** `LOCKFILE_HEADER`, `LockEntry::display_digest`, `parse_lockfile`

### Evidence

The v4 header documentation says:

```rust
/// Header line written at the top of `.bolt/pins.lock`
/// (v4: 4-column TSV with `b31:<52-crockford>`).
```

The parser documentation likewise says:

```rust
/// Parse a strict 4-column `# git-bolt-pins-v4` (`b31:<52>`) ...
```

But the actual parser requires:

```rust
let b3 = dig_col.strip_prefix("b3:").ok_or_else(|| {
    ...
})?;
```

The display helper also uses the correct external spelling:

```rust
DigestProfile::B31 =>
    format!("{}:b3:{}", self.scope.as_str(),
            to_crockford_32(&self.digest)),
```

### Impact

Someone implementing a lockfile producer from the Rust API documentation would generate incompatible v4 lockfiles.

This is a wire-format documentation error, not a cosmetic naming preference.

### Minimal fix

Document the external representation accurately:

```rust
/// Header for the v4 lockfile: four-column TSV using
/// `b3:<52-crockford>` with format-version nibble 1 (b31).
```

And:

```rust
/// Parse a four-column v4 lockfile (`b3:<52>`, b31 profile),
/// or a read-only three-column v3 (`b3:<52>`, frozen v0)
/// or v2 (`blake3:<64-hex>`, H1) lockfile.
```

The existing parser's use of `b3:` is consistent with the stated Migration Bridge design. The documentation should change, not the accepted textual prefix.

**Confidence:** Confirmed.

---

## 7. LOW — Index documentation describes obsolete record layouts and a removed extension mechanism

**File:** `src/index.rs`  
**Lines:** 40–45, 127–129, 467–471, 555–589, 746–747, 1322–1331

There are four related contradictions.

### 7.1. `IndexRow` describes v2 rather than v3

```rust
/// One decoded v2 commit-index shard record
/// (H3-only: `digest[1..32] || oid`).
```

Actual v3 encoding:

```rust
out.extend_from_slice(&r.digest);
out.extend_from_slice(r.oid.as_bytes());
```

The digest is now written in full.

### 7.2. The blob reader claims to validate a v2 header

```rust
/// ... the 8-byte `"GBIX"` v2
/// header BEFORE allocating the body ...
```

The implementation requires `SHARD_VERSION == 3` and actively retires v2.

### 7.3. The root-tree parser documents behavior opposite to its implementation

Documentation:

```rust
/// Non-`<00..ff>` entries (including non-UTF-8 or newline-bearing
/// filenames) are ignored by v1 readers as the forward-compatibility
/// extension point ...
```

Implementation:

```rust
return Err(BoltError::policy(format!(
    "unexpected entry {:?} in index root tree \
     (GBIX v3 allows flat <00..ff> shards only)",
    ...
)));
```

The unit test explicitly confirms the extension point was removed:

```rust
// GBIX v3 removed the phantom extension point:
// non-<00..ff> entries are rejected cleanly.
```

### 7.4. `update_index` still advertises an H3-only index

```rust
/// Build or incrementally update the canonical
/// 256-way sharded H3-only commit lookup index ...
```

The index format is otherwise identified as v3 carrying the `B31_PROFILE_BYTE`.

### Impact

These comments describe materially different wire formats and compatibility contracts. They can mislead maintainers, downstream API consumers, and implementers of external index readers.

### Minimal fix

Use a consistent description throughout:

```rust
/// One GBIX v3 b31 commit-index record:
/// `digest[0..32] || native_git_oid`.
```

For the root tree:

```rust
/// Parse the flat GBIX v3 root tree.
/// Only lowercase two-digit hexadecimal shard names are accepted,
/// and each entry must be a regular 100644 blob.
```

Use `b31` for the algorithm name and `b3:` for the external textual identifier.

**Confidence:** Confirmed.

---

## 8. LOW — The removed index extension mechanism leaves a permanently false state throughout the implementation

**File:** `src/index.rs`  
**Lines:** 559–561, 588–598, 754–765  
**Functions:** `parse_index_tree_ex`, `parse_index_tree`, `read_index_shards`, `update_index`

### Evidence

The parser initializes:

```rust
let has_extensions = false;
```

It is immutable and never changed.

All extension-like entries instead cause an error.

Nevertheless, the parser propagates:

```rust
Ok((shards, has_extensions))
```

and incremental update eligibility includes:

```rust
&& let Ok((shard_map, false)) =
    read_index_shards(repo, &idx_oid)
```

There is no successful path returning `true`.

### Impact

This is more than an unused local variable: the obsolete compatibility state is embedded in multiple function signatures and the incremental-update decision.

It suggests a distinction between two classes of successful index trees that no longer exists.

### Minimal fix

Collapse the parser interface to:

```rust
fn parse_index_tree(
    raw: &[u8],
    fmt: ObjectFormat,
) -> Result<BTreeMap<u8, GitOid>, BoltError>
```

Return the shard map directly from `read_index_shards`.

Then simplify incremental eligibility:

```rust
&& let Ok(shard_map) = read_index_shards(repo, &idx_oid)
```

And local lookup:

```rust
let mut shards = read_index_shards(repo, &idx_oid)?;
```

Remove `parse_index_tree_ex` unless another genuine extended parsing contract is required.

This is a meaningful simplification because it eliminates an obsolete format capability rather than merely changing style.

**Confidence:** Confirmed.

---

# Migration Bridge consistency assessment

## Lockfile profile dispatch

The supplied lockfile parser has a clear separation between the three historical formats.

| Lockfile | Columns | Textual representation | Decoder | Profile |
|---|---:|---|---|---|
| v4 | 4 | `b3:<52>` | `decode_crockford_32` | `B31` |
| v3 | 3 | `<scope>:b3:<52>` | `decode_crockford_32_v0` | `V3` |
| v2 | 3 | `<scope>:blake3:<64-hex>` | `decode_lower_hex::<32>` | `H1` |

The corresponding `LockEntry` retains:

```rust
pub profile: DigestProfile,
```

This is consistent with the stated migration architecture at the dispatch level.

However, I cannot establish from these two files alone whether the decoders enforce the intended version nibbles. Their definitions were not supplied.

## GBIX v3 writer

The writer in `src/index.rs` produces the following observable layout:

| Offset | Length | Value |
|---:|---:|---|
| 0 | 4 | ASCII `GBIX` |
| 4 | 1 | `03` |
| 5 | 1 | `B31_PROFILE_BYTE` |
| 6 | 1 | Native OID width |
| 7 | 1 | Shard byte |
| 8 | Remaining | Sorted, deduplicated records |

Record representation:

```text
digest[32] || native_git_oid[20 or 32]
```

Record widths are therefore:

- SHA-1: 52 bytes.
- SHA-256: 64 bytes.

The supplied encoder, decoder, and golden-byte unit test agree on this representation.

I cannot independently confirm the normative numeric profile byte because `B31_PROFILE_BYTE` is imported from an omitted module.

## Crockford representation

The required character-52 mapping, according to the supplied migration description, is:

| Last digest bit | Frozen v0 | Canonical v1 |
|---:|---|---|
| 0 | `0` | `1` |
| 1 | `g` | `h` |

The supplied files establish which decoder functions are called, but not their implementation.

The existing index tests primarily perform encoder-to-decoder round trips. Those tests demonstrate internal agreement, not independent conformance with the expected version-bit layout.

A complete compatibility review would need the actual Base32 implementation and independent expected strings from the KATs.

---

# Scope limitations and outstanding release checks

The following requested conclusions cannot be established from this partition.

| Requested assessment | Additional material required |
|---|---|
| Normative specification versus implementation | `SPEC.md` |
| Independent known-answer compatibility | `vectors/b31-kats.json` |
| Character-52 version-bit behavior | `src/base32.rs` |
| Frozen H3 versus b31 computation | Canonical hashing implementation |
| Legacy H1 computation | Legacy hashing implementation |
| `git bolt migrate` behavior | Migration implementation |
| Notebook storage and recovery | Notebook implementation |
| Cache persistence and compatibility | Cache implementation |
| Git native versus compatibility OID handling | Git repository and OID implementation |
| Lockfile serialization | Lockfile writer |
| End-to-end behavior | Buildable repository and integration tests |

In particular, support for both 20-byte and 32-byte native OIDs does **not**, by itself, demonstrate interoperability with:

```ini
[extensions]
    compatObjectFormat = sha256
```

or:

```ini
[extensions]
    compatObjectFormat = sha1
```

The supplied code consistently passes an `ObjectFormat` through its shard operations, but establishing compatibility requires checking how that format is discovered and how Git subprocess output is interpreted.

I would not report either compatibility or incompatibility with `extensions.compatObjectFormat` as a confirmed finding from these files alone.

---

# Recommended functional regression coverage

Before releasing the Migration Bridge, I would require at least the following compatibility tests.

| Test | Expected result |
|---|---|
| Canonical v1 identifier display | `b3:` prefix |
| Canonical v1 identifier diagnostic | Copyable into the index query parser |
| Frozen v0 lockfile read | Preserves legacy profile |
| Canonical v4 lockfile read | Preserves b31 profile |
| Legacy H1 lockfile read | Preserves H1 profile |
| v2 SHA-1 index shard migration | Dedicated rebuild diagnostic |
| v2 SHA-256 index shard migration | Dedicated rebuild diagnostic |
| v3 SHA-1 golden shard | Exact expected bytes |
| v3 SHA-256 golden shard | Exact expected bytes |
| Ordinary quoted workflow shell example | No external workflow pins |
| Index-plus-notebook ambiguity | Diagnostic names both sources |
| Configured local remote with meaningful spaces | Original pathname preserved |
| Native SHA-1 repository | End-to-end index round trip |
| Native SHA-256 repository | End-to-end index round trip |
| Supported dual-format Git repository | Native-format index interoperability |

These should supplement, rather than replace, the existing round-trip tests.

---

# Final verdict: **FIX_FIRST**

The reviewed code has concrete migration and functional compatibility defects. In particular, a migration release should not emit identifiers its own parser rejects, nor should it obscure the intended rebuild instructions for ordinary retired-format indexes.

The supplied partition is insufficient for a complete release certification.

### Findings sorted by severity

1. **MEDIUM** — `src/index.rs:868–885` — User-facing `b31:` diagnostics contradict the retained `b3:` interface and cannot be pasted back into the query parser.
2. **MEDIUM** — `src/index.rs:501–522` — Current-format record-size validation precedes version identification, obscuring retired-GBIX-v2 migration instructions.
3. **MEDIUM** — `src/pins/policy.rs:369–401, 609–643` — Ordinary quoted workflow shell commands can be falsely rejected as unsupported YAML flow mappings.
4. **LOW** — `src/index.rs:1061–1094` — Configured remote path normalization removes meaningful filename whitespace.
5. **LOW** — `src/index.rs:951–999` — Cross-source prefix ambiguity is incorrectly attributed solely to the index.
6. **LOW** — `src/pins/policy.rs:19–20, 210–246` — Public v4 lockfile documentation specifies the rejected `b31:` external prefix.
7. **LOW** — `src/index.rs:40–45, 467–471, 555–589, 746–747` — Obsolete v2/H3 record descriptions and extension rules contradict the actual v3 implementation.
8. **LOW** — `src/index.rs:559–598, 754–765` — Permanently false extension state unnecessarily complicates index parsing and incremental-update eligibility.