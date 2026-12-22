# `git-bolt` v6.0.0 — Partition p07-frontier-cache

**Verdict: FIX_FIRST — functional correctness and regression-test coverage.**

I reviewed the five supplied source files statically. I identified one concrete portability defect and two regression-test defects that prevent the tests from establishing their intended properties.

I can assess functional correctness, portability, specification conformance, and defensive test quality, but not conduct vulnerability discovery or develop verification-bypass scenarios. Consequently, this is a scoped correctness verdict, not a security clearance.

## Findings summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P07-01 | Medium | `src/cache.rs` | Pack-index allocation can panic instead of gracefully disabling acceleration on 32-bit targets |
| P07-02 | Medium | `src/chain/cache.rs` | Lean frontier conformance test never publishes its intended baseline manifest |
| P07-03 | Medium | `src/chain/cache.rs` | Replay regression test has independent reasons to reject publication, making its negative assertion inconclusive |

---

## P07-01 — Pack-index allocation can panic on 32-bit targets

**Severity:** Medium  
**Location:** `src/cache.rs` — `PackInfo::parse_v2`, `parse_sorted_oids`

### Offending code

```rust
let n = usize::try_from(fanout[255]).ok()?;
let oid_bytes_len = n.checked_mul(oid_len)?;
```

Subsequently:

```rust
let mut oid_buf = vec![0u8; oid_bytes_len];
```

And in `parse_sorted_oids`:

```rust
Some(chunks.to_vec())
```

### Concrete failure mode

The multiplication checks whether the requested length fits in `usize`. That does not establish that the allocation is representable by Rust's `Vec`.

On a 32-bit target, a valid SHA-256 pack containing 67,108,864 objects has an OID table of 2,147,483,648 bytes. That length fits in `usize` but exceeds `isize::MAX`, which Rust uses as the allocation-size limit.

Consequently:

1. The checked multiplication succeeds.
2. The file-length validation can succeed.
3. Vector construction encounters a capacity overflow rather than returning `None`.
4. The optional cache parser fails to provide its documented graceful fallback.

Additionally, `chunks.to_vec()` allocates a second complete copy of the OID table while the first allocation remains live, unnecessarily increasing peak memory consumption.

### Minimal defensive fix

Use fallible reservation and read directly into the final typed OID vector, eliminating the intermediate copy.

For example:

```rust
fn read_oid_table<const N: usize>(
    file: &mut File,
    n: usize,
) -> Option<Vec<[u8; N]>> {
    let mut oids = Vec::<[u8; N]>::new();
    oids.try_reserve_exact(n).ok()?;
    oids.resize(n, [0u8; N]);
    file.read_exact(oids.as_flattened_mut()).ok()?;
    Some(oids)
}
```

Refactor `parse_sorted_oids` to validate a borrowed typed slice rather than cloning it.

At minimum, explicitly reject allocation lengths exceeding `isize::MAX` before vector construction:

```rust
if oid_bytes_len > isize::MAX as usize {
    return None;
}
```

The fallible, single-allocation implementation is preferable because it also reduces peak memory on 64-bit systems.

---

## P07-02 — Lean frontier conformance test never publishes its baseline manifest

**Severity:** Medium  
**Location:** `src/chain/cache.rs` — `frontier_lean_conformance::needs_replay_matches_lean_frontier_vectors`

### Offending code

```rust
// Publish an empty local Frontier cache so
// `Frontier::open(..., reuse=true)` loads it.
if let Some(f) = Frontier::open(&repo, Scope::Storage, false) {
    let _ = f.publish(None, std::iter::empty(), Vec::new());
}
```

However, `src/cache/frontier.rs`, `Frontier::open`, explicitly rejects that argument combination:

```rust
if !cfg!(any(unix, windows))
    || !super::enabled()
    || (!reuse && scope == super::Scope::Storage)
{
    return None;
}
```

### Concrete failure mode

1. The test initializes a fresh repository.
2. It calls `Frontier::open` with `Scope::Storage` and `reuse = false`.
3. The constructor unconditionally returns `None` for that combination.
4. The publication block never executes.
5. Subsequent test cases can obtain a newly constructed Frontier rather than loading the intended persisted baseline.

The test then manually supplies portions of the Frontier state:

```rust
if let Some(f) = &mut cache.backing {
    f.used = used_frontier;
}
```

Thus, the eleven vector assertions may still establish agreement with the manually constructed replay-predicate inputs. They do **not** establish that the intended persisted baseline was successfully published and reopened.

This is a deterministic test-fixture defect, not a demonstrated production replay defect.

### Minimal defensive fix

Use a supported constructor combination and make publication failure fatal to the test:

```rust
let f = Frontier::open(&repo, Scope::Storage, true)
    .expect("expected initial Frontier");

f.publish(None, std::iter::empty(), Vec::new())
    .expect("expected baseline Frontier publication");
```

Additionally, establish that persistence actually occurred:

```rust
assert!(
    repo.common_dir
        .join("bolt-frontier")
        .join("manifest")
        .is_file(),
    "baseline Frontier manifest was not published"
);
```

For stronger test isolation, separate the pure Lean replay-predicate conformance test from a dedicated manifest publication/reopening round-trip test.

---

## P07-03 — Replay regression test's negative publication assertion is inconclusive

**Severity:** Medium  
**Location:** `src/chain/cache.rs` — `frontier_lean_conformance::blob_cut_records_cuts_hit_and_persist_stamp_skips_when_needs_replay`

### Offending code

The test first opens a Frontier-backed operation:

```rust
let mut cache = DigestCache::for_hook(
    &repo,
    Scope::Storage,
    true,
);
```

It subsequently creates another Git object:

```rust
let extra_oid = repo
    .hash_object_write_oid(
        ObjKind::Blob,
        b"should-not-publish\n",
    )
    .unwrap();

cache.put_blob(extra_oid, [0x77u8; 32]);
```

Then it exercises the replay condition:

```rust
assert!(cache.needs_replay());
cache.persist_stamp();
```

Finally, it checks that the additional fact was not published:

```rust
assert_eq!(
    verify_cache.blob(&extra_oid),
    None,
    "un-replayed session must NOT seal facts into bolt-frontier"
);
```

### Concrete failure mode

The additional Git object is created **after** the Frontier's object-store snapshot has been captured.

`put_blob` independently records that input:

```rust
pub(super) fn put_blob(&mut self, oid: GitOid, dig: B3Digest) {
    self.record_input(&oid);
    self.blobs.insert(oid, BlobMemo::Computed(dig));
}
```

Frontier input recording can independently mark the operation as uncovered:

```rust
if !matches!(self.sources, Sources::Uncovered)
    && self.sources.check(
        &self.common,
        &self.seal,
        oid,
    ).is_none()
{
    self.sources = Sources::Uncovered;
}
```

Publication separately rejects uncovered sources and changed storage:

```rust
if matches!(self.sources, Sources::Uncovered) {
    return None;
}
```

```rust
if !self.seal_still_valid() {
    return None;
}
```

The negative observation therefore has multiple possible explanations. The test does not isolate the behavior of the `needs_replay()` publication guard it claims to cover.

The explicit assertion that `needs_replay()` returns true remains meaningful. The subsequent assertion about why publication did not happen is inconclusive.

### Minimal defensive fix

Create the additional blob before opening the operation whose publication behavior is being tested:

```rust
let extra_oid = repo
    .hash_object_write_oid(
        ObjKind::Blob,
        b"should-not-publish\n",
    )
    .unwrap();

let mut cache = DigestCache::for_hook(
    &repo,
    Scope::Storage,
    true,
);
```

Keep the object store unchanged throughout the remainder of that test operation.

Add a paired positive-control test using an equivalent fixture:

| Test condition | Expected publication |
|---|---|
| Unchanged store, covered inputs, no replay required | Additional fact published |
| Unchanged store, covered inputs, replay required | Additional fact not published |

This establishes that the tested predicate, rather than an unrelated fixture-state difference, determines the observed result.

---

## File-by-file review coverage

| File | Static correctness review | Result |
|---|---|---|
| `src/cache.rs` | Fingerprint representation, pack-index parsing, allocation arithmetic, reader primitives | P07-01 |
| `src/cache/copies.rs` | Duplicate-copy accounting, resource-budget arithmetic, raw-value comparison | No additional confirmed functional finding |
| `src/cache/catalog.rs` | Fact serialization, page-size arithmetic, catalog encoding and decoding | No additional confirmed functional finding |
| `src/cache/frontier.rs` | Version constants, lifecycle contracts, publication prerequisites | Relevant to P07-02 and P07-03 |
| `src/chain/cache.rs` | Memo representations, persistence lifecycle, regression fixtures | P07-02, P07-03 |

## Positive conformance observations

The supplied code consistently identifies the current Frontier format as GBFR v7:

```rust
const MAGIC: &[u8; 8] = b"GBFR\0\0\0\x07";
const CONTEXT: &str = "git-bolt verified frontier v7 b31";
```

The catalog page context is independently versioned:

```rust
const CONTEXT: &str = "git-bolt frontier page v7 b31";
```

The maximal encoded fact-size calculation also agrees with the supplied encoder:

| Component | Bytes |
|---|---:|
| Fact tag | 1 |
| H1 digest | 32 |
| b31 digest | 32 |
| Asserted gitlink count | 8 |
| Claim-set ID | 4 |
| Height | 2 |
| Legacy gitlink count | 8 |
| **Total** | **87** |

The resulting largest SHA-256 leaf page is:

```text
1 + 128 × (32 + 87) = 15,233 bytes
```

That fits within both the declared `PAGE_LIMIT` and the serialized `u16` page length.

These are static format-consistency observations, not evidence of end-to-end verification equivalence.

## Release recommendation

**FIX_FIRST**

Before treating this partition's correctness and regression coverage as release-ready:

1. Make pack-index allocation fallible and remove the duplicate OID-table allocation.
2. Correct the unreachable Frontier publication setup in the Lean conformance test.
3. Isolate the replay publication test from object-store lifecycle changes and add a positive control.
4. Execute the corrected tests on supported Windows, macOS, and Linux targets, including a 32-bit allocation-boundary test where applicable.

**Review limitations:** The assessment is based exclusively on the supplied source excerpts. I did not checkout the candidate commit, independently recompute either advertised BLAKE3 ID, execute Rust or Lean tests, or inspect the omitted Git, filesystem, Notebook, canonicalization, and command-dispatch implementations. The broader specification, crash-safety, security, and exit-code guarantees therefore remain unverified.