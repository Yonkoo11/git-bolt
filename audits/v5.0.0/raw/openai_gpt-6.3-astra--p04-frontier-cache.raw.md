I can review the supplied partition for ordinary functional correctness, performance-contract conformance, and regression-test quality. I can’t conduct targeted vulnerability discovery or develop verification-bypass scenarios against the release candidate.

The following findings are based on static inspection of the five supplied source files. I have not compiled or executed the candidate.

## Findings summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P04-001 | Medium | `src/chain/cache.rs` | Prefetch absorption does not satisfy the advertised `O(1)` complexity contract |
| P04-002 | Low | `src/chain/cache.rs` | Lean conformance test's Frontier publication setup is unreachable |
| P04-003 | Low | `src/chain/cache.rs` | Stamp-persistence regression test has an independent reason for publication failure |

---

## P04-001 — Medium — Prefetch absorption is not generally `O(1)`

**Location:** `src/chain/cache.rs` — `DigestCache::absorb_prefetched`

**Offending code:**

```rust
if self.backing.is_some() {
    for oid in blobs.keys() {
        self.record_input(oid);
    }
    for oid in trees.keys() {
        self.record_input(oid);
    }
}
```

Additionally:

```rust
if self.blobs.is_empty() {
    self.blobs = blobs;
} else {
    self.blobs.reserve(blobs.len());
    self.blobs.extend(blobs);
}
if self.trees.is_empty() {
    self.trees = trees;
} else {
    self.trees.reserve(trees.len());
    self.trees.extend(trees);
}
```

### Concrete failure mode

The release description advertises `O(1)` prefetch absorption. The implementation achieves constant-time ownership transfer only under restricted conditions.

1. A parallel cold walk produces prefetched blob and tree maps.
2. The receiving `DigestCache` has Frontier backing.
3. `absorb_prefetched` iterates over every incoming key to call `record_input`.
4. Even when both destination maps are empty, the complete operation therefore performs at least linear work in the number of incoming entries.
5. If either destination map is nonempty, the corresponding `extend` also performs element-by-element insertion.

For `B` prefetched blobs and `T` prefetched trees:

| Destination state | Frontier backing | Absorption work |
|---|---|---|
| Empty | No | `O(1)` ownership transfer |
| Empty | Yes | At least `O(B + T)` |
| Nonempty | No | Generally linear in incoming entries |
| Nonempty | Yes | Additional input-recording work plus map merging |

The distinction is material for the multi-million-object repositories explicitly targeted by this release.

### Minimal defensive fix

Correct the complexity contract to distinguish map adoption from the full absorption operation:

```rust
/// Adopts prefetched maps in O(1) when the corresponding
/// destination maps are empty.
///
/// Frontier-backed operations additionally record every incoming
/// object. Nonempty destination maps require element-wise merging.
```

If constant-time absorption is a hard release requirement, account for input recording separately during the prefetch pipeline and retain the required recording semantics.

Add performance measurements covering all four combinations of empty/nonempty destination maps and enabled/disabled Frontier backing.

**Confidence:** High.

---

## P04-002 — Low — Lean conformance test's Frontier publication setup is unreachable

**Location:** `src/chain/cache.rs` — `frontier_lean_conformance::needs_replay_matches_lean_frontier_vectors`

**Related location:** `src/cache/frontier.rs` — `Frontier::open`

**Offending code:**

```rust
// Publish an empty local Frontier cache so `Frontier::open(..., reuse=true)` loads it.
if let Some(f) = Frontier::open(&repo, Scope::Storage, false) {
    let _ = f.publish(None, std::iter::empty(), Vec::new());
}
```

However, `Frontier::open` explicitly contains:

```rust
if !cfg!(any(unix, windows))
    || !super::enabled()
    || (!reuse && scope == super::Scope::Storage)
{
    return None;
}
```

### Concrete failure mode

1. The test initializes a temporary repository.
2. It calls `Frontier::open` with `Scope::Storage` and `reuse = false`.
3. The expression `!reuse && scope == super::Scope::Storage` evaluates to `true`.
4. `Frontier::open` returns `None`.
5. The test silently skips its publication block.
6. Subsequent test iterations can obtain newly constructed Frontier instances rather than loading the intended persisted fixture.

The test may still successfully evaluate its synthetic Lean vectors, but it does not establish the persisted-cache precondition described by its setup comment.

### Minimal defensive fix

Use a supported opening configuration and make fixture creation mandatory:

```rust
let f = Frontier::open(&repo, Scope::Storage, true)
    .expect("expected Frontier backing for test fixture");

f.publish(None, std::iter::empty(), Vec::new())
    .expect("expected empty Frontier publication");

assert!(
    repo.common_dir.join("bolt-frontier/manifest").is_file(),
    "expected persisted Frontier manifest"
);
```

If the test is intended exclusively to check the in-memory decision predicate, remove the unnecessary publication setup and document that narrower scope instead.

**Confidence:** High.

---

## P04-003 — Low — Stamp-persistence regression test does not isolate its asserted behavior

**Location:** `src/chain/cache.rs` — `frontier_lean_conformance::blob_cut_records_cuts_hit_and_persist_stamp_skips_when_needs_replay`

**Offending code:**

The test first establishes a cache instance:

```rust
let mut cache = DigestCache::for_hook(&repo, Scope::Storage, true);
assert_eq!(cache.blob(&blob_oid), Some(blob_dig));
```

It subsequently changes the repository's object-store fixture:

```rust
let extra_oid = repo.hash_object_write_oid(
    ObjKind::Blob,
    b"should-not-publish\n"
).unwrap();

cache.put_blob(extra_oid, [0x77u8; 32]);
```

It then tests publication using that same instance:

```rust
assert!(cache.needs_replay());
cache.persist_stamp();

let mut verify_cache =
    DigestCache::for_hook(&repo, Scope::Storage, true);

assert_eq!(
    verify_cache.blob(&extra_oid),
    None,
    "un-replayed session must NOT seal facts into bolt-frontier"
);
```

### Concrete failure mode

The regression test combines two independent fixture changes:

- The operation acquires pending evidence.
- The repository's physical object inventory changes after the cache instance was opened.

Consequently, the final absence assertion does not independently establish which condition prevented publication. This reduces the diagnostic value of the regression test: a passing assertion alone does not demonstrate that the specific behavior named by the test was exercised.

### Minimal defensive fix

Create all prerequisite Git objects before opening the cache instance under test:

```rust
let extra_oid = repo.hash_object_write_oid(
    ObjKind::Blob,
    b"should-not-publish\n"
).unwrap();

let mut cache =
    DigestCache::for_hook(&repo, Scope::Storage, true);

assert_eq!(cache.blob(&blob_oid), Some(blob_dig));

cache.put_blob(extra_oid, [0x77u8; 32]);
```

Add an independent positive-control fixture that establishes successful ordinary publication under otherwise equivalent initial conditions.

This makes the test outcome attributable to the behavior being tested rather than unrelated fixture mutation.

**Confidence:** High for the test-isolation defect.

---

## Assessment limitations

| Supplied file | Assessment scope |
|---|---|
| `src/cache.rs` | Static functional and data-structure inspection |
| `src/cache/copies.rs` | Static functional inspection |
| `src/cache/catalog.rs` | Static codec and data-structure inspection |
| `src/cache/frontier.rs` | Static lifecycle and test-fixture inspection |
| `src/chain/cache.rs` | Static memoization, complexity-contract, and regression-test inspection |

**Result: Three concrete non-security findings — one Medium and two Low.**

This is not a security clearance or a comprehensive release-conformance certification. In particular, the supplied partition alone does not establish end-to-end sequential/parallel equivalence, Notebook migration correctness, CLI exit-code behavior, or cross-platform runtime behavior.