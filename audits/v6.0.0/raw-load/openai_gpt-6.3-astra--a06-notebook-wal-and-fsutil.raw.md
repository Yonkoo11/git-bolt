## Partition `a06-notebook-wal-and-fsutil` — Engineering review

I can review the supplied implementation for ordinary large-repository performance, allocation efficiency, reporting correctness, and maintainability of its persistence model. I can’t conduct targeted vulnerability discovery against this release candidate for resource-exhaustion, malformed-input, or trust-boundary weaknesses.

The findings below are therefore limited to **engineering issues observable during legitimate operation**. They are based on static inspection of the supplied source, not runtime benchmarks or an independently checked-out commit.

### Summary

| ID | Severity | Category | Finding |
|---|---|---|---|
| A06-01 | Medium | Resource-Memory | Repository digest collection constructs redundant intermediate collections |
| A06-02 | Medium | Resource-Memory | Binary serialization materializes multiple representations of the same records |
| A06-03 | Medium | Resource-CPU | Legacy compaction constructs a temporary Notebook for every individual record |
| A06-04 | Medium | Robustness | Scan entry totals are inconsistent for legitimate mixed TSV/binary Notebooks |
| A06-05 | Low | Resource-CPU | Scan reporting repeatedly traverses the same observation map |

Severity here reflects ordinary operational cost and correctness impact, not security exploitability.

---

## A06-01 — Redundant intermediate collections during repository digest collection

**Severity:** Medium  
**Category:** Resource-Memory

### Location

`src/notebook.rs` — `collect_repo_digests_in_session`

```rust
let cache = session.into_cache();
let legacy_h1 = cache.computed_legacy_h1_commits();
let mut dedup = Notebook::default();
dedup.merge_iter_with_oids(cache.iter_computed_digests())?;
```

`src/notebook.rs` — `Notebook::merge_iter_with_oids_legacy`

```rust
let mut staged: BTreeMap<GitOid, (ObjKind, B3Digest)> = BTreeMap::new();
let mut batch_seen: BTreeMap<GitOid, (ObjKind, B3Digest)> = BTreeMap::new();
let mut upgraded: BTreeMap<GitOid, (ObjKind, B3Digest)> = BTreeMap::new();
```

Later:

```rust
let mut delta = Vec::with_capacity(staged.len() + upgraded.len());
```

The immediate wrapper discards that delta:

```rust
self.merge_iter_with_oids_legacy(observed, None, &HashMap::new())
    .map(|(a, m, _)| (a, m))
```

### Mechanism & impact

Repository collection initializes an empty Notebook and passes the computed observations through the general-purpose transactional merge implementation.

That implementation supports considerably more functionality than this particular operation requires:

- Comparison against existing Notebook entries.
- Legacy observation promotion.
- Transactional staging.
- Intra-batch disagreement detection.
- Construction of a persistence delta.

For a clean initial collection, both `batch_seen` and `staged` contain substantially the same logical observations. The persistence delta is also constructed even though this caller does not consume it.

The collection subsequently produces another representation:

```rust
let observed = dedup.entries.into_iter()
    .map(|(o, (k, d))| (k, o, d))
    .collect();
```

The overall storage complexity remains linear in the number of observations, but the constant factor matters for full-history scans of large repositories.

### Defensive design options & trade-offs

**Option A — Specialized initial collection**

Introduce a dedicated collection routine for constructing a new Notebook from computed observations.

It should retain:

- Intra-batch disagreement detection.
- Cross-kind OID checks.
- Existing typed error semantics.
- Tag exclusion.

It need not construct a separate persistence delta or support legacy promotion because the destination starts empty.

**Trade-off:** Lower allocation and collection overhead, but introduces a second collection path whose semantics must remain consistent with the general merger.

**Option B — Make persistence-delta collection optional**

Allow callers that do not consume the delta to suppress its construction.

**Trade-off:** Smaller implementation change and less duplicated logic, although it does not eliminate every intermediate collection.

**Recommendation:** Start with optional delta collection, then benchmark a specialized initial collector before committing to additional implementation complexity.

---

## A06-02 — Binary serialization duplicates record storage

**Severity:** Medium  
**Category:** Resource-Memory

### Location

`src/notebook.rs` — `Notebook::encode_binary`

```rust
let mut sha1_rows: Vec<([u8; 20], u8, B3Digest)> = Vec::new();
let mut sha256_rows: Vec<([u8; 32], u8, B3Digest)> = Vec::new();
```

```rust
sha1_rows.sort_unstable_by_key(|r| r.0);
sha256_rows.sort_unstable_by_key(|r| r.0);
```

```rust
let mut out = Vec::with_capacity(total);
```

`src/notebook.rs` — `Notebook::write_validated`

```rust
let encoded = self.encode_binary()?;
atomic_write_new_file(path, true, |w| {
    w.write_all(&encoded).map_err(|e| format!("write notebook: {e}"))
})
```

### Mechanism & impact

The persistence implementation maintains several representations of the same logical records:

1. The original `Notebook.entries` map.
2. SHA-1 and SHA-256 row vectors.
3. The final serialized binary buffer.

The binary wire format requires 53 bytes per SHA-1 record and 65 bytes per SHA-256 record. The temporary row vectors represent essentially the same payload before it is copied into the final output.

The implementation also explicitly sorts the temporary vectors even though the source is a `BTreeMap` and the accompanying comment states that its existing iteration order already satisfies the serialization invariant.

This is particularly relevant to supported single-file Notebooks, where serialization operates on the complete Notebook rather than one shard.

### Defensive design options & trade-offs

**Option A — Serialize directly into the final buffer**

Count records by object format, reserve the final output capacity, and append encoded rows directly from ordered map iteration.

This removes the intermediate row vectors while preserving the existing `encode_binary()` API.

**Trade-off:** Additional map traversal to determine counts, in exchange for lower temporary memory consumption.

**Option B — Stream serialization into the existing atomic writer**

Introduce an internal writer-oriented encoder that:

1. Emits the binary header.
2. Emits records in canonical order.
3. Incrementally computes the existing format checksum.
4. Emits the trailer.

Retain `encode_binary()` for callers that explicitly require an owned byte buffer.

**Trade-off:** Better persistence memory efficiency, but requires careful testing that streamed output remains byte-for-byte identical to the existing format.

**Recommendation:** Option A is the simpler release-oriented optimization. Option B is attractive as a subsequent improvement for very large Notebooks.

The existing binary format, profile identifier, row ordering, legacy kind markers, and checksum context should remain unchanged.

---

## A06-03 — Per-record temporary Notebook construction during legacy compaction

**Severity:** Medium  
**Category:** Resource-CPU

### Location

`src/notebook.rs` — `Notebook::compact_at`

```rust
for (&oid, &(kind, dig)) in &tsv.entries {
    let mut single = Notebook::default();
    single.entries.insert(oid, (kind, dig));
    if kind == ObjKind::Commit
        && tsv.legacy_h1_commits.contains(&oid)
    {
        single.legacy_h1_commits.insert(oid);
    }
    tsv_by_shard.entry(oid.as_bytes()[0])
        .or_default()
        .overlay_from(&single, &mut errors);
}
```

### Mechanism & impact

Legacy compaction repartitions rows by the actual first byte of their Git OID. That is a useful compatibility feature for existing TSV files whose rows are not necessarily stored in their expected shards.

However, the implementation constructs a complete temporary `Notebook` for each individual row solely to invoke `overlay_from`.

Each iteration involves:

- Initializing temporary ordered collections.
- Inserting one entry.
- Potentially inserting a legacy commit marker.
- Iterating the temporary Notebook through `overlay_from`.
- Dropping the temporary collections.

For a legitimate migration containing millions of historical records, this introduces substantial avoidable allocator activity.

The issue is primarily a constant-factor cost rather than a change in asymptotic complexity.

### Defensive design options & trade-offs

**Option A — Extract a shared row-level overlay primitive**

Factor the existing compatibility semantics into an internal operation accepting:

```text
oid, kind, digest, legacy_status
```

Both `overlay_from` and `compact_at` can then call that operation directly.

**Trade-off:** Requires a small refactoring of sensitive record-merging logic, but avoids duplicating the actual compatibility policy.

**Option B — Batch records by destination shard**

Build temporary partitioned collections and overlay each populated partition as a whole.

**Trade-off:** Reduces temporary collection churn but retains more intermediate data than a direct row-level overlay.

**Recommendation:** Option A. It provides the cleanest performance improvement while retaining a single implementation of the overlay rules.

---

## A06-04 — Inconsistent logical entry totals for mixed TSV/binary Notebooks

**Severity:** Medium  
**Category:** Robustness

### Location

`src/notebook.rs` — `Notebook::merge_and_save_locked_inner`

```rust
for file in notebook_files(path)
    .map_err(|e| MergeFailure::from_err(BoltError::own_files(e)))?
{
    let stem_byte = file.file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| s.len() == 2)
        .and_then(|s| u8::from_str_radix(s, 16).ok());

    if stem_byte.is_some_and(|b| touched_prefixes.contains(&b)) {
        continue;
    }
```

For untouched files:

```rust
extra += nb.len();
```

For touched shards, in `Notebook::prepare_merge_with_oids`:

```rust
let before = nb.len();
```

```rust
total_persisted += if read_only { before } else { nb.len() };
```

Meanwhile, the separate header-counting implementation explicitly recognizes the need to deduplicate legacy overlays.

`src/notebook.rs` — `Notebook::count_entries_header_fast`

```rust
if files.iter().any(|f| {
    f.extension().and_then(|e| e.to_str()) == Some("tsv")
}) {
    return Self::count_entries_at(path);
}
```

### Mechanism & impact

The scan reporting path and the status counting path implement different counting semantics.

The Notebook explicitly supports a transitional state in which legacy TSV files coexist with canonical binary shards.

For an untouched prefix, the scan reporting path adds the lengths of individual files independently. An observation present in both a legacy TSV file and a canonical binary shard can therefore contribute twice to the reported total.

Conversely, for a touched prefix, the reported size is derived from the binary Notebook with its pending WAL overlay. Legacy-only records that are not part of the current observations do not necessarily contribute to that count.

Consequently, a legitimate mixed-format Notebook can produce different reported entry totals depending on which repository was scanned.

This finding concerns **reporting correctness**, not the validity of the underlying object digests.

### Defensive design options & trade-offs

**Option A — Use the existing deduplicating count when legacy files exist**

Reuse `count_entries_at` whenever the store contains TSV files, consistent with the current status-counting implementation.

**Trade-off:** Straightforward and semantically consistent, but potentially expensive for a large Notebook still undergoing migration.

**Option B — Maintain a shared logical-counting implementation**

Have status, scan, and compaction use one internal implementation that understands:

- Canonical binary shards.
- Legacy TSV overlays.
- Pending WAL records.
- Duplicate logical OIDs.

Preserve the header-only optimization for eligible pure-binary stores.

**Trade-off:** More substantial refactoring, but reduces the likelihood that different commands will develop inconsistent counting rules.

**Option C — Distinguish exact and estimated totals**

If exact counting would impose unacceptable overhead, explicitly report whether a total is exact, estimated, or unavailable.

**Trade-off:** Honest reporting with lower operational cost, but changes user-facing output and potentially machine-readable interfaces.

**Recommendation:** Option A for correctness in the release candidate, followed by Option B if profiling demonstrates that transitional stores are common enough to justify optimization.

---

## A06-05 — Repeated observation-map traversal for scan statistics

**Severity:** Low  
**Category:** Resource-CPU

### Location

`src/notebook.rs` — `collect_repo_digests_in_session`

```rust
let count_kind = |k| {
    dedup.entries.values()
        .filter(|&&(ek, _)| ek == k)
        .count()
};
```

```rust
let report = ScanReport {
    refs_checked,
    commits_checked: count_kind(ObjKind::Commit),
    trees_checked: count_kind(ObjKind::Tree),
    blobs_checked: count_kind(ObjKind::Blob),
    added: 0,
    matched: 0,
    total_entries: 0,
};
```

Followed by:

```rust
let observed = dedup.entries.into_iter()
    .map(|(o, (k, d))| (k, o, d))
    .collect();
```

### Mechanism & impact

The deduplicated observation map is traversed three times to count object kinds and subsequently traversed again to produce the observation vector.

This remains linear complexity, but repeated iteration over large ordered maps can impose measurable memory-access and CPU costs.

### Defensive design options & trade-offs

**Option A — Count all object kinds in one pass**

Replace the three filtered traversals with a single loop containing a match on `ObjKind`.

**Trade-off:** Minimal implementation complexity and no change to reported semantics.

**Option B — Count while constructing the observation vector**

Update the counters while consuming `dedup.entries`.

**Trade-off:** Eliminates separate reporting traversals entirely, at the cost of slightly coupling statistics collection to observation-vector construction.

**Recommendation:** Option B, provided the resulting implementation remains straightforward and preserves tag exclusion.

---

## Recommended validation before release

The following ordinary-workload benchmarks would help establish whether these improvements justify their implementation cost without introducing arbitrary repository-size ceilings.

| Workload | Measurements |
|---|---|
| Small, frequently scanned repository | Wall time, allocation count, persistence latency |
| Full-history large repository | Peak RSS, collection time, serialization time |
| Large legitimate monorepo | Peak RSS, observation-map construction time |
| Existing legacy TSV Notebook | Migration throughput, allocation count, logical entry totals |
| Mixed TSV/binary Notebook | Consistency of scan, status, and compaction totals |
| Single-file Notebook | Serialization peak RSS and byte-for-byte output equivalence |
| SHA-1 and SHA-256 repositories | Record ordering and serialization compatibility |
| Repeated read-only scans | Stable reporting and unchanged persistent state |

For these optimizations, I would prioritize **reducing redundant work rather than imposing fixed limits on legitimate repository sizes**.

The most useful release-oriented changes are the shared row-level overlay operation, eliminating unused persistence deltas, and consistent logical entry counting. These can improve ordinary operation without changing the on-disk format or verification policy.

**Review status:** Five ordinary engineering findings. This is not a security assessment or a `PASS` determination for the requested malformed-input and isolation review.