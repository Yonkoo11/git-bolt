# Partition p08-notebook-core — Functional Correctness Review

**Verdict: `FIX_FIRST` — functional correctness scope**

I reviewed the supplied `src/notebook.rs` for ordinary implementation correctness, reporting accuracy, format interoperability, and bookkeeping consistency. I can cover those aspects, but not conduct vulnerability discovery or identify methods of bypassing cryptographic protections.

The review identifies four concrete functional defects. This is a static source review, not an executed test run or a security certification.

## Findings summary

| ID | Severity | Finding |
|---|---|---|
| P08-01 | Medium | Scan undercounts entries belonging to touched legacy TSV shards |
| P08-02 | Medium | Scan double-counts overlapping entries in untouched twinned shards |
| P08-03 | Medium | Full-directory entry counting can return an incorrect result during concurrent compaction |
| P08-04 | Low | Legacy H1 commit diagnostics incorrectly display canonical `b3:` identifiers |

---

## P08-01 — Medium — Touched legacy TSV entries omitted from scan totals

**Location:** `src/notebook.rs` — `Notebook::prepare_merge_with_oids`

### Offending code

```rust
let before = nb.len();
match nb.merge_iter_with_oids_legacy(items, legacy_overlay.as_ref(), legacy_h1) {
    Ok((added, matched, shard_delta)) => {
        total_added += added;
        total_matched += matched;
        total_persisted += if read_only { before } else { nb.len() };
```

Additionally, in `Notebook::merge_and_save_locked_inner`:

```rust
if stem_byte.is_some_and(|b| touched_prefixes.contains(&b)) {
    continue;
}
```

### Concrete failure mode

Consider a valid Notebook containing:

- `11.tsv`: two distinct blob observations, A and B, both belonging to prefix `11`.
- No `11.nb`.
- No pending WAL entries.

An ordinary repository scan encounters A but not B.

1. `prepare_merge_with_oids` loads an empty binary Notebook for `11.nb`.
2. It loads the two legacy observations separately into `legacy_overlay`.
3. `before` is calculated as zero because it excludes the legacy overlay.
4. The merge matches A against the legacy overlay.
5. The untouched-shard counting pass skips `11.tsv` because prefix `11` was touched.

The resulting report is inconsistent with the logical Notebook contents.

| Operation | Expected `total_entries` | Reported |
|---|---:|---:|
| Read-only scan | 2 | 0 |
| Writable scan matching A | 2 | 1 |

The writable scan promotes A, but B remains a legitimate logical Notebook entry.

This also disagrees with `Notebook::count_entries_at`, which includes both observations.

### Minimal defensive fix

Calculate persisted counts using the union of binary, WAL, and legacy-overlay OIDs rather than `nb.len()` alone.

For example, introduce a counting helper:

```rust
fn logical_shard_len(nb: &Notebook, legacy: Option<&Notebook>) -> usize {
    nb.len()
        + legacy.map_or(0, |legacy| {
            legacy.entries.keys()
                .filter(|oid| !nb.entries.contains_key(*oid))
                .count()
        })
}
```

Then replace:

```rust
let before = nb.len();
```

with:

```rust
let before = logical_shard_len(&nb, legacy_overlay.as_ref());
```

And replace the writable count with:

```rust
total_persisted += if read_only {
    before
} else {
    logical_shard_len(&nb, legacy_overlay.as_ref())
};
```

This corrects the well-partitioned legacy-overlay case without changing persistence or promotion behavior.

A more comprehensive shared counting implementation should also address P08-02.

---

## P08-02 — Medium — Untouched twinned shards double-count logical entries

**Location:** `src/notebook.rs` — `Notebook::merge_and_save_locked_inner`

### Offending code

```rust
let mut extra = 0usize;
let mut seen_in_shards = BTreeSet::new();
```

Followed by:

```rust
match Self::load(&file) {
    Ok(nb) => {
        for oid in nb.entries.keys() {
            if wal_untouched.contains(oid) {
                seen_in_shards.insert(*oid);
            }
        }
        extra += nb.len();
    }
    Err(e) => shard_errors.push(e),
}
```

And:

```rust
extra + wal_untouched.difference(&seen_in_shards).count()
```

### Concrete failure mode

This implementation sums physical file entry counts rather than logical Notebook entries.

Consider the following legitimate post-promotion state:

| File | Logical entries |
|---|---|
| `11.tsv` | A, B |
| `11.nb` | A |
| `22.nb` | C |

A is an identical blob observation in both `11.tsv` and `11.nb`.

A subsequent scan encounters only C.

1. Prefix `22` is handled by the normal prepared merge.
2. Prefix `11` is considered untouched.
3. `notebook_files()` correctly enumerates both `11.tsv` and `11.nb`.
4. The untouched-shard loop adds two entries for the TSV file.
5. It adds another entry for the binary file.
6. Its deduplication applies only to pending WAL entries, not overlaps between the two shard files.

The final report contains four entries:

```text
A, B, A, C
```

The logical Notebook contains three:

```text
A, B, C
```

This is particularly relevant to the migration bridge because retaining the legacy TSV alongside a newly promoted binary shard is an explicitly supported state.

### Minimal defensive fix

Deduplicate untouched entries by Git OID across all participating files, including the WAL.

For the ordinary well-partitioned case, replace the physical-count accumulation with a common set:

```rust
let mut untouched_oids = wal_untouched;
let mut shard_errors = Vec::new();
```

Within the successful load branch:

```rust
Ok(nb) => {
    untouched_oids.extend(nb.entries.keys().copied());
}
```

Return:

```rust
untouched_oids.len()
```

rather than:

```rust
extra + wal_untouched.difference(&seen_in_shards).count()
```

For complete consistency with misplaced legacy rows, centralize logical accounting across touched and untouched prefixes instead of using independent per-prefix totals.

**Recommended regression test:** Construct twinned `.tsv` and `.nb` files with one overlapping observation, scan a different prefix, and assert that the resulting `ScanReport::total_entries` equals `Notebook::count_entries_at()`.

---

## P08-03 — Medium — Directory count can temporarily lose entries during compaction

**Location:** `src/notebook.rs` — `Notebook::load_dir`, `Notebook::count_entries_at`

### Offending code

`load_dir` enumerates shard filenames first, processes the shards, and reads the WAL last:

```rust
for file in tsv_files {
    match Self::load(&file) {
        Ok(nb) => combined.overlay_from(&nb, &mut errors),
        Err(e) => errors.push(e),
    }
}
for file in nb_files {
    match Self::load(&file) {
        Ok(nb) => combined.overlay_from(&nb, &mut errors),
        Err(e) => errors.push(e),
    }
}
match wal::load_wal_opt(path) {
    Ok(Some(w)) => combined.overlay_from(&w, &mut errors),
    Ok(None) => {}
    Err(e) => errors.push(e),
}
```

The public counting function delegates directly to this implementation:

```rust
pub fn count_entries_at(path: &Path) -> Result<usize, BoltError> {
    Self::load_dir(path).map(|nb| nb.len())
}
```

### Concrete failure mode

An ordinary concurrent compaction can produce an incorrect count even though the logical Notebook contents remain unchanged.

Initial state:

- The WAL contains one observation.
- No binary shard exists yet.

The following execution order is possible:

| Step | Counting process | Compaction process |
|---|---|---|
| 1 | Enumerates directory; finds no `.nb` shards | |
| 2 | | Loads the WAL |
| 3 | | Persists the new binary shard |
| 4 | | Removes the compacted WAL |
| 5 | Reads the WAL; it is absent | |
| 6 | Returns `Ok(0)` | |

The observation existed throughout the operation, either in the WAL, the binary shard, or both. Nevertheless, the reported count is zero.

The implementation already recognizes this sequencing requirement in a different counting function.

`Notebook::count_entries_header_fast` explicitly documents:

```rust
/// Loads `wal.nb` BEFORE enumerating `.nb` shards so concurrent
/// compaction (which writes `.nb` strictly before unlinking `wal.nb`)
/// cannot cause undercount.
```

The full-directory counting implementation does not use that same ordering.

### Minimal defensive fix

Capture the WAL snapshot before enumerating binary shards, retaining it in memory until the normal overlay stage.

Conceptually:

```rust
let wal_snapshot = wal::load_wal_opt(path)?;
```

Then enumerate and load the shard files.

Finally:

```rust
if let Some(w) = wal_snapshot {
    combined.overlay_from(&w, &mut errors);
}
```

Preserve the existing logical overlay precedence; only change when the WAL snapshot is obtained.

For corresponding TSV-to-binary migration consistency, use a stable snapshot or retry mechanism covering directory enumeration and legacy shard reads as well. Avoid introducing a lockfile-creating operation into read-only counting paths.

---

## P08-04 — Low — Legacy H1 commit diagnostics display incorrect digest profiles

**Location:** `src/notebook.rs` — `Notebook::two_records`, `format_conflict_watch_notes`, `Notebook::parse_legacy_tsv`

### Offending code

`parse_legacy_tsv` explicitly establishes that legacy TSV commit records carry H1 digests:

```rust
if kind == ObjKind::Commit {
    nb.legacy_h1_commits.insert(oid);
}
```

However, `two_records` renders both digest values unconditionally as `b3:`:

```rust
format!(
    "record {pos}: one Git ID under two records: {} {id} b3:{} and {} {id} b3:{}",
    first_kind.as_str(),
    to_crockford_32(&first_b3),
    kind.as_str(),
    to_crockford_32(&b3)
)
```

The watch-note formatter does the same:

```rust
let lines: Vec<String> = pairs.iter()
    .map(|(kind, b3)| {
        format!(
            "record: {} {oid_hex} b3:{}\n",
            kind.as_str(),
            to_crockford_32(b3)
        )
    })
    .collect();
```

### Concrete failure mode

When reporting conflicting historical H1 commit observations:

1. The legacy TSV parser correctly identifies the stored commit digests as H1.
2. The diagnostic formatter receives the stored digest bytes.
3. It renders those bytes through `to_crockford_32`.
4. It labels the resulting strings with `b3:` rather than the historical `blake3:` representation.

Consequently, a maintainer investigating a legacy Notebook can receive a diagnostic that describes a historical digest using the wrong identifier format.

The existing test `salvage_keeps_what_parses_and_refuses_a_conflicting_pair` also encodes this incorrect display expectation:

```rust
let (a_b3, b_b3) = (
    to_crockford_32(&a_dig),
    to_crockford_32(&b_dig)
);
```

The finding concerns diagnostic representation, independently of the underlying stored digest comparison.

### Minimal defensive fix

Use a profile-aware formatting helper rather than inferring the display representation from the digest bytes alone.

For example:

```rust
fn format_notebook_digest(
    digest: &B3Digest,
    legacy_h1: bool,
) -> String {
    if legacy_h1 {
        format!("blake3:{}", to_hex(digest))
    } else {
        format!("b3:{}", to_crockford_32(digest))
    }
}
```

Pass the appropriate profile information into the diagnostic formatter for each record.

Where conflict records may have different historical profiles, represent the profile explicitly alongside the object kind and digest rather than storing only:

```rust
(ObjKind, B3Digest)
```

Update the legacy TSV diagnostic tests to require `blake3:<64-lowercase-hex>` for historical H1 commit values.

---

## Recommended regression-test matrix

| Test | Expected result |
|---|---|
| Read-only scan matching one of two legacy TSV rows | Both persisted rows included in `total_entries` |
| Writable scan promoting one of two legacy TSV rows | Both logical rows included in `total_entries` |
| Untouched twinned TSV and binary shard | Overlapping OID counted once |
| Identical observation in TSV, binary shard, and WAL | Logical observation counted once |
| Scan with no new observations following promotion | Total agrees with full-directory logical count |
| Full-directory count concurrent with compaction | No transient disappearance of persisted entries |
| Historical H1 commit conflict diagnostic | Uses `blake3:` and lowercase hexadecimal |
| Canonical commit conflict diagnostic | Uses canonical `b3:` representation |

## Overall partition verdict

**`FIX_FIRST` — functional correctness**

The primary issue is inconsistent logical-entry accounting across the supported Notebook storage representations. In particular, P08-01 and P08-02 can cause ordinary migration-bridge workflows to report different totals for the same logical Notebook.

I recommend consolidating logical counting semantics before release, with regression tests covering overlapping TSV, binary, and WAL observations.

**Scope limitation:** Only `src/notebook.rs` was supplied for this partition. The implementations of `src/notebook/wal.rs`, `src/notebook/continuity.rs`, `src/fsutil.rs`, and other imported modules were not independently reviewed here. This verdict does not establish security clearance, cryptographic assurance, or complete release readiness.