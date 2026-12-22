# git-bolt v6.0.0 — Partition p09 review

**Partition verdict: `FIX_FIRST` — functional correctness and crash-recovery review.**

I can review ordinary software correctness, persistence guarantees, migration compatibility, and recovery behavior. I can’t conduct the requested security-vulnerability discovery or bypass analysis.

The following findings are based on static inspection of the supplied source. I have not executed the release candidate or independently inspected the surrounding repository. Where a consequence depends on an omitted caller, I distinguish that from behavior directly established by the supplied code.

## Executive summary

| ID | Severity | File | Finding |
|---|---|---|---|
| P09-01 | High | `src/notebook/wal.rs` | WAL salvage disagrees with normal parsing on legitimate legacy-to-canonical promotion |
| P09-02 | Medium | `src/fsutil.rs` | Newly created Notebook directories lack complete durability barriers |
| P09-03 | Medium | `src/notebook/wal.rs` | Recovery preflight fails to recognize identifiable truncated retired-version headers |
| P09-04 | Medium | `src/notebook/wal.rs` | A failed initial directory synchronization is not necessarily recovered by subsequent successful WAL appends |

---

## P09-01 — WAL salvage incorrectly classifies canonical promotion as a conflict

**Severity: High**

**Location:** `src/notebook/wal.rs`, `ingest_wal_record()` and the `ingest` closure inside `salvage_wal()`.

### Offending code

The ordinary WAL parser explicitly reconciles legacy and canonical commit observations:

```rust
// Symmetric canonical-over-legacy promotion matching `Notebook::overlay_from`.
if prev_legacy && !is_legacy && kind == ObjKind::Commit {
    nb.entries.insert(oid, (kind, b3));
    nb.legacy_h1_commits.remove(&oid);
    return Ok(());
}
if !prev_legacy && is_legacy && prev_kind == ObjKind::Commit {
    return Ok(());
}
```

The recovery implementation instead treats every differing `(kind, digest)` pair as a conflict:

```rust
} else if let Some(&(prev_kind, prev_b3)) = nb.entries.get(&oid) {
    if (prev_kind, prev_b3) != (kind, b3) {
        if first_conflict.is_none() {
            first_conflict = Some(nb.two_records(pos, kind, oid, b3));
        }
        nb.entries.remove(&oid);
        nb.legacy_h1_commits.remove(&oid);
        let mut set = BTreeSet::new();
        set.insert((prev_kind, prev_b3));
        set.insert((kind, b3));
        conflicts.insert(oid, set);
    }
```

### Concrete failure mode

Consider an otherwise valid sequence of observations for commit `C`:

| Observation | Kind | Digest |
|---|---|---|
| Earlier observation | Legacy H1 commit | `D₁` |
| Later observation | Canonical commit | `D₂` |

Here, `D₁ != D₂` is expected because the observations use different canonicalization profiles.

1. Both observations reside in individually checksum-valid frames.
2. Normal WAL parsing accepts them and retains canonical `D₂`.
3. An unrelated subsequent WAL append is interrupted, leaving a truncated trailing frame.
4. Strict parsing correctly reports damaged local storage.
5. Recovery processes the two intact observations through `salvage_wal()`.
6. Salvage removes `C` from `kept` and places both observations in `conflicts`.

Consequently, **an unrelated torn tail changes the interpretation of intact, previously acceptable observations**.

The same inconsistency occurs with the observations in reverse order.

Whether the higher-level repair command subsequently refuses repair or excludes the observation depends on the omitted repair caller. The incorrect conflict classification itself is directly established here.

### Minimal defensive fix

Use a shared record-reconciliation implementation for normal parsing and salvage.

The shared implementation should distinguish:

- Newly inserted observations.
- Identical duplicate observations.
- Canonical-over-legacy promotions.
- Legacy observations superseded by canonical observations.
- Genuine incompatible observations.

Strict parsing should translate the final case into `TwoRecords`; salvage should collect only that case as a conflict.

In particular, recovery must not discard the legacy-status information before deciding whether two records conflict.

### Required regression tests

- Legacy followed by canonical, differing digests.
- Canonical followed by legacy, differing digests.
- Identical digests with differing legacy status.
- Both promotion orders followed by an unrelated truncated frame.
- Two genuinely different canonical observations, which must remain a conflict.

For every strictly valid WAL, the basic consistency property should be:

```text
salvage_wal(raw).kept == parse_wal(raw)
salvage_wal(raw).conflicts.is_empty()
```

---

## P09-02 — Newly created Notebook directories are not completely durable

**Severity: Medium**

**Location:** `src/fsutil.rs`, `ensure_private_dir()` and `atomic_write_new_file_inner()`.

### Offending code

Directory creation:

```rust
fs::create_dir_all(dir)
    .map_err(|e| format!("create dir {}: {e}", dir.display()))?;
```

The durable atomic writer subsequently synchronizes only the immediate containing directory:

```rust
fs::rename(&tmp_path, path)
    .map_err(|e| format!("rename {} -> {}: {e}",
                        tmp_path.display(), path.display()))?;
guard.disarm();
if durable {
    sync_dir(parent)
        .map_err(|e| format!("sync dir {}: {e}", parent.display()))?;
}
```

### Concrete failure mode

Consider the first Notebook write following installation or migration:

1. The existing Notebook root does not yet contain `b31/`.
2. `ensure_private_dir()` creates `b31/`.
3. The atomic writer creates and synchronizes the WAL temporary file.
4. The writer renames it to `b31/wal.nb`.
5. The writer synchronizes `b31/`.
6. The operation returns success.
7. Power is lost before the filesystem persists the directory entry connecting `b31/` to its own parent.

On filesystems requiring explicit parent-directory synchronization, the new directory itself is not guaranteed to survive. Synchronizing the contents of `b31/` does not provide a portable guarantee that its entry in the parent directory is durable.

The issue also applies to newly created intermediate directories.

This falls short of the WAL module’s stated crash-safety guarantee:

```rust
//! crash at any point leaves 100% of observations intact and idempotent.
```

The actual persistence outcome is filesystem-dependent; the missing durability barrier is not.

### Minimal defensive fix

Introduce a durable directory-creation helper for authoritative storage.

For every directory component newly created:

1. Create the directory.
2. Establish its required permissions.
3. Synchronize the parent directory containing the new entry.
4. Propagate synchronization failures.

Ensure that this responsibility also covers directories first created during lock acquisition, rather than only directories created directly by the atomic writer.

Keep the unsynchronized advisory-cache path separate so that cache writes do not unnecessarily acquire the additional durability cost.

### Required regression tests

Use an injectable filesystem-operation abstraction or fault-injection harness to verify ordering for:

- An existing Notebook directory.
- A newly created `b31/` directory.
- Multiple newly created directory components.
- Directory creation performed by `FileLock::acquire()` before the first durable write.

---

## P09-03 — Truncated retired-version WAL headers are not recognized by recovery preflight

**Severity: Medium**

**Location:** `src/notebook/wal.rs`, `has_unsupported_future_frame()`.

### Offending code

```rust
let mut pos = 0usize;
while pos + 8 <= raw.len() {
    if &raw[pos..pos + 4] != WAL_FRAME_MAGIC {
        return None;
    }
    let ver = raw[pos + 4];
    if ver == RETIRED_WAL_FRAME_VERSION_V1 {
        return Some(
            "retired GBWF v1 WAL (pre-b31); run `git bolt migrate` \
             to migrate to notebook/b31/".to_owned()
        );
    }
```

### Concrete failure mode

The frame format makes its version identifiable after five bytes:

```text
magic[4] || version[1]
```

However, the recovery preflight requires eight bytes before examining that version.

Consequently:

| Remaining header length | Information available | Current result |
|---:|---|---|
| 4 bytes | Magic only | `None` |
| 5 bytes | Magic and version | `None` |
| 6 bytes | Magic, version, first flag | `None` |
| 7 bytes | Magic, version, two flags | `None` |
| 8 bytes | Magic, version, all flags | Version checked |

A retired WAL truncated to five through seven bytes is therefore distinguishable from a current-format WAL, but the preflight fails to make that distinction.

This matters because the migration requirement is to preserve retired WALs, not merely complete and checksum-valid retired WALs.

The supplied function demonstrably returns `None` for these incomplete but identifiable headers. The ultimate repair-command behavior requires inspection of its caller.

### Minimal defensive fix

Separate version recognition from complete-header validation:

- Require four bytes to recognize frame magic.
- Require five bytes to recognize the version.
- Immediately classify recognized retired or unsupported versions.
- Examine reserved flags as their bytes become available.
- Require the complete header only when calculating the next frame boundary.

Prefer an explicit preflight result distinguishing:

```rust
enum WalCompatibility {
    Current,
    Retired,
    Unsupported,
    Indeterminate,
}
```

An indeterminate compatibility result should not authorize destructive format conversion.

### Required regression tests

Test current, retired, and unsupported version headers truncated at every length from zero through sixteen bytes.

For retired headers, assert that the recovery path preserves the original bytes whenever the version is identifiable.

---

## P09-04 — Initial WAL directory-sync failure can leave durability debt across retries

**Severity: Medium**

**Location:** `src/notebook/wal.rs`, `append_frame()`; `src/fsutil.rs`, `atomic_write_new_file_inner()`.

### Offending code

A missing WAL uses the durable atomic creation path:

```rust
Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
    return atomic_write_new_file(wal_path, true, |w| {
        w.write_all(&frame)
            .map_err(|e| format!("write notebook WAL {}: {e}",
                                wal_path.display()))
    });
}
```

Atomic creation performs the rename before its directory synchronization:

```rust
fs::rename(&tmp_path, path)
    .map_err(|e| format!("rename {} -> {}: {e}",
                        tmp_path.display(), path.display()))?;
guard.disarm();
if durable {
    sync_dir(parent)
        .map_err(|e| format!("sync dir {}: {e}", parent.display()))?;
}
```

An existing WAL, however, only synchronizes its file data:

```rust
if let Err(e) = file.write_all(&frame).and_then(|()| file.sync_data()) {
    let rb = file.set_len(pre_len).and_then(|()| file.sync_data());
    // ...
}
Ok(())
```

### Concrete failure mode

1. Initial WAL creation successfully writes and synchronizes its temporary file.
2. The rename to `wal.nb` succeeds.
3. The subsequent directory synchronization fails with a genuine I/O error.
4. Atomic creation correctly returns an error, but `wal.nb` is already visible.
5. A later invocation finds the existing WAL and uses the append path.
6. Appending and `sync_data()` succeed.
7. The later invocation returns success without establishing that the previously unsynchronized directory entry is durable.

The second operation has no record of the outstanding directory durability failure.

A successful file-data synchronization is not a portable substitute for synchronizing the directory entry through which the file is reached.

This is distinct from P09-02: it can occur even when the Notebook directory has existed for years.

### Minimal defensive fix

Establish a recovery barrier before relying on an existing WAL whose creation durability has not been established.

Possible implementations include:

- Synchronizing the containing directory when beginning a new durable WAL-writing session.
- Introducing an explicit durable publication protocol that allows subsequent writers to determine whether publication completed.
- Conservatively synchronizing the containing directory after successful appends until the stronger publication invariant is established.

The first option is conceptually straightforward but should be evaluated against the release’s one-barrier-per-append performance objective.

Do not simply remove the already-renamed WAL upon a directory-sync failure: publication may already have succeeded, and unconditional removal would introduce another recovery problem.

### Required regression test

Inject a failure after successful initial rename but before successful directory synchronization. Restart the writer, append another observation, and verify that a successful return requires recovery of the missing publication barrier.

---

## File-by-file review disposition

| Source file | Functional review result |
|---|---|
| `src/fsutil.rs` | **FIX_FIRST** — directory durability and publication-retry guarantees require correction. |
| `src/notebook/wal.rs` | **FIX_FIRST** — recovery reconciliation and retired-format recognition are inconsistent. |
| `src/notebook/continuity.rs` | No additional standalone functional defect established from the supplied implementation. |

### `src/notebook/continuity.rs`

Within the supplied implementation, the following ordinary correctness properties are present:

- Snapshot construction includes `wal.nb` and both `.nb` and `.tsv` names for each of the 256 shards.
- Receipt decoding checks the trailing checksum before using decoded state.
- Earlier-state retention is bounded by `LIMIT`.
- A failed merge save does not proceed to receipt advancement.
- The coverage callback executes before the prepared merge is saved.
- Failure to persist advisory continuity state is intentionally nonfatal.

A complete assessment of continuity correctness would require the omitted implementations of `FileFingerprint`, `Cutoff`, `Mark`, `witness`, `PreparedMerge`, and the compaction transaction.

In particular, this partition alone cannot establish that compaction preserves every logical observation or that every caller invokes continuity advancement under the required writer lock.

## Recommended release gates

Before accepting this partition for v6.0.0, I recommend requiring the following functional regression properties:

| Property | Acceptance criterion |
|---|---|
| Strict-parser/recovery equivalence | Every strictly accepted WAL produces identical retained observations during salvage. |
| Promotion consistency | Legacy/canonical promotion produces the same result in either order, including during recovery. |
| Torn-tail independence | An incomplete final frame does not change the interpretation of earlier intact frames. |
| Retired-format preservation | Identifiable retired headers remain untouched by ordinary repair. |
| Initial publication durability | A successful first durable write establishes persistence of all newly created pathname components. |
| Retry durability | A subsequent successful write resolves any outstanding publication synchronization failure. |
| Advisory-state independence | Losing continuity receipts can require rechecking but cannot change authoritative Notebook observations. |

## Overall partition verdict

**`FIX_FIRST`**

P09-01 is the strongest directly demonstrated correctness defect: ordinary parsing and recovery assign different meanings to the same intact, profile-qualified observations. That inconsistency is particularly important in a migration-bridge release.

P09-02 through P09-04 identify additional gaps between the stated persistence and compatibility guarantees and the supplied implementation.

This verdict is limited to functional correctness and crash recovery in the three supplied files. It is not a security certification, a repository-wide conformance verdict, or a runtime-tested assessment of candidate commit `6287c845680ca3a85563d9118d48251deb2eac78`.