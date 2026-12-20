# git-bolt v5.1.0 — Partition p02 review

**Disposition: Not PASS — two filesystem durability correctness findings.**

I can review the supplied Rust code for ordinary, non-adversarial crash consistency and I/O correctness. I can’t conduct targeted vulnerability discovery or identify ways to bypass the integrity protections of this specific repository.

The findings below concern ordinary filesystem failures and power interruption, not adversarial manipulation.

**Review basis:** Static inspection of the five supplied source files. The candidate commit was not independently retrieved or executed. The complete `src/notebook.rs`, hook implementations, and supporting cache modules were not included, so cross-module behavior cannot be conclusively assessed.

---

## P02-REL-001 — High — A failed initial directory sync can compromise durability of a subsequent successful append

**Location:** `src/notebook/wal.rs` — `append_frame`

**Offending code:**

```rust
let existed = fs::symlink_metadata(wal_path).is_ok();
```

Combined with:

```rust
drop(file);
if !existed {
    sync_dir(parent).map_err(|e| format!(
        "sync notebook dir {}: {e}", parent.display()
    ))?;
}
Ok(())
```

### Concrete failure mode

The implementation equates an existing directory entry with a durably persisted directory entry. Those are not equivalent.

1. An ordinary first append creates `wal.nb`.
2. Writing the frame and calling `sync_data()` succeed.
3. The subsequent parent-directory synchronization fails because of a transient filesystem error.
4. `append_frame` returns an error, but the newly created `wal.nb` remains visible.
5. A subsequent append observes `existed == true`.
6. That append successfully writes and synchronizes its frame, omits directory synchronization, and returns success.
7. Power is interrupted before the filesystem independently persists the original directory entry.

On filesystems requiring explicit directory synchronization to guarantee name persistence, recovery is not guaranteed to retain `wal.nb`, including the subsequently acknowledged observations.

A process interruption between initial file synchronization and directory synchronization creates the same uncertainty.

### Minimal defensive fix

Do not use pathname existence alone as evidence that the WAL's directory entry is durable.

The straightforward correctness-first change is:

```rust
drop(file);
sync_dir(parent).map_err(|e| {
    format!("sync notebook dir {}: {e}", parent.display())
})?;
Ok(())
```

This introduces an additional synchronization barrier. If preserving the one-`fdatasync` performance objective is essential, the storage protocol needs a separately established guarantee that an existing WAL name has already been durably published.

**Regression test:** Inject an initial directory-sync failure, retain the created file, retry the append, and verify that successful completion establishes directory-entry durability.

---

## P02-REL-002 — Medium — Newly created Notebook directory hierarchies lack a complete durability barrier

**Location:** `src/fsutil.rs` — `ensure_private_dir`, with callers including `append_frame` and `atomic_write_new_file_inner`.

**Offending code:**

```rust
fs::create_dir_all(dir)
    .map_err(|e| format!("create dir {}: {e}", dir.display()))?;
```

The durable atomic-write path subsequently synchronizes only the immediate containing directory:

```rust
if durable {
    sync_dir(parent).map_err(|e| format!(
        "sync dir {}: {e}", parent.display()
    ))?;
}
```

### Concrete failure mode

Consider ordinary first-use initialization of a Notebook in a newly created directory hierarchy.

1. `ensure_private_dir` creates one or more missing directories.
2. The application creates and synchronizes a Notebook file.
3. The application synchronizes the immediate Notebook directory.
4. The operation reports success.
5. Power is interrupted before the newly created Notebook directory's own entry has been persisted in its parent.

Synchronizing a directory establishes durability for changes to that directory's contents. It does not generally establish a portable durability guarantee for the directory's own entry in its parent.

Consequently, the file and its immediate directory contents may have been synchronized without establishing durability of the complete pathname needed to reach them.

This is principally a first-use and newly configured Notebook-path issue.

### Minimal defensive fix

Introduce a durable directory-creation primitive for authoritative storage, separate from the lightweight directory creation used by disposable caches.

The durable primitive should:

- Establish the nearest existing, durably provisioned ancestor.
- Create missing directory components.
- Synchronize the corresponding parent directories to persist newly created names.
- Propagate synchronization failures rather than treating directory initialization as complete.

Ensure that directory creation performed earlier by lock acquisition does not cause the durable path to incorrectly assume that initialization has already been persisted.

Keep advisory cache initialization on the existing lightweight path.

**Regression test:** Exercise first-use creation of a nested Notebook directory with modeled persistence barriers, checking that a successful authoritative write leaves a recoverable pathname after interruption.

---

## Review coverage and limitations

| Source file | Supplied | Non-adversarial reliability review |
|---|---:|---|
| `src/fsutil.rs` | Yes | P02-REL-002 |
| `src/notebook/wal.rs` | Yes | P02-REL-001 |
| `src/notebook/continuity.rs` | Yes | Static inspection only; dependent implementations missing |
| `src/cache/frontier.rs` | Yes | Static inspection only; dependent implementations missing |
| `src/cache/catalog.rs` | Yes | Static inspection only |
| `src/notebook.rs` | No | Compaction, checkpointing, locking, and recovery integration unverified |
| `src/hooks/mod.rs` | No | Not assessed |
| `src/hooks/events.rs` | No | Not assessed |
| `src/hooks/doctor.rs` | No | Not assessed |
| `src/main.rs` | No | CLI integration unverified |

### Platform qualification

The supplied synchronization primitive explicitly makes directory synchronization a no-op outside Unix:

```rust
pub(crate) fn sync_dir(dir: &Path) -> std::io::Result<()> {
    if cfg!(unix) {
        File::open(dir)?.sync_all()
    } else {
        Ok(())
    }
}
```

Accordingly, equivalent power-loss durability across Unix and Windows cannot be established from this implementation alone. The findings above concern filesystem durability contracts, not an assertion that every supported filesystem will exhibit data loss.

## Summary

| ID | Severity | Finding |
|---|---|---|
| P02-REL-001 | **High** | Failed first directory synchronization can leave subsequent successful WAL appends without guaranteed pathname durability. |
| P02-REL-002 | **Medium** | Newly created Notebook directory hierarchies lack complete parent-directory persistence guarantees. |

**Release recommendation:** Resolve or explicitly narrow the durability guarantees associated with these two findings before advertising unconditional power-loss safety. Neither finding requires changing the `GBWF` v1 frame format or BLAKE3 encoding.