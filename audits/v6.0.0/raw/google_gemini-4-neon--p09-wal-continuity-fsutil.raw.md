### Audit Findings (`p09-wal-continuity-fsutil`)

---

#### F-01 — `Medium`: `salvage_wal` omits canonical-over-legacy promotion, falsely declaring a conflict during `doctor --repair`

- **Location:** `src/notebook/wal.rs`, `salvage_wal` (lines 285–307), compared with `ingest_wal_record` (lines 147–169)
- **Offending code:**
  ```rust
    let mut ingest = |oid: GitOid, kind: ObjKind, is_legacy: bool, b3: B3Digest, pos: usize| {
        if let Some(pairs) = conflicts.get_mut(&oid) {
            pairs.insert((kind, b3));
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
            } else if !is_legacy {
                nb.legacy_h1_commits.remove(&oid);
            }
        } else {
            nb.entries.insert(oid, (kind, b3));
            if is_legacy && kind == ObjKind::Commit {
                nb.legacy_h1_commits.insert(oid);
            }
        }
    };
  ```
- **Concrete Failure Mode:**
  `parse_wal` (via `ingest_wal_record`, lines 156–163) implements symmetric canonical-over-legacy promotion: if a WAL contains both a `LEGACY_COMMIT_KIND_BYTE` (`H1`) record and a canonical `Commit` record for the same `GitOid` (which carry different BLAKE3 digests), the canonical record supersedes the legacy record without error. `rewrite_wal` also preserves `nb.legacy_h1_commits` when encoding frames.
  However, `salvage_wal` (used by `git bolt doctor --repair`) accepts `is_legacy` and tracks `nb.legacy_h1_commits`, yet omits both promotion branches when `(prev_kind, prev_b3) != (kind, b3)`. If a `wal.nb` containing a valid legacy-to-canonical commit promotion suffers a torn trailing frame or damaged frame and the user runs `git bolt doctor --repair`, `salvage_wal` misclassifies the valid promotion as an unrepairable two-record conflict, drops the commit from `kept`, and populates `conflicts`/`first_conflict` (failing repair with a spurious conflict).
- **Minimal Defensive Fix:**
  Apply the same symmetric canonical-over-legacy promotion rules from `ingest_wal_record` inside `salvage_wal`'s `ingest` closure before recording a conflict (while keeping the leading `if let Some(pairs) = conflicts.get_mut(&oid)` branch so any already-conflicting OID stays conflicted):
  ```rust
        } else if let Some(&(prev_kind, prev_b3)) = nb.entries.get(&oid) {
            let prev_legacy = prev_kind == ObjKind::Commit && nb.legacy_h1_commits.contains(&oid);
            if (prev_kind, prev_b3) == (kind, b3) {
                if !is_legacy {
                    nb.legacy_h1_commits.remove(&oid);
                }
            } else if prev_legacy && !is_legacy && kind == ObjKind::Commit {
                nb.entries.insert(oid, (kind, b3));
                nb.legacy_h1_commits.remove(&oid);
            } else if !prev_legacy && is_legacy && prev_kind == ObjKind::Commit {
                // Keep canonical record over legacy H1 record.
            } else {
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
        }
  ```

---

#### F-02 — `Medium`: `.bolt-continuity` MAC and snapshot context strings are not domain-separated for `b31`

- **Location:** `src/notebook/continuity.rs`, `CTX` (line 17) and `snapshot` (line 53)
- **Offending code:**
  ```rust
  const TRAIL: &str = ".bolt-continuity";
  const LIMIT: usize = 4096;
  const CTX: &str = "git-bolt notebook transitions v1";
  ```
  ```rust
      Some(Mark { cutoff, digest: hash_with_context_key("git-bolt notebook snapshot v3", &buf) })
  ```
- **Concrete Failure Mode:**
  All other `v6.0.0` local binary/cache artifacts are cryptographically domain-separated for `b31` (`GBNB` v3 `profile = b"b31\0"`, `GBWF` v2 `"git-bolt notebook wal frame v2 b31"`, `GBFR` v7 `"git-bolt verified frontier v7 b31"`), whereas `.bolt-continuity` still uses `"git-bolt notebook transitions v1"` and `"git-bolt notebook snapshot v3"`.
  If a user shares an explicit `--notebook <dir>` path between `v5.1.0` and `v6.0.0` (e.g., an existing custom notebook directory containing `.tsv` shards), and `v6.0.0` records a Frontier mark `M1` without creating `wal.nb` (when all observed entries already exist in `.tsv`), a subsequent `v5.1.0` invocation writing retired `GBWF` v1 / `GBNB` v2 files into `<dir>` advances `.bolt-continuity` under the same `CTX` and snapshot key, placing `M1` into `earlier`. On the next `v6.0.0` run with a warm Frontier cache (`observed.is_empty()`), `merge_frontier_with_oids` validates `Trail::load` (which only stats files without parsing headers), finds `M1` in `t.earlier`, skips `prepare_merge_with_oids` because `observed.is_empty()`, and returns `HookMerge::Accepted(...)` (exit `0`) instead of invalidating the trail and failing closed on the retired pre-`b31` files (exit `3`).
- **Minimal Defensive Fix:**
  Domain-separate both continuity context keys for `b31`:
  ```rust
  const CTX: &str = "git-bolt notebook transitions v2 b31";
  ```
  and in `snapshot`:
  ```rust
      Some(Mark { cutoff, digest: hash_with_context_key("git-bolt notebook snapshot v4 b31", &buf) })
  ```
  Because `.bolt-continuity` is strictly an advisory local cache receipt, bumping these keys is lossless (at most one recheck on upgrade) and prevents any pre-`b31` writer from extending a `b31` continuity trail.

---

#### F-03 — `Low`: `FileLock::acquire` does not reject non-regular lockfiles pre-open or verify `(dev, ino)` identity post-open

- **Location:** `src/fsutil.rs`, `FileLock::acquire` (lines 259–273)
- **Offending code:**
  ```rust
        let lock_path = parent.join(format!(".{fname}.lock"));
        refuse_symlink(&lock_path).map_err(LockError::OwnFile)?;
        let mut opts = private_open_options(true);
        opts.read(true).create(true);
        let file = opts.open(&lock_path).map_err(|e| LockError::OwnFile(format!("open lock {}: {e}", lock_path.display())))?;
        let fmeta = file.metadata().map_err(|e| LockError::OwnFile(format!("fstat lock {}: {e}", lock_path.display())))?;
        if !fmeta.file_type().is_file() {
            return Err(LockError::OwnFile(format!("refusing non-regular lock file {}", lock_path.display())));
        }
        refuse_symlink(&lock_path).map_err(LockError::OwnFile)?;
  ```
- **Concrete Failure Mode:**
  1. Unlike `open_regular_file_inner` (`src/fsutil.rs:120-128`) and `append_frame` (`src/notebook/wal.rs:205-210`), `FileLock::acquire` only checks `is_symlink()` via `refuse_symlink` before calling `opts.open(&lock_path)` — it does not check `is_file()` pre-open. If `.{fname}.lock` is a pre-existing FIFO or device node, `opts.open` opens it (with POSIX-unspecified `O_RDWR` FIFO semantics) before `fmeta.file_type().is_file()` rejects it.
  2. After `opts.open`, it calls `refuse_symlink(&lock_path)` again without verifying on Unix that `(fmeta.dev(), fmeta.ino())` matches `fs::symlink_metadata(&lock_path)`. If `lock_path` was swapped (e.g., in a shared directory such as `--notebook /tmp/nb.tsv`) between `open` and the second `symlink_metadata`, `FileLock` can lock an unlinked or different inode than the path currently at `lock_path`, defeating mutual exclusion or failing to detect a symlink race.
- **Minimal Defensive Fix:**
  Check `symlink_metadata(&lock_path)` for non-regular files (not just symlinks) before opening, and verify post-open on Unix that `symlink_metadata(&lock_path)` is still a regular file with the same `(dev, ino)` as `fmeta`:
  ```rust
        if let Ok(meta) = fs::symlink_metadata(&lock_path) {
            if meta.file_type().is_symlink() {
                return Err(LockError::OwnFile(format!("refusing symlinked lock file {}", lock_path.display())));
            }
            if !meta.file_type().is_file() {
                return Err(LockError::OwnFile(format!("refusing non-regular lock file {}", lock_path.display())));
            }
        }
        let mut opts = private_open_options(true);
        opts.read(true).create(true);
        let file = opts.open(&lock_path).map_err(|e| LockError::OwnFile(format!("open lock {}: {e}", lock_path.display())))?;
        let fmeta = file.metadata().map_err(|e| LockError::OwnFile(format!("fstat lock {}: {e}", lock_path.display())))?;
        if !fmeta.file_type().is_file() {
            return Err(LockError::OwnFile(format!("refusing non-regular lock file {}", lock_path.display())));
        }
        let pmeta = fs::symlink_metadata(&lock_path).map_err(|e| LockError::OwnFile(format!("stat lock {}: {e}", lock_path.display())))?;
        if pmeta.file_type().is_symlink() || !pmeta.file_type().is_file() {
            return Err(LockError::OwnFile(format!("refusing swapped lock file {}", lock_path.display())));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if fmeta.dev() != pmeta.dev() || fmeta.ino() != pmeta.ino() {
                return Err(LockError::OwnFile(format!("refusing swapped lock file {}", lock_path.display())));
            }
        }
  ```

---

### Partition Verdict

**`FIX_FIRST`** — Fix F-01 (`salvage_wal` promotion parity with `parse_wal`) and F-02 (`b31` domain separation on `.bolt-continuity`), and apply F-03 (`FileLock::acquire` pre-open regular-file check and post-open `dev/ino` check) prior to release.