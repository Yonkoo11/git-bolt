**Verdict: not a PASS.** I found 2 High, 1 Medium and 5 Low defects, all from reading the diff; nothing was compiled or run. Code outside the partition (`notebook_files`, `sync_dir`, `private_open_options`, `advance`, `write_validated`, the cache readers) is not visible, so findings that depend on it are marked as conditional.

---

## F-01 — High — A torn or zero-length `wal.nb` strands the whole Notebook

**Location:** `src/notebook/wal.rs`
- `parse_wal`: `if raw.is_empty() { return Err(BoltError::own_files("empty WAL file")) }`, and any `parse_one_frame` error is fatal.
- `append_frame`: `opts.create(true).append(true)` followed by `write_all` + `sync_data`.
- Strict callers: `prepare_merge_with_oids`, `compact_at`, `load_dir`, `count_entries_header_fast`, `find_commits_in_wal`.

**Failure mode:**
1. A hook is in `append_frame`. Power is lost, or the process gets SIGKILL/Ctrl-C/OOM, either between `open(create)` and `write_all`, or part-way through a multi-page frame (a fetch or scan batch can be up to about 250 KB).
2. `wal.nb` is now 0 bytes, or ends in a partial or zero-filled frame. That frame was never acknowledged, so nothing is lost.
3. Every later `prepare_merge_with_oids` calls `load_wal_opt` and gets `OwnFiles`. Every hook in every repository sharing the Notebook exits 3, including `reference-transaction`.
4. `git bolt notebook compact` also refuses. Only `git bolt doctor --repair` recovers.

This contradicts the module's claim that a crash at any point leaves the WAL intact and idempotent. A second trigger needs no crash: `load_dir`, `count_entries_header_fast` and `find_commits_by_b3_range` take no lock visible in this diff, so they can read a half-written frame during a live append and report spurious corruption. Before v5.1.0 every Notebook file was replaced by rename, so this race did not exist.

**Fix:**
- Treat a zero-length `wal.nb` as `Ok(None)`.
- Have the parser return `(Notebook, valid_len)`. An invalid suffix with no later valid `GBWF` frame is an uncommitted tail: readers ignore it.
- The writer, under `.notebook.lock`, copies the tail aside, then `set_len(valid_len)` + `sync_data` before appending.
- Keep the hard failure for mid-file damage followed by a valid frame, for an unsupported version, and for non-zero flags.
- Create the first frame with the durable temp-and-rename path so a zero-length WAL can never exist.

---

## F-02 — High — `bolt.ignorePaths` follows symlinks at the configured prefix

**Location:** `src/hooks/mod.rs`, `match_ignored_path`:
```rust
if abs_git_dir.starts_with(&prefix) { return Some(..) }
...
if let Ok(c_prefix) = fs::canonicalize(&prefix) && c_gd.starts_with(&c_prefix) { return Some(..) }
```

**Failure mode A (malicious repository):**
1. The user sets a global entry for a scratch directory inside a project, for example `~/src/proj/tmp`.
2. Upstream adds a tracked symlink `tmp -> ..` (or `-> /`).
3. After checkout, `canonicalize(prefix)` resolves to `~/src` (or `/`).
4. The protected repository's canonical git dir now starts with that prefix. All four hooks return `Ok(())` for it and its siblings.

**Failure mode B (other local user):**
1. The entry is `/tmp/bolt-tests` or `/dev/shm/x`, which is absent after a reboot.
2. Another user runs `ln -s / /tmp/bolt-tests`.
3. Every repository the victim owns is silently skipped.

**Lesser variants:**
- The lexical-only match accepts `GIT_DIR=/tmp/link/../x/.git` or `--git-dir=/tmp/link/.git`, where the real git dir is elsewhere.
- `/`, `C:\`, or `~` with `HOME=/` are accepted as active prefixes, with only an Info line in `doctor`.

**Fix:**
- Make the skip decision only on canonical git dir against a trusted canonical prefix. If the git dir cannot be canonicalized, do not skip.
- Resolve the prefix component by component with `symlink_metadata`. Accept a symlink component only if it is owned by uid 0 (this keeps macOS `/tmp -> /private/tmp` working); accept none on Windows. Otherwise the entry is inactive and `doctor` warns.
- Reject a canonical prefix with no `Normal` component, or one that is an ancestor of `$HOME`.

Scope parsing itself looks sound: local, worktree and command scopes, valueless keys, and empty values cannot desynchronise the NUL parser. Non-UTF-8 values, relative values and case mismatches all fail safe (hooks run).

---

## F-03 — Medium — A WAL-versus-shard conflict blocks all writes and has no repair path

**Location:** `src/notebook.rs`
- `prepare_merge_with_oids`, checkpoint branch: `overlay_wal_into_shard` runs for every WAL shard.
- `repair_and_sweep_at` and `repair_wal_file` validate each file in isolation.

**Failure mode:**
1. `wal.nb` holds X=D and `<xx>.nb` holds X=D′. Each file loads cleanly on its own.
2. Below the threshold, only merges touching shard `xx` fail.
3. Once `wal_len + delta >= 4096`, every writing merge in every repository takes the checkpoint path and fails with `TwoRecords`, naming an OID unrelated to the current operation.
4. `compact_at` fails closed.
5. `doctor --repair --set-aside-conflicts` reports "every file loads; nothing to repair", while plain `doctor` fails via `load_dir`.

In v5.0.0 such a conflict stayed confined to its own shard.

**Fix:** In `repair_and_sweep_at`, after the per-file repairs, overlay the WAL onto the shards under the lock. In Strict mode report `RefusedConflict`. In SetAsideConflicts mode, save both files as evidence, drop the conflicting OID from the WAL through `rewrite_wal`, and record watch notes.

---

## F-04 — Low (Medium on Windows until F-01 is fixed) — `append_frame` rollback can silently do nothing

**Location:** `src/notebook/wal.rs`, `append_frame`: `let _ = file.set_len(pre_len);`

**Failure mode:**
1. The handle is opened append-only. On Windows, Rust opens such handles without `FILE_WRITE_DATA`, so `set_len` fails. This is from my knowledge of std, not tested here.
2. A short write (for example disk full) therefore leaves a partial frame in place.
3. The result is discarded on every platform, so the failure is invisible and leads straight into F-01.

**Fix:** Do the truncation through a handle opened with `.write(true)`, or open read+write and seek to the end instead of using append mode. Check the result, `sync_data` after truncating, and say in the returned error when the rollback failed.

---

## F-05 — Low — The WAL directory entry is synced only if this call created the file

**Location:** `src/notebook/wal.rs`, `append_frame`: `let existed = fs::symlink_metadata(wal_path).is_ok(); … if !existed { sync_dir(parent)? }`

**Failure mode:**
1. The first append creates `wal.nb` and syncs the data. The process is then killed before `sync_dir`, or `sync_dir` returns an error.
2. Every later append sees `existed == true` and never syncs the directory.
3. Later frames are acknowledged as durable while the file's directory entry is not guaranteed durable. A power loss can then lose the whole WAL.

In practice ext4 and XFS usually persist the entry with the file's first fsync, but POSIX does not promise it.

**Fix:** Create the first frame with `atomic_write_new_file` (file fsync, rename, directory fsync) and append only to a WAL created that way.

---

## F-06 — Low — `compact_at` gives a false exit 2 on states `load_dir` accepts

**Location:** `src/notebook.rs`, `compact_at`, the `.tsv` merge loop. It has only the arm `!nb_is_legacy && tsv_is_legacy`. `overlay_from` and the WAL loop also have `prev_legacy && !src_legacy && kind == Commit`.

**Failure mode:**
1. `<xx>.nb` holds a legacy H1 row (kind byte 4) for X, and a `.tsv` holds the canonical H3 row for X. This can happen after restoring or syncing an old `.tsv` following a compaction.
2. The same happens when two `.tsv` files carry legacy and canonical rows for X and the legacy one is read first. `tsv_by_shard` is filled in `read_dir` order, which is unsorted.
3. `doctor` (`load_dir`) passes, but `compact` returns `TwoRecords`.

**Fix:** Sort the `.tsv` paths before loading. Replace the hand-written loop with the shared `overlay_from` rules, including the promotion arm. This also removes the third copy of the overlay logic.

---

## F-07 — Low — `atomic_write_new_file` now fails after its commit point

**Location:** `src/fsutil.rs`, `atomic_write_new_file_inner`: `sync_dir(parent).map_err(..)?` runs after `rename` and `guard.disarm()`. It was previously `let _ = sync_dir(parent)`.

**Failure mode:**
1. The Notebook lives on a filesystem that rejects directory fsync, for example some 9p/drvfs, SMB or FUSE mounts under WSL2. This depends on what `sync_dir` does there.
2. Every shard write, checkpoint and `rewrite_wal` now returns an error even though the file was replaced.
3. Hooks fail permanently. `doctor --repair` prints "Refused … nothing in it was changed" about a file it did change.

**Fix:** Tolerate "unsupported" errors from directory fsync (`EINVAL`, `ENOTSUP`, and `EACCES` on Windows). For real I/O errors, return a distinct "written but not confirmed durable" error so callers do not report "unchanged".

---

## F-08 — Low — `count_entries_header_fast` double-counts WAL records

**Location:** `src/notebook.rs`, `count_entries_header_fast`: `total = total.saturating_add(w.len())`

**Failure mode:**
1. Every on-sight H1→H3 promotion appends to the WAL an OID that is already in its shard. A crash mid-checkpoint has the same effect.
2. `git bolt status` then reports more entries than `doctor` / `count_entries_at`.

**Fix:** Subtract WAL OIDs already present in their shard, or label the status figure as an upper bound while a WAL is pending.

---

## Areas with no defect found

- **Frame parsing:** all length arithmetic is checked, slices are bounded, and the checksum is verified before any record is used.
- **Checkpoint and compaction ordering:** shards are durable before `wal.nb` or `.tsv` is unlinked, and replay after a mid-checkpoint crash is idempotent, including promotions.
- **Orphan sweep:** exact filename grammar, `symlink_metadata` plus regular-file check, and `remove_file` never follows a link. The worst case is a dropped advisory write.
- **Unsynced caches:** I found no bypass in the diff. Notebook data is durable before any receipt is written, and the snapshot binds `wal.nb`. This holds provided the readers reject short or garbage files.

## Assumptions to confirm outside this partition

- `notebook_files()` never returns `wal.nb`. If it did, `repair_file` would treat the WAL as a damaged shard and rewrite it.
- `private_open_options` sets `O_NOFOLLOW`. Otherwise there is a gap between `refuse_symlink` and `open` in `append_frame`.
- `advance(.., wrote = true)` checks that the pre-compaction snapshot equals the prior trail's latest mark. If not, `compact_at` re-blesses an out-of-band change.
- The readers of `.bolt-continuity`, `manifest` and `pages-*` cope with zero-length or truncated files without panicking.
- Legacy `.tsv` files contain no tag rows. If they do, `validate_serializable` makes compaction fail permanently.