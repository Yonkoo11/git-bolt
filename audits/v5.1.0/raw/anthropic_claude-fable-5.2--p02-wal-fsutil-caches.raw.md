# Audit of `git-bolt` v5.1.0, partition p02-wal-fsutil-caches

**Verdict: not a PASS.** I found five concrete defects (one Medium, four Low), all in `src/notebook/wal.rs` and `src/fsutil.rs`. I found no verification bypass or stale-coverage path in `continuity.rs`, `cache/frontier.rs` or `cache/catalog.rs`.

This is from reading the supplied source only; nothing was compiled or run. `src/notebook.rs` and `src/hooks/*` were not in the partition, so properties 2, 3 and 5 could only be checked where they touch these five files. The cross-partition assumptions I could not confirm are listed at the end.

---

## P02-01 — Medium — A crash during append leaves a zero-length or torn `wal.nb` that fails every later load with exit 3

**Location:** `src/notebook/wal.rs`
- `parse_wal`: `if raw.is_empty() { return Err(BoltError::own_files("empty WAL file")); }`
- `parse_one_frame`: the "truncated frame header", "truncated frame body", "invalid frame magic" and "checksum mismatch" errors, all propagated by `parse_wal`, `load_wal_opt` and `find_commits_in_wal`
- `append_frame`: `opts.create(true).append(true)` … `write_all(&frame)` … `sync_data()`

**Failure mode:**
1. `append_frame` creates `wal.nb`; this recurs after every checkpoint, since the WAL is unlinked and recreated.
2. Power is lost, or the process is SIGKILLed, after the `open(O_CREAT)` but before `sync_data()` returns. On a busy machine another process's fsync can commit the journal transaction holding the new, still-empty inode.
3. After reboot `wal.nb` is 0 bytes, or holds a short or zero-filled partial frame when the frame spans more than one block (roughly 77 or more SHA-1 rows).
4. That frame was never acknowledged to any caller, yet `parse_wal` now returns `OwnFiles`. Unless `load_dir` handles this itself, every hook in every repository sharing the Notebook exits 3 until someone runs `git bolt doctor --repair` by hand.
5. The same strict parse produces a spurious exit 3 if any reader of `wal.nb` runs without `.notebook.lock` while an appender is mid-`write_all`, because a buffered read can observe a partially extended file. Whether such lock-free readers exist depends on `notebook.rs`.

Rejecting an empty file adds no tamper evidence, because a deleted `wal.nb` is already accepted (`load_wal_opt` returns `Ok(None)`).

**Minimal fix:**
- Treat a zero-length WAL as an empty `Notebook`.
- Treat an unverifiable tail as uncommitted when no BLAKE3-verified frame follows it. `salvage_wal` already has this forward probe (`saw_corrupt_tail` versus `saw_corrupt_middle`).
- Have `parse_wal` return `(Notebook, valid_len)`. Lock-free readers ignore bytes past `valid_len`. The next writer, under `.notebook.lock`, does `set_len(valid_len)` plus `sync_data()` before appending and emits a warning.
- Keep exit 3 for mid-file damage, bad kind bytes, future versions, and exit 2 for conflicts.

The truncation changes the WAL fingerprint, so the continuity trail invalidates itself and the next hook rechecks.

## P02-02 — Low — Rollback after a failed append cannot work on Windows and its error is discarded

**Location:** `src/notebook/wal.rs::append_frame`
```rust
opts.create(true).append(true);
...
} else { let _ = file.set_len(pre_len); }
```

**Failure mode:**
1. On Windows, `OpenOptions::append(true)` opens the handle with `FILE_GENERIC_WRITE & !FILE_WRITE_DATA`.
2. `File::set_len` needs `FILE_WRITE_DATA`, so as far as I know it fails with "Access is denied" on that handle. This is from my reading of std's Windows open path, not a test.
3. A partial `write_all` (disk full, quota, I/O error on a removable or network volume) therefore leaves the torn frame in place, and the `let _ =` hides the failed rollback.
4. The result is the P02-01 state, without any power loss.

On every platform the truncation is also unsynced and its failure is silent.

**Minimal fix:** Open without append mode (`read(true).write(true).create(true)`) and `seek(SeekFrom::End(0))`; this is safe because the caller holds the exclusive lock. Then `set_len` works everywhere. Include any rollback failure in the returned error. The tail tolerance from P02-01 covers the residue.

## P02-03 — Low — The `wal.nb` directory entry may never be fsynced

**Location:** `src/notebook/wal.rs::append_frame`
```rust
let existed = fs::symlink_metadata(wal_path).is_ok();
...
if !existed { sync_dir(parent)...?; }
```

**Failure mode:**
1. Process A creates `wal.nb`, writes the first frame and completes `sync_data()`.
2. A is killed before `sync_dir` (a wide window on an HDD), or `sync_dir` returns an error. The file stays.
3. Every later append sees `existed == true` and skips the directory sync.
4. Up to 4,095 acknowledged records then depend on a directory entry that was never fsynced. A power loss can drop the whole file on any filesystem where `fdatasync` does not also persist the name.

Mainstream ext4, XFS, btrfs and APFS persist the name in practice, which is why this is Low. It still contradicts the invariant the code is trying to enforce.

**Minimal fix:** Key the sync on file length and do it before the first frame is written:
```rust
if pre_len == 0 { sync_dir(parent)?; }   // before write_all
```
A non-empty WAL then implies a completed directory sync. A crash in between leaves a durable empty WAL, which P02-01's fix accepts. The cost is unchanged: one directory fsync per WAL generation.

## P02-04 — Low — `has_unsupported_future_frame` can be made to refuse repair permanently

**Location:** `src/notebook/wal.rs::has_unsupported_future_frame`, the `pos += 1` byte-wise scan that returns `Some("unsupported WAL version …")` on any `GBWF` match.

**Failure mode:**
1. Once a frame fails to verify, the scan walks through its payload one byte at a time.
2. That payload is Git OIDs and BLAKE3 digests, and Git OIDs can be chosen by grinding. A blob or commit whose OID starts with `47 42 57 46` followed by a byte other than `01`, or by non-zero flag bytes, costs about 2³² hashes.
3. An attacker publishes such an object; the victim fetches or commits it and it lands in the victim's global WAL.
4. If the frame holding it is later torn or bit-rotted, the scan reports "unsupported WAL version N; upgrade git-bolt before repairing".
5. Assuming the repair path gates on this helper, as its doc comment says, `doctor --repair` refuses, and combined with P02-01 the shared Notebook stays at exit 3 with no supported way out.

A single bit flip in bytes 4–7 of a real frame header has the same effect. The same scan pattern, shared with `salvage_wal`'s probe, re-hashes the remainder at every fake header, so a crafted file makes repair quadratic.

**Minimal fix:**
- Only treat a header as a future frame at a real frame boundary: offset 0 or immediately after a verified frame.
- In byte-scan mode, additionally require that the declared `n1` and `n256` give a frame length that fits in the remaining bytes. That raises the grinding cost to roughly 2⁶⁸.
- Otherwise fall through to normal salvage.

## P02-05 — Low — Symlink check-then-open races on write paths

**Location:** `src/fsutil.rs` and `src/notebook/wal.rs`
- `append_frame`: `refuse_symlink(wal_path)` then `opts.create(true).append(true).open(wal_path)`, followed only by `is_file()`
- `FileLock::acquire`: `refuse_symlink` → `open(create)` → `is_file()` → `refuse_symlink`
- `ensure_private_dir`: `symlink_metadata` → `create_dir_all` → `set_permissions(0o700)`, which follows links

**Failure mode:** This needs an attacker who can write to the Notebook's parent directory, for example `--notebook` pointing into a shared or `/tmp`-like directory.
1. The attacker swaps a symlink in between the check and the open.
2. `append_frame` then appends WAL frames to any regular file the victim can write.
3. `FileLock::acquire` can create an empty `0600` file at a dangling link target, or lock a different inode than other writers, which silently removes mutual exclusion.
4. `ensure_private_dir` can chmod an arbitrary victim-owned directory to `0700`.

The read path (`open_regular_file_inner`) already guards against this with a dev/ino comparison; the write paths do not.

**Minimal fix:**
- After opening, compare `file.metadata()` against a fresh `fs::symlink_metadata(path)`: regular file, not a symlink, same dev/ino on Unix. Do this before writing or locking.
- On Unix add `custom_flags(O_NOFOLLOW)` using per-target constants, which needs no `unsafe`.
- In `ensure_private_dir`, re-check with `symlink_metadata` that the path is a real directory before `set_permissions`.

---

## Property 4: advisory cache durability

I found no bypass, stale coverage claim or crash from losing or rolling back `.bolt-continuity`, `manifest` or `pages-*`.

- **Lost, truncated or garbage files:** every load path (`Trail::load`, `Frontier::load`, `Run::lookup`) checks a BLAKE3 checksum first, and a failure yields `None`, i.e. a cold path.
- **Rollback to an older cache file:** `Trail::load` re-snapshots the live Notebook against the stored cutoff, and `Seal::capture` / `still_same` revalidate the object store. An old receipt is either still true or rejected.
- **Ordering:** `wal.nb` and the shards are synced before any receipt naming them is written, so a receipt cannot outlive the data it describes.
- **Page/manifest mismatch:** pages are bound to the manifest by checksum, so a mismatched pair only produces misses.

One hardening note: `Frontier::load` and `load_wal_opt` use the unbounded `read_regular_bytes_opt`. A pathologically large `manifest` would exhaust memory rather than fall back cold; a generous cap would turn that into a clean miss.

## Cross-partition assumptions to confirm in `notebook.rs`

1. **Reader ordering.** Lock-free readers (`load_dir`, `find_commits_by_b3_range`, `count_entries_*`) must read `wal.nb` before the shards, or hold the lock. Otherwise a concurrent checkpoint can hide records for the duration of the read.
2. **Legacy flag on append.** `append_frame` hard-codes `encode_frame(entries, &BTreeSet::new())`. If any merge path can append an un-promoted H1 commit, its legacy flag is dropped and the H1 digest is recorded as canonical H3.
3. **Promotion inside the WAL.** `ingest_wal_record` reports `TwoRecords` for a kind-4 H1 row followed by the H3 row for the same commit. `rewrite_wal` can emit kind-4 rows, so on-sight promotion must never append to a WAL that still holds the legacy row, or it will produce a false exit 2.
4. **Header-only counting.** If `count_entries_header_fast` sums `n1 + n256` from frame headers, it over-counts duplicates, including records already checkpointed when a crash happened before the unlink.
5. **Sweep scope.** The orphan sweep is only race-free for temp files created under the same `.notebook.lock`. For a single-file Notebook in a shared directory it should match the stem, not just `.bolt.tmp.`. Temp files orphaned in `.git/bolt-frontier/` are written without a lock, and nothing in this partition sweeps them.
6. **Trail after repair or lossy rewrite.** `advance_after_compaction` is only sound if compaction is strictly lossless. Any path that drops rows (repair, conflicts) must not call it.