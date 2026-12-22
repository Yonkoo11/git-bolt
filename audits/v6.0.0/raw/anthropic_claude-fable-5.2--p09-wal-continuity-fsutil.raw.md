# Audit of partition p09-wal-continuity-fsutil (`git-bolt` v6.0.0)

**Verdict: `FIX_FIRST`.** Seven findings (three Medium, four Low); none is a digest-forgery or silent-acceptance bug. The Medium ones are a bypass of the "never wipe retired `GBWF` v1 WALs" guarantee, a salvage/parse disagreement, and a torn-tail availability problem.

This is a source review only; nothing was compiled or run. I could not see `src/notebook.rs`, `src/cache/*` or `src/main.rs`, so findings that depend on a caller say so.

---

## P09-01 — Medium — `doctor --repair` guard can be bypassed, and the retired or future WAL is then unlinked

**Location:** `src/notebook/wal.rs`, `has_unsupported_future_frame` and `rewrite_wal`.

```rust
while pos + 8 <= raw.len() {
    if &raw[pos..pos + 4] != WAL_FRAME_MAGIC {
        return None;                       // gives up; "nothing unsupported here"
    }
    ...
            if next > raw.len() || next <= pos {
                return None;               // gives up on a damaged length field
            }
```
```rust
pub(super) fn rewrite_wal(wal_path: &Path, nb: &Notebook) -> Result<(), String> {
    if nb.is_empty() {
        match fs::remove_file(wal_path) {
```

The guard only inspects version bytes at frame boundaries it can reach by walking structurally from offset 0. `salvage_wal`, by contrast, scans byte by byte and only accepts v2 frames. The two disagree as soon as the structural walk breaks.

**Failure mode A (retired v1 WAL):**
1. A 5.x `wal.nb` (all `GBWF` v1 frames) has damage in the first four bytes, so the magic no longer matches.
2. The command fails with exit 3 ("invalid frame magic"), and the user runs `git bolt doctor --repair`.
3. `has_unsupported_future_frame` returns `None` at `pos = 0`, so the guard does not fire.
4. `salvage_wal` finds no v2 frame; every intact v1 frame fails the version check. `kept` is empty.
5. `rewrite_wal(empty)` calls `fs::remove_file`. Every intact v1 frame that `parse_wal_v1` or `migrate` could have recovered is gone.

**Failure mode B (mixed file):** a v2 frame with a corrupted `n1`/`n256` field, followed by v1 or future-version frames. The guard returns `None` on `next > raw.len()`; salvage keeps only v2 frames; the rewrite drops the rest.

This assumes `doctor --repair` calls the guard, then `salvage_wal`, then `rewrite_wal`. That ordering is implied by the doc comments but lives outside this partition.

**Fix:**
- When the structural walk cannot advance (magic mismatch or bad length), do not return `None`. Scan the remainder for `GBWF` and return `Some(..)` if any occurrence has `ver != WAL_FRAME_VERSION`. At minimum, refuse if `parse_one_frame_with(raw, probe, _, RETIRED_WAL_FRAME_VERSION_V1, RETIRED_WAL_FRAME_CTX_V1)` succeeds anywhere.
- Never `remove_file` a non-empty WAL that salvaged zero records. Rename it to `wal.nb.damaged.<ts>` and sync the directory. Preferably quarantine the pre-repair bytes on every lossy rewrite.

---

## P09-02 — Medium — `salvage_wal` treats legitimate legacy→canonical promotions as conflicts

**Location:** `src/notebook/wal.rs`, `salvage_wal` (`ingest` closure) versus `ingest_wal_record`.

The strict parser accepts promotion:
```rust
// Symmetric canonical-over-legacy promotion matching `Notebook::overlay_from`.
if prev_legacy && !is_legacy && kind == ObjKind::Commit { ...insert...; return Ok(()); }
if !prev_legacy && is_legacy && prev_kind == ObjKind::Commit { return Ok(()); }
```
The salvager does not:
```rust
if (prev_kind, prev_b3) != (kind, b3) {
    if first_conflict.is_none() { first_conflict = Some(nb.two_records(pos, kind, oid, b3)); }
    nb.entries.remove(&oid);
    nb.legacy_h1_commits.remove(&oid);
    ... conflicts.insert(oid, set);
```

**Failure mode:**
1. A WAL holds a legacy commit row (kind byte `LEGACY_COMMIT_KIND_BYTE`, H1 digest) and a later canonical row for the same OID. `parse_wal` accepts this.
2. The WAL suffers unrelated damage, such as a torn tail (see P09-03).
3. `doctor --repair` runs `salvage_wal`. The commit is reported as "conflicting records for one Git ID" and both rows are removed from `kept`.
4. The rewritten WAL has lost a valid canonical observation, and the user sees a false disagreement.

The `conflicts` set is `BTreeSet<(ObjKind, B3Digest)>` and drops the legacy flag. An H1 digest and a `b31` digest are therefore shown as two competing digests of the same kind, which is the profile conflation the release is meant to prevent.

**Reachability:** `append_frame` never writes legacy rows, so this needs a v2 WAL that received them through `rewrite_wal` or a migration path. I cannot confirm from this partition whether that occurs in 6.0.0. The parser clearly anticipates it.

**Fix:** factor the reconciliation into one function returning `Same | PromoteNew | KeepPrev | Conflict` and call it from both `ingest_wal_record` and the salvage closure. Carry the legacy flag in `conflicts`.

---

## P09-03 — Medium — A torn WAL tail after a crash fails every command with exit 3 until manual repair

**Location:** `src/notebook/wal.rs`, `append_frame`, `load_wal_opt`, `parse_wal_with`, and the module doc.

```rust
let pre_len = file.seek(SeekFrom::End(0))...;
if let Err(e) = file.write_all(&frame).and_then(|()| file.sync_data()) {
    let rb = file.set_len(pre_len).and_then(|()| file.sync_data());
```

The module doc says "a crash at any point leaves 100% of observations intact and idempotent". Earlier frames do survive, but the file becomes unreadable.

**Failure mode:**
1. Power loss or `SIGKILL` lands during a multi-block append, or `ENOSPC`/`EIO` occurs and the rollback `set_len` also fails.
2. `wal.nb` ends with a partial frame, or with a zero-filled extension where the size was persisted but the data was not.
3. Every later `load_wal_opt` waits through its 100 ms retry schedule and then returns `OwnFiles` (exit 3).
4. This affects every repository sharing the Notebook until someone runs `doctor --repair`. There is no writer-side recovery.

Fail-closed is defensible, but the torn bytes were never acknowledged, so auto-recovery loses nothing.

Separately, `append_frame` appends at whatever EOF it finds. It relies entirely on the caller having parsed the WAL under the same lock. If any caller skips that, a valid frame is written after garbage and is reachable only by salvage.

**Fix:**
- Under the writer lock, before appending, walk the frames. If the remainder after the last verified frame is shorter than its declared length, has an incomplete header, or is all zero bytes, truncate to the last verified boundary and `sync_data()`. An acknowledged frame cannot decay into any of those shapes. A full-length frame with a checksum mismatch stays exit 3.
- Have the caller pass the byte length it validated and refuse in `append_frame` if `pre_len` differs.
- Correct the module doc.

---

## P09-04 — Low — Check-then-open follows symlinks; no identity check off Unix; `FileLock` can create a file through a planted symlink

**Location:** `src/fsutil.rs`, `open_regular_file_inner` and `FileLock::acquire`; `src/notebook/wal.rs`, `append_frame`.

```rust
refuse_symlink(&lock_path).map_err(LockError::OwnFile)?;
let mut opts = private_open_options(true);
opts.read(true).create(true);
let file = opts.open(&lock_path)...      // follows a symlink swapped in after the check
```
```rust
#[cfg(unix)]
{ ... if fmeta.dev() != meta.dev() || fmeta.ino() != meta.ino() { ... } }
```

**Failure mode:**
- On Unix, a symlink swapped in between `refuse_symlink` and `open(create)` makes `FileLock::acquire` create an empty `0600` file at the link target. The post-open `refuse_symlink` then returns an error, but the file already exists.
- On Windows there is no post-open identity check in `open_regular_file_inner` or `append_frame`. The lstat-then-open window is unguarded, and `append_frame` would write a frame into the link target.

This needs write access to the Notebook directory, hence Low.

**Fix:** open with no-follow semantics via `custom_flags`: `O_NOFOLLOW` per target on Unix, `FILE_FLAG_OPEN_REPARSE_POINT` on Windows, then reject if the opened handle is a reparse point. In `FileLock`, try `create_new(true)` first and fall back to a no-follow open on `AlreadyExists`.

---

## P09-05 — Low — WAL is read with no size ceiling, up to five times

**Location:** `src/notebook/wal.rs`, `load_wal_opt`; `src/fsutil.rs`, `read_regular_bytes_opt`.

```rust
for delay_ms in [5u64, 15, 30, 50, 0] {
    let Some(raw) = read_regular_bytes_opt(&wal_path, "notebook WAL")...
```

**Failure mode:** an oversized or corrupt `wal.nb` (for example a multi-GiB or sparse file) is read fully into memory. Because it fails to parse, it is re-read on each retry. The process aborts on allocation failure instead of returning exit 3. Every other own-file in this module is bounded.

**Fix:** use `read_bounded_regular_bytes_opt` with an explicit WAL cap derived from the compaction threshold plus generous headroom. Do not retry on errors that cannot come from a racing append: bad magic at offset 0, version mismatch, oversize.

---

## P09-06 — Low — Frames are unchained, so truncation at a frame boundary is undetectable

**Location:** `src/notebook/wal.rs`, `encode_frame` and `parse_wal_with`.

```rust
let tag = hash_with_context_key(WAL_FRAME_CTX, &out);   // covers this frame only
```

**Failure mode:** if `wal.nb` loses its last k frames exactly at a boundary (filesystem rollback, backup restore, external truncate), `parse_wal` returns success with fewer observations. `GBNB` v3 shards detect this through their whole-file trailer; the WAL does not. The continuity snapshot only protects the cache path. A later changed object for a dropped OID is recorded as new instead of producing exit 2.

**Fix:** include the previous frame's tag (or a running count and offset) in each frame's authenticated header and verify the chain in `parse_wal_with`. This needs a `GBWF` version bump, so it may be better scheduled for 7.0.0 and documented as a known limit in `SPEC.md` for now.

---

## P09-07 — Low — Atomic rename has no retry for transient Windows sharing violations

**Location:** `src/fsutil.rs`, `atomic_write_new_file_inner`.

```rust
fs::rename(&tmp_path, path).map_err(|e| format!("rename {} -> {}: {e}", ...))?;
```

**Failure mode:** on Windows, an antivirus or indexer handle on the new temp file or the destination makes `rename` fail with `ERROR_ACCESS_DENIED` or `ERROR_SHARING_VIOLATION`. The failure propagates as a hard error from WAL creation, `rewrite_wal`, and whatever shard, pins or cache writers call this helper. Depending on the caller, that may surface as exit 3. Git itself retries here.

**Fix:** on `cfg(windows)`, retry `rename` a bounded number of times with short backoff on `PermissionDenied` (and raw OS error 32) before failing.

---

## Items to confirm outside this partition

- **`append_frame` cannot write legacy rows.** It hard-codes `encode_frame(entries, &BTreeSet::new())`. If any `PreparedMerge` path sends a legacy H1 commit through the WAL, it is persisted as canonical and returned by `find_commits_in_wal`. Either add a `debug_assert`/typed parameter or confirm that no caller does this.
- **Lock scope in `continuity::append`.** `advance()` runs after `merge.save()` consumes `merge`. If `PreparedMerge` owns the `FileLock`, the snapshot and `Trail::save` happen outside the writer lock. A non-append operation such as `doctor --repair` could then be linked into the trail as if it were an append-only step. Confirm the lock outlives `advance`.
- **Reader load order.** A lock-free reader must read `wal.nb` before the shards. Otherwise a concurrent compaction (shards renamed, then WAL unlinked) can hide observations from it.
- **Repair and migrate must not call `advance_after_compaction`.** Only truly lossless transitions may extend the trail.

## Minor notes (non-blocking)

- Stale comments: `has_unsupported_future_frame` refers to "> WAL_FRAME_VERSION" and "reserved v1 flags", but the code refuses any version other than 2. `find_commits_in_wal` says "canonical H3 commits".
- `ensure_private_dir` sets `0700` only on the leaf; intermediate directories created by `create_dir_all` keep the umask default.
- `atomic_write_new_file_inner` returns `Err` if `sync_dir` fails after a successful rename, so the caller sees a failure although the new content is in place. This is harmless for idempotent callers but worth documenting.
- `continuity.rs`: within the code visible here, the trail and snapshot logic fails closed on every path I traced; any mismatch, unreadable file, symlink, or bad tag leads to `Recheck`. No finding beyond the lock-scope question above.