### Audit Findings — Partition `p02-wal-fsutil-caches`

Audited `src/fsutil.rs`, `src/notebook/wal.rs`, `src/notebook/continuity.rs`, `src/cache/frontier.rs`, and `src/cache/catalog.rs`.

The advisory cache durability boundary (`src/notebook/continuity.rs`, `src/cache/frontier.rs`, `src/cache/catalog.rs`) and shared primitives in `src/fsutil.rs` are sound: `.bolt-continuity`, `.git/bolt-frontier/manifest`, and `.git/bolt-frontier/pages-*` are all BLAKE3-authenticated, and power-loss zero-filling, truncation, corruption, or write reordering between `manifest` and `pages-{slot}` cleanly degrades to a cold fallback or per-run cache miss without any verification bypass or crash.

Three concrete defects were found in `src/notebook/wal.rs`:

---

#### P02-1 — **High**: In-place `wal.nb` creation causes empty-WAL stranding on crash and 0-byte false exit-3 on concurrent reads

- **Location:** `src/notebook/wal.rs`, `append_frame` (lines 148–177) and `parse_wal` (lines 100–103)
  ```rust
  let existed = fs::symlink_metadata(wal_path).is_ok();
  let mut opts = private_open_options(true);
  opts.create(true).append(true);
  let mut file = opts.open(wal_path).map_err(...)?;
  ...
  if let Err(e) = file.write_all(&frame).and_then(|()| file.sync_data()) {
      if !existed && pre_len == 0 {
          drop(file);
          let _ = fs::remove_file(wal_path);
      } else {
          let _ = file.set_len(pre_len);
      }
      return Err(...);
  }
  ```
- **Concrete Failure Mode:**
  Whenever `wal.nb` does not yet exist (first write to a Notebook, or first write after every 4,096-record auto-checkpoint or `git bolt notebook compact`), `append_frame` creates `wal.nb` directly in-place at `0` bytes before writing `frame`:
  1. **Crash / power-loss empty-WAL stranding:** If the process is killed (`SIGKILL`, OOM, `Ctrl-C`) or power is lost after `opts.open(wal_path)` creates the directory entry and before `write_all(&frame)` + `sync_data()` commits (or if `write_all`/`sync_data` fails and `remove_file` fails or is not synced to the parent directory before power loss), a 0-byte `wal.nb` is stranded on disk. Because `parse_wal` fails closed on `raw.is_empty()` with `BoltError::own_files("empty WAL file")`, every subsequent `git bolt` command and Git hook fails with **exit 3** until the user manually runs `git bolt doctor --repair`.
  2. **Concurrent reader false-corruption:** Read-only commands (`git bolt verify`, `audit`, `status`, `doctor`, `find_commits_by_b3_range`) call `load_wal_opt` without holding `.notebook.lock`. Any reader opening `wal.nb` in the window between `open(create)` and `write_all(&frame)` reads 0 bytes and immediately fails with **exit 3** (`empty WAL file`).
- **Minimal Defensive Fix:**
  When `fs::symlink_metadata(wal_path)` returns `NotFound`, create the initial `wal.nb` atomically via `atomic_write_new_file` so a 0-byte `wal.nb` is never materialized on disk:
  ```rust
  match fs::symlink_metadata(wal_path) {
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
          return atomic_write_new_file(wal_path, true, |w| {
              w.write_all(&frame).map_err(|e| format!("write notebook WAL {}: {e}", wal_path.display()))
          });
      }
      ...
  }
  ```

---

#### P02-2 — **High**: Lock-free concurrent WAL readers can observe torn multi-page `O_APPEND` writes and fail with exit 3

- **Location:** `src/notebook/wal.rs`, `load_wal_opt` (lines 140–145) and `append_frame` (line 163)
  ```rust
  pub(super) fn load_wal_opt(dir: &Path) -> Result<Option<Notebook>, BoltError> {
      let wal_path = dir.join(WAL_FILE);
      let Some(raw) = read_regular_bytes_opt(&wal_path, "notebook WAL").map_err(BoltError::own_files)? else {
          return Ok(None);
      };
      parse_wal(&raw).map(Some).map_err(|e| e.prefix(format_args!("notebook {}", wal_path.display())))
  }
  ```
- **Concrete Failure Mode:**
  Previously, all Notebook shard writes used `atomic_write_new_file` (temp file + atomic `rename`), so lock-free readers could never see a partially written file. In v5.1.0, `append_frame` writes new frames in-place via `file.write_all(&frame)` under `.notebook.lock`, while `load_wal_opt` reads `wal.nb` lock-free.
  1. On Linux ext4 / WSL2 VHDX (and other OSes), buffered `write(2)` (`generic_perform_write` / `ext4_write_end`) copies user data into the page cache and advances `i_size` **one 4 KiB page at a time**, while `read(2)` (`filemap_read`) reads `i_size` **locklessly** (without holding `inode_lock`).
  2. When a writer appends any WAL frame larger than ~4 KiB (~80 entries — routine for normal commits, merges, or parallel test suites sharing a global Notebook), a concurrent reader (`git bolt verify`, `audit`, `status`, `doctor`, `find_commits_by_b3_range`) can reach EOF after only the first few pages of the new frame are visible.
  3. `parse_wal` then fails closed with `BoltError::own_files("WAL frame N: truncated frame body")` (**exit 3**) on a completely healthy Notebook.
- **Minimal Defensive Fix:**
  Preserve the lock-free fast path in `load_wal_opt`, and **only** when `parse_wal` returns an `OwnFiles` error, disambiguate a live concurrent writer from real on-disk corruption before failing:
  - Re-read `wal.nb` after synchronizing with `.notebook.lock` (e.g., via a shared lock `try_lock_shared` / `FileLock` on `dir`, or — when the directory is read-only — retrying briefly while `wal.nb`'s `(dev, ino, len, mtime)` is still changing).
  - If the re-read succeeds (or `wal.nb` was legitimately unlinked by a concurrent compaction), return the valid result; if `parse_wal` still fails once no writer holds `.notebook.lock`, return the `OwnFiles` error.

---

#### P02-3 — **Medium**: Symlink TOCTOU and unsynced rollback truncation on existing `wal.nb` in `append_frame`

- **Location:** `src/notebook/wal.rs`, `append_frame` (lines 151–171)
  ```rust
  refuse_symlink(wal_path)?;
  let parent = parent_or_dot(wal_path);
  ensure_private_dir(parent)?;
  let frame = encode_frame(entries, &BTreeSet::new())?;
  let existed = fs::symlink_metadata(wal_path).is_ok();
  let mut opts = private_open_options(true);
  opts.create(true).append(true);
  let mut file = opts.open(wal_path).map_err(...)?;
  let meta = file.metadata().map_err(...)?;
  if !meta.file_type().is_file() {
      return Err(...);
  }
  let pre_len = meta.len();
  if let Err(e) = file.write_all(&frame).and_then(|()| file.sync_data()) {
      if !existed && pre_len == 0 {
          drop(file);
          let _ = fs::remove_file(wal_path);
      } else {
          let _ = file.set_len(pre_len);
      }
      return Err(...);
  }
  ```
- **Concrete Failure Mode:**
  1. **Symlink TOCTOU:** `refuse_symlink(wal_path)?` runs before `encode_frame()`, and line 155 discards the `Metadata` from `fs::symlink_metadata(wal_path)` without checking `is_symlink()` / `is_file()`. Because `opts.open(wal_path)` follows symlinks and `file.metadata().is_file()` is `true` for a symlink targeting a regular file, replacing `wal.nb` with a symlink between lines 151 and 158 causes `append_frame` to append binary WAL frames to the symlink target (unlike `open_regular_file_inner` in `src/fsutil.rs`, which verifies `(dev, ino)` equality after `open`).
  2. **Unsynced rollback on partial write failure:** If `write_all(&frame)` partially writes to an existing `wal.nb` and fails (e.g., `ENOSPC` or transient `EIO`), `file.set_len(pre_len)` is called without a subsequent `file.sync_data()`. If power is lost before the kernel flushes the size rollback, the torn trailing bytes remain on disk and wedge the WAL in exit-3 corruption.
- **Minimal Defensive Fix:**
  On the existing-file branch of `fs::symlink_metadata(wal_path)` (paired with P02-1's `atomic_write_new_file` on `NotFound`):
  1. Reject `meta.file_type().is_symlink()` and `!meta.file_type().is_file()`.
  2. Open with `opts.append(true)` (without `.create(true)`), check `fmeta.file_type().is_file()`, and on Unix verify `fmeta.dev() == meta.dev() && fmeta.ino() == meta.ino()` before calling `write_all`.
  3. On `write_all`/`sync_data` error, follow `let _ = file.set_len(pre_len);` with `let _ = file.sync_data();`.