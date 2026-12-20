### Audit Findings — Partition `p01-delta-v500-to-v510`

---

#### F1 — High: Symlink bypass of `bolt.ignorePaths` allows skipping hooks on protected repositories
- **Location:** `src/hooks/mod.rs` — `match_ignored_path`
  ```rust
  let canon_git_dir = fs::canonicalize(&abs_git_dir).ok();
  for raw in active_entries {
      let Some(prefix) = resolve_ignore_prefix(raw) else {
          continue;
      };
      if abs_git_dir.starts_with(&prefix) {
          return Some(raw.clone());
      }
      if let Some(ref c_gd) = canon_git_dir {
          ...
  ```
- **Concrete Failure Mode:**
  1. A user configures `git config --global --add bolt.ignorePaths /tmp` (the documented default) while keeping protected repositories under `/home/alice/prod`.
  2. A symlink exists inside `/tmp` pointing to the protected repository or its Git directory — e.g., `/tmp/shortcut -> /home/alice/prod` or `/tmp/evil.git -> /home/alice/prod/.git` (created by a user, build tool, or an untrusted script running `ln -s "$PWD" /tmp/x && git -C /tmp/x ...` or setting `GIT_DIR=/tmp/evil.git`).
  3. When a hook runs (`post-commit`, `post-merge`, `post-rewrite`, `reference-transaction`), `abs_git_dir` is `/tmp/shortcut/.git` (or `/tmp/evil.git`), while `canon_git_dir` resolves to `Some("/home/alice/prod/.git")` (outside `/tmp`).
  4. Because `abs_git_dir.starts_with(&prefix)` is evaluated unconditionally *before* `canon_git_dir`, `/tmp/shortcut/.git` matches `/tmp` and **all `git-bolt` hooks silently return `Ok(())` without verifying or recording commits on the protected repository**.
  5. The same bypass occurs with lexical `..` traversal across a symlink (e.g., `/tmp/sub -> /home/alice/sub` with `GIT_DIR=/tmp/sub/../prod/.git`): `normalize_lexical` collapses `/tmp/sub/..` to `/tmp`, producing `abs_git_dir = /tmp/prod/.git` even though the kernel resolves it to `/home/alice/prod/.git`.
- **Minimal Defensive Fix:**
  When `canon_git_dir` succeeds (`Some(ref c_gd)`, which is always true for any real on-disk `GitRepo`), compare **only** `c_gd` against `fs::canonicalize(&prefix)` (and never against the uncanonicalized `abs_git_dir`). Reserve lexical `abs_git_dir.starts_with(&prefix)` strictly for the `canon_git_dir.is_none()` fallback (e.g. unit tests with non-existent paths):
  ```rust
  if let Some(ref c_gd) = canon_git_dir {
      if let Ok(c_prefix) = fs::canonicalize(&prefix)
          && c_gd.starts_with(&c_prefix)
      {
          return Some(raw.clone());
      }
  } else if abs_git_dir.starts_with(&prefix) {
      return Some(raw.clone());
  }
  ```

---

#### F2 — Medium: `Notebook::compact_at` emits false `TwoRecords` (exit 2) and depends on `read_dir` order when legacy H1 and canonical H3 commits overlap
- **Location:** `src/notebook.rs` — `Notebook::compact_at` (`tsv_by_shard` and `wal_by_shard` merge loops)
  ```rust
  if let Some(items) = tsv_by_shard.get(b) {
      for &(kind, oid, dig, tsv_is_legacy) in items {
          if let Some(&(prev_kind, prev_dig)) = nb.entries.get(&oid) {
              let nb_is_legacy = prev_kind == ObjKind::Commit && nb.legacy_h1_commits.contains(&oid);
              if prev_kind == kind && prev_dig == dig {
                  // Identical row already present; keep canonical marker if `.nb` is canonical.
              } else if !nb_is_legacy && tsv_is_legacy && prev_kind == ObjKind::Commit {
                  // `.nb` already holds the verified promoted canonical H3 entry for this commit.
              } else {
                  errors.push(BoltError::two_records(...));
              }
  ```
- **Concrete Failure Mode:**
  Unlike `Notebook::overlay_from` (used by `load_dir` / `count_entries_at` / `git bolt doctor`), `compact_at`'s inline `tsv_by_shard` merge loop is missing the symmetric promotion branch `nb_is_legacy && !tsv_is_legacy && kind == ObjKind::Commit` (and `wal_by_shard` is missing `!nb_is_legacy && is_legacy && prev_kind == ObjKind::Commit`). In addition, `tsv_by_shard` is populated during unsorted `fs::read_dir(path)` iteration.
  1. **Trigger 1:** `<xx>.nb` contains an un-upgraded legacy H1 commit (kind byte `4`, `nb_is_legacy == true`) and a v4 `<xx>.tsv` contains the canonical H3 entry for the same commit (`tsv_is_legacy == false`). `git bolt doctor` (`load_dir`) passes cleanly, but `git bolt notebook compact` fails closed with a false `TwoRecords` error (exit 2).
  2. **Trigger 2:** A v1–v3 `<aa>.tsv` (containing a misplaced legacy H1 commit row) and a v4 `<bb>.tsv` (containing the canonical H3 row for that same commit) coexist. If `read_dir` yields `<aa>.tsv` before `<bb>.tsv`, `nb` receives the legacy row first and the canonical row hits the `else` branch -> false `TwoRecords` (exit 2); in the opposite `read_dir` order, compaction succeeds.
- **Minimal Defensive Fix:**
  Sort legacy `.tsv` paths before reading/repartitioning them, and use symmetric canonical-over-legacy overlay logic (identical to `Notebook::overlay_from`) in both the `tsv_by_shard` and `wal_by_shard` loops:
  - Handle both `nb_is_legacy && !src_is_legacy && kind == ObjKind::Commit` (promote in place and remove from `legacy_h1_commits`) and `!nb_is_legacy && src_is_legacy && prev_kind == ObjKind::Commit` (keep existing canonical entry).
  - When `prev_kind == kind && prev_dig == dig && !src_is_legacy`, also clear `nb.legacy_h1_commits.remove(&oid)`.

---

#### F3 — Medium: `wal::append_frame` can strand a 0-byte `wal.nb` on crash/power loss during initial WAL creation, wedging the Notebook
- **Location:** `src/notebook/wal.rs` — `append_frame`
  ```rust
  let existed = fs::symlink_metadata(wal_path).is_ok();
  let mut opts = private_open_options(true);
  opts.create(true).append(true);
  let mut file = opts.open(wal_path).map_err(|e| format!("open notebook WAL {}: {e}", wal_path.display()))?;
  ...
  if let Err(e) = file.write_all(&frame).and_then(|()| file.sync_data()) {
      if !existed && pre_len == 0 {
          drop(file);
          let _ = fs::remove_file(wal_path);
      } else {
          let _ = file.set_len(pre_len);
      }
      return Err(format!("write/sync notebook WAL {}: {e}", wal_path.display()));
  }
  ```
- **Concrete Failure Mode:**
  1. When `wal.nb` does not yet exist (e.g., first commit after startup or right after a checkpoint/compaction), `opts.create(true).append(true).open(wal_path)` immediately creates a 0-byte `wal.nb` directory entry on disk.
  2. If the process is killed (`SIGKILL` / OOM) or power is lost between `open()` and `write_all(&frame)` + `sync_data()` (or if `write_all` fails with `ENOSPC` and power cuts before the unsynced `fs::remove_file(wal_path)` reaches disk), a **0-byte `wal.nb`** (or partial first frame) is stranded in the Notebook directory.
  3. Because `parse_wal` fails closed on `raw.is_empty()` (`BoltError::own_files("empty WAL file")`), every subsequent hook, `verify`, `check`, `scan`, `status`, and `notebook compact` fails closed with exit 3 until the user manually runs `git bolt doctor --repair`.
- **Minimal Defensive Fix:**
  When `!existed`, create the initial `wal.nb` atomically via `atomic_write_new_file(wal_path, true, |w| w.write_all(&frame).map_err(|e| format!("write notebook WAL: {e}")))`. This uses the exact same two durability barriers (`sync_all` + `sync_dir`) that `!existed` already incurs, ensures `0600` inode metadata is durably synced before `wal.nb` becomes visible, and makes a 0-byte or torn initial `wal.nb` impossible. On the `existed == true` error path, also call `let _ = file.sync_data();` after `file.set_len(pre_len)`.

---

#### F4 — Low: `wal::has_unsupported_future_frame` can falsely refuse `git bolt doctor --repair` on a damaged v1 `wal.nb`
- **Location:** `src/notebook/wal.rs` — `has_unsupported_future_frame`
  ```rust
  while pos + 8 <= raw.len() {
      if &raw[pos..pos + 4] == WAL_FRAME_MAGIC {
          if raw[pos + 4] != WAL_FRAME_VERSION {
              return Some(format!("unsupported WAL version {}; upgrade git-bolt before repairing", raw[pos + 4]));
          }
          if raw[pos + 5] != 0 || raw[pos + 6] != 0 || raw[pos + 7] != 0 {
              return Some("non-zero reserved WAL header flags; refusing to rewrite".to_owned());
          }
          if let Ok(frame) = parse_one_frame(raw, pos, 1) {
              pos = frame.next_offset;
              continue;
          }
      }
      pos += 1;
  }
  ```
- **Concrete Failure Mode:**
  1. A damaged/zeroed v1 WAL header starting with `GBWF\x00\x00\x00\x00` has version byte `0` (`< WAL_FRAME_VERSION`, impossible as a future version), yet `raw[pos + 4] != WAL_FRAME_VERSION` causes `repair_wal_file` to refuse repair with `"unsupported WAL version 0; upgrade git-bolt before repairing"`.
  2. When a v1 frame is corrupted so `parse_one_frame` fails at `pos`, the loop falls through to `pos += 1` and scans byte-by-byte across the unverified SHA-1/SHA-256/BLAKE3 hash payload of the damaged frame. Any incidental 4-byte `b"GBWF"` sequence inside those hash bytes (followed by a byte `!= 1` or non-zero bytes) triggers a false future-version refusal, blocking `git bolt doctor --repair`.
- **Minimal Defensive Fix:**
  Check `raw[pos + 4] > WAL_FRAME_VERSION` (strictly greater than v1) for future versions, and inspect only aligned frame boundaries (start at `pos = 0`, advancing by `frame.next_offset` on valid v1 frames; if a frame at `pos` fails v1 parsing, check only `pos` itself for a future version/flags before stopping, rather than byte-scanning inside corrupted payloads).

---

#### F5 — Low: `resolve_ignore_prefix` accepts filesystem root paths (`/`, `/tmp/..`, `C:\`), allowing accidental global hook bypass
- **Location:** `src/hooks/mod.rs` — `resolve_ignore_prefix`
  ```rust
  if !expanded.is_absolute() {
      return None;
  }
  Some(normalize_lexical(&expanded))
  ```
- **Concrete Failure Mode:**
  A global config entry such as `bolt.ignorePaths = /`, `bolt.ignorePaths = /tmp/..`, `bolt.ignorePaths = C:\`, or `bolt.ignorePaths = ~/..` (when `HOME=/root`) passes `expanded.is_absolute()` and normalizes to the filesystem root (`/` or `C:\`). Every repository on that filesystem then matches `starts_with(&prefix)`, silently disarming `git-bolt` hooks globally instead of being flagged in `cfg.invalid` by `git bolt doctor`.
- **Minimal Defensive Fix:**
  After `normalize_lexical(&expanded)`, reject paths that contain no `Component::Normal(_)` component:
  ```rust
  let normalized = normalize_lexical(&expanded);
  if !normalized.components().any(|c| matches!(c, Component::Normal(_))) {
      return None;
  }
  Some(normalized)
  ```

---

### Audited Areas with No Concrete Defects Found
- **Advisory cache durability boundary (`src/fsutil.rs`, `src/notebook/continuity.rs`, `src/cache/{frontier,catalog}.rs`):** All unsynced writes (`.bolt-continuity`, `.git/bolt-frontier/{manifest,pages-*}`) are BLAKE3-authenticated, written strictly after durable Notebook persistence, and fail closed to a cold fallback on missing, stale, reordered, or corrupted data.
- **Orphan `.bolt.tmp.*` scan & sweep (`scan_orphan_tmp_files`, `sweep_orphan_tmp_files_locked`):** Strictly matches git-bolt's generated temp-file grammar, inspects entries with `fs::symlink_metadata` (`is_file()`), never follows symlinks, and respects the 60s/live-PID grace window for unlocked probes and read-only scans.