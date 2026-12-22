### Verdict: **BLOCK**

`src/notebook.rs` and `src/notebook/wal.rs` contain multiple release-blocking integrity, migration, and recovery defects: `git bolt doctor --repair` silently re-MACs checksum-corrupted `GBNB v3` shards (defeating the v3 integrity trailer) and wipes retired `5.x` `GBWF v1` WALs; `git bolt migrate` (`load_pre_b31_dir`) silently drops `<xx>.tsv` overlays whenever `<xx>.nb` exists and has an unchecked integer overflow panic; and unretired pre-`b31` `.tsv` files can be loaded into `b31` Notebooks and mislabeled as `GBNB v3` `b31` shards on compaction.

---

### Findings (sorted by severity)

#### 1. [HIGH] `doctor --repair` silently re-MACs checksum-corrupted `GBNB v3` shards, permanently blessing corrupted digests/OIDs (plus overflow panic & trailer-as-record fabrication in `salvage_binary`)
- **Location:** `src/notebook.rs` — `Notebook::repair_file` and `Notebook::salvage_binary`
- **Details:**
  1. When a `GBNB v3` shard fails `Notebook::parse_bytes` due to a keyed BLAKE3 trailer mismatch (`validate_binary_header`: `"binary notebook BLAKE3 checksum mismatch (corrupted shard)"`), `repair_file` only checks header magic/version/flags/profile and `body_len <= expected + BIN_TRAILER_LEN`, then unconditionally invokes `Self::salvage(&raw)` → `Self::salvage_binary(raw)`.
  2. `salvage_binary` **never verifies the 32-byte BLAKE3 trailer**. It parses every record in the body—including any bit-flipped/tampered OID or 32-byte BLAKE3 digest—treats all of them as valid (`dropped: 0`), mislabels the cause as `"unsorted or duplicate binary records"`, and `repair_file` rewrites the shard via `encode_binary()`, **computing a brand-new valid `GBNB v3` BLAKE3 trailer over the corrupted records**.
  3. If bytes are lost from the middle of a `GBNB v3` shard (so `raw.len() != BIN_HEADER_LEN + expected_body + BIN_TRAILER_LEN`, e.g., 32 bytes lost shifting the trailer into `body`), `salvage_binary` sets `body_end = raw.len()` and parses the shifted trailer bytes as record payload (any byte equal to `1..=4` at the kind offset fabricates a valid-looking record that gets re-MACed).
  4. In `salvage_binary`, `let expected_body = n1.saturating_mul(...).saturating_add(...)` is followed by **unchecked** addition `BIN_HEADER_LEN + expected_body + BIN_TRAILER_LEN`. If `expected_body` saturates near `usize::MAX`, this panics in debug builds or wraps in release builds (and if wrapped to `raw.len()`, `&raw[BIN_HEADER_LEN..body_end]` panics with an out-of-bounds slice).
- **Concrete reproducer:** Flip 1 bit in any stored digest inside a valid `GBNB v3` shard (`ab.nb`). `git bolt status` / `scan` correctly fails with `OwnFiles` (checksum mismatch). Run `git bolt doctor --repair`. It reports `Repaired { kept: N, dropped: 0, cause: "unsorted or duplicate binary records" }` and writes a freshly authenticated `ab.nb` containing the corrupted digest. The next `git bolt scan` fires a false-positive `NotebookRecord` (exit 2) collision alarm (or silently loses protection for the original OID if an OID bit flipped).
- **Minimal root-cause fix:**
  - Because a `GBNB v3` shard has a single whole-file BLAKE3 MAC (and is always written atomically via temp file + fsync + rename), an unverified/checksum-mismatched `GBNB v3` shard cannot distinguish intact records from corrupted ones. In `repair_file`, refuse to salvage/re-MAC any `GBNB v3` file whose BLAKE3 trailer fails verification (return `Repair::Refused` advising rescan/restore from backup; reserve `salvage_binary` strictly for checksum-valid files that only failed duplicate/unsorted/conflict checks—or if truncation recovery is explicitly desired, never silently re-MAC unauthenticated digests as trusted).
  - Replace `BIN_HEADER_LEN + expected_body + BIN_TRAILER_LEN` with `checked_add`, and cap `body` strictly to `min(raw.len(), BIN_HEADER_LEN + expected_body)` only when appropriate.

---

#### 2. [HIGH] `notebook_files()` silently hides `<xx>.tsv` overlays whenever `<xx>.nb` exists, causing silent data loss in `git bolt migrate` and breaking `doctor --repair` / `status`
- **Location:** `src/notebook.rs` — `notebook_files`, and its callers `Notebook::load_pre_b31_dir`, `Notebook::repair_and_sweep_at`, `Notebook::repair_cross_file_conflicts`, `Notebook::count_entries_header_fast`, and `Notebook::merge_and_save_locked_inner`
- **Details:**
  `notebook_files(path)` intentionally omits `<xx>.tsv` whenever `<xx>.nb` exists (`if !nb_stems.contains(&stem) { files.push(p); }`). However, `git-bolt` leaves `<xx>.tsv` on disk permanently as a read-only overlay alongside `<xx>.nb` (`prepare_merge_with_oids`: *"Permanent read-only legacy `<xx>.tsv` overlay: verify any OID absent from `<xx>.nb`/WAL against `<xx>.tsv` without ever mutating `<xx>.tsv`"*). Consequently:
  1. **`git bolt migrate` data loss (`load_pre_b31_dir`):** Any user who upgraded from v1–v4 (`.tsv`) to `5.x` (`.nb`) without running `notebook compact` has historical records in `<xx>.tsv` and newer records in `<xx>.nb`. `load_pre_b31_dir` calls `notebook_files(dir)`, **silently dropping every `<xx>.tsv` shard that has a `<xx>.nb` twin** (losing all records present only in `<xx>.tsv`, and missing conflicts/corruption in `<xx>.tsv`).
  2. **Unrepairable Notebooks (`repair_and_sweep_at` & `repair_cross_file_conflicts`):** `load_dir`, `compact_at`, and `prepare_merge_with_oids` all read both `<xx>.tsv` and `<xx>.nb` and fail closed on damage or conflict in `<xx>.tsv`. Yet `doctor --repair [--set-aside-conflicts]` calls `notebook_files`, completely ignoring `<xx>.tsv` whenever `<xx>.nb` exists—leaving the user permanently stuck with a broken Notebook that `doctor --repair` claims is clean.
  3. **Undercounting & missed corruption (`count_entries_header_fast` & `merge_and_save_locked_inner`):** When `<xx>.nb` and `<xx>.tsv` coexist, `count_entries_header_fast` never sees any `.tsv` file, skips the `count_entries_at` fallback, and undercounts entries (as does `ScanReport.total_entries` for untouched shards).
- **Concrete reproducer:** Create a sharded Notebook dir containing `01.tsv` (with 10 legacy entries) and `01.nb` (with 1 new entry, or with a record conflicting with `01.tsv`, or corrupt `01.tsv`).
  - `Notebook::load_pre_b31_dir(&dir)` returns only 1 entry (the 10 entries in `01.tsv` are silently lost).
  - If `01.tsv` is truncated or conflicts with `01.nb`, `Notebook::load_dir(&dir)` fails, while `Notebook::repair_at(&dir, RepairMode::SetAsideConflicts)` returns `Ok(vec![])`.
- **Minimal root-cause fix:**
  Include **both** `<00..ff>.tsv` and `<00..ff>.nb` in `notebook_files(path)` (sorted deterministically with `.tsv` before `.nb` so overlay precedence `.tsv < .nb < wal.nb` is preserved), matching `load_dir`. Update `load_pre_b31_dir` to load all `.tsv` files before `.nb` files (and also handle `legacy_v2_shards` counting if a pre-b31 dir contains only `.tsv` files).

---

#### 3. [HIGH] `wal::has_unsupported_future_frame` fails to reject retired `GBWF` v1 (`5.x`) WALs, causing `doctor --repair` to delete uncompacted `5.x` WAL observations
- **Location:** `src/notebook/wal.rs` — `has_unsupported_future_frame` (around lines 253–286); called from `src/notebook.rs` — `Notebook::repair_wal_file`
- **Details:**
  In `6.0.0`, `WAL_FRAME_VERSION` was bumped from `1` to `2` (`RETIRED_WAL_FRAME_VERSION_V1 = 1`), but `has_unsupported_future_frame` still checks:
  ```rust
  if ver > WAL_FRAME_VERSION {
      return Some(format!("unsupported WAL version {ver}; upgrade git-bolt before repairing"));
  }
  ```
  For a valid `5.x` WAL (`ver == 1`, or invalid `ver == 0`), `ver > 2` is `false`, `ver == 2` is `false`, `parse_one_frame` fails, and `has_unsupported_future_frame` returns `None`. `repair_wal_file` then runs `wal::salvage_wal(&raw)`, which rejects every `GBWF` v1 frame, yields an empty `Notebook` (`kept: 0`), backs up `wal.nb` to `wal.nb.damaged-1`, and calls `wal::rewrite_wal(wal_path, &empty)`—**removing `wal.nb`**. Unlike `GBNB v2` shards (which `repair_file` refuses to touch), `wal.nb` is wiped and renamed to `.damaged-1` (which `git bolt migrate` ignores), silently losing all uncompacted `5.x` WAL records.
- **Concrete reproducer:** Point `GIT_BOLT_NOTEBOOK` at a `5.x` Notebook directory containing uncompacted records in `wal.nb` (`GBWF` v1), and run `git bolt doctor --repair`. `wal.nb` is deleted (moved to `wal.nb.damaged-1`) with `kept: 0`. Running `git bolt migrate` afterward misses all those WAL entries.
- **Minimal root-cause fix:**
  In `has_unsupported_future_frame`, check `ver == RETIRED_WAL_FRAME_VERSION_V1` explicitly and return `Some("retired GBWF v1 WAL (pre-b31); run `git bolt migrate` to migrate to notebook/b31/".to_owned())`, and reject any `ver != WAL_FRAME_VERSION` (including `ver == 0` and `ver > WAL_FRAME_VERSION`). Also improve `parse_one_frame_with` to emit the same `git bolt migrate` hint when `rem[4] == RETIRED_WAL_FRAME_VERSION_V1` and `expected_ver == WAL_FRAME_VERSION`.

---

#### 4. [HIGH] Pre-`b31` `# git-bolt-notebook-v1` `.tsv` files are not retired in `b31` Notebooks and get mislabeled as `GBNB v3` `b31` on `notebook compact`
- **Location:** `src/notebook.rs` — `Notebook::parse_bytes`, `Notebook::load_dir`, `Notebook::prepare_merge_with_oids`, and `Notebook::compact_at`
- **Details:**
  In `6.0.0`, `GBNB v2` (`5.x`) shards and `GBWF v1` (`5.x`) WALs are retired and rejected because they store pre-`b31` digests (note that `collect_repo_digests_in_session` calls `session.anchored_tree_for(repo, &ctx, &target_oid, exp_tree)` with `exp_tree.profile().format_digest(&actual_tree)`, confirming tree digests are profile-dependent between `v0` and `b31`). Yet `# git-bolt-notebook-v1` `.tsv` files—which are even older (`v1–v4`, pre-`b31`) and carry no profile tag—are still accepted directly by `Notebook::parse_bytes`, `load_dir`, `prepare_merge_with_oids`, and `compact_at`:
  - `merge_iter_with_oids_legacy` only upgrades commits via `legacy_h1`; trees (and any other profile-changed object kinds) in `.tsv` are compared directly against `b31` digests, causing false-positive `NotebookRecord` (exit 2) collision alarms.
  - `compact_at` migrates `.tsv` tree/blob entries straight into `GBNB v3` shards stamped with `BIN_PROFILE_ID = b"b31\0"`, permanently mislabeling pre-`b31` digests as `b31`.
- **Concrete reproducer:** Set `GIT_BOLT_NOTEBOOK` to a legacy `v1–v4` `.tsv` Notebook directory (or flat `.tsv` file) and run `git bolt notebook compact` or `git bolt scan`. `compact` writes pre-`b31` tree digests into `GBNB v3` `b31\0` shards; `scan` fails with exit 2 (`NotebookRecord`) on tree objects instead of directing the user to `git bolt migrate`.
- **Minimal root-cause fix:**
  Retire `# git-bolt-notebook-v1` `.tsv` files in `Notebook::parse_bytes` (just like `GBNB v2`), failing closed with `OwnFiles`: `"retired legacy v1 TSV Notebook (pre-b31); run 'git bolt migrate' to migrate to notebook/b31/"`, and parse legacy `.tsv` strictly inside `load_pre_b31_dir` for read-only migration. (If `.tsv` support inside `b31` is genuinely unintended legacy carryover, this also eliminates the entire `.tsv`-overlay complexity in `compact_at` and `prepare_merge_with_oids`.)

---

#### 5. [MEDIUM] `load_pre_b31_dir` has an unchecked integer overflow panic (`24 + bytes1 + bytes256`) and silently mixes `b31` (`GBNB v3` / `GBWF v2`) files into pre-`b31` loads
- **Location:** `src/notebook.rs` — `Notebook::load_pre_b31_dir`
- **Details:**
  1. **Unchecked overflow / panic:**
     ```rust
     if raw.len() != 24 + bytes1 + bytes256 {
     ```
     Unlike `validate_binary_header`, `24 + bytes1 + bytes256` uses unchecked `+`. If `n1` and `n256` are large (e.g., `n1 = usize::MAX / 53`, `n256 = usize::MAX / 65`), `checked_mul` succeeds on both, and `24 + bytes1 + bytes256` **panics in debug mode** or **wraps in release mode** (and if the wrapped sum equals `raw.len()`, `&body[..bytes1]` panics with slice index out of bounds).
  2. **Silent `b31` / pre-`b31` profile mixing:** The `else` branches call `Self::parse_bytes(&raw)` (which accepts `GBNB v3` `b31`) and `wal::parse_wal(&raw)` (which accepts `GBWF v2` `b31`). If a directory contains any `GBNB v3` shard or `GBWF v2` WAL, `load_pre_b31_dir` silently merges `b31` digests into the pre-`b31` `Notebook` (causing either false `TwoRecords` errors or silent profile confusion for `git bolt migrate`).
  3. **Other rough edges:** If `dir` is a single flat legacy file, `dir.join(wal::WAL_FILE)` errors with `ENOTDIR` instead of skipping WAL lookup; `parse_binary_section` errors omit the filename prefix; and only the first `overlay_from` error is returned instead of `BoltError::join(errs)`.
- **Concrete reproducer:** Pass a 24-byte `00.nb` containing `GBNB\x02\x00\x00\x00` + crafted `n1`/`n256` summing past `usize::MAX` (e.g., `n1 = 0x04d4873ecade304d`, `n256 = 0x03f03f03f03f03f0` on 64-bit) to `load_pre_b31_dir` → panics.
- **Minimal root-cause fix:**
  Use `24usize.checked_add(bytes1).and_then(|v| v.checked_add(bytes256))`, reject `GBNB v3` and `GBWF v2` explicitly inside `load_pre_b31_dir` (accepting only `GBNB v2`, legacy `.tsv`, and `GBWF v1`), skip WAL lookup when `Self::is_single_file_path(dir)`, prefix binary section errors with `file.display()`, and return `BoltError::join(errs)`.

---

#### 6. [MEDIUM] Legacy `H1` commit promotion through `wal.nb` causes self-inflicted `TwoRecords` (exit 2) lockout
- **Location:** `src/notebook/wal.rs` — `ingest_wal_record` (lines 146–162) and `salvage_wal` (lines 331–351); `src/notebook.rs` — `Notebook::overlay_wal_into_shard`
- **Details:**
  1. `wal::parse_wal` and `wal::rewrite_wal` preserve `LEGACY_COMMIT_KIND_BYTE` (`4`) in `wal.nb`. If `wal.nb` contains a `kind=4` commit `(C, H1)` in Frame 1 (for example, written by `rewrite_wal` during `doctor --repair`) and `git bolt scan` subsequently verifies `C` and promotes it in `merge_iter_with_oids_legacy`, `prepare_merge_with_oids` takes the `AppendWal` fast path (`wal_len + delta < 4096`) and appends Frame 2 with `(C, kind=3, b31_digest)` to `wal.nb`. On the very next command, `wal::parse_wal` → `ingest_wal_record` sees `(Commit, H1)` followed by `(Commit, b31)` and **does not check `prev_legacy && !is_legacy`**, permanently locking out the Notebook with `TwoRecords` (exit 2). (`salvage_wal` has the same omission and flags it as a conflict.)
  2. In `src/notebook.rs`, `overlay_wal_into_shard` handles `prev_legacy && !is_legacy` but omits the symmetric `!prev_legacy && is_legacy && prev_kind == ObjKind::Commit` case that `overlay_from` and `repair_cross_file_conflicts` both allow. If a checkpoint writes a canonical commit to `00.nb` and then fails (e.g., `ENOSPC`) on another shard before unlinking `wal.nb` (which still holds `kind=4`), every future `prepare_merge_with_oids` fails with `TwoRecords` while `doctor --repair --set-aside-conflicts` sees no conflict and cannot fix it.
- **Concrete reproducer:** Create a `wal.nb` with a single `GBWF` v2 frame containing `(Commit, oid, H1)` encoded with `LEGACY_COMMIT_KIND_BYTE` (`4`). Append a second frame containing `(Commit, oid, canonical_b3)` encoded with kind `3` (exact sequence produced by `prepare_merge_with_oids` → `AppendWal`). Call `wal::parse_wal` → returns `Err(FailureKind::TwoRecords)`.
- **Minimal root-cause fix:**
  Apply the exact symmetric canonical-over-legacy rule from `Notebook::overlay_from` consistently in `wal::ingest_wal_record`, `wal::salvage_wal`, and `Notebook::overlay_wal_into_shard` (or eliminate `LEGACY_COMMIT_KIND_BYTE` entirely once Finding #4 retires legacy `.tsv` from `b31` Notebooks).

---

#### 7. [MEDIUM] `repair_file` on a header-damaged `.tsv` shard writes binary `GBNB v3` into `<xx>.tsv` and mislabels legacy `H1` commits as canonical `b31`
- **Location:** `src/notebook.rs` — `Notebook::repair_file` and `Notebook::salvage_legacy_tsv`
- **Details:**
  In `repair_file`:
  ```rust
  let write_as_tsv = raw.starts_with(b"# git-bolt-notebook-v");
  ```
  And in `salvage_legacy_tsv`, parsed `ObjKind::Commit` records are inserted into `nb.entries` **without** inserting their OIDs into `nb.legacy_h1_commits` (unlike `parse_legacy_tsv`). If a legacy `.tsv` shard has its first line corrupted or missing, `write_as_tsv` evaluates to `false`, so `repair_file`:
  1. Rewrites `<xx>.tsv` with **binary `GBNB v3` bytes** (confusing filename extension and binary/TSV detection), and
  2. Encodes every legacy `H1` commit with canonical kind byte `3` instead of `LEGACY_COMMIT_KIND_BYTE` (`4`), causing every commit in that shard to fail subsequent `scan` runs with false-positive `NotebookRecord` (exit 2) collision alarms.
- **Concrete reproducer:** Take a valid legacy `04.tsv` containing a commit line with an `H1` digest, delete line 1 (`# git-bolt-notebook-v1`), and run `Notebook::repair_at(&dir, RepairMode::Strict)`. `04.tsv` is overwritten as `GBNB v3` with kind byte `3` (canonical) and `legacy_h1_commits` empty.
- **Minimal root-cause fix:**
  In `salvage_legacy_tsv`, insert every salvaged `ObjKind::Commit` OID into `nb.legacy_h1_commits` (matching `parse_legacy_tsv`), and set `write_as_tsv` based on `raw.starts_with(b"# git-bolt-notebook-v") || file.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("tsv"))` (or retire `.tsv` per Finding #4).

---

#### 8. [LOW] Empty 24-byte retired `GBNB v2` files misreport `"truncated binary notebook header"` and `repair_file` gives the wrong guidance for retired `GBNB v2`
- **Location:** `src/notebook.rs` — `Notebook::validate_binary_header` and `Notebook::repair_file`
- **Details:**
  1. A valid 0-entry `GBNB v2` file is 24 bytes long (`magic(4) || ver(1) || flags(3) || n1(8) || n256(8)`), whereas `BIN_HEADER_LEN` for `GBNB v3` is 32 bytes. In `validate_binary_header`, `if raw.len() < BIN_HEADER_LEN` executes **before** `if raw[4] == RETIRED_BIN_VERSION_V2`, so an empty `5.x` shard reports `"truncated binary notebook header (24 bytes)"` instead of `"retired GBNB v2 Notebook (pre-b31); run 'git bolt migrate' to migrate to notebook/b31/"`.
  2. In `repair_file`, `if raw.len() >= 5 && raw[4] != BIN_VERSION` tells users with `raw[4] == 2` (`RETIRED_BIN_VERSION_V2`) to *"upgrade git-bolt before repairing"* instead of directing them to `git bolt migrate`.
- **Concrete reproducer:** Call `Notebook::parse_bytes` on a 24-byte `GBNB` v2 file with `n1 = 0, n256 = 0` → returns `"truncated binary notebook header (24 bytes)"`.
- **Minimal root-cause fix:**
  Check `if raw.len() >= 5 && raw[4] == RETIRED_BIN_VERSION_V2` *before* `if raw.len() < BIN_HEADER_LEN` in `validate_binary_header`, and emit the `git bolt migrate` message specifically for `RETIRED_BIN_VERSION_V2` in `repair_file`.

---

#### Cross-partition verification note (outside this partition's files)
- `src/notebook.rs` formats all `b3:<52>` digests in `RecordMismatch`, `two_records`, `SeenTwice`, `NotebookRecord`, and `format_conflict_watch_notes` using `crate::base32::to_crockford_32` (which takes no `DigestProfile`), whereas `collect_repo_digests_in_session` uses `exp_tree.profile().format_digest(&actual_tree)`. Verify in `src/base32.rs` that `to_crockford_32` encodes the `6.0.0` `b31` version nibble `1` (`'1'`/`'h'`) rather than the frozen `5.x` nibble `0` (`'0'`/`'g'`); if `to_crockford_32` still encodes nibble `0`, all Notebook conflict messages and evidence watch notes will emit `v0`-tagged strings for `b31` digests.