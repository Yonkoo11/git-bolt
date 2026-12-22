### Partition Audit: `p08-notebook-core` (`src/notebook.rs`)

---

#### P08-01 — High: `doctor --repair` bypasses the `GBNB` v3 BLAKE3 checksum on header-count bit flips or truncation and re-seals unverified/fabricated records

- **Location:** `src/notebook.rs`, `Notebook::repair_file` (binary header validation & checksum guard) and `Notebook::salvage_binary`
  ```rust
  if raw.len() >= BIN_HEADER_LEN {
      let n1 = usize::try_from(u64::from_le_bytes(raw[16..24].try_into().unwrap()));
      let n256 = usize::try_from(u64::from_le_bytes(raw[24..32].try_into().unwrap()));
      ...
      let body_len = raw.len() - BIN_HEADER_LEN;
      let max_with_trailer = expected.and_then(|e| e.checked_add(BIN_TRAILER_LEN));
      if max_with_trailer.is_none_or(|exp| body_len > exp) {
          return Some(Repair::Refused(...));
      }
      // CRITICAL: never silently re-MAC a full-length GBNB v3 shard whose keyed BLAKE3 checksum failed!
      if let Some(exact_total) = max_with_trailer
          && body_len == exact_total
      {
          let payload_end = raw.len() - BIN_TRAILER_LEN;
          let expected_tag = crate::canonical::hash_with_context_key(BIN_TAG_CTX, &raw[..payload_end]);
          if raw[payload_end..] != expected_tag {
              return Some(Repair::Refused(...));
          }
      }
  }
  ```
  and in `Notebook::salvage_binary`:
  ```rust
  let exact_total = BIN_HEADER_LEN.checked_add(expected_body).and_then(|v| v.checked_add(BIN_TRAILER_LEN));
  let body_end = if exact_total == Some(raw.len()) { raw.len() - BIN_TRAILER_LEN } else { raw.len() };
  let body = &raw[BIN_HEADER_LEN..body_end];
  ```

- **Concrete Failure Mode:**
  1. **Single-bit flip in `n1` or `n256` (bytes 16..31) of a full-length `GBNB` v3 shard:** Suppose a valid mixed shard has `n1 = 10, n256 = 2` (`raw.len() = 724`, `body_len = 692`) and a single 0→1 disk bit flip changes `n1` from `10` to `11`.
     - `max_with_trailer` becomes `11 * 53 + 2 * 65 + 32 = 745`.
     - `body_len > exp` (`692 > 745`) is false, and `body_len == exact_total` (`692 == 745`) is also false — so the keyed BLAKE3 checksum check is **completely bypassed**.
     - `repair_file` falls through to `salvage_binary`, which sets `body_end = raw.len()` (treating the 32-byte BLAKE3 trailer as record payload), shifts the SHA-1/SHA-256 section boundary by 53 bytes into SHA-256 row #1, silently drops the genuine SHA-256 records, and with probability `4/256` (`1/64`) per misaligned chunk (whenever offset `20` or `32` happens to be `1..=4`) **fabricates bogus SHA-1/SHA-256 Notebook entries** from misaligned OID/digest/trailer bytes.
     - `repair_file` then calls `self.save(file)` -> `encode_binary()`, **re-sealing the corrupted/truncated/fabricated shard with a fresh valid `GBNB` v3 keyed BLAKE3 checksum**.
  2. **Any truncation of a `GBNB` v3 shard (`raw.len() < 32` or `body_len < exact_total`):**
     - `GBNB` v3 shards are always persisted via `atomic_write_new_file` (temp file + fsync + atomic rename + dir fsync), so power loss cannot leave a truncated shard. Any length mismatch indicates corruption and makes it impossible to verify the trailing whole-file keyed BLAKE3 checksum.
     - If `raw.len() < 32` (e.g., `b"GBNB\x03..."` truncated mid-header), `repair_file` skips the entire `if raw.len() >= BIN_HEADER_LEN` block, salvages `0` records, and silently overwrites the shard with an empty checksum-valid `GBNB` v3 file.
     - If `body_len < exact_total` (e.g., 1 byte truncated off the trailer on a shard whose body also suffered corruption), `repair_file` skips the BLAKE3 tag check and re-MACs unverified records as authentic.

- **Minimal Defensive Fix:**
  In `Notebook::repair_file`, refuse to rewrite *any* `GBNB` v3 binary shard that cannot pass its full-file keyed BLAKE3 checksum (including truncated header, length mismatch in either direction, or tag mismatch):
  ```rust
  if raw.len() < BIN_HEADER_LEN {
      return Some(Repair::Refused(format!(
          "notebook {}: truncated GBNB v3 header; refusing to rewrite without valid BLAKE3 checksum — move aside and re-run `git bolt scan`",
          file.display(),
      )));
  }
  let n1 = usize::try_from(u64::from_le_bytes(raw[16..24].try_into().unwrap()));
  let n256 = usize::try_from(u64::from_le_bytes(raw[24..32].try_into().unwrap()));
  let expected = n1
      .ok()
      .and_then(|a| a.checked_mul(SHA1_ROW_LEN))
      .and_then(|b1| n256.ok().and_then(|b| b.checked_mul(SHA256_ROW_LEN)).and_then(|b2| b1.checked_add(b2)));
  let body_len = raw.len() - BIN_HEADER_LEN;
  let exact_total = expected.and_then(|e| e.checked_add(BIN_TRAILER_LEN));
  if exact_total != Some(body_len) {
      return Some(Repair::Refused(format!(
          "notebook {}: GBNB v3 length does not match header (corrupted or truncated shard); refusing to re-seal unverified records — move aside and re-run `git bolt scan`",
          file.display(),
      )));
  }
  let payload_end = raw.len() - BIN_TRAILER_LEN;
  let expected_tag = crate::canonical::hash_with_context_key(BIN_TAG_CTX, &raw[..payload_end]);
  if raw[payload_end..] != expected_tag {
      return Some(Repair::Refused(format!(
          "notebook {}: binary BLAKE3 checksum mismatch (corrupted shard); refusing to re-seal unverified records — move aside and re-run `git bolt scan`",
          file.display(),
      )));
  }
  ```
  (This still permits `repair_file` to handle checksum-valid `GBNB` v3 shards that failed `parse_bytes` due to unsorted, duplicate, or conflicting rows.)

---

#### P08-02 — Medium: Twinned `<xx>.tsv` + `<xx>.nb` shards mask cross-file `TwoRecords` conflicts during `scan` and double-count / under-count `ScanReport.total_entries`

- **Location:** `src/notebook.rs`, `Notebook::prepare_merge_with_oids` and `Notebook::merge_and_save_locked_inner`
  ```rust
  // In merge_and_save_locked_inner (untouched_total):
  for file in notebook_files(path).map_err(|e| MergeFailure::from_err(BoltError::own_files(e)))? {
      let stem_byte = file.file_stem().and_then(|s| s.to_str()).filter(|s| s.len() == 2).and_then(|s| u8::from_str_radix(s, 16).ok());
      if stem_byte.is_some_and(|b| touched_prefixes.contains(&b)) {
          continue;
      }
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
  }
  ```
  and in `prepare_merge_with_oids` / `merge_iter_with_oids_legacy`:
  ```rust
  let legacy_overlay = if !path_absent(&legacy_path) {
      match Self::load(&legacy_path) {
          Ok(l) => Some(l),
          Err(e) => { all_errors.push(e); continue; }
      }
  } else {
      None
  };
  let before = nb.len();
  match nb.merge_iter_with_oids_legacy(items, legacy_overlay.as_ref(), legacy_h1) {
      Ok((added, matched, shard_delta)) => {
          ...
          total_persisted += if read_only { before } else { nb.len() };
  ```
  ```rust
  // In merge_iter_with_oids_legacy:
  // 2. Compare against `self.entries` (canonical `.nb`, or single-file Notebook).
  if let Some(&(prev_kind, prev_dig)) = self.entries.get(&oid) {
      ...
      continue; // <-- never checks step 3 (legacy_overlay)
  }
  // 3. Compare against read-only sharded legacy `<xx>.tsv` overlay if present.
  ```

- **Concrete Failure Mode:**
  1. **Cross-file `TwoRecords` conflict masking on touched shards:** If a sharded Notebook directory contains twinned `aa.tsv` and `aa.nb` (or `wal.nb`) where `aa.tsv` records `blob <oid> <digest_1>` and `aa.nb` records `blob <oid> <digest_2>` (or a different `ObjKind`), running `git bolt scan` on a repository containing `blob <oid>` with `<digest_2>` matches `self.entries` in step 2 and `continue`s without ever consulting `legacy_overlay`. `scan` exits `0` instead of failing closed with exit `2` (`TwoRecords`), contradicting `doctor` / `load_dir` / `compact_at`.
  2. **Double-counting untouched twinned shards:** Whenever a sharded directory has twinned `<xx>.tsv` + `<xx>.nb` files (the normal state between `scan` and `notebook compact`), `notebook_files(path)` returns both files. For every untouched shard prefix `xx`, `merge_and_save_locked_inner` executes `extra += nb.len()` on both `<xx>.tsv` and `<xx>.nb`, double-counting every overlapping entry in `ScanReport.total_entries` and failing to detect cross-file conflicts between `<xx>.tsv`, `<xx>.nb`, and untouched WAL entries. (Note that `count_entries_header_fast` explicitly avoids this bug by falling back to `count_entries_at` when `.tsv` files exist.)
  3. **Under-counting touched twinned shards (and Tag-prefix mismatch):** For touched shards, `prepare_merge_with_oids` sets `total_persisted += nb.len()`, ignoring unpromoted entries still residing only in `<xx>.tsv`. Additionally, `by_shard` in `prepare_merge_with_oids` does not filter `ObjKind::Tag` while `touched_prefixes` in `merge_and_save_locked_inner` does, which would double-count a shard if a caller passes a `Tag` observation with no non-tag sibling in that shard.

- **Minimal Defensive Fix:**
  - In `prepare_merge_with_oids`:
    1. Filter out `ObjKind::Tag` when building `by_shard`.
    2. When `legacy_overlay` is `Some(ref legacy)`, cross-check `legacy` against `nb` using the same canonical-over-legacy rule as `overlay_from` (recording any disagreeing OID into `all_oids` and pushing `BoltError::two_records(...)` into `all_errors`).
    3. Account for unpromoted entries in `legacy_overlay` when computing `total_persisted` (e.g., `nb.len() + legacy_overlay.entries.keys().filter(|oid| !nb.entries.contains_key(*oid)).count()`, or compute `total_entries` after merge via deduplicated overlay).
  - In `merge_and_save_locked_inner` (`untouched_total`): group untouched files by shard prefix (or overlay untouched `.tsv`, `.nb`, and untouched WAL entries into a per-shard `Notebook` via `overlay_from`) so twinned `.tsv` + `.nb` shards are deduplicated and cross-file conflicts fail closed with `TwoRecords` (exit `2`).

---

#### P08-03 — Low: Asymmetric canonical-over-legacy handling in `overlay_wal_into_shard` diverges from `overlay_from`

- **Location:** `src/notebook.rs`, `Notebook::overlay_wal_into_shard`
  ```rust
  if prev_kind == kind && prev_dig == dig {
      if !is_legacy {
          nb.legacy_h1_commits.remove(&oid);
      }
  } else if prev_legacy && !is_legacy && kind == ObjKind::Commit {
      nb.legacy_h1_commits.remove(&oid);
      nb.entries.insert(oid, (kind, dig));
  } else {
      oids.insert(oid);
      errors.push(BoltError::two_records(RecordMismatch { recorded_kind: prev_kind, kind, oid, recorded: prev_dig, observed: dig }.to_string()));
  }
  ```

- **Concrete Failure Mode:**
  If `wal.nb` holds an un-upgraded legacy H1 commit entry (kind byte `4`, which `wal::rewrite_wal` preserves) for an OID that already has a canonical `b31` commit entry (kind byte `3`) in `<xx>.nb`, `load_dir` / `count_entries_at` / `compact_at` / `repair_cross_file_conflicts` (which use `overlay_from`) treat the canonical entry as superseding the legacy H1 entry, whereas `prepare_merge_with_oids` (which uses `overlay_wal_into_shard`) rejects it with `TwoRecords` (exit `2`).

- **Minimal Defensive Fix:**
  Add the missing symmetric branch matching `overlay_from`:
  ```rust
  } else if !prev_legacy && is_legacy && prev_kind == ObjKind::Commit {
      // Canonical entry already recorded in `nb` supersedes legacy H1 row in WAL.
  } else {
  ```

---

#### P08-04 — Low: Symlinked Notebook directory is followed before rejection in `wal_stats_at` and `count_entries_header_fast`

- **Location:** `src/notebook.rs`, `wal_stats_at` and `Notebook::count_entries_header_fast`
  ```rust
  pub(crate) fn wal_stats_at(path: &Path) -> Result<(usize, usize), BoltError> {
      if Notebook::is_single_file_path(path) {
          return Ok((0, wal::WAL_COMPACT_RECORDS));
      }
      let entries = wal::load_wal_opt(path)?.as_ref().map_or(0, Notebook::len);
      Ok((entries, wal::WAL_COMPACT_RECORDS))
  }
  ```
  ```rust
  pub(crate) fn count_entries_header_fast(path: &Path) -> Result<usize, BoltError> {
      if Self::is_single_file_path(path) {
          return Self::fast_count_file(path);
      }
      let mut errors = Vec::new();
      let mut wal_by_shard: BTreeMap<u8, Notebook> = BTreeMap::new();
      match wal::load_wal_opt(path) {
          ...
      }
      let files = notebook_files(path).map_err(BoltError::own_files)?;
  ```

- **Concrete Failure Mode:**
  If `path` is a symlink to a directory, `is_single_file_path(path)` returns `false`. `wal_stats_at` never calls `refuse_symlink(path)`, so it follows the symlink and reads `<target>/wal.nb`, succeeding instead of failing closed with exit `3`. `count_entries_header_fast` similarly opens `<target>/wal.nb` through the symlink before `notebook_files(path)` checks `is_symlink()`.

- **Minimal Defensive Fix:**
  Add `refuse_symlink(path).map_err(BoltError::own_files)?;` immediately after the `is_single_file_path(path)` early return in both `wal_stats_at` and `Notebook::count_entries_header_fast`.

---

### Partition Verdict

**`FIX_FIRST`** — Resolve `P08-01` (High: `GBNB` v3 checksum bypass / re-sealing of unverified shards in `doctor --repair`) and `P08-02` (Medium: twinned `.tsv`+`.nb` conflict masking and entry-count double/under-counting), along with the low-severity consistency/symlink fixes `P08-03` and `P08-04`, before releasing `v6.0.0`.