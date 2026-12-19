### Audit Findings — Partition `p02-notebook-fsutil`

---

#### P02-01 — High: Legacy `.tsv` → `.nb` upgrade freezes un-observed stamped v3/v4 commits as H1 with `from_legacy_tsv = false`, causing false exit-2 failures

- **Location:** `src/notebook.rs` — `Notebook` (`from_legacy_tsv`), `Notebook::parse_binary`, `Notebook::merge_iter_with_oids_legacy`, `Notebook::prepare_merge_with_oids`, and `Notebook::repair_file`:
  ```rust
  pub struct Notebook {
      entries: BTreeMap<GitOid, (ObjKind, B3Digest)>,
      from_legacy_tsv: bool,
  }
  ```
  ```rust
  Some(&(prev_kind, prev_dig))
      if recorded.is_some()
          && self.from_legacy_tsv
          && prev_kind == ObjKind::Commit
          && kind == ObjKind::Commit
          && legacy_h1.get(&oid) == Some(&prev_dig) =>
  {
      upgraded.push((oid, (kind, dig)));
      matched += 1;
  }
  ```
  ```rust
  if !read_only && (added > 0 || migrated_from_legacy) && all_errors.is_empty() {
      match nb.validate_serializable() {
          Ok(()) => dirty.push((target_path, nb)),
          Err(e) => all_errors.push(BoltError::policy(e)),
      }
  }
  ```

- **Concrete Failure Mode:**
  Legacy H1→H3 upgrade eligibility is tracked only by an ephemeral, whole-file boolean `from_legacy_tsv` that is lost the moment a shard is serialized to pure-binary `GBNB` v2 (`parse_binary` sets `from_legacy_tsv = false`). This breaks v4→v5 upgrades in three concrete scenarios whenever stamped v3/v4 commits (`H1 != H3`) exist:
  1. **Default sharded Notebook across ≥2 repos (or separately scanned branches/refs):** Suppose v4 recorded stamped commit `0a11… -> H1_A` (Repo A) and stamped commit `0a22… -> H1_B` (Repo B) in `0a.tsv`. Scanning Repo A loads `0a.tsv`, upgrades `0a11…` to `H3_A`, leaves `0a22…` at `H1_B`, and persists `0a.nb` (because `migrated_from_legacy == true`). When Repo B is subsequently scanned, `prepare_merge_with_oids` loads `0a.nb` with `from_legacy_tsv = false`, compares stored `H1_B` against observed `H3_B`, skips the legacy upgrade arm, and **fails closed with a false exit 2 (`FailureKind::NotebookRecord`)** (and captures bogus disagreement evidence).
  2. **Single-file legacy `.tsv` Notebook (`--notebook path/to/notebook.tsv`):** When `added > 0`, `prepare_merge_with_oids` overwrites `notebook.tsv` **in-place** with binary `GBNB` v2 bytes (breaking non-destructive `.tsv` preservation) and freezes all un-observed stamped commits at H1 with `from_legacy_tsv = false`, causing the same false exit 2 on the next repo/branch. Conversely, if `added == 0` and only upgrades occur, `migrated_from_legacy` is `false` so upgrades are never persisted.
  3. **`doctor --repair` on an unmigrated damaged `<xx>.tsv` shard:** `repair_file` salvages the legacy TSV entries (all still H1) and calls `self.save(file)`, overwriting `<xx>.tsv` in-place with binary `GBNB` v2 bytes. Subsequent scans load it via `parse_binary` (`from_legacy_tsv = false`) and fail with false exit 2 on every stamped commit in that shard.

- **Minimal Defensive Fix:**
  Track legacy-H1 provenance **per commit entry** rather than per file, and mark shards dirty whenever any entry is upgraded (`upgraded > 0`), not only when `added > 0 || migrated_from_legacy`:
  - Preferred (if extending `GBNB` v2's kind enum is acceptable): reserve kind byte `4` (`LegacyH1Commit`, only produced by `parse_legacy_tsv`, never for fresh v5 commits). On observation `(Commit, oid, h3)`, a stored `LegacyH1Commit(prev)` matches and upgrades in-place to `Commit(h3)` if `prev == h3 || legacy_h1.get(&oid) == Some(&prev)`, and otherwise fails closed with exit 2; regular `Commit` rows never consult `legacy_h1`.
  - Alternative (if the `GBNB` v2 row format is frozen): in sharded mode, when an entry in `<xx>.nb` disagrees with an observed `Commit` but `legacy_h1.get(&oid) == Some(&prev_dig)`, lazily verify whether the untouched `<xx>.tsv` sibling actually recorded `(Commit, oid, prev_dig)` before upgrading the row in `<xx>.nb` and marking `<xx>.nb` dirty; and avoid overwriting `.tsv` files in-place with binary bytes in single-file mode and `repair_file`.

---

#### P02-02 — High: Intra-batch `SeenTwice` collision bypass during legacy `.tsv` commit upgrade

- **Location:** `src/notebook.rs` — `Notebook::merge_iter_with_oids_legacy`:
  ```rust
  let mut staged: BTreeMap<GitOid, (ObjKind, B3Digest)> = BTreeMap::new();
  let mut upgraded: Vec<(GitOid, (ObjKind, B3Digest))> = Vec::new();
  ...
  for (kind, oid, dig) in observed {
      if kind == ObjKind::Tag {
          continue;
      }
      let recorded = self.entries.get(&oid);
      match recorded.or_else(|| staged.get(&oid)) {
          Some(&(prev_kind, prev_dig)) if prev_kind == kind && prev_dig == dig => matched += 1,
          Some(&(prev_kind, prev_dig))
              if recorded.is_some()
                  && self.from_legacy_tsv
                  && prev_kind == ObjKind::Commit
                  && kind == ObjKind::Commit
                  && legacy_h1.get(&oid) == Some(&prev_dig) =>
          {
              upgraded.push((oid, (kind, dig)));
              matched += 1;
          }
  ```

- **Concrete Failure Mode:**
  Upgraded commit observations are pushed into a `Vec` without inserting them into `staged` or checking prior entries in `upgraded`. If `observed` passed to `merge_iter_with_oids_legacy` (e.g., via `Notebook::merge_frontier_with_oids` or direct merge) contains two conflicting observations for the same commit OID `[(Commit, oid, dig1), (Commit, oid, dig2)]` with `dig1 != dig2`, and `self.entries[&oid]` is a legacy TSV entry matching `legacy_h1[&oid]`:
  1. The first item matches the legacy upgrade arm and appends `(oid, (Commit, dig1))` to `upgraded`.
  2. The second item still reads the unmodified `self.entries[&oid]`, matches the legacy upgrade arm a second time, and appends `(oid, (Commit, dig2))` to `upgraded`.
  3. `found` remains empty; the loop finishes with `Ok`, and `for (oid, entry) in upgraded { self.entries.insert(oid, entry); }` silently overwrites `dig1` with `dig2`, suppressing a `FailureKind::SeenTwice` (exit 2) collision. The same bypass occurs if the first item equals `prev_dig` (hitting arm 1) and the second item has `dig2 != prev_dig` (hitting arm 2).

- **Minimal Defensive Fix:**
  Replace `upgraded: Vec<_>` with `upgraded: BTreeMap<GitOid, (ObjKind, B3Digest)>` (and track previously matched OIDs in the batch, or check `upgraded.get(&oid)` before `recorded`):
  ```rust
  if let Some(&(prev_kind, prev_dig)) = upgraded.get(&oid) {
      if prev_kind == kind && prev_dig == dig {
          matched += 1;
      } else {
          oids.insert(oid);
          found.push(BoltError::seen_twice(format!(
              "Git ID {}: read as a {} with b3:{} and as a {} with b3:{}",
              oid.to_hex(),
              prev_kind.as_str(),
              to_crockford_32(&prev_dig),
              kind.as_str(),
              to_crockford_32(&dig),
          )));
      }
      continue;
  }
  ```
  Also record arm-1 matches for `self.from_legacy_tsv` commits (or verify `dig != prev_dig` cannot disagree with an earlier arm-1 match in the same batch).

---

#### P02-03 — Medium: `Path::exists()` in `prepare_merge_with_oids` silently bypasses symlinked or unreadable shards

- **Location:** `src/notebook.rs` — `Notebook::prepare_merge_with_oids`:
  ```rust
  let load_path = if !single_file && !target_path.exists() {
      let legacy = target_path.with_extension("tsv");
      if legacy.exists() { legacy } else { target_path.clone() }
  } else {
      target_path.clone()
  };
  ```

- **Concrete Failure Mode:**
  `Path::exists()` follows symlinks and maps all metadata errors (`ENOENT` on a dangling symlink target, `ELOOP` symlink loops, `EACCES` permission errors) to `false`:
  1. If `<xx>.nb` does not exist and `<xx>.tsv` is a dangling symlink, symlink loop, or unreadable (`EACCES`), `legacy.exists()` returns `false`. `load_path` becomes the absent `<xx>.nb`, `Self::load` returns an empty `Notebook`, and the shard is **silently treated as empty** instead of failing closed with exit 3 (`OwnFiles`) — in `!read_only` mode it even proceeds to write a fresh `<xx>.nb` ignoring `<xx>.tsv`.
  2. If `<xx>.nb` is a dangling symlink or symlink loop and `<xx>.tsv` exists, `!target_path.exists()` evaluates to `true`. Under `--read-only`, `prepare_merge_with_oids` silently bypasses the symlinked `<xx>.nb` and reads `<xx>.tsv` instead of failing closed with exit 3.

- **Minimal Defensive Fix:**
  Replace `.exists()` with a helper based on `fs::symlink_metadata` that treats a path as absent **only** on `io::ErrorKind::NotFound`:
  ```rust
  let is_absent = |p: &Path| matches!(fs::symlink_metadata(p), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
  let load_path = if !single_file && is_absent(&target_path) {
      let legacy = target_path.with_extension("tsv");
      if !is_absent(&legacy) { legacy } else { target_path.clone() }
  } else {
      target_path.clone()
  };
  ```
  Any existing symlink, symlink loop, or permission error on either `<xx>.nb` or `<xx>.tsv` is then passed to `Self::load`, which fails closed with exit 3.

---

#### P02-04 — Medium: Concurrent-rename TOCTOU race and missing `fstat` check in `Notebook::fast_count_file`

- **Location:** `src/notebook.rs` — `Notebook::fast_count_file`:
  ```rust
  let meta = match fs::symlink_metadata(path) { ... };
  if meta.file_type().is_symlink() || !meta.file_type().is_file() {
      return Err(BoltError::own_files(format!("refusing to read non-regular notebook {}", path.display())));
  }
  let file_len = usize::try_from(meta.len()).map_err(|_| BoltError::own_files("notebook size exceeds usize"))?;
  if file_len == 0 {
      return Err(BoltError::own_files(format!("notebook {}: empty notebook file", path.display())));
  }
  let mut f = File::open(path).map_err(|e| BoltError::own_files(format!("open notebook {}: {e}", path.display())))?;
  let mut hdr = [0u8; BIN_HEADER_LEN];
  if file_len >= BIN_HEADER_LEN && f.read_exact(&mut hdr).is_ok() && &hdr[0..4] == BIN_MAGIC {
      ...
      if file_len != want {
          return Err(BoltError::own_files(format!("notebook {}: binary length {} does not match header ({want} bytes)", path.display(), file_len)));
      }
  ```

- **Concrete Failure Mode:**
  `fast_count_file` (used by `git bolt status`) bypasses `fsutil::open_regular_file_opt`, takes `file_len` from `fs::symlink_metadata(path)` **before** opening `path`, and never `fstat`s the opened descriptor:
  1. If a concurrent `git bolt scan`, `fetch`, or hook atomically renames a newly grown `.nb` shard over `path` between `symlink_metadata` and `File::open`, `file_len` reflects the **old** file's size while `hdr` is read from the **new** file. `file_len != want` then fails `git bolt status` with a spurious exit 3 (`OwnFiles`: `"binary length X does not match header (Y bytes)"`).
  2. Unlike `open_regular_file_opt`, it performs no post-open `fstat` (`is_file()` and Unix `dev/ino` check), leaving a symlink/non-regular swap window between `symlink_metadata` and `File::open`.

- **Minimal Defensive Fix:**
  Open the shard via `crate::fsutil::open_regular_file_opt(path, "notebook")` (which retries benign `dev/ino` swaps from atomic renames and validates `fstat`) and read `file_len` from `f.metadata()` on the opened `File` handle.

---

#### P02-05 — Medium: Continuity trail skips updating `.bolt-continuity` when a shard is written with `added == 0` in the same timestamp tick

- **Location:** `src/notebook/continuity.rs` — `append`, `advance`, and `Notebook::merge_frontier_with_oids`:
  ```rust
  pub(super) fn append(path: &Path, single: bool, merge: super::PreparedMerge) -> Result<(usize, usize, usize), String> {
      let prior = if !single && !merge.dirty.is_empty() && crate::cache::enabled() { Trail::load(path) } else { None };
      let counts = merge.save()?;
      if prior.is_some() {
          let _ = advance(path, single, prior, counts.0);
      }
      Ok(counts)
  }

  fn advance(path: &Path, single: bool, trail: Option<Trail>, added: usize) -> Option<Mark> {
      let cutoff = Cutoff::capture(if single { parent_or_dot(path) } else { path })?;
      if added == 0
          && let Some(t) = &trail
          && cutoff == t.latest.cutoff
      {
          return Some(t.latest);
      }
  ```
  ```rust
  let added = match merge {
      Some(m) => m.save().map_err(|e| super::MergeFailure::from_err(BoltError::own_files(e)))?.0,
      None => 0,
  };
  Ok(HookMerge::Accepted(advance(path, single, trail, added)))
  ```

- **Concrete Failure Mode:**
  `PreparedMerge::dirty` can be non-empty even when `added == 0` — specifically whenever a legacy `<xx>.tsv` shard is migrated to `<xx>.nb` with all entries matching (or when H1→H3 upgrades are persisted per P02-01). In that case `merge.save()` creates/rewrites `<xx>.nb` on disk, changing the directory's `snapshot`. However, if `Cutoff::capture` falls in the same filesystem timestamp tick as `t.latest.cutoff`, `advance` sees `added == 0 && cutoff == t.latest.cutoff` and returns the stale `t.latest` without updating `.bolt-continuity`. Both `.bolt-continuity` and the returned Frontier receipt immediately disagree with disk, breaking the continuity trail and forcing unnecessary cold re-walks on subsequent runs.

- **Minimal Defensive Fix:**
  Pass `wrote: bool` (`!merge.dirty.is_empty()`) to `advance` instead of `added: usize`, and only take the early return when `!wrote && cutoff == t.latest.cutoff`:
  ```rust
  fn advance(path: &Path, single: bool, trail: Option<Trail>, wrote: bool) -> Option<Mark> {
      let cutoff = Cutoff::capture(if single { parent_or_dot(path) } else { path })?;
      if !wrote
          && let Some(t) = &trail
          && cutoff == t.latest.cutoff
      {
          return Some(t.latest);
      }
      ...
  ```

---

#### P02-06 — Low: `Notebook::find_commits_by_b3_range` skips per-row integrity and conflict validation on binary shards

- **Location:** `src/notebook.rs` — `Notebook::find_commits_by_b3_range`:
  ```rust
  if raw.len() >= BIN_HEADER_LEN && &raw[0..4] == BIN_MAGIC {
      let (_n1, _n256, bytes1) = Self::validate_binary_header(&raw).map_err(|e| e.prefix(format_args!("notebook {}", file.display())))?;
      let body = &raw[BIN_HEADER_LEN..];
      match fmt {
          ObjectFormat::Sha1 => {
              for chunk in body[..bytes1].chunks_exact(SHA1_ROW_LEN) {
                  if chunk[20] == commit_byte {
                      let dig: B3Digest = chunk[21..53].try_into().unwrap();
                      if dig >= lo && dig <= hi {
                          found.push((dig, GitOid::Sha1(chunk[..20].try_into().unwrap())));
                      }
                  }
              }
          }
  ```

- **Concrete Failure Mode:**
  For legacy TSV shards (`else` branch), `find_commits_by_b3_range` calls `Self::parse_bytes(&raw)` and fails closed with exit 2 (`TwoRecords`) or exit 3 (`OwnFiles`). For pure-binary `GBNB` v2 shards, it validates only the 24-byte header and never checks `byte_to_kind(chunk[N])`, strict ascending OID sort order, or duplicate/conflicting OIDs. A damaged or conflicting binary shard with a valid length header is therefore silently scanned and can return candidates from a conflicting OID without failing closed.

- **Minimal Defensive Fix:**
  Validate `byte_to_kind(chunk[N])` and strict ascending `prev_oid` order/uniqueness inline during the linear chunk scan (returning `BoltError::two_records` on conflicting adjacent duplicates and `BoltError::own_files` on invalid kind bytes, identical duplicates, or unsorted rows). This keeps the scan strictly zero-map and O(1) memory while preserving fail-closed exit-2/3 parity with `parse_binary`.

---

#### P02-07 — Low: Unchecked `u64 as usize` truncation in `Notebook::salvage_binary` on 32-bit platforms

- **Location:** `src/notebook.rs` — `Notebook::salvage_binary`:
  ```rust
  let n1 = u64::from_le_bytes(raw[8..16].try_into().unwrap()) as usize;
  let n256 = u64::from_le_bytes(raw[16..24].try_into().unwrap()) as usize;
  ```

- **Concrete Failure Mode:**
  Unlike `validate_binary_header` and `fast_count_file` (which use `usize::try_from`), `salvage_binary` truncates `u64` record counts via `as usize`. On 32-bit targets, a corrupted header with `n1 = 1u64 << 32` truncates `n1` to `0`, setting `want1 = 0` and misparsing the entire SHA-1 body as 65-byte SHA-256 records (potentially salvaging fabricated records if byte 32 happens to equal `1`, `2`, or `3`).

- **Minimal Defensive Fix:**
  Use saturating conversion instead of truncating casts:
  ```rust
  let n1 = usize::try_from(u64::from_le_bytes(raw[8..16].try_into().unwrap())).unwrap_or(usize::MAX);
  let n256 = usize::try_from(u64::from_le_bytes(raw[16..24].try_into().unwrap())).unwrap_or(usize::MAX);
  ```