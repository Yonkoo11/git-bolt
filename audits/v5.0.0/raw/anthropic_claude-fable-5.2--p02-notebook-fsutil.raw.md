# Audit of `git-bolt` v5.0.0, partition p02-notebook-fsutil: FAIL, 11 findings (2 High, 4 Medium, 5 Low)

The two High findings share one root cause: whether a commit row holds a legacy H1 or a canonical H3 digest is tracked per file encoding, not per row, and is lost on any rewrite.

Nothing was compiled or run; all findings come from reading the three files. Findings that depend on code outside this partition say so.

---

## NB-01 — High — Partial `.tsv`→`.nb` migration turns un-upgraded H1 commit rows into "H3" rows, causing permanent false disagreements

**Location:** `src/notebook.rs`, `prepare_merge_with_oids`, `merge_iter_with_oids_legacy`, `parse_binary`.

```rust
let migrated_from_legacy = load_path != target_path;
...
if !read_only && (added > 0 || migrated_from_legacy) && all_errors.is_empty() {
    match nb.validate_serializable() { Ok(()) => dirty.push((target_path, nb)), ...
```
```rust
Some(&(prev_kind, prev_dig))
    if recorded.is_some() && self.from_legacy_tsv && prev_kind == ObjKind::Commit
        && kind == ObjKind::Commit && legacy_h1.get(&oid) == Some(&prev_dig) =>
```
```rust
fn parse_binary(raw: &[u8]) -> Result<Self, BoltError> { ... let mut nb = Self::default(); // from_legacy_tsv = false
```

Only commits observed in this merge are upgraded. Every other legacy commit row in the shard is copied verbatim into `xx.nb`. Once `xx.nb` exists, the `.tsv` twin is never consulted again and `from_legacy_tsv` is false.

**Failure mode:**
1. Under v4, shard `ab.tsv` holds stamped v3/v4 commits `C1` (repo A) and `C2` (repo B). The default Notebook is user-global, so sharing is normal.
2. After upgrading to v5, any write that touches shard `ab` without observing `C2` triggers migration. Examples: `git bolt scan` in repo A, or a hook's `merge_frontier_with_oids` whose `observed` is only a new commit and its new trees/blobs.
3. `ab.nb` is written with `C1→H3` and `C2→H1`.
4. Later `C2` is observed (scan in repo B, a fresh clone, or a cold walk after cache invalidation). The shard loads as binary, so the upgrade arm is unreachable and `H3(C2) != H1(C2)`.
5. Result: a false `NotebookRecord` disagreement, with evidence capture of benign objects.

`doctor --repair` cannot fix this because the shard loads cleanly. `find_commits_by_b3_range` also treats those rows as H3: lookups for those commits miss, and a `b3:` range query can match a stored H1 value.

This assumes H1 equals H3 for unstamped commits and that blob/tree digests are unchanged, as the doc comment implies.

**Fix:** Never write an unverified legacy commit row into a `.nb`.
- On migration, carry only blob/tree rows and commit rows upgraded in this merge.
- Keep `xx.tsv` as a permanent read-only overlay: for a commit OID absent from `xx.nb`, look it up in `xx.tsv` using the existing `legacy_h1` rule.
- Alternatively, add a distinct "legacy-H1 commit" kind byte (with a version bump) so the marker survives rewrites.
- Add a regression test: migrate a shard with two stamped commits while observing one, then observe the other.

---

## NB-02 — High — `doctor --repair` and single-file `.tsv` merges rewrite legacy TSV files in place as binary

**Location:** `src/notebook.rs`, `repair_file` → `rewrite` / `rewrite_without_conflicts` → `save`; `prepare_merge_with_oids` single-file branch.

```rust
return Some(match backup_unchanged(file, &raw).and_then(|backup| salvaged.kept.rewrite(file, backup)) {
...
fn rewrite(&self, file: &Path, backup: BackedUp) -> Result<PathBuf, String> { self.save(file).map(|()| backup.0) }
```
```rust
vec![(path.to_path_buf(), observed.to_vec())]   // single_file: load_path == target_path
```

**Failure mode A (repair):**
1. `notebook_files` returns an unmigrated `7f.tsv` with a truncated last line.
2. `doctor --repair` salvages it and writes `GBNB` v2 bytes into `7f.tsv`.
3. The file now starts with `GBNB`, so `parse_bytes` takes the binary path and `from_legacy_tsv` is false.
4. Every stamped commit row is an H1 value treated as H3, giving the same false alarm as NB-01. The next merge copies it into `7f.nb`.

The same happens with `--set-aside-conflicts`.

**Failure mode B (single file):**
1. `--notebook ./notebook.tsv` loads as legacy.
2. Any merge with `added > 0` overwrites it in place with binary. Only the observed commits are upgraded.
3. There is no backup of the original bytes, and v4 tools can no longer read the file.

Both contradict the stated "non-destructive read-only legacy `.tsv` import".

**Fix:**
- In `repair_file`, when the input is not `GBNB`, rewrite the salvaged records as legacy TSV (add a small TSV serializer) so the file keeps its legacy semantics.
- For a single-file legacy `.tsv`, never overwrite it. Either write a sibling `.nb` and keep the `.tsv` as the overlay from NB-01, or refuse with a migration hint.

---

## NB-03 — Medium — Public merge entry points pass an empty `legacy_h1` map

**Location:** `src/notebook.rs`, `merge_and_save_locked`, `merge_and_save_locked_with_oids`, `merge_iter_with_oids`.

```rust
Self::merge_and_save_locked_inner(path, observed, &HashMap::new(), read_only, false)
```

**Failure mode:**
- Any caller on this path that observes a stamped v3/v4 commit whose shard is still `.tsv` gets `recorded(H1) != observed(H3)`. With no `legacy_h1` entry, that is a false `NotebookRecord`. Callers are outside this partition and need checking.
- If the observations touch only blobs/trees or unstamped commits in that shard, the call succeeds and migrates the shard with zero upgrades. That is the worst-case trigger for NB-01.

**Fix:** Require a `legacy_h1` argument on every path that can load a legacy file. If it is absent, do not migrate the legacy shard (treat it as read-only and skip the `migrated_from_legacy` write).

---

## NB-04 — Medium — The legacy-upgrade arm bypasses the intra-batch `seen_twice` check

**Location:** `src/notebook.rs`, `merge_iter_with_oids_legacy`.

```rust
{ upgraded.push((oid, (kind, dig))); matched += 1; }
...
for (oid, entry) in upgraded { self.entries.insert(oid, entry); }
```

**Failure mode:**
1. A legacy Notebook holds `X→H1`.
2. A batch contains `(Commit, X, D)` and `(Commit, X, D')` with `D != D'`.
3. `recorded` is still the H1 row for both, so both take the upgrade arm and both count as `matched`.
4. The last one silently wins. No `SeenTwice` error is raised.

The scan path dedups first, but `merge_frontier_with_oids` and `merge_observations` pass caller-supplied slices straight in.

**Fix:** Make `upgraded` a `BTreeMap<GitOid, B3Digest>`. On a second hit with a different digest, push `BoltError::seen_twice(..)` and add the OID to `oids`.

---

## NB-05 — Medium — Tag observations are dropped before cross-kind comparison

**Location:** `src/notebook.rs`, `merge_iter_with_oids_legacy` and the sharding filter in `prepare_merge_with_oids`.

```rust
if kind == ObjKind::Tag { continue; }
```

**Failure mode:**
1. The Notebook (or the same batch) holds OID `X` as a blob, tree or commit.
2. `X` is later observed as a tag object, which is the cross-type SHA-1 collision the tool exists to catch.
3. The observation is discarded without comparison. No `NotebookRecord` or `SeenTwice` is raised, despite the struct comment that cross-type reuse is "unrepresentable by construction".

**Fix:** Before skipping a tag, check `self.entries.get(&oid).or_else(|| staged.get(&oid))`. If present, report a kind mismatch. Route tags to their shard in `prepare_merge_with_oids` so the check can run. Keep a batch-local tag set so tag-then-other order is also caught. Tags still need not be stored.

---

## NB-06 — Medium — `salvage_binary` trusts corrupt header counts, losing records silently or fabricating them

**Location:** `src/notebook.rs`, `salvage_binary`.

```rust
let n1 = u64::from_le_bytes(raw[8..16].try_into().unwrap()) as usize;
let want1 = n1.saturating_mul(SHA1_ROW_LEN);
let sha1_slice = &body[..body.len().min(want1)];
let sha256_slice = if body.len() > want1 { &body[want1..] } else { &[] };
...
for chunk in sha256_slice[..sha256_slice.len().min(max256_bytes)].chunks(SHA256_ROW_LEN) {
```

**Failure mode A (count too small):**
1. A shard has 1000 SHA-1 rows and the header's `n1` is damaged to 5 (`n256 = 0`).
2. Load fails on length, so repair runs.
3. Five rows are kept. The other 995 valid rows are never iterated.
4. The report is `Repaired { kept: 5, dropped: 0, cause: "binary length does not match header record counts" }`.

The backup exists, but the active Notebook has lost 995 first-seen records while reporting zero dropped.

**Failure mode B (count too large):**
1. A SHA-256-only shard has `n1` damaged to a huge value.
2. The whole body is chunked at the 53-byte stride.
3. About 3 in 256 misframed chunks pass `byte_to_kind` and are kept as fabricated SHA-1 records. All genuine records are gone.

Two related gaps:
- `as usize` truncates silently on 32-bit targets.
- Only `raw[4] > BIN_VERSION` is refused. A file with non-zero reserved flags (`raw[5..8]`) or version below 2 is reinterpreted as v2 and rewritten.

**Fix:**
- Use `usize::try_from` for both counts.
- When `body.len() != want1 + max256_bytes`, refuse with `Repair::Refused` unless the file is a pure tail truncation (`body.len() < expected`, with every whole row inside the header's framing).
- Count every byte not consumed as dropped.
- Refuse non-zero reserved flags and any version other than 2, the same as future versions.

---

## NB-07 — Low — A non-adjacent conflicting duplicate is reported as "unsorted" (exit 3) instead of two records (exit 2); fast paths skip the check

**Location:** `src/notebook.rs`, `parse_binary_section`, `find_commits_by_b3_range`, `fast_count_file`.

```rust
if oid_bytes < prev { return Err(BoltError::own_files(format!("record {pos}: unsorted {label} section"))); }
```

**Failure mode:**
- Rows `[A→d1, B, A→d2]` fail as `OwnFiles`, although `doctor` (via `salvage_binary`) correctly sees a conflict.
- The zero-map range scan checks only header and length. It returns candidates from a shard that `load` would refuse with exit 2 or 3, including both conflicting rows, and skips invalid kind bytes silently.
- `status` counts such a shard as healthy.

**Fix:** In the unsorted branch, return `two_records` if `self.entries.get(&oid)` exists with a different `(kind, b3)`. In the range scan, check strict ascending OID order and valid kind bytes inline; this costs no map and stays O(1) in memory.

---

## NB-08 — Low — Continuity trail: `added == 0` shortcut ignores migration writes; the snapshot does not bind live legacy shards

**Location:** `src/notebook/continuity.rs`, `advance`, `append`, `snapshot`.

```rust
if added == 0 && let Some(t) = &trail && cutoff == t.latest.cutoff { return Some(t.latest); }
...
bind(&path.join(format!("{shard:02x}.nb")))?;
```

**Failure mode:**
- A merge with `added == 0` can still write shards when `migrated_from_legacy` is true. If the cutoff is unchanged, `advance` returns the pre-write `Mark` and does not save the trail. The trail no longer matches disk, so every repository sharing the Notebook is forced into a full recheck. This fails safe but returns a stale receipt.
- `snapshot` binds only `.nb` files, yet `prepare_merge_with_oids` and `notebook_files` treat `xx.tsv` as live state when `xx.nb` is absent. An old v4 writer or an external edit of such a `.tsv` does not break the trail, contrary to the module comment. I could not build a bypass from this, because every merge that touches a shard creates its `.nb`.

**Fix:** Pass `wrote: bool` (`!dirty.is_empty()`) instead of `added` into `advance`. In `snapshot`, bind `xx.tsv` as well whenever `xx.nb` is `NotFound`.

---

## NB-09 — Low — After migration, records an old v4 writer appends to `xx.tsv` are never compared

**Location:** `src/notebook.rs`, `notebook_files` (`if !nb_stems.contains(&stem)`), `prepare_merge_with_oids` (`!target_path.exists()`).

**Failure mode:** In a mixed v4/v5 environment sharing the Notebook directory, v4 keeps appending to `xx.tsv` after `xx.nb` exists. v5 ignores those rows and v4 never sees the `.nb` rows. A real disagreement between the two halves is never reported.

**Fix:** The overlay from NB-01 solves this. Otherwise, fail closed with `OwnFiles` when `xx.tsv` has changed since migration (record its length and hash at migration time).

---

## NB-10 — Low — Filesystem and lock boundary gaps

**Location and failure mode:**
- `src/fsutil.rs`, `open_regular_file_inner`: the dev/ino swap check is `#[cfg(unix)]` only. On Windows, a symlink swapped in between `symlink_metadata` and `File::open` is followed.
- `src/notebook.rs`, `fast_count_file`: uses `symlink_metadata` then a bare `File::open`, with no swap check on any OS.
- `src/notebook.rs`, `repair_at`: `write_lock(..).map_err(LockError::into_message)` flattens `Contention` (exit 1) and `OwnFile` (exit 3) into a `String`, so `doctor --repair` cannot return the documented exit code.

**Fix:**
- On non-Unix, re-run `symlink_metadata` after the open and compare length, mtime and file type, or open with `FILE_FLAG_OPEN_REPARSE_POINT` via `OpenOptionsExt::custom_flags`.
- Use `open_regular_file_opt` in `fast_count_file`.
- Return `LockError` or `BoltError` from `repair_at`.

---

## NB-11 — Low — Legacy H1 digests are shown and saved as `b3:`

**Location:** `src/notebook.rs`, `two_records`, `RecordMismatch::fmt`, `format_conflict_watch_notes`.

```rust
format!("record: {} {oid_hex} b3:{}\n", kind.as_str(), to_crockford_32(b3))
```

**Failure mode:** For rows loaded from legacy TSV, the recorded value is an H1 digest stored as 64 hex characters. Exit-2 messages and persisted watch-note evidence label it as a canonical `b3:` ID. An investigator cannot match it to the `.tsv` text or to an H3 recomputation.

**Fix:** Carry the profile with the record (or use `from_legacy_tsv`) and print `blake3:<64-hex>` for legacy commit rows.

---

## Cross-partition item to verify

`TreeDigestPin::{H3, LegacyH1}` suggests tree digests may also depend on profile, for example with gitlinks. The upgrade arm is commit-only (`prev_kind == ObjKind::Commit`). If tree digests can differ between profiles, legacy tree rows would false-alarm in the same way as NB-01. I could not confirm this from these files.