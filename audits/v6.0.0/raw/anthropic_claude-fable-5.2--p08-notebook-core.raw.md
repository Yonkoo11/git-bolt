# Audit of partition p08-notebook-core (`src/notebook.rs`) — verdict: **FIX_FIRST**

Scope: only `src/notebook.rs` was supplied. `notebook/wal.rs`, `notebook/continuity.rs`, `fsutil.rs`, `evidence.rs`, `canonical.rs`, `base32.rs` and the `migrate` caller were not visible, so findings that depend on them are marked "confirm". Nothing was compiled or run; all findings are from reading the code.

No Critical defects found. Two findings (NB-01, NB-02) defeat the headline guarantee that `doctor --repair` never re-seals or wipes a damaged `GBNB` v3 shard.

---

## NB-01 — High — `doctor --repair` re-seals unverified rows whenever a v3 shard is not exactly the framed length

**Location:** `Notebook::repair_file` and `Notebook::salvage_binary`

```rust
if let Some(exact_total) = max_with_trailer
    && body_len == exact_total          // checksum is ONLY checked on exact length
{ ... refuse on mismatch ... }
...
let salvaged = Self::salvage(&raw);     // otherwise: salvage + rewrite() => fresh valid checksum
```
```rust
let body_end = if exact_total == Some(raw.len()) { raw.len() - BIN_TRAILER_LEN } else { raw.len() };
let want1 = n1.saturating_mul(SHA1_ROW_LEN);   // n1/n256 taken from the unverified header
```

**Failure mode:**
1. **Single bit flip in a count field.** A 0→1 flip anywhere in header bytes 16..32 makes `expected > actual`. The "exceeds framing" refusal does not fire, and the checksum branch does not fire either. Salvage then frames the body with the corrupted counts, and the 32-byte trailer is included in `body`.
   - In a mixed shard with `n1` inflated, the SHA-256 section is chunked as 53-byte SHA-1 rows.
   - Every real SHA-256 row is lost.
   - Each garbage chunk whose byte 20 happens to be 1..=4 (about 1 in 64) is kept as a bogus record.
   - The result is written back with a valid checksum and reported as `Repaired`.
2. **Truncation plus any other damage.** A shard that lost one or more tail bytes and also has a flipped bit in a surviving row has that row re-sealed. The flipped digest later produces a false exit `2` instead of exit `3`.
3. **Short header.** A v3 file of 5–31 bytes is rewritten as an empty, sealed shard.

**Fix:**
- Never salvage a file that carries the `GBNB` v3 magic, version and profile unless the checksum verifies over the exact framed length. These files are only ever produced by atomic temp-and-rename, so a short one is corruption, not a torn write.
- For any length mismatch, return `Repair::Refused("… move aside and re-run git bolt scan")`, the same as the checksum-mismatch branch.
- Keep `salvage_binary` only for the case of a valid checksum with a bad row order, duplicate, or kind byte.

---

## NB-02 — Medium — a bit flip in the magic makes repair replace the shard with an empty sealed one

**Location:** `Notebook::repair_file` → `Notebook::salvage`

```rust
let is_binary = raw.len() >= 4 && &raw[0..4] == BIN_MAGIC;
if is_binary { ...all refusal guards... }
...
let salvaged = Self::salvage(&raw);   // non-GBNB => salvage_legacy_tsv(binary garbage)
```

**Failure mode:**
1. One bit flips in bytes 0..4 of `ab.nb`.
2. `is_binary` is false, so every refusal guard is skipped, including the checksum guard.
3. `salvage_legacy_tsv` parses binary noise, keeps nothing, and reports `dropped` as a count of "lines".
4. `backup_unchanged` runs, then `kept.rewrite(.., as_legacy_tsv=false)` writes an empty, valid `GBNB` v3 shard.
5. 1/256 of the ID space silently leaves the active Notebook. Later observations of those IDs are `Added` instead of compared, until someone manually restores `.damaged-N`.

A flip in a row is refused, but a flip in the magic wipes the shard.

**Fix:** only take the TSV salvage path when the content starts with `# git-bolt-notebook-v1` or the file is 0 bytes. For any other non-GBNB, non-TSV content, return `Repair::Refused` (unrecognised content; move aside).

---

## NB-03 — Medium — damaged binary Notebook with a `.tsv` name is rewritten as legacy v1 TSV

**Location:** `Notebook::repair_file`

```rust
let write_as_tsv =
    raw.starts_with(b"# git-bolt-notebook-v") || file.extension()...is_some_and(|e| e.eq_ignore_ascii_case("tsv"));
```

The comment directly above says binary files stay binary. `repair_cross_file_conflicts` decides by content only (`as_tsv = src.kind == FileKind::LegacyTsv`), so the two paths disagree.

**Failure mode:**
1. A single-file Notebook is named `nb.tsv` (supported by `is_single_file_path`). In 6.0 it holds `GBNB` v3, because `write_validated` always writes binary.
2. It becomes repairable, for example through NB-01 truncation or a bad row order with a valid checksum.
3. `write_legacy_tsv` emits `# git-bolt-notebook-v1` with hex digests and ignores `legacy_h1_commits`.
4. On reload, `parse_legacy_tsv` marks every commit as legacy H1.

Consequences:
- Canonical `b31` commit digests are now labelled H1.
- The file loses its checksum.
- `find_commits_by_b3_range` stops returning those commits.
- Real disagreements are reported as "legacy Notebook recorded blake3:…".
- In sharded mode, `overlay_from` lets any canonical row supersede them without comparison.
- 6.0 has emitted a new legacy-format file, despite the release writing `b31` exclusively.

**Fix:** `let write_as_tsv = raw.starts_with(b"# git-bolt-notebook-v1") || (raw.is_empty() && ext == "tsv");`. Never write TSV when the input carried `GBNB` magic.

---

## NB-04 — Medium (confirm against `canonical.rs` and `migrate`) — legacy tree/blob rows are compared byte-for-byte with `b31` digests

**Location:** `merge_iter_with_oids_legacy` step 3, and `load_pre_b31_dir`

```rust
let legacy_matches = prev_kind == kind && (prev_dig == dig || (kind == ObjKind::Commit && legacy_h1.get(&oid) == Some(&prev_dig)));
```

**Failure mode:**
- The H1 bridge (`legacy_h1`, kind byte `4`) exists only for commits.
- If `b31` changed tree hashing at all (the brief says gitlink tag `0x04` and no `bolt-gitlink` fallback), the digests differ for every tree that contains a gitlink, and for every ancestor tree up to the root.
- With a `# git-bolt-notebook-v1` shard present in the Notebook directory, the next `scan` or hook exits `2` (Notebook disagreement) with nothing actually wrong.
- Separately, `load_pre_b31_dir` returns `GBNB` v2 kind-`3` rows. These are frozen `v3`/`v0` commit digests, but they come back as ordinary non-legacy entries, which the type treats as canonical `b31`. Only kind `4` is flagged. If `migrate` saves or merges that `Notebook` directly, `v0` is conflated with `v1`.

**Fix:**
- Carry an explicit per-row profile out of `load_pre_b31_dir`, for example `(Notebook, BTreeSet<GitOid> v3_commits)`, and make it impossible to `save()` that value.
- For tree rows from pre-`b31` sources, either recompute under the old profile before comparing, or treat a mismatch as "unverifiable legacy row" rather than `NotebookRecord`.

---

## NB-05 — Low/Medium — a partial failure in cross-file set-aside leaves one side as the winner

**Location:** `repair_cross_file_conflicts`, Phase 2

```rust
Err(e) => { blocked_oids.extend(oids); Repair::Refused(e) }   // only consulted for the WAL entry
```

**Failure mode:**
1. `ab.tsv` and `ab.nb` conflict on an OID.
2. The `ab.tsv` rewrite succeeds and removes the OID.
3. The `ab.nb` rewrite fails (ENOSPC or EACCES).
4. The Notebook now loads cleanly with `ab.nb`'s record as the winner.

The doc comment promises this does not happen, but `blocked_oids` protects only the WAL.

**Fix:** process files so that a failure aborts before any other file loses the OID. For example, stage all rewrites to temp files first and rename them only after every stage succeeds, or on failure restore the already-rewritten files from `sources[idx].raw`.

---

## NB-06 — Low — twinned `.tsv` + `.nb` are miscounted in `ScanReport.total_entries`

**Location:** `merge_and_save_locked_inner` (`count_all_shards`)

```rust
if stem_byte.is_some_and(|b| touched_prefixes.contains(&b)) { continue; }   // skips xx.tsv too
... extra += nb.len();                                                      // per file, no dedup
```

**Failure mode:**
- Every upgraded legacy row exists in both `xx.tsv` (never mutated) and `xx.nb`.
- Untouched shards are double-counted.
- Touched shards omit `.tsv`-only rows entirely.
- `scan` therefore reports a different total from `doctor` and `status`, which use `load_dir`.

**Fix:** dedup per prefix by overlaying `.tsv` and `.nb` before counting, or call `count_entries_at` when any `.tsv` exists.

---

## NB-07 — Low — WAL is read last in `load_dir` and `find_commits_by_b3_range`

**Location:** `load_dir`, and the tail of `find_commits_by_b3_range`. `count_entries_header_fast` falls back to `load_dir` whenever a `.tsv` exists.

**Failure mode:**
1. An unlocked reader loads the old `xx.nb`.
2. A concurrent checkpoint writes the new `.nb` and unlinks `wal.nb`.
3. The reader finds no WAL.

The result is a transient undercount, or a missed local lookup of a commit that was only in the WAL. `count_entries_header_fast` documents this exact race and reads the WAL first; these two paths do not.

**Fix:** read `wal.nb` before enumerating or reading shards in both functions.

---

## NB-08 — Low — legacy H1 digests are rendered as `b3:<52>`

**Location:** `two_records()`, `RecordMismatch::fmt` (used by `overlay_from` and `overlay_wal_into_shard`), and `format_conflict_watch_notes`. All call `to_crockford_32` regardless of `legacy_h1_commits`. `Notebook::get` and `iter` also return kind-`4` digests unflagged.

**Failure mode:** conflicts involving `# git-bolt-notebook-v1` rows, or kind-`4` rows, are printed and persisted into evidence watch notes as `b3:` strings. If `to_crockford_32` emits the `v1` nibble (confirm in `base32.rs`), an H1 digest is shown as a `b31` ID. `merge_iter_with_oids_legacy` already special-cases this as `blake3:<hex>`.

**Fix:** thread `is_legacy` into these formatters and print `blake3:<hex>`. Make `get` and `iter` either skip legacy rows or return the flag.

---

## NB-09 — Low — `overlay_wal_into_shard` and `overlay_from` use different precedence rules

**Location:** `overlay_wal_into_shard` has no `!prev_legacy && is_legacy && prev_kind == Commit` branch. `overlay_from` and the compatibility predicate in `repair_cross_file_conflicts` both have it.

**Failure mode:** a canonical row in `.nb` plus a legacy-flagged WAL row (reachable via `rewrite_wal` if frames carry the flag; confirm in `wal.rs`) behaves inconsistently:
- `doctor` and `load_dir` report the Notebook clean.
- `--set-aside-conflicts` sees nothing to fix.
- Every merge touching that shard exits `2`.

**Fix:** delete `overlay_wal_into_shard` and reuse `overlay_from`, collecting the OIDs.

---

## NB-10 — Low — smaller items

- **Version byte flip.** A single bit flip of the version byte (`3 → 2`) is reported as "retired GBNB v2 … run `git bolt migrate`" in `validate_binary_header` and `repair_file`. Fix: if bytes 8..12 equal `b"b31\0"`, report a damaged v3 header instead.
- **Misplaced rows.** `parse_binary` and `prepare_merge_with_oids` never check that a row's first OID byte matches the `<xx>.nb` stem. A misplaced row, for example from a backup restored under the wrong name, is invisible to merges, so a conflicting observation is `Added`, and `count_entries_header_fast` double-counts it. Fix: reject mismatched prefixes for sharded files.
- **Public merge entry points.** `merge_and_save_locked`, `merge_and_save_locked_with_oids` and `merge_observations` pass an empty `legacy_h1`. Any commit with a kind-`4` or TSV row then yields a false `NotebookRecord` (exit `2`). Fix: require the map, or make an un-bridgeable legacy row a non-fatal case.
- **Stale marker after conflict.** `salvage_legacy_tsv` removes a conflicting OID from `entries` but not from `legacy_h1_commits`; `salvage_binary` removes both.
- **`compact_at` trailing error.** It ends with `count_entries_header_fast(path)?`. A failure in an unrelated shard returns `Err` after shards were already written and the `.tsv`/WAL unlinked. Fix: report the count as best-effort.
- **`GIT_BOLT_NOTEBOOK` override.** `default_path` honours it verbatim and `legacy_default_path` ignores it. A 5.x store selected by the variable gets "run `git bolt migrate` to migrate to notebook/b31/", which may not be actionable (confirm in `main.rs`).
- **Stale docs.** `parse_bytes`, `encode_binary`, `save`, `salvage` and the test names still say "GBNB v2". The `count_entries_header_fast` doc says "24-byte header"; it is 32.

---

## Checked and found sound

- The exact-length checksum check runs before any row parsing in `validate_binary_header`.
- Evidence or backup is saved before any rewrite, enforced by the `BackedUp` and `ConflictEvidenceSaved` types.
- `compact_at` and `CheckpointShards` write `.nb` before unlinking the `.tsv` or WAL.
- `notebook_files` returns `.tsv` before `.nb` and drops neither.
- The temp-file grammar match is strict, and the sweep does not follow symlinks.
- A failed merge leaves the in-memory Notebook unmutated.
- `find_commits_by_b3_range` excludes kind-`4` and TSV commits.

**Partition verdict: FIX_FIRST.** NB-01, NB-02 and NB-03 should be fixed before tagging. NB-04 needs a cross-partition confirmation.