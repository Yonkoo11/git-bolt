**Verdict: FIX_FIRST.** I found three HIGH defects I could trace end to end in the two files provided, plus four MEDIUM (two of which need a caller I could not see) and a set of LOW items. Nothing here was compiled or run; every finding is from reading the code.

Two limits on this audit:
- **Line numbers:** the header says `src/notebook.rs` is 2813 lines, but the pasted text does not match that count, so exact line numbers would be invented. I cite function names and quoted code instead.
- **Unseen files:** `migrate.rs`, `base32.rs`, `continuity.rs`, `fsutil.rs` and `chain.rs` were not provided. Findings that depend on them are marked "verify".

## HIGH

### 1. `notebook_files()` skips every `<xx>.tsv` that has an `<xx>.nb` twin, so `git bolt migrate` silently loses legacy records
`src/notebook.rs`, `notebook_files()`:
```rust
for (stem, p) in legacy_tsv { if !nb_stems.contains(&stem) { files.push(p); } }
```
- **Root cause:** this assumes "twin exists ⇒ TSV already migrated". The code's own model contradicts that. `prepare_merge_with_oids` treats `<xx>.tsv` as a "Permanent read-only legacy `<xx>.tsv` overlay" and copies a TSV row into `.nb`/WAL only when that OID is re-observed. An `.nb` twin appears as soon as any object in that shard is checkpointed, and the unobserved rows remain only in the `.tsv`.
- **Impact on migrate:** `load_pre_b31_dir()` enumerates via `notebook_files(dir)`, so every TSV-only row in a twinned shard is dropped without error. Those OIDs later come back as `Added`, and their first-seen history is gone.
- **Impact on repair:** `repair_and_sweep_at()`, `repair_file()` and `repair_cross_file_conflicts()` use the same enumeration. But `load_dir()`, `compact_at()` and `prepare_merge_with_oids()` load twin TSVs and fail closed on them ("Fail closed on corrupt `<xx>.tsv`!"). A damaged `ab.tsv` beside `ab.nb`, or a blob/tree conflict between them, makes `doctor`, `compact` and merges fail, while `doctor --repair [--set-aside-conflicts]` reports nothing to repair. The user is stuck. The doc on `repair_cross_file_conflicts` ("ALL individually valid Notebook files… `.tsv`, `.nb`, and `wal.nb`") is false.
- **Impact on counts:** `count_entries_header_fast()` only takes the full-load path when an untwinned TSV exists, so `status` undercounts relative to `doctor`. `merge_and_save_locked_inner(count_all_shards)` has the same gap.
- **Reproducer:** a directory with `ab.tsv` (rows A and B) and `ab.nb` (row A promoted). `load_pre_b31_dir` returns no B. Corrupt one byte of `ab.tsv`: `load_dir` errors and `repair_at` returns `[]`.
- **Fix:** use one enumeration that returns all `<xx>.tsv` and all `<xx>.nb` (as `load_dir` already does by hand) for migrate, repair, cross-file repair and counting. Keep the twin-skip only in `find_commits_by_b3_range`, where legacy rows are excluded anyway.

### 2. `doctor --repair` treats a retired 5.x v1 `wal.nb` as damage and empties it
`src/notebook/wal.rs`, `has_unsupported_future_frame()`, and `src/notebook.rs`, `repair_wal_file()`.
- **Root cause:** the guard only refuses `ver > WAL_FRAME_VERSION`. For `ver == 1`, `parse_one_frame` errors, the `Err(_) if ver == WAL_FRAME_VERSION` arm does not match, and the function returns `None`. The doc comment still says "non-zero reserved v1 flags", from when v1 was current.
- **What happens next:** `salvage_wal()` fails on frame 1, finds no v2 frame, and returns an empty `kept`. `backup_unchanged` runs, then `rewrite_wal(empty)` calls `fs::remove_file(wal.nb)`. The report is `Repaired { kept: 0, dropped: 1, cause: "corrupted or truncated trailing WAL frame" }`.
- **Trigger:** a 5.x user with an explicit `GIT_BOLT_NOTEBOOK` ("Honors explicit `GIT_BOLT_NOTEBOOK` verbatim") upgrades. Every operation fails with `unsupported WAL version 1 (expected 2)`, with no migrate hint (the `.nb` path has one). The user runs `git bolt doctor --repair`.
- **Impact:** up to 4095 of the newest observations move to `wal.nb.damaged-1`, which `load_pre_b31_dir` never reads. The v2 `.nb` shards beside it are correctly refused, so the outcome is inconsistent as well as lossy.
- **Fix:** refuse any frame-boundary `ver != WAL_FRAME_VERSION`. For `ver == RETIRED_WAL_FRAME_VERSION_V1`, say "retired pre-b31 WAL; run `git bolt migrate`", and put the same hint in `parse_one_frame_with`. Also fix the `repair_file` message for `raw[4] == 2`, which currently says "upgrade git-bolt before repairing" when the file is older, not newer.

### 3. `doctor --repair` launders a checksum-failed GBNB v3 shard into a freshly valid one
`src/notebook.rs`, `repair_file()` → `salvage_binary()`.
- **Trigger:** a shard with correct length and header but a trailer mismatch, for example one flipped bit in a row.
- **Root cause:** the framing guard passes because `body_len == expected + 32`. `salvage_binary` strips the trailer and ingests every row. `seen` is empty, so the reported cause is the fallback `"unsorted or duplicate binary records"`, which is wrong. `save()` then recomputes the BLAKE3 trailer.
- **Result:** `Repaired { kept: N, dropped: 0 }`, with the corrupted row now carrying a valid checksum.
- **Impact by flip location:**
  - In a digest: a later false "YOUR NOTEBOOK AND THESE BYTES DISAGREE" alarm.
  - In an OID: the real pin is forgotten and a ghost OID appears.
  - In a kind byte (3→2, 1→3): a later "recorded a tree, these bytes are a commit" alarm.
- The existing test asserts that a bit flip must "never" cause "silent corruption" on load; repair defeats that.
- **Fix:** detect "length exact, checksum mismatch" and report it as such. There is no per-row integrity, so do not rewrite by default. Refuse with advice to rebuild via `git bolt scan`, or require an explicit `--accept-unverified` and show that in the `Repair` result.

## MEDIUM

### 4. Repairing a legacy TSV with a damaged header relabels H1 commit digests as canonical `b31`
`src/notebook.rs`, `salvage_legacy_tsv()` and `repair_file()`.
- **Root cause:** `salvage_legacy_tsv` never populates `legacy_h1_commits`, although `parse_legacy_tsv` does. `repair_file` sets `write_as_tsv = raw.starts_with(b"# git-bolt-notebook-v")`.
- **Trigger:** a v1 TSV whose first line is damaged or missing. The unit test even expects `"no header line"` with 2 rows kept. With `write_as_tsv == false`, `kept.save()` writes commit rows as kind byte `3`.
- **Impact:** the next scan compares an H1 digest to a `b31` digest with no promotion path, so every commit in that shard raises a false alarm. `find_commits_by_b3_range` also starts returning H1 digests as canonical.
- **Fix:** in `salvage_legacy_tsv`, insert every kept commit into `legacy_h1_commits`. `save()` then emits kind `4`, and the TSV writer is unaffected.

### 5. A torn final WAL frame after a crash blocks the whole Notebook until manual repair
`src/notebook/wal.rs`, `append_frame()` and `parse_wal_with()`.
- **Root cause:** `set_len(pre_len)` rollback covers only an in-process write or sync error. After power loss mid-append, `wal.nb` ends in a partial frame.
- **Impact:** every reader and writer fails with `OwnFiles` after a 100 ms retry. That includes `load_wal_opt`, `prepare_merge_with_oids`, `compact_at`, `count_entries_header_fast` and `find_commits_by_b3_range`. The module doc claims "a crash at any point leaves 100% of observations intact and idempotent"; the data is intact but unusable.
- **Fix:** under the writer lock, if all earlier frames verify and only the last frame is truncated or fails its checksum, truncate to the last good boundary and fsync. That frame was never acknowledged. Have lock-free readers ignore a torn final frame. Keep failing closed for damage in the middle.

### 6. Public merge entry points pass an empty `legacy_h1`, turning "cannot verify legacy row" into a disagreement (verify callers)
`src/notebook.rs`: `merge_and_save_locked`, `merge_and_save_locked_with_oids`, `merge_iter` and `merge_observations` all end up with `&HashMap::new()`.
- **Root cause:** in `merge_iter_with_oids_legacy` steps 2 and 3, a legacy commit is promoted only if `legacy_h1.get(&oid) == Some(&prev_dig)`. With an empty map, every re-observed legacy commit (kind `4` or TSV overlay) yields `NotebookRecord` "the legacy Notebook recorded blake3:…".
- **Impact:** any hook, watch or fetch path using these entry points on a store with un-promoted legacy rows raises a false collision alarm. I could not see `continuity::HookMerge` or other callers.
- **Fix:** make `legacy_h1` non-optional at the API, or return a distinct "legacy row needs H1 re-verification" outcome when the OID is missing from the map.

### 7. No representation for v0 (`H3`) commit digests; `load_pre_b31_dir` returns them as canonical (verify `migrate.rs`)
`src/notebook.rs`, `load_pre_b31_dir()`, `byte_to_kind()`, `Notebook`.
- **Root cause:** on disk and in memory a commit is either kind `3` (canonical) or kind `4` (legacy H1). A retired v2 shard's kind-`3` rows are 5.x H3 digests, and `load_pre_b31_dir` returns them as non-legacy entries, the same as `b31` rows.
- **Impact if migrate writes them through:** as kind `3`, every migrated commit false-alarms on first scan. As kind `4`, they are checked against H1 (`computed_legacy_h1_commits`) and also false-alarm. There is no H3 re-verify-and-promote path in this file, so the only safe option today is to drop commit pins, which is a silent downgrade.
- **Mixed directories:** the `else` branch accepts GBNB v3 shards and v2-frame WALs from the same directory. In a mixed directory, `overlay_from` then sees H3 versus `b31` for the same commit and raises a `TwoRecords` false alarm inside migrate. A mixed directory is possible with an explicit `GIT_BOLT_NOTEBOOK`: 6.0.0 can append to a fresh `wal.nb` for prefixes with no v2 shard.
- **Fix:** return a distinct `PreB31Notebook` with a three-state commit tag `{H1, H3, B31}`. Reject v3 shards and v2 frames in the retired reader. Add an H3 verify-then-promote path, or document and report dropped commit pins.

## Needs verification

### 8. `b3:` strings are formatted with raw `to_crockford_32()`, not the profile-aware formatter
`src/notebook.rs`: `RecordMismatch::fmt`, `two_records`, `format_conflict_watch_notes`, and the `SeenTwice`/`NotebookRecord` messages. Only one site uses `exp_tree.profile().format_digest(..)`.
- If `to_crockford_32` does not set the version nibble in char 52, every alarm and evidence note prints a v1 digest with a v0-looking trailing `0`/`g`.
- Independent of `base32.rs`, kind-`4` H1 digests are printed as `b3:` in `two_records` and `overlay_from` errors, and persisted in evidence watch notes.
- **Fix:** use one version-aware formatter, and print legacy rows as `blake3:<hex>` as the merge path already does.

## LOW

9. **Reader ordering race.** `find_commits_by_b3_range` and `load_dir` read shards first and `wal.nb` last. A concurrent checkpoint (write shards, unlink WAL) can make them miss records. `count_entries_header_fast` documents and avoids exactly this. Fix: load the WAL first everywhere.
10. **Three different legacy/canonical precedence rules.** `overlay_from` (symmetric), `overlay_wal_into_shard` (no "canonical shard beats legacy WAL row" arm) and `ingest_wal_record` (legacy then canonical in one WAL is `TwoRecords`) disagree. This is reachable only if a WAL holds kind-`4` rows, which `rewrite_wal` can emit. Fix: one shared function.
11. **Unchecked arithmetic on file-controlled counts.**
    - `salvage_binary`: `BIN_HEADER_LEN + expected_body + BIN_TRAILER_LEN` overflows when `expected` is within 64 of `usize::MAX`; `repair_file`'s guard only checks `+32`.
    - `load_pre_b31_dir`: `24 + bytes1 + bytes256` can wrap, after which `&body[..bytes1]` panics.
    - Both need a crafted file. Fix: `checked_add`.
12. **`load_pre_b31_dir` error handling.** v2 section errors carry no file name. An empty `wal.nb` aborts the whole migration. `dir.join("wal.nb")` on a single-file legacy Notebook may surface `ENOTDIR` instead of "absent", depending on `fsutil`.
13. **`compact_at` can return `Err` after succeeding.** It ends with `count_entries_header_fast(path)?`, so an unrelated bad shard makes a completed, irreversible compaction look failed. Fix: report the count failure separately.
14. **Shards are not bound to their name.** No loader checks `oid[0] == stem`. A misplaced row is never consulted by `prepare_merge_with_oids` and is double-counted by the fast counter.
15. **"BLAKE3-authenticated" is a checksum, not authentication.** The key appears to be derived from a public context string. Fix: reword the docs.
16. **Stale docs that name the retired format.** Examples: "GBNB v2" on `encode_binary`, `save`, `salvage` and `parse_bytes`; "24-byte header" (it is 32); `.tsv` layout in the `default_path` and `merge_and_save_locked` docs.

I found nothing in these two files specific to `extensions.compatObjectFormat`. The SHA-1 and SHA-256 sections are independent and `parse_fetch_head_oids` filters by the repository's main format.

## Findings by severity
1. HIGH — `notebook_files` twin-TSV skip: migrate data loss, unrepairable state, undercount.
2. HIGH — retired v1 `wal.nb` emptied by `doctor --repair`.
3. HIGH — checksum-mismatch shard re-sealed with corrupt rows and a wrong cause.
4. MEDIUM — headerless TSV repair relabels H1 as `b31`.
5. MEDIUM — torn WAL tail blocks the Notebook after a crash.
6. MEDIUM (verify callers) — empty `legacy_h1` causes false alarms.
7. MEDIUM (verify `migrate.rs`) — no H3 representation; `load_pre_b31_dir` conflates H3 and `b31`.
8. Verify `base32.rs` — `b3:` strings may lack the v1 nibble; H1 printed as `b3:`.
9. LOW — shard-then-WAL read order race.
10. LOW — divergent overlay rules.
11. LOW — unchecked arithmetic.
12. LOW — `load_pre_b31_dir` error handling.
13. LOW — `compact_at` returns `Err` after success.
14. LOW — shard/stem binding.
15. LOW — "authenticated" wording.
16. LOW — stale v2 docs.

**FIX_FIRST:** fix 1–3 before shipping 6.0.0. Fix 4 and 5 as well; each is a small change. Confirm 6–8 against the files I could not see.