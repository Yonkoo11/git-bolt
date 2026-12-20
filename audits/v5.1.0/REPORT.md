# Pre-Registered 3-Family Security & Correctness Audit Report — `git-bolt v5.1.0`

**Date:** 2026-12-20 UTC  
**Audited candidate:** [`43b1e40e6a903a9ea569c7d1c52423bbb50040ab`](https://github.com/servil-software-factory/git-bolt/tree/43b1e40e6a903a9ea569c7d1c52423bbb50040ab) (`b3:6d5gdrgsvprxp1hxakx66a83kq08zke71pn8d72vkbjmx33qgwg0`)  
**Comparison base:** `v5.0.0+b3-4m2mcjkcrk169vkjkcy2m3n0fx6n8pj6xvy2bvhwjtmz6b4q33v0`  
**Pre-registration commit (committed, pushed, and externally archived before spending any tokens):** [`b07b59e4cbec993eb4fa2c1d40d0d08242634fc5`](https://github.com/servil-software-factory/git-bolt/commit/b07b59e4cbec993eb4fa2c1d40d0d08242634fc5) (`b3:a28ywf6qxh6dv3qjyz0xxzwftgttzh913rnphkmx3ewca9emt2ag`)  
**Wayback Machine archive snapshots (pre-run timestamps):**
- `PREREGISTRATION.md`: https://web.archive.org/web/20261220152149/https://github.com/servil-software-factory/git-bolt/blob/b07b59e4cbec993eb4fa2c1d40d0d08242634fc5/audits/v5.1.0/PREREGISTRATION.md
- `prompts.json`: https://web.archive.org/web/20261220152205/https://github.com/servil-software-factory/git-bolt/blob/b07b59e4cbec993eb4fa2c1d40d0d08242634fc5/audits/v5.1.0/prompts.json

**Remediation commit (PR [#213](https://github.com/servil-software-factory/git-bolt/pull/213)):** [`39816225031a1235f1dfb350f1201ab94c947ef5`](https://github.com/servil-software-factory/git-bolt/commit/39816225031a1235f1dfb350f1201ab94c947ef5) (`b3:cv0vg7a9yes25gsrq0m9qc5qks9j7pykc5476k8qpatyhtkze3v0`)  
**Scope:** Complete cumulative delta (`v5.0.0..43b1e40e`, `p01-delta-v500-to-v510`) plus two whole-file clean-room partitions (`p02-wal-fsutil-caches` covering the Notebook write-ahead log, file utilities, continuity ledger, and local Frontier cache; `p03-hooks-doctor` covering hook dispatch, global `bolt.ignorePaths`, status, and doctor) × 3 independent frontier model families = **9 / 9 final `finish=stop` reports** (zero ceiling hits).

---

## Cost, Wall-Clock Time, and Token Disclosure

Complete machine-readable per-run metadata, prompt SHA-256/BLAKE3 digests, and raw output SHA-256 digests live in [`runs.json`](runs.json); all 9 unedited transcripts live verbatim under [`raw/`](raw/). *(Note: the initial `audit_run.py run` batch completed 6/9 runs before hitting a 960 s shell timeout; the remaining 3 runs were completed cleanly with exact pre-registered prompt byte-parity via `audit_run.py ask`. An additional fresh-context cross-family Rule 2 review of the remediation diff (`openai/gpt-6.3-astra`, `$0.3488`, 82.23 s) caught 4 additional blocking edge cases that were resolved before landing `39816225`.)*

| Model Family | Final Runs (`finish=stop`) | Attempts | Summed Run Time | Prompt Tokens | Completion Tokens | Reasoning Tokens | Recorded USD |
|---|---:|---:|---:|---:|---:|---:|---:|
| `anthropic/claude-fable-5.2` | 3 / 3 | 3 | 1,347.03 s | 118,211 | 128,155 | 116,434 | $6.0719 |
| `google/gemini-4-neon` | 3 / 3 | 3 | 973.05 s | 83,675 | 119,725 | 111,747 | $1.9819 |
| `openai/gpt-6.3-astra` | 3 / 3 | 3 | 170.41 s | 69,994 | 9,260 | 3,979 | $1.0704 |
| **Total** | **9 / 9** | **9** | **2,490.49 s** | **271,880** | **257,140** | **232,160** | **$9.1242** |

---

## Summary Verdict

- **Critical findings:** **0**
- **High findings:** **2 verified & fixed** (converged independently across model families: `bolt.ignorePaths` symlink/lexical-`..`/root bypasses and Notebook write-ahead log crash-creation / concurrent-reader / dir-sync safety)
- **Medium & Low findings:** **6 verified & fixed** (plus **4 blocking + 3 non-blocking edge cases** caught during the post-remediation cross-family Rule 2 review and fixed before landing `39816225`)
- **Advisory local caches (`src/notebook/continuity.rs`, `src/cache/frontier.rs`, `src/cache/catalog.rs`):** Zero verification bypasses or stale-coverage paths found by any family.
- **Verification after remediation (`39816225`):** `rustfmt`, `clippy --all-targets -D clippy::correctness -D warnings`, **`278/278` `cargo nextest`**, **`12/12` clean-`$HOME` smoke workflows**, **`122/122` planted-fault controls** (`tools/controls.py`, including 2 new audit-remediation controls verified red when planted), and **`cargo-causal` RED → GREEN** (`5/5` new/modified regression tests failed on base `b07b59e4` and passed on `39816225`).

---

## Primary-Source Disposition Ledger

### High Findings (All Fixed in `39816225`)

| # | Model(s) & ID | Subsystem | Finding Summary | Disposition | Verification / Fix (`39816225`) |
|---|---|---|---|---|---|
| 1 | Claude `F-02` + Gemini `F1`, `F5`, `P03-01`, `P03-02` | `bolt.ignorePaths` (`src/hooks/mod.rs`) | Matching checked uncanonicalized `abs_git_dir` (folded lexically with `..`) before `canonicalize`, followed user-owned/repo symlinks at configured ignore prefixes, and allowed filesystem roots (`/`, `C:\`) or `~//` to silently disarm hooks across a machine or `$HOME` | **FIXED** | Rejected filesystem roots (requiring ≥1 normal path component) and `~//`/`~\\`; removed lexical `..` folding before `fs::canonicalize`; failed closed if `git_dir` cannot be canonicalized; matched canonical `git_dir` strictly against prefix paths whose components refuse symlinks unless root-owned (`uid == 0` on Unix for OS symlinks like macOS `/tmp -> /private/tmp`, refused unconditionally on Windows). Covered by unit/integration tests + control `v51_ignore_paths_blocks_user_symlink_prefix`. |
| 2 | Claude `F-01`, `P02-01` + Gemini `F3`, `P02-1`, `P02-2`, `P02-3` + GPT `P02-REL-001` | Notebook write-ahead log (`src/notebook/wal.rs`) | Creating `wal.nb` in place with `O_CREAT|O_APPEND` could strand a 0-byte file on crash, expose a 0-byte or half-written file to lock-free readers, skip directory sync after an initial failed `sync_dir`, fail `set_len` rollback on Windows append-only handles, and leave a symlink-swap TOCTOU window | **FIXED** | Initial `wal.nb` creation now uses `atomic_write_new_file` (temp + fsync + rename + dir sync), eliminating 0-byte stranding, reader races on create, and the initial dir-sync gap in one step. Subsequent appends open read+write (not append-only) with Unix `(dev, ino)` verification and synced rollback (`set_len` + `sync_data`). Lock-free `load_wal_opt` retries briefly (100 ms bounded schedule on error path only, zero lockfiles) before declaring corruption during concurrent multi-page writes. |

### Medium & Low Findings (All Fixed in `39816225`)

| # | Model(s) & ID | Subsystem | Finding Summary | Disposition | Verification / Fix (`39816225`) |
|---|---|---|---|---|---|
| 3 | Claude `F-03` (+ Rule 2 `B1`, `B2`) | Cross-file Notebook repair (`src/notebook.rs`) | `doctor --repair` repaired shards and `wal.nb` individually, reporting "nothing to repair" when an individually valid `wal.nb` disagreed with a valid `.nb` or `.tsv` shard | **FIXED** | Added `repair_cross_file_conflicts` across all participating files (`.tsv`, `.nb`, `wal.nb`, including misplaced legacy `.tsv` rows): strict mode refuses unchanged (`RefusedConflict`); `--set-aside-conflicts` runs Phase 1 evidence-first (saving snapshots + watch notes for every participating file before mutating any active file) then Phase 2 coordinated rewrites. Covered by tests + control `v51_wal_shard_conflict_repair_detects_cross_file`. |
| 4 | Claude `F-06` + Gemini `F2` | Notebook compaction (`src/notebook.rs`) | `compact_at` loaded `.tsv` files in unsorted `read_dir` order and used a separate hand-written merge loop instead of symmetric `overlay_from` | **FIXED** | Sorted `.tsv` paths before loading and unified `compact_at` on `Notebook::overlay_from` (`.tsv` < `.nb` < `wal.nb`, symmetric canonical-over-legacy promotion). |
| 5 | Claude `F-08` + GPT `P01-C01` (+ Rule 2 `N3`) | Fast entry count (`src/notebook.rs`) | `count_entries_header_fast` summed shard counts + WAL count without deduplicating overlapping/promoted OIDs | **FIXED** | Loaded `wal.nb` first (guaranteeing monotonicity under concurrent compaction) and deduplicated only the tiny subset of `.nb` shards touched by `wal.nb` via `overlay_from`, keeping untouched `.nb` shards O(1) while matching `count_entries_at` exactly. |
| 6 | Claude `F-07` (+ Rule 2 `B4`) | Directory sync portability (`src/fsutil.rs`) | `sync_dir` failed on virtual/network Unix filesystems (e.g. WSL2 9p/drvfs/FUSE/SMB) that return `EINVAL`/`ENOTSUP` on directory `fsync` | **FIXED** | Separated `File::open(dir)?` (always propagating `EACCES` and open failures, verified by unit test) from `f.sync_all()`, tolerating only `InvalidInput`/`Unsupported` on the sync call while propagating genuine I/O errors. |
| 7 | Claude `P02-04` + Gemini `F4` (+ Rule 2 `B3`) | Future WAL guard (`src/notebook/wal.rs`) | Byte-by-byte `GBWF` scanning across corrupted payloads could false-refuse salvage on incidental payload bytes or zeroed version `0` | **FIXED** | Aligned `has_unsupported_future_frame` to frame boundaries checking `ver > WAL_FRAME_VERSION` (advancing cleanly across structurally framed checksum-damaged v1 frames so a genuine future frame after a damaged v1 frame is still refused unchanged). |
| 8 | Claude `F3` + GPT `P01-C03`, `P03-01`, `P03-02` | CLI, doctor, & status (`src/main.rs`, `src/hooks/doctor.rs`) | `doctor` and `status --json` omitted active `bolt.ignorePaths` warning/flag; `notebook compact --notebook --json` accepted `--json` as a path; disabled-notebook repos skipped read-only orphan/`.tsv` discovery | **FIXED** | Added `repository.hooks_ignored` warning in `doctor` and `"hooks_ignored"` boolean in `status --json`; rejected duplicate `--notebook` and option tokens as `--notebook` values; kept read-only orphan/`.tsv` checks active in `doctor` when notebook recording is disabled. |

---

## Unedited Raw Transcripts (`raw/`)

All 9 unedited transcripts (`finish=stop`) are published verbatim under [`raw/`](raw/) and checksummed in [`runs.json`](runs.json).
