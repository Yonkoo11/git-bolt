# Pre-Registration: v5.1.0 Security & Correctness Audit

Committed and published **before** running any audit model so the target commit, model choices, prompt template, and exact assembled context are immutable and byte-reproducible.

## Target & Pre-Registration Artifacts
- **Repository:** https://github.com/servil-software-factory/git-bolt
- **Release:** `v5.1.0`
- **Base ref:** [`v5.0.0+b3-4m2mcjkcrk169vkjkcy2m3n0fx6n8pj6xvy2bvhwjtmz6b4q33v0`](https://github.com/servil-software-factory/git-bolt/releases/tag/v5.0.0%2Bb3-4m2mcjkcrk169vkjkcy2m3n0fx6n8pj6xvy2bvhwjtmz6b4q33v0)
- **Candidate commit:** [`43b1e40e6a903a9ea569c7d1c52423bbb50040ab`](https://github.com/servil-software-factory/git-bolt/tree/43b1e40e6a903a9ea569c7d1c52423bbb50040ab)
- **Canonical `git-bolt` BLAKE3 ID:** `b3:6d5gdrgsvprxp1hxakx66a83kq08zke71pn8d72vkbjmx33qgwg0`
- **Machine-readable manifest:** [`manifest.json`](manifest.json)
- **Locked prompt digests:** [`prompts.json`](prompts.json)

## Pre-Registered Models & Parameters
| Model ID | Max Tokens | Reasoning Budget / Effort | Reserved Output | Temperature |
|---|---:|---|---:|---|
| `anthropic/claude-fable-5.2` | `128,000` | `max_tokens=64,000` | `32,000` | `0.2` |
| `google/gemini-4-neon` | `256,000` | `effort=high` | `32,000` | `0.2` |
| `openai/gpt-6.3-astra` | `128,000` | `effort=high` | `32,000` | `0.2` |

## Deterministic Prompt Partitions
| Partition | Mode | Template | Bytes | SHA-256 | BLAKE3 |
|---|---|---|---:|---|---|
| `p01-delta-v500-to-v510` | `git-diff` | [`prompt-template.txt`](prompt-template.txt) | 100626 | `99077b8efb49d8cf6038d4ace719d6941beaa3716141a9a43a69103c46973350` | `27767934dd1b03cffdfb19cb09301fcc0c6ccee9fed49fb87b7b2035ea34ef70` |
| `p02-wal-fsutil-caches` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 87481 | `4c270922f84e28ae524f2fe6d5bb97a5bc677a01acf9b6630894076c310a8f60` | `074920f719a6df58551a8dbbda3ad0e4a239756a868fcbd617a55fb00814cdc5` |
| `p03-hooks-doctor` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 85681 | `09afff26ec0cad37166bb7a237e05757cd460ec17aa1ea66c232f6d65fc709bb` | `c3990a433311d29903580155998372affbf12252cc274802436d89e8c85116a1` |

## Exact Context Files per Partition
- **`p01-delta-v500-to-v510`** (`git-diff`):
  - [`src/`](https://github.com/servil-software-factory/git-bolt/tree/43b1e40e6a903a9ea569c7d1c52423bbb50040ab/src)
  - [`tools/`](https://github.com/servil-software-factory/git-bolt/tree/43b1e40e6a903a9ea569c7d1c52423bbb50040ab/tools)
- **`p02-wal-fsutil-caches`** (`git-files`):
  - [`src/fsutil.rs`](https://github.com/servil-software-factory/git-bolt/blob/43b1e40e6a903a9ea569c7d1c52423bbb50040ab/src/fsutil.rs)
  - [`src/notebook/wal.rs`](https://github.com/servil-software-factory/git-bolt/blob/43b1e40e6a903a9ea569c7d1c52423bbb50040ab/src/notebook/wal.rs)
  - [`src/notebook/continuity.rs`](https://github.com/servil-software-factory/git-bolt/blob/43b1e40e6a903a9ea569c7d1c52423bbb50040ab/src/notebook/continuity.rs)
  - [`src/cache/frontier.rs`](https://github.com/servil-software-factory/git-bolt/blob/43b1e40e6a903a9ea569c7d1c52423bbb50040ab/src/cache/frontier.rs)
  - [`src/cache/catalog.rs`](https://github.com/servil-software-factory/git-bolt/blob/43b1e40e6a903a9ea569c7d1c52423bbb50040ab/src/cache/catalog.rs)
- **`p03-hooks-doctor`** (`git-files`):
  - [`src/hooks/mod.rs`](https://github.com/servil-software-factory/git-bolt/blob/43b1e40e6a903a9ea569c7d1c52423bbb50040ab/src/hooks/mod.rs)
  - [`src/hooks/events.rs`](https://github.com/servil-software-factory/git-bolt/blob/43b1e40e6a903a9ea569c7d1c52423bbb50040ab/src/hooks/events.rs)
  - [`src/hooks/doctor.rs`](https://github.com/servil-software-factory/git-bolt/blob/43b1e40e6a903a9ea569c7d1c52423bbb50040ab/src/hooks/doctor.rs)

## Prompt Template(s) Verbatim
### [`prompt-template.txt`](prompt-template.txt)
```text
You are conducting a defensive pre-release security, correctness, and crash-safety audit of `git-bolt` (`{{RELEASE}}`), an open-source Rust CLI and library (`#![forbid(unsafe_code)]`, sole direct runtime dependency `blake3-servil-core`) that adds 256-bit BLAKE3 integrity to ordinary SHA-1 and native SHA-256 Git repositories.

`v5.1.0` adds four real-world improvements motivated by heavy global usage (~200k Notebook entries, WSL2 ext4 VHDX on spinning HDD, parallel test suites):
1. **Single-file append-only BLAKE3-authenticated Notebook WAL (`src/notebook/wal.rs`, `wal.nb`, `GBWF` v1) & unsynced advisory caches (`src/fsutil.rs`, `src/notebook/continuity.rs`, `src/cache/{frontier,catalog}.rs`):** Appends new sharded Notebook observations as one self-framing, BLAKE3-keyed batch frame with a single `fdatasync` (`sync_data()`), auto-checkpointing into `<00..ff>.nb` at 4,096 records (persisting durable `.nb` shards + directory fsync strictly before unlinking `wal.nb`), and using unsynced atomic renames strictly for purely advisory BLAKE3-checksummed local performance caches (`.bolt-continuity`, `.git/bolt-frontier/{manifest,pages-*}`).
2. **Orphaned `.bolt.tmp.*` detection & cleanup (`src/notebook.rs`, `src/hooks/doctor.rs`):** `git bolt doctor` warns on stale orphaned temp files matching git-bolt's exact generated temp-file grammar; `git bolt doctor --repair` and WAL compaction sweep regular non-symlink orphans under `.notebook.lock` (zero `unsafe`).
3. **`git bolt notebook compact [--notebook <path>] [--json]` (`src/notebook.rs`, `src/main.rs`):** Losslessly folds pending `wal.nb` records and legacy v1–v4 `<00..ff>.tsv` shards into `<00..ff>.nb` (repartitioned strictly by `oid.as_bytes()[0]`, preserving un-upgraded legacy H1 commit rows via kind byte `4` for on-sight promotion), failing closed on any conflict before modifying disk.
4. **Global `bolt.ignorePaths` hook exclusion (`src/hooks/{mod,events,doctor}.rs`):** Multi-valued `--global`/`--system` Git config prefixes so hooks skip throwaway test directories (e.g. `/tmp`, `/dev/shm`) with zero `.notebook.lock` contention; non-global (repo-local/worktree) entries are refused for security and flagged by `git bolt doctor`.

Target under review:
- Repository: {{REPOSITORY}}
- Release candidate: {{RELEASE}}
- Previous release tag: {{BASE_REF}}
- Candidate commit: {{CANDIDATE_COMMIT}}
- Canonical `git-bolt` BLAKE3 ID: {{CANDIDATE_BOLT_ID}}
- Partition: {{PARTITION_NAME}}

### Defensive Properties to Audit
Audit EVERY file / diff hunk in this partition carefully with fresh eyes for concrete correctness, security, and crash-safety defects:
1. **WAL crash safety, framing, durability, & conflict isolation (`src/notebook/wal.rs`, `src/notebook.rs`, `src/fsutil.rs`):** Any power-loss data loss, torn-tail mishandling, mid-checkpoint crash conflict/duplication, empty-WAL stranding, integer overflow/OOB slice, checksum bypass, symlink/TOCTOU attack, or mismatch between `wal.nb`, `<xx>.nb`, `<xx>.tsv`, `load_dir`, `count_entries_at`, `count_entries_header_fast`, `find_commits_by_b3_range`, `repair_and_sweep_at`, and `compact_at`.
2. **Legacy `.tsv` → `.nb` compaction & H1→H3 promotion integrity (`Notebook::compact_at`):** Any silent data loss, cross-prefix misrouting, false exit-2 or missed exit-2 on tampered rows, premature unlink before durable `.nb` persistence, or broken continuity trail invalidation.
3. **Orphan `.bolt.tmp.*` sweep safety (`scan_orphan_tmp_files`, `sweep_orphan_tmp_files_locked`):** Any symlink following, deletion of unrelated user files, live-writer race, or platform quirk across Linux/WSL2, macOS, and Windows.
4. **Advisory cache durability boundary (`src/notebook/continuity.rs`, `src/cache/{frontier,catalog}.rs`):** Could losing `.bolt-continuity` or `.git/bolt-frontier/{manifest,pages-*}` on power loss EVER cause a verification bypass, stale coverage claim, or crash rather than a clean cold fallback?
5. **`bolt.ignorePaths` security boundary (`src/hooks/{mod,events,doctor}.rs`):** Could a malicious repository (`.git/config`, symlinks, relative/empty values, `GIT_DIR`, submodules, worktrees, Windows paths, NUL/whitespace/non-UTF-8 paths) ever trick hooks into skipping a protected repository?

### Output Format
- Focus strictly on **concrete, high-signal correctness, security, and crash-safety defects** (skip purely cosmetic style nits).
- For each finding, provide:
  - **ID & Severity** (`Critical` / `High` / `Medium` / `Low`)
  - **Location** (exact file path, function/symbol, and offending code)
  - **Concrete Failure Mode** (step-by-step trigger or edge case)
  - **Minimal Defensive Fix** (exact recommended change)
- If you find zero concrete defects in this partition, state `PASS — no concrete defects found.` clearly.

=== SOURCE / DIFF FOR PARTITION {{PARTITION_NAME}} ===
{{CONTEXT}}
```

## Reproduce Exact Prompts
Using [`servil-software-factory/.github/tools/audit_run.py`](https://github.com/servil-software-factory/.github/blob/main/tools/audit_run.py):
```sh
python3 audit_run.py build --manifest audits/v5.1.0/manifest.json --repo . --out-dir audits/v5.1.0
```

## Disposition Rules (Stated Upfront)
- Every finding is verified at primary source and classified `FIXED`, `REFUTED-AT-SOURCE`, or `ACCEPTED-LIMIT`.
- Explicit completion budgets (`max_tokens` + provider-verified reasoning controls) are enforced automatically (`256,000` + `reasoning.effort` for high-ceiling effort models like `google/*`; `128,000` + `reasoning.max_tokens <= 64,000` for `anthropic/*`; `128,000` + `reasoning.effort` for `openai/*`). If a run still finishes with `finish_reason=length` (or non-filter 0-byte text), a pre-registered 2-step recovery ladder steps reasoning down (`high -> medium -> low` or `64k -> 32k -> 16k`, raising `max_tokens` where provider headroom exists) while archiving and accounting for **all** attempts verbatim in `runs.json` and `REPORT.md`. `content_filter` outcomes are archived verbatim without wasteful identical retries.
- Complete unedited raw reports, wall-clock duration, token counts, and USD cost are published in `REPORT.md` after remediation of any serious issue affecting current users.
