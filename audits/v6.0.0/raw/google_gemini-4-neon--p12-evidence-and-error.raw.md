### Partition `p12-evidence-and-error` Audit Summary

Files reviewed:
- `src/error.rs` (319 lines)
- `src/evidence.rs` (2,055 lines)

Key properties verified:
1. **Typed failure classification & exit-code ranking (`src/error.rs`):** Exit codes (`1` `PolicyOrInvalid`, `2` disagreements & `DetectorRefused`, `3` `OwnFiles`, `4` `CollisionProof`) and severity ranking (`CollisionProof` > `DetectorRefused` > `SeenTwice` > `NotebookRecord` > `StatedDigest` > `TwoRecords` > `OwnFiles` > `PolicyOrInvalid`) are strictly enforced via `BoltError::join`, preventing lower-severity or later errors from masking disagreements or exit-4 proofs.
2. **Unforgeable exit-4 proof boundary (`src/error.rs`, `src/evidence.rs`):** `ProofWitness(())`, `DetectorWitness(())`, and `ObjectHasher` are private to `src/evidence.rs`. Public proof entry points (`prove_files`, `prove_saved`) accept only `GitHasher` backed by stock `git hash-object --stdin --no-filters --literally` in an isolated clean bare temporary repository (`LC_ALL=C`, `GIT_CONFIG_GLOBAL` nulled, `GIT_CONFIG_NOSYSTEM=1`, `GIT_TERMINAL_PROMPT=0`). `prove_files_with` enforces pre-hash byte-level distinctness (or distinct `ObjKind`), in-flight BLAKE3 + length parity on the exact stream piped to Git, Git OID equality (ignoring filenames), and post-hash on-disk immutability before emitting `CollisionProof`.
3. **Append-only evidence store & crash safety (`src/evidence.rs`):** Two-phase staging (`StagedObject` + `TempFileGuard`), `sync_all`, and atomic non-overwriting `fs::hard_link` ensure truncated or failing reads publish nothing and existing files are never overwritten; `AlreadyExists` verifies exact length and BLAKE3 and fails closed on damaged destinations. Symlinked evidence directories, recognized entries, and proof inputs are consistently refused via `symlink_metadata`, `refuse_symlink`, and `open_bounded_regular_file_opt`.
4. **`--read-only` isolation & subprocess safety (`src/evidence.rs`):** `check_watched_in_repo`, `capture_disagreeing_objects_in_dir`, and `capture_raw_object_bytes` never write to `evidence/` when `read_only` is set while still allowing exit-4 detection via auto-cleaned scratch files with truthful `UnsavedInRepo` / `UnsavedEphemeral` reporting. Subprocess stdout/stderr pipes are drained concurrently with bounded 64 KiB buffers and the child is reaped on every path; standalone verification commands sanitize TTY control characters and properly POSIX-quote paths with `--` option terminators.

### Findings

None.

### Verdict

**PASS — no concrete defects found.**