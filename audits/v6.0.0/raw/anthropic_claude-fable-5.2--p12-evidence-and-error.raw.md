# Audit of partition `p12-evidence-and-error` (`src/error.rs`, `src/evidence.rs`)

**Verdict: FIX_FIRST.** I found no way to forge exit 4 and no path that overwrites evidence. The blocking issues are one false assurance about what evidence was saved, exit-code misclassification, and silent or incorrect behaviour around watched IDs.

This is a read-through of the two files only; nothing was compiled or run. Behaviour of helpers outside the partition (`fsutil`, `git.rs`, `canonical::sanitize_*`, `main.rs`) is assumed from names and call sites, and findings that depend on them say so.

## Findings

### P12-01 — Medium — "The disagreeing bytes are saved above" is false for stated-digest findings

**Location:** `src/evidence.rs`, `commit_and_root_tree_oids`, `EvidenceSink::capture_stated_{oid,rev,tag}`, `capture_disagreeing_objects_in_dir`:

```rust
let mut out = vec![oid];
if let Ok((ObjKind::Commit, raw)) = repo.read_object_oid(&oid) ... { out.push(parsed.tree); }
...
if !any_unsaved && any_saved {
    lines.push("The disagreeing bytes are saved above; see SECURITY.md before clearing unreachable objects from this clone.".to_owned());
```

**Failure mode:**
1. A `t=` tree digest covers the whole tree, so a mismatch can originate in any nested tree, blob, or gitlink.
2. In the standard attack (two blobs with one SHA-1 in a subdirectory), the commit and root tree are byte-identical in both variants.
3. Capture saves only `[tag?, commit, root tree]`. The differing blob is neither saved nor watched.
4. The report still says the disagreeing bytes are saved and points the user toward clearing objects.
5. The only copy of the differing blob can then be pruned, and exit 4 can never be reached from this path.

Intermediate tags in a tag→tag→commit chain are also skipped.

**Fix:**
- For `StatedDigest`, never emit the "saved above" sentence. Emit something like: "Only the commit and root tree objects were saved; the differing object may be anywhere beneath the tree. Do NOT prune/gc this clone."
- Reserve the "saved" wording for callers that pass the exact disagreeing object ID (the per-object Notebook path).
- Optionally save the tree closure under a byte budget and capture every tag in the peel chain.

### P12-02 — Medium — Repository and tooling failures are reported as exit 3 "own files damaged"; one classification is by message substring

**Location:** `src/evidence.rs`

```rust
// save_repo_object
|e| SaveError::Io(e.message),
// find_in_repos
Err(e) => { findings.push(BoltError::own_files(format!("save evidence for {}: {reason}", ...)));
// compare_against_saved_inner (strict)
Err(e) => { if strict_errors { findings.push(BoltError::own_files(format!("compare saved evidence for {}: {e}", ...)));
// check_watched_in_repo
if msg.contains("does not match expected digest; refusing to overwrite") { findings.push(BoltError::own_files(msg.clone())); }
```

**Failure mode:**
- **Repo-side errors become exit 3.** In `git bolt evidence find <repo>`, a corrupt or truncated object, or one removed by gc between `info` and `contents`, arrives as `SaveError::Io`. It is reported under "ONE OF GIT-BOLT'S OWN FILES IS DAMAGED … This says nothing about your repository", which is the opposite of the truth.
- **Tooling errors become exit 3.** A failed `git init --bare`, a failed `git hash-object`, or a failed temp-dir creation inside `prove_files_with` is also exit 3. The sibling `GitHasher::from_system()` failure in the same function is exit 1.
- **Substring classification.** `check_watched_in_repo` decides exit 3 by `msg.contains(...)`. This contradicts the `error.rs` contract ("never its message text"). Other destination damage, such as a symlinked or unreadable destination, yields only a warning and exit 0.

**Fix:**
- Split `SaveError` into `Source(StoreError)`, `DestinationDamaged { path }`, `Destination(String)` and `TooLarge`.
- Map `Source` and prover or tooling errors to `BoltError::policy` (exit 1).
- Map `DestinationDamaged` and `Destination` to `own_files` (exit 3), by variant, in all three callers.

### P12-03 — Medium — `DifferentIds` is discarded and a second distinct object under a watched ID is saved silently

**Location:** `src/evidence.rs`, `check_watched_in_repo` and `compare_against_saved_inner`:

```rust
if outcome.is_new() && !had_before { eprintln!("git-bolt: saved watched object ..."); }
...
Ok(ProveOutcome::Identical | ProveOutcome::DifferentIds { .. }) => {}
```

**Failure mode:**
1. Evidence holds bytes A under watched ID X.
2. A repository serves different bytes B under X. This is possible because stock Git does not re-hash objects on ordinary reads.
3. B is saved as a new file. Because `had_before` is true, nothing is printed.
4. Git hashes A and B to different IDs, so the outcome is `DifferentIds`, which is dropped. The function returns `Ok(())`.

This module therefore gives exit 0 and no output in exactly the situation the watch exists for. It also discards the one fact that settles the question: which side does not hash to X.

`prove_files_with` never compares the computed ID to the claimed or filename ID. The mislabelled file therefore stays in `evidence/` permanently and costs two `git hash-object` spawns per pair on every later run.

**Fix:**
- Always announce a newly saved object. When `had_before` is true, say "second distinct object under watched ID".
- Turn `DifferentIds { first, second }` into a finding of an existing exit-2 kind (for example `SeenTwice`, or a new store-mismatch kind). Never exit 4.
- In the message, name which file does not hash to `oid`.

### P12-04 — Medium (conditional) — `find_in_repos` has no `read_only` gate

**Location:** `src/evidence.rs`, `pub fn find_in_repos(notebook_path: &Path, repo_paths: &[PathBuf])`, which calls `save_repo_object(&mut repo, &ev_dir, oid)` unconditionally.

**Failure mode:** Every other capture path carries `read_only` (`EvidenceSink`, `check_watched_in_repo`, `capture_raw_object_bytes`). If `main.rs` accepts the global `--read-only` with `evidence find`, this path creates `evidence/` and publishes files. I cannot see `main.rs`, so this is a defect only if the flag is not rejected there.

**Fix:** Add a `read_only: bool` parameter (or take an `EvidenceSink`). In read-only mode, skip saving and use `prove_repo_object_via_scratch`, as `check_watched_in_repo` does. Alternatively, have `main.rs` reject the combination with exit 1.

### P12-05 — Low — Evidence-index load failures silently disable proof comparison

**Location:** `src/evidence.rs`

```rust
let fresh_index = EvidenceIndex::load(ev_dir).unwrap_or(initial_index);          // capture_disagreeing_objects_in_dir
let fresh = EvidenceIndex::load(&ev_dir).unwrap_or_else(|_| index.clone());     // check_watched_in_repo
if read_only { ... return Ok(format!("evidence NOT saved for {} (read-only mode)", ...)); } // load_warn dropped
```

**Failure mode:** If the initial load fails (for example one symlinked or non-regular entry), `initial_index` is empty. The reload fails the same way, so nothing is compared. A provable pair already on disk is skipped, and the report may still end with "The disagreeing bytes are saved above". In `capture_raw_object_bytes` under read-only, the load warning is dropped entirely.

**Fix:** When the index cannot be loaded, join a `BoltError::own_files(load_err)` into the returned error (the gravest kind still wins). Surface `load_warn` in the read-only branch too.

### P12-06 — Low — Already-saved watched objects are fully re-staged and fsynced on every run; read-only prints a false warning each time

**Location:** `src/evidence.rs`, `check_watched_in_repo`:

```rust
if read_only {
    eprintln!("git-bolt: warning: could not save watched object {} to {} (read-only mode)", ...);
    if let Some(f) = prove_repo_object_via_scratch(...)
```

and the non-read-only branch, which always calls `save_repo_object`.

**Failure mode:**
- After a single disagreement, every later invocation in any clone holding the watched ID streams the whole object into a temp file, calls `sync_all`, fails the link with `AlreadyExists`, and re-reads the destination.
- Under `--read-only`, it copies the object to a scratch directory and prints "could not save", even when an identical copy is already saved.
- Evidence is never deleted and there is no quota, so this cost only grows. A remote party who can repeatedly cause stated-digest mismatches controls that growth.

**Fix:** When `index.objects_for(&oid)` is non-empty, first stream-compare the repo object against the existing files without writing. Stage only if no saved copy is byte-identical. Print the read-only warning only when something was actually left unsaved.

### P12-07 — Low — Unverified, possibly multi-line text can appear directly under the `PROOF OF A HASH COLLISION` banner

**Location:**
- `src/evidence.rs`: `use crate::canonical::{..., sanitize_multiline_stderr as sanitize_single_line};`, used in `format_side_line` for `reason` and for `DetectorRefusal.stderr`.
- `src/evidence.rs`, `capture_disagreeing_objects_in_dir`: `best.with_note(lines.join("\n"))`.
- `src/error.rs`: `pub fn prefix` and `pub fn with_note`.

**Failure mode:**
- A multi-line sanitiser is aliased under a single-line name. If it preserves `\n`, a `reason` carrying Git stderr can break out of the bracketed `object N:` line.
- `lines` embeds raw `save_err.to_string()` and unsanitised `path.display()`. It is appended to a witness-gated error with no "also," marker.
- `prefix` and `with_note` are public. Any caller can therefore place text above or below the verified details, despite the doc claim that details "cannot be overwritten".

**Fix:**
- Use a true single-line sanitiser for `reason`.
- Sanitise every line pushed into `lines`.
- In `with_note` and `prefix`, when `is_proof()` or the kind is `DetectorRefused`, add an explicit `note:` marker and place prefix text after the verified details.

### P12-08 — Low — Raw plain BLAKE3 is printed as `blake3:<64 hex>`, the legacy H1 spelling

**Location:** `src/evidence.rs`, `format_side_line` (`"{label}: {} {} bytes blake3:{} {where_str}"`) and `format_evidence_list` (`"  {} ({}) {} blake3:{} {}"`).

**Failure mode:** This value is an unkeyed, unframed BLAKE3 of raw object bytes. It is not an H1, `v3` or `b31` ID. If H1 IDs are rendered as `blake3:` plus hex, as the release brief indicates, 6.0.0 prints a string indistinguishable from one. That is profile conflation in user-facing output. In `evidence list`, the value is also taken from the filename and never checked against the file.

**Fix:** Relabel it, for example `raw-b3-256=<hex>` or "plain BLAKE3 of file bytes". In `evidence list`, either verify it or mark it "(from filename)".

### P12-09 — Low — Hard-link-only publication, ignored directory sync, wildcard `ChainErrorKind` mapping

**Location:**
- `src/evidence.rs`, `place_without_overwrite`: `fs::hard_link(tmp_path, dest)` and `let _ = sync_dir(evidence_dir);`.
- `src/error.rs`: `impl From<ChainError>` with `_ => Self::policy(e.message)`, and `impl From<StoreError>` (always exit 1).

**Failure mode:**
- On filesystems without hard links (exFAT/FAT, some SMB or FUSE mounts), every save fails with a generic "link evidence file" error. Evidence can never be captured there.
- A failed directory fsync is ignored, yet the caller reports "saved evidence".
- The wildcard arm means any current or future `ChainErrorKind` that is not `Mismatch` silently becomes exit 1. That includes any kind that should be exit 2 or 3. I cannot see the enum, so this is a hardening point, not a confirmed misclassification.

**Fix:**
- Detect `Unsupported`/`EPERM`/`ENOTSUP` and report an explicit "evidence dir filesystem lacks hard links" reason, ending with the do-not-prune note.
- Propagate a `sync_dir` failure as "saved (not yet durable)".
- Replace `_ =>` with an exhaustive match.

## Checked and found sound

- **Exit-4 construction.** The witness is private to `evidence.rs`. Both sides are hashed fresh by Git in a clean bare repository. The bytes streamed to Git are checked against the pre-inspection length and BLAKE3, and both files are re-inspected afterwards. Filenames are never trusted for the proof.
- **No overwrite.** Publication is hard-link only, with length and BLAKE3 verification on `AlreadyExists`. Staging is two-phase, so a truncated stream publishes nothing.
- **Proof retention.** `join` ranking keeps a proof ahead of later comparison errors and ahead of a detector refusal.

## Cross-partition items to confirm

- **Evidence directory location.** Confirm `evidence_dir_for_notebook` still resolves to the 5.x directory now that the Notebook lives under `notebook/b31/`. If it moved to `notebook/b31/evidence`, existing watches and saved evidence are silently orphaned.
- **Option injection.** Confirm `rev_parse_oid` passes `--end-of-options` or otherwise rejects a leading `-`, since `capture_stated_rev` and `capture_stated_tag` pass caller-supplied names.
- **Lazy fetch.** Confirm `object_info_oid` cannot trigger a promisor lazy fetch for each watched ID on each run.