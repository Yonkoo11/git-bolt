# Audit of partition p10-evidence-error (`src/error.rs`, `src/evidence.rs`)

**Verdict: not a PASS.** I found no Critical or High defects, but 3 Medium and 9 Low concrete defects. This is from reading the two files only; nothing was compiled or run.

The exit-4 path itself looks sound. `prove_files_with` inspects both files, has Git hash each one, checks that the stream Git was fed matches the inspection (length and BLAKE3), and re-inspects both files before building `CollisionProof`. I could not find a way to forge it from evidence-dir contents, filenames or races.

---

## Medium

### E-01 — Medium — One bad entry in `evidence/` disables all evidence capture

**Location:** `src/evidence.rs`, `capture_disagreeing_objects_in_dir` and `capture_raw_object_bytes`

```rust
let initial_index = match EvidenceIndex::load(ev_dir) {
    Ok(idx) => idx,
    Err(load_err) => {
        return err.with_note(format!("evidence NOT saved ({load_err})\nDo NOT prune ...
```
```rust
let initial_index = match EvidenceIndex::load(evidence_dir) {
    Ok(idx) => idx,
    Err(e) => return Ok(format!("evidence NOT saved for {} ({e})", oid.to_hex())),
};
```

**Failure mode:**
1. `evidence/` contains one entry whose name parses as evidence but is a symlink, directory or FIFO (for example a stray `mkdir sha1-<40hex>-blob-<64hex>`, or a restore tool that recreated a file as a symlink).
2. `EvidenceIndex::load` returns `Err` for the whole directory.
3. A real disagreement then occurs. Both capture functions return before calling `save_repo_object` / `save_object_bytes`, although saving does not need the index at all.
4. In `capture_raw_object_bytes` the bytes come from an ephemeral fetch repo that is about to be deleted, so they are lost permanently. No watch note is written either.

**Fix:** On load failure, continue with `EvidenceIndex::default()`, still run Phase 1 (save, or watch note), skip only the comparison, and append the load error as a note. For example: `let (initial_index, load_note) = match load { Ok(i) => (i, None), Err(e) => (EvidenceIndex::default(), Some(e)) };`.

---

### E-02 — Medium — A damaged evidence file gives exit 0 on normal runs and is skipped by filename digest

**Location:** `src/evidence.rs`, `check_watched_in_repo` (the `Err(save_err)` arm) and `compare_against_saved_inner`

```rust
Err(save_err) => {
    eprintln!("git-bolt: warning: could not save watched object {} to {}: {save_err}", ...);
    if let Some(f) = prove_repo_object_via_scratch(repo, index.objects_for(&oid), oid, &save_err.to_string()) {
```
```rust
if prev.kind == current.kind && &prev.raw_blake3 == current.raw_blake3 {
    continue;
}
```

`prev.raw_blake3` is taken from the filename by `EvidenceIndex::load`; it is never checked against the file's content.

**Failure mode:**
1. `evidence/sha1-O-blob-X` exists but its content is no longer the bytes whose BLAKE3 is `X` (bit-rot, an edit, a bad copy).
2. A repo holds `O` with bytes whose digest is `X`. `save_repo_object` reaches `verify_existing_matches`, which correctly fails with "does not match expected digest; refusing to overwrite".
3. `check_watched_in_repo` prints a warning and falls to the scratch comparison. The damaged file is skipped because its *name* matches the candidate, so there are no findings and the function returns `Ok(())`, exit 0, on every run.
4. `find_in_repos` classifies the same condition as `own_files` (exit 3), so the two paths disagree.
5. If the damaged file's actual bytes are a different object that Git hashes to `O`, that pair is never handed to `prove_files_with`. This is a missed exit 4, and the only place where a filename is trusted over bytes.

**Fix:**
- Skip only on path identity: `if prev.path == current.path { continue; }`. `prove_files_with` already returns `Identical` for true duplicates.
- In `check_watched_in_repo`, when `save_err` is the digest-mismatch case, push `BoltError::own_files(...)` into `findings`. A dedicated `SaveError::ExistingDamaged` variant is cleaner than matching the string.

---

### E-03 — Medium — Upgrading to a proof or detector finding discards the original finding

**Location:** `src/evidence.rs`, `capture_disagreeing_objects_in_dir`

```rust
if !upgraded.is_empty() {
    let mut best = BoltError::join(upgraded);
    ...
    return best;
}
```

The same pattern is in `capture_raw_object_bytes`: `return Err(f);`.

**Failure mode:** A `StatedDigest` or `NotebookRecord` error arrives with details (which tag, pin or commit, the stated digest, the computed digest). Phase 2 finds a `Proved` or `DetectorRefused` result. The returned error is built only from `upgraded`. The original `err` and the `saved evidence: …` lines are dropped. The user gets `PROOF OF A HASH COLLISION` or `GIT'S COLLISION DETECTOR REFUSED THESE BYTES` with no record of which statement or Notebook record triggered it. This contradicts the stated contract of `BoltError::join` ("each other finding on a line that names its own kind").

**Fix:** `upgraded.push(err); let mut best = BoltError::join(upgraded);`. Rank ordering keeps the proof or detector finding first. Also append `lines` via `with_note`. In `capture_raw_object_bytes`, document that the caller must join `Err(f)` with its own error, or take the original error as a parameter.

---

## Low

### E-04 — Low — `is_detector_refusal` matches a substring anywhere in stderr

**Location:** `src/evidence.rs`, `is_detector_refusal` and `GitHasher::hash_file`

```rust
lower.contains("sha1 collision found with ") || lower.contains("appears to be part of a collision attack")
```

**Failure mode:** `hash_file` runs `git hash-object` with `GIT_DIR` set to the user's repo whenever formats match, so repo-local config and paths can be echoed in a failure message. Any non-detector failure whose stderr contains either phrase is reported as `DetectorRefused` (exit 2, with the detector headline and "you hold proof" guidance). Example: a git dir at `/x/sha1 collision found with /.git` plus any `fatal: … '<path>'` error. The existing test only covers the bare phrase "collision attack". Also, `SHA1 COLLISION FOUND WITH` should not be reachable here at all: as far as I recall it comes from Git's object-write and index-pack paths, not from `hash-object` without `-w`.

**Fix:**
- Match per line and anchored: a line equal to `fatal: SHA-1 appears to be part of a collision attack: ` followed by exactly 40 lowercase hex characters. Drop the other pattern.
- Preferably always hash in a private bare repo (create one lazily per `GitHasher` and reuse it) so the user's repo config never affects the proof or detector path.

---

### E-05 — Low — `DifferentIds` is silently discarded even in strict mode

**Location:** `src/evidence.rs`, `compare_against_saved_inner`

```rust
Ok(ProveOutcome::Identical | ProveOutcome::DifferentIds { .. }) => {}
```

**Failure mode:** Two files are saved under `O`, and Git hashes them to different IDs. At least one file therefore does not hash to the ID it is filed under, which means store corruption or evidence damage, not a collision. That fact is dropped. The user keeps the generic exit-2 text ("different bytes under the same Git ID … could explain it"), and `evidence find` prints "no hash collision proved" with exit 0, while the entry stays watched and is re-hashed on every run.

**Fix:** In the `DifferentIds { first, second }` arm, compare each to `oid`. Under `strict_errors`, push a finding such as "`<path>` hashes to `<id>`, not `<oid>`: stored bytes are damaged, not a collision". In best-effort mode, print a warning.

---

### E-06 — Low — `ErrorKind::Interrupted` is fatal in three read loops

**Location:** `src/evidence.rs`: `stage_object_from_reader` (`reader.read(&mut buf).map_err(...)`), `verify_existing_matches` (`file.read(&mut buf).map_err(...)`), and `GitHasher::hash_file` (`Err(e) => { stream_err = Some(...); break; }`)

**Failure mode:** `drain_bounded` and `read_full_chunk` retry on EINTR, but these three do not. An EINTR on the `cat-file` pipe or on a network filesystem aborts the save (downgraded to a watch note), reports a false "existing evidence file … does not match", or kills `hash-object` so that a best-effort comparison becomes a warning.

**Fix:** Add `Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,` to all three loops.

---

### E-07 — Low — `capture_stated_tag` can capture the wrong object and never saves the tag object

**Location:** `src/evidence.rs`, `EvidenceSink::capture_stated_tag`

```rust
let raw_oid = match repo.rev_parse_oid(&full).or_else(|_| repo.rev_parse_oid(tag)) {
...
let target = crate::chain::peel_to_commit_oid(repo, &raw_oid).unwrap_or(raw_oid);
```

**Failure mode:**
- If `refs/tags/<tag>` does not resolve, the bare string is rev-parsed as an arbitrary revision (a branch of the same name, `HEAD`, an abbreviated OID). Unrelated objects are then recorded as "saved evidence" for the tag disagreement and become permanently watched.
- For an annotated tag, `raw_oid` (the tag object) is thrown away after peeling. If the stated digest lives in the tag object, the object carrying the statement is not preserved; only the commit and root tree are. I cannot confirm from this partition where the `Bolt-Tree`/`Bolt-Commit` trailers live.

**Fix:** Remove the `or_else` fallback. Capture `[raw_oid] ∪ commit_and_root_tree_oids(target)` when `raw_oid != target`.

---

### E-08 — Low — Detector-refusal report is not bound to the bytes Git refused

**Location:** `src/evidence.rs`, `HashOutcome::DetectorRefused { stderr }` and `prove_files_with`

**Failure mode:** In the refusal case, `hash_file` returns no `len` or `raw_blake3`. The report is built from the pre-hash `inspect_pair` values, with no "changed while hashing" check and no post-inspection. If the file changes between inspection and hashing, the witness-gated exit-2 report prints a length, BLAKE3 and `printf '<kind> <len>\0'` command for bytes Git never saw.

**Fix:** Carry `len` and `raw_blake3` in `HashOutcome::DetectorRefused` when stdin was fully written, and apply the same equality check before constructing `DetectorRefusal`. Otherwise return `Err("changed while hashing")`.

---

### E-09 — Low — Publication is hard-link only

**Location:** `src/evidence.rs`, `place_without_overwrite`

```rust
Err(e) => Err(format!("link evidence file {}: {e}", dest.display())),
```

**Failure mode:** On filesystems without hard links (exFAT/FAT, some SMB/CIFS and FUSE mounts, Android shared storage), every save fails. The watch note fails the same way, because it also goes through `place_without_overwrite`. Evidence can never be captured there, and the user sees only a note.

**Fix:** On `Unsupported` / `PermissionDenied` / EPERM-class errors, fall back to `OpenOptions::new().write(true).create_new(true)` on `dest`, copy from the temp file, `sync_all`, then run `verify_existing_matches`. This fallback is not atomic, so a crash can leave a partial file, which E-02's fix would then surface as exit 3. At minimum, classify this error distinctly so callers can report it.

---

### E-10 — Low — Witness is `Copy`, and `prefix`/`with_note` mutate witness-gated messages

**Location:** `src/error.rs`, `BoltError::of` (`pub(crate)`), `BoltError::kind` (returns `FailureKind` by value), `prefix`, `with_note`

**Failure mode:** The doc comment says witness-gated details "cannot … be overwritten after construction". In practice, any module in the crate holding one proof error can call `BoltError::of(e.kind(), "anything")` and get an exit-4 error with arbitrary text. The public `prefix` puts a caller-supplied label directly under `PROOF OF A HASH COLLISION`.

**Fix:** In `of`, add `debug_assert!(!matches!(kind, CollisionProof(_) | DetectorRefused(_)))` and give `evidence.rs` a separate `pub(in crate::evidence)`-style constructor used by `into_error` and `join`. Make `prefix` a no-op for witness-gated kinds, or have it append instead of prepend.

---

### E-11 — Low — `From<ChainError>` uses a wildcard for the exit code

**Location:** `src/error.rs`

```rust
ChainErrorKind::Mismatch => Self::stated_digest(e.message),
_ => Self::policy(e.message),
```

**Failure mode:** Any current or future `ChainErrorKind` other than `Mismatch` becomes exit 1 with no compiler signal. I cannot see the enum in this partition, so I cannot say whether any existing variant is misclassified today. `From<StoreError>` likewise maps every store error to `policy`.

**Fix:** Match exhaustively with no `_` arm, so adding a variant forces an explicit exit-code decision.

---

### E-12 — Low — The "nothing says collision" guard test can be bypassed

**Location:** `src/error.rs`, `nothing_in_src_outside_comments_says_collision`

```rust
for (n, line) in text.split("#[cfg(test)]").next().unwrap().lines().enumerate() {
...
let checked = if is_doc { trimmed } else { line.split("//").next().unwrap() };
```

**Failure mode:**
- Everything after the first `#[cfg(test)]` in a file is unchecked, including production code after an early `#[cfg(test)] use …` or a cfg-gated helper.
- Any text after `//` inside a string literal is unchecked, for example `eprintln!("see https://… hash collision")`.

**Fix:** Skip only from a line that is exactly `#[cfg(test)]` followed by `mod tests`. Strip comments only when `//` is outside a string literal, or simply check the whole non-doc line and allowlist exceptions.

---

## Not confirmed from this partition (worth checking elsewhere)

- **`GitRepo::stream_any_object_oid`:** when the staging closure returns `Err` before draining the reader (for example ENOSPC), the persistent `cat-file` stream must be drained or respawned. Otherwise the next request reads a desynchronised stream.
- **`--read-only`:** nothing is written to `evidence/`, but `compare_via_scratch` stages a full copy of the object into a `TempDirGuard` directory. `find_in_repos`, `save_watch_note` and `save_notebook_snapshot` have no read-only gate; check that `main.rs` never reaches them under `--read-only`.
- **`EvidenceSink::default_for_cli`:** `Notebook::default_path().ok()` swallows the error, so capture is silently disabled; callers should emit a note.
- **Git for Windows and objects over 4 GiB:** older builds truncated lengths to 32-bit `unsigned long` in `hash-object`. If such a build hashes only a truncated prefix, two large files that differ past the truncation point could be reported as exit 4. I believe current Git for Windows has fixed this but did not verify it. Consider refusing to prove objects of 4 GiB or more on Windows unless the Git version is known to be good.