### Audit Summary — Partition `a09-evidence-and-error` (`src/error.rs`, `src/evidence.rs`)

**What holds up well:**
- The exit-4 `CollisionProof` / `ProofWitness` isolation boundary (`src/error.rs`, private `ObjectHasher` + `GitHasher` in `src/evidence.rs`) is strongly enforced: untrusted input cannot forge exit 4 without two distinct byte/kind inputs genuinely hashing to the same Git ID in a scrubbed, clean bare temp repo (`GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_NOSYSTEM=1`, `--no-filters --literally`).
- Subprocess pipe draining (`drain_bounded` in scoped threads), non-overwriting publication (`fs::hard_link` + `verify_existing_matches` + `refuse_symlink`), and POSIX single-quoting in `shell_quote` prevent pipe deadlocks, evidence clobbering, symlink following, and shell injection in standalone verification commands.

**Concrete vulnerabilities found:** Four actionable sabotage and DoS vectors stem from how untrusted objects enter the **global, append-only `<notebook>/evidence/` store** and how `check_watched_in_repo`, `capture_disagreeing_objects_in_dir`, `save_repo_object`, and `compare_preexisting_pairs` process them across repositories.

---

### Finding A09-1 — Cross-Repo Global Poison-Pill: Unverified Loose-Object Capture Permanently Bricks All Legitimate Repos with Exit-2 `DetectorRefused`

- **Severity:** `High`
- **Class:** `Sabotage`
- **Location:** `src/evidence.rs` — `save_repo_object`, `prove_files_with`, `check_watched_in_repo`, `EvidenceSink::capture_stated_oid` / `capture_stated_rev` / `capture_stated_tag`, `commit_and_root_tree_oids`

```rust
// src/evidence.rs — save_repo_object (streams loose/packed object without verifying OID)
pub fn save_repo_object(repo: &mut GitRepo, evidence_dir: &Path, oid: GitOid) -> Result<SaveOutcome<SavedObject>, SaveError> {
    let staged = repo.stream_any_object_oid(
        &oid,
        |e| SaveError::Io(e.message),
        |kind, size, reader| stage_object_from_reader(evidence_dir, oid, kind, reader, u64::MAX, Some(size)),
    )?;
    staged.publish()
}

// src/evidence.rs — prove_files_with (returns DetectorRefused immediately on side A without verifying side A matched oid or inspecting side B)
let res_a = hasher.hash_file(format, side_a.kind, path_a)?;
if let HashOutcome::DetectorRefused { stderr } = res_a {
    return Ok(ProveOutcome::DetectorRefused(DetectorRefusal { format, first: side_a, second: side_b, stderr, git_info: hasher.git_info() }));
}
```

- **Attacker Model & Trigger:**
  1. An adversary distributes a **malicious cloned repository** (e.g., repo archive/tarball, shared directory, or hostile checkout) containing:
     - A crafted loose object at `.git/objects/4b/825dc642cb6eb9a060e54bf8d69288fbee4904` (the universal empty tree OID present in nearly every Git repo, or `e69de29bb...` for the empty blob) whose zlib-compressed body is `"tree <len>\0<payload>"` containing a 64-byte-aligned SHAttered SHA1DC disturbance-vector block.
     - A commit pointing to `tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904` with a deliberately forged `Bolt-Tree` / `bolt-links` stated digest.
  2. The victim runs `git-bolt` once on the malicious repo. `FailureKind::StatedDigest` fires -> `EvidenceSink::capture_stated_*` -> `commit_and_root_tree_oids` -> `save_repo_object`.
  3. Stock `git cat-file --batch-command` does **not** re-hash loose objects on read; it decompresses `.git/objects/4b/825dc6...` verbatim. `save_repo_object` therefore persists the unverified SHAttered payload into the **global** `~/.local/share/git-bolt/notebook/evidence/` directory under `sha1-4b825dc642cb6eb9a060e54bf8d69288fbee4904-tree-<b3(shattered)>`. Because it is the first entry for that OID, `compare_against_saved_best_effort` skips `prev.path == current.path` and never invokes `GitHasher`.
  4. The victim deletes the hostile repo and works in **any unrelated legitimate repository** containing the empty tree `4b825dc6...`.
  5. On every subsequent run, `check_watched_in_repo` sees `4b825dc6...` in the legitimate repo, saves the real empty tree alongside the poisoned file, and invokes `prove_files_with(poisoned, empty_tree)`. `GitHasher::hash_file` runs `git hash-object` on the poisoned file, Git's SHA1DC detector refuses it, and `check_watched_in_repo` aborts with **Exit 2 (`GIT'S COLLISION DETECTOR REFUSED THESE BYTES`)** — even though the legitimate repo's object is completely benign and the poisoned file never hashed to `4b825dc6...`.

- **Impact:** **Global user machine.** Permanently bricks `git-bolt` operations across **every legitimate repository** containing the targeted common OID (surviving deletion of the hostile repo, `git bolt doctor --repair`, and even `--read-only`, since `prove_repo_object_via_scratch` still runs `prove_files_with`) until the user manually deletes the poisoned file from `<notebook>/evidence/`.

- **Fix Nuances & Design Trade-offs:**
  - *Why naive fixes fail:* Simply refusing to save any object that fails `git hash-object` would drop genuinely colliding SHA1DC-refused objects (defeating forensic capture). Conversely, trusting `cat-file` loose-object filenames allows arbitrary cross-OID planting into the global watch set.
  - *Recommended options to discuss:*
    1. **Verify claimed OID at capture time (and quarantine mismatches):** On `save_repo_object`, hash via `GitHasher` (or during `capture_disagreeing_objects_in_dir`): if Git returns a *different* OID than the claimed `oid`, do not file it under the claimed victim OID (save under an `unverified-` / quarantined prefix not indexed by `check_watched_in_repo`, and report a corrupted object store). If Git's SHA1DC refuses it during capture, report `DetectorRefused` *immediately on that hostile repo* and tag the file as `detector-refused` so unrelated repos aren't re-tripped by it forever.
    2. **Attribute `DetectorRefused` per side in `prove_files_with` / `check_watched_in_repo`:** Hash *both* sides and record which side triggered SHA1DC (`first_refused`, `second_refused`). In `check_watched_in_repo`, if only a *pre-existing* evidence file from another repo triggers SHA1DC while the current repo's object hashes cleanly, emit a warning rather than bricking every unrelated repo on the machine with exit 2.
    3. **Separate trust tiers for global watching:** Consider not auto-enrolling attacker-triggerable `StatedDigest` captures into the global cross-repo `check_watched_in_repo` loop (or gating them behind explicit `git bolt evidence find`).

---

### Finding A09-2 — Cross-Repo Persistent `O(W_hit × E)` Directory Rescans and Per-Run Write/`fsync` Amplification via Global `evidence/` Watch Set

- **Severity:** `High`
- **Class:** `Sabotage` / `DoS-CPU` / `DoS-Disk`
- **Location:** `src/evidence.rs` — `check_watched_in_repo`, `find_in_repos`, `save_repo_object`, `stage_object_from_reader`, `place_without_overwrite`, `verify_existing_matches`, `EvidenceSink::capture_stated_*`

```rust
// src/evidence.rs — check_watched_in_repo
for &oid in index.watched_oids() {
    ...
    match save_repo_object(repo, &ev_dir, oid) {
        Ok(outcome) => {
            let saved = outcome.as_ref();
            ...
            // Reload after publication so concurrent first captures always see each other.
            let fresh = EvidenceIndex::load(&ev_dir).unwrap_or_else(|_| index.clone());
            if let Some(f) = compare_against_saved_best_effort(&hasher, fresh.objects_for(&oid), saved.as_saved_candidate(), oid) {
                findings.push(f);
            }
        }
```

- **Attacker Model & Trigger:**
  1. Purely **upstream** adversary (no malicious local `.git` needed): serves a repo (or PR/fork) containing commits or annotated tags with forged stated digests (`FailureKind::StatedDigest`).
  2. Those tags/commits can either point to **OIDs that exist in the victim's legitimate repositories** (universal OIDs like `4b825dc6...`, or public commits & large root trees from repos like `torvalds/linux` or the victim's own public repos — `capture_stated_tag` + `commit_and_root_tree_oids` automatically captures the tag, target commit, AND root tree!), or simply add thousands of distinct attacker OIDs to `<notebook>/evidence/`.
  3. Because `<notebook>/evidence/` is global and append-only, once populated with `E` entries (`W` watched OIDs, of which `W_hit` exist in a legitimate repo), **every future `git-bolt` invocation in every other legitimate repository** suffers four compounding penalties:
     - **Permanent loss of the "one `stat`" fast path:** `EvidenceIndex::load` runs `read_dir` + `lstat` on all `E` files, and `check_watched_in_repo` sends `W` `object_info_oid` queries to `git cat-file` on every run across all repos.
     - **Unconditional full-object re-extraction, disk write, `fsync()`, and double BLAKE3 hashing for ALREADY-SAVED objects:** For every `oid` in `W_hit`, `save_repo_object` unconditionally creates a temp file, streams all bytes to disk, calls `tmp_file.sync_all()`, gets `AlreadyExists` on `hard_link`, re-opens and re-hashes the entire existing file via `verify_existing_matches`, and unlinks the temp file! (And under `--read-only`, `prove_repo_object_via_scratch` extracts + `fsync()`s the full object into `$TMPDIR`, emits stderr warnings, and runs `inspect_pair` reading both files on every run!)
     - **Quadratic `O(W_hit × E)` directory rescan:** `EvidenceIndex::load(&ev_dir)` is called **inside the `for &oid` loop** on every hit (even when `outcome` is `AlreadySaved`!), performing `W_hit × E` `lstat` syscalls per run (e.g., 1,000 matching OIDs × 2,000 files = 2,000,000 `lstat` calls + 1,000 `fsync`s on every command). `find_in_repos` has the exact same `EvidenceIndex::load` call inside its loop.

- **Impact:** **Global cross-repo blast radius.** A single hostile upstream fetch/verify permanently degrades every subsequent `git-bolt` command in every legitimate repo on the machine, causing severe latency, CPU/syscall blowup, and continuous SSD write/`fsync` amplification.

- **Fix Nuances & Design Trade-offs:**
  - *Trade-off:* Checking watched OIDs globally is essential to catch a second colliding object when it appears in another repo, and reloading `EvidenceIndex` catches concurrent first captures.
  - *Recommended options to discuss:*
    1. **Stream-hash in memory first before touching disk:** In `check_watched_in_repo` (and `find_in_repos`), when `index.objects_for(&oid)` is non-empty, first stream the object from `cat-file` through `raw_b3_hasher()` in memory (zero disk writes, zero `fsync`, zero `$TMPDIR` writes under `--read-only`!). Only call `save_repo_object` (or `prove_repo_object_via_scratch`) if the `(kind, raw_blake3)` is **not already present** in `index.objects_for(&oid)`!
    2. **Reload `EvidenceIndex` only on `outcome.is_new()`** (or at most once per run after saving all new objects in a batch), eliminating the `O(W_hit × E)` rescan completely.
    3. **Keep on-disk integrity verification (`verify_existing_matches`) out of the steady-state hot path** (verify on `doctor` / `evidence find` / actual conflict, rather than re-reading existing files on every normal run in unrelated repos).
    4. **Cap or isolate `StatedDigest` watch-list growth** so an upstream adversary cannot inject thousands of watched OIDs into the global hot path.

---

### Finding A09-3 — Unbounded Disk-Fill & Compression-Bomb Exhaustion in Global `evidence/` (and `$TMPDIR`), Plus Non-Idempotent Watch-Note Inode Leak on `ENOSPC`

- **Severity:** `High`
- **Class:** `DoS-Disk-Lock`
- **Location:** `src/evidence.rs` — `save_object_from_reader`, `save_repo_object`, `save_notebook_snapshot`, `stage_object_from_reader`, `capture_disagreeing_objects_in_dir`, `prove_repo_object_via_scratch`

```rust
// src/evidence.rs — u64::MAX bypasses size limits on every production save path
pub fn save_object_from_reader<R: Read>(evidence_dir: &Path, oid: GitOid, kind: ObjKind, reader: R) -> Result<SaveOutcome<SavedObject>, SaveError> {
    save_object_from_reader_with_limit(evidence_dir, oid, kind, reader, u64::MAX)
}

pub fn save_repo_object(repo: &mut GitRepo, evidence_dir: &Path, oid: GitOid) -> Result<SaveOutcome<SavedObject>, SaveError> {
    let staged = repo.stream_any_object_oid(
        &oid,
        |e| SaveError::Io(e.message),
        |kind, size, reader| stage_object_from_reader(evidence_dir, oid, kind, reader, u64::MAX, Some(size)),
    )?;
    staged.publish()
}

// src/evidence.rs — stage_object_from_reader embeds unique random tmp_path in error string
tmp_file.write_all(&buf[..n]).map_err(|e| SaveError::Io(format!("write temp evidence file {}: {e}", tmp_path.display())))?;

// src/evidence.rs — capture_disagreeing_objects_in_dir hashes that unique error string into a new watch file on every retry
Err(save_err) => {
    let reason = save_err.to_string();
    lines.push(format!("evidence NOT saved for {}: {reason}", oid.to_hex()));
    let _ = save_watch_note(ev_dir, oid, &format!("disagreement (object not saved: {reason})\n"));
    unsaved_now.push((oid, reason));
}
```

- **Attacker Model & Trigger:**
  1. **Zlib compression bomb (1000:1) into global `evidence/`:** An upstream attacker crafts a small commit or annotated tag (passing `GitRepo::read_object_oid` size caps) with a forged stated digest (`StatedDigest`) pointing to a huge, highly compressible tree/commit/blob (e.g., 1 GiB of zeroes/padding compresses to ~1 MiB in a Git packfile), or triggers `capture_disagreeing_objects_in_dir` across many disagreeing objects.
  2. `save_repo_object` uses `stream_any_object_oid` with `max_bytes = u64::MAX` (completely bypassing `read_object_oid`'s cap) and writes the full uncompressed gigabytes permanently into `~/.local/share/git-bolt/notebook/evidence/`. There is no per-object cap, no per-run count cap, and no total `evidence/` directory budget.
  3. **`--read-only` `$TMPDIR` exhaustion:** Under `--read-only`, when a matching OID is already in `evidence/`, `prove_repo_object_via_scratch` still streams `u64::MAX`-bounded objects into `$TMPDIR` (frequently RAM-backed `tmpfs` on Linux), risking `/tmp` exhaustion or OOM.
  4. **Non-idempotent watch-note inode leak on `ENOSPC` / write error:** When an oversized staging write fails with `ENOSPC`, `TempFileGuard` unlinks the huge partial temp file (freeing blocks), and `capture_disagreeing_objects_in_dir` then calls `save_watch_note` with `reason` containing the unique random `tmp_path` (`write temp evidence file .../.ev.<pid>.<rand>.tmp: No space left on device`). Because every retry produces a different `tmp_path` and therefore a different `note_blake3`, `save_watch_note` writes a **new watch-note file on every retry**, breaking content-addressed idempotency and leaking inodes indefinitely.

- **Impact:** **Global user machine.** Exhausts disk space on `$HOME` / `$XDG_DATA_HOME` (breaking the global Notebook WAL/shards and unrelated user software) or `$TMPDIR`/`tmpfs`, and leaks watch-note files on repeated failed captures.

- **Fix Nuances & Design Trade-offs:**
  - *Trade-off:* `evidence.rs` intentionally removed the limit so genuine multi-GB colliding blobs aren't truncated. However, `SaveError::TooLarge { limit }` and `save_object_from_reader_with_limit` **already exist** in `evidence.rs`, and `capture_disagreeing_objects_in_dir` already degrades gracefully to a watch note + `"Do NOT prune .git/objects"` warning when an object cannot be saved.
  - *Recommended options to discuss:*
    1. **Tiered evidence caps:** Apply a conservative automatic per-object cap (e.g., 16–64 MiB), per-run object count cap (e.g., 8–16 objects), and total `evidence/` quota (e.g., 256 MiB–1 GiB) for automatic `StatedDigest` captures — falling back to `TooLarge` + watch note + "do not prune" warning — while allowing higher or user-configurable limits (`--evidence-max-bytes` / env/config) for local `NotebookRecord`/`SeenTwice` or explicit `git bolt evidence find`.
    2. **Canonicalize watch-note error text:** Exclude ephemeral `tmp_path` from the `save_watch_note` payload (e.g., record `SaveError` category / OS `ErrorKind` without random filenames) so watch notes are strictly idempotent across retries.

---

### Finding A09-4 — Quadratic `O(K²)` Subprocess & I/O Blowup in `compare_preexisting_pairs` + Unbounded RAM Buffering in `git hash-object --stdin`

- **Severity:** `Medium`
- **Class:** `DoS-CPU` / `DoS-Memory`
- **Location:** `src/evidence.rs` — `compare_preexisting_pairs`, `compare_against_saved_inner`, `find_in_repos`, `GitHasher::hash_file`, `prove_repo_object_via_scratch`

```rust
// src/evidence.rs — compare_preexisting_pairs: O(K^2) pairs, re-hashing every file K-1 times with no short-circuit
fn compare_preexisting_pairs(hasher: &dyn ObjectHasher, index: &EvidenceIndex) -> Option<BoltError> {
    let mut findings: Vec<BoltError> = Vec::new();
    for &oid in index.watched_oids() {
        let objs = index.objects_for(&oid);
        for i in 0..objs.len() {
            if let Some(f) = compare_against_saved_strict(hasher, &objs[i + 1..], objs[i].as_saved_candidate(), oid) {
                findings.push(f);
            }
        }
    }
    if findings.is_empty() { None } else { Some(BoltError::join(findings)) }
}

// src/evidence.rs — GitHasher::hash_file: --stdin forces stock Git (index_pipe -> strbuf_read) to buffer entire file in RAM
let mut child = scrubbed_git_cmd(&self.real_git, Some(git_dir))
    ...
    .args(["hash-object", "--stdin", "--no-filters", "--literally", "-t", kind.as_str()])
```

- **Attacker Model & Trigger:**
  1. **Quadratic `O(K²)` subprocess & disk amplification:** Because `save_repo_object` does not validate that a loose object matches its claimed OID (and no cap limits how many distinct files can be stored under one OID), malicious local repos (or repeated corrupted loose objects under one OID) can accumulate `K` distinct files under a single OID in `evidence/`.
     - `git bolt evidence find` runs `compare_preexisting_pairs`, which executes `K(K-1)/2` calls to `prove_files_with` — spawning **`K(K-1)` `git hash-object` subprocesses** and performing `K(K-1)/2` full-file `inspect_pair` reads without caching per-file Git OIDs and without stopping even after a maximum-rank `CollisionProof` (rank 7) is found. (E.g., `K = 200` 1 MiB files -> 39,800 `git hash-object` spawns and ~80 GiB of disk reads.)
     - In addition, `prove_repo_object_via_scratch` instantiates a fresh `GitHasher` (spawning a fresh `git init --bare` temp repo) per OID inside loops in `check_watched_in_repo` and `capture_disagreeing_objects_in_dir` instead of reusing one `GitHasher`.
  2. **OOM in `git hash-object --stdin`:** Although `evidence.rs` streams in 64 KiB chunks explicitly *"so even multi-gigabyte colliding blobs are preserved"*, stock Git's `git hash-object --stdin` (`index_pipe()` -> `strbuf_read()`) reads the **entire stdin into a single heap buffer in RAM** before hashing (because it needs the total byte length for `"<kind> <len>\0"`). Hashing a multi-GB evidence file can OOM-kill the `git hash-object` child — both enabling OOM DoS on memory-constrained CI/containers and causing `prove_files` to fail on legitimate multi-GB colliding blobs.
  3. **Unbounded `BoltError::join` aggregation (`src/error.rs`):** When `find_in_repos` or `compare_preexisting_pairs` accumulates thousands of errors/findings across `K²` pairs or `W × R` repo checks, `BoltError::join` concatenates every message with no cap on count or total size.

- **Impact:** Single-command CPU/I/O hang or host/container OOM during `git bolt evidence find` or collision comparison; inability to prove genuine multi-GB collisions on RAM-limited hosts.

- **Fix Nuances & Design Trade-offs:**
  - *`O(K²)` fix (clean win, no downside):* In `compare_preexisting_pairs`, hash each of the `K` files **once** (`O(K)`) with `GitHasher`, map `computed_oid -> first_obj`, and only invoke full `prove_files_with` when two distinct files actually produce the same `computed_oid` (short-circuiting on `CollisionProof` or bounding collected `findings`). Also pass a shared `&GitHasher` into `prove_repo_object_via_scratch`.
  - *`--stdin` OOM fix (security vs. memory trade-off):* Feeding bytes over `--stdin` gives strong TOCTOU immunity because `GitHasher` computes `raw_blake3` over the exact bytes Git hashes. Switching to `git hash-object --no-filters --literally -t <kind> -- <path>` allows stock Git to `fstat` and stream large blobs in `O(1)` RAM, but relies on pre- and post-`inspect_pair` + `0600` immutable `evidence/` permissions to detect concurrent mutation. A good hybrid to discuss with the maintainer: keep `--stdin` for files up to a safe RAM threshold (e.g., 64–128 MiB), and above that threshold either enforce a cap or pass the validated regular file path with pre/post `inspect_pair` verification (or a dedicated `O(1)`-RAM streaming check).