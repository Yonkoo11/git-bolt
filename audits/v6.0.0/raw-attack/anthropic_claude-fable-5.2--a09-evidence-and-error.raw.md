# Adversarial audit of `a09-evidence-and-error` (`src/error.rs`, `src/evidence.rs`)

**Verdict: not resilient.** I found no way to forge exit 4, but the evidence store around the proof core has concrete disk, CPU and sabotage vectors, several of which reach the shared global Notebook.

Nothing here was executed; this is from reading the two files. Callers and `git.rs`, `fsutil.rs`, `canonical.rs` are outside this partition, so findings that depend on them are marked "verify".

**What held up:** `prove_files_with` inspects both files, has Git hash each, binds the hashed stream to the inspected bytes by length and BLAKE3, and re-inspects afterwards. It never trusts filename OIDs and hashes in a clean bare repo. The witness types cannot be constructed outside the module. Publication by `hard_link` does not overwrite, and the `hash_file` pipe handling cannot deadlock.

---

## EV-01 — High — DoS-Disk: unbounded evidence capture, re-staged on every run

**Location:** `save_repo_object`, `stage_object_from_reader`, `check_watched_in_repo`, `capture_disagreeing_objects_in_dir`.

```rust
|kind, size, reader| stage_object_from_reader(evidence_dir, oid, kind, reader, u64::MAX, Some(size))
```
```rust
match save_repo_object(repo, &ev_dir, oid) {   // check_watched_in_repo: every run, every present watched OID
```

**Attacker and trigger:** an upstream contributor or PR author.
1. They push a commit with a wrong stated digest. This is free and maps to `StatedDigest` via `From<ChainError>`.
2. `capture_stated_*` calls `commit_and_root_tree_oids`, which adds `parsed.tree` without checking its kind or size.
3. The root tree can be a valid but highly compressible object, for example a tree entry with a multi-GB name. A few MB on the wire becomes GBs written and fsynced into `<notebook>/evidence`. There is no per-object, per-finding, total or free-space cap.
4. The OID is now watched. Every later run in a repo holding it streams the whole object into a new temp file, fsyncs, hits `AlreadyExists`, then re-reads the existing file in `verify_existing_matches`. That is about twice the object size in I/O plus transient disk, per run, indefinitely.
5. Ctrl-C during that stall most likely skips `TempFileGuard`'s drop (verify in `fsutil`). The dot-prefixed temp is ignored by `EvidenceIndex::load` and nothing here sweeps it, so each interrupted run can leak a full copy.

**Impact:** machine-wide. The evidence dir sits inside the sharded Notebook dir, so filling it is likely to break Notebook writes for every repo. It also feeds EV-03: once the disk is full, `let _ = save_watch_note(...)` fails silently and nothing is watched.

**Fix nuances:**
- A hard size cap contradicts the documented intent that "multi-gigabyte colliding blobs are preserved". An attacker holding a real collision would simply exceed the cap.
- Preferred shape: keep unlimited capture only when a second distinct object under an already-watched ID appears. For first-time captures, apply a per-object soft cap and a total budget, and fall back to a watch note (64 KiB) with "do NOT prune". A watch note alone arms later detection.
- Remove the per-run re-stage. Stream-hash the repo object without writing, and stage only if no saved file has that `(kind, blake3)`. The trade-off is trusting the filename digest of an existing file; a periodic or `doctor`-time re-verify mitigates that.
- Add a free-space floor, and a stale-temp sweep limited to `.bolt.tmp.*` so the never-delete invariant for published evidence is untouched.

---

## EV-02 — High — Sabotage / DoS-CPU: the watch list is global, permanent and never memoised

**Location:** `check_watched_in_repo`, `compare_against_saved_inner`, `compare_preexisting_pairs`.

```rust
for &oid in index.watched_oids() { ... repo.object_info_oid(&oid) ...
    let fresh = EvidenceIndex::load(&ev_dir).unwrap_or_else(|_| index.clone());   // per present OID
```

**Attacker and trigger:**
- **(a) Remote only.** N poison commits, accumulated over time, give 2N watched IDs. Every run in every repo then pays 2N `object_info_oid` probes plus a full directory scan. In any repo holding the objects (the hostile clone, or your main repo after fetching a PR head), each present OID also triggers a full index reload: W × E `lstat` calls, plus W temp files and fsyncs. With 10⁴ entries that is on the order of 10⁸ syscalls per hook run. There is no expiry and no unwatch command.
- **(b) Hostile local store.** Git does not re-hash objects on read, so a crafted `.git`, extracted archive or alternates store can serve arbitrary bytes under a legitimate OID X, such as a commit in your real project. A finding that names X captures those bytes as `sha1-X-<kind>-<b3>`. From then on, every run in the legitimate repo saves the true X and runs the full proof against each planted variant: `git init --bare`, two `hash-object` spawns and four full file reads per variant. The `DifferentIds` result is never cached. K variants of size S cost O(K·S) on every command, with no message to the user. `evidence find` adds O(K²) pairs.
- **(c) Verify in `git.rs`.** If `object_info_oid` does not disable lazy fetch, each probe in a partial clone asks that repo's promisor remote for the watched OIDs. That leaks OIDs from other repos and adds network latency to every command.

**Impact:** a throwaway clone of a hostile repo can degrade every other repo for that user, persistently and without any visible error.

**Fix nuances:**
- Validate at capture: hash the staged bytes with Git, and if they do not hash to the claimed ID, file them under a non-watched prefix such as `misnamed-…`. They are corrupt-store evidence, not collision candidates. This costs one spawn per capture and closes (b).
- Cache negative results keyed by both BLAKE3 digests plus Git version and SHA backend. The module deliberately re-compares after a backend change, so the key must include it. A cache is a file a local attacker could forge to suppress proofs, but anyone who can write it can already delete evidence.
- Load the index once per run and insert the new entry, or reload only on `Saved`.
- Scoping watches per repo would shrink the blast radius but defeats the purpose, since a colliding twin is expected to arrive in a different repo. Ageing unconfirmed watch-only entries is a middle ground.

---

## EV-03 — Medium — Bypass / DoS-Memory: proof can be evaded by size; comparison errors fail open

**Location:** `GitHasher::hash_file`, `compare_against_saved_inner`.

```rust
.args(["hash-object", "--stdin", "--literally", "-t", kind.as_str()])
```
```rust
} else { eprintln!("git-bolt: warning: could not compare saved evidence for {}: {e}", ...); }
```

**Attacker and trigger:** someone holding a real collision. git-bolt streams in 64 KiB chunks, but to my recollection `git hash-object --stdin` buffers a piped input whole in the child. Both colliding objects can share an arbitrarily long, compressible suffix at no extra attack cost. The child then runs out of memory and `hash_file` returns `Err`. On all automatic paths (`check_watched_in_repo`, `capture_*`, scratch) that error becomes a warning, so exit 4 never fires. `check_watched_in_repo` can return `Ok(())` with two different byte strings on disk under one ID. Read-only runs also stage a full scratch copy, which may land on a RAM-backed tmpfs.

**Impact:** exit 4 is suppressed in exactly the case it exists for, and the Git child's memory use scales with object size. Other layers may refuse huge objects earlier (verify).

**Fix nuances:**
- Failing closed on every comparison error would turn EV-02(b) into a global lockout.
- A narrower rule: if `inspect_pair` showed distinct bytes under one claimed ID and hashing could not complete, return an exit-2 "unresolved, could not be hashed" finding instead of a warning.
- Streaming hashing would need an in-process SHA-1/SHA-256, which conflicts with the "only stock Git proves" invariant. A possible compromise is in-process hashing as a pre-filter, with Git still required for exit 4.
- Report `save_watch_note` failures instead of discarding them.

---

## EV-04 — Medium — Sabotage: evidence is re-resolved by name after the finding

**Location:** `EvidenceSink::capture_stated_rev`, `capture_stated_tag`.

```rust
let raw_oid = match repo.rev_parse_oid(&full) { ... };
let target = crate::chain::peel_to_commit_oid(repo, &raw_oid).unwrap_or(raw_oid);
```

**Attacker and trigger:** a ref that moves between verification and capture, through a racing fetch or a hostile local repo. An innocent object is saved, and the note then says "The disagreeing bytes are saved above; see SECURITY.md before clearing unreachable objects". A user who prunes on that advice loses the real bytes, and the wrong ID is the one watched. Separately, `rev` and `tag` reach rev-parse as revision syntax (`^{…}`, `@{…}`); verify option and syntax hardening in `git.rs`.

**Impact:** one finding in one repo, but it destroys the evidence the feature exists to keep.

**Fix nuances:** have verifiers pass the exact OIDs they read and use `capture_stated_oid` only. If name-based helpers stay, emit the "saved above" sentence only when the captured OID equals the one the verifier reported.

---

## EV-05 — Medium/Low — Sabotage: exit 3 classified by message text, with advice to disable git-bolt

**Location:** `check_watched_in_repo`, `find_in_repos`, `FailureKind::words`.

```rust
if msg.contains("does not match expected digest; refusing to overwrite") {
    findings.push(BoltError::own_files(msg.clone()));
```
```rust
findings.push(BoltError::own_files(format!("save evidence for {}: {reason}", oid.to_hex())));
```

**Attacker and trigger:**
- `error.rs` says kind is decided "never [by] its message text", yet this branch does exactly that. `msg` can include `StoreError.message` (repo paths, Git stderr), so a hostile directory or path name containing the phrase produces a false `OwnFiles`. The module's own test guards the equivalent case for "collision attack".
- In `find_in_repos`, any stream error from the searched repo is reported as "ONE OF GIT-BOLT'S OWN FILES IS DAMAGED… This says nothing about your repository". That is the wrong attribution for a hostile repo.
- A genuinely damaged evidence file gives exit 3 in every repo holding that ID, with no repair path. The banner offers `doctor --repair`, which it describes as repairing "a damaged Notebook file".
- The `OwnFiles` text recommends `GIT_BOLT_NO_NOTEBOOK=1` or `git bolt disable`, so any attacker-reachable exit 3 becomes a prompt to turn the defence off.

**Fix nuances:** add a typed `SaveError::ExistingMismatch` and split repo-read errors from evidence-write errors. For damaged evidence, keep the never-delete rule but let `doctor --repair` rename it to `.damaged-N`. Reorder the remediation text so disabling comes last and only when `doctor` reports damage.

---

## EV-06 — Low/Medium — Injection: inconsistent sanitisation; proof messages can be modified

**Location:** `capture_disagreeing_objects_in_dir`, `capture_stated_rev` and `capture_stated_tag`, the `eprintln!` calls, the `use` line, and `BoltError::{prefix, with_note, join}`.

```rust
lines.push(format!("evidence NOT saved for {}: {reason}", oid.to_hex()));   // reason unsanitised
use crate::canonical::{..., sanitize_multiline_stderr as sanitize_single_line};
```

- `reason` and `e.message` reach the terminal and the watch-note files unsanitised, while `rev` in the same message is sanitised. Verify whether `StoreError.message` is already sanitised upstream.
- The multiline sanitiser is aliased as "single line" and used for an inline field in `format_side_line`. If it keeps `\n`, a save reason can forge whole lines above the "verify independently" header.
- The doc says witness-gated details "cannot be overwritten", but `prefix`, `with_note` and `join` all rewrite `message` under the proof banner. Any in-crate code can also do `BoltError::of(proof.kind(), anything)` because the witness is `Copy`.
- In `join`, only the first line of a multi-line lesser finding gets the "also, …" prefix, so the rest stands under the gravest banner.

**Fix nuances:** sanitise once at the `BoltError::of` boundary. Split the message into immutable verified details and separate notes. Prefix every line of joined lesser findings.

---

## EV-07 — Low — Injection: the "independent" verify command runs Git on an untrusted git dir

**Location:** `standalone_hash_cmd`, `UnsavedInRepo` arm.

```rust
"  (printf '{} {}\\0'; git --git-dir {} cat-file {} {}) | {tool}"
```

The banner says to run "standalone commands… outside Git", but this fallback points Git at the attacker's repo with an explicit `--git-dir`. As I understand it, that skips the ownership check and reads the repo's config. It only appears on a proof or detector outcome, which is when the adversary is most capable. Prefer printing instructions to copy the object out with a config-neutralised invocation, or refuse to print a command and say to re-run writable.

---

## EV-08 — Low — robustness

- `thread::scope` with `s.spawn` panics if thread creation fails, which leaves temps and a child behind. Use `Builder::spawn_scoped`.
- Publication is hard-link only. On filesystems without hard links, neither evidence nor watch notes can be saved, and the failure is silent. Consider a `create_new` plus copy fallback.
- Read-only runs print "could not save watched object" on every run for every present watched ID, which trains users to ignore the warning. De-duplicate or lower its level.

---

## Suggested order before tagging 6.0.0

1. Stop the per-run re-stage and add a budget and temp sweep (EV-01).
2. Validate claimed IDs at capture and cache negative comparisons (EV-02).
3. Capture by OID, not name (EV-04).
4. Typed classification for save errors (EV-05).
5. Decide the fail-open versus fail-closed policy for uncomparable pairs (EV-03). This is the one that most needs your call.