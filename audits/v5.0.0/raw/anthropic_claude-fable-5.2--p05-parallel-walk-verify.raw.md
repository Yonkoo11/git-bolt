# Audit of `git-bolt` v5.0.0, partition p05-parallel-walk-verify

**Verdict: not a PASS.** I found no input on which the parallel prefetcher memoizes a blob or tree digest that the sequential verifier would reject or compute differently. I did find one exit-class defect, one probable record-loss defect, and several lower-severity robustness issues.

This is a read-only review of the four files supplied; nothing was compiled or run. Findings marked "conditional" depend on code outside this partition (`src/chain/cache.rs`, `src/chain/links.rs`, `src/chain/parse.rs`, `src/error.rs`, `src/git.rs`), and I say what to check.

---

## Findings

### P05-01 — Medium — Ref verification collapses all non-`Mismatch` errors into `policy`

**Location:** `src/chain/verify.rs`, `verify_ref_commit_in_session`

```rust
.map_err(|e| {
    if e.kind == ChainErrorKind::Mismatch {
        BoltError::stated_digest(format!("ref {safe_ref}: {}", e.message))
    } else {
        BoltError::policy(format!("ref {safe_ref}: {}", e.message))
    }
})?;
```

**Failure mode:**
1. `verify_tip` turns every `StoreError` into a `ChainError` of kind `Incomplete` or `StoreFailure` (missing object, dead `cat-file`, "commit changed during verification", "cannot verify a pinned digest across a shallow boundary").
2. `Malformed` (bad `bolt-*` headers, unmatched gitlink assertion, non-commit parent) arrives as kind `Malformed`.
3. All of these take the `else` branch and become `BoltError::policy`, so a missing object or tampered header is reported in the same class as "ref not allowed by policy".
4. In the other direction, every `Mismatch` becomes `stated_digest`, including structural ones unrelated to any stated pin: "git tree cycle or excessive depth", "expected blob … got tree", "commit graph cycle", unsorted or duplicate tree entries.

A `From<ChainError> for BoltError` conversion evidently exists, because `VerifySession::standalone` uses `?` on `hash_standalone_object`. This function bypasses it. Whether the exit code actually changes depends on how `src/error.rs` maps `policy`, which I cannot see.

**Fix:** Preserve the kind and only add ref context:

```rust
.map_err(|e| match e.kind {
    ChainErrorKind::Mismatch => BoltError::stated_digest(...),
    _ => BoltError::from(e).with_context(format!("ref {safe_ref}")),
})
```

Ideally also restrict `stated_digest` to header/pin comparisons (`header_mismatch` and the pinned-digest check in `finalize_tip_report`) and let structural mismatches use the normal conversion.

---

### P05-02 — Medium (conditional) — Prefetcher relabels in-session memos as `Cut` before absorbing them

**Location:** `src/chain/parallel.rs`, `prefetch_cold_history`, stage 2a and absorb

```rust
if let Some(memo) = cache.get_plain_tree_memo(&t) {
    tree_memos.insert(t, TreeMemo::Cut(memo));
...
if let Some(d) = cache.blob(&b) {
    blob_digests.insert(b, BlobMemo::Cut(d));
...
cache.absorb_prefetched(blob_digests, tree_memos);
```

**Failure mode:**
1. One hook session verifies ref A. Its walk computes blobs and trees via `put_blob` / `put_tree_plain`; they are not yet flushed.
2. The same session verifies ref B with at least 256 uncached first-parent commits, so the prefetcher runs.
3. Every tree or blob B shares with A is found through `cache.get_plain_tree_memo` / `cache.blob` and wrapped as `Cut`, regardless of where it came from.
4. Those entries are handed back to `absorb_prefetched`. If that does a move-or-`extend` (which the "O(1) move" comment suggests), the existing entries are overwritten with `Cut`.
5. If the `Computed`/`Cut` tag decides what is persisted to the Notebook or Frontier at session end, the records from ref A are silently dropped. That is a continuity gap for later collision detection, not a verification bypass.

**What to check:** `absorb_prefetched` and the meaning of `BlobMemo::Cut` / `TreeMemo::Cut` in `src/chain/cache.rs`.

**Fix:** Make `absorb_prefetched` never overwrite an existing entry (`entry().or_insert`) and skip `Cut` variants entirely. Alternatively keep the cache-sourced child lookups in a separate read-only map that is never absorbed.

---

### P05-03 — Low — The "zero deadlock risk" pipelining claim does not hold

**Location:** `src/chain/parallel.rs`, `PIPE_BATCH` and `BatchWorker::run_oids`

```rust
/// ... Each line is <= 65 B, so 48 (Win) / 256 (Unix) fits well inside the OS pipe buffer
const PIPE_BATCH: usize = if cfg!(windows) { 48 } else { 256 };
```

**Failure mode:**
1. A full batch is 256 × 65 = 16,640 bytes on SHA-256 repositories and 256 × 41 = 10,496 bytes on SHA-1. The first already exceeds the 16 KiB lower bound the comment itself cites.
2. Pipes can be smaller than assumed. Linux gives an unprivileged user over `fs.pipe-user-pages-soft` a reduced-capacity pipe (one or two pages, as I recall); macOS does not grow pipes under kernel-memory pressure. Shared-UID CI hosts hit the Linux case in practice.
3. `run_oids` writes the whole batch, then reads. If `git cat-file` blocks writing a response larger than its stdout pipe before it has drained enough stdin, both sides block.
4. There is no timeout, so the hook hangs indefinitely instead of falling back to the sequential walk.

**Fix:** Size the batch for a 4 KiB pipe on every platform, for example `const PIPE_BATCH: usize = 48;` (3,120 bytes). Otherwise interleave writes and reads with a bounded in-flight window.

---

### P05-04 — Low — Unbounded allocations and memory multiplication in the prefetcher

**Location:** `src/chain/parallel.rs`, stages 1, 2a, 2c and `BatchWorker::spawn`

```rust
let mut raw = vec![0u8; len];          // commit (stage 1) and tree (2a, 2c)
...
cmd.args(["-c", "core.deltaBaseCacheLimit=256m", "cat-file", "--batch"])
```

**Failure mode:**
1. `len` comes straight from the batch header. `per_worker_budget` only limits what is retained, not the transient allocation, which happens before any parsing.
2. A repository with highly compressible multi-gigabyte commit or tree objects makes up to 32 workers allocate concurrently. Allocation failure aborts the whole process rather than returning a classified error. I cannot see whether `read_object_oid` bounds the same objects on the sequential path.
3. Up to 32 workers at 256 MiB of delta-base cache each is up to 8 GiB in child processes, plus 1 GiB of retained commits. `available_parallelism` reflects CPU count, not memory.
4. `h.join().unwrap_or_default()` swallows a worker-thread panic but leaves `broken == false` with the stream mid-object. A later stage would then parse object content as batch headers. I found no reachable panic on 64-bit targets, so this is hardening only.

**Fix:**
- Skip objects above a per-object prefetch cap (for example `MAX_METADATA_OBJECT_BYTES`) with `skip_exact`, and let the sequential path produce the error.
- Use one total delta-cache budget divided by `n_workers`.
- Set `self.broken = true` on entry to `run_oids` and clear it only on normal completion.

---

### P05-05 — Low — Prefetch discovery costs O(total history), not O(uncached)

**Location:** `src/chain/parallel.rs`, `discover_commits_rev_list` and the candidate filter

```rust
cmd.args(["rev-list", &tip.to_hex()])
...
for oid in all_rev_list {
    ...
    cache.load_cut(&oid);
    if cache.get_verified(&oid).is_none() { candidate_commits.push(oid); }
}
```

**Failure mode:**
1. After 256 uncached first-parent hops, the whole ancestry is listed, including everything behind the Frontier.
2. `load_cut` is called for every commit in history.
3. Any commit behind a cut that is not individually loadable becomes a "candidate". Stage 1 fetches and parses it, and the BFS then discards it.
4. A 300-commit pull into a million-commit repository therefore does million-commit work and memory. The "verifying N uncached commits" message over-reports.
5. It also fills `cache.commits` with Cut memos the sequential walk would never load. `Evidence::has_resolved` / `retain_unresolved` take `&DigestCache`, so they may see different inputs on the two paths; I could not confirm an observable difference without `links.rs`.

**Fix:** Discover candidates with the same cut-aware BFS used for reachability (wave-wise over the workers, stopping at `get_verified` hits). Otherwise cap the listing and bail out to the sequential path.

---

### P05-06 — Low — A non-UTF-8 gitlink path is reported as `Malformed` on Windows only

**Location:** `src/chain/hash.rs`, `walk_checked_out_gitlinks`, `#[cfg(not(unix))]` arm

```rust
Err(_) if e.is_gitlink || (e.is_dir && tree_has_gitlink(repo, &e.oid, cache)?) => {
    return Err(ChainError::malformed("non-UTF-8 submodule path cannot be verified on this platform"));
}
```

**Failure mode:**
1. A commit has a gitlink under a non-UTF-8 path.
2. On Unix, `verify_submodules_for_commit` and `resolve_v3_gitlinks_cached` process it normally.
3. On Windows the same valid commit yields a `Malformed` verdict, even though the submodule could never be checked out there.
4. The neighbouring case (UTF-8 names containing `\` or `:`) is silently skipped with `continue`, so the two unverifiable cases are handled inconsistently.

**Fix:** Treat it like any other submodule that is not checked out: `continue`, leaving it asserted or uncovered. If it must be an error, use `ChainError::incomplete`.

---

### P05-07 — Low — A historical walk can downgrade a verified memo to `DigestOnly`

**Location:** `src/chain/verify.rs`, `WalkScratch::accept` (reached from `digest_only`)

```rust
cache.commits.extend(self.done);
```

**Failure mode:**
1. A coverage-trial walk leaves commit X in the cache as `Checked(Value::CoverageOnly, info)`.
2. `compute_commit_digest_oid` runs on the same cache with `Demand::Historical`. X is not a hit because its value is `CoverageOnly`, so it is re-walked with `info == None`.
3. `finish` stores `DigestOnly(Known(..))` in scratch, and `accept` overwrites the `Checked` memo.
4. `session.links(X)`, `get_verified(X)` and `verified_carrying_commits()` regress. Later verifying walks re-walk X, so this is not a soundness break.

**Fix:** In `accept`, never replace a memo whose `verified()` is `Some` with a `DigestOnly` one; upgrade only its value.

---

### P05-08 — Low (conditional) — `finish` does not check the length of the expected-parents list

**Location:** `src/chain/verify/walk.rs`, `Pending::finish`

```rust
if let Some(exp_p) = expected_h1.as_ref().and_then(|ps| ps.get(idx)) && actual_p != *exp_p { ... }
...
let h1 = expected_h1.as_deref().unwrap_or(&h1);
```

**Failure mode:**
1. A carrying commit's `expected_parents` has a different length from `parents`.
2. Missing entries are silently not compared, and surplus entries are never checked.
3. The surplus entries are still hashed into the H1 value, and the status remains `Verified`.

This is safe only if `parse_commit_detailed` guarantees equal counts for `CommitClassOid::Carrying`.

**What to check:** the `Carrying` classification in `src/chain/parse.rs`.

**Fix:** In `finish`, return `ChainError::malformed` when `expected_h1.as_ref().is_some_and(|e| e.len() != parents.len())`.

---

### P05-09 — Low (conditional) — `needs_open` inspects only the first record

**Location:** `src/chain/verify/walk.rs`, `walk`

```rust
let needs_open = !(records.is_empty() || (links.current && records[0].gitlinks.is_empty()));
```

**Failure mode:**
1. `LinkReport::plan` sets `current == true` while `records.len() > 1` (for example one current record plus a copied or detached one).
2. The extra records' claims are added to this walk's `observations` but not to `open_records`.
3. They are therefore not carried in the commit's `open_claims`, and are not replayed once the commit becomes a Frontier cut.

**What to check:** whether `current` implies exactly one record in `src/chain/links.rs`.

**Fix:** Require `records.len() == 1 && links.current && records[0].gitlinks.is_empty()`.

---

## Items to confirm outside this partition

- **`record_input` on the prefetch path.** `load_tree_frame` calls `cache.record_input(&oid)` for every tree it reads. Trees memoized by the prefetcher never reach that call. Confirm `absorb_prefetched` does the equivalent for `Computed` entries, including Notebook conflict detection and evidence capture.
- **Replace refs and lazy fetch.** Workers and `rev-list` use `scrubbed_git_cmd` plus one `-c`. Confirm that disabling replace objects and promisor lazy-fetch lives in `scrubbed_git_cmd` itself, not at the spawn site of `GitRepo`'s own reader. Otherwise a `refs/replace/<oid>` would make workers hash different bytes than the sequential path.

## Checked and found equivalent

- **Tree hashing.** The prefetcher uses the same parser, the same `validate_sorted_unique` call, the same gitlink / dir / blob classification order, the same legacy gitlink encoding and `checked_add_cov`, and the same encoder and `hash_dir`.
- **Depth and cycles.** The height-based depth rule matches the sequential stack rule. Cycles can never complete, so they are never memoized.
- **Wrong-type, missing or malformed objects.** These are skipped, never memoized, and left to the sequential walker for the canonical error.
- **Blob hashing.** Both paths share `stream_hash_blob_reader` and consume exactly `size` bytes.
- **Stream framing.** Every callback path consumes exactly `size` bytes before the trailing LF check; any deviation marks the worker broken.
- **`rev-list` trust.** Its output is used only as a candidate list. Reachability is recomputed from parsed parents and stops at cuts and allowed shallow grafts.
- **H1/H3 isolation at shallow boundaries.** The claimed-parent fallback applies only to H1. H3 requires a measured digest for every parent, so it is `None` above a graft, and `fact()` refuses anything with `reachable_grafts`.
- **Failed walks.** `inspect_tip` returns `AncestryCoverageOid::Unverified` and does not accept scratch state.