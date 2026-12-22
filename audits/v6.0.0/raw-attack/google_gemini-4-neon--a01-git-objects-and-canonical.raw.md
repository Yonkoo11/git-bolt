### Adversarial Security Audit Report — Partition `a01-git-objects-and-canonical`

Audit target: `git-bolt` (`v6.0.0-adversarial-sabotage-dos`, candidate `6287c845680ca3a85563d9118d48251deb2eac78`)  
Files audited: `src/canonical.rs`, `src/chain/parse.rs`, `src/chain/links.rs`, `src/chain/hash.rs`, `src/chain/legacy_v3.rs`

---

### [A01-1] High — `DoS-Memory`: ~165 KB Valid Git Packfile Triggers Multi-Gigabyte OOM in `walk_tree`

- **Location**: `src/chain/hash.rs` — `TreeFrame` (lines 424–432) and `walk_tree` (lines 460–544); `src/canonical.rs` — `MAX_TREE_DEPTH = 4_096` (line 135).
  ```rust
  struct TreeFrame {
      oid: GitOid,
      incoming: Option<GitTreeEntry>,
      entries: IntoIter<GitTreeEntry>,
      canon: Vec<CanonicalTreeEntryOid>,
      max_child_height: usize,
      legacy_gl: usize,
      asserted_gl: usize,
  }
  ```
- **Attacker Model & Trigger**:
  An upstream repo, hostile remote, or PR author supplies a valid Git commit (passes `git fsck --strict` with zero warnings) whose root tree is a chain of `4,096` trees `T_1 -> T_2 -> ... -> T_4096`. Each `T_i` contains `10,000` blob entries (e.g., 100-byte names all pointing to the same 0-byte empty blob, hashed once and cached) followed by a single lexicographically last subdirectory entry `zzz` pointing to `T_{i+1}`:
  1. **Packfile size**: `T_1` (~1.28 MB raw) zlib-compresses to ~50 KB; each `T_2..T_4096` differs from `T_{i-1}` by only the 20-byte OID of `zzz`, so Git `OFS_DELTA` encodes each as ~28 bytes (~115 KB total). **Total malicious packfile: ~165 KB** (well under any sane per-object or pack size limit).
  2. **Heap amplification in `walk_tree`**: Because `zzz` is the last entry in every tree, `walk_tree` processes all `9,999` blob entries first — populating `top.canon` with `9,999` `CanonicalTreeEntryOid` entries (~2.2 MB of structs + heap-allocated `mode`/`name` `Vec<u8>`s) while keeping the `entries: IntoIter<GitTreeEntry>` backing array (~0.8 MB) allocated — **before** pushing `T_{i+1}` onto `stack`.
  3. At depth `4,096`, `stack` holds `4,096` simultaneous live `TreeFrame`s: `4,096 × ~3.0 MB ≈ 12.3 GB` of RAM (or `40+ GB` with 20,000 × 200-byte entries in a ~200 KB packfile), causing immediate OOM termination.
- **Impact**:
  Host/CI OOM kill on `git fetch` / `git clone` (when global `git-bolt` hooks are enabled), `git bolt verify`, or `git bolt migrate` — triggered automatically by fetching an unmerged PR or tag without ever checking out the tree.
- **Fix Nuances & Design Trade-offs**:
  - *Naive fix (`MAX_TREE_DEPTH = 128`)*: Cuts the multiplier by 32×, but is a spec-visible limit that could break unusually deep synthetic/generated trees (though OS path limits rarely allow >2,048 levels).
  - *Recommended architectural fix*: **Stream `CTX_DIR` hashing per frame** using an incremental `blake3_servil_core` `Hasher` (`Mode::DeriveKeyWith(&ctx.dir)`) instead of buffering `canon: Vec<CanonicalTreeEntryOid>`. Since `load_tree_frame` already pre-validates sort order and uniqueness, each processed entry can be validated and fed directly into the frame's `Hasher` (~2 KB fixed state) and immediately dropped — eliminating `canon` and also removing the redundant second `TreeOrderValidator` + `HashSet` pass inside `encode_canonical_tree_oid`.
  - *Residual buffer*: `entries: IntoIter<GitTreeEntry>` still retains its backing allocation while descending; parsing entries lazily from a raw `Vec<u8>` + byte offset (or enforcing a cumulative active-stack byte/entry cap across all frames, e.g., 256 MiB, while still allowing huge flat trees at shallow depth) completely closes the memory amplification without changing `MAX_TREE_DEPTH` for normal repositories.

---

### [A01-2] High — `DoS-CPU`: Missing Plain-Subtree Memoization Under Non-Empty Gitlink Maps Causes `O(C × T)` Tree Re-Walk Amplification

- **Location**: `src/chain/hash.rs` — `walk_tree` (lines 484–497 and 529–533).
  ```rust
  // Lookup side (lines 487–496) ALREADY knows zero-gitlink subtrees are map-independent:
  // A subtree with zero gitlinks has the exact same canonical digest under any overlay map.
  .or_else(|| {
      (!mode.uses_plain_cache())
          .then(|| {
              cache
                  .get_plain_tree_memo(&e.oid)
                  .filter(|m| m.legacy_gitlinks == 0 && (!need_digest || m.digest.is_some()))
                  .map(|m| TreeChildResult::from_plain_memo(m, need_digest))
          })
          .flatten()
  });
  ...
  // Insert side (lines 529–533) NEVER populates `cache` when `!mode.uses_plain_cache()`:
  if mode.uses_plain_cache() {
      cache.put_tree_plain(done.oid, PlainTreeMemo { height, legacy_gitlinks: done.legacy_gl, digest });
  } else {
      local_trees.insert(done.oid, child);
  }
  ```
- **Attacker Model & Trigger**:
  An upstream repo or hostile remote serves a ~5 MB repository containing `C = 10,000` commits, each carrying **one** `g=` entry in `bolt-links b31` (or one legacy `bolt-gitlink` / frozen `v3` `g=`) for a single submodule, modifying one root file per commit while sharing a large gitlink-free subtree `S` composed of `T = 50,000` small tree objects (e.g., referencing empty blobs):
  1. Because `gitlinks` is non-empty on every commit, `mode.uses_plain_cache()` is `false`.
  2. Every subtree in `S` is inserted **only** into the ephemeral `local_trees` map and discarded when `walk_tree` returns — `cache.put_tree_plain` is never called even though `done.legacy_gl == 0 && done.asserted_gl == 0`.
  3. Across `10,000` commits, `git-bolt` performs `C × T = 500,000,000` `git cat-file` round-trips, tree parses, sort-order validations, canonical encodings, and `CTX_DIR` hashes!
  4. This also degrades **legitimate** repositories that contain even a single verified submodule (`g=`), disabling all cross-commit subtree memoization across their entire history.
- **Impact**:
  Severe CPU/IPC exhaustion hanging `git fetch` hooks, `git clone`, `git bolt verify`, and `git bolt migrate` for hours on a small repository.
- **Fix Nuances & Design Trade-offs**:
  - Change line 529 to:
    ```rust
    if mode.uses_plain_cache() || (done.legacy_gl == 0 && done.asserted_gl == 0) {
        cache.put_tree_plain(done.oid, PlainTreeMemo { height, legacy_gitlinks: done.legacy_gl, digest });
    } else {
        local_trees.insert(done.oid, child);
    }
    ```
  - **Safety**: When `done.legacy_gl == 0 && done.asserted_gl == 0`, the subtree contains zero gitlinks anywhere beneath it, so its canonical tree encoding, digest, and height are mathematically identical to an overlay-free walk. Subsequent hits within the same or later walks are already served by lines 489–496.
  - **Trade-off / Residual vector**: Subtrees that *do* contain gitlinks still cannot use the plain cache; an attacker could still scatter a gitlink into every subtree, which interacts with [A01-3].

---

### [A01-3] High — `DoS-CPU` / `DoS-Memory` / `DoS-Disk`: Unbounded `bolt-links` Records Trigger `O(M × T)` Re-Walks in `Evidence::reconcile` and Frontier Cache Bloat

- **Location**: `src/chain/links.rs` — `parse_line` (lines 108–148), `Evidence::contains_tree_claim` (lines 428–430), `Evidence::subtract_identical` (lines 447–460), `Evidence::to_sealed` (lines 471–481), `Evidence::add` (lines 483–492), `Evidence::reconcile` (lines 515–539); `src/chain/parse.rs` — `validate_unknown_algo_token` (lines 86–93).
  ```rust
  // src/chain/links.rs:530-533
  if cache.saw_tree(&id) {
      let (measured, _) = compute_tree_digest_with_lookup(repo, ctx, &id, GitlinkLookup::B31(&map), cache)?;
      claim.check(id, B31Digest::from_bytes(measured))?;
  }
  ```
  ```rust
  // src/chain/links.rs:428-430
  pub(super) fn contains_tree_claim(&self, id: &GitOid, map: &B31GitlinkMap, digest: B31Digest) -> bool {
      self.trees.get(&(*id, map.clone())).is_some_and(|c| c.digest == digest)
  }
  ```
- **Attacker Model & Trigger**:
  `parse_line` places **no cap** on the number of `bolt-links b31` header lines per commit or the number of `p=`/`g=` fields per line, and `validate_unknown_algo_token` / `parse_line` place no cap on the count or byte length of unknown algorithm tokens stored in `ParsedCommitOid::unknown_algorithms`:
  1. **Single-commit `O(M × T)` CPU amplification**: Suppose a repository's tree `T` contains `K` gitlinks (e.g., `K = 14`, yielding `2^14 = 16,384` distinct valid non-empty subsets of `g=`). An attacker authors a **single** PR commit (~2 MB) carrying `M = 10,000` syntactically valid `bolt-links b31` lines all naming `t=<T>:<valid_b31_for_subset_i>` with distinct `g=` subsets. `select_tree_map` returns `Ambiguous` (does not reject), all `10,000` `(T, map_i)` pairs enter `Evidence::trees`, and `Evidence::reconcile` calls `compute_tree_digest_with_lookup` **10,000 times** over `T` (every call succeeds without early exit, re-walking all gitlink-bearing ancestors of `T` — and without [A01-2], *all* of `T`!).
  2. **Unresolved detached-claim Frontier bloat**: Detached `bolt-links` records naming non-existent OIDs never resolve and remain in `pending`, then get serialized via `Evidence::to_sealed()` into the persistent Frontier cache (with each `SealedClaim::Tree` cloning its entire `B31GitlinkMap`).
  3. **Heap/CPU churn in `Evidence` set operations**: `contains_tree_claim` deep-clones the entire `B31GitlinkMap` on every single lookup inside `subtract_identical`, and `BTreeMap` key comparisons compare entire `B31GitlinkMap` maps.
- **Impact**:
  CPU hang on a single malicious PR commit; excessive RAM usage and persistent Frontier cache bloat on disk (slowing down all future commands in the repository).
- **Fix Nuances & Design Trade-offs**:
  - *Hard-capping `bolt-links` lines per commit*: Real commits have 1–2 `bolt-links` headers (or a small handful across copied observations). A generous ceiling (e.g., 64–256 `bolt-links` records per commit, and 64 bytes / 32 entries for `unknown_algorithms`) stops single-commit amplification without affecting legitimate workflows. *Trade-off*: any hard rejection threshold turns an oversized commit into `Malformed`, though an attacker who controls commits can already inject syntactically malformed headers.
  - *Zero-false-positive Frontier protection*: Have `Evidence::to_sealed()` return `None` whenever total unresolved claims or serialized gitlink entries exceed a sane budget (e.g., 4,096 claims). The commit still verifies cleanly — it simply isn't sealed into the Frontier cache, eliminating disk bloat with **zero** false failures.
  - *Eliminate `map.clone()` on lookup*: Change `Evidence::trees` from `BTreeMap<(GitOid, B31GitlinkMap), Claim>` to `BTreeMap<GitOid, BTreeMap<B31GitlinkMap, Claim>>` so `contains_tree_claim` performs zero clones and `check_commit`'s tree-OID check becomes an `O(log N)` `contains_key(&id)`.
  - *Cap overlay re-walks per tree in `reconcile`*: Limit distinct `(tree_oid, map)` reconciliations per session/tree or memoize overlay subtrees by `(tree_oid, effective_gitlink_map_hash)`.

---

### [A01-4] High — `Sabotage`: Tiny 9-Object Valid Git Tree DAG Overflows `checked_add_cov` and Bricks Verification/Fetch

- **Location**: `src/chain/hash.rs` — `checked_add_cov` (lines 368–370), `TreeFrame::accept_child` (lines 434–442), `walk_tree` (lines 475–481).
  ```rust
  pub(super) fn checked_add_cov(a: usize, b: usize) -> Result<usize, ChainError> {
      a.checked_add(b).ok_or_else(|| ChainError::malformed("submodule coverage count overflow"))
  }
  ```
- **Attacker Model & Trigger**:
  An upstream contributor or hostile remote includes a **9-object** Git tree DAG (< 2 KB packfile, depth 9, passes `git fsck --strict` cleanly) anywhere in a fetched branch, tag, or ancestor commit:
  - `T_0` contains 1 gitlink entry (`160000 sub <oid>`), so `legacy_gl = 1`.
  - Each `T_i` (`i = 1..=8`) contains 256 directory entries (`00`..`ff`) all pointing to `T_{i-1}` (or 65 trees with fanout 2; only 33 trees on 32-bit platforms).
  - Because `walk_tree` memoizes each `T_i`, the DAG hashes in 9 steps (< 1 ms), **but** `TreeFrame::accept_child` sums `legacy_gl` (or `asserted_gl`) across all 256 incoming edges at each level (`1, 256, 256^2, ..., 256^8 = 2^64`), overflowing `usize::checked_add` and returning **`Err(ChainError::malformed("submodule coverage count overflow"))`**.
- **Impact**:
  A <2 KB valid Git commit/tag completely **bricks** `git fetch` (with `git-bolt` hooks), `git clone`, `git bolt verify`, `git bolt migrate`, and `tree_has_gitlink` / `scan_tree_gitlink_coverage` — even though the tree is never checked out and its canonical BLAKE3 digest is completely well-defined.
- **Fix Nuances & Design Trade-offs**:
  - Replace `checked_add_cov` with `saturating_add`.
  - **Correctness invariant**: `a.saturating_add(b) == 0` iff `a == 0 && b == 0`, so both `tree_has_gitlink` (`legacy_gitlinks > 0`) and the plain-tree cacheability predicate (`legacy_gitlinks == 0 && asserted_gitlinks == 0`) remain **100% exact**.
  - **Trade-off**: `SubmoduleCoverage` counts are display/reporting metadata (never hashed into any BLAKE3 digest); saturating at `usize::MAX` only affects pathological exponential DAGs that could never exist on a real filesystem anyway. Callers formatting `SubmoduleCoverage` can optionally render `usize::MAX` as `saturated` or `>= ...`.

---

### [A01-5] Medium — `Bypass`: Frozen `v3` Verifier (`verify_commit_v3_frozen`) Fails to Verify `g=` Claims Against Visited Commits, Skips Detached `t=` Claims With `g=`, and Omits Intra-Record Checks

- **Location**: `src/chain/legacy_v3.rs` — `parse_v3_records` (lines 32–84) and `verify_commit_v3_frozen` (lines 224–284).
  ```rust
  // Lines 273–282: `g=` is NEVER checked against `digests`!
  for (gid, exp) in r.gitlinks {
      if let Some(&prev) = observed_claims.get(&gid)
          && prev != exp
      {
          return Err(ChainError::mismatch(...));
      }
      observed_claims.insert(gid, exp);
  }
  ```
  ```rust
  // Lines 229–248: detached `t=` with non-empty `g=` (or targeting a subtree) is silently skipped!
  if r.tree.0 == own_tree_oid && r.tree.1 != own_tree {
      return Err(ChainError::mismatch(...));
  } else if r.tree.0 != own_tree_oid
      && r.gitlinks.is_empty()
      && let Some(&actual) = tree_digests.get(&r.tree.0)
      && actual != r.tree.1
  {
      return Err(ChainError::mismatch(...));
  }
  ```
- **Attacker Model & Trigger**:
  An attacker supplying a commit verified under the `6.0.0` Migration Bridge frozen `blake3-v3` (`H3`) profile can smuggle forged/malformed `blake3-v3` observations past `verify_commit_v3_frozen`:
  1. **Forged `g=` for a visited commit**: A commit carrying `g=<visited_commit_oid>:<forged_h3>` (where `<visited_commit_oid>` is in `digests` and not also claimed via `p=`) is **never** compared against `digests[&gid]`, silently passing verification.
  2. **Forged detached `t=` with `g=` or targeting a subtree**: Any copied/detached `t=` claim with `!r.gitlinks.is_empty()` or naming a subtree (not in `tree_digests`) is never verified against the repository's actual tree, and conflicting detached `t=` claims across commits are never detected (`observed_claims` tracks only `p=` and `g=`).
  3. **Missing intra-record and object-kind invariants**: Unlike `LinkRecord::new` in `src/chain/links.rs`, `parse_v3_records` accepts `tree == parent`, `tree == gitlink`, and cross-format records containing conflicting duplicate `p=` entries (which are filtered out before reconciliation on line 209); `verify_commit_v3_frozen` also never rejects object-kind mismatches (`t=<commit_oid>` or `p=<tree_oid>`).
- **Impact**:
  Integrity bypass in frozen `v3` verification during `git-bolt 6.0.0` legacy verification and migration workflows.
- **Fix Nuances & Design Trade-offs**:
  - Checking `digests.get(&gid)` in the `r.gitlinks` loop, enforcing `tree != parent`/`tree != gitlink`/no-conflicting-duplicate-`p=` in `parse_v3_records`, and rejecting object-kind mismatches against `digests`/`tree_digests` are low-risk fixes that won't break any valid `5.0`/`5.1` commit.
  - Adding reconciliation of detached `t=` claims with non-empty `g=` should pair with the [A01-3] overlay-walk cap so it does not introduce the same `O(M × T)` CPU DoS into `legacy_v3.rs`. Given `legacy_v3.rs` is slated for deletion in `7.0.0`, fixing the `g=` check and intra-record/kind checks gives the highest security gain per line of code.

---

### [A01-6] Medium — `Bypass`: Header/Body Boundary Collision in `canonical_commit_bytes` Across All Profiles (`b31`, `v3`, `H1`)

- **Location**: `src/canonical.rs` — `canonical_commit_bytes` (lines 581–614) and `HeaderBlocks` (lines 274–305).
  ```rust
  let mut kept_any = false;
  for block in HeaderBlocks::new(header_bytes) {
      let strip = block.first.is_some_and(|line| match profile { ... });
      if strip {
          continue;
      }
      out.extend_from_slice(block.raw);
      out.push(b'\n');
      kept_any = true;
  }
  if let Some(body) = body_opt {
      out.push(b'\n');
      out.extend_from_slice(body);
  } else if kept_any || parent_count > 0 {
      out.pop();
  }
  ```
- **Attacker Model & Trigger**:
  Two distinct raw commit objects (with different SHA-1/SHA-256 OIDs and different header vs. body structure) produce **byte-for-byte identical** canonical commit bytes and therefore an exact BLAKE3 collision across `build_canonical_commit_b31`, `build_canonical_commit_v3`, and `build_canonical_commit`:
  - **Commit A**: `b"\ntree <40hex>\nauthor A <a@e> 1 +0000\ncommitter A <a@e> 1 +0000\n\nhello"`
    - `HeaderBlocks` emits the leading empty block `b""` (`\n`), strips `tree`, emits `author`/`committer`, then `\nhello` ->
    - `"tree <b3_T>\n\nauthor A <a@e> 1 +0000\ncommitter A <a@e> 1 +0000\n\nhello"`
  - **Commit B**: `b"tree <40hex>\n\nauthor A <a@e> 1 +0000\ncommitter A <a@e> 1 +0000\n\nhello"`
    - `split_header_body` splits immediately after `tree <40hex>`, placing `author`/`committer` in the **body**; `tree` is stripped, then `\n` + body ->
    - `"tree <b3_T>\n\nauthor A <a@e> 1 +0000\ncommitter A <a@e> 1 +0000\n\nhello"`
  - Similarly, body-less root commits `b"tree <40hex>"` (`kept_any == false`, trailing `\n` not popped) and `b"tree <40hex>\n"` (`kept_any == true` via trailing empty block, trailing `\n` popped) both encode to `"tree <b3_T>\n"`.
  - Additionally, `HeaderBlocks` attaches space-prefixed continuation lines to `tree ` and `parent ` headers before stripping them, silently discarding unverified continuation bytes after `tree`/`parent` even though Git `tree`/`parent` headers are strictly single-line.
- **Impact**:
  Public canonicalization API admits trivial second-preimage/collision pairs shifting `author`/`committer` across the header/body boundary. If upstream commit parsing accepts either malformed form (e.g., `git hash-object -t commit --literally` commits in a hostile repo), an attacker can trigger false BLAKE3 collision events or confuse header/body semantics under an identical `b31` digest.
- **Fix Nuances & Design Trade-offs**:
  - `H1` and `V3` are frozen specs, so their canonical byte encoders should remain untouched; for `b31` (pre-6.0.0 tag), enforce in commit parsing (`parse_commit_detailed` / `parse_commit_tree_and_parents_oid`) that valid commits must start with `tree ` (no leading empty line `\n` in `header_bytes`), must not have continuation lines on `tree`/`parent`, and reject empty-header body-less commits lacking `author`/`committer` (or fix the `else if kept_any || parent_count > 0` condition for `b31` so `b"tree <40hex>"` also pops `\n` if kept valid).
  - *Trade-off*: Verify against real historical Git repos (e.g., early 2005 repos) before adding strict `author`/`committer` requirements; rejecting a leading `\n` before `tree ` and space-prefixed continuations on `tree`/`parent` is 100% safe against all legitimate Git commits.

---

### [A01-7] Low — `Sabotage`: Decoy/Corrupt Submodule `.git` Pointer or Non-UTF-8 Submodule Path Bricks `resolve_b31_gitlinks_oid`

- **Location**: `src/chain/hash.rs` — `validate_submodule_dir` (lines 98–116), `open_contained_submodule` (lines 123–135), `walk_checked_out_gitlinks` (lines 169–184), `resolve_b31_gitlinks_cached` (lines 203–229).
  ```rust
  // src/chain/hash.rs:211
  if let Some(mut sub_repo) = open_sub().map_err(ChainError::store_failure)?
  ```
  ```rust
  // src/chain/hash.rs:179–181 (#[cfg(not(unix))])
  Err(_) if e.is_gitlink || (e.is_dir && tree_has_gitlink(repo, &e.oid, cache)?) => {
      return Err(ChainError::malformed("non-UTF-8 submodule path cannot be verified on this platform"));
  }
  ```
- **Attacker Model & Trigger**:
  1. **Decoy `.git` file/dir abort**: If a checked-out directory at a gitlink path contains a `.git` file with `gitdir: .` (or an empty/corrupt `.git` directory lacking `HEAD`), `validate_submodule_dir` returns `Some(canon_child)` because `.` resolves inside `canon_child`. `open_contained_submodule` then calls `GitRepo::open(Some(&canon_child))?`, which fails with an error (`not a git repository`), and `resolve_b31_gitlinks_cached` aborts the entire operation with `StoreFailure` instead of skipping an uninitialized/invalid submodule.
  2. **Windows-only upstream poison pill**: On non-Unix platforms (`#[cfg(not(unix))]`), any upstream tree containing a non-UTF-8 gitlink name (or non-UTF-8 ancestor directory of a gitlink) causes `walk_checked_out_gitlinks` to fail unconditionally with `ChainError::malformed` — **even when that submodule is not checked out on disk**.
- **Impact**:
  Local `git bolt commit` / `resolve_b31_gitlinks_oid` failure; cross-platform sabotage where a single Unix contributor adding a non-UTF-8 submodule path breaks Windows users.
- **Fix Nuances & Design Trade-offs**:
  - *For (1)*: Check that `candidate_gitdir` contains a valid `HEAD` before invoking `GitRepo::open`, or treat "not a git repository" from `GitRepo::open` as `Ok(None)` (uninitialized) rather than `StoreFailure` — *trade-off*: fail-closed vs. gracefully degrading to legacy `0x01`/`0x03` gitlink hashing (which `resolve_b31_gitlinks_cached` already does when `.git` is absent or `verify_commit_b31_with_pin` returns `Incomplete`/`ShallowBoundary`).
  - *For (2)*: On Windows, skipping non-UTF-8 submodule paths during `walk_checked_out_gitlinks` (leaving them unasserted as `0x01`/`0x03` native gitlink OIDs in `CTX_DIR`, never falsely promoted to `0x04`) eliminates the Windows-only poison pill without weakening cryptographic integrity. If strict submodule verification explicitly requires every submodule to be checked, gate the error on strict mode rather than `resolve_b31_gitlinks_oid`.