### Audit Summary — Partition `a02-verify-parallel-and-frontier`

This partition contains the core commit-chain verification walk (`walk.rs`, `verify.rs`), the multi-worker cold prefetcher (`parallel.rs`), and the hook-only Frontier proof cache (`frontier.rs`). Overall, the architecture exhibits strong fail-closed instincts (e.g., `Body::Reload` keyed re-verification, `DigestCache` repo/shallow rebinding, loose-object `Cutoff` witnessing). However, adversarial analysis surfaces **10 concrete attack, sabotage, bypass, and DoS vectors**, led by:
1. An **`O(N² × k)` RAM / CPU / Frontier-disk blowup** in ancestral `open_claims` accumulation (`walk.rs` + `frontier.rs`).
2. A **racy-window & Windows packfile / `.idx` / `multi-pack-index` verification bypass** in `Frontier` (`Seal::capture` / `Seal::still_same`).
3. An **`O(MAX_TREE_DEPTH × M)` parallel tree re-fetch & re-parse amplification DoS** in `parallel.rs` Stage 2c.
4. A **cross-ref `g=` assertion poison-pill attack** that can frame `main` as `DigestMismatch` (exit 2) or brick `git fetch`/`fsck`.
5. **Unbounded memory amplification** in `probe_cold_depth` + `prefetch_cold_history` (bypassing `walk.rs`'s `Body` budget plus up to `32 × 256 MiB` worker delta caches).

---

### Findings (Ranked Highest to Lowest Impact)

---

#### [A02-01] `High` — `DoS-Memory` / `DoS-CPU` / `DoS-Disk`
**Quadratic `O(N² × k)` RAM, CPU, and Frontier Disk Blowup via Accumulated Unresolved `open_claims`**

- **Location:**
  - `src/chain/verify/walk.rs` — `walk` (lines 241–244, 263–270, 321–329, 361–365) and `Pending::finish` (lines 117–129, 186–213):
    ```rust
    let needs_open = !(records.is_empty() || (links.current && records[0].gitlinks.is_empty()));
    let mut open_records = Vec::new();
    for record in records {
        observations.add(oid, &record)?;
        if needs_open {
            open_records.push(record);
        }
    }
    ```
    ```rust
    } else if merged_claims.is_some() || inherited_single.is_some() || !open_records.is_empty() {
        let mut ev = merged_claims.unwrap_or_else(|| inherited_single.as_ref().map(|r| (**r).clone()).unwrap_or_default());
        for rec in &open_records {
            ev.add(oid, rec)?;
        }
        ev.retain_unresolved(cache, &scratch.done);
        ...
        i.open_claims = Some(Rc::new(ev));
    }
    ```
  - `src/cache/frontier.rs` — `encode_claim_sets` (lines 351–362), `Frontier::publish` (lines 522–565), `Frontier::may_contain_oid` (lines 473–490)
  - `src/chain/verify.rs` — `VerifySession::standalone` (lines 285–294)

- **Attacker Model & Trigger:**
  - An upstream repo / PR / branch author crafts a linear chain of `N` commits, where each commit carries a valid `bolt-links` header containing `k` distinct `g=<foreign_oid>=<b3>` submodule assertions (or any stale/copied `bolt-links` record naming an absent OID).
  - Because `records[0].gitlinks` is non-empty (or `!links.current`), `needs_open` is `true` for every commit. Because the referenced submodule/foreign OIDs are absent from the superproject, `ev.retain_unresolved(cache, &scratch.done)` never drops them.
  - At commit `C_i`, `Pending::finish` **deep-clones** `C_{i-1}.open_claims` (size `(i-1)·k`), adds `k` entries, scans all `i·k` entries, and stores a distinct `Rc<Evidence>` of size `i·k` in `scratch.done` (then retained in `cache.commits`).
  - **Amplification chain:**
    - **RAM & CPU:** `k · N(N+1)/2` retained claim entries. With `N = 5,000` commits and `k = 10` claims/commit (~2–4 MiB packfile), `walk.rs` allocates **125,000,000** claim entries (**>10 GiB RAM -> OOM**). Even `k = 1` over `N = 10,000` commits allocates 50,000,000 entries (~5+ GiB RAM).
    - **Frontier Disk Blowup (`O(N²)` file, `O(N³)` cumulative I/O):** Each commit has a distinct `open_claims` set, so `Frontier::publish` appends `N` progressively larger `Vec<SealedClaim>` sets (`claim_sets` is strictly append-only with no cap or GC). `.git/bolt-frontier/manifest` grows quadratically and is completely re-read, hashed, re-encoded, and rewritten on every hook invocation.
    - **Multi-ref `VerifySession` & `may_contain_oid` Amplification:** For `R` refs (or `standalone()` calls) in one session, every `walk()` clones, merges, reconciles, and subtracts the full `cache.pending` + `cache.prior_claims` (`O(R · N · k)`), and `Frontier::may_contain_oid` executes `File::open` + binary-search seeks on every pack `.idx` for every unresolved OID without caching open handles (`O(claims × packs)` syscalls).

- **Impact:**
  - Single-command OOM crash during `git clone`/`git fetch`/`git bolt verify`/`fsck`; persistent repo-local disk & hook-latency degradation via multi-hundred-MiB/GiB `.git/bolt-frontier/manifest`. Also affects legitimate long-lived monorepos with frequently updated submodules!

- **Fix Nuances & Design Trade-offs:**
  - *Why per-commit `open_claims` exists:* So that hitting a Frontier cut at commit `C` still surfaces all ancestral unresolved claims (`g=` or copied records) without re-walking behind `C` (preserving order-independent cross-ref conflict detection).
  - *Naive fix pitfall:* Capping `open_claims` and rejecting commits above the cap would let an attacker poison-pill legitimate repos or break real monorepos with >10k submodule bumps; dropping ancestral `g=` claims breaks cross-ref conflict detection for historical submodule commits.
  - *Recommended options to discuss:*
    1. **Persistent / structural sharing (DAG of deltas, not flat clones):** Represent `open_claims` in RAM and in Frontier `claim_sets` as an immutable parent-linked delta chain or persistent HAMT/chunked structure (`parent_claims_id + added_claims`), turning `O(N²·k)` RAM and disk into **`O(N·k)`** while keeping exact semantics!
    2. **Frontier cut suppression above a claim-set budget:** Keep `Frontier` disposable — if total serialized `claim_sets` exceeds a bounded cap (e.g., 16 MiB), stop publishing new commit cuts with large claim sets (or only retain `open_claims` on checkpoint/tip commits rather than every intermediate commit in `cache.commits`, since only commits that become Frontier cuts need ancestral snapshots).
    3. **Fix `VerifySession` per-ref cloning & `may_contain_oid`:** Avoid cloning the entire cumulative `cache.pending` on every `walk()` (track per-walk delta and merge into `cache.pending` only on accept), and reuse `Sources::Loaded` / cached `File` handles in `may_contain_oid`.

---

#### [A02-02] `High` — `Bypass`
**Racy-Window and Windows Packfile / `.idx` / `multi-pack-index` Verification Bypass in `Frontier`**

- **Location:** `src/cache/frontier.rs` — `Cutoff::stable` (lines 55–68), `Seal::capture` (lines 192–254), `Seal::still_same` (lines 256–265), `pack_mapping` (lines 166–190):
  ```rust
  #[cfg(not(unix))]
  {
      // Windows lacks kernel-enforced ChangeTime + stable inode identity in std::fs::Metadata,
      // so always require a byte-witness check on non-Unix platforms (matching BlobCache).
      let _ = fp;
      false
  }
  ```
  ```rust
  // Seal::capture (lines 194-216):
  if let Some(prior) = old
      && (mapping != prior.mapping
          || prior.packs.iter().any(|(p, _)| !files.packs.iter().any(|live| live.hash == p.hash && live.idx_fp == p.idx_fp))
          || prior.loose.keys().any(|k| !files.loose.contains_key(k)))
  {
      return None;
  }
  ...
  let digest = match prev {
      None => None,
      Some((p, d)) if *p == id => *d, // <-- NEVER checks old.cutoff.stable(p.pack_fp) or p.idx_fp!
      ...
  ```
  ```rust
  // Seal::still_same (lines 256-265):
  fn still_same(&self, common: &Path, files: &StoreFiles) -> bool {
      let mut budget = MAX_RECENT_BYTES;
      pack_mapping(common) == Some(self.mapping)
          && self.packs.iter().map(|(p, _)| p).eq(&files.packs) // <-- NEVER checks cutoff.stable or witness for packs/.idx!
          && files.loose.len() == self.loose.len()
          && self.loose.iter().all(|(oid, &(fp, digest))| {
              files.loose.get(oid) == Some(&fp)
                  && (self.cutoff.stable(fp) || (digest.is_some() && witness(&loose_path(common, oid), fp, &mut budget) == digest))
          })
  }
  ```

- **Attacker Model & Trigger:**
  - `Cutoff` is specifically designed to close racy-git same-tick file modifications on Unix and to compensate for the absence of kernel `ctime`/inode identity on Windows (`Cutoff::stable` always returns `false` on Windows).
  - While `Seal` rigorously enforces `cutoff.stable(fp)` + mandatory byte `witness()` for **loose objects**, it **never checks `cutoff.stable(...)` and never witnesses unchanged-fingerprint `.pack` files, `.idx` files, or `multi-pack-index` / `multi-pack-index.d/*` files** in either `Seal::capture` or `Seal::still_same`.
  - **Trigger 1 (Windows — no timing race needed):** After hook run #1 publishes `bolt-frontier/manifest`, a local attacker/script overwrites bytes inside a `.pack`, `.idx`, or `multi-pack-index` keeping the same size and mtime (or within NTFS/FAT mtime granularity / `SetFileTime`). On hook run #2, `*p == id` is `true`, so `Seal::capture` and `Seal::still_same` skip byte witnessing entirely and trust the Frontier cut!
  - **Trigger 2 (Unix — racy-git same-tick window):** On coarse-timestamp filesystems (ext3, FAT, HFS+, NFS, FUSE, container overlayfs) or within the same kernel timestamp tick as `Cutoff::capture`, a `.pack`, `.idx`, or `multi-pack-index` written in the same tick can be modified in-place with identical `(dev, ino, size, mtime, ctime)`; `Seal` never requires a byte witness and serves stale cached `Fact`s.

- **Impact:**
  - Verification bypass for packed Git objects on Windows and within racy filesystem windows on Unix: tampered packed commits/trees/blobs resolve to previously cached `Verified` `Fact`s during hooks, potentially allowing tampered commits to pass hooks and be committed into the user's **global Notebook**.

- **Fix Nuances & Design Trade-offs:**
  - *Trade-off:* Re-hashing multi-GiB `.pack` files on every hook run on Windows (where `Cutoff::stable` is always `false`) would stall large repos — which is why `MAX_PACK_WITNESS_BYTES = 64 MiB` exists.
  - *Recommended options to discuss:*
    1. **Fail closed for unstable packs without a witness (exact parity with loose objects):** Require `t.stable(p.pack_fp) && t.stable(p.idx_fp)` (and `t.stable(midx_fp)` for `multi-pack-index`) to skip byte witnessing. If unstable:
       - If within `MAX_PACK_WITNESS_BYTES`, require and re-verify a byte `witness()` for both `.pack` and `.idx` (and `multi-pack-index`).
       - If larger than `MAX_PACK_WITNESS_BYTES` and unstable (e.g., all large packs on Windows, or freshly written large packs on Unix before one filesystem tick elapses), **refuse Frontier reuse** (`return None` -> fall back to full verification) rather than trusting an unverified fingerprint!
    2. **Windows-specific alternative:** On Windows, use `GetFileInformationByHandleEx(FileBasicInfo)` (`ChangeTime` + `FileIdInfo`) instead of `std::fs::Metadata` so `Cutoff::stable` can genuinely become `true` on NTFS once a tick elapses, allowing Frontier acceleration on large Windows repos without weakening security.

---

#### [A02-03] `High` — `DoS-CPU`
**Parallel Prefetcher Stage 2c `O(MAX_TREE_DEPTH × M)` Tree Re-Fetch & Re-Parse Amplification DoS**

- **Location:** `src/chain/parallel.rs` — `prefetch_cold_history`, Stage 2a (lines 370–448) and Stage 2c (lines 480–604):
  ```rust
  // Stage 2a: all root_trees enter levels[0] and seen_trees together:
  for t in root_trees {
      ...
      } else if seen_trees.insert(t) {
          frontier.push(t);
      }
  }
  ...
  // Stage 2c: retries ALL unresolved trees via git cat-file --batch on every pass:
  while !deferred.is_empty() {
      let (done, retry) = hash_tree_wave(&mut workers, &deferred, &blob_digests, &tree_memos);
      if done.is_empty() {
          break;
      }
      for (oid, memo) in done {
          tree_memos.insert(oid, TreeMemo::Computed(memo));
      }
      deferred = retry;
  }
  ```

- **Attacker Model & Trigger:**
  - An upstream attacker crafts a small, **completely valid** repository (`>= 256` commits, < 5 MiB packfile):
    1. A chain of `D = MAX_TREE_DEPTH` tiny trees `T_0 -> T_1 -> ... -> T_{D-1}`, where each `T_k` is also the root tree of a commit `C_k`. Because all `T_k` appear in `root_trees`, Stage 2a places **every** `T_k` into `levels[0]` (and `seen_trees`), so `levels` has depth 1.
    2. `M` commits (e.g., 5,000 delta-compressed commits) whose root trees `U_1..U_M` are each large (~100 KiB–1 MiB of entries, differing by 1 entry so delta-compression keeps the packfile tiny) and whose **lexicographically last** entry (`zzz`) points to `T_0`.
  - In Stage 2c, `levels.pop()` resolves only `T_{D-1}` and defers `T_0..T_{D-2}` + all `U_1..U_M`.
  - `while !deferred.is_empty()` then executes `D` sequential iterations. In **every** iteration, one tree (`T_{D-1-iter}`) completes so `done` is non-empty, forcing **all `M` large trees `U_1..U_M`** to be re-fetched over `git cat-file --batch` pipes, re-decompressed by Git, re-parsed (`parse_git_tree_oid`), re-validated (`validate_sorted_unique`), and converted into `canon` up to entry `zzz` before failing `missing_child_tree` and re-entering `retry`.
  - Total work is `O(MAX_TREE_DEPTH × M × |U|)` — an amplification factor of `MAX_TREE_DEPTH` (hundreds to thousands of times) on top of Git pack delta compression (hundreds of GiB of decompression/IPC/parsing from a few-MiB repo!).

- **Impact:**
  - Severe CPU and IPC DoS during `git clone`, `git fetch`, or `git bolt verify` on any uncached cold walk (`Demand::Full`, `>= 256` commits), saturating up to 32 cores for minutes/hours from a tiny repo.

- **Fix Nuances & Design Trade-offs:**
  - *Why `deferred` exists:* Because a tree discovered at a shallow level in one commit can also be a child of a tree at the same or shallower level in another commit, BFS discovery depth does not guarantee topological bottom-up order.
  - *Recommended options to discuss:*
    1. **True topological sort from Stage 2a edges (Kahn's algorithm):** Stage 2a already parses every tree once! Recording `(parent_tree -> child_trees)` adjacency (or in-degree counts) during Stage 2a lets Stage 2c schedule waves in exact topological order (leaves first, then trees whose remaining child count hits 0). Every tree is hashed **at most once** (`O(V + E)`), eliminating `deferred` retries entirely!
    2. **Memory trade-off of Option 1:** Storing the tree-edge graph costs ~36 bytes per unique `(parent, child)` tree edge (typically small compared to `tree_memos`, and can be capped: if edges exceed a budget, fall back to a bounded number of `deferred` passes — e.g. `MAX_DEFERRED_PASSES = 4` — letting sequential `walk.rs` finish any remaining uncached trees in `O(1)` passes!).

---

#### [A02-04] `High` — `Sabotage`
**Cross-Ref Unverified `g=` Submodule Assertion Poison-Pill Can Frame `main` as `DigestMismatch` (Exit 2) and Brick Multi-Ref `fetch` / `fsck`**

- **Location:**
  - `src/chain/verify/walk.rs` — `walk` (lines 241–244, 321–329, 361–365)
  - `src/chain/verify.rs` — `VerifySession` (lines 222–228) and `inspect_tip` (lines 396–416):
    ```rust
    if let Err(e) = walk(repo, ctx, tip, cache, allow_shallow, demand, &mut scratch) {
        let unknown = std::mem::take(&mut scratch.tip_unknown);
        return Ok(scratch.fail_report(*tip, chain_err_to_status(e)?, unknown));
    }
    ...
    if !report.status.is_failure() {
        scratch.accept(cache);
    }
    ```

- **Attacker Model & Trigger:**
  - Any contributor who can push a branch or open a PR on a repository using submodules (e.g., `refs/heads/aaa-pr`, `refs/pull/1/head`, or any ref inspected in the same `VerifySession` as `main`) crafts a single commit with a valid `bolt-links` header asserting `g=<legit_submodule_oid>=<BOGUS_B31>` (where `<legit_submodule_oid>` is a submodule commit OID asserted on `main` as `<REAL_B31>`).
  - Because `g=` assertions are not independently verified against the submodule during the superproject walk, and `<legit_submodule_oid>` does not exist in the superproject's object store, `observations.reconcile(...)` cannot disprove `<BOGUS_B31>`.
  - **Failure chain:**
    1. **False Framing of `main`:** When `VerifySession` checks refs in order and inspects the attacker's branch first (e.g., lexicographically before `main`), the attacker's branch **passes with `CommitmentStatus::Verified`**, and `scratch.accept(cache)` writes `<legit_submodule_oid> -> BOGUS_B31` into `cache.pending`. When `main` is verified next, `observations.add` hits the conflict and reports **`main` as `CommitmentStatus::DigestMismatch` (tampering alarm / exit 2)** while the attacker's branch was reported `Verified`.
    2. **Multi-ref Fetch / `fsck` Brick:** Even if `main` is checked first, the shared `VerifySession` fails the batch with a hard `DigestMismatch`, blocking `git fetch` (e.g., fetching all remote refs/PRs) and `git bolt fsck`.
    3. **Permanent Ancestral Poison-Pill:** If a mistaken or malicious `g=` assertion is ever merged into history, `open_claims` carries it into all descendants forever; any later accurate stamp of that submodule OID permanently triggers `DigestMismatch`.

- **Impact:**
  - Single-repo sabotage: an unprivileged PR/branch author can trigger false exit-2 tampering alarms naming `main` and block `git fetch`/`git bolt fsck` for all downstream users without forging any hash or compromising `main`.

- **Fix Nuances & Design Trade-offs:**
  - *Why cross-ref observation merging exists:* To detect genuine equivocation (two signed/stamped commits asserting conflicting `b31` IDs for the same Git OID, which would imply either a SHA-1/SHA-256 collision or a lying `g=` assertion).
  - *Trade-off:* Completely disabling cross-ref `g=` conflict checks would allow two branches in the same repo to silently disagree on a submodule's BLAKE3 digest. Conversely, treating an unverified `g=` conflict from an untrusted branch as an immediate exit-2 tampering failure on `main` hands any PR author a trivial alarm-fatigue / DoS weapon.
  - *Recommended options to discuss:*
    1. **Never frame the second ref alone:** Record the provenance `(ref_name, commit_oid)` of *both* conflicting claims in the error report (`conflict between commit A on ref X and commit B on ref Y`) so `main` is never falsely blamed as the sole tampered ref.
    2. **Isolate untrusted/independent refs vs. ancestry conflicts:** Distinguish intra-ancestry conflicts (hard error on that ref) from cross-ref `g=` conflicts (report as a conflict warning/error scoped to the conflicting pair without poisoning unrelated refs' individual `VerifyReportOid` verdicts, or allow checking out the submodule to prove which claim is true!).
    3. **Do not persist unverified `g=` conflicts from an unpinned/untrusted PR ref to poison later refs in the same session** when callers inspect refs independently (e.g. `fsck` reporting per-ref status).

---

#### [A02-05] `High` — `DoS-Memory`
**Unbounded Memory Amplification in `probe_cold_depth` + `prefetch_cold_history` (Bypassing `walk.rs`'s `Body` Cap + `32 × 256 MiB` Worker Delta Caches)**

- **Location:**
  - `src/chain/parallel.rs` — `MAX_CACHED_COMMIT_BYTES` (line 36), `BatchWorker::spawn` (line 59), `probe_cold_depth` (lines 166–198), `prefetch_cold_history` (lines 242–360):
    ```rust
    const MAX_CACHED_COMMIT_BYTES: usize = 1024 * 1024 * 1024;
    ...
    cmd.args(["-c", "core.deltaBaseCacheLimit=256m", "cat-file", "--batch"])
    ...
    let mut probed = Vec::with_capacity(PARALLEL_THRESHOLD);
    let mut cur = *tip;
    for _ in 0..PARALLEL_THRESHOLD {
        ...
        let Ok((ObjKind::Commit, raw)) = repo.read_object_oid(&cur) else { ... };
        ...
        probed.push((cur, raw));
    ```
  - `src/chain/verify/walk.rs` — `walk` (lines 234–239)

- **Attacker Model & Trigger:**
  - `walk.rs` carefully bounds retained raw commit bodies across the entire DFS stack to `1 × MAX_METADATA_OBJECT_BYTES` (`room`), spilling excess commits to `Body::Reload`.
  - However, `walk.rs` unconditionally calls `prefetch_cold_history` before parsing `tip`:
    1. **`probe_cold_depth` completely bypasses both `room` and `MAX_CACHED_COMMIT_BYTES`:** It eagerly retains up to `256` full raw commit objects (`256 × MAX_METADATA_OBJECT_BYTES` RAM!) in `probed`, returning them in a `HashMap` held across the entire walk — even for small repos with `< 256` commits where parallel prefetch never activates! (Additionally, `probe_cold_depth` has no visited-OID set, so a corrupted local loose commit with a self-parent loop allocates 256 copies of the same giant commit.) Because padded/repetitive commit messages compress >1000× in a Git packfile, a **< 1 MiB packfile** can allocate **multiple GiB of RAM** immediately.
    2. **Parallel worker memory multiplication:** When `>= 256` commits are present on a multi-core host (up to `MAX_WORKERS = 32`), `prefetch_cold_history` keeps all 32 `git cat-file --batch` subprocesses alive through Stage 2c with `core.deltaBaseCacheLimit=256m` each (**up to 8 GiB** of child delta caches), while the Rust process simultaneously holds `probed_commits` + up to **`1 GiB`** (`MAX_CACHED_COMMIT_BYTES`) of raw commits + up to `32 × MAX_PREFETCH_OBJECT_BYTES` (and ~3–4× during canonical tree encoding in Stage 2c) in worker threads.
    3. **Pre-validation prefetch amplification:** `prefetch_cold_history` hashes every blob and tree in history *before* `walk.rs` validates `tip`'s `bolt-*` headers — so a repo whose `tip` is blatantly malformed still forces full multi-worker decompression and hashing of the entire history (including huge zero-compressed blobs) before failing immediately on `tip`.

- **Impact:**
  - Trivial OOM kill (container/CI runner/workstation) from a tiny (< 5 MiB) malicious packfile during `git clone`/`git fetch`/`git bolt verify`.

- **Fix Nuances & Design Trade-offs:**
  - *Trade-off:* Large `core.deltaBaseCacheLimit` and retaining commit bodies in RAM meaningfully accelerate cold verification of `torvalds/linux`-scale repos on high-RAM workstations; overly tiny caps hurt throughput on multi-million-commit repos.
  - *Recommended options to discuss:*
    1. **Bound `probe_cold_depth` by bytes (e.g., `MAX_METADATA_OBJECT_BYTES`) and add a `seen` set:** Once retained bytes hit the budget, continue probing depth without retaining `raw` (or drop `raw` after parsing `(tree, parents)`).
    2. **Scale `core.deltaBaseCacheLimit` and `MAX_CACHED_COMMIT_BYTES` inversely with worker count / available RAM:** Instead of fixed `256m × 32 = 8 GiB`, compute a total delta-cache budget (e.g., `total_delta_budget / n_workers`, clamped to `[16m, 128m]`), and cap `MAX_CACHED_COMMIT_BYTES` conservatively (e.g., 128–256 MiB, or configurable via env/config) — and drop `workers` before `walk.rs` starts (already done) while ensuring `probed_commits` counts against the same budget.
    3. **Validate `tip` before prefetching:** Parse `tip` with `parse_commit_detailed` before launching `prefetch_cold_history` so immediately malformed tips fail in <1 ms without spawning workers.

---

#### [A02-06] `Medium` — `Bypass`
**Unauthenticated `.git/bolt-frontier/manifest` Enables Verification Bypass Under `Scope::Storage` From Repo-Scoped Write Access (Sandboxed Builds / Devcontainers)**

- **Location:** `src/cache/frontier.rs` — `Frontier::load` (lines 384–414), `Frontier::open` (lines 416–455):
  ```rust
  let (body, sum) = bytes.split_at(bytes.len().checked_sub(32)?);
  if hash_with_context_key(CONTEXT, body).as_slice() != sum {
      return None;
  }
  ...
  if reuse
      && let Some((old, mark, catalog, claim_sets)) = Self::load(common, fmt)
      && (scope == super::Scope::Storage || mark.is_some())
      && let Some((seal, sources)) = Seal::capture(common, &files, cutoff, Some(&old))
  ```

- **Attacker Model & Trigger:**
  - Consider a developer or CI pipeline using **global `git-bolt` hooks** (`core.hooksPath` outside the repo, so repo `.git/hooks` is ignored) who runs builds/tests of an untrusted cloned repo inside a sandbox/container mounting only the repository (e.g., Docker/VS Code Dev Container/CI step with write access to `.git`, but **no** access to host `~/.gitconfig` or `~/.local/share/git-bolt`).
  - Because `.git/bolt-frontier/manifest` and its catalog shards reside inside the repo's `.git` directory and are protected only by an unkeyed public BLAKE3 hash (`CONTEXT` is a compile-time constant) plus `canonicalize(common)` (which matches whenever the container mounts at the same path or the host path is predictable), the sandboxed malicious build script can forge `.git/bolt-frontier/manifest` with matching `Seal` fingerprints and arbitrary `Fact::Named`/`Fact::Carrying`/`Fact::Blob`/`Fact::Tree` entries (e.g., claiming a tampered commit is `Verified` with a victim commit's pinned `b31` digest).
  - Under `Scope::Storage` (Notebook disabled or storage-scoped verification), `Frontier::open` accepts `mark == None` and trusts the forged cuts without verifying the tampered objects.
  - *(Mitigating nuance: Under `Scope::Notebook`, `mark.is_some()` binds the manifest to the host Notebook's physical-state digest, which a repo-only sandbox cannot read.)*

- **Impact:**
  - Full verification bypass for host `Scope::Storage` hook operations after running untrusted code in a repo-scoped sandbox.

- **Fix Nuances & Design Trade-offs:**
  - *Trade-off:* Storing Frontier inside `.git/bolt-frontier` keeps cleanup automatic when a repo is deleted (`rm -rf repo`), whereas moving it under `~/.cache/git-bolt/frontier/<repo-id>` can accumulate stale cache files over time unless pruned.
  - *Recommended options to discuss:*
    1. **Move Frontier out of `.git/`** to a user-private cache directory (`~/.cache/git-bolt/frontier/` or alongside `~/.local/share/git-bolt/`), completely removing it from any repo-mounted sandbox's write boundary.
    2. **Or MAC-authenticate `.git/bolt-frontier/manifest`** with a per-user secret key stored in `~/.local/share/git-bolt/` (outside `.git/`), so a repo-only sandbox cannot forge a valid Frontier manifest even under `Scope::Storage`.

---

#### [A02-07] `Medium` — `DoS-CPU`
**Quadratic `O(N × T)` Overlay Tree Re-Hashing DoS on Commits Carrying Gitlink Maps (`bolt-links g=` / `bolt-gitlink`)**

- **Location:** `src/chain/verify/walk.rs` — `walk` (lines 299–319):
  ```rust
  // The Notebook key has no overlay slot. Only the bare tree is memoized.
  let bare = compute_tree_digest_with_lookup(repo, ctx, &parsed.tree, GitlinkLookup::Empty, cache)?;
  let legacy_map = parsed.class.legacy_gitlinks().unwrap_or(&empty);
  let (d1, cov) =
      if legacy_map.is_empty() { bare } else { compute_tree_digest_with_lookup(repo, ctx, &parsed.tree, GitlinkLookup::H1(legacy_map), cache)? };
  let tree_cov = match select_tree_map(&records, parsed.tree) {
      SelectedTreeMap::None => TreeCoverage::Uncovered { digest: B31Digest::from_bytes(bare.0), submodules: bare.1 },
      SelectedTreeMap::Named(map) => {
          let (d, b31_cov) =
              if map.is_empty() { bare } else { compute_tree_digest_with_lookup(repo, ctx, &parsed.tree, GitlinkLookup::B31(map), cache)? };
          TreeCoverage::Verified { digest: Some(B31Digest::from_bytes(d)), submodules: b31_cov }
      }
      SelectedTreeMap::Ambiguous => TreeCoverage::Ambiguous,
  };
  ```

- **Attacker Model & Trigger:**
  - An upstream attacker crafts a small packfile with:
    - A shared tree structure of `T` unique subtrees (e.g., `T = 10,000` subtrees, each transitively referencing a leaf directory containing 1 gitlink entry `160000`, so every subtree has `legacy_gitlinks > 0`).
    - `N` commits (e.g., `N = 2,000`), each changing 1 tiny file at the root while sharing all `T` subtrees, and each carrying a `bolt-links` header with a `g=` mapping for that gitlink (even the exact same `g=` mapping across all `N` commits!).
  - Because `DigestCache` only memoizes bare trees ("no overlay slot") and `parallel.rs` only pre-hashes bare trees, every single commit invokes `compute_tree_digest_with_lookup(..., GitlinkLookup::B31(map), cache)` (and/or `GitlinkLookup::H1(legacy_map)`), re-reading, re-parsing, and re-hashing all `T` subtrees that contain a gitlink on **every commit** -> **`O(N × T)`** (`20,000,000` tree hashes from a tiny packfile).
  - Additionally, `walk.rs` does not short-circuit on `bare.1.legacy_gitlinks == 0` before entering the overlay call (for commits carrying non-empty `g=` maps over gitlink-free trees).

- **Impact:**
  - Severe CPU DoS during verification of crafted or submodule-heavy repositories; bypasses both `DigestCache` tree memoization and `parallel.rs` acceleration.

- **Fix Nuances & Design Trade-offs:**
  - *Trade-off:* Full overlay memoization across arbitrary distinct maps could grow RAM if every commit uses a different `g=` map.
  - *Recommended options to discuss:*
    1. **Short-circuit in `walk.rs`:** If `bare.1.legacy_gitlinks == 0`, skip the overlay call completely (`bare` is mathematically identical).
    2. **Session-scoped overlay tree cache keyed by `(tree_oid, overlay_fingerprint)` (bounded LRU):** Hash the effective `(gitlink_oid, digest)` map (or key by `(tree_oid, map_id)` for the active session) with a bounded LRU cache (e.g., 64k entries). When `N` commits share the same submodule state (both the common legitimate case and the attacker's repeated-map case), `O(N × T)` drops immediately to `O(N + T)`.

---

#### [A02-08] `Medium` — `DoS-Memory`
**Unbounded DFS Stack & `Pending` Frame Memory via Multi-Parent Octopus Commits & `open_records`**

- **Location:** `src/chain/verify/walk.rs` — `Pending` (lines 64–72) and `walk` (lines 351–356):
  ```rust
  struct Pending {
      parents: Vec<GitOid>,
      graft: bool,
      measure: Option<(Body, B3Digest)>,
      expected_h1: Option<Vec<B3Digest>>,
      open_records: Vec<LinkRecord>,
      info: Option<VerifiedCommitInfo>,
  }
  ```
  ```rust
  let pos = stack.len();
  stack.push((oid, Step::Enter(next)));
  if !is_graft {
      stack.extend(parsed.parents.iter().rev().map(|&p| (p, Step::Enter(next))));
  }
  ```

- **Attacker Model & Trigger:**
  - An upstream attacker crafts a chain of `N` commits (e.g., `N = 5,000`), where each commit `C_i` has:
    - **Sub-vector 8a (Octopus parent fan-out):** `P` parent lines (e.g., `P = 10,000` parents — either referencing earlier commits or repeating the same parent OIDs, which delta/zlib-compress to a tiny packfile). Because `walk` pushes all `P` parents onto `stack` without skipping already-cached OIDs or deduplicating per commit, while all `N` ancestor frames stay open on `stack`, `stack` grows to `O(N × P)` entries (`50,000,000` entries -> multi-GiB RAM!), alongside `N × P` entries in `Pending.parents`, `Pending.expected_h1`, and `info.links.parents`.
    - **Sub-vector 8b (`open_records` bypasses `Body` budget):** `Body::save` spills `parsed.raw` to `Body::Reload` once `room` (`MAX_METADATA_OBJECT_BYTES`) is exhausted, but `Pending.open_records` retains the parsed `Vec<LinkRecord>` (larger in memory than the raw header!) for every pending commit on the DFS stack simultaneously with zero byte cap.

- **Impact:**
  - OOM crash during single-repo verification from a small delta-compressed packfile.

- **Fix Nuances & Design Trade-offs:**
  - *Trade-off:* Git permits multi-parent octopus merges (and historically some repos have duplicate parent headers, which must preserve exact parent order/multiplicity for `b31`/`H1` canonical commit hashing).
  - *Recommended options to discuss:*
    1. **Deduplicate & pre-filter `stack.extend`:** Push each unique uncached parent OID onto `stack` at most once (while keeping `Pending.parents` intact for ordered digest construction), or replace eager parent pushing with an iterator index (`next_parent: usize`) inside each pending frame so `stack` has at most `O(depth)` entries instead of `O(depth × P)`!
    2. **Account for `open_records` (or reload from `Body` on exit):** Re-extract `open_records` during `Pending::finish` from `raw` (already loaded by `body.read(...)`!) instead of keeping parsed `LinkRecord`s on every pending stack frame.

---

#### [A02-09] `Low` — `DoS-CPU`
**Uncached & Un-Deduplicated Submodule Re-Verification and Frozen-V3 (`H3`) Pin Re-Walks**

- **Location:**
  - `src/chain/verify.rs` — `verify_submodules_for_commit` (lines 487–575):
    ```rust
    walk_checked_out_gitlinks(repo, &parsed.tree, &mut scan_cache, |gitlink_oid, child_path, open_sub| {
        ...
        if is_b31 {
            match verify_commit_b31_with_pin(&mut sub_repo, ctx, &gitlink_oid, allow_shallow) { ... }
        } else {
            let sub_rep = verify_commit_chain_oid(&mut sub_repo, ctx, &gitlink_oid, None, allow_shallow, true)?;
        }
    ```
  - `src/chain/verify.rs` — `VerifySession::anchored_tree_for` (lines 257–269) and `verify_ref_commit_in_session` (lines 690–701):
    ```rust
    crate::hex::TreeDigestPin::H3(_) => super::legacy_v3::compute_commit_tree_v3_frozen(repo, ctx, oid).map(|h| *h.as_bytes()),
    ...
    let frozen = super::legacy_v3::verify_commit_v3_frozen(repo, ctx, commit_oid, session.allow_shallow)...
    ```

- **Attacker Model & Trigger:**
  - **Sub-vector 9a (Submodules):** A malicious superproject `.gitmodules` + tree references the same large submodule repository (or `url = .`) at `K` checked-out paths. `verify_submodules_for_commit` creates a brand-new `VerifySession::new(allow_shallow)` inside `verify_commit_b31_with_pin`/`verify_commit_chain_oid` for every path, performing `K` full cold verifications from roots (and spawning up to 32 workers each time) with no deduplication by `(sub_repo.common_dir, gitlink_oid)`.
  - **Sub-vector 9b (Frozen v3 pins):** A hostile remote advertises `R` refs/tags pinned with frozen v3 (`+b3-<v0-...>` / `H3`) over a deep commit history of `N` commits. Because `verify_commit_v3_frozen` and `compute_commit_tree_v3_frozen` do not share `session.cache`, verifying `R` refs performs `O(R × N)` uncached work.

- **Impact:**
  - CPU amplification during `git bolt verify` with checked-out submodules or multi-ref verification of frozen-v3 pinned refs.

- **Fix Nuances & Design Trade-offs:**
  - *Recommended options to discuss:*
    1. **Per-`common_dir` session map in `verify_submodules_for_commit`:** Keep a `HashMap<PathBuf, VerifySession>` (keyed by canonical `sub_repo.common_dir`) across the `walk_checked_out_gitlinks` callback so repeated checkouts/paths sharing the same submodule object store reuse verified commit/tree memos.
    2. **Pass a frozen-v3 cache on `VerifySession` (lazy-allocated):** Only allocates when an `H3` pin is actually encountered, turning `O(R × N)` back to `O(R + N)` with zero overhead for `b31`-only repos.

---

#### [A02-10] `Low` — `DoS-Memory`
**Frontier Manifest Pre-Allocation Amplification (`decode_claim_sets`) & Unchecked `usize` Arithmetic (`Sources::validate`)**

- **Location:** `src/cache/frontier.rs`:
  - `decode_claim_sets` (lines 364–379):
    ```rust
    let count = r.count_bounded(4)?;
    let mut sets = Vec::with_capacity(count);
    for _ in 0..count {
        let len = r.count_bounded(1 + fmt.oid_len() * 2 + 32)?;
        ...
        let mut set = Vec::with_capacity(len);
    ```
  - `Sources::validate` (lines 314–315):
    ```rust
    let incoming: usize = new.clone().map(|id| (id.idx_fp.size.saturating_sub(1032) / 28) as usize).sum();
    if (incoming + additions.len()).saturating_mul(old.packs.len()) <= MAX_SPARSE_PROBES && incoming <= MAX_SPARSE_PROBES {
    ```

- **Attacker Model & Trigger:**
  - **Pre-allocation amplification:** In `decode_claim_sets`, each non-empty `Vec<SealedClaim>` requires at least `4 + 1 + 2 * fmt.oid_len() + 32` serialized bytes (`77` B for SHA-1, `101` B for SHA-256), not `4` B. Using `count_bounded(4)` lets a crafted `.git/bolt-frontier/manifest` request `Vec::with_capacity(file_len / 4)` (`24 B/slot` on 64-bit -> **6× amplification** using abort-on-OOM `with_capacity` instead of `try_reserve_exact`) before validating even one element.
  - **Unchecked `usize` cast/addition:** In `Sources::validate`, `as usize` truncates on 32-bit targets, and `.sum()` / `incoming + additions.len()` can panic in debug builds or wrap in release builds on extreme values (bypassing the `<= MAX_SPARSE_PROBES` guard).

- **Impact:**
  - Abort/OOM panic on crafted local Frontier manifests; defensive integer-safety gap on 32-bit / extreme inputs.

- **Fix Nuances & Design Trade-offs:**
  - Simple, zero-trade-off hardening: pass `4 + 1 + fmt.oid_len() * 2 + 32` to `count_bounded` in `decode_claim_sets`, use `try_reserve_exact` (returning `None` on allocation failure so Frontier fails closed to a fresh walk), and replace `as usize` / `.sum()` / `+` in `Sources::validate` with `usize::try_from(...).unwrap_or(usize::MAX)` and `saturating_add` (`try_fold`).