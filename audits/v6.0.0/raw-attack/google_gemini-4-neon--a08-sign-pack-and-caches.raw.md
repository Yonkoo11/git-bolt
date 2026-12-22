### Audit Summary — Partition `a08-sign-pack-and-caches`

Audited all 6 files in this partition (`src/sign.rs`, `src/cache.rs`, `src/cache/copies.rs`, `src/cache/catalog.rs`, `src/chain/cache.rs`, `src/notebook/continuity.rs`).

- **`src/sign.rs`** and **`src/cache/copies.rs`** withstood adversarial analysis well: wire parsers are bounded and non-panicking, `GIT_*` environment variables are scrubbed before spawning signers, GnuPG status checks reject multi-sig/expired/revoked states and enforce signer key equality, and `Copies::verify` caps pack views (`16`), pairs (`4096`), and decoded bytes (`64 MiB`).
- **6 concrete attack/DoS findings** were identified across `src/chain/cache.rs`, `src/cache/catalog.rs`, `src/cache.rs`, and `src/notebook/continuity.rs` — including a **Frontier multi-cut replay bypass**, an **upstream-triggerable Frontier `claim_sets` memory/disk/CPU bomb**, a **quadratic $O(P \cdot M \log K)$ pack disjointness CPU DoS**, an **unrecoverable OOM abort via sparse `.idx`/`alternates`/`grafts`**, and **cross-repository global Notebook lock starvation**.

---

### Finding 1 — `BOLT-A08-01`
- **Severity & Class**: `High` — `Bypass` (Frontier Multi-Cut Replay Verification Bypass)
- **Location**: `src/chain/cache.rs` — `DigestCache::absorb_prefetched`, interacting with `DigestCache::needs_replay`, `DigestCache::get_plain_tree_memo`, and `DigestCache::blob`:
  ```rust
  pub(super) fn absorb_prefetched(&mut self, blobs: HashMap<GitOid, BlobMemo>, trees: HashMap<GitOid, TreeMemo>) {
      if self.backing.is_some() {
          for oid in blobs.keys() {
              self.record_input(oid);
          }
          for oid in trees.keys() {
              self.record_input(oid);
          }
      }
      if self.blobs.is_empty() {
          self.blobs = blobs;
      } else {
          self.blobs.reserve(blobs.len());
          for (oid, memo) in blobs {
              // Never overwrite an already-recorded in-session entry with a Cut wrapper.
              self.blobs.entry(oid).or_insert(memo);
          }
      }
      if self.trees.is_empty() {
          self.trees = trees;
      } else {
          self.trees.reserve(trees.len());
          for (oid, memo) in trees {
              // Never overwrite an existing Computed memo with Cut or replace Some(digest) with None.
              match self.trees.get(&oid) {
                  Some(existing) if existing.memo().digest.is_some() => {}
                  _ if memo.memo().digest.is_some() => {
                      self.trees.insert(oid, memo);
                  }
                  None => {
                      self.trees.insert(oid, memo);
                  }
                  _ => {}
              }
          }
      }
  }
  ```
  and `needs_replay`:
  ```rust
  pub(crate) fn needs_replay(&self) -> bool {
      if !self.pending.is_empty() && (self.coverage_trial || self.used_frontier()) {
          return true;
      }
      if self.cuts_hit.len() > 1
          && !self.prior_claims.is_empty()
          && let Some(f) = &self.backing
          && f.used
      {
          return self.prior_claims.any_subject_in(|oid| f.may_contain_oid(oid));
      }
      false
  }
  ```
- **Attacker Model & Trigger**:
  An upstream adversary who controls fetched commits/trees exploits the exact multi-cut invariant that the v4.1.0-r2 audit patched in `cached_commit_ids` (see the regression test at the bottom of `src/chain/cache.rs`):
  1. `absorb_prefetched` explicitly accepts `BlobMemo::Cut` and `TreeMemo::Cut` wrappers (as reflected in its signature and comments), yet **never inserts absorbed `Cut` OIDs into `self.cuts_hit`** and **never sets `f.used = true`**.
  2. When verification subsequently calls `get_plain_tree_memo(&oid)` or `blob(&oid)`, both methods hit the pre-populated `self.trees` / `self.blobs` maps and return early without calling `self.lookup(oid)` or `self.cuts_hit.insert(*oid)`.
  3. Suppose a prior fetch sealed commit `A` (carrying an unresolved `SealedClaim::Tree` asserting a forged `b31` digest for tree `T`) and tree `T` into `bolt-frontier/`. On a subsequent fetch referencing both `A` and `T`, `load_cut(A)` inserts `A` into `self.cuts_hit` (`len == 1`) and populates `self.prior_claims`, while `T` is absorbed as `TreeMemo::Cut` via `absorb_prefetched` without being added to `self.cuts_hit`.
  4. `self.cuts_hit.len() > 1` evaluates to **`false`**, so `needs_replay()` returns **`false`** instead of triggering a full uncached replay. (Similarly, if prefetched `Cut`s were the only Frontier hits in a session with non-empty `self.pending` and the prefetcher did not set `self.backing.used`, `self.used_frontier()` also evaluates to `false`.)
- **Impact**: Single-repository verification bypass of the Lean L3 multi-cut replay invariant (`GitBolt.Frontier.needsReplay`) during hook-accelerated runs; forged cross-cut `bolt-links` claims can escape full-DAG verification and be sealed into the local cache. (Explicit audit commands `check`/`fsck`/`verify` bypass the cache.)
- **Fix Nuances & Design Trade-offs**:
  - Whenever `absorb_prefetched` actually stores a `BlobMemo::Cut` or `TreeMemo::Cut` into `self.blobs` / `self.trees`, insert `oid` into `self.cuts_hit` and mark `f.used = true` on `self.backing`.
  - Nuance: do **not** blindly mark `cuts_hit` for entries in `blobs`/`trees` that were discarded because `self.blobs`/`self.trees` already held a `Computed` entry (which would cause spurious full replays). Also, in the `trees` merge arm, consider whether replacing a `TreeMemo::Computed(digest: None)` with `TreeMemo::Cut(digest: Some(_))` is intentional — if so, it must also record `cuts_hit` and `f.used = true`.
  - Add a unit test mirroring `blob_cut_records_cuts_hit_and_persist_stamp_skips_when_needs_replay` for `absorb_prefetched`.

---

### Finding 2 — `BOLT-A08-02`
- **Severity & Class**: `High` — `DoS-Memory` / `DoS-CPU` / `DoS-Disk-Lock` (Upstream-Triggerable Frontier `claim_sets` Amplification, `SealedClaim::Tree` Cap Bypass, and Persistent Hook Thrashing)
- **Location**:
  - `src/chain/cache.rs` — `DigestCache::into_hook`:
    ```rust
    let mut claim_sets: Vec<Vec<SealedClaim>> = f.existing_claim_sets().to_vec();
    let mut claim_index: HashMap<Vec<SealedClaim>, u32> = claim_sets.iter().enumerate().map(|(i, s)| (s.clone(), (i + 1) as u32)).collect();

    const MAX_CLAIMS_PER_COMMIT_CACHE: usize = 4096;
    const MAX_TOTAL_SEALED_CLAIMS: usize = 250_000;
    let mut total_sealed_claims: usize = claim_sets.iter().map(Vec::len).sum();
    ```
  - `src/cache/catalog.rs` — `SealedClaim`:
    ```rust
    pub(crate) enum SealedClaim {
        Commit { id: GitOid, carrier: GitOid, is_gitlink: bool, digest: B31Digest },
        Tree { id: GitOid, carrier: GitOid, gitlinks: BTreeMap<GitOid, B31Digest>, digest: B31Digest },
    }
    ```
- **Attacker Model & Trigger**:
  An upstream Git repository or PR author supplies crafted `bolt-links` headers with unresolved claims (`g=` submodule assertions or copied v3 headers). Two compounding weaknesses allow severe resource amplification from a tiny packfile:
  1. **Unbounded `SealedClaim::Tree.gitlinks` bypasses both claim caps**: `into_hook` checks `sealed.len() > MAX_CLAIMS_PER_COMMIT_CACHE` and `total_sealed_claims.saturating_add(sealed.len()) <= MAX_TOTAL_SEALED_CLAIMS`, counting only outer `Vec<SealedClaim>` elements while completely ignoring `gitlinks.len()` inside `SealedClaim::Tree` and serialized byte size. A single `SealedClaim::Tree` with $G$ gitlinks counts as `1` claim while occupying `~52*G` B (SHA-1) or `~64*G` B (SHA-256) on disk and even more in heap `BTreeMap` nodes. 1,000 commits carrying unresolved tree claims with 1,000 gitlinks each is only 0.4% of `MAX_TOTAL_SEALED_CLAIMS` yet produces **52–64 MiB** of serialized claims (scaling arbitrarily to **gigabytes / OOM**).
  2. **$O(C^2)$ triangular amplification + append-only `claim_sets` + double-clone per hook**: Even using *only* `SealedClaim::Commit`, a linear chain of just **700 tiny commits** (< 150 KiB compressed packfile) where commit $k$ adds 1 distinct unresolved `g=` assertion causes commit $k$'s cumulative `open_claims` to contain $k$ items. All 700 commits have distinct `Vec<SealedClaim>` keys (0% deduplication), totaling $\sum_{k=1}^{700} k = 245,350$ claims (< `250,000`) — **~18–24 MiB** in the manifest (>120× amplification over the packfile). Because `claim_sets` is **never garbage-collected** when old `Catalog` runs rotate, **every subsequent local `git commit` / hook** decodes all 245,350 claims, clones them into `claim_sets`, clones and hashes them a *second* time into `claim_index` (~60–100 MiB RAM churn), and rewrites the entire 18–24 MiB manifest file to disk. If the manifest exceeds the loader's byte limit, `Frontier::open` fails on every run, causing permanent cache thrashing.
- **Impact**: Single-repository persistent CPU, RAM, and disk-write DoS (up to OOM or permanent Frontier cache thrashing) triggered purely by fetching an untrusted upstream history.
- **Fix Nuances & Design Trade-offs**:
  - **Byte/weight accounting**: Count `claim_weight(c) = match c { Commit => 1, Tree { gitlinks, .. } => 1 + gitlinks.len() }` and enforce an explicit **serialized byte budget** for `claim_sets` (e.g., 2–4 MiB total, 32–64 KiB per commit). Simply capping `Vec::len()` is insufficient as long as `SealedClaim::Tree` holds an unbounded `BTreeMap`.
  - **Skip `claim_index` when unused**: In `into_hook`, build `claim_index` lazily on the first commit that actually has non-empty `open_claims`! On incremental commits without open claims, this eliminates 100% of the double-clone and hashing overhead.
  - **Deduplication trade-off (for maintainer discussion)**:
    - *Option A (simple, fail-safe)*: Tighten total `claim_sets` byte cap (e.g., 2 MiB) and GC unreferenced `claim_sets` when runs rotate. Trade-off: repos with hundreds of distinct cumulative submodule assertions fall back to not caching those specific commits (still caching plain commits/trees/blobs).
    - *Option B (structural)*: Intern individual `SealedClaim`s in a flat deduplicated table and store per-commit `Vec<u32>` claim IDs (or parent-delta chains). Reduces the 700-commit triangular case from ~24 MiB to <1 MiB, at the cost of a slightly more complex manifest format.

---

### Finding 3 — `BOLT-A08-03`
- **Severity & Class**: `High` — `DoS-CPU` (Quadratic $O(P \cdot M \log K)$ Pack Disjointness Scan)
- **Location**: `src/cache.rs` — `ObjectIndex::check_locations`:
  ```rust
  fn check_locations<'a>(packs: &[PackInfo], mut loose: impl Iterator<Item = &'a GitOid>, mut repeat: impl FnMut(GitOid, GitOid, GitOid) -> bool) -> bool {
      let mut order: Vec<usize> = (0..packs.len()).collect();
      order.sort_unstable_by_key(|&i| packs[i].object_count());
      let loose_ok = loose.all(|oid| packs.iter().all(|p| !p.contains(oid)));
      if !loose_ok {
          return false;
      }
      for (pos, &i) in order.iter().enumerate() {
          let pi = &packs[i];
          let rest = &order[pos + 1..];
          if rest.is_empty() {
              continue;
          }
          for oid in pi.oids.iter() {
              for &j in rest {
                  let pj = &packs[j];
                  if pj.contains(&oid) && !repeat(pi.id.hash, pj.id.hash, oid) {
                      return false;
                  }
              }
          }
      }
      true
  }
  ```
- **Attacker Model & Trigger**:
  For $P$ disjoint packs of $K$ objects each ($M = P \cdot K$ total objects) and $L$ loose objects, `check_locations` executes $\frac{P - 1}{2} \cdot M$ binary searches across packs plus $L \cdot P$ binary searches for loose objects. Because disjoint packs produce zero hits, **no early exit is possible**:
  - A **malicious local repository** (or a CI/un-GC'd repo with `gc.auto=0` or repeated fetches from a hostile remote) containing `2,000` small disjoint packs × `1,000` objects each (2M objects total, ~56 MiB of `.idx` files) triggers **2 billion binary searches** (~6 billion 20-byte OID comparisons -> **30–120 seconds of 100% CPU freeze**) on every hook invocation that seals or re-seals the Frontier cache.
  - Even under stock Git defaults (`gc.autoPackLimit = 50`), 50 packs × 100,000 objects triggers **125 million binary searches** (~1.1 billion comparisons -> multi-second stall per seal).
- **Impact**: Severe CPU DoS freezing Git hooks in the affected repository.
- **Fix Nuances & Design Trade-offs**:
  - **Algorithmic replacement (strict win, zero false negatives)**: Every `PackInfo.oids` is *already* verified to be strictly ascending in `parse_sorted_oids`. Replace the pairwise binary-search loop with a single **$O((M + L) \log P)$ k-way merge** using a min-heap of size $P$ (+1 sorted cursor for loose OIDs). Every OID is visited once instead of $O(P)$ times (~200× faster at $P = 2000$), with identical duplicate-reporting semantics to `Copies::add`.
  - **Pack-count guard**: Additionally, if `packs.len()` exceeds a high threshold (e.g., `> 1024`), failing safe (`return None`, disabling the disposable Frontier cache until `git gc` runs) protects against extreme multi-pack layouts without affecting normal repositories.

---

### Finding 4 — `BOLT-A08-04`
- **Severity & Class**: `Medium` — `DoS-Memory` (Unrecoverable OOM Abort via Sparse/Crafted `.idx`, `alternates`, or `grafts` + 2× Peak RAM in `PackInfo::parse_v2`)
- **Location**: `src/cache.rs` — `PackInfo::parse_v2`, `parse_sorted_oids`, and `has_active_lines`:
  ```rust
  let n = usize::try_from(fanout[255]).ok()?;
  let oid_bytes_len = n.checked_mul(oid_len)?;
  let min_len = base_min_len.checked_add((n as u64).checked_mul((oid_len + 8) as u64)?)?;
  if len < min_len || !(len - min_len).is_multiple_of(8) {
      return None;
  }
  let mut oid_buf = vec![0u8; oid_bytes_len];
  file.read_exact(&mut oid_buf).ok()?;
  ```
  and in `parse_sorted_oids`:
  ```rust
  Some(chunks.to_vec())
  ```
  and in `has_active_lines`:
  ```rust
  match fs::read(path) {
      Ok(raw) => raw.split(|&b| b == b'\n').any(|l| !l.is_empty() && l[0] != b'#'),
      Err(_) => true,
  }
  ```
- **Attacker Model & Trigger**:
  1. **Malicious local repository / extracted archive / shared filesystem**: An attacker places a **sparse `.idx` file** occupying just **8 KiB on disk** with valid header magic/version, `fanout[255] = 0x1000_0000` (logical length 7.5 GiB) or `u32::MAX` (logical length 120 GiB), and a matching pack-hash trailer. `len >= min_len` passes, and infallible `vec![0u8; oid_bytes_len]` immediately **OOM-aborts the process** (`memory allocation of ... bytes failed`), breaking the module's fail-safe guarantee ("corrupt, truncated, or unreadable files are ignored and fall back to raw-byte hashing").
  2. Similarly, a sparse multi-GiB `objects/info/alternates` or `info/grafts` file causes `has_active_lines`'s unbounded `fs::read(path)` to OOM-abort instead of conservatively returning `true`.
  3. Even on legitimate huge repos (e.g., 100M objects = 2–3.2 GiB of OIDs), `oid_buf` and `chunks.to_vec()` coexist simultaneously (**4–6.4 GiB peak RAM**), and `validated_packs()` holds every pack's OID table in RAM at once.
- **Impact**: Unrecoverable process abort (OOM crash) bricking hook execution in the affected repository (or memory-constrained CI runners on huge repos).
- **Fix Nuances & Design Trade-offs**:
  - **Best fix (streaming k-way merge)**: Pair with Finding 3 by streaming OIDs directly from `BufReader<File>` (e.g., 64 KiB buffer per pack) during the k-way merge, instead of loading entire `.idx` OID tables into RAM! This cuts memory usage for a 100M-object monorepo from **6.4 GiB down to <1 MiB** AND completely immunizes `git-bolt` against sparse `.idx` OOMs (reading a sparse `.idx` fails immediately on the first all-zero duplicate OIDs in `parse_sorted_oids`!).
  - **Fallback if keeping in-memory `Vec`**: Use `Vec::try_reserve_exact` + a total OID-memory ceiling (disabling the cache on failure), and read directly into `Vec<[u8; N]>` to eliminate the 2× copy. Trade-off: an explicit ceiling disables caching on ultra-massive monorepos if hit, whereas streaming works at arbitrary scale.
  - **For `has_active_lines`**: Reject files larger than a small cap (e.g. `1 MiB`) by returning `true` (conservatively disabling the cache), or stream-read in bounded chunks and short-circuit on the first active line.

---

### Finding 5 — `BOLT-A08-05`
- **Severity & Class**: `Medium` — `DoS-Disk-Lock` / `DoS-CPU` (Unbounded Full-File Witness Hashing Under Global `.notebook.lock` — Cross-Repo Blast Radius)
- **Location**: `src/notebook/continuity.rs` — `snapshot`, `Trail::load`, `advance`, and `Notebook::merge_frontier_with_oids`:
  ```rust
  let mut budget = u64::MAX;
  let mut bind = |file: &Path| -> Option<()> {
      match fs::symlink_metadata(file) {
          Err(e) if e.kind() == std::io::ErrorKind::NotFound => buf.push(0),
          Ok(m) if m.is_file() => {
              buf.push(1);
              let fp = FileFingerprint::from_metadata(&m)?;
              fp.encode(&mut buf);
              // Revalidate against the *original* cutoff, even if the
              // time has since advanced beyond a racy file's timestamp.
              if cutoff.stable(fp) {
                  buf.push(0);
              } else {
                  buf.push(1);
                  buf.extend_from_slice(&witness(file, fp, &mut budget)?);
              }
          }
          _ => return None,
      }
      Some(())
  };
  ```
- **Attacker Model & Trigger**:
  1. `snapshot()` disables `witness()`'s byte-budget safeguard by passing `budget = u64::MAX`, while running **inside the global exclusive `Self::write_lock`** (`.notebook.lock`).
  2. Immediately after `merge.save()` appends to `wal.nb` (or `git bolt notebook compact` rewrites up to 256 `.nb` shards), `advance()` captures `cutoff` and calls `snapshot()`. Because `wal.nb` (and any shards written within the same filesystem timestamp tick) was *just* modified, `cutoff.stable(fp)` is **`false`**, forcing `snapshot()` to synchronously read and BLAKE3-hash the entire `wal.nb` (or every racy `.nb` shard) under the global lock.
  3. On the **next** hook in **any** repository sharing the global Notebook, `Trail::load()` re-validates against that **same `latest.cutoff`**, so `cutoff.stable(fp)` is *still* `false` (even hours later!), hashing the entire `wal.nb` / racy `.nb` shards **again** under the global lock — before `merge.save()` + `advance()` makes `wal.nb` racy yet again.
  4. **Cross-repo sabotage scenario**: Cloning a single hostile repo with hundreds of thousands of unique objects while global hooks are enabled bloats the shared `wal.nb` (or triggers a large shard compaction). Thereafter, every `git commit` or `git fetch` in **other legitimate repositories** pays 2× full-file synchronous disk I/O + BLAKE3 hashing (plus 1,026 `lstat` syscalls per write across `00..ff` `.nb`/`.tsv`) while holding the exclusive global `.notebook.lock`.
- **Impact**: **Global user Notebook / cross-repository** latency degradation and exclusive lock starvation affecting all repositories sharing `~/.local/share/git-bolt/notebook/b31`.
- **Fix Nuances & Design Trade-offs**:
  - **Why `witness` exists**: Content hashing racy files prevents same-tick external tampering from aliasing a cached `FileFingerprint`.
  - **Trade-offs & options to discuss with the maintainer**:
    1. **Restore a finite `budget` in `snapshot()`** (e.g., `8 MiB`–`16 MiB` instead of `u64::MAX`): if a massive compaction or bloated `wal.nb` exceeds the budget, `snapshot()` returns `None` rather than stalling `.notebook.lock` to hash hundreds of MiB. Trade-off: forces one harmless Frontier `Recheck` after huge compactions in exchange for strictly bounded global lock hold time.
    2. **Keep `wal.nb` small via compaction threshold** so normal per-commit racy `wal.nb` witness hashing stays cheap (sub-millisecond) even when every write touches `wal.nb`.
    3. **Single-pass directory listing (`read_dir`)** instead of 513 individual `symlink_metadata` lookups per `snapshot()` (1,026 per write) to reduce lock hold time on Windows/NTFS and network/FUSE filesystems.

---

### Finding 6 — `BOLT-A08-06`
- **Severity & Class**: `Low` — `DoS-Disk-Lock` / `DoS-Memory` (Shallow-Clone Exemption from the 200,000 Tree/Blob Frontier Cache Cap)
- **Location**: `src/chain/cache.rs` — `DigestCache::into_hook`:
  ```rust
  let persist_trees_blobs = !allow_commits || self.trees.len().saturating_add(self.blobs.len()) <= 200_000;
  ```
- **Attacker Model & Trigger**:
  On full repositories (`allow_commits == true`), `into_hook` skips persisting trees and blobs when `trees + blobs > 200,000` to prevent cold-clone cache bloat. On shallow clones (`!allow_commits`, e.g., `git clone --depth=1` in ephemeral CI runners), that cap is bypassed unconditionally. A hostile remote serving a `--depth=1` commit containing 2,000,000 tiny distinct blobs (~25–40 MiB compressed packfile) forces `into_hook` + `Catalog::extend` to allocate/sort ~300 MiB in RAM and write a ~160 MiB `pages-0` file to `<git_dir>/bolt-frontier/` (potentially across `RUNS = 4` slots).
- **Impact**: Single-repository disk and RAM amplification on shallow clones (most impactful in disk/RAM-constrained CI environments).
- **Fix Nuances & Design Trade-offs**:
  - Shallow clones cannot use commit cuts, so caching trees/blobs is their only acceleration path; capping them too tightly hurts legitimate large monorepo shallow clones.
  - Recommended compromise: apply a higher but finite ceiling when `!allow_commits` (e.g., `500_000`–`1_000_000` entries, or persist trees preferentially over blobs once above `200_000`), preserving warm incremental shallow fetches while bounding hostile-remote amplification.