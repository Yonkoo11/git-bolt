### Finding 1 — Medium: `PIPE_BATCH = 256` exceeds 16 KiB Unix pipe buffers for SHA-256 repositories, risking worker deadlock

- **Location:** `src/chain/parallel.rs`, `PIPE_BATCH` (lines 31–33) and `BatchWorker::run_oids` (lines 65–76)
  ```rust
  /// On Unix pipes hold >= 16-64 KiB; on Windows 4 KiB. Each line is <= 65 B, so 48 (Win) / 256 (Unix)
  /// fits well inside the OS pipe buffer with zero risk of write-side blocking while maximizing pipelining.
  const PIPE_BATCH: usize = if cfg!(windows) { 48 } else { 256 };
  ```
  ```rust
  for batch in oids.chunks(PIPE_BATCH) {
      for oid in batch {
          if writeln!(self.stdin, "{}", oid.to_hex()).is_err() {
              self.broken = true;
              return;
          }
      }
      if self.stdin.flush().is_err() {
          self.broken = true;
          return;
      }
      for &oid in batch { ... }
  ```
- **Concrete Failure Mode:**
  In a native SHA-256 repository, each OID line is 65 bytes (`64` hex characters + `\n`). With `PIPE_BATCH = 256`, `self.stdin.flush()` writes `256 * 65 = 16,640` bytes in a single write before the worker begins reading from `self.stdout`. This exceeds a 16 KiB (`16,384` B) pipe buffer by 256 bytes (the default `PIPE_SIZE` on OpenBSD/NetBSD and on macOS/FreeBSD when `BIG_PIPE_SIZE` cannot be allocated under `maxpipekva` pressure—particularly realistic when up to `MAX_WORKERS = 32` workers open 64 pipes simultaneously). If `git cat-file --batch` reads 1–3 OIDs (65–195 B) and blocks writing a large object (> stdout pipe capacity) to `stdout`, `16,640 - 195 = 16,445 > 16,384` bytes remain to be written to `stdin`, causing both processes to deadlock indefinitely.
- **Minimal Defensive Fix:**
  Lower the Unix `PIPE_BATCH` so `PIPE_BATCH * 65` fits comfortably inside a 16 KiB pipe buffer (e.g., `128`, which is `8,320` B):
  ```rust
  const PIPE_BATCH: usize = if cfg!(windows) { 48 } else { 128 };
  ```

---

### Finding 2 — Low: `prefetch_cold_history` treats `PlainTreeMemo { digest: None }` entries from `Demand::Coverage` as hashed tree hits

- **Location:** `src/chain/parallel.rs`, `prefetch_cold_history` Stage 2a (lines 318–325 and 371–379)
  ```rust
  for t in root_trees {
      if let Some(memo) = cache.get_plain_tree_memo(&t) {
          tree_memos.insert(t, TreeMemo::Cut(memo));
          seen_trees.insert(t);
      } else if seen_trees.insert(t) {
          frontier.push(t);
      }
  }
  ```
  ```rust
  if let Some(memo) = cache.get_plain_tree_memo(&st) {
      tree_memos.insert(st, TreeMemo::Cut(memo));
      seen_trees.insert(st);
  } else if seen_trees.insert(st) {
      next_frontier.push(st);
  }
  ```
- **Concrete Failure Mode:**
  `Demand::Coverage` walks (`scan_tree_gitlink_coverage` / `walk_tree` in `src/chain/hash.rs`) populate `DigestCache` with `PlainTreeMemo { digest: None, .. }`. While `src/chain/hash.rs::lookup_plain_tree` guards against this with `.filter(|m| !need_digest || m.digest.is_some())`, `parallel.rs` accepts any `Some(memo)` without checking `memo.digest.is_some()`. If a `VerifySession` first performs a `Coverage` walk (e.g., hook session with `coverage_trial = true`) and later performs a `Demand::Full` cold walk over > 256 uncached commits sharing any of those trees, `parallel.rs` skips discovering their subtrees and blobs, inserts `TreeMemo::Cut(PlainTreeMemo { digest: None, .. })` into `tree_memos`, and then hits `let Some(child_dig) = child.digest else { invalid = true; break; };` in Stage 2c for every ancestor tree—silently aborting parallel hashing for all affected subtrees and falling back to sequential re-walks.
- **Minimal Defensive Fix:**
  Filter for populated digests at both Stage 2a lookup sites, matching `lookup_plain_tree`:
  ```rust
  if let Some(memo) = cache.get_plain_tree_memo(&t).filter(|m| m.digest.is_some()) {
  ```
  and
  ```rust
  if let Some(memo) = cache.get_plain_tree_memo(&st).filter(|m| m.digest.is_some()) {
  ```