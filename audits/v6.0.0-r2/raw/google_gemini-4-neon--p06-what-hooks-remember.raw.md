### 1. `Verified.missing` is dropped when commits are cached in the Frontier

- **Where:**
  - `src/chain/cache.rs`, `DigestCache::commit` (lines 52–60) and `DigestCache::into_facts` (lines 129–143)
  - `src/cache/catalog.rs`, `Fact::Commit` (line 25) and `Fact::encode` / `Fact::decode` (lines 34–59)

- **How it happens:**
  In `DigestCache::into_facts`, every newly verified commit with a digest is exported to the Frontier as `Fact::Commit(commit.value.digest?, commit.value.stamp)` without saving or filtering on `commit.value.missing`. When a later hook hits the Frontier in `DigestCache::commit`, it reconstructs `Verified` with `missing` unconditionally hardcoded to `None`:

  ```rust
  let Fact::Commit(digest, stamp) = self.lookup(oid)? else { return None };
  let value = Verified { digest: Some(digest), stamp, missing: None };
  ```

  If `Verified.missing` tracks an unstamped commit in a commit's history (to enforce `bolt.missing = error`, which `SECURITY.md` says refuses a remote branch or tag that leads to a commit without a stamp, while accepting a local branch that leads to one):
  1. A hook runs on a local branch (or before `bolt.missing = error` is enabled) pointing to a stamped commit `C2` whose ancestor `C1` has no stamp (`Stamp::None`). The hook accepts it and publishes `(C2, Fact::Commit(digest_2, Stamp::Verified))` to `bolt-frontier/`, dropping `C2.missing`.
  2. A later hook runs with `bolt.missing = error` on a remote branch or tag pointing to `C2`, or to a new stamped commit `C3` whose parent is `C2`.
  3. The walk hits the Frontier at `C2`, receives `Verified { digest: Some(digest_2), stamp: Stamp::Verified, missing: None }`, and stops without walking `C2`'s ancestors. The hook therefore believes `C2` has no unstamped ancestors and accepts the remote branch or tag.

  **Unseen parts needed to confirm:** The definition of `Verified`, how `bolt.missing` checks `Verified.missing`, and the callers of `DigestCache::for_hook(repo, reuse)` (in `src/chain/` and `src/hooks/`). If `Verified.missing` is only non-`None` in shallow clones (where `frontier.takes_commits()` is `false`), or if `bolt.missing = error` always passes `reuse = false`, this would not trigger.

- **What it means for a user:** `High` (assuming `Verified.missing` tracks unstamped ancestors and `reuse = true` under `bolt.missing = error`: a hook silently accepts a remote branch or tag that `SECURITY.md` states `bolt.missing = error` refuses).

- **The smallest correction:** Either skip caching commits with `commit.value.missing.is_some()` in `DigestCache::into_facts`:
  ```rust
  let new = self.commits.into_iter().filter(|(_, commit)| !commit.old && commit.value.missing.is_none());
  ```
  or include the `missing` information in `Fact::Commit` (and its encoding/decoding in `src/cache/catalog.rs`) and restore it in `DigestCache::commit`.

- **How sure you are:** Medium-high (certain that `missing` is discarded on Frontier round-trip; conditional only on the unseen definition and use of `Verified.missing` and `reuse`).

---

No other clear mistakes were found in the reviewed files (`src/cache.rs`, `src/cache/copies.rs`, `src/cache/catalog.rs`, `src/cache/frontier.rs`, `src/chain/cache.rs`, and `src/chain/held.rs`).