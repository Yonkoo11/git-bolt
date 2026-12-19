### Finding 1 — High: Legacy `# git-bolt-pins-v2` `tree:blake3:` entries clear `legacy_h1`, breaking v2 verification and silently corrupting standalone v2 `tree` entries on `git bolt lock`

- **Location:**
  - `src/pins/policy.rs`, `LockEntry` (`legacy_h1`) and `parse_lockfile`:
    ```rust
    /// True only for read-only legacy `# git-bolt-pins-v2` commit entries (verified against H1).
    pub legacy_h1: bool,
    ```
    ```rust
    let entry = LockEntry { scope, digest, legacy_h1: is_legacy && scope == PinScope::Commit };
    ```
  - `src/pins/mod.rs`, `FetchedPin`, `fetch_and_compute`, `verify_pins`, and `lock_pins`:
    ```rust
    // fetch_and_compute (PinScope::Tree):
    (*td_v3.as_bytes(), Some(td_h1), Some(*td_v3.as_bytes()), AnchorDigestMode::Tree { v3: td_v3, legacy_h1: td_h1 })

    // fetch_and_compute (PinScope::Commit):
    let td_v3 = match compute_commit_tree_v3_oid(&mut repo, &ctx, &commit_oid) { ... };
    (*h3.as_bytes(), Some(h1), Some(td_v3), AnchorDigestMode::Commit { h3, legacy_h1: h1 })
    ```
    ```rust
    // verify_pins:
    let (observed_dig, lock_fetch) = if need_signed && task.scope == PinScope::Commit && lock_ent.scope == PinScope::Tree {
        let hit = computed.get_or_fetch(&task.url, task.oid, PinScope::Commit, true)?;
        (hit.tip_tree_digest.expect("Commit fetch always computes tip_tree_digest"), hit)
    } else {
        let hit = computed.get_or_fetch(&task.url, task.oid, lock_ent.scope, need_signed && lock_ent.scope == task.scope)?;
        let obs = if lock_ent.legacy_h1 { hit.legacy_h1_digest.unwrap_or(hit.digest) } else { hit.digest };
        (obs, hit)
    };
    ```
    ```rust
    // lock_pins:
    } else if prev.scope == PinScope::Tree && entry.scope == PinScope::Commit {
        (fetched_tip_tree.expect("Commit fetch always computes tip_tree_digest"), computed.get_or_fetch(&url, oid, scope, false).ok())
    ```
    ```rust
    // lock_pins:
    let has_legacy_remaining = desired.values().any(|v| v.legacy_h1);
    ```

- **Concrete Failure Mode:**
  In `v5.0.0`, `PinScope::Tree` computes both the canonical v3 tree digest (`compute_commit_tree_v3_oid` -> `td_v3`, stored in `FetchedPin::digest`) and the legacy H1 tree digest (`compute_commit_tree_digest_oid` -> `td_h1`, stored in `FetchedPin::legacy_h1_digest`). Because `parse_lockfile` sets `legacy_h1: is_legacy && scope == PinScope::Commit`, every `tree:blake3:<64-hex>` entry in a read-only legacy `# git-bolt-pins-v2` lockfile (the default pin scope) is parsed with `legacy_h1: false`. This causes four concrete failures:
  1. **Broken read-only v2 verification (false exit `2`):** `verify_pins` compares the legacy H1 tree digest from `# git-bolt-pins-v2` against `hit.digest` (`td_v3`) instead of `hit.legacy_h1_digest` (`td_h1`), failing with a false `StatedDigest` mismatch (and formatting the legacy digest as `tree:b3:<52-crockford>` via `LockEntry::display_digest()`).
  2. **Broken `git bolt lock` v2 → v3 upgrade (false exit `2`):** When upgrading a workflow-referenced `tree:blake3:...` entry from `# git-bolt-pins-v2` to `# git-bolt-pins-v3`, `lock_pins` compares `prev.digest` (`td_h1`) against `entry.digest` (`td_v3`) because `prev.legacy_h1` is `false`, refusing to overwrite with exit `2`.
  3. **Silent lockfile corruption of standalone v2 `tree` entries:** When `lock_pins` writes `# git-bolt-pins-v3` while preserving standalone rows from an existing `# git-bolt-pins-v2` lockfile (including rows for `signed-only` repos not in `workflow_repos`), `has_legacy_remaining` (`desired.values().any(|v| v.legacy_h1)`) misses `PinScope::Tree` entries because their `legacy_h1` is `false`. `lock_pins` then silently re-encodes those legacy H1 tree digest bytes as `tree:b3:<52-crockford>` under the `# git-bolt-pins-v3` header, corrupting the lockfile.
  4. **Missing legacy H1 tree digest on `PinScope::Commit` fetches:** Even after setting `legacy_h1: is_legacy`, both `verify_pins` (`need_signed && task.scope == PinScope::Commit && lock_ent.scope == PinScope::Tree`) and `lock_pins` (`prev.scope == PinScope::Tree && entry.scope == PinScope::Commit`) verify a `Tree` lock entry against `FetchedPin::tip_tree_digest` (`td_v3`) because `fetch_and_compute` does not compute or store `td_h1` in its `PinScope::Commit` arm.

- **Minimal Defensive Fix:**
  1. In `src/pins/policy.rs`, set `legacy_h1: is_legacy` in `parse_lockfile` (for both `PinScope::Tree` and `PinScope::Commit`) and update the doc comment on `LockEntry::legacy_h1`.
  2. In `src/pins/mod.rs`:
     - Add `tip_tree_legacy_h1_digest: Option<B3Digest>` to `FetchedPin`.
     - In `fetch_and_compute`, populate it with `Some(td_h1)` in `PinScope::Tree`, and compute `compute_commit_tree_digest_oid(&mut repo, &ctx, &commit_oid)` for `Some(td_h1)` in `PinScope::Commit`.
     - In `verify_pins` (`need_signed && task.scope == PinScope::Commit && lock_ent.scope == PinScope::Tree`), select `if lock_ent.legacy_h1 { hit.tip_tree_legacy_h1_digest.expect(...) } else { hit.tip_tree_digest.expect(...) }`.
     - In `lock_pins` (`prev.scope == PinScope::Tree && entry.scope == PinScope::Commit`), select `if prev.legacy_h1 { fetched_tip_tree_legacy_h1.expect(...) } else { fetched_tip_tree.expect(...) }`.