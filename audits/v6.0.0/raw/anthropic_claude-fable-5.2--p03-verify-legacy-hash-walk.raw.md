# Partition p03-verify-legacy-hash-walk — audit of `git-bolt` v6.0.0

**Verdict: `FIX_FIRST`.** I found no confirmed Critical or High defect in the four files. There are three Medium and six Low findings.

This is a source-only review; nothing was compiled or run. `canonical.rs`, `chain/parse.rs`, `chain/links.rs`, `chain/cache.rs`, `chain/parallel.rs` and `git.rs` are outside this partition, so F-01 and the checks listed at the end depend on code I could not see.

## Findings

### F-01 — Medium (Critical if the constant was repurposed): frozen verifier is not self-contained

**Location:** `src/chain/legacy_v3.rs`, `parse_v3_records`

```rust
use crate::canonical::{..., LINKS_TOKEN, build_canonical_commit_v3, is_v3_links_header, ...};
...
if !is_v3_links_header(line) { continue; }
...
let tok = fields.next().unwrap_or("");
if tok != LINKS_TOKEN { continue; }
```

**Failure mode:**
1. The module imports the live, un-suffixed `LINKS_TOKEN`, while every other frozen symbol carries a `_v3` suffix. In 6.0.0 the writer emits `bolt-links b31`.
2. If `LINKS_TOKEN` is now `"b31"`, every header that passed `is_v3_links_header` hits the `continue` and is dropped without error.
3. `has_v3_records` is then always false, all `t=`/`p=` checks and reconciliation disappear, and trees with `g=` maps fall back to `bolt-gitlink` or legacy encoding.
4. The result is a false exit `2` on genuine 5.x tags that assert submodules, and silently reduced checking everywhere else.

The frozen digest also depends on shared, mutable code: `parse_historical`, `HeaderBlocks`, `walk_tree` (including its "unmatched gitlink assertion" rule and `MAX_TREE_DEPTH`) and `ContextKeys::hash_commit`. Any later `b31` change there alters "frozen" semantics.

**Fix:**
- Define `const FROZEN_V3_TOKEN: &str = "blake3-v3";` inside `legacy_v3.rs`.
- Replace the second `continue` with `return Err(ChainError::malformed(...))`, since the two checks should never disagree.
- Add a frozen KAT with a non-empty `g=` map that asserts `has_v3_records && verified`.

### F-02 — Medium: structural invalidity is reported as a digest mismatch (exit 2)

**Location:** `src/chain/hash.rs` (`load_tree_frame`, `walk_tree`, `hash_blob_streaming_oid`, `peel_target_oid`), `src/chain/verify.rs` (`chain_err_to_status`), `src/chain/legacy_v3.rs`

```rust
return Err(ChainError::mismatch("git tree cycle or excessive depth"));
validate_sorted_unique(...).map_err(ChainError::mismatch)?;
encode_canonical_tree_oid(&done.canon).map_err(ChainError::mismatch)?;
|kind| ChainError::mismatch(format!("expected blob for {}, got {}", ...))
ChainErrorKind::Mismatch | ChainErrorKind::NotACommit => Ok(CommitmentStatus::DigestMismatch { .. })
```

`verify_ref_commit_in_session` then maps `Mismatch` to `BoltError::stated_digest`.

**Failure mode:**
1. A repository has a path deeper than `MAX_TREE_DEPTH`, an unsorted tree, a `100644` entry naming a tree, or a tag whose `type` line is wrong.
2. Verification exits `2` ("stated digest disagreement") although no stated digest was compared.
3. The contract puts invalid input under exit `1`; automation that treats `2` as a tamper alarm gets false positives.

The classification is also inconsistent. A non-commit parent is `malformed` under `Demand::Full` but `mismatch` under `Demand::Historical`. The frozen walk uses `mismatch` for cycles and `malformed` for wrong kind.

**Fix:** reserve `Mismatch` for an actual stated-versus-computed comparison. Use `Malformed` (or a new `Invalid` kind mapped to exit `1`) for depth, ordering, mode/name and object-kind errors, and map `NotACommit` to policy. If SPEC deliberately assigns these to exit `2`, state it there and make the three walkers agree.

### F-03 — Medium: every v0 pin triggers a fresh, unmemoized cold re-hash of the whole history

**Location:** `src/chain/legacy_v3.rs`, `verify_commit_v3_frozen`; call site in `verify_ref_commit_in_session`

```rust
let mut cache = DigestCache::memory_only();
...
let own_tree_oid = parse_historical(repo.read_object_oid(&commit_oid)...?.1, ...)?.tree;
```

**Failure mode:**
1. `fsck` or a verify-before-`migrate` pass runs over N legacy `+b3-…0` tags.
2. Each ref first runs the full `b31` walk, then a separate frozen walk with an empty cache.
3. Each frozen walk re-hashes every blob and tree and reads every commit two or three times.
4. Cost is O(refs × history × blobs); a repository with a few hundred 5.x release tags becomes impractical to verify or migrate.

**Fix:** keep a frozen-only memo in `VerifySession` (an `oid → (H3, tree H3)` map plus one frozen `DigestCache`), bound by the same `bind_repo` rule. Store `tree_oid` in `all_recs` instead of re-reading the commit.

### F-04 — Low: frozen walk re-reads commits with no consistency check

**Location:** `src/chain/legacy_v3.rs`, second loop

```rust
let (tree_oid, parents, recs, legacy_map) = meta_map.remove(&oid)...;
let (kind, raw) = repo.read_object_oid(&oid)...;
let canon = build_canonical_commit_v3(&tree_h3, &parent_h3s, &raw);
```

**Failure mode:** the tree, parents and records come from the first read and the canonical body from the second. If an object changes between passes (a replace ref toggled, a concurrent repack), the digest mixes two objects. `walk.rs` guards against this with `Body::Reload`; the frozen path does not.

**Fix:** store `hash_with_context_key(...)` of the first read in `meta_map` and return `store_failure("commit … changed during verification")` on difference.

### F-05 — Low: `FrozenV3Result.verified` and `has_v3_records` are discarded

**Location:** `src/chain/verify.rs`, `verify_ref_commit_in_session`

```rust
let frozen = super::legacy_v3::verify_commit_v3_frozen(...)?;
if frozen.digest != exp_h3 { ... }
Ok(report)
```

**Failure mode:** the returned `report` is the `b31`/H1 classification. A genuine 5.1 commit with a matching v0 pin can come back as `Absent`, `Stale` or `Unsupported`, so `tip_carries_lines()` is false and `require_verified()` says "no BLAKE3 commitment". Any strict consumer of the report either rejects valid legacy refs or cannot tell a stamped legacy commit from an unstamped one.

**Fix:** return the frozen result alongside the report (for example `report.frozen_v3 = Some(..)`) and let strict gating read it.

### F-06 — Low: a stale or shallow submodule checkout hard-fails superproject verification

**Location:** `src/chain/verify.rs`, `verify_submodules_for_commit`

```rust
Err(e) if allow_shallow && e.kind == ChainErrorKind::ShallowBoundary => {}
Err(e) => return Err(e),
```

**Failure mode:**
1. The superproject asserts `g=X:D`.
2. The submodule is checked out but does not contain commit `X` (not updated, or cloned with `--shallow-submodules` while verifying an older tag).
3. The object read returns `Incomplete` and the whole verification fails.

An absent checkout, or one where `X` is present but shallow-cut, is tolerated as "asserted". `resolve_b31_gitlinks_cached` already swallows `Incomplete`. The object-format mismatch branch has the same asymmetry.

**Fix:** treat `Incomplete` like the not-checked-out case (stays asserted, not counted as verified). Keep hard errors for `Mismatch` and `Malformed`.

### F-07 — Low: Windows-only abort on a non-UTF-8 gitlink path

**Location:** `src/chain/hash.rs`, `walk_checked_out_gitlinks` (`#[cfg(not(unix))]`)

```rust
Err(_) if e.is_gitlink || (e.is_dir && tree_has_gitlink(repo, &e.oid, cache)?) => {
    return Err(ChainError::malformed("non-UTF-8 submodule path cannot be verified on this platform"));
}
```

**Failure mode:** the same commit verifies on Linux (submodule not checked out, stays asserted) but exits `1` on Windows. `resolve_b31_gitlinks_cached` also runs this walk, so it fails for any such tree on Windows. Names containing `\` or `:` are silently skipped two lines earlier, so the handling is inconsistent.

**Fix:** `continue`, treating the path as not checked out, as for other names that cannot be represented.

### F-08 — Low: size cap on gitdir pointer files is check-then-read

**Location:** `src/chain/hash.rs`, `ContainmentRoots::read_pointer`

```rust
if !meta.file_type().is_file() || meta.len() > MAX_GITDIR_FILE_BYTES { return None; }
let raw = std::fs::read_to_string(file).ok()?;
```

**Failure mode:** the file can be swapped or grown between `symlink_metadata` and the read, giving an unbounded read or a read through a symlink. Local attacker only.

**Fix:** open once and read with `take(MAX_GITDIR_FILE_BYTES + 1)`; on Unix add `O_NOFOLLOW`.

### F-09 — Low: `b31` code paths emit v3-labelled or misleading errors

**Location:** `src/chain/verify.rs`

```rust
Err(ChainError::incomplete("ambiguous v3 submodule context"))
"cannot verify full-history pin b3:{} (shallow history)"
```

**Failure mode:** the first is emitted on the `b31` link path. The second is also emitted when the digest is missing because of ambiguous `g=` maps, not shallow history. Doc comments carry the same confusion ("canonical v5 H3 pin", "one current v3 record", `asserted_blake3_gitlinks` documented as `0x02 || sub_b3` while `b31` uses `0x04`).

**Fix:** rename the messages and comments to `b31`, and distinguish "ambiguous gitlink maps" from "shallow".

## Cross-partition checks that decide whether this code is safe

- **`LINKS_TOKEN` value** (`canonical.rs`): must be `"blake3-v3"`, or F-01 is Critical.
- **`bolt-parent` count** (`parse.rs`): the `Carrying` class must enforce `expected_parents.len() == parents.len()`. `Pending::finish` uses `ps.get(idx)` and then hashes `expected_h1` wholesale, so a short list would leave a parent unbound in H1.
- **`LinkReport::plan`** (`links.rs`): `links.parents.len()` must equal the parent count (indexed as `i.links.parents[idx]`). `links.current` must imply `records[0]` is the native current record; otherwise `needs_open` can drop `g=` claims from `open_claims`.
- **`prefetch_cold_history`** (`parallel.rs`): it must check object kind and bound memory. `walk` hard-codes `ObjKind::Commit` for prefetched and preloaded bytes.
- **Replace refs** (`git.rs`): `GitRepo` must disable them for all reads.

## Reviewed and found sound

- Cycle guards in both commit walks, with no false positives on diamonds or duplicate parents.
- Frozen shallow handling fails closed with exit `1`.
- Claimed-parent digests at a shallow boundary are used only for H1; the `b31` digest requires every parent to be measured.
- No `bolt-gitlink` fallback on the `b31` path; gitlink tags separate correctly (H1 and frozen v3 use `0x02`, `b31` uses `0x04`).
- Overlay digests are never written to the plain-tree memo, and the depth verdict does not depend on cache state.
- Tag peeling is bounded at 64 layers with type and cycle checks.
- Submodule containment is checked before and after opening.