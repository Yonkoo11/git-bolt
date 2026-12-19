**Verdict for p06-canonical-links-specv3: not a PASS — 1 Medium and 5 Low findings, no Critical/High.**

This was a read-through only; nothing was compiled or run. The callers in `chain/verify*`, `chain/hash.rs`, `chain/cache.rs`, `git.rs` and `sign.rs` are outside this partition, so findings that depend on them are marked conditional.

---

### P06-01 — Medium (conditional on `verify.rs`/`cache.rs`): frontier-replay predicate ignores v3 `g=`-asserted submodules

**Location:** `src/chain/stamp.rs`, `stamp_commit_in_cache`
```rust
let has_legacy_asserted = parsed.class.legacy_gitlinks().is_some_and(|m| !m.is_empty());
// A newly resolved submodule (native OR legacy bolt-gitlink) may itself be a commit behind a checkpoint.
let input = verify_preloaded_with_replay(repo, &ctx, oid, &parsed.raw, cache, |rep, c| {
    c.used_frontier() && (rep.submodules.legacy_gitlinks() > 0 || has_legacy_asserted)
})?;
```

**Failure mode:**
1. A v3-stamped commit with `g=S:d` is rebased so its tree is unchanged but its parent changes (e.g. `rebase -i` reword of an ancestor). The record is copied.
2. The record is no longer current, but `select_tree_map` still returns `Named(G)`, so every gitlink is encoded as `0x02`.
3. Assuming `legacy_gitlinks()` counts only native-ID-only links, it returns 0. `has_legacy_asserted` is false because there is no `bolt-gitlink blake3` header.
4. With a frontier cut in use, no memory-only replay happens.
5. `resolve_v3_gitlinks_cached` then resolves `S` for the first time, since a `g` value is only an assertion during the verify walk. `cache.pending.check_commit(S, …)` runs against a claim set that never saw records behind the cut.

This is the same situation the code comment gives as the reason for replaying, but for the third assertion source. A contradicting claim behind the checkpoint is not compared, and a new stamp is issued from cut facts.

**Fix:**
```rust
let has_named_asserted = records.iter().any(|r| r.tree.0 == parsed.tree && !r.gitlinks.is_empty());
… c.used_frontier() && (rep.submodules.legacy_gitlinks() > 0 || has_legacy_asserted || has_named_asserted)
```
A simpler alternative is to replay whenever the frontier was used and the tree has any gitlink.

---

### P06-02 — Low (conditional on `hash.rs`): `reconcile` discards tree-walk coverage for detached tree claims

**Location:** `src/chain/links.rs`, `Evidence::reconcile`
```rust
if cache.saw_tree(&id) {
    let (measured, _) = compute_tree_digest_with_lookup(repo, ctx, &id, GitlinkLookup::H3(&map), cache)?;
    claim.check(id, H3Digest::from_bytes(measured))?;
```

**Failure mode:**
- **Missed invalidity:** a copied record `t=T:d g=X:<anything>`, where `X` never occurs as a `160000` entry in `T`, hashes the same as the empty map. `claim.check` passes. SPEC-v3 §3/§5 requires a "non-occurring `g` on a checked tree" to be reported as a specific invalidity. This holds unless `compute_tree_digest_with_lookup` itself rejects unused keys, which I could not see.
- **Cost:** the key is `(tree, map)`. One commit can carry thousands of records naming an in-scope tree with distinct junk maps, each forcing a full tree recomputation.

**Fix:** use the second return value (or a used-key set) and return `malformed("bolt-links g … does not occur in tree …")` when any map key is unused. Skip recomputation when the map has no key occurring in the tree and the empty-map digest is already known.

---

### P06-03 — Low: linear scans in `Evidence` give quadratic work on attacker-supplied detached claims

**Location:** `src/chain/links.rs`
```rust
pub(super) fn check_commit(&self, id: GitOid, measured: H3Digest) -> … {
    if self.trees.keys().any(|(tid, _)| *tid == id) {
```
`contains_tree_claim` also does `map.clone()` on every lookup.

**Failure mode:** a history with M copied records naming absent trees keeps M pending tree claims that are never discharged. If `check_commit` is called per measured commit (N of them), the cost is O(N·M) key comparisons.

**Fix:** use the B-tree ordering, since the empty map is the minimum for a given id:
```rust
self.trees.range((id, H3GitlinkMap::new())..).next().is_some_and(|((tid, _), _)| *tid == id)
```
Avoid the clone in `contains_tree_claim` with the same range walk.

---

### P06-04 — Low: `parse_line` bypasses the invariants `LinkRecord::new` enforces

**Location:** `src/chain/links.rs`, `parse_line`
```rust
records.push(LinkRecord { tree, parents, gitlinks });
```
`LinkRecord::new` rejects a tree ID that also appears as `p`/`g`, duplicate parents with different digests, and `p`/`g` digest conflicts.

**Failure mode:**
- `bolt-links blake3-v3 sha1 t=T:… p=A:d1 p=A:d2` on a commit with parents `[A, A]` parses and `matches()` the commit. `LinkReport::plan` reports it as `current`.
- The contradiction only surfaces if `Evidence::add` runs, and then as `Mismatch`, where the constructor says `Malformed`. A structure-only path that only calls `plan` never sees it.
- `t=X … p=X` is only caught in `reconcile` when `has_resolved` fires.
- The public `parse_link_records` and `parse_commit_links_oid` return such records, and the public `insert_link_record` will re-emit one.

**Fix:** factor the checks in `LinkRecord::new` into a shared `validate()` and call it from `parse_line`. Choose one classification deliberately and use it in both places.

---

### P06-05 — Low: SPEC-v3 §3 size limit is not enforced on the writer path in this partition

**Location:** `src/chain/stamp.rs`, `insert_link_record` and `stamp_commit_in_cache` (`cache.write_stamp(repo, &final_bytes)`). `LinkRecord::encoded_len()` exists but is not used here.

**Failure mode:** §3 says "Apply the metadata limit (64 MiB as in v2) to the final object; refuse rather than truncate or split a record." v5.0.0 removed the metadata ceilings. Nothing visible bounds `final_bytes`, e.g. for a commit with a very large number of gitlinks. This is a real gap only if `write_stamp` no longer bounds it either; I could not see it.

**Fix:** either re-add an explicit framing bound before `write_stamp` (`ChainError::incomplete("stamped commit exceeds metadata limit")`), or amend §3.

Related drift: SPEC-v3.md still describes itself as "not a release" and says "No new tag syntax … is decided here", while v5.0.0 ships H3 as the canonical ID with `b3:` and `+b3-`.

---

### P06-06 — Low: deliberate writer refusals are reported as `Incomplete`

**Location:** `src/chain/stamp.rs`
```rust
return Err(ChainError::incomplete("cannot replace legacy blake3 headers while non-blake3 bolt-parent/bolt-gitlink companion lacks a bolt-tree header"));
…
return Err(ChainError::incomplete("cannot emit LF-terminated bolt-links record on bodyless commit without trailing newline"));
…
return Err(ChainError::incomplete("ambiguous gitlink context"));
```

**Failure mode:** `Incomplete` is the kind `ChainError::store` uses for missing objects. A complete, well-formed commit that the writer declines to rewrite (§6.3) then surfaces as incomplete history. Callers will presumably apply missing-object handling and its exit code, where "stamping did not occur" (like `SkippedSigned`) is what happened.

**Fix:** add a `StampOutcome::Declined(String)` (or a dedicated error kind) for the first two. Keep `ambiguous` distinct from store incompleteness.

---

### Cross-partition items to confirm

- **`Evidence::retain_unresolved`** drops commit and tree claims once the subject was seen, with no digest comparison. It is safe only if every caller has already run `reconcile` on the same set.
- **`verify_preloaded_with_replay`** replaces the whole cache with `DigestCache::memory_only()`, losing `coverage_trial` and hook configuration for the rest of the session. It also does not replay when the first frontier-assisted walk returns `Err`, so a bad cached fact could surface as a mismatch.
- **`LinkReport::plan`** sets `legacy_verified` purely from `CommitClassOid::Carrying`. In a coverage-only trial nothing is hashed, so the name overstates what was checked.
- **`canonical_commit_bytes`** strips every top-level `tree `/`parent ` block, including continuation lines, wherever it appears. This is sound only if `parse_commit_tree_and_parents_oid` rejects misplaced, extra or continued native link headers.
- **Body-less degenerate commits** `tree T` and `tree T\n` both canonicalize to `tree <h>\n`, because the `kept_any || parent_count > 0` guard skips the pop. This is frozen H1 behaviour, and harmless only if `git.rs` rejects a commit without author/committer.

`src/chain/mod.rs` and `src/chain/parse.rs` had no defects of their own; the remaining code in `canonical.rs`, `links.rs` and `stamp.rs` showed nothing beyond the items above.