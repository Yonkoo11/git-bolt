# Partition p07-frontier-cache audit (`git-bolt` v6.0.0)

**Verdict: FIX_FIRST.** I found no confirmed fail-open path (stale cut accepted, checksum bypass, v0/v1 conflation) in these five files. Six defects remain: one conditional soundness gap in replay detection (P07-01) and five Low items.

This is a static review only; nothing was compiled or run. Callers in `chain/verify.rs`, `chain/links.rs`, `hooks/*`, `fsutil.rs` and `git.rs` are outside this partition, so findings that depend on them are marked conditional.

## Findings

### P07-01 — Medium (conditional): prefetched `Cut` memos bypass `cuts_hit`

**Location:** `src/chain/cache.rs`, `DigestCache::absorb_prefetched`

```rust
if self.blobs.is_empty() {
    self.blobs = blobs;
} else {
    ...
        // Never overwrite an already-recorded in-session entry with a Cut wrapper.
        self.blobs.entry(oid).or_insert(memo);
```

**Failure mode:**
1. Every other path that introduces a Frontier cut (`blob`, `get_plain_tree_memo`, `load_cut`, `cached_commit_ids`) inserts into `cuts_hit`; the unit test asserts this for blobs.
2. `absorb_prefetched` accepts `BlobMemo::Cut` / `TreeMemo::Cut` (its own comments anticipate them) and installs them without touching `cuts_hit`.
3. `needs_replay()` gates its second clause on `cuts_hit.len() > 1`. A session with one `load_cut` commit cut carrying open claims plus any number of prefetched tree/blob cuts reports `false`, so the cut-free replay is skipped.
4. If a prefetch producer creates `Cut` memos without going through `DigestCache::lookup`, `Frontier.used` also stays `false`, and `Frontier::current()` returns `true` without checking the seal.

This is only live if a prefetch producer can emit `Cut` wrappers; I could not see the producers.

**Fix:** in `absorb_prefetched`, for every incoming `Cut` entry do `self.cuts_hit.insert(oid)` and set `backing.used = true`. Alternatively, strip `Cut` entries so they are re-looked-up. Add a test mirroring the blob-cut test.

### P07-02 — Low (availability): claim-set table is append-only and can grow quadratically

**Location:** `src/chain/cache.rs`, `into_hook`; `src/cache/frontier.rs`, `Frontier::publish`

```rust
} else if total_sealed_claims.saturating_add(sealed.len()) <= MAX_TOTAL_SEALED_CLAIMS {
    ...
} else { continue; }
```
```rust
if claim_sets.len() < self.claim_sets.len() || claim_sets[..self.claim_sets.len()] != self.claim_sets[..] { return None; }
```

**Failure mode:**
- Sets are deduplicated only as whole `Vec<SealedClaim>`. A history where each commit adds one permanently open claim (for example a `g=` assertion on a submodule commit absent from this repo) produces sets of size 1, 2, …, n. The 250,000 cap is reached after roughly 700 such commits, and sets above 4,096 are never cacheable.
- `Catalog::extend` rotates runs out, but the sets those facts referenced are never reclaimed.
- Once the cap is hit, every commit with a new set is skipped silently. Hooks then re-walk from the tip to the last cached commit on every invocation, and the distance grows until an unrelated reset such as `git gc`.
- The whole table is cloned twice per hook (`to_vec()` plus the `claim_index` keys) and rewritten in the manifest.

**Fix:** when the cap is reached, rebuild the table from claim IDs still referenced by live facts, or reset the catalog and table together. Longer term, store sets as parent-set-id plus delta.

### P07-03 — Low: benign Git freshening causes a spurious stamp failure and full cache reset

**Location:** `src/chain/cache.rs`, `write_stamp`; `src/cache/frontier.rs`, `Seal::capture`

```rust
if let Some(f) = &mut self.backing && !f.after_stamp() && f.used { return Err(changed()); }
```
```rust
Some((_, None)) => return None,
```

**Failure mode:**
1. Stamp bytes already exist in a pack with no witness (larger than 64 MiB, or never witnessed).
2. `git hash-object -w` writes nothing but bumps the pack's mtime (`freshen_packed_object`).
3. `after_stamp` sees `still_same == false`; `Seal::capture` returns `None` for the unwitnessed pack.
4. If cuts were used, the user gets "object store changed during stamping; retry" although no object byte changed.
5. The retry succeeds only after discarding the entire Frontier and doing a cold walk.

**Fix:** on `after_stamp()` failure with `used`, replay the operation with `DigestCache::memory_only()` instead of returning a store failure.

### P07-04 — Low: racy-file discipline is incomplete

**Location:** `src/cache/frontier.rs`, `Cutoff::capture`, `Seal::capture`, `Seal::still_same`

```rust
let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
...
let fraction = if seconds == sec && (0..=i64::from(now.subsec_nanos())).contains(&tick) { tick } else { 0 };
```
```rust
None => None, // Optional witnesses for new packs wait until publication.
Some((p, d)) if *p == id => *d,
```

**Failure mode:**
- **Cutoff from the wall clock.** When `fraction == 0`, the boundary is the process clock's whole second, not a timestamp the filesystem issued. If the file-timestamp clock is behind the process clock, a file modified after capture can still get a ctime below the cutoff and be treated as stable. This can happen on Linux for up to one jiffy after a second boundary, and on NFS/SMB when the server clock lags the client.
- **Packs, `.idx` and multi-pack-index have no racy check.** A pack whose timestamps are at or after the cutoff is trusted on fingerprint alone. A recorded witness is compared only when the fingerprint changes. On Windows the fingerprint is (attributes, size, mtime, creation time) with no inode or ChangeTime. This contradicts the comment "always require a byte-witness check on non-Unix platforms" for packs over 64 MiB and for all `.idx` and multi-pack-index files.

Exploiting either needs a same-size in-place rewrite that leaves the fingerprint unchanged, which Git never does, so this is hardening.

**Fix:**
- Derive the cutoff from a filesystem-issued timestamp: touch a probe file in `objects/` and use its ctime, or subtract a safety margin of at least one second.
- For packs and indexes, refuse to seal files not `stable` under the cutoff unless witnessed.
- Correct the Windows comment, or require witnesses there.

### P07-05 — Low (hardening): publish relies entirely on callers for two invariants

**Location:** `src/cache/frontier.rs`, `Frontier::publish`; `src/chain/cache.rs`, `put_tree_plain`

```rust
if book.is_none() && self.prior.is_some() { return None; }
if matches!(self.sources, Sources::Uncovered) { return None; }
self.sources = Sources::Uncovered;
```

**Failure mode:**
- **Fact OIDs are never checked against the seal.** `Sources` trips only if someone called `record_input` on an uncovered OID. `put_blob` does; `put_tree_plain` and commit memo insertion do not. The in-file test publishes two commit facts that were never passed to `record_input`, and they are served back. A walker path that forgets `record_input` (the Git-synthesised empty tree is the case the comments call out) would be checkpointed unnoticed.
- **Scope is not stored.** `Frontier` has no `scope` field. If any caller publishes `Some(mark)` from a cache opened with `Scope::Storage` and a mark-less manifest, facts never compared against the Notebook become Notebook-covered cuts. Later hooks would then skip the exit-2 comparison for those objects.

**Fix:**
- In `publish`, run `self.sources.check(..)` on every fact OID before discarding `sources`, and abort on a miss.
- Store `scope` in `Frontier` and reject `book.is_some()` when it was opened as `Storage`.

### P07-06 — Low (test): Lean frontier conformance test setup is dead code

**Location:** `src/chain/cache.rs`, `needs_replay_matches_lean_frontier_vectors`

```rust
if let Some(f) = Frontier::open(&repo, Scope::Storage, false) {
    let _ = f.publish(None, std::iter::empty(), Vec::new());
}
```

**Failure mode:** `Frontier::open` returns `None` whenever `!reuse && scope == Scope::Storage`, so nothing is published. The 11 vectors therefore run against a fresh in-memory frontier, not a loaded manifest as the comment states. The decoded-seal path through `may_contain_oid` is not exercised.

**Fix:** open with `reuse = true` and assert the publish returned `Some(())`.

## Miss-only observations

These cannot produce a wrong verdict, only cache misses.

- **Pages written before the final seal check.** `publish` calls `catalog.extend` (which replaces `pages-<slot>`) before the last `seal_still_valid()` and the manifest write. An aborted publish with all four run slots full destroys a run the on-disk manifest still references. This contradicts the module doc's "commit-on-success only".
- **Transient errors evict runs permanently.** `Catalog::lookup` removes a run on any I/O error, and the next publish persists the removal. A transient open failure can drop the clone-sized run.
- **Pack name collisions are not rejected.** `StoreFiles::scan` ignores the return value of `pack_paths.insert` / `idx_paths.insert`. If `GitOid::from_hex` accepts uppercase, `pack-ABC….pack` and `pack-abc….pack` collapse to one identity on a case-sensitive filesystem. Reject duplicates, or require lowercase as is already done for loose names.
- **Stale comments.** "GBFR v4's Cutoff", "H3" for `B31Digest` fields, and "v5 binary .nb shards" are outdated; the "H3" naming is worth cleaning up in a profile-isolation release.

## Cross-partition assumptions to confirm

- `git.rs` reads objects with replace refs disabled. `refs/replace/*` is not part of the seal.
- Tree and commit readers call `record_input` for every object read.
- Hooks call `current()` and `needs_replay()` before acting on any result that used cuts.
- Callers compare `Frontier.prior` against the live Notebook mark before treating cuts as covered.
- No hook policy input (`bolt.ignorePaths`, `--strict`) changes what a cached "verified" commit fact means. The manifest binds none of them.

## Checked and found sound

- The `.idx` v2 parser: bounds, fanout homogeneity, strict ordering, pack-checksum binding.
- Disjointness and duplicate-copy logic on both the sparse and full paths.
- `Fact`, `Page`, `Seal` and `SealedClaim` codecs: symmetric and bounded.
- Merkle binding of pages to the manifest, and concurrent publishers (lost updates only).
- Shallow gating of commit cuts, and Storage/Notebook mark separation as implemented in `open` and `publish`.
- No panic paths on malformed cache input.