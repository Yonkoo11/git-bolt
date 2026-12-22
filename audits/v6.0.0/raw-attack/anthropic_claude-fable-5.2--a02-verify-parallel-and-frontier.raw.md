**Verdict: not resilient.** I found 11 concrete vectors in this partition plus 3 lower-impact amplification notes. This is a static review of the four files only; nothing was run. Where a trigger or magnitude depends on code outside the partition (`Evidence`, `select_tree_map`, `MAX_METADATA_OBJECT_BYTES`, `MAX_TREE_DEPTH`), I say so in the finding.

| ID | Severity | Class | Summary |
|---|---|---|---|
| A02-01 | High (Critical if hooks enforce on fetch/clone) | Sabotage | One bad `bolt-*` header in any reachable commit hard-fails every descendant forever |
| A02-02 | High | Sabotage / DoS-CPU | An "ambiguous" record removes the b31 ID from all descendants and makes them uncacheable |
| A02-03 | High | Sabotage | Unverifiable contradictory claims are fatal, and blame depends on arrival order |
| A02-04 | High | DoS-Memory | DFS stack grows with parent edges and is outside the `room` budget |
| A02-05 | High | DoS-Memory | Probe retains up to 256 full commit bodies outside every budget |
| A02-06 | High | DoS-Memory | Workers × uncapped blob size × 256 MiB delta cache |
| A02-07 | Medium | DoS-CPU / Memory | Open-claim propagation is quadratic |
| A02-08 | Medium | DoS-CPU | Remote can cheaply invalidate the Frontier, forcing a full cold walk per fetch |
| A02-09 | Medium | Bypass | Frontier manifest is unauthenticated; an empty seal validates vacuously |
| A02-10 | Medium | DoS-CPU | Failed walks are not memoized: O(refs × history) |
| A02-11 | Medium | DoS-CPU | Deferred tree rounds re-read trees O(depth × trees) |

---

## A02-01 — High — Sabotage: single-commit header poison pill

**Location:** `src/chain/verify/walk.rs`, `walk()`; `src/chain/verify.rs`, `verify_ref_commit_in_session`, `verify_submodules_for_commit`.

```rust
if actual_tree != expected_tree {
    return Err(header_mismatch("bolt-tree", &oid, &expected_tree, &actual_tree));
}
```
```rust
if e.kind == ChainErrorKind::Mismatch { BoltError::stated_digest(...) }
```
The same applies to `bolt-parent #idx` in `Pending::finish` and to any `parse_commit_detailed(...)?` error at any depth.

**Attacker and trigger:** Any contributor whose commit object lands unmodified (merge-commit merge, or direct push to a fork you fetch). They create the commit with `git hash-object -t commit` and a wrong `bolt-tree` or truncated `bolt-*` header. Extra headers are invisible in normal review. The upstream project need not use git-bolt at all.

**Impact:**
- Every ref descending from that commit returns `DigestMismatch` or `Malformed`, permanently; only a history rewrite removes it.
- The mismatch is surfaced as a stated-digest (tamper) error for content that never changed.
- `verify_ref_commit_in_session` runs the chain walk before comparing the pin, so a `+b3-` pin whose measurement would match still fails.
- `verify_submodules_for_commit` does `Err(e) => return Err(e)`, so a poisoned third-party submodule history fails the superproject and is attributed to it.
- Blast radius is every git-bolt user of that upstream.

**Fix nuances:**
- **The trade-off:** a legacy stamp mismatch is also the only in-band signal of a SHA-1 collision substitution in an unpinned repo. Silently downgrading it to `Stale` removes that detection.
- **Option A — separate "invalid at origin" from "changed since I saw it":** raise the tamper class only when a pin or a prior local record contradicts the measurement. First-sight mismatches get a distinct non-zero class naming the offending commit. This weakens first-clone detection for unpinned repos.
- **Option B — make pins authoritative:** the b31 measurement never consumes header expectations (the module says so). If the pinned b31 matches, ancestor header mismatches become warnings. This loses nothing, because the pin already binds those bytes.
- **Option C — adoption anchor:** judge headers only at or after a locally configured anchor (`bolt.since=<pin>`), and treat them as untrusted annotations in repos with no anchor. An in-repo allowlist is not safe, because a PR can edit it.
- **Submodules:** report failures inside a submodule as a submodule-scoped result, not a superproject mismatch.

## A02-02 — High — Sabotage / DoS-CPU: ambiguity removes the b31 ID from all descendants

**Location:** `walk.rs`, `walk()` and `Pending::finish`; `verify.rs`, `VerifiedCommitInfo::fact`.

```rust
SelectedTreeMap::Ambiguous => TreeCoverage::Ambiguous,
...
&& let Some(tree) = i.links.tree_digest()
&& b31_parents.len() == parents.len()
...
let h3 = self.links.digest?;   // fact()
```

**Attacker and trigger:** A contributor lands one commit whose records make `select_tree_map` return `Ambiguous`. I assume two records naming the same tree with different `g=` maps does this; that function is outside the partition, so please confirm. The commit gets no b31 digest. Every descendant then has `b31_parents.len() != parents.len()` and gets none either.

**Impact:**
- No alarm is raised; the status is just `Stale`.
- `+b3-` pins on any descendant fail with "cannot verify full-history pin (shallow history)", which is misleading.
- `verify_commit_b31_with_pin` returns "b31 unavailable".
- `fact()` returns `None` for every descendant, so the Frontier can never cut above the poison commit. Every hook run re-walks an ever-growing suffix. Once that suffix passes 256 first-parent commits, each run also triggers `rev-list` and the worker pool.

**Fix nuances:**
- A commit's canonical ID should not become undefined because of unverifiable annotations.
- One option is to fall back to the bare-tree digest (the `Uncovered` path) on ambiguity, or to declare ambiguity only when the differing entries name gitlinks actually in the tree.
- Either choice changes which b31 value such commits get. That must be settled in the spec before 6.0.0 freezes b31 v1.
- Rejecting ambiguous records at parse time just converts this into A02-01.

## A02-03 — High — Sabotage: unverifiable contradictory claims are fatal, with order-dependent blame

**Location:** `walk.rs`, `walk()` and `Pending::finish`; `verify.rs`, `inspect_tip` and the `VerifySession` doc comment.

```rust
observations.add(oid, &record)?;          // at Enter, before any measurement
observations.merge_from(rc)?; ... prior_claims.merge_from(rc)?;
```
```rust
if !report.status.is_failure() { scratch.accept(cache); }
```

**Attacker and trigger:** A PR author, fork, or hostile remote ref asserts a different digest for a subject that cannot be measured locally, such as a `g=` claim for a submodule commit OID. The `VerifySession` doc confirms a contradiction is an error "when the second piece of evidence arrives". I assume `Evidence::add` and `merge_from` return that error; the type is outside the partition.

**Impact:**
- A ref that verifies first has its claims accepted into `cache.pending`. If the hostile ref sorts first, the legitimate ref is the one that fails.
- Two sealed cut claim sets that later meet in one walk (a merge, or fsck over all refs) fail in `prior_claims.merge_from`, which looks persistent until the hostile ref is deleted. `Frontier::publish` refuses to rewrite existing sets.
- If contradictions map to the collision exit class, this is a zero-effort false collision claim. Please confirm the mapping.
- I could not see whether claims reach the global Notebook. If they do, this is cross-repo and Critical.

**Fix nuances:**
- Fail-closed is right when a claim is contradicted by a measurement. For two unmeasurable claims, neither side is proven wrong.
- Consider recording both as "disputed", a non-fatal status that names both carrier commits, and withholding `verified_submodules` credit.
- Never let an unmeasured claim from one ref veto another ref. Scope unresolved claims to the root or remote namespace that introduced them.
- The cost is losing cross-ref equivocation detection for unresolvable subjects. Keep it as a reported diagnostic.

## A02-04 — High — DoS-Memory: DFS stack is quadratic in parent edges and outside `room`

**Location:** `walk.rs`, `walk()`.

```rust
stack.extend(parsed.parents.iter().rev().map(|&p| (p, Step::Enter(next))));
stack[pos].1 = Step::Exit(Pending { parents: parsed.parents, ..., open_records, info });
```

**Attacker and trigger:** A hostile upstream builds an "octopus lattice": M chained commits `C_i` with parents `[C_{i-1}, S_1..S_K]`.
- The first parent is popped first, so the K sibling frames of every level stay on the stack until the root: M×K live frames.
- `Step::Exit(Pending)` is stored inline, so every `Enter` slot is the full width of `Pending` (a few hundred bytes), against about 48 bytes of raw header per parent.
- `Pending.parents`, `expected_h1`, `open_records` and `info` are also retained per pending frame and never charged to `room`.
- Example: M=500, K=20,000 gives 10M frames, which is multi-GB RSS. The pack is a few MB because the near-identical commits delta-compress.

**Impact:** Out-of-memory kill of any Full walk on that repo, including a throwaway clone with global hooks. Single process.

**Fix nuances:**
- Do not fix this with a parent-count cap alone. A cap is a new poison pill and needs its own non-tamper status.
- Push one frame per commit with a parent cursor, so depth equals path length.
- Box `Pending` so `Enter` slots are small.
- Charge parsed metadata to `room`. On exhaustion, drop it and re-parse on exit using the existing `Body::Reload` path. That costs a second read for deep commits on huge linear histories, bounded by the same budget.

## A02-05 — High — DoS-Memory: probe retains 256 full commit bodies outside every budget

**Location:** `src/chain/parallel.rs`, `probe_cold_depth` and `prefetch_cold_history`.

```rust
for _ in 0..PARALLEL_THRESHOLD { ... probed.push((cur, raw)); }
commit_meta.insert(oid, CommitMeta { tree, parents, raw: Some(raw) });   // probed: unconditional
```

**Attacker and trigger:** 256 first-parent commits, each just under `MAX_METADATA_OBJECT_BYTES`, for example with long compressible messages. Zlib and deltas keep the pack tiny.

**Impact:**
- Peak retention is 256 × the per-object cap. The magnitude depends on that constant, which I could not see.
- This bypasses both `MAX_CACHED_COMMIT_BYTES` (which applies to stage 1 only) and the walk's `room`.
- It runs on every Full walk, including small repos, because the probe precedes the threshold decision.
- Separately, `CommitMeta.parents` for all candidates is unbudgeted. The A02-04 lattice inflates it too.

**Fix nuances:**
- Charge probe bytes to a budget and keep only `(tree, first_parent)` once it is exceeded.
- That relaxes the "never reads a commit twice" property to "at most twice for oversized commits".
- Aborting the probe instead would let an attacker switch off parallelism. That costs only speed and is acceptable.

## A02-06 — High — DoS-Memory: workers × blob size × delta cache

**Location:** `parallel.rs`, `BatchWorker::spawn` and stage 2b.

```rust
cmd.args(["-c", "core.deltaBaseCacheLimit=256m", "cat-file", "--batch"])
let Ok(dig) = stream_hash_blob_reader(ctx, size, reader) else { return false; };
```

**Attacker and trigger:**
- `MAX_PREFETCH_OBJECT_BYTES` guards commits and trees only. Blobs of any size go to all workers.
- git-bolt streams the blob, but each `git cat-file` child materialises it. Delta-stored blobs are fully materialised whatever `core.bigFileThreshold` says, plus base, plus up to 256 MiB of delta cache.
- A hostile pack with a few thousand large, near-identical blobs stored as deltas against one base is tiny on the wire.
- With up to 32 workers this is roughly 32 × (blob + base + 256 MiB). The sequential verifier pays 1×.

**Impact:** Machine-level memory pressure or out-of-memory kill during clone or fetch hooks.

**Fix nuances:**
- Derive the worker count and per-worker delta cache from one RAM budget, not from core count.
- Route objects above about 16 MiB to a single lane or to the sequential verifier, which is the policy the code comment already states for commits and trees.
- Learning sizes first with `--batch-check` adds one round-trip per blob.
- Asset-heavy repos lose parallelism only for their large blobs. `torvalds/linux` is unaffected.

## A02-07 — Medium — DoS-CPU / Memory: open-claim propagation is quadratic

**Location:** `walk.rs`, `Pending::finish` and `walk()`.

```rust
&& !rc.has_resolved(cache, &scratch.done)            // per descendant
let mut m = (**prev).clone(); m.merge_from(pc)?;     // per merge
let mut prior_claims = cache.prior_claims.clone();   // per ref
observations.merge_from(rc)?;                        // per memo hit
```

**Attacker and trigger:** Commits carrying never-resolvable claims (`g=` for absent OIDs, or copied records). I assume `Evidence` operations are linear in the number of claims S.
- Every descendant pays O(S) in `has_resolved`.
- A chain where each commit adds one new claim allocates a fresh `Rc<Evidence>` of size i at commit i, so retained memory is O(N²).
- Every ref clones and reconciles all claims, even on a full cache hit.
- Every re-encountered parent edge re-merges, which multiplies with A02-04.

**Impact:** One upstream commit taxes all cold walks of that repo. A crafted chain exhausts memory.

**Fix nuances:**
- Persistent or interned claim sets (parent pointer plus delta) make inheritance O(1) and merges proportional to the difference.
- A cap on unresolved claims per commit is reasonable, but exceeding it must produce an "unverifiable assertions" status, not a failure. Legitimate monorepos with hundreds of submodules must stay under it.

## A02-08 — Medium — DoS-CPU: remote can cheaply discard the Frontier

**Location:** `src/cache/frontier.rs`, `Seal::capture`, `Sources::validate`, `Frontier::open`.

```rust
Some((_, None)) => return None,                                   // pack fp changed, no witness
if !extra.is_empty() && !ObjectIndex::check_disjoint(&extra, &files.loose) { return None; }
```

**Attacker and trigger:**
- Packs get a witness only within a cumulative 64 MiB budget at publish, so any real monorepo pack is unwitnessed.
- Git updates a pack's mtime whenever an object already in it is written again. A hostile remote can force this by including one already-present object in a small fetch that goes through `unpack-objects`. Local `git add` or revert does it too.
- A thin pack completed with bases that are loose locally also resets, via `check_disjoint`.
- On non-Unix, `Cutoff::stable` is always false, so more than 32 MiB of loose objects disables the Frontier until gc.
- After a reset, `open` falls through to an empty `Catalog`, and the next hook does a full cold walk with the worker pool.

**Impact:** Minutes of all-core CPU per fetch on large repos, repeatable. Per repo.

**Fix nuances:**
- The source comment shows the 64 MiB limit was chosen to avoid stalling clones.
- Re-reading a multi-GiB pack through BLAKE3 should cost seconds; the cold walk it avoids costs minutes. Consider an always-witness policy with lazy computation after first publish, or a config knob.
- Do not substitute the pack trailer checksum. That is SHA-1-strength and does not bind the body against local tampering.
- For the thin-pack case, compare the duplicate copies, as the full path already does, instead of resetting.

## A02-09 — Medium — Bypass: Frontier manifest is unauthenticated

**Location:** `frontier.rs`, `Frontier::load`, `Seal::capture`, `pack_mapping`, `lookup`.

```rust
if hash_with_context_key(CONTEXT, body).as_slice() != sum { return None; }   // public context
let mut bytes = vec![u8::from(has_flat)];                                     // constant when no MIDX
```

**Attacker and trigger:** Anyone who can write `<common_dir>/bolt-frontier/`: a repo delivered as an archive, a shared volume, a CI cache, or a co-tenant.
- The checksum uses a public context string, so it is forgeable.
- `identity` needs only the absolute path, which is predictable in CI.
- A seal with `packs=[]`, `loose={}` and the constant no-MIDX mapping passes every "prior member must survive" check vacuously.
- `lookup` then returns catalog facts for any packed object. Only `new_loose` is excluded.
- Storage scope accepts `mark = None`.

**Impact:**
- Forged commit facts flow into `VerifiedCommitInfo::complete`.
- Any hook-path decision that reads `links.digest` or status from a cut trusts the attacker's values.
- That defeats the case git-bolt exists for: someone who altered objects on disk.
- The same lever can plant wrong parent digests to produce false mismatches.

**Fix nuances:**
- Git treats a writable `.git` as game over, so you may choose to accept this risk. If so, document it.
- If not, MAC the manifest with a per-user key held outside the repo, or move the Frontier into the user state directory keyed by identity.
- The costs are that shared repos lose cross-user reuse and that stale entries need garbage collection.
- As cheap hardening, reject a non-empty catalog paired with an empty seal.

## A02-10 — Medium — DoS-CPU: failed walks are not memoized

**Location:** `verify.rs`, `inspect_tip`; `walk.rs`, `walk()`.

```rust
if !report.status.is_failure() { scratch.accept(cache); }
```

**Attacker and trigger:** A poison commit deep in history (A02-01) plus many refs; a hostile remote controls the ref count. Each ref re-enters every commit down to the failure. Each also re-runs `prefetch_cold_history`: probe, `rev-list`, worker spawn, and a full stage-1 read of all commits.

**Impact:** The documented O(refs + commits) becomes O(refs × commits) exactly when the repo is already poisoned. That means hours on large histories with thousands of tags.

**Fix nuances:**
- Blindly accepting partial `done` state would mix in claims from a rejected group, which is presumably why it is discarded.
- A negative memo is safe: record the failing OID and the active-path OIDs (all are its descendants) with the error, short-circuit on `Enter`, and skip prefetch when the tip is tainted.
- Clear the negative memo in `bind_repo` resets.

## A02-11 — Medium — DoS-CPU: deferred tree rounds

**Location:** `parallel.rs`, stage 2c.

```rust
while !deferred.is_empty() {
    let (done, retry) = hash_tree_wave(&mut workers, &deferred, ...);
    if done.is_empty() { break; }
```

**Attacker and trigger:** Levels record the shallowest discovery depth. `tree_memos` is immutable within a wave.
- A root tree lists `T_1..T_n` directly, and each `T_i` also contains `T_{i+1}`. All land in level 1.
- Each round then completes exactly one tree and re-reads all the rest.
- If each tree is padded with blob entries sorted before the subtree entry, each re-read also re-parses and rebuilds `canon`.
- A subtree that prefetch skips (oversized, or a broken worker's chunk) makes all its ancestors retry every round while anything else progresses.

**Impact:** About n²/2 tree reads per chain, or O(`MAX_TREE_DEPTH` × trees) overall, against O(trees) for the sequential verifier. Magnitude depends on `MAX_TREE_DEPTH`.

**Fix nuances:**
- Prefetch is only acceleration, so the simplest fix is to bound deferred work: at most two or three rounds, or total re-reads no larger than the original tree count. Leave the rest to the memoized sequential verifier.
- A true topological order needs child-edge lists in memory, which is expensive on large histories.

---

## Lower-impact amplification notes

- **Whole-history enumeration on small increments:** `discover_commits_rev_list` runs `git rev-list <tip>` with no boundary, then calls `cache.load_cut` for every OID. A fetch of 256 trivial commits forces O(history) catalog lookups. Load cuts lazily during the BFS instead.
- **Frozen v3 pins:** `verify_commit_v3_frozen` and `compute_commit_tree_v3_frozen` take no session cache. Many v3-profile pins into one large repo would cost O(pins × history) on top of the b31 walk, if the frozen path is as uncached as its signature suggests.
- **Submodules:** `verify_submodules_for_commit` creates a fresh memory-only session per gitlink, with no dedup by sub-repo and OID.

## Not assessable from this partition; please confirm elsewhere

- **Overlay tree bomb:** Is `compute_tree_digest_with_lookup` memoized per call for overlay maps (`GitlinkLookup::H1` / `B31`)? Comments say overlay trees are not memoized. Without a per-call OID memo, a DAG of trees with a gitlink at the leaf is an exponential walk.
- **Prefetch inputs:** Does `absorb_prefetched` feed `record_input`? If not, facts can be published for objects whose sources were never certified.
- **Replace refs:** Does `scrubbed_git_cmd` disable replace refs and grafts for the workers and `rev-list`?
- **Index panic:** Is `LinkReport::plan(..).parents.len()` always equal to `parsed.parents.len()`? `i.links.parents[idx]` in `Pending::finish` panics otherwise.
- **Out of scope here:** global Notebook poisoning, `doctor --repair`, WAL and lock handling, and YAML parsing.

## What held up

- The pipelined batch size cannot deadlock on the pipe.
- Prefetch tree discovery dedups by OID, so there is no path explosion there.
- DFS cycle detection is correct.
- `count_bounded` decoding bounds allocations.
- Only hex OIDs reach subprocess arguments.
- A prefetch worker that fails mid-batch is disabled rather than left desynchronized.