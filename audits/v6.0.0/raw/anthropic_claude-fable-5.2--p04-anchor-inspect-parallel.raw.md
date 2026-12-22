# Partition p04-anchor-inspect-parallel audit: `src/anchor.rs`, `src/hooks/inspect.rs`, `src/chain/parallel.rs`

**Verdict: FIX_FIRST.** I found no Critical or High defect and no digest-soundness or profile-conflation bug in these three files. There are seven Medium/Low findings: two exit-code-classification risks on the frozen-`v0` path, one resource-bound defect in the cold-walk prefetcher, and several fail-open or consistency gaps.

Nothing was compiled or run; all findings are from reading the three files. Several depend on code outside this partition (`legacy_v3.rs`, `error.rs`, `cache.rs`, `walk.rs`), and each finding says what to confirm.

---

## P04-01 — Medium — Prefetcher fetches commits behind Frontier cuts

**Location:** `src/chain/parallel.rs`, `discover_commits_rev_list` and `prefetch_cold_history`

```rust
cmd.args(["rev-list", &tip.to_hex()])
...
for oid in all_rev_list {
    ...
    cache.load_cut(&oid);
    if cache.get_verified(&oid).is_none() { candidate_commits.push(oid); }
}
```

**Failure mode:**
1. A repo has 1M commits and a Frontier cut 300 commits behind the tip. The first-parent probe reaches 256 uncached hops and the prefetcher starts.
2. `git rev-list <tip>` lists all 1M commits. It is not bounded by cuts or shallow grafts (in `allow_shallow` mode).
3. `load_cut` runs once per historical commit. Every commit that is not individually recorded as verified becomes a candidate.
4. Stage 1 runs `cat-file` on all candidates and retains up to `MAX_CACHED_COMMIT_BYTES` (1 GiB) of raw commit bytes. The reachability BFS then discards almost all of it.

The module header promises work only "without crossing a Frontier cut". That holds for trees and blobs but not for commits. This applies if the Frontier cache stores cuts rather than every verified commit; confirm in `cache.rs`.

The guard `candidate_commits.len() + probed_commits.len() < PARALLEL_THRESHOLD` is also dead code, because `probed_commits.len()` is always 256 at that point.

**Fix:** Replace the `rev-list` pass with a wave-based BFS from `tip` through the worker pool. Parse parents per wave and stop at `get_verified` and shallow grafts, so only reachable, uncut commits are ever requested. Remove the dead guard.

---

## P04-02 — Medium — Frozen-`v0` arm collapses typed chain errors to exit 1

**Location:** `src/anchor.rs`, `verify_anchor_tag_oid`, `CommitDigestPin::H3` arm

```rust
verify_commit_v3_frozen(...).map_err(|e| match e.kind {
    crate::chain::ChainErrorKind::Mismatch => BoltError::stated_digest(e.message),
    _ => BoltError::policy(e.message),
})?;
```

**Failure mode:** Every other call site uses the `From<ChainError>` conversion; for example `inspect.rs` uses `Err(e) => return Err(BoltError::from(e))` for the same function. Here, any non-`Mismatch` kind from the frozen verifier is forced to policy (exit 1). If `ChainErrorKind` has kinds that map to exit 3 or 4, `verify tag` on a `v0` tag reports exit 1 while `check` on the same ref reports the typed code. Confirm the kind list in `error.rs`.

**Fix:** Use `.map_err(BoltError::from)?`, the same conversion `inspect.rs` relies on.

---

## P04-03 — Medium (conditional) — No shallow guard before comparing a frozen-`v0` commit pin

**Location:**
- `src/anchor.rs`, same H3 arm: `verify_commit_v3_frozen(repo, &ctx, &commit_oid, active_allow_shallow)` followed by `if frozen.digest != exp_h3 { … stated_digest … }`
- `src/hooks/inspect.rs`, `inspect_revision_links`: `Ok(frozen) if frozen.digest != exp_v3 => DigestMismatch`

**Failure mode:** The `b31` and `H1` arms turn a shallow boundary into exit 1, because their digest is `None` ("missing computed…", "shallow boundary?"). The `v0` arm has no such guard. If `legacy_v3` returns `Ok` with a digest computed over truncated history when `allow_shallow` is set, a correct `v0` tag in a shallow clone yields exit 2 ("stated digest disagreement") instead of exit 1. With an evidence sink, that also captures false evidence. Confirm what `verify_commit_v3_frozen` returns at a graft.

**Fix:** Before any commit-level comparison in both files, add:

```rust
if report.shallow_boundary_hit() {
    return Err(BoltError::policy("shallow boundary: cannot verify full-history commit pin (unshallow or use --tree-only)"));
}
```

---

## P04-04 — Low/Medium — Well-formed anchors outside the final paragraph are silently ignored

**Location:** `src/anchor.rs`, `signed_tag_body`, `trailing_trailer_paragraph`, `tag_body_mentions_bolt_anchor`

```rust
if rest.starts_with(b"-----BEGIN ") { return &body[..offset]; }
```

**Failure mode:** Two cases make a signed tag with valid pins look like a plain tag.
- A signed tag whose `Bolt-Tree:` / `Bolt-Commit:` lines are followed by one more paragraph (for example a `Signed-off-by:` footer).
- A signed tag whose message contains any earlier line starting with `-----BEGIN ` (for example a quoted PEM block). Truncation happens at the first such line of any label. Git itself splits at the last recognised signature marker.

In both cases `tag_body_mentions_bolt_anchor` returns false. As a result:
- `TagFilter::Anchored` skips the tag and still exits 0.
- `TagAnchors::for_update` treats it as ordinary, so hooks stop enforcing it.
- `verify_signed_anchor_tag_for_commit` reports "no `Bolt-Commit:` trailer".

`create_anchor_tag` cannot produce such tags, but tags from other tools could have this shape. Whether 5.x-published tags are affected depends on the 5.1 trailer parser, which I have not seen; trailing-paragraph parsing is new in 6.0. If they are, their meaning changes with no diagnostic. Whitespace-only lines are also not treated as paragraph separators, unlike Git's trailer rules.

**Fix:** After choosing the trailer paragraph, scan the rest of the signed body. If any line outside it starts with `Bolt-Tree: b3:`, `Bolt-Tree: blake3:`, `Bolt-Commit: b3:` or `Bolt-Commit: blake3:` and decodes, return `Err("misplaced Bolt-* trailer outside final paragraph")` (policy, exit 1). Prose such as `Bolt-Tree: docs-example` does not decode and stays ignored. Restrict truncation to Git's four signature markers, or keep the first-marker rule and apply the same misplaced-pin check to the text after it.

---

## P04-05 — Low — `create_anchor_tag` discards the chain report; `allow_shallow` is not handled

**Location:** `src/anchor.rs`, `create_anchor_tag`

```rust
let _report = crate::chain::verify_commit_chain_in_session_oid(repo, &ctx, &commit_oid, None, true, &mut session)?;
```

**Failure mode:**
- `format_digest_bound_tag` rejects `report.status.failure_message()` and maps `DigestMismatch` to exit 2. The signed-tag path ignores the report entirely. A non-`Err` failing status (for example `Unsupported`) would be signed into a publisher anchor tag. Confirm which statuses the `verify_*` variant returns as `Ok`.
- With `opts.allow_shallow = true` in a shallow clone, one of two things happens. Either `links.digest` is `None` and the user gets "missing computed canonical b31 commit digest" with no shallow hint, so the option cannot succeed. Or, if a digest is produced at a graft, a truncated-history `Bolt-Commit` is signed.

**Fix:** Bind `report`. Apply the same two checks as `format_digest_bound_tag`. Add `if report.shallow_boundary_hit() { return Err(BoltError::policy("shallow clone: cannot sign Bolt-Commit …")) }`.

---

## P04-06 — Low — Exit-code inconsistencies in `inspect_revision_links`

**Location:** `src/hooks/inspect.rs`

```rust
let want_b31 = agree(pin_b31, expected_b31.copied(), …).map_err(BoltError::policy)?;
...
if let Some(expected) = want_h1 && report.status.failure_message().is_none() && report.digest != Some(expected) {
    return Err(BoltError::policy(… "(shallow boundary?)"))
```

**Failure mode:**
- `git bolt check v1+b3-X --expect b3:Y` with X ≠ Y exits 1 before any verification. Without the ref pin, the same wrong `--expect` exits 2. In `anchor.rs`, the equivalent name-versus-body conflict is `stated_digest` (exit 2). Automation keyed on exit 2 misses the event.
- The `want_h1` fallback reports a policy error with a shallow hint even when `report.digest` is `Some(other)`. That is a real mismatch (exit 2) if the state is ever reachable. It also gates on `failure_message()` while its neighbours use `is_failure()`.

**Fix:** Do not pre-reject the pin/`--expect` conflict; let both be compared to the computed digest, or classify the conflict as `stated_digest`. Split the fallback: `None` gives policy, `Some(other)` gives `DigestMismatch`.

---

## P04-07 — Low — Prefetch memory ceiling and broken-worker selection

**Location:** `src/chain/parallel.rs`

```rust
cmd.args(["-c", "core.deltaBaseCacheLimit=256m", "cat-file", "--batch"])
...
let w = active_worker_count(workers.len(), frontier.len());
… workers[..w].iter_mut().zip(frontier.chunks(chunk_sz))
```

**Failure mode:**
- Up to 32 workers at 256 MiB of delta cache each is 8 GiB of child-process memory. Add the 1 GiB commit budget and per-worker tree buffers. `available_parallelism` ignores memory limits, so a many-core, memory-capped CI container can be OOM-killed mid-verification with no typed exit.
- Broken workers stay in the pool and are chosen first. If `workers[0]` breaks in stage 1, every later wave of 128 items or fewer goes only to it and is silently dropped. This is not a correctness problem, because the sequential verifier still decides. It does silently disable the acceleration.

**Fix:** Set the per-worker limit to `min(256m, total_budget / n_workers)`. Run `workers.retain(|w| !w.broken)` after each stage and bail out if one or fewer remain.

---

## Checked with no defect found

- **Trailer parsing:** `trailing_trailer_paragraph` index arithmetic (CRLF, leading/trailing blank lines, single paragraph); duplicate-trailer rejection; unsigned text after armor is ignored.
- **Signed scope:** everything git-bolt parses is a prefix of what Git signs.
- **Tag agreement rules:** the rename check precedes name/body agreement, so alias refs cannot force exit 2; the mixed-profile name/body check; tree-only rule 4.
- **Tag creation:** read-back and rollback in both creation paths; `GIT_BOLT_SKIP_HOOK`; `tag.gpgSign=false`.
- **JSON output:** `format!` argument counts and validity.
- **Prefetcher:** micro-batch pipe sizing (no deadlock); kind checks, so a wrong-type object never gets a memo; termination of the deferred-retry loop; chunk/worker zipping.

**Could not confirm from this partition:**
- Whether `hash.rs` applies tree checks beyond `parse_git_tree_oid`, `validate_sorted_unique` and `encode_canonical_tree_oid`. If it does, parallel and `GIT_BOLT_SINGLE_THREAD` runs could accept different trees.
- Whether `scrubbed_git_cmd` disables replace refs.