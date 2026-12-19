# Audit of partition p03-index-and-spec (`src/index.rs`, `SPEC.md`) — git-bolt v5.0.0

**Result: not a PASS.** I found 13 concrete defects (5 Medium, 8 Low) and no Critical or High ones. In the code shown, no path accepts an unverified hint as verified, forges an exit 4, or writes a ref before verification.

This is a read-only review of the two files provided; nothing was compiled or run. Several findings depend on helpers outside this partition (`error.rs`, `hex.rs`, `chain/*`, `git.rs`), and each says so where it applies.

---

## Medium

### P03-01 — Medium — Unbounded allocation driven by an untrusted remote shard

**Location:** `src/index.rs`, `read_blob_bounded_in`

```rust
/// verifies `type == "blob"` and `size <= MAX_SHARD_BYTES` BEFORE allocating the body,
...
let size: usize = parts[2].parse().map_err(|_| format!("invalid blob size {:?}", parts[2]))?;
let mut body = vec![0u8; size];
reader.read_exact(&mut body)
```

`MAX_SHARD_BYTES` no longer exists, so the doc comment promises a check the code does not perform.

**Failure mode:**
1. The victim runs `git bolt index fetch <remote> <52-char id>`.
2. The hostile remote's `refs/bolt/index` root tree names a multi-gigabyte, highly compressible blob as shard `<xx>` (roughly 1000:1 under zlib, so the transfer is cheap).
3. In the partial-clone path, `GIT_NO_LAZY_FETCH=0` lets `cat-file --batch` fetch the blob lazily and report its true size.
4. `vec![0u8; size]` either aborts the process (SIGABRT, outside the 0–4 exit contract) or succeeds under overcommit and is OOM-killed during `read_exact`.
5. All of this happens before `validate_shard` sees a single byte.

The same applies to a locally fetched, untrusted `refs/bolt/index` in `lookup_index`.

**Fix:**
- Before allocating, reject any size where `size <= 8` or `(size - 8) % row_len(fmt) != 0`.
- Read the 8-byte header first and validate it.
- Stream rows in fixed chunks, checking order as you go and keeping only rows inside `[lo, hi]`. Alternatively, use `Vec::try_reserve_exact` and map failure to `BoltError::policy`.
- Correct the doc comment.

### P03-02 — Medium — `index fetch --into` offline probe swallows every exit-2 failure

**Location:** `src/index.rs`, `fetch_index`

```rust
match verify_candidate_commit(repo, &exact_digest, &oid, true, opts.strict) {
    Ok(()) => { return Ok(FetchResult { ... }) }
    Err(e) if matches!(e.kind(), FailureKind::PolicyOrInvalid | FailureKind::StatedDigest) => {}
    Err(e) => return Err(e),
}
```

**Failure mode:** SPEC §6.4 rule 2 allows only "policy/shallow misses or clean tip-digest inequality" to fall through, and says Notebook disagreements MUST propagate. But `verify_candidate_commit` maps every `report.status.failure_message()` to `stated_digest`. That includes ancestor `bolt-parent` or tree mismatches and malformed commitments, not just a tip that differs. Any exit-2 error returned by `inspect_revision_links(...)?` is caught by the same arm.

1. The existing `--into` ref has a genuinely broken commitment somewhere in its history.
2. The probe discards the exit-2 error.
3. The remote fetch proceeds; a different commit with the requested H3 verifies.
4. `update-ref` replaces the ref and the command exits 0. The integrity failure was never reported.

Whether Notebook disagreements are also swallowed depends on whether `error.rs` gives them `FailureKind::StatedDigest`; that needs confirming.

**Fix:** In the probe, inspect with `expected = None`. Propagate any `failure_message()` and any non-policy error. Fall through only when the chain is clean and the computed digest differs from the requested one, or on a policy/shallow miss.

### P03-03 — Medium — `index update` silently omits commits whose H3 is `None`

**Location:** `src/index.rs`, `update_index`

```rust
let h3 = if let Some((_, cached_h3)) = session.cached_commit_ids(oid) {
    cached_h3
} else { ... session.links(oid).and_then(|l| l.digest) };
if let Some(d3) = h3 { dirty.entry(dig[0])... }
```

**Failure mode:** `cached_h3` is an `Option`. A cache hit carrying `None` skips recomputation, and the commit is then dropped with no error. A `None` after a fresh inspection is dropped the same way.

- The published index is no longer "all commits reachable from `refs/heads/*` and `refs/tags/*`" (§6.4).
- Its OID now depends on local cache state, which breaks "any two v2 writers produce the bit-for-bit identical index commit".
- Incremental runs never revisit the omitted commit because it sits under `cp.tips`, so incremental and `--rebuild` can diverge.
- `UpdateSummary.new_commits` still counts the dropped commit.

Whether a `(_, None)` cache entry can actually occur depends on `chain/cache.rs`; the code here permits it.

**Fix:** Treat `Some((_, None))` as a cache miss and fall through to the inspection branch. If the digest is still `None` after inspection, return a hard error, since shallow clones were already refused. Never skip.

### P03-04 — Medium — Prefix ambiguity is checked against one source only

**Location:** `src/index.rs`, `lookup_index`

```rust
if matches!(lookup, ShardLookup::NotFound) { /* Notebook consulted only here */ }
...
if let ShardLookup::Found { digest: nb_dig, oids: nb_oids } = group_notebook_matches(matches) { ... digest = nb_dig; ...
```

**Failure mode:**
1. The user queries an 8-character prefix (40 bits, which is grindable).
2. The untrusted or stale index holds exactly one digest D1 with that prefix: the attacker's commit, reachable from a fetched tag.
3. The Notebook holds the intended commit D2, which is not indexed yet (for example, only on a remote-tracking ref).
4. D1 verifies and is returned with `verified: true`. The Notebook is never consulted, so the ambiguity is never detected.

The reverse also happens: if D1's candidates are unavailable locally, the fallback returns D2 without reporting that the prefix matched two digests.

§6.4 rule 2 says to fail closed on "ambiguous prefixes matching more than one distinct BLAKE3 digest". An untrusted index can hide that ambiguity just by leaving rows out.

**Fix:** When `!query.is_exact()`, always take the union of digests from the index shard and `Notebook::find_commits_by_b3_range`. Return `Ambiguous` if more than one distinct digest is present, and only then verify.

### P03-05 — Medium (spec) — §4 rule 3 rejects ordinary ref names starting with `b3-`

**Location:** `SPEC.md` §4 rule 3

> "reject as a malformed pin if `payload` looks like a truncated, mistyped, uppercase, or hyphen-suffixed digest (`>= 8` Crockford/ASCII alphanumeric characters …)"

**Failure mode:** The legacy `blake3-` rule (rule 4) only fires on hex-only payloads, specifically so descriptive branch names survive. The `b3-` rule has no such carve-out.

- `refs/heads/b3-benchmarks`, `b3-refactoring`, `v1.0+b3-experimental` and `b3-12345678` all count as malformed pins.
- With the hook installed, anyone who pushes such a branch to a shared remote makes the `reference-transaction` fail for every git-bolt user who fetches it.
- `index fetch --into refs/heads/b3-…` is refused through the same extractor (`validate_target_ref`).

This needs confirming against `src/hex.rs`, which is outside this partition.

**Fix:** Tighten the heuristic to digest-shaped payloads only. For example: a payload made entirely of Crockford-alphabet characters, 40 or more long but not exactly 52 (or 52 with bad trailing bits), or 8 or more Crockford characters followed by `-`, `~`, `^`, `@` or `:`. Add `b3-benchmarks` as a positive test vector.

---

## Low

### P03-06 — Low — Unbounded, attacker-controlled candidate fetch loop

**Location:** `src/index.rs`, `fetch_index`

```rust
for candidate in &candidates { ... run_bounded_status_stderr(fetch_cmd, &fargs, "git fetch candidate")?; }
```

**Failure mode:** A hostile remote shard lists N OIDs for the requested digest; `lookup_shard` has "no artificial candidate cap". The client then:
- runs N sequential network fetches, each pulling full, unverified history into the real object store (one pack per fetch);
- fetches candidates that are already present locally;
- pipes N OIDs through `existing_commit_mask`, which can deadlock if `run_output_with_input` (in `git.rs`) does not write stdin on a separate thread.

**Fix:**
- For the remote path only, cap the candidate count (for example 64, configurable) with an explicit policy error.
- Run `existing_commit_mask` first and skip candidates already present.
- Confirm `run_output_with_input` is threaded.

### P03-07 — Low — `--into` is not checked to be a direct ref

**Location:** `src/index.rs`, `validate_target_ref` and `fetch_index`

```rust
let existing_oid = resolve_exact_ref_opt(repo, into)?;   // for-each-ref resolves symrefs
... ["update-ref", "--no-deref", into, &new_hex, &old_hex]
```

**Failure mode:** §6.4 rule 2 requires `--into` to be a direct ref. If it is an existing symref, such as `refs/remotes/origin/HEAD` or a symref to `refs/bolt/index`:
- the offline fast path reports success for a ref that is merely an alias; or
- the compare-and-swap passes against the resolved value and `--no-deref` silently turns the symref into a direct ref.

**Fix:** Run `git symbolic-ref -q <into>` (or `for-each-ref --format=%(symref)`) and reject with a policy error if the result is non-empty.

### P03-08 — Low — Incremental update carries untouched shards forward without validating them

**Location:** `src/index.rs`, `update_index`

```rust
&& let Ok((shard_map, false)) = read_index_shards(repo, &idx_oid)
...
let mut prev = match decode_shard(&raw, fmt, shard) { Ok(p) => p, Err(_) => return update_index(repo, &UpdateOptions { rebuild: true }) };
```

**Failure mode:** Only dirty shards are decoded. Other shard OIDs are copied into the new tree with no header or version check.

- If a v4.0.0 checkpoint can ever satisfy `CHECKPOINT_HEADER` ("…-v3"), v1 shards (keyed by H1) are republished under the "git-bolt index v2" commit. That differs from `--rebuild`. **Verify that the v4.0.0 checkpoint header is different.**
- A corrupt untouched shard is never repaired.
- A missing shard blob gives a hard error ("rerun with --rebuild"), while a corrupt one triggers an automatic rebuild. The two cases should behave the same.

**Fix:** On the incremental path, run `validate_shard` on every carried-over shard, or record the shard format version and a per-shard BLAKE3 in the checkpoint. Treat missing the same as corrupt and rebuild automatically.

### P03-09 — Low — The 256 KiB list cap breaks the forward-compatibility extension point

**Location:** `src/index.rs`, `fetch_index` and `read_index_shards`

```rust
run_scratch(&["rev-list", "--objects", "--missing=print", "refs/bolt-fetch/index"], ...)   // MAX_TREE_LIST_BYTES
```

**Failure mode:** The spec says non-`<00..ff>` root entries are "ignored by v2 readers". But `rev-list --objects` recurses into extension subtrees, and `ls-tree` output is capped too. A future index (or a hostile one) with a few thousand extension objects makes `index fetch` and `index lookup` fail with "output exceeded".

**Fix:** Detect a partial clone by checking only the shard blob that is needed (`cat-file -e <blob>` with lazy fetch disabled). Parse `ls-tree -z` as a stream instead of capping it.

### P03-10 — Low — A malformed untrusted index blocks the Notebook fallback

**Location:** `src/index.rs`, `lookup_index`

```rust
let (mut shards, _) = read_index_shards(repo, &idx_oid)?;
... lookup = lookup_shard(&raw, repo.object_format, query)?;
```

**Failure mode:** A v1 index left over from v4.0.0, bad magic, a missing blob, or any other shard corruption makes `?` abort with exit 1. The Notebook may hold the answer but is never consulted. After an upgrade from v4, every `index lookup` fails until someone runs `--rebuild`.

**Fix:** On a policy-kind index read or validation error, warn on stderr, treat the index as `NotFound`, and continue to the Notebook. Keep propagating non-policy kinds.

### P03-11 — Low — A repo-scale ceiling remains on the checkpoint

**Location:** `src/index.rs`, `load_checkpoint`

```rust
const MAX_CHECKPOINT_BYTES: u64 = 16 * 1024 * 1024;
... read_bounded_regular_bytes_opt(&checkpoint_path(repo), MAX_CHECKPOINT_BYTES, ...).ok()??
```

**Failure mode:** `save_checkpoint` writes without a limit. Above roughly 370k (SHA-1) or 240k (SHA-256) distinct tips, the file exceeds 16 MiB, the load returns `None`, and every `index update` silently becomes a full rebuild. This contradicts the release's removal of repo-scale ceilings.

**Fix:** Stream-parse the checkpoint without a size cap (still refusing non-regular files and symlinks). Alternatively, store a BLAKE3 of the sorted tip list plus the tips in a sidecar file.

### P03-12 — Low — The index can index itself

**Location:** `src/index.rs`, `collect_user_commit_tips`

```rust
for (refname, oid) in repo.for_each_ref_oid(pattern) ...
```

**Failure mode:** A symref `refs/heads/x -> refs/bolt/index` (created before the hook was installed, or with the hook bypassed), or a tag on the index commit, puts the orphan index commit into the tips. With the symref, every `index update` then sees a shrunken history, rebuilds, and publishes a different commit, so it never reaches a fixed point and is not deterministic.

**Fix:** Fail closed if any `refs/heads/*` or `refs/tags/*` ref is a symref to `INDEX_REF` or peels to the current `refs/bolt/index` commit.

### P03-13 — Low (spec) — Normative inconsistencies in `SPEC.md`

- **§3.3 hook stdin cap.** The spec says "on stdin (capped at 64 MiB)", and the preamble makes stated caps normative. The release removes the hook-stdin ceiling. Either the code or the spec is wrong; delete or restate the cap.
- **§6.2 duplicate OIDs.** The first bullet makes a duplicate or unsorted OID in a `.nb` file exit 3. The third bullet makes "Duplicate `<git-oid>` rows" exit 2. State that the on-disk sort/dedup violation is exit 3, and that exit 2 applies only to merge-time or legacy `.tsv` disagreements.
- **§6.2 length arithmetic.** Require that `24 + n_sha1*53 + n_sha256*65` be computed with checked arithmetic, since the `u64` counts come from the file.
- **§6.1 rule 4.** `--tree-only` requires a "matching **signed** `Bolt-Commit:`" trailer, but the behaviour under `--allow-unsigned` is unspecified. Without a signature, a name pin would be "verified" against attacker-authored text. Specify rejection.
- **§6.1 profile mixing.** Mixing profiles between `Bolt-Tree:` and `Bolt-Commit:` (one `b3:`, one `blake3:`) is not addressed.
- **Stale labels.** The status line still reads "`git-bolt` `2.0` specification". The `parse_index_tree_ex` doc comment says "ignored by v1 readers" where it should say v2.

---

## Checked and found clean

- **Shard codec:** `encode_shard`, `validate_shard` and `decode_shard` handle the 51/63-byte stride, header fields, non-empty exact-multiple body, and strict whole-row ordering correctly.
- **Shard search:** the `lookup_shard` binary search and range scan are correct. The `unreachable!` on an exact query holds provided `decode_crockford_prefix` returns `lo == hi` for 52 characters.
- **Root tree parsing:** `parse_index_tree_ex` correctly handles NUL-delimited records, mode/type checks and duplicates.
- **Exit-code propagation:** `verify_candidates_locally` and both fallback paths in `lookup_index` propagate non-policy kinds.
- **Ref updates:** every `update-ref` uses compare-and-swap with `--no-deref`.
- **Fetch isolation:** hooks are nulled, `ext::` is blocked, submodule recursion is off, `--no-write-fetch-head` is set, `--` precedes the URL and remote name, and stderr is bounded and sanitised.