# Audit of partition p05-index-and-spec (`src/index.rs`, `SPEC.md`) — git-bolt v6.0.0

**Verdict: FIX_FIRST.** Two High specification defects affect what a `b31` digest binds, and two Medium fail-open / exit-code defects sit in `lookup_index`. I found nothing Critical in `src/index.rs`: the `GBIX` v3 codec, bounds checks, tree parser and `--into` compare-and-swap all held up.

**Scope caveat.** Only `src/index.rs` and `SPEC.md` were supplied, and nothing was compiled or run. `LEGACY.md`, `vectors/b31-kats.json`, `lean/GitBolt/Canonical.lean` and the helper modules were not visible, so I could not check KAT or Lean parity. Assumptions that depend on unseen code are listed at the end.

---

## High

### P05-01 — High — Unverified `g=` assertions leave the gitlink target unbound by the `b31` digest; SPEC says only "warns/fails"

**Location:** `SPEC.md` §3.2 and §4.

> `Gitlink (160000) WITH a b31 assertion d … : <mode-ascii> <name-bytes>\0\x04<d[32]>`
>
> `… and warns/fails if gitlink g= entries exist that are unverifiable without --verify-submodules or disagree with checked-out submodules.`

**Failure mode:**
1. Honest commit `C` has gitlink `sub → S` and header `g=S:ds`. Its canonical tree entry is `160000 sub\0\x04 ds`; the native OID `S` is not hashed.
2. `bolt-links` is omitted from the canonical commit (§3.3), so the `S → ds` mapping is not hashed either.
3. An attacker builds `C'` identical to `C` except the gitlink points to a malicious `S'` and the header says `g=S':ds`. `C'` has the same tree digest and the same `b31` commit ID as `C`.
4. If the verifier takes the "warns" branch because the submodule objects are absent, a `+b3-<ID>` tag or a v4 pin verifies `C'` with exit `0`.

A commit with a `g=` assertion is therefore more weakly bound than one without, where `\x01<oid>` at least binds the OID. "warns/fails" is also not implementable: two conformant tools return different exit codes.

**Fix:**
- Make §4 normative: a `g=` entry that is substituted into `H_tree` MUST be verified against the submodule commit's computed `b31` digest.
- If it cannot be verified, the result MUST NOT be exit `0` (exit `1`, "unverifiable gitlink assertion"). Disagreement is exit `2`.
- Add positive and negative KATs for both cases.
- Confirm that `src/chain/*` already behaves this way.

### P05-02 — High — §3.2 makes `H_tree` depend on local machine state

**Location:** `SPEC.md` §3.2.

> `Gitlink (160000) WITH a b31 assertion d in the commit's bolt-links b31 g= map (or verified locally from the submodule commit):`

**Failure mode:** A commit has a gitlink and no `g=` entry. Machine A has the submodule checked out and, following the parenthetical, emits `\x04<d>`. Machine B has no submodule and emits `\x01<oid>`. They compute different tree and commit digests for the same commit.

This also contradicts two other statements in the same document:
- §5.2 rule 6: "using the commit's `bolt-links b31` `g=` assertions (or `G = ∅` when absent)".
- The §3.2 Notebook note, which says the stored tree digest is `H_tree(T, ∅)`.

**Fix:** Delete the parenthetical. State that `G` is exactly the `g=` map of the commit's own single valid `bolt-links b31` record, and `∅` otherwise. Local submodule state may only verify an assertion, never create one.

---

## Medium

### P05-03 — Medium — §3.3 commit canonicalization is ambiguous in several places

**Location:** `SPEC.md` §3.3, steps 1–4. Each item below lets two cold implementations compute different digests.

- **(a) Zero kept blocks.** Step 3 says "Each remaining header block joined with `\n`, followed by `\n`". It does not say whether the trailing `\n` is emitted when no blocks remain. For `tree X\nparent P` with no body, one reading gives `tree H\nparent HP` and the other gives `tree H\nparent HP\n`.
- **(b) Trailing LF without a blank line.** For `…committer C\n` with no `\n\n`, "partition on `\n`" yields a trailing empty piece. If it counts as a kept block, the result differs from `…committer C`; if it is dropped, the two raws collide.
- **(c) Stray or duplicate `tree ` / `parent ` blocks.** Step 3 omits every `tree ` and `parent ` block, while step 2 says "each native parent in raw commit order". A `parent <x>` line after `author` is not a parent to Git. The spec does not say whether it is hashed as a parent, silently dropped (malleable), or rejected. The same applies to a second `tree ` line or a missing one.
- **(d) Which `G`.** The spec does not say which map applies when a commit carries zero, several, or malformed `bolt-links b31` lines.
- **(e) Tree validation failures (§3.2).** "Validate … canonical mode bytes" does not say what happens for historical `100664` or `040000` entries, duplicate names, or whether ordering must be strict. It does not say whether the digest is undefined or which exit code applies.

**Fix:** Pin each case in normative text and add one KAT per case:
- (a) Emit the separator `\n` only when at least one block is kept.
- (b) Treat a final empty piece as a retained empty block, or reject it.
- (c) Parents are exactly the contiguous `parent ` lines directly after the first-line `tree `; any other `tree `/`parent ` block is invalid (exit `1`).
- (d) `G` comes from exactly one well-formed record; duplicates are exit `1`.
- (e) Non-canonical modes and non-strict order are exit `1` with no digest.

### P05-04 — Medium — One bad index hint returns exit `2` and skips the Notebook fallback

**Location:** `src/index.rs`, `lookup_index`.

```rust
match verify_candidates_locally(repo, &digest, &oids, !opts.allow_shallow, opts.strict, true) {
    Ok(oid) => oid,
    Err(e) if e.kind() != FailureKind::PolicyOrInvalid => return Err(e),
    Err(index_err) => { if matches!(source, LookupSource::Index) { /* notebook fallback */ …
```

`verify_candidates_locally` returns `first_mismatch` as a `stated_digest` error when no candidate verifies.

**Failure mode:**
1. `refs/bolt/index` was fetched from a remote or is otherwise wrong, and maps digest `D` to an existing local commit `X` whose real digest is `D'`.
2. The local Notebook holds the correct `D → Y`.
3. `git bolt index lookup b3:D` gets a mismatch on `X`. Its kind is not `PolicyOrInvalid`, so the function returns exit `2` immediately.
4. The Notebook fallback only runs for policy errors, so `Y` is never tried.

This contradicts SPEC §6 ("strictly an untrusted lookup hint … skipping bad multi-OID hints and falling back to valid candidates or the local Notebook") and the function's own doc comment. Anyone who can influence the index can turn a resolvable lookup into a false "stated digest disagreement".

**Fix:** When `source == Index` and the error is a candidate mismatch, still try the Notebook candidates. Return the stored index mismatch only if the Notebook also fails to verify. Keep the immediate return for exit `3` and `4`.

### P05-05 — Medium — The prefix cross-source ambiguity guard silently disables itself when the Notebook is unreadable

**Location:** `src/index.rs`, `lookup_index`.

```rust
if !query.is_exact()
    && let ShardLookup::Found { digest: idx_dig, .. } = &lookup
    && let Ok(nb_path) = Notebook::default_path()
    && let Ok(nb_matches) = Notebook::find_commits_by_b3_range(&nb_path, repo.object_format, query.lo, query.hi)
```

**Failure mode:** The code comment says this guard exists so "an untrusted/stale index cannot hide another distinct digest sharing the same prefix". A checksum-failed `GBNB` shard, torn WAL or symlinked Notebook file makes `find_commits_by_b3_range` return an error. `let Ok(..)` discards it, the guard is skipped, and the prefix resolves from the index alone with exit `0`.

The same damaged Notebook produces exit `3` a few lines later, when the index misses and the call uses `?`. So the exit code for a damaged own file depends on whether the untrusted index had a hit.

**Fix:** Propagate the error: `let nb_matches = Notebook::find_commits_by_b3_range(..)?;`. Treat only a genuinely absent Notebook as an empty result.

### P05-06 — Medium — §4 `bolt-links b31` acceptance rules are incomplete

**Location:** `SPEC.md` §4. The spec does not say:

- whether every native parent needs exactly one `p=`, and in raw parent order;
- whether a `p=` naming a non-parent, or a `g=` naming an OID that is not a gitlink in the tree, is rejected or ignored;
- whether a missing `p=` is acceptable ("MUST NOT assign conflicting digests to duplicate parents" implies duplicates are legal, but nothing covers coverage);
- how tokens are separated (exactly one `0x20`?);
- what happens with two `bolt-links b31` lines, or with a `<sha1|sha256>` token that differs from the repository's native format beyond "matches … when present".

**Failure mode:** One implementation accepts a record and exits `0`; another rejects it with `1` or `2`.

**Fix:** State the grammar as ABNF with single-space separators. Specify exact parent coverage and order, define the extraneous-`g=` rule, and limit to one `b31` record per object format. Add negative KATs.

### P05-07 — Medium — Code cites `SPEC.md §6.4` and "rule 2", which do not exist

**Location:** `src/index.rs`, module doc and `fetch_index`.

```rust
//! … See `SPEC.md §6.4` for the normative wire and tree format.
// SPEC §6.4 rule 2: probe existing `--into` commit WITHOUT an expected tip digest so
// broken commitments on `--into` ALWAYS propagate exit 2 …
```

SPEC §6 has no subsections. The "single self-contained SPEC.md" therefore specifies none of the following behaviours that the code implements and that decide exit codes:

- the `--into` fast path and its "always exit 2" rule;
- the non-fast-forward, tag-overwrite and worktree guards;
- the `refs/bolt/` and pin-suffix refusals;
- the 64-candidate remote cap;
- the 8-character minimum prefix and the cross-source ambiguity rule;
- which refs are indexed (`refs/heads/*` and `refs/tags/*` only);
- whether an empty root tree or a non-root index commit is valid;
- the priority of exit `2` over `1` when no candidate verifies.

**Fix:** Restore a §6.x "Lookup and fetch semantics" section with numbered rules and correct the references.

---

## Low

### P05-08 — Low — §5.1 pin grammar is self-contradictory

**Location:** `SPEC.md` §5.1.

> `malformed pin-like suffixes (exact 52-char b3-<52> or >= 40 non-hyphenated alnum after b3-) fail closed`

**Failure mode:** "exact 52-char `b3-<52>`" is the shape of a valid pin. The text does not say whether the `+` is required, what `<prefix>` may contain, or how "conflicting pins" are located. As written, a branch such as `refs/heads/b3-<40-hex>` fails closed.

`validate_target_ref` relies on this grammar through `extract_digest_pin_from_refname`.

**Fix:** Give an exact grammar anchored at the end of the refname, list the precise malformed forms, and add KATs for accepted and rejected refnames.

### P05-09 — Low — `--into` guards compare refnames case-sensitively on case-insensitive filesystems

**Location:** `src/index.rs`, `branch_in_use_by_worktree`, `resolve_exact_ref_opt`, and the tag guard in `fetch_index`.

```rust
} else if field.strip_prefix("branch ") == Some(refname) {
…
if into.starts_with("refs/tags/") {
```

Only the `refs/bolt/` check lowercases.

**Failure mode (macOS/Windows, after `git gc` has packed refs):**
1. `main` is checked out and exists only in `packed-refs`.
2. The user runs `fetch --into refs/heads/Main`.
3. The exact-name lookup finds nothing, so the expected old value is all zeros.
4. `update-ref` creates loose `refs/heads/Main`, which shadows packed `refs/heads/main`.
5. The checked-out branch has moved, bypassing both the worktree guard and the non-fast-forward guard.

`refs/tags/V1` against a packed `v1` bypasses the tag-overwrite guard the same way.

**Fix:** In `validate_target_ref`, list existing refs and refuse any that equals `--into` under `eq_ignore_ascii_case` but not byte-for-byte. Compare case-insensitively in the worktree check and the `refs/tags/` test.

### P05-10 — Low — The incremental "nothing new" path returns success without reading any shard

**Location:** `src/index.rs`, `update_index`.

```rust
if incremental && target_commits.is_empty() {
    let idx_oid = existing_commit.expect("checked Some");
    return Ok(UpdateSummary { index_commit: idx_oid, updated: false, incremental: true, … });
}
```

**Failure mode:** Carried-over shards are validated only when there is a non-empty delta. The only binding to the shard format is the `CHECKPOINT_HEADER` string. If 5.x used the same `# git-bolt-index-checkpoint-v4` header (not visible here), a retired `GBIX` v2 index would be reported as up to date. Every lookup would then fail with "retired GBIX v2".

**Fix:** Before the early return, read one shard header (or run the existing carried-over validation loop) and fall back to a rebuild on failure. Also confirm the 5.1.0 checkpoint header differs.

### P05-11 — Low — Resource bounds are asymmetric

**Location:** `src/index.rs`.

- **`lookup_index`:** there is no candidate cap, unlike `MAX_REMOTE_CANDIDATES = 64` in `fetch_index`. A crafted 64 MiB shard can list about 1.2 million local commit OIDs under one digest, each of which gets a full chain verification.
- **`encode_shard`:** never checks `MAX_SHARD_BYTES`, so a writer can publish a shard every reader rejects.
- **Scratch fetch:** the `--depth=1` fallback fetch and the lazy blob fetch (`GIT_NO_LAZY_FETCH=0`) have no size limit. "Capped at 64 MiB before allocation" covers RAM only, not disk.
- **Candidate fetch:** unverified candidate commits are fetched straight into the real object store before verification, and stay there after an exit `2`.

**Fix:** Apply one candidate cap in `verify_candidates_locally`. Make `encode_shard` error when the total exceeds `MAX_SHARD_BYTES`. Fetch candidates into the scratch repository, verify there or via alternates, and only then bring the verified commit into the real repository.

### P05-12 — Low — Stale comments and dead code contradict the `GBIX` v3 spec

**Location:** `src/index.rs`.

- `IndexRow` doc: `One decoded v2 commit-index shard record (H3-only: digest[1..32] || oid)`. v3 rows carry the full 32-byte digest.
- `read_shard_blob_in` doc: `8-byte "GBIX" v2 header`.
- `parse_index_tree_ex` doc: `Non-<00..ff> entries … are ignored by v1 readers as the forward-compatibility extension point`. The code and SPEC §6 reject them.
- `let has_extensions = false;` is never set, and the `Ok((shard_map, false))` pattern in `update_index` is dead.
- Local variables named `h3` and `cached_h3` hold `b31` digests.
- The preserved-tag return in `fetch_index` reports `shard_bytes: 0` after a real download.

**Failure mode:** An implementer porting from the source comments builds the 51/63-byte v2 row layout or tolerates extension entries.

**Fix:** Correct the comments, drop the bool return, rename the variables, and report the real `shard_bytes`.

### P05-13 — Low — Smaller SPEC gaps

**Location:** `SPEC.md` §5.2, §7, §1.

- **§5.2 rule 1** truncates at the first armor line. Git's `parse_signed_buffer`, as I recall it, splits at the last one. A signer can therefore show Git tools one trailing paragraph and `git-bolt` another. Document the divergence, or reject bodies with more than one armor marker.
- **§5.2** does not define a blank line (whitespace-only?) or the exit code for duplicate trailers.
- **§7** sorts by `(repo, oid)`, which is not a total order when one commit has both a `tree` and a `commit` row. Add scope to the key and state duplicate handling, OID length, and the `G` used for `tree` scope.
- **§1** says "highest severity wins" without stating that severity is the numeric order `4 > 3 > 2 > 1`.

---

## Could not verify from this partition

- **Version nibble on exact queries.** `IndexQuery::parse` delegates entirely to `decode_crockford_prefix`. Nothing in `index.rs` tests that a 52-character query with `v = 0` or `v = 2..15` is rejected, as §2.1 requires.
- **Nibble emitted in messages.** `index.rs` formats digests with raw `to_crockford_32(&[u8;32])` in error messages and the reflog, but with `B31Digest::to_crockford()` elsewhere. If the raw helper emits nibble `0`, `b31` digests are printed as v0 IDs. Add tests for both points.
- **Pipe deadlock.** `existing_commit_mask` pipes an unbounded OID list through `repo.run_output_with_input` to `cat-file --batch-check`. If that helper writes all of stdin before draining stdout, it deadlocks at roughly ten thousand OIDs or more.
- **`repo.cmd()` environment.** I could not see whether it sets `GIT_NO_LAZY_FETCH=1` and `GIT_NO_REPLACE_OBJECTS=1`. Without them, the batch-check can lazy-fetch in a partial clone, and `rev-list` honours `refs/replace` during index builds.
- **Old Git.** `git worktree list --porcelain -z` needs Git 2.36 or later. On older Git, every `fetch --into refs/heads/*` fails with exit `1`.