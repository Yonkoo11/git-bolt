**Scope:** this is a source partition (`p02`/`p03`) covering `src/pins/mod.rs`, `src/cache/catalog.rs`, `src/cache/frontier.rs` and `src/hooks/inspect.rs`. `policy.rs`, `base32.rs`, `chain.rs`, `anchor.rs`, `canonical.rs` and `SPEC.md` were not provided, so findings that depend on them are marked **confirm**. Nothing was compiled or run; line numbers are approximate (≈).

## Verdict: FIX_FIRST

I found no forgery or verification bypass in these four files, and the frontier/catalog cache fails closed in every path I traced. Finding 1 could not be confirmed without `base32.rs`/`policy.rs`; if it holds, it is a v0/v1 format bug on the lockfile write path and should block release. Findings 2–4 are real false-alarm and migration defects.

## Findings, sorted by severity

**1. MEDIUM–HIGH (confirm) — `git bolt lock` writes b31 digests with the raw encoder, not the profile-aware one.**
- Where: `src/pins/mod.rs` ≈L991, `lock_pins`: `writeln!(w, "{repo}\t{}\t{}\tb3:{}", …, to_crockford_32(&entry.digest))`.
- Why it looks wrong: every other place in the file formats through `profile.format_digest(..)` or `display_digest()`. This is the only place a raw `[u8; 32]` is persisted with `to_crockford_32`.
- Consequence: 256 bits is 51 chars plus 1 bit, so a plain encoder zero-pads char #52 to `'0'`/`'g'`. That is the v0 frozen 5.0/5.1 nibble, written under the b31 `LOCKFILE_HEADER`.
- If `parse_lockfile` is nibble-strict, lock-then-verify fails on every row. If it takes the profile from the header only, every 6.0 lockfile carries v0-looking strings, and a digest copied from it into `--expect` or an anchor is read as frozen H3 and falsely mismatches.
- Fix: write `DigestProfile::B31.format_digest(&entry.digest)` (or `B31Digest::from_bytes(..).to_crockford()`). Add a round-trip test asserting char #52 ∈ {`1`,`h`}, and have `parse_lockfile` reject a nibble that disagrees with the header.

**2. MEDIUM — the frozen-v3 anchor check flattens error kinds and has no "could not verify" state.**
- Where: `src/hooks/inspect.rs` ≈L62–79, `inspect_revision_links`.
- Defect A: any `verify_commit_v3_frozen` error that is not `Mismatch` (I/O, missing object, shallow refusal) becomes `CommitmentStatus::Malformed`. Every other check in the function propagates with `?`, and the doc comment promises "preserving typed disagreement vs. policy classification".
- Defect B: the H1 and b31 pins both degrade to a policy error when the digest is unavailable ("shallow boundary?", "incomplete or ambiguous history"). The v3 pin compares the non-optional `frozen.digest` with `allow_shallow = !no_shallow`.
- Trigger: inspect a 5.x `+b3-…0/g` anchored tag in a shallow clone (default `actions/checkout`). The result is either `DigestMismatch` or `Malformed`, i.e. a disagreement alarm instead of "cannot verify". Which one depends on `verify_commit_v3_frozen`, which I cannot see (**confirm**).
- Fix: on non-mismatch errors `return Err(BoltError::from(e))`. Have the frozen verifier return `Option<digest>` at a shallow boundary and map `None` to the same policy error as the b31 path.
- Related (**confirm**): the function accepts only `expected_legacy_h1` and `expected_b31`. Check that the CLI does not feed a v0 `--expect b3:…0/g` in as b31, which would report a false mismatch.

**3. MEDIUM — a 5.x lockfile can become impossible to rewrite.**
- Where: `src/pins/mod.rs` ≈L968–984, `lock_pins` (`has_legacy_remaining`).
- Cause: rows are upgraded to b31 only for repos that reach `workflow_repos`. Rows that stay legacy are those for signed-only repos (deliberately "kept intact" ≈L868), repos no longer referenced, and repos pinned by floating refs under `unlisted ignore`.
- Trigger: a `# git-bolt-pins-v3` lockfile with one such row, then any Dependabot bump. Every `git bolt lock` now fails with "cannot mix pre-b31 standalone entries … remove stale standalone v2/v3 entries first", so the user must hand-edit a machine file.
- Fix: verify-and-upgrade standalone legacy rows through the same path. `fetch_and_compute` already computes all three profiles; check `digest_for(prev.profile)` and rewrite as B31. Alternatively offer an explicit `--prune-legacy`.

**4. MEDIUM — under `unlisted ignore`, lock writes rows that verify never enforces on a bump.**
- Where: `src/pins/mod.rs` ≈L616–620 (`verify_pins`) versus ≈L860–875 (`lock_pins`).
- Cause: `lock_pins` locks every SHA-pinned `uses:` that is not signed-only, governed or not. `verify_pins` skips an ungoverned pin when its `(repo, oid)` has no lock row.
- Trigger: `actions/foo@A` is locked, there is no `pin`/`signed-tag` rule, and the policy says `unlisted ignore`. The workflow is edited to `@B`. Verify silently skips `@B`, then verifies the now-standalone `@A` row and prints `OK`, exit 0.
- Consequence: the lock row gives a false sense of coverage; the only trace is `pins_skipped_unlisted`.
- Fix: treat "repo has any row in `pins.lock`" as lock-governed, so `@B` raises MISSING PIN. Alternatively, do not write rows for ungoverned repos under `Ignore`.

**5. LOW–MEDIUM (confirm) — mapped remotes skip validation, and temp-repo git has no visible protocol allowlist.**
- Where: `src/pins/mod.rs` ≈L201–212 (`resolve_remote_url`) and ≈L214–220 (`run_temp_git`).
- Cause: a `remote_map` hit returns before `validate_remote_spec`.
- Consequence: if `remote_map` can ever be populated from repo-controlled input, or `scrubbed_git_cmd` does not set `GIT_ALLOW_PROTOCOL`, a value such as `ext::sh -c …` is command execution during `verify pins`.
- Fix: validate mapped URLs too, and set `GIT_ALLOW_PROTOCOL=https:ssh` (plus `file` only with `allow_custom_remotes`) in `run_temp_git`.

**6. LOW — the `OK` line claims `b31` for rows verified under H1 or V3.**
- Where: `src/pins/mod.rs` ≈L745 and ≈L800.
- Cause: `last_observed` always carries `lock_fetch.digest` (b31) and prints `[scope:b31:…]`, even when the comparison used `digest_for(V3 | H1)`.
- Consequence: the displayed digest was never compared to anything, and legacy lockfiles are accepted indefinitely with no notice.
- Fix: print the profile actually compared, and emit one warning per run when any row is pre-b31.

**7. LOW — the fallback fetch cannot find a non-tip SHA for tree-scope pins.**
- Where: `src/pins/mod.rs` ≈L325–337, `fetch_and_compute`.
- Cause: when fetch-by-SHA is refused and no ref matches, the wildcard fallback still passes `--depth=1`. The fetch "succeeds" without the object, and the failure surfaces later from `peel_to_commit_oid` as a chain error.
- Trigger: a self-hosted remote without `allowAnySHA1InWant` and a pin that is not a current ref tip.
- Fix: drop `--depth=1` on the wildcard fallback, re-run `cat-file -e` afterwards, and return a clear policy error.

**8. LOW — catalog run rotation drops facts instead of merging.**
- Where: `src/cache/catalog.rs` ≈L341–345, `Catalog::extend`.
- Cause: with four runs, the oldest non-largest run is discarded outright.
- Trigger: a 50k-fact fetch run is evicted after three later hot-set overflows (about 3×256 facts).
- Consequence: misses only, so it is safe, but history gets re-verified. Old `pages-N` files are also never unlinked.
- Fix: evict the smallest non-largest run, or fold the evicted run's rows into the new one.

**9. LOW (confirm) — `may_contain_oid` "proves absence" against a partial view.**
- Where: `src/cache/frontier.rs` ≈L590–610.
- Cause: it checks only the sealed packs and the loose path in `common_dir`. It ignores packs that arrived after `open`, `objects/info/alternates`, and quarantine directories.
- Consequence: if `StoreFiles::scan` does not already refuse alternates and quarantine, a present object can be classified absent and its claim treated as detached.
- Fix: return `true` when alternates or quarantine exist, or re-scan the pack list.

**10. LOW — `Cutoff` compares the fine wall clock against coarse filesystem timestamps.**
- Where: `src/cache/frontier.rs` ≈L41–58, `Cutoff::capture`.
- Cause: on kernels without multigrain timestamps, file times lag `SystemTime::now()` by up to a jiffy. Just after a second boundary, a file stamped `S − ε` is "stable" against cutoff `S` while the filesystem clock can still issue `S − ε`.
- Consequence: a same-size in-place rewrite in that window goes unwitnessed. This needs an in-place writer, which Git never is; the same applies to NFS client/server clock skew.
- Fix: subtract a safety margin of at least 10 ms, or derive the cutoff only from a filesystem-issued timestamp.

**11. LOW (confirm) — `Fact::Tree` and `Fact::Blob` store one untyped `B3Digest`.**
- Where: `src/cache/catalog.rs` ≈L88–95.
- Cause: `pins/mod.rs` computes three distinct tree digests (b31, v3, H1), but the cache holds one per tree with no profile tag in the type.
- Consequence: if a cut is ever consumed by the wrong profile's walker, the result is a false mismatch.
- Fix: store `B31Digest` or add a profile tag. Also rename the `h3` bindings and the "H1 and H3 digests" doc, which now refer to b31.

**12. LOW — stale strings and docs that confuse v0 and v1.** All in `src/hooks/inspect.rs`:
- ≈L17 says "current `b31` (`+b31-`) pins", but the format is `+b3-` with a nibble.
- ≈L141 says the JSON carries a `"b31"` digest, but the key emitted is `"b3"`.
- ≈L201 says "(v5: …)".
- ≈L343 prints "incomplete v3 tip" for tips with incomplete b31 records.
- JSON `status` says `stale` where the human output says `partial`.

**13. LOW — dead `Option`s and a lock-file placement fallback.**
- `src/pins/mod.rs` ≈L86–94: the `FetchedPin` digest fields are always `Some`. `digest_for`'s `unwrap_or(self.digest)` is a latent cross-profile fallback, and `tip_tree_for` carries three `expect`s. Make the fields non-optional.
- `src/pins/mod.rs` ≈L835: when `.bolt/` does not exist yet, the advisory lock falls back to the current directory's repo, or to the lockfile path itself. Two invocations from different directories then do not exclude each other.

## Checked and found sound

- **Catalog pages:** bounds, checksum binding, lookup depth, `u16` page length (maximum 15,233 bytes) and Tree/Blob encode/decode symmetry are consistent.
- **Seal:** the superset rule, mandatory-first witness budgeting and the three `seal_still_valid` re-checks around publish hold up. Concurrent publishers and crashes degrade to misses.
- **Panics:** the `claim_sets` slice in `publish` is guarded by the preceding length check. I found no reachable panic or truncation.
- **Pins scope logic:** verifying a tree lock from the same commit-scope fetch, verify-before-upgrade for `prev.profile`, and the tree→commit / commit→tree paths are correct.
- **Remote handling:** arguments are `--`-separated and ref names are filtered.