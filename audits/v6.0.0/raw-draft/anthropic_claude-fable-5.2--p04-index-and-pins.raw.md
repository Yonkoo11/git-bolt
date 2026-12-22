# Audit of `git-bolt 6.0.0` — `src/index.rs` and `src/pins/policy.rs` (Rust-source partition)

**Verdict: `FIX_FIRST`.** I found no CRITICAL or HIGH defect: every digest returned as verified is recomputed locally as `b31`, and I found no path in these two files that returns an unverified or cross-profile digest as verified. There are four MEDIUM defects in availability, data loss and migration, plus a set of LOW issues.

Two limits on this review:
- Nothing was compiled or run; all findings come from reading the two files.
- The pasted listing is shorter than the stated 1380/843 lines, so line numbers are approximate (`≈`) and each finding is anchored on function name and quoted code.

## MEDIUM

**1. A wrong index hint is reported as an integrity failure and blocks valid candidates and the notebook fallback.**
- **Where:** `index.rs`, `verify_candidate_commit` (≈L837–855), `verify_candidates_locally` (≈L859–895), `lookup_index` (≈L975–1000).
- **Root cause:** any candidate whose digest differs from the expected one returns `BoltError::stated_digest("untrusted index hint … disagrees …")`. The loop then does `Err(e) if e.kind() != PolicyOrInvalid => return Err(e)`. The loop also keeps verifying after a success, so a bad row placed after a good one still aborts.
- **Trigger:** a shard holds rows `(D, oid_good)` and `(D, oid_other)`, where `oid_other` is any locally present commit. `git bolt index lookup b3:<D>` fails with the stated-digest error and never tries the notebook. If the notebook's range search can return frozen `H3` rows, the same false alarm fires with no attacker.
- **Impact:** one poisoned row (hostile remote in `index fetch`, or a fetched or corrupt local `refs/bolt/index`) makes a healthy commit unresolvable with an "integrity" error. Legitimate multi-OID digests exist by design, per the test "Multi-OID candidates … NEVER truncated".
- **Fix:** return on the first verified candidate. Treat "hint does not hash to D" as a skipped hint (policy-class error). Keep the stated-digest error only when the commit's own stated header is broken.

**2. Shard blob size is unbounded, so a hostile remote can exhaust memory or disk.**
- **Where:** `index.rs`, `read_shard_blob_in` (≈L465–545), called from `fetch_index` on the scratch repo.
- **Root cause:** `size` is accepted up to `isize::MAX`, then `try_reserve_exact(size)` and a full read. Row validation (`validate_shard`) runs only after the whole body is in RAM.
- **Trigger:** the remote publishes shard `00` as a valid 8-byte header plus about 8 GiB of zeros, which compresses to a few MB. `git bolt index fetch <remote> b3:<id in shard 00>` lazy-fetches it and buffers all of it. With overcommit the reservation succeeds and the process is OOM-killed.
- **Related:** local lookup has no cap on OIDs per digest, while the remote path caps at 64.
- **Fix:** add `MAX_SHARD_BYTES`, enforce it on `size` before reserving, and fetch the scratch repo with `--filter=blob:limit=<cap>` so oversized blobs are never transferred.

**3. `index fetch --into <ref>` force-overwrites existing refs.**
- **Where:** `index.rs`, `fetch_index` (≈L1075–1105 and the final `update-ref`, ≈L1205–1210).
- **Root cause:** the compare-and-swap uses the ref's current value as "old", so any existing ref is replaced. There is no fast-forward check, no `--force` gate and no reflog message.
- **Trigger A:** `--into refs/tags/v1.0` where `v1.0` is an annotated or signed tag. `existing_commit_mask` is false for a tag object, the fast path is skipped, and the tag is replaced by a bare commit. Tags have no reflog, so the signature is gone.
- **Trigger B:** `--into refs/heads/topic` holding unrelated work that is not checked out. The branch is silently rewound.
- **Fix:** if the ref exists and is not an ancestor of the verified commit, refuse without `--force`. Always refuse existing `refs/tags/*`. Pass `-m "bolt index fetch: b3:<id>"` to `update-ref`.

**4. A retired GBIX v2 index gets the wrong error and is not self-healed.**
- **Where:** `index.rs`, `read_shard_blob_in` size check (≈L500), `update_index` early return (≈L745), `lookup_index` (≈L925).
- **Wrong error:** the stride check `(size - HEADER_LEN).is_multiple_of(stride)` runs before the header is read. The stale `IndexRow` doc says v2 rows were `digest[1..32] || oid`, i.e. 51 or 63 bytes. If so, about 51 of 52 v2 shards fail with "invalid index shard size … aligned to 52-byte rows". The "retired GBIX v2 … run `--rebuild`" message is then almost unreachable, and the copy in `validate_shard` is effectively dead. A SHA-1 shard read in a SHA-256 repo hits the same wrong message.
- **No fallback:** `lookup_index` propagates shard errors with `?`, so after upgrade every lookup fails instead of falling back to the notebook.
- **No self-heal:** `if incremental && target_commits.is_empty() { return … updated: false }` returns before any shard validation. If 5.x wrote the same `# git-bolt-index-checkpoint-v4` header (not verifiable here), plain `git bolt index update` reports up-to-date forever on a v2 index.
- **Fix:** read and check magic and version before the stride check. Put the GBIX version in the checkpoint, or validate one shard header before the early return. On a retired or corrupt local index, warn and fall through to the notebook.

## LOW

**5. Quoted `uses:` values are never unescaped.**
- **Where:** `policy.rs`, `split_yaml_value` (≈L440), which discards `has_escape`.
- **Trigger:** `uses: "actions/checkout@\x76\x34"` yields `git_ref = "\\x76\\x34"`, while YAML's value is `v4`. Single-quoted `''` is likewise left raw.
- **Impact:** I found no pin bypass, because owner and repo reject `\` and GitHub rejects multiple `@`. But the pin handed downstream is not what the runner executes.
- **Fix:** fail closed on a double-quoted value containing `\` or a single-quoted value containing `''`.

**6. False "multi-line quoted YAML scalar" errors on valid workflows.**
- **Where:** `policy.rs`, `strip_yaml_comment_outside_quotes` (≈L385).
- **Root cause:** `,`, `?`, `{` and `[` set `at_node_start = true` even inside a block-context plain scalar.
- **Trigger:** `name: Build, 'n deploy` or `run: echo Hello, "$X` is rejected.
- **Fix:** apply those resets only when flow depth is above zero or the value opened a flow collection.

**7. Scanner hardening gaps (no bypass found with spec-conformant parsers).**
- The `{ uses: }` backstop in `detect_unsupported_uses_syntax` runs on `stripped`, not the raw line. `- &a{uses: x@y}` reduces to `x@y}` and escapes it. This is safe only because libyaml and YamlDotNet reject `&a{`. Run the backstop on `after_dash`.
- `strip_yaml_doc_and_properties` strips `---` in value position, so `key: --- |` is misread as a block-scalar header and deeper lines are skipped. Only strip `---` at column 0.
- `- |` and `key:\n  |` block scalars are not tracked. Their text is scanned as code, giving spurious pins or errors, and a `{` in the text latches flow mode.

**8. `branch_in_use_by_worktree` is check-then-act and needs Git ≥ 2.36.**
- **Where:** `index.rs` (≈L366–398), called from `fetch_index`.
- The check runs before a network fetch of arbitrary length; the branch can be checked out before `update-ref`. Re-check immediately before `update-ref`.
- `git worktree list --porcelain -z` needs Git ≥ 2.36. Older Git makes every `--into refs/heads/*` fail. Fall back to non-`-z` parsing.

**9. Robustness problems in `update_index`.**
- One reachable commit with a bad commitment (`refusing to index commit …`) blocks the whole index permanently, although the index is only hints. Skip it and warn.
- Errors are returned from the `reuse = true` pass before `session.needs_replay()` is consulted, so a stale cache may raise a false alarm. Replay before failing.
- Up to 256 `cat-file --batch` processes are spawned per incremental update to validate carried shards. Use one process.

**10. User-facing strings and docs contradict the `b3:` bridge format.**
- `verify_candidate_commit` prints `b31:<52>`, which `IndexQuery::parse` rejects (`parse("b31:01234567").is_err()` in the tests).
- The `LOCKFILE_HEADER` and `parse_lockfile` docs say `b31:<52-crockford>`, but the parser requires `b3:`.
- Stale docs: `IndexRow` ("v2 … H3-only"), `read_shard_blob_in` ("GBIX v2 header"), `update_index` ("H3-only"), `parse_index_tree_ex` ("ignored by v1 readers…").
- `has_extensions` is always `false`. Delete it and the `Ok((_, false))` pattern.

**11. `normalize_repo_key` and `validate_remote_spec` disagree.**
- **Where:** `policy.rs` (≈L120–150).
- `rest[..host_end].to_ascii_lowercase()` also lowercases `user:password@`, corrupting credentials and conflating keys. Lowercase only after the last `@`.
- The doc promises scheme folding, but `validate_remote_spec` accepts only lowercase `https://` and similar, so `HTTPS://…` is rejected as "expected owner/repo".

**12. Misleading or masked errors in lookup and fetch.**
- An ambiguity found via the notebook is reported as "in refs/bolt/index", because `source` is still `Index`.
- A notebook path or read error (`default_path()?`, `find_commits_by_b3_range(…)?`) replaces the real "not found" or `index_err`, and can fail a prefix lookup the index already resolved.
- `fetch_err.unwrap_or(e)` reports candidate A's fetch failure when candidate B was fetched and failed verification.
- `ShardLookup::Ambiguous(_) => unreachable!(…)` in `fetch_index` panics on remote-controlled data if `lo == hi` ever fails for a 52-char query. Return a policy error instead.

**13. Opposite-format remotes fail with a confusing message.**
The index is keyed by native OID. A SHA-256 repo with `compatObjectFormat = sha1` fetching from a SHA-1 remote fails in scratch init or fetch, or with the size error from finding 4. Detect the mismatch and say so.

## Cross-file checks I could not do from these two files

Any "no" below would raise severity.

- **Version nibble in queries.** Does `decode_crockford_prefix` reject a 52-char ID ending `0`/`g` with a clear "frozen v0 ID" error? If not, `exact_digest()` reinterprets `H3` bytes as `b31`.
- **Version nibble in lockfiles.** Does `decode_crockford_32` reject nibble 0, and `decode_crockford_32_v0` reject nibble 1? In `parse_lockfile` the header line alone selects the profile.
- **Notebook profile filter.** Does `Notebook::find_commits_by_b3_range` return only `b31` rows? This feeds finding 1.
- **Cache profile.** Is the digest from `session.cached_commit_ids` (bound as `cached_h3`) keyed by `b31`? A 5.x cache read here would write `H3` digests into a v3 shard.
- **Checkpoint header.** Was `CHECKPOINT_HEADER` bumped relative to 5.1? This feeds finding 4.
- **Scratch-repo credentials.** Does `scrubbed_git_cmd` drop credential helpers, proxy and SSH config? If so, `index fetch` cannot reach private remotes.
- **Lockfile writer.** Does it emit `b3:` and not `b31:`?

## Findings by severity

1. MEDIUM — wrong hint reported as integrity failure; blocks valid candidates and notebook fallback.
2. MEDIUM — unbounded remote shard size (memory/disk DoS).
3. MEDIUM — `--into` force-overwrites branches and tags.
4. MEDIUM — retired v2 index: wrong error, no fallback, no self-heal.
5. LOW — quoted `uses:` value not unescaped.
6. LOW — false multi-line-quote errors on valid workflows.
7. LOW — scanner hardening (`stripped` backstop, `---` in value, untracked `- |`).
8. LOW — worktree check TOCTOU and Git ≥ 2.36 dependency.
9. LOW — one bad commit blocks indexing; error before replay; 256 spawns.
10. LOW — `b31:` in messages and docs; stale v2/H3 comments; dead `has_extensions`.
11. LOW — `normalize_repo_key` lowercases userinfo; scheme-case mismatch.
12. LOW — misattributed or masked errors; `unreachable!` on remote data.
13. LOW — opaque failure against opposite-format remotes.