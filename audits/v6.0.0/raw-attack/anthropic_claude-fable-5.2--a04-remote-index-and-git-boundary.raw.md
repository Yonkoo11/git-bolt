# Adversarial audit of `git-bolt` 6.0.0 candidate `6287c84`, partition a04 (`src/index.rs`, `src/git.rs`, `src/git/temp.rs`)

**Verdict: not resilient.** I found no integrity bypass in this partition, but there are nine concrete DoS and sabotage vectors. This is from reading the three files only; nothing was run. Where a finding depends on code outside the partition (`chain`, `hooks`, `notebook`, exit-code mapping), I say so.

On the integrity side: every `--into` write is gated on a locally recomputed b31 digest, ref updates are compare-and-swap with `--no-deref`, and shard reads are capped and header-validated before allocation.

---

## F-01 · High · DoS-Disk-Lock / DoS-CPU — hostile remote gets unbounded, unquarantined, 64× amplified fetches

**Location:** `src/index.rs`, `fetch_index`

```rust
const MAX_REMOTE_CANDIDATES: usize = 64;
...
for (candidate, is_local) in candidates.iter().zip(already_local) {
    ...
    let fargs = [ ..., "fetch", "--quiet", "--no-tags", "--no-recurse-submodules",
                  "--no-write-fetch-head", "--", &fetch_url, &oid_hex ];
    let (ok, err_excerpt) = run_bounded_status_stderr(fetch_cmd, &fargs, "git fetch candidate")?;
```

**Attacker and trigger:** the remote named in `git bolt index fetch <remote> <b3>`.
- It serves a shard listing 64 OIDs for the requested digest.
- All 64 are fetched with full history into the user's real object store before any is verified. There is no depth, byte or time limit.
- Each fetched candidate is then chain-verified (64 times over attacker-chosen history).
- The scratch fetch is also unbounded. `--depth=1` and `--filter=blob:none` are requests the server can ignore.
- The scratch directory is under `std::env::temp_dir()`, which is often RAM-backed tmpfs.
- `run_bounded_status_stderr` blocks on stderr EOF and then `wait()` with no timeout, so a stalling remote hangs the command indefinitely.
- `TempDirGuard` cleanup does not run on SIGINT or SIGKILL.

**Impact:** disk fill in the real repository (junk stays as unreachable packs until gc prunes it), RAM or disk fill in `$TMPDIR`, and an indefinite hang. One command, but persistent residue on the machine.

**Fix nuances:**
- **Interleave fetch and verify, stop at first success.** This is cheap and unambiguous; the honest case becomes one fetch.
- **Lower the candidate cap.** Legitimate multi-OID digests should be very rare, so 64 is mostly attacker budget.
- **Quarantine.** Fetch into a scratch object directory with the real repo as an alternate, verify there, and migrate only verified objects. The cost is complexity and double writes. The scratch should live under `common_dir`, not `/tmp`, so it is on the same filesystem and not tmpfs.
- **Byte ceilings are hard.** Verification needs full history, so a legitimate fetch in `torvalds/linux` is gigabytes. Any cap must be configurable (for example `bolt.indexFetchMaxBytes`, enforced by `RLIMIT_FSIZE` or a watchdog on the quarantine directory), not hard-coded.
- **Timeouts.** `http.lowSpeedLimit`/`lowSpeedTime` cover HTTP only. SSH and `git://` need a watchdog that kills the process group, otherwise transport helpers are orphaned.

---

## F-02 · High · Sabotage — one non-UTF-8 refname bricks ref enumeration

**Location:** `src/git.rs`, `for_each_ref_oid_filtered` and `decode_git_line`

```rust
let refname = std::str::from_utf8(ref_b).map_err(|_| "non-UTF-8 refname in for-each-ref".to_string())?;
...
std::str::from_utf8(chomp_eol(bytes)).map(str::to_owned).map_err(|_| format!("non-UTF-8 {what}"))
```

**Attacker and trigger:** an upstream or contributor pushes a branch or tag whose name contains a byte ≥ 0x80 that is not valid UTF-8. Git's `check-ref-format` allows this, and legacy Latin-1 tag names exist in real repositories. After a normal fetch on Linux, the whole listing fails rather than the one entry.
- `collect_user_commit_tips` fails, so `update_index` fails.
- `refs_with_detached_head` fails, and so does every caller of it.
- A remote `HEAD` pointing at such a branch makes `head_symref` fail after clone.

**Impact:** single repository, but every ref-enumerating command. It recurs on every fetch, because the remote-tracking ref or tag is recreated.

**Fix nuances:**
- Do not silently skip the ref. In a verify path that becomes a bypass: the attacker parks unverified commits behind a name you cannot see.
- Carry refnames as bytes end-to-end (`Vec<u8>` or `OsString`) and lossy-escape only for display.
- If the type churn is too large for 6.0.0, the minimum is: enumeration succeeds, the bad ref is reported per-ref, and verify-type callers treat it as "ref present but unverifiable" (exit 1, not exit 2).

---

## F-03 · Medium · Sabotage — one reachable commit or tag permanently blocks `index update`

**Location:** `src/index.rs`, `update_index` and `collect_user_commit_tips`

```rust
if let Some(msg) = rep.status.failure_message() {
    return Err(BoltError::stated_digest(format!("refusing to index commit {} with invalid BLAKE3 commitment: {msg}", oid.to_hex())));
}
...
Err(e) => return Err(BoltError::from(e).prefix(format_args!("ref {}", sanitize_for_tty(&refname)))),
```

**Attacker and trigger:** any author of a commit reachable from `refs/heads/*` or `refs/tags/*`.
- One commit with a bogus `bolt-links` header aborts the whole build with a tamper-class error. The same applies to any commit the strict parsers reject, for example `parse_git_tree_oid`'s "unsupported git tree mode".
- One tag that fails to peel with any error other than `NotACommit` does the same.
- History cannot be rewritten once the commit is merged, so the index is unbuildable for every clone, on every run.

I could not see which statuses `failure_message()` covers, or whether the hooks would have rejected such a commit earlier.

**Impact:** `refs/bolt/index` for that repository, for all users, permanently.

**Fix nuances:**
- The index is hints-only, so omitting a commit is safe. Skip it, count it, list it, and continue. Reserve exit 2 for `--strict`.
- The risk of skipping is silent coverage loss. Mitigate by printing "N commits unindexable" and exiting non-zero but non-tamper.
- Incremental mode will not retry skipped commits, because they are behind the checkpoint tips. That is acceptable if `--rebuild` re-reports them.
- Deleting a bad tag locally is not a fix; the next fetch restores it.

---

## F-04 · Medium · Sabotage / DoS-CPU — a wrong index hint becomes a tamper alarm and suppresses the Notebook fallback

**Location:** `src/index.rs`, `verify_candidates_locally` and `lookup_index`

```rust
Err(first_mismatch.or(first_policy_err).unwrap_or_else(|| { ...
...
Err(e) if e.kind() != FailureKind::PolicyOrInvalid => return Err(e),   // before Notebook fallback
```

**Attacker and trigger:** whoever supplies index rows. That is the remote in `index fetch`, or a local `refs/bolt/index` imported by `git clone --mirror` or a `+refs/*:refs/*` refspec.
- A row mapping digest D to an innocent real commit X yields "index candidate X disagrees with b3:D". The doc comment on this function says that is exit 2.
- In `lookup_index` that error returns before the Notebook is consulted, even when the Notebook has the correct mapping.
- Structural errors in the local index (an extra tree entry, a retired v2 shard) also end the lookup via `?` with no fallback.
- The local path has no candidate cap. A 64 MiB shard can list about 1.29 million OIDs under one digest, and each one present locally is chain-verified in turn.

**Impact:** false tamper alarms that name innocent commits, and lookups blocked, per repository.

**Fix nuances:**
- A bad hint is not evidence of tampering. Suggested rule: exit 2 only when the commit's own embedded commitment is broken; "hint disagrees with computed digest" is exit 1 with wording that blames the index.
- Always try the Notebook after an index failure.
- Apply `MAX_REMOTE_CANDIDATES` locally as well.
- The trade-off is that a genuinely corrupted local index becomes quieter. A `doctor` warning or an "index unreliable, run `--rebuild`" note keeps it visible.

---

## F-05 · Medium · DoS-Memory — `read_object_oid` buffers the whole object before the caller can check its type

**Location:** `src/git.rs`, `GitRepo::read_object_oid`

```rust
let (mut proc, kind, size) = self.begin_batch("contents", oid)?;
let target = usize::try_from(size).ok().filter(|&n| n <= isize::MAX as usize)...
```

`MAX_METADATA_OBJECT_BYTES` is defined in this file but not applied here. The object kind is known before the body is read, and is ignored.

**Attacker and trigger:** any place a caller reads an attacker-named OID expecting a commit, tree or tag. Examples are a tag whose `object` is a blob, or a tree entry with mode `40000` pointing at a blob. A multi-gigabyte blob of zeros compresses to a few megabytes in a pack. `try_reserve` does not help under Linux overcommit; the OOM killer does the work. If callers run in parallel workers, the cost multiplies.

I could not see the call sites. Some may pre-check with `object_info_oid`.

**Impact:** process kill or host memory pressure, on any command that reaches such an object.

**Fix nuances:**
- Enforce the ceiling inside the primitive, and take an `expected_kind` so a mismatch is rejected before the body is read.
- 64 MiB is safe for commits and tags. Trees are the pressure point: very large generated directories exist, so make the ceiling a constant that can be raised, not a per-call guess.
- Callers that genuinely need blobs should use the streaming API.
- `parse_commit_tree_and_parents_oid` has a related gap: no cap on parent count and no rejection of duplicate parents. A commit under 64 MiB can carry about 1.3 million copies of one parent, which feeds any downstream per-parent loop. Rejecting duplicates is safe; a hard parent cap needs care, since real octopus merges with dozens of parents exist.

---

## F-06 · Medium · DoS-CPU / Sabotage — shard writer has no cap, reader caps at 64 MiB

**Location:** `src/index.rs`, `encode_shard` (no size check) versus `read_shard_blob_in`

```rust
.filter(|&n| n <= MAX_SHARD_BYTES)
```

**Attacker and trigger:** someone who can get about 1.29 million commits into heads or tags (a hostile repository, or a contributor with push access).
- They grind commit messages so the b31 digest starts with one chosen byte. That is roughly 256 tries per commit, about 3.3 × 10⁸ hashes in total.
- `update_index` publishes the oversized shard without complaint.
- From then on every reader rejects it. Lookups and `index fetch` fail for that 1/256 of the digest space.
- Every incremental update with new commits hits the carried-shard validation and falls into `update_index(rebuild: true)`, which republishes the same oversized shard.

**Impact:** the repository's index and everyone fetching it. Attacker cost is high but one-off.

**Fix nuances:**
- Fail at encode time with a clear error, so the writer never publishes something readers reject. That turns this into an F-03-style brick unless there is also a second-level split.
- Raising the read cap raises the memory ceiling for `index fetch` against hostile remotes.
- A split-on-overflow tree layout is the real fix but is a format change (v4), so not for 6.0.0. For now, document the per-shard ceiling and error early.

---

## F-07 · Low · Sabotage — global Notebook causes cross-repository prefix ambiguity and leaks digests

**Location:** `src/index.rs`, `lookup_index`

```rust
&& let Ok(nb_matches) = Notebook::find_commits_by_b3_range(&nb_path, repo.object_format, query.lo, query.hi)
...
if d != *idx_dig { ambig_cross_source = true; }
```

**Attacker and trigger:** the range query takes no repository scope (judging by its signature; I could not see the implementation). Notebook rows are counted as ambiguous without checking that the commit exists in this repository. A hostile repository can contain a commit ground to share a short prefix with a victim commit (8 characters is 40 bits, which is feasible offline). If the Notebook records commits on clone, every short-prefix lookup of that victim commit in other repositories then fails as "ambiguous". The error message also prints digests that came from other repositories.

**Impact:** cross-repository, but limited to prefix lookups. Exact queries are unaffected.

**Fix nuances:** filter Notebook matches through `existing_commit_mask` before counting ambiguity. That keeps the stated intent (an index cannot hide a sibling digest that is present locally) and removes the cross-repository effect. Raising `MIN_PREFIX_CROCKFORD` trades usability for grinding cost.

---

## F-08 · Low · DoS / Sabotage — local filesystem inputs trusted on every open

**Location:** `src/git.rs`, `read_shallow_file` and `open_internal`; `src/index.rs`, `load_checkpoint`

```rust
let raw = fs::read_to_string(&shallow_file)...
if raw_lines.len() != 4 { return Err(format!("unexpected git rev-parse output ({} lines)", raw_lines.len())); }
```

- **`.git/shallow`** is read unbounded on every `GitRepo::open`, with a check-then-read race. A huge or sparse file causes OOM; a FIFO swapped in causes a hang. Use `read_bounded_regular_bytes_opt`, as the checkpoint already does.
- **Newline in the git-dir path** (legal on Unix, and reachable through a submodule path) makes `open` fail. Whether the hook then fails closed (bricking the clone) or fails open (skipping verification) is decided outside this partition. Either is bad. Use `-z` output or one `rev-parse` call per value.
- **`bolt-index.state`** is trusted to assert coverage. Incremental updates validate carried shards only structurally, so a crafted checkpoint plus index (for example from a tarball `.git`) keeps poisoned rows forever and re-publishes them. Because of F-04, those rows surface as exit 2. A periodic sampled re-verification or `doctor` check is cheaper than a full rebuild.
- **`branch_in_use_by_worktree`** is checked before the network phase and not again before `update-ref`. A slow remote widens the window. Re-check immediately before the write.

---

## F-09 · Low · Injection (defence in depth) — environment scrub gaps

**Location:** `src/git.rs`, `scrubbed_git_cmd`; `src/index.rs`, `isolated_scratch_git`

- `GIT_ALLOW_PROTOCOL` is not scrubbed. When set, it overrides `-c protocol.ext.allow=never`.
- `GIT_CONFIG_COUNT`/`KEY_n`/`VALUE_n`, `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_SYSTEM`, `GIT_SSH_COMMAND` and `GIT_PROXY_COMMAND` pass through.
- The candidate fetch runs under the repository's own `.git/config`, so `core.sshCommand`, `core.gitProxy` and `credential.helper` apply.

This needs an attacker who controls the environment or `.git/config`, which Git itself treats as game over. The doc comment's "can never steer" claim is stronger than the code.

**Fix nuances:** scrub `GIT_ALLOW_PROTOCOL` and the `GIT_CONFIG_COUNT` family at least for the scratch and candidate fetches. Scrubbing `GIT_CONFIG_PARAMETERS` globally would break a user's `git -c … bolt`, so limit that to the fetch paths.

---

## Suggested discussion order

1. **F-01 interleave and cap.** Small diff, large reduction.
2. **F-02.** Decide between bytes end-to-end and per-ref reporting.
3. **F-03 and F-04 together.** They are one policy question: when does untrusted data earn exit 2?
4. **F-05.** Put the ceiling and expected kind in the primitive.
5. **F-06 to F-09.** Can follow 6.0.0, with documented limits.