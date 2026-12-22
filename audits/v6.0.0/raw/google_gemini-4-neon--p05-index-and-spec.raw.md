### Audit Findings — Partition `p05-index-and-spec`

---

#### P05-1 — `High`: Poisoned/stale `refs/bolt/index` hint (`StatedDigest`) blocks fallback to local Notebook
- **Location:** `src/index.rs`, `lookup_index`
  ```rust
        match verify_candidates_locally(repo, &digest, &oids, !opts.allow_shallow, opts.strict, true) {
            Ok(oid) => oid,
            Err(e) if e.kind() != FailureKind::PolicyOrInvalid => return Err(e),
            Err(index_err) => {
                if matches!(source, LookupSource::Index) {
  ```
- **Concrete Failure Mode:**
  1. A user verifies commit `C_good` (canonical digest `b3:<D>`), recording `(C_good, b3:<D>)` in their local Notebook.
  2. An untrusted or stale `refs/bolt/index` maps `b3:<D>` to a single local commit `C_other` whose canonical digest is `b3:<X> != b3:<D>`.
  3. The user runs `git bolt index lookup b3:<D>`.
  4. `verify_candidates_locally` verifies `C_other`, observes `b3:<X> != b3:<D>`, and returns `Err(BoltError::stated_digest(...))` (`FailureKind::StatedDigest`, exit `2`).
  5. Because `e.kind() != FailureKind::PolicyOrInvalid`, `lookup_index` returns immediately with exit `2` without consulting the local Notebook — even though `refs/bolt/index` is explicitly an untrusted hint (`SPEC.md §6`: *"skipping bad multi-OID hints and falling back to valid candidates or the local Notebook"*), and even though `verify_candidates_locally` already skips `C_other` when `[C_other, C_good]` appear together in the same shard.
- **Minimal Defensive Fix:**
  Propagate only `CollisionProof` (exit `4`) and `OwnFiles` (exit `3`) immediately; allow both `PolicyOrInvalid` and `StatedDigest` from an untrusted `LookupSource::Index` hint to fall back to the local Notebook, preserving the higher-severity error (`index_err` vs `nb_err`) if the Notebook also fails to verify a candidate:
  ```rust
        match verify_candidates_locally(repo, &digest, &oids, !opts.allow_shallow, opts.strict, true) {
            Ok(oid) => oid,
            Err(e) if matches!(e.kind(), FailureKind::CollisionProof | FailureKind::OwnFiles) => return Err(e),
            Err(index_err) => {
                if matches!(source, LookupSource::Index) {
                    let nb_path = Notebook::default_path().map_err(BoltError::policy)?;
                    let matches = Notebook::find_commits_by_b3_range(&nb_path, repo.object_format, query.lo, query.hi)?;
                    if let ShardLookup::Found { digest: nb_dig, oids: nb_oids } = group_notebook_matches(matches) {
                        match verify_candidates_locally(repo, &nb_dig, &nb_oids, !opts.allow_shallow, opts.strict, true) {
                            Ok(oid) => {
                                digest = nb_dig;
                                source = LookupSource::Notebook(nb_path);
                                oid
                            }
                            Err(nb_err) if nb_err.exit_code() > index_err.exit_code() => return Err(nb_err),
                            Err(_) => return Err(index_err),
                        }
                    } else {
                        return Err(index_err);
                    }
                } else {
                    return Err(index_err);
                }
            }
        }
  ```

---

#### P05-2 — `Medium`: Prefix lookup cross-source ambiguity check silently swallows exit-3 `OwnFiles` errors from damaged Notebook
- **Location:** `src/index.rs`, `lookup_index`
  ```rust
    if !query.is_exact()
        && let ShardLookup::Found { digest: idx_dig, .. } = &lookup
        && let Ok(nb_path) = Notebook::default_path()
        && let Ok(nb_matches) = Notebook::find_commits_by_b3_range(&nb_path, repo.object_format, query.lo, query.hi)
    {
  ```
- **Concrete Failure Mode:**
  1. A local Notebook shard (`<xx>.nb`) or WAL (`wal.nb`) is bit-flipped, truncated, or replaced with a symlink.
  2. The user runs `git bolt index lookup b3:<8..51-char-prefix>` matching a commit in `refs/bolt/index`.
  3. `Notebook::find_commits_by_b3_range` returns `Err(BoltError)` with `FailureKind::OwnFiles` (exit `3`).
  4. `&& let Ok(nb_matches) = ...` silently discards the error, so `lookup_index` returns exit `0` instead of failing closed with exit `3` (violating `SPEC.md §1` highest-severity-wins and `§8.1`/`§8.2`) and simultaneously disables cross-source prefix ambiguity detection.
- **Minimal Defensive Fix:**
  Do not discard errors returned by `Notebook::find_commits_by_b3_range` (which already returns `Ok(vec![])` when the Notebook directory does not exist):
  ```rust
    if !query.is_exact()
        && let ShardLookup::Found { digest: idx_dig, .. } = &lookup
        && let Ok(nb_path) = Notebook::default_path()
    {
        let nb_matches = Notebook::find_commits_by_b3_range(&nb_path, repo.object_format, query.lo, query.hi)?;
        let mut distinct: BTreeSet<[u8; 32]> = BTreeSet::new();
        ...
    }
  ```

---

#### P05-3 — `Medium`: Normative `SPEC.md` ambiguities/contradictions in `b31` gitlink `g=` resolution and `bolt-links b31` validation
- **Location:** `SPEC.md`, `§3.2` ("Trees") and `§4` ("Commit Header Wire Format (`bolt-links b31`)")
  ```markdown
  - Gitlink (`160000`) WITH a `b31` assertion `d` in the commit's `bolt-links b31` `g=` map (or verified locally from the submodule commit):
    - `<mode-ascii> <name-bytes>\0\x04<d[32]>`
  ```
  ```markdown
  - **Cross-format `compatObjectFormat` note:** a `bolt-links b31 sha1 ...` header names SHA-1 OIDs; when Git maps a commit into a SHA-256 repo via `extensions.compatObjectFormat`, `git-bolt` matches the commit's native format records when present and preserves the exact same `b31` digest whenever gitlinks are absent or asserted via `g=`.
  ```
- **Concrete Failure Mode:**
  1. **Non-deterministic `H_tree` / `H_commit` on independent implementations (§3.2):** The parenthetical *"(or verified locally from the submodule commit)"* reads as an alternative trigger for emitting `\x04<d[32]>` during verification/hashing even when `bolt-links b31` has no `g=` entry for that gitlink. An independent implementation following §3.2 literally will compute a different `H_tree` and `H_commit` depending on whether submodules are initialized locally, directly conflicting with `§5.2` item 6 (*"using the commit's `bolt-links b31` `g=` assertions (or `G = ∅` when absent)"*).
  2. **Broken `compatObjectFormat` claim for gitlink-bearing commits (§4):** A `bolt-links b31 sha1 ... g=<sha1-oid>:<b3>` header keys `g=` by the SHA-1 submodule OID. When Git maps that commit into a SHA-256 repo via `extensions.compatObjectFormat`, Git rewrites the tree's `160000` entry to a SHA-256 OID but does *not* rewrite `bolt-links` headers. Unless the commit also carries a native-format `bolt-links b31 sha256 ... g=<sha256-oid>:<b3>` header (or `git-bolt` performs a specified compat-map OID translation), the SHA-256 verifier cannot match the SHA-1 `g=` entry and falls back to `\x03<sha256-oid>`, producing a different `b31` digest.
  3. **Underspecified `bolt-links b31` record rules (§4):** `SPEC.md §4` omits normative rules for: (a) multiple `bolt-links b31` headers for the same `<fmt>` vs different `<fmt>`, (b) whether `t=<tree-oid>` must equal the commit's native `tree` OID, (c) whether `p=` entries must match the commit's native `parent` OIDs in exact order/cardinality, and (d) whether unused `g=` OIDs (absent from the commit's tree) are rejected or ignored. (Also minor: `§3.3` does not state whether `header_bytes` splitting preserves trailing empty segments on `\n`-terminated header-only commits without `\n\n`, and `§8.1` does not explicitly name `(oid, kind)` as the row sort/uniqueness key when `kind=3` and `kind=4` share one commit OID.)
- **Minimal Defensive Fix:**
  - In `SPEC.md §3.2`, clarify that for any existing commit, `G` is populated **exclusively** from the commit's native-format `bolt-links b31` `g=` map (`G = ∅` when absent); local submodule resolution is used only when *creating* `g=` entries (e.g., `stamp`/`commit`) or *checking* existing `g=` assertions under `--verify-submodules`.
  - In `SPEC.md §4`, state explicitly that cross-format `compatObjectFormat` digest preservation on gitlink-bearing trees requires a native-format `bolt-links b31 <fmt>` record (or specify the exact compat OID lookup rule if implemented), and document the exact validation rules for multiple `bolt-links b31` records, `t=`/`p=` matching against native commit headers, and unused `g=` entries.

---

#### P05-4 — `Low`: `fetch --into` skips offline fast-path & commitment probe for existing annotated tags and misreports `shard_bytes: 0`
- **Location:** `src/index.rs`, `fetch_index`
  ```rust
        if let Some(oid) = existing_oid
            && existing_commit_mask(repo, &[oid])?.first().copied().unwrap_or(false)
        {
            // SPEC §6.4 rule 2: probe existing `--into` commit WITHOUT an expected tip digest so
            // broken commitments on `--into` ALWAYS propagate exit 2 ...
  ```
  and later:
  ```rust
            if into.starts_with("refs/tags/") {
                ...
                if peeled == Some(verified_oid) {
                    // Existing annotated or lightweight tag already targets this verified commit: preserve it untouched.
                    return Ok(FetchResult { digest, git_oid: verified_oid, into_ref: opts.into_ref.clone(), shard_bytes: 0, partial_clone });
                }
  ```
- **Concrete Failure Mode:**
  1. When `--into refs/tags/v1` names an existing **annotated** tag, `existing_oid` is the tag object OID, so `existing_commit_mask` (`%(objecttype) == "commit"`) returns `false`.
  2. If `refs/tags/v1` already targets the requested verified commit, `fetch_index` fails to take the offline fast-path (performs a full network fetch of `refs/bolt/index`, failing if offline) and then returns `shard_bytes: 0` even though `shard_bytes` bytes were downloaded.
  3. If `refs/tags/v1` targets a commit with a broken BLAKE3 commitment, `fetch_index` skips the exit-2 commitment probe (which does run for lightweight tags/branches), fetches from the remote, and exits `1` (*"refusing to overwrite existing tag"*), masking exit `2`.
  *(Also note stale cross-reference `SPEC.md §6.4` in `src/index.rs` lines 2 and 786; `SPEC.md` has only `§6`.)*
- **Minimal Defensive Fix:**
  For `existing_oid` under `refs/tags/`, peel tag objects to their target commit OID via `crate::chain::peel_to_commit_oid` before running the existing-ref commitment probe and offline fast-path; and at the post-fetch annotated-tag preservation return, return the actual `shard_bytes` rather than hardcoded `0`.

---

### Overall Partition Verdict

**`FIX_FIRST`** — Fix the High untrusted-index Notebook fallback bug (`P05-1`), the Medium swallowed exit-3 Notebook error (`P05-2`), and the Medium normative `SPEC.md` ambiguities (`P05-3`), along with the Low annotated-tag `--into` handling defect (`P05-4`) before cutting `v6.0.0`.