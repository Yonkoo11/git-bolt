### Audit Findings — Partition `p03-index-and-spec`

---

#### 1. [High] Unbounded `vec![0u8; size]` allocation in `read_blob_bounded_in` allows panic / OOM-abort on untrusted remote index shards

- **Location:** `src/index.rs`, `read_blob_bounded_in` (lines 354–396):
  ```rust
  /// Strictly bounded single-command `git cat-file --batch` blob reader:
  /// verifies `type == "blob"` and `size <= MAX_SHARD_BYTES` BEFORE allocating the body,
  /// and kills/reaps the child immediately on any protocol or size violation.
  fn read_blob_bounded_in(mut cmd: Command, spec: &str) -> Result<Option<Vec<u8>>, BoltError> {
      ...
          let size: usize = parts[2].parse().map_err(|_| format!("invalid blob size {:?}", parts[2]))?;
          let mut body = vec![0u8; size];
          reader.read_exact(&mut body).map_err(|e| format!("read index shard body ({size} bytes): {e}"))?;
  ```
- **Concrete Failure Mode:**
  `fetch_index` calls `read_blob_bounded_in` on a shard blob fetched from an **untrusted remote** (`refs/bolt/index`). When `MAX_SHARD_BYTES` was removed in v5.0.0 (leaving the doc comment stale), `read_blob_bounded_in` was left allocating `vec![0u8; size]` blindly from the decimal size printed by `git cat-file --batch`:
  1. `git cat-file --batch` prints `<oid> blob <size>\n` from the ~20-byte object header *before* decompressing the payload. A malicious remote serving a small zlib-bomb packfile (or crafted object header) advertising `size > isize::MAX` triggers an immediate `capacity overflow` **panic**, and a large `size <= isize::MAX` triggers an unrecoverable **OOM abort** (SIGABRT) instead of returning a clean exit `1` policy error.
  2. Even for an ordinary non-shard blob (e.g., a multi-GiB binary file planted at shard `ab`), the entire blob is allocated and buffered into RAM before `validate_shard` checks the 8-byte `"GBIX"` header or row-stride divisibility.
- **Minimal Defensive Fix:**
  Validate the shard framing before allocating the full body, and allocate fallibly without re-introducing an arbitrary repo-scale cap:
  1. Pass `(fmt, shard_byte)` into `read_shard_blob_in` and reject immediately if `size <= HEADER_LEN || !(size - HEADER_LEN).is_multiple_of(row_len(fmt))` before reading or allocating.
  2. Read the first `HEADER_LEN` (8) bytes into a stack array `[u8; HEADER_LEN]` and validate `magic == "GBIX"`, `version == SHARD_VERSION`, `oid_len == fmt.oid_len()`, `shard_byte`, and `flags == 0` before allocating the body.
  3. Allocate with `Vec::new()` + `body.try_reserve_exact(size)` (returning `Err(...)` so the child is killed and reaped cleanly on allocation failure instead of panicking/aborting), and update the stale doc comment.

---

#### 2. [Medium] Offline `--into` probe in `fetch_index` swallows broken-commitment `StatedDigest` failures, violating `SPEC.md §6.4` rule 2

- **Location:** `src/index.rs`, `fetch_index` (lines 803–813) and `verify_candidate_commit` (lines 613–630):
  ```rust
        if let Some(oid) = existing_oid
            && existing_commit_mask(repo, &[oid])?.first().copied().unwrap_or(false)
        {
            match verify_candidate_commit(repo, &exact_digest, &oid, true, opts.strict) {
                Ok(()) => {
                    return Ok(FetchResult { digest: exact_digest, git_oid: oid, into_ref: opts.into_ref.clone(), shard_bytes: 0, partial_clone: false });
                }
                Err(e) if matches!(e.kind(), FailureKind::PolicyOrInvalid | FailureKind::StatedDigest) => {}
                Err(e) => return Err(e),
            }
        }
  ```
- **Concrete Failure Mode:**
  `SPEC.md §6.4` rule 2 normatively requires:
  > "during that offline probe, **only policy/shallow misses or clean tip-digest inequality** fall through to remote fetch (exit `3` `OwnFiles`, exit `4` `CollisionProof`, and Notebook disagreements MUST propagate immediately)."

  Because the offline probe invokes `verify_candidate_commit(repo, &exact_digest, &oid, ...)` (which passes `Some(&exp_h3)` to `inspect_revision_links`) and then catches **all** `FailureKind::StatedDigest` errors, it conflates:
  - **Clean tip-digest inequality** (the commit currently at `--into <ref>` is intact, and its H3 digest simply differs from `exact_digest`), with
  - **A corrupted or tampered commitment** on the existing commit or its ancestors (`report.status.failure_message().is_some()`, e.g., forged `bolt-tree` / `bolt-parent` / `bolt-links` header, which also returns `FailureKind::StatedDigest`).

  If `--into <ref>` points to a commit whose own BLAKE3 commitment is broken, `fetch_index` silently swallows the exit-`2` cryptographic failure, falls through to remote fetch, and overwrites `--into <ref>`.
- **Minimal Defensive Fix:**
  Inspect the existing commit *without* an expected tip digest (`inspect_revision_links(repo, &oid.to_hex(), None, None, true, false)`):
  - Propagate any `Err(e)` where `e.kind() != FailureKind::PolicyOrInvalid` (preserving exit `2`/`3`/`4`).
  - If `let Some(msg) = report.status.failure_message()`, return `Err(BoltError::stated_digest(...))` immediately (do not fall through).
  - If `opts.strict && report.status != CommitmentStatus::Verified`, fall through to remote fetch (policy miss).
  - Return offline `Ok` if `links.and_then(|l| l.digest) == Some(H3Digest::from_bytes(exact_digest))`; otherwise (clean tip-digest inequality or incomplete history) fall through to remote fetch.

---

#### 3. [Medium] Symbolic-ref bypasses for `--into <ref>` and `refs/bolt/index` via `resolve_exact_ref_opt`

- **Location:** `src/index.rs`, `resolve_exact_ref_opt` (lines 461–463), `validate_target_ref` (lines 285–300), `fetch_index` (lines 803–813, 895–899), `lookup_index` (line 689), and `update_index` (line 520):
  ```rust
  fn resolve_exact_ref_opt(repo: &GitRepo, refname: &str) -> Result<Option<GitOid>, BoltError> {
      Ok(repo.for_each_ref_oid(Some(refname)).map_err(BoltError::policy)?.into_iter().find_map(|(n, o)| (n == refname).then_some(o)))
  }
  ```
- **Concrete Failure Mode:**
  `git for-each-ref` silently dereferences live symbolic refs to their target OID and omits dangling symbolic refs. This causes two concrete specification violations:
  1. **`--into <ref>` symbolic ref (`SPEC.md §6.4` rule 2: "validate `--into <ref>` as a direct `check-ref-format`-valid ref"):**
     - If `--into refs/heads/sym` is a symbolic ref targeting `refs/heads/main`, and `refs/heads/main` matches `exact_digest`, `resolve_exact_ref_opt` returns `main`'s OID and `fetch_index` succeeds offline while leaving `refs/heads/sym` as a mutable symbolic ref instead of a direct ref.
     - If `refs/heads/main` does not match (or `refs/heads/sym` is a dangling symref), `fetch_index` executes `git update-ref --no-deref refs/heads/sym <new> <old>`, silently clobbering the symbolic ref with a direct ref.
  2. **Symbolic `refs/bolt/index` (`SPEC.md §6.4` rule 5: "symbolic refs naming or targeting `refs/bolt/index` (including `HEAD -> refs/bolt/index`) MUST fail closed"):**
     - If `refs/bolt/index` itself is a symbolic ref (e.g. created outside hooks via `git symbolic-ref refs/bolt/index refs/heads/other`), `lookup_index` and `update_index` silently dereference it instead of failing closed.
- **Minimal Defensive Fix:**
  Add a helper using `git symbolic-ref -q <refname>` (which detects both live and dangling symbolic refs) to fail closed with `BoltError::policy(...)` when `<refname>` is a symbolic ref, and invoke it in `validate_target_ref` (for `--into`) and inside `resolve_exact_ref_opt` (for both `INDEX_REF` and `--into`).

---

#### 4. [Low] `validate_target_ref` accepts `--into refs/bolt`, creating a D/F ref conflict that blocks `refs/bolt/index`

- **Location:** `src/index.rs`, `validate_target_ref` (lines 289–292):
  ```rust
    let lower = refname.to_ascii_lowercase();
    if lower == INDEX_REF || lower.starts_with("refs/bolt/") {
        return Err(BoltError::policy(format!("--into ref {:?} must not target reserved refs/bolt/ namespace", sanitize_for_tty(refname))));
    }
  ```
- **Concrete Failure Mode:**
  Passing `--into refs/bolt` (or `--into refs/BOLT`) satisfies `starts_with("refs/")`, `lower != "refs/bolt/index"`, `!lower.starts_with("refs/bolt/")`, and `git check-ref-format refs/bolt`. `fetch_index` then writes a direct ref at `refs/bolt`, creating a Git directory/file conflict that prevents `git bolt index update` from ever creating `refs/bolt/index` (or any ref under `refs/bolt/`).
- **Minimal Defensive Fix:**
  Check `lower == "refs/bolt" || lower.starts_with("refs/bolt/")`.

---

#### 5. [Low] `update_index` silently drops commits with missing H3 digest and persists them as indexed in checkpoint

- **Location:** `src/index.rs`, `update_index` (lines 545–561):
  ```rust
        for oid in &target_commits {
            let h3 = if let Some((_, cached_h3)) = session.cached_commit_ids(oid) {
                cached_h3
            } else {
                let rep = inspect_commit_chain_in_session_oid(repo, &ctx, oid, None, true, &mut session).map_err(BoltError::from)?;
                if let Some(msg) = rep.status.failure_message() {
                    return Err(BoltError::stated_digest(format!("refusing to index commit {} with invalid BLAKE3 commitment: {msg}", oid.to_hex())));
                }
                session.links(oid).and_then(|l| l.digest)
            };
            if let Some(d3) = h3 {
                let dig = *d3.as_bytes();
                dirty.entry(dig[0]).or_default().push(IndexRow { digest: dig, oid: *oid });
            }
        }
  ```
- **Concrete Failure Mode:**
  If `h3` ever evaluates to `None` for any commit in `target_commits` (for instance, if a `.git/shallow` graft is introduced concurrently after the `has_shallow_grafts()` check at line 516, or a `cached_commit_ids` entry returns `(_, None)`), `update_index` silently omits the commit from `refs/bolt/index` while still advancing `.git/bolt-index.state` past `tips`, permanently dropping that commit from all subsequent incremental index updates.
- **Minimal Defensive Fix:**
  Fail closed when `h3` is `None`:
  ```rust
  let Some(d3) = h3 else {
      return Err(BoltError::policy(format!(
          "could not compute canonical BLAKE3 digest for commit {} (incomplete or shallow history)",
          oid.to_hex()
      )));
  };
  ```

---

#### 6. [Low] `resolve_fetch_location` skips URL validation after `git remote get-url` expansion

- **Location:** `src/index.rs`, `resolve_fetch_location` (lines 763–789) and `fetch_index` (lines 799–801):
  ```rust
    if remote_or_url.is_empty() || remote_or_url.starts_with('-') || remote_or_url.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(BoltError::policy(format!("invalid remote or URL {:?}", sanitize_for_tty(remote_or_url))));
    }
  ```
  ```rust
  fn resolve_fetch_location(repo: &GitRepo, remote_or_url: &str) -> Result<String, BoltError> {
      let raw = match repo.run_output(["remote", "get-url", "--", remote_or_url]) {
          Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).trim().to_owned(),
          _ => remote_or_url.to_owned(),
      };
  ```
- **Concrete Failure Mode:**
  `fetch_index` rejects leading `'-'`, empty strings, and C0/DEL control bytes on the raw CLI argument `remote_or_url`, but does not re-validate `raw` after `git remote get-url` resolves a configured remote name (or applies `url.<base>.insteadOf`). A remote URL in `.git/config` that starts with `'-'` (e.g., an SCP-like `-oProxyCommand=...:repo`) or contains internal control bytes bypasses the line-799 validation and is passed directly to `git remote add` and `git fetch`.
- **Minimal Defensive Fix:**
  Apply the same non-empty / no-leading-`'-'` (for URL/SCP forms) / no-control-byte check to `raw` inside `resolve_fetch_location` after `git remote get-url`.

---

#### 7. [Low] `hash_shard_files_batched` can exceed Windows' 32 KiB `CreateProcessW` command-line limit

- **Location:** `src/index.rs`, `hash_shard_files_batched` (lines 483–499):
  ```rust
    let out = repo
        .cmd()
        .args(["hash-object", "-w", "--no-filters", "--"])
        .args(shards.iter().map(|s| shard_dir.join(format!("{s:02x}"))))
        .output()
        .map_err(|e| BoltError::policy(format!("spawn git hash-object: {e}")))?;
  ```
- **Concrete Failure Mode:**
  On a full rebuild touching all 256 shards (`00`..`ff`), all 256 absolute temp file paths are passed on a single command line. On Windows, `CreateProcessW` enforces a 32,767-character command-line limit; if `shard_dir` is ≥ 125 characters (common under deep Windows user profiles or CI `%TEMP%` paths), spawning `git hash-object` fails with `ERROR_FILENAME_EXCED_RANGE` (OS error 206).
- **Minimal Defensive Fix:**
  Chunk `shards` into small batches (e.g., `shards.chunks(32)`) or feed paths via `git hash-object -w --no-filters --stdin-paths` when `shard_dir` contains no newline.

---

#### 8. [Low] Stale normative `64 MiB` hook stdin cap in `SPEC.md §3.3`

- **Location:** `SPEC.md`, `§3.3` (line 183):
  ```markdown
  In the `prepared` phase, Git passes lines of the form `<old_id> <new_id> <refname>` separated by exact ASCII spaces (`0x20`) on stdin (capped at 64 MiB), where `<old_id>` and `<new_id>` are each either a lowercase hex `<git_oid>` matching the repository's object format (40 hex for SHA-1, 64 hex for SHA-256) or `ref:<non-empty-target>`.
  ```
- **Concrete Failure Mode:**
  `v5.0.0` removed the hardcoded repo-scale ceiling on `reference-transaction` hook stdin, leaving `SPEC.md §3.3` with a stale normative `(capped at 64 MiB)` requirement that contradicts the `v5.0.0` implementation.
- **Minimal Defensive Fix:**
  Update `SPEC.md §3.3` to remove `(capped at 64 MiB)` (or describe the streaming line-by-line framing bound instead of a repo-scale total stdin cap).