### Executive Summary — Partition `a04-remote-index-and-git-boundary`

This partition (`src/index.rs`, `src/git.rs`, `src/git/temp.rs`) demonstrates strong foundational hardening in several areas (`TempDirGuard` atomic `0o700` exclusive creation, `BatchProc` owned stream framing with kill+reap on error, `--end-of-options`, NUL-delimited `ls-tree`/`worktree` parsing, and stack-validated `GBIX v3` shard headers).

However, adversarial analysis identified **10 concrete attack, sabotage, and DoS vectors** across the remote index protocol and Git subprocess boundary — including unbounded remote fetches that pollute the user's real `.git/objects/` store, a poison-pill in `refs/bolt/index` that triggers false exit-2 tampering alarms and blocks fallback to the trusted local Notebook, an `O(N²)` CPU DoS in local index lookups, an OOM vector in `GitRepo::read_object_oid`, a single-tag repository-bricking DoS via non-UTF-8 refnames, a bypassed ambiguous-ref guard in `resolve_full_refname`, and gaps in Git config-env scrubbing and protocol allowlisting.

---

### Findings (Ranked by Impact)

---

#### [A04-01] `High` — `DoS-Disk` / `DoS-Memory` / `Sabotage`
**Unbounded Remote Fetch, 64× Candidate Fetch Amplification, and Unquarantined Local Object-Store Pollution in `fetch_index`**

- **Location:** `src/index.rs` — `fetch_index`
  ```rust
  let (partial_ok, _) = run_bounded_status_stderr(
      isolated_scratch_git(&repo.real_git, sdir, false),
      &["fetch", "--quiet", "--depth=1", "--no-tags", "--no-recurse-submodules", "--filter=blob:none", "origin", &refspec],
      "partial fetch index",
  )?;
  ...
  } else {
      ...
      let (full_ok, err_excerpt) = run_bounded_status_stderr(
          isolated_scratch_git(&repo.real_git, sdir, false),
          &["fetch", "--quiet", "--depth=1", "--no-tags", "--no-recurse-submodules", "origin", &refspec],
          "fetch index",
      )?;
  ```
  ```rust
  const MAX_REMOTE_CANDIDATES: usize = 64;
  ...
  let already_local = existing_commit_mask(repo, &candidates)?;
  for (candidate, is_local) in candidates.iter().zip(already_local) {
      if is_local {
          continue;
      }
      let oid_hex = candidate.to_hex();
      let mut fetch_cmd = repo.cmd();
      ...
      let (ok, err_excerpt) = run_bounded_status_stderr(fetch_cmd, &fargs, "git fetch candidate")?;
  }
  repo.refresh_state().map_err(BoltError::policy)?;
  let verified_oid = match verify_candidates_locally(repo, &digest, &candidates, true, opts.strict, false) {
  ```

- **Attacker Model & Trigger:** A hostile remote server targeted by `git bolt index fetch <remote> <b3-id>`.
  1. **Scratch `/tmp` exhaustion during `refs/bolt/index` fetch:** The server declines/fails `--filter=blob:none`, forcing silent fallback to an unfiltered `git fetch --depth=1` with no packfile/object byte limit. A small (~10 MiB) zlib-compressed packfile of zeros inflates to multi-GiB in `/tmp/git-bolt-gbix-fetch-*` (often RAM-backed `tmpfs` on Linux) *before* `parse_index_tree` or `read_shard_blob_in` ever runs. Even when `--filter=blob:none` succeeds: (a) tree objects and tag chains are unfiltered, (b) a tip blob is still fetched, and (c) the lazy promisor fetch triggered inside `read_shard_blob_in` (`GIT_NO_LAZY_FETCH=0`) has no packfile size cap and can stream gigabytes into `/tmp` before `cat-file --batch` emits its header line. Because there is no network timeout/low-speed limit and `TempDirGuard::drop` does not execute on `SIGINT`/`SIGTERM`, interrupting a stalled/bloated fetch leaks the multi-GiB scratch directory in `/tmp`.
  2. **64× amplification & permanent pollution of the real repo:** `fetch_index` fetches **all 64** untrusted candidate OIDs sequentially **directly into the user's real `.git/objects/`** *before verifying even one candidate* — even if a valid candidate is already local (`is_local == true`) or is fetched on iteration 1! Furthermore, `git fetch` accepts arbitrary unreferenced garbage objects stuffed into the server's packfile. Even when all 64 candidates fail verification with exit 2, up to 64 arbitrary untrusted histories/packfiles remain permanently in `.git/objects/pack/` until `git gc --prune=now` (default Git GC grace period: 2 weeks).

- **Impact:** Single command can exhaust `/tmp` (system-wide `ENOSPC`/OOM on `tmpfs`), multiply network/disk/verification work by 64×, and permanently bloat the victim's real local repository with unverified packfiles.

- **Fix Nuances & Design Trade-offs:**
  - **Verify-before-fetch & one-by-one verification:** First run `verify_candidates_locally` against any already-local candidates; if none verify, fetch and verify candidates one at a time, stopping immediately on the first verified OID.
  - **Quarantine untrusted fetches:** Fetch candidates into an isolated scratch repo or `GIT_QUARANTINE_PATH` (or verify in scratch and only pull the verified commit into `repo` via local `git fetch`). *Trade-off:* Copying a legitimately huge history (e.g., first fetch of a Linux-sized repo) from scratch to `repo` doubles local disk I/O and transient disk usage; hardlinking/moving the verified pack or using a temporary alternate/quarantine avoids double-copy while still preventing garbage retention on verification failure.
  - **Index fetch caps:** Refuse silent fallback from `--filter=blob:none` to full unfiltered index fetch by default (or gate full fallback behind `--allow-full-index-fetch`), and monitor scratch directory size / set `http.lowSpeedLimit` & `http.lowSpeedTime` so a hostile server cannot tarpit or fill `/tmp`. *Trade-off:* Older/minimal Git servers without `uploadpack.allowFilter` (or dumb HTTP) require full-index fallback; a warning + opt-in flag or a bounded byte watchdog preserves compatibility safely.

---

#### [A04-02] `High` — `Sabotage`
**Poisoned `refs/bolt/index` Triggers False Exit-2 Tampering Alarm and Blocks Fallback to Trusted Local Notebook (Plus Multi-OID Short-Circuit)**

- **Location:** `src/index.rs` — `lookup_index` and `verify_candidates_locally`
  ```rust
  // lookup_index:
  match verify_candidates_locally(repo, &digest, &oids, !opts.allow_shallow, opts.strict, true) {
      Ok(oid) => oid,
      Err(e) if e.kind() != FailureKind::PolicyOrInvalid => return Err(e),
      Err(index_err) => {
          if matches!(source, LookupSource::Index) {
              let nb_path = Notebook::default_path().map_err(BoltError::policy)?;
              ...
  ```
  ```rust
  // verify_candidates_locally:
  let outcome = match verify_candidate_commit(repo, digest, oid, no_shallow, strict) {
      Ok(None) => CandidateOutcome::Verified(*oid),
      Ok(Some(m)) => CandidateOutcome::Mismatch(m),
      Err(e) if e.kind() != FailureKind::PolicyOrInvalid => return Err(e),
      Err(e) => CandidateOutcome::Policy(e),
  };
  ```

- **Attacker Model & Trigger:** An upstream server, mirror, or contributor who updates `refs/bolt/index` (explicitly an *untrusted* lookup hint).
  1. **Blocking Notebook fallback with false exit 2:** The user already verified legitimate commit `oid_good` with digest `D` (recorded in their trusted local Notebook). The attacker publishes `refs/bolt/index` mapping `D -> oid_wrong`, where `oid_wrong` is *any* other commit present locally in the repo (e.g., the root commit). `lookup_index` queries `refs/bolt/index`, finds `oid_wrong` locally, runs `verify_candidate_commit`, and gets `BoltError::stated_digest` (exit 2, `FailureKind != PolicyOrInvalid`). Line `Err(e) if e.kind() != FailureKind::PolicyOrInvalid => return Err(e)` immediately aborts with exit 2 and **never consults the local Notebook** — whereas mapping `D` to a *nonexistent* OID returns `PolicyOrInvalid` and cleanly falls back to the Notebook!
  2. **Short-circuiting multi-OID candidates:** In `verify_candidates_locally`, if `refs/bolt/index` lists `(D, oid_evil)` before `(D, oid_good)` (note `encode_shard` sorts by `(digest, oid)`), and verifying `oid_evil` returns `Err(e)` with non-`PolicyOrInvalid` kind (rather than `Ok((report, _))`), `verify_candidates_locally` aborts immediately and never tries `oid_good`.
  3. **Prefix ambiguity & corrupt-index bricking:** Inserting a single unverified fake digest `D_fake` (pointing to a nonexistent OID) sharing an 8..51-char prefix with `D_real` bricks all prefix lookups via `ShardLookup::Ambiguous`, and publishing a syntactically malformed `refs/bolt/index` returns `Err` via `?` before the Notebook fallback is reached.

- **Impact:** Single-repo (or all consumers of an upstream repo) poison-pill: breaks `git bolt index lookup` and generates false exit-2 tampering alarms for commits the user already verified and trusts locally.

- **Fix Nuances & Design Trade-offs:**
  - Always treat `refs/bolt/index` as an **untrusted hint**: if verification of index candidates fails (including digest mismatch), emit a warning to stderr and **still consult the local Notebook** before failing. Only return an error if neither source produces a verified commit.
  - *Trade-off (fail-closed alarm vs. poison-pill resilience):* If a remote index genuinely lies about a commit and the Notebook does not have it, should the final exit code be `2` (`StatedDigestMismatch`) or `1` (`PolicyOrInvalid`)? Returning `2` alerts operators to a poisoned index, while returning `1` prevents an untrusted hint from spoofing a cryptographic tampering alarm. At minimum, a Notebook hit MUST override an untrusted index miss/mismatch (with a visible warning), and in `verify_candidates_locally` only a proven `Collision` (exit 4) should short-circuit remaining candidates.
  - For prefix queries: consider checking whether candidate OIDs exist locally before declaring prefix ambiguity solely from unverified remote index entries (trade-off: could miss a legitimately unfetched colliding prefix, so warning + requiring a longer prefix or falling back to Notebook if index is corrupt is cleaner).

---

#### [A04-03] `High` — `DoS-CPU`
**Unbounded Multi-OID Candidate Verification Storm (`O(N²)` CPU DoS) in `lookup_index`**

- **Location:** `src/index.rs` — `lookup_shard`, `lookup_index`, `verify_candidates_locally`, `verify_candidate_commit`
  ```rust
  // lookup_shard:
  let first = *matched_digest.get_or_insert(full_dig);
  if first == full_dig {
      oids.push(GitOid::from_bytes(&row[32..stride], fmt).map_err(BoltError::policy)?);
  }
  ```
  ```rust
  // verify_candidates_locally:
  for (oid, is_commit) in oids.iter().zip(present) {
      if !is_commit { continue; }
      let outcome = match verify_candidate_commit(repo, digest, oid, no_shallow, strict) { ... };
  ```

- **Attacker Model & Trigger:** An upstream server supplying a crafted `refs/bolt/index`.
  - Unlike `fetch_index` (which enforces `MAX_REMOTE_CANDIDATES = 64`), `lookup_index` enforces **no limit** on how many OIDs a shard can list for a single `b3:` digest. A single 64 MiB shard can hold up to **~1,290,000 OIDs** (SHA-1) for one digest `D`.
  - Worse, an attacker can map `D` to **every real commit in the repository** (e.g., 50,000 existing commits). `existing_commit_mask` returns `true` for all 50,000 commits, and `verify_candidates_locally` calls `verify_candidate_commit` → `inspect_revision_links` **50,000 separate times without sharing a `VerifySession`**, repeatedly walking the commit DAG (`O(N²)` CPU DoS).

- **Impact:** A single `git bolt index lookup` hangs at 100% CPU for minutes to hours (plus ~115+ MiB transient memory for the 64 MiB shard + `Vec<GitOid>` + 53 MiB `cat-file --batch-check` stdin).

- **Fix Nuances & Design Trade-offs:**
  - Cap local candidate verification per digest (e.g., `MAX_LOCAL_CANDIDATES = 64` or `128` — in legitimate repos, distinct Git OIDs sharing a single canonical `b31` digest differ only in stripped signature headers and number 1–5).
  - Share a single `VerifySession` across all candidate checks in `verify_candidates_locally` so shared ancestry is verified at most once.
  - *Trade-off:* A hard cap alone lets an attacker hide 1 real OID behind 65 decoy OIDs; pairing the cap with Notebook fallback (A04-02) neutralizes that sabotage path while bounding CPU.

---

#### [A04-04] `High` — `DoS-Memory`
**Unbounded Object Allocation in `GitRepo::read_object_oid` and Unbounded `.git/shallow` Read in `read_shallow_file`**

- **Location:** `src/git.rs` — `MAX_METADATA_OBJECT_BYTES`, `GitRepo::read_object_oid`, `read_shallow_file`
  ```rust
  pub const MAX_METADATA_OBJECT_BYTES: usize = 64 << 20;
  ...
  pub fn read_object_oid(&mut self, oid: &GitOid) -> Result<(ObjKind, Vec<u8>), StoreError> {
      let (mut proc, kind, size) = self.begin_batch("contents", oid)?;
      let target = usize::try_from(size)
          .ok()
          .filter(|&n| n <= isize::MAX as usize)
          .ok_or_else(|| StoreError::failed("object size exceeds maximum buffer capacity"))?;
      let mut buf = Vec::with_capacity(target.min(64 * 1024));
      ...
      buf.try_reserve(n).map_err(|_| StoreError::failed("out of memory reading git object"))?;
  ```
  ```rust
  fn read_shallow_file(common_dir: &Path, object_format: ObjectFormat) -> Result<HashSet<GitOid>, String> {
      ...
      let raw = fs::read_to_string(&shallow_file).map_err(|e| format!("read {}: {e}", shallow_file.display()))?;
  ```

- **Attacker Model & Trigger:**
  1. A hostile remote packfile containing a tiny (~1 MiB) zlib-compressed Git object (oversized commit message, tag body, tree, or blob) that inflates to multi-GiB. Although `MAX_METADATA_OBJECT_BYTES` (`64 MiB`) is defined in `src/git.rs`, `read_object_oid` does not enforce it — accepting any size up to `isize::MAX`. Under default Linux/macOS VM overcommit, `Vec::try_reserve` succeeds virtually and page-faulting the geometric `Vec` growth (peaking at ~3× object size during reallocation) triggers the OS OOM-killer.
  2. A malicious local repository archive containing a multi-GiB `.git/shallow` regular file causes `GitRepo::open` → `read_shallow_file` to read the entire file unboundedly into memory.

- **Impact:** Process OOM crash/kill during `GitRepo::open`, verification, or hook execution — bricking `git fetch`/`git clone`/`git bolt verify` on memory-constrained CI runners or workstations.

- **Fix Nuances & Design Trade-offs:**
  - Enforce `MAX_METADATA_OBJECT_BYTES` directly inside `read_object_oid` (or provide `read_object_oid_bounded(&mut self, oid, max_bytes)` and require an explicit ceiling) *before* reading/allocating the body, letting `Drop` on `BatchProc` kill+reap `cat-file`. Large blobs must continue using `stream_object_oid`.
  - Read `.git/shallow` via `read_bounded_regular_bytes_opt` with a generous cap (e.g., `16 MiB` ≈ 390,000 shallow grafts).
  - *Trade-off:* `64 MiB` for a single commit/tree/tag easily accommodates extreme legitimate repositories (e.g., >2M entries in a single flat tree, far above `torvalds/linux`), while eliminating an entire class of caller-oversight OOM bugs at the Git boundary.

---

#### [A04-05] `High` — `Sabotage`
**Single Non-UTF-8 Upstream Refname Bricks Repo-Wide Verification, Index Updates, and Ref-Rollback Transactions**

- **Location:** `src/git.rs` — `GitRepo::for_each_ref_oid_filtered`, `GitRepo::decode_git_line`, `head_symref`, `symref_chain_targets`, `resolve_full_refname`
  ```rust
  let hex = std::str::from_utf8(hex_b).map_err(|_| "non-UTF-8 oid in for-each-ref".to_string())?;
  let refname = std::str::from_utf8(ref_b).map_err(|_| "non-UTF-8 refname in for-each-ref".to_string())?;
  ```
  ```rust
  fn decode_git_line(bytes: &[u8], what: &str) -> Result<String, String> {
      std::str::from_utf8(chomp_eol(bytes)).map(str::to_owned).map_err(|_| format!("non-UTF-8 {what}"))
  }
  ```

- **Attacker Model & Trigger:** An upstream server or contributor pushes a single tag or branch whose name contains a non-UTF-8 byte (e.g., Latin-1 `refs/tags/caf\xe9` or `refs/tags/x-\xff`). Git explicitly permits all bytes `0x80..=0xff` in refnames (`git check-ref-format` accepts them, and `git clone`/`git fetch` downloads them).
  Once present in the local repo:
  - `for_each_ref_oid(None)` fails → `refs_with_detached_head` fails → repo-wide verification & hooks fail.
  - `for_each_direct_ref_oid(None)` fails → **ref-rollback transactions fail**.
  - `collect_user_commit_tips` fails → `git bolt index update` is permanently bricked.
  - If the default branch name is non-UTF-8, `head_symref()` fails on `git clone` / `git bolt verify`.

- **Impact:** One non-UTF-8 upstream tag or branch permanently bricks `git bolt index update`, repo-wide verification, and ref-rollback safety across every downstream clone of that repository.

- **Fix Nuances & Design Trade-offs:**
  - **Do NOT "fix" this by skipping non-UTF-8 refs** — skipping them in hooks or verification would create an **integrity bypass** allowing an attacker to smuggle unverified commits under a non-UTF-8 refname!
  - Instead, carry refnames as raw bytes (`Vec<u8>` / `OsString` on Unix) across the Git boundary (`for_each_ref_oid`, `head_symref`, `refs_with_detached_head`, rollback transactions), using lossy UTF-8 + `sanitize_for_tty` solely for human-readable output and enforcing UTF-8 only where a specification requires it (e.g., JSON reports or digest-bound pin suffixes).
  - *Trade-off:* Changing `String` refnames to `Vec<u8>` requires mechanical updates across callers, but is the only approach that is simultaneously DoS-resilient and bypass-free.

---

#### [A04-06] `Medium` — `Bypass` / `Sabotage`
**Broken Ambiguous-Ref Guard in `GitRepo::resolve_full_refname` Allows Upstream Tag-Over-Branch Shadowing**

- **Location:** `src/git.rs` — `GitRepo::resolve_full_refname`
  ```rust
  let out = self
      .cmd()
      .env("LC_ALL", "C")
      .env_remove("LANGUAGE")
      .args(["-c", "core.warnAmbiguousRefs=true", "rev-parse", "--verify", "--symbolic-full-name", "--end-of-options", rev])
      .output()
      .map_err(|e| format!("run git: {e}"))?;
  if !out.status.success() {
      return Ok(None);
  }
  let trimmed = Self::decode_git_line(&out.stdout, "refname")?;
  if trimmed.is_empty() {
      if String::from_utf8_lossy(&out.stderr).contains("is ambiguous") {
          return Err(format!("revision {:?} is ambiguous (matches multiple refs)", sanitize_for_tty(rev)));
      }
      return Ok(None);
  }
  ```

- **Attacker Model & Trigger:** An upstream repository or contributor creates a tag whose short name collides with a branch (e.g., `refs/tags/main` alongside `refs/heads/main`, or `refs/heads/v1.0` alongside `refs/tags/v1.0`).
  When `git rev-parse --verify --symbolic-full-name main` runs with `core.warnAmbiguousRefs=true`, Git exits `0`, prints `warning: refname 'main' is ambiguous.` to **stderr**, and prints the winning ref (`refs/tags/main`, because Git's `dwim_ref` prioritizes `refs/tags/` over `refs/heads/`) to **stdout**.
  Because `trimmed` is **non-empty**, `if trimmed.is_empty()` is false and the `"is ambiguous"` check is dead code for ref-vs-ref collisions! `resolve_full_refname("main")` silently returns `Ok(Some("refs/tags/main"))` instead of rejecting the ambiguous revision.

- **Impact:** Silent ref shadowing: an attacker's tag can hijack short-name resolution (`resolve_full_refname`) intended to target a branch (or vice versa), bypassing the explicit ambiguity defense.

- **Fix Nuances & Design Trade-offs:**
  - Move the ambiguity check *outside* `if trimmed.is_empty()`, or better, determine exact DWIM matches directly via `git show-ref` / `git for-each-ref` across Git's lookup prefixes (`refs/<r>`, `refs/tags/<r>`, `refs/heads/<r>`, `refs/remotes/<r>`, `refs/remotes/<r>/HEAD`) without fragile stderr string matching.
  - *Trade-off:* Rejecting ref-vs-ref ambiguity when both `refs/tags/foo` and `refs/heads/foo` exist matches `git-bolt`'s stated intent (note `refs/heads/main` and `refs/remotes/origin/main` do *not* collide under short name `main`, so normal workflows are unaffected).

---

#### [A04-07] `Medium` — `Injection` / `Bypass`
**Incomplete Git Env Scrubbing (`GIT_CONFIG_PARAMETERS` / `GIT_CONFIG_COUNT`) and Over-Permissive Remote Protocol Filter (`protocol.ext.allow=never` Only)**

- **Location:** `src/git.rs` — `scrubbed_git_cmd`; `src/index.rs` — `isolated_scratch_git`, `fetch_index`, `resolve_fetch_location`
  ```rust
  // src/git.rs: scrubbed_git_cmd
  for var in [
      "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY",
      "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_INDEX_FILE", "GIT_GRAFT_FILE",
      "GIT_SHALLOW_FILE", "GIT_CONFIG", "GIT_EXEC_PATH",
  ] {
      cmd.env_remove(var);
  }
  ```
  ```rust
  // src/index.rs: isolated_scratch_git & fetch_index
  "-c", &format!("core.hooksPath={NULL_GIT_CONFIG}"),
  "-c", "protocol.ext.allow=never",
  "-c", "fetch.recurseSubmodules=false",
  ```

- **Attacker Model & Trigger:**
  1. **Config-env bypass:** `scrubbed_git_cmd` removes `GIT_CONFIG` but leaves **`GIT_CONFIG_PARAMETERS`**, **`GIT_CONFIG_COUNT`** (and `GIT_CONFIG_KEY_*`/`GIT_CONFIG_VALUE_*`), **`GIT_CONFIG_GLOBAL`**, **`GIT_CONFIG_SYSTEM`**, and **`GIT_NAMESPACE`**. Critically, in Git's `config.c` (`git_config_from_parameters`), `GIT_CONFIG_COUNT` is evaluated **after** `GIT_CONFIG_PARAMETERS` (where `-c` flags are placed), so an inherited `GIT_CONFIG_COUNT` overrides `git-bolt`'s own `-c protocol.ext.allow=never` and `-c core.hooksPath=/dev/null` hardening! Additionally, whenever a user runs `git -c <k>=<v> ...` and triggers a `git-bolt` hook, Git exports `GIT_CONFIG_PARAMETERS` into the hook environment and leaks those settings into every internal `git-bolt` subprocess.
  2. **Non-`ext::` remote helpers:** Only `protocol.ext.allow=never` is passed. Git's default `protocol.allow` is `user`, which still permits **`fd::`** and any installed external **`git-remote-*`** helper (`<helper>::<arg>`, e.g., `hg::`, `s3::`, `gcrypt::`) during `git fetch`, and `resolve_fetch_location` classifies `<helper>::...` and `fd::...` as `looks_like_scp == true`.
  3. **Malicious unpacked `.git/config`:** During `fetch_index` step 2 (`repo.cmd()`) and `update_index` (`update-ref`), Git reads the local repository's `.git/config`. In a malicious unpacked tarball/ZIP repository, `.git/config` keys such as `credential.helper = !cmd`, `core.sshCommand`, `core.fsmonitor`, `remote.*.uploadpack`, or `url.*.insteadOf` can execute arbitrary commands.

- **Impact:** Inherited `GIT_CONFIG_*` overrides subprocess hardening flags; untrusted remote URLs can invoke `fd::` or arbitrary `git-remote-*` helpers; malicious unpacked `.git/config` achieves command execution on `index fetch`/`index update`.

- **Fix Nuances & Design Trade-offs:**
  - Scrub `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_COUNT`, and `GIT_NAMESPACE` in `scrubbed_git_cmd`. *Trade-off:* Users who run `git -c http.proxy=... bolt index fetch ...` expect `-c` network settings to reach `index fetch`; consider scrubbing `GIT_CONFIG_*` unconditionally for all local object/ref queries and hooks, while allowing explicit user CLI/env proxy config only if desired.
  - Replace `-c protocol.ext.allow=never` in `fetch_index` with an explicit allowlist: `-c protocol.allow=never -c protocol.https.allow=always -c protocol.http.allow=always -c protocol.ssh.allow=always -c protocol.git.allow=always -c protocol.file.allow=user`. *Trade-off:* Blocks exotic third-party `git-remote-*` helpers unless explicitly opted in (e.g., via `--allow-protocol`).
  - Passing `-c core.fsmonitor=false` on read-only Git invocations prevents fsmonitor execution in untrusted unpacked repos without affecting normal workflows.

---

#### [A04-08] `Medium` — `DoS-CPU` / `DoS-Memory`
**Unbounded `parent` Header Count (and Repeated Parents) in `parse_commit_tree_and_parents_oid`**

- **Location:** `src/git.rs` — `parse_commit_tree_and_parents_oid`
  ```rust
  let mut parents = Vec::new();
  let mut parents_done = false;
  for line in lines {
      ...
      if let Some(rest) = line.strip_prefix(b"parent ") {
          if parents_done {
              return Err("commit has non-contiguous parent header".into());
          }
          let s = std::str::from_utf8(rest).map_err(|_| "non-UTF-8 parent oid".to_string())?;
          parents.push(GitOid::from_hex(s, fmt)?);
      } else {
          parents_done = true;
      }
  }
  ```

- **Attacker Model & Trigger:** An upstream commit object within `MAX_METADATA_OBJECT_BYTES` (`64 MiB`) can contain **~1,300,000 `parent <oid>` header lines** (including 1.3M duplicates of the exact same parent OID!), which compresses to ~50 KiB in a packfile and is accepted by Git. A tiny chain of 100 such commits (~500 KiB packfile) produces **100M+ parent edges** for DAG traversals and `Vec<GitOid>` allocations (~40+ MiB per commit).

- **Impact:** Small crafted upstream packfile triggers severe CPU and memory amplification during commit chain inspection, verification, or indexing.

- **Fix Nuances & Design Trade-offs:**
  - *Do not reject duplicate parents blindly:* rare real-world historical commits created by legacy importers contain duplicate `parent` lines, and `b31` canonical commit digests commit to the raw parent list.
  - Instead, enforce a high sanity ceiling in `parse_commit_tree_and_parents_oid` (e.g., `MAX_COMMIT_PARENTS = 16_384` — far beyond the largest real octopus merges such as 66 in `torvalds/linux`), and ensure callers deduplicate parent OIDs when scheduling DAG walks while keeping the raw list for canonical hashing.

---

#### [A04-09] `Medium` — `Sabotage`
**Unverified Incremental Index Carry-Over via Crafted `.git/bolt-index.state` and Single-Shard Probe in `inspect_index_version`**

- **Location:** `src/index.rs` — `load_checkpoint`, `update_index`, and `inspect_index_version`
  ```rust
  // update_index:
  if incremental {
      for (&shard, prev_oid) in &shards {
          if dirty.contains_key(&shard) { continue; }
          let valid = read_shard_blob_in(repo.cmd(), &prev_oid.to_hex(), fmt, shard)
              .ok().flatten().is_some_and(|raw| validate_shard(&raw, fmt, shard).is_ok());
          if !valid { return update_index(repo, &UpdateOptions { rebuild: true }); }
      }
  }
  ```
  ```rust
  // inspect_index_version:
  let Some((&shard_byte, &blob_oid)) = shards.iter().next() else {
      return Ok(Some(IndexVersion::V3));
  };
  match read_shard_blob_in(repo.cmd(), &blob_oid.to_hex(), repo.object_format, shard_byte) {
      Ok(Some(_)) => Ok(Some(IndexVersion::V3)),
  ```

- **Attacker Model & Trigger:**
  1. **Persistent index poisoning in an unpacked/shared repo:** An attacker distributes a repository containing a syntactically valid `GBIX v3` `refs/bolt/index` with forged `(b3_digest, wrong_oid)` mappings and a matching `.git/bolt-index.state` (`commit=<idx_oid>`, `tip=<HEAD>`). Because `update_index` trusts the local checkpoint and only runs structural `validate_shard()` on carried-over shards (never re-checking carried-over `(digest, oid)` pairs), `git bolt index update` treats the index as up-to-date and carries the forged entries forward indefinitely across future incremental updates (and upstream if the user pushes `refs/bolt/index`).
  2. **Bypassing `git bolt migrate` index detection:** `inspect_index_version` only inspects the *first* shard (`shards.iter().next()`). An index whose shard `00` is `GBIX v3` while shards `01..ff` are retired `GBIX v2` or corrupt is reported as `IndexVersion::V3`, causing `git bolt migrate` to skip rebuilding it.

- **Impact:** Local repo sabotage persists across incremental index updates and can propagate upstream; `git bolt migrate` can be tricked into leaving a broken/mixed-version index behind.

- **Fix Nuances & Design Trade-offs:**
  - In `inspect_index_version`, validate headers across *all* shards present in the root tree (at most 256 blobs; using one batched `cat-file --batch` makes this <5 ms with zero downside).
  - Store the incremental index checkpoint in the user's private local cache directory (keyed by canonical repo path/common_dir, outside the untrusted `.git/` directory) rather than `.git/bolt-index.state`, so an unpacked repository archive cannot smuggle a pre-baked checkpoint. *Trade-off:* Moving/renaming the repo directory invalidates the checkpoint and triggers a one-time full rebuild (safe, self-healing fallback).

---

#### [A04-10] `Low` — `Bypass`
**Case-Sensitive `refs/heads/` and `refs/tags/` Safety Checks in `fetch_index` / `branch_in_use_by_worktree` on Case-Insensitive Filesystems**

- **Location:** `src/index.rs` — `branch_in_use_by_worktree`, `fetch_index`, `validate_target_ref`
  ```rust
  // validate_target_ref (case-insensitive):
  let lower = refname.to_ascii_lowercase();
  if lower == "refs/bolt" || lower == INDEX_REF || lower.starts_with("refs/bolt/") { ... }

  // branch_in_use_by_worktree (case-sensitive):
  let Some(short) = refname.strip_prefix("refs/heads/") else { return Ok(None); };

  // fetch_index (case-sensitive):
  if into.starts_with("refs/tags/") { ... }
  ```

- **Attacker Model & Trigger:** On macOS (APFS) or Windows (NTFS) when an existing tag (`refs/tags/v1.0`) or checked-out branch (`refs/heads/main`) resides in `packed-refs`, passing a mixed-case `--into` ref (e.g., `refs/Tags/v1.0` or `refs/Heads/main`, such as from an automated script using untrusted PR/release metadata) bypasses both the tag-overwrite guard and the checked-out-worktree guard, passes `expected_into_old == None`, and writes a loose ref file that shadows the packed ref on the case-insensitive filesystem. Additionally, `validate_target_ref` permits `--into refs/replace/<oid>`, which can install Git replacement objects affecting non-bolt `git` invocations.

- **Impact:** Local ref-safety bypass (tag shadowing or checked-out worktree desync) on case-insensitive filesystems when `--into` is derived from untrusted input.

- **Fix Nuances & Design Trade-offs:**
  - In `validate_target_ref`, reject mixed-case variants of standard Git namespaces (`refs/heads/`, `refs/tags/`, `refs/remotes/`, `refs/notes/`, `refs/stash`) as well as `refs/replace/` (case-insensitively). No legitimate Git workflow uses `refs/Tags/` or `refs/Heads/`, so strict lowercase enforcement has zero practical downside.