### Partition `a07-hooks-and-doctor` Adversarial Security Audit

---

#### 1. `A07-01` — High — `DoS-CPU` / `DoS-Memory`
**Unbounded Hook Stdin Buffering, Double Allocation, Unbounded Warning Accumulation, and Uncached Per-Ref Tag-Peel Amplification in `reference-transaction`**

- **Location:**
  - `src/hooks/mod.rs` — `read_hook_stdin`
  - `src/hooks/events.rs` — `run_reference_transaction_hook`, `parse_ref_transaction_lines`, `verify_ref_batch`, `check_updates`, `verify_single_ref_located`, `run_post_rewrite_hook`
  ```rust
  // src/hooks/mod.rs
  pub(super) fn read_hook_stdin() -> Result<Vec<u8>, String> {
      let mut buf = Vec::new();
      io::stdin().read_to_end(&mut buf).map_err(|e| format!("read stdin: {e}"))?;
      Ok(buf)
  }

  // src/hooks/events.rs (run_reference_transaction_hook)
  let stdin_bytes = read_hook_stdin().map_err(BoltError::policy)?;
  let (updates, detected_fmt) = parse_ref_transaction_lines(&stdin_bytes, None).map_err(BoltError::policy)?;
  ...
  if matched_ignore_path_for_repo(&repo).map_err(BoltError::policy)?.is_some() {
      return Ok(());
  }
  check_tx_format(detected_fmt, &repo)?;
  verify_ref_batch(&mut repo, &updates)

  // src/hooks/events.rs (check_updates -> verify_single_ref_located)
  for u in updates {
      ...
      if let Err((err, target)) = verify_single_ref_located(repo, &ctx, &u.refname, &new_oid, missing_policy, record_notebook, session, &mut warn) {
          return Err((err, vec![target]));
      }
  }
  ...
  let (kind, commit_oid, tree_pin, b3_pin) = crate::anchor::peel_ref_with_anchors(repo, refname, new_oid, true).map_err(|e| (e, *new_oid))?;
  ```

- **Attacker Model & Trigger:**
  A **hostile remote** (during `git clone` or `git fetch`) advertises $N$ refs (e.g., $N = 100{,}000\text{–}1{,}000{,}000$ refs with long refnames; highly compressible over HTTP gzip) all pointing to a **single large annotated tag** (e.g., 1 MB) or a deep chain of nested annotated tags pointing to a single small commit. The packfile transferred over the wire is only ~1 MB.
  When Git invokes `reference-transaction prepared`:
  1. **Memory amplification (OOM):** `read_hook_stdin()` buffers all of stdin into `stdin_bytes: Vec<u8>` with no cap; `parse_ref_transaction_lines` then allocates `updates: Vec<RefUpdate>` with a heap-allocated `String` for every refname while **`stdin_bytes` stays alive on the stack for the entire duration of `verify_ref_batch`** (>2× raw stdin size in RAM). Worse, all of this happens *before* `matched_ignore_path_for_repo` is even checked (same in `run_post_rewrite_hook`). Under `bolt.missing = warn`, `verify_ref_batch` additionally buffers $N$ formatted warning `String`s in `warnings: Vec<String>` before printing any of them.
  2. **CPU / IPC amplification ($O(N \times \text{tag\_chain\_size})$):** `check_updates` performs **zero deduplication or memoization** of `peel_ref_with_anchors` across `updates`. Every single ref pointing to the same tag OID `T` re-invokes `peel_ref_with_anchors(repo, refname, new_oid, true)`, re-reading the tag object (or entire nested tag chain) from `git cat-file --batch` over the pipe and re-parsing its headers/trailers $N$ times. With 100,000 refs pointing to a 1 MB tag, a ~1 MB packfile forces **~100 GB of IPC pipe reads and tag parsing** (and **~200 GB** if `verify_ref_batch`'s `for reuse in [true, false]` retry loop triggers on `memo.needs_replay()` or `HookMerge::Recheck`).

- **Impact:**
  Single-command OOM crash or severe CPU/IPC stall during `git clone` / `git fetch` against a hostile remote (even when cloning into a `bolt.ignorePaths` scratch directory).

- **Fix Nuances & Design Trade-offs:**
  - *Avoid an arbitrary small stdin byte cap:* Legitimate massive monorepo clones or `git rebase` (`post-rewrite`) batches can legitimately emit tens of megabytes of ref lines. Instead:
    1. Stream stdin line-by-line via `BufReader` with a generous per-line bound (and in `run_post_rewrite_hook`, check `old != new && new == head_hex` while streaming so memory is $O(1)$). In `run_reference_transaction_hook`, drop any raw buffer immediately after parsing, and check `matched_ignore_path_for_repo` *before* reading stdin when `open_repo_for_hook()` succeeds.
    2. Separate **refname pin parsing** (per-ref) from **object tag-peeling** (pure function of `new_oid`), and memoize peeled tag results in a `HashMap<GitOid, ...>` for the batch (and skip redundant `verify_ref_commit_in_session` calls for identical `(commit_oid, b3_pin)` pairs). This completely eliminates the $N \times \text{tag\_size}$ amplification with zero impact on legitimate large repos.
    3. Cap `warnings: Vec<String>` (e.g., store the first $K$ warnings and emit a summary count `"… and M more refs without BLAKE3 headers"`), avoiding OOM and stderr floods under `bolt.missing = warn`.

---

#### 2. `A07-02` — High — `Sabotage` / `DoS-Disk-Lock`
**Global Notebook Bloat & Evidence-Directory Pollution from Untrusted `git clone` / `git fetch` Under Default Global Hooks**

- **Location:**
  - `src/hooks/mod.rs` — `enable_bolt_read_only` / `configure_hooks` (sets `bolt.notebook = true` globally)
  - `src/hooks/events.rs` — `verify_ref_batch`
  ```rust
  // src/hooks/events.rs (verify_ref_batch)
  if let Err((err, oids)) = check_updates(repo, updates, missing_policy, record_notebook, &mut session, |w| warnings.push(w)) {
      if let Some(path) = &nb_path
          && err.kind() == FailureKind::StatedDigest
      {
          let expanded: Vec<GitOid> = oids.into_iter().flat_map(|o| evidence::commit_and_root_tree_oids(repo, o)).collect();
          return Err(evidence::capture_disagreeing_objects(repo, path, err, &expanded, false));
      }
      return Err(err);
  }
  ...
  let obs: Vec<_> = if record_notebook { memo.iter_computed_digests().collect() } else { Vec::new() };
  let legacy_h1 = if record_notebook { memo.computed_legacy_h1_commits() } else { std::collections::HashMap::new() };
  ...
  Notebook::merge_frontier_with_oids(path, &obs, &legacy_h1, ...)
  ```

- **Attacker Model & Trigger:**
  A user enables `git-bolt` globally using the default v2 mode (`git bolt enable --global`), which sets `bolt.notebook = true` globally. Later, the user clones or fetches an **untrusted/hostile repository** outside `bolt.ignorePaths`:
  1. **Permanent Global Notebook Bloat (Cross-Repo Sabotage):** The hostile remote serves a compact delta-compressed packfile containing 500k–1M+ tiny commits, trees, and blobs (only a few MB on the wire). `verify_ref_batch` computes digests for every object, materializes all of them into `obs: Vec<_>` + `legacy_h1: HashMap` simultaneously with `memo` in RAM, and merges all 1M+ attacker objects into `~/.local/share/git-bolt/notebook/b31` with no per-repo/per-transaction cap or attribution. Even after the user deletes the throwaway clone, the bloated global Notebook permanently increases disk usage, WAL pressure, compaction time, and `git bolt doctor` scan time across **every other repository** on the machine.
  2. **Global `evidence/` Pollution & False-Alarm Amplification:** If a hostile remote advertises a trivially forged refname pin (`refs/tags/x+b3-0000...`) or annotated tag with a wrong `Bolt-Tree:`/`Bolt-Commit:` trailer pointing to a commit with a large root tree (or even a legitimate commit), `verify_single_ref_located` returns `FailureKind::StatedDigest` (exit 2). `verify_ref_batch` unconditionally expands `[commit, root_tree]` and writes them into the **global** Notebook path via `evidence::capture_disagreeing_objects` on every fetch attempt (including repeated background IDE `git.autofetch` polls).

- **Impact:**
  **Global user-wide blast radius** — interacting with a single untrusted remote/repo permanently bloats or pollutes the shared `~/.local/share/git-bolt/notebook/b31` relied upon by all of the user's trusted repositories.

- **Fix Nuances & Design Trade-offs:**
  - *Cross-repo collision detection vs. blast radius:* Sharing one global Notebook across repositories is intentional so that a SHA-1 collision seen in Repo A is caught if its colliding twin appears in Repo B. Switching purely to per-repo Notebooks would sacrifice cross-repo collision detection.
  - *Options to discuss with the maintainer:*
    1. Consider an opt-in allowlist (`bolt.notebookPaths`) or trust-tier separation in addition to the `bolt.ignorePaths` denylist, plus a configurable per-transaction/per-repo recording cap (or automatic compaction/size warning) so one throwaway clone cannot silently add millions of records to the global Notebook.
    2. Distinguish **untrusted refname/tag-trailer pin mismatches** (which any hostile remote can trigger at zero cost with no collision and no tampered commit) from **Notebook `TwoRecords` / carrying-commit integrity failures** before writing large root trees into the global `evidence/` directory, and enforce size/dedup/rate limits on evidence captures.
    3. Stream digests from `memo` into `Notebook::merge_frontier_with_oids` (or consume `memo` directly) instead of duplicating all entries into an intermediate `obs: Vec<_>` + `legacy_h1` while `memo` is still live.

---

#### 3. `A07-03` — High — `Bypass`
**`bolt.ignorePaths` Hook-Disarming Bypass via Crafted `gitdir:` + `commondir` Pointing to a Protected Repository**

- **Location:**
  - `src/hooks/mod.rs` — `matched_ignore_path_for_repo`, `open_repo_for_hook`
  ```rust
  /// Return the matching global/system `bolt.ignorePaths` entry if `repo`'s Git directory
  /// (`repo.git_dir`) lives under an ignored directory prefix. ... matching against `git_dir`
  /// also ensures a linked worktree checked out under `/tmp` for a protected repository still runs hooks.
  pub(super) fn matched_ignore_path_for_repo(repo: &GitRepo) -> Result<Option<String>, String> {
      let real_git = resolve_real_git()?;
      let cfg = load_ignore_paths(&real_git, Some(&repo.git_dir))?;
      Ok(match_ignored_path(&repo.git_dir, &cfg.active))
  }
  ```

- **Attacker Model & Trigger:**
  Victim configures `bolt.ignorePaths = /tmp` (the documented/tested configuration for scratch repositories) while protecting repositories under e.g. `~/work/prod/.git`.
  An attacker supplying a crafted local repository/worktree directory (or environment with `GIT_DIR=/tmp/evil-wt` and `GIT_COMMON_DIR=~/work/prod/.git`) creates a `.git` file pointing `gitdir: /tmp/evil-wt`, where `/tmp/evil-wt/commondir` points to `/home/user/work/prod/.git` (the protected repo's Git dir).
  - When Git executes ref/object operations in that worktree, Git mutates the **shared object store and refs (`refs/heads/*`, `refs/tags/*`, `refs/remotes/*`) inside `commondir` (`~/work/prod/.git`)**, while passing `GIT_DIR=/tmp/evil-wt` to hooks.
  - `open_repo_for_hook()` sets `repo.git_dir = /tmp/evil-wt`.
  - `matched_ignore_path_for_repo` checks **only `repo.git_dir`** against `bolt.ignorePaths` and never inspects `commondir` (`git rev-parse --git-common-dir`). Because `/tmp/evil-wt` falls under `/tmp`, all `git-bolt` hooks (`reference-transaction`, `post-commit`, `post-merge`, `post-rewrite`) are **silently skipped** while Git writes unverified/tampered refs directly into the protected repository `~/work/prod/.git`.

- **Impact:**
  Complete bypass of `git-bolt` hook verification and Notebook recording on a protected repository whenever `bolt.ignorePaths` is configured.

- **Fix Nuances & Design Trade-offs:**
  - Resolve **both** `git_dir` and `common_dir` (`git rev-parse --path-format=absolute --git-common-dir` or reading `commondir`), and skip hooks **only if BOTH canonical paths match an active `bolt.ignorePaths` prefix** (failing closed if either cannot be canonicalized).
  - Trade-off: Zero usability downside for legitimate repos — a normal repo or worktree living wholly under `/tmp` has both `git_dir` and `common_dir` under `/tmp`, whereas any cross-boundary `gitdir`/`commondir` split touching a protected repository will continue to enforce hooks.

---

#### 4. `A07-04` — Medium — `Bypass`
**Annotated Tag Objects Are Never Recorded in or Verified Against the Notebook During `reference-transaction`**

- **Location:**
  - `src/hooks/events.rs` — `verify_single_ref_located`
  ```rust
  let (kind, commit_oid, tree_pin, b3_pin) = crate::anchor::peel_ref_with_anchors(repo, refname, new_oid, true).map_err(|e| (e, *new_oid))?;
  if kind != ObjKind::Commit {
      if b3_pin.is_some() || tree_pin.is_some() {
          return Err((
              BoltError::policy(format!("ref {safe_ref} pins a BLAKE3 commit digest but expected commit or tag, got {}", kind.as_str())),
              commit_oid,
          ));
      }
      session.standalone(repo, ctx, kind, &commit_oid).map_err(|e| (e.prefix(format_args!("ref {safe_ref}")), commit_oid))?;
      return Ok(None);
  }
  ```

- **Attacker Model & Trigger:**
  Under `git-bolt`'s core SHA-1 collision threat model, an adversary with chosen-prefix SHA-1 collision capability crafts two annotated tag objects `T_good` and `T_evil` with the **same SHA-1 OID `X`**, where `T_good` points to `C_good` and `T_evil` points to a different commit `C_evil` (or alters the tag message/tagger/trailers):
  1. Victim fetches `refs/tags/v1.0` -> `T_good` (`X`). `peel_ref_with_anchors` peels `T_good` to `C_good` without receiving `session`, and `verify_single_ref_located` only records `C_good` (and its trees/blobs) into the Notebook — **never `T_good` (`X`)** (even for tags pointing to blobs/trees, `session.standalone` is only called on the peeled `commit_oid`, never on `new_oid` or intermediate tag objects).
  2. Later, Victim fetches `refs/tags/v1.0` -> `T_evil` (`X`) from a compromised mirror or in a second clone on the same machine. `verify_single_ref_located` peels `T_evil` to `C_evil` (a fresh SHA-1 OID not in the Notebook) and never checks tag OID `X` against the Notebook.
  3. The SHA-1 collision on the annotated tag object `X` goes **completely undetected** by the Notebook (`TwoRecords` is never raised).

- **Impact:**
  Integrity blind spot in cross-repo and historical SHA-1 collision detection for all annotated Git tags (including release tags).

- **Fix Nuances & Design Trade-offs:**
  - Return the chain of visited tag OIDs from `peel_ref_with_anchors` and record each `ObjKind::Tag` object into `session` (via `session.standalone(repo, ctx, ObjKind::Tag, &tag_oid)`) so tag objects receive BLAKE3 Notebook coverage just like commits, trees, and blobs.
  - Trade-off: Adds one Notebook entry per unique fetched annotated tag (tiny overhead compared to commits/trees/blobs), and pairs cleanly with the per-batch tag-peel memoization recommended in `A07-01`.

---

#### 5. `A07-05` — Medium — `Bypass`
**`bolt.missing = error` Silently Bypassed for Incoming Remote Commits via `git pull <url> <branch>`, Direct `refs/heads/*` / `refs/notes/*` Fetch Refspecs, and Pushes to Non-Bare Repos**

- **Location:**
  - `src/hooks/events.rs` — `is_local_operational_ref`, `verify_single_ref_located`
  ```rust
  fn is_local_operational_ref(is_bare: bool, refname: &str) -> bool {
      if is_bare {
          return false;
      }
      matches!(refname, "HEAD" | "AUTO_MERGE" | "refs/stash")
          || (refname.ends_with("_HEAD") && !refname.contains('/'))
          || refname.starts_with("refs/heads/")
          || refname.starts_with("refs/notes/")
          || refname.starts_with("refs/bisect/")
          || refname.starts_with("refs/rewritten/")
          || refname.starts_with("refs/jj/")
  }
  ...
  if !report.tip_carries_lines() && !is_local_ref {
      ...
  }
  ```

- **Attacker Model & Trigger:**
  A user configures `bolt.missing = error` (or `warn`) in a non-bare repo expecting incoming remote plain commits (carrying no BLAKE3 headers) to be rejected.
  An upstream contributor or attacker supplies a PR/branch pulled via any workflow that updates local refs directly without touching `refs/remotes/*`:
  - `git pull https://evil.example/fork.git pr-branch` (the standard GitHub PR pull command: Git writes `FETCH_HEAD` directly outside ref transactions, then fast-forwards `refs/heads/<branch>` and `HEAD`, or merges via `MERGE_HEAD`).
  - `git fetch <remote> <src>:refs/heads/<dst>` or `git fetch <remote> refs/notes/*:refs/notes/*`.
  - `git push` into a non-bare repository (`receive.denyCurrentBranch = updateInstead` or pushing to a non-checked-out branch).
  Because every updated ref (`refs/heads/*`, `refs/notes/*`, `HEAD`, `ORIG_HEAD`, `MERGE_HEAD`) matches `is_local_operational_ref(false, refname) == true`, `enforce_missing_policy` is completely skipped and the remote plain commits land on the local branch with neither an error nor a warning.

- **Impact:**
  Policy enforcement bypass for `bolt.missing = error` / `warn` in non-bare repositories.

- **Fix Nuances & Design Trade-offs:**
  - *Why the exemption exists:* In read-only hook mode (`git bolt enable` without `--stamp-commits`), local `git commit` produces plain commits on `refs/heads/*`; even under `--stamp-commits`, `reference-transaction` runs *before* `post-commit` stamps the commit. Naively removing `refs/heads/*` from `is_local_operational_ref` would break all local commits when `bolt.missing = error` is set.
  - *Options to discuss:*
    1. Narrow the exemption by inspecting Git's own `GIT_REFLOG_ACTION` (enforcing `bolt.missing` on `refs/heads/*` / `refs/notes/*` when it indicates `fetch`, `pull`, `clone`, or `receive-pack`) and/or checking whether `new_oid` matches an entry in `.git/FETCH_HEAD`. While `GIT_REFLOG_ACTION` is not a boundary against a malicious local user, it is reliably set by Git itself when a victim pulls/fetches from an untrusted remote.
    2. At minimum, document this limitation explicitly under `bolt.missing = error` and recommend `git bolt fetch` or a bare mirror for strict enforcement.

---

#### 6. `A07-06` — Low — `Sabotage` / `DoS-Memory`
**`git bolt status` Queries `symlink_metadata` on Untrusted Repo Working-Tree Files (`DEFAULT_POLICY_REL` / `DEFAULT_LOCKFILE_REL`) Without Rejecting Symlinks or Special Files**

- **Location:**
  - `src/hooks/doctor.rs` — `format_optional_file`, `status_report`
  ```rust
  fn format_optional_file<T>(path: &Path, parse: impl FnOnce(&Path) -> Result<T, String>, fmt_ok: impl FnOnce(T) -> String) -> String {
      match fs::symlink_metadata(path) {
          Err(e) if e.kind() == io::ErrorKind::NotFound => "none".to_owned(),
          Err(e) => format!("{} (invalid: {})", path.display(), sanitize_for_tty(&e.to_string())),
          Ok(_) => match parse(path) {
              Ok(v) => format!("{} ({})", path.display(), fmt_ok(v)),
              Err(e) => format!("{} (invalid: {})", path.display(), sanitize_for_tty(&e)),
          },
      }
  }
  ```

- **Attacker Model & Trigger:**
  A malicious cloned repository commits a Git symlink (`mode 120000`) at `DEFAULT_POLICY_REL` or `DEFAULT_LOCKFILE_REL` pointing outside the repository (e.g., to `/dev/zero`, `/dev/urandom`, a FIFO, or a sensitive local file such as `/etc/passwd` or `~/.ssh/id_rsa`).
  When the user runs `git bolt status` inside the cloned repository, `format_optional_file` calls `fs::symlink_metadata(path)` solely to filter out `NotFound` and **discards `Ok(_)`** without checking `meta.file_type().is_file()` (which rejects symlinks, directories, FIFOs, and device nodes) before invoking `crate::pins::parse_policy_file` / `crate::pins::parse_lockfile`. Unless those `pins.rs` parsers independently enforce `O_NOFOLLOW`/`is_file()` and bounded reads (outside this partition), `git bolt status` can hang/OOM on `/dev/zero` or disclose parse-error snippets from arbitrary local files outside the repository.

- **Impact:**
  Defense-in-depth gap on untrusted working-tree files: potential single-command hang/OOM or local file-content excerpt leak on `git bolt status` depending on `src/pins.rs` enforcement.

- **Fix Nuances & Design Trade-offs:**
  - Check `Ok(meta)` in `format_optional_file`: reject `!meta.file_type().is_file()` (specifically symlinks, FIFOs, devices, directories) directly as `(invalid: not a regular file)` before calling `parse(path)`, and enforce `O_NOFOLLOW` + bounded reads inside `pins.rs` to avoid TOCTOU.
  - Trade-off: Legitimate users who manually symlink a shared policy/lockfile into a local repo would see an invalid-file status; refusing symlinks for repo-tracked security policy/lockfiles is the safer default since Git repositories can commit arbitrary symlinks.