# Adversarial audit: `git-bolt` 6.0.0 candidate, partition a07-hooks-and-doctor

**Verdict: not resilient.** I found no verification forgery or command injection in this partition, but there are 9 concrete sabotage, bypass and DoS vectors. This is a read-through of the three files only; nothing was executed, and claims that depend on code outside the partition are marked "confirm".

---

### A07-01 · High · Sabotage — one poisoned ref or ancestor vetoes the whole transaction

- **Location:** `events.rs`, `check_updates` and `verify_single_ref_located`.
  ```rust
  if let Err((err, target)) = verify_single_ref_located(...) { return Err((err, vec![target])); }
  ```
  ```rust
  // Always verify reachable carrying ancestors even when a local ref's tip is plain
  ```
- **Attacker and trigger:** Anyone who can push a branch or tag in a default-fetched namespace, or a PR author whose commit is merged upstream without bolt checks. They ship one commit with a deliberately wrong `bolt-*` header. The first failing ref aborts the `prepared` hook, so every legitimate ref in the same `git fetch` or `git clone` is rejected.
- **Impact:** Every hook-enabled consumer of that upstream.
  - A poisoned side branch lasts until it is deleted upstream.
  - A poisoned commit merged into `main` is permanent short of a history rewrite.
  - Users see a tampering alarm that is really an author-stated falsehood, and learn to set `GIT_BOLT_SKIP_HOOK=1`.
  - With `bolt.missing=error`, a plain commit on any fetched branch has the same blocking effect.
- **Fix nuances:**
  - The hook can only veto the whole transaction, so per-ref skipping is not available.
  - Skipping bad ancestors under a plain tip would reopen downgrade attacks.
  - Option: collect all failing refs before returning and print a negative-refspec recovery recipe.
  - Option: distinguish "self-inconsistent at origin" from "disagrees with my Notebook" in message and exit class; only the second is local tamper evidence.
  - Option: user-scope (never repo-scope) acknowledged-OID waivers, surfaced loudly in `doctor`. A waiver is itself a bypass channel, so scope matters.

### A07-02 · Medium · DoS-Disk (global) — attacker-sized evidence captured on every failed attempt

- **Location:** `events.rs`, `verify_ref_batch`.
  ```rust
  let expanded: Vec<GitOid> = oids.into_iter().flat_map(|o| evidence::commit_and_root_tree_oids(repo, o)).collect();
  return Err(evidence::capture_disagreeing_objects(repo, path, err, &expanded, false));
  ```
- **Attacker and trigger:** The A07-01 attacker, or a hostile remote. Each failed transaction copies the commit and root tree into the global Notebook directory. The attacker controls their size (large commit message, very wide root tree) and can rotate OIDs so deduplication does not help. IDE auto-fetch repeats this every few minutes.
- **Impact:** Disk and inode growth in the shared Notebook directory, affecting all repositories.
- **Fix nuances:**
  - There is no cap or rate limit at this call site; confirm whether `evidence::` has one.
  - Prefer "keep the first N, then record only OID and size" over LRU eviction, because a flood under LRU would flush genuine evidence.
  - A per-object cap must still fit legitimate monorepo root trees of a few MB.

### A07-03 · Medium · DoS-Disk (global) — any non-ignored repo grows the shared Notebook without bound

- **Location:** `events.rs`, `verify_ref_batch`.
  ```rust
  let obs: Vec<_> = if record_notebook { memo.iter_computed_digests().collect() } ...
  Notebook::merge_frontier_with_oids(path, &obs, &legacy_h1, f.prior, || f.current())
  ```
- **Attacker and trigger:** A hostile repo cloned once outside `bolt.ignorePaths`, containing millions of tiny commits. All computed digests are merged at `prepared`, even if the transaction later aborts.
- **Impact:** Permanent growth of the global Notebook. Records outlive the deleted clone, and every later hook in every repo pays the load cost.
- **Fix nuances:**
  - A hard quota would break `torvalds/linux`-scale repositories.
  - Option: tag records by origin so `notebook forget <repo>` or a GC is possible.
  - Option: warn in `doctor` past a soft threshold.
  - Option: record at `committed` instead of `prepared`. This needs a handoff from the vetoing phase and loses the "recorded before visible" property.

### A07-04 · Medium · Bypass — repo-local config can only loosen policy, and `doctor` stays `ok`

This is Low if you treat a writable `.git/config` as already game over.

- **Location:** `mod.rs`, `repo_config_bool` and `load_missing_policy`; `doctor.rs`, `diagnose`.
  ```rust
  repo.run_output(["config", "--type=bool", "--get", "--", key])   // any scope
  ```
  ```rust
  OnboardingState::Review => push("hooks.review", CheckLevel::Warn, ...)
  ```
- **Attacker and trigger:** A pre-built `.git` (archive, CI cache, image layer, shared workspace) carrying any of:
  - `bolt.notebook=false`. Then `nb_path` is `None`, so `evidence::check_watched_in_repo` and the Notebook comparison are skipped.
  - `bolt.missing=ignore`, overriding a global `error`.
  - `hook.bolt-reference-transaction.enabled=false` or an overriding `.command`, which stops Git running the hook at all.
  - `bolt.missing=garbage`, which makes every ref update in that repo fail.
- **Impact:** One repository. `doctor` reports the hook override only as WARN and the Notebook downgrade as INFO, so `ok` stays `true` and CI gating on it passes.
- **Fix nuances:**
  - This contradicts the stated `bolt.ignorePaths` guarantee that a repo can never disable hooks on itself.
  - Option: read these keys with `--show-scope` and let local scope only tighten.
  - Legitimate per-repo opt-outs exist, so consider a global `bolt.allowLocalDowngrade`.
  - Make a local `hook.bolt-*` override a FAIL in `doctor`.

### A07-05 · Medium-Low · Bypass — `bolt.missing=error` does not cover refs a remote can reach

- **Location:** `events.rs`, `is_local_operational_ref` and its use `if !report.tip_carries_lines() && !is_local_ref`.
- **Attacker and trigger:** A hostile remote, when the user runs `git pull <url> <branch>` or fetches with `src:refs/heads/x`. `FETCH_HEAD` is not a transaction, and the fast-forward of `refs/heads/*` is exempt. The same applies to `refs/notes/*` and `refs/jj/*` under mirror refspecs in non-bare repos.
- **Impact:** Plain attacker history lands on a local branch under `error` policy. It is still tamper-checked.
- **Fix nuances:**
  - Enforcing on `refs/heads/*` would break `git commit` in read-only mode, where local commits are plain.
  - Option: apply the policy when the new tip is listed in or descends from `FETCH_HEAD`.
  - Otherwise document the gap prominently.

### A07-06 · Low-Medium · DoS-Memory/CPU — unbounded stdin, no per-OID dedup, one warning per ref

- **Location:** `mod.rs`, `read_hook_stdin` (`read_to_end`, uncapped by design); `events.rs`, `parse_ref_transaction_lines`, `check_updates`, and `|w| warnings.push(w)`.
- **Attacker and trigger:** A remote advertising millions of refs to one commit, fetched by a mirror clone or default refspec.
  - The hook holds the raw stdin plus a `Vec<RefUpdate>`, roughly 2–3× the input.
  - Each ref gets a serial peel and verify.
  - Under `warn` policy it buffers and prints one line per ref.
  - If `needs_replay()` is true, the whole pass runs again.
- **Impact:** One command. Memory is the same order as Git's own, so the practical cost is time and stderr flood.
- **Fix nuances:**
  - A byte cap would reject legitimate monorepo transactions, as your comment notes.
  - Better: verify each distinct unpinned target OID once.
  - Collapse warnings to "N refs carry no headers (first 10: …)".
  - Drop `stdin_bytes` after parsing.

### A07-07 · Low-Medium · Bypass — `bolt.ignorePaths` matches the per-worktree git dir, not the common dir

- **Location:** `mod.rs`, `matched_ignore_path_for_repo` calling `match_ignored_path(&repo.git_dir, &cfg.active)`.
- **Attacker and trigger:** A crafted directory under an ignored prefix, such as `/tmp/x/.git`, whose `commondir` file points at a protected repo's `.git`. Git commands run there update the protected repo's shared refs while the hook is skipped.
- **Impact:** One protected repository. It needs the victim to run Git inside the attacker's directory.
- **Fix nuances:**
  - Skip only when both the git dir and the git common dir canonicalize under the prefix.
  - This preserves the legitimate "worktree under `/tmp` still runs hooks" case.
  - Confirm how `GitRepo` derives `git_dir`.

### A07-08 · Low · DoS-Lock — global lockout when the canonicalized binary path disappears

- **Location:** `mod.rs`, `current_exe_str` (`fs::canonicalize(&exe)`) and `hook_command_for` (`[ -x … ] || { …; exit 1; }`).
- **Trigger:** `enable --global` stores the symlink-resolved path. If git-bolt is installed via a symlink into a versioned directory (Homebrew Cellar and Nix store are typical), an upgrade removes that target. The fail-closed hook then blocks every ref-updating Git command on the machine.
- **Impact:** Machine-wide, self-inflicted. Separately, enabling from a temp or world-writable build directory leaves a replaceable binary on every Git operation.
- **Fix nuances:**
  - Storing the uncanonicalized path survives upgrades but follows symlinks at run time.
  - Option: warn at `enable` when the path is versioned or world-writable.
  - Keep fail-closed; the recovery hint is already good.

### A07-09 · Low · DoS/Injection — `status` trusts repo-tracked files and prints unsanitized paths

- **Location:** `doctor.rs`, `format_optional_file`. It uses `symlink_metadata` only for existence, then calls `parse(path)` and prints `path.display()`.
- **Attacker and trigger:**
  - A repo-tracked policy or lock path that is a symlink to `/dev/zero` or `/proc/self/fd/0`. `git bolt status` may hang or exhaust memory if `pins::parse_*` follows symlinks without a size cap (confirm).
  - A submodule path containing escape bytes reaches the terminal when `status` runs inside it.
- **Impact:** One command.
- **Fix nuances:** Require a regular file opened without following symlinks and with a size cap, and pass paths through `sanitize_for_tty`. Some users may legitimately symlink a policy file within the repo.

---

### Smaller notes

- **Retry bound:** `for reuse in [true, false]` fails closed with "object store changed" after two tries. If `f.current()` tracks the object store or a shared Frontier, parallel fetch jobs can cause spurious failures after two full verifications (confirm).
- **Silent skip:** `GIT_BOLT_SKIP_HOOK` exits with no stderr notice. A one-line notice when the variable was not set by git-bolt itself would make ambient-environment bypasses visible.
- **Unsanitized stderr:** `head_on_remote` and `run_git_config` errors print Git's stderr without `sanitize_for_tty`.
- **Symref chain:** a non-UTF-8 symbolic target skips `symref_chain_targets`, so an intermediate non-UTF-8-named symref could reach the index ref. This needs local write access.

### Checked and found sound

- Hook command quoting (`posix_single_quote`, path passed as a `printf` argument).
- The strict reference-transaction parser and fail-closed handling of unknown phases.
- Scope filtering and non-root symlink refusal for `bolt.ignorePaths`. The only gap is a narrow check-then-canonicalize race.
- `doctor --json` and `status --json` emit only static strings.
- No attacker-reachable panics in slicing or `expect`.

### Confirm outside this partition

- Whether Git subprocesses run with replace refs disabled. If not, `refs/replace/*` in one repo could record a different digest under a real OID and cause a cross-repo false collision.
- Whether `git clone`'s initial ref transaction actually invokes the hook on Git 2.54.
- Whether `is_index_ref` is case-sensitive, which matters on case-insensitive filesystems.
- Whether `repair_and_sweep_at` holds the Notebook lock while deleting `.bolt.tmp.*`.