### Audit Summary — Partition `a10-cli-and-release`

Audited files:
- `src/main.rs` — **5 concrete findings** (2 High, 2 Medium, 1 Low)
- `install.sh` — **RESILIENT** (properly wrapped in `main "$@"`, safe `trap` quoting, `mktemp` in target dir for atomic `mv`, `--proto '=https' --tlsv1.2`, verified SHA-256 + optional BLAKE3 before executing `--version </dev/null`)
- `.github/workflows/release-artifacts.yml` — **RESILIENT** (minimal `contents: read` permissions, commit-SHA-pinned actions, no shell expression injection, cross-builder byte-for-byte parity + `SOURCE_SHA == github.sha` verification, sidecar recomputation, and symlink check on `install.sh`)

---

### Finding 1 — `A10-01` (`High` | `Bypass` / `Sabotage`)
**`git bolt fetch` disables `reference-transaction` hooks and has no signal/crash rollback protection — interruption during post-fetch verification permanently commits unverified/tampered refs**

- **Location:** `src/main.rs` — `cmd_fetch` (`FetchSnapshot::capture` / `scrubbed_git_cmd` / `verify_tags_then_scan` / `snapshot.restore`) and `FetchSnapshot::restore`
  ```rust
  // src/main.rs (cmd_fetch)
  let snapshot = FetchSnapshot::capture(&repo).map_err(BoltError::policy)?;
  let real_git = resolve_real_git().map_err(BoltError::policy)?;
  // Suppress git-bolt's own reference-transaction hook during stock `git fetch` so
  // `verify_tags_then_scan` below is the single authority enforcing `--verify-sig`,
  // `--read-only`, and `--notebook` (preventing notebook poisoning before tag verification).
  let status = scrubbed_git_cmd(&real_git, None)
      .current_dir(&cwd)
      .env("GIT_BOLT_SKIP_HOOK", "1")
      .args(["fetch", "--no-recurse-submodules"])
      .args(&git_args)
      .status()
      .map_err(|e| BoltError::policy(format!("run git fetch: {e}")))?;
  ...
  match verify_tags_then_scan(&mut repo, &path, verify_sig, true, read_only) {
      Err(err) => {
          let rollback_note = match snapshot.restore(&repo) { ... };
  ```
  ```rust
  // src/main.rs (FetchSnapshot::restore)
  let refs_res = run_update_ref(&delete_script).and_then(|()| run_update_ref(&upsert_script));
  ```

- **Attacker Model & Trigger:**
  - **Attacker:** Hostile remote Git server (or MITM on an unauthenticated transport).
  - **Chain 1 (Signal/Crash Bypass):**
    1. `cmd_fetch` explicitly sets `GIT_BOLT_SKIP_HOOK=1`, bypassing `git-bolt`'s pre-commit `reference-transaction` hook even if the user ran `git bolt enable`.
    2. Stock `git fetch` runs to completion and commits all remote refs (`refs/remotes/*`, `refs/tags/*`), `FETCH_HEAD`, and `.git/shallow` to disk *before* any verification runs.
    3. `verify_tags_then_scan` begins verifying the fetched objects. A hostile remote can deliberately bloat the packfile / commit graph / tag count so verification is slow (or triggers OOM/timeout).
    4. `src/main.rs` installs **no `SIGINT`/`SIGTERM`/`SIGHUP` handlers**, and `FetchSnapshot` has **no `Drop` guard or crash-recovery journal**. If the user hits Ctrl-C (`SIGINT`), a CI runner hits timeout (`SIGTERM`), the terminal disconnects (`SIGHUP`), or the process OOMs (`SIGKILL`), `cmd_fetch` terminates immediately without calling `snapshot.restore(&repo)`.
    5. Ironically, when `git bolt enable` is active on Git 2.54+, `git bolt fetch` is **less resilient to interruption** than plain `git fetch` (whose `reference-transaction` hook runs in `prepared` before refs ever commit).
  - **Chain 2 (All-or-Nothing Rollback Fragility):**
    - `FetchSnapshot::restore` bundles every ref deletion into one `git update-ref --stdin` transaction (`delete_script`) and every ref restore into a second transaction (`upsert_script`), using strict compare-and-swap on each ref's post-fetch OID. If *any single ref* in the repository was touched or locked concurrently (e.g., an IDE's background `git fetch`, `git maintenance`, or another local operation), the entire transaction aborts atomically and **zero** malicious remote refs are rolled back, leaving only a warning on stderr.

- **Impact:** Single repository — unverified, tampered, or colliding remote refs, tags, and `FETCH_HEAD` remain permanently committed in the repository. Subsequent `git merge FETCH_HEAD`, `git pull`, or `git checkout origin/...` will operate on untrusted commits.

- **Fix Nuances & Design Trade-offs:**
  - *Why naive fixes break things:* Staging fetches into a temporary namespace (`refs/bolt-quarantine/*`) or passing `--no-write-fetch-head` can break complex user-supplied refspecs, `remote.<name>.fetch` configs, `--prune`, and callers expecting `FETCH_HEAD`.
  - *Recommended options to discuss:*
    1. **Signal handling + pending-rollback journal (minimal UX impact):** Before running `git fetch`, persist the snapshot to a lock-protected journal file in `.git/` (e.g., `.git/bolt-fetch-rollback.tmp`), catch `SIGINT`/`SIGTERM`/`SIGHUP` via an atomic flag so termination triggers `snapshot.restore(&repo)` before exiting, and remove the journal only after verification succeeds (or rollback completes). If a `SIGKILL`/power-loss leaves a journal behind, refuse or auto-rollback on the next `git bolt` invocation.
    2. **Per-ref rollback fallback:** In `FetchSnapshot::restore`, if the atomic batch `git update-ref --stdin` fails due to a single ref lock/CAS conflict, fall back to rolling back the remaining non-conflicting refs individually (and still report the exact ref(s) that could not be restored).
    3. **On Git 2.54+:** Consider whether `cmd_fetch` can delegate ref verification into `reference-transaction` (passing `--verify-sig` / `--read-only` / `--notebook` via internal env vars) so refs never commit at all before verification, reserving post-fetch rollback only for Git < 2.54.

---

### Finding 2 — `A10-02` (`High` | `Bypass` / `Sabotage`)
**`git bolt verify` and `git bolt fetch` silently skip anchor-tag cryptographic signature verification by default and print `OK (...; N anchored tag(s))` with no warning**

- **Location:** `src/main.rs` — `cmd_verify_all`, `cmd_fetch`, `verify_tags_then_scan`, `format_scan_tag_summary`
  ```rust
  // src/main.rs (cmd_verify_all)
  let mut verify_sig = false;
  ...
  println!("git-bolt verify: OK ({}; {pin_summary})", format_scan_tag_summary(&scan, tags));
  if tags == 0 && !pins_configured && !skip_pins {
      println!(
          "note: no anchored tags or workflow pins configured — verified locally against your Notebook; add signed digest-bound tags (`git bolt tag`) for cross-clone provenance"
      );
  }
  ```
  ```rust
  // src/main.rs (cmd_fetch)
  let mut verify_sig = false;
  ...
  println!("git-bolt fetch: OK ({})", format_scan_tag_summary(&scan, tags));
  ```
  ```rust
  // src/main.rs (format_scan_tag_summary)
  fn format_scan_tag_summary(scan: &git_bolt::notebook::ScanReport, tags: usize) -> String {
      format!(
          "{} commit(s), {} tree(s), {} blob(s) [+{} new, {} matched]; {tags} anchored tag(s)",
          scan.commits_checked, scan.trees_checked, scan.blobs_checked, scan.added, scan.matched
      )
  }
  ```

- **Attacker Model & Trigger:**
  - **Attacker:** Compromised Git host/mirror or MITM serving a new release tag (whose commit OID is not yet in the user's local Notebook).
  - **Trigger:**
    1. A maintainer follows `git-bolt`'s own recommendation (`git bolt tag v6.0.0`, which signs by default) for cross-clone provenance.
    2. `git bolt tag --verify`, `git bolt tag --verify-all`, and `git bolt verify tag` all verify cryptographic signatures by default and explicitly print `(unsigned allowed, signatures not checked)` when `--allow-unsigned` is passed.
    3. However, `git bolt fetch` and `git bolt verify` default to `verify_sig = false`.
    4. The attacker replaces the release commit with a backdoored commit, strips the GPG/SSH signature from tag `v6.0.0`, and updates the unkeyed `Bolt-Tree:` / `Bolt-Commit:` trailers (and `+b3-<52>` suffix if digest-bound) to match the backdoored commit.
    5. The victim runs `git bolt fetch` and/or `git bolt verify`. Both succeed with exit 0, print `OK (...; 1 anchored tag(s))` with **zero indication** that signatures were not checked, and silently record the backdoored objects into the user's global Notebook as trusted baseline observations.

- **Impact:** Complete downgrade/bypass of signed anchor-tag provenance on first fetch/clone of a new release, plus permanent recording of the attacker's backdoored objects into the user's shared global Notebook.

- **Fix Nuances & Design Trade-offs:**
  - *Trade-off:* Switching `verify_sig` to `true` by default on `verify`/`fetch` breaks usability for users who have not imported upstream GPG/SSH keys into their local keyring/allowed-signers file, and lets any contributor who pushes an unsigned anchor tag break `git bolt fetch` for everyone (upstream poison-pill).
  - *Recommended options to discuss:*
    1. **Minimum fix (zero breakage):** Whenever `tags > 0 && !verify_sig`, explicitly annotate the summary line (matching `cmd_tag --verify-all --allow-unsigned`), e.g. `; {tags} anchored tag(s) (signatures NOT checked; pass --verify-sig)`.
    2. **Opt-in persistent config:** Support a `bolt.verifyTagSignatures = true` Git config option so security-conscious users and CI environments don't have to remember `--verify-sig` on every `fetch`/`verify` invocation.
    3. **Opportunistic / downgrade-resistant mode:** Check whether a tag carries a signature block (`PGP`/`SSH`) or whether the repo has `gpg.ssh.allowedSignersFile` / GPG keys configured, and warn clearly when unsigned anchor tags are encountered.

---

### Finding 3 — `A10-03` (`Medium` | `DoS-Memory` / `Bypass`)
**`git bolt migrate` follows Git-tracked symlinks and performs an unbounded `fs::read_to_string` on `.bolt/pins.lock`**

- **Location:** `src/main.rs` — `cmd_migrate`
  ```rust
  // src/main.rs (cmd_migrate)
  if let Some(root) = repo.work_tree() {
      let lock_path = root.join(DEFAULT_LOCKFILE_REL);
      if lock_path.is_file()
          && let Ok(text) = fs::read_to_string(&lock_path)
      {
          let first = text.lines().next().unwrap_or("");
          if matches!(first, "# git-bolt-pins-v3" | "# git-bolt-pins-v2") {
              println!("    action: run `git bolt lock` in {label} to upgrade {} to # git-bolt-pins-v4 (b31)", lock_path.display());
          }
      }
  }
  ```

- **Attacker Model & Trigger:**
  - **Attacker:** Upstream repository owner, contributor, or PR author (`.bolt/pins.lock` is a Git-tracked file checked out into the worktree).
  - **Trigger A (OOM Zip Bomb):** Attacker commits a regular file `.bolt/pins.lock` containing 2–4 GB of compressible ASCII (e.g., `# git-bolt-pins-v3\n` followed by gigabytes of `'a'`). Git zlib-compresses this to ~2–4 MB in the packfile. When a user runs `git bolt migrate` (or `git bolt migrate <repo>`), `fs::read_to_string(&lock_path)` allocates the entire multi-GB file into a single `String` in memory solely to inspect the first ~20 bytes (`text.lines().next()`), triggering OOM or severe swap thrash.
  - **Trigger B (Arbitrary Symlink Dereference):** Git natively stores and checks out symlinks (`mode 120000`). Attacker commits `.bolt/pins.lock` as a symlink pointing outside the worktree (e.g., to a huge host file, slow FUSE/NFS mount, or a Linux `/proc` pseudo-file with `S_IFREG`). `lock_path.is_file()` follows symlinks, bypassing the `fs::symlink_metadata` symlink confinement enforced elsewhere in `src/main.rs` (`default_path_present`, `checked_git_file`) and `pins.rs`.

- **Impact:** Single-command memory exhaustion (OOM kill / system hang) and unintended out-of-worktree file reads during `git bolt migrate`.

- **Fix Nuances & Design Trade-offs:**
  - *Trade-off:* None — legitimate lockfile headers are under 32 bytes and `.bolt/pins.lock` must never be a symlink.
  - *Recommended fix:* Check `fs::symlink_metadata(&lock_path)` and require `meta.file_type().is_file()` (refusing symlinks), open with `O_NOFOLLOW` on Unix, and read at most a bounded prefix (e.g., `std::io::Read::take(128)` into a fixed buffer) to inspect the first line.

---

### Finding 4 — `A10-04` (`Medium` | `Sabotage` / `Bypass`)
**`git bolt scan` and `git bolt migrate` record repository objects into the shared global Notebook without verifying anchor tags first**

- **Location:** `src/main.rs` — `cmd_scan` and `cmd_migrate` (contrasted with `verify_tags_then_scan`) and `install.sh`
  ```rust
  // src/main.rs (verify_tags_then_scan)
  // Always verify anchor tags BEFORE recording new observations in the notebook so objects
  // rejected by a signed anchor tag never poison the local notebook...
  ```
  ```rust
  // src/main.rs (cmd_scan)
  let report = scan_repo_to_path(&mut repo, &path, !no_shallow, read_only)?;
  ```
  ```rust
  // src/main.rs (cmd_migrate)
  let scan = scan_repo_to_path(&mut repo, &target_path, true, false)?;
  ```
  ```sh
  # install.sh
  say 'Older Git: run `git bolt scan` in each repository, then use `git bolt fetch`'
  ```

- **Attacker Model & Trigger:**
  - **Attacker:** Compromised remote or tampered clone present before initial onboarding (`git bolt scan`, explicitly recommended by `install.sh`) or during 5.x -> 6.0.0 migration (`git bolt migrate <repo>`).
  - **Trigger:**
    1. A repository contains a commit whose objects disagree with an anchor tag (`Bolt-Tree` / `Bolt-Commit` trailer or `+b3-<52>` digest-bound tag).
    2. Both `git bolt verify` and `git bolt fetch` explicitly call `verify_tags_then_scan` so anchor-tag-violating objects are rejected *before* writing to the Notebook.
    3. However, `cmd_scan` and `cmd_migrate` call `scan_repo_to_path` directly without verifying anchor tags (and `cmd_migrate` offers no `--read-only` dry-run mode).
    4. Any tampered objects in that repository are silently recorded into the user's shared global Notebook (`~/.local/share/git-bolt/notebook/b31`).

- **Impact:** Shared global user Notebook records observations from a repository whose commits violate its own anchor tags, undermining the invariant documented in `verify_tags_then_scan`.

- **Fix Nuances & Design Trade-offs:**
  - *Trade-off:* Making `scan` and `migrate` fail-closed on anchor tags prevents notebook poisoning, **but** creates an upstream poison-pill risk where a single malformed/broken unsigned tag in an older repo blocks a user from scanning or migrating the repo's history into `b31`.
  - *Recommended options to discuss:*
    1. Update `install.sh` to recommend `git bolt verify` (which verifies tags before scanning) instead of `git bolt scan` for initial repository onboarding.
    2. Have `cmd_migrate` and `cmd_scan` verify anchor tags before writing to the Notebook (matching `verify_tags_then_scan`), with an explicit `--skip-tags` escape hatch (and `--read-only` on `migrate`) for repos with known broken legacy tags.

---

### Finding 5 — `A10-05` (`Low` | `Injection` / `Bypass`)
**`git bolt fetch` consumes `--` without forwarding an option terminator to `git fetch`, enabling flag injection when wrapper scripts pass untrusted remotes/refspecs**

- **Location:** `src/main.rs` — `cmd_fetch` and `is_forbidden_fetch_arg`
  ```rust
  // src/main.rs (cmd_fetch)
  "--" => {
      passthrough = true;
      continue;
  }
  ...
  if is_forbidden_fetch_arg(arg) {
      return Err(BoltError::policy(format!(
          "refusing repo-redirecting or unsafe fetch flag {arg:?}; cd into the target repository first"
      )));
  }
  git_args.push(arg.clone());
  ...
  let status = scrubbed_git_cmd(&real_git, None)
      .current_dir(&cwd)
      .env("GIT_BOLT_SKIP_HOOK", "1")
      .args(["fetch", "--no-recurse-submodules"])
      .args(&git_args)
      .status()
  ```

- **Attacker Model & Trigger:**
  - **Attacker:** Untrusted input supplying a remote URL or refspec to a CI/automation wrapper that invokes `git bolt fetch -- "$REMOTE" "$REFSPEC"` expecting standard `--` option termination.
  - **Trigger:** Because `cmd_fetch` strips the first `--` (using it only to terminate `git bolt fetch`'s own options), any leading-`-` argument after `--` is parsed by `git fetch` as a flag. While `is_forbidden_fetch_arg` successfully blocks high-risk RCE/redirection options (`--upload-pack`, `--git-dir`, `-c`, `-C`, `--filter`, `--recurse-submodules`, `--no-write-fetch-head`, `--dry-run`, `--set-upstream`), an attacker can still inject non-blocklisted `git fetch` options:
    - `--stdin` — hangs `git fetch` indefinitely waiting for stdin (DoS).
    - `--depth=1` — downgrades to a shallow fetch (accepted because `cmd_fetch` hardcodes `allow_shallow = true`).
    - `--keep` / `-k` — writes `.keep` lock files on downloaded packfiles so even rolled-back malicious objects are permanently pinned on disk and never reclaimed by `git gc`.
    - `--force`, `--prune`, `--prune-tags`, `--update-head-ok`, `--refmap=...` — alters ref fetch/prune behavior.

- **Impact:** Single `git bolt fetch` invocation in scripted callers (CI hang via `--stdin`, unwanted shallow downgrade, forced ref updates/pruning, or un-reclaimable packfiles via `--keep`).

- **Fix Nuances & Design Trade-offs:**
  - *Trade-off:* Unconditionally forwarding `--` to `git fetch` would break legitimate CLI invocations like `git bolt fetch -- --tags` (which the help text `git bolt fetch [options] [-- ...]` implies).
  - *Recommended options to discuss:*
    1. Add `--stdin` and `--keep` (and `-k`) to `is_forbidden_fetch_arg` (neither is needed for normal `git bolt fetch` workflows, and `--keep` actively breaks the post-rollback GC assumption stated in `cmd_fetch`'s own rollback message).
    2. Document clearly in `git bolt fetch --help` that `--` ends `git bolt fetch` options and a second `--` (`git bolt fetch -- -- <remote> <refspec>`) is required to guard untrusted positional arguments against `git fetch` option parsing.