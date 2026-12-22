### Verdict: `FIX_FIRST`

`src/hooks/events.rs` and `src/main.rs` are generally well-structured and fail-closed on most verification paths, but there is one **HIGH** `v0`/`v1` version-nibble corruption bug in `git bolt index` output that directly breaks the `b31` Migration Bridge invariant, plus several **MEDIUM** policy-bypass, CLI-breakage, evidence-capture, and `git bolt migrate` defects that should be fixed before shipping `6.0.0`.

---

### Findings (Sorted by Severity)

#### 1. [HIGH] `cmd_index_lookup` and `cmd_index_fetch` emit `v0` (`'0'`/`'g'`) version nibbles for `b31` (`v1`) digests
- **Location:** `src/main.rs` — `cmd_index_lookup` and `cmd_index_fetch`
- **Quoted code:**
  ```rust
  // cmd_index_lookup (--json):
  index_json_str(&git_bolt::base32::to_crockford_32(&res.digest)),

  // cmd_index_fetch (--json):
  index_json_str(&git_bolt::base32::to_crockford_32(&res.digest)),

  // cmd_index_fetch (human output):
  let b3_str = format!("b3:{}", git_bolt::base32::to_crockford_32(&res.digest));
  ```
- **Mechanism & Impact:** In `git-bolt 6.0.0`, char #52 of a 52-char Crockford Base32 `b3:` ID encodes a 4-bit version nibble in its 4 trailing bits (`0` = `'0'`/`'g'` for frozen Dec 20 `5.0`/`5.1` `H3`, `1` = `'1'`/`'h'` for canonical `6.0.0+` `b31`). Everywhere else in `src/main.rs` and `src/hooks/events.rs`, canonical digests are formatted via `B31Digest::to_crockford()`. Here, `git_bolt::base32::to_crockford_32(&res.digest)` encodes a raw 32-byte digest with 4 trailing zero bits — i.e., **version nibble `0` (`'0'`/`'g'`)** — even though GBIX v3 (`refs/bolt/index`) stores `b31` digests.
- **Concrete Trigger / Reproducer:**
  1. `ID=$(git bolt id HEAD)` (ends in `'1'` or `'h'`).
  2. `git bolt index update`
  3. `git bolt index lookup "$ID" --json` -> emits `"b3": "<same 51 chars><'0'|'g'>"` (mismatching `$ID`).
  4. `git bolt index fetch origin "$ID"` -> prints `OK <oid> (b3:<same 51 chars><'0'|'g'>, ...)`.
  5. Feeding that emitted `b3:` ID into `git bolt verify history --expect b3:<out>` causes `decode_b3_commit_pin` to classify it as `CommitDigestPin::H3` (frozen `v0`) instead of `CommitDigestPin::B31` (`v1`), producing a false digest mismatch (exit code 2) or `v0`/`v1` version confusion in downstream automation.
- **Minimal Root-Cause Fix:** Change `LookupResult.digest` / `FetchResult.digest` to `B31Digest` (or format via `B31Digest(res.digest).to_crockford()` in all three call sites).

---

#### 2. [MEDIUM] `git bolt fetch` silently bypasses `bolt.missing` policy (`warn` / `error`)
- **Location:** `src/main.rs` — `cmd_fetch` and `verify_tags_then_scan`
- **Quoted code:**
  ```rust
  let status = scrubbed_git_cmd(&real_git, None)
      .current_dir(&cwd)
      .env("GIT_BOLT_SKIP_HOOK", "1")
      .args(["fetch", "--no-recurse-submodules"])
      .args(&git_args)
      .status()
      ...
  match verify_tags_then_scan(&mut repo, &path, verify_sig, true, read_only) {
  ```
- **Mechanism & Impact:** `cmd_fetch` sets `GIT_BOLT_SKIP_HOOK=1` to suppress the `reference-transaction` hook so `verify_tags_then_scan` is the single authority (preventing notebook poisoning before tag verification). However, `verify_tags_then_scan` only verifies `refs/tags/*` anchor tags and runs `scan_repo_to_path_in_session`; it never loads or enforces `bolt.missing`. A user who configured `git bolt enable --missing error` (or `git bolt policy --missing error`) and runs `git bolt fetch` expecting stricter verification + rollback will silently accept unstamped remote commits with exit code `0`.
- **Concrete Trigger / Reproducer:**
  1. `git bolt enable --missing error --stamp-commits`
  2. `git bolt fetch origin` from a remote with plain (unstamped) commits -> succeeds with `git-bolt fetch: OK` instead of failing and rolling back refs, whereas stock `git fetch origin` rejects the update.
- **Minimal Root-Cause Fix:** In `cmd_fetch`, load `load_missing_policy(&repo)` and, when non-`Ignore`, check each newly created/updated non-local ref (diffing `snapshot.refs` against post-fetch refs) for carrying tips before declaring success, rolling back via `snapshot.restore(&repo)` on `MissingPolicy::Error`.

---

#### 3. [MEDIUM] `git bolt verify --strict-b31` fails with `unknown option` (stale `--strict-v3` forwarding list)
- **Location:** `src/main.rs` — `cmd_verify_all`
- **Quoted code:**
  ```rust
  "--expect" | "--strict" | "--strict-v3" | "--verify-submodules" | "--all-refs" => {
      ...
      return cmd_verify_history(args, "verify history");
  }
  ```
- **Mechanism & Impact:** `cmd_verify_all` still matches `"--strict-v3"` instead of `"--strict-b31"`. Passing `--strict-b31` before (or without) a `<rev>` falls through to `unknown option for verify: --strict-b31`, even though `git bolt verify --strict-v3` explicitly instructs the user to switch to `--strict-b31`, and `git bolt verify HEAD --strict-b31` works.
- **Concrete Trigger / Reproducer:**
  1. `git bolt verify --strict-v3` -> error: `--strict-v3 was replaced by --strict-b31 in git-bolt 6.0.0 ...`
  2. `git bolt verify --strict-b31` -> error: `unknown option for verify: --strict-b31`
- **Minimal Root-Cause Fix:** Add `"--strict-b31"` to the match arm in `cmd_verify_all`:
  ```rust
  "--expect" | "--strict" | "--strict-b31" | "--strict-v3" | "--verify-submodules" | "--all-refs" => {
  ```

---

#### 4. [MEDIUM] `cmd_migrate` can mutate `--from` in place if it aliases `--notebook`, and fails open on nonexistent or dangling `--from`
- **Location:** `src/main.rs` — `cmd_migrate`
- **Quoted code:**
  ```rust
  let legacy_path = match from_dir {
      Some(p) => p,
      None => Notebook::legacy_default_path().map_err(BoltError::policy)?,
  };
  let target_path = resolve_notebook_path(to_dir)?;
  let (legacy_nb, legacy_v2_files) = if legacy_path.exists() {
      Notebook::load_pre_b31_dir(&legacy_path)?
  } else {
      (Notebook::default(), 0)
  };
  ```
- **Mechanism & Impact:**
  1. **Read-only violation / mixed shards:** `cmd_migrate` promises never to modify the old Notebook, but never checks whether `legacy_path` and `target_path` resolve to the same directory (e.g., via explicit flags, env overrides, or symlinks). If they alias, `Notebook::merge_and_save_locked` and `scan_repo_to_path` write b31 files directly into `legacy_path`.
  2. **Silent fail-open on typo or symlink:** `Path::exists()` follows symlinks and returns `false` on both missing paths and dangling symlinks. Running `git bolt migrate --from /wrong/path --no-repo` prints `"no pre-b31 Notebook records found"` and exits `0` instead of failing closed (unlike `default_path_present` in the same file, which uses `fs::symlink_metadata`).
- **Concrete Trigger / Reproducer:**
  - `git bolt migrate --from /tmp/old-nb --notebook /tmp/old-nb` -> mutates `/tmp/old-nb` in place.
  - `git bolt migrate --from /tmp/typo-nb --no-repo` -> exits `0` silently.
- **Minimal Root-Cause Fix:**
  - Reject explicit `--from` paths that do not exist (using `fs::symlink_metadata` so dangling symlinks and permission errors fail closed).
  - Canonicalize both `legacy_path` and `target_path` (or their existing ancestors + relative tail) and return an error if they resolve to the same directory.

---

#### 5. [MEDIUM] `reference-transaction` evidence capture omits the disagreeing annotated tag object on `Bolt-Tree` / `Bolt-Commit` mismatch
- **Location:** `src/hooks/events.rs` — `verify_single_ref_located`, `check_updates`, `verify_ref_batch`
- **Quoted code:**
  ```rust
  // verify_single_ref_located:
  if actual_tree != *exp_tree.as_bytes() {
      ...
      return Err((BoltError::stated_digest(...), commit_oid));
  }
  let report = verify_ref_commit_in_session(...).map_err(|e| (e, commit_oid))?;

  // check_updates:
  if let Err((err, target)) = verify_single_ref_located(...) {
      return Err((err, vec![target]));
  }
  ```
- **Mechanism & Impact:** When an incoming annotated tag (`new_oid`) has a `Bolt-Tree:` or `Bolt-Commit:` header that disagrees with its peeled target commit (`commit_oid`), `verify_single_ref_located` returns only `commit_oid`. `verify_ref_batch` then saves `commit_oid` and its root tree into `evidence/` (via `commit_and_root_tree_oids`), **omitting the annotated tag object `new_oid` itself** — the exact object carrying the disagreeing digest statement and cryptographic signature. (Conversely, if `peel_ref_with_anchors` fails with a `StatedDigest` conflict between tag header and refname pin, only `new_oid` is returned.)
- **Concrete Trigger / Reproducer:** Fetch a signed/annotated tag `v1` whose `Bolt-Commit:` or `Bolt-Tree:` mismatches its target commit while `reference-transaction` + Notebook are active; inspect `git bolt evidence list` — the commit and root tree are saved, but the tag object `new_oid` is missing and unwatched.
- **Minimal Root-Cause Fix:** In `check_updates`, pass both `new_oid` and `target` when they differ:
  ```rust
  let oids = if target != new_oid { vec![new_oid, target] } else { vec![target] };
  return Err((err, oids));
  ```

---

#### 6. [LOW] `cmd_migrate` has multiple reporting/false-alarm bugs (subdirs, CRLF lockfiles, GBIX v3 index, pre-b31 tags, `ObjKind::Tag` counts)
- **Location:** `src/main.rs` — `cmd_migrate` and `subcommand_help("migrate")`
- **Quoted code:**
  ```rust
  let legacy_commits = legacy_nb.len().saturating_sub(blob_tree_obs.len());
  ...
  let root = repo_opt.clone().unwrap_or_else(repo_worktree_root);
  let lock_path = repo_rel_path(&root, Path::new(DEFAULT_LOCKFILE_REL));
  if lock_path.is_file()
      && let Ok(text) = fs::read_to_string(&lock_path)
      && !text.starts_with("# git-bolt-pins-v4\n")
      && (text.starts_with("# git-bolt-pins-v3\n") || text.starts_with("# git-bolt-pins-v2\n"))
  ...
  if let Ok(Some(idx_oid)) = repo.run_output(["rev-parse", "--verify", "--quiet", INDEX_REF])... {
      let _ = idx_oid;
      println!("    note: {INDEX_REF} present; if built before 6.0.0, run `git bolt index update --rebuild` for GBIX v3 (b31)");
  }
  ```
- **Mechanism & Impact:**
  1. **Subdirectory miss:** Passing `git bolt migrate /path/to/repo/subdir` sets `root` to `subdir` instead of `repo.work_tree()`, missing `<repo>/.bolt/pins.lock`.
  2. **CRLF miss:** `starts_with("# git-bolt-pins-v3\n")` misses CRLF (`\r\n`) lockfiles on Windows or CRLF repos.
  3. **Persistent false alarm on `refs/bolt/index`:** `idx_oid` is discarded (`let _ = idx_oid;`), so the upgrade note prints on every run even after `refs/bolt/index` has already been rebuilt to GBIX v3.
  4. **Missing tag report:** `subcommand_help("migrate")` states that `migrate` reports pre-b31 tags to upgrade before `7.0.0+`, but `cmd_migrate` never inspects tags.
  5. **Record miscount:** Any `ObjKind::Tag` records in `legacy_nb` are silently dropped and counted in `legacy_commits`.
- **Minimal Root-Cause Fix:**
  - Resolve `root` via `if let Some(root) = repo.work_tree()`; check `text.lines().next()` for lockfile version headers.
  - Inspect the `GBIX` header version of `refs/bolt/index` (or a helper in `git_bolt::index`) and only warn when `< v3`.
  - Either enumerate pre-b31 (`v0` / legacy `+blake3-`) tags in `cmd_migrate` or update the help text to match.
  - Count `ObjKind::Commit` explicitly instead of `len - blob_tree_obs.len()`.

---

#### 7. [LOW] Help and usage strings advertise `--expect <b31:52|...>` which the parser rejects
- **Location:** `src/main.rs` — `subcommand_help("verify")` and `cmd_verify_history`
- **Quoted code:**
  ```rust
  // subcommand_help("verify"):
  "  git bolt verify history [<rev>] [--expect <b31:52|b3:52|blake3:64>] ..."

  // cmd_verify_history parser:
  let payload = raw.strip_prefix("b3:").unwrap_or(raw);
  ```
- **Mechanism & Impact:** The `6.0.0` spec keeps `b3:<52>` (not `b31:<52>`) as the user-facing prefix, and `cmd_verify_history` only strips `b3:` and `blake3:`. Users following `git bolt verify --help` and passing `--expect b31:<52>` get a parse error.
- **Minimal Root-Cause Fix:** Replace `<b31:52|b3:52|blake3:64>` with `<b3:52|blake3:64>` in `subcommand_help("verify")` and the `cmd_verify_history` usage error string (matching `subcommand_help("check")` and `subcommand_help("verify history")`).

---

#### 8. [LOW] Non-UTF-8 symbolic ref target skips `refs/bolt/index` chain check in `check_updates`
- **Location:** `src/hooks/events.rs` — `check_updates`
- **Quoted code:**
  ```rust
  let targets_index = sym == crate::index::INDEX_REF.as_bytes()
      || match std::str::from_utf8(sym) {
          Ok(s) => repo.symref_chain_targets(s, crate::index::is_index_ref).map_err(|e| (BoltError::policy(e), Vec::new()))?,
          Err(_) => false,
      };
  ```
- **Mechanism & Impact:** If a non-UTF-8 symbolic ref pointing to `refs/bolt/index` existed prior to enabling hooks, a new symbolic ref targeting it skips `symref_chain_targets` (`Err(_) => false`) and fails open instead of rejecting the alias to `refs/bolt/index`.
- **Minimal Root-Cause Fix:** Support raw byte refnames in `symref_chain_targets`, or fail closed when a symbolic ref target is non-UTF-8 and cannot be resolved.

---

#### 9. [LOW] Miscellaneous minor inconsistencies across CLI and hook diagnostics
- **Locations & Fixes:**
  1. `src/hooks/events.rs` (`verify_single_ref_located`): error/warning strings still say `"current v3 record has incomplete coverage"` / `"copied v3 observations do not fully cover this tip"` instead of `b31` (stale `5.x` wording; `cmd_verify_history` already updated to `b31`).
  2. `src/main.rs` (`cmd_verify_all`): `let root = repo.work_tree().unwrap_or_else(|| PathBuf::from("."));` falls back to `.` in a bare repository, which can load `.bolt/policy`, `.bolt/pins.lock`, or `.github/workflows` from an unrelated current working directory when invoked with `GIT_DIR=/path/to/bare.git`. Skip default worktree discovery when `repo.work_tree()` is `None` (unless `--policy` / `--lockfile` were explicitly supplied).
  3. `src/main.rs` (`cmd_id --profile h1`): unlike `--profile b31` and `--profile v3`, `h1` does not wrap `check_commitment_status(&rep.status)` with `capture_with_default_sink` on `StatedDigest` errors.
  4. `src/main.rs` (`cmd_tag` vs `cmd_verify_tag`): `git bolt tag --verify` / `--verify-all` hardcodes `allow_shallow: false` with no flag to control it, whereas `git bolt verify tag` defaults to `allow_shallow: true` with `--no-shallow`. Align defaults or document the difference clearly in `--help`.