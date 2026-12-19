### Findings

#### 1. [Medium] `reference-transaction` symref fast-path and single-hop `HEAD` checks allow transitive symbolic-ref targeting of `refs/bolt/index`

- **Location:**
  - `src/hooks/events.rs`, `run_reference_transaction_hook` (lines 465–482) and `check_updates` (lines 364–372):
    ```rust
    // run_reference_transaction_hook
    let needs_repo = updates.iter().any(|u| {
        (!crate::index::is_index_ref(&u.refname) && matches!(u.target, RefTarget::Object(_)))
            || matches!(
                &u.target,
                RefTarget::Symbolic(sym)
                    if u.refname.contains(crate::hex::B3_PREFIX)
                        || u.refname.contains(crate::hex::BLAKE3_PREFIX)
                        || sym == crate::index::INDEX_REF.as_bytes()
                        || crate::index::is_index_ref(&u.refname)
            )
    });
    if !needs_repo {
        ...
        return Ok(());
    }
    ```
    ```rust
    // check_updates
    if sym == crate::index::INDEX_REF.as_bytes()
        || std::str::from_utf8(sym).ok().and_then(|s| repo.resolve_full_refname(s).ok().flatten()).is_some_and(|r| crate::index::is_index_ref(&r))
    ```
  - `src/hooks/inspect.rs`, `fsck_repo` (lines 253–255) and `coverage_report` (lines 290–292):
    ```rust
    if repo.head_symref().map_err(BoltError::policy)?.as_deref().is_some_and(crate::index::is_index_ref) {
        return Err(BoltError::policy(format!("HEAD cannot symbolically target {}", crate::index::INDEX_REF)));
    }
    ```

- **Concrete Failure Mode:**
  `git-bolt` exempts direct updates to `refs/bolt/index` from BLAKE3 commit verification (`check_updates` line 354, `run_reference_transaction_hook` line 466) and therefore forbids other refs (especially `HEAD`) from symbolically targeting `refs/bolt/index`. However, three gaps allow a transitive symref chain (`HEAD -> refs/heads/alias -> refs/bolt/index`) to bypass these guards:
  1. **Fast-path bypass in `run_reference_transaction_hook`:** When a repository already contains a symref `refs/heads/alias` pointing to `refs/bolt/index` (e.g., created prior to enabling hooks or present in a copied/unpacked `.git` directory) and a `reference-transaction` runs `git symbolic-ref HEAD refs/heads/alias`, `u.target` is `RefTarget::Symbolic(b"refs/heads/alias")`. Because `needs_repo` only checks literal `sym == b"refs/bolt/index"`, `needs_repo` evaluates to `false` and the hook exits `Ok(())` without ever calling `verify_ref_batch` or `check_updates`. The `repo.resolve_full_refname(s)` guard in `check_updates` is never executed for symref-only transactions.
  2. **Unborn-target blind spot in `check_updates`:** Even when `check_updates` is reached (e.g., batched with an object update), `repo.resolve_full_refname(s)` (`git rev-parse --symbolic-full-name`) uses `RESOLVE_REF_READING` and does not resolve a symref chain whose terminal target `refs/bolt/index` is currently unborn, allowing `HEAD -> refs/heads/alias -> refs/bolt/index` before `refs/bolt/index` is created.
  3. **Single-hop check in `fsck_repo` and `coverage_report`:** `repo.head_symref()` (`git symbolic-ref HEAD`) only reads one hop and returns `Some("refs/heads/alias")`, so `is_index_ref` evaluates to `false` and both `git bolt fsck` and `git bolt coverage` fail to reject `HEAD` transitively targeting `refs/bolt/index`.
  Once `HEAD -> refs/heads/alias -> refs/bolt/index` is in place, subsequent direct updates to `refs/bolt/index` bypass `reference-transaction` commit verification while advancing `HEAD` to whatever commit object is placed at `refs/bolt/index`.

- **Minimal Defensive Fix:**
  1. Add a bounded iterative symref resolver (chasing `git symbolic-ref -q <ref>` up to a small hop limit such as 16, failing closed on cycles) that resolves transitive symref chains even when the terminal ref (`refs/bolt/index`) is unborn.
  2. Use that transitive resolver in `check_updates`, `fsck_repo`, and `coverage_report` instead of single-hop `head_symref()` / `resolve_full_refname()`.
  3. In `run_reference_transaction_hook`, stop bypassing `check_updates` for arbitrary `RefTarget::Symbolic(_)` targets (or check whether the target ref itself is a symref before taking the no-repo fast-path) so transitive `refs/bolt/index` targets cannot slip past `reference-transaction`.

---

#### 2. [Low] `doctor` and `status` falsely report active local Notebook recording in hook mode when `bolt.notebook` is unset or disabled

- **Location:**
  - `src/hooks/doctor.rs`, `notebook_disabled_reason` (lines 148–159):
    ```rust
    match parse_git_bool_output("bolt.notebook", &out)? {
        Some(false) => Ok(Some("bolt.notebook=false")),
        Some(true) | None => Ok(None),
    }
    ```
  - `src/hooks/doctor.rs`, `diagnose` (lines 261–267):
    ```rust
    OnboardingState::Verify { .. } => {
        push(
            "hooks.verify",
            CheckLevel::Pass,
            "hooks: read-only verification mode (`reference-transaction` + local notebook; commits are never rewritten)".to_owned(),
        );
    }
    ```
  - `src/hooks/doctor.rs`, `status_report` (lines 591–598):
    ```rust
    OnboardingState::Verify { .. } => {
        if disabled_reason.is_some() {
            "read-only (reference-transaction; local notebook disabled; commits untouched)".to_owned()
        } else {
            "read-only (reference-transaction + local notebook; commits untouched)".to_owned()
        }
    }
    ```
  - Compare with `src/hooks/mod.rs`, `bolt_notebook_enabled` (lines 257–262) and `src/hooks/doctor.rs`, `status_report_json` (line 559):
    ```rust
    pub(super) fn bolt_notebook_enabled(repo: &GitRepo) -> Result<bool, String> {
        if env_flag_enabled("GIT_BOLT_NO_NOTEBOOK") {
            return Ok(false);
        }
        repo_config_bool(repo, "bolt.notebook", false)
    }
    ```

- **Concrete Failure Mode:**
  `bolt_notebook_enabled` defaults `bolt.notebook` to `false`, so `verify_ref_batch` only records verified digests into the local Notebook when `bolt.notebook = true` is explicitly set (and `GIT_BOLT_NO_NOTEBOOK` is not set).
  1. If `hook.bolt-reference-transaction` is configured while `bolt.notebook` is **unset** (e.g., after `git config --unset bolt.notebook`), `notebook_disabled_reason` returns `Ok(None)`. Consequently:
     - `verify_ref_batch` does **not** write to the Notebook, and `git bolt status --json` accurately reports `"hook_mode":"verify",...,"notebook":false`.
     - `git bolt status` (human) falsely reports `hooks: read-only (reference-transaction + local notebook; commits untouched)` — directly contradicting both `status --json` and actual hook behavior.
     - `git bolt doctor` likewise reports `PASS hooks: read-only verification mode (reference-transaction + local notebook; commits are never rewritten)`.
  2. Even when `bolt.notebook = false` or `GIT_BOLT_NO_NOTEBOOK=1` is explicitly set, `diagnose()` does not consult `notebook_disabled_reason` when formatting `OnboardingState::Verify`, emitting `PASS hooks: ... + local notebook` followed by `INFO notebook: disabled via ...` in the same report.

- **Minimal Defensive Fix:**
  Distinguish between explicit disablement (used to decide whether to inspect the Notebook path on disk) and hook recording state (`bolt.notebook == Some(true)` and `!env_flag_enabled("GIT_BOLT_NO_NOTEBOOK")`). In both `diagnose()` and `status_report()`, only display `+ local notebook` under `OnboardingState::Verify` when hook Notebook recording is actually enabled; otherwise indicate that hook Notebook recording is disabled or unset.