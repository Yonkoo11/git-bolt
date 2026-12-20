### Findings for Partition `p03-hooks-doctor`

---

#### 1. `P03-01` — **High**: Symlink and lexical `..` bypass of the `bolt.ignorePaths` security boundary

- **Location**: `src/hooks/mod.rs`, `match_ignored_path` (lines 354–380):
  ```rust
  pub(super) fn match_ignored_path(git_dir: &Path, active_entries: &[String]) -> Option<String> {
      if active_entries.is_empty() {
          return None;
      }
      let abs_git_dir = if git_dir.is_absolute() {
          normalize_lexical(git_dir)
      } else {
          env::current_dir().map_or_else(|_| normalize_lexical(git_dir), |cwd| normalize_lexical(&cwd.join(git_dir)))
      };
      let canon_git_dir = fs::canonicalize(&abs_git_dir).ok();
      for raw in active_entries {
          let Some(prefix) = resolve_ignore_prefix(raw) else {
              continue;
          };
          if abs_git_dir.starts_with(&prefix) {
              return Some(raw.clone());
          }
          if let Some(ref c_gd) = canon_git_dir {
              if c_gd.starts_with(&prefix) {
                  return Some(raw.clone());
              }
              if let Ok(c_prefix) = fs::canonicalize(&prefix)
                  && c_gd.starts_with(&c_prefix)
              {
                  return Some(raw.clone());
              }
          }
      }
      None
  }
  ```

- **Concrete Failure Mode**:
  1. **Symlinked `.git` directory or symlinked repo path under an ignored prefix**: Suppose a user configures the documented global exclusion `git config --global --add bolt.ignorePaths /tmp`. If a directory `/tmp/scratch` contains a symlink `/tmp/scratch/.git -> /home/user/protected-repo/.git` (e.g., from an extracted archive, build script, or test fixture), or a symlink `/tmp/proj -> /home/user/protected-repo` is used via `GIT_DIR=/tmp/proj/.git`:
     - `abs_git_dir` is `/tmp/scratch/.git` (uncanonicalized).
     - `canon_git_dir` is `Some("/home/user/protected-repo/.git")` (the protected repository).
     - Because `if abs_git_dir.starts_with(&prefix)` runs unconditionally before checking `canon_git_dir`, `/tmp/scratch/.git` matches `/tmp` and returns `Some("/tmp")`.
     - All four hooks (`reference-transaction`, `post-commit`, `post-merge`, `post-rewrite`) immediately exit `Ok(())`, silently bypassing BLAKE3 verification, ref digest-pin enforcement, and Notebook conflict detection while Git mutates `/home/user/protected-repo/.git`.
  2. **Lexical `..` resolution before `fs::canonicalize`**: `normalize_lexical` collapses `Component::Normal(_)` followed by `Component::ParentDir` **before** calling `fs::canonicalize(&abs_git_dir)`. If `/tmp/link -> /home/user/subdir` and `git_dir` is `/tmp/link/../protected-repo/.git` (which resolves on the OS to `/home/user/protected-repo/.git`), `normalize_lexical` rewrites `abs_git_dir` to `/tmp/protected-repo/.git`—both matching `/tmp` directly and feeding the wrong path into `fs::canonicalize`.
  3. **Fail-open fallback when canonicalization fails**: If `fs::canonicalize(&abs_git_dir)` fails (`None`), checking `abs_git_dir.starts_with(&prefix)` fails open on a security exclusion boundary. For any repository opened by `open_repo_for_hook()`, `repo.git_dir` exists on disk, so canonicalization failure should fail closed (do not skip hooks).

- **Minimal Defensive Fix**:
  - Do not run `normalize_lexical` on `git_dir` prior to canonicalization; require `fs::canonicalize` of `abs_git_dir` to succeed (failing closed otherwise), and compare only `canon_git_dir` against canonicalized `prefix`:
    ```rust
    pub(super) fn match_ignored_path(git_dir: &Path, active_entries: &[String]) -> Option<String> {
        if active_entries.is_empty() {
            return None;
        }
        let abs_git_dir = if git_dir.is_absolute() {
            git_dir.to_path_buf()
        } else {
            env::current_dir().ok()?.join(git_dir)
        };
        let canon_git_dir = fs::canonicalize(&abs_git_dir).ok()?;
        for raw in active_entries {
            let Some(prefix) = resolve_ignore_prefix(raw) else {
                continue;
            };
            if let Ok(c_prefix) = fs::canonicalize(&prefix)
                && canon_git_dir.starts_with(&c_prefix)
            {
                return Some(raw.clone());
            }
        }
        None
    }
    ```
  - Update `match_ignored_path_respects_component_boundaries` to test against real temporary directories on disk, and add a regression test verifying that a symlink under an ignored directory pointing to a protected repository outside it is **not** ignored.

---

#### 2. `P03-02` — **Medium**: `~//` (and Windows `~\\` / `~\C:\...`) tilde expansion in `bolt.ignorePaths` replaces `$HOME` with filesystem root `/` via `PathBuf::join`

- **Location**: `src/hooks/mod.rs`, `resolve_ignore_prefix` (lines 303–319):
  ```rust
  fn resolve_ignore_prefix(raw: &str) -> Option<PathBuf> {
      let trimmed = raw.trim();
      if trimmed.is_empty() {
          return None;
      }
      let expanded = if trimmed == "~" {
          home_dir_for_tilde()?
      } else if let Some(rest) = trimmed.strip_prefix("~/").or_else(|| trimmed.strip_prefix(r"~\")) {
          home_dir_for_tilde()?.join(rest)
      } else {
          PathBuf::from(trimmed)
      };
      if !expanded.is_absolute() {
          return None;
      }
      Some(normalize_lexical(&expanded))
  }
  ```

- **Concrete Failure Mode**:
  - In Rust's `std::path::PathBuf::join`, if the joined argument `rest` is absolute (starts with `/`, or on Windows starts with `\` or a drive prefix such as `C:\`), `join` **completely discards** the receiver (`$HOME`) and replaces it with `rest`.
  - Consequently:
    - A double-slash typo `bolt.ignorePaths = ~//` passes `rest = "/"` to `home.join("/")`, silently resolving to `/` and **disabling git-bolt hooks for every repository on the entire filesystem**.
    - `bolt.ignorePaths = ~//scratch` silently resolves to `/scratch` instead of `$HOME/scratch` (contrary to POSIX and Git's `expand_user_path()`).
    - On Windows, `bolt.ignorePaths = ~\\` resolves to the drive root (e.g., `C:\`, disabling hooks across the entire drive), and `~\D:\foo` resolves to `D:\foo`.
  - `git bolt doctor` prints `INFO policy: bolt.ignorePaths = ~//` without flagging an error, masking the system-wide hook disablement.

- **Minimal Defensive Fix**:
  - Only accept `~\` on Windows, strip extra leading path separators from `rest` (matching POSIX/Git tilde expansion), and reject any `rest` that still carries a root or Windows prefix component:
    ```rust
    let expanded = if trimmed == "~" {
        home_dir_for_tilde()?
    } else if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| if cfg!(windows) { trimmed.strip_prefix(r"~\") } else { None })
    {
        let rest = if cfg!(windows) { rest.trim_start_matches(['/', '\\']) } else { rest.trim_start_matches('/') };
        let rel = Path::new(rest);
        if rel.is_absolute() || rel.has_root() || matches!(rel.components().next(), Some(Component::Prefix(_))) {
            return None;
        }
        home_dir_for_tilde()?.join(rel)
    } else {
        PathBuf::from(trimmed)
    };
    ```
  - Add a unit test covering `~//`, `~//scratch`, and (on Windows) `~\\` and `~\C:\foo`.