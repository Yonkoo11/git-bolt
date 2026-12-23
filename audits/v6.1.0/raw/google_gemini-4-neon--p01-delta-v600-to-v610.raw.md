### Audit Summary — Partition `p01-delta-v600-to-v610`

Overall, `src/checkout.rs` is cleanly structured: commit/tag/digest/shallow verification runs before walking disk entries, exit-code separation (`2`/`4` vs `1`) is preserved across `ChainError`/`GitError`, disk traversal uses an explicit heap stack bounded by `MAX_TREE_DEPTH` and `entry.path()` from `fs::read_dir` (preventing path-traversal escapes), symlinks and FIFOs are checked via `fs::symlink_metadata` without opening or following them, and file hashing streams with `EINTR` retry.

Three concrete defects were found in this partition:

---

### Finding 1 — High: `GitRepo::is_bare()` misclassifies linked worktrees of bare repositories as bare

- **Location:** `src/git.rs`, `GitRepo::is_bare` (lines 622–626); called by `src/checkout.rs`, `verify_checkout` (line 69):
  ```rust
  pub(crate) fn is_bare(&self) -> bool {
      let mut cmd = scrubbed_git_cmd(&self.real_git, Some(&self.git_dir));
      cmd.args(["rev-parse", "--is-bare-repository"])
          .output()
          .ok()
          .filter(|out| out.status.success())
          .is_some_and(|out| chomp_eol(&out.stdout) == b"true")
  }
  ```
- **Concrete Failure Mode:**
  1. A user uses the common bare-repository + linked-worktrees workflow:
     ```sh
     git clone --bare <origin> bare.git
     git -C bare.git worktree add ../wt HEAD
     cd ../wt
     git bolt verify checkout
     ```
  2. `bare.git/config` has `core.bare = true`. Inside `../wt`, `.git` is a gitfile pointing to `.../bare.git/worktrees/wt`, so `self.git_dir` is `.../bare.git/worktrees/wt`.
  3. `is_bare()` runs `git rev-parse --is-bare-repository` with `GIT_DIR=.../bare.git/worktrees/wt` and `GIT_WORK_TREE` scrubbed (`scrubbed_git_cmd(&self.real_git, Some(&self.git_dir))`).
  4. When `GIT_DIR` is specified explicitly without `GIT_WORK_TREE` or `core.worktree`, Git reads `commondir/config` (`core.bare = true`), leaves the worktree unset, and `rev-parse --is-bare-repository` outputs `true` (unlike running without explicit `GIT_DIR` inside `../wt`, where Git discovers `../wt/.git` and outputs `false`).
  5. `verify_checkout` falsely fails with exit code 1 (`this repository has no checkout`) on a completely valid, clean checkout on Linux, macOS, and Windows across Git 2.36–2.98.
- **Minimal Defensive Fix:**
  Recognize linked worktree gitdirs (which always contain `gitdir` and `commondir` files, unlike true bare repositories including `bare-holder/.git`) before invoking `rev-parse --is-bare-repository`:
  ```rust
  pub(crate) fn is_bare(&self) -> bool {
      // A linked worktree's gitdir (`<common>/worktrees/<name>`) has a checkout
      // even when the main repository has `core.bare = true`.
      if self.git_dir.join("gitdir").is_file() && self.git_dir.join("commondir").is_file() {
          return false;
      }
      let mut cmd = scrubbed_git_cmd(&self.real_git, Some(&self.git_dir));
      cmd.args(["rev-parse", "--is-bare-repository"])
          .output()
          .ok()
          .filter(|out| out.status.success())
          .is_some_and(|out| chomp_eol(&out.stdout) == b"true")
  }
  ```

---

### Finding 2 — Medium: `is_root_git_admin` allows rogue `.git` entries in detached `core.worktree` checkouts and extra `.GIT` entries on case-sensitive filesystems (false OK)

- **Location:** `src/checkout.rs`, `read_disk_dir` and `is_root_git_admin` (lines 353–395):
  ```rust
  fn is_root_git_admin(name: &OsStr, entry_path: &Path, dot_git: &Path) -> bool {
      if name == OsStr::new(".git") {
          return true;
      }
      if !name.to_str().is_some_and(|s| s.eq_ignore_ascii_case(".git")) {
          return false;
      }
      #[cfg(unix)]
      {
          use std::os::unix::fs::MetadataExt;
          match (fs::symlink_metadata(entry_path), fs::symlink_metadata(dot_git)) {
              (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
              _ => false,
          }
      }
      #[cfg(not(unix))]
      {
          match (fs::canonicalize(entry_path), fs::canonicalize(dot_git)) {
              (Ok(a), Ok(b)) => a == b,
              _ => false,
          }
      }
  }
  ```
- **Concrete Failure Modes:**
  1. **Detached `core.worktree` checkout (all OSes):** In a repository configured with `core.worktree = ../wt` (where the checkout root has no `.git` administrative entry because `git_dir` is stored externally), `is_root_git_admin` unconditionally returns `true` for `name == OsStr::new(".git")`. An attacker can place an arbitrary unverified `.git/` directory (e.g., `../wt/.git/backdoor.sh`), file, or symlink at the checkout root, and `git bolt verify checkout` silently ignores it and exits `0` (`OK`).
  2. **Extra `.GIT` hardlink in a linked worktree on case-sensitive Unix (Linux):** In a linked worktree (or submodule), `<root>/.git` is a regular file. Creating `ln .git .GIT` gives `.GIT` the same `(dev, ino)` as `.git`, so `is_root_git_admin` returns `true` and silently skips the extra `.GIT` file alongside `.git`.
  3. **Extra `.GIT` symlink/hardlink on Windows with per-directory case sensitivity:** On NTFS with `setCaseSensitiveInfo enable`, `fs::canonicalize` follows symlinks, so a rogue symlink `.GIT -> .git` (or a hardlink in a linked worktree) canonicalizes to the same path as `.git` and is silently skipped.
- **Minimal Defensive Fix:**
  1. In `read_disk_dir`, collect the directory entries first when `is_root` is `true` and compute `has_exact_dot_git`. If an exact `".git"` entry exists, never skip any other case variant (`.GIT`, `.Git`, etc.), since a case-insensitive filesystem can hold at most one entry matching `.git` case-insensitively.
  2. Only skip the sole `.git` (or sole case-variant when `dot_git` resolves to the same non-symlink entry) if it actually corresponds to `self.verifier.repo.git_dir` — i.e., either its metadata/canonical path matches `repo.git_dir`, or it is a regular file (`symlink_metadata` is a file, not a symlink) whose `gitdir: <path>` target resolves to `repo.git_dir`.

---

### Finding 3 — Medium: `commands::verify_checkout` uses `println!` instead of `write_stdout!`, panicking on broken stdout pipes

- **Location:** `src/commands.rs`, `verify_checkout` (lines 199, 205, 207, 209, 211):
  ```rust
  println!("  NOT CHECKED {} (submodule {}; {why})", sanitize_for_tty(&sub.path), sub.oid.to_hex());
  ...
  println!("git-bolt verify checkout: OK ({}, commit {})", sanitize_for_tty(rev), report.commit.to_hex());
  if let Some(digest) = report.digest {
      println!("  digest:  {}", Digest::new(digest));
  } else {
      println!("  files:   {}", Digest::new(report.files_digest));
  }
  println!("  checked: {}", parts.join(", "));
  ```
- **Concrete Failure Mode:**
  `src/commands.rs` imports `crate::write_stdout` specifically so closed stdout pipes (`ErrorKind::BrokenPipe`) do not crash the CLI. Because `verify_checkout` calls `println!` directly across 3+ lines of output, any pipeline whose reader exits early — such as `git bolt verify checkout | grep -q "OK"` or `git bolt verify checkout | head -n 1` — closes the pipe after the first line, causing the subsequent `println!` to panic (`failed printing to stdout: Broken pipe (os error 32)`) and terminate with exit code `101`.
- **Minimal Defensive Fix:**
  Replace all five `println!(...)` calls in `commands::verify_checkout` with `write_stdout!(...)?;`, matching the other commands in `src/commands.rs`.