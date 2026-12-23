### Audit Findings (`p02-checkout-and-cli`)

#### [P02-1] Low — `is_root_git_admin` can skip an unexpected `.GIT` entry at the checkout root via hard link (Unix linked worktree) or symlink (Windows case-sensitive NTFS)

- **Location:** `src/checkout.rs`, `read_disk_dir` and `is_root_git_admin` (lines 305–343):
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

- **Concrete Failure Mode:**
  1. **Unix (case-sensitive filesystem, linked worktree):** In a linked worktree (`git worktree add`), `<root>/.git` is a regular file (`gitdir: ...`). If an unexpected hard link `<root>/.GIT` points to `<root>/.git`, both directory entries exist simultaneously in `<root>`, yet `symlink_metadata` returns identical `(dev, ino)` for both. `is_root_git_admin` returns `true` for `.GIT`, causing `git bolt verify checkout` to report `OK` despite the unexpected `.GIT` entry in the checkout root.
  2. **Windows (case-sensitive NTFS directory):** Because `fs::canonicalize` follows symbolic links, an unexpected symlink `<root>/.GIT -> .git` alongside `<root>/.git` resolves to the same canonical path as `<root>/.git`, causing `is_root_git_admin` to return `true` and silently ignore the extra symlink.

- **Minimal Defensive Fix:**
  On a case-insensitive filesystem, `read_dir` can never yield both exact `.git` and another case variant (like `.GIT`) in the same directory. In `read_disk_dir`, after collecting entries (or by checking whether `map` / `entries` contains exact `".git"`), only allow a case-variant `.git` entry to be treated as the root Git admin entry when exact `".git"` is not also present in the directory; and on Windows, also reject symlinks in `is_root_git_admin`:
  ```rust
  // In read_disk_dir (after inserting all entries into `map`):
  if is_root {
      if map.remove(OsStr::new(".git")).is_none() {
          let dot_git = dir.join(".git");
          map.retain(|name, path| !is_root_git_admin(name, path, &dot_git));
      }
  }
  ```
  And in `is_root_git_admin` under `#[cfg(not(unix))]`, require `!fs::symlink_metadata(entry_path).is_ok_and(|m| m.file_type().is_symlink())` before comparing `fs::canonicalize`.

---

### Summary of Other Audited Properties
- **Commit verification & exit-code boundary:** Verified clean. `verify_checkout` verifies `<commit>` first (peeling tags, checking stated and `--expect` digests, `--strict`, `--tree-only`, `--no-shallow`) and propagates `StoreError`/`ChainError` via `BoltError::from` without collapsing exit 2 (`StatedDigest`/`SeenTwice`) or exit 4 (`CollisionProof`) into exit 1.
- **Checkout comparison & filesystem security:** Verified clean aside from `[P02-1]`. Direct BLAKE3 streaming with `EINTR` retry and `lstat`/`fstat` verification avoids Git filters, symlink following, FIFO hangs, memory blowup on large files/mismatches, and deep-tree recursion bombs (`MAX_TREE_DEPTH`).
- **CLI parsing, output sanitization, & error handling:** Verified clean. Untrusted paths/revs/mismatches are sanitized via `sanitize_for_tty` / `show_path`, stdout writes go through `write_stdout` (no `EPIPE` panic), and option parsing matches `src/help.rs`.