### Audit Findings — Partition `p10-hooks-doctor`

#### Finding 1 — Medium: Windows NTFS junctions bypass `bolt.ignorePaths` symlink hardening
- **Location:** `src/hooks/mod.rs`, `canonicalize_safe_ignore_prefix` (lines 331–355)
  ```rust
  let meta = fs::symlink_metadata(&cur).ok()?;
  if meta.file_type().is_symlink() {
      #[cfg(unix)]
      {
          use std::os::unix::fs::MetadataExt;
          if meta.uid() != 0 {
              return None;
          }
      }
      #[cfg(not(unix))]
      {
          return None;
      }
  }
  ...
  let canon = fs::canonicalize(prefix).ok()?;
  ```
- **Concrete Failure Mode:**
  1. On Windows, Rust's `FileType::is_symlink()` only returns `true` for `IO_REPARSE_TAG_SYMLINK` and returns **`false`** for NTFS directory junctions (`IO_REPARSE_TAG_MOUNT_POINT`).
  2. Unlike Windows symlinks (which typically require Administrator or Developer Mode), any unprivileged Windows user or build script can create an NTFS junction with `mklink /J`.
  3. Suppose a user configures a global `bolt.ignorePaths` entry pointing into a directory where a repository, tool, or attacker can create a directory component (e.g. `~/src/proj/tmp`), and `tmp` is replaced with an NTFS junction pointing to `C:\Users\<victim>`.
  4. `canonicalize_safe_ignore_prefix` checks `meta.file_type().is_symlink()` -> `false`, then calls `fs::canonicalize(prefix)`, which **does** resolve NTFS junctions to `\\?\C:\Users\<victim>`.
  5. `match_ignored_path` then matches `canon_git_dir.starts_with(r"\\?\C:\Users\<victim>")`, silently disarming all `git-bolt` hooks across the entire user profile.
- **Minimal Defensive Fix:**
  On non-Unix/Windows targets, also reject any path component that resolves via `fs::read_link` (which in Rust `std` on Windows handles both `IO_REPARSE_TAG_SYMLINK` and `IO_REPARSE_TAG_MOUNT_POINT` without `unsafe` and without false-positiving on unrelated reparse points such as OneDrive cloud placeholders):
  ```rust
  let is_link = meta.file_type().is_symlink() || {
      #[cfg(windows)]
      {
          fs::read_link(&cur).is_ok()
      }
      #[cfg(not(windows))]
      {
          false
      }
  };
  if is_link {
      #[cfg(unix)]
      {
          use std::os::unix::fs::MetadataExt;
          if meta.uid() != 0 {
              return None;
          }
      }
      #[cfg(not(unix))]
      {
          return None;
      }
  }
  ```

---

#### Finding 2 — Medium: `doctor --json` check-code metadata is out of sync with `diagnose()`, dropping summaries and remediations (including `v6.0.0` `notebook.pre_b31`)
- **Location:** `src/hooks/doctor.rs`, `doctor_code_meta` (lines 186–222) vs `diagnose` (lines 253–584)
  ```rust
  // doctor_code_meta:
  "git.version" if level == CheckLevel::Pass => ("Git supports native 2.54+ config hooks", None),
  "git.version" => ("Git lacks 2.54+ native config hooks", Some("Upgrade to Git 2.54+ or use `git bolt scan` and `git bolt fetch`")),
  ...
  "hook.mode" if level == CheckLevel::Pass => ("git-bolt hooks are configured and active", None),
  "hook.mode" => ("git-bolt hooks are not enabled or need review", Some("Run `git bolt enable` (or `--stamp-commits`)")),
  ...
  "policy.ignore_paths" => ("Global/system bolt.ignorePaths exclusions are active", None),
  ...
  _ => ("Diagnostic check", None),
  ```
  vs `diagnose()`:
  ```rust
  push("git.native_hooks", ...);        // lines 253, 256
  push("hooks.review", ...);            // lines 285, 336, 342
  push("hooks.off", ...);               // line 314
  push("hooks.verify", ...);            // line 326
  push("hooks.stamp", ...);             // line 328
  push("policy.ignore_paths", CheckLevel::Warn, format!("policy: {e}")); // line 403
  push("notebook.orphans", CheckLevel::Warn, format!("notebook: {e}"));  // line 504
  push("notebook.pre_b31", CheckLevel::Warn, ...);                       // line 539
  push("repository.partial", CheckLevel::Warn, ...);                     // line 569
  push("repository.unavailable", CheckLevel::Info, ...);                 // line 584
  ```
- **Concrete Failure Mode:**
  1. On every invocation of `git bolt doctor --json`, `"git.native_hooks"` and the active hook-mode code (`"hooks.off"`, `"hooks.verify"`, `"hooks.stamp"`, or `"hooks.review"`) miss the stale `"git.version"` / `"hook.mode"` match arms and fall through to `_ => ("Diagnostic check", None)`, stripping both the diagnostic summary and actionable remediation from machine output.
  2. When a user upgrades from `v5.x` to `v6.0.0` with an existing pre-`b31` Notebook, `"notebook.pre_b31"` falls through to `("Diagnostic check", None)` in JSON output, omitting both the pre-`b31` notice and the `git bolt migrate <repo>...` remediation.
  3. `"repository.partial"` and `"repository.unavailable"` likewise fall through to `("Diagnostic check", None)`.
  4. When reading `bolt.ignorePaths` fails (`CheckLevel::Warn`, line 403), `doctor --json` falsely reports `"Global/system bolt.ignorePaths exclusions are active"`; similarly, if `scan_orphan_tmp_files` errors (line 504), it falsely reports `"Orphaned .bolt.tmp.* temporary file(s) found in Notebook"`.
- **Minimal Defensive Fix:**
  Update `doctor_code_meta` to match the exact codes and levels emitted by `diagnose()`:
  - Rename `"git.version"` -> `"git.native_hooks"`.
  - Replace `"hook.mode"` with explicit arms for `"hooks.off"`, `"hooks.verify"`, `"hooks.stamp"`, and `"hooks.review"` (with `git bolt enable` remediation for `off`/`review`, and Git upgrade remediation when `hooks.review` reflects unsupported Git or config read errors).
  - Add arms for `"notebook.pre_b31"` (with `Some("Run `git bolt migrate <repo>...` before upgrading to git-bolt 7.0.0+")`), `"repository.partial"`, and `"repository.unavailable"`.
  - Differentiate `level == CheckLevel::Warn` vs `CheckLevel::Info` for `"policy.ignore_paths"` (or emit a distinct `"policy.ignore_paths_error"` code on `Err`), and emit a distinct `"notebook.orphans_error"` (or check-error code) when `scan_orphan_tmp_files` returns `Err`.
  - Remove unreachable `"head.unborn"` / `"head.unavailable"` arms (or emit them if desired) and add a unit test asserting that `doctor_report_json()` never emits `"Diagnostic check"`.

---

#### Finding 3 — Low: Stale `v3` profile label in incomplete-coverage `bolt.missing` diagnostics
- **Location:** `src/hooks/events.rs`, `verify_single_ref_located` (lines 213–222)
  ```rust
  if !report.tip_carries_lines() && !is_local_ref {
      if let Some(links) = session.links(&commit_oid)
          && links.records > 0
      {
          let why = if links.current { "current v3 record has incomplete coverage" } else { "copied v3 observations do not fully cover this tip" };
  ```
- **Concrete Failure Mode:**
  Under `v6.0.0`, `bolt-links` records are written under the `b31` profile, while `v3` specifically refers to the frozen `5.0`/`5.1` read-only profile. When a `b31` commit has incomplete `bolt-links` coverage (for example, a missing parent or gitlink `g=` assertion) under `bolt.missing=warn` or `bolt.missing=error`, the warning/error message misidentifies it as a `"v3 record"` / `"v3 observations"`, confusing operators debugging `b31` vs frozen `v3` commits.
- **Minimal Defensive Fix:**
  Reword the diagnostic to be profile-accurate:
  ```rust
  let why = if links.current {
      "current bolt-links record has incomplete coverage"
  } else {
      "copied bolt-links observations do not fully cover this tip"
  };
  ```

---

### Partition Verdict
**`FIX_FIRST`** — No critical or high-severity verification, crash-safety, or exit-code defects were found in `p10-hooks-doctor`, but the Windows NTFS junction bypass of `bolt.ignorePaths` symlink validation (Finding 1) and the broken `doctor --json` check-code mappings affecting every run and the `v6.0.0` `notebook.pre_b31` warning (Finding 2), along with the stale `v3` diagnostic wording (Finding 3), should be fixed before tagging `v6.0.0`.