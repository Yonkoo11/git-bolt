# Audit of `git-bolt` v5.1.0, partition p03-hooks-doctor: three defects found (1 Medium, 2 Low)

All three are in the `bolt.ignorePaths` matching and reporting code. This is from reading the three files only; nothing was compiled or run. `GitRepo`, `scrubbed_git_cmd` and `src/notebook*` are outside this partition, so findings that depend on them say so.

## F1 — Medium: a symlink at an ignore prefix disables hooks for every repository

**Location:** `src/hooks/mod.rs`, `match_ignored_path`

```rust
if let Ok(c_prefix) = fs::canonicalize(&prefix)
    && c_gd.starts_with(&c_prefix)
{
    return Some(raw.clone());
}
```

**Failure mode:** the prefix is canonicalized through any symlink, whoever owns it. The global config is trusted, but the filesystem object at that path may not be.

- **Repository content:**
  1. The user sets `git config --global --add bolt.ignorePaths ~/src/app/target/tmp` (test repos inside a build directory).
  2. Upstream commits `target/tmp` as a symlink to `/` or to `../../../..`. Git checks this out without complaint, and `.gitignore` does not stop a tracked path.
  3. `fs::canonicalize(prefix)` now returns `/` or `$HOME`.
  4. Every repository's canonical git dir starts with that, so all four hooks return `Ok(())` silently. This covers verification, pin enforcement and Notebook recording.
- **Shared `/tmp`:**
  1. The user configures `/tmp/scratch` or `/dev/shm/ci`, which does not exist yet or was removed by a tmp cleaner.
  2. Another local user runs `ln -s / /tmp/scratch`.
  3. The result is the same global bypass.
- **Visibility:** `doctor` still prints the harmless-looking literal entry at INFO.

**Minimal fix:** follow only system-owned links when resolving a prefix, so that `/tmp → /private/tmp` on macOS still works.

- On Unix, walk the prefix components with `symlink_metadata` and reject the entry if any symlink component has `MetadataExt::uid() != 0`. Check each hop of a chained link the same way.
- On Windows, reject entries that contain any reparse-point component.
- Put rejected entries in `invalid` so `doctor` warns about them.
- Add a regression test with the prefix as a symlink to `/` and a repository outside it; hooks must run.

## F2 — Low: lexical match wins even when the canonical git dir is outside the prefix

**Location:** `src/hooks/mod.rs`, `match_ignored_path`

```rust
let abs_git_dir = ... normalize_lexical(&cwd.join(git_dir)) ...;
let canon_git_dir = fs::canonicalize(&abs_git_dir).ok();
...
if abs_git_dir.starts_with(&prefix) { return Some(raw.clone()); }   // before any canonical check
```

**Failure mode:** a protected repository is skipped when it is reached through a link under an ignored directory.

- **Windows:**
  1. `C:\Temp\w` is a junction to `C:\Users\u\protected`; creating a junction needs no privilege.
  2. The user runs `git -C C:\Temp\w fetch`.
  3. The working directory stays logical on Windows, so a relative `GIT_DIR=.git` becomes `C:\Temp\w\.git`.
  4. That matches `C:\Temp` lexically and the hook is skipped.
- **Linux, macOS and WSL2:** `getcwd` is physical, so this needs an explicit `GIT_DIR` or `--git-dir=/tmp/link/.git`. That is common in sandbox and build wrappers that symlink sources into `/tmp`. It also assumes `GitRepo::open_with_git_dir` does not canonicalize the path, which I could not see.
- **`..` after a symlink:** `normalize_lexical` collapses `..` before canonicalizing. `GIT_DIR=/tmp/link/../.git` becomes `/tmp/.git`, which is not what the OS or Git resolves. The match is then made against a path that is not the real repository.

**Minimal fix:**
- Canonicalize the raw absolute path (`cwd.join(git_dir)`) without lexical `..` folding.
- When canonicalization succeeds, compare only the canonical git dir against the trusted canonical prefix from F1.
- When it fails, return `None` so hooks run. The existing unit tests use non-existent paths and rely on the lexical fallback, so they would need real temporary directories.

## F3 — Low: `doctor` and `status` hide that the current repository is being skipped

**Location:** `src/hooks/doctor.rs`, in `diagnose`, `status_report` and `status_report_json`

**Failure mode:**
- **False PASS:** inside an ignored repository, `doctor` reports `PASS hooks: read-only verification mode …` while every hook is a no-op. The comparable `GIT_BOLT_SKIP_HOOK` case gets a WARN.
- **Unresolved entries:** `doctor` prints the raw entry, not what it resolves to. `/tmp/../..` and `~/../..` both normalize to `/` and are shown as written.
- **Swallowed errors:** `status_report` uses `_ => String::new()`. An error from `matched_ignore_path_for_repo` makes every hook fail closed, yet `status` shows nothing.
- **JSON:** `status --json` has no ignored indicator, and still reports `"notebook":true`.

**Minimal fix:**
- In `diagnose`, when a repository is open, call `matched_ignore_path_for_repo`. Push a WARN `hooks.ignored` on `Ok(Some(_))` and a FAIL on `Err`.
- Print the resolved prefix next to the raw one, and WARN when it is the filesystem root or an ancestor of `$HOME`.
- Surface the error in `status`, and add `"hooks_ignored": bool` to the status JSON.

## What I checked and found sound

- **Scope filter:** only `global` and `system` entries become active. `local`, `worktree` and `command` entries go to `local_ignored`, and includes inherit the scope of the file that includes them.
- **Framing:** the `scope\0value\0` pairing cannot be desynchronized by a value. Git emits `scope\0\0` for valueless and empty keys, and values cannot contain NUL.
- **Rejected values:** relative, empty, whitespace-only, `~user`, drive-relative `C:foo` and (on Windows) rootless `/tmp` entries are all refused.
- **Fail-safe mismatches:** non-UTF-8 values and case or verbatim-prefix differences only cause a failure to ignore, so hooks still run.
- **Path boundaries:** `Path::starts_with` is component-wise, so `/tmp2` does not match `/tmp`.
- **Worktrees and submodules:** assuming `repo.git_dir` is the per-worktree or `.git/modules/<name>` directory, a `/tmp` worktree of a protected repository still runs hooks. I found no way for repository content alone to move the git dir.
- **Errors:** a failure reading the config fails the hook closed.
- **`events.rs`:** I found no defect in the replay loop or the Notebook merge call sites.

## Not assessable from this partition

Audit properties 1 to 4 live in `src/notebook*`, `src/fsutil.rs` and `src/cache/*`. Three call-site questions for whoever reviews those files:

- **Orphan scan race:** `diagnose` calls `scan_orphan_tmp_files` without `.notebook.lock`. Unless the scan applies an age or liveness filter, live writers in parallel test suites will be reported as orphans.
- **Lost repair report:** `repair_and_sweep_at` returns one `Result<(done, orphans)>`. If a sweep I/O error after successful repairs returns `Err`, `doctor_repair` loses the backup and evidence paths it should print.
- **Publish ordering:** in `verify_ref_batch`, `f.publish(mark, …)` runs after `merge_frontier_with_oids`. That is only safe if the merge returns after the WAL `sync_data()`, and if `mark` is invalidated by compaction, repair and set-aside.