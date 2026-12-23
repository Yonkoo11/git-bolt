# Audit of `git-bolt` v6.1.0, partition p01-delta-v600-to-v610

**Verdict: not a PASS.** I found 9 concrete defects (1 High, 4 Medium, 4 Low) and 6 items that need confirmation in code outside this partition.

This is a read-through of the diff only; nothing was compiled or run. The bodies of `work_tree()`, `open()`, `peel`, `Verifier::report`, `sanitize_for_tty`, `write_stdout` and `Args` are not in this partition, so findings that depend on them say so.

---

## Concrete defects

### F1 — High — Checked directory is whatever Git reports, never tied to the cwd or shown

**Location:** `src/checkout.rs`, `verify_checkout`: `let root = repo.work_tree().ok_or_else(...)`; `src/git.rs`, `work_tree` (`scrubbed_git_cmd(&self.real_git, None)`); `src/commands.rs`, the OK line.

**Failure mode:**
1. A tampered checkout `X/` (restored CI cache, unpacked archive) has `core.worktree = ../pristine` in `X/.git/config`, with a clean copy at `pristine/`.
2. The user runs `git bolt verify checkout --expect <digest>` in `X/`.
3. `work_tree()` asks Git for the top level from the cwd, and Git honours `core.worktree`, so `root` is `pristine/`.
4. The commit verifies, `pristine/` matches, and the tool prints `OK (HEAD, commit …)` with exit 0. No file in `X/` was read, and the output does not name the directory.

This holds unless `scrubbed_git_cmd` neutralises `core.worktree`, which I cannot see here.

A second effect is on the public library API: `work_tree()` discovers from the process cwd while `is_bare()` uses `self.git_dir`. A `GitRepo` opened on repo A while the cwd is in repo B compares A's commit against B's files.

**Fix:**
- Refuse (exit 1) unless `root/.git` resolves to `repo.git_dir`: a directory whose canonical path equals it, or a gitfile whose `gitdir:` resolves to it.
- Refuse when `core.worktree` is set.
- In the CLI, require the cwd to be inside `root`.
- Print the root in the result (`checked: <root>: N files, …`).
- Add a planted control and a test with `core.worktree` pointing at a clean sibling.

### F2 — Medium — Path-based walk can be raced into following a symlink out of the tree, or into a hang

**Location:** `src/checkout.rs`, `check_entry` and `walk`:
- `subdirs.push(Frame { dir: disk_path, .. })`, then much later `read_disk_dir(&frame.dir, ..)`.
- `File::open(&disk_path)`.
- `same_regular_file` under `#[cfg(not(unix))]`: `let _ = lstat; true`.

**Failure mode:**
- **Directories (all platforms).** A directory is `lstat`ed, queued, and only `read_dir`ed after the rest of the parent has been processed, including hashing of large files. If it is swapped for a symlink in that window, `read_dir` follows it and an outside directory with identical bytes is accepted. Unlike files, nothing re-checks identity.
- **Files on Windows.** `File::open` follows symlinks and `same_regular_file` always returns `true`, so a file swapped for a symlink to identical bytes elsewhere gives OK. This contradicts "never following a symbolic link".
- **Files on Unix.** If a file is swapped for a FIFO between `symlink_metadata` and `File::open`, `open(O_RDONLY)` blocks forever. The dev/ino check comes only after the open.

**Fix:**
- Record dev/ino in `Frame` on Unix. Re-`lstat` the directory immediately before and after `read_dir`; require a non-symlink directory with the same identity, otherwise report `directory changed while it was being read`.
- Open files with `OpenOptionsExt::custom_flags`: `O_NOFOLLOW | O_NONBLOCK` on Unix (per-target constants) and `FILE_FLAG_OPEN_REPARSE_POINT` (0x0020_0000) on Windows. On Windows, also reject when `fmeta.file_type().is_symlink()`.
- Full closure needs `openat`-style traversal, which std does not offer without `unsafe`. Document the residual race.

### F3 — Medium — Unbounded read of on-disk files (huge, sparse or growing file hangs instead of failing)

**Location:** `src/checkout.rs`, `check_entry`: `hash_reader(&mut file)` runs before the expected length is consulted; `object_info(&oid)` is only used for the message.

**Failure mode:** A tracked 27-byte file is replaced by a multi-terabyte sparse file, or one that is being appended to. `hash_reader` hashes to EOF, so the CI job times out rather than exiting 1. The answer was already known from `fmeta.len()`.

**Fix:**
- Fetch the expected length first.
- If `fmeta.len() != want`, report `content differs ({len} bytes in checkout, {want} in commit)` without reading.
- Otherwise hash `(&mut file).take(want + 1)` and treat a length other than `want` as a mismatch.

The message format the tests expect is preserved.

### F4 — Medium — `println!` in the new command can panic on a closed or full stdout

**Location:** `src/commands.rs`, `verify_checkout`: five `println!` calls. The module imports `crate::write_stdout`, which the new function does not use.

**Failure mode:** With `git bolt verify checkout | head -0`, `>&-` or `>/dev/full`, `println!` panics on the failed write (`failed printing to stdout`). The exit code becomes 101, outside the documented 0/1/2/4 contract, and it happens after verification succeeded. I am assuming `write_stdout` is the project's write-error-safe path; confirm that.

**Fix:** Build the output in a `String` and emit it once through `write_stdout`. Add a closed-stdout test.

### F5 — Medium — Exact-byte name matching fails clean checkouts under Unicode normalisation or case-preserving quirks

**Location:** `src/checkout.rs`, `take_disk_entry`: `on_disk.remove(tree_name(name)?)`.

**Failure mode:**
- **HFS+ and normalising macOS SMB/NFS mounts.** The tree has NFC `é.txt`; the filesystem stores and lists NFD. Git reports clean with `core.precomposeunicode=true`. The tool reports `é.txt: missing file` plus `é.txt: unexpected regular file`, and the two lines look identical after lossy display.
- **Case-insensitive APFS/NTFS.** After a case-only rename (`foo.txt` to `Foo.txt`), Git with `core.ignorecase=true` can leave the old spelling on disk. The result is the same missing/unexpected pair.

**Fix:** On an exact-match miss, `symlink_metadata(dir.join(tree_name))`. If it resolves to the same dev/ino as exactly one still-unmatched `on_disk` entry, take that entry. Then decide by policy:
- accept it with a visible `NAME DIFFERS` note, or
- fail with a specific message such as `name differs only by Unicode normalization/case (on disk: …)`.

Either way, avoid the confusing pair of lines.

### F6 — Low — Executable-bit check has no escape on filesystems without Unix modes

**Location:** `src/checkout.rs`, `check_entry`, the `#[cfg(unix)]` `mode_ok` block.

**Failure mode:** On WSL `/mnt/c`, exFAT/FAT or CIFS mounts, every file reports 0755 or 0777 and Git sets `core.fileMode=false`. Every `100644` entry fails with `mode differs`, so the command cannot succeed there.

**Fix:** Add an explicit `--ignore-modes` flag that prints a `NOT CHECKED: executable bits` line. Do not read `core.fileMode` silently, since the config is attacker-influenced. Document the limitation in the help text.

### F7 — Low — setuid/setgid/sticky bits pass the mode check

**Location:** Same block: only `0o100` / `0o111` are tested.

**Failure mode:** A `100755` file on disk as `06755` (or a `100644` file as `04644`) verifies OK. Git never creates these bits, so their presence means the checkout was altered.

**Fix:** Add `if unix_mode & 0o7000 != 0 { mode_ok = false }`, with a test.

### F8 — Low — `is_root_git_admin` can whitelist a second, distinct root entry

**Location:** `src/checkout.rs`, `is_root_git_admin`.

**Failure mode:**
- **Unix, linked worktree or `--separate-git-dir`** (`.git` is a regular file): a hard link `.GIT` to `.git` has the same dev/ino and is silently skipped on a case-sensitive filesystem.
- **Windows:** `fs::canonicalize` follows links, so a `.GIT` junction or symlink to `.git` in a case-sensitive directory compares equal and is skipped.

The content is only an alias of `.git`, so impact is small. It does break the "no unexpected entries" guarantee and escapes the planted `.GIT` control.

**Fix:** In `read_disk_dir`, skip at most one admin entry. If the listing contains an exact `.git`, never skip a case variant. On non-Unix, also require `symlink_metadata(entry_path)` to be a non-symlink.

### F9 — Low — Documentation and release mismatches

- **`README.md`:** the new paragraph is inserted between the `verify tag` sentence and "This also works for a tag with a plain name…". "This" now reads as referring to `verify checkout`. Move the new paragraph below that sentence.
- **`src/help.rs` `about`:** omits behaviours that fail by default: non-empty submodules, special files, any untracked file such as `.DS_Store`, sparse checkouts, and `core.symlinks=false` / `core.autocrlf=true` (the Git for Windows defaults). Add one sentence so users do not read these as bugs.
- **Version:** no `Cargo.toml` / `Cargo.lock` bump appears in this delta while the CHANGELOG says 6.1.0. Confirm it is in another partition, otherwise `--version` reports 6.0.0.

---

## Needs confirmation outside this partition

- **C1 — Cache provenance (potentially High).** `Verifier::file_digest` reads `self.cache`, and the doc on `computed()` says some digests are "taken from an earlier hook". If any persisted or imported blob digest can be served in step 2 without being re-derived from blob bytes in this process, a poisoned cache entry would let altered disk bytes match. Defensive fix: have the walk recompute directory digests bottom-up from on-disk file digests and compare the root to the verified `files_digest`, instead of trusting per-OID lookups.
- **C2 — `--tree-only` with a digest-bearing tag.** `peeled.check(&mut verifier, Scope::Tree)` — confirm that a commit-scope digest stated by a tag name or body is either verified or refused, not skipped. No test covers a forged `v9+b3-…` tag with `--tree-only`; add one expecting exit 2.
- **C3 — Duplicate-ID coverage.** Confirm that `src/copies.rs` checks run for the `verifier.digest(.., Scope::Tree, ..)` path and for objects read only in step 2 (`read_object` on trees and symlink blobs). Nothing in this diff invokes them explicitly.
- **C4 — Linked-worktree test gaps.** The test uses `worktree add --detach … HEAD`, the same commit as the main worktree, so it cannot detect `HEAD` resolving against the common dir. Add a worktree on a different commit. Also add a linked worktree of a bare repository: if `self.git_dir` is the common dir, `is_bare()` returns true and the command refuses.
- **C5 — Depth limit.** `frame.depth >= MAX_TREE_DEPTH` must match the canonical walker's bound exactly, or a commit that verifies in step 1 fails in step 2 by one level.
- **C6 — `rev` passthrough.** Confirm `rev_parse` / `resolve_full_refname` pass `--end-of-options` (or equivalent) for an operand starting with `-`.

---

## Checked and found sound (subject to the confirmations above)

- **Path handling:** disk paths come only from `read_dir` names, so tree names like `..`, `a/b` or `NUL` cannot steer access.
- **Traversal:** the walk is iterative with a depth cap, and extra directories are never descended.
- **Special files:** FIFOs and devices are classified by `lstat` and not opened, except in the race in F2.
- **Read loop:** the `EINTR` retry is correct.
- **Output:** mismatch lines are capped at 200 and each is sanitised; `rev` and submodule paths are sanitised.
- **Exit codes:** `ChainError` from `file_digest` propagates ahead of the exit-1 mismatch summary.
- **Commit binding:** the same `peeled.oid` is used for verification and for the tree walk.
- **Controls:** the planted strings in `tools/controls.py` match the source text exactly, including indentation.