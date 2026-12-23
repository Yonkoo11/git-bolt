**Verdict: not a PASS.** I found nine concrete defects in this partition by reading the source; nothing was compiled or run. C-01 and C-02 depend partly on code outside this partition (`git.rs`, `tag.rs`, `hooks.rs`, `copies.rs`, `main.rs`), and I say where.

---

### C-01 — High — `verify checkout` never reaches the duplicate-ID check or the collision-proof path

**Location:** `src/checkout.rs::verify_checkout` (step 1) and `src/commands.rs::verify_checkout`:
```rust
let report = run_verify_checkout(&mut open()?, rev, &opts)?;
```

**Failure mode:**
1. `verify_checkout` does not call `hooks::check_revision` (which `check` uses). It rebuilds the pipeline by hand: `Verifier::new` → `peel` → `Verifier::report` → `Stated::check`.
2. Nothing in `checkout.rs` or in `Verifier::report`/`commit`/`digest` references `crate::copies`.
3. Nothing calls `evidence::keep_objects_of`, and only `evidence` can build `FailureKind::CollisionProof`. `migrate` wraps its errors in `keep_objects_of`; this command does not.
4. The repo is a temporary (`&mut open()?`) dropped before the error returns, so no caller can upgrade the error afterwards.
5. Result: a repository holding two unequal copies of one ID (pack + loose, MIDX, alternate) gets `OK`, or exit 1/2 where the release notes promise 2/4. Exit 4 looks unreachable from this command.

**Caveat:** if `GitRepo::read_object` or `tag::peel` performs the copies check internally, this reduces to the missing evidence path only.

**Fix:**
- Route step 1 through the same function `check` uses, returning the verified report and peeled commit, so the two commands cannot drift.
- Bind the repo to a local and wrap the result: `.map_err(|e| keep_objects_of(&mut repo, e))`.
- Add an integration test: unequal duplicate in pack + loose → `verify checkout` exits 2 or 4, never 0 or 1.

---

### C-02 — High — the tree compared on disk comes from unauthenticated re-reads

**Location:** `src/checkout.rs`
```rust
let (kind, raw_commit) = verifier.repo.read_object(&peeled.oid)...;   // after step 1
let (tree_oid, _) = parse_commit(&raw_commit, ...)?;
...
let (kind, raw_tree) = self.verifier.repo.read_object(&frame.tree)...; // walk()
...
let (kind, expected) = self.verifier.repo.read_object(&oid)...;        // symlink blob
```

**Failure mode:**
1. Step 1 computes BLAKE3 digests from one read of the commit and trees.
2. Step 2 reads the same Git IDs again and trusts the bytes; they are never re-hashed or compared with `verifier.cache`.
3. If the second read differs (a second copy under the same ID, an alternate, or `.git/objects` changing mid-run), the walk compares the checkout against a tree whose names, modes and child IDs were never verified.
4. Child blobs not already cached are then hashed fresh by `file_digest`, so they "match".
5. Outcome: `OK` printed with the digest of tree A for a checkout that equals tree B. This is the "one Git ID, two objects" case the tool exists to catch.
6. Where the divergence is noticed (`kind != ObjKind::Tree`, `kind != ObjKind::Commit`, `kind != Blob`), it is reported as `BoltError::policy` (exit 1). It is really a `SeenTwice` condition (exit 2).

`chain/held.rs` already re-checks re-read commits in the history walk; this walk bypasses that.

**Fix:**
- Take `tree_oid` from the verifier, not from a new read (e.g. have `report()`/`digest()` return the tree OID parsed from the hashed bytes).
- For each `raw_tree`, recompute its digest from these bytes plus cached child digests and compare with the cached digest. On difference return `ChainError` of kind `SeenTwice` with `.about(oid)`.
- For symlinks, require `hash_file(&expected) == self.verifier.file_digest(&oid)?` before comparing the target.
- Turn the three "is a X, where there has to be…" errors into `seen_twice`.

---

### C-03 — Medium — unbounded read of on-disk files causes a practical hang

**Location:** `check_entry` → `hash_reader(&mut file)`. The whole file is hashed before any size comparison; `object_info` is consulted only after a digest mismatch.

**Failure mode:**
1. A tracked 1 KB file is replaced by a sparse file (`truncate -s 8E f` on XFS, 16 TiB on ext4; also possible via tarball or CI cache).
2. `lstat` says regular file, so it is opened and read to EOF.
3. The run takes hours to effectively forever instead of reporting "content differs". A file being appended to has the same effect.

**Fix:** before hashing, fetch the expected length and compare it with `fmeta.len()`:
```rust
let want = self.verifier.repo.object_info(&oid).map_err(BoltError::from)?.1;
if fmeta.len() != want { note_mismatch("content differs (N bytes in checkout, M in commit)"); /* skip hashing */ }
let (disk_len, disk_digest) = hash_reader(&mut (&mut file).take(want + 1))?;
```
Treat `disk_len != want` as a mismatch.

---

### C-04 — Medium — executable-bit check fails clean checkouts where `core.fileMode=false`

**Location:** `check_entry`
```rust
let mode_ok = if want_exec { (unix_mode & 0o100) != 0 } else { (unix_mode & 0o111) == 0 };
```

**Failure mode:**
1. On vfat/exFAT, CIFS/SMB, WSL `/mnt/c` and Docker Desktop bind mounts, every file stats as 0755 or 0777.
2. Git sets `core.fileMode=false` there and `git status` is clean.
3. Every `100644` file is reported as "mode differs". The first 200 lines drown any real difference and the command is unusable on those mounts.
4. Separately, the non-exec test is stricter than Git, which looks only at `S_IXUSR`. A file at 0654 is `100644` to Git but fails here.

**Fix:**
- Use Git's rule both ways: `((unix_mode & 0o100) != 0) == want_exec`.
- Do not silently trust config. Either add an explicit `--ignore-filemode` flag, or when `core.fileMode=false` skip the comparison and print `NOT CHECKED executable bits (core.fileMode=false)`.
- Document the behaviour in the help text.

---

### C-05 — Medium — race-prone path-based access: FIFO hang, symlink following, out-of-tree reads

**Location:** `check_entry` (`fs::symlink_metadata` → `File::open`), `same_regular_file`, `read_disk_dir`, and the submodule `fs::read_dir`.

**Failure modes** (concurrent writer in the checkout, e.g. a build step or lower-privileged user while verify runs in CI):
- **FIFO hang (Unix):** the file is swapped for a FIFO between `lstat` and `File::open`. Plain `O_RDONLY` blocks forever. The "FIFOs without opening them" guarantee holds only without a race.
- **Symlink follow (Windows):** `same_regular_file` is `true` for any regular file on non-Unix. A file swapped for a symlink to `C:\secret` is opened and hashed; the message `content differs (N bytes…)` leaks its size and gives an equality oracle.
- **Directory swap (all platforms):** a directory that passed `lstat` in `check_entry` is read later with `fs::read_dir(&frame.dir)`, which follows symlinks. Swapping it (or any parent component) makes the walk enumerate and hash outside the checkout.
- **Root:** `fs::metadata(&root)` follows a symlink at the root itself.

**Fix:**
- Unix: open with `OpenOptionsExt::custom_flags(O_NOFOLLOW | O_NONBLOCK)`. These constants differ by architecture (Linux aarch64/arm vs x86), so do not hard-code one value; gate per target or add a vetted constants dependency. Keep the dev/ino check.
- Windows: open with `custom_flags(FILE_FLAG_OPEN_REPARSE_POINT /*0x0020_0000*/)` and reject if `file.metadata()` is not a plain file.
- Directories: record dev/ino in `check_entry`, re-`lstat` after `read_dir` and fail on change. This narrows the window but does not close it; a full fix needs an `openat`-style walk. Document the residual.
- Use `symlink_metadata` for the root.

---

### C-06 — Low/Medium — the OK line does not say which directory was verified

**Location:** `checkout.rs` (`let root = repo.work_tree()`) and `commands.rs` (`"git-bolt verify checkout: OK ({}, commit {})"`).

**Failure mode:**
1. `core.worktree`, `GIT_WORK_TREE` or `GIT_DIR` point the repository at another directory, for example a pristine copy.
2. The user or CI job runs the command inside a tampered directory.
3. The walk verifies the other directory and prints `OK` with no path. A root-level `.git` entry in whatever directory is used is also skipped unconditionally.

**Fix:**
- Print the canonical root: `checkout: <show_path(root)>`.
- Fail with exit 1 when the current directory is not inside `root`, unless an explicit option overrides.
- Skip root `.git` only when it is this repository's own git dir or gitfile; otherwise report it as unexpected.

---

### C-07 — Low — exact-byte name matching fails clean checkouts on normalising or case-folding filesystems

**Location:** `take_disk_entry` (`on_disk.remove(tree_name(name)?)`).

**Failure mode:**
- **HFS+ and some SMB/NFS exports:** `readdir` returns NFD. A tree entry `é` (NFC) is not found, giving `missing file` plus `unexpected regular file` on a clean checkout.
- **macOS/Windows with `core.ignorecase=true`:** after a case-only rename in history (`Docs/` → `docs/`), Git leaves the old on-disk case and `git status` is clean. The command reports `docs: missing directory` and `Docs: unexpected directory`.

**Fix:** on an exact miss, `lstat(dir.join(name))`. If it resolves, find the single unconsumed `on_disk` entry with the same dev/ino (Unix) or canonical path (Windows) and consume it one-to-one. Then either accept it under an explicit `--fold-names` option, or report one clear line: `name differs only by case/normalisation (disk "Docs", commit "docs")`.

---

### C-08 — Low — in a shallow clone, the default mode silently degrades to tree-only

**Location:** `checkout.rs` (`(report.verified.digest, report.files)`) and `commands.rs` (`if let Some(digest) … else println!("  files:   …")`).

**Failure mode:**
1. No `--tree-only`, no `--strict`, no `--expect`, in a shallow clone (CI default `fetch-depth: 1`).
2. `verified.digest` is `None` and `verified.missing` is `Some`.
3. The command still prints `OK`; the only signal is the label `files:` instead of `digest:`. A script reading exit 0 believes commit and history were verified.
4. `report.submodules` and `report.other_stamps` are also dropped.

**Fix:** carry `missing` in `CheckoutReport` and print `history: NOT VERIFIED (shallow clone; missing before <oid>)`. Consider requiring `--tree-only` explicitly in that state. Print the usual note for gitlinks and other stamps.

---

### C-09 — Low — help text does not state the exit-code contract or the unlisted failure causes

**Location:** `src/help.rs`, `verify checkout` entry (`more` is empty) and `EXIT_CODES`.

**Failure mode:**
- `EXIT_CODES` says "2 something is not what was recorded or stated". A checkout that differs from the stated commit exits 1, so CI gating on `== 2` for tampering misses it.
- The help does not mention failures on a nested `.git`, special files, non-empty submodules, or `core.symlinks=false` checkouts. It also does not say that tag signatures are not checked (unlike `verify tag`).

**Fix:** add a `more:` text such as: "A checkout that differs exits 1; exit 2 and 4 are only about the commit itself. Also fails on special files, nested .git directories and non-empty submodules. Tag signatures are not checked here; use `git bolt verify tag`."

---

### Things I could not confirm from this partition

- **`text::sanitize_for_tty`:** must escape `\n` and `\r`. `note_mismatch` relies on it for whole lines; a file named `x\n  ... and 0 more` would otherwise forge report lines.
- **`GitRepo::rev_parse` / `resolve_full_refname`:** `verify checkout -- --something` passes an operand starting with `-` straight through. Both need `--verify --end-of-options` or equivalent, and any echoed `rev` or Git stderr in their errors must be sanitised.
- **`MAX_TREE_DEPTH`:** `walk` rejects `frame.depth >= MAX_TREE_DEPTH`. If `tree_digest` uses a different convention, a tree at the limit verifies in step 1 and then fails in step 2.

Not covered by the comparison at all: NTFS alternate data streams, macOS xattrs and resource forks, and setuid/setgid or world-writable bits.

I found no defects in `cli.rs` option parsing, the usage/option table for `verify checkout`, the 110-column help limit, the `Args::values` assertion against every `has`/`value` call in `commands.rs`, `error.rs` ranking and exit mapping, `hash_reader`'s `EINTR` handling, or the walk's path construction (disk paths come only from `read_dir` entries, so tree names such as `..` or `a/b` cannot escape and fail closed as "missing").