I reviewed `src/pins/workflow.rs`, `src/pins/policy.rs`, `src/pins/mod.rs`, and `src/index.rs` against `SPEC.md` and `SECURITY.md`.

In `src/pins/workflow.rs`, I did not find a way to slip a `uses:` past `scan_workflow` that YamlDotNet 5.3 would accept. I found four smaller issues in `src/index.rs` and `src/pins/workflow.rs`.

---

### 1. `index::lookup` can silently drop a Notebook mismatch (exit code 2) when another candidate matches

- **Where:** `src/index.rs`, `lookup`, lines 233–247 (and `fetch`, line 328).
- **How it happens:**
  1. `lookup` collects matching entries from the Notebook (`recorded = true`) followed by entries from `refs/bolt/index` (`recorded = false`).
  2. Suppose a repository has a commit `A` recorded in the Notebook under digest `D` whose stored bytes now disagree with the Notebook (e.g., damaged object or tampering), and also has a second commit `B` that matches the query (either a second commit with the same digest `D`, such as one differing only in `gpgsig`, or another commit sharing the same 8+ character prefix for a prefix query).
  3. On `A`, `check(&mut verifier, &row, true)` returns `Err(BoltError::notebook_record(...))` (exit code 2). Line 239 stores it in `refused` via `refused.get_or_insert(e)` and continues the loop.
  4. On `B`, `check` returns `Ok(())`, setting `right = Some(B)`.
  5. Line 244 (`right.map(|row| row.oid).ok_or_else(...)`) returns `Ok(B.oid)` and discards the exit-code-2 Notebook error in `refused`.
  6. A related case occurs when no candidate succeeds: if an earlier candidate fails with a policy/index error (exit code 1) and a later candidate fails inside `verifier.digest` with a Notebook or stamp mismatch (exit code 2), `refused.get_or_insert(e)` keeps the first (exit code 1) error and drops the exit-code-2 error, contrary to `SPEC.md §8` ("exits with 4 before 2, 2 before 3, and 3 before 1"). The same `refused.get_or_insert(e)` pattern is in `fetch` on line 328.
- **What it means for a user:** `Medium`. A Notebook mismatch on a commit in the repository can be hidden instead of raising the exit-code-2 alarm, or downgraded to exit code 1.
- **The smallest correction:** In `lookup`, do not ignore a failed `recorded == true` check (return `Err(e)` or collect all errors and fail if any exit-code-2/3/4 error was seen, even when `right` is `Some`). When no candidate succeeds in `lookup` or `fetch`, combine the errors with `BoltError::all` (or keep the highest-precedence error) instead of `refused.get_or_insert(e)`.
- **How sure you are:** High. The control flow in `lookup` and `check` is completely visible in `src/index.rs`.

---

### 2. `index::decode_shard` does not enforce the 64 MiB shard size limit

- **Where:** `src/index.rs`, `decode_shard`, lines 76–92 (called from `hints` at line 206 and `encode_shard` at line 71).
- **How it happens:** `SPEC.md §6` states for index shard files: *"a file has at most 64 MiB. A reader refuses a file that is different in any way."* `Remote::hints` (line 301) caps the `git cat-file blob` output at `MAX_METADATA_OBJECT_BYTES`, but `decode_shard` itself does not check `raw.len() > MAX_METADATA_OBJECT_BYTES`. For local `hints()` (line 205), it calls `repo.read_object(&file)?`; I would need to see `GitRepo::read_object` (not shown) to know whether it already caps blob reads at 64 MiB (given `SPEC.md §9` specifies no limit for ordinary files/blobs). Even if `read_object` does, `pub fn decode_shard` and `encode_shard` do not enforce the limit directly.
- **What it means for a user:** `Low`. A crafted local index shard over 64 MiB could be accepted instead of refused (and `encode_shard` would not refuse to produce one).
- **The smallest correction:** At the start of `decode_shard`, reject `raw.len() > MAX_METADATA_OBJECT_BYTES`.
- **How sure you are:** High for `decode_shard`/`encode_shard`; medium for local `hints()` pending `GitRepo::read_object`.

---

### 3. `index::Remote::hints` omits `--` before `remote.origin.url` in `git config`

- **Where:** `src/index.rs`, `Remote::hints`, line 290.
- **How it happens:** `run(&["config", "remote.origin.url", &self.url], SMALL)?;` passes `&self.url` without `--`. If the user runs `git bolt index fetch` against a local repository path starting with `-` (e.g., `-repo`), `git config` parses `&self.url` as a flag and fails with `unknown switch`, whereas `Remote::find` (line 271) and `Remote::fetch` (line 306) both use `--`.
- **What it means for a user:** `Low`. Fetching an index from a local path whose name starts with `-` fails unnecessarily.
- **The smallest correction:** Change line 290 to `run(&["config", "--", "remote.origin.url", &self.url], SMALL)?;`.
- **How sure you are:** High.

---

### 4. `workflow::first_files` checks `refuse_symlink` on `.github/workflows` but not on `.github`

- **Where:** `src/pins/workflow.rs`, `first_files`, lines 394–396.
- **How it happens:** `first_files` does:
  ```rust
  let dir = top.join(".github").join("workflows");
  refuse_symlink(&dir)?;
  ```
  If `.github` itself is a symlink (for instance in an untrusted checkout or PR pointing outside the repository), `refuse_symlink(&dir)` only checks the `workflows` leaf component (assuming `refuse_symlink` checks `fs::symlink_metadata` on its single path argument; I would need to see `src/fsutil.rs` to be 100% certain). In that case, `first_files` would traverse `.github` and read workflow files from outside `top`, unlike `local_files`, which verifies `starts_with(top)` after canonicalizing.
- **What it means for a user:** `Low`. A symlinked `.github` directory could cause `actions_used` to scan files outside the checkout instead of refusing it.
- **The smallest correction:** Add `refuse_symlink(&top.join(".github"))?;` before `refuse_symlink(&dir)?;` (and only if `.github` exists, matching `refuse_symlink`'s behavior on missing paths).
- **How sure you are:** Medium-high (would need to see `refuse_symlink` in `src/fsutil.rs` to confirm it only inspects the final path component).