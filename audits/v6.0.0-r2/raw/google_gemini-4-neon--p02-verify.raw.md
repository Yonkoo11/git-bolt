I found two mistakes in `p02-verify`, both in `src/refs.rs`. The rest of the shown files (`src/chain/*`, `src/hooks/check.rs`, `src/text.rs`) look solid.

---

### 1. Stated digests (and `--verify-sig`) on a ref or tag that points to a tree or blob are skipped

- **Where:** `src/refs.rs`, `verify_ref`, lines 103–112 (and its caller `verify_refs`, lines 124–137).
- **How it happens:**
  1. A ref or tag states a digest in its name (for example `refs/tags/v1.4.0+b3-kqkb...`) or in an annotated tag message (`Bolt-Commit` / `Bolt-Tree`), but points to a **tree** or **blob** instead of a commit.
  2. `verify_ref` calls `peel(verifier, name, oid)?`.
  3. On lines 106–109:
     ```rust
     if peeled.kind != ObjKind::Commit {
         verifier.hash_object(peeled.kind, &peeled.oid).map_err(|e| blame(e.into()))?;
         return Ok(None);
     }
     ```
     It hashes the tree or blob and returns `Ok(None)` **before** line 110 calls `peeled.check(verifier, Scope::Commit)`.
  4. In `verify_refs`, `Ok(None) => continue` (line 126) also skips the `rules.signatures` check (`--verify-sig`).
  5. As a result, `git bolt verify` and hooks that go through `verify_refs` accept the tag without checking its stated digest or its signature.
  - **Part not shown:** `peel` (in `src/tag`) is not shown. I would need to see `peel` to confirm whether it already rejects `!peeled.stated.is_empty()` when `peeled.kind != ObjKind::Commit`. If `peel` does not reject that case, this bypasses tag digest verification.
- **What it means for a user:** `High` (if `peel` does not already reject it: a server can make a tag with a stated digest point to a tree or blob and have it accepted by `verify` and hooks without error).
- **The smallest correction:** Move `peeled.check(verifier, Scope::Commit).map_err(blame)?;` above `if peeled.kind != ObjKind::Commit`:
  ```rust
  fn verify_ref(verifier: &mut Verifier<'_>, name: &str, oid: &GitOid) -> Result<Option<(Verified, Vec<Stated>)>, BoltError> {
      let peeled = peel(verifier, name, oid)?;
      let blame = |e: BoltError| e.prefix(format_args!("ref {}", sanitize_for_tty(name)));
      peeled.check(verifier, Scope::Commit).map_err(blame)?;
      if peeled.kind != ObjKind::Commit {
          verifier.hash_object(peeled.kind, &peeled.oid).map_err(|e| blame(e.into()))?;
          return Ok(None);
      }
      let commit = verifier.commit(&peeled.oid).map_err(|e| blame(e.into()))?;
      Ok(Some((commit, peeled.stated)))
  }
  ```
  When `peeled.stated` is empty (a normal tag pointing to a blob or tree), `peeled.check` is a no-op; when it is non-empty, `peeled.check` fails with `NotACommit`.
- **How sure you are:** High about the logic in `verify_ref`; conditional on `src/tag::peel` not already returning an error for stated digests on non-commit targets.

---

### 2. `FETCH_HEAD` is treated as a local ref and spared from `bolt.missing`

- **Where:** `src/refs.rs`, `is_local`, lines 63–67, used by `verify_refs` (line 138) when called from `verify_repository` (lines 200–203).
- **How it happens:**
  1. In a non-bare repository with `bolt.missing = error` or `bolt.missing = warn`, a user fetches an unstamped commit without creating a remote-tracking ref (for example `git fetch <url> <branch>`, which records it only in `.git/FETCH_HEAD`) and runs `git bolt verify`.
  2. `verify_repository` adds every object in `FETCH_HEAD` to `refs` under the name `"FETCH_HEAD"` (line 201) and calls `verify_refs` with `rules.from_elsewhere = false` (line 202).
  3. In `verify_refs`, line 138 computes:
     ```rust
     let spared = name == INDEX_REF || !rules.from_elsewhere && !verifier.repo.is_bare && is_local(name);
     ```
  4. `is_local` returns `true` whenever `!name.contains('/')` (intended for `HEAD`, `ORIG_HEAD`, etc.). Because `"FETCH_HEAD"` contains no `'/'`, `is_local("FETCH_HEAD")` returns `true`, so `FETCH_HEAD` is spared from `bolt.missing` in non-bare clones (while in bare clones it is checked).
- **What it means for a user:** `Medium` — `bolt.missing = error` / `warn` silently passes over unstamped commits in `FETCH_HEAD` during `git bolt verify` in non-bare repositories.
- **The smallest correction:** Exclude `"FETCH_HEAD"` in `is_local`:
  ```rust
  fn is_local(name: &str) -> bool {
      let start = ["refs/heads/", "refs/notes/", "refs/bisect/", "refs/rewritten/", "refs/jj/"];
      // Those like `HEAD` and `ORIG_HEAD` have no `/`.
      name != "FETCH_HEAD" && (name == "refs/stash" || !name.contains('/') || start.iter().any(|start| name.starts_with(start)))
  }
  ```
- **How sure you are:** Certain.