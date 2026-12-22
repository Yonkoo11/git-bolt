I found two mistakes in the reviewed files (`src/tag.rs` and `src/evidence.rs`). I found no mistakes in `src/error.rs`.

---

### 1. Tag-of-a-tag chains bypass the `tag` name check in `peel`

- **Where:** `src/tag.rs`, `peel`, lines 131–139.
- **How it happens:**
  In `peel`:
  ```rust
  for (depth, (states_digest, tag)) in path.tags.iter().enumerate() {
      if !states_digest && in_name.is_none() {
          continue;
      }
      let tag = tag.as_ref().map_err(|why| blame(BoltError::policy(why)))?;
      if depth == 0 && refname.strip_prefix("refs/tags/").is_some_and(|name| name != tag.inner_name) {
          return Err(blame(BoltError::policy(format!("tag rename mismatch: the tag object names {:?}", sanitize_for_tty(&tag.inner_name)))));
      }
      stated.extend(tag.files.map(|digest| Stated { by: By::Tag, scope: Scope::Tree, digest }));
      stated.extend(tag.commit.map(|digest| Stated { by: By::Tag, scope: Scope::Commit, digest }));
  }
  ```
  Suppose `refs/tags/v2.0` (so `in_name` is `None`) points to an annotated tag `A` (`depth == 0`) that has no `Bolt-Tree:` / `Bolt-Commit:` lines (`states_digest == false`) and has `tag v1.0` (or even a missing, duplicate, or non-UTF-8 `tag` header), and `A` points to an annotated tag `B` (`depth == 1`) that has `tag v1.0` and `Bolt-Commit: b3:<digest>` (`states_digest == true`), pointing to commit `C`:
  1. At `depth == 0`, `!states_digest && in_name.is_none()` is `true`, so the loop hits `continue`. Tag `A` is neither validated nor checked for `inner_name == "v2.0"`.
  2. At `depth == 1`, `states_digest` is `true`, so Tag `B`'s digest is added to `stated`, but `depth == 0` is `false`, so Tag `B`'s `inner_name` (`"v1.0"`) is not compared with `"v2.0"` either.
  3. `peel` returns `Ok` with Tag `B`'s stated digest and `signed = A.signed`.

  This violates `SPEC.md` §5.2 ("If a tag object or the name of its ref states a digest, the tag object has to have exactly one `tag` field, in UTF-8, and under `refs/tags/` this has to be the name of the ref. So nobody can present one release under the name of another.").
  - If a publisher creates a signed tag-of-a-tag (`A` signed with `tag v1.0` and no digest line, pointing to `B` with `Bolt-Commit:`/`Bolt-Tree:`), a server can rename `refs/tags/v1.0` to `refs/tags/v2.0`, and it will pass `verify_tag` (even with `--verify-sig`) and `find_signed_tag`.
  - Without `--verify-sig`, a server can wrap any tag `v1.0` that states a digest inside an unsigned outer tag `A` without a digest line (even with `tag v1.0` or a malformed `tag` header) and serve it as `refs/tags/v2.0`, bypassing `tag rename mismatch`.
  - Similarly, if `A` has `tag v2.0` (no digest) and points to `B` (`tag v1.0`, stating a digest), `B` states a digest while its `tag` field does not match the ref name `v2.0`, which `SPEC.md` §5.2 says must be refused.

- **What it means for a user:** `Medium` (allows presenting one release's tag under another ref name, including when `--verify-sig` is used if the outer tag is a signed tag-of-a-tag).
- **The smallest correction:** Check whether any digest is stated along the chain, and validate both the outermost tag (`depth == 0`) when any digest is stated and every tag object that states a digest:
  ```rust
  let any_stated = in_name.is_some() || path.tags.iter().any(|(states_digest, _)| *states_digest);
  for (depth, (states_digest, tag)) in path.tags.iter().enumerate() {
      if !states_digest && in_name.is_none() && !(depth == 0 && any_stated) {
          continue;
      }
      let tag = tag.as_ref().map_err(|why| blame(BoltError::policy(why)))?;
      if refname.strip_prefix("refs/tags/").is_some_and(|name| name != tag.inner_name) {
          return Err(blame(BoltError::policy(format!("tag rename mismatch: the tag object names {:?}", sanitize_for_tty(&tag.inner_name)))));
      }
      stated.extend(tag.files.map(|digest| Stated { by: By::Tag, scope: Scope::Tree, digest }));
      stated.extend(tag.commit.map(|digest| Stated { by: By::Tag, scope: Scope::Commit, digest }));
  }
  ```
- **How sure you are:** High.

---

### 2. `Evidence::find` misses cross-type collisions on starting objects and can fail early when comparing different kinds

- **Where:** `src/evidence.rs`, `below`, lines 382–395, and `Evidence::find`, line 357.
- **How it happens:**
  1. In `below`:
     ```rust
     for (kind, oid) in start.iter().filter(|(_, oid)| oid.format() == format) {
         let verified = match (verifier.repo.object_info(oid), kind) {
             (Err(e), _) if e.kind == StoreErrorKind::Missing => continue,
             (_, ObjKind::Commit) => verifier.commit(oid).map(drop),
             (_, kind) => verifier.hash_object(*kind, oid),
         };
         why = why.or(verified.err().filter(|e| e.kind != ChainErrorKind::Mismatch).map(|e| e.message));
     }
     ```
     `below` ignores the actual object kind returned by `verifier.repo.object_info(oid)` and uses the `kind` from `start` instead. If `oid` is `HEAD` of repository 0 (so `start` has `(ObjKind::Commit, oid)`) and is not already in `bolt-evidence/`, and in repository 1 the same `oid` is a `Blob` or `Tree` (a cross-type collision), `below` calls `verifier.commit(oid)` on repository 1. That fails with a type mismatch error, so `oid` is never added to `verifier.computed()`, never added to `different`, never saved, and never passed to `compare`. Instead of exiting with code 4 (`PROOF OF A HASH COLLISION`), `git bolt evidence find` exits with code 1.
     *(To confirm the exact field/tuple shape of `GitRepo::object_info`'s `Ok` value, `src/git.rs` would need to be seen.)*
  2. In `Evidence::find`, line 357:
     ```rust
     let is_same = kind != ObjKind::Blob && repo.read_object(&oid)? == earlier[n].1.read_object(&oid)?;
     ```
     When `kind != other_kind` (for example, `oid` is a `Blob` in `earlier[n]` and a `Tree` in `repo`), the two objects are already known to differ, yet `read_object` is called on both. If `earlier[n]`'s blob is larger than `read_object`'s size limit (64 MiB per `SPEC.md` §9 for non-file objects, whereas files have no limit), `?` aborts `find` before it can save or compare the objects. *(Confirming whether `GitRepo::read_object` enforces the 64 MiB limit requires `src/git.rs`.)*

- **What it means for a user:** `Low` (only affects cross-type hash collisions, though `evidence.rs` explicitly intends to prove them).
- **The smallest correction:**
  - In `below`, dispatch on the actual kind returned by `verifier.repo.object_info(oid)` rather than the `kind` from `start`:
    ```rust
    let verified = match verifier.repo.object_info(oid) {
        Err(e) if e.kind == StoreErrorKind::Missing => continue,
        Err(e) => {
            why = why.or(Some(e.message));
            continue;
        }
        Ok((ObjKind::Commit, _)) => verifier.commit(oid).map(drop),
        Ok((actual_kind, _)) => verifier.hash_object(actual_kind, oid),
    };
    ```
  - In `Evidence::find` line 357, short-circuit when `kind != other_kind`:
    ```rust
    let is_same = kind == other_kind && kind != ObjKind::Blob && repo.read_object(&oid)? == earlier[n].1.read_object(&oid)?;
    ```
- **How sure you are:** High for the logic in `below` and `find` (exact tuple destructuring of `object_info` and whether `read_object` caps size depend on `src/git.rs`).