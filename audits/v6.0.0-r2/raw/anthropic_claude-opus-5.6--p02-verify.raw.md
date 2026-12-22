I found three places where `git bolt verify` can report success without having looked at something. All are in `src/refs.rs`. The second I can follow to the end in the files shown. The first and third each depend on one file that is not shown. I found no mistake in `held.rs`, `cache.rs`, `parallel.rs`, `error.rs` or `text.rs` that I am sure enough of to report.

## 1. A digest stated for a ref that leads to a directory or file is dropped without comparison

**Where:** `src/refs.rs`, `verify_ref`:

```rust
if peeled.kind != ObjKind::Commit {
    verifier.hash_object(peeled.kind, &peeled.oid)...?;
    return Ok(None);
}
peeled.check(verifier, Scope::Commit).map_err(blame)?;
```

In `verify_refs`, `Ok(None) => continue` then also skips the digest count, the signature check and `bolt.missing`.

**How it happens:**
1. A server has the tag `v1.4.0+b3-kqkb...`, which leads to a commit.
2. The server points this tag at a tree or a blob instead, either directly or through a tag object with a `Bolt-Commit` line.
3. `peel` returns this object with its kind and `stated`.
4. `verify_ref` hashes the object and returns `Ok(None)`. It never reads `peeled.stated`.
5. The tag passes, although no commit has the stated digest. With `--verify-sig`, its signature is not checked either.

`git archive` and `git checkout <tag> -- .` accept a tag that leads to a tree, so the wrong files can be used.

**What I would have to see:** `peel` in `src/tag`. `resolve` in `check.rs` shows that `peel` can return an object that is not a commit. If `peel` already refuses such an object when a digest is stated for it, this is not a mistake. If the hooks use `verify_refs`, they are affected too.

**What it means for a user:** `High` if `peel` does not refuse it. `SECURITY.md` says that Git does not write a tag if a digest in it is wrong.

**The smallest correction:** at the start of the `!= Commit` branch, return an error if `peeled.stated` is not empty, for example "states a digest of a commit, but leads to a tree". Tags without a digest that lead to a tree or blob still pass.

**How sure I am:** certain that `verify_ref` drops the statements. About 65% that `peel` does not catch this first.

## 2. `bolt.missing` is never applied to `FETCH_HEAD`, because it counts as local work

**Where:** `src/refs.rs`, `is_local` (`!name.contains('/')`), together with `verify_repository`, which adds fetched objects under the name `"FETCH_HEAD"`, and `spared` in `verify_refs`.

**How it happens:**
1. In a repository that is not bare, set `bolt.missing=error`.
2. Run `git fetch <address> main`, where the last commit of `main` has no stamp. With a plain address, the commit is normally named only in `FETCH_HEAD`.
3. Run `git bolt verify`.
4. `verify_repository` passes `("FETCH_HEAD", oid)` with `from_elsewhere: false`. The name has no `/`, so `is_local` returns true and `spared` is true.
5. The loop continues before it looks at `rules.missing`. If nothing else is wrong, the command succeeds, without an error or a warning. With `bolt.missing=warn`, the warning is missing in the same way.

The comment on `is_local` says that it covers refs "for work that is done here". `FETCH_HEAD` is the opposite. The limit accepted in `SECURITY.md` is about hooks and local branches, not about this.

**What it means for a user:** `Low`. Digests, stamps that exist and the Notebook are still compared. Only the demand for a stamp is passed over, just when somebody may want to check a fetch before merging it.

**The smallest correction:** in `is_local`, use `(!name.contains('/') && name != "FETCH_HEAD")`.

**How sure I am:** about 90%. The path is completely visible. The rest is whether you intended this exception.

## 3. In a shallow clone, the check of old stamps can be skipped without a word

**Where:** `src/refs.rs`, `verify_repository`, the `options.old_stamps` block:

```rust
Err(e) if !e.is_incomplete() => wrong.push(...),
_ => {}
```

**How it happens:**
1. Make a shallow clone of a repository whose commits have stamps from `git-bolt` 1 or 2.
2. Verify it with `old_stamps` and `allow_shallow` set.
3. `verifier.digest(&tip, Scope::Commit, Format::H1)` returns `ChainErrorKind::Shallow`. The test `where_history_is_missing_there_is_a_digest_of_the_files_alone` confirms this for H1.
4. `is_incomplete()` is true, so the error is discarded. No warning is added, and `Report` has no field that could tell the caller.
5. The result is a normal success, although the comment above the call says that only a returned digest shows that all these stamps are right.

**What I would have to see:** `src/chain/legacy.rs`. If it goes through parents first and stops at the cut, as seems likely, the old stamps of the commits above the cut are never compared, not even their statements about files. If it compares what it can before it returns `Shallow`, only the missing message remains.

**What it means for a user:** `Medium` if the stamps are not compared, otherwise `Low`. Somebody who asked for this check is told that all is well.

**The smallest correction:** for an incomplete error, call `warnings.add(...)` with the ref and "its old stamps could not all be verified, because a part of the history is missing". Comparing the statements about files even without the history would be better, but is a larger change.

**How sure I am:** about 95% that the error is discarded without a message. About 65% that wrong old stamps are passed over because of it.