I found no case in these files where a wrong digest is reported as right. I found two certain mistakes of low weight, one behaviour you should decide on, and one possible gap that I cannot confirm without `src/tag.rs`. Nothing was compiled or run; this is from reading the files.

## 1. `git bolt check` names the wrong versions for the old digest formats

- **Where:** `src/hooks/check.rs`, `compared()`, the `formats` array: `(Format::V3, ", by the rules of git-bolt 5"), (Format::H1, ", by the rules of git-bolt 1 to 4")`.
- **How it happens:** Run `git bolt check <rev>` where a tag or `--expect` states a digest in an old format. The `compared:` line then says `right, by the rules of git-bolt 5` for V3 and `... 1 to 4` for H1. Two other shown places say otherwise:
  - The test comment in `src/chain/verify.rs` (`digests_of_different_formats_are_not_mixed_up`) says the `bolt-links blake3-v3` line was written by versions 3 to 5 and is hashed by versions 1 and 2.
  - `Options::old_stamps` in `src/refs.rs` ("the stamps that `git-bolt` 1 and 2 wrote") is verified with `Format::H1`.
  
  So V3 belongs to versions 3 to 5 and H1 to versions 1 and 2. Versions 3 and 4 are put with the wrong format.
- **What it means for a user:** Low. The comparison itself is right; only the text is wrong. Someone checking a release made with version 3 or 4 is told the wrong rule set.
- **Smallest correction:** Change the two strings to `", by the rules of git-bolt 3 to 5"` and `", by the rules of git-bolt 1 and 2"`.
- **How sure:** Certain that the shown files contradict each other. Fairly sure that `check.rs` is the wrong side; `digest.rs` or `legacy.rs` would settle it.

## 2. `git bolt verify` drops the `bolt.missing = warn` warnings when it fails

- **Where:** `src/refs.rs`, `verify_repository()`. `warnings.print()` is reached only on the success path.
- **How it happens:** Set `bolt.missing = warn`. The warnings are collected but never printed if the function leaves early. The early exits are `BoltError::all(wrong)?`, `Writer::open(..)?`, `writer.record(..)?`, `different.into_result(repo)?` and the `own_files` return for a damaged Notebook. The last one matters most. It is exit code 3, where the message says "Everything in the repository was verified, and recorded in the new one". The user has no reason to run it again, and never sees which refs lead to commits without a stamp.
- **What it means for a user:** Low.
- **Smallest correction:** Call `warnings.print()` right after `verify_refs` returns, before any early return.
- **How sure:** Certain of the behaviour.

## 3. `git bolt verify` treats `FETCH_HEAD` as local work

- **Where:** `src/refs.rs`, `is_local()` (`!name.contains('/')`), with `verify_repository()` (which names the entries `"FETCH_HEAD"` and sets `from_elsewhere: false`), and `spared` in `verify_refs()`.
- **How it happens:** Set `bolt.missing = error` in a non-bare clone. Run `git fetch <address> topic`, which writes only `FETCH_HEAD`. Then run `git bolt verify`. The fetched commit has no stamp. Because `"FETCH_HEAD"` has no `/`, it is spared, and the run succeeds without an error or warning. The same commit under `refs/remotes/...` would be refused.
- **What it means for a user:** Low. Digests, stamps and the Notebook are still checked for these commits; only the `bolt.missing` rule is skipped. But the doc comment of `is_local` says it is for "work that is done here", and `FETCH_HEAD` is the one name that always comes from elsewhere.
- **Smallest correction:** In `is_local`, add `name != "FETCH_HEAD" &&` in front of the existing condition.
- **How sure:** Certain of the behaviour. About even on whether you intended it; `SECURITY.md` accepts this only for local branches in the hooks.

## 4. A digest stated by a tag may be passed over when the tag leads to a directory or file

- **Where:** `src/refs.rs`, `verify_ref()` (the `if peeled.kind != ObjKind::Commit` branch) and `verify_refs()` (`Ok(None) => continue`).
- **How it happens:** A tag such as `refs/tags/v1.4.0+b3-kqkb...`, or an annotated tag with `Bolt-Commit` or `Bolt-Tree`, points to a tree or blob. `verify_ref` hashes the object and returns `Ok(None)` before `peeled.check(...)`. `verify_refs` then continues before the signature rule. So the stated digest is never compared, and `--verify-sig` does not ask for a signature. The ref still counts in `refs`, and nothing is reported.
- **What I could not follow:** I would have to see `peel` and `Peeled::check` in `src/tag.rs`. If `peel` already refuses a stated digest on a non-commit, this is not a mistake. `resolve()` in `check.rs` does its own kind check after `peel`, which suggests `peel` returns such targets normally.
- **What it means for a user:** Medium, if confirmed. A server could move such a tag to a tree. The hook would let it through, and `git archive <tag>` would use files that nothing was compared with.
- **Smallest correction:** In `verify_ref`, return an error when `peeled.kind != ObjKind::Commit` and `peeled.stated` is not empty.
- **How sure:** Certain of what `refs.rs` does. Not sure it gets that far; this depends on `tag.rs`.

## Checked and found correct

- **`held.rs`:** the `let_go` and `bytes` accounting holds through `push`, `top` and `pop` in the order the walk calls them.
- **`verify.rs`:** the walk detects cycles, handles the same parent twice, and handles shallow cuts. The `failed` cache marks only commits that have the faulty commit in their history.
- **`parallel.rs`:** the request sizes fit the pipe (48 × 74 + 6 = 3558 bytes, under 4 KiB). A Git without `--batch-command` falls back to the walk. The waiting and ready logic for directories ends and does not count twice. `hash_dir` applies the kind, order and depth checks before a digest reaches the cache.
- **`text.rs`:** `json_string` and `count` do what they say.