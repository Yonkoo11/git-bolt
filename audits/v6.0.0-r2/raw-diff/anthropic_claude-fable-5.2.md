# Review of `src/copies.rs` and the `5fc4852..bcaffe9` `src/` diff

I found no way to get two different objects under one ID past detection for any store that `git index-pack` can produce. The confirmed problems are denial of service, a downgrade of exit 2/4 to exit 1, and blind spots that need local file placement. Nothing was compiled or run; this is from reading the code, and claims about Git's behaviour are from memory of its source.

## `src/copies.rs`

### 1. One bad group in a pack suppresses exit 2/4 for a real collision in that pack — Medium

- **Where:** `View::of` (`separate(index, &parsed, oids, format)?`), `separate` (every `?`), the `Err(why)` arms in `Copies::compare` and `each_copy`.
- **Why:** any failure in `separate` fails the whole view, including for groups that were not asked for. All duplicated IDs of that pack become `Outcome::Unread`. If both copies of a colliding X are in that pack, no other store can upgrade it to `Different`.
- **Trigger:** one pack holding the colliding pair X/X′ plus honest objects arranged as:
  - W and W′ stored in full;
  - `a2 = REF_DELTA(W)` → A, `b1 = REF_DELTA(A)` → B, `a1 = REF_DELTA(B)` → A, `b2 = REF_DELTA(W′)` → B;
  - `a1` and `b1` placed before `a2` and `b2`.

  A non-strict `index-pack` should accept this (W→a2→b1→a1 and W′→b2 all resolve), though I did not run it. No copy of A or B is a non-`REF_DELTA`, so `keep` picks the first of each, giving A→B→A and "delta cycle". This depends on the index order of equal names; with a hand-written `.idx` it is trivial.
- **Effect:** `StoreError::failed` (exit 1) instead of `Twice` (exit 2). `each_copy` returns only `Err`, so `Evidence::keep` saves nothing and exit 4 is unreachable. It still fails closed.
- **Related:** in `stream_object`, `unequal.get(oid)` is preferred even when it is only unread and another entry `is_different()`. That is also exit 1 where 2 was due.
- **Fix:** make a cycle or self-delta a per-copy error (skip that alias, report it from `digest`) instead of failing the view. `compare` already lets `Different` override `Unread`. In `stream_object`, try `find(is_different)` first.

### 2. The cycle check tests the rewritten index, not the one Git uses — Medium (hang/OOM)

- **Where:** `separate`, the `by_oid` walk.
- **Why:** in the view, `REF_DELTA(B)` resolves to the kept copy of B (first non-`REF_DELTA`, else first). In the real index, Git's binary search can land on a different copy.
- **Trigger:** the same pack as in finding 1, but with `a2`/`b2` first. The view is acyclic and all copies are equal, so `find_unequal` returns empty. The real `git cat-file --batch-command` can then resolve A→`a1`→B→`b1`→A indefinitely, and git-bolt blocks on the pipe.
- **Caveat:** this assumes, as the module comment does, that Git has no cycle guard of its own there.
- **Fix:** treat `REF_DELTA(base)` as an edge to every copy of `base` in the original index, and refuse if that graph has a cycle.
- **Not a bypass:** if Git's resolution terminates, equal copies in the view imply the same content under any choice of base, by induction on chain length.

### 3. Quadratic, unbuffered walk in `separate` — Medium (hang)

- **Where:** `for &start_oid in ids { … seen = HashSet::new() … }`, with `delta_base` doing one `seek` and several 1-byte `read_exact` calls on a bare `File`.
- **Trigger:** K duplicate entries, each an `OFS_DELTA` onto the tip of one chain of depth L. Each costs K·L header parses. K = L = 10⁵ fits in about 2 MB and passes a non-strict `index-pack`, giving roughly 10¹⁰ syscalls.
- **Amplifiers:** `find_unequal` repeats it up to 5 times when the result is unread, and `each_copy` repeats it again.
- **Fix:** keep one `done: HashSet<u64>` across all starts (stop on reaching a finished offset), and read through a `BufReader` or a single positional read.

### 4. Stores that Git reads but the scan skips — Low (needs local file placement)

All three are in `look_for_unequal` / `names_in`:

- **Uppercase loose names:** `GitOid::from_hex(..).ok()` silently drops them. On a case-insensitive filesystem Git opens `objects/AB/CDEF…` when asked for `ab/cdef…`. `StoreFiles::scan` refuses such stores (`canonical_hex_name`); this path does not.
- **Non-UTF-8 names:** `to_string_lossy` makes `dir.join(name)` differ from the real path, so `.exists()` is false and the pack is dropped. Git uses any `*.idx`.
- **Pack listed in `multi-pack-index` with no `.idx`:** I believe Git still serves it through the MIDX; here it is never listed.

**Fix:** keep `OsString` names; error on (or lowercase) hex names that are not canonical; also list `*.pack` files, and fail if one has no readable `.idx` while a MIDX exists.

### 5. A v1 or otherwise rejected `.idx` makes the repository unusable — Medium (availability regression)

- **Where:** `PackIndex::read` → `look_for_unequal` (`?`) → `GitRepo::unequal` → every `stream_object`.
- **Why:** at `5fc4852` an unparseable index only disabled the cache. Now every read fails with exit 1. Git still reads v1 indexes, and `git fsck` reports nothing, so the hint in the message misleads.
- **Fix:** parse v1 (24-byte rows after the fan-out), or say "`git repack -a -d` rewrites it".

### 6. `checked_shl(7)` does not detect overflow — Low

- **Where:** `delta_base`: `.and_then(|v| v.checked_shl(7))`.
- **Why:** `checked_shl` only checks the shift amount. With up to 10 continuation bytes, `back` wraps silently where Git rejects the offset.
- **Fix:** `.filter(|v| v >> 57 == 0).map(|v| v << 7)`.

### 7. Smaller items — Low

- **`Unequal::error`:** `repeat_n(name(store), *count)` writes the pack path once per copy. With 10⁶ duplicates of one ID that is about 100 MB per failed read. Print `path (×N)` instead.
- **`separate` memory:** it loads the whole index plus `rows`, `by_oid` and `out` (about 150 B per object) for a single repeat. It also re-reads the file with `fs::read` while trusting the earlier `PackIndex`, a TOCTOU that could yield duplicate output names. Keep the parsed bytes, or re-validate.
- **32-bit overflow:** `counts[255] * width` and `n * width` are unchecked `usize` on 32-bit targets. Use `checked_mul`.
- **Staleness:** `unequal` is computed once per `GitRepo`. On the non-Frontier path nothing re-checks the store listing before success is reported, so a pack from a concurrent fetch is never compared. Snapshot names and sizes, and re-check at the end.
- **`Evidence::find`:** with one repository and no kept copies it returns "nothing to compare", even if `repo.unequal()` is non-empty, contrary to the new help text.

### Checked and found sound

- `Copies::among`, including the largest-pack shortcut and repeats.
- Coverage of the sparse path in `Sources::validate`: new against new, new against loose, new against old.
- Large-offset handling in `separate` for packs over 2 GiB.
- Index trailer bound to the pack trailer.
- Views cannot recurse into `find_unequal`.

## Rest of the diff

- **`notebook/v5.rs::compare` — Medium/Low, needs confirming.** Every commit whose old-format digest cannot be computed now pushes an error. `migrate_repo` passes `allow_shallow: true`, and `refs.rs` treats `is_incomplete()` as a warning. A shallow clone could therefore fail migration with one error per commit, unbounded. Fix: skip incomplete ones with a single warning, and cap the list.
- **`hooks/events.rs::verify_and_record` — Low.** The symbolic-ref errors now return before objects are verified. A transaction with both reports exit 1 where the old code merged them and exit 2/4 won.
- **`notebook.rs::read_log` — Low.** A damaged entry is ignored silently whenever the file ends in four zero bytes. A corrupted count that overruns the file is indistinguishable from a torn tail.
- **`hooks/fetch.rs` — Low.** `--dry-run` writes no `FETCH_HEAD`, but `writes_fetch_head` stays true. A stale file is verified, and deleted on refusal.
- **`git.rs::head` — Low.** Any `rev-parse HEAD` failure on a symbolic `HEAD` becomes `Ok(None)`. Doctor then shows a broken branch as "no commit yet".

## What I would need to see

- **`GitRepo::open`:** whether `common_dir` is absolute. The old `view()` canonicalized it; the new `link_file` calls do not. A relative path gives dangling symlinks, and every duplicate becomes "cannot be read".
- **`TempDir` (create and drop):** location and permissions. On Windows the hard-link fallback fails across volumes, and clearing read-only to delete would change the user's pack.
- **`scrubbed_git_cmd`:** that views cannot see `GIT_OBJECT_DIRECTORY`, alternates or quarantine variables.
- **`BatchProc`'s `Drop`:** that it waits for the child before the temp dir goes.
- **`stream_object`:** size caps for non-blobs, and that it does not re-hash against the requested (synthetic) ID.
- **`Seal::capture`:** that every `Some` path runs `Sources::validate`.
- **`StoreFiles::scan`:** that `packs` is sorted by `hash`, which the new `binary_search_by_key` requires. If not, it fails safe but always discards the frontier.
- **`pack_contains`** and **`Evidence::save`:** I assumed they behave as before the diff.