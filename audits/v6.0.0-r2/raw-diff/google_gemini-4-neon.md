Here is the security and correctness audit of `src/copies.rs` and the `5fc4852..HEAD` `src/` diff, ordered by severity.

---

### Critical Findings

#### 1. `multi-pack-index` completely bypasses duplicate-object detection (`copies.rs` and `Frontier`)
- **Location:** `src/copies.rs` (`look_for_unequal`, lines 369–387), `src/cache/frontier.rs` (`Sources::validate`, lines 372–404; `Frontier::open`, lines 470–474)
- **Bug:** Neither `look_for_unequal` nor `Sources::validate` parses `objects/pack/multi-pack-index` (or incremental `objects/pack/multi-pack-index.d/*.midx`), and `look_for_unequal` only discovers `.pack` files that have a matching `.idx` file. Meanwhile, `StoreFiles::scan` explicitly allows `multi-pack-index`, and `Frontier::open` calls `repo.all_copies_are_equal()` without checking it.
- **Concrete bypasses:**
  1. **Offset divergence inside one pack:** Put both `X_good` (at offset `O1`) and `X_evil` (at offset `O2`) with the same Git ID `X` in `pack-a.pack`. In `pack-a.idx`, list only `X -> O2` (`X_evil`). In `objects/pack/multi-pack-index`, list `X -> O1` (`X_good`).
     - `look_for_unequal` / `Sources::validate` only read `pack-a.idx`, see a single entry for `X`, and report **all copies equal**.
     - During `git bolt verify`, Git prefers `multi-pack-index` and hands `git-bolt` `X_good` → **exit 0**. (If `git-bolt` passes `core.multiPackIndex=false`, simply swap `O1` and `O2`: `git-bolt` verifies `X_good` from `.idx` while the user's `git checkout` reads `X_evil` from `multi-pack-index`.)
     - Later, after `git multi-pack-index write`, `git repack`, or disabling MIDX, Git reads `X_evil` from `pack-a.idx`.
  2. **Pack without `.idx` referenced by MIDX:** Place `pack-good.pack` (no `.idx`), `pack-evil.pack` + `pack-evil.idx`, and a `multi-pack-index` referencing `pack-good.idx` ahead of `pack-evil.idx`. Git reads `pack-good.pack` directly via the MIDX without opening `pack-good.idx`; `look_for_unequal` never sees `pack-good.pack` at all.
- **Smallest fix:**
  - In `look_for_unequal`, also fail closed if any `.pack` exists without a matching `.idx` (and if `objects/pack/multi-pack-index` or `objects/pack/multi-pack-index.d` exists, either parse and verify that every MIDX `(pack, oid, offset)` matches an entry in that pack's `.idx` — and that `multi-pack-index` only names packs present in `packs` — or pass `-c core.multiPackIndex=false` **and** refuse repositories containing a MIDX that cannot be verified against the `.idx` files).
  - Do the same verification before `Frontier::open` calls `repo.all_copies_are_equal()`.

---

#### 2. `objects/pack/.idx` and non-UTF-8 `*.idx` filenames silently bypass `look_for_unequal`
- **Location:** `src/copies.rs` (`look_for_unequal`, lines 373–379; `names_in`, lines 390–396; `PackIndex::read`, line 61; `View::of`, line 209; `Unequal::error`, line 178)
- **Bug (two independent bypasses in pack discovery):**
  1. **Literal `.idx` filename (all OSes):** In Rust, `Path::new("objects/pack/.idx").with_extension("pack")` treats `.idx` as a dotfile stem with no extension and appends `.pack`, producing `"objects/pack/.idx.pack"`. In Git (`packfile.c: prepare_packed_git_one` / `add_packed_git`), `strip_suffix(de->d_name, ".idx", &len)` matches `".idx"` with `len == 0` and opens `"objects/pack/.pack"`. Because `objects/pack/.idx.pack` does not exist, `.filter(|index| index.with_extension("pack").exists())` silently skips `objects/pack/.idx` + `objects/pack/.pack`.
  2. **Non-UTF-8 `*.idx` filename (Unix):** `names_in` converts `OsString` via `.to_string_lossy().into_owned()`, turning invalid UTF-8 bytes into U+FFFD (``). `dir.join(name).with_extension("pack").exists()` looks for the U+FFFD path instead of the real bytes, returns `false`, and silently skips the pack. Git (`readdir` in C) loads it normally.
- **Concrete exploit:** Put the colliding pack at `objects/pack/.pack` + `objects/pack/.idx` (or `objects/pack/pack-\xff.pack` + `objects/pack/pack-\xff.idx` on Linux). Both copies can even live inside that single pack, or one copy there and one in a normal pack. `look_for_unequal` skips the pack completely and reports no duplicates.
- **Smallest fix:**
  - Make `names_in` return `Vec<OsString>`.
  - Write a helper `pack_for_index(index: &Path) -> Option<PathBuf>` that operates on raw `OsStr` bytes (`OsStr::as_encoded_bytes()`): strip trailing `b".idx"` and append `b".pack"` directly (using `OsString::from_encoded_bytes_unchecked`, which is sound when replacing valid UTF-8 suffix `".idx"` with `".pack"`). Use `pack_for_index` everywhere instead of `.with_extension("pack")`.

---

#### 3. Case-insensitive filesystems (macOS / Windows): uppercase hex in loose object filenames silently bypasses `look_for_unequal`
- **Location:** `src/copies.rs` (`look_for_unequal`, lines 380–383)
- **Bug:**
  ```rust
  for first in (0..=255).map(|byte| format!("{byte:02x}")) {
      let oids = names_in(&objects.join(&first))?.into_iter().filter_map(|rest| GitOid::from_hex(&(first.clone() + &rest), format).ok());
      loose.extend(oids.map(|oid| (oid, stores.len())));
  }
  ```
  `GitOid::from_hex` (via `decode_lower_hex`) rejects uppercase hex (`A`–`F`). On macOS APFS/HFS+ and Windows NTFS (case-insensitive by default), if a loose object is stored at `objects/ab/CDEF...` (at least one uppercase hex character in the 38-char filename):
  - Git computes lowercase `objects/ab/cdef...`, calls `open()`, and the OS opens `objects/ab/CDEF...`.
  - `look_for_unequal` gets `"CDEF..."` from `read_dir`, `GitOid::from_hex` returns `Err`, and `.filter_map(... .ok())` **silently drops it**.
- **Concrete exploit:** On macOS or Windows, place `X_evil` at `objects/<aa>/<UPPERCASE_REST>` and `X_good` in a pack (or in another object dir's loose objects). `StoreFiles::scan` rejects the non-canonical name (disabling `Frontier`), falling back to `look_for_unequal`, which silently ignores the uppercase loose object and reports 0 duplicates.
- **Smallest fix:** On case-insensitive platforms (or unconditionally in `look_for_unequal`), normalize `rest` with `.to_ascii_lowercase()` before `GitOid::from_hex` (and if on a case-insensitive filesystem two entries fold to the same lowercase OID, or if `objects/<first>` has an uppercase entry that isn't a temp file, include it — note `View::of` should link using the actual on-disk filename or lowercase path, which opens the file on case-insensitive FS). Even safer: on Unix case-insensitive FS (macOS), also handle `rest` case-insensitively when scanning loose objects.

---

### High Findings

#### 4. `fetched()` discards `StoreErrorKind::Twice`, breaking exit code 2 / exit code 4 evidence collection whenever `FETCH_HEAD` is non-empty
- **Location:** `src/refs.rs` (`fetched`, line 200)
- **Bug:**
  ```rust
  match repo.object_info(&oid) {
      Ok(_) => drop(here.insert(oid)),
      Err(e) if e.kind == StoreErrorKind::Missing => {}
      Err(e) => return Err(BoltError::policy(format!("look for {} from FETCH_HEAD: {}", oid.to_hex(), e.message))),
  }
  ```
  `verify_repository` calls `fetched(repo)?` **before** `verify_refs`, and `hooks::fetch` also calls `fetched(&mut repo)?`. When a repository contains unequal copies of an object `X` (e.g., right after `git fetch` received a pack with two colliding objects, which creates `FETCH_HEAD`), `repo.object_info(&oid)` triggers `self.unequal()` and returns `Err(StoreError { kind: StoreErrorKind::Twice(X), .. })`. Line 200 wraps it into `BoltError::policy(...)`, discarding both `StoreErrorKind::Twice` and `X`:
  - `BoltError::kind()` becomes `Policy` (**exit code 1** instead of **2**).
  - `BoltError::objects()` is empty, so `Evidence::keep_objects_of` never saves copies of `X` and never produces **exit code 4** (`ProofWitness`) on a real hash collision.
- **Smallest fix:**
  ```rust
  Err(e) => return Err(BoltError::from(e).prefix(format_args!("look for {} from FETCH_HEAD", oid.to_hex()))),
  ```

---

#### 5. Windows: `link_file` breaks every `git-bolt` command for repositories on a different drive/volume than `%TEMP%` (or read-only NTFS)
- **Location:** `src/copies.rs` (`link_file`, lines 346–350; `View::of`, lines 202–218)
- **Bug:**
  ```rust
  #[cfg(windows)]
  fn link_file(from: &Path, to: &Path) -> io::Result<()> {
      std::os::windows::fs::symlink_file(from, to).or_else(|_| fs::hard_link(from, to))
  }
  ```
  On Windows, unprivileged users cannot create symlinks (`ERROR_PRIVILEGE_NOT_HELD`), so `link_file` falls back to `fs::hard_link(from, to)` where `to` is inside `TempDir::create("copies")` (under `%TEMP%`, typically `C:\Users\...\AppData\Local\Temp`).
  - If the repository (or an alternate) is on `D:\`, a Dev Drive, FAT32/exFAT, or a network share, `fs::hard_link` fails with `ERROR_NOT_SAME_DEVICE`.
  - If the repository or alternate is read-only to the current user (no `FILE_WRITE_ATTRIBUTES` on NTFS), `fs::hard_link` fails with `ERROR_ACCESS_DENIED`.
  - Unlike the old `src/cache/copies.rs` (where failure merely disabled the cache), failure in `View::of` now records `Outcome::Unread` in `repo.unequal()`, causing `GitRepo` to **refuse every object read in the repository** as soon as any single object exists in two packs or both loose and packed (a completely normal Git state after `git fetch` or `git commit`).
- **Smallest fix:** On Windows, when `symlink_file` fails, create the `View` temporary directory on the same volume as `store` (e.g., under the store's parent directory / `.git`, or fall back to `fs::copy` when `hard_link` fails with `CrossesDevices`/`PermissionDenied`, at minimum for loose objects and `.idx` files; and for `.pack` files create the temp dir on the same drive when writable, falling back to `fs::copy` only if needed).

---

#### 6. Delta-cycle DoS / infinite loop in `git cat-file` when `parsed.repeats == false` or on non-repeated OIDs, plus O(N²) cycle check in `separate`
- **Location:** `src/copies.rs` (`View::of`, lines 211–217; `separate`, lines 314–332)
- **Bug:**
  1. **Unchecked `OBJ_REF_DELTA` cycles:** `separate()`'s comment notes it *"rejects delta cycles before `git cat-file` can spin on them"*, because Git's `unpack_entry` grows `delta_stack` endlessly on a `REF_DELTA` cycle until OOM. However:
     - When `parsed.repeats == false`, `separate()` is **never called**. A crafted pack with no repeated OIDs containing `X` as `OBJ_REF_DELTA(base = X)` (with `X` also present loose or in another pack) causes `View::of` to invoke `git cat-file` on `X`, spinning/OOM-ing `git cat-file`.
     - Even when `parsed.repeats == true`, `separate()` only cycle-checks `for (&real_oid, ids) in &aliases`, which contains only OIDs repeated **in this pack**. An OID `X` in `oids` that appears once in this pack (duplicated in another store) is never cycle-checked.
  2. **O(N²) syscalls in `separate()`'s cycle check:** For each `(real_oid, start_oid)`, `seen` is a fresh `HashSet` and there is no memoization of already-cleared offsets. A crafted pack with 50,000 repeated OIDs forming a single linear `REF_DELTA` chain executes ~1.25 billion `seek` + `read` syscalls (effective hang).
- **Smallest fix:**
  - Extract the delta-cycle check into a helper that runs for **all** OIDs in `oids` (whether `parsed.repeats` is true or false, and whether the OID is repeated in this pack or singleton).
  - Keep a shared `verified: HashSet<u64>` across the loop: if `verified.contains(&off)`, break early; once a chain terminates at `DeltaBase::None` or external base, extend `verified` with `seen`.

---

#### 7. `Evidence::find` fails to collect cross-repo collision proof when a repo also has an unrelated unequal/unread object
- **Location:** `src/evidence.rs` (`Evidence::find`, lines 390–410)
- **Bug:**
  1. `every_object` runs `git cat-file --batch-all-objects` directly (bypassing `repo.unequal()`), discovers that object `X` differs between Repo 1 and Repo 2, and inserts `X` into `different`.
  2. Later (lines 402–408), `Evidence::find` tries to save `X` from Repo 1:
     ```rust
     let is_unequal = repo.unequal().is_ok_and(|u| u.contains_key(&oid));
     if !is_unequal && repo.object_info(&oid).is_err_and(|e| e.kind == StoreErrorKind::Missing) {
         continue;
     }
     for saved in each_copy(repo, &oid, |repo, read_as| self.save(repo, &git, read_as, oid)) {
     ```
     If Repo 1 happens to have **any other** unequal or unreadable duplicate `Y` (`Y != X`):
     - `is_unequal` for `X` is `false`.
     - `each_copy(repo, &X, ...)` sees `X` is not in `repo.unequal()`, so it calls `self.save(repo, &git, X, X)` on the main `repo`.
     - `repo.stream_object(&X)` sees `Y` in `repo.unequal()` and **refuses to read `X`**.
     - Consequently, Repo 1's copy of `X` is never saved, preventing `compare()` from producing exit code 4 proof for the real cross-repo collision on `X`.
  3. Additionally, line 392 does `different.extend(unequal.keys().take(MAX_DIFFERENT));` without prioritizing `is_different()` over `Unread`. Eight `Unread` entries with smaller OIDs will crowd out a real `Different` collision.
- **Smallest fix:**
  - In `Evidence::find`, prioritize `unequal.iter().filter(|(_, c)| c.is_different()).map(|(oid, _)| *oid).take(MAX_DIFFERENT)`.
  - For saving `X` when `X` itself is NOT in `repo.unequal()` (only an unrelated `Y` is), either add a dedicated internal `stream_single_object_bypass_unrelated` for `Evidence::find` (safe because `Evidence::save` re-hashes the saved bytes with `git hash-object` before constructing `ProofWitness`, and `X` itself has no unequal copies in `repo`), or only block reads of `oid` in `Evidence::find` when `unequal.contains_key(oid)`.

---

### Medium Findings

#### 8. Precedence inversion in `GitRepo::stream_object` (exit 1 masks exit 2/4)
- **Location:** `src/git.rs` (lines 699–704)
- **Bug:**
  ```rust
  if let Some((other, copies)) =
      unequal.get(oid).map(|c| (oid, c)).or_else(|| unequal.iter().find(|(_, c)| c.is_different())).or_else(|| unequal.iter().next())
  {
      return Err(copies.error(other));
  }
  ```
  If the requested `oid` is in `unequal` with `Unread` (exit 1) while a *different* object `other` in `unequal` has `is_different() == true` (exit 2, upgradable to exit 4), `unequal.get(oid)` wins and returns `StoreErrorKind::Failed` (exit 1) instead of `StoreErrorKind::Twice(other)` (exit 2/4), violating SPEC §8 precedence (`4 > 2 > 3 > 1`).
- **Smallest fix:**
  ```rust
  let chosen = unequal.get(oid).filter(|c| c.is_different()).map(|c| (oid, c))
      .or_else(|| unequal.iter().find(|(_, c)| c.is_different()))
      .or_else(|| unequal.get(oid).map(|c| (oid, c)))
      .or_else(|| unequal.iter().next());
  ```

---

#### 9. `index::lookup` swallows `StoreErrorKind::Twice` and exits 1 instead of 2/4
- **Location:** `src/index.rs` (`is_here`, line 237; `hints`, line 225; `lookup`, lines 253–288)
- **Bug:** `is_here` returns `matches!(repo.object_info(oid), Ok((ObjKind::Commit, _)))`, silently discarding `StoreErrorKind::Twice(X)` as `false` (filtering out all candidates), while `hints` flattens `StoreError` into `String`. On a repository with colliding copies, `git bolt lookup` exits **1** (`Policy`) instead of **2** (`SeenTwice`) / **4**.
- **Smallest fix:** Check `repo.unequal()` (or return `Result<bool, StoreError>` from `is_here` and propagate `BoltError::from(e)` on non-`Missing` errors) at the start of `lookup`.

---

#### 10. `PackIndex::read` & `separate`: 32-bit integer overflow / panic and sparse-file OOM abort + TOCTOU re-read
- **Location:** `src/copies.rs` (`PackIndex::read`, lines 52–53; `separate`, lines 260–280)
- **Bugs:**
  1. **32-bit overflow:** `let mut names = vec![0; counts[255] * width];` — `least` is computed in `u64`, so on 32-bit targets a `.idx` with `counts[255] = 250_000_000` and logical length ≥ 7 GiB passes `least <= len`, then `counts[255] * width` overflows `usize` (panics in debug, wraps to a tiny buffer in release and panics out-of-bounds in `index.name(n)`).
  2. **Sparse-file OOM abort (64-bit too):** A crafted sparse `.idx` file with logical `len` = 200 GiB and `counts[255] = u32::MAX` passes `least <= len` and immediately aborts the process in `vec![0; ...]` instead of returning `Err`. (The deleted `cache.rs::read_sorted_oids` avoided this with `try_reserve_exact`.)
  3. **32-bit overflow in `pack_offset` (`separate`, line 275):** `at + 8` can overflow `usize` if `at >= usize::MAX - 7`.
  4. **TOCTOU between `PackIndex::read` and `separate` (`fs::read(path)`):** `separate` re-reads `path` from disk without checking that `raw[NAMES_AT..crcs_at] == index.names`. If the `.idx` changes concurrently, `rows` may no longer be sorted (causing `while j < n && rows[j].0 == rows[i].0` to miss duplicates) or `fresh()` (which checks the stale `index`) may collide with a new OID in `rows`.
- **Smallest fix:**
  - In `PackIndex::read`, compute `let bytes = counts[255].checked_mul(width).ok_or_else(wrong)?;`, use `Vec::new()` + `try_reserve_exact(bytes).map_err(|_| wrong())?` + `resize(bytes, 0)`.
  - In `separate`, check `raw.get(NAMES_AT..crcs_at) == Some(index.names.as_slice())` (returning `Err("... has changed")` otherwise) and use `at.checked_add(8)`.

---

#### 11. `View::of` passes potentially relative paths to `symlink` without canonicalizing/absolutizing
- **Location:** `src/copies.rs` (`View::of`, lines 202–218)
- **Bug:** The deleted `src/cache/copies.rs` called `common.canonicalize()` before `link_file`. The new `View::of` passes `loose_path(objects, oid)`, `pack`, and `index` directly to `link_file` (`std::os::unix::fs::symlink` on Unix). If `objects` or `index` is a relative path (e.g., if `GitRepo::open_with_git_dir` receives a relative `TempDir` when `TMPDIR=.`, or if `git count-objects -v` emits a non-absolute `alternate:` path), POSIX `symlink` resolves the target relative to `TempDir/objects/pack/`, creating broken symlinks and causing `Outcome::Unread` failures.
- **Smallest fix:** Resolve `from` with `std::path::absolute(from)` (or `fs::canonicalize(from)`) inside `link_file` / `View::of` before creating the symlink.

---

### Low Findings

#### 12. `Writer::record` unnecessarily runs full `self.book.check()` on every locked/read-only write attempt
- **Location:** `src/notebook.rs` (`Writer::record`, lines 464–471)
- **Bug:** When `self.lock` is `Err` (Notebook is locked by another process or `.git` is read-only) and `new` is non-empty, `self.lock.as_ref()` fails without ever calling `self.book.add(&new)`, yet the `Err(e)` arm still calls `self.book.check()`, reading and hashing every section of `base` on disk.
- **Smallest fix:** Only call `self.book.check()` when `self.lock.is_ok()` (i.e., when `self.book.add(&new)` actually failed); if `self.lock.is_err()`, return `Ok(Recorded::NotWritten(e))` directly.

---

#### 13. `verify_and_record` short-circuits on symbolic-ref policy error before checking object updates
- **Location:** `src/hooks/events.rs` (`verify_and_record`, line 146)
- **Bug:** Changing `wrong` accumulation to `BoltError::all(changed().filter_map(|update| check_symbolic(update).err()).collect())?;` means that if a single reference-transaction updates both a bad symbolic ref (exit 1) and an object ref with a digest mismatch or hash collision (exit 2/4), it exits 1 without checking the object ref or collecting evidence. (The transaction is still refused, so this is an exit-code precedence issue, not a bypass.)
- **Smallest fix:** Restore collecting symbolic-ref errors into a `Vec<BoltError>` and merging them with `verify_objects`'s result via `BoltError::all`.

---

#### 14. `GitRepo::head` treats a corrupt symbolic target branch as an unborn branch
- **Location:** `src/git.rs` (`head`, lines 586–592)
- **Bug:** If `HEAD` is `ref: refs/heads/main` and `refs/heads/main` exists on disk with corrupted contents, `rev_parse("HEAD")` fails, `head_symref()` returns `Ok(Some("refs/heads/main"))`, and `head()` returns `Ok(None)` ("no commit yet") instead of `Err`, causing `git bolt doctor` to hide a corrupt `HEAD` branch.
- **Smallest fix:** When `head_symref()` returns `Ok(Some(branch))`, check whether `exact_ref` / `git show-ref --verify` or `refs/heads/main` is actually absent before mapping to `Ok(None)`.

---

#### 15. `separate()` can pick a cycling `OBJ_REF_DELTA` copy over a non-cycling `OBJ_REF_DELTA` copy
- **Location:** `src/copies.rs` (`separate`, lines 297–302)
- **Bug:** If all copies of repeated `oid` are `OBJ_REF_DELTA` pointing to *other* IDs (e.g., copy 0 is `REF_DELTA(Y)` where `Y` is `REF_DELTA(oid)`, and copy 1 is `REF_DELTA(B)`), `separate` picks copy 0 (`position` of first non-self `REF_DELTA`) to keep the real ID and then fails with `"delta cycle"` (`Unread`, exit 1) instead of checking if copy 1 breaks the cycle (which would allow exit 2/4 detection).
- **Smallest fix:** Only relevant on crafted packs; if the chosen `keep` hits a cycle back to `oid`, try the next candidate copy before returning `Err`.

---

#### 16. `is_partial_clone` does not strip `\r` before `ends_with(b" true")`
- **Location:** `src/git.rs` (`is_partial_clone`, lines 679–682)
- **Bug:** `line.ends_with(b" true")` would return `false` if a Git build on Windows emits `\r\n` on stdout.
- **Smallest fix:** Use `chomp_eol(line).ends_with(b" true")`.

---

### Items Requiring Unseen Code to Confirm

To be 100% certain about a few interactions touched by the diff, I would need to inspect:
1. **`src/cache/frontier.rs` (`witness`)**: `MAX_RECENT_BYTES` was raised to `u64::MAX` on Windows (line 22). If `witness` reads the file into a `Vec` via `read_regular_file(path, budget, ...)`, then `u64::MAX` removes the RAM cap on Windows for large loose objects (OOM risk); if `witness` stream-hashes in fixed chunks, it is safe.
2. **`src/cache.rs` (`StoreFiles::scan`)**: `Seal::capture` (`src/cache/frontier.rs`, line 216) switched from linear `.any()` to `files.packs.binary_search_by_key(hash, |live| live.hash)`. Confirm `StoreFiles::scan` sorts `files.packs` by `hash`; otherwise `binary_search_by_key` will spuriously invalidate frontiers.
3. **`src/git.rs` (`enum GitOid`, `BatchProc::drop`, `GitRepo::open` / `open_with_git_dir`, `scrubbed_git_cmd`)**:
   - Confirm `GitOid::Sha1` precedes `GitOid::Sha256` in `Ord` so `src/pins/mod.rs:259` (`old.range((action.repo.clone(), GitOid::Sha1([0; 20]))..)`) includes SHA-256 lockfile entries.
   - Confirm `BatchProc::drop` reaps (`wait()`s on) the `git cat-file` child process before `View`'s `_dir: TempDir` drops; on Windows, an un-waited child holding open handles to `pack-copy.pack` will prevent `TempDir` cleanup.
   - Confirm whether `GitRepo::open` / `open_with_git_dir` always canonicalize `common_dir` (relevant to Finding #11) and whether `scrubbed_git_cmd` clears `GIT_OBJECT_DIRECTORY` and `GIT_ALTERNATE_OBJECT_DIRECTORIES`.
4. **`src/digest.rs` (`Digest::in_name`)**: Confirm `Digest::in_name("FETCH_HEAD:refs/tags/...")` (called from `src/tag.rs:153`) does not reject or misparse the `FETCH_HEAD:` prefix containing `:`.
5. **`src/notebook/v5.rs` + `src/commands.rs` (`migrate_repo`)**: In `src/notebook/v5.rs:58`, `verifier.digest` errors are now propagated instead of skipped. Confirm whether shallow commits in `migrate_repo` (`allow_shallow: true`) appear in `seen` and whether failing `git bolt migrate` on shallow clones with v5 records is intended.