I found no place in the shown files where the Frontier lets a result stand for bytes that have changed. Below are one possible bypass that I could not follow to the end, and three smaller points that I am sure of. Nothing was compiled or run; all of this is from reading.

## 1. A commit taken from the Frontier comes back with `missing: None`

**Where:**
- `src/chain/cache.rs`, `DigestCache::commit`: `Verified { digest: Some(digest), stamp, missing: None }`.
- `src/chain/cache.rs`, `DigestCache::into_facts`: writes a `Fact::Commit` for every commit that has a digest, whatever its `missing` is.
- `src/cache/catalog.rs`, `Fact::encode` / `Fact::decode`: a commit fact holds only the digest and the commit's own stamp (codes 4, 5, 6).

**How it happens:** I assume `Verified.missing` means "a commit without a stamp in the history", as `bolt.missing` suggests. Then, with `bolt.missing = error`:
1. `git pull <address>` moves local `main` to X, whose ancestor U has no stamp. This is accepted, as documented. The hook publishes `Commit(X, …)`.
2. `git tag v1 X`, or a fetch that moves `refs/remotes/origin/main` to X or a descendant, runs the hook again. `cache.commit(X)` returns `missing: None`, and the walk stops there.
3. Nothing now says that the ref leads to U. The counters `count` and `stamped` only cover commits verified in this run, so they do not say it either.

SECURITY.md says the hooks refuse a remote branch or a tag in that case.

**What I would have to see:** the definition of `Verified` in `src/chain`, the place where `bolt.missing` is enforced, and how the caller chooses `reuse` for `Verifier::for_hook`. If `missing` means something else, or the hook passes `reuse = false` under `bolt.missing = error`, this is not a mistake.

**Severity:** High if the assumption holds, because a documented refusal is passed over.

**Smallest correction:** keep the information in the fact. One more code for "history contains a commit without a stamp" is enough; restore `missing` from it and bump `CONTEXT`. Simply not writing facts for such commits would switch the cache off in every repository that has old commits without stamps.

**How sure:** low to medium. The code path is certain; the meaning of `missing` is not shown.

**Related, same place:** `Fact::encode` writes `Stamp::Copied | Stamp::Partial` as 5, and `decode` returns `Stamp::Copied`. If `Partial` can occur on a commit that has a digest (outside a shallow clone) and anything treats the two differently, the cached answer differs from the fresh one. I cannot tell from these files.

## 2. On Windows the Frontier stops working above 32 MiB of loose objects, and every hook reads every pack

**Where:** `src/cache/frontier.rs`:
- `Cutoff::stable` (the `#[cfg(not(unix))]` branch always returns `false`)
- `Seal::capture` (`let mut budget = MAX_RECENT_BYTES`, then `Sealed::new(...)?` or `prior.still(...)?` for each loose object)
- `Seal::still_same` (same budget)

**How it happens:** On Windows no file is ever "stable", so every loose object is read through `witness`, and each read is charged to the one 32 MiB budget. Once the loose files add up to more than that, `Seal::capture` returns `None` and `Frontier::open` returns `None`. One committed 40 MB binary is enough. Every hook then verifies everything from the start, until `git gc` packs the loose objects. Nothing tells the user why.

Below that limit, every pack and index is still hashed whole several times per hook: in `open`, in `publish` through `seal_still_valid`, and in `current()` under the Notebook lock if a fact was used. The comment in `Seal::capture` says "That is needed seldom". On Windows it is every time.

**Severity:** Low. Nothing wrong is accepted. In a large repository it makes every `git commit` slow.

**Smallest correction:** apply `MAX_RECENT_BYTES` only where timestamps can excuse a read (`cfg!(unix)`), in both `Seal::capture` and `Seal::still_same`. The lasting fix is to read ChangeTime and the file ID on Windows so that `stable` can be true.

**How sure:** high for the mechanism. I have not measured the times.

## 3. A pack whose name is not its trailer checksum switches the Frontier off for good

**Where:** `src/cache.rs`, `PackInfo::parse_v2`: `if &trailer[..oid_len] != id.hash.as_bytes() { return None; }`. Here `id.hash` comes from the file name `pack-<hex>.pack`.

**How it happens:** Git itself only requires the checksum in the `.idx` to equal the trailer of the `.pack`; the name is not checked. Git before 1.9 named packs after the hash of the sorted object names, and to my knowledge JGit (EGit, Gerrit) still does. With one such pack in `objects/pack`, for example an old one kept by a `.keep` file:
- `validated_packs` returns `None`;
- the sparse path fails in the same way for a new pack of that kind;
- so `Frontier::open` returns `None` on every hook.

**Severity:** Low. Only time is lost, but it is lost silently and permanently.

**Smallest correction:** compare the index's pack checksum with the last `oid_len` bytes of the `.pack` file, not with the name.

**How sure:** high for the code and for old Git. Medium for JGit, which I state from memory.

## 4. Two different objects under one ID are found, and nothing is said

**Where:** `src/cache/copies.rs`, `Copies::verify`: `if !agrees(...) { return None; }`. The `None` passes through `Sources::validate` and `Seal::capture` to `Frontier::open`.

**How it happens:** An object is in two places (two packs, or a pack and a loose file), and the two copies decode to different bytes or kinds. `verify` returns the same `None` as for "could not make a temporary directory". The hook runs without the Frontier and verifies whichever copy Git happens to read. If that is the one the Notebook knows, the hook passes.

The module comment says "If that is not possible there is no checkpoint", so this is as written. But it is exactly what the program exists to notice, and it matches the third alarm in SECURITY.md ("Two answers that Git gave for the same ID during one command"). Git's `index-pack` normally refuses such a pack on fetch, so it takes damage or a hand-placed file to get here.

**Severity:** Low. It is a detection thrown away, not a wrong acceptance added by the cache.

**Smallest correction:** let `verify` tell "copies disagree" (with the ID and the two places) apart from "could not compare", and pass the first on to the caller so that it can raise the alarm and keep evidence.

**How sure:** high for the behaviour. Whether you count it as a mistake is your call.

## One thing to confirm in code that is not shown

`DigestCache::add_file` calls `record_input`; `add_tree` and `add_commit` do not. The test `nothing_is_kept_when_something_was_read_from_another_file` only covers blobs. If the verifier does not call `record_input` itself for every tree and commit it reads, a fact could be published for a tree or commit that was read from a file which came and went during the run.