# Audit of `git-bolt` v5.0.0, partition p04-frontier-cache

**Verdict: no Critical or High defects found in this partition; five concrete lower-severity defects (1 Medium, 4 Low).** This is a source-reading audit only; nothing was compiled or run. Helpers outside the partition (`git.rs`, `fsutil.rs`, `chain/verify*`, `links.rs`, `notebook/continuity.rs`) were not visible, so findings that depend on them say so.

---

## P04-01 — Medium — Append-only, cumulative claim-set table grows super-linearly and is fully decoded and cloned on every hook

**Location:** `src/chain/cache.rs::DigestCache::into_hook`; `src/cache/frontier.rs::{decode_claim_sets, Frontier::publish}`

```rust
let mut claim_sets: Vec<Vec<SealedClaim>> = f.existing_claim_sets().to_vec();
let mut claim_index: HashMap<Vec<SealedClaim>, u32> =
    claim_sets.iter().enumerate().map(|(i, s)| (s.clone(), (i + 1) as u32)).collect();
...
let id = (claim_sets.len() + 1) as u32;
claim_sets.push(sealed.clone());
claim_index.insert(sealed, id);
...
if let Some(fact) = info.fact(d, claims_id) { facts.push((oid, fact)); }
```
```rust
// publish(): the table can only ever grow
if claim_sets.len() < self.claim_sets.len() || claim_sets[..self.claim_sets.len()] != self.claim_sets[..] { return None; }
```

**Failure mode:**
1. Per the doc comments, a commit's `open_claims` is the cumulative set of unresolved claims in its ancestry, and `g=` submodule assertions stay unresolved because the subject lives in another repository.
2. In a stamped superproject, each commit that adds an assertion therefore has a distinct, strictly larger set. `into_hook` stores every distinct set in full, giving N sets of size O(N), i.e. O(N²) `SealedClaim`s (about 74 B each for SHA-1).
3. On a cold walk "all verified commits (zero arbitrary cap!)" are recorded, so this happens in one publish. Illustratively, 2,000 distinct sets averaging 1,000 claims is about 150 MB of manifest.
4. Thereafter every hook invocation reads and decodes the whole table in `Frontier::load`, and `into_hook` deep-copies it twice (`to_vec()` plus `s.clone()` keys).
5. The table is never garbage-collected: `Catalog::extend` evicts runs, but `publish` demands prefix equality on the table.
6. A set is also pushed before `info.fact()` is known to return `Some`, so orphan sets leak.

The result is hook latency and memory blow-up, and potentially an OOM abort inside `reference-transaction` or commit hooks. That is neither "fail-safe" nor a correct exit code. This is the one place where removing the `MAX_*` ceilings left an unbounded quadratic structure.

**Caveat:** this depends on `Evidence`/`to_sealed` (not visible) not already capping or delta-encoding sets.

**Fix:**
- Bound the table: skip the commit fact (`continue`, no cut) when `sealed.len()` or the total encoded claim bytes exceed a budget.
- Push a new set only after `info.fact(..)` returns `Some`.
- Avoid the double clone: index existing sets by a 32-byte hash, or move `claim_sets` out of the frontier.
- Longer term, store sets as `(parent_set_id, additions)` deltas.
- When the frontier is reset or runs are evicted, rebuild the table from live facts.

---

## P04-02 — Low — `has_active_lines` is more lenient than Git's `info/alternates` parser, so the seal can miss an active alternate

**Location:** `src/cache.rs::has_active_lines`, used by `StoreFiles::scan`

```rust
Ok(text) => text.lines().any(|l| {
    let t = l.trim();
    !t.is_empty() && !t.starts_with('#')
}),
```

**Failure mode:** Git's `parse_alt_odb_entry` splits on `\n` only, skips an entry only if it is empty or its first byte is `#`, and never trims.
1. A line such as `" #x"`, `"\t"` or `"\u{a0}#x"` is a live relative alternate for Git (`objects/ #x`, and so on).
2. This function classifies the same line as blank or comment, so the Frontier stays enabled.
3. Git consults all packs, including alternate packs, before any loose object. The alternate can therefore supply different bytes for an OID that already has a sealed fact (stale cut, silent bypass).
4. Conversely, bytes served from the alternate can be certified by `record_input`, because the OID is also present in a sealed local pack.

This requires write access under `.git/objects`. It still defeats the one check meant to fail closed on alternates, while added packs and loose files are detected.

**Fix:** match Git byte for byte and do not trim:

```rust
match fs::read(path) {
    Ok(b) => b.split(|&c| c == b'\n').any(|l| !l.is_empty() && l[0] != b'#'),
    Err(_) => true,
}
```

The existing behaviour is already conservative for `info/grafts`, since Git ignores lines with leading whitespace there.

---

## P04-03 — Low — `write_stamp` reports its own pack/loose freshen as a concurrent store change

**Location:** `src/chain/cache.rs::DigestCache::write_stamp`; `src/cache/frontier.rs::{Frontier::after_stamp, Seal::capture}`

```rust
let oid = repo.hash_object_write_oid(ObjKind::Commit, bytes)...;
if let Some(f) = &mut self.backing && !f.after_stamp() && f.used { return Err(changed()); }
```
```rust
Some((p, d)) if *p == id => *d,
Some((_, None)) => return None,      // pack fingerprint changed, no witness
```

**Failure mode:**
1. The stamped commit bytes already exist in the store. Examples: an idempotent re-stamp, a retry after partial failure, or a rebase/`am` with `--committer-date-is-author-date` or a fixed `GIT_COMMITTER_DATE`.
2. `git hash-object -w` writes nothing and calls `utime()` on the containing pack (or loose file), so `pack_fp` mtime/ctime change.
3. `still_same` is false, and `Seal::capture(.., Some(&self.seal))` returns `None` whenever that pack has no witness. That is the case for any pack over 64 MiB, any pack beyond the shared 64 MiB budget, and any pack enrolled without a fact-bearing publish. The same happens for a stable loose object with `digest == None`.
4. If any cut was hit (`f.used`), the stamp aborts with "object store changed during stamping; retry", a false store-failure exit caused by git-bolt's own write.
5. The retry succeeds only because the whole Frontier is discarded.

**Fix:** avoid the self-inflicted freshen. Before writing, read the object back if it exists; if kind and bytes are identical, skip the write, and if they differ, that is collision evidence and should be raised as such. Alternatively, in `after_stamp`, treat a pack whose `hash`, `idx_fp`, `dev`, `ino` and `size` are unchanged and only timestamps moved as "freshened by us" and discard the cuts (cold re-walk) rather than hard-failing.

---

## P04-04 — Low — `Cutoff` whole-second fallback trusts the wall clock against filesystem-issued timestamps; packs and `.idx` get no racy check

**Location:** `src/cache/frontier.rs::Cutoff::capture`, `Cutoff::stable`, `Seal::still_same`

```rust
let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
let fraction = if seconds == sec && (0..=i64::from(now.subsec_nanos())).contains(&tick) { tick } else { 0 };
Some(Self { device, nanos: sec.checked_mul(Self::BILLION)?.checked_add(fraction)? })
```
```rust
&& self.packs.iter().map(|(p, _)| p).eq(&files.packs)   // fingerprint only, never cutoff/witness
```

**Failure mode:** the dir-ctime branch is sound because it compares two timestamps issued by the same filesystem. The fallback (`fraction = 0`) compares file timestamps against `CLOCK_REALTIME`, which is not the clock that stamps inodes.
- **Linux coarse clock:** inode times can lag the fine wall clock by up to one jiffy (1–10 ms). Just after a second boundary, a file can carry `(S-1).99x` while `now = S.00y`. It is classed stable, and a same-size in-place rewrite in the same jiffy keeps an identical fingerprint with no witness.
- **FAT/exFAT:** 2-second mtime granularity, and ctime is not a change time.
- **NFS/SMB:** if the server clock is behind the client by a second or more, every fresh file looks stable.

Separately, packs, `.idx` files and `multi-pack-index` are never tested against the cutoff at all. A pack sealed in the same tick it was last modified is trusted on `(dev, ino, size, mtime, ctime)` alone, even when a witness digest is stored.

Git itself never rewrites these files in place, so this only matters for non-Git writers. It does fall short of the stated "filesystem timestamp ticks" property.

**Fix:**
- In the fallback branch, keep a margin: `let sec = sec - 2;` (covers the jiffy lag and FAT), and keep the dir-ctime branch as is.
- For packs with `digest.is_some()`, re-witness when `!cutoff.stable(pack_fp)`, as is done for loose objects.
- Refuse to seal a pack or idx whose timestamps are not before the cutoff unless it has been witnessed.

---

## P04-05 — Low — `absorb_prefetched` overwrites existing memos without equality or digest-preservation checks

**Location:** `src/chain/cache.rs::DigestCache::absorb_prefetched`

```rust
} else {
    self.blobs.reserve(blobs.len());
    self.blobs.extend(blobs);
}
...
    self.trees.extend(trees);
```

**Failure mode:** when the maps are non-empty (a second tip in a multi-ref transaction, or after Frontier blob/tree cuts were loaded), worker results replace existing entries last-writer-wins.
- A `BlobMemo::Cut(d)` or `TreeMemo::Cut(..)` can be replaced by `Computed(d')` with `d' != d`. That is direct proof that a sealed fact is stale, or that two `cat-file` workers resolved the same OID to different bytes, and it is silently dropped. Digests already derived from `d` stay in the session.
- Two `Computed` values that disagree are likewise merged silently. That makes the digest non-deterministic instead of producing an error or evidence.
- A tree memo with `digest: Some` can be replaced by one with `digest: None`. `put_tree_plain` explicitly guards against this (`if memo.digest.is_some() || !self.trees.contains_key(&oid)`); the parallel path does not.

Whether this is reachable depends on whether `parallel.rs` ever prefetches an OID that is already memoized. The sequential path has the guard, so this is a parallel-versus-sequential divergence.

**Fix:** keep the O(1) move when the target map is empty. Otherwise merge per entry:
- if an existing entry has a digest and the incoming digest differs, return an error (store failure, or route to collision evidence) and mark the frontier unusable;
- never replace `digest: Some` with `None`;
- keep `Cut` when the digests are equal.

---

## Assumptions to confirm outside this partition

- **Replace refs.** `StoreFiles::scan` models alternates, grafts, shallow and MIDX, but not `refs/replace/*` or `GIT_REPLACE_REF_BASE`. Soundness requires that every Git child (main reader, parallel `--batch` workers, and the `copies.rs` view) runs with `--no-replace-objects` or `GIT_NO_REPLACE_OBJECTS=1`. Otherwise `record_input` certifies presence of an OID while the bytes came from a replacement.
- **Input certification for trees and commits.** `put_blob` and `absorb_prefetched` call `record_input`; `put_tree_plain`, commit memo insertion and `preloaded` do not. Every tree or commit read on the sequential and parallel paths, including overlay trees that are not memoized, must call `record_input`, or facts are published without source certification.
- **Caller obligations on `publish`.** `Frontier::publish` checks neither `needs_replay()` nor Notebook continuity. Each hook call site must check `needs_replay()` and `current()` when `used`, and validate the `prior` mark before publishing a new `Mark` over a reused catalog.
- **`TempDirGuard` privacy.** The `copies.rs` view trusts its `config` and symlinks. The temp directory must be created 0700 with an unpredictable name.
- **`iter_computed_digests` commit rows.** It emits a commit row for any `Checked(_, info)` with `links.digest`, without the `Value::Known` and `!status.is_failure()` gates used by `cached_commit_ids` and `computed_legacy_h1_commits`. Confirm `links.digest` is `None` for shallow-truncated or coverage-only visits, or Notebook rows could be written for truncated histories.

## Reviewed with no defect found

- `.idx` v2 parsing: bounds, fanout/order checks, allocation bounded by file size, both hash widths.
- `pack_contains`, page/catalog codec, checksum chaining, depth bound and `u64` offsets.
- Sparse-versus-loaded disjointness logic and thin-pack copy verification.
- Shallow gating of commit cuts in `lookup`, `into_hook` and `store`.
- `needs_replay` clauses, and the Notebook-mark/Storage-scope publish interlock.