I reviewed the supplied files for ordinary implementation errors, performance problems, and discrepancies between comments and behavior. I have not assessed ways to bypass the integrity checks.

I found **three high-confidence performance defects** in the Frontier implementation. All three concern unnecessary work in otherwise healthy repositories. The findings are based on static inspection; I have not compiled or executed the program.

| # | Finding | Severity | Confidence |
|---|---|---|---|
| 1 | Checking an unchanged pack list takes quadratic time | Medium | High |
| 2 | A timestamp-only change to the multi-pack-index can cause repeated hashing indefinitely | Low | High |
| 3 | A file is read and hashed even when its digest cannot possibly be accepted | Low | High |

## 1. Checking an unchanged pack list takes quadratic time

**Where:** `src/cache/frontier.rs`, `Seal::capture`, lines 211–218, especially line 214.

```rust
|| prior.packs.keys().any(|hash| !files.packs.iter().any(|live| live.hash == *hash))
```

**How it happens:**

1. Have a repository containing many distinct packs.
2. Successfully publish a Frontier containing those packs.
3. Run another hook without changing anything in the object store.
4. `Frontier::open` loads the existing Frontier and calls `Seal::capture` with `Some(&old)`.
5. For every previously recorded pack, the expression above searches the current vector of packs **from the beginning**.

With precisely the same packs before and after, the number of pack-ID comparisons is:

\[
\frac{n(n+1)}{2}
\]

For example:

| Packs | Comparisons |
|---:|---:|
| 1,000 | 500,500 |
| 10,000 | 50,005,000 |
| 50,000 | 1,250,025,000 |

This happens even though `StoreFiles::scan` has already sorted the vector by pack ID, and `prior.packs` is a `BTreeMap` ordered by the same ID.

It also happens before the sparse-probe optimization in `Sources::validate` gets an opportunity to save work.

**What it means for a user: Medium.**

A repository with many packs can have unexpectedly slow hooks even when nothing has changed. In particular, the cost of this specific check grows quadratically with the number of packs, rather than with how much new material needs checking.

The actual delay depends on hardware and repository size; I have not measured it.

**The smallest correction:**

Use binary search on the already sorted vector:

```rust
|| prior.packs.keys().any(|hash| {
    files.packs.binary_search_by_key(hash, |live| live.hash).is_err()
})
```

This reduces the check to \(O(n\log n)\). A simultaneous traversal of both ordered collections would reduce it further to \(O(n)\).

**How sure I am:** High. The operation count follows directly from the two nested searches.

---

## 2. A timestamp-only change to the multi-pack-index can cause repeated hashing indefinitely

**Where:**

- `src/cache/frontier.rs`, `Sealed::still`, lines 166–175.
- `src/cache/frontier.rs`, `Seal::capture`, lines 227–230.
- `src/cache/frontier.rs`, `Frontier::open`, lines 481–488, especially line 487.
- `src/cache/frontier.rs`, `Frontier::publish`, lines 533–538.

The relevant calculation is:

```rust
let changed = seal.packs != old.packs
    || seal.loose != old.loose
    || old.fingerprints().any(|fp|
        !old.cutoff.stable(fp) && cutoff.stable(fp));
```

It compares the old and new collections of packs and loose objects, but not the old and new collections of multi-pack-index files.

**How it happens:**

On Unix, the following sequence demonstrates the problem at the Frontier API level:

1. Start with a repository containing a `multi-pack-index`.
2. Publish a Frontier while that index is recent enough to require a byte comparison. Its sealed entry therefore contains a digest.
3. Let the file become stable, then open and publish the Frontier again so the recorded cutoff reflects that stability.
4. Change only the modification timestamp of the multi-pack-index, leaving its contents identical. Leave the other files unchanged.
5. Open the Frontier with reuse enabled.

`Sealed::still` reads and hashes the multi-pack-index. Because the bytes match, it returns a new `Sealed` containing the updated fingerprint.

So far, everything is correct.

However, `Frontier::open` can calculate `changed == false`:

- The pack collection is unchanged.
- The loose-object collection is unchanged.
- The old fingerprints were already stable.
- The changed multi-pack-index fingerprint is not included in the collection comparisons.

Now publish with no new facts and the same Notebook state. `Frontier::publish` takes this shortcut:

```rust
} else if !self.changed && self.prior == Some(state) {
    return self.seal_still_valid().then_some(());
}
```

The new fingerprint is never written to the manifest.

The next invocation loads the old fingerprint again and repeats the byte comparison. This continues until some other condition causes the manifest to be rewritten.

The hook callers are not supplied, so I cannot say exactly which user-facing Git commands will produce the empty-facts, unchanged-Notebook publication in step 5. The behavior of the supplied Frontier API under those conditions is clear.

**What it means for a user: Low.**

A harmless timestamp change can cause repeated reads and BLAKE3 computations over a potentially large multi-pack-index. The optimization described immediately above line 487 does not work for this collection of files in the same way that it works for packs and loose objects.

**The smallest correction:**

Include the multi-pack-index collection in the calculation:

```rust
let changed = seal.midx != old.midx
    || seal.packs != old.packs
    || seal.loose != old.loose
    || old.fingerprints().any(|fp|
        !old.cutoff.stable(fp) && cutoff.stable(fp));
```

All the required equality implementations are already present.

**How sure I am:** High for the Frontier behavior. The frequency with which real hooks take the affected publication path requires the omitted caller code.

---

## 3. A file is read and hashed even when its digest cannot possibly be accepted

**Where:**

- `src/cache/frontier.rs`, `Sealed::new`, lines 159–164.
- `src/cache/frontier.rs`, `Sealed::still`, lines 166–175.
- `src/cache/frontier.rs`, `witness`, lines 126–150.
- `src/cache/frontier.rs`, `Seal::witness_packs`, lines 294–308.

The relevant code is:

```rust
fn still(self, path: &Path, now: FileFingerprint,
         since: Cutoff, budget: &mut u64) -> Option<Self> {
    if now == self.fp && since.stable(now) {
        return Some(self);
    }
    let digest = Some(witness(path, now, budget)?);
    (digest == self.digest).then_some(Self { fp: now, digest })
}
```

**How it happens:**

1. A stable file is sealed by `Sealed::new`. Since its fingerprint is considered stable, its entry has `digest: None`.
2. Its fingerprint subsequently changes.
3. `Sealed::still` cannot take the first shortcut.
4. It calls `witness`, which opens the file, streams its contents through BLAKE3, and checks its metadata.
5. If all that succeeds, the result of `witness` is wrapped in `Some`.
6. The comparison is therefore necessarily:

   ```rust
   Some(computed_digest) == None
   ```

   This is always false.

A concrete ordinary example is a stable multi-pack-index whose timestamp has changed. `Seal::witness_packs` supplies missing digests for packs and their indexes, but does not supply them for multi-pack-index files.

Furthermore, `Seal::capture` uses `no_limit` for those files, so the 32 MiB loose-object budget does not limit this unnecessary read.

This is distinct from finding 2: here the old digest is absent, whereas finding 2 requires an existing digest.

**What it means for a user: Low.**

The program can read and hash an entire large file immediately before discarding the old Frontier anyway. The result of the comparison is known before the read begins.

**The smallest correction:**

Check that an old digest exists before doing the expensive work, retaining the existing fast path:

```rust
if now == self.fp && since.stable(now) {
    return Some(self);
}

let expected = self.digest?;
let digest = witness(path, now, budget)?;
(digest == expected).then_some(Self {
    fp: now,
    digest: Some(digest),
})
```

This preserves the existing return decision while avoiding the unnecessary read when there is no digest to compare with.

**How sure I am:** High. A `Some` value cannot compare equal to `None`, independently of the contents of the file.

---

## Release assessment

Of these three, I would prioritize **finding 1** before release, particularly if repositories with many packs are an intended use case. Findings 2 and 3 are smaller, localized improvements.

None of these findings establishes an incorrect digest calculation, loss of Notebook data, or rejection of a valid Git operation. They are unnecessary-work defects in the supplied cache implementation. I would not assign a Critical or High rating to any of them.