I found one mistake I am sure of in the code shown, and one place I could not follow to the end. Everything else I compared against `SPEC.md` and `LEGACY.md` agrees with them.

## 1. A stamp with very many `p=` parts takes quadratic time to read

**Where:** `src/chain/stamp.rs`, `Record::new`, the loop over `parents`, and in it the line `if parents[..n].iter().any(|(earlier, other)| earlier == id && other != digest)`. It is reached from `Record::decode`, which `Stamps::read` calls.

**How it happens:**
1. Somebody you fetch from sends a commit whose header has one line `bolt-links b31 sha1 t=<ID>:<digest> p=<ID>:<digest> p=<ID>:<digest> ...` with several hundred thousand `p=` parts.
2. The line is well-formed by `SPEC.md §4`. The `p=` parts need not name real parents (§4.1 says everything else in the record is ignored), so the commit can have no parents at all and still be valid for Git.
3. The same `p=<ID>:<digest>` may be repeated, because only two *different* digests for one ID are refused. Such a commit compresses to a few kilobytes in a pack.
4. For each part, `Record::new` scans all earlier parts. The scan only stops early when it finds a conflict, so a valid line always costs n²/2 comparisons.
5. Each part is 96 bytes. With the 64 MiB limit of §9 for a commit, that is about 700,000 parts and about 2.4 × 10¹¹ comparisons over a vector of about 45 MB. My rough estimate is many minutes of CPU for each such commit, and a history can hold many of them.

Nothing wrong is accepted. The program only appears to hang.

**What I could not see:** I assume `verify.rs` calls `Stamps::read` for every commit that a hook verifies. I also assume `read_commit` allows commits up to the 64 MiB of §9, and not a lower limit. Neither is shown.

**What it means for a user:** Medium. A server, a mirror or a branch in a pull request can make `git fetch`, `git pull` or `git clone` with the hook stand still for a long time. The user has to interrupt it, and cannot fetch that history with the hook on.

**The smallest correction:** replace the inner scan with a map, in `Record::new`:

```rust
let mut seen: HashMap<&GitOid, &B3Digest> = HashMap::with_capacity(parents.len());
for (id, digest) in &parents {
    // the two existing checks of format and of `*id == tree.0` stay
    if seen.insert(id, digest).is_some_and(|earlier| earlier != digest) {
        return Err(malformed("two digests for one parent"));
    }
}
```

`Record::of_parent` is also a linear scan. If `verify.rs` calls it once per parent, a commit with many real parents and many `p=` parts has the same problem there, and one map built per record would serve both.

**How sure I am:** High that the function is quadratic for valid input. Medium on how long it takes in practice and on the two assumptions above.

## 2. Could not follow: modes with zeros in front, such as `040000`

**Where:** `src/chain/hash.rs`, `tree_digest_with`, the call `encode_tree_entry(&mut open.encoded, entry.mode, entry.name, &target)`.

`SPEC.md §3.2` says a mode with zeros in front is accepted and hashed without them (`040000` becomes `40000`). `encode_tree_entry` writes the mode exactly as it gets it. Whether that is right depends on `tree_entry_at` and `check_git_tree` in `src/git.rs`, which are not shown.

- If `tree_entry_at` returns the mode as it is in the tree, the digest differs from the specification and from the Python vectors.
- If `check_git_tree` refuses such modes, old repositories that have them are refused although §3.2 allows them.
- If `tree_entry_at` strips the zeros, there is no mistake.

The tests shown do not cover this. `plainly` in `hash.rs` only builds trees with modes that have no zeros in front. This is a question, not a finding.

## What I checked and found right

- **`base32.rs`, `hex.rs`, `digest.rs`:** the bit layout, the version in the last character, the refusal of every text that is not canonical, `range`, and `Digest::in_name` against §2.2, §5.1 and `LEGACY.md §3`.
- **`canonical.rs`:** the contexts, `HeaderBlocks`, which fields are left out in each of the three formats, how a commit with and without a message ends, the checks of modes and of Git's order, and the bytes of a tree entry. I found no two different commits or trees that give the same canonical bytes, other than what §3.4 states.
- **`stamp.rs`:** which `bolt-links` fields are read, refused or left alone (§4.1), consistent with what `canonical.rs` leaves out of the digest.
- **`write.rs`:** `add_record` does not change the `b31` digest in any case, including a commit without a message. The stamped copy is verified again before its ID is returned.
- **`hash.rs`:** the depth limit with and without known directories, the handling of directories that depend on a commit's submodule digests, and the limit of 64 tag objects.
- **`legacy.rs`:** the rules of `LEGACY.md §2.1` and `§2.2`, including which digests are compared for `blake3` and which are not for `blake3-v3`.