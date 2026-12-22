I found one mistake that I am sure of in these files.

## A large, well-formed stamp makes verification take quadratic time

**Where:** `src/chain/stamp.rs`, `Record::new`. For each `p=` part, this line searches all the earlier ones:

```rust
if parents[..n].iter().any(|(earlier, other)| earlier == id && other != digest) {
```

`Record::of_parent` has the same problem on a smaller scale. It searches the list from the start for each ID that it is asked about.

**How it happens:**

1. Somebody makes a commit with an ordinary `tree`, `author` and `committer`, and one line `bolt-links b31 sha1 t=<ID>:<digest> p=<ID>:<digest> p=...`. Every `p=` has a different, invented ID and any valid version 1 digest. The commit needs no real parents, because a record does not have to be for the commit that carries it (`SPEC.md` §4.1).
2. In the `sha1` format each `p=` part takes 96 bytes. About 699,000 of them fit into the 64 MiB that `SPEC.md` §9 allows for a commit.
3. `Stamps::read` calls `Record::decode`, which collects all the parts and calls `Record::new`. No ID occurs twice, so `any` never stops early. That makes about 2.4 × 10¹¹ comparisons, over a list of about 37 MB.
4. At 1 ns per comparison this is about four minutes of one core. It is probably longer, because the list does not fit into most processor caches. I calculated this and did not measure it.
5. The line is well-formed, so the commit is not refused at the end. Any later check that reads the commit again takes as long again.

If the commit also has many real parents, and `of_parent` is called once for each, that adds a second quadratic search. With about 466,000 of each, it can be of similar size.

The call from the hook is in `src/chain/verify.rs`, which is not shown. I would have to see it, and the size check in `src/git`, to confirm that nothing limits the number of parts earlier. `SPEC.md` names no such limit.

**What it means for a user:** `Medium`. Anyone who can put a commit on a branch that you fetch can make the hook, or `git bolt verify`, seem to hang for minutes or longer. Nothing wrong is accepted. The comment on `Stamps::note` ("a commit can hold millions of them") shows that such commits were considered for the names of formats, but not here.

**The smallest correction:** Look for contradictions with a map in `Record::new`:

```rust
let mut seen = HashMap::with_capacity(parents.len());
for (id, digest) in &parents {
    // the two checks of the format and of the directory's ID, as now
    if seen.insert(*id, *digest).is_some_and(|other| other != *digest) {
        return Err(malformed("two digests for one parent"));
    }
}
```

This accepts and refuses the same records as now. For `of_parent`, either keep such a map in `Record`, or have the caller build one when it checks a commit with many parents.

**How sure I am:** Very sure about the quadratic search and that such a line is accepted as well-formed. Fairly sure that the hook reaches it, because `SPEC.md` §3.3 requires every commit with a malformed stamp to be refused. The time is an estimate.

## What I checked without finding a mistake

- **Text of digests:** Base32 and hexadecimal encoding and decoding, the version bits, the ranges for shortened digests, and digests in names.
- **Commits:** the division into header, fields and message, commits without a message, and the fields that each of the three formats leaves out.
- **Directories:** the order and duplicates of names, the modes, the depth limit, hashing in parts, and the separation of cached results that depend on `G`.
- **Tags:** the limit of 64 tag objects, and the comparison of the stated type with the real one.
- **Stamps:** reading them against `SPEC.md` §4.1, and where a new one is put and what it replaces.
- **Older formats:** `src/chain/legacy.rs` against `LEGACY.md` §1 and §2.

These results depend on functions that are not shown, mainly `parse_commit`, `check_git_tree`, `tree_entry_at`, `parse_tag_target`, `Held`, `DigestCache`, `sign` and `verify.rs`. I could not check those, nor how the program handles simultaneous commands, interruptions or a full disk.