I can review the supplied code for functional correctness, format compliance, compatibility, and unnecessary refusals. I can’t help discover ways to bypass the workflow scanner or defeat the program’s integrity checks. Consequently, this is a partial review, not assurance that `scan_workflow` finds every action that YamlDotNet 5.3 would find.

I found three concrete correctness issues and one performance issue in the permitted scope. All four are based on static inspection; I have not compiled or executed the program.

## Summary

| # | Severity | Finding | Confidence |
|---|---|---|---|
| 1 | Medium | The index writer can produce a shard larger than its own format permits | High |
| 2 | Low | A directory whose name ends in `.yml` or `.yaml` is treated as a workflow file | High |
| 3 | Low | A conflicting lockfile scope is reported as a different digest, even when the digests are identical | High |
| 4 | Low | Lockfile generation repeatedly scans the entire old lockfile unnecessarily | High |

## 1. The index writer does not enforce the 64 MiB shard limit

**Where:** `src/index.rs`, `encode_shard`, lines 68–79; `decode_shard`, lines 82–100; `write_shards`, lines 198–204. See also `SPEC.md`, §6.

**How it happens**

The specification says:

> There is at least one, and a file has at most 64 MiB. A reader refuses a file that is different in any way.

`encode_shard` sorts the entries, removes duplicates, and serializes the remaining rows. It then calls `decode_shard` to validate the result.

Neither function checks the total length against 64 MiB.

For example, consider a SHA-256 repository, where each row occupies 64 bytes. A shard containing 1,048,576 distinct rows occupies:

```text
8-byte header + 1,048,576 × 64-byte rows
= 67,108,872 bytes
```

That is eight bytes more than 64 MiB.

Provided the rows meet the other format requirements, `encode_shard` returns `Ok` and `write_shards` proceeds to write the file.

The remote index reader, on the other hand, passes `MAX_METADATA_OBJECT_BYTES` to `run_remote` when reading a shard. Whether that reader rejects the resulting index depends on the definitions of that constant and `run_remote`, which are not supplied.

The violation of the writer's specified format does not depend on those missing definitions.

**What it means for a user:** **Medium.** A sufficiently large repository can successfully generate an index that a conforming reader must refuse. This is unlikely to affect ordinary repositories, but it is a definite format incompatibility.

**Smallest correction**

Check the size in `decode_shard` before decoding the rows. Also check the number of rows in `encode_shard` after deduplication and before allocating the serialized result.

For example:

```rust
const MAX_SHARD_BYTES: usize = 64 << 20;
```

In the encoder:

```rust
let row_len = 32 + format.oid_len();
if rows.len() > (MAX_SHARD_BYTES - 8) / row_len {
    return Err("an index file exceeds 64 MiB".to_owned());
}
```

In the decoder:

```rust
if raw.len() > MAX_SHARD_BYTES {
    return Err("an index file exceeds 64 MiB".to_owned());
}
```

If `MAX_METADATA_OBJECT_BYTES` already has the required value and type, reuse it rather than introducing another constant.

**Confidence:** High. The omission is directly visible in both functions.

---

## 2. A directory ending in `.yml` or `.yaml` is treated as a workflow

**Where:** `src/pins/workflow.rs`, `first_files`, lines 456–467; `actions_used`, lines 426–435.

**How it happens**

Create a repository with this ordinary directory structure:

```text
.github/
└── workflows/
    ├── ci.yml
    └── archive.yml/
        └── README.md
```

`ci.yml` is a regular workflow file. `archive.yml` is a directory containing documentation.

`first_files` obtains the path of every directory entry and filters them using:

```rust
let is_yaml = |path: &PathBuf|
    path.extension().is_some_and(|end|
        end.eq_ignore_ascii_case("yml")
        || end.eq_ignore_ascii_case("yaml"));
```

Both paths satisfy that predicate. There is no check that the entry is a file rather than a directory.

`actions_used` subsequently passes both paths to `read_text_file`.

For the directory, an ordinary file-reading implementation returns an error, so verification or lockfile generation stops even though the actual workflow is perfectly readable.

The same issue applies to directories named, for example, `examples.yaml`.

The implementation of `read_text_file` in `src/fsutil.rs` is not supplied, so I cannot confirm the exact diagnostic. The fact that a directory is incorrectly included in the list of workflow files is established by the shown code.

**What it means for a user:** **Low.** An unrelated directory can prevent the user from checking or updating otherwise valid workflows.

**Smallest correction**

Filter out directories while processing the directory entries, using `DirEntry::file_type()` and propagating errors from that operation. Preserve the existing treatment of symbolic links and other non-regular entries rather than changing that behavior incidentally.

Add a regression test alongside `follows_local_actions_to_the_outside_actions_they_use` that creates the directory structure above and expects only the regular workflow to be counted.

**Confidence:** High that the directory is selected incorrectly; the precise downstream error depends on `read_text_file`.

---

## 3. Conflicting scopes are incorrectly diagnosed as conflicting digests

**Where:** `src/pins/policy.rs`, `Row`, lines 44–49; `parse_lockfile`, lines 117–131, particularly lines 124–127.

**How it happens**

Take any valid version-4 lockfile containing a `tree` row. Duplicate that row, changing only its scope to `commit`.

The two rows now have identical repositories, IDs, and digest strings, but different scopes.

For example, the relevant columns are:

| Repository | ID | Scope | Digest |
|---|---|---|---|
| `owner/project` | Same valid ID | `tree` | Same valid digest |
| `owner/project` | Same valid ID | `commit` | Same valid digest |

`parse_lockfile` does this:

```rust
match rows.insert(key, row) {
    Some(other) if other != row =>
        Err("another row has a different digest for the same action".to_owned()),
    _ => Ok(()),
}
```

`Row` derives `PartialEq` and contains both `scope` and `digest`. Consequently, the scope difference makes `other != row` true.

The program reports that the digest is different, even though the two digest strings are identical.

Refusing the file is correct under §7.1. The explanation of the refusal is incorrect.

**What it means for a user:** **Low.** Someone resolving a merge conflict in a lockfile is directed to investigate the wrong column. In a program specifically concerned with digest disagreements, accuracy in this diagnostic is especially useful.

**Smallest correction**

Change the message to cover both possible differences:

```rust
Some(other) if other != row => Err(
    "another row has a different scope or digest for the same action"
        .to_owned(),
),
```

Alternatively, distinguish scope disagreements from digest disagreements explicitly.

**Confidence:** High. This follows directly from the derived equality implementation and the error condition.

---

## 4. Generating a lockfile repeatedly scans the entire old lockfile

**Where:** `src/pins/mod.rs`, `lock_pins`, lines 249–263, particularly line 258.

**How it happens**

For every action occurrence, `lock_pins` computes the greatest scope previously used for its repository:

```rust
let before = old.iter()
    .filter(|((repo, _), _)| *repo == action.repo)
    .map(|(_, row)| row.scope)
    .max();
```

This visits every row of the old lockfile, even though the lockfile is a `BTreeMap` ordered first by repository.

It also runs before the action occurrences are consolidated into `pins`.

For example, consider a repository with generated workflows containing 1,000 action occurrences and an existing lockfile containing 1,000 rows. This expression alone examines 1,000,000 rows. Repeated uses of the same action do not reduce that number.

The previous scope of a given repository cannot change during this operation: `old` is an immutable reference. There is no need to calculate it repeatedly.

This is separate from the cost of fetching and verifying the repositories.

**What it means for a user:** **Low.** Large repositories with many generated workflows can spend unnecessary time preparing a lockfile. The result is not incorrect, but the preparation work grows quadratically when both the number of action occurrences and the size of the lockfile grow together.

**Smallest correction**

Compute the maximum old scope for each repository once, before the action loop:

```rust
let mut old_scopes = BTreeMap::<&str, Scope>::new();

for ((repo, _), row) in old {
    old_scopes
        .entry(repo.as_str())
        .and_modify(|scope| *scope = (*scope).max(row.scope))
        .or_insert(row.scope);
}
```

Then replace the full scan with:

```rust
let before = old_scopes.get(action.repo.as_str()).copied();
```

This preserves the documented behavior of retaining the greatest scope previously used for a repository.

**Confidence:** High regarding the unnecessary repeated work. Its practical contribution to total running time would require measurement.

---

Of these findings, **I would correct the shard-size omission before freezing the version-6 format**. It is the only one above that can cause the program to write data contrary to an explicit interoperability requirement in `SPEC.md`. The remaining three concern usability and efficiency.