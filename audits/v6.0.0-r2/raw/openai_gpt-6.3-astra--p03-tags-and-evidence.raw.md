I found **five issues worth checking before release** in the supplied files. They concern concurrent Git operations, incorrect diagnostics, comparison coverage, and the rejection of otherwise valid input.

This is a static review of the supplied code. I have not compiled or run it, and I distinguish behavior established by these files from behavior that depends on the omitted modules. I have limited the review to functional correctness and reliability, rather than looking for ways to defeat the cryptographic protections.

## Summary

| # | Severity | Finding | Confidence |
|---|---|---|---|
| 1 | High | Tag creation can delete a tag written by another Git command | High |
| 2 | Medium | Tag creation reports successful deletion without checking whether deletion succeeded | Very high |
| 3 | Medium | A valid signed tag can be rejected because 64 other signatures were tried first | Very high |
| 4 | Medium | `evidence find` describes a more comprehensive comparison than it performs | High |
| 5 | Low | `evidence find` can discard the actual reason it could not open a repository | Very high |

---

## 1. Tag creation can delete a tag written by another Git command

**Where:** `src/tag.rs`, `create()`, lines 448–461, particularly the read-back and deletion at lines 454–459.

**Severity:** High — unintended deletion of a Git reference.

**Confidence:** High.

### How it happens

After successfully running `git tag`, the function reads the newly created ref:

```rust
let created = repo.exact_ref(&full_ref)
    .map_err(BoltError::policy)?
    .ok_or_else(|| BoltError::policy("git tag created no tag"))?;
```

It subsequently uses the value it just read as authorization to delete the ref if the read-back check fails:

```rust
let _ = repo.run_output([
    "update-ref", "--no-deref", "-d",
    &full_ref, &created.to_hex()
]);
```

Consider two concurrent release jobs operating in the same repository:

1. Job A successfully creates its annotated tag `v1`.
2. Before A executes `exact_ref`, job B replaces `v1` with a lightweight tag on another commit.
3. A executes `exact_ref` and obtains the ID written by **B**.
4. A reads that object. It is an ordinary commit, so it does not have the annotated-tag header and digest lines A expects.
5. A executes `git update-ref -d`, supplying B's object ID as the expected old value.
6. Provided the ref has not changed again, Git deletes B's tag.

The expected-old-value argument to `update-ref` does not prevent this particular race. It protects against a change *after* `exact_ref`, not a change between tag creation and `exact_ref`.

### What it means for a user

A command can remove a tag successfully written by another command. In particular, one release job can undo the result of another while reporting a failure of its own.

### Smallest correction

Do not automatically delete a ref on read-back failure unless the program independently knows the object ID it created.

The smallest safe change is to leave the ref alone and report the failed read-back, asking the user to inspect it.

A more complete solution is to construct the annotated tag object first, retain its known ID, and perform conditional ref creation and cleanup using that ID.

---

## 2. The program says that it deleted a tag even when deletion failed

**Where:** `src/tag.rs`, `create()`, lines 459–460.

**Severity:** Medium — incorrect recovery instructions and repository state.

**Confidence:** Very high.

### How it happens

The entire result of the deletion command is discarded:

```rust
let _ = repo.run_output([
    "update-ref", "--no-deref", "-d",
    &full_ref, &created.to_hex()
]);
Err(BoltError::policy(format!(
    "tag {:?} did not read back as it was written, and was deleted",
    sanitize_for_tty(&tag)
)))
```

Once execution reaches this branch, the message is unconditional.

For example:

1. Tag creation succeeds.
2. The read-back check fails.
3. The ref cannot be locked for deletion because another Git operation holds its lock, or the Git directory has become read-only.
4. `git update-ref` exits unsuccessfully.
5. `git-bolt` reports that the tag **was deleted**.

The same incorrect message is produced if Git cannot even be started.

This is separate from finding 1: even when there is no competing replacement of the tag, a filesystem or process error can prevent cleanup.

### What it means for a user

The user can reasonably believe the failed operation left no tag behind. A subsequent attempt to create it fails because the tag still exists. More importantly, cleanup or release automation may proceed on an incorrect understanding of the repository's state.

### Smallest correction

Check both the result of starting Git and its exit status.

If deletion fails, report something like:

```text
The tag did not read back as it was written.
Could not remove it: <Git's diagnostic>.
Inspect the tag before continuing.
```

If automatic deletion is removed as suggested in finding 1, this problem disappears with it.

---

## 3. A valid signed tag can be rejected because 64 other signatures were tried first

**Where:** `src/tag.rs`, `find_signed_tag()`, lines 305–355, especially lines 313–314, 326–330 and 344–354.

**Related documentation:** `SPEC.md` §7.2, `signed-tag`, and §9, lower implementation limits.

**Severity:** Medium — a valid dependency can prevent a build from proceeding.

**Confidence:** Very high for this function; the calling policy implementation is not supplied.

### How it happens

The function has two independent limits:

```rust
const MAX_SIGNATURES: usize = 64;
const MAX_REASONS: usize = 8;
```

Consider an ordinary repository with 65 annotated, signed release tags on one commit. All state the correct digest for the requested scope.

In the order returned by `repo.refs`:

- The first 64 have signatures that Git cannot verify with the current user's keys.
- The 65th has a signature that Git would accept.

This can occur, for example, after a repository has changed its release-signing keys and the user has configured only the current one.

For each of the first 64 tags, the function reaches:

```rust
signatures += 1;
match check_signature(verifier.repo, &oid) {
    Ok(signer) => return Ok(format!("{name} ({signer})")),
    Err(why) => why,
}
```

For the 65th tag, it instead reaches:

```rust
Ok(_) if signatures == MAX_SIGNATURES =>
    format!("not checked: {MAX_SIGNATURES} others were"),
```

It never asks Git about that signature.

There is a second problem: by this point, all eight available diagnostic slots have already been filled. Consequently, the reason explaining the limit is discarded:

```rust
if reasons.len() < MAX_REASONS {
    reasons.push(format!("{name}: {reason}"));
}
```

The final result is an error beginning with:

```text
no signed tag states the digest of commit ...
```

That conclusion is not established. The function stopped checking candidates.

### What it means for a user

A dependency that meets the documented `signed-tag` requirement can be refused. The user is not told that the search was incomplete, so investigating keys, signatures and digests may not explain the failure.

This also conflicts with §9:

> A program may have lower limits if it says so when it reaches one.

The current diagnostic limit prevents it from saying so in this case.

### Smallest correction

At minimum, keep a separate flag or counter for signatures skipped because of the limit. Report it independently of `MAX_REASONS`.

For example:

```text
No acceptable signature was found among the 64 checked.
1 further candidate was not checked because of the signature limit.
```

To meet the unrestricted existence requirement in §7.2, continue searching until an acceptable tag is found or all candidates have been examined.

I would retain the resource limit only if it is explicitly documented and the incomplete result is clearly distinguished from a completed unsuccessful search.

---

## 4. `evidence find` describes a more comprehensive comparison than it performs

**Where:**

- `src/evidence.rs`, `Evidence::find()`, lines 344–374.
- `src/evidence.rs`, `below()`, lines 405–422.
- `src/evidence.rs`, `Display for FindReport`, lines 443–450.

**Related documentation:** `SECURITY.md`, *One ID has two contents*.

**Severity:** Medium — misleading comparison coverage during an investigation.

**Confidence:** High about the roots selected by this code. The exact contents of `Verifier::computed()` depend on the omitted `chain` module.

### How it happens

The documentation describes the command as follows:

> It compares the two clones object by object.

The success message is:

```text
Every object that is in more than one of them is the same there.
There is no hash collision.
```

But the implementation does not request an enumeration of the objects of either repository.

The initial objects are taken from the saved evidence:

```rust
let mut start: Vec<(ObjKind, GitOid)> =
    copies.iter().map(|copy| (copy.kind, copy.oid)).collect();
```

For each repository, the only additional starting point requested is its `HEAD` commit:

```rust
start.extend(
    repo.rev_parse("HEAD^{commit}")
        .ok()
        .map(|head| (ObjKind::Commit, head))
);
```

`below()` then asks the verifier to compute objects starting from those roots.

An ordinary example is two repositories with:

- The same `main` branch checked out.
- Another branch containing a commit not reachable from `main`.
- No previously saved evidence.

The other branch is not requested as a starting point anywhere in `Evidence::find()`. Nor does this function enumerate tags or the full object database.

The numbers in the report come from:

```rust
report.0.push((path.clone(), here.len(), shared));
```

Here, `here.len()` is the number of results collected from `verifier.computed()`, not an independently established count of the repository's objects.

Consequently, the report provides no repository-wide denominator against which the user can assess completeness.

The comment above `find()` is actually more precise than the user-facing documentation:

```rust
/// Compares repositories: every object of which there is a copy,
/// the commits that are checked out, and all that these lead to.
```

### What it means for a user

A user following the investigation instructions can mistake a complete comparison of the selected histories for a complete comparison of the repositories.

This distinction matters even in entirely healthy repositories containing several independent branches. A count showing that every examined object was shared does not establish that every repository object was examined.

To establish the precise traversal behavior and counts, I would also inspect `Verifier::computed()`, `Verifier::commit()` and `Verifier::hash_object()` in `src/chain.rs`.

### Smallest correction

If the restricted traversal is intentional, change the documentation and success message to state its scope explicitly.

For example:

```text
Compared objects reached from the repositories' HEAD commits
and previously saved evidence.

All shared objects examined were equal.
Other objects in the repositories were not necessarily examined.
```

The report should also label its counts as **objects examined**, rather than implying that they are repository totals.

If a repository-wide comparison is the intended contract, the implementation needs repository-wide enumeration instead.

---

## 5. `evidence find` can discard the actual reason it could not open a repository

**Where:** `src/evidence.rs`, `Evidence::find()`, lines 347–364.

**Severity:** Low — misleading error that can obstruct troubleshooting.

**Confidence:** Very high.

### How it happens

When opening a repository fails, its diagnostic is saved:

```rust
Err(e) => found.push(BoltError::policy(
    format!("{}: {e}", path.display())
)),
```

But immediately after the loop, the function can return a different error without using `found`:

```rust
if start.is_empty() || (repos.len() < 2 && copies.is_empty()) {
    return Err(BoltError::policy(
        "there is nothing to compare: name the directory of another clone"
    ));
}
```

A concrete example at the API level:

1. Create a new Git repository without any commits or saved evidence.
2. Supply its directory and the nonexistent directory of a second repository to `Evidence::find()`.
3. The first repository supplies no `HEAD` commit.
4. Opening the second directory fails. Its error is appended to `found`.
5. `start` is empty, so the function returns the generic error.

The error explaining which directory could not be opened, and why, is lost.

The same problem occurs if all the supplied repositories fail to open.

### What it means for a user

The user is told to name another clone even though they have already done so. A misspelled path, permission problem or repository-opening error is concealed by an unrelated diagnostic.

### Smallest correction

Report the accumulated opening errors before returning the generic nothing-to-compare error:

```rust
if start.is_empty() || (repos.len() < 2 && copies.is_empty()) {
    BoltError::all(found)?;
    return Err(BoltError::policy(
        "there is nothing to compare: name the directory of another clone"
    ));
}
```

Alternatively, add the generic diagnostic to `found` and combine them, preserving the path-specific errors.

---

## Release recommendation

I would fix **finding 1 before releasing 6.0.0**. It concerns deletion of a Git ref, and the existing conditional deletion does not provide the ownership guarantee it appears to provide.

Findings 2, 3 and 5 are comparatively small corrections with straightforward regression tests. Finding 4 requires a decision about the intended comparison scope, but its reporting and documentation can be corrected without changing the traversal implementation.

I would add these regression tests:

| Test | Required result |
|---|---|
| Another process replaces a newly created tag before read-back | The replacement survives |
| Cleanup fails because the ref is locked | No claim that deletion succeeded |
| The 65th signed-tag candidate is the first acceptable one | Success, or an explicit incomplete-search diagnostic |
| Two repositories have additional independent branches | The reported comparison scope is accurate |
| Empty repository and nonexistent second repository | The second repository's opening error is preserved |

I found no separate, sufficiently established mistake in `src/error.rs` that I would add to this report. In particular, the ordering implemented by `FailureKind::rank()` is consistent with the exit-code precedence specified in `SPEC.md` §8.