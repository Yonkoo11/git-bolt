I found five functional mistakes in the supplied files. The first three concern ordinary Git operations; the other two concern configuration and diagnostics.

This is a static review, not a report of executed tests. I have limited it to functional correctness and compatibility, rather than looking for security vulnerabilities or ways to defeat the integrity checks. Where the outcome depends on code that is not shown, I have identified that dependency.

| # | Mistake | Severity | Confidence |
|---|---|---|---|
| 1 | A refused fetch can delete an unrelated `FETCH_HEAD` | Medium | High |
| 2 | An ignored repository can still have a symbolic-ref operation refused | Medium | High |
| 3 | A non-executable Git earlier in `PATH` can prevent use of a working Git | Medium | Very high |
| 4 | A valid installation path makes the hook appear to have been changed | Low | Very high |
| 5 | A repository with `promisor=false` is diagnosed as a partial clone | Low | Very high |

## 1. A refused fetch can delete an unrelated `FETCH_HEAD`

**Where:** `src/hooks/fetch.rs`, `fetch`, lines 64–86, 88–95 and 103–105.

**How it happens:**

1. Make an ordinary successful fetch that leaves a useful `FETCH_HEAD`.
2. Run another fetch through git-bolt, this time specifying `--no-write-fetch-head`. For example, the arguments passed to `fetch` could be:

   ```text
   --no-write-fetch-head origin main:refs/remotes/origin/main
   ```

3. Suppose the reference-transaction hook refuses this second fetch for a legitimate policy reason.

Git's `--no-write-fetch-head` option means that Git does not write `FETCH_HEAD` during the second fetch. The file therefore still belongs to the first fetch.

Nevertheless, git-bolt does this when it finds the nonzero hook result:

```rust
let _ = fs::remove_file(fetch_head);
return Ok(Fetched::Refused(code));
```

The later verification-error path also removes the file unconditionally.

This is different from the documented removal of a `FETCH_HEAD` containing commits that were refused. In this case the file contains the result of an earlier, successful operation.

The command-line argument parser is not shown, so I cannot confirm whether it permits this option to reach `fetch`. The problem exists at the `fetch` function's interface.

**What it means for a user:** **Medium.** An unrelated fetch result disappears despite the user explicitly asking Git not to write that file. This does not itself delete the corresponding Git objects.

**Smallest correction:** Track whether this invocation is supposed to write `FETCH_HEAD`, and condition both removal sites on that. Also avoid treating the previous file as the result of this invocation when constructing the post-fetch verification list.

**Confidence:** High about the function's behavior; conditional on the omitted CLI argument handling for command-line reachability.

---

## 2. An ignored repository can still have a symbolic-ref operation refused

**Where:**

- `src/hooks/events.rs`, `wanted_repo`, lines 18–24.
- `src/hooks/events.rs`, `check_symbolic`, lines 193–199.
- `src/hooks/events.rs`, `run_reference_transaction_hook`, lines 228–246.
- `src/hooks/ignore.rs`, module documentation, lines 1–3.

**How it happens:**

Consider a repository covered by a valid global `bolt.ignorePaths` entry. The documentation says that the hooks do nothing in such repositories.

Now consider a prepared transaction consisting entirely of a symbolic-ref update, where the symbolic ref has a name containing a syntactically valid digest. For example, the transaction has the form:

```text
<40 zeroes> ref:refs/heads/main refs/tags/release+b3-<valid digest>
```

Here the placeholders stand for a full zero OID and a full digest in the format accepted by `Digest::in_name`.

The hook takes this branch:

```rust
if !updates.iter().any(|update| matches!(update.target, RefTarget::Object(_))) {
    // `git init` writes HEAD before there is a repository to open.
    return updates.iter().try_for_each(check_symbolic);
}
```

`check_symbolic` returns an error for that name.

The call to `wanted_repo()`, which would recognize the ignored repository, is **after** this return. Consequently the ignore setting is never consulted for this transaction.

I would need the omitted digest parser to provide a literal example digest guaranteed to be accepted by this particular version. The control-flow error does not depend on which digest encoding it accepts.

**What it means for a user:** **Medium.** A Git operation can be stopped in a repository that the user has expressly excluded from hook processing.

**Smallest correction:** Keep the special case needed for `git init`, but distinguish it from symbolic-only transactions that actually need a policy decision. If there is a symbolic update that would cause an error, consult the repository's ignore setting before returning that error.

Add a regression test covering a digest-named symbolic ref in an ignored, already initialized repository, as well as the existing initialization use case.

**Confidence:** High.

---

## 3. A non-executable Git earlier in `PATH` can prevent use of a working Git

**Where:** `src/git.rs`, `resolve_real_git`, lines 201–218, and `is_executable_file`, lines 220–233, particularly line 227.

**How it happens:**

On Unix, the test for an executable file is:

```rust
meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
```

This tests whether **some** execute permission bit is set, not whether the current user can execute the file.

For a concrete example, as an ordinary non-root user on Linux:

```sh
d=$(mktemp -d)
printf '#!/bin/sh\nexit 0\n' > "$d/git"
chmod 001 "$d/git"
```

The file belongs to the current user. Its owner-execute bit is clear, while its other-execute bit is set. Unix uses the owner permissions for this user, so this user cannot execute it.

Now put that directory before the directory containing a working Git:

```sh
PATH="$d:/usr/bin:/bin"
```

With `GIT_BOLT_REAL_GIT` unset, call `resolve_real_git()`.

The first candidate passes `is_executable_file`, so git-bolt selects it. The subsequent attempt to start Git fails with permission denied. It does not proceed to the working Git later in `PATH`.

The same discrepancy can arise with access-control lists and some filesystem mount options.

**What it means for a user:** **Medium.** Git itself can be usable while git-bolt fails to open any repository. This can also prevent Git operations that depend on the hooks.

**Smallest correction:** On Unix, use an effective-user executable-access check in addition to checking that the candidate is a regular file. Continue searching `PATH` when the candidate cannot be executed by the current user.

Keep the existing explicit-path and absolute-path requirements.

**Confidence:** Very high. The permission-bit example follows directly from Unix file-access rules and the predicate in the code.

---

## 4. A valid installation path makes the hook appear to have been changed

**Where:** `src/hooks/setup.rs`, `command`, lines 34–45; `program_of`, lines 49–58; `configured`, lines 77–100; and `HookState::of`, lines 120–133.

**How it happens:**

Install git-bolt under a valid Unix path containing a semicolon followed by a space, for example:

```text
/opt/Build; Tools/git-bolt
```

`command` produces a shell-quoted command whose last part is equivalent to:

```sh
; exec '/opt/Build; Tools/git-bolt' __hook-reference-transaction
```

This is valid shell syntax. The semicolon inside the single quotes is part of the filename.

However, `program_of` parses the command with:

```rust
let program = before.rsplit_once("; ").map_or(before, |(_, last)| last);
```

The last occurrence of `"; "` is inside the quoted filename. The string that remains is:

```text
Tools/git-bolt'
```

That fails the subsequent quote checks, and `program_of` returns `None`.

For a running hook, `HookState::of` interprets this as a changed hook.

This can be reproduced with a small unit test alongside the existing command-parsing tests:

```rust
#[test]
fn semicolon_in_installation_directory() {
    let exe = "/opt/Build; Tools/git-bolt";
    let cmd = command(exe, VERIFY, true, &[VERIFY]);

    assert_eq!(program_of(&cmd, VERIFY).as_deref(), Some(exe));
}
```

The current implementation fails this assertion.

**What it means for a user:** **Low.** A correctly installed hook can be reported as changed, including immediately after it was installed by git-bolt itself. The generated shell command is not necessarily broken; it is the recognition of that command that is broken.

**Smallest correction:** Find the final command separator outside shell quotes rather than using an unrestricted `rsplit_once`. Preserve support for the older command forms covered by the existing tests.

**Confidence:** Very high.

---

## 5. A repository with `promisor=false` is diagnosed as a partial clone

**Where:** `src/git.rs`, `GitRepo::is_partial_clone`, lines 614–622, and `GitRepo::begin_batch`, lines 642–651.

**How it happens:**

Create an ordinary repository that has never been a partial clone and explicitly set a remote's promisor property to false:

```sh
git init example
cd example
git config remote.origin.promisor false
```

The following Git command succeeds and prints the setting:

```sh
git config --get-regexp '^remote\..*\.promisor$'
```

Its output is:

```text
remote.origin.promisor false
```

But `is_partial_clone` tests only the command's exit status:

```rust
self.run_output(["config", "--get-regexp", "^remote\\..*\\.promisor$"])
    .is_ok_and(|out| out.status.success())
```

It therefore returns `true` and caches that answer.

For example, call `object_info` on a nonexistent SHA-1 object in this new repository:

```rust
repo.object_info(&GitOid::Sha1([0x11; 20]))
```

When the batch command reports that the object is missing, `begin_batch` replaces the diagnostic with one containing:

```text
this is a partial clone, and `git bolt help disable` says how to leave it out
```

The repository is not a partial clone. The configuration explicitly says that this remote is not a promisor.

Other callers of `is_partial_clone`, if any, are not shown, so I cannot determine whether they also reject otherwise valid operations on this basis.

**What it means for a user:** **Low** for the demonstrated path. A user investigating a missing object receives an incorrect explanation and irrelevant advice.

**Smallest correction:** Ask Git for the boolean values, not just the existence of matching keys. Count a remote as a promisor only if its effective value is true. Account for repeated settings of the same remote key, for which the effective value matters.

**Confidence:** Very high for the incorrect classification and diagnostic.

---

Of these, I would prioritize **#1 and #2** before release. They change the outcome of Git operations in ways that contradict an explicit user choice. The others are comparatively straightforward compatibility and diagnostic fixes.