# Review of `git-bolt` 6.0.0: promises against code

I read the code and ran nothing. Where a finding depends on how Git behaves, I say so. I found one High, four Medium and seven Low problems. The core (digests, stamps, exact comparison, YAML refusal) holds.

## 1. The promises

| # | Promise | Holds? | Where |
|---|---|---|---|
| 1 | A commit's digest covers all files, the message and the history; what is not covered is listed | Yes | `canonical.rs` `canonical_commit`; `chain/verify.rs` `Open::new`/`close` |
| 2 | A stated digest is always compared by the rules of its own format, and one of an unknown version is refused | Yes | `Digest::from_b3`, `Verifier::check` |
| 3 | `check` compares the name, `Bolt-Tree`, `Bolt-Commit` and `--expect` | Yes | `hooks/check.rs` `check_revision` |
| 4 | `check --json` prints nothing on stdout if a digest is wrong | Yes | `commands.rs` `check` |
| 5 | The hooks compare names, tag messages and stamps before a branch or tag is written | Yes | `events.rs` `verify_and_record`, `refs.rs` `verify_ref` |
| 6 | `git bolt fetch` checks what you fetch against the digests in names | **No, F1** | `refs.rs` `parse_fetch_head`, `hooks/fetch.rs` |
| 7 | Hooks and `git bolt fetch` write nothing that differs from the Notebook | **No, F2** | `events.rs` `verify_and_record` |
| 8 | `git bolt verify` verifies all branches and tags | **No, F3** | `git.rs` `refs` |
| 9 | A digest in a signed tag can only be replaced by someone with an accepted key | **No, F4** | `tag.rs` `peel`, `verify_tag`, `find_signed_tag` |
| 10 | `--verify-sig` checks each tag that states a digest | Except F1 and F4 | `refs.rs` `verify_refs` |
| 11 | `--tree-only` accepts a digest in the name only with a checked signature | Yes | `tag.rs` `verify_tag` |
| 12 | Damage to the Notebook is reported | **No, F5** | `events.rs`, `notebook.rs` `read_log` |
| 13 | `migrate` compares the repository with the Notebook of version 5 | **No, F6** | `notebook/v5.rs` `compare` |
| 14 | `verify pins`: exit 1 for a missing row, 2 for other files; every lockfile row is checked | Yes | `pins/mod.rs` `verify_pins` |
| 15 | `verify pins` fails if something is missing | **Not for a named lockfile, F7** | `commands.rs` `PinFiles::read` |
| 16 | `pin` and `signed-tag` both have to be met, each with its scope | Yes, except F4 | `Policy::asks`, `Pin::verify_fetched` |
| 17 | `lock` never replaces a digest without verifying the old one | Yes | `lock_pins` |
| 18 | A workflow that is not understood is an error | Yes, I found no gap | `pins/workflow.rs` |
| 19 | `.bolt/` files cannot name a server | Yes | `policy.rs` `repo_name` |
| 20 | No hooks run where actions are fetched | **No, F8** | `git.rs` `NO_HOOKS` |
| 21 | Two answers for one ID in a run: exit 2 and a first line of its own | **Not always, F9** | `chain/held.rs` `top` |
| 22 | Commands that you type always verify everything | **No, F10** | `index.rs` `update`, `hooks/fetch.rs` |
| 23 | In a shallow clone, only a tag with a digest in its *name* is refused | **No, F11** | `tag.rs` `Peeled::check` |
| 24 | Other hooks of the repository do not run during `git bolt fetch` (`help.rs`) | **No, F12** | `hooks/fetch.rs` |
| 25 | `bolt.missing=error` refuses remote branches and tags without a complete stamp | Yes | `verify_refs` |
| 26 | `bolt.ignorePaths` counts only in the user's or system's configuration | Yes | `ignore.rs` `parse` |
| 27 | Hook results are dropped if an object file has changed | Yes | `cache/frontier.rs` `Seal` |
| 28 | A new tag is verified first and contains the right digests | Yes | `tag.rs` `measure`, `create` |
| 29 | `index fetch` verifies; a wrong index is exit 1 | Yes | `index.rs` `fetch`, `check` |
| 30 | Exit 4 only after Git has hashed two different objects to one ID | Yes | `evidence.rs` `compare` |
| 31 | `--read-only` records nothing and keeps no copy | Yes | `verify_repository`, `main.rs` |

## 2. What does not hold

### F1. `git bolt fetch` ignores a digest in the name of a tag that only `FETCH_HEAD` names: High

**Where:** `refs.rs`, `parse_fetch_head` keeps only the text before the first tab. `hooks/fetch.rs`, `fetch` then passes every object on under the name `"FETCH_HEAD"`:

```rust
fetched(&mut repo)?.into_iter().map(|oid| ("FETCH_HEAD".to_owned(), oid))
```

`peel` can only find a digest in the name it is given.

**How it happens:** The maintainers announced `v1.4.0+b3-D`. The server has put that lightweight tag on another commit.

```sh
git bolt fetch --no-tags origin refs/tags/v1.4.0+b3-D
git checkout FETCH_HEAD
```

1. No ref is written, so the hook has no tag to check.
2. Git writes `<oid>⇥⇥tag 'v1.4.0+b3-D' of <url>` to `FETCH_HEAD`, and git-bolt discards the name.
3. `stated` is empty. The program prints `OK, what was fetched is verified` and exits with 0.

An annotated tag without `Bolt-` lines behaves the same way. With `--verify-sig` neither tag is asked for a signature, because `stated` is empty. This is the neighbour of the `FETCH_HEAD` mistake that you found.

**What it means:** The user typed the announced digest, got other files, and was told that they were verified. `git bolt fetch` is also what you recommend for Git 2.36 to 2.53.

**Smallest correction:** Have `parse_fetch_head` also return the name. Map `tag 'X' of` to `refs/tags/X` and `branch 'X' of` to `refs/heads/X`, and use `FETCH_HEAD` only if there is neither. Then the digest, the inner name and the signature rule all apply.

**How sure:** Very sure.

### F2. If the Notebook cannot be locked, hooks and `git bolt fetch` skip the comparison and succeed: Medium

**Where:** `hooks/events.rs`, `verify_and_record`:

```rust
// What Git is about to write is right all the same.
Err(e) => { warnings.add(format!("nothing was recorded: {e}")); None }
```

The caller takes an error to mean that only the recording failed. But `Writer::record` also does the comparison, and if `Writer::open` fails, `record` never runs. In that case `had` also returns `true` (`map_or(true, ...)`), so older hook results are accepted without checking the Notebook's state.

**How it happens:**
- **Permanently:** `.git/.bolt-notebook.lock` was first created by root, for example through `sudo git fetch`. `share_like` typically gives it mode 0644, so the user can no longer open it for writing. Every later hook takes this path.
- **Once:** another process holds the lock for more than 10 seconds.

To reproduce it:
1. Let the Notebook record a repository.
2. Replace a loose blob with other valid content under the same ID.
3. Replace the lock file with a directory: `rm -f .git/.bolt-notebook.lock; mkdir .git/.bolt-notebook.lock`.
4. Run `git branch x`.

The branch is written, with only the warning `nothing was recorded`. Without step 3, this is exit code 2.

**What it means:** SECURITY.md says that Git does not write a ref if a digest in the Notebook is wrong. Here the check is off, and the warning does not say so.

**Smallest correction:** In the `Err` branch, call `Notebook::open(&common_dir, format)?.compare(&seen)?`, which needs no lock. Refuse on a difference or if that fails too. Only then is "nothing was recorded" a true warning. Hook results should not be reused in this case.

**How sure:** Very sure about the code path.

### F3. `git bolt verify` silently leaves out a ref that Git cannot read: Medium

**Where:** `git.rs`, `GitRepo::refs`. It runs `git for-each-ref` and looks at the exit code, but not at stderr.

**How it happens:** For a ref file that is empty, damaged or all zeros, Git prints `warning: ignoring broken ref refs/tags/v1.4.0` and exits with 0.

```sh
: > .git/refs/tags/v1.4.0      # as after a power failure; the tag must not also be in packed-refs
git bolt verify
```

The result is `git-bolt verify: OK`, with one ref fewer in the count. Git's warning is discarded.

**What it means:** README.md says that this verifies "all branches and tags". After disk damage, which is a case the README names, a tag or branch is passed over and the run succeeds.

**Smallest correction:** Run the command with `LC_ALL=C` and return an error if stderr has `ignoring broken ref` or `ignoring ref with broken name`. Exclude dangling symbolic refs, for which `git symbolic-ref -q <name>` succeeds. A stale `refs/remotes/origin/HEAD` is common and harmless.

**How sure:** Sure. Git's own tests (`t6301`) expect this warning with a successful exit.

### F4. The signature of an outer tag is accepted for a digest that only an unsigned inner tag states: Medium

**Where:** `tag.rs`. `peel` collects digests from every tag object on the way, but sets `signed` from `path.tags.first()`. `verify_tag` and `find_signed_tag` then have Git check only that outermost tag.

**How it happens:**

```sh
git bolt tag inner --unsigned
git tag -s outer inner -m "Release"
git bolt verify tag outer
```

This prints `digest: b3:..., as the tag says` and `signature: good`. But the signed bytes contain no digest, only the SHA-1 ID of `inner`. The `signed-tag` rule and `--verify-sig` accept it too.

**What it means:** SECURITY.md assumes that an attacker can make two objects with one ID, and says that only the holder of an accepted key can put another digest into a signed tag. Someone who prepares two colliding `inner` tags, and gets a maintainer to sign a tag on one, can later serve the other with another digest and commit. The signature stays good. This needs a tag on a tag, which is rare.

**Smallest correction:** Record in `Stated` whether the digest comes from the name or the outermost tag. Where a signature is required, demand a digest of the wanted scope from there. Still compare the inner ones.

**How sure:** Very sure about the behaviour. The attack needs the collision that you assume.

### F5. Damage to the Notebook can go unreported: Medium

**Where and how:** There are two ways.

1. **The hook loses its warning** (`hooks/events.rs`, `verify_and_record`).
   - If the header of `base` is damaged, `Writer::open` puts the Notebook aside and keeps the message in `damage`.
   - The new Notebook does not know the state in `frontier.prior`, so the loop reaches `continue` *before* `warnings.add(damage)`.
   - The second round opens the new, intact Notebook and has nothing to report. This is the usual case, because `bolt-frontier/` normally exists.
   - To reproduce it, flip a byte in the first 9,000 bytes of `.git/bolt-notebook/base`, then run `git commit`.
2. **A damaged log counts as shorter** (`notebook.rs`, `read_log`).
   - Reading stops at the first entry that does not fit, and nothing is said about the rest.
   - `append` then cuts the rest off with `set_len`.
   - If a byte in the first entry flips, up to 4,096 records are lost. `git bolt verify` says `OK` and records the objects as they are now. `doctor` does not report damage either.

**What it means:** A failing disk can damage an object and the Notebook together. The user then loses the comparison without being told, and the damaged state becomes the new record.

**Smallest correction:** For the first, add and print `writer.damage()` before that `continue`. For the second, remember if `raw.len() > log_len`, and have hooks, `verify` and `doctor` warn that the end of the log did not count. A crash can also cause that, so a warning fits better than an error.

**How sure:** Very sure about both. Ignoring a torn end is intended, but it also hides real damage.

### F6. `git bolt migrate` skips old commit records whose digest cannot be computed: Low

**Where:** `notebook/v5.rs`, `compare`:

```rust
// A part of the history can be missing here.
let Ok(digest) = verifier.digest(...) else { return };
```

This discards every error, not only missing history.

**How it happens:** Version 5 recorded commit C. C now has other bytes under the same ID, with a malformed `bolt-links blake3-v3` line. `third_stamp` returns `Malformed`, so C and all its descendants recorded in that format are skipped. The version 6 digest ignores that line, and the check of old stamps uses `H1`, which does not read it. The result is `OK`, with only a lower number of compared objects.

**What it means:** The one comparison with the old Notebook misses a replaced commit, and the instructions then say to delete that Notebook. It needs a collision or a manipulated object.

**Smallest correction:** Return silently only if `e.is_incomplete()`. Collect every other error and report it.

**How sure:** Very sure about the code.

### F7. `verify pins --lockfile <file>` succeeds if that file does not exist: Low

**Where:** `commands.rs`, `PinFiles::read`. A named policy has to exist (`is_named || exists(...)`). A named lockfile that is missing becomes `None`, and then an empty lockfile.

**How it happens:** `.bolt/policy` has `unlisted = ignore` and no other rules.

```sh
git bolt verify pins --lockfile .bolt/pin.lock     # a typing error
```

This prints `OK, 0 pinned actions in 1 file; not verified, because there is no rule for them: 3` and exits with 0. With the right file, those actions would have been checked.

**What it means:** A typing error in a CI job turns the check off, and the job stays green.

**Smallest correction:** In `verify_pins`, return an error if `--lockfile` is given and `files.lockfile` is `None`. `git bolt lock` has to keep accepting a missing file.

**How sure:** Very sure.

### F8. Configured hooks still run in the temporary repositories: Low

**Where:** `git.rs`, `NO_HOOKS`. It sets only `core.hooksPath`, which does not turn off hooks from the configuration (`hook.<name>.command`, Git 2.54+). `pins/mod.rs` sets `GIT_BOLT_SKIP_HOOK=1`, which stops only git-bolt's own.

**How it happens:** The user has a global `hook.audit.event=reference-transaction` with a command. `git bolt verify pins` runs it in the temporary repository when the fetch writes a ref, for example with a `signed-tag` rule.

**What it means:** SECURITY.md says "No hooks run there". The hook is the user's own and nothing from the action is run, but it sees names that the server chose.

**Smallest correction:** Read the names of configured hooks and pass `-c hook.<name>.enabled=false` for each. Or limit the sentence to hooks in the action.

**How sure:** Fairly sure. `git bolt fetch` itself relies on configured hooks running beside `core.hooksPath`, since it has to silence its own with the variable.

### F9. An object that changes during a run can give exit code 1 instead of 2: Low

**Where:** `chain/held.rs`, `Held::top`. If an object is read again and has other bytes, it returns `ChainError::failed("... changed during verification")`. `error.rs` turns that into `PolicyOrInvalid`.

**How it happens:** The walk holds more than 64 MiB of commits or directories, lets go of one, and gets other bytes on the second read.

**What it means:** SECURITY.md and SPEC.md §8 promise exit code 2 and `ONE GIT ID WAS READ AS TWO DIFFERENT OBJECTS IN THIS RUN`. A script sees an ordinary error, no copy is kept, and the user is not led to the right section. The run does fail.

**Smallest correction:** Add a `ChainErrorKind::SeenTwice` that carries the ID, and map it to `BoltError::seen_twice(...).about([oid])`.

**How sure:** Very sure.

### F10. Two typed commands use the hooks' earlier results: Low

**Where:** `index.rs`, `update` calls `Verifier::for_hook(repo, true)`. `git bolt fetch` does the same through `verify_fetched`. `index::update` also omits the checks that the hooks make before they trust such results: `frontier.current()` and whether the Notebook still has the state in `frontier.prior`.

**How it happens:** With the hooks on, run `git bolt index update`. Known commits are taken from `bolt-frontier/`.

**What it means:** SECURITY.md says "The commands that you type always verify everything", and `cache.rs` says that commands never read these results. ADVANCED.md, however, mentions that the index is faster with the hooks on. The results are still bound to the object files, so I see no wrong digest from this.

**Smallest correction:** Name the two exceptions in SECURITY.md and `cache.rs`. Or use `Verifier::new` in `index::update`.

**How sure:** Very sure.

### F11. Shallow clones are also refused for tags with a plain name: Low

**Where:** `refs.rs`, `verify_ref` checks with `Scope::Commit`, so `Peeled::check` also needs the history for a `Bolt-Commit:` line in the message.

**How it happens:** A project publishes with `git bolt tag v1.4.0`, without `--digest-name`. A user with the hooks on runs `git clone --depth 1` while that tag is on the last commit. The clone is refused.

**What it means:** README.md, SECURITY.md and ADVANCED.md name only tags with a digest *in the name*. A maintainer who picks a plain name to avoid this causes it all the same. SPEC.md §5.3 describes the actual behaviour.

**Smallest correction:** In the three documents, write "a tag that states the digest of its commit, in its name or in its message".

**How sure:** Very sure.

### F12. Other configured hooks run during `git bolt fetch`: Low

**Where:** `hooks/fetch.rs`, `fetch` replaces `core.hooksPath` and silences only git-bolt's own configured hooks. `help.rs` says "Other hooks of this repository do not run meanwhile."

**How it happens:** On Git 2.54+, with a `hook.audit.event=reference-transaction` and its command in the repository's configuration, `git bolt fetch` runs that hook too.

**What it means:** The help text is wrong for this kind of hook. The check itself is not weakened.

**Smallest correction:** Write "Hooks in the hooks directory do not run meanwhile", or turn the others off as in F8.

**How sure:** Fairly sure, for the same reason as F8.

## Before the release

I would fix F1 and F2 first. In both, a run succeeds although a comparison that the documents promise did not take place. F3 and F7 are small changes of the same kind. F10 to F12 can be settled in the documents and the help text.