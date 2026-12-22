I found **six functional and reliability issues** in the command layer. Three concern misleading reports, two concern valid command-line inputs, and one concerns error handling.

This is a static review of the supplied files. I have not compiled or run the program. Where the final result depends on a library function that is not shown, I have identified that dependency. I have limited the review to functional correctness and reliability, rather than vulnerability discovery.

| # | Severity | Finding | Confidence |
|---|---|---|---|
| 1 | Medium | `verify` can incorrectly say that no stamp states a digest | High |
| 2 | Medium | `migrate` and `status` mistake inaccessible files for absent files | High |
| 3 | Medium | `migrate` prints `OK` before it has finished the repository | High |
| 4 | Medium | A valid tag message causes the command to display help and succeed without creating the tag | Certain |
| 5 | Medium | One non-UTF-8 repository path prevents migration of every repository in the command | Certain |
| 6 | Low | A failure writing to stderr can replace the intended exit code with a Rust panic | High |

## 1. `verify` can incorrectly say that no stamp states a digest

**Where:** `src/commands.rs`, `verify`, lines 161–169.

```rust
if refs.with_digest == 0 && refs.stamped == 0 && !has_pins && !args.has("--skip-pins") {
    println!("note: no tag, stamp or lockfile states a digest here, so this was only compared with what git-bolt saw here before.");
}
```

**How it happens**

Consider a repository with this history:

```text
A (complete stamp) --- B (no stamp)  <-- main
```

There are no other branches, tags, policy or lockfile. The missing-stamp policy is at its default.

One way to make this repository, with a Git version supporting the configured hooks, is:

```sh
git init example
cd example
git bolt enable --local --stamp-commits
git commit --allow-empty -m "A"
git bolt disable --local
git commit --allow-empty -m "B"
git bolt verify
```

Confirm that A has a complete stamp with:

```sh
git bolt check HEAD~1 --strict
```

According to `ADVANCED.md`, the count of stamped branches and tags concerns the commits **at their tips**. The wording of the summary at line 163 says the same thing.

Consequently, the expected counts for this repository are:

- `refs.with_digest == 0`
- `refs.stamped == 0`

But neither count says whether there is a stamp earlier in the history.

The final note therefore says:

```text
note: no tag, stamp or lockfile states a digest here, so this was only compared with what git-bolt saw here before.
```

That is not true for this history. A states digests in its stamp.

The implementation of `verify_repository` and the definition of its counts in `refs` are not supplied. I would need those to confirm the actual counter values and precisely which historical stamps were compared. The inference made by the command is nevertheless inconsistent with the documented meaning of its counters.

**What it means for a user: Medium.** The user receives an incorrect account of the basis of verification. This is a reporting error; it does not establish that the historical stamp itself was skipped.

**Smallest correction:** Make the message describe only what these counters establish. For example:

```rust
println!("note: no ref states a digest or leads directly to a commit with a complete stamp.");
```

If the intention is to retain the stronger statement, the repository verifier should report whether it compared any stated digest anywhere in the history.

**Confidence:** High, subject to the documented semantics of `refs.stamped`.

---

## 2. `migrate` and `status` mistake inaccessible files for absent files

**Where:**

- `src/commands.rs`, `migrate_repo`, lines 357–363.
- `src/hooks/doctor.rs`, `describe_file`, lines 395–403.

The migration code uses:

```rust
if let Some(file) = lockfile.filter(|file| fs::symlink_metadata(file).is_ok()) {
    let rows = pins::parse_lockfile(&file).map_err(BoltError::policy)?;
    // ...
}
```

The status code uses:

```rust
if fs::symlink_metadata(&path).is_err() {
    return "none".to_owned();
}
```

Both discard the distinction between `NotFound` and all other filesystem errors.

**How it happens**

On Unix, as an ordinary user without permission overrides, take a readable repository containing a `.bolt/pins.lock` with version 5 digests.

Make the containing directory inaccessible:

```sh
chmod 000 .bolt
git bolt status
git bolt migrate
```

Restore its permissions afterwards:

```sh
chmod 755 .bolt
```

Looking up `.bolt/pins.lock` while the directory is inaccessible normally returns `PermissionDenied`, not `NotFound`.

In `status`, `describe_file` nevertheless returns `"none"`. The user sees:

```text
policy:     none
lockfile:   none
```

In `migrate_repo`, the `filter` rejects the path. The program consequently does not call `parse_lockfile` and cannot report that the lockfile contains older digests.

If the other migration operations succeed, the displayed migration code returns success without mentioning this problem.

This conflicts with the migration instructions in `ADVANCED.md`:

> It also says which tags and locked actions still have older digests.

The same mistake occurs for filesystem errors other than permission failures.

**What it means for a user: Medium.** A maintainer can finish migration believing that no lockfile needs attention. `status` also makes diagnosis harder by saying that an existing file does not exist.

**Smallest correction:** Reuse the existing `exists` function in `src/commands.rs`, lines 133–140, which already distinguishes these cases correctly:

```rust
if let Some(file) = lockfile {
    if exists(&file)? {
        let rows = pins::parse_lockfile(&file).map_err(BoltError::policy)?;
        // Existing format check.
    }
}
```

In `describe_file`, handle the error explicitly:

```rust
match fs::symlink_metadata(&path) {
    Ok(_) => {}
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
        return "none".to_owned();
    }
    Err(e) => return format!("{name} cannot be examined: {e}"),
}
```

**Confidence:** High. The loss of the filesystem error is explicit in both functions. Whether the entire migration succeeds also depends on the other operations in `migrate_repo`.

---

## 3. `migrate` prints `OK` before it has finished the repository

**Where:** `src/commands.rs`, `migrate_repo`, lines 348–368; `migrate`, lines 343–345.

```rust
let report = verify_repository(&mut repo, options).map_err(|e| keep_objects_of(&mut repo, e))?;
println!("{}: OK", path.display());
```

The following operations can still fail after that message:

- Counting tag formats.
- Reading and parsing the lockfile.
- Listing index refs.
- Updating the index.

**How it happens**

Start with an otherwise healthy repository with a readable `.bolt` directory. As an ordinary Unix user, make an existing lockfile unreadable while keeping its containing directory searchable:

```sh
chmod 000 .bolt/pins.lock
git bolt migrate .
```

Restore the file afterwards:

```sh
chmod 644 .bolt/pins.lock
```

This differs from finding 2: `symlink_metadata` can succeed because it does not require permission to read the file's contents.

Assuming repository verification succeeds, the command prints:

```text
.: OK
  objects:  ...
  notebook: ...
  tags:     ...
```

It then attempts to parse the lockfile. An ordinary file read will fail with `PermissionDenied`, and the `?` at line 359 returns an error from `migrate_repo`.

The outer function collects the error and passes it to `BoltError::all` after processing the remaining repositories.

I would need the implementation of `pins::parse_lockfile` to confirm the precise diagnostic and `BoltError::all` to confirm the final aggregate error. Neither changes the fact that `OK` is printed before these fallible operations.

The same ordering problem occurs if a repository has an index and updating that index fails.

**What it means for a user: Medium.** The output assigns a success label to a repository whose migration has not completed. This is particularly misleading during migration of many repositories, because the final errors are reported separately, after other repositories have been processed.

The command may still have a correctly nonzero final exit code. The defect is in the per-repository success report.

**Smallest correction:** Move the success message after the last operation that can fail:

```rust
println!("{}: OK", path.display());
Ok(())
```

If the path is needed as a heading before the details, print a neutral heading first and a completion message at the end.

**Confidence:** High. The ordering is certain; the particular filesystem reproduction depends on the omitted lockfile reader behaving normally.

---

## 4. A valid tag message causes the command to display help and succeed without creating the tag

**Where:** `src/cli.rs`, `run`, lines 158–168; `Args::parse`, lines 64–72.

**How it happens**

In a repository with a valid `HEAD`, run the executable directly:

```sh
git-bolt tag v1.0 --unsigned -m -h
echo $?
```

Here `-h` is the message supplied to `-m`.

The parser expressly permits option values beginning with a single hyphen:

```rust
(true, None) => words.next()
    .filter(|value| !value.starts_with("--"))
    // ...
```

Indeed, the unit test near line 189 checks that `-m` accepts a message beginning with a hyphen.

However, before invoking that parser, `run` scans all the arguments up to `--`:

```rust
let options = rest.iter().take_while(|word| *word != "--");
if options.into_iter().any(|word| is_help(word)) {
    return Ok(Some(command.help()));
}
```

It finds `-h` without considering whether it is an option or the value of `-m`.

The result is:

1. The tag help is printed.
2. `Args::parse` is never called.
3. `commands::tag` is never called.
4. No tag is created.
5. The process exits successfully.

The last step follows from `src/main.rs`, where successful help output is an `Ok` result.

This can arise when a script supplies a message from a variable:

```sh
message=-h
git-bolt tag v1.0 --unsigned -m "$message"
```

**What it means for a user: Medium.** A release script can continue after a successful exit even though the requested tag was not created.

**Smallest correction:** Recognize help while consuming command-line arguments, rather than with an unconditional preliminary scan. A word already consumed as an option value must not subsequently be interpreted as help.

The fix should preserve these three distinct cases:

| Arguments | Expected behavior |
|---|---|
| `tag -h` | Show help |
| `tag v1.0 --unsigned -m -h` | Create a tag with message `-h` |
| `tag v1.0 --unsigned --help` | Show help |

Add a test at the `run` or command-dispatch level. The existing parser-only tests cannot catch this problem.

**Confidence:** Certain. The entire relevant control flow is present in the supplied files.

---

## 5. One non-UTF-8 repository path prevents migration of every repository in the command

**Where:** `src/main.rs`, `run`, lines 32–35; `src/commands.rs`, `migrate`, lines 329–345.

```rust
let words: Result<Vec<String>, _> =
    env::args_os().skip(1).map(|word| word.into_string()).collect();
let words = words.map_err(|word|
    BoltError::policy(format!("{} is not UTF-8", word.to_string_lossy()))
)?;
```

**How it happens**

Unix filenames can contain bytes that are not valid UTF-8. Both Git and Rust's `PathBuf` can represent such paths.

For example, on Linux using Bash:

```sh
git init good
bad=$'repo-\xff'
git init "$bad"
git-bolt migrate good "$bad"
```

The directory named by `$bad` is a legitimate filesystem directory, although its name is not UTF-8.

`main::run` attempts to convert **every argument** into a `String` before determining which command was requested.

The conversion of the second repository name fails. The program returns an error before calling `cli::run`, so neither repository is migrated. In particular, the entirely ordinary repository `good` is not processed.

This defeats the intention expressed in the comment in `migrate`:

```rust
// One repository in which something is wrong does not keep
// the others from being compared.
```

The same early conversion also prevents use of non-UTF-8 filesystem paths for options such as `--from`, `--policy` and `--lockfile`, regardless of whether the underlying implementation could read those paths.

**What it means for a user: Medium.** Users with legitimate Unix directory names may be unable to migrate repositories by path. A batch migration can stop before doing any work, even for repositories whose names are ordinary UTF-8.

**Smallest correction:** Preserve filesystem arguments as `OsString` or `PathBuf` until they reach the filesystem operations. Require UTF-8 only for arguments whose meaning actually requires text, such as command names and digest strings.

For `migrate` specifically, a narrower correction would be to preserve its repository operands and `--from` value as operating-system strings.

Do not use `to_string_lossy()` to construct the actual path: that could identify a different directory.

**Confidence:** Certain on Unix platforms supporting arbitrary filename bytes. The failure occurs before any of the omitted library code is reached.

---

## 6. A failure writing to stderr can replace the intended exit code with a Rust panic

**Where:**

- `src/commands.rs`, `fetch`, lines 75–85.
- `src/commands.rs`, `index_update`, around lines 290–299.
- Compare `src/main.rs`, `write_stderr`, lines 28–30.

**How it happens**

The program takes explicit care over failed output writes. In particular, `main.rs` has a non-panicking stderr writer:

```rust
fn write_stderr(line: &str) {
    let _ = writeln!(std::io::stderr().lock(), "{line}");
}
```

But `commands.rs` still uses the standard `eprintln!` macro in several places.

The most consequential instance is:

```rust
Fetched::Refused(code) => {
    eprintln!("git-bolt: this fetch was refused, for the reason above. FETCH_HEAD was deleted.");
    std::process::exit(code.into());
}
```

Rust's `eprintln!` panics if writing to stderr fails.

On Linux, `/dev/full` provides a convenient way to reproduce a write failure. A focused test of this branch can arrange for `hooks::fetch` to return `Fetched::Refused(2)` and run the command with:

```sh
git-bolt fetch 2>/dev/full
```

When the branch attempts to print the diagnostic:

1. The stderr write fails with `ENOSPC`.
2. `eprintln!` panics.
3. The explicit `process::exit(2)` is never reached.

With Rust's normal unwinding behavior, an uncaught panic usually produces exit code 101. An aborting panic configuration can terminate differently. Either way, the intended error classification is lost.

An end-to-end reproduction using a real refused fetch would require seeing `hooks::fetch`, since earlier diagnostics there might themselves fail.

There are similar cases involving the warning in the successful-fetch branch and the warning in `index_update`.

**What it means for a user: Low.** In a full-disk or failed-log-output situation, scripts can receive a panic exit status instead of the documented alarm or refusal status. In the warning-only cases, the underlying operation may already have succeeded.

**Smallest correction:** Reuse the existing non-panicking `write_stderr` function for these diagnostics:

```rust
crate::write_stderr(
    "git-bolt: this fetch was refused, for the reason above. FETCH_HEAD was deleted."
);
std::process::exit(code.into());
```

Use `format!` for the messages with arguments.

**Confidence:** High. The behavior of `eprintln!` on write failure is documented by Rust, and the ordering of the diagnostic and the intended exit is explicit.

---

## Release priorities

I would address **findings 2, 3 and 4** first. They have small, localized corrections, and all involve a user receiving a misleading indication of success or absence.

Finding 1 deserves a regression test using a stamped ancestor and an unstamped branch tip. That test should check the human-readable summary, not just the exit code.

I have not designated any finding Critical or High. The supplied command layer establishes the reporting and dispatch mistakes above, but it does not contain the implementations needed to establish the correctness of the underlying object comparisons, Notebook transactions, signature checks or hook execution.