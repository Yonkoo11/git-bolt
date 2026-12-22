I found **four reproducible correctness and reliability issues** in the supplied files. Two affect what the program reports, one can cause a panic after a successful verification, and one can make the test suite fail on an otherwise supported machine.

This is a static review of the supplied source. I have not compiled or run it. I have limited the review to functional correctness and reliability, rather than searching for vulnerabilities or ways to bypass the integrity checks.

| # | Mistake | Severity | Confidence |
|---|---|---|---|
| 1 | A report counts commits belonging to other histories | Low | Very high |
| 2 | A partial stamp is reported as an absent stamp in the history count | Low | Very high |
| 3 | Printing a warning can panic after the Notebook has been updated | Medium | Very high |
| 4 | The parallel verification test requires at least two available CPUs | Medium | Very high |

## 1. A report counts commits belonging to other histories

**Where**

- `src/chain/verify.rs`, `CommitReport`, lines 42–44.
- `src/chain/verify.rs`, `Verifier::report`, lines 118–126.
- `src/chain/cache.rs`, `DigestCache`, lines 36–38.
- `src/chain/cache.rs`, `DigestCache::add_commit`, lines 83–87.

**How it happens**

The documentation of `CommitReport` says:

```rust
/// How many commits were verified for this one, and how many of them have a complete stamp.
pub commits: usize,
pub stamped: usize,
```

But `Verifier::report` takes both numbers directly from the cache:

```rust
let (commits, stamped) = (self.cache.count, self.cache.stamped);
```

These are cumulative counters for the entire lifetime of the verifier.

Consider a repository with two unrelated root commits, `A` and `B`, neither with a stamp. Both are ordinary, valid commits with no parents.

The following is a minimal reproducer using the test helper already used in `verify.rs`:

```rust
let mut test = TestRepo::new();
let tree = test.tree(&[]);
let a = test.commit(tree, &[], "a");
let b = test.commit(tree, &[], "b");

let mut verifier = Verifier::new(&mut test.repo, true);

let first = verifier.report(&a).unwrap();
assert_eq!(first.commits, 1);

let second = verifier.report(&b).unwrap();
assert_eq!(second.commits, 1); // Fails: actually 2
```

When `A` is verified, `add_commit` increments `count`. When `B` is verified, it increments the same counter. Nothing removes `A` from the statistics.

The same thing happens with `stamped`: if `A` has a complete stamp and `B` does not, the report for `B` says that one commit has a complete stamp, although there is no such commit in its history.

Calling `report(&a)` again afterwards also returns the enlarged counts.

**What it means for a user — Low**

A caller of the public Rust API can obtain incorrect statistics for a perfectly ordinary repository. The result depends on which other commits that caller happened to examine first.

The supplied `check_revision` function creates a fresh verifier, so this particular problem does **not** affect a single invocation of `git bolt check` through that function.

**The smallest correction**

Calculate the statistics for the commits reachable from the requested commit, counting each reachable commit once and using its cached stamp verdict.

An alternative, if reports are intentionally supposed to give run-wide statistics, is to change the API documentation and field descriptions to say that explicitly. That would be a different contract from the present one.

Merely subtracting the counter values from before `self.commit(commit)` is not sufficient: that would undercount histories shared with an earlier report.

**How sure I am:** Very high. The counter updates and the construction of the report are both visible in full.

---

## 2. A partial stamp is reported as an absent stamp in the history count

**Where**

- `src/chain/cache.rs`, `DigestCache::add_commit`, lines 83–87.
- `src/chain/verify.rs`, `Open::close`, lines 253–259.
- `src/hooks/check.rs`, `describe`, lines 86–91 and 94–99.

**How it happens**

`DigestCache::add_commit` counts only complete, verified stamps:

```rust
self.stamped += usize::from(value.stamp == Stamp::Verified);
```

`Open::close` distinguishes a complete stamp from a partial one:

```rust
Some(_) if digest.is_none() => Stamp::Partial,
Some(_) => Stamp::Verified,
```

That distinction is sensible. The mistake is in how the number is described to the user:

```rust
format!("  history:    {history}; {}, {} with a stamp",
        count(report.commits, "commit"), report.stamped),
```

Consider this input:

1. A repository has two successive commits, `P` and `C`.
2. `C` has a correct stamp for its tree and its parent `P`.
3. Make a shallow clone containing `C` but not `P`.
4. Check `C` with shallow history allowed.

At the level of the supplied API, the relevant call is:

```rust
check_revision(&mut repo, "HEAD", &[], true)
```

The walk recognizes `C` as the shallow boundary. Its tree digest is available, but the digest of `P` is not. Consequently, `Open::close` assigns `Stamp::Partial`.

There is one commit in the report, but `cache.stamped` is zero.

`describe` therefore produces these two lines together:

```text
  history:    the parents of <C> are missing; 1 commit, 0 with a stamp
  stamp:      right as far as it can be checked: a part of the history is missing
```

The commit does have a stamp. The two lines disagree about that.

The same wording problem occurs with `Stamp::Copied`: the stamp exists, even though it does not constitute a complete verified stamp for this commit.

**What it means for a user — Low**

The user can incorrectly conclude that a stamp was never written. In particular, somebody investigating the history of a shallow clone gets contradictory information from the same command.

This is a reporting problem, not an objection to the documented limitations of shallow verification.

**The smallest correction**

Change the description of the number, not the counter:

```rust
format!(
    "  history:    {history}; {}, {} with a complete and verified stamp",
    count(report.commits, "commit"),
    report.stamped,
),
```

This makes the human-readable output agree with what `DigestCache` actually counts.

**How sure I am:** Very high. The classification, counter and output formatting are all shown.

---

## 3. Printing a warning can panic after the Notebook has been updated

**Where**

- `src/refs.rs`, `Warnings::print`, lines 88–95.
- `src/refs.rs`, `verify_repository`, lines 255–270.

**How it happens**

Warnings are printed with `eprintln!`:

```rust
pub(crate) fn print(&self) {
    for warning in &self.shown {
        eprintln!("git-bolt: warning: {}", sanitize_for_tty(warning));
    }
    if self.more > 0 {
        eprintln!("git-bolt: warning: ... and {} more", self.more);
    }
}
```

Rust's `eprintln!` panics if writing to standard error fails.

This matters particularly because `verify_repository` prints these warnings **after** it has finished updating the Notebook.

A reproducer on Linux, where `/dev/full` returns an out-of-space error on writes, is:

1. Start with an ordinary repository containing a valid, unstamped commit.
2. Add a remote-tracking ref to that commit.
3. Configure missing stamps to produce warnings rather than errors.
4. Run verification with standard error directed to `/dev/full`.

For example:

```sh
git update-ref refs/remotes/origin/example HEAD
git config bolt.missing warn
git bolt verify 2>/dev/full
```

The supplied functions take the following path:

1. `verify_refs` verifies the commit successfully.
2. The remote-tracking ref is not exempt under `is_local`.
3. `MissingPolicy::Warn` adds a warning to `Warnings`.
4. There is no verification error.
5. `verify_repository` opens the writer and calls `writer.record`.
6. After successful recording, `warnings.print()` tries to write to standard error.
7. The failed write causes a panic instead of returning `Ok(Report { ... })`.

A more ordinary way to encounter this is to redirect standard error to a log file on a filesystem that becomes full, while the repository itself is on a filesystem that still has space.

The executable's outermost panic handling is not supplied, so I cannot establish its exact process exit code. The panic in `Warnings::print` itself follows from the documented behavior of `eprintln!`.

**What it means for a user — Medium**

A verification that has succeeded, including recording its results, can terminate abnormally solely because an advisory warning could not be displayed.

This is especially confusing in automation: the command can appear to have failed even though it has already changed persistent state.

**The smallest correction**

Use fallible writes and deliberately decide what should happen when an advisory warning cannot be displayed. For example, if warning output is best-effort:

```rust
pub(crate) fn print(&self) {
    use std::io::{self, Write};

    let mut stderr = io::stderr().lock();

    for warning in &self.shown {
        let _ = writeln!(
            stderr,
            "git-bolt: warning: {}",
            sanitize_for_tty(warning)
        );
    }

    if self.more > 0 {
        let _ = writeln!(
            stderr,
            "git-bolt: warning: ... and {} more",
            self.more
        );
    }
}
```

There is already a precedent for this treatment of informational output in `src/chain/parallel.rs`, where the result of `writeln!(io::stderr(), ...)` is explicitly ignored.

**How sure I am:** Very high about the panic and its ordering relative to the writer. The exact behavior of the top-level executable after the panic depends on code not supplied.

---

## 4. The parallel verification test requires at least two available CPUs

**Where**

- `src/chain/parallel.rs`, `LONG_HISTORY` and `MIN_SHARE`, lines 17–20.
- `src/chain/parallel.rs`, `prefetch_cold_history`, lines 256–269.
- `src/chain/parallel.rs`, `the_workers_find_the_same_as_the_walk_or_nothing`, lines 393–437, particularly line 429.

**How it happens**

The parallel implementation intentionally falls back to sequential verification if it cannot use at least two workers:

```rust
let cores = std::thread::available_parallelism().map_or(4, usize::from);
let count = total.div_ceil(MIN_SHARE).min(cores).min(MAX_WORKERS);
```

Then:

```rust
if workers.len() < 2 {
    return fetched;
}
```

On a machine where `available_parallelism()` returns `1`, `count` cannot exceed one. The code starts no workers and returns the commits that `starts_a_long_history` has already read.

That is a legitimate production fallback.

The test, however, assumes that the parallel work always takes place:

```rust
let fetched = prefetch_cold_history(
    &mut test.repo,
    commits.last().unwrap(),
    &mut cache,
    false,
);
assert_eq!(fetched.len(), commits.len());
```

The test constructs:

- Seven commits from `right`.
- Eight commits from `wrong`.
- Another seven commits from `right`.

That makes **22 commits**.

In a test build, `LONG_HISTORY` is eight:

```rust
const LONG_HISTORY: usize = if cfg!(test) { 8 } else { 256 };
```

The first-parent chain in the fixture is long enough for `starts_a_long_history` to read all eight of those commits.

On a one-CPU machine, `prefetch_cold_history` then returns that initial map without starting the worker phase. The assertion consequently compares:

```text
left:  8
right: 22
```

On Linux, this can be reproduced by running the test with an affinity mask containing just one available CPU:

```sh
taskset -c 0 cargo test the_workers_find_the_same_as_the_walk_or_nothing
```

Use another CPU number if CPU 0 is not available to the process.

There is a second deterministic case: with `GIT_BOLT_SINGLE_THREAD` enabled, `prefetch_cold_history` returns even before `starts_a_long_history`, so the same assertion compares zero with 22.

The later assertions about cached trees and files also assume the worker phase ran.

**What it means for a user — Medium**

A correct build can fail its test suite merely because it runs on:

- A single-core computer.
- A CI runner restricted to one CPU.
- A container with a one-CPU allocation, where Rust detects that allocation.
- A system configured to use git-bolt's own single-thread mode.

This is a release and packaging problem. It does not mean that ordinary sequential verification produces the wrong result.

**The smallest correction**

Separate the decision about whether to use workers from the implementation that is being tested.

For example, extract an internal function that accepts a worker limit. Have the production entry point determine the limit from `available_parallelism()`, and have this particular test explicitly request two workers.

Add a separate test for the sequential fallback, which should expect only the initial reads and should verify that the ordinary walk can finish the job.

Simply changing the assertion to permit eight commits would weaken the existing test without addressing its assumptions about the cached files and trees.

**How sure I am:** Very high. The fixture size, test constants, worker-count calculation and early return are all present in the supplied file.

---

## Release recommendation

I would fix **#3 and #4 before 6.0.0**. Neither requires a change to the digest format or stored repository data. The other two are worthwhile reporting corrections, particularly #2, which is a one-line change.

The four findings above are based on code paths visible in the supplied files. They are not a certification of the integrity guarantees described in `SECURITY.md`.