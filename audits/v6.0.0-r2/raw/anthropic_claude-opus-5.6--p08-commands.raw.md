I found six mistakes. The first matters most because a check passes without comparing anything. I read the code but did not run it.

## 1. `verify pins --lockfile <file>` passes if the named file does not exist

**Where:** `src/commands.rs`, `PinFiles::read`:

```rust
let policy = if is_named || exists(&policy_path)? { … }
let lockfile = if exists(&lockfile_path)? { … } else { None };
```

`PinFiles::verify` then calls `self.lockfile.unwrap_or_default()`.

**How it happens:**
1. `.bolt/policy` contains `unlisted = ignore`. The lockfile has rows for the actions in use, and there are no `pin` rules for them. According to `ADVANCED.md`, these actions are checked because the lockfile has something from their repository.
2. CI runs `git bolt verify pins --lockfile .bolt/pin.lock` (a typo), or `--lockfile="$LOCK"` with `LOCK` unset.
3. `exists` returns `false`, so the lockfile becomes `None` and then an empty one. No error is reported.
4. All actions now count as unlisted and are ignored. The program prints `git-bolt verify pins: OK, 0 pinned actions in N files; not verified, because there is no rule for them: …` and exits with 0.

A missing file named with `--policy` is an error. With the default `unlisted = error`, the actions are refused, so that case is safe.

**What it means:** Medium. A wrong path turns off the lockfile check, and CI stays green. The text does show the 0, but the exit code does not.

**Smallest correction:** In `verify_pins`, return an error if `--lockfile` was given and `files.lockfile` is `None`. Do not put this in `read`, because `git bolt lock --lockfile <new file>` has to be able to create the file.

**How sure:** Very sure about the missing error. Sure about the exit code, assuming `pins::verify_pins` (not shown) treats `unlisted = ignore` as documented.

## 2. `enable --global --stamp-commits` says that working hooks do not work

**Where:** `src/commands.rs`, `enable`, the `match state`.

**How it happens:**
1. In one repository, run `git bolt enable --local`, so that hooks there only verify. `doctor` recommends this for repositories with `extensions.compatObjectFormat`.
2. In the same repository, run `git bolt enable --global --stamp-commits`.
3. The local configuration still applies here, so the state is `HookState::Verify`. As `stamp` is true, `Verify if !stamp` does not match, and the last arm returns an error.

The program says `the hooks are in your Git configuration now, but they do not work here; git bolt doctor says why`, with exit code 1. But the global setting was written, the hooks work here, and `doctor` reports `PASS` for them.

**What it means:** Low. The message is false, and a setup script stops although nothing is wrong.

**Smallest correction:** Add an arm before the last one:

```rust
HookState::Verify if global => "But in this one the hooks only verify, by its own configuration. New commits here get no stamp.",
```

**How sure:** Sure about the `match`. That the state is `Verify` depends on `hooks/setup.rs` (not shown), but the remedy in `HOOKS_STAMP_REFUSED` relies on the same behaviour.

## 3. `doctor` and `status` take a damaged HEAD for a branch without a commit

**Where:** `src/hooks/doctor.rs`, `Head::of`:

```rust
let Ok(oid) = repo.rev_parse("HEAD") else { return Self::None };
```

**How it happens:** After a crash, the file `.git/refs/heads/main` is empty or contains garbage. Git still recognizes the repository, but cannot resolve `HEAD`. Every such error becomes `Head::None`:
- `doctor` says nothing about HEAD. If nothing else is wrong, it exits with 0 and `"ok":true`.
- `status` says `no commit yet`, and `status --json` says `"head":"none"`.

The finding `HEAD_UNREADABLE` (`FAIL`) exists, but is not reached in this case.

**What it means:** Low. The command that looks for problems passes over a damaged branch, and `status` describes it wrongly.

**Smallest correction:** If `rev_parse` fails, return `None` only if `HEAD` is a symbolic ref whose target does not exist. Otherwise return `Unreadable` with the error. `git show-ref --exists <target>` distinguishes a missing ref (exit code 2) from a lookup error (exit code 1) in Git 2.43+. Older versions need another test.

**How sure:** Very sure that all errors are treated as "no commit". Sure about the example, unless `GitRepo::open` (not shown) already refuses such a repository.

## 4. `status` says that the hooks verify when `GIT_BOLT_SKIP_HOOK` turns them off

**Where:** `src/hooks/doctor.rs`, `status_report` and `status_report_json`. Only `examine_hooks`, which `doctor` uses, looks at `env_flag("GIT_BOLT_SKIP_HOOK")`.

**How it happens:** Turn the hooks on, run `export GIT_BOLT_SKIP_HOOK=1` and forget it, then run `git bolt status`. It prints `on (they verify what branches and tags lead to; …)`, and the JSON has `"hooks":"verify"`. In this shell, the hooks do nothing. `status` does mention the similar case of `bolt.ignorePaths`.

**What it means:** Low. A user who checks whether protection is on gets the wrong answer.

**Smallest correction:** If the variable is set, add `; GIT_BOLT_SKIP_HOOK is set, so they do nothing` to the line, and a field such as `"hooks_skipped":true` to the JSON.

**How sure:** Sure. `HookState::here` is not shown, but none of the states handled here stands for "skipped", and `doctor` tests the variable separately.

## 5. `eprintln!` can replace the exit code of a refused fetch with 101

**Where:** `src/commands.rs`, `fetch` (both `eprintln!`) and `index_update`. The file replaces `println!` because the standard one panics when nobody reads the output, but `eprintln!` has the same problem.

**How it happens:** Run `git bolt fetch 2>&1 | head -n 1` with `pipefail`, on a fetch that is refused. If `head` has already exited after the hook's first line, `eprintln!("git-bolt: this fetch was refused…")` gets a broken pipe and panics. `std::process::exit(code)` is not reached, so the exit code is normally 101, not 2. In the branch for `!before_writing`, even a successful fetch can fail this way.

**What it means:** Low. The fetch is still refused, but a script that looks for exit code 2 misses the alarm.

**Smallest correction:** Make `write_stderr` in `main.rs` `pub`, and use it in place of `eprintln!`. It already ignores write errors.

**How sure:** Very sure about the panic. Whether it happens in a given run depends on when the reader stops.

## 6. `doctor` says that there are copies when it cannot read the evidence directory

**Where:** `src/hooks/doctor.rs`, `examine_repository`:

```rust
Err(e) => report.add(&EVIDENCE_KEPT, e),
```

**How it happens:** `.git/bolt-evidence` cannot be read, for example because it belongs to another user, and `evidence.list()` returns an error. `doctor` reports `INFO There are copies of objects that were not what was recorded or stated`, although it does not know that. The error appears only in parentheses. `--json` leaves it out, so the output there is the same as after a real alarm. This finding does not make `doctor` fail.

**What it means:** Low. It can suggest an alarm that never happened, and it hides the real problem.

**Smallest correction:** Add a separate finding for this case, for example `evidence.unreadable` with the level `Fail` and the summary "The copies in the evidence directory cannot be read".

**How sure:** Very sure about what happens after an error. Which conditions make `list()` return one is in `evidence.rs` (not shown).