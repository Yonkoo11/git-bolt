I found six mistakes in the files shown; one is Medium and five are Low. None of them makes `git-bolt` accept a wrong digest. Three further points depend on code I cannot see; they are listed separately at the end. Nothing was compiled or run, and line numbers are approximate.

## Mistakes

### 1. `verify pins --lockfile <file>` treats a missing file as an empty lockfile

- **Where:** `src/commands.rs`, `PinFiles::read` (about lines 112–116) and `verify_pins` (about lines 191–197).
- **How it happens:** A named `--policy` file must exist (`is_named || exists(..)`), but a named `--lockfile` has no such check. Run `git bolt verify pins --lockfile ci/pins.lokc` (a typo, or the file was moved). `lockfile` becomes `None`, and `PinFiles::verify` replaces it with an empty lockfile.
  - With `unlisted = ignore` and no `pin` rule for the actions in use, nothing is compared. The output is `git-bolt verify pins: OK, 0 pinned actions in N files; not verified, because there is no rule for them: K`, with exit code 0.
  - The only guard is `report.files == 0 && !has_lockfile`, which fires only when there are no workflow files at all.
  - With the default `unlisted = error` the command fails, presumably inside `pins::verify_pins` with a message about an action missing from the lockfile rather than about the file.
- **What it means for a user:** Medium. A CI job that names its lockfile keeps printing "OK" after the file is gone.
- **The smallest correction:** In `verify_pins`, after `PinFiles::read`, return an error if `args.has("--lockfile") && files.lockfile.is_none()`. Do not put this in `PinFiles::read`, because `lock` must be able to create the file.
- **How sure:** High for the code path in `commands.rs`. That an empty lockfile with `unlisted = ignore` passes is taken from ADVANCED.md, not from `pins::verify_pins`.

### 2. `enable --global --stamp-commits` reports an error in a repository that is set to verify only

- **Where:** `src/commands.rs`, `enable`, the `match state` (about lines 45–50).
- **How it happens:** A repository has had `git bolt enable --local` (verify only). This is what doctor recommends for `extensions.compatObjectFormat` repositories. In it, run `git bolt enable --global --stamp-commits`, for example during step 2 of the upgrade.
  - `hooks::enable` writes the global configuration and returns `HookState::Verify` for this repository.
  - The arm `HookState::Verify if !stamp` does not match, and no other arm does.
  - The command exits 1 with "the hooks are in your Git configuration now, but they do not work here; `git bolt doctor` says why". Doctor then reports `PASS … The hooks verify`.
  - The mirror case (local stamp, global verify) is handled by `HookState::Stamp if stamp || global`.
- **What it means for a user:** Low. The message and exit code are false; the hooks do work, and the global setting was written.
- **The smallest correction:** Add an arm `HookState::Verify if global => "But a setting in this repository lets the hooks only verify here, so new commits here get no stamp."`
- **How sure:** Medium. It rests on `HookState::of` returning `Verify` when a local verify-only configuration overrides a global stamping one. The doctor remedy and the help text for `--local` say so, but `hooks/setup.rs` would confirm it.

### 3. `eprintln!` in `commands.rs` panics when stderr can no longer be written

- **Where:** `src/commands.rs`, `fetch` (about lines 77 and 83) and `index_update` (about line 293).
- **How it happens:** The file replaces `println!` because the standard one panics when nobody reads, and `main.rs` uses `let _ = writeln!(stderr…)`. These three calls still use the standard `eprintln!`, which panics on any write error except a closed descriptor. Run `git bolt fetch 2>&1 | head -1`, or any wrapper that closes its end of the stderr pipe.
  - In the `Refused` branch, the panic comes before `std::process::exit(code)`. The exit code is 101 instead of Git's own, which ADVANCED.md promises.
  - In the `Verified { before_writing: false }` branch, a fetch that was verified ends with 101.
  - In `index_update`, the ref has been written and the command ends with 101.
- **What it means for a user:** Low.
- **The smallest correction:** Define a local `eprintln!` beside `println!` that ignores the write result, or make `write_stderr` in `main.rs` public and use it.
- **How sure:** High.

### 4. `doctor` reports an unreadable evidence directory as "there are copies", with INFO and exit 0

- **Where:** `src/hooks/doctor.rs`, `examine_repository`, the `match evidence.list().as_deref()` (about lines 330–335).
- **How it happens:** `.git/bolt-evidence` exists but `Evidence::list` fails (permissions, damaged entry, I/O error). The `Err(e)` arm adds the same finding as the success arm, `EVIDENCE_KEPT`. Doctor prints `INFO There are copies of objects that were not what was recorded or stated … (<error text>)`. `failed` stays false, the JSON has `"ok":true`, and the exit code is 0.
- **What it means for a user:** Low. The statement is unproven, and an unreadable `git-bolt` file is exit code 3 elsewhere. With `--json`, the error text is dropped altogether.
- **The smallest correction:** Add a separate finding such as `evidence.unreadable` with level `Fail` and use it in the `Err` arm.
- **How sure:** High for the behaviour. Whether it should be `Fail` or `Warn` is your decision.

### 5. A tag message that begins with `--` cannot be given

- **Where:** `src/cli.rs`, `Args::parse`, the `(true, None)` arm (about line 71) and the `split_once('=')` filter (about line 64).
- **How it happens:** Run `git bolt tag v1.4.0 -m "--- release 1.4.0 ---"`. The value is rejected by `.filter(|value| !value.starts_with("--"))`, and the error is `-m needs a value`. The `=` form exists only for options that begin with `--`, so `-m=…` gives `there is no option -m=…`. No spelling gets through.
- **What it means for a user:** Low.
- **The smallest correction:** Refuse the next word only if it is one of this command's options: `.filter(|value| command.option(value.split('=').next().unwrap_or_default()).is_none())`.
- **How sure:** High.

### 6. `verify` without a checkout gives a wrong reason for not verifying actions

- **Where:** `src/commands.rs`, `verify` (about lines 145–148, 159 and 167–169).
- **How it happens:** Run `git bolt verify` in a bare repository, or anywhere `repo.work_tree()` is `None`. `pin_files` is `None`, and the output says `actions: not verified, because there is no .bolt/pins.lock and no .bolt/policy`. Nobody looked; the commits may contain both files. If no tag or stamp states a digest, the final note also says "no tag, stamp or lockfile states a digest here".
- **What it means for a user:** Low. It correctly says the actions were not verified, but the reason is false.
- **The smallest correction:** Give `work_tree() == None` its own text ("not verified, because this repository has no checkout") and leave "lockfile" out of the note in that case.
- **How sure:** High, assuming `work_tree()` returns `None` for a bare repository.

## Points I could not follow to the end

- **Unsanitized lines from the pins report.** `PinFiles::verify` (`commands.rs`, about lines 123–128) prints `report.verified` and `report.not_here` without `sanitize_for_tty`. Every other library string printed here is sanitized at this layer. These strings contain workflow file names and `uses:` values, which a pull request controls. If `pins::verify_pins` does not sanitize them, an escape sequence in `uses: "./x\e[1A\e[2K"` could hide a `NOT CHECKED` line or fake an `OK` line in a CI log. I would have to see how `pins::Report` is filled.
- **Evidence kept from the wrong repository after `migrate <other>`.** `migrate_repo` keeps evidence in the repository it was given. `main.rs` (lines 45–49) then opens the repository of the current directory and calls `keep_objects_of` again if `e.objects()` is not empty. If `keep_objects_of`, `prefix` and `BoltError::all` leave the object list in place, `git bolt migrate ../other` run inside clone A copies A's objects with those IDs into A's `bolt-evidence`. These may be the good versions. I would have to see `evidence::keep_objects_of` and `BoltError::{prefix, all}`.
- **`enable` under `bolt.ignorePaths` or `GIT_BOLT_SKIP_HOOK`.** `enable` decides its message from `HookState` alone. Doctor and status treat `bolt.ignorePaths` and `GIT_BOLT_SKIP_HOOK` as separate from `HookState`. So `git bolt enable --local` in a repository under an ignored directory probably prints "git-bolt is on in this repository: it verifies…" although the hooks do nothing there. I would have to see `hooks::enable` in `hooks/setup.rs`.

I found no other mistakes in these files. Beyond the cases above, the options each command reads are in its table, so the `assert!` in `Args::values` cannot fire. The JSON of `doctor` and `status` contains no paths, IDs or names, as ADVANCED.md says.