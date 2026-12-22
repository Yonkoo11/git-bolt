I found four mistakes in `p08-commands`.

---

### 1. `git bolt verify pins --lockfile <path>` silently ignores a missing lockfile and can exit 0

- **Where:** `src/commands.rs`, `PinFiles::read` (lines 111–116) and `verify_pins` (line 182)
- **How it happens:**
  In `PinFiles::read`, an explicitly passed `--policy <file>` is required to exist (`let is_named = policy_path.is_some();` causes `pins::parse_policy` to run and fail on `NotFound`). An explicitly passed `--lockfile <file>` has no equivalent check: line 115 only parses it `if exists(&lockfile_path)?`, and otherwise sets `lockfile = None` (which `PinFiles::verify` replaces with an empty `Lockfile::default()`).

  That fallback is needed for `git bolt lock --lockfile <new-file>`, which creates a new lockfile, but `verify_pins` uses the same `PinFiles::read`. If a user runs `git bolt verify pins --lockfile /path/to/typo.lock` (a typo or missing file):
  1. When `.bolt/policy` sets `unlisted = ignore` (where actions are checked only if the lockfile contains their repository, per `ADVANCED.md`) or uses only `signed-tag` rules, every action that was supposed to be verified by the lockfile is silently skipped, and the command prints `git-bolt verify pins: OK, ...` with exit code `0`.
  2. When workflow files exist (`report.files > 0`) but use no external actions, it also prints `OK, 0 pinned actions in ...` and exits `0`.
  3. When there are no workflow files (`report.files == 0`), it fails with `there are no workflows here, and no .bolt/pins.lock`, naming `.bolt/pins.lock` instead of the missing `--lockfile` path.
- **What it means for a user:** `High` — a wrong or missing `--lockfile` path in CI can silently pass verification with exit code `0` instead of failing.
- **The smallest correction:**
  Pass a `require_named_lockfile: bool` flag into `PinFiles::read` (`true` from `verify_pins`, `false` from `lock` and `verify`):
  ```rust
  let policy_named = policy_path.is_some();
  let lockfile_named = lockfile_path.is_some();
  let policy_path = policy_path.unwrap_or_else(|| checkout.join(POLICY_PATH));
  let lockfile_path = lockfile_path.unwrap_or_else(|| checkout.join(LOCKFILE_PATH));
  let policy = if policy_named || exists(&policy_path)? {
      Some(pins::parse_policy(&policy_path).map_err(BoltError::policy)?)
  } else {
      None
  };
  let lockfile = if (require_named_lockfile && lockfile_named) || exists(&lockfile_path)? {
      Some(pins::parse_lockfile(&lockfile_path).map_err(BoltError::policy)?)
  } else {
      None
  };
  ```
- **How sure you are:** Very sure. All relevant code is shown.

---

### 2. `git bolt enable --global --stamp-commits` fails with a false error inside a repository configured with `git bolt enable --local`

- **Where:** `src/commands.rs`, `enable` (lines 45–51)
- **How it happens:**
  1. In a repository where only verification without stamping is wanted (for example, one using `extensions.compatObjectFormat`, where `src/hooks/doctor.rs:79` specifically advises running `git bolt enable --local`), run `git bolt enable --local`.
  2. While inside that repository, run `git bolt enable --global --stamp-commits` (for example, to enable global stamping, refresh the hook binary path, or upgrade from version 5 as instructed in `ADVANCED.md`).
  3. `hooks::enable(true, true)` installs the global stamping hooks and returns the active state in the current repository: `HookState::Verify` (since the local repository configuration overrides global stamping).
  4. In `commands::enable`, none of the three success arms match (`HookState::Verify if !stamp` fails because `stamp` is `true`; `HookState::Stamp` and `HookState::OffHere` do not match), so it falls into `_` and exits with code `1`:
     `the hooks are in your Git configuration now, but they do not work here; \`git bolt doctor\` says why`.
     Running `git bolt doctor` then reports `PASS` (`hooks.verify`), contradicting the error message.

  *(To trace step 3 to the end, I would need to see `hooks::enable` and `HookState::of` in `src/hooks/setup.rs` to confirm that `git bolt enable --local` overrides global `--stamp-commits` to produce `HookState::Verify`, as described in `src/help.rs:44` and `src/hooks/doctor.rs:79`.)*
- **What it means for a user:** `Medium` — a valid global setup or upgrade command exits non-zero with a misleading error telling the user the hooks do not work.
- **The smallest correction:**
  Handle `HookState::Verify` when `global` is `true` in `commands::enable`, mirroring `HookState::OffHere if global`:
  ```rust
  HookState::Verify if !stamp => "Your commits are not changed.",
  HookState::Verify if global => "But this repository only verifies, by its own configuration. `git bolt enable --local --stamp-commits` stamps new commits here too.",
  HookState::Stamp if stamp || global => "New commits here get a stamp.",
  HookState::OffHere if global => "But it is off in this one, by its own configuration. `git bolt enable --local` turns it on.",
  ```
- **How sure you are:** High (would be certain after checking `src/hooks/setup.rs`).

---

### 3. `git bolt doctor` reports an unreadable or damaged evidence directory as `INFO` and `ok: true`

- **Where:** `src/hooks/doctor.rs`, `examine_repository` (lines 332–336)
- **How it happens:**
  ```rust
  let evidence = Evidence::of(repo);
  match evidence.list().as_deref() {
      Ok([]) => {}
      Ok(copies) => report.add(&EVIDENCE_KEPT, format_args!("{} in {}", copies.len(), show_path(evidence.dir()))),
      Err(e) => report.add(&EVIDENCE_KEPT, e),
  }
  ```
  If `.git/bolt-evidence` cannot be read (e.g., permission denied, replaced by a non-directory, or containing unreadable/corrupt entries so `evidence.list()` returns `Err(e)`), `examine_repository` records it under `EVIDENCE_KEPT`, which has level `Info` and summary `"There are copies of objects that were not what was recorded or stated; \`git bolt evidence\` lists them"`.
  - `git bolt doctor` exits `0` instead of failing.
  - `git bolt doctor --json` omits the detail string `e`, so it outputs `"ok":true` and `"code":"evidence.kept","level":"INFO"` with no hint of an error, even though `git bolt evidence` fails on the same repository.

  *(To see every failure mode that returns `Err(e)` and whether any should map to exit code 3 vs 1, I would need to see `Evidence::list` in `src/evidence.rs`.)*
- **What it means for a user:** `Low` — masks an unreadable or damaged evidence directory in `doctor` / `doctor --json` as an `INFO` check with exit code `0`.
- **The smallest correction:**
  Define a `Fail` finding (e.g., `EVIDENCE_UNREADABLE` with code `"evidence.unreadable"` and level `Fail`) and emit it in the `Err(e)` branch instead of `EVIDENCE_KEPT`.
- **How sure you are:** Very sure about the behavior in `doctor.rs`.

---

### 4. `git bolt tag -m` rejects any message starting with `--`, and `-h` / `--help` as an option value prints help and exits 0

- **Where:** `src/cli.rs`, `Args::parse` (lines 65–72) and `run` (lines 153–156)
- **How it happens:**
  1. In `Args::parse`, line 65 only accepts `name=value` syntax for options starting with `--`, and line 71 rejects any space-separated option value starting with `--` (`words.next().filter(|value| !value.starts_with("--"))`). Because `-m` is a short option with no long form, passing a tag message starting with `--` (such as `git bolt tag v1.0.0 -m "---\nRelease notes"` or `git bolt tag v1.0.0 -m "-- note"`) fails with `-m needs a value`, and `-m="---"` fails with `there is no option -m=---`. There is no way to pass such a message via `-m`.
  2. In `cli::run` (lines 153–156), all arguments before `--` are scanned for `-h` or `--help` before option parsing:
     ```rust
     let options = rest.iter().take_while(|word| *word != "--");
     if options.into_iter().any(|word| is_help(word)) {
         return Ok(Some(command.help()));
     }
     ```
     Running `git bolt tag v1.0.0 -m -h` (or `git bolt tag v1.0.0 -m --help`, or `git bolt lock --lockfile -h`) treats `-h` / `--help` as a help request rather than the option's value, prints help text, and exits `0` without running the command.
- **What it means for a user:** `Low` — tag messages starting with `--` cannot be given to `-m`, and `-h` / `--help` used as an option value silently exits `0` after printing help.
- **The smallest correction:**
  1. In `Args::parse`, allow `-m` to accept any next token (or only reject a next token starting with `--` when `command.option(value).is_some()` so free-text values like `---` are accepted while typos like `--policy --check` are still caught).
  2. Recognize `-h` / `--help` inside `Args::parse` (only when parsing an option name, not when consuming an option's value), keeping the pre-scan only for `fetch`.
- **How sure you are:** Very sure. All relevant code is shown.