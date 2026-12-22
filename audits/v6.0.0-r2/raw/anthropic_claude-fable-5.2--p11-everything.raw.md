I found five promises that do not hold as written; none of them lets a wrong stated digest through. Nothing was run: this comes from reading the code, so I quote code lines instead of line numbers.

## The promises

**README.md**

| # | Promise | Holds? | Where seen |
|---|---|---|---|
| R1 | The digest covers all files and the whole history; the commit is not changed | Yes | `chain/verify.rs` `Open::new`/`close`, `canonical.rs::canonical_commit`, `chain/hash.rs::tree_digest_with` |
| R2 | `git bolt check <name+b3-…>` compares the name, `Bolt-Tree`, `Bolt-Commit`, also by older rules | Yes | `hooks/check.rs::check_revision` → `tag.rs::peel` → `Stated::check` → `Verifier::check`, `chain/legacy.rs` |
| R3 | `git bolt tag`: signed, digests in message, `--digest-name`, `--unsigned` | Yes | `tag.rs::create`, `measure` (tag is read back) |
| R4 | `git bolt verify tag` checks signature and digests | Yes | `tag.rs::verify_tag`, `check_signature` |
| R5 | `git bolt lock` writes a digest per action; an old digest is never replaced | Yes | `pins/mod.rs::lock_pins`, `Pin::verify_fetched` |
| R6 | `verify pins`: exit 1 if not in the file, exit 2 if other files | Yes, but see finding 4 | `pins/mod.rs::verify_pins`, `error.rs` `From<ChainError>` |
| R7 | Git checks before each ref it writes: names and messages of tags, stamps, Notebook | Tags and stamps yes; Notebook: finding 3 | `hooks/events.rs::verify_and_record` |
| R8 | `enable`, `enable --local`, `disable`, `disable --local` | Yes | `hooks/setup.rs::configure` |
| R9 | Needs Git 2.54; otherwise `git bolt fetch` | Yes | `setup.rs::runs_configured_hooks`, `hooks/fetch.rs` |
| R10 | Stops in shallow clones "if the last commit has a tag with a digest in its name" | **No**: finding 1 | `refs.rs::verify_ref`, `tag.rs::peel` |
| R11 | Reads the whole history the first time and after `git gc` | Yes | `cache/frontier.rs::Seal::capture` |
| R12 | After an alarm the tag is not written; copies are kept | Yes | `events.rs::verify_updates`, `evidence.rs::keep_objects_of` |
| R13 | The Notebook records each object that is verified and compares it later | Only in `verify`, `fetch`, the hooks and `migrate` | `check`, `id`, `tag`, `verify tag`, `verify pins` never open a `Notebook` |
| R14 | `git bolt verify`: all refs, history, actions, Notebook, `--verify-sig` | Yes | `refs.rs::verify_repository`, `commands.rs::verify` |
| R15 | Stamps: one line per new commit; the digest stays the same | Yes | `events.rs::stamp_head`, `chain/write.rs`, `canonical.rs::is_left_out` |

**SECURITY.md**

| # | Promise | Holds? | Where seen |
|---|---|---|---|
| S1 | Three kinds of alarm, each with its first line and exit 2 | First two yes; third: finding 2 | `error.rs`, `notebook.rs::seen`, `chain/held.rs` |
| S2 | A refused ref is not written; `git bolt fetch` deletes `FETCH_HEAD` | Yes | `hooks/fetch.rs::fetch` |
| S3 | `mv bolt-notebook …; git bolt verify` begins a new one; hooks do not go on from old results | Yes | `notebook.rs::Writer::had`, `events.rs` (`frontier.prior`) |
| S4 | `evidence find`: three answers, exit 4 only for a proof | Yes | `evidence.rs::find`, `compare` |
| S5 | Exit 3; `verify` puts a damaged Notebook aside | Yes | `Writer::open`, `refs.rs::verify_repository` |
| S6 | `--verify-sig` in `verify` and `fetch`, also for tags only in `FETCH_HEAD` | Yes | `refs.rs::verify_refs` (`stated.by == By::Tag`) |
| S7 | With `enable` or `fetch`, no ref is written if a tag, a stamp or the Notebook is wrong | Tag and stamp yes; Notebook: finding 3 | `events.rs::verify_and_record` |
| S8 | `bolt.missing = error`: remote branches and tags refused, local branches spared | Yes | `refs.rs::verify_refs`, `is_local` |
| S9 | `bolt.ignorePaths` counts only in your own configuration | Yes | `hooks/ignore.rs::parse` (`--show-scope`) |
| S10 | Shallow: files and stamps verified; "a tag whose name states a digest is refused" | **No**: finding 1 | as R10 |
| S11 | "With `--no-shallow`, commands fail in a shallow clone" | Not with `--tree-only`: finding 5 | `tag.rs::verify_tag` |
| S12 | A partial clone is refused | Yes | `git.rs::scrubbed_git_cmd` (`GIT_NO_LAZY_FETCH`), `begin_batch` |
| S13 | No `GIT_DIR` and the like, no `git replace` | Yes for commands; hooks take `GIT_DIR` on purpose | `scrubbed_git_cmd`, `hooks/mod.rs::open_repo_for_hook` |
| S14 | Policy and lockfile name repositories only by `owner/name` | Yes | `pins/policy.rs::repo_name` |
| S15 | A workflow that is not understood is an error | Yes, as far as I could follow | `pins/workflow.rs` |
| S16 | Old results are bound to the files in `.git/objects`; typed commands verify everything | Yes; `index update` goes on from the Frontier, as ADVANCED says | `cache/frontier.rs`, `index.rs::update` (`Verifier::for_hook`) |
| S17 | Actions go to a private temporary directory; no hooks; nothing is run | Yes | `fsutil.rs::TempDir`, `git.rs::NO_HOOKS` |

**ADVANCED.md**

| # | Promise | Holds? | Where seen |
|---|---|---|---|
| A1 | What gets a stamp (`commit`, `merge`, `rebase`, `cherry-pick`, `revert`; not `am`) | Yes | `events.rs` post-commit, post-merge, post-rewrite |
| A2 | Signed commits are signed again or left alone; `bolt.resign` | Yes | `chain/write.rs::Verifier::stamp`, `sign.rs` |
| A3 | `check --strict`; `--json` fields | Yes | `commands.rs::check`, `hooks/check.rs::to_json` |
| A4 | Table of tag variants; `--format` | Yes | `commands.rs::tag` |
| A5 | Rules for actions (`pin`, `signed-tag`, `unlisted`, `commit`) | Yes | `policy.rs::Policy::asks`, `verify_pins`, `tag.rs::find_signed_tag` |
| A6 | Full ID needed; local actions followed; a missing one is "not checked" | Yes | `workflow.rs::actions_used`, `local_files` |
| A7 | `id --tree`, `verify tag --tree-only` in a shallow clone | Yes | `tag.rs::verify_tag` |
| A8 | `clone --depth 1` refused "if the last commit has a tag with a digest in its name" | **No**: finding 1 | as R10 |
| A9 | Index: lookup, update, fetch; a wrong hint is exit 1 | Yes | `index.rs`. Note: `lookup` drops a Notebook disagreement on one candidate if another verifies (`refused` is only used when `right` is `None`) |
| A10 | Settings and environment variables | Yes | `refs.rs::MissingPolicy`, `hooks/mod.rs::env_flag`, `cache.rs::enabled` |
| A11 | Exit codes and their order | Yes, except finding 2 | `error.rs::rank`, `fetch.rs` (`[4, 2, 3]`) |
| A12 | `status --json`, `doctor --json` without paths | Yes | `hooks/doctor.rs` |
| A13 | From version 5: `migrate`; `lock` verifies old digests; old formats | Yes | `refs.rs` (`old_stamps`, `v5`), `lock_pins`, `legacy.rs` |

## What does not hold

### 1. In a shallow clone, every tag that `git bolt tag` makes is refused, not only those with a digest in the name

- **Where:** `refs.rs::verify_ref` calls `peeled.check(verifier, Scope::Commit)`. `tag.rs::peel` adds `Stated { by: By::Tag, scope: Scope::Commit, .. }` for each `Bolt-Commit:` line. `Stated::check` then gets `ChainErrorKind::Shallow` from `Verifier::digest`. The three documents (R10, S10, A8) name only the digest in the name.
- **How it happens:**
  ```sh
  git bolt tag v1.4.0 && git push origin v1.4.0     # plain name, as README advises for registries
  git bolt enable                                    # another user, Git 2.54+
  git clone --depth 1 <address>
  ```
  The clone is refused with ``ref refs/tags/v1.4.0: `Bolt-Commit:`: the history before commit … is missing (shallow clone) …, and `--no-tags` leaves out such tags``. The same happens with `git bolt fetch --depth 1` and `git bolt verify` in such a clone.
- **What it means for a user:** Low. Nothing wrong gets through, but shallow clones fail for every project that follows "Publish a release", and the documents say otherwise.
- **The smallest correction:** Change the three sentences to "a tag that states the digest of a commit, in its name or in a `Bolt-Commit:` line". The code does what SPEC §5.3 says, so I would not change the code.
- **How sure:** Sure.

### 2. One ID read twice with different bytes is exit 1, not the alarm with exit 2

- **Where:** `chain/held.rs::Held::top` returns `ChainError::failed(format!("{} {} changed during verification", …))`. `error.rs` `impl From<ChainError> for BoltError` turns every kind but `Mismatch` into `Self::policy`. `BoltError::seen_twice` is only made in `notebook.rs::seen`, which sees two *kinds* under one ID, not two byte strings of one kind.
- **How it happens:** A walk holds more than 64 MiB of commits (a long first-parent chain, like the Linux kernel) or of nested directories. `Held::push` lets go of the oldest and `top` reads them again. If Git now gives other bytes for the ID, the run ends with `commit … changed during verification`. The unit test in `held.rs` shows this message.
- **What it means for a user:** Low. The run still fails and a hook still refuses. But it is exit 1 without the first line `ONE GIT ID WAS READ AS TWO DIFFERENT OBJECTS IN THIS RUN`, without the link to SECURITY.md, and the object is not passed on (`.about`). This is the case that SECURITY "Git gave two answers for one ID" and SPEC §8 describe.
- **The smallest correction:** Add a kind such as `ChainErrorKind::SeenTwice` with the ID, return it from `Held::top`, and map it in `From<ChainError>` to `BoltError::seen_twice(e.message).about(oid)`.
- **How sure:** Sure of the path. I have not run a history that large.

### 3. If the Notebook cannot be locked or opened, the hook and `git bolt fetch` pass without comparing with it

- **Where:** `hooks/events.rs::verify_and_record`:
  ```rust
  let mut writer = Writer::open(&common_dir, format);
  let had = |state: &B3Digest| writer.as_ref().map_or(true, |writer| writer.had(state));
  …
  Err(e) => { warnings.add(format!("nothing was recorded: {e}")); None }
  ```
  The comparison is inside `Writer::record`. If `Writer::open` fails, nothing is compared, and facts from the Frontier are accepted without the check against the Notebook's state.
- **How it happens:**
  ```sh
  chmod 000 .git/.bolt-notebook.lock      # or: flock .git/.bolt-notebook.lock sleep 600 &
  git fetch                                # or: git bolt fetch
  ```
  With the lock held, `fsutil.rs::lock_beside` gives up after 200 tries of 50 ms. The run prints `warning: nothing was recorded: …` and Git writes the refs. `git bolt fetch` then prints `OK, what was fetched is verified`. In the same state `git bolt verify` fails, because it uses `Writer::open(…)?`. A long first `git bolt verify` in a large repository can hold the lock for more than 10 seconds while it writes `base`.
- **What it means for a user:** Low. Stated digests and stamps are still checked. But an object that differs from its Notebook record is written to a ref with only a warning, against S7.
- **The smallest correction:** Tell "could not compare" from "could not record". When `Writer::open` fails, compare read-only with `Notebook::open(&common_dir, format)?.compare(&seen)` and refuse on differences. If that also fails, return the error. Use `map_or(false, …)` in `had`, so that the run starts over without the Frontier.
- **How sure:** Sure of the path. You may have meant this as "pass so that you can work"; the comment only speaks of recording.

### 4. `verify pins --lockfile <file>`: a named file that is not there is taken as "no lockfile"

- **Where:** `commands.rs::PinFiles::read`: `if is_named || exists(&policy_path)?` for the policy, but only `if exists(&lockfile_path)?` for the lockfile.
- **How it happens:** `git bolt verify pins --lockfile .bolt/pin.lock` (a typo) with a policy that has `unlisted = ignore` and no `pin` rule for the actions. It prints `git-bolt verify pins: OK, 0 pinned actions in N files; not verified, because there is no rule for them: K` and exits with 0.
- **What it means for a user:** Low. The output says that nothing was verified, but the exit code is 0. With the default policy it fails with `MISSING PIN`.
- **The smallest correction:** In `commands::verify_pins` (not in `lock`), make it an error if `--lockfile` names a file that is not there, as for `--policy`.
- **How sure:** Sure.

### 5. `verify tag --tree-only --no-shallow` succeeds in a shallow clone

- **Where:** `commands.rs::verify_tag` passes `!args.has("--no-shallow")` to `Verifier::new`. With `Scope::Tree`, `tag.rs::verify_tag` never walks the history, so the flag has no effect.
- **How it happens:** `git clone --depth 1 …; git bolt verify tag v1.4.0 --tree-only --no-shallow` prints `OK: tag v1.4.0 …`.
- **What it means for a user:** Low. The two options ask for opposite things, but S11 says that it fails.
- **The smallest correction:** `args.at_most_one(&["--tree-only", "--no-shallow"])` in `commands::verify_tag`.
- **How sure:** Sure.