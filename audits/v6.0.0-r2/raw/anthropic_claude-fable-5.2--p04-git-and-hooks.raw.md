# Review of `git-bolt` part `p04-git-and-hooks` before 6.0.0

I found one mistake of medium weight and three small ones. I ran nothing; everything is from reading the code. Line numbers are counted by hand and are approximate, so I also quote the code. Four further points depend on files I was not shown; they are listed separately as questions.

## Mistakes

### 1. If the Notebook cannot be opened, the hook compares nothing with it and lets Git write

- **Where:** `src/hooks/events.rs`, `verify_and_record`, about lines 160–187. The lines are `let mut writer = Writer::open(...)`, the closure `had` with `map_or(true, ...)`, and the arm `Err(e) => { warnings.add(format!("nothing was recorded: {e}")); None }`. The likely trigger is the last line of `lock_beside` in `src/fsutil.rs`.
- **How it happens:**
  1. `Writer::open` returns `Err`. One likely cause is that another process holds `.git/.bolt-notebook.lock` for more than 10 seconds (200 tries of 50 ms in `lock_beside`). Others would be a `.git` that cannot be written or a full disk.
  2. `had` then answers `true`, so the result that rests on an earlier hook is accepted without asking the Notebook.
  3. `writer.as_mut().map_err(...).and_then(|w| w.record(&seen))` never calls `record`. That call is the only place where `Recorded::Differs` can arise.
  4. The function prints `nothing was recorded: ...` and returns `Ok(())`. Git writes the ref.
  
  The comment says "What Git is about to write is right all the same". That holds for stated digests, but the comparison with the Notebook did not take place. The same path is used by `git bolt fetch` (`verify_fetched`), which then reports `Fetched::Verified`.
- **What I could not see:** `notebook.rs`. I would need it to confirm which errors `Writer::open` returns, and whether `record` compares before it writes. If it does not, an error in `record`, such as a full disk, has the same effect.
- **What it means for a user:** Medium. `SECURITY.md` says Git does not write a branch or tag "if a digest in ... the Notebook is wrong". In this state an object that differs from what was recorded passes. The warning speaks only of recording, not of the comparison that was skipped.
- **The smallest correction:** In the `Err(e)` arm, return the error (exit code 3) when a Notebook exists, instead of warning. If you do not want to block there, compare read-only without the lock, and at least change the warning to say that nothing was compared with the Notebook. Change `map_or(true, ...)` to `map_or(false, ...)` so that old results are not reused in this state.
- **How sure:** Sure of the control flow shown. Fairly sure that a lock timeout is one trigger, since the lock name in `SECURITY.md` matches `lock_beside`.

### 2. A merge made as an "in-index merge" gets no stamp, and nothing says so

- **Where:** `src/hooks/events.rs`, `run_post_merge_hook`, last line (about line 87): `if what.contains(": Merge made by ") { stamp_head(...) } else { Ok(()) }`.
- **How it happens:** Run `git merge -s resolve topic` (or set `pull.twohead=resolve`, or use `-s octopus` with one branch) where no file was changed on both sides. Git then makes the merge commit in `merge_trivial()` and writes the reflog entry `merge topic: In-index merge`. It runs `post-merge` as usual. The hook finds no `: Merge made by `, takes the commit for one that was fetched, and returns without a stamp and without a message. The default strategy `ort` never takes this path.
- **What it means for a user:** Low. A merge made here is silently left unstamped. The function's comment says it stamps a merge that was made here.
- **The smallest correction:** Also accept a reflog subject that ends with `: In-index merge`.
- **How sure:** Fairly sure. This is from memory of Git's `builtin/merge.c`; I did not run it.

### 3. In a partial clone, every failed answer from `cat-file` is reported as "missing"

- **Where:** `src/git.rs`, `GitRepo::begin_batch`, the `Err(mut e)` arm: `if self.is_partial_clone() { ... e.message = format!("missing git object {} ({why})", ...) }`.
- **How it happens:** The comment explains the intent: Git 2.39.5 ends instead of saying that an object is missing. But the replacement is applied to every error from `send_cmd`. That includes `cat-file oid mismatch` (an answer about another object), `malformed cat-file header`, `unknown git object type` and `bad cat-file size`. `e.kind` stays `Failed`; only the text changes. `is_partial_clone` is also true if any `remote.*.promisor` key exists, even with the value `false`.
- **What it means for a user:** Low. Nothing passes that should not. But the message hides what Git really answered, and the header of `git.rs` says such an answer "is an error".
- **The smallest correction:** Replace the message only for `StoreErrorKind::Missing` and for the error from `cat_file_ended()`. That error needs a mark of its own, since it currently has kind `Failed`.
- **How sure:** Sure.

### 4. `git bolt fetch` turns off the user's own hooks in the hooks directory for that fetch

- **Where:** `src/hooks/fetch.rs`, `fetch`, about lines 68–77: `-c core.hooksPath=<temporary directory>`.
- **How it happens:** The temporary directory holds only git-bolt's `reference-transaction`. Git therefore does not run the user's `reference-transaction` in `.git/hooks` or their own `core.hooksPath`. The setting is inherited by the `git maintenance run --auto` that the fetch starts, so `pre-auto-gc` is not run either. Hooks from the configuration (Git 2.54 and later) still run.
- **What it means for a user:** Low. A repository that guards or mirrors refs with its own `reference-transaction` hook is not guarded during `git bolt fetch`. `setup.rs` tells users of an older Git that `git bolt fetch` "in place of `git fetch` verifies the same", and does not mention this.
- **The smallest correction:** Before the fetch, check whether the repository's real hooks directory has an executable `reference-transaction` or `pre-auto-gc`. If so, warn, or have the temporary hook save its input and pass it on to that hook after its own check.
- **How sure:** Sure of the mechanism.

## Points I could not follow to the end

These are questions, not findings. Each names the file I would need.

- **`NO_HOOKS` (`src/git.rs`) does not stop hooks from the configuration.** `core.hooksPath=/dev/null` affects only the hooks directory. `fetch.rs` itself relies on this, because it sets `GIT_BOLT_SKIP_HOOK=1` to silence the global git-bolt hook. With `git bolt enable --global`, the user's `hook.bolt-reference-transaction` would therefore run in the temporary repository of an action. That contradicts "No hooks run there" in `SECURITY.md`, unless every caller of `NO_HOOKS` also sets `GIT_BOLT_SKIP_HOOK`. I would need the callers (the pins and actions code).
- **`GitRepo::work_tree` (`src/git.rs`) ignores `git_dir`.** It runs `rev-parse --show-toplevel` in the current directory, or in `self.dir`. For a repository opened with `open_with_git_dir`, `self.dir` is `None`. During `git clone` or `git submodule update` run inside another repository, it would return that other repository's top. I would need to know whether any code on the hook path calls it (evidence, policy, `MissingPolicy`).
- **Two tries, then "something else keeps changing the repository; try again"** (`verify_and_record`). `SECURITY.md` says the hooks start over when a file in `.git/objects` changes. If `Frontier::current()` tests that, a concurrent writer during both passes refuses a correct update. Candidates are `git fetch --all -j4`, scheduled `git maintenance`, and the detached `gc --auto` that `git fetch` starts just before `fetch()` runs its final `verify_fetched`. In that last case `FETCH_HEAD` is also deleted. I would need `chain.rs`.
- **`is_being_cloned` (`events.rs`) may take other situations for a clone.** It is true for any absolute `GIT_DIR` with an unborn `HEAD`. That probably includes a linked worktree made with `git worktree add --orphan`, and `git --git-dir=/abs fetch` into a fresh repository. Then `keep_objects_of_clone` is chosen. I would need `evidence.rs` to see what it does to a repository that Git does not delete.

## What I checked and found correct

- The framing of `cat-file --batch-command`: bounded header, a short body caught by the trailing newline, and the process dropped on every early return.
- `parse_commit`, `parent_at`, `tree_entry_at`, and both empty-tree IDs.
- `parse_ref_transaction`, including `ref:` targets.
- The hook script of `git bolt fetch`, its exit codes, and the deletion of `FETCH_HEAD`.
- `bolt.ignorePaths`: scopes, links, and the home directory rule.
- The shell quoting in `setup.rs::command` and its inverse `program_of`.
- `write_whole`, `Unfinished` and `lock_beside`.