# Review of `p07-actions-and-index` for git-bolt 6.0.0

I found no workflow that `scan_workflow` neither reports nor refuses. I found four mistakes around it: two I am sure of in `index.rs`, and two in `workflow.rs` that depend on GitHub behaviour I could not confirm. Nothing was compiled or run; all of this is from reading the code.

## The scanner itself: no mistake found

I compared `Scanner` with how a libyaml-style scanner (which YamlDotNet 5.3 is) tokenises, for each case you named. Nothing below needs a change.

- **Blocks of text:** the skipped region (lines deeper than the key or dash column) starts where YAML's smallest possible content indent starts. A deeper line that YAML no longer counts as text is a parse error there (it would open a new mapping or sequence after a finished value).
- **Plain text over several lines:** every continuation line is still checked for `: `, so a `uses:` cannot hide there. A comment line ends the scalar in YAML, and what follows is a YAML error.
- **Brackets:** every `:` inside `{ }` and `[ ]` goes through `check_key`, and a key split over lines is refused. I found no way to make the bracket depth differ from YAML's; `"x"#`, `,#`, `&a"`, `*a]`, `?` and `{uses:x}` are all refused.
- **Quotes:** these must end on their line, and escapes in keys or in a `uses` value are refused.
- **Tabs:** where the scanner is more lenient than YAML (`-<TAB>`, a tab before `#` at the start of a line, `<TAB>---`), YAML reports an error, so nothing runs.
- **Anchors and aliases:** `&a uses:`, `uses: *a` and `*a :` are refused. An anchor alone on the line before `uses:` anchors the mapping, and the `uses` is reported.
- **Several documents, directives, unusual characters:** a second document, `%`, BOM, NEL, LS/PS, a bare CR and control characters are all refused.
- **Action names:** GitHub also splits `owner\repo` and `owner//repo` on `\` and empty parts; `repo_name` refuses these forms.

## Mistake 1: a failed Notebook check is discarded when another candidate passes

- **Where:** `src/index.rs`, `lookup`: the loop `for (row, recorded) in found` and the final `right.map(|row| row.oid).ok_or_else(|| … refused …)`. `fetch` in the same file has the same pattern.
- **How it happens:**
  1. The Notebook has commit X with digest D. X's bytes now give D′, which is exactly what the Notebook is there to catch.
  2. A second candidate Y passes. For a full digest, Y is a copy of X that differs only in `gpgsig`. For a prefix query, Y is any commit whose digest starts with the same characters; 8 characters are 40 bits, which can be found by search.
  3. `check(X)` returns the `notebook_record` error (exit code 2) into `refused`. `check(Y)` succeeds. `refused` is only read when `right` is `None`.
  4. The function returns Y. No message is printed and nothing reaches the exit code.
  
  SPEC §8 says a run that finds a code-2 condition exits with 2. I cannot see whether `Verifier` or `BoltError` print or keep evidence as a side effect; that would be in `chain.rs` and `error.rs`.
- **What it means for a user:** Medium. An alarm that `git-bolt` has already raised internally is passed over, and with a prefix query the user gets a different commit than the one the Notebook knows under that prefix.
- **The smallest correction:** after the loop, if `refused` is an error other than a policy error (exit 2, 3 or 4), return it even when `right` is `Some`. Do the same in `fetch` before `return Ok(row.oid)`.
- **How sure I am:** sure of the control flow. Not sure whether a side effect elsewhere still tells the user.

## Mistake 2: a prefix can be accepted as unambiguous when it is not

- **Where:** `src/index.rs`, `lookup`: `found.truncate(MAX_CANDIDATES);` comes before the loop that detects "there are {one} and {other}, so more characters are needed".
- **How it happens:** the list is cut to 16 rows, not to 16 different digests. If the first 16 present candidates share one digest (16 copies of a commit that differ only in `gpgsig`, which §3.3 gives the same digest), a 17th candidate with another digest in the prefix range is never looked at. The first commit is returned without the ambiguity error. Whether those copies sort first depends on the order of `Notebook::commits_between`, which I cannot see; index rows are sorted by digest.
- **What it means for a user:** Low. It needs 16 prepared commits and a searched prefix, and only affects abbreviated digests.
- **The smallest correction:** drop rows whose digest equals the previous kept row's digest before truncating, or return "more characters are needed" when more than `MAX_CANDIDATES` rows with different digests remain.
- **How sure I am:** sure of the logic; the order of Notebook rows is not shown.

## Mistake 3: a backslash in a local `uses:` is read as `/` on every platform

- **Where:** `src/pins/workflow.rs`, `local_files`: `let path = local[2..].replace('\\', "/");`. Also `Scanner::uses`, which accepts `.\` as a local prefix.
- **How it happens:** on Linux or macOS, a repository has a directory whose name is literally `a\b`. Its `action.yml` has `uses: evil/x@main`. A workflow has `uses: ./a\b`. `git-bolt` looks for `a/b`:
  - If `a/b` does not exist, the result is `Ok(None)`. The step only appears in `not_here`, and `verify_pins` succeeds.
  - If a harmless `a/b/action.yml` exists, that file is read and nothing is noted.
  
  In both cases `evil/x@main` is never compared with the policy. As far as I know, the runner joins the workspace and the path without converting separators, so on Linux and macOS runners it uses the directory `a\b`. I could not run a runner to confirm this.
- **What it means for a user:** Medium. An action runs that was not checked, which is the failure this part exists to prevent. The odd directory name is visible in a review.
- **The smallest correction:** refuse a local `uses:` that contains `\`, at least when not on Windows, with a message to write `/`. This fits the rule "refuse what cannot be read with certainty", because the meaning depends on the runner's operating system.
- **How sure I am:** sure of what `git-bolt` does; fairly sure, not certain, of what the runner does.

## Mistake 4: a workflow file named exactly `.yml` or `.yaml` is not read

- **Where:** `src/pins/workflow.rs`, `first_files`, the closure `is_yaml` (`path.extension()`).
- **How it happens:** Rust's `Path::extension()` returns `None` for a file name that starts with a dot and has no other dot. So `.github/workflows/.yml` and `.github/workflows/.yaml` are filtered out and never scanned. SPEC §7 says `*.yml`, and `*` can match nothing. I could not confirm whether GitHub runs a workflow with that name.
- **What it means for a user:** High if GitHub runs it, because a whole workflow goes unread; nothing otherwise.
- **The smallest correction:** test the file name instead: `name.to_ascii_lowercase().ends_with(".yml") || … ".yaml"`. Reading one file too many does no harm.
- **How sure I am:** sure of the Rust behaviour; not sure of GitHub's.

## Three things I could not follow to the end

These are not findings; each needs a file that is not shown.

- **`safe.bareRepository=explicit`:** `pins::Remote::git` calls `scrubbed_git_cmd(&self.git, None)` and relies on `current_dir` to find the bare temporary repository. `index.rs` passes `Some(scratch)` instead. If `None` means no `GIT_DIR` and the user's global config is kept, then every `fetch` and `cat-file` there fails for users with this setting (Git 2.38 and later). `verify pins` and `lock` would then never work for them. I would need `scrubbed_git_cmd` in `git.rs`.
- **Uppercase IDs:** if `GitOid::from_hex_auto` accepts uppercase hex, `uses: a/b@<40 uppercase hex>` counts as pinned. Whether GitHub could resolve such a string as a branch or tag name is something I do not know. SPEC §1 says IDs are lowercase, so the function probably refuses them. I would need `from_hex_auto` in `git.rs`.
- **Git before 2.29:** `git init --object-format=…` in `pins::Remote::get` and `--no-write-fetch-head` in `index::Remote::fetch` both need Git 2.29. If 2.28 is supported, these commands fail there. I would need the minimum version that `git bolt doctor` checks.

I found nothing to report in `policy.rs`, in the rule logic of `verify_pins` and `lock_pins`, or in the shard format, compared with SPEC §6 and §7.