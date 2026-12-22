I found no mistake in the scripts or workflows that would let a wrong release, download or digest pass as right. The four findings below are in the documents and comments, and all are `Low`. I read the files but did not run anything.

## 1. The advice for comparing two clones gives a wrong diagnosis when the other clone belongs to another user

- **Where:** `SECURITY.md`, "One ID has two contents": "Make a clone of it first. If that fails, something in it is damaged, and Git says what", followed by `git clone --mirror --no-local /path/to/the/other/clone other.git`.
- **How it happens:**
  1. A colleague's clone is on a shared disk that you can read, which the text allows ("has to be on a disk that you can read"). Its files belong to the colleague's account.
  2. You run the command as written, with a current Git (2.45.1 or later, as far as I remember) and no matching `safe.directory` entry.
  3. `git upload-pack` refuses with `fatal: detected dubious ownership in repository at ...`. Nothing is damaged.
- **What it means for a user:** `Low`. During an investigation, they are told that a healthy clone is damaged, and they cannot continue. Git's own message suggests a `safe.directory` exception, which would make Git trust that directory. This section is trying to avoid exactly that.
- **The smallest correction:** Add: "If Git reports `dubious ownership`, the clone belongs to another user. Copy it with `cp -R` so that the copy belongs to you, and clone the copy." Then limit "something in it is damaged" to other errors.
- **How sure I am:** About 85%. An unpacked archive normally belongs to you, so that case is not affected.

## 2. CI does not appear to ask for stamps

- **Where:** `CONTRIBUTING.md`, "Stamps": "The commits in this repository have stamps, and CI asks for them." Compare `.github/workflows/ci.yml`, step "Verify this repository, and that the releases are still what they were".
- **How it happens:**
  1. A contributor opens a pull request with commits that have no stamp.
  2. The only step that verifies the repository's own current history is `./target/debug/git-bolt verify --read-only`. It has no `--strict`, and no workflow step sets `bolt.missing`.
  3. `SECURITY.md` says "Without a digest to compare with, everything passes", so this step should pass.
  4. `tools/land.py` has no visible stamp check for this repository either. The smoke test checks only repositories that it creates itself.
- **What it means for a user:** `Low`. Maintainers may rely on a check that does not exist, and commits without stamps can reach `main`.
- **The smallest correction:** For pull requests, check each commit in `base.sha..head.sha` with `git-bolt check <commit> --strict --no-shallow`. Do not check the checked-out `HEAD`, because that is GitHub's own merge commit and has no stamp. Otherwise, remove "and CI asks for them".
- **How sure I am:** About 75%. To be certain, I would have to see how `verify` treats missing stamps by default, and whether anything in `tests/` or `tools/controls.py` checks this repository's commits.

## 3. `land.py` does not run "the same checks as CI"

- **Where:** `CONTRIBUTING.md`, "Before you open a pull request": "This runs the same checks as CI". Compare `main()` in `tools/land.py` with `ci.yml`.
- **How it happens:** A contributor changes `Cargo.lock` in a way that `cargo-deny` or `cargo-vet` rejects. `python3 tools/land.py --skip-clean-check` has no step for this, so it can end with `ALL GATES PASSED.` The CI job `dependency_policy` then fails. These CI checks are also missing from `land.py`:
  - `cargo package --locked`
  - `tools/check_history.py`
  - `git-bolt verify --read-only`
  - the tests with the oldest Git
  - cargo-causal and the Lean build, which `CONTRIBUTING.md` does mention separately
- **What it means for a user:** `Low`. A pull request can fail in CI after the documented check passed.
- **The smallest correction:** Write "This runs most of the checks that CI runs", and name `tools/dependency_policy.py` for changes to dependencies.
- **How sure I am:** About 95%. This follows directly from the two files.

## 4. The version comment on `actions/checkout` does not fit the commit

- **Where:** `.github/workflows/ci.yml`, all four lines with `actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.2.2`.
- **How it happens:** As I remember it, the tag `v4.2.2` of `actions/checkout` is commit `11bd71901bbe5b1630ceea73d27597364c9af683`, not `11d5960a...`. The runner uses the ID and ignores the comment, so CI runs a different version from the one a reviewer reads. You can check it with:

  ```sh
  git ls-remote https://github.com/actions/checkout refs/tags/v4.2.2
  ```

- **What it means for a user:** `Low`. It has no effect on the installed program, but it misleads anyone who reviews the pins or looks up advisories by version.
- **The smallest correction:** Find out which release `11d5960a...` is and correct the comment, or pin the commit of `v4.2.2`.
- **How sure I am:** About 90%. This rests on my memory of the tag, not on the files shown, so please run the command first.