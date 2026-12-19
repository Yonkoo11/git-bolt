# Advanced use

You need nothing on this page to use `git-bolt`. The default commands (`enable`, `verify`, `tag`, `lock`, `scan`, `fetch`) work without editing a single commit.

This page is for teams that own their repositories, run **Git 2.54 or newer**, and want new commits to name their trees and parents with verified BLAKE3 measurements. The new format below requires a **v3 build**. Upgrade readers first; there is no old-format writer or dual-write mode.

## 1. Stamp headers into every commit (`--stamp-commits`, off by default)

Bare `git bolt enable` installs only the read-only `reference-transaction` hook and local Notebook (`bolt.notebook = true`). To opt into the [v3 `bolt-links` format](SPEC-v3.md):

```sh
git bolt enable --stamp-commits              # global (--local scopes to one repo)
```

This adds four native Git 2.54+ `[hook]` entries (`post-commit`, `post-merge`, `post-rewrite`, `reference-transaction`) while leaving `core.hooksPath`, Husky, and `pre-commit` untouched. Run `git bolt disable` before uninstalling `git-bolt`.

Trade-offs before opting into `--stamp-commits`:

- **Requires Git 2.54+** for native `[hook]` entries.
- **Post-commit SHA update:** `post-commit` writes the carrying commit and moves `HEAD` before Git prints its `[branch <pre-hook-oid>]` summary line; scripts should read `git rev-parse HEAD` instead of scraping `git commit` stdout.
- **Concurrent writers:** `post-commit` stamps synchronously inside `git commit`. External processes rewriting refs concurrently with a commit are outside what Git's hook protocol can make atomic; run one writer at a time in stamped repositories.
- **Hardware-key double touch when re-signing:** with default `bolt.resign = true`, locally signed commits (`gpgsig` in SHA-1 repos; `gpgsig-sha256` in SHA-256 repos) are verified and re-signed over the stamped headers so local signature verification stays valid; physical-touch keys prompt twice per commit (`git config bolt.resign false` skips re-signing and leaves signed commits unstamped with a stderr notice).
- **Preserve the verified commit.** Fast-forward to the exact object you checked. A forge can replay even a single commit on a changed base. A copied `bolt-links` line may correctly name an older tree or parent but leave the new link uncovered. V3 checks every matching subject independently, including a parent that moved to another position. `--strict-v3` also requires the whole ordered list to match. A new merge or squash needs its own stamp. This is separate from the default read-only workflow.
- **Optional merge-time stamping on GitHub:** teams that want GitHub-merged PRs to carry `bolt-*` headers can use `/bolt-merge` from `servil-software-factory/.github` (requires `issue_comment` + `contents: write`) or self-hosted [`servil-software-factory/git-bolt-app`](https://github.com/servil-software-factory/git-bolt-app).
- **Rejected-fetch cleanup:** see [SECURITY.md › Clearing objects from a rejected fetch](SECURITY.md#clearing-objects-from-a-rejected-fetch).

## 2. Measuring coverage and enforcing `bolt-*` headers

The default `bolt.missing = ignore` allows a tip without `bolt-*` headers. It does not skip checks on earlier commits. Even a local branch update can revisit the entire reachable history when the commits are plain. Once contributors and automation on a repository have installed `git-bolt`, you can enforce incoming header coverage as a **coverage and hygiene policy**:

```sh
git bolt coverage                    # count ref tips carrying BLAKE3 headers
git bolt policy --missing warn       # warn on incoming remote/tag refs lacking headers
git bolt policy --missing error      # reject incoming remote/tag refs lacking headers
```

`coverage` and `policy` are 1.x command names kept as aliases. `git bolt policy` writes `bolt.missing` to local repository config by default (pass `--global` for user-wide config).

`bolt.missing = error` is a **coverage policy, not an authentication boundary**: `bolt-*` headers alone are unauthenticated. To prevent tip substitution by an external mirror, use a signed anchor tag (`git bolt tag`), a digest-bound ref name (`+b3-<52-crockford>` or legacy `+blake3-<64-hex>`), or `--expect <52-crockford>` obtained over an authenticated channel.

Limits before enabling `bolt.missing = error`:

- Incoming tips created without `git-bolt` (such as web UI merges, squash merges, or bots that do not stamp commits) will be rejected on fetch.
- Signed commits left unstamped (`bolt.resign = false` or failed re-sign) will be rejected under `bolt.missing = error`.
- Annotated tags cannot carry custom headers; under `bolt.missing = error`, `git-bolt` peels each incoming tag to its target commit and requires that commit to carry verified `bolt-*` headers.

## 3. Manual digest lookup and history inspection

Compute a commit's canonical 52-character lowercase Crockford Base32 BLAKE3 digest or inspect commit history explicitly:

```sh
git bolt id [<rev>] [--commit | --tree]
git bolt verify history [<rev>] [--expect <52-crockford|legacy-64-hex>] [--no-shallow] [--strict|--strict-v3] [--verify-submodules] [--json]
git bolt verify history --all-refs [--no-shallow]          # alias: git bolt fsck [--no-shallow]
```

`git bolt check` is kept as a 1.x alias for `git bolt verify history`.

- `--strict` accepts a verified stamp on the target from either generation. `--strict-v3` specifically requires one verified, current v3 record. Neither requires every ancestor to be stamped. With `--verify-submodules`, strict checks also reject any assertion that couldn't be checked locally.
- `--no-shallow` fails if verification encounters any commit listed in `<common_dir>/shallow` whose ancestry is truncated.
- `--verify-submodules` independently verifies locally checked-out submodules referenced by `g=` or legacy `bolt-gitlink` entries. An asserted submodule digest in the superproject isn't verification of that submodule.
- `--json` reports `status`, `ancestry`, `profile` (`"git-bolt-blake3-v3"`), `blake3` (52-character Crockford Base32), and `submodules` (not with `--all-refs`). Under `v3`, `current` describes names and order, `verified` includes recomputation, `tree_checked` records tree agreement, `submodules` reports H3 gitlink coverage, and `parents` reports each actual parent in order: `verified`, `uncovered` (no matching observation) or `unchecked` (named, measurement unavailable). `v3.digest` can exist even on an unstamped commit; a shallow cutoff or ambiguous gitlink context makes it `null`. A shallow clone of a v3-stamped tip is reported as partial coverage (`current: true`, `verified: false`), never as "no BLAKE3 headers".
- `git bolt id` only *computes* a digest: it is meaningful only when compared against an expectation obtained over a verifiable channel (`+b3-` pin, `--expect`, signed anchor tag, or release notes). `--expect` accepts canonical 52-character Crockford Base32 (`b3:` optional) as well as read-only legacy 64-hex historical H1 expectations.

## 4. Digest-bound tags (`<tag>+b3-<52-crockford>`)

Plain SemVer (`git bolt tag v1.2.3`) is the default because some external ecosystems (such as Go module tags or container registries) disallow `+` or long tag names. Wherever your ecosystem accepts SemVer build metadata, **we recommend digest-bound tags (`--digest-name`)** for releases, specification snapshots, and audit checkpoints:

```sh
git bolt tag v1.2.3 --digest-name            # creates signed v1.2.3+b3-<52-crockford>
git bolt tag v1.2.3 --format                 # print the digest-bound name for scripts/CI
git bolt tag --verify-all                    # verify every tag + signature (add --allow-unsigned for unsigned tags)
git bolt tag --verify-all --only-digest-bound # verify only +b3- / legacy +blake3- digest-bound tags
```

`--format` works on both plain and `--stamp-commits` repositories (add `--strict` to require carrying `bolt-*` headers).

### Why we recommend digest-bound tags

- **Self-authenticating URLs and announcements:** When you publish `https://github.com/org/repo/releases/tag/v1.2.3%2Bb3-<52-crockford>` in release notes, security advisories, social posts, or an Internet Archive Wayback Machine snapshot, the link itself carries the 256-bit BLAKE3 commitment. Anyone checking out that tag detects a swapped release commit without needing a separate checksum file or key lookup.
- **Defense-in-depth with signed anchor tags:** `git bolt tag v1.2.3 --digest-name` combines cryptographic signer authentication (`git tag -s`), shallow-clone tree verification (`Bolt-Tree:` in the signed body), full-history verification (`Bolt-Commit:` in the signed body), and a URL-visible commitment (`+b3-<52-crockford>` in the tag name)—and fails closed if the tag name and `Bolt-Commit:` body ever disagree ([SPEC.md §6.1](SPEC.md#61-signed-blake3-anchor-tags-bolt-tree-and-bolt-commit)).
- **Immutable GitHub Tag Rulesets:** On GitHub, pair `--digest-name` with a repository or organization **Tag Ruleset** requiring tag names to match `*+b3-[0-9a-hjkmnp-tv-z]{51}[0g]` (blocking deletion and non-fast-forward updates) alongside a CI workflow running `git bolt verify tag <tag>` or `git bolt tag --verify-all`. Even a compromised host account cannot silently repoint a published release URL to different bytes.
- **Checked unconditionally:** `+b3-<52-crockford>` (and read-only legacy `+blake3-<64-hex>`) pins are enforced regardless of `bolt.missing`—by the `reference-transaction` hook during `git fetch`, by `git bolt verify` / `scan` / `fetch`, by `git bolt verify history` (`check`), and by `git bolt fsck`.
- **Reliance boundary:** `git-bolt` proves that the peeled target commit matches the digest in the tag name. Reliance on the mapping from `(repository, release version)` to the tag string comes from whichever authenticated channel delivered that string. See [SPEC.md §4](SPEC.md#4-optional-digest-pinned-ref-names) and [SPEC.md §5](SPEC.md#5-what-a-git-bolt-commitment-binds-and-reliance-boundaries).

### Compatibility with `git-signet`

`git-bolt` excludes `signet-tree` and `signet-parent` headers from canonical commit bytes ([SPEC.md §2.3](SPEC.md#23-commit-canonicalcommit-and-b3_commit)) and leaves them intact when stamping, so a commit's BLAKE3 ID is invariant to whether [git-signet](https://github.com/servil-software-factory/git-signet) headers are present.

## 5. Dropping SHA-1 altogether (`git-bolt-b3`)

Because `git-bolt`'s canonical object model omits SHA-1 IDs, a team that wants a pure-BLAKE3 repository format can experiment with the separate storage prototype in [jasonhadler25/git-bolt-b3](https://github.com/jasonhadler25/git-bolt-b3) (which holds its own benchmarks and caveats). Stock Git and GitHub cannot read pure-BLAKE3 repositories.

## 6. Machine-readable onboarding

Editors can use `git bolt status --json` and `git bolt doctor --json` to inspect the setup without parsing human-readable output. Both commands emit one JSON object on stdout when a report is available. The `version` field contains the Git Bolt package version, including any build suffix, even when a completed diagnosis reports a failure. Require `schema_version: 1` and the expected `command`. Ignore unknown fields. If the schema, exit code or data is unexpected, ask for review before making changes.

- `status` returns `native_hooks`, `hook_mode` (`off`, `verify`, `stamp` or `review`), `scope` (`local`, `global` or null) and `repository`. Classification recognizes the exact hook commands generated by this executable. Custom, partial, duplicate, disabled and mixed-scope configurations require review. Other executables, including IDE-specific Git installations, may behave differently.
- `repository` is null if a repository could not be opened. Otherwise it contains `object_format`, `shallow`, `notebook` and `head` (`unborn`, `unavailable`, `invalid`, `plain` or `carrying`). A carrying HEAD indicates header presence. Use `git bolt check HEAD --strict --no-shallow --json` for verification.
- `doctor` returns `ok` and a list of `checks` with stable category codes and levels (`PASS`, `INFO`, `WARN`, `FAIL`). Categories can repeat. A failing diagnosis emits JSON and exits 1. Run the human command locally for details. A passing diagnosis can still include warnings or an unconfigured repository.
- `hooks.verify` requires the same complete read-only configuration as `status --json`. If the verification command is present on its own but its event binding or scope is missing or ambiguous, `doctor --json` reports `hooks.review` with level `WARN`. This warning alone leaves `ok` true.
- These commands do not install hooks or change commits. Machine reports omit local paths, command strings and commit IDs. A hook setting alone never grants consent to change the repository.
