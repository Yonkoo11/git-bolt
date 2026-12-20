# git-bolt

A file can keep its name and change its contents. Git is built to notice: it names every commit, folder, and file by a hash of its contents, the "SHA" you see in `git log`. Most repositories use SHA-1 for this, and SHA-1 has known collision techniques: ways to craft two different files with the same SHA-1. Modern Git answers them with SHA1DC, a SHA-1 that detects those known techniques. So swapping a file silently under an unchanged Git ID would take a collision technique that gets past SHA1DC or, one day, a break in SHA-256, the hash in Git's newer format.

`git-bolt` adds a second, independent hash, so you never have to bet that any single hash or collision detector will hold up forever. It remembers a 256-bit BLAKE3 digest of everything you have seen, and it checks each fetch against that memory. It can also put that digest where it will last and travel: in a tag name, a release URL, a lockfile, a commit.

## Protect yourself in 30 seconds

On **Git 2.54 or later**, run these two commands once:

```sh
cargo install git-bolt --locked
git bolt enable
```

Every ordinary `git fetch`, `git pull`, and `git clone` now checks what arrives. If a commit, a folder, or a file shows up with different contents under a Git ID you've seen before, `git-bolt` raises an alarm you cannot miss:

- **It prints `YOUR NOTEBOOK AND THESE BYTES DISAGREE`** and names the exact Git ID and both 256-bit BLAKE3 digests: the one your Notebook recorded and the one these bytes have. Something changed, the record or the bytes. That is evidence to keep and look into. It is not yet proof of a collision, which is two different files in hand under one Git ID, and `git-bolt` does not use that word for anything less.
- **It aborts the Git command** with a non-zero exit code. (`git-bolt`'s own commands exit `2`; see [Exit codes](#exit-codes).)
- **It leaves your branches and tags untouched**, exactly where they were.

`git bolt enable` is read-only toward your repository by default. It installs one Git hook for all your repositories, and the hook never rewrites commits or repository objects (it writes only to your local Notebook and `.git/bolt-frontier/` cache): your commits, your signatures, and your teammates' setups stay exactly as they are. If you would also like each new commit to carry its BLAKE3 digests inside the Git history, opt in with `git bolt enable --stamp-commits`; see [Put BLAKE3 hashes inside commits (opt-in)](#put-blake3-hashes-inside-commits-opt-in).

The first run in a large repository reads the existing history once to fill your **Notebook** (`git-bolt`'s local record of what you have seen) and a cache of commits already verified. After that, the hooks behind routine `git branch`, `git commit`, and `git fetch` finish in single-digit milliseconds. To try it in one repository first, run `git bolt enable --local` there.

**On older Git**, install as above, then run this once in each repository you care about:

```sh
git bolt scan
```

That records what you have today. From then on, type `git bolt fetch` where you used to type `git fetch`. It runs ordinary `git fetch`, checks what arrived, and puts your branches and tags (including `origin/...` branches) back where they were if verification fails. `git bolt fetch` works without hooks, so it covers the fetches you type yourself. IDEs and coding agents call plain `git fetch`; cover those by pairing `git bolt verify` in CI with a periodic local `git bolt scan`.

If you'd like a prebuilt binary, [GitHub Releases](https://github.com/servil-software-factory/git-bolt/releases) publishes reproducible builds for Linux, macOS, and Windows.

**That's enough. You can stop reading here and get back to work.** The rest of this page is for the day you publish a release, pin a GitHub Action, stamp your commits, or want to see how it works.

## A forgery makes no sound

Git ships a detector, SHA1DC, for the known SHA-1 collision techniques. There is no known public attack that gets past SHA1DC today. One might exist out of public view, or one could appear tomorrow, against SHA1DC or against SHA-256. A collision that did get past would make no sound: two different files, one Git ID, and nothing to tell them apart. `git-bolt` protects you against even the possibility of such an attack, so you never have to care whether one exists.

So picture an ordinary Tuesday on which someone holds such an attack. A server hands one CI job a backdoored file and hands everyone else the clean one. Both files carry the same Git ID, and Git accepts both without a murmur. The day ends like any other.

On that Tuesday, two things are already working for you. Each is a BLAKE3 hash, kept where it will last.

**Your Notebook.** After `git bolt enable` or `git bolt scan`, it holds a BLAKE3 digest of every commit, folder, and file you have seen. It persists over time, so last year's bytes are still there to compare with today's. When a different file arrives under an old ID, the digests disagree, and `git-bolt` raises the alarm and stops the update.

**Your digest-bound tag.** Tag a release with `git bolt tag v1.4.0 --digest-name --unsigned`, and it is named `v1.4.0+b3-<52-crockford>`. Those 52 lowercase Crockford Base32 characters encode the 256-bit BLAKE3 digest covering every file, folder, and commit in the release's history. The digest travels between users inside the name: in the release URL, a lockfile, an announcement, a message to a colleague. When any of a thousand readers fetches that tag, `git-bolt` checks what arrives against the digest in the name. The readers need no keys at all. Legacy `+blake3-<64-hex>` tags remain verified read-only.

**You can recognize a substitution because you saw the original. Your readers can recognize it because the BLAKE3 hash reached them in the tag name and the release URL, with zero keys needed.** Both work on the quiet day itself, with no headline required.

If you sign tags or commits with Git, `git-bolt` works with that too; see [Advanced use](ADVANCED.md).

## What your machine remembers

Two Git words appear from here on. A **tree** is Git's record of one folder: the names, the modes (plain file, executable, and so on), and the Git IDs of what's inside. Every commit points to one tree, its top-level folder, and so to a snapshot of the whole project. A **blob** is the contents of one file.

The **local Notebook** remembers, for every commit, tree, and blob you fetch or scan, its kind, its Git ID, and its 256-bit BLAKE3 digest. It only grows: entries are added and then left alone. It is split into 256 compact binary shard files, chosen by the first byte of the Git ID:

```text
~/.local/share/git-bolt/notebook/<00..ff>.nb
```

When upgrading from `git-bolt` 1.x–4.x, any existing legacy `<00..ff>.tsv` Notebook files are automatically verified read-only without mutating them; run `git bolt notebook compact` whenever you are ready to fold legacy `.tsv` shards and pending `wal.nb` records losslessly into `<00..ff>.nb` and reclaim disk space.

New observations in a 256-way sharded Notebook append to a single BLAKE3-authenticated write-ahead log (`wal.nb`, one `fdatasync` per commit) and checkpoint automatically into `<00..ff>.nb` shards every 4,096 records (writing durable `.nb` shards before unlinking `wal.nb`). The Notebook rejects a Git ID that turns up as two different kinds of object, such as a commit in one place and a file in another. Tags are verified through the digests they carry (see [Publish a release](#publish-a-release)), so the Notebook holds commits, trees, and blobs only. For a read-only `$HOME` or a sandbox, set `GIT_BOLT_NOTEBOOK=<writable-dir>`, `GIT_BOLT_NO_NOTEBOOK=1`, or `bolt.notebook = false`; to skip hooks in throwaway test directories such as `/tmp` or `/dev/shm`, configure `git config --global --add bolt.ignorePaths /tmp` (global/system config only — non-global entries are ignored for security).

A Notebook file that is damaged (emptied, cut short, or unreadable — including `wal.nb`) is refused, and updates stop until it is dealt with. `git bolt doctor --repair` copies the damaged file, unchanged, to `<file>.damaged-N` beside it, rewrites it with every record that still parses, and sweeps orphaned `.bolt.tmp.*` files left behind by interrupted hooks; the next check records the rest again from what is on disk. Two files it reports and leaves as they are: one it cannot read, and one that holds a Git ID under two records, which is not damage but the very thing the Notebook is there to report. To resume work on a conflicting Notebook file without guessing a winner or losing evidence, run `git bolt doctor --repair --set-aside-conflicts`: it copies the file unchanged into `evidence/`, records watch notes for every conflicting Git ID so later reads capture any arriving bytes automatically, and rewrites the active file with all non-conflicting records. `git bolt doctor` reports a damaged file as `FAIL notebook`. To get past it for one command, set `GIT_BOLT_NO_NOTEBOOK=1`; `git bolt disable` turns git-bolt off (`--local` if you enabled it for one repository).

The hook that `git bolt enable` installs is Git's `reference-transaction` hook: Git runs it whenever it is about to move a branch or tag. It works alongside your `core.hooksPath` setting (where Git looks for your own hooks) and leaves every commit as it is. Each time it runs, it checks three things:

- **Arriving objects.** It compares every commit, folder, and file with earlier Notebook records, then records what it verified.
- **Anchored tags.** Does the release still match the BLAKE3 digests in its tag?
- **Commit headers.** Some commits carry a `git-bolt` stamp: a header line listing BLAKE3 digests for the commit's tree and parents (see [Put BLAKE3 hashes inside commits (opt-in)](#put-blake3-hashes-inside-commits-opt-in)). Do those digests agree with the objects they name? Are those objects still this commit's tree and parents?

The hook stays fast by reusing work it has already verified; [Speed: local checkpoints](#speed-local-checkpoints) explains how.

To fill the Notebook for repositories already on disk, run `git bolt scan`. To check the Notebook, anchored tags, and workflow pins in one pass, run:

```sh
git bolt verify
```

The Notebook is your own memory, kept on your machine. A digest-bound tag, or any shared BLAKE3 digest, adds an independent point of comparison, one that travels across people and machines. [The Anchor and the Notebook](ANCHOR-AND-NOTEBOOK.md) explains how the two kinds of record work together.

## Publish a release

One command per release, and no signing key needed:

```sh
git bolt tag v1.4.0 --digest-name --unsigned
```

It creates a **digest-bound tag** named `v1.4.0+b3-<52-crockford>`. Those 52 lowercase Crockford Base32 characters encode the 256-bit BLAKE3 commit digest (unambiguous without `i`/`l`/`o`/`u`, 12 characters shorter than hex, and visually distinct from Git's 64-hex SHA-256 IDs). They cover the tagged commit, its tree, and its whole history, so if one byte changes anywhere, the name stops matching. Legacy `+blake3-<64-hex>` tags from earlier releases continue to verify read-only.

**A BLAKE3 hash is reliable and useful all by itself.** A safeguard protects only the people who use it, and this one is easy to use:

- **It persists over time.** The digest is fixed the day you tag. Every copy of the name, in a lockfile, an audit report, or a web archive, identifies the same files and the same history for as long as the copy lasts.
- **It travels with the name.** The tag name and the release URL carry it automatically, anywhere a name or a URL can go.
- **It verifies the whole history.** The integrity is transitive: one name vouches for every file, folder, and commit behind it.
- **Zero key setup.** Readers verify with the name alone. There is no signing key, account, or authority to configure or to compromise.
- **Checking is automatic.** `git fetch` and `git bolt verify` check it.

A digest-bound tag answers one question, and answers it firmly: "is this the same thing everyone else has?" You hold the tag name before you fetch anything. It reaches you from a colleague, a release announcement, a lockfile, an audit report, or a web archive, and each source guards against different attacks. `git-bolt` checks what arrives against the digest in the name, so the very first fetch is verified. Two machines that check out the same digest-bound tag hold the same files and the same full Git history, and a silent substitution aimed at one of them is caught by the comparison. Any shared BLAKE3 digest gives the same guarantee.

See [Advanced use](ADVANCED.md#4-digest-bound-tags-tagb3-52-crockford) for details.

### The anchors inside the tag

`git bolt tag` also writes two BLAKE3 lines at the end of the tag message. Git calls such `Key: value` lines trailers; `Signed-off-by:` is a familiar one.

```text
Bolt-Tree: b3:<52-crockford>
Bolt-Commit: b3:<52-crockford>
```

- **`Bolt-Tree`** covers every file, name, and mode in the tagged commit's tree, the snapshot of the project at that commit. Submodules that were not verified are excluded; see [SPEC.md §2.2](SPEC.md#22-tree-canonicaltree-and-b3_tree). A reader with a `--depth=1` clone can verify it immediately.
- **`Bolt-Commit`** covers the commit, its tree, and its whole history, back to every first commit it descends from.

These two digests are the release's **anchors**. They live in the tag and leave commits alone, so GitHub's merge button, Squash, Rebase and merge, Merge Queues, and Dependabot all work as before.

Need a plain SemVer tag name? Leave `--digest-name` off:

```sh
git bolt tag v1.4.0 --unsigned
```

A plain name carries no digest, so the anchors travel in the tag message alone.

### Check a release

```sh
git bolt verify tag v1.4.0+b3-<52-crockford> --allow-unsigned   # digest-bound tag
git bolt verify tag v1.4.0 --allow-unsigned                     # plain name, with the full history
git bolt verify tag v1.4.0 --tree-only --allow-unsigned         # plain name, with a shallow clone
```

Each command recomputes the BLAKE3 digests it covers. For a digest-bound tag, that includes the digest in the name. `--allow-unsigned` checks the digests alone: it confirms the files and history are exactly the ones the tag identifies. `--tree-only` checks `Bolt-Tree` and leaves the history unchecked.

**Use Git signing?** `git-bolt` works with it: `git bolt tag` signs with `git tag -s` unless you pass `--unsigned`, and both `git bolt verify tag` and `git bolt tag --verify` / `--verify-all` check the signature unless you pass `--allow-unsigned`. See [Advanced use](ADVANCED.md).

## Look up and fetch commits by BLAKE3 ID (`refs/bolt/index`)

Digest-bound tags let you fetch tagged releases by BLAKE3 ID. When you also want to resolve or fetch **untagged** commits by their 52-character Crockford Base32 256-bit BLAKE3 ID, `git-bolt` can maintain a compact, 256-way sharded binary **commit lookup index** on a hidden ref, **`refs/bolt/index`**:

```sh
git bolt index update                                # build or incrementally update refs/bolt/index
git bolt index lookup <8..52-crockford>              # resolve & cryptographically verify locally
git bolt index fetch <remote-or-url> <52-crockford> --into refs/heads/fetched
```

- **Unobtrusive & deterministic:** `refs/bolt/index` touches no working-tree files, causes no merge conflicts, is invisible to default `git clone` / `git pull` / `git log`, is skipped by `git-bolt` hooks/`fsck`/`coverage`/`scan`, and produces a bit-for-bit deterministic orphan commit (`0 +0000`) for any set of branches and tags.
- **Compact & monorepo-ready:** indexes **commits only** in a flat 1-level `<00..ff>` tree (`51 B`/row SHA-1, `63 B`/row SHA-256 — no arbitrary repo-scale shard ceilings), updates only dirty shards incrementally, and `index fetch` downloads only the root tree plus the **one** matching shard blob (`--depth=1 --filter=blob:none`) before fetching the target commit (or succeeds offline when `--into` already verifies locally).
- **Strictly untrusted lookup hint:** `index lookup` (default, with zero-config fallback to your local Notebook when absent or not yet indexed) and `index fetch` always verify the resolved commit cryptographically against the requested 256-bit BLAKE3 digest and fail closed with exit `2` if a remote or local index lies — never creating or moving `--into`. See [SPEC.md §6.4](SPEC.md#64-unobtrusive-blake3--git-oid-commit-lookup-index-refsboltindex).

## Protect GitHub Actions pins

You pin an action to a full Git SHA so tomorrow's build runs today's code. A collision that slipped past Git's detector would defeat that precaution without changing a single line of YAML.

`git-bolt` keeps the second digest beside your workflows, in two files at the **top folder of your checkout**: the one that holds `.github/`, which Git calls the worktree root. It finds them there whichever subdirectory you run from.

| File | Who writes it | What it holds |
| --- | --- | --- |
| `.bolt/policy` | You | Which actions to check and how |
| `.bolt/pins.lock` | `git bolt lock` | The BLAKE3 digest for each locally pinned SHA |

Each lock entry binds the commit named in a pinned `uses: owner/repo@<commit>` line to its BLAKE3 digest. `git-bolt` only reads your `.github/workflows/*.yml` files, so Dependabot goes on editing them as before.

### 1. Write the policy

Here is a `.bolt/policy` for a project that locks `actions/checkout`:

```text
# git-bolt-policy-v2
unlisted = error
pin actions/checkout tree
```

| Rule | Meaning |
| --- | --- |
| `unlisted = error` | Fail on any workflow action with no rule. |
| `unlisted = ignore` | Skip workflow actions with no rule. |
| `pin <owner/repo> [tree\|commit]` | Check the workflow SHA against `.bolt/pins.lock`. |

The last word of a rule sets how much to check. `tree`, the default, checks the action's files and folders at the pinned commit. `commit` checks the full history. `commit` also covers tags made by `git-bolt` 1.x that carry only `Bolt-Commit` and have not been re-tagged with the v2 `Bolt-Tree` line.

If you sign releases with `git tag -s`, a `signed-tag <owner/repo> [tree|commit]` rule can require a signed tag for an action and verify its BLAKE3 anchor; see [Advanced use](ADVANCED.md).

### 2. Record the pins

```sh
git bolt lock
```

Review and commit `.bolt/policy` and `.bolt/pins.lock`. `git bolt lock` records the new SHAs it finds in your workflows and, for those same repositories, removes SHAs the workflows have replaced. It keeps entries for repositories your workflows don't mention. It refuses to overwrite an existing SHA's digest with a different one (exiting `2`), and it refuses to weaken an entry from `commit` to `tree`.

### 3. Check the pins in CI

Run this with `permissions: contents: read`, before the build uses the actions:

```sh
git bolt verify pins
```

By default, `git-bolt` checks tags with `git ls-remote --tags` and fetches at `--depth=1` (the latest snapshot, without history) into a throwaway temporary directory. It checks `Bolt-Tree` and keeps no copy between runs.

Pass `--full-history` to check `Bolt-Commit` across all actions. Pass `--personal` to add rules from `.git/bolt/policy` and `~/.config/git-bolt/policy` (or under `$XDG_CONFIG_HOME`). Personal rules can only tighten the project's policy.

### When Dependabot opens a pull request

Dependabot's new SHA has no lock entry yet, so `git bolt verify pins` exits `1`. Review the upstream diff between the old and new SHAs, then check out the branch and record the new digest:

```sh
gh pr checkout <pr> && git bolt lock && git diff .bolt/pins.lock
```

If the upstream change looks right, commit `.bolt/pins.lock` and push.

Exit `2` is a different matter: a SHA you already locked now has different contents.

A new SHA needs a new entry. An old SHA with new contents needs an explanation.

## Put BLAKE3 hashes inside commits (opt-in)

Commit stamping is off by default. Plain `git bolt enable` is read-only and leaves every commit as it is. To turn stamping on, opt in:

```sh
git bolt enable --stamp-commits           # all your repositories
git bolt enable --local --stamp-commits   # one repository
```

Each new local commit then carries one extra header line holding the BLAKE3 digests of its tree and its parents. The Notebook, release tags, and `.bolt/pins.lock` all keep their digests beside your history. Stamping is the fourth place, and it puts the digests in the Git history itself, where they travel with every clone and fetch.

One thing to do first: stamps use a v3 header that `git-bolt` 1.x and 2.x have never seen, so upgrade every verifier that must accept stamped commits before you turn stamping on. [Compatibility: older stamps and v3](#compatibility-older-stamps-and-v3) has the details.

### A stamped commit

Git lets a commit carry headers beyond the usual `tree`, `parent`, `author`, and `committer`. The stamp is a single line, never wrapped, immediately after `committer`. `git cat-file -p HEAD`, which prints a commit as Git stores it, shows the line:

```text
tree c6146aedb32e10d481ac7392b6ca5aab2d5575ed
parent f6a24a4d68979e722805026913c7aa64d9d8e370
author Alice <alice@example.org> 1765000000 +0000
committer Alice <alice@example.org> 1765000000 +0000
bolt-links blake3-v3 sha1 t=c6146aed...5575ed:5d4f524a...43153b0 p=f6a24a4d...d8e370:8b7d2c9c...aab84d

Fix parser boundary check
```

The IDs and digests are abbreviated here. In a real commit they are full length: 40-hex SHA-1 or 64-hex SHA-256 Git IDs, and 64-hex BLAKE3 digests.

The line reads: *tree `c6146aed…` has BLAKE3 digest `5d4f524a…`; commit `f6a24a4d…` has BLAKE3 digest `8b7d2c9c…`.* Its grammar:

```text
bolt-links blake3-v3 <format> t=<tree_oid>:<b3> [p=<parent_oid>:<b3> ...] [g=<sub_oid>:<b3> ...]
```

Here `oid` is short for object ID, Git's ID for the object, and `b3` is its BLAKE3 digest.

| Field | Meaning |
| --- | --- |
| `blake3-v3` | Version label. It says the digests on this line follow the v3 hashing rules, named `git-bolt-blake3-v3`. The older v1/v2 rules, which are frozen, use the label `blake3`. |
| `<format>` | Which hash the repository that wrote the line uses for its Git IDs: `sha1` or `sha256`. |
| `t=<tree_oid>:<b3>` | The Git ID of the commit's tree (its top-level folder), paired with its 256-bit BLAKE3 tree digest. |
| `p=<parent_oid>:<b3>` | One entry per parent, in Git parent order: none on a repository's first commit, several on a merge. Each pairs the parent's Git ID with its BLAKE3 commit digest, which covers that parent's whole history. |
| `g=<sub_oid>:<b3>` | Optional, sorted by Git ID: the commits of checked-out submodules whose BLAKE3 commit digests were folded into `t=`. (A tree records a submodule as a pointer to a commit, with file mode `160000`; Git calls the entry a gitlink.) |

### Why each digest sits beside its Git ID

A shipping label that says "the crate on my left weighs 40 kg" goes wrong the moment the crates are rearranged. A label that says "crate A weighs 40 kg" stays true wherever it is carried.

In `git-bolt` 1.x and 2.x, a parent header was the first kind of label. It identified its parent by position alone:

```text
bolt-parent blake3 8b7d2c9c...aab84d
```

The parent's Git ID (`f6a24a4d...`) is absent. The line meant "whatever my first parent is, its BLAKE3 digest is `8b7d2c9c...`." When `git rebase`, `git cherry-pick`, or a third-party tool changed the parent from `A` to `B` and copied the unfamiliar header word for word, a verifier hashed `B`, compared it with `A`'s digest, and reported a false collision.

In v3, every digest is paired with the exact Git ID it describes. A `bolt-links` line is a statement about named objects: "tree `T` has digest `hT`, and commit `A` has digest `hA`." That statement is as true on the rebased commit as on the original.

Keeping `t=`, every `p=`, and every `g=` on one line secures two more properties, even with tools that can only copy or drop whole headers:

1. **Parent order survives** without sequence numbers or separate group IDs.
2. **Submodule context stays attached to the tree.** A tree hashed with a submodule commit's BLAKE3 digest folded in has a different digest from the same tree hashed with only the submodule's Git ID. Both values are valid in their own context, so `g=` always travels with `t=`.

### Verification asks two questions

| Check | Question | On failure |
| --- | --- | --- |
| **Truth** | Take every object named in any `bolt-links` line, identified by its format, its kind, and its Git ID. Does its recomputed BLAKE3 digest match the one recorded, and do all lines naming the same ID agree? | Exit `2`: a stated digest and the bytes disagree. |
| **Coverage** | Does this commit carry one `bolt-links` line, in exactly the form `git-bolt` itself writes, matching its actual `tree` and its actual ordered `parent` list? | Exit `1` under `--strict-v3`: incomplete coverage. |

A rebase shows the difference. Commit `C` has tree `T`, parent `A`, and the header `t=T:hT p=A:hA`. A rebase moves `C` onto parent `B`, keeps tree `T`, and copies the header unchanged.

- **Truth holds.** `T` still hashes to `hT`. If `A` is within the history being checked, `A` still hashes to `hA`. Whole `bolt-links` lines can be copied, moved, duplicated, or deleted and truth still holds. Only two different BLAKE3 digests for the same Git ID trigger exit `2`.
- **Coverage is incomplete.** The copied line says nothing about `B`. That is a gap to fill; every object is intact. With `--stamp-commits` enabled, the `post-rewrite` hook (Git runs it after a rebase or an amend) immediately replaces the copied line with a fresh `t=T:hT p=B:hB`.

To enforce both checks:

```sh
git bolt check HEAD --strict-v3 --no-shallow
```

This requires complete, current `bolt-links blake3-v3` coverage. It rejects incomplete histories, and histories cut short by a shallow clone, with exit `1`. It rejects a digest that disagrees with the bytes with exit `2`.

### How the stamp is written

Git writes the commit with its real `tree` and `parent` IDs. The `post-commit` hook, which Git runs after each commit, then hashes the tree and each parent with its full history. It inserts the `bolt-links blake3-v3` line right after `committer` and moves the current branch to the stamped commit.

**Sign your commits?** Stamping works with `git commit -S` too; see [Advanced use](ADVANCED.md).

### Who vouches for the commit itself

A commit's Git ID is computed from its contents, so the header inside it vouches for what the commit points to: its tree, parents, and submodules. The commit itself (its author, timestamp, and message) is vouched for once it exists, by the next child's `p=`, a digest-bound tag name, a `Bolt-Commit:` anchor in a tag, or your Notebook.

### Compatibility: one canonical ID and read-only historical verification

`git-bolt 5.0` unifies every user-facing BLAKE3 ID — `git bolt id`, digest-bound tags (`+b3-<52-crockford>`), `Bolt-Tree:`/`Bolt-Commit:` anchors, `.bolt/pins.lock` v3, the pure-binary local Notebook, and the commit lookup index — onto **one canonical digest**: the stamp-invariant `git-bolt-blake3-v3` digest (H3), encoded in 52-character lowercase Crockford Base32. On plain, unstamped history, its raw 32 bytes are identical to the original `git-bolt-blake3-v1` (H1) digest; on repositories carrying `bolt-links` stamps, stamping a commit no longer changes its BLAKE3 ID.

- **Current releases verify all historical artifacts read-only.** `git-bolt 5.0` verifies all historical v1/v2 `bolt-tree` / `bolt-parent` / `bolt-gitlink` commits, legacy `+blake3-<64-hex>` digest-bound tags, legacy `Bolt-Tree: blake3:<64-hex>` / `Bolt-Commit: blake3:<64-hex>` tag anchors, legacy `# git-bolt-pins-v2` lockfiles, and legacy `.tsv` local Notebook shards under their exact frozen historical rules (`git-bolt-blake3-v1`, H1) without requiring re-tagging or re-stamping.
- **Current releases write one clean v5 format.** Opt-in stamping writes only `bolt-links blake3-v3`; tags, lockfiles, local Notebooks, and commit lookup indexes emit only canonical 52-character Crockford Base32 H3 digests. The default, `git bolt enable`, remains read-only toward your commits.

See the [v3 links specification](SPEC-v3.md) for the exact commit header format and [Advanced use](ADVANCED.md) for per-commit workflows and strict policies.

## How `git-bolt` computes digests and stays fast

Every commit, tree, and blob already has a Git ID: a SHA-1 or SHA-256 hash. `git-bolt` computes a second one, a 256-bit BLAKE3 digest, with three properties:

- **Same input, same digest.** It is computed from the raw objects as Git stores them, so everyone who holds the same objects gets the same number.
- **A hash of hashes.** A folder's digest is built from the digests of its contents, and a commit's from the digests of its tree and parents. One commit digest therefore covers every file and the whole history beneath it. Cryptographers call this a Merkle digest.
- **A separate key for each purpose.** A digest computed for one purpose stays tied to that purpose and is rejected anywhere else.

| Object | Its BLAKE3 digest covers |
| --- | --- |
| Blob (a file's contents) | The raw file bytes. |
| Tree (a folder) | The folder's entries, sorted in one fixed order, with each file's or subfolder's Git ID replaced by its BLAKE3 digest. |
| Commit | The tree's BLAKE3 digest; the parent commits' BLAKE3 digests, in order, and theirs in turn, back to the first commits; and the commit's message and the metadata that is kept (see below). |

Before hashing a commit, `git-bolt` sets aside its own header lines (`bolt-tree`/`bolt-parent`/`bolt-gitlink` under H1, and `bolt-links` as well under H3) and Git's signature blocks (`gpgsig`, `gpgsig-sha256`). Adding or verifying a v3 stamp or a signature therefore leaves the commit's v3 digest unchanged.

The digest depends on the raw Git objects alone, so every plain, unstamped commit already has one, and anyone can recompute it offline from the repository alone.

These digests are recorded and checked in the four places you have now met. Three leave your commits untouched: the Notebook, release tags (in the name and in the `Bolt-Tree:` / `Bolt-Commit:` trailers), and `.bolt/pins.lock`. The fourth is the opt-in `bolt-links` header inside each new local commit.

### Speed: local Frontier cache and parallel cold walks

The local Notebook records what you saw. The **local Frontier cache** (`.git/bolt-frontier/`) records where the next hook check can stop: commits, trees, and blobs already verified, along with everything they link to (in shallow clones, it caches only tree and blob cuts so shallow boundaries are never conflated with complete ancestry).

Each checkpoint in the local Frontier cache is tied to two things: the exact state of the files in which Git stores its objects (packfiles and loose objects) and an unbroken local Notebook. While both ties hold, routine `git branch`, `git commit`, and `git fetch` finish in single-digit milliseconds even in million-commit monorepos. On an uncached cold walk over a large repository, `git-bolt` automatically fans out across CPU cores using pipelined `git cat-file --batch` workers (zero extra dependencies, zero `unsafe`).

Sometimes a copied `bolt-links` line arrives naming an object the hook cannot yet account for, one that could lie behind a checkpoint. The hook then repeats the check without checkpoints before accepting the update. The explicit audit commands (`verify`, `check`, `fsck`, `coverage`, `scan`, `id`) always bypass the local Frontier cache and hash raw objects directly.

## Exit codes

Every `git-bolt` command uses the same exit codes:

| Exit | Meaning | What to do |
| --- | --- | --- |
| `0` | Verified | Proceed. |
| `1` | Policy, missing-pin, or usage error | Read the message. For a routine Dependabot SHA bump, run `git bolt lock`. |
| `2` | **A record or a stated digest disagrees with the bytes.** The first line says which: `YOUR NOTEBOOK AND THESE BYTES DISAGREE`, `A STATED DIGEST AND THESE BYTES DISAGREE` (a commit header, a tag, or a pin), `YOUR NOTEBOOK HOLDS TWO RECORDS FOR ONE GIT ID`, `ONE GIT ID WAS READ AS TWO DIFFERENT OBJECTS IN THIS RUN`, or `GIT'S COLLISION DETECTOR REFUSED THESE BYTES`. | Stop the build. Where raw bytes are in hand and writable, `git-bolt` saves them in `<notebook>/evidence/` before pointing to cleanup (record-only findings like `TWO RECORDS` have no bytes in hand). Damage, a mistaken or forged record, a tool bug, or an attack could each explain it; this alone does not show which. Search other clones with `git bolt evidence find <repo>...`. |
| `3` | **One of `git-bolt`'s own files is damaged or cannot be read** (a Notebook file, for instance) | Run `git bolt doctor`; `git bolt doctor --repair` repairs a damaged Notebook file. This says nothing about your repository. |
| `4` | **`PROOF OF A HASH COLLISION`** — two distinct Git objects in hand were hashed by Git in this run to the exact same Git ID | Keep both saved files in `<notebook>/evidence/` and verify independently with the printed `printf` / `sha1sum` (or `sha256sum`) / `cmp` commands. |

An ordinary shell script (`if git bolt ...; then ... else ... fi`) treats every non-zero code as failure. Exit `2` exists so that CI can alert on a disagreement separately from a routine Dependabot bump; exit `4` is reserved exclusively for a verified collision proof produced from two distinct objects hashed by Git in one run.

## Scope and limits

- **Both formats.** `git-bolt` works on SHA-1 repositories and on repositories created in Git's newer SHA-256 format.
- **What it catches.** Substitutions in commits, folders, files, anchored tags, digest-bound tags (`<tag>+b3-<52-crockford>`, plus legacy `<tag>+blake3-<64-hex>`), and CI workflow pins, including any SHA-1 collision that might slip past SHA1DC, Git's built-in collision detector. It catches them wherever it has something to compare against: an earlier local Notebook record, an anchor, or the digest in a digest-bound tag's name.
- **First sight.** `git-bolt` identifies data. It tells you whether these are the same bytes, whatever their source and whether the data is good or bad.
  - Your **local Notebook** checks whether today's bytes under a Git ID match the exact bytes you identified earlier under that ID. On first sight of an ID it records the digest; from then on it compares. Two people shown different bytes under one Git ID from the start each hold a consistent Notebook, and they find the difference when they exchange an anchor or compare a digest-bound tag.
  - A **digest-bound tag** (`v1.4.0+b3-<52-crockford>`) checks whether the files and full Git history you fetched match the exact history identified by that tag name, wherever you got the name.
  - Identifying data reliably is independent of trusting any source, account, or key.
- **What it leaves to you and Git.** Git remains the authority on who signed, using the SSH, OpenPGP, or X.509 keys you already maintain; `git-bolt` holds no keys or key files of its own. Whether the original code is safe remains your judgment; `git-bolt` tells you it is the same code.
- **It runs on your machine.** `git-bolt` is a local tool, with no server and no transparency log (a public ledger to publish to or consult). Your Notebook stays on your machine.

[Security](SECURITY.md) lists every limit.

### Assurance

- Safe Rust (`#![forbid(unsafe_code)]`).
- Machine-checked Lean 4 proofs (`lean/`) of the core hashing rules and of the v3 guarantee that a copied stamp stays true.
- Automated unit, integration, conformance, and seeded parser-fuzzing suite (`cargo nextest run --locked`), with red→green regression checks on pull requests via [`cargo-causal`](https://github.com/servil-software-factory/cargo-causal).
- Planted-fault control suite ([`tools/controls.py`](tools/controls.py)) that injects deliberate faults one at a time and verifies each causes a runtime test failure.
- Pre-registered security and correctness audits by AI models from three model families, with each audit plan fixed before the audits ran. Complete unedited prompts, transcripts, timings, and USD costs are published in [`audits/v5.0.0/REPORT.md`](audits/v5.0.0/REPORT.md), [`audits/v4.1.0/REPORT.md`](audits/v4.1.0/REPORT.md), and [`audits/v4.0.0/REPORT.md`](audits/v4.0.0/REPORT.md), with prior rounds in [`audits/v3.0.0/REPORT.md`](audits/v3.0.0/REPORT.md), [`audits/v3.0.0-r2/REPORT.md`](audits/v3.0.0-r2/REPORT.md), [`audits/v2.0.0/REPORT.md`](audits/v2.0.0/REPORT.md), and [`audits/v2.0.0-r2/REPORT.md`](audits/v2.0.0-r2/REPORT.md). See [Quality and testing](QUALITY.md#pre-registered-and-published-ai-auditing).

## Command reference

| Command | Purpose |
| --- | --- |
| `git bolt enable` | Install the global read-only hook and Notebook on Git 2.54+. Add `--local` for one repository. |
| `git bolt enable --stamp-commits` | Opt in to commit stamping: write a `bolt-links blake3-v3` header into each new local commit. Add `--local` for one repository. See [Put BLAKE3 hashes inside commits (opt-in)](#put-blake3-hashes-inside-commits-opt-in). |
| `git bolt disable` | Turn off automatic checks. Run this before uninstalling `git-bolt`. |
| `git bolt verify` | Check the Notebook, anchored tags, and workflow pins. Narrow with `verify pins`, `verify tag <name>`, or `verify history`. `verify tag` checks the Git signature unless you pass `--allow-unsigned`. |
| `git bolt tag <name>` | Create a signed (`-s`, default) or annotated (`--unsigned`) release tag with `Bolt-Tree` and `Bolt-Commit` anchors (add `--digest-name` for `<name>+b3-<52-crockford>`), pass `--lightweight` for a lightweight digest-bound tag, or verify tags with `--verify` / `--verify-all` (verifying signatures by default unless `--allow-unsigned` is passed). |
| `git bolt lock` | Update `.bolt/pins.lock` at the top of the checkout from workflow pins (`# git-bolt-pins-v3`). |
| `git bolt scan` | Record every commit, folder, and file in a repository's history in the local Notebook. |
| `git bolt fetch` | Run `git fetch`, verify the result, and restore branches and tags if verification fails. |
| `git bolt id` | Print the canonical 52-character lowercase Crockford Base32 BLAKE3 digest (`--commit` or `--tree`). |
| `git bolt index` | Maintain (`update`), query (`lookup`), or fetch untagged commits (`fetch`) using the deterministic 256-way sharded commit lookup index (`refs/bolt/index`). |
| `git bolt check HEAD --json` | Cross-check the digests recorded for a commit and report how completely it is stamped. `--strict-v3` requires the new stamp. |
| `git bolt status` | Show active hooks, Notebook, policy, lockfile, and repository status. |
| `git bolt doctor` | Diagnose Git version, hooks, policy, and repository compatibility. `--repair` repairs a damaged Notebook file and keeps a backup of it. |
| `git bolt evidence` | List raw objects and watched Git IDs saved in `<notebook>/evidence/`, or run `git bolt evidence find <repo>...` to search other clones for a second object under a watched Git ID. |

The 1.x aliases `check`, `fsck`, `policy`, and `coverage` still work.

## Further reading

- [The Anchor and the Notebook](ANCHOR-AND-NOTEBOOK.md): how the two records work together
- [Security](SECURITY.md): what `git-bolt` defends against, its limits, and cleanup after a rejected fetch
- [Quality and testing](QUALITY.md): tests, proofs, and the published audit
- [v3 links](SPEC-v3.md) and [the permanent v1 rules and v2 formats](SPEC.md): the exact, authoritative formats
- [Design](DESIGN.md): why it's built this way
- [Advanced use](ADVANCED.md): Git signing, per-commit headers, and strict policies
- [Changelog](CHANGELOG.md) and [Contributing](CONTRIBUTING.md)
- [jj-bolt for Jujutsu users](https://github.com/servil-software-factory/jj-bolt)

## Thanks to our early adopters and contributors

Thank you to everyone who reported a bug, sent a fix, wrote vectors or documentation, tried `git-bolt` in a project of their own and told us what happened, told us where they think we are wrong, or cheered us on:

[@AArnott](https://github.com/AArnott),
[@aphelionz](https://github.com/aphelionz),
[@david415](https://github.com/david415),
[@erenyegit](https://github.com/erenyegit),
[@hu55a1n1](https://github.com/hu55a1n1),
[@huitseeker](https://github.com/huitseeker),
[@Michae2xl](https://github.com/Michae2xl),
[@patcon](https://github.com/patcon),
[@smk762](https://github.com/smk762),
[@vinibarbosabr](https://github.com/vinibarbosabr),
[@Yonkoo11](https://github.com/Yonkoo11),
[@zmanian](https://github.com/zmanian).

And on X, each name linked to a post of theirs:

[@abecedarius](https://x.com/abecedarius/status/2132289754138042471),
[@BTCTurtle](https://x.com/BTCTurtle/status/2131852823121875196),
[@dragonhound3](https://x.com/dragonhound3/status/2132712134903759073),
[@EAEarly_Adaptor](https://x.com/EAEarly_Adaptor/status/2132052015736115421),
[@holosko_eth](https://x.com/holosko_eth/status/2132706976035402068),
[@lamb356_](https://x.com/lamb356_/status/2132199273944998389),
[@Leon_Defi](https://x.com/Leon_Defi/status/2132669191245455510),
[@LeoVasanko](https://x.com/LeoVasanko/status/2132115048533246210),
[@lin_xiao_xia](https://x.com/lin_xiao_xia/status/2131918525321167311),
[@mamudiins](https://x.com/mamudiins/status/2132036817289425123),
[@michael2xl](https://x.com/michael2xl/status/2132836948477895066),
[@rickmanelius](https://x.com/rickmanelius/status/2132186947741417664),
[@rustaceans_rs](https://x.com/rustaceans_rs/status/2132578419456053690),
[@sebuzdugan](https://x.com/sebuzdugan/status/2132090167091401024),
[@shieldedmark](https://x.com/shieldedmark/status/2131391839726948593),
[@Simon_doozie](https://x.com/Simon_doozie/status/2132668159329185814),
[@soligxbt](https://x.com/soligxbt/status/2132236079751409867),
[@sug0x0](https://x.com/sug0x0/status/2132868859015123194),
[@TechySchulz](https://x.com/TechySchulz/status/2132099436620685612),
[@ZEALZdotfun](https://x.com/ZEALZdotfun/status/2131920772348407934).

The lists were gathered from GitHub and from X through December 17, 2026. Someone may be on both, under two names. If you belong here and are missing, or would rather be named differently, open an issue or a pull request, or tell us on X.
