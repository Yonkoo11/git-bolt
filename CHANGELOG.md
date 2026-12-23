# Changelog

All notable changes to `git-bolt` are documented in this file.

## 6.1.0 — 2026-12-23

- **`git bolt verify checkout [<commit>]` verifies that checked-out files on disk match a verified commit byte-for-byte** ([#222](https://github.com/servil-software-factory/git-bolt/issues/222), requested by [@josephlhall](https://github.com/josephlhall)). It verifies `<commit>` first (including tag digests, `--expect`, `--strict`, `--tree-only`, and `--no-shallow`), then compares every entry on disk directly against `<commit>^{tree}` without Git checkout filters and without following symbolic links — failing on differing bytes (such as `.gitattributes` `eol=crlf` or smudge filters), missing entries, unexpected extra or gitignored files, wrong Unix executable bits, mismatched symlink targets, and non-empty unverified submodule directories (unless `--skip-submodules` is passed).

## 6.0.0 — 2026-12-23

Digests are computed by [new rules](SPEC.md), which are final. `git-bolt` 6 verifies the digests of all earlier versions, and writes only new ones. Much of the program was rewritten: it has about half as many lines as 5.1, fewer commands, and messages that say what was compared and what to do.

**Upgrade on all machines before you make the first tag or lockfile with version 6.** Version 5 refuses both. With its hooks, `git fetch` fails as soon as there is such a tag. [From version 5](ADVANCED.md#from-version-5) has the five steps.

### Security

- **Two different objects stored under one Git ID in the same repository (even inside one pack) are now detected and refused.** Git's `index-pack` does not compare objects within the same pack, and later writing a `multi-pack-index` (as `git maintenance run` does by default) can switch which copy Git reads. `git-bolt` now checks every pack index, loose object and alternate before reading, refuses any repository with unequal copies (exit code 2), and saves both copies as evidence (exit code 4 if Git hashes both to that ID).
- **`git bolt verify pins` could be made to overlook a whole workflow.** If the file began with a byte order mark and then a block of text (`name: |`), or was named `.yml` or `.yaml` (a dot-file), versions 2.0 to 5.1 saw none of its actions, and reported success. GitHub runs such files. The new code that reads workflows scans dot-files too, refuses backslashes in local `uses:` paths and symlinked `.github` directories, and refuses anything it does not understand.
- **With `unlisted = ignore`, an action that is in the lockfile could be moved** to another commit or to a tag like `@v4` without an error, in versions 2.0 to 5.1. Now every action from a repository that the lockfile names is checked.
- **For actions in the repository itself** (`uses: ./...`), `git-bolt` also checks the actions they use.
- **`git bolt fetch` verifies before Git writes a branch or a tag, and checks tag names that appear only in `FETCH_HEAD`.** Until now, it let Git write refs and then restored their old values, and did not verify a digest in a tag name fetched only into `FETCH_HEAD` (`git bolt fetch <remote> refs/tags/<tag>`).
- **`hook.<event>.enabled = false` turned the hooks off without a word.** Git has had this setting since 2.55. `git bolt doctor`, `status` and `enable` now see it.
- **A mistyped entry in `bolt.ignorePaths` could turn the hooks off for the whole home directory,** for example `~/$UNSET`. `git-bolt` now refuses the home directory, everything above it, and paths that contain `..` or a user's symbolic link. `git bolt doctor` names them.
- **A digest in an annotated tag counts wherever that tag is,** even if another tag or a ref outside `refs/tags/` leads to it. Where a signature is required, it must cover the first tag object and a digest in the ref name or first tag object; an unsigned inner tag no longer satisfies a signed outer tag check, and the outer tag's name is verified whenever any tag in the chain states a digest.
- **`git bolt verify tag --tree-only` checks the signature of a tag with a digest in its name.** That digest covers the history, which `--tree-only` does not check. Until now, the tag only had to repeat the digest.
- **An X.509 signature that includes its own content** is no longer mistaken for a signature of the commit.
- **A small hostile repository can no longer use up all memory,** or keep `git-bolt` busy for hours, with directories that contain each other many times or with very long lists of tags or statements about other commits.
- **`git bolt lock` and `git bolt verify pins` no longer run your hooks** in the temporary repositories they fetch actions into.

### Alarms

- **An alarm is five lines long,** and the last one leads to a [page](SECURITY.md#after-an-alarm) that says what to do in each case.
- **If a tag was moved, the message says which commit matches the digest in the tag's name.**
- **If the Notebook disagrees, the message names the object that is different.** Until now, it also listed all directories and commits above it, and the one that mattered was lost among them.
- **`git bolt evidence find <clone>` compares two clones object by object,** and so finds out why they have different digests. This also works without an alarm. Until now, it only looked for objects that had copies.
- **If `git clone` is refused, the copies are saved next to the clone,** because Git deletes the clone.
- **All wrong tags are reported,** not just the first. A tag that states something wrong makes `git bolt verify` fail.

### The new format

- **Merges of signed tags keep their digest when Git converts them to SHA-256.** The field `mergetag` is no longer a part of the digest, nor is any signature field that Git may add later. [@erenyegit](https://github.com/erenyegit) found this ([bolt-bridge#10](https://github.com/servil-software-factory/bolt-bridge/issues/10), [bolt-bridge#11](https://github.com/servil-software-factory/bolt-bridge/issues/11)).
- **A digest shows its version.** The last of the 52 characters is `1` or `h`. Version 5 digests end in `0` or `g`.
- **A stamp counts only for the commit that it is in.** What it says about other objects is ignored, so a copied or forged line in one commit can no longer block a repository. Digests in stamps now have 52 characters, too.
- **The digest of a commit covers the Git IDs of its submodules, and nothing else about them.** Stamps no longer state digests of submodules. With them, a commit had a different digest with a stamp than without one. [Why](DESIGN.md#submodules-are-repositories-of-their-own)
- **A digest in a tag or branch name comes at the end of the name, after a `+`.** Names such as `b3-20260401` are ordinary names. `Bolt-Tree:` and `Bolt-Commit:` count only in the last paragraph of a tag's message, so release notes can quote them.
- **`.bolt/pins.lock` has four columns,** and `refs/bolt/index` has complete digests. `.bolt/policy` and `.bolt/pins.lock` name repositories as `owner/name`. An address there is an error now: use `--map`.
- **[SPEC.md](SPEC.md) is complete.** A second implementation was written from it alone and produces the new [test vectors](vectors/b31.json). [WHY-B31.md](WHY-B31.md) is for authors of compatible programs.

### Changed

- **`git bolt verify` verifies everything:** all branches, tags and other refs with their whole history, stamps, the locked actions, and all of it against the Notebook. If `bolt.missing` asks for stamps, so does `git bolt verify`.
- **`git bolt check` says what it compared with,** or that there was nothing to compare with. The output of `--json` is new, and [described](ADVANCED.md#for-scripts).
- **Each repository has its own Notebook,** in `.git/bolt-notebook`, and keeps its own copies after an alarm, in `.git/bolt-evidence`. The Notebook in your home directory is no longer used. `git bolt migrate` compares a repository with it one last time.
- **A damaged Notebook is put aside and a new one is started,** without a command for it. It no longer stops Git.
- **`git bolt disable --local` turns `git-bolt` off in one repository,** even if it is on for all. That is what a partial clone needs.
- **`git bolt enable --stamp-commits` needs `--local` or `--global`,** because it changes the Git ID of new commits.
- **`git bolt fetch` verifies what was fetched,** and not the whole repository. It passes all arguments to `git fetch`, except for `--verify-sig`.
- **`pin` and `signed-tag` rules for one repository are both kept,** each with its own `tree` or `commit`.
- **`git bolt lock` writes what the workflows use, and nothing else.**
- **A wrong entry in the index gives exit code 1,** not 2: anybody can write anything into the index.
- **In a shallow clone, digests from versions 1 to 4 (`blake3:`) can no longer be verified.** This was already true of all other digests.
- **`git-bolt` needs Git 2.36** and says so if you have an older version. `git bolt enable` still needs 2.54.
- **A closed pipe is not an error** (`git bolt verify | head -1`), but a failure to write output is.

These are gone. If you type one of the commands, `git-bolt` says what to use:

| Gone | In its place |
| --- | --- |
| `git bolt fsck`, `scan`, `coverage` | `git bolt verify` |
| `git bolt verify history [<commit>]` | `git bolt check [<commit>]`, or `git bolt verify` for all |
| `git bolt tag --verify <tag>`, `--verify-all` | `git bolt verify tag <tag>`, `git bolt verify --verify-sig` |
| `git bolt verify tag --allow-unsigned` | `--no-verify-sig` |
| `git bolt policy --missing <value>`, `git bolt enable --missing <value>` | `git config bolt.missing <value>` |
| `git bolt notebook compact`, `git bolt doctor --repair` | The Notebook does this by itself. |
| `--notebook`, `bolt.notebook` | Each repository has its own Notebook, and the hooks always use it. |
| `GIT_BOLT_NOTEBOOK` | It only says where `git bolt migrate` finds the old one. |
| `--strict-v3` | `--strict`, which asks for a stamp in the new format |
| `--verify-submodules` | Run `git bolt verify` in the submodule. |
| Paths and `--unlisted` for `git bolt verify pins` and `lock`, `--personal`, `--allow-custom-remotes` | One policy, `.bolt/policy` or the file that `--policy` names |
| `git bolt verify --full-history` | `git bolt lock --full-history`, or a rule with `commit` |
| `--into`, `--json`, `--hint-only`, `--strict`, `--rebuild` and `--allow-shallow` for `git bolt index` | `lookup` and `fetch` print the Git ID of the commit. |

### Faster

Checking all of Git's own repository takes 4.5 seconds instead of 7.2. A commit takes 6.3 ms instead of 8.1, and 11.7 instead of 13.7 with `--stamp-commits`. Only `git bolt fetch` has become slower: it takes 10.6 ms instead of 8.2, because it verifies before and after Git writes. ([How this was measured](QUALITY.md#speed))

**In very large repositories, the hooks of version 5.1 started over with every commit.** In the repository of the Linux kernel, with 1.5 million commits, each one took 117 seconds. Now the first check there takes 99 seconds, the second one 4.5, and each one after that a few milliseconds. `git bolt verify` takes 90 seconds there instead of 151, and 4.2 GB of memory instead of 6.7.

### Thanks

[@lamb356](https://github.com/lamb356) sent a long list of what got in the way in daily use ([#216](https://github.com/servil-software-factory/git-bolt/issues/216)). Much of it is better now: `git bolt doctor` says what to do about each problem, its JSON says nothing about your machine, and all help texts and documents have been rewritten.

## 5.1.0 — 2026-12-20

Focused real-world performance, maintenance, and workflow release driven by WSL2/HDD profiling and feedback from [`@lamb356_`](https://x.com/lamb356_) — cutting per-commit disk sync barriers from 8–46+ down to **1 `fdatasync`**, adding lossless Notebook compaction and orphaned temporary-file cleanup, and adding global/system `bolt.ignorePaths` hook exclusion.

### Added & Improved
- **Single-file append-only Notebook write-ahead log (`wal.nb`) & unsynced advisory caches** (thanks to [`@lamb356_`](https://x.com/lamb356_) for real-world WSL2/HDD profiling and feedback): new observations in 256-way sharded Notebooks now append one self-framing, BLAKE3-authenticated batch frame to `<notebook>/wal.nb` with **one single `fdatasync` (`sync_data()`)** instead of rewriting and fsyncing multiple random shards and advisory caches on every commit (`strace`-verified: **8 → 1 `fdatasync`** on a 1-file commit and **46 → 1 `fdatasync`** on a 20-file commit). Advisory local caches (`.bolt-continuity` and the local Frontier cache) now use atomic unsynced renames (power loss simply causes one harmless re-check). Automatically checkpoints into `<00..ff>.nb` shards once `wal.nb` reaches 4,096 records, durably writing all updated `.nb` shards and syncing the directory *before* unlinking `wal.nb` for crash idempotency.
- **Orphaned `.bolt.tmp.*` detection and cleanup** (thanks to [`@lamb356_`](https://x.com/lamb356_)): `git bolt doctor` warns on stale orphaned `.bolt.tmp.*` files left behind by interrupted hooks (including read-only discovery when Notebook recording is disabled), `git bolt doctor --repair` removes regular non-symlink orphans under `.notebook.lock`, and compaction sweeps them automatically.
- **`git bolt notebook compact [--notebook <path>] [--json]`** (thanks to [`@lamb356_`](https://x.com/lamb356_)): folds pending `wal.nb` records and legacy v1–v4 `<00..ff>.tsv` shards losslessly into pure-binary `<00..ff>.nb` shards (repartitioned strictly by true OID prefix byte and preserving un-upgraded legacy commit rows via kind byte `4` so they continue verifying and auto-promoting on sight), removes migrated `.tsv` shards and `wal.nb` only after all updated `.nb` shards are durable, and reclaims ~2.1× disk space without rescanning repositories.
- **Global `bolt.ignorePaths` hook exclusion** (thanks to [`@lamb356_`](https://x.com/lamb356_) for real-world feedback and bug reports): configure multi-valued global or system directory prefixes (e.g., `git config --global --add bolt.ignorePaths /tmp`) so hooks skip ephemeral test repositories cleanly with zero `.notebook.lock` contention or Notebook noise, while explicit `git bolt check`/`scan`/`fsck` commands still work normally. Non-global (e.g. repo-local `.git/config`) entries, relative paths, filesystem roots (`/`, `C:\`), `~//`, and user-owned symlink prefixes are refused for security; `git bolt status --json` exposes `hooks_ignored` and `git bolt doctor` warns whenever a repository is excluded.
- **Pre-registered 3-family Security & Correctness Audit (`audits/v5.1.0/REPORT.md`, `39816225`):**
  - Wayback-archived before running (`9/9` `finish=stop`, 232,160 reasoning tokens, `$9.12` USD across `anthropic/claude-fable-5.2`, `google/gemini-4-neon`, and `openai/gpt-6.3-astra`; **0 Critical**). Remediated every verified High, Medium, and Low finding plus post-remediation Rule 2 review edge cases: hardened `bolt.ignorePaths` canonical matching and symlink/root refusal, switched initial `wal.nb` creation to atomic temp+fsync+rename+dir-sync with Unix `(dev, ino)` append checks and Windows-safe `set_len` rollback, added bounded lock-free reader retries on concurrent writes, tolerated unsupported directory `fsync` (`EINVAL`/`ENOTSUP`) on WSL2 9p/drvfs while still propagating `EACCES` open failures, added evidence-first cross-file conflict repair across `.tsv`/`.nb`/`wal.nb` in `doctor --repair --set-aside-conflicts`, deduplicated WAL-touched shards in fast `status` entry counts, sorted `.tsv` compaction via unified `overlay_from`, and aligned future-version WAL detection strictly to frame boundaries. **278 tests** and **122 planted-fault controls**.

## 5.0.0 — 2026-12-20

Major cutover unifying all five user-facing digest producers onto **one canonical 256-bit BLAKE3 ID** (stamp-invariant `git-bolt-blake3-v3`, encoded in strict 52-character lowercase Crockford Base32), replacing the text local Notebook with a pure-binary 256-way sharded format, deleting the legacy blob cache and arbitrary repository-scale size caps, and adding a multi-worker pipelined cold-walk engine that scales cleanly to million-commit monorepos (`torvalds/linux` cold verification in ~83 s and warm hooks in `< 10 ms`).

### Breaking (new producer formats & CLI consistency — all historical artifacts remain verified read-only)
- **One canonical BLAKE3 ID in strict 52-character lowercase Crockford Base32 (`0-9a-hjkmnp-tv-z`):**
  - Eliminates dual H1 vs. `blake3-v3:` user-facing digest families. Every producer now emits canonical stamp-invariant H3 digests in strict 52-character lowercase Crockford Base32 (zero `i`/`l`/`o`/`u`, zero uppercase, zero hyphens, strict zero 4 trailing bits on character 52, preserving raw binary sort order and visually distinct from Git's 64-hex SHA-256 IDs):
    - Digest-bound tags: `<prefix>+b3-<52-crockford>` (read-only verification of legacy `<prefix>+blake3-<64-hex>` preserved)
    - Tag trailers: `Bolt-Tree: b3:<52-crockford>` and `Bolt-Commit: b3:<52-crockford>` (both using canonical H3; read-only verification of legacy `blake3:<64-hex>` trailers preserved)
    - Workflow pin lockfile: `# git-bolt-pins-v3` with `(tree|commit):b3:<52-crockford>` (read-only verification of legacy `# git-bolt-pins-v2` preserved)
    - CLI `git bolt id`, `git bolt check --json`, `git bolt verify history`: emits 52-character Crockford Base32 (`--v3` removed; `--expect` accepts 52-char Crockford H3 or read-only legacy 64-hex H1)
    - Commit lookup index (`refs/bolt/index`, v2): 256-way sharded binary shards (`51 B`/row SHA-1, `63 B`/row SHA-256) with pure `8..=52` Crockford Base32 queries
  - Hidden internal commit header `bolt-links blake3-v3` is unchanged; all historical v1/v2 commits, tags, lockfiles, and `.tsv` Notebooks remain verified read-only under their frozen rules.
- **Pure-binary 256-way sharded local Notebook (`<00..ff>.nb`):**
  - Replaces UTF-8 `.tsv` shard output with compact sorted fixed-width binary shards (`53 B`/row SHA-1, `65 B`/row SHA-256), cutting large-monorepo disk footprint and load time dramatically (`610 MiB` on 12M-object `torvalds/linux`), with O(1)-RAM binary range scanning for fallback lookups and 24-byte header counting for `git bolt status`.
  - Automatically verifies and imports legacy `<00..ff>.tsv` shards non-destructively on upgrade (leaving `.tsv` files untouched on disk), verifying stamped v3/v4 legacy commit rows against historical H1 before upgrading them to H3 without false alarms while still rejecting tampered rows with exit `2`.
- **`git bolt tag --verify` / `--verify-all` verifies signatures by default:**
  - Matches `git bolt verify tag` so tag verification never silently skips cryptographic signature checking unless `--allow-unsigned` is passed explicitly; human output explicitly states `signature not checked` whenever unsigned verification is requested.
  - `git bolt verify --json` now fails clearly instead of silently diverting to `verify history`, and `git bolt index lookup --hint-only` labels unverified output with `(unverified hint)`.

### Added & Improved
- **Unobtrusive, deterministic `BLAKE3 -> Git OID` commit lookup index (`refs/bolt/index`, v2):**
  - `git bolt index update [--rebuild] [--json]` builds or incrementally updates a 1-level 256-way sharded fixed-width binary commit index (`<00..ff>`) as a deterministic `0 +0000` orphan commit on hidden ref `refs/bolt/index` (zero working-tree clutter, invisible to default `git clone`, skipped cleanly by hooks/`fsck`/`coverage`/`scan`). Uses a trusted local incremental checkpoint with automatic rebuild on shrunken reachability and atomic compare-and-swap `update-ref`.
  - `git bolt index lookup <8..52-crockford> [--hint-only] [--allow-shallow] [--strict] [--json]` resolves exact or unambiguous prefix BLAKE3 commit IDs in one shard read (with zero-config local Notebook fallback when absent or not yet indexed) and cryptographically verifies candidates by default.
  - `git bolt index fetch <remote-or-url> <52-crockford> [--into <ref>] [--strict] [--json]` succeeds offline when `--into` already verifies locally, or partial-clones only the root tree and the single matching shard blob (`--depth=1 --filter=blob:none`) in an isolated hook-disabled scratch repo, fetches the untagged candidate commit directly by native Git OID, and fails closed with exit `2` on any mismatch before touching `--into`. Like `git fetch`, it refuses an `--into` branch that is checked out, being rebased, or being bisected in any worktree (thanks to `@erenyegit`, `#207`).
- **Multi-worker pipelined cold-walk engine (`src/chain/parallel.rs`):**
  - Automatically fans out across CPU cores on large uncached walks using persistent pipelined `git cat-file --batch` workers with `core.deltaBaseCacheLimit=256m`, locality-preserving BFS, and `O(1)` digest cache absorption (zero new dependencies, `#![forbid(unsafe_code)]`). Speeds up `git/git` cold walk `5.8×` (`23.64 s -> 4.08 s`) and brings full `torvalds/linux` (`1.51M` commits, `12.05M` objects, SHA-1 and native SHA-256) cold `check HEAD` down to `83.28 s`.
- **Unified local Frontier cache & removal of arbitrary repository-scale `MAX_*` ceilings:**
  - Deleted the redundant legacy blob cache (`bolt-cache`) and unified full-repository and shallow-clone caching inside the local Frontier cache (`u64` page offsets, explicit `allow_commit_cuts` guard forbidding commit cuts in shallow clones).
  - Removed arbitrary hardcoded size ceilings on `.idx` files, Frontier catalogs, index shards, commit/tree/tag metadata reads, hook stdin, and evidence object saves (keeping only genuine framing/recursion bounds and bounded spill budgets), enabling native `torvalds/linux` SHA-256 (`550 MiB` `.idx`) and `>256 MiB` evidence saves out of the box.
- **Pre-v5.0.0 un-handcuffed 3-family Simplicity, Consistency & Elegance Audit (`b1b1bfc`):**
  - Reviewed whole-crate across `anthropic/claude-fable-5.2`, `google/gemini-4-neon`, and `openai/gpt-6.3-astra`; unified `TreeDigestPin` across `id --tree`, `Bolt-Tree`, and `.bolt/pins.lock`; fixed legacy `.tsv` H1→H3 upgrade on stamped repos; secured `tag --verify` signature defaults; fixed `GIT_BOLT_SKIP_HOOK` suppression in `src/index.rs`, `+b3-` symbolic-ref fast-path in `reference-transaction`, and `AncestryCoverageOid::Unverified` on failed walks; deleted dead `HookCache`/`LooseBudget` wrappers and duplicate helpers.
- **Pre-registered 3-family Security & Correctness Audit (`audits/v5.0.0/REPORT.md`, `cf535d75`):**
  - Wayback-archived before running (`33/33` `finish=stop` across 36 attempts, `$40.50` USD, 100% of `src/` [34 files], `SPEC.md`, `SPEC-v3.md`, `install.sh`, and `release-artifacts.yml`; **0 Critical**). Remediated all verified High, Medium, and high-signal Low findings: permanent read-only sharded `.tsv` overlays + per-entry legacy commit markers for single-file Notebooks (`NB-01`/`P02-01`, `NB-02`, also independently reproduced by `@erenyegit`), intra-batch `SeenTwice` during legacy upgrades (`NB-04`/`P02-02`), flow-collection multi-line YAML `uses:` bypass + unclosed-quote/colon-key hardening (`P08-01`/`03`/`04`), legacy `# git-bolt-pins-v2` `tree:blake3:` `legacy_h1` tracking (`P08-02`), fallible streaming allocation in `read_object_oid` and `read_shard_blob_in` (`P09-01`, `P03-01`), clean temp-repo `GitHasher` isolation for `safe.directory` (`P10-01`), line-anchored `is_detector_refusal` (`P10-02`), `PIPE_BATCH = 48` deadlock prevention (`P05-03`), bounded transitive symref rejection to `refs/bolt/index` (`P07-03`), `bolt.notebook` status/doctor parity (`P07-05`), offline `--into` broken-commitment propagation (`P03-02`), and read-only legacy 64-hex `--expect` CLI support. **267 tests** and **117 planted-fault controls**.

## 4.0.0 — 2026-12-18

**100% wire-, tag-, `GBFR` v4 cache-, and Notebook-compatible with `v3.0.x`** — a
seamless drop-in upgrade for existing repositories and hooks. The major SemVer bump
reflects public Rust library API cleanup (retiring 1.x SHA-1-only wrappers, `String`-error
twins, `PinError`, and `BoltError::collision`, and sealing `BoltError` fields),
tightened CLI exit codes (`0`/`1`/`2`/`3`/`4`), and strict terminology hygiene (never
calling an unproved exit-2 disagreement a "collision").

### Breaking (CLI exit codes & library API — zero wire/repo migration)
- **Honest typed failure taxonomy & exit codes (`#187`):**
  - Exit `0`: verified
  - Exit `1`: policy, missing pin, or usage error
  - Exit `2`: disagreement (`YOUR NOTEBOOK AND THESE BYTES DISAGREE`, `A STATED DIGEST AND THESE BYTES DISAGREE`, `YOUR NOTEBOOK HOLDS TWO RECORDS FOR ONE GIT ID`, `ONE GIT ID WAS READ AS TWO DIFFERENT OBJECTS IN THIS RUN`, or `GIT'S COLLISION DETECTOR REFUSED THESE BYTES`) — unproved disagreements never use the word "collision"
  - Exit `3`: damaged or unreadable `git-bolt` own file (e.g., a Notebook file)
  - Exit `4`: `PROOF OF A HASH COLLISION` (two distinct Git objects in hand hashed by stock Git in one run to one Git ID)
- **Library crate API cleanup (`#193`, `#195`):** retired 1.x SHA-1-only compatibility shims (`Oid`, `Dig`, `ZERO_OID`, `GitlinkMap`, `TreeEntry`, `ParsedCommit`, `VerifyReport`, `AncestryCoverage`, `insert_bolt_headers*`, `resolve_local_gitlinks*`, `verify_checked_out_submodules`, SHA-1 `RefTarget`/`RefUpdate`, `*_typed`/String wrappers, and `PinError`/`PinFailureKind`); unified all subsystems on `GitOid`, `BoltError` (private fields, `pub(crate) BoltError::of`, no lossy `From<String>`), and `EvidenceSink`.

### Added
- **Automatic raw evidence capture & collision proofs (`#188`):** saves disagreeing raw objects immutably in `<notebook>/evidence/` without deleting evidence, tracks watched Git IDs across runs, adds `git bolt evidence list` and `git bolt evidence find <repo>...`, and upgrades to exit `4` (`PROOF OF A HASH COLLISION`) with independent `printf`/`sha1sum`/`cmp` verification commands whenever stock Git hashes two distinct objects to one Git ID.
- **Non-destructive Notebook repair (`#181`, `#184`):** `git bolt doctor --repair` keeps all readable records while backing up damaged files unchanged; `git bolt doctor --repair --set-aside-conflicts` first snapshots conflicting shards and watch notes into `evidence/` (enforced in types by `ConflictEvidenceSaved`) before rewriting active shards without the conflicting IDs. `git bolt doctor` / `doctor --json` now checks Notebook integrity directly.
- **Hash-pinned `install.sh` & reproducible multi-builder release staging (`#166`, `e1cd027`):** `install.sh` verifies SHA-256 and optional BLAKE3 digests before installing on Linux x86-64/AArch64 and macOS Arm64, backed by 4 independent Linux builders (2 x86-64 + 2 AArch64) and 2 macOS Arm64 builders in `.github/workflows/release-artifacts.yml`.
- **Lean 4 cache refinement proof & conformance vectors (`66098fc`, `26c0e0f`, `fc4e96d`, `91e29cd`):** machine-checked `lean/GitBolt/Frontier.lean` proving `GBFR` v4 warm-cache vs. cold-replay soundness plus frozen conformance vectors (`vectors/v3-conformance.json`, `vectors/v3-writer.json`, `vectors/history.json`).
- **Lightweight digest-bound tags (`f849a47`):** documented and enabled `git bolt tag <prefix> [<rev>] --lightweight --digest-name`.

### Changed & Fixed
- **Pre-v4.0.0 Simplicity Pass (`#193`, `6c85a509`):** 3-family Simplicity Audit (`claude-fable-5.2`, `gemini-4-neon`, `gpt-6.3-astra`) + Rule 2 review; cut 571 net lines across `src/`, extracted shared `src/fsutil.rs` with typed `LockError`, fixed `Catalog::MAX_ENCODED_BYTES` for full SHA-256 `Fact::Named` catalogs, unified `HookInventory`/`OnboardingState`, and fixed CLI `--help`/`--notebook` edge cases.
- **Pre-registered 3-family security & correctness audit (`audits/v4.0.0/REPORT.md`, `#194`, `#195`, `49c1c905`):** 27/27 clean-room reports across `claude-fable-5.2`, `gemini-4-neon`, and `gpt-6.3-astra` (Wayback-archived before running, 0 Critical findings). Fixed frontier tree-cut `cuts_hit` replay (`P8-1`), `--full-history` enforcement under `unlisted = ignore` (`P5`), same-fetch `Tree -> Commit` pin upgrades (`P5-01`), exit-4 proof preservation past later comparison errors (`EVID-01`), `OwnFiles` exit-3 Notebook write classification (`P2-03`), locked pre-write untouched-shard validation (`P2-2`), CLI option-value guards (`P4-1`), malformed double-hyphen hex-pin rejection (`P6-01`), shallow plain submodule coverage (`P7-1`), Windows `Cutoff::stable` byte-witness enforcement (`P8-2`), and `GitRepo::refresh_state()` after `git fetch` (`P9-01`). **236 tests** and **101 planted-fault controls**.

## 3.0.1 — 2026-12-16

Patch release fixing `GIT_DIR` handling in opt-in stamping hooks for detached
`--git-dir`/`--work-tree` repositories.

### Fixed
- **Stamping hooks honor `GIT_DIR` (`#168`):** `post-commit`, `post-merge`, and
  `post-rewrite` now open the repository via `open_repo_for_hook()` (matching
  `reference-transaction`, fixed in `#75`), so committing to a detached
  `--git-dir`/`--work-tree` repository (such as a bare dotfiles repo) under opt-in
  `--stamp-commits` stamps the target repository instead of failing outside a checkout
  or rewriting an enclosing unrelated repository's `HEAD`. Normal `git bolt` CLI commands
  and `-C` submodule opens retain `GIT_DIR` scrubbing. Added regression test coverage
  and planted-fault control #67 (`hook_post_commit_honor_git_dir`).

## 3.0.0 — 2026-12-16

Major upgrade introducing **copy-safe `bolt-links blake3-v3` commit headers** (`SPEC-v3.md`,
profile `git-bolt-blake3-v3`), **link-closed `GBFR` v4 frontier checkpoints** (19.9%–99.4%
faster across all 48 native `x86-9700x` benchmark cells vs `2.0.0` — including `701.7 ms →
4.36 ms` on 60,000-commit warm branches), two whole-crate simplicity passes, and two
publicly pre-registered & published 3-family security & correctness audits (`audits/v3.0.0/`
and `audits/v3.0.0-r2/`).

### Upgrading from 2.x
- **One-way backward compatibility:** `git-bolt 3.0.0` reads and verifies all historical
  v1/v2 `bolt-tree` / `bolt-parent` / `bolt-gitlink` commits, `+blake3-` digest-bound tags,
  `Bolt-Tree:`/`Bolt-Commit:` signed anchors, `.bolt/pins.lock`, and local Notebook rows
  under frozen `git-bolt-blake3-v1` (H1) without relabeling them.
- **v3-only writer:** opt-in `--stamp-commits` writes only `bolt-links blake3-v3` headers.
  Older `1.x`/`2.x` readers are intentionally not supported on v3 stamps: upgrade verifiers
  before enabling v3 stamping. The read-only default (`git bolt enable`) is unchanged.
- **Git 2.54+ native hooks** (updated from 2.56+); zero-hook `scan`, `verify`, `fetch`,
  `lock`, and `tag` continue to work on older Git.

### Added
- **Copy-safe `bolt-links blake3-v3` headers (`SPEC-v3.md`, `vectors/v3.json`, `lean/GitBolt/Links.lean`, `#165`):**
  opt-in stamping writes self-describing `t=<oid>:<h3>`, `p=<oid>:<h3>`, and `g=<oid>:<h3>`
  records on both SHA-1 and native SHA-256 Git repositories. Headers copied verbatim by a
  rebase or cherry-pick remain valid observations about the objects they name; parent count
  and order are checked separately from agreement with named subjects.
- **Link-closed `GBFR` v4 frontier checkpoints & Notebook continuity (`#165`):** hooks reuse
  BLAKE3-checksummed pack/loose checkpoints storing H1, H3, and deduplicated per-ancestry
  open `ClaimSet`s separately, replaying without checkpoints whenever a detached v3
  observation could name an object behind a cut (including across multiple cuts).
  Explicit audit commands (`verify`, `check`, `fsck`, `scan`, `id`) remain memory-only.
  Measured on native AMD Ryzen 7 9700X (`tools/bench_links.py`, `2026-12-16`): **19.9%–99.4%
  faster than `2.0.0`** on all 48 workload cells (`plain-sha1-60000` warm branch `701.7 →
  4.36 ms`, warm commit `708.9 → 8.85 ms`; `native-sha1-5000` warm branch `8.01 → 3.78 ms`,
  warm stamp `17.98 → 12.45 ms`; `native-sha256-5000` warm branch `8.38 → 3.84 ms`).
- **v3 CLI inspection (`#165`):** `git bolt id --v3` prints labeled `blake3-v3:` commit
  digests; `check --expect` accepts v3 digests alongside H1 pins (and `+blake3-v3-<hex>` /
  versioned refname pins fail closed); `check --strict-v3` requires a current v3 stamp;
  `check --json` isolates top-level H1 fields from the `v3` block; `coverage` distinguishes
  `incomplete v3 tip:` from `plain tip:`.
- **Lean 4 proofs & conformance vectors:** machine-checked proofs of canonical core,
  anchors, pins, Notebook, policy, and copy-safe v3 link semantics (`lean/GitBolt/Links.lean`,
  98 L3 conformance vectors) plus SHA-256 conformance vectors (`vectors/v1-sha256.json`)
  and versioned JSON reports for `status` and `doctor`.

### Changed
- **Two whole-crate simplicity & compile-time boundary passes (`#165`):** introduced typed
  `H3Digest` (no `From<B3Digest>`), `H3GitlinkMap`, `GitlinkLookup`, `SelectedTreeMap`,
  `TreeCoverage` + `LinkStatus`, `TagFilter`, `HookInventory`, typed `BoltError`, shared
  `VerifySession` across `verify_tags_then_scan`, O(1) shallow `compute_commit_tree_v3_oid`,
  `Rc`-shared `open_claims` & `reachable_grafts`, fail-closed Git `canon_mode()` tree-mode
  alignment, and expanded planted-fault controls from 20 to **66** (`tools/controls.py`) and
  tests to **194**.

### Fixed & Audited
- **Pre-registered & published 3-family `v3.0.0` security & correctness audits — Round 1 (`audits/v3.0.0/REPORT.md`) & Round 2 (`audits/v3.0.0-r2/REPORT.md`, `#165`):**
  audited twice by Claude Fable 5.2, Gemini 4 Neon, and GPT-6.3 Astra across 7 clean-room
  partitions covering 100% of `src/`, `SPEC.md`, `SPEC-v3.md`, and `lean/GitBolt/Links.lean`
  (Round 1: 21/21 `finish=stop`, `$31.95` USD, 80 findings fixed in `991af18`; Round 2:
  21/21 `finish=stop`, `$33.78` USD, 0 Critical, all verified High/Medium/Low findings fixed
  in `782462c` with 8/8 RED→GREEN Causal Testing regressions):
  - **Round 2 highlights (`782462c`):** cross-cut `GBFR` v4 open-claim replay + diamond-merge
    `prior_claims` isolation, `VerifySession::standalone` `prior_claims` reconciliation,
    `git bolt check <tag>` `Bolt-Tree:`/`Bolt-Commit:` anchor enforcement, `git bolt fetch`
    hook suppression (`GIT_BOLT_SKIP_HOOK=1`) preventing notebook mutation under `--read-only`/
    `--verify-sig`, per-layer `--personal` `signed-tag` conjunction, `GIT_BOLT_REAL_GIT`
    relative-path rejection, locale/config-independent `resolve_full_refname`, `Frontier::publish`
    bounds & manifest pre-check, typed exit-2 digest-bound tag APIs, OpenPGP v5 + prefix
    `gpgsig*` hardening, and `SPEC.md` §0 raw-object framing clarification.
  - **Round 1 highlights (`991af18`, also affected `2.0.0`) — workflow YAML `uses:` scanner bypasses (`src/pins/policy.rs`):**
    removed the `run` job-ID flow exemption, switched to YAML 1.2 node-start quote lexing
    (fixing mid-word apostrophe swallowing), failed closed on unclosed/multi-line quoted
    scalars in block and flow contexts, and stopped entering block-scalar skip mode inside
    flow collections; added C1 control rejection and URL `userinfo@` redaction.
  - **Security (also affected `2.0.0`) — `git bolt scan` tag-anchor enforcement:** `scan`
    now verifies `Bolt-Tree:` and `Bolt-Commit:` anchors via shared `peel_ref_with_anchors`
    and exits `2` on forged anchors without writing the Notebook.
  - **Security (also affected `2.0.0`) — `git bolt fetch` rollback:** snapshots and restores
    fetched `refs/heads/*` (including bare/mirror/refspec fetches), `.git/shallow`, and
    `FETCH_HEAD`, reports unrestored work refs as errors, and removes destructive
    `git gc --prune=now --no-cruft` advice.
  - **Security (also affected `2.0.0`) — leading-`-` pinned refs:** `resolve_full_refname`
    no longer rejects leading-`-` revisions, enforcing `+blake3-` pins consistently.
  - **v3 correctness & hardening:** frontier replay when re-stamping legacy `bolt-gitlink`
    commits, unconditional sorted-unique tree checks, gitlink-free overlay `TreeMemo` reuse,
    worktree `gitdir/modules` containment, `allow_shallow` enforcement in `verify_commit_v3_with_pin`,
    deterministic 2-pass witness budgeting, `TagAnchors::for_update` rename enforcement on
    annotated `+blake3-` tags, non-UTF-8 symbolic ref target parsing, `post-rewrite`
    `old != new && !head_on_remote` guard, Git-order `gpg.program`/`gpg.openpgp.program`
    resolution, and explicit scope labels in `git bolt tag --verify`.

## 2.0.0 — 2026-12-15

Major zero-mutation release: `git-bolt` no longer edits commits by default. Protection now
comes from signed anchor tags, a workflow pin lockfile, and a local Notebook, and works on
Git older than 2.56. Per-commit `bolt-*` header stamping remains available via
`git bolt enable --stamp-commits`, and the frozen `git-bolt-blake3-v1` wire format and `1.x`
Rust library API remain 100% compatible.

### Upgrading from 1.x
- **`git bolt enable` now installs one read-only hook** (`hook.bolt-reference-transaction`
  + `bolt.notebook = true`) and unsets any `1.x` stamping hooks (`post-commit`,
  `post-merge`, `post-rewrite`) in the same scope (`--global` or `--local`). Pass
  `git bolt enable --stamp-commits` to keep stamping every commit.
- **`git bolt tag <name>` now creates a signed tag named `<name>`** (delegating to
  `git tag -s`) carrying `Bolt-Tree:` and `Bolt-Commit:` trailers on plain or carrying
  commits. Pass `--digest-name` for the `1.3` `<name>+blake3-<64-hex>` tag-name form.
  Existing 1.x tags that carry only `Bolt-Commit` (no `Bolt-Tree`) verify under `commit`
  scope (`signed-tag <owner/repo> commit` or `--full-history`), or can be re-tagged with
  v2 `git bolt tag` for the default shallow `tree` scope.
- **`check`, `fsck`, `policy`, and `coverage` remain supported as aliases.**

### Added
- **256-way sharded local BLAKE3 collision Notebook (`#118`, `#122`, `#123`, `#130`, `#133`):**
  `~/.local/share/git-bolt/notebook/<00..ff>.tsv` (with single-file `.tsv` support) records
  `(kind, git_oid) -> blake3` atomically under a kernel-released single directory advisory
  lock, rejecting both same-kind digest mismatches and cross-type object-ID reuse (exit code `2`)
  before writing any shard. Under `git bolt enable`, the `reference-transaction` hook checks
  and records every verified session commit, tree, and blob (plus direct tree/blob refs);
  `git bolt scan` and `git bolt fetch` additionally inspect `FETCH_HEAD`.
- **`git bolt fetch` ref rollback on verification failure (`#130`, `#133`):** runs ordinary
  `git fetch` (no Git 2.56 hooks required), always verifies fetched objects and anchored
  tags even on partial fetch failure, and restores moved refs via `git update-ref --stdin`
  if verification fails.
- **Dual `Bolt-Tree:` + `Bolt-Commit:` signed BLAKE3 anchor tags (`#119`, `#130`, `#133`):**
  `git bolt tag <name> [<rev>]` delegates signing to `git tag -s` (`--unsigned` and
  `--digest-name` optional) and embeds both `Bolt-Tree: blake3:<64-hex>` (verifiable on
  `--depth=1` shallow clones via `git bolt verify tag <name> --tree-only`) and
  `Bolt-Commit: blake3:<64-hex>` (full-history Merkle root). Verification delegates to
  Git's native `git verify-tag` (SSH, OpenPGP, X.509; `--allow-unsigned` opt-out; zero key
  files owned by `git-bolt`).
- **Dependabot-safe `.bolt/policy` + `.bolt/pins.lock` CI pin verification (`#120`, `#126`, `#129`, `#130`, `#133`):**
  `git bolt lock` and `git bolt verify pins` keep `.github/workflows/*.yml` read-only,
  resolve `.bolt/policy` and `.bolt/pins.lock` from the repository worktree root, split
  human policy (`unlisted`, `signed-tag <owner/repo> [tree|commit]`,
  `pin <owner/repo> [tree|commit]`) from locked digests (preserving standalone entries,
  refusing digest overwrites with exit `2`, and refusing `commit` to `tree` downgrades),
  support additive `--personal` overlays (`.git/bolt/policy`, `$XDG_CONFIG_HOME/git-bolt/policy`),
  and fetch into ephemeral `--depth=1` temporary directories with no persistent mirror cache.
  Distinct exit codes: `0` = OK, `1` = missing pin / policy / usage error, `2` = collision
  or digest mismatch.
- **Collapsed 10-command CLI + `status` & `doctor` (`#115`, `#116`, `#121`, `#130`, `#133`):**
  `enable`, `disable`, `verify` (`verify`, `verify pins`, `verify tag`, `verify history`),
  `tag`, `lock`, `scan`, `fetch`, `id` (`--commit` | `--tree`), `status`, and `doctor`
  (with 1.x aliases `check`, `fsck`, `policy`, `coverage`).
- **20 planted-fault controls** in `tools/controls.py`.

### Changed
- **Unified read-only `git bolt enable` (`#121`, `#130`, `#133`):** installs the read-only
  `reference-transaction` hook + 256-way sharded Notebook (`bolt.notebook = true`) without
  rewriting commits; pass `--stamp-commits` for optional per-commit `bolt-*` headers.
- **Documentation rewritten and unified for 2.0 (`#117`, `#124`, `#131`, `#135`, `#137`, `#139`, `#145`, `#146`).**
- **Two whole-crate simplicity, consistency, and elegance passes (`#136`, `#144`):** removed
  430 net lines of production code across all `src/` modules while introducing explicit state
  types and RAII guards, plus hands-on UX improvements (`bin/git` preference in `doctor`,
  repo-relative workflow paths in `verify pins` / `lock` output, Dependabot and 1.x tag notes).
- **Empirical compiler lint baseline & retirement of `tools/counts.py` (`#110`, `#111`).**

### Audited
- **Pre-registered & published three-family `v2.0.0` audits — Round 1 (`#132`, `#133`, `#134`) & Round 2 (`#140`, `#142`, `#143`):**
  two full rounds pre-registered across 4 independent public timestamps each before execution,
  remediating every verified Critical, High, Medium, and Low finding with causal regression
  tests (`#133`, `#142`), and publishing all unedited raw transcripts, metrics, and primary-source
  disposition ledgers in `audits/v2.0.0/REPORT.md` and `audits/v2.0.0-r2/REPORT.md`.
- **Unwritable Notebook diagnostics (`#141`, `#142`, credit `@Yonkoo11`):** actionable recovery
  hints (`GIT_BOLT_NOTEBOOK`, `GIT_BOLT_NO_NOTEBOOK=1`, `git bolt disable`), `git bolt doctor`
  Notebook writability check, single directory advisory lock (1 FD max), and documentation.

## 1.3.0 — 2026-12-13

Minor release promoting Windows x86-64 to a first-class platform alongside Linux and
macOS, upgrading to `blake3-servil-core 0.20.0` (dropping the Windows `blake3` `pure`
fallback and all 10 Windows `cargo-vet` exemptions — zero third-party dependencies),
adding native `git bolt tag` and reproducible cross-compiled Windows `.exe` release
binaries, fixing `~` expansion and error surfacing for `gpg.*.program`, and folding in
whole-repository and cumulative two-family high-reasoning audit hardenings. Preserves
100% of the frozen `git-bolt-blake3-v1` format and `1.x` public library API.

### Added
- **First-class Windows x86-64 support (`#97`, `#102`, `#103`):**
  - Switched all platforms unconditionally to `blake3-servil-core = "=0.20.0"` (Z3-proved
    SSE4.1/AVX2/AVX-512 and NEON assembly via `core::arch::global_asm!`, zero C compiler),
    eliminating the Windows `blake3 1.8.9` `pure` fallback and all 10 Windows `cargo-vet`
    exemptions (`Cargo.lock` holds 3 packages total: `git-bolt`, `blake3-servil-core`,
    `blake3-servil-version`).
  - Enabled `#![forbid(unsafe_code)]` pack-bound `.git/bolt-cache` on Windows (`#97`, `#104`,
    restricting Windows disk caching to content-addressed packfiles since `MetadataExt` lacks
    NTFS `ChangeTime`).
  - Added reproducible container release-binary pipeline (`tools/git-bolt-release.toolchain`,
    `tools/git-bolt-release.sh`, `tools/git-bolt-release-container.sh`, and
    `.github/workflows/release-artifacts.yml`) building static Linux `x86_64`/`aarch64`,
    macOS `aarch64`, and cross-compiled `x86_64-pc-windows-gnu.exe` verified byte-for-byte
    across independent `ubuntu-24.04` and `ubuntu-24.04-arm` builders.
- **Native `git bolt tag` subcommand (`#91`, `#97`, `#104`):** creates and verifies
  digest-bound `<prefix>+blake3-<64-hex>` tags directly, failing closed on plain commits
  and rejecting invalid or `refs/`-prefixed tag names before creating any ref.
- **Shared library seams for `jj-bolt` (`c40379f`):** exposed shared policy, Git, ref, and
  typed-stamp seams while preserving 100% `1.x` API compatibility.

### Fixed & Hardened
- **`gpg.*.program` tilde expansion and spawn error surfacing (`#100`, `#101`, thanks `@huitseeker`):**
  expands leading `~` in `gpg.ssh.program`, `gpg.openpgp.program`, `gpg.program`,
  `gpg.x509.program`, and `gpgsm.program` via `git config --type=path` (plus `~/` / `~\` in
  `gpg.ssh.defaultKeyCommand`) and surfaces underlying spawn/verify errors directly instead
  of masking them as signature-verification failures.
- **Whole-repository two-family security and simplicity passes (`#98`, `#99`, `#104`):**
  hardened local-branch verification, parent-chain verification before stamping, bodyless
  commit re-signing, Windows verbatim `\\?\` hook paths, non-UTF-8 submodule paths/refs,
  and `read_bounded_stdin(usize::MAX)` overflow checks; simplified hex codecs (`as_chunks::<2>`),
  `gpgsig` header detection, and `PlainTreeMemo`/`CommitMemo` state types.

## 1.2.1 — 2026-12-03

Patch release fixing global `git clone` under Git 2.56+ native hooks, adding an end-to-end
clean-`$HOME` real-user smoke suite, and landing a `1.x`-compatible simplicity and
consistency pass backed by a fresh-context two-family cumulative RC audit
(`openai/gpt-6.2-astra` + `anthropic/claude-fable-5.2`). Preserves 100% of the frozen
`git-bolt-blake3-v1` format and `1.x` public library API.

### Fixed
- **Global `git clone` under native hooks (`#75`, `#76`):** `reference-transaction` now
  honors Git's explicit `GIT_DIR` when invoked during `git clone` from a non-Git directory
  or from inside another repository (both SHA-1 and SHA-256), leaving `work_tree_path`
  unset in explicit-`GIT_DIR` mode (saving an extra `git rev-parse` subprocess and ensuring
  the caller's cwd is never treated as the cloned work tree).
- **Fail-closed `post-merge` remote check:** `head_on_remote` now returns an error if
  `git for-each-ref --contains` fails rather than authorizing `post-merge` stamping.
- **SHA-256 hint accuracy:** `verify_checked_out_submodules` on a SHA-256 repository now
  names the exact replacement `verify_checked_out_submodules_oid_with_options`.

### Changed & Added
- **Clean-`$HOME` real-user smoke suite (`#78`):** `tools/smoke_user_env.py` installs the
  compiled `git-bolt` binary into an isolated temporary `bin/` + `$HOME`, runs
  `git bolt enable` once globally, and verifies 11 real-user Git 2.56+ workflows (`clone`,
  shallow `--depth=1` + `--no-shallow`, `--recurse-submodules`, `fetch`/`pull`, tampered
  clone/fetch rejection, `rebase`, `worktree`, digest-bound tags, native SHA-256, and
  `disable`), wired into `tools/land.py` alongside planted-fault Control #16.
- **1.x Simplicity & Consistency Pass (`#79`):** skipped the empty last-pack OID scan in
  `cache::check_disjoint`, introduced zero-allocation streaming `HeaderBlocks` and shared
  `TreeOrderValidator`, unified `bolt-*` header dispatch and staged verification
  publication, added additive `CommitmentStatus::failure_message()` / `is_failure()`,
  `StoreError::missing_msg()`, and `From<ChainError/StoreError> for String`, reused
  already-parsed `HEAD` on `post-merge`, documented the `verify` CLI alias, and synced
  `SPEC.md` to `1.x` dual-format (`sha1`/`sha256`) rules.
- **Docs (`#77`):** framed `git-bolt` clearly as additive strengthening alongside Git's
  native SHA-256 support.

## 1.2.0 — 2026-12-02

Frictionless, automatic deployment across **both SHA-1 and native Git SHA-256 repositories**
(`extensions.objectFormat = sha256`) from a single `git bolt enable`. Backed by a
two-family release-candidate delta audit (`openai/gpt-6.2-astra` + `anthropic/claude-fable-5.2`)
and synchronized Lean 4 formal proofs. Preserves 100% of the frozen `git-bolt-blake3-v1`
format and `1.x` public library API.

### Added
- **Full native Git SHA-256 repository support (`#70`):**
  - Every hook (`post-commit`, `post-merge`, `post-rewrite`, `reference-transaction`) and
    every CLI command (`enable`, `disable`, `check`, `id`, `fsck`, `coverage`, `policy`)
    detects `extensions.objectFormat` automatically per repository and behaves identically
    in SHA-1 and SHA-256 repositories with zero per-repo configuration.
  - **Canonical BLAKE3 ID invariance across SHA-1 → SHA-256 migration:** converting a
    carrying SHA-1 repo to SHA-256 (`git fast-export --all | git fast-import`) preserves
    the exact same 64-hex canonical BLAKE3 commit ID (for trees without unasserted
    submodules), and new SHA-256 commits anchor migrated history via that identical
    BLAKE3 ID (`tests/sha256_repo.rs`).
  - **Signed commits in SHA-256 repos:** automatically re-signs `gpgsig-sha256` headers
    under `bolt.resign = true` while rejecting foreign `gpgsig` headers.
  - **Format-isolated local disk cache (`GBC2`):** SHA-256 packfile `.idx` v2 (32-byte
    OIDs) and loose-object caching under separate `GBC2` magic (`GBC1` for SHA-1).
  - **Unmigrated SHA-256 submodule gitlink tag (`0x03 || sha256[32]`):** specified in
    `SPEC.md §2.2` and formally proved domain-separated from `0x01` (legacy SHA-1) and
    `0x02` (asserted BLAKE3) in Lean 4 (`#72`, zero `sorry`), with 11/11 Lean→Rust L3
    differential conformance vectors.
  - **Format-aware `1.x`-compatible library API:** new `ObjectFormat`, `GitOid`,
    `VerifyReportOid`, `AncestryCoverageOid`, `GitlinkTargetOid`, `CanonicalTreeEntryOid`,
    and `*_oid` functions. All existing `1.x` SHA-1 public types and functions remain
    unchanged and fail closed if called on a SHA-256 repository.
- **Idempotent global/local `git bolt enable` (`--replace-all`):** re-enabling after an
  upgrade overwrites cleanly even if duplicate hook entries existed in `.gitconfig`.

### Changed
- **Simplicity Pass (`#71`):** deleted the 92-line duplicate `tree_has_gitlink` iterative
  DFS (reusing count-only `walk_tree(ctx: None)`) and `DiskCache::load_existing` wrapper
  (−99 net LOC).

## 1.1.0 — 2026-12-02

Driven directly by early user and dogfooding feedback after 1.0.0, backed by a 7-run
three-family security/correctness/simplicity audit and a fresh-context two-family
release-candidate delta audit (`openai/gpt-6.2-astra` + `anthropic/claude-fable-5.2`).
Preserves the frozen `git-bolt-blake3-v1` format and 1.x public library API.

### Added
- **Signed-commit re-signing by default (`bolt.resign = true`, `#65`, `#66`):**
  - Responds to real-world trial feedback from users with `commit.gpgsign = true`:
    locally created SSH, OpenPGP, and X.509 signed commits are automatically stamped
    with `bolt-*` headers and re-signed with the same key so `git verify-commit` and
    GitHub "Verified" badges now cover 256-bit BLAKE3 commitments too.
  - Cryptographically verifies BOTH the original signature over the stripped payload and
    the replacement signature over the carrying payload (`ssh-keygen -Y check-novalidate`,
    `gpg`/`gpgsm --verify` requiring a single `VALIDSIG` with zero error/expiry/revocation
    statuses), enforces exact signer-key identity matching, rejects concatenated
    multi-signature armor, and never invokes a shell for `gpg.ssh.defaultKeyCommand`.
  - Users with hardware-touch keys who prefer single-touch signing can set
    `git config bolt.resign false` (preserving existing signatures with a clear stderr notice).
- **Pack- and loose-bound local digest cache for hooks (`#54`):**
  - Responds to user feedback on a 1,114-commit monorepo where per-commit stamping took
    1.2–1.6 s: adds a strictly local, BLAKE3-checksummed `<common_dir>/bolt-cache` bound to
    immutable packfile hashes and file fingerprints (requiring whole-store OID disjointness
    for composite tree/commit entries and persisting only on hook success; disable with
    `GIT_BOLT_NO_CACHE=1`). Cuts warm monorepo commits by >30× while keeping explicit audit
    commands (`fsck`, `check`, `id`, `coverage`) strictly raw-byte memory-only.
- **Post-commit BLAKE3 + final SHA-1 stderr output (`#60`):**
  - Responds to user feedback requesting immediate visibility of the stamped commit's
    canonical 64-hex BLAKE3 ID and final SHA-1 right after `git commit`, while documenting
    stock Git's pre-hook summary ordering in `README.md` (with upstream Git patch
    `gitgitgadget/git#2347` submitted to refresh Git's summary OID natively).

### Changed
- **Two dedicated Simplicity Passes (`#64`, `#67`):** collapsed parallel `DigestCache`
  maps, unified tree/header/batch/signing/CLI boilerplate, and added single-`rev-parse`
  `GitRepo::open_if_sha1` + shared `stamp_head` hook execution (removing 1–2 `git`
  subprocess spawns per hook) with zero 1.x public API breakage.
- **Lean 4 formal verification (`lean/GitBolt/Chain.lean`):** replaced the list-based
  chain relation with an explicit DAG store (`CommitStore`, `DagLinked`, executable
  `verifyDag`/`verifyTip`), non-trivial soundness/completeness proofs, an end-to-end
  collision-resistance composition theorem (`verified_tip_determines_commit_under_cr`),
  and position-sensitive linear, merge-diamond, swapped-parent, and tampered-parent
  witnesses (0 `sorry`, built in CI).
- **Expanded planted-fault controls (`tools/controls.py`):** increased from 7 to 15
  controls covering signing verification, signer-key equality, tip-pin comparison,
  duplicate headers/tree entries, unmatched gitlinks, tag target types, and cache checksums.

### Fixed
- **User-reported bugs & docs (`#51`, `#53`, `#55`, `ops#53`):** `git bolt fsck` now counts
  verified carrying commits reachable beneath plain ref tips (`#53`); mismatch errors
  explain non-collision causes and rejected-fetch cleanup (`#51`); partial/promisor clones
  (`--filter=blob:none`) emit an actionable missing-object hint (`git fetch --refetch --no-filter`);
  `README.md` documents Git 2.56 cherry-pick/rebase stamping and pre-hook summary ordering
  accurately (`#55`).
- **Audit hardening (Round 3, Round 4, and RC 1.1.0 Delta Audits):**
  - Scrubbed inherited Git environment variables across all subprocess opens; anchored
    submodule containment to canonical superproject worktree + `common_dir`; added
    memoized object-only `tree_has_gitlink` pruning so large 0-submodule repos never hit
    the checkout scan budget.
  - Bound `VerifySession` to `(common_dir, shallow)` to prevent cross-repo cache reuse;
    staged commit digests until full verification passes; kept checking all sibling merge
    arms above `.git/shallow` grafts so a graft on one arm never masks a missing blob on
    another; made `verify_checked_out_submodules_with_options` idempotent/atomic.
  - Rejected symbolic ref targets under `+blake3-<64-hex>` pinned refnames, conflicting
    repeated `--expect` flags, malformed `blake3-` pin tokens (while allowing descriptive
    hyphenated branch names), and detached corrupt `HEAD` in `fsck`; hardened `post-merge`
    to require positive reflog evidence of a local merge commit.

## 1.0.0 — 2026-12-01

First crates.io release and first Git release tag (`v1.0.0+blake3-<64-hex>`, digest-bound).
Promoted to **Official** under the Servil Software Factory promotion checklist:

- **Design frozen:** the `git-bolt-blake3-v1` profile, canonical encodings, gitlink matching,
  shallow semantics, `bolt.missing` default, SHA-256 refusal, and git-signet boundary are
  recorded as frozen decisions in `DESIGN.md`; any change requires a new profile identifier.
- **Audit rounds closed:** the Fable 5.2 audit backlog (#21-#24), the C9 conformance-vector
  expansion (14 positive + 6 reject vectors), and a fresh cross-family audit round (#41)
  with confirmed items fixed (truncated-pin rejection, Git-env scrubbing) are all landed.
- **Parser fuzzing:** deterministic mutation fuzzing (20k seeded cases) covers every public
  parser in CI; all parsers fail closed without panicking.
- **Formal verification:** Lean 4 proofs of the canonical/commitment core (L1 canonical
  invariance, L2 commitment binding and chain soundness under an explicit BLAKE3
  collision-resistance assumption) plus L3 Rust↔Lean differential conformance, all built
  in CI with a pinned toolchain.
- **Landing integrity:** multi-commit carrying PRs are landed by fast-forward replay only
  (GitHub rebase-merge rewrites committer timestamps and breaks `bolt-parent` chains, #36).

## Pre-1.0 (0.5.0, unpublished)

### Added
- **Normative commitment specification & standalone conformance vectors (`#11`, `#14`):**
  - Added normative `SPEC.md §5` (*What a Git Bolt Commitment Binds*) documenting reliance boundaries and digest-bound tag pinning (`<tag>+blake3-<64-hex>`).
  - Defined canonicalization profile ID `git-bolt-blake3-v1` (`CANONICAL_PROFILE_ID`, `HEADER_ALGO_TOKEN`), standalone `vectors/v1.json` (9 positive and 4 negative test vectors computed via independent pure-Python `tools/blake3.py`), and `tests/conformance.rs`.
- **Structured verification API, ancestry & submodule coverage (`#12`, `#13`):**
  - Added `CommitmentStatus` (`Verified`, `Absent`, `Stale`, `Unsupported`, `Malformed`, `DigestMismatch`), `VerifyReport::require_verified()`, `unknown_companion_algorithms`, and distinct `StoreError` (`Missing` vs `Failed`) via `inspect_commit_chain` / `inspect_commit_chain_in_session`.
  - Added per-tip `AncestryCoverage` (`CompleteToRoots` vs `ShallowBoundary { grafts }`) preserved across shared `VerifySession` cache hits and arbitrary tip order.
  - Added 3-tier `SubmoduleCoverage` (`legacy_sha1_gitlinks`, `asserted_blake3_gitlinks`, `verified_submodules`), `verify_checked_out_submodules`, and `git bolt check --strict --verify-submodules --json`.
- **Factory QA bar & reproducible release tooling (`#7`):**
  - Added zero-exemption `cargo-deny` + `cargo-vet` supply-chain policy gate (`deny.toml`, `supply-chain/`, `tools/dependency_policy.py` with planted-fault controls) and multi-platform CI (`ubuntu-24.04` + `macos-15`).
  - Added `tools/release.toolchain` and `tools/crates-release.sh` for fresh-clone, `--frozen`, exact-toolchain `.crate` packaging with `.sha256` and `.b3` sidecar digests.
  - Added `CHANGELOG.md` and explicit Git 2.56+ upgrade guidance in `README.md` (`#3`).

### Changed
- **Upgraded BLAKE3 dependency (`#4`):** pinned `blake3-servil-core = "=0.12.0"`.
- **Fast shared-session verification (`#5`, `#6`):** shared `VerifySession` across refs in `fsck`, `coverage`, and `verify_ref_batch` (cutting `fsck` on 1,322 refs from ~26 s to ~0.2 s) and truncated `git bolt coverage` plain-tip output to 10 lines by default (`--verbose` prints all).

### Fixed
- **Audit hardening (`git-bolt@660f765` GPT Astra audit, H1–H2 & M1–M10):**
  - **H1:** `git bolt id` now verifies carrying commits instead of hashing unverified headers.
  - **H2:** `__hook-reference-transaction` exits early on symbolic-only updates (such as `git init` creating `HEAD`) before opening `.git`.
  - **M1 / M2 / M8:** fixed `GitRepo::work_tree()` CWD query bug, verified checked-out submodules against `bolt-gitlink`, and corrected `DESIGN.md` `bolt-gitlink` invariance notes.
  - **M3 / M4:** under `bolt.missing = ignore`, local operational/branch refs fast-skip only genuinely `Plain` commits so tampered carrying commits landing directly on `refs/heads/*` are caught; strict `error`/`warn` modes keep local operational refs (`git stash`, `git notes`, `git reset`) working cleanly.
  - **M6:** mixed shallow histories (carrying tip over plain `.git/shallow` graft) now verify cleanly when shallow mode is allowed, reporting `AncestryCoverage::ShallowBoundary`, while `--no-shallow` continues to fail closed.
  - **M7:** all four global hooks stand aside cleanly on explicit Git SHA-256 repositories while still failing closed on SHA-1 repos.
  - **M9 / M10:** added causal regression tests covering carrying-ancestor tree tampering, bare-repo `refs/heads/*` enforcement, and non-FF vs fast-forward `post-merge`; hardened `tools/causal_check.py` to classify 0-test runner failures as `INFRA_ERROR` rather than `RUNTIME_FAIL`.
