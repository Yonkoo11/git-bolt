## Promises and whether they hold

1. **Compute a 256-bit BLAKE3 digest for any commit (or its files with `--tree`, including in shallow clones) without changing the commit (`git bolt id`).** — **Holds.** `src/commands.rs` (`id`), `src/hooks/check.rs` (`digest_of_revision`), `src/chain/verify.rs` (`Verifier::digest`), `src/canonical.rs`.
2. **Verify a commit and its history against tag names, `Bolt-Tree`/`Bolt-Commit`, `--expect`, and legacy v1–5 formats (`git bolt check`), with `--strict`, `--no-shallow`, and `--json`.** — **Mostly holds; see Finding 2** (nested tag rename check skipped when only an inner tag states a digest). `src/commands.rs` (`check`), `src/hooks/check.rs` (`check_revision`, `to_json`), `src/chain/verify.rs`, `src/chain/legacy.rs`, `src/tag.rs` (`peel`).
3. **Create signed, unsigned, or lightweight tags with digests in name and/or message (`git bolt tag`), and verify them again on readback.** — **Holds.** `src/commands.rs` (`tag`), `src/tag.rs` (`create`, `create_lightweight`, `name_with_digest`).
4. **Verify a tag's digests and signature (`git bolt verify tag`, `--verify-sig` on `verify` and `fetch`, and `signed-tag` action policy), ensuring the signature covers the stated digests and the tag name matches under `refs/tags/`.** — **Does not always hold; see Finding 2.** `src/tag.rs` (`peel`, `verify_tag`, `find_signed_tag`), `src/refs.rs` (`verify_refs`).
5. **Lock GitHub Actions to `.bolt/pins.lock` (`git bolt lock`), verifying existing rows (including older formats) before rewriting and never replacing a wrong digest.** — **Holds.** `src/commands.rs` (`lock`), `src/pins/mod.rs` (`lock_pins`, `Pin::verify_fetched`), `src/pins/policy.rs`.
6. **Verify workflows, local actions, `.bolt/pins.lock`, and `.bolt/policy` (`git bolt verify pins`), exiting 1 on missing/unpinned/policy violations and 2 on digest mismatches, refusing workflows it cannot parse with certainty, fetching only from GitHub (unless `--github-base`/`--map`) into a private temp dir with no hooks.** — **Holds.** `src/pins/mod.rs` (`verify_pins`, `Remote`), `src/pins/policy.rs` (`Policy::asks`, `parse_policy`, `parse_lockfile`), `src/pins/workflow.rs` (`scan_workflow`, `actions_used`), `src/fsutil.rs` (`TempDir`).
7. **Enable/disable hooks globally or locally (`git bolt enable`, `git bolt disable`), and report setup via `git bolt status [--json]` and `git bolt doctor [--json]` (including outside a repository, with no paths/IDs/names in JSON).** — **Does not always hold outside a repository; see Finding 1.** `src/hooks/setup.rs` (`runs_configured_hooks`, `configured`, `HookState::of`, `configure`), `src/commands.rs` (`enable`, `disable`), `src/hooks/doctor.rs` (`doctor_report`, `status_report`, `status_report_json`).
8. **Hooks (`reference-transaction`) and `git bolt fetch` verify refs before Git writes them, delete `FETCH_HEAD` on refused `git bolt fetch`, refuse partial clones and digest-named tags in shallow clones, respect `GIT_BOLT_SKIP_HOOK=1`, and honor `bolt.ignorePaths` only from global/system config.** — **Holds** (modulo Finding 2 for nested tags under `--verify-sig`). `src/hooks/events.rs`, `src/hooks/fetch.rs`, `src/hooks/ignore.rs`, `src/refs.rs`.
9. **Frontier cache (`bolt-frontier/`) accelerates hooks only while `.git/objects` files and Notebook state remain unchanged, restarts on any change or `GIT_BOLT_NO_CACHE=1`, and is not read by verification commands.** — **Holds.** `src/cache/frontier.rs` (`Frontier`, `Seal`, `Sources`, `Cutoff`), `src/cache/copies.rs`, `src/chain/cache.rs`.
10. **The Notebook (`.git/bolt-notebook`) records verified objects, alarms with exit 2 if an ID's bytes change, and is put aside and rebuilt by `git bolt verify` if damaged (exit 3).** — **Holds.** `src/notebook.rs` (`Notebook`, `Writer`), `src/refs.rs` (`verify_repository`).
11. **`git bolt verify` checks all branches, tags, `HEAD`, `FETCH_HEAD`, Notebook, and actions (unless `--skip-pins`), writing nothing with `--read-only`.** — **Holds** (modulo Finding 2 for `--verify-sig`). `src/commands.rs` (`verify`), `src/refs.rs` (`verify_repository`), `src/main.rs`.
12. **Commit stamping (`--stamp-commits`) stamps new commits from `commit`, `merge`, `rebase`, `cherry-pick`, `revert`, re-signs signed commits unless `bolt.resign=false` (leaving them unstamped with a warning if re-signing fails), and `bolt.missing` enforces stamps on non-local refs.** — **Holds.** `src/hooks/events.rs` (`stamp_head`, `run_post_*_hook`), `src/chain/write.rs`, `src/sign.rs`, `src/refs.rs` (`verify_refs`, `is_local`).
13. **Evidence copies are saved in `.git/bolt-evidence` (or `<name>.bolt-evidence` beside a refused `git clone`), and `git bolt evidence find` compares clones object-by-object and exits 4 only on a Git-verified collision.** — **Holds.** `src/evidence.rs`, `src/hooks/events.rs` (`is_being_cloned`), `src/main.rs`.
14. **Index commands (`index lookup`, `index update`, `index fetch`) build/query `refs/bolt/index` and always verify candidate commits before returning them.** — **Holds.** `src/index.rs`.
15. **`git bolt migrate` compares against the v5 Notebook read-only, verifies v1/v2 stamps, populates the v6 Notebook, and reports old tags/lockfiles.** — **Holds.** `src/commands.rs` (`migrate`, `migrate_repo`), `src/notebook/v5.rs`, `src/refs.rs` (`verify_repository`).
16. **Exit codes (0/1/2/3/4 with precedence 4 > 2 > 3 > 1) and Git environment scrubbing (`--no-replace-objects`, `GIT_NO_LAZY_FETCH=1`, no inherited `GIT_DIR` etc.).** — **Holds.** `src/error.rs` (`FailureKind::rank`, `BoltError::all`), `src/git.rs` (`scrubbed_git_cmd`).

---

## Findings

### Finding 1: `git bolt enable`, `git bolt status`, and `git bolt doctor` call `git hook list` without a Git repository

- **Where:**
  - `src/hooks/setup.rs`: `runs_configured_hooks` (lines 60–63), `configured` (lines 75–96, specifically line 90), `HookState::of` (lines 115–128)
  - `src/commands.rs`: `enable` (lines 34–51)
  - `src/hooks/doctor.rs`: `doctor_report` (lines 255–269), `examine_hooks` (lines 271–298), `status_report_json` (lines 388–409), `status_report` (lines 422–454)

- **How it happens:**
  Both `runs_configured_hooks` (`git hook list -h`) and `configured` (`git hook list <event>`) invoke `scrubbed_git_cmd(git, None)` in the current working directory. In Git, `builtin/hook.c` is registered with `RUN_SETUP` (`{ "hook", cmd_hook, RUN_SETUP }` in `git.c`), so `git hook` exits with 128 (`fatal: not a git repository`) and empty stdout whenever it is run outside a Git repository (such as `$HOME`).
  1. Running `git bolt enable` (which defaults to `--global`) outside a repository: `runs_configured_hooks` returns `false`, so `enable` fails with `` `git bolt enable` needs Git 2.54+ ``. (Even if `-h` succeeded, `configured` would get empty stdout from `git hook list <event>`, set `hook.runs = false`, return `HookState::NotRun`, and `commands::enable` would exit 1 with `"the hooks are in your Git configuration now, but they do not work here"`.)
  2. Running `git bolt status` or `git bolt status --json` outside a repository after `git bolt enable` has succeeded globally: `configured` reads the global `hook.bolt-*.command` entries, then `git hook list <event>` fails with empty stdout, so `hook.runs` is `false` for all hooks and `HookState::of` returns `HookState::NotRun`. `git bolt status --json` prints `"hooks":"broken","repository":null` instead of `"hooks":"verify"` or `"stamp"`, directly contradicting `ADVANCED.md`.
  3. Running `git bolt doctor` or `git bolt doctor --json` outside a repository after `git bolt enable`: reports `FAIL` (`hooks.turned_off`) and exits with code 1 (`ok: false`), even though the global setup is healthy.

- **What it means for a user:** `Medium` — `git bolt enable` defaults to `--global` and `status`/`doctor` are documented to work outside a repository, so users running them from `$HOME` get false failure / `"broken"` reports.

- **The smallest correction:**
  In `src/hooks/setup.rs`, when `GitRepo::open(None)` fails (outside a repository), run `git hook list` with `--git-dir` pointing to a `TempDir` initialized with `git init --bare -q` (and do the same in `runs_configured_hooks`), so Git has a valid repository context while still evaluating the user's global and system configuration.

- **How sure you are:** High (assuming Git 2.54 keeps `RUN_SETUP` on `cmd_hook` as in Git 2.36–2.53; I cannot run Git 2.54 here to confirm whether `git hook list` was changed to `RUN_SETUP_GENTLY`).

---

### Finding 2: Nested tag objects bypass the tag-rename check and allow an unsigned inner digest to pass signature verification

- **Where:**
  - `src/tag.rs`: `peel` (lines 118–137, specifically lines 124, 128, 135), `verify_tag` (lines 234–262, line 244), `find_signed_tag` (lines 281–319, line 299)

- **How it happens:**
  `follow_tags` follows chains of up to 64 tag objects (`refs/tags/<name> -> T1 -> T2 -> ... -> commit`). `peel` collects `Bolt-Tree`/`Bolt-Commit` lines from *every* tag object along the chain into `peeled.stated`, but:
  1. **Tag rename check skipped (`peel`, lines 124–129):**
     ```rust
     for (depth, (states_digest, tag)) in path.tags.iter().enumerate() {
         if !states_digest && in_name.is_none() {
             continue;
         }
         let tag = tag.as_ref().map_err(|why| blame(BoltError::policy(why)))?;
         if depth == 0 && refname.strip_prefix("refs/tags/").is_some_and(|name| name != tag.inner_name) {
     ```
     If `refs/tags/v2.0` (no `+b3-` in name) points to tag `T1` (`tag v1.0`, no `Bolt-*` lines) which points to tag `T2` (`Bolt-Commit: b3:<digest>`), then at `depth == 0` (`T1`), `!states_digest && in_name.is_none()` is `true`, so the loop `continue`s without checking `T1.inner_name == "v2.0"` (or even whether `T1` has a valid `tag` header). At `depth == 1` (`T2`), `depth == 0` is `false`, so `T2`'s `inner_name` is not checked either. `git bolt verify tag v2.0`, `git bolt check v2.0`, `git bolt verify`, and `git bolt fetch` all accept `T1` under the wrong ref name `refs/tags/v2.0`.
  2. **Signature checked only on the outermost tag (`peel` line 135, `verify_tag` line 244, `find_signed_tag` line 299):**
     `peeled.signed` checks only `path.tags.first()` (`T1`), and `check_signature(verifier.repo, oid)` only runs `git verify-tag` on `T1`. Yet `peeled.stated` includes `Bolt-Tree` and `Bolt-Commit` from inner tag `T2`. If a trusted key signed an outer tag `T1` pointing to `T2` (`git tag -s v2.0 v1.0`) without putting `Bolt-Commit` in `T1` itself, `T1`'s signature covers only `T2`'s Git (SHA-1) ID, not `T2`'s `Bolt-Commit` line. Under `git-bolt`'s threat model (an attacker who can create SHA-1 collisions), the attacker can substitute `T2'` with the same SHA-1 ID and `Bolt-Commit: <digest of evil commit>`, and `git bolt verify tag`, `git bolt verify --verify-sig`, `git bolt fetch --verify-sig`, and the `signed-tag` action policy rule all succeed.

- **What it means for a user:** `Medium` — requires a tag-on-tag chain (`git tag -s v2 v1`), which is uncommon, but when present it breaks both the tag-rename check (without any hash collision) and the guarantee that `--verify-sig` / `verify tag` / `signed-tag` only trust digests covered by a verified signature.

- **The smallest correction:**
  1. In `peel` (`src/tag.rs`): check `path.tags.first()`'s `inner_name` against `refname.strip_prefix("refs/tags/")` whenever `!stated.is_empty()` (after collecting `stated`, rather than gated on `T1`'s own `states_digest`).
  2. In `TagPath` / `Stated` / `verify_tag` / `find_signed_tag` (`src/tag.rs`): either record the `GitOid` of each tag object on `TagPath` and run `check_signature` on every tag object that supplies a `By::Tag` digest (or require that when `signature: true`, the digest satisfying `scope` comes from the outermost signed tag object itself or its ref name).

- **How sure you are:** Very high — both paths are directly visible in `src/tag.rs`.